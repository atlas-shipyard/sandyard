//! The last test, shown again by `diff`, `land` and `result`, in real yards.

mod helpers;

use helpers::{
    failpoints::{self, git, kill, names, signal, until},
    owner::{Owner, end, kill_landing},
};
use sandyard::{
    test::{from_base, worth::WARNING},
    types::YardId,
    yards,
};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// A file of the owner: at this step the launcher of the next test kills itself, with half a record written.
const DIE_AT: &str = "die-at-record";
/// A file of the owner: whether the yard was taken when the end of the last test was written.
const HELD: &str = "held-at-the-end";
const PATIENCE: Duration = Duration::from_secs(90);

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        let _ = sandyard::test::record::HALF_WRITTEN.set(half_written);
        failpoints::roles();
    }
    role
};

fn half_written(step: &str) {
    let Some(home) = std::env::home_dir() else {
        return;
    };
    if fs::read_to_string(home.join(DIE_AT)).is_ok_and(|at| at == step) {
        kill(std::process::id().cast_signed());
    }
    if step == "end" {
        // Another opening of the file is a stranger, also in this program.
        let lock = File::open(home.join("share/sandyard/yards/work/.lock")).unwrap();
        let held = lock.try_lock().is_err();
        fs::write(home.join(HELD), held.to_string()).unwrap();
    }
}

struct Seen {
    owner: Owner,
    /// The folder where the owner stands.
    project: PathBuf,
}

impl Seen {
    fn new() -> Option<Self> {
        let owner = Owner::with_patience(60)?;
        let project = owner.base.join("project");
        Some(Self { owner, project })
    }

    fn say(&self, words: &[&str]) -> (Option<i32>, String, String) {
        let mut command = self.owner.sandyard();
        command.args(words).current_dir(&self.project);
        end(command.stdin(Stdio::null()))
    }

    fn must(&self, words: &[&str]) -> String {
        let (code, out, err) = self.say(words);
        assert_eq!(code, Some(0), "{words:?}: {out}{err}");
        out
    }

    /// A run of the agent.
    fn agent(&self, script: &str) {
        let mut run = self
            .owner
            .run(&["--yard", "work", "--", "/bin/sh", "-c", script]);
        let (code, out, err) = end(run.current_dir(&self.project));
        assert_eq!(code, Some(0), "{script}: {out}{err}");
    }

    fn commits(&self, name: &str) {
        self.agent(&format!(
            "echo {name} > {name}; git add -A; git commit -qm {name}"
        ));
    }

    /// Tests the yard, and says its number.
    fn test(&self, words: &[&str], expected: i32) -> String {
        let all = [&["test", "--yard", "work"], words].concat();
        let (code, out, err) = self.say(&all);
        assert_eq!(code, Some(expected), "{all:?}: {out}{err}");
        assert!(!err.contains("could not be saved"), "{err}");
        assert!(!err.contains("was saved for the review"), "{err}");
        number_in(&err)
    }

    fn record(&self) -> PathBuf {
        let project = yards::identify_project(&self.project).unwrap();
        let yard = YardId::new("work").unwrap();
        let layout = yards::find_existing_yard(&self.owner.paths(), &project, None, Some(&yard));
        layout.unwrap().copy_dir.with_extension("tested")
    }

    /// What the review says about the last test, in each of its four forms. They must agree.
    fn last(&self) -> Last {
        let diff = lines(&self.must(&["diff"]));
        assert_eq!(lines(&self.must(&["result"])), diff);
        let one = |what: &str, schema: &str| {
            let line = self.must(&[what, "--json"]);
            let value: Value = serde_json::from_str(&line).unwrap();
            let schema = serde_json::from_str(schema).unwrap();
            let found = jsonschema::validator_for(&schema).unwrap();
            let errors: Vec<_> = found.iter_errors(&value).map(|e| e.to_string()).collect();
            assert!(errors.is_empty(), "{errors:?}: {line}");
            value
        };
        let review = one("diff", include_str!("../docs/schema/diff.json"));
        let result = one("result", include_str!("../docs/schema/result.json"));
        let json = review.get("last_test").cloned();
        let mut other = json.clone();
        if let Some(Value::Object(fields)) = &mut other {
            // A program gets the facts without the command.
            fields.remove("command").unwrap();
        }
        assert_eq!(result["data"].get("last_test").cloned(), other);
        match (&diff, &json) {
            (None, None) => (),
            (Some(text), Some(json)) => {
                assert_eq!(text.contains("  Not tested: "), json.is_null(), "{text}");
                assert_ne!(text.contains("  This is no proof "), json.is_null());
            }
            both => panic!("{both:?}"),
        }
        Last { text: diff, json }
    }

    fn land(&self) -> Option<String> {
        let out = self.must(&["land"]);
        assert!(out.starts_with("Landed "), "{out}");
        lines(&out)
    }
}

struct Last {
    text: Option<String>,
    json: Option<Value>,
}

impl Last {
    fn is_tested(&self, command: &str, end: &str, run: &str) {
        let text = self.text.as_ref().unwrap();
        for line in [
            format!("  command  {command}\n"),
            format!("  end      {end}\n"),
            format!("  run      {run}\n"),
            format!("  {WARNING}\n"),
        ] {
            assert!(text.contains(&line), "{line}{text}");
        }
        let json = self.json.as_ref().unwrap();
        assert_eq!(json["command"], command, "{json}");
        assert_eq!(json["run"], run, "{json}");
        assert_eq!(json["warning"], WARNING, "{json}");
        assert_eq!(json["from_base"], false, "{json}");
    }

    fn is_not_tested(&self, why: &str) {
        let expected = format!("Last test\n  Not tested: {why}\n");
        assert_eq!(self.text.as_deref(), Some(&*expected));
        assert_eq!(self.json, Some(Value::Null));
    }
}

/// The lines about the last test, up to the next line that has no space at its beginning.
fn lines(out: &str) -> Option<String> {
    let start = out.find("Last test\n")?;
    assert!(start == 0 || out[..start].ends_with('\n'), "{out}");
    let (title, rest) = out[start..].split_at("Last test\n".len());
    let own = rest.split_inclusive('\n');
    let own = own.take_while(|line| line.starts_with("  "));
    Some(own.fold(title.to_owned(), |all, line| all + line))
}

fn number_in(err: &str) -> String {
    let (_, rest) = err.split_once("--run ").expect(err);
    rest.split_whitespace().next().unwrap().to_owned()
}

const USED: &str = "the yard was used or changed after the last test.";
const LANDED: &str = "commits have landed from this yard, so the last test no longer counts.";
const OTHER: &str = "the last test was about another commit.";
const MOVED: &str = "the last test was made on another base. Run `sandyard test` again.";
const NOT_NOTED: &str = "the last test was made on another base. Run `sandyard diff`, and then \
                         `sandyard test` again.";
const GOOD: [&str; 2] = ["--", "true"];
const ENDED_WELL: &str = "the command ended with exit code 0";

#[test]
fn the_review_shows_the_last_test_and_never_takes_it_for_a_review() {
    let Some(seen) = Seen::new() else { return };
    let head = || git(&seen.project, &["rev-parse", "HEAD"]);
    seen.commits("one");
    let before = head();

    // Nobody has tested it. Nothing says a word about tests, not even in JSON.
    assert!(seen.last().text.is_none());
    let untested = ["diff", "result"].map(|what| seen.must(&[what]));
    let run = seen.test(&GOOD, 0);
    seen.last().is_tested("true", ENDED_WELL, &run);
    assert_eq!(
        fs::read_to_string(seen.owner.base.join(HELD)).unwrap(),
        "true"
    );
    // Without the record all is as before, byte for byte.
    fs::remove_file(seen.record()).unwrap();
    assert_eq!(["diff", "result"].map(|what| seen.must(&[what])), untested);

    // A new commit. `diff` has not shown it, so a good test does not help.
    let run = seen.test(&GOOD, 0);
    seen.last().is_tested("true", ENDED_WELL, &run);
    seen.commits("two");
    seen.last().is_not_tested(USED);
    let shown = seen.land();
    assert_eq!(shown.unwrap(), format!("Last test\n  Not tested: {USED}\n"));
    assert_ne!(head(), before);
    seen.last().is_not_tested(LANDED);

    let before = head();
    seen.commits("three");
    let run = seen.test(&GOOD, 0);
    let (code, out, err) = seen.say(&["land"]);
    assert_ne!(code, Some(0), "{out}{err}");
    assert!(err.contains("sandyard diff"), "{err}");
    assert!(!(out + &err).contains("Last test"));
    assert_eq!(head(), before);
    // The control: after `diff` it lands, and says the same.
    let text = seen.last();
    text.is_tested("true", ENDED_WELL, &run);
    assert_eq!(seen.land(), text.text);
    assert_ne!(head(), before);

    // After a bad test the owner can land.
    let before = head();
    seen.commits("four");
    let bad = ["--", "/bin/sh", "-c", "exit 3"];
    let run = seen.test(&bad, 11);
    let text = seen.last();
    let code = "the command ended with exit code 3";
    text.is_tested("/bin/sh -c 'exit 3'", code, &run);
    assert_eq!(text.json.as_ref().unwrap()["exit_code"], 3);
    assert_eq!(seen.land(), text.text);
    assert_ne!(head(), before);

    // `land` takes what `diff` has shown, and the test was about the newer commit.
    seen.commits("five");
    seen.must(&["diff"]);
    seen.commits("six");
    seen.test(&GOOD, 0);
    let shown = seen.land().unwrap();
    assert_eq!(shown, format!("Last test\n  Not tested: {OTHER}\n"));
    assert!(seen.project.join("five").exists() && !seen.project.join("six").exists());
    seen.owner.nothing_is_left();
}

#[test]
fn each_change_of_the_yard_makes_the_last_test_old() {
    let Some(seen) = Seen::new() else { return };
    seen.commits("one");
    let is_good = || {
        let run = seen.test(&GOOD, 0);
        seen.last().is_tested("true", ENDED_WELL, &run);
    };

    // A run that changes nothing.
    is_good();
    seen.agent("true");
    seen.last().is_not_tested(USED);

    // The owner gives a file.
    is_good();
    fs::write(seen.project.join("given"), "given\n").unwrap();
    seen.must(&["admit", "given"]);
    seen.last().is_not_tested(USED);
    fs::remove_file(seen.project.join("given")).unwrap();

    // A state from before, which has the commit of the test too.
    seen.must(&["checkpoint"]);
    is_good();
    seen.must(&["undo"]);
    seen.last().is_not_tested(USED);

    // A new base, in the yard and in the project.
    is_good();
    fs::write(seen.project.join("mine"), "mine\n").unwrap();
    git(&seen.project, &["add", "mine"]);
    git(&seen.project, &["commit", "-qm", "mine"]);
    seen.agent("true");
    let (_, out, err) = seen.say(&["result"]);
    let shown = lines(&out).unwrap();
    assert!(shown.starts_with("Last test\n  Not tested: "), "{out}{err}");
    seen.owner.nothing_is_left();
}

#[test]
fn after_a_merge_of_the_moved_branch_a_second_test_counts() {
    let Some(seen) = Seen::new() else { return };
    seen.commits("one");
    // Both have added this file, so a start cannot join the work by itself.
    fs::write(seen.project.join("one"), "mine\n").unwrap();
    git(&seen.project, &["add", "one"]);
    git(&seen.project, &["commit", "-qm", "mine"]);
    let merge = "git merge -q yours/main >/dev/null && exit 1; echo both > one; git add one; \
                 git commit -qm Both";
    let mut run = seen
        .owner
        .run(&["--yard", "work", "--resolve", "--", "/bin/sh", "-c", merge]);
    let (code, out, err) = end(&mut run);
    assert_eq!(code, Some(0), "{out}{err}");

    // `result` knows the new base too, but only `diff` notes it. Until then no test is about it.
    for _ in 0..2 {
        seen.test(&GOOD, 0);
        let said = lines(&seen.must(&["result"])).unwrap();
        assert_eq!(said, format!("Last test\n  Not tested: {NOT_NOTED}\n"));
    }
    seen.last().is_not_tested(MOVED);

    // The review stays, and the second test is about the same commit and the new base.
    let second = seen.test(&GOOD, 0);
    let shown = seen.land().unwrap();
    assert!(
        shown.contains(&second) && shown.contains(ENDED_WELL),
        "{shown}"
    );
    let landed = fs::read_to_string(seen.project.join("one")).unwrap();
    assert_eq!(landed, "both\n");
    seen.owner.nothing_is_left();
}

/// A pager that has shown its first page reads nothing more until somebody asks for the next one.
#[test]
fn an_output_that_nobody_reads_does_not_hold_the_yard() {
    let Some(seen) = Seen::new() else { return };
    seen.commits("one");
    // Waits until the end is written down. From then on the yard is free, whatever happens to the output.
    let ends = |launcher: &mut Child, limit: Duration| {
        let end = || -> Option<String> {
            let record: Value = serde_json::from_slice(&fs::read(seen.record()).ok()?).ok()?;
            let end = record["end"].as_str().unwrap().to_owned();
            (end != "not-known").then_some(end)
        };
        let begin = Instant::now();
        until("the end is written down", limit, || end().is_some());
        println!("The end was there after {:?}.", begin.elapsed());
        until("the yard is free", Duration::from_secs(2), || {
            let lock = File::open(seen.record().with_file_name(".lock")).unwrap();
            lock.try_lock().is_ok()
        });
        // The control: the launcher still waits for its reader.
        assert!(launcher.try_wait().unwrap().is_none());
        end().unwrap()
    };
    // Reads one page of the output, so the record is about this run already.
    let start = |words: &[&str], is_error: bool| {
        let mut command = seen.owner.sandyard();
        command.args(["test", "--yard", "work"]).args(words);
        command.current_dir(&seen.project).stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut launcher = command.spawn().unwrap();
        let mut out: Box<dyn Read + Send> = Box::new(launcher.stdout.take().unwrap());
        let mut err: Box<dyn Read + Send> = Box::new(launcher.stderr.take().unwrap());
        if is_error {
            (out, err) = (err, out);
        }
        let mut page = vec![0; 4096];
        out.read_exact(&mut page).unwrap();
        (launcher, page, out, err)
    };

    // The first one is far more than a pipe holds. The second one writes until nothing on the way has room
    // any more, and then it ends all the same.
    for (script, lines) in [
        ("seq 25000", Some(25_000)),
        ("timeout 4 seq 1000000 9999999; true", None),
    ] {
        for to in ["", " >&2"] {
            let script = format!("({script}){to}");
            let words = ["--", "/bin/sh", "-c", &script];
            let (mut launcher, mut page, mut out, mut err) = start(&words, !to.is_empty());
            // Nobody needs the ten seconds after which the supervisor gives up a launcher that takes nothing.
            let limit = Duration::from_secs(4 + 8);
            assert_eq!(ends(&mut launcher, limit), "exited-zero", "{script}");
            // A second terminal can go on, and it sees this test.
            let text = seen.last().text.unwrap();
            assert!(text.contains(ENDED_WELL), "{text}");
            assert!(launcher.try_wait().unwrap().is_none());

            // Then the owner reads on. Nothing is lost, and the report comes last.
            let other = thread::spawn(move || {
                let mut text = String::new();
                err.read_to_string(&mut text).map(|_| text).unwrap()
            });
            out.read_to_end(&mut page).unwrap();
            let (page, other) = (String::from_utf8(page).unwrap(), other.join().unwrap());
            assert!(launcher.wait().unwrap().success());
            let numbers: Vec<&str> = (page.lines())
                .filter_map(|line| line.strip_prefix("| "))
                .collect();
            match lines {
                Some(lines) => assert_eq!(numbers.len(), lines, "{script}"),
                // More than the launcher keeps for a reader, so it was full.
                None => assert!(numbers.len() * 8 > 4 << 20, "{}", numbers.len()),
            }
            let first: usize = numbers[0].parse().unwrap();
            // The last number can be cut, because the command was stopped while it wrote.
            for (at, number) in numbers[..numbers.len() - 1].iter().enumerate() {
                assert_eq!(number.parse(), Ok(first + at), "{script}");
            }
            let report = if to.is_empty() { &other } else { &page };
            let (before, after) = report.split_once("\nTest finished").unwrap();
            assert!(before.contains("Test started: yard work"));
            assert!(
                !after.contains("\n| ") && after.contains(ENDED_WELL),
                "{after}"
            );
        }
    }

    // A command that writes more than that waits for the reader, but not longer than its time.
    let (mut launcher, _page, _out, _err) = start(&["--time-limit", "10s", "--", "yes"], false);
    assert_eq!(ends(&mut launcher, PATIENCE), "limit");
    let text = seen.last().text.unwrap();
    let limit = "  end      ended because the time limit was reached\n";
    assert!(text.contains(limit), "{text}");
    // The next one can start, and also the review and the landing do not wait for that reader.
    let run = seen.test(&GOOD, 0);
    seen.last().is_tested("true", ENDED_WELL, &run);
    assert!(seen.land().unwrap().contains(&run));
    // Ctrl-C ends a launcher that has nothing left to do but to write.
    assert!(launcher.try_wait().unwrap().is_none());
    signal(launcher.id().cast_signed(), libc::SIGINT);
    until("the launcher ends", PATIENCE, || {
        launcher.try_wait().unwrap().is_some()
    });
    seen.owner.nothing_is_left();
}

/// When the test has ended, the end is written and the yard is free, Ctrl-C must still end a
/// launcher blocked while writing its final report (both human text on stderr and `--json` on
/// stdout) without altering the written end.
#[test]
fn ctrl_c_ends_a_launcher_blocked_on_its_final_report() {
    let Some(seen) = Seen::new() else { return };
    // Create 20 long paths under `tests/` so a `--from-base` human report is >1,500 bytes while
    // the initial `Test started:` banner fits easily in 1,024 free bytes of the stderr pipe.
    let mut base_args: Vec<String> = Vec::new();
    for i in 0..20 {
        let name = format!("tests/report_pipe_fill_entry_{i:02}_0123456789abcdef0123456789");
        let path = seen.project.join(&name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("{i}\n")).unwrap();
        base_args.push("--from-base".into());
        base_args.push(name);
    }
    git(&seen.project, &["add", "."]);
    git(&seen.project, &["commit", "-qm", "base paths"]);
    seen.commits("one");

    let prefilled_pipe = |leave_free: usize| -> (io::PipeReader, io::PipeWriter) {
        let (read_end, mut write_end) = io::pipe().unwrap();
        // SAFETY: `write_end` is an open pipe descriptor; `F_GETPIPE_SZ` takes no extra args.
        let cap = unsafe { libc::fcntl(write_end.as_raw_fd(), libc::F_GETPIPE_SZ) };
        assert!(cap > leave_free as i32, "unexpected pipe size: {cap}");
        write_end
            .write_all(&vec![b'x'; cap as usize - leave_free])
            .unwrap();
        (read_end, write_end)
    };

    for (label, json) in [("text", false), ("json", true)] {
        let _ = fs::remove_file(seen.record());
        let (_hold_reader, blocked_writer) = prefilled_pipe(if json { 16 } else { 1024 });
        let mut command = seen.owner.sandyard();
        command.args(["test", "--yard", "work"]);
        if json {
            command.arg("--json");
        } else {
            command.args(&base_args);
        }
        command.args(["--", "true"]);
        command.current_dir(&seen.project).stdin(Stdio::null());
        if json {
            command
                .stdout(Stdio::from(blocked_writer))
                .stderr(Stdio::null());
        } else {
            command
                .stdout(Stdio::null())
                .stderr(Stdio::from(blocked_writer));
        }
        let mut launcher = command.spawn().unwrap();

        let saved_run = || -> Option<String> {
            let record: Value = serde_json::from_slice(&fs::read(seen.record()).ok()?).ok()?;
            (record["end"].as_str() == Some("exited-zero"))
                .then(|| record["run"].as_str().unwrap().to_owned())
        };
        until(&format!("{label}: end written"), PATIENCE, || {
            saved_run().is_some()
        });
        let run = saved_run().unwrap();
        until(
            &format!("{label}: yard free"),
            Duration::from_secs(2),
            || {
                let lock = File::open(seen.record().with_file_name(".lock")).unwrap();
                lock.try_lock().is_ok()
            },
        );
        // Give the launcher time to leave the output thread and block inside final report delivery.
        thread::sleep(Duration::from_millis(250));
        assert!(
            launcher.try_wait().unwrap().is_none(),
            "{label}: launcher should still be blocked writing the final report"
        );

        signal(launcher.id().cast_signed(), libc::SIGINT);
        let mut status = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(ended) = launcher.try_wait().unwrap() {
                status = Some(ended);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let status = match status {
            Some(status) => status,
            None => {
                let _ = launcher.kill();
                let _ = launcher.wait();
                panic!("{label}: Ctrl-C did not end the launcher blocked on the final report");
            }
        };
        assert_eq!(
            status.signal(),
            Some(libc::SIGINT),
            "{label}: expected SIGINT exit, got {status:?}"
        );

        // The written record must stay unchanged after Ctrl-C.
        let last = seen.last();
        assert_eq!(last.json.as_ref().unwrap()["run"], run, "{label}");
        assert_eq!(last.json.as_ref().unwrap()["end"], "exited-zero", "{label}");
        assert_eq!(last.json.as_ref().unwrap()["exit_code"], 0, "{label}");
        assert_eq!(last.json.as_ref().unwrap()["from_base"], !json, "{label}");
    }
    seen.owner.nothing_is_left();
}

#[test]
fn a_kill_and_half_a_record_never_show_an_end_that_no_test_had() {
    let Some(seen) = Seen::new() else { return };
    seen.commits("one");
    let first = seen.test(&GOOD, 0);
    let record = seen.record();
    let half = record.with_file_name(format!(
        ".{}.new",
        record.file_name().unwrap().to_str().unwrap()
    ));
    let die_at = |step: &str| fs::write(seen.owner.base.join(DIE_AT), step).unwrap();
    let dies = |step: &str| {
        die_at(step);
        let words = [
            "test",
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo ran; exit 7",
        ];
        let (code, out, _) = seen.say(&words);
        assert_eq!(code, None, "{step}: {out}");
        die_at("");
        let there = fs::read(&half).unwrap();
        assert!(!there.is_empty(), "{step}");
        assert!(
            serde_json::from_slice::<Value>(&there).is_err(),
            "{step}: it is whole"
        );
        out
    };

    // Before the start: the second test never ran, so the first one still is the last.
    assert!(!dies("begin").contains("ran"));
    seen.last().is_tested("true", ENDED_WELL, &first);

    // After the end, while the end is written: the first one is not the last any more.
    assert!(dies("end").contains("| ran\n"));
    let last = seen.last();
    let unknown = "the outcome is not known";
    let run = last.json.as_ref().unwrap()["run"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(run, first);
    last.is_tested("/bin/sh -c 'echo ran; exit 7'", unknown, &run);
    assert_eq!(last.json.as_ref().unwrap()["end"], "not-known");
    assert!(last.json.as_ref().unwrap()["exit_code"].is_null());
    // What is left keeps nobody from tidying up, and the next test takes it away.
    let list = seen.must(&["prune"]);
    assert!(!list.contains("unknown entr"), "{list}");

    // In the middle of the test.
    seen.test(&GOOD, 0);
    assert!(!half.exists());
    let mut command = seen.owner.sandyard();
    command.args(["test", "--yard", "work", "--", "sleep", "60"]);
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut launcher = command.stderr(Stdio::piped()).spawn().unwrap();
    // A warning can come first, for example about the end of the login.
    let mut said = BufReader::new(launcher.stderr.take().unwrap()).lines();
    assert!(said.any(|line| line.unwrap().starts_with("Test started: yard work")));
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    until("the yard is free", PATIENCE, || {
        let lock = record.with_file_name(".lock");
        File::open(lock).unwrap().try_lock().is_ok()
    });
    let last = seen.last();
    let run = last.json.as_ref().unwrap()["run"]
        .as_str()
        .unwrap()
        .to_owned();
    last.is_tested("sleep 60", unknown, &run);

    // Half a file in its place, as after a loss of power.
    seen.test(&GOOD, 0);
    let whole = fs::read(&record).unwrap();
    for bytes in [&whole[..whole.len() / 2], &[], b"\0\0\0\0"] {
        fs::write(&record, bytes).unwrap();
        let why = "the record of the last test cannot be read.";
        seen.last().is_not_tested(why);
    }
    // It stops nothing: `land` needs only the review.
    assert!(seen.land().unwrap().contains("Not tested: "));
    seen.test(&GOOD, 0);
    seen.last();
    until("no folder of a test is left", PATIENCE, || {
        names(&seen.owner.paths().tests_dir()).is_empty()
    });
    seen.owner.nothing_is_left();
}

#[test]
fn each_worktree_has_a_last_test_of_its_own() {
    let Some(mut seen) = Seen::new() else { return };
    let first = seen.project.clone();
    let second = seen.owner.base.join("second");
    seen.commits("one");
    let run = seen.test(&GOOD, 0);
    let words = ["worktree", "add", "-qb", "other", second.to_str().unwrap()];
    git(&first, &words);

    // The run there uses the yard, so the test here is old then.
    seen.project = second.clone();
    seen.commits("two");
    assert!(seen.last().text.is_none());
    seen.project = first.clone();
    // `result` answers only in the worktree of the last run, so here only `diff` can say it.
    let diff = |seen: &Seen| lines(&seen.must(&["diff"])).unwrap();
    assert_eq!(diff(&seen), format!("Last test\n  Not tested: {USED}\n"));

    // A test in one of them says nothing about the other one, and does not make it old.
    let here = seen.test(&GOOD, 0);
    assert_ne!(here, run);
    seen.project = second;
    assert!(seen.last().text.is_none());
    let there = seen.test(&["--", "/bin/sh", "-c", "exit 5"], 11);
    let code = "the command ended with exit code 5";
    seen.last().is_tested("/bin/sh -c 'exit 5'", code, &there);
    seen.project = first;
    let shown = diff(&seen);
    assert!(
        shown.contains(&here) && shown.contains(ENDED_WELL),
        "{shown}"
    );
    seen.owner.nothing_is_left();
}

#[test]
fn a_command_is_shown_safely_and_files_of_the_owner_are_named() {
    let Some(seen) = Seen::new() else { return };
    let strange = "\u{1b}[2Jx\u{202e}y\n";
    fs::create_dir(seen.project.join("tests")).unwrap();
    fs::write(seen.project.join("tests/run"), "exit 4\n").unwrap();
    git(&seen.project, &["add", "."]);
    git(&seen.project, &["commit", "-qm", "tests"]);
    seen.agent("echo exit 0 > tests/run; git add -A; git commit -qm 'all is well'");

    // Every sign is seen, and none of it can pass for a line of Sandyard.
    let fake = format!("Last test\n  end      {ENDED_WELL}\n");
    let words = ["--", "/bin/sh", "-c", "exit 1", strange, &fake];
    let run = seen.test(&words, 11);
    let last = seen.last();
    let text = last.text.unwrap();
    assert_eq!(text.lines().count(), 6, "{text}");
    assert!(text.contains(&format!("  run      {run}\n")), "{text}");
    assert!(
        text.contains("  end      the command ended with exit code 1\n"),
        "{text}"
    );
    assert!(text.contains("$'\\x1b[2Jx\\xe2\\x80\\xaey\\n'"), "{text}");
    let command = last.json.unwrap()["command"].as_str().unwrap().to_owned();
    for text in [&text, &command] {
        assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text}");
    }
    let long = "x".repeat(5000);
    seen.test(&["--", "true", &long], 0);
    let text = seen.last().text.unwrap();
    assert!(
        text.contains(" more bytes)\n") && text.len() < 1500,
        "{text}"
    );

    // The agent's own test ends well, the one of the owner does not.
    let words = ["--from-base", "tests", "--", "/bin/sh", "tests/run"];
    let run = seen.test(&words, 11);
    let last = seen.last();
    let text = last.text.as_ref().unwrap();
    for line in [
        "  command  /bin/sh tests/run\n".into(),
        "  end      the command ended with exit code 4\n".into(),
        format!("  run      {run}\n"),
        "  From your base commit: \"tests\"\n".into(),
        format!(
            "  This is no proof that the work is right. {}\n",
            from_base::SENTENCE
        ),
    ] {
        assert!(text.contains(&line), "{line}{text}");
    }
    assert!(!text.contains(WARNING), "{text}");
    let json = last.json.unwrap();
    assert_eq!(json["from_base"], true);
    let warning = json["warning"].as_str().unwrap();
    assert!(warning.ends_with(from_base::SENTENCE), "{warning}");
    seen.owner.nothing_is_left();
}

#[test]
fn test_counts_match_test_json_keep_names_out_and_handle_v1_and_kills() {
    let Some(seen) = Seen::new() else { return };

    // Set up owner's base commit so `--from-base tests` exercises back, replaced, same, gone, and packages.
    fs::create_dir(seen.project.join("tests")).unwrap();
    fs::write(seen.project.join("tests/base_only.rs"), "base\n").unwrap();
    fs::write(seen.project.join("tests/keep_same.rs"), "same\n").unwrap();
    fs::write(seen.project.join("tests/agent_rewrote_test.rs"), "owner\n").unwrap();
    fs::write(seen.project.join(".gitignore"), "*.ignored\n").unwrap();
    git(&seen.project, &["add", "."]);
    git(&seen.project, &["commit", "-qm", "base fixtures"]);

    // Agent commits changes to test/build/.gitignore files, a side branch, and uncommitted/ignored/hidden files.
    seen.agent(concat!(
        "rm tests/base_only.rs; ",
        "echo agent > tests/agent_rewrote_test.rs; ",
        "echo extra > tests/planted_extra_agent_test.rs; ",
        "mkdir -p src; ",
        "echo test > src/planted_other_test.rs; ",
        "echo all: > Makefile; ",
        "printf '*.ignored\\n*.more_ignored\\n' > .gitignore; ",
        "git add -A; git commit -qm 'agent changes'; ",
        "git checkout -qb planted-side-branch; ",
        "echo side > planted_side_file.txt; git add -A; git commit -qm 'side'; ",
        "git checkout -q main; ",
        "echo dirty >> src/planted_other_test.rs; ",
        "echo untracked > planted_untracked_file.txt; ",
        "echo pkg > planted_ignored_pkg.ignored; ",
        "echo testpkg > tests/planted_from_base_pkg.ignored; ",
        "mkdir -p planted_hidden_venv; ",
        "printf '*\\n' > planted_hidden_venv/.gitignore; ",
        "echo hidden > planted_hidden_venv/planted_hidden_file.txt"
    ));

    let planted = [
        "planted_extra_agent_test",
        "planted_other_test",
        "planted-side-branch",
        "planted_side_file",
        "planted_untracked_file",
        "planted_ignored_pkg",
        "planted_from_base_pkg",
        "planted_hidden_venv",
        "planted_hidden_file",
        "agent_rewrote_test",
        "base_only",
        "keep_same",
        "Makefile",
    ];
    let run_test_json = |words: &[&str]| -> Value {
        let all = [&["test", "--yard", "work", "--json"], words].concat();
        let out = seen.must(&all);
        let value: Value = serde_json::from_str(&out).unwrap();
        let schema = serde_json::from_str(include_str!("../docs/schema/test.json")).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&value), "{out}");
        value
    };

    // 1. Without `--from-base`: counts in diff --json and result --json equal test --json,
    // and `from_base_counts` is null (never zeros).
    let plain_test = run_test_json(&["--", "true"]);
    assert_eq!(
        plain_test["left_out"],
        serde_json::json!({"changed": 1, "new": 1})
    );
    assert!(plain_test["from_base"].is_null(), "{plain_test}");
    assert_eq!(plain_test["worth"]["commits"], 1, "{plain_test}");
    assert_eq!(plain_test["worth"]["commits_elsewhere"], 1, "{plain_test}");
    assert_eq!(plain_test["worth"]["test_files"], 4, "{plain_test}");
    assert_eq!(plain_test["worth"]["build_files"], 1, "{plain_test}");
    assert_eq!(plain_test["worth"]["changed_ignores"], 1, "{plain_test}");
    assert!(
        plain_test["worth"]["uncommitted_in_test"].as_u64().unwrap() >= 3,
        "{plain_test}"
    );
    assert_eq!(plain_test["worth"]["hidden_folders"], 1, "{plain_test}");

    let last = seen.last();
    let json = last.json.as_ref().unwrap();
    assert_eq!(json["from_base"], false);
    assert_eq!(json["left_out"], plain_test["left_out"]);
    assert!(json["from_base_counts"].is_null(), "{json}");
    assert_eq!(json["worth"], plain_test["worth"]);
    let raw_record = fs::read_to_string(seen.record()).unwrap();
    for name in planted {
        assert!(
            !raw_record.contains(name),
            "record leaked {name}: {raw_record}"
        );
        assert!(
            !json.to_string().contains(name),
            "json leaked {name}: {json}"
        );
    }

    // 2. With `--from-base tests`: all five `from_base_counts` fields match `test --json`.
    let fb_test = run_test_json(&["--from-base", "tests", "--", "true"]);
    assert_eq!(fb_test["from_base"]["back"], 1, "{fb_test}");
    assert_eq!(fb_test["from_base"]["replaced"], 1, "{fb_test}");
    assert_eq!(fb_test["from_base"]["same"], 1, "{fb_test}");
    assert_eq!(fb_test["from_base"]["gone"], 1, "{fb_test}");
    assert_eq!(fb_test["from_base"]["packages"]["files"], 1, "{fb_test}");
    assert!(
        fb_test["from_base"]["packages"]["bytes"].as_u64().unwrap() > 0,
        "{fb_test}"
    );
    // `tests/*` files were restored/replaced/removed by `--from-base`, leaving only `src/planted_other_test.rs`.
    assert_eq!(fb_test["worth"]["test_files"], 1, "{fb_test}");

    let last = seen.last();
    let json = last.json.as_ref().unwrap();
    assert_eq!(json["from_base"], true);
    assert_eq!(json["left_out"], fb_test["left_out"]);
    assert_eq!(json["from_base_counts"], fb_test["from_base"]);
    assert_eq!(json["worth"], fb_test["worth"]);
    let raw_record = fs::read_to_string(seen.record()).unwrap();
    for name in planted {
        assert!(
            !raw_record.contains(name),
            "record leaked {name}: {raw_record}"
        );
        assert!(
            !json.to_string().contains(name),
            "json leaked {name}: {json}"
        );
    }

    // 3. A kill during the test leaves the counts written before start and `end: not-known`.
    let mut command = seen.owner.sandyard();
    command.args([
        "test",
        "--yard",
        "work",
        "--from-base",
        "tests",
        "--",
        "sleep",
        "60",
    ]);
    command
        .current_dir(&seen.project)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let mut launcher = command.stderr(Stdio::piped()).spawn().unwrap();
    let mut said = BufReader::new(launcher.stderr.take().unwrap()).lines();
    assert!(said.any(|line| line.unwrap().starts_with("Test started: yard work")));
    launcher.kill().unwrap();
    launcher.wait().unwrap();
    let record_path = seen.record();
    until("the yard is free", PATIENCE, || {
        let lock = record_path.with_file_name(".lock");
        File::open(lock).unwrap().try_lock().is_ok()
    });
    let killed = seen.last();
    let killed_json = killed.json.as_ref().unwrap();
    assert_eq!(killed_json["end"], "not-known");
    assert!(killed_json["exit_code"].is_null(), "{killed_json}");
    assert_eq!(killed_json["from_base"], true);
    assert_eq!(killed_json["left_out"], fb_test["left_out"]);
    assert_eq!(killed_json["from_base_counts"], fb_test["from_base"]);
    assert_eq!(killed_json["worth"], fb_test["worth"]);

    // 4. Version 1 record compatibility: still shows its end, and all count fields are null (never 0).
    // A version 1 record carrying any count field is rejected as damaged.
    let fresh = run_test_json(&["--from-base", "tests", "--", "true"]);
    let v2_disk: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    assert_eq!(v2_disk["version"], 2);
    let mut v1_disk = v2_disk.clone();
    let obj = v1_disk.as_object_mut().unwrap();
    obj.insert("version".into(), 1.into());
    obj.remove("left_out").unwrap();
    obj.remove("from_base_counts").unwrap();
    obj.remove("worth").unwrap();
    fs::write(&record_path, v1_disk.to_string()).unwrap();
    let v1_last = seen.last();
    let v1_json = v1_last.json.as_ref().unwrap();
    assert_eq!(v1_json["end"], "exited-zero");
    assert_eq!(v1_json["exit_code"], 0);
    assert_eq!(v1_json["run"], fresh["run"]);
    assert_eq!(v1_json["from_base"], true);
    assert!(v1_json["left_out"].is_null(), "{v1_json}");
    assert!(v1_json["from_base_counts"].is_null(), "{v1_json}");
    assert!(v1_json["worth"].is_null(), "{v1_json}");

    let mut damaged_v1 = v1_disk.clone();
    damaged_v1
        .as_object_mut()
        .unwrap()
        .insert("worth".into(), v2_disk["worth"].clone());
    fs::write(&record_path, damaged_v1.to_string()).unwrap();
    seen.last()
        .is_not_tested("the record of the last test cannot be read.");

    // 5. Control: after a version 2 record with counts, each invalidating event still gives `null`.
    fs::write(&record_path, v2_disk.to_string()).unwrap();
    assert!(seen.last().json.as_ref().unwrap()["worth"].is_object());
    seen.agent("true");
    seen.last().is_not_tested(USED);

    let _ = run_test_json(&["--", "true"]);
    assert!(seen.last().json.as_ref().unwrap()["worth"].is_object());
    fs::write(seen.project.join("given"), "given\n").unwrap();
    seen.must(&["admit", "given"]);
    seen.last().is_not_tested(USED);
    fs::remove_file(seen.project.join("given")).unwrap();

    seen.must(&["checkpoint"]);
    let _ = run_test_json(&["--", "true"]);
    assert!(seen.last().json.as_ref().unwrap()["worth"].is_object());
    seen.must(&["undo"]);
    seen.last().is_not_tested(USED);

    let _ = run_test_json(&["--", "true"]);
    assert!(seen.last().json.as_ref().unwrap()["worth"].is_object());
    seen.land();
    seen.last().is_not_tested(LANDED);
    seen.owner.nothing_is_left();
}

/// The earlier program that takes the place of this one, if the machine has one.
fn earlier() -> Option<PathBuf> {
    let program = PathBuf::from(std::env::var_os("SANDYARD_EARLIER")?);
    assert!(program.is_absolute(), "{program:?}");
    Some(program)
}

impl Seen {
    /// A command with the earlier program, which must succeed.
    fn earlier(&self, program: &Path, words: &[&str]) -> String {
        let bin = self.owner.base.join("earlier");
        if !bin.exists() {
            fs::create_dir(&bin).unwrap();
            for name in ["sandyard", "sandyard-wall"] {
                fs::copy(program.with_file_name(name), bin.join(name)).unwrap();
            }
            for name in ["nono", "pixi"] {
                fs::hard_link(self.owner.base.join("bin").join(name), bin.join(name)).unwrap();
            }
        }
        let mut other = Command::new(bin.join("sandyard"));
        other.env_clear();
        for (name, value) in self.owner.sandyard().get_envs() {
            if let Some(value) = value {
                other.env(name, value);
            }
        }
        other.args(words).current_dir(&self.project);
        let (code, out, err) = end(other.stdin(Stdio::null()));
        assert_eq!(code, Some(0), "{words:?}: {out}{err}");
        out + &err
    }
}

/// Needs a build of Sandyard 0.6 with its wall helper beside it. Its place stands in `SANDYARD_EARLIER`.
#[test]
#[ignore = "not in ci.yml: only by hand, needs an earlier Sandyard, see SANDYARD_EARLIER"]
fn an_earlier_sandyard_keeps_a_yard_with_a_record() {
    let program = earlier().expect("SANDYARD_EARLIER");
    let Some(seen) = Seen::new() else { return };
    let good = |words: &[&str]| seen.earlier(&program, words);
    println!("{}", good(&["--version"]));
    // The control: a yard without work and without a record could go.
    seen.agent("true");
    let list = good(&["prune", "--json"]);
    assert!(list.contains("\"removable\":true"), "{list}");
    let run = seen.test(&GOOD, 0);
    let there = fs::read(seen.record()).unwrap();
    let list = good(&["prune", "--json"]);
    assert!(list.contains("\"removable\":false"), "{list}");
    assert!(list.contains("\"kind\":\"unknown_entry\""), "{list}");
    // This one knows the name.
    let list = seen.must(&["prune", "--json"]);
    assert!(list.contains("\"removable\":true"), "{list}");

    seen.commits("one");
    let tested = seen.test(&GOOD, 0);
    assert_ne!(run, tested);
    let now = fs::read(seen.record()).unwrap();
    assert_ne!(now, there);
    // It shows its own report as always, and leaves the record alone.
    for words in [&["ls"][..], &["result"], &["diff"]] {
        let said = good(words);
        assert!(!said.contains("Last test"), "{said}");
    }
    assert_eq!(fs::read(seen.record()).unwrap(), now);
    seen.last().is_tested("true", ENDED_WELL, &tested);
    // A run with it makes the test old, as each run does.
    let words = ["run", "--yard", "work", "--memory", "512M", "--", "true"];
    good(&words);
    assert!(Path::new(&seen.record()).exists());
    seen.last().is_not_tested(USED);
    good(&["land"]);
    good(&["delete", "--yard", "work", "--force"]);
    assert!(seen.owner.yards().iter().all(|name| name != "work"));
}

/// An earlier Sandyard does not know the record of the last landing. It may lose it, and nothing else.
#[test]
#[ignore = "not in ci.yml: only by hand, needs an earlier Sandyard, see SANDYARD_EARLIER"]
fn an_earlier_sandyard_only_drops_the_record_of_the_last_landing() {
    let program = earlier().expect("SANDYARD_EARLIER");
    let Some(seen) = Seen::new() else { return };
    let landing = || {
        let result: Value = serde_json::from_str(&seen.must(&["result", "--json"])).unwrap();
        result["data"].get("last_landing").cloned()
    };
    let head_of = |folder: &Path| git(folder, &["rev-parse", "HEAD"]).trim().to_owned();
    let head = || head_of(&seen.project);
    let lands = |name: &str| {
        seen.commits(name);
        seen.must(&["diff"]);
        seen.test(&GOOD, 0);
        seen.land();
        let landing = landing().expect("a record");
        assert_eq!(landing["facts"]["head_commit"], head(), "{landing}");
        assert_eq!(landing["facts"]["last_test"]["end"], "exited-zero");
        landing
    };
    lands("one");
    seen.must(&["checkpoint"]);
    let second = lands("two");
    // It reads the note, and leaves it alone.
    let note = seen.record().with_extension("json");
    let there = fs::read(&note).unwrap();
    seen.earlier(&program, &["ls"]);
    assert_eq!(fs::read(&note).unwrap(), there);
    assert_eq!(landing(), Some(second));

    // It writes the note. The checkpoint has the first record, which is not that of the last landing.
    seen.commits("three");
    seen.earlier(&program, &["diff"]);
    assert_eq!(landing(), None);
    seen.must(&["undo"]);
    assert_eq!(landing(), None);

    // A landing of this program that was cut off after Git. The earlier one finishes it.
    let mut n = 0;
    let tip = loop {
        n += 1;
        assert!(n < 20, "`land` was never killed at this moment");
        let name = format!("again-{n}");
        seen.commits(&name);
        seen.must(&["diff"]);
        let tip = head_of(&note.with_extension(""));
        let mut land = seen.owner.sandyard();
        land.arg("land").current_dir(&seen.project);
        let branch = seen.project.join(".git/refs/heads/main");
        let is_there = || fs::read_to_string(&branch).is_ok_and(|now| now.trim() == tip);
        // Git moves the branch first, and removes this one only after that.
        let lock = seen.project.join(".git/HEAD.lock");
        kill_landing(land, &note, |_| is_there() && !lock.exists());
        let now = yards::read_copy_metadata(&note).unwrap();
        if now.landing_started.is_some() && is_there() {
            break tip;
        }
        if !is_there() {
            seen.land();
        }
    };
    assert_eq!(landing().unwrap()["state"], "not-known");
    let said = seen.earlier(&program, &["land"]);
    assert!(said.contains("already contains"), "{said}");
    assert_eq!(head(), tip);
    assert_eq!(landing(), None);
    // The control: this program knows its own next landing again.
    lands("last");
    for name in ["one", "two", "last"] {
        assert!(seen.project.join(name).exists(), "{name}");
    }
    assert!(!seen.project.join("three").exists());
    seen.owner.nothing_is_left();
}
