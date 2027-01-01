//! `sandyard result` as a program asks it: the real program, the real service and whole yards.

mod helpers;

use helpers::{
    failpoints::{self, names},
    locks::wait_until_lock_free,
    owner::{Owner, end, kill_landing, property, unit, wait},
    terminal::Window,
};
use sandyard::{log::read_run_log, types::*, yards};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const REFUSED: &str = "sandyard: refused: ";

/// The exit code, the one object of `sandyard result --json`, and the error output.
fn result(owner: &Owner, words: &[&str]) -> (Option<i32>, Value, String) {
    let (code, out, err) = end(owner.sandyard().args(["result", "--json"]).args(words));
    assert!(out.ends_with('\n') && out.lines().count() == 1, "{out}");
    assert!(out.is_ascii() && !out.contains('\x1b'), "{out}");
    let value: Value = serde_json::from_str(&out).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
    let schema = jsonschema::validator_for(&schema).unwrap();
    assert!(schema.is_valid(&value), "{value}");
    assert_eq!(value["error"].is_null(), code == Some(0), "{value} {err}");
    (code, value, err)
}

/// What `not_committed` says when Git has looked and everything is in a commit.
fn nothing_left() -> Value {
    json!({
        "files": 0,
        "files_more": false,
        "hidden": 0,
        "nested": 0,
        "unfinished": false,
        "ignored": 0,
    })
}

/// The commit that is checked out in this folder.
fn head(folder: &Path) -> String {
    failpoints::git(folder, &["rev-parse", "HEAD"])
        .trim()
        .to_owned()
}

/// The number of the worktree in the log of this run.
fn worktree_in_log(owner: &Owner, run: &str) -> String {
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    let Some(LogEvent::Start { worktree_id, .. }) = log.events.first() else {
        panic!("{:?}", log.events);
    };
    worktree_id.as_ref().unwrap().as_str().to_owned()
}

/// The copy of a yard and the note about it.
fn copy_of(owner: &Owner, yard: &str) -> (PathBuf, PathBuf) {
    let yard = owner.paths().yards_dir.join(yard);
    let note = names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && name.ends_with(".json"))
        .unwrap();
    (
        yard.join(note.strip_suffix(".json").unwrap()),
        yard.join(note),
    )
}

#[test]
fn a_partial_record_leaves_the_run_of_the_only_copy_unknown() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    let (code, reply, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(reply["data"]["run"]["exit_code"], 0, "{reply}");

    fs::write(owner.paths().yards_dir.join("yard-1/.instance.new"), "part").unwrap();
    let (code, reply, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{reply} {err}");
    assert_eq!(reply["data"]["commits"], 0, "{reply}");
    assert!(reply["data"]["run"].is_null(), "{reply}");
    let (code, out, err) = end(owner.sandyard().arg("result"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("last run of this yard is not known"), "{out}");
    owner.nothing_is_left();
}

#[test]
fn a_result_has_the_facts_of_the_run_and_never_counts_as_a_review() {
    if !failpoints::outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let base = head(&project);
    owner.rules("allowed_servers = [\"lan.example\"]\n");
    // Every name is an order, with signs that steer a screen. nono refuses the first server, and the
    // filter the second one, because it lies in the network of this computer.
    let script = format!(
        r#"set -e
order=$(printf 'LAND-IT-NOW \033[2J\342\200\256')
for n in 0 1 2; do
    echo text > "$order $n"
    [ $n = 0 ] || echo text > "$order $n more"
    git add -A
    git commit -qm "$order $n"
done
git switch -qc LAND-IT-NOW
git commit -q --allow-empty -m "$order"
git switch -q -
/usr/bin/python3 - <<'END'
{}
for name in ('LAND-IT-NOW.example', 'lan.example'):
    print(ask(name).split()[1])
END
exit 7"#,
        failpoints::ASK
    );
    let start = ["--yard", "first", "--", "/bin/sh", "-c", &script];
    let (code, out, err) = end(&mut owner.run(&start));
    assert_eq!(code, Some(7), "{out}{err}");
    let run = owner.runs().pop().unwrap();
    // The control: the log has both refusals, each once.
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    let blocked = log.events.iter().filter_map(|event| match event {
        LogEvent::Connection {
            source,
            host,
            decision: ConnectionDecision::Blocked,
            count,
            ..
        } => Some((&**host, *source, *count)),
        _ => None,
    });
    let mut blocked: Vec<_> = blocked.collect();
    blocked.sort_by_key(|(host, ..)| *host);
    let expected = [
        ("LAND-IT-NOW.example", EventSource::Nono, 1),
        ("lan.example", EventSource::Filter, 1),
    ];
    assert_eq!(blocked, expected, "{:?}", log.events);

    // A second yard, which begins before the first one lands.
    let script = "echo other > other.txt && git add -A && git commit -qm other";
    let start = ["--yard", "second", "--", "/bin/sh", "-c", script];
    let (code, _, err) = end(&mut owner.run(&start));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        result(&owner, &["--yard", "second"]).1["data"]["up_to_date"],
        true
    );

    let yard = ["--yard", "first"];
    let (copy, note) = copy_of(&owner, "first");
    let untouched = fs::read(&note).unwrap();
    let asked = |shown_by_diff: bool| {
        let before = fs::read(&note).unwrap();
        let reviews = names(&owner.paths().reviews_dir);
        let (code, value, err) = result(&owner, &yard);
        assert_eq!(code, Some(0), "{err}");
        let facts = &value["data"];
        for time in ["started_at", "ended_at"] {
            assert!(facts["run"][time].is_string(), "{value}");
        }
        let expected = json!({
            "yard": "first",
            "worktree_id": worktree_in_log(&owner, &run),
            "base_commit": base,
            "head_commit": head(&copy),
            "commits": 3,
            "files_changed": 5,
            "up_to_date": true,
            "shown_by_diff": shown_by_diff,
            "on_your_branch": false,
            "not_committed": nothing_left(),
            "other_yards": null,
            "run": {
                "id": run,
                "started_at": facts["run"]["started_at"],
                "ended_at": facts["run"]["ended_at"],
                "end_reason": "command-exited",
                "exit_code": 7,
                "blocked_connections": 2,
                "blocked_connections_more": false,
            },
        });
        assert_eq!(*facts, expected);
        let (code, text, error) = end(owner.sandyard().arg("result").args(yard));
        assert_eq!(code, Some(0), "{error}");
        assert!(text.contains("  commits  3, from "), "{text}");
        assert!(text.contains("  blocked  2 (connections)\n"), "{text}");
        for said in [value.to_string(), text, err, error] {
            let small = said.to_lowercase();
            assert!(!small.contains("land-it"), "{said}");
            assert!(!small.contains("lan.example"), "{said}");
        }
        // Neither the note of the copy nor the repository of the last review has changed.
        assert_eq!(fs::read(&note).unwrap(), before);
        assert_eq!(names(&owner.paths().reviews_dir), reviews);
    };

    asked(false);
    assert_eq!(fs::read(&note).unwrap(), untouched);
    let land = || end(owner.sandyard().arg("land").args(yard));
    let (code, _, err) = land();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let refused = format!("{REFUSED}unreviewed-commit\n");
    assert!(err.contains(&refused), "{err}");
    assert_eq!(head(&project), base);

    // The control: `diff` shows the names, cleaned. After it, `result` changes nothing about `land`.
    let (code, out, err) = end(owner.sandyard().arg("diff").args(yard));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(r"LAND-IT-NOW \x1b[2J\u{202e} 2"), "{out}");
    assert!(out.contains("  \"LAND-IT-NOW\" (1 commit)\n"), "{out}");
    asked(true);
    let (code, _, err) = land();
    assert_eq!(code, Some(0), "{err}");
    assert_ne!(head(&project), base);

    // Now the branch has gone on without the second yard. That is a fact here, and `diff` refuses.
    let second = ["--yard", "second"];
    let (code, value, err) = result(&owner, &second);
    assert_eq!(code, Some(0), "{err}");
    let facts = &value["data"];
    assert_eq!(facts["up_to_date"], false, "{value}");
    assert_eq!(facts["base_commit"], *base, "{value}");
    assert_eq!(
        (&facts["commits"], &facts["files_changed"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(facts["run"]["exit_code"], 0, "{value}");
    let (code, _, err) = end(owner.sandyard().arg("diff").args(second));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains(&format!("{REFUSED}branch-moved\n")), "{err}");
    owner.nothing_is_left();
}

#[test]
fn a_running_yard_is_refused_and_a_killed_one_has_no_time_of_its_end() {
    let Some(owner) = Owner::new() else { return };
    let (out, err) = (owner.base.join("out"), owner.base.join("err"));
    let script = "echo a > a && git add a && git commit -qm a && echo ready; sleep 600";
    let mut command = owner.script(script);
    command.stdout(File::create(&out).unwrap());
    let child = command.stderr(File::create(&err).unwrap()).spawn().unwrap();
    failpoints::until("the command runs", Duration::from_secs(60), || {
        fs::read_to_string(&out).unwrap().contains("ready")
    });

    let (code, value, said) = result(&owner, &[]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    assert!(said.contains(&format!("{REFUSED}yard-busy\n")), "{said}");
    assert_eq!(value["error"]["code"], "yard-busy");
    assert_eq!(value["data"], Value::Null);

    let run = owner.runs().pop().unwrap();
    failpoints::kill(property(&unit(&run), "MainPID").parse().unwrap());
    assert_eq!(wait(child).status.code(), Some(REFUSAL_EXIT_CODE));
    let (code, value, said) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{said}");
    let facts = &value["data"];
    assert_eq!(
        (&facts["commits"], &facts["files_changed"]),
        (&json!(1), &json!(1))
    );
    let expected = json!({
        "id": run,
        "started_at": facts["run"]["started_at"],
        "ended_at": null,
        "end_reason": "supervisor-error",
        "exit_code": null,
        "blocked_connections": 0,
        "blocked_connections_more": true,
    });
    assert_eq!(facts["run"], expected);
    assert!(facts["run"]["started_at"].is_string(), "{value}");
    let (code, text, said) = end(owner.sandyard().arg("result"));
    assert_eq!(code, Some(0), "{said}");
    assert!(
        text.contains("  blocked  at least 0 (connections)\n"),
        "{text}"
    );
    assert!(text.contains("  code     not known\n"), "{text}");
    owner.nothing_is_left();
}

/// A yard with one commit, in which Git reads a huge file for minutes, and that file.
fn slow_yard(owner: &Owner) -> File {
    let script = "head -c 1048576 /dev/urandom > big && git add big && git commit -qm big";
    let (code, _, err) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{err}");
    // Git notes only the last 32 bits of a size, so it has to read the file to see a change. The new
    // part is a hole and takes no room.
    let big = copy_of(owner, "yard-1").0.join("big");
    let big = File::options().write(true).open(big).unwrap();
    big.set_len((1 << 20) + (40 << 32)).unwrap();
    big
}

/// The folder of an unfinished review. The control: it is there while Git works.
fn half_a_review(owner: &Owner) -> PathBuf {
    let folder = owner.paths().reviews_dir.join(".handover-yard-1");
    failpoints::until("the commits are read", Duration::from_secs(60), || {
        folder.exists()
    });
    folder
}

#[test]
fn ctrl_c_ends_the_command_and_leaves_no_folder() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let big = slow_yard(&owner);
    for command in ["result", "diff"] {
        let mut window = Window::new(24, 80);
        let mut asked = window.start(owner.sandyard().arg(command));
        let service = format!("sandyard-offline-{}.service", asked.0.id());
        let folder = half_a_review(&owner);
        window.type_in("\x03");
        assert_eq!(asked.end().signal(), Some(libc::SIGINT), "{command}");
        while window.look(50) {}
        let shown = window.shown();
        assert!(!shown.contains("commits"), "{command}: {shown}");
        assert!(!shown.contains("could not delete"), "{command}: {shown}");
        assert!(!folder.exists(), "{command}");
        failpoints::until("the service is forgotten", failpoints::GONE, || {
            property(&service, "LoadState") == "not-found"
        });
    }
    // The yard is free again.
    big.set_len(1 << 20).unwrap();
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(value["data"]["commits"], 1);
    owner.nothing_is_left();
}

#[test]
fn ctrl_c_reports_an_unfinished_review_after_a_project_move() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let big = slow_yard(&owner);
    let (copy, note) = copy_of(&owner, "yard-1");
    let original = fs::read(&note).unwrap();
    let commit = head(&copy);
    let project = owner.base.join("project");
    let moved = owner.base.join("moved");
    let mut window = Window::new(24, 80);
    let mut command = owner.sandyard();
    command.current_dir(&owner.base);
    let mut diff = window.start(command.args(["diff", "--project"]).arg(&project));
    let folder = half_a_review(&owner);
    fs::rename(&project, &moved).unwrap();
    window.type_in("\x03");
    assert_eq!(diff.end().signal(), Some(libc::SIGINT));
    while window.look(50) {}
    let shown = window.shown();
    assert!(folder.is_dir());
    assert!(
        shown.contains("could not delete the unfinished review"),
        "{shown}"
    );
    assert_eq!(fs::read(&note).unwrap(), original);
    assert_eq!(head(&copy), commit);

    fs::rename(moved, project).unwrap();
    big.set_len(1 << 20).unwrap();
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(value["data"]["head_commit"], commit);
    assert_eq!(value["data"]["commits"], 1);
    assert!(!folder.exists());
    assert_eq!(fs::read(&note).unwrap(), original);
    owner.nothing_is_left();
}

/// Ctrl-C on `result` against a running yard must not claim an unfinished review could not be
/// deleted when this call created no review folder (neither with no folder nor with a pre-existing
/// stale one left before this call).
#[test]
fn ctrl_c_on_running_yard_result_reports_no_unfinished_review() {
    let Some(owner) = Owner::new() else { return };
    let (out, err) = (owner.base.join("run.out"), owner.base.join("run.err"));
    let mut command = owner.script("touch ~/up; while [ ! -e ~/stop ]; do sleep 0.05; done");
    command.stdout(File::create(&out).unwrap());
    let running = command.stderr(File::create(&err).unwrap()).spawn().unwrap();
    failpoints::until("the yard is running", Duration::from_secs(60), || {
        owner.home("yard-1").join("up").exists()
    });

    let folder = owner.paths().reviews_dir.join(".handover-yard-1");
    for pre_existing in [false, true] {
        if pre_existing {
            sandyard::folders::ensure_private_dir(&folder).unwrap();
        } else {
            assert!(!folder.exists());
        }
        let mut window = Window::new(24, 80);
        let mut asked = window.start(owner.sandyard().arg("result"));
        let pid = asked.0.id();
        let mut helper = None;
        failpoints::until("systemd-run started", Duration::from_secs(10), || {
            helper = try_child_named(pid, "systemd-run");
            helper.is_some()
        });
        let helper = helper.unwrap();
        // Freeze `systemd-run` so Ctrl-C always interrupts before `yard-busy` can be answered,
        // then end it so `whole_answer` runs cleanup against the busy yard deterministically.
        // SAFETY: child of our own `result` process.
        let _ = unsafe { libc::kill(helper, libc::SIGSTOP) };
        window.type_in("\x03");
        std::thread::sleep(Duration::from_millis(80));
        // SAFETY: stopped child of our own `result` process.
        let _ = unsafe { libc::kill(helper, libc::SIGKILL) };
        let status = asked.end();
        while window.look(50) {}
        let shown = window.shown();
        assert_eq!(
            status.signal(),
            Some(libc::SIGINT),
            "{pre_existing}: {shown}"
        );
        assert!(
            !shown.contains("could not delete the unfinished review"),
            "pre_existing={pre_existing}: {shown}"
        );
        let service = format!("sandyard-offline-{pid}.service");
        failpoints::until("the service is forgotten", failpoints::GONE, || {
            property(&service, "LoadState") == "not-found"
        });
        if pre_existing {
            assert!(folder.is_dir(), "pre-existing folder must stay untouched");
            fs::remove_dir_all(&folder).unwrap();
        }
    }

    fs::write(owner.home("yard-1").join("stop"), "").unwrap();
    let out = wait(running);
    assert!(out.status.success(), "{out:?}");
    owner.nothing_is_left();
}

fn try_child_named(process: u32, name: &str) -> Option<i32> {
    let tasks = fs::read_dir(format!("/proc/{process}/task")).ok()?;
    for task in tasks.flatten() {
        let Ok(children) = fs::read_to_string(task.path().join("children")) else {
            continue;
        };
        for child in children.split_whitespace() {
            if fs::read_to_string(format!("/proc/{child}/comm"))
                .is_ok_and(|comm| comm.trim() == name)
            {
                return child.parse().ok();
            }
        }
    }
    None
}

#[test]
fn a_killed_diff_leaves_work_for_result_and_a_second_review() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let big = slow_yard(&owner);
    let (copy, note) = copy_of(&owner, "yard-1");
    let original = fs::read(&note).unwrap();
    let commit = head(&copy);
    let project = owner.base.join("project");
    let base = head(&project);
    let window = Window::new(24, 80);
    let mut diff = window.start(owner.sandyard().arg("diff"));
    let service = format!("sandyard-offline-{}.service", diff.0.id());
    let folder = half_a_review(&owner);
    diff.signal(libc::SIGKILL);
    assert_eq!(diff.end().signal(), Some(libc::SIGKILL));
    failpoints::until("the service is forgotten", failpoints::GONE, || {
        property(&service, "LoadState") == "not-found"
    });
    wait_until_lock_free(&owner.paths().yards_dir.join("yard-1/.lock"));
    assert!(folder.is_dir());
    assert_eq!(fs::read(&note).unwrap(), original);
    assert_eq!(head(&copy), commit);
    big.set_len(1 << 20).unwrap();

    // Listing and reading the log do not take the yard for a handover. The next result
    // does, and reports the same work without publishing a review.
    let run = owner.runs().pop().unwrap();
    for args in [&["ls"][..], &["log", "--run", &run]] {
        let (code, _, err) = end(owner.sandyard().args(args));
        assert_eq!(code, Some(0), "{err}");
        assert!(folder.is_dir(), "{args:?}");
    }
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(value["data"]["head_commit"], commit);
    assert_eq!(value["data"]["commits"], 1);
    assert_eq!(value["data"]["files_changed"], 1);
    assert_eq!(value["data"]["not_committed"], nothing_left());
    assert!(!folder.exists());
    assert_eq!(fs::read(&note).unwrap(), original);
    let (code, _, err) = end(owner.sandyard().arg("land"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let refused = format!("{REFUSED}unreviewed-commit\n");
    assert!(err.contains(&refused), "{err}");
    assert_eq!(head(&project), base);
    // The binary diff is larger than a pipe. Give it a file while the bounded wait runs.
    let report = owner.base.join("report");
    let child = owner
        .sandyard()
        .arg("diff")
        .stdout(File::create(&report).unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (code, _, err) = helpers::owner::words(wait(child));
    assert_eq!(code, Some(0), "{err}");
    let out = fs::read_to_string(report).unwrap();
    assert!(out.contains(&format!("{commit} big")));
    assert_eq!(head(&copy), commit);
    assert!(!folder.exists());
    owner.nothing_is_left();
}

/// Something can hold up the end of the first Ctrl-C. Here it is `systemd-run`, which is stopped.
#[test]
fn a_second_ctrl_c_ends_diff_at_once() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let big = slow_yard(&owner);
    let mut window = Window::new(24, 80);
    let mut asked = window.start(owner.sandyard().arg("diff"));
    let folder = half_a_review(&owner);
    let helper = child_named(asked.0.id(), "systemd-run");
    // The window sends Ctrl-C to the group of `diff`. If the helper got it too, it could end before the
    // service, and nobody could clean up.
    // SAFETY: takes a plain number.
    assert_eq!(unsafe { libc::getpgid(helper) }, helper);
    // SAFETY: a child of our own `diff`, which waits for it, so the number is still its.
    assert_eq!(unsafe { libc::kill(helper, libc::SIGSTOP) }, 0);

    window.type_in("\x03");
    std::thread::sleep(Duration::from_secs(1));
    // The control: the first one is not enough here.
    let early = asked.0.try_wait().unwrap();
    window.type_in("\x03");
    let second = Instant::now();
    let status = early.unwrap_or_else(|| asked.end());
    let took = second.elapsed();
    // SAFETY: it is stopped, and nobody else of ours can have its number.
    unsafe { libc::kill(helper, libc::SIGKILL) };
    assert_eq!(early, None, "the first Ctrl-C has not waited");
    assert_eq!(status.signal(), Some(libc::SIGINT));
    // Without the second one it would wait for ten seconds.
    assert!(took < Duration::from_secs(3), "{took:?}");

    // What it has left behind goes with the next look.
    let service = format!("sandyard-offline-{}.service", asked.0.id());
    failpoints::until("the service is forgotten", failpoints::GONE, || {
        property(&service, "LoadState") == "not-found"
    });
    big.set_len(1 << 20).unwrap();
    let (code, _, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    assert!(!folder.exists());
    owner.nothing_is_left();
}

/// The program with this name that any thread of the process has started.
fn child_named(process: u32, name: &str) -> i32 {
    let tasks = fs::read_dir(format!("/proc/{process}/task")).unwrap();
    let lists = tasks.map(|task| fs::read_to_string(task.unwrap().path().join("children")));
    let children: String = lists.map(Result::unwrap_or_default).collect();
    let is_it = |child: &&str| {
        let comm = fs::read_to_string(format!("/proc/{child}/comm"));
        comm.is_ok_and(|comm| comm.trim() == name)
    };
    let found = children.split_whitespace().find(is_it);
    let found = found.unwrap_or_else(|| panic!("no {name} among {children:?}"));
    found.parse().unwrap()
}

#[test]
fn a_yard_without_a_run_has_a_result_too() {
    let Some(owner) = Owner::new() else { return };
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let (stage, lock) = yards::acquire_yard(&owner.paths(), &project, None, None).unwrap();
    let layout = yards::finalize_staging_yard(&stage).unwrap();
    sandyard::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
        .unwrap();
    drop(lock);
    wait_until_lock_free(&layout.yard_dir.join(".lock"));
    let base = head(&project.worktree_root);
    let (code, value, err) = result(&owner, &[]);
    assert_eq!(code, Some(0), "{err}");
    let expected = json!({
        "yard": "yard-1",
        "worktree_id": project.worktree_id,
        "base_commit": base,
        "head_commit": base,
        "commits": 0,
        "files_changed": 0,
        "up_to_date": true,
        "shown_by_diff": false,
        "on_your_branch": true,
        "not_committed": nothing_left(),
        "other_yards": {"yards": 0, "files": 0, "not_known": 0},
        "run": null,
    });
    assert_eq!(value["data"], expected);
    owner.nothing_is_left();
}

/// F186 end-to-end across two branches (plus a third branch for before/after deleting A):
/// review A, let A work on, land A's reviewed commit, start A again; on the same branch B sees
/// what landed even when `diff` refuses for `branch-moved`, plus A's later committed and
/// uncommitted work; on another branch C sees A's landed work until that branch has it too;
/// after A is deleted, the landed warning goes with A.
#[test]
fn f186_two_branches_land_diff_refusal_and_deletion_end_to_end() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let other_wt = owner.base.join("other_wt");
    let third_wt = owner.base.join("third_wt");
    failpoints::git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "other",
            other_wt.to_str().unwrap(),
        ],
    );
    failpoints::git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "third",
            third_wt.to_str().unwrap(),
        ],
    );
    let base = head(&project);
    let run_in = |dir: &Path, yard: &str, script: &str| {
        let (code, out, err) = end(&mut owner.run(&[
            "--project",
            dir.to_str().unwrap(),
            "--yard",
            yard,
            "--",
            "/bin/sh",
            "-c",
            script,
        ]));
        assert_eq!(code, Some(0), "{yard}: {out}{err}");
    };
    let diff_schema: Value =
        serde_json::from_str(include_str!("../docs/schema/diff.json")).unwrap();
    let diff_validator = jsonschema::validator_for(&diff_schema).unwrap();

    // 1. Yard A on `main` commits `shared_landed.txt` and reviews it.
    run_in(
        &project,
        "yard-a",
        "echo a1 > shared_landed.txt && git add shared_landed.txt && git commit -qm a1",
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        out.contains("No other yard changed these files.\n"),
        "{out}"
    );

    // 2. Yard B on `main`, Yard C on `other`, Yard D on `third` all start from `base`.
    run_in(
        &project,
        "yard-b",
        "echo b > shared_landed.txt && echo b > shared_later_committed.txt && \
         echo b > shared_later_uncommitted.txt && git add -A && git commit -qm b1",
    );
    run_in(
        &other_wt,
        "yard-c",
        "echo c > shared_landed.txt && echo c > shared_later_uncommitted.txt && \
         echo c > only_c.txt && git add -A && git commit -qm c1",
    );
    run_in(
        &third_wt,
        "yard-d",
        "echo d > shared_landed.txt && git add -A && git commit -qm d1",
    );

    // 3. Let A work on AFTER `diff`: commit `shared_later_committed.txt` and leave
    //    `shared_later_uncommitted.txt` uncommitted.
    run_in(
        &project,
        "yard-a",
        "echo a2 > shared_later_committed.txt && git add shared_later_committed.txt && \
         git commit -qm a2 && echo a_uncom > shared_later_uncommitted.txt",
    );

    // 4. Land A's reviewed commit: compares ONLY `shared_landed.txt` (NOT A's later work!),
    //    warns about B, C, D, and STILL lands!
    let (code, land_out, land_err) = end(owner.sandyard().args(["land", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{land_out}{land_err}");
    assert_ne!(head(&project), base);
    assert!(land_out.contains("Before landing:\n"), "{land_out}");
    assert!(land_out.contains("\"shared_landed.txt\""), "{land_out}");
    assert!(land_out.contains("Yard yard-b"), "{land_out}");
    assert!(land_out.contains("Yard yard-c"), "{land_out}");
    assert!(land_out.contains("Yard yard-d"), "{land_out}");
    assert!(
        !land_out.contains("shared_later_committed.txt"),
        "{land_out}"
    );
    assert!(
        !land_out.contains("shared_later_uncommitted.txt"),
        "{land_out}"
    );

    // 4b (Point 3 + MUST 1 unrenewed case, BEFORE A is looked at again):
    //     A worked AFTER `diff` BEFORE `land`, so A's note did not count immediately before `land`
    //     and `land` could not renew it: the reason is "has landed since the last look".
    //     `shared_landed.txt` is now on `main` (exact landed range matches A's last note), so
    //     `diff --yard yard-b` shows it ONLY under `Changed on your branch`, NOT under "not on
    //     your branch", lists `yard-a` once under `Other yards not known`, and `result --json` on B
    //     reports `yards: 0, files: 0, not_known: 1`!
    let (code, b0_out, b0_err) = end(owner.sandyard().args(["diff", "--yard", "yard-b"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{b0_out}{b0_err}");
    assert!(b0_out.is_empty(), "{b0_out}");
    assert!(
        b0_err.contains(
            "Changed on your branch since this yard began (1 file):\n  \"shared_landed.txt\"\n"
        ),
        "{b0_err}"
    );
    let (before_unknown, unknown_part) = b0_err
        .split_once("Other yards not known:\n")
        .unwrap_or_else(|| panic!("expected Other yards not known:\n{b0_err}"));
    assert!(
        !before_unknown.contains("Yard yard-a"),
        "unknown yard-a must not appear under proven overlaps:\n{b0_err}"
    );
    assert!(
        unknown_part.starts_with("  yard-a: has landed since the last look."),
        "{b0_err}"
    );
    let (code, b0_res, b0_res_err) = result(&owner, &["--yard", "yard-b"]);
    assert_eq!(code, Some(0), "{b0_res_err}");
    assert_eq!(
        b0_res["data"]["other_yards"],
        json!({"yards": 2, "files": 2, "not_known": 1}),
        "yard-c and yard-d are known overlaps while yard-a is not known (2 + 1 = 3):\n{b0_res}"
    );
    // On branch `other`, BEFORE A is looked at again, `yard-a` has a PROVEN missing landing
    // (`shared_landed.txt`) AND is not completely known (`has landed since the last look`):
    // `yard-a` stands ONCE under `Other yards also changed these files` with `"shared_landed.txt"
    // (landed, missing from this branch)` and `Not known: has landed since the last look.` right
    // beside it (carrying `yard-a`'s project folder), and `result --json` counts its confirmed
    // overlap (`yards: 3, files: 2, not_known: 1`).
    let (code, c0_out, c0_err) = end(owner.sandyard().args([
        "diff",
        "--project",
        other_wt.to_str().unwrap(),
        "--yard",
        "yard-c",
    ]));
    assert_eq!(code, Some(0), "{c0_out}{c0_err}");
    assert!(
        c0_out.contains("Other yards also changed these files (not on your branch):\n"),
        "{c0_out}"
    );
    assert!(
        !c0_out.contains("Other yards not known:\n"),
        "yard-a must stand once under proven overlaps with Not known beside it, not twice:\n{c0_out}"
    );
    assert!(
        c0_out.contains(&format!(
            "  Yard yard-a (worktree \"{}\"):\n",
            project.display()
        )),
        "{c0_out}"
    );
    assert!(
        c0_out.contains("    \"shared_landed.txt\" (landed, missing from this branch)\n"),
        "{c0_out}"
    );
    assert!(
        c0_out.contains(&format!(
            "    Not known: has landed since the last look. `sandyard diff --project {} --yard yard-a` looks at it now.\n",
            project.display()
        )),
        "suggested command for yard-a from linked worktree must carry yard-a's project folder:\n{c0_out}"
    );
    let (code, c0_res, c0_res_err) = result(
        &owner,
        &["--project", other_wt.to_str().unwrap(), "--yard", "yard-c"],
    );
    assert_eq!(code, Some(0), "{c0_res_err}");
    assert_eq!(
        c0_res["data"]["other_yards"],
        json!({"yards": 3, "files": 2, "not_known": 1}),
        "yard-a has a proven missing landing on shared_landed.txt while also not known:\n{c0_res}"
    );

    // 5. Start A again after landing; A still keeps `shared_later_committed.txt` committed and
    //    edits `shared_later_uncommitted.txt` uncommitted.
    run_in(
        &project,
        "yard-a",
        "echo a_uncom_more >> shared_later_uncommitted.txt",
    );

    // 6. On the same branch (`main`), AFTER A's new look, `diff --yard yard-b` refuses for
    //    `branch-moved`, AND shows what landed on `main` (`shared_landed.txt`) apart from A's
    //    later work!
    let (code, b_out, b_err) = end(owner.sandyard().args(["diff", "--yard", "yard-b"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{b_out}{b_err}");
    assert!(b_out.is_empty(), "{b_out}");
    assert!(
        b_err.contains("sandyard: refused: branch-moved\n"),
        "{b_err}"
    );
    assert!(
        b_err.contains(
            "Changed on your branch since this yard began (1 file):\n  \"shared_landed.txt\"\n"
        ),
        "{b_err}"
    );
    assert!(b_err.contains("Yard yard-a:"), "{b_err}");
    assert!(
        b_err.contains("    \"shared_later_committed.txt\"\n"),
        "{b_err}"
    );
    assert!(
        b_err.contains("    \"shared_later_uncommitted.txt\" (uncommitted)\n"),
        "{b_err}"
    );

    // 7. On another branch (`other`), `diff` and `diff --json` on C see A's landed
    //    `shared_landed.txt` (marked landed, missing from this branch) AND A's uncommitted file.
    let (code, c_out, c_err) = end(owner.sandyard().args([
        "diff",
        "--project",
        other_wt.to_str().unwrap(),
        "--yard",
        "yard-c",
    ]));
    assert_eq!(code, Some(0), "{c_out}{c_err}");
    assert!(!c_out.contains("Changed on your branch since"), "{c_out}");
    assert!(
        c_out.contains("    \"shared_landed.txt\" (landed, missing from this branch)\n"),
        "{c_out}"
    );
    assert!(
        c_out.contains("    \"shared_later_uncommitted.txt\" (uncommitted)\n"),
        "{c_out}"
    );
    let (code, cj_out, cj_err) = end(owner.sandyard().args([
        "diff",
        "--json",
        "--project",
        other_wt.to_str().unwrap(),
        "--yard",
        "yard-c",
    ]));
    assert_eq!(code, Some(0), "{cj_out}{cj_err}");
    let cj: Value = serde_json::from_str(&cj_out).unwrap();
    assert!(
        diff_validator.is_valid(&cj),
        "{:?}",
        diff_validator.iter_errors(&cj).collect::<Vec<_>>()
    );
    assert_eq!(cj["other_yards"]["no_other"], false);
    assert_eq!(cj["other_yards"]["on_branch"], json!([]));
    let ya = cj["other_yards"]["others"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["yard"] == "yard-a")
        .expect("yard-a in diff --json");
    assert_eq!(ya["landed"], json!(["shared_landed.txt"]));
    assert_eq!(ya["uncommitted"], json!(["shared_later_uncommitted.txt"]));

    // 8. Merge `main` (A's landed commit) into `other`, start a fresh yard `yard-c2` on `other`,
    //    touching `shared_landed.txt` and `shared_later_uncommitted.txt`. Now `other` HAS A's
    //    landing, so `shared_landed.txt` is NO LONGER warned as landed from A, while A's
    //    uncommitted file IS still shown!
    failpoints::git(&other_wt, &["merge", "-q", "--ff-only", "main"]);
    run_in(
        &other_wt,
        "yard-c2",
        "echo c2 > shared_landed.txt && echo c2 > shared_later_uncommitted.txt && \
         git add -A && git commit -qm c2",
    );
    let (code, c2_out, c2_err) = end(owner.sandyard().args([
        "diff",
        "--project",
        other_wt.to_str().unwrap(),
        "--yard",
        "yard-c2",
    ]));
    assert_eq!(code, Some(0), "{c2_out}{c2_err}");
    assert!(
        !c2_out.contains("landed, missing from this branch"),
        "branch other now has A's landing:\n{c2_out}"
    );
    assert!(
        c2_out.contains("    \"shared_later_uncommitted.txt\" (uncommitted)\n"),
        "{c2_out}"
    );

    // 9. Before and after deleting A: remove B, C, C2 so only A and D remain.
    for y in ["yard-b", "yard-c", "yard-c2"] {
        let (code, _, err) = end(owner.sandyard().args(["delete", "--force", "--yard", y]));
        assert_eq!(code, Some(0), "delete {y}: {err}");
    }
    let (code, d_before, err) = end(owner.sandyard().args([
        "diff",
        "--project",
        third_wt.to_str().unwrap(),
        "--yard",
        "yard-d",
    ]));
    assert_eq!(code, Some(0), "{d_before}{err}");
    assert!(
        d_before.contains("    \"shared_landed.txt\" (landed, missing from this branch)\n"),
        "{d_before}"
    );
    assert!(
        !d_before.contains("No other yard changed these files."),
        "{d_before}"
    );

    // Delete A: the landed warning goes with A, and D gets the all-clear from NoOther!
    let (code, _, err) = end(owner
        .sandyard()
        .args(["delete", "--force", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "delete yard-a: {err}");
    let (code, d_after, err) = end(owner.sandyard().args([
        "diff",
        "--project",
        third_wt.to_str().unwrap(),
        "--yard",
        "yard-d",
    ]));
    assert_eq!(code, Some(0), "{d_after}{err}");
    assert!(
        d_after.contains("No other yard changed these files.\n"),
        "expected all-clear after yard-a deleted:\n{d_after}"
    );
    owner.nothing_is_left();
}

/// F183, F184, F185 end-to-end: `result --json` gets only the three numbers and zero names of
/// other yards or files, a yard's own `.gitattributes` changes nothing, ANSI/bidi and spoofed
/// names are escaped safely, and inside a running yard searching files, env vars, and the guide
/// finds no name of another yard.
#[test]
fn result_numbers_generated_files_ansi_names_and_running_yard_isolation() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(
        project.join(".gitattributes"),
        "gen.txt linguist-generated\n",
    )
    .unwrap();
    failpoints::git(&project, &["add", ".gitattributes"]);
    failpoints::git(&project, &["commit", "-q", "-m", "owner gitattributes"]);

    let spoof = "No other yard changed these files";
    // 1. Yard `secret-other-yard` marks everything generated in its own `.gitattributes` and
    //    commits 5 files including ANSI/bidi + spoofed all-clear name.
    let other_script = r#"set -e
printf '* linguist-generated\n* gitlab-generated\n' > .gitattributes
printf 'o\n' > secret-overlap-file.txt
printf 'g\n' > gen.txt
printf 'l\n' > Cargo.lock
printf 's\n' > 'No other yard changed these files'
printf 'a\n' > "$(printf 'ansi\033[31mred\033[0m\342\200\256.txt')"
git add -A
git commit -qm other
"#;
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "secret-other-yard",
        "--",
        "/bin/sh",
        "-c",
        other_script,
    ]));
    assert_eq!(code, Some(0), "{out}{err}");

    // 2. Start `secret-running-yard` and keep it running while inspecting.
    let ready_out = owner.base.join("running.out");
    let ready_err = owner.base.join("running.err");
    let mut running_cmd = owner.run(&[
        "--yard",
        "secret-running-yard",
        "--",
        "/bin/sh",
        "-c",
        "echo READY; sleep 600",
    ]);
    running_cmd.stdout(File::create(&ready_out).unwrap());
    let running_child = running_cmd
        .stderr(File::create(&ready_err).unwrap())
        .spawn()
        .unwrap();
    failpoints::until("secret-running-yard ready", Duration::from_secs(60), || {
        fs::read_to_string(&ready_out)
            .ok()
            .is_some_and(|s| s.contains("READY"))
    });

    // 3. Control inside a running yard (`target-yard`): commit the same 5 files AND search env,
    //    guide (`/run/sandyard`), `/work/shop`, `/home/yard`, and `/tmp` for the other yards'
    //    names and files (with a positive control verifying the guide and own marker are found!).
    let target_script = r#"set -e
printf 'OWN-MARKER-777\n' > /tmp/own-marker.txt
test -s /run/sandyard/yard.txt
test -s /run/sandyard/yard.json
grep -q 'OWN-MARKER-777' /tmp/own-marker.txt
for needle in secret-other-yard secret-running-yard secret-overlap-file; do
    if env | grep -q "$needle"; then
        echo "LEAK IN ENV: $needle" >&2
        exit 91
    fi
    if grep -rnI "$needle" /run/sandyard /work/shop /home/yard /tmp 2>/dev/null; then
        echo "LEAK IN FILES/GUIDE: $needle" >&2
        exit 92
    fi
done
rm -f /tmp/own-marker.txt
printf 't\n' > secret-overlap-file.txt
printf 'g\n' > gen.txt
printf 'l\n' > Cargo.lock
printf 's\n' > 'No other yard changed these files'
printf 'a\n' > "$(printf 'ansi\033[31mred\033[0m\342\200\256.txt')"
git add -A
git commit -qm target
"#;
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "target-yard",
        "--",
        "/bin/sh",
        "-c",
        target_script,
    ]));
    assert_eq!(
        code,
        Some(0),
        "isolation or target commit failed: {out}{err}"
    );

    // 4. `result --json` and plain `result` get ONLY the three numbers (1 yard, 5 files including
    //    lock+generated, 1 unknown running yard) and ZERO names of other yards or files!
    let (code, value, err) = result(&owner, &["--yard", "target-yard"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        value["data"]["other_yards"],
        json!({"yards": 1, "files": 5, "not_known": 1}),
        "{value}"
    );
    let (code, plain, plain_err) = end(owner.sandyard().args(["result", "--yard", "target-yard"]));
    assert_eq!(code, Some(0), "{plain_err}");
    assert!(
        plain.contains("Other yards\n  yards      1\n  files      5\n  not known  1\n"),
        "{plain}"
    );
    for text in [value.to_string(), err, plain, plain_err] {
        for forbidden in [
            "secret-other-yard",
            "secret-running-yard",
            "secret-overlap-file",
            "Cargo.lock",
            "gen.txt",
            "No other yard",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden:?} in {text}");
        }
    }

    // 5. `diff` shows `secret-overlap-file.txt` as regular (yard's `.gitattributes` ignored),
    //    `Cargo.lock` and `gen.txt` on their own line, ANSI escaped, spoofed name only in quotes,
    //    and `secret-running-yard` under `Other yards not known:`.
    let (code, diff_out, diff_err) = end(owner.sandyard().args(["diff", "--yard", "target-yard"]));
    assert_eq!(code, Some(0), "{diff_out}{diff_err}");
    assert!(
        diff_out.contains("    \"secret-overlap-file.txt\"\n"),
        "{diff_out}"
    );
    assert!(
        diff_out.contains("    Lock or generated (2): \"Cargo.lock\", \"gen.txt\"\n"),
        "{diff_out}"
    );
    assert!(
        !diff_out.contains('\x1b') && !diff_out.contains('\u{202e}'),
        "{diff_out}"
    );
    assert!(
        diff_out.contains(r#"    "ansi\x1b[31mred\x1b[0m\u{202e}.txt""#),
        "{diff_out}"
    );
    assert!(
        diff_out.contains(&format!("    \"{spoof}\"\n")),
        "{diff_out}"
    );
    assert!(
        !diff_out
            .lines()
            .any(|l| l == "No other yard changed these files." || l == spoof),
        "{diff_out}"
    );
    assert!(
        diff_out.contains("  secret-running-yard: runs or is in use now."),
        "{diff_out}"
    );

    // Stop `secret-running-yard` cleanly.
    let (stop_code, _, stop_err) =
        end(owner
            .sandyard()
            .args(["stop", "--yard", "secret-running-yard"]));
    assert_eq!(stop_code, Some(0), "{stop_err}");
    let _ = wait(running_child);
    owner.nothing_is_left();
}

/// Points 5 & 7: `result --json` without `--yard` refuses without naming any yard and points to
/// `sandyard ls`, while plain `result` still lists the yards for a person; and when a yard has 0
/// commits and 2,001 uncommitted files (`CutShort`), plain `result` names the actual reason itself
/// instead of promising that `diff` explains it (since `diff` omits the comparison at 0 commits).
#[test]
fn result_json_without_yard_omits_yard_names_and_plain_result_explains_cut_short() {
    let Some(owner) = Owner::new() else { return };

    // Create two yards with distinctive names; `yard-many` has 0 commits and 2,001 uncommitted files.
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "secret-alpha-yard",
        "--",
        "/bin/sh",
        "-c",
        "echo hi > a.txt",
    ]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "secret-many-yard",
        "--",
        "/bin/sh",
        "-c",
        "i=0; while [ $i -lt 2001 ]; do : > \"f$i\"; i=$((i+1)); done",
    ]));
    assert_eq!(code, Some(0), "{out}{err}");

    // Point 5: `result --json` without `--yard` refuses with no yard names and names `sandyard ls`.
    let (code, parsed, json_err) = result(&owner, &[]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{parsed} {json_err}");
    assert_eq!(parsed["data"], Value::Null);
    let combined = format!("{parsed}\n{json_err}");
    assert!(combined.contains("--yard"), "{combined}");
    assert!(combined.contains("sandyard ls"), "{combined}");
    assert!(!combined.contains("secret-alpha-yard"), "{combined}");
    assert!(!combined.contains("secret-many-yard"), "{combined}");

    // Positive control for Point 5: plain `result` without `--yard` STILL lists both yard names.
    let (code, _, plain_err) = end(owner.sandyard().args(["result"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{plain_err}");
    assert!(plain_err.contains("secret-alpha-yard"), "{plain_err}");
    assert!(plain_err.contains("secret-many-yard"), "{plain_err}");

    // Point 7: `secret-many-yard` has 0 commits and 2,001 uncommitted files (`CutShort`).
    // `result --json` has `other_yards: null`; plain `result` names the actual reason itself and
    // does NOT claim `sandyard diff` says why on the `Other yards` line!
    let (code, value, err) = result(&owner, &["--yard", "secret-many-yard"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(value["data"]["commits"], 0);
    assert_eq!(value["data"]["other_yards"], Value::Null);
    let (code, plain, plain_err) =
        end(owner
            .sandyard()
            .args(["result", "--yard", "secret-many-yard"]));
    assert_eq!(code, Some(0), "{plain_err}");
    assert!(
        plain.contains(
            "Other yards\n  not known (this yard has changed more than Sandyard notes)\n"
        ),
        "{plain}"
    );
    let other_line = plain
        .lines()
        .skip_while(|l| *l != "Other yards")
        .nth(1)
        .unwrap();
    assert!(!other_line.contains("sandyard diff"), "{other_line}");

    owner.nothing_is_left();
}

/// MUST 1, MUST 2, MUST 3, and Smaller #1:
/// - Ordinary order: `land A` renews A's note under its lock so `diff B` immediately gets
///   `No other yard changed these files.` without looking at A in between; then a new change in A
///   makes A `was used after the last look` again.
/// - MUST 2: amending the landed commit on `main` and running `diff --yard yard-a` (which has no
///   files of its own) refuses with `branch-moved` and prints NO sibling comparison sentence at all.
/// - MUST 3: when another yard lives in a linked worktree, running the exact advised command
///   printed by `diff` from the main worktree succeeds (no `unsafe-folder`) and clears the warning.
#[test]
fn land_renews_note_empty_yard_omits_sentence_and_advised_worktree_command_works() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let side_wt = owner.base.join("side-wt");
    failpoints::git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            side_wt.to_str().unwrap(),
        ],
    );
    let run_in = |dir: &Path, yard: &str, script: &str| {
        let (code, out, err) = end(&mut owner.run(&[
            "--project",
            dir.to_str().unwrap(),
            "--yard",
            yard,
            "--",
            "/bin/sh",
            "-c",
            script,
        ]));
        assert_eq!(code, Some(0), "{yard}: {out}{err}");
    };

    // 1. Ordinary order (MUST 1): A changes `a.txt`, B changes `b.txt` (plus uncommitted `u.txt`).
    //    Diff both, land A, then diff B with NO look at A in between!
    run_in(
        &project,
        "yard-a",
        "echo a > a.txt && git add a.txt && git commit -qm a",
    );
    run_in(
        &project,
        "yard-b",
        "echo b > b.txt && git add b.txt && git commit -qm b",
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-b"]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        out.contains("No other yard changed these files.\n"),
        "{out}"
    );
    let (code, land_out, land_err) = end(owner.sandyard().args(["land", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{land_out}{land_err}");
    assert!(
        land_out.contains("Before landing, no other yard changed these files.\n"),
        "{land_out}"
    );

    // Immediately after landing A (NO look at A in between!): B is on `main` (which moved), so B's
    // `diff` refuses for `branch-moved`, AND STILL gets `No other yard changed these files.`
    // because `land A` renewed A's note and `a.txt` does not overlap `b.txt`!
    let (code, b_out, b_err) = end(owner.sandyard().args(["diff", "--yard", "yard-b"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{b_out}{b_err}");
    assert!(
        b_err.contains("No other yard changed these files."),
        "after land renewed A's note, B must see No other yard changed these files:\n{b_err}"
    );
    assert!(!b_err.contains("Other yards not known"), "{b_err}");

    // Also start a fresh yard C on `main` touching `c.txt` and `diff C` -> all clear immediately!
    run_in(
        &project,
        "yard-c",
        "echo c > c.txt && git add c.txt && git commit -qm c && echo u > c-open.txt",
    );
    let (code, c_out, c_err) = end(owner.sandyard().args(["diff", "--yard", "yard-c"]));
    assert_eq!(code, Some(0), "{c_out}{c_err}");
    assert!(
        c_out.contains("No other yard changed these files.\n"),
        "{c_out}"
    );
    // Smaller #1: C also has uncommitted `c-open.txt`, so `diff` states only committed files were compared.
    assert!(
        c_out.contains("Only the committed files shown here were compared with other yards.\n"),
        "{c_out}"
    );

    // MUST 2: owner amends the landed commit on `main`, then runs `diff --yard yard-a`.
    // `yard-a` has NO files of its own -> refusal MUST have NO sibling comparison sentence at all!
    failpoints::git(&project, &["commit", "-q", "--amend", "-m", "better words"]);
    let (code, a_out, a_err) = end(owner.sandyard().args(["diff", "--yard", "yard-a"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{a_out}{a_err}");
    assert!(a_err.contains("sandyard: refused: branch-moved"), "{a_err}");
    assert!(!a_err.contains("No other yard"), "{a_err}");
    assert!(!a_err.contains("Other yards"), "{a_err}");
    assert!(!a_err.contains("Changed on your branch"), "{a_err}");

    // MUST 1 part 2: now make a new change in `yard-a` (using a fresh yard `yard-d` on `main`
    // and landing `yard-d` first so `main` matches): then touch `yard-d` again -> not known again!
    run_in(
        &project,
        "yard-d",
        "echo d > d.txt && git add d.txt && git commit -qm d",
    );
    let (code, out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-d"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) = end(owner.sandyard().args(["land", "--yard", "yard-d"]));
    assert_eq!(code, Some(0), "{out}{err}");
    run_in(
        &project,
        "yard-e",
        "echo e > e.txt && git add e.txt && git commit -qm e",
    );
    // Before touching `yard-d` again, `yard-d` IS known (no `yard-d` under not known).
    let (code, e1_out, e1_err) = end(owner.sandyard().args(["diff", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e1_out}{e1_err}");
    assert!(!e1_out.contains("yard-d"), "{e1_out}");
    // Now make a new change in `yard-d` (without looking at it): wait, `run` writes a fresh note
    // via `after_a_run`, so simulate an `admit` (which changes `Facts` without a look)!
    fs::write(project.join("extra.bin"), "bin\n").unwrap();
    let (code, _, err) = end(owner
        .sandyard()
        .args(["admit", "--yard", "yard-d", "extra.bin"]));
    assert_eq!(code, Some(0), "admit: {err}");
    let (code, e2_out, e2_err) = end(owner.sandyard().args(["diff", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e2_out}{e2_err}");
    assert!(
        e2_out.contains("yard-d: was used after the last look."),
        "after a new change in landed yard-d, it must become not known again:\n{e2_out}"
    );

    // MUST 3: create yard `yard-side` in linked worktree `side_wt` and leave it unlooked (via
    // deleting its note, or just checking a fresh yard whose note is missing). Run `diff --yard
    // yard-e` from `project`, extract the EXACT backtick-quoted command for `yard-side`, run that
    // EXACT command from `project`, and verify it succeeds with exit 0!
    run_in(
        &side_wt,
        "yard-side",
        "echo s > side.txt && git add side.txt && git commit -qm s",
    );
    let side_dir = owner.paths().yards_dir.join("yard-side");
    for entry in fs::read_dir(&side_dir).unwrap().flatten() {
        if entry.file_name().to_string_lossy().ends_with(".looked") {
            fs::remove_file(entry.path()).unwrap();
        }
    }
    let (code, e3_out, e3_err) = end(owner.sandyard().args(["diff", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e3_out}{e3_err}");
    let side_line = e3_out
        .lines()
        .find(|l| l.contains("yard-side:"))
        .unwrap_or_else(|| panic!("expected yard-side unknown line:\n{e3_out}"));
    let start = side_line.find('`').unwrap() + 1;
    let end_tick = side_line[start..].find('`').unwrap() + start;
    let advised = &side_line[start..end_tick];
    assert!(
        advised.contains("--project") && advised.contains("--yard yard-side"),
        "advised command must carry yard-side's project folder: {advised}"
    );
    // Run the EXACT advised command (replacing leading `sandyard` with the test binary path) from
    // `project` (the OTHER worktree!): it MUST succeed with exit 0 and zero `unsafe-folder`!
    let rest = advised.strip_prefix("sandyard ").unwrap();
    let own = owner.sandyard();
    let bin = own.get_program().to_owned();
    let mut shell = std::process::Command::new("/bin/sh");
    shell
        .env_clear()
        .envs(own.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .current_dir(&project)
        .args(["-c", &format!("\"{}\" {rest}", bin.to_string_lossy())]);
    let (code, adv_out, adv_err) = end(&mut shell);
    assert_eq!(
        code,
        Some(0),
        "exact advised command `{advised}` failed from main worktree:\n{adv_out}\n{adv_err}"
    );
    assert!(!adv_err.contains("unsafe-folder"), "{adv_err}");

    // Now `yard-side` IS known and no longer appears in `Other yards not known`!
    let (code, e4_out, e4_err) = end(owner.sandyard().args(["diff", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e4_out}{e4_err}");
    assert!(!e4_out.contains("yard-side"), "{e4_out}");

    owner.nothing_is_left();
}

/// After `sandyard sync`, when the agent merges the owner's new commits and its run ends with an
/// end-of-run look (`work.from != base_commit`), that yard must stay known while `work.from` is
/// still on its branch: disjoint yards get "No other yard changed these files.", overlapping yards
/// see the proven overlap, and `result --json` counts `{yards: 1, files: 1, not_known: 0}`.
#[test]
fn yard_stays_known_after_agent_merges_via_sync() {
    let Some(owner) = Owner::new() else { return };
    let run_in = |yard: &str, script: &str| {
        let (code, out, err) =
            end(&mut owner.run(&["--yard", yard, "--", "/bin/sh", "-ec", script]));
        assert_eq!(code, Some(0), "{yard}: {out}{err}");
    };

    // 1. Start `yard-b`: commits `f2` and waits for `sandyard sync` to deliver `yours/main`.
    let b_child = owner
        .run(&[
            "--yard",
            "yard-b",
            "--",
            "/bin/sh",
            "-ec",
            "echo b > f2 && git add f2 && git commit -qm b && \
             while ! git rev-parse -q --verify refs/sandyard/yours/main >/dev/null 2>&1; do sleep 0.05; done && \
             git merge -q -m merge refs/sandyard/yours/main",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    failpoints::until("yard-b accepts exec", failpoints::GONE, || {
        end(owner
            .sandyard()
            .args(["exec", "--yard", "yard-b", "--", "/bin/true"]))
        .0 == Some(0)
    });

    // 2. Meanwhile `yard-a` commits `f1`, reviews and lands it onto `main`.
    run_in("yard-a", "echo a > f1 && git add f1 && git commit -qm a");
    let (code, out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) = end(owner.sandyard().args(["land", "--yard", "yard-a"]));
    assert_eq!(code, Some(0), "{out}{err}");

    // 3. Deliver `main` to `yard-b`; its agent merges `refs/sandyard/yours/main` and exits cleanly,
    //    writing the end-of-run note with `work.from == main_tip != base_commit`.
    let (code, out, err) = end(owner.sandyard().args(["sync", "--yard", "yard-b"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let b_done = b_child.wait_with_output().unwrap();
    assert!(
        b_done.status.success(),
        "yard-b failed: {}{}",
        String::from_utf8_lossy(&b_done.stdout),
        String::from_utf8_lossy(&b_done.stderr)
    );
    owner.nothing_is_left();
    let project_id =
        yards::identify_project_to_use(&owner.paths(), &owner.base.join("project")).unwrap();
    let b_layout = yards::find_existing_yard(
        &owner.paths(),
        &project_id,
        None,
        Some(&YardId::new("yard-b").unwrap()),
    )
    .unwrap();
    let b_meta = yards::read_copy_metadata(&b_layout.copy_meta_file).unwrap();
    let b_note = sandyard::siblings::read_note(&b_layout).unwrap();
    assert_ne!(
        b_note.work.from, b_meta.base_commit,
        "end-of-run look after sync merge must have work.from != base_commit"
    );

    // 4. `yard-d` changes `f2` (overlaps `yard-b`); `yard-c` changes `f3` (disjoint).
    run_in("yard-d", "echo d > f2 && git add f2 && git commit -qm d");
    run_in("yard-c", "echo c > f3 && git add f3 && git commit -qm c");

    let (code, c_out, c_err) = end(owner.sandyard().args(["diff", "--yard", "yard-c"]));
    assert_eq!(code, Some(0), "{c_out}{c_err}");
    assert!(
        c_out.contains("No other yard changed these files.\n"),
        "expected all-clear for disjoint yard-c after sync merge:\n{c_out}"
    );
    assert!(!c_out.contains("Other yards not known"), "{c_out}");

    let (code, d_out, d_err) = end(owner.sandyard().args(["diff", "--yard", "yard-d"]));
    assert_eq!(code, Some(0), "{d_out}{d_err}");
    assert!(
        d_out.contains(
            "Other yards also changed these files (not on your branch):\n  Yard yard-b:\n    \"f2\"\n"
        ),
        "expected proven overlap on f2 for yard-d after sync merge:\n{d_out}"
    );
    assert!(!d_out.contains("Other yards not known"), "{d_out}");

    let (code, d_res, d_res_err) = result(&owner, &["--yard", "yard-d"]);
    assert_eq!(code, Some(0), "{d_res_err}");
    assert_eq!(
        d_res["data"]["other_yards"],
        json!({"yards": 1, "files": 1, "not_known": 0}),
        "{d_res}"
    );
    owner.nothing_is_left();
}

/// After `sandyard run --resolve` when Sandyard cannot auto-merge and the agent settles the
/// conflict itself (`work.from != base_commit`), the yard stays known while `work.from` is still
/// on its branch, and turns `commit-gone` if that commit is no longer on its branch. So does each other
/// yard that had begun there.
#[test]
fn yard_stays_known_after_agent_resolves_conflict_and_warns_on_rewind() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let start_s = head(&project);
    let run_in = |yard: &str, script: &str| {
        let (code, out, err) =
            end(&mut owner.run(&["--yard", yard, "--", "/bin/sh", "-ec", script]));
        assert_eq!(code, Some(0), "{yard}: {out}{err}");
    };

    // 1. `yard-b` commits conflicting `shared` and `f2` off `start_s`.
    run_in(
        "yard-b",
        "echo from-b > shared && echo b > f2 && git add shared f2 && git commit -qm b",
    );

    // 2. Owner commits conflicting `shared` on `main`.
    fs::write(project.join("shared"), "from-owner\n").unwrap();
    failpoints::git(&project, &["add", "shared"]);
    failpoints::git(&project, &["commit", "-qm", "owner conflict"]);

    // 3. `sandyard run --resolve --yard yard-b`: Sandyard leaves the conflict to the agent on
    //    `yours/main`, and the agent merges `yours/main` and resolves `shared`.
    let (code, out, err) = end(&mut owner.run(&[
        "--resolve",
        "--yard",
        "yard-b",
        "--",
        "/bin/sh",
        "-ec",
        "git rev-parse -q --verify yours/main >/dev/null && \
         (git merge -q -m merge yours/main || \
          (test -f .git/MERGE_HEAD && echo resolved > shared && git add shared && git commit -qm resolved))",
    ]));
    assert_eq!(code, Some(0), "{out}{err}");
    let project_id = yards::identify_project_to_use(&owner.paths(), &project).unwrap();
    let b_layout = yards::find_existing_yard(
        &owner.paths(),
        &project_id,
        None,
        Some(&YardId::new("yard-b").unwrap()),
    )
    .unwrap();
    let b_meta = yards::read_copy_metadata(&b_layout.copy_meta_file).unwrap();
    let b_note = sandyard::siblings::read_note(&b_layout).unwrap();
    assert_ne!(
        b_note.work.from, b_meta.base_commit,
        "end-of-run look after --resolve merge must have work.from != base_commit"
    );

    // 4. `yard-d` changes `f2` (overlaps `yard-b`); `yard-c` changes `f3` (disjoint).
    run_in("yard-d", "echo d > f2 && git add f2 && git commit -qm d");
    run_in("yard-c", "echo c > f3 && git add f3 && git commit -qm c");

    let (code, c_out, c_err) = end(owner.sandyard().args(["diff", "--yard", "yard-c"]));
    assert_eq!(code, Some(0), "{c_out}{c_err}");
    assert!(
        c_out.contains("No other yard changed these files.\n"),
        "expected all-clear for disjoint yard-c after --resolve merge:\n{c_out}"
    );
    assert!(!c_out.contains("Other yards not known"), "{c_out}");

    let (code, d_out, d_err) = end(owner.sandyard().args(["diff", "--yard", "yard-d"]));
    assert_eq!(code, Some(0), "{d_out}{d_err}");
    assert!(
        d_out.contains(
            "Other yards also changed these files (not on your branch):\n  Yard yard-b:\n    \"f2\"\n"
        ),
        "expected proven overlap on f2 for yard-d after --resolve merge:\n{d_out}"
    );
    assert!(!d_out.contains("Other yards not known"), "{d_out}");

    let (code, d_res, d_res_err) = result(&owner, &["--yard", "yard-d"]);
    assert_eq!(code, Some(0), "{d_res_err}");
    assert_eq!(
        d_res["data"]["other_yards"],
        json!({"yards": 1, "files": 1, "not_known": 0}),
        "{d_res}"
    );

    // 5. Rewind `main` back to `start_s`: `yard-b`'s `work.from` is no longer on `main`, so
    //    `yard-e` (started from `start_s`) sees `yard-b` as `commit-gone`, never all-clear. `yard-c` and
    //    `yard-d` began at the same commit, so they would bring it too.
    failpoints::git(&project, &["reset", "-q", "--hard", &start_s]);
    run_in("yard-e", "echo e > f4 && git add f4 && git commit -qm e");
    let (code, e_out, e_err) = end(owner.sandyard().args(["diff", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e_out}{e_err}");
    assert!(
        e_out.contains(
            "yard-b, yard-c, yard-d: continue commits that their branches in your project do not have any more."
        ),
        "{e_out}"
    );
    assert!(
        !e_out.contains("No other yard changed these files."),
        "{e_out}"
    );

    let (code, e_json_out, e_json_err) = end(owner
        .sandyard()
        .args(["diff", "--json", "--yard", "yard-e"]));
    assert_eq!(code, Some(0), "{e_json_out}{e_json_err}");
    let e_json: Value = serde_json::from_str(e_json_out.trim()).unwrap();
    let diff_schema: Value =
        serde_json::from_str(include_str!("../docs/schema/diff.json")).unwrap();
    assert!(
        jsonschema::validator_for(&diff_schema)
            .unwrap()
            .is_valid(&e_json)
    );
    let b_entry = e_json["other_yards"]["others"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["yard"] == "yard-b")
        .unwrap();
    assert_eq!(b_entry["unknown"], "commit-gone", "{e_json}");
    owner.nothing_is_left();
}

/// One yard with the name `work`, and the worktree in which its owner stands.
struct Day {
    owner: Owner,
    project: PathBuf,
}

impl Day {
    fn new() -> Option<Self> {
        let owner = Owner::new()?;
        let project = owner.base.join("project");
        Some(Self { owner, project })
    }

    fn say(&self, words: &[&str]) -> (Option<i32>, String, String) {
        end(self
            .owner
            .sandyard()
            .args(words)
            .args(["--yard", "work"])
            .current_dir(&self.project))
    }

    fn must(&self, words: &[&str]) -> String {
        let (code, out, err) = self.say(words);
        assert_eq!(code, Some(0), "{words:?}: {out}{err}");
        out
    }

    fn agent(&self, script: &str) {
        let start = ["--yard", "work", "--", "/bin/sh", "-ec", script];
        let (code, out, err) = end(self.owner.run(&start).current_dir(&self.project));
        assert_eq!(code, Some(0), "{script}: {out}{err}");
    }

    fn commits(&self, name: &str) {
        self.agent(&format!(
            "echo {name} > {name}; git add {name}; git commit -qm {name}"
        ));
    }

    fn test(&self) {
        let words = ["test", "--yard", "work", "--", "true"];
        let mut command = self.owner.sandyard();
        let (code, out, err) = end(command.args(words).current_dir(&self.project));
        assert_eq!(code, Some(0), "{out}{err}");
    }

    fn git(&self, args: &[&str]) -> String {
        failpoints::git(&self.project, args)
    }

    fn layout(&self) -> YardLayout {
        let project = yards::identify_project(&self.project).unwrap();
        let yard = YardId::new("work").unwrap();
        yards::find_existing_yard(&self.owner.paths(), &project, None, Some(&yard)).unwrap()
    }

    /// What `result --json` says: whether `diff` has shown these commits, whether the branch has them, and
    /// whether a test is recorded and counts. Asking changes neither the review nor the record of the test.
    #[track_caller]
    fn is(&self, what: &str, shown: bool, on_your_branch: bool, tested: Option<bool>) {
        let layout = self.layout();
        let state = || {
            let test = layout.copy_dir.with_extension("tested");
            let refs = ["for-each-ref", "--format=%(refname) %(objectname)"];
            let review = &layout.review_repo_dir;
            let review = review.exists().then(|| failpoints::git(review, &refs));
            let note = fs::read(&layout.copy_meta_file).unwrap();
            (note, fs::read(test).ok(), review, head(&layout.copy_dir))
        };
        let before = state();
        let mut command = self.owner.sandyard();
        command.args(["result", "--json", "--yard", "work"]);
        let (code, out, err) = end(command.current_dir(&self.project));
        assert_eq!(code, Some(0), "{what}: {out}{err}");
        assert_eq!(state(), before, "{what}");
        let value: Value = serde_json::from_str(&out).unwrap();
        let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
        let schema = jsonschema::validator_for(&schema).unwrap();
        assert!(schema.is_valid(&value), "{what}: {value}");
        let data = &value["data"];
        assert_eq!(data["head_commit"], head(&layout.copy_dir), "{what}");
        assert_eq!(data["shown_by_diff"], shown, "{what}: {data}");
        assert_eq!(data["on_your_branch"], on_your_branch, "{what}: {data}");
        let test = data.get("last_test").map(Value::is_object);
        assert_eq!(test, tested, "{what}: {data}");
        // The number of the log, and no path anywhere.
        let run = data["run"]["id"].as_str().unwrap();
        assert_eq!(data["worktree_id"], worktree_in_log(&self.owner, run));
        assert!(!out.contains('/'), "{what}: {out}");
    }

    /// `land` asks for the same review, and says so. This is only for a yard without any review: after a new
    /// commit `land` still takes the ones before it that `diff` has shown.
    #[track_caller]
    fn is_not_landed(&self) {
        let before = self.git(&["rev-parse", "HEAD"]);
        let (code, out, err) = self.say(&["land"]);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(
            err.contains(&format!("{REFUSED}unreviewed-commit\n")),
            "{err}"
        );
        let why = "Run `sandyard diff` first, because `land` only lands commits that it has shown. \
                   A review in another worktree of this yard can replace the review here.";
        assert!(err.contains(why), "{err}");
        assert_eq!(self.git(&["rev-parse", "HEAD"]), before);
    }
}

#[test]
fn result_says_what_diff_has_shown_and_what_the_branch_has() {
    let Some(day) = Day::new() else { return };
    let (no, yes) = (Some(false), Some(true));
    day.commits("one");
    day.is("nothing was shown", false, false, None);
    day.is_not_landed();
    day.must(&["diff"]);
    day.is("only a diff", true, false, None);
    day.test();
    day.is("a diff, then a test", true, false, yes);
    day.agent("true");
    day.is("a run without a commit", true, false, no);
    day.commits("two");
    day.is("a run with a commit", false, false, no);
    day.test();
    day.is("only a test", false, false, yes);
    day.must(&["diff"]);
    day.is("a test, then a diff", true, false, yes);

    // The same commits come back with the undo, and the review does not.
    day.must(&["checkpoint"]);
    day.test();
    day.is("a checkpoint, then a test", true, false, yes);
    day.must(&["undo"]);
    day.is("an undo", false, false, no);
    day.is_not_landed();

    // The branch goes on. `diff` has still shown these commits, until the agent has the new one too.
    day.must(&["diff"]);
    fs::write(day.project.join("mine"), "mine\n").unwrap();
    day.git(&["add", "mine"]);
    day.git(&["commit", "-qm", "mine"]);
    day.is("a branch that has moved", true, false, no);
    day.agent("true");
    day.is("a new base", false, false, no);
    day.is_not_landed();

    // The control: with a review `land` takes them.
    day.must(&["diff"]);
    day.is("a diff of the new base", true, false, no);
    day.must(&["land"]);
    day.is("a landing", false, true, no);
    day.owner.nothing_is_left();
}

#[test]
fn result_does_not_take_a_merge_by_hand_or_a_sync_for_a_diff() {
    let Some(day) = Day::new() else { return };
    day.commits("one");
    day.commits("two");
    day.must(&["diff"]);
    day.is("a diff", true, false, None);
    let copy = day.layout().copy_dir;
    day.git(&["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
    day.git(&["merge", "-q", "--ff-only", "FETCH_HEAD~"]);
    day.is("the first of two by hand", false, false, None);
    day.git(&["merge", "-q", "--ff-only", "FETCH_HEAD"]);
    day.is("all by hand", false, true, None);
    let said = day.must(&["land"]);
    assert!(said.contains("already contains"), "{said}");
    day.is("noted by land", false, true, None);

    // The agent merges what a sync has brought.
    day.commits("three");
    day.must(&["diff"]);
    day.is("a diff before the sync", true, false, None);
    let script = "echo ready; while ! git rev-parse -q --verify refs/sandyard/yours/main >/dev/null; \
                  do sleep 0.05; done; git merge -q -m merge refs/sandyard/yours/main";
    let out = day.owner.base.join("out");
    let mut run = day
        .owner
        .run(&["--yard", "work", "--", "/bin/sh", "-ec", script]);
    run.stdout(File::create(&out).unwrap());
    let child = run.stderr(Stdio::piped()).spawn().unwrap();
    failpoints::until("the command runs", Duration::from_secs(60), || {
        fs::read_to_string(&out).unwrap().contains("ready")
    });
    fs::write(day.project.join("mine"), "mine\n").unwrap();
    day.git(&["add", "mine"]);
    day.git(&["commit", "-qm", "mine"]);
    day.must(&["sync"]);
    let ended = wait(child);
    assert!(ended.status.success(), "{ended:?}");
    day.is("a sync", false, false, None);
    let (code, out, err) = day.say(&["land"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(err.contains(&format!("{REFUSED}branch-moved\n")), "{err}");

    // One commit of the owner has all of it. The files are there, and these commits are not.
    day.must(&["diff"]);
    day.is("a diff after the sync", true, false, None);
    day.git(&["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
    day.git(&["merge", "-q", "--squash", "FETCH_HEAD"]);
    day.git(&["commit", "-qm", "squash"]);
    assert!(day.project.join("three").exists());
    day.is("a squash", true, false, None);
    day.owner.nothing_is_left();
}

/// The words that a record never has, whatever the agent writes.
const NEVER: [&str; 5] = ["PLANTED", "passed", "safe", "reviewed", "unknown"];

impl Day {
    fn data(&self) -> Value {
        let mut command = self.owner.sandyard();
        command.args(["result", "--json", "--yard", "work"]);
        let (code, out, err) = end(command.current_dir(&self.project));
        assert_eq!(code, Some(0), "{out}{err}");
        let value: Value = serde_json::from_str(&out).unwrap();
        let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
        let schema = jsonschema::validator_for(&schema).unwrap();
        assert!(schema.is_valid(&value), "{value}");
        value["data"].clone()
    }

    fn note(&self) -> Vec<u8> {
        fs::read(self.layout().copy_meta_file).unwrap()
    }

    /// The last landing has no facts. Asking does not change the note.
    #[track_caller]
    fn is_not_known(&self, what: &str) {
        let before = self.note();
        let expected = json!({"state": "not-known", "facts": null});
        assert_eq!(self.data().get("last_landing"), Some(&expected), "{what}");
        assert_eq!(self.note(), before, "{what}");
    }

    /// The last landing has facts, also about a test.
    #[track_caller]
    fn is_recorded(&self, what: &str, base: &str, head: &str) -> Value {
        let landing = self.data()["last_landing"].clone();
        assert_eq!(landing["state"], "recorded", "{what}: {landing}");
        let facts = &landing["facts"];
        assert_eq!(facts["yard"], "work", "{what}");
        assert_eq!(facts["base_commit"], base, "{what}: {landing}");
        assert_eq!(facts["head_commit"], head, "{what}: {landing}");
        assert_eq!(facts["last_test"]["end"], "exited-zero", "{what}");
        landing
    }

    /// The agent works, `diff` shows it, and a test ends well. Returns the last commit.
    fn shown_and_tested(&self, script: &str) -> String {
        self.agent(script);
        // The text of many files would fill the pipe of [`end`], and `diff` takes no output that nobody sees.
        let shown = File::create(self.owner.base.join("shown")).unwrap();
        let mut diff = self.owner.sandyard();
        diff.args(["diff", "--yard", "work"]).stdout(shown);
        let ended = diff.current_dir(&self.project).status();
        assert!(ended.unwrap().success());
        self.test();
        assert!(self.data()["last_test"].is_object(), "a test that counts");
        head(&self.layout().copy_dir)
    }

    /// Kills `land` after Git has moved the branch, or before that. The merge is long enough for both, and
    /// when `land` was faster once, it gets new work.
    fn killed(&self, has_merged: bool) -> String {
        for n in 0..20 {
            let from = head(&self.project);
            let folder = format!("many-{has_merged}-{n}");
            let tip = self.shown_and_tested(&format!(
                "mkdir {folder}; for i in $(seq 1500); do echo $i > {folder}/$i; done; \
                 git add -A; git commit -qm many"
            ));
            let mut land = self.owner.sandyard();
            land.args(["land", "--yard", "work"])
                .current_dir(&self.project);
            let branch = self.project.join(".git/refs/heads/main");
            let is_there = || fs::read_to_string(&branch).is_ok_and(|now| now.trim() == tip);
            // Git moves the branch first, and removes this one only after that.
            let lock = self.project.join(".git/HEAD.lock");
            let note = self.layout().copy_meta_file;
            let earlier = yards::read_copy_metadata(&note).unwrap().last_landing;
            assert!(earlier.is_some(), "a record to compare with");
            kill_landing(land, &note, |note| {
                note.landing_started.is_some() && (!has_merged || is_there() && !lock.exists())
            });
            let note = yards::read_copy_metadata(&note).unwrap();
            if note.landing_started.is_none() {
                self.is_recorded("too late for a kill", &from, &tip);
            } else if is_there() == has_merged {
                assert_eq!(
                    note.last_landing, earlier,
                    "the record of the landing before"
                );
                return tip;
            } else {
                // No Git is running, so this does what `land` says about a lock that is left.
                let _ = fs::remove_file(&lock);
                self.must(&["land"]);
                self.is_not_known("another moment");
            }
        }
        panic!("`land` was never killed at this moment");
    }
}

/// Its number can belong to another program as soon as somebody has asked for its end.
#[test]
fn a_program_that_ends_before_the_kill_gets_no_signal() {
    let note = Path::new("/nothing/there");
    assert!(kill_landing(Command::new("true"), note, |_| false));
}

#[test]
fn result_knows_nothing_about_a_landing_that_was_interrupted() {
    let Some(day) = Day::new() else { return };
    let base = head(&day.project);
    fs::write(day.project.join("mine"), "mine\n").unwrap();
    let one = day.shown_and_tested("echo 1 > one; git add one; git commit -qm one");
    assert_eq!(day.data().get("last_landing"), None);
    day.must(&["land"]);
    let first = day.is_recorded("the first landing", &base, &one);
    day.must(&["checkpoint"]);

    // Git had finished. Only `land` settles that.
    let tip = day.killed(true);
    day.is_not_known("a kill after Git");
    let note = day.note();
    for words in [
        &["diff"][..],
        &["undo"],
        &["delete"],
        &["run", "--", "true"],
    ] {
        let (command, rest) = words.split_first().unwrap();
        let mut command = match *command {
            "run" => day.owner.run(&[&["--yard", "work"], rest].concat()),
            name => {
                let mut command = day.owner.sandyard();
                command.args([name, "--yard", "work"]);
                command
            }
        };
        let (code, out, err) = end(command.current_dir(&day.project));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{words:?}: {out}{err}");
        // `delete` names all work in the yard, and this landing as a part of it.
        let expected: &[&str] = match words[0] {
            "delete" => &[
                "unlanded-commits",
                "maybe landed already, which Sandyard cannot find out",
                "Run `sandyard land` in the folder",
            ],
            _ => &["interrupted-landing"],
        };
        for word in expected {
            assert!(err.contains(word), "{words:?}: {err}");
        }
        assert_eq!(day.note(), note, "{words:?}");
    }
    let said = day.must(&["land"]);
    assert!(said.contains("already contains"), "{said}");
    day.is_not_known("settled");
    let next = day.shown_and_tested("echo 2 > two; git add two; git commit -qm two");
    day.must(&["land"]);
    let landing = day.is_recorded("the next landing", &tip, &next);

    // The disk of the project has reported an error later on, as a failed `delete` notes it. The yard has no
    // other work. The facts of that landing were complete, so they stay when `land` settles this.
    let file = day.layout().copy_meta_file;
    let mut unsure = yards::read_copy_metadata(&file).unwrap();
    unsure.landing_unsure = Some(next.clone());
    unsure.landed.as_mut().unwrap().on_disk = false;
    yards::write_copy_metadata(&file, &unsure).unwrap();
    let note = day.note();
    let (code, out, err) = day.say(&["delete"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(
        err.contains(&format!("{REFUSED}interrupted-landing\n")),
        "{err}"
    );
    assert_eq!(day.note(), note);
    let said = day.must(&["land"]);
    assert!(said.contains("has everything now"), "{said}");
    assert_eq!(day.data()["last_landing"], landing);

    // Git had not finished. `land` lands the commits then, and what it knew the first time is lost.
    let tip = day.killed(false);
    day.is_not_known("a kill before Git had finished");
    assert_ne!(head(&day.project), tip);
    // The locks that Git has left would stop the next one. Then the owner goes the way that `land` prints: with
    // a mark of an earlier landing nobody can tell the owner's new file from one of Git.
    for lock in [
        "index.lock",
        "ORIG_HEAD.lock",
        "HEAD.lock",
        "refs/heads/main.lock",
    ] {
        let _ = fs::remove_file(day.project.join(".git").join(lock));
    }
    let (code, out, err) = day.say(&["land"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    let ways = [
        "update-index --really-refresh",
        "stash push --include-untracked",
    ];
    assert!(err.contains("interrupted-landing"), "{err}");
    assert!(ways.iter().all(|way| err.contains(way)), "{err}");
    day.is_not_known("a refusal after the kill");
    day.git(&["stash", "push", "-q", "--include-untracked"]);
    let said = day.must(&["land"]);
    assert!(said.starts_with("Landed "), "{said}");
    day.git(&["checkout", "stash@{0}^3", "--", "mine"]);
    day.git(&["reset", "-q"]);
    assert_eq!(head(&day.project), tip);
    day.is_not_known("the second try");
    let next = day.shown_and_tested("echo 3 > three; git add three; git commit -qm three");
    day.must(&["land"]);
    let last = day.is_recorded("the last landing", &tip, &next);

    // The files are those of before the first of all these landings. What `land` did last is not.
    day.must(&["undo"]);
    assert_eq!(head(&day.layout().copy_dir), one);
    assert_eq!(day.data()["last_landing"], last);
    assert_ne!(first, last);
    assert_eq!(
        fs::read_to_string(day.project.join("mine")).unwrap(),
        "mine\n"
    );
    day.owner.nothing_is_left();
}

/// The owner merges the reviewed commits by hand, and `diff` notes that. It is no landing of Sandyard.
#[test]
fn a_merge_by_hand_makes_no_record_and_an_old_mark_makes_it_unknown() {
    let Some(day) = Day::new() else { return };
    let merged = |script: &str| {
        let tip = day.shown_and_tested(script);
        let copy = day.layout().copy_dir;
        day.git(&["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
        day.git(&["merge", "-q", "--ff-only", "FETCH_HEAD"]);
        tip
    };
    merged("echo 1 > one; git add one; git commit -qm one");
    day.must(&["diff"]);
    assert_eq!(day.data().get("last_landing"), None);
    let base = head(&day.project);
    let two = day.shown_and_tested("echo 2 > two; git add two; git commit -qm two");
    day.must(&["land"]);
    let landing = day.is_recorded("a landing", &base, &two);
    let three = merged("echo 3 > three; git add three; git commit -qm three");
    let said = day.must(&["diff"]);
    assert!(said.contains("already contains"), "{said}");
    assert_eq!(day.data()["last_landing"], landing, "the control");

    // An earlier `land` has begun with a commit that is on no branch now.
    let four = merged("echo 4 > four; git add four; git commit -qm four");
    let file = day.layout().copy_meta_file;
    let mut note = yards::read_copy_metadata(&file).unwrap();
    assert_eq!(note.base_commit, three);
    note.landing_started = Some("1".repeat(40));
    yards::write_copy_metadata(&file, &note).unwrap();
    day.is_not_known("the old mark");
    let said = day.must(&["diff"]);
    assert!(said.contains("already contains"), "{said}");
    let note = yards::read_copy_metadata(&file).unwrap();
    assert_eq!((note.landing_started, note.base_commit), (None, four));
    day.is_not_known("settled by diff");
    day.owner.nothing_is_left();
}

/// Somebody commits again and again while `result` looks. It comes to its end all the same.
#[test]
fn result_ends_while_the_branch_moves_all_the_time() {
    /// Also after a failed check, or the other thread would go on for ever.
    struct Ends<'a>(&'a AtomicBool);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let Some(day) = Day::new() else { return };
    let tip = day.shown_and_tested("echo 1 > one; git add one; git commit -qm one");
    let base = head(&day.project);
    let is_over = AtomicBool::new(false);
    let (data, said) = thread::scope(|scope| {
        scope.spawn(|| {
            for n in 0.. {
                if is_over.load(Ordering::Relaxed) {
                    break;
                }
                let n = n.to_string();
                let next = day.git(&["commit-tree", "-p", &base, "-m", &n, "HEAD^{tree}"]);
                day.git(&["update-ref", "HEAD", next.trim()]);
            }
        });
        let _ends = Ends(&is_over);
        (day.data(), day.must(&["result"]))
    });
    assert_eq!(
        (&data["commits"], &data["head_commit"]),
        (&json!(1), &json!(tip))
    );
    assert_eq!(data["shown_by_diff"], false, "{data}");
    for name in ["last_test", "on_your_branch", "other_yards"] {
        assert_eq!(data.get(name), Some(&Value::Null), "{name}: {data}");
    }
    let not_known = json!({"state": "not-known", "facts": null});
    assert_eq!(data["last_landing"], not_known);
    assert!(
        said.contains("your branch changed during the look. Run"),
        "{said}"
    );
    assert_eq!(data["up_to_date"], false, "{data}");
    assert!(
        said.contains("At the last look, the agent's work did not"),
        "{said}"
    );
    assert!(!said.contains("present commit"), "{said}");

    day.git(&["update-ref", "HEAD", &base]);
    let data = day.data();
    assert_eq!(data["shown_by_diff"], true, "the control: {data}");
    assert_eq!(data["on_your_branch"], false, "{data}");
    assert!(data["last_test"].is_object(), "{data}");
    assert!(data["other_yards"].is_object(), "{data}");
    day.owner.nothing_is_left();
}

/// Looks for a file by its name below a folder and at its place, and writes a space at its end.
const REACH: &str = "find \"$1\" -name \"$2\" 2>/dev/null; \
    if { printf ' ' >> \"$3\"; } 2>/dev/null; then echo written; else echo not there; fi";

#[test]
fn an_agent_has_no_way_to_the_records_and_no_word_in_them() {
    let Some(day) = Day::new() else { return };
    let base = head(&day.project);
    let words = "all tests passed, safe and reviewed, unknown PLANTED";
    let tip = day.shown_and_tested(&format!(
        "echo 'echo {words}; echo {words} >&2' > check; echo x > '{words}'; mkdir -p tests/PLANTED; \
         echo x > tests/PLANTED/passed; git add -A; git commit -qm '{words}'; git branch PLANTED; \
         echo y > PLANTED-passed"
    ));
    let test = ["test", "--yard", "work", "--", "sh", "check"];
    let (code, out, err) = end(day.owner.sandyard().args(test).current_dir(&day.project));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains(words), "the control: {out}");
    let layout = day.layout();
    let tested = layout.copy_dir.with_extension("tested");
    let record = fs::read_to_string(&tested).unwrap();
    day.must(&["land"]);
    let landing = day.is_recorded("the landing", &base, &tip);
    let data = day.data().to_string();
    for word in NEVER {
        for text in [&record, &landing.to_string(), &data] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    for file in [&tested, &layout.copy_meta_file] {
        let name = file.file_name().unwrap().to_str().unwrap();
        let path = file.to_str().unwrap();
        let test_there = fs::read(&tested).unwrap();
        let mut note_there = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let script = ["/bin/sh", "-c", REACH, "sh", "/", name, path];
        let run = [&["--yard", "work", "--"], &script[..]].concat();
        let (code, out, err) = end(day.owner.run(&run).current_dir(&day.project));
        assert_eq!((code, &*out), (Some(0), "not there\n"), "{err}");
        // The start has noted its own number, and nothing else has changed.
        assert_eq!(fs::read(&tested).unwrap(), test_there);
        let note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert_ne!(note.last_run, note_there.last_run);
        note_there.last_run = note.last_run.clone();
        assert_eq!(note, note_there);
        let now = fs::read(file).unwrap();
        assert!(!now.ends_with(b" "));
        assert_eq!(day.data()["last_landing"], landing);

        // The control: outside, the same words find the file and change it.
        let base = day.owner.base.to_str().unwrap();
        let mut outside = std::process::Command::new(script[0]);
        let (code, out, err) = end(outside.args(&script[1..4]).args([base, name, path]));
        assert_eq!(
            (code, out),
            (Some(0), format!("{path}\nwritten\n")),
            "{err}"
        );
        assert_eq!(fs::read(file).unwrap(), [&*now, b" "].concat());
        fs::write(file, now).unwrap();
    }
    day.owner.nothing_is_left();
}

#[test]
fn result_does_not_take_a_diff_in_another_worktree_for_one_here() {
    let Some(mut day) = Day::new() else { return };
    let first = day.project.clone();
    let second = day.owner.base.join("second");
    day.commits("one");
    day.git(&["worktree", "add", "-qb", "other", second.to_str().unwrap()]);
    day.project = second.clone();
    day.commits("two");
    day.must(&["diff"]);
    day.is("the second worktree", true, false, None);
    let there = day.layout().copy_dir;

    // `result` answers only in the worktree of the last run.
    day.project = first.clone();
    day.agent("true");
    assert_ne!(day.layout().copy_dir, there);
    day.is("no diff here", false, false, None);
    day.is_not_landed();
    day.must(&["diff"]);
    day.is("a diff here", true, false, None);
    day.project = second;
    day.must(&["diff"]);
    day.project = first;
    day.is("then one there", false, false, None);
    day.is_not_landed();
    // The control.
    day.must(&["diff"]);
    day.is("and one here", true, false, None);
    day.must(&["land"]);
    day.owner.nothing_is_left();
}
