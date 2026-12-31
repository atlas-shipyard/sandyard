//! `sandyard run --rm`: only a yard without any work goes after its run. Every run here is a real one.

mod helpers;

use helpers::{
    failpoints::{GONE, Lab, git, kill, names, roles, until},
    git::with_no_auto_maintenance_sh,
    owner::{Owner, end, property, unit, wait, words},
    terminal::Window,
};
use sandyard::{
    log::read_run_log,
    types::{EndReason, LogEvent, REFUSAL_EXIT_CODE},
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

const PATIENCE: Duration = Duration::from_secs(60);
const NEW_YARD: &str = "This run gets a new yard only for itself, ";
/// Works until the test lets it go.
const WAITS: &str = "echo ready; while [ ! -e ~/done ]; do sleep 0.02; done";
const NOBODY: &str = "nobody has found out whether it may go";

/// `sandyard run` with small limits.
fn run(lab: &Lab, options: &[&str], command: &[&str]) -> Command {
    let mut run = lab.sandyard();
    run.args(["run", "--memory", "512M", "--max-processes", "128"]);
    run.args(["--cpus", "1.5", "--time-limit", "120s"]);
    run.args(options).arg("--").args(command);
    run.stdin(Stdio::null());
    run
}

fn script(lab: &Lab, options: &[&str], script: &str) -> Command {
    let script = with_no_auto_maintenance_sh(script);
    run(lab, options, &["/bin/sh", "-c", &script])
}

/// The same in the background.
fn started(lab: &Lab, options: &[&str], text: &str) -> Child {
    let mut command = script(lab, options, text);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.spawn().unwrap()
}

fn runs(lab: &Lab) -> Vec<String> {
    let logs = names(&lab.paths().logs_dir).into_iter();
    logs.map(|name| name.strip_suffix(".jsonl").unwrap().to_owned())
        .collect()
}

/// Every file below this folder with its content.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let (mut all, mut open) = (BTreeMap::new(), vec![root.to_owned()]);
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let info = path.symlink_metadata().unwrap();
            if info.is_dir() {
                open.push(path);
            } else if info.is_file() {
                all.insert(path.clone(), fs::read(path).unwrap());
            }
        }
    }
    all
}

/// Takes the random mark of the last finished `diff` out of the note of the copy, and leaves every other byte.
fn take_mark(files: &mut BTreeMap<PathBuf, Vec<u8>>) -> String {
    let is_note = |path: &PathBuf| {
        let name = path.file_name().unwrap().to_str().unwrap();
        name.starts_with("copy-") && name.ends_with(".json")
    };
    let mut notes = files.iter_mut().filter(|(path, _)| is_note(path));
    let (Some((_, note)), None) = (notes.next(), notes.next()) else {
        panic!("not one note of a copy");
    };
    let text = String::from_utf8(note.clone()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mark = value["finished_review"]["mark"].as_str().expect("a mark");
    assert_eq!((mark.len(), text.matches(mark).count()), (32, 1), "{text}");
    *note = text.replace(mark, "").into_bytes();
    mark.to_owned()
}

/// The notes about yards for one run.
fn notes(lab: &Lab) -> Vec<String> {
    names(&lab.base.join("state/sandyard/throwaway"))
}

/// The end in the newest log, and why its yard stays.
#[track_caller]
fn ended(lab: &Lab) -> (EndReason, Option<i32>, Option<String>) {
    ended_run(lab, runs(lab).last().unwrap())
}

#[track_caller]
fn ended_run(lab: &Lab, run: &str) -> (EndReason, Option<i32>, Option<String>) {
    let log = lab.paths().logs_dir;
    let log = log.join(format!("{run}.jsonl"));
    let log = read_run_log(&log).unwrap();
    assert_eq!(log.problems, [""; 0]);
    let mut events = log.events.into_iter().rev();
    let mut event = events.next().unwrap();
    let mut why = None;
    if let LogEvent::Retained { detail, reason, .. } = event {
        why = Some((detail, reason));
        event = events.next().unwrap();
    }
    let LogEvent::End {
        reason, exit_code, ..
    } = event
    else {
        panic!("{event:?}");
    };
    assert!(why.as_ref().is_none_or(|(_, again)| *again == reason));
    (reason, exit_code, why.map(|(detail, _)| detail))
}

/// The copy of this yard.
fn copy(lab: &Lab, yard: &str) -> PathBuf {
    let yard = lab.paths().yards_dir.join(yard);
    let found = names(&yard).into_iter();
    let mut found = found.filter(|name| name.starts_with("copy-") && !name.contains('.'));
    yard.join(found.next().unwrap())
}

/// The message names the yard, the reason and the commands, and the log has the same reason.
#[track_caller]
fn stays(lab: &Lab, yard: &str, err: &str, reason: &str) {
    stays_after(lab, &runs(lab).pop().unwrap(), yard, err, reason);
}

#[track_caller]
fn stays_after(lab: &Lab, run: &str, yard: &str, err: &str, reason: &str) {
    println!("{err}");
    let first = format!("The yard {yard} stays, because of this: ");
    let from = err.find(&first).unwrap_or_else(|| panic!("{err}"));
    let text = &err[from + first.len()..];
    assert!(text.lines().next().unwrap().contains(reason), "{err}");
    for (command, end) in [
        ("sandyard diff ", format!(" --yard {yard}")),
        ("sandyard log ", format!(" --run {run}")),
    ] {
        let is_it = |line: &str| line.contains(command) && line.ends_with(&end);
        assert!(text.lines().any(is_it), "{command}: {err}");
    }
    assert!(text.contains("choose the yard again"), "{err}");
    assert!(!text.contains("To delete it: sandyard delete"), "{err}");
    assert!(!err.contains("Deleted the yard"), "{err}");
    assert!(lab.yards().contains(&yard.to_owned()), "{:?}", lab.yards());
    let why = ended_run(lab, run).2.expect("a reason in the log");
    assert!(why.contains(reason), "{why}");
    assert_eq!(notes(lab), [""; 0], "the owner has heard it");
}

/// The service in which the launcher asks about the yard, once it is at work.
fn question(launcher: u32) -> String {
    let unit = format!("sandyard-offline-{launcher}.service");
    until("the service works", PATIENCE, || {
        property(&unit, "ActiveState") == "active"
    });
    unit
}

/// A launcher that is held. It goes on when this is dropped, also when the test fails.
struct Held(u32);

impl Held {
    fn new(launcher: u32) -> Self {
        let held = Self(launcher);
        assert!(held.signal("-STOP"));
        held
    }
    fn signal(&self, signal: &str) -> bool {
        let mut kill = Command::new("/bin/kill");
        let done = kill.args([signal, &self.0.to_string()]).status();
        done.is_ok_and(|status| status.success())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.signal("-CONT");
    }
}

type Files = BTreeMap<PathBuf, Vec<u8>>;

/// The yard of an earlier run with a planted sign-in. Returns what is in it and in the logs.
fn signed_in(lab: &Lab) -> (Files, Files) {
    let sign_in = "mkdir -p ~/.claude; echo false-sign-in > ~/.claude/.credentials.json";
    let (code, _, err) = end(&mut script(lab, &[], sign_in));
    assert_eq!(code, Some(0), "{err}");
    let old = lab.paths().yards_dir.join("yard-1");
    let before = files(&old);
    assert!(before.contains_key(&old.join("home/.claude/.credentials.json")));
    (before, files(&lab.paths().logs_dir))
}

#[track_caller]
fn is_unchanged(lab: &Lab, (yard, logs): &(Files, Files)) {
    assert_eq!(files(&lab.paths().yards_dir.join("yard-1")), *yard);
    let now = files(&lab.paths().logs_dir);
    assert!(logs.iter().all(|(path, log)| now.get(path) == Some(log)));
}

fn deletes(lab: &Lab, yard: &str) {
    let (code, out, err) = end(lab.sandyard().args(["delete", "--force", "--yard", yard]));
    assert_eq!(code, Some(0), "{out}{err}");
}

#[test]
fn a_run_without_work_takes_only_its_own_yard_with_it() {
    let Some(lab) = Owner::new() else { return };
    let before = signed_in(&lab);

    let (code, _, err) = end(&mut script(&lab, &["--rm", "--yard", "yard-1"], "true"));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(
        err.starts_with("sandyard: refused: invalid-command\n"),
        "{err}"
    );
    assert_eq!(lab.yards(), ["yard-1"]);

    // 137 is also what a shell gives for a killed program, but here the command ends by itself.
    for wanted in [0, 7, 137] {
        let text = format!(
            "test ! -e ~/.claude/.credentials.json && mkdir -p ~/.claude &&
             echo new > ~/.claude/.credentials.json && echo inside; exit {wanted}"
        );
        // The control: outside, nobody takes away what the same command leaves in its home.
        let home = lab.base.join(format!("home-{wanted}"));
        fs::create_dir(&home).unwrap();
        let mut outside = Command::new("/bin/sh");
        outside.args(["-c", &text]).env_clear().env("HOME", &home);
        assert_eq!(end(&mut outside).0, Some(wanted));
        assert!(home.join(".claude/.credentials.json").exists());
        let (code, out, err) = end(&mut script(&lab, &["--rm"], &text));
        println!("{err}");
        assert_eq!((code, &*out), (Some(wanted), "inside\n"), "{err}");
        let warning = err.find(NEW_YARD).expect("the warning");
        assert!(warning < err.find("Yard ready: ").unwrap(), "{err}");
        assert!(err[warning..].contains("every sign-in"), "{err}");
        assert!(
            err.contains("\nDeleted the yard yard-2 with its home."),
            "{err}"
        );
        assert!(!err.contains("stays, because"), "{err}");
        assert_eq!(lab.yards(), ["yard-1"]);
        assert_eq!(names(&lab.paths().reviews_dir), [""; 0]);
        assert_eq!(
            ended(&lab),
            (EndReason::CommandExited, Some(wanted), None),
            "{err}"
        );
        assert_eq!((notes(&lab), lab.run_files()), (vec![], vec![]));
    }
    is_unchanged(&lab, &before);

    // A command that never began leaves no yard either, as after every first start.
    let (code, _, err) = end(&mut run(&lab, &["--rm"], &["/nonexistent"]));
    assert_eq!(code, Some(127), "{err}");
    assert_eq!((lab.yards(), notes(&lab)), (vec!["yard-1".into()], vec![]));
}

#[test]
fn whatever_the_command_leaves_keeps_its_yard() {
    let Some(lab) = Owner::new() else { return };
    let commit = "git -c user.name=a -c user.email=a@b commit -q -m agent";
    for (what, text, code, reason) in [
        ("a new file", "echo work > new", 0, "new and not committed"),
        (
            "a changed file after a failure",
            "echo work > file; exit 7",
            7,
            "changed and not committed",
        ),
        (
            "a commit",
            &*format!("echo work > new; git add new; {commit}"),
            0,
            "1 commit since the saved base",
        ),
        (
            "a signal",
            "echo $$ > ~/number; kill -KILL $$",
            137,
            "the signal 9 ended the command",
        ),
    ] {
        println!("--- {what}");
        let (ended_with, _, err) = end(&mut script(&lab, &["--rm"], text));
        assert_eq!(ended_with, Some(code), "{err}");
        stays(&lab, "yard-1", &err, reason);
        assert_eq!(ended(&lab).0, EndReason::CommandExited);
        let copy = copy(&lab, "yard-1");
        match what {
            "a changed file after a failure" => {
                assert_eq!(fs::read(copy.join("file")).unwrap(), b"work\n");
            }
            "a signal" => assert!(copy.join("../home/number").exists()),
            _ => assert_eq!(fs::read(copy.join("new")).unwrap(), b"work\n"),
        }
        // Nobody removes it later.
        let (code, _, err) = end(lab.sandyard().args(["diff", "--yard", "yard-1"]));
        assert_eq!(code, Some(0), "{err}");
        assert!(!err.contains("stays"), "{err}");
        assert_eq!(lab.yards(), ["yard-1"]);
        deletes(&lab, "yard-1");
    }
}

#[test]
fn a_stopped_run_keeps_its_yard() {
    let Some(lab) = Owner::new() else { return };
    let launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let (code, _, err) = end(lab.sandyard().arg("stop"));
    assert_eq!(code, Some(0), "{err}");
    let (_, _, err) = words(wait(launcher));
    stays(&lab, "yard-1", &err, "the run was stopped");
}

#[test]
fn the_next_command_names_a_yard_whose_launcher_is_gone() {
    let Some(lab) = Lab::new() else { return };
    let mut launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let run = runs(&lab).pop().unwrap();
    let diff = || end(lab.sandyard().args(["diff", "--yard", "yard-1"])).2;
    // As long as its launcher lives, and as long as the run goes on, there is nothing to say.
    assert!(!diff().contains("stays"));
    kill(launcher.id() as i32);
    assert_eq!(launcher.wait().unwrap().signal(), Some(libc::SIGKILL));
    assert!(!diff().contains("stays"));
    assert_eq!(notes(&lab), [format!("{run}.json")]);
    fs::write(lab.paths().yards_dir.join("yard-1/home/done"), "").unwrap();
    until("the service has ended", GONE, || {
        property(&unit(&run), "LoadState") == "not-found"
    });

    // A launcher that still asks holds this lock, and it tells the owner itself.
    let note = lab.base.join("state/sandyard/throwaway");
    let note = fs::File::open(note.join(format!("{run}.json"))).unwrap();
    note.try_lock().unwrap();
    assert!(!diff().contains("stays"));
    drop(note);

    // Clean or not, only the launcher of the run could have asked.
    assert_eq!(lab.yards(), ["yard-1"]);
    stays(&lab, "yard-1", &diff(), NOBODY);
    assert_eq!(ended(&lab).1, Some(0));
    assert!(!diff().contains("stays"), "once is enough");

    // A note that leads to nothing, or that nobody can read, removes nothing.
    let folder = lab.base.join("state/sandyard/throwaway");
    fs::write(folder.join("broken.json"), "{").unwrap();
    let mut before = files(&lab.paths().yards_dir.join("yard-1"));
    let pipe = Command::new("mkfifo")
        .arg(folder.join("pipe.json"))
        .status();
    assert!(pipe.unwrap().success());
    let said = diff();
    for name in ["broken.json", "pipe.json"] {
        let mut lines = said.lines();
        let is_it = |line: &str| line.contains(name) && line.contains("cannot be read");
        assert!(lines.any(is_it), "{name}: {said}");
    }
    // Each finished `diff` has a mark of its own. Nothing else has changed.
    let mut after = files(&lab.paths().yards_dir.join("yard-1"));
    assert_ne!(take_mark(&mut before), take_mark(&mut after));
    assert_eq!(after, before);
}

/// Between its start and the final name of the yard, only a mark in the yard says that the command may
/// have run.
#[test]
fn a_supervisor_that_is_killed_loses_no_yard_with_work() {
    let Some(lab) = Lab::new() else { return };
    let text = "echo work > new; sleep 600";
    for step in ["Copy", "Record"] {
        lab.fail(&format!("kill {step}"));
        let (code, out, err) = end(&mut script(&lab, &["--rm"], text));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{step}: {out}{err}");
        assert_eq!(lab.yards(), [""; 0], "{step}: the command never began");
        assert_eq!(notes(&lab), [""; 0], "{step}");
    }
    for step in ["Started", "Kept"] {
        lab.fail(&format!("kill {step}"));
        let (code, out, err) = end(&mut script(&lab, &["--rm"], text));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{step}: {out}{err}");
        assert_eq!(lab.yards(), ["yard-1"], "{step}: {err}");
        assert!(err.contains("The yard yard-1 stays"), "{step}: {err}");
        let left = names(&lab.paths().yards_dir.join("yard-1"));
        assert!(!left.contains(&"entered".to_owned()), "{step}: {left:?}");
        lab.fail("");
        deletes(&lab, "yard-1");
    }
    // The last moment: the command has ended by itself, and the supervisor dies with its last words.
    lab.fail("kill ClosingControl");
    let (_, _, err) = end(&mut script(&lab, &["--rm"], "echo work > new"));
    assert_eq!(lab.yards(), ["yard-1"], "{err}");
    assert!(err.contains("The yard yard-1 stays"), "{err}");
}

#[test]
fn a_delivered_commit_is_no_work_of_the_agent() {
    let Some(lab) = Lab::new() else { return };
    let launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let project = lab.base.join("project");
    fs::write(project.join("file"), "two\n").unwrap();
    git(&project, &["commit", "-q", "-a", "-m", "the owner goes on"]);
    let tip = git(&project, &["rev-parse", "HEAD"]);
    let (code, out, err) = end(lab.sandyard().arg("sync"));
    assert_eq!(code, Some(0), "{out}{err}");
    let copy = copy(&lab, "yard-1");
    let there = git(&copy, &["for-each-ref", "refs/sandyard/yours/main"]);
    assert!(there.starts_with(tip.trim()), "the control: {there}");
    fs::write(copy.join("../home/done"), "").unwrap();
    let (code, _, err) = words(wait(launcher));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("Deleted the yard yard-1"), "{err}");
    assert_eq!(lab.yards(), [""; 0]);
}

/// The agent takes the delivered commit. Even with exactly the same files, one more commit of
/// the agent is enough to keep the yard.
#[test]
fn a_run_that_only_took_a_delivered_commit_leaves_no_yard() {
    let Some(owner) = Owner::new() else { return };
    let Some(other) = Owner::new() else { return };
    let takes =
        format!("{WAITS}; git merge -q --ff-only refs/sandyard/yours/main && git rev-parse HEAD");
    let adds =
        format!("{takes} && git -c user.name=a -c user.email=a@b commit -q --allow-empty -m agent");
    // The second run reuses the name that the first one freed. The third starts from the
    // same files as the first one, so only its extra commit makes the difference.
    let yard = "yard-1";
    for (lab, command, taken_back, reason) in [
        (&owner, &takes, false, None),
        (&owner, &takes, true, Some("different from the copy's base")),
        (&other, &adds, false, Some("1 commit since the saved base")),
    ] {
        let project = lab.base.join("project");
        let launcher = started(lab, &["--rm"], command);
        until("the run has begun", PATIENCE, || lab.yards() == [yard]);
        let text = if taken_back { "three\n" } else { "two\n" };
        fs::write(project.join("file"), text).unwrap();
        git(&project, &["commit", "-q", "-a", "-m", "the owner goes on"]);
        let tip = git(&project, &["rev-parse", "HEAD"]);
        let (code, out, err) = end(lab.sandyard().arg("sync"));
        assert_eq!(code, Some(0), "{out}{err}");
        if taken_back {
            git(&project, &["reset", "-q", "--hard", "HEAD~1"]);
        }
        let copy = copy(lab, yard);
        fs::write(copy.join("../home/done"), "").unwrap();
        let (code, out, err) = words(wait(launcher));
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, format!("ready\n{tip}"), "{err}");
        lab.nothing_is_left();
        assert!(notes(lab).is_empty());
        if let Some(reason) = reason {
            assert_eq!(fs::read_to_string(copy.join("file")).unwrap(), text);
            stays(lab, yard, &err, reason);
            if !taken_back {
                assert_eq!(git(&copy, &["rev-parse", "HEAD^"]), tip);
                assert_eq!(git(&copy, &["diff", "HEAD^", "HEAD"]), "");
            }
        } else {
            assert!(err.contains(&format!("Deleted the yard {yard}")), "{err}");
            assert_eq!(lab.yards(), [""; 0]);
            assert!(names(&lab.paths().reviews_dir).is_empty());
            assert_eq!(ended(lab), (EndReason::CommandExited, Some(0), None));
        }
    }
}

/// The agent takes the first delivery and stays there while the owner sends seven or eight
/// more. Each delivery has different files, so only the first can match the clean copy.
#[test]
fn a_copy_at_an_older_delivery_goes_only_without_work() {
    let yard = "yard-1";
    let commit = "git -c user.name=a -c user.email=a@b commit -q --allow-empty -m agent";
    let orphan_after_commit = format!("{commit} && git checkout -q --orphan fresh");
    for (later, action, file, reason) in [
        (7, "true", "", ""),
        (8, "true", "", ""),
        (7, commit, "", "1 commit since the saved base"),
        (8, commit, "", "1 commit since the saved base"),
        (
            8,
            orphan_after_commit.as_str(),
            "orphan",
            "1 commit since the saved base",
        ),
        (
            8,
            "echo agent > file",
            "file",
            "1 file changed and not committed",
        ),
        (8, "echo agent > new", "new", "1 file new and not committed"),
        (
            8,
            "echo agent > ignored",
            "ignored",
            "1 file that Git ignores",
        ),
    ] {
        let Some(owner) = Owner::new() else { return };
        let project = owner.base.join("project");
        let deliver = |n: usize| {
            fs::write(project.join("file"), format!("{n}\n")).unwrap();
            git(&project, &["commit", "-qam", "delivery"]);
            let (code, out, err) = end(owner.sandyard().arg("sync"));
            assert_eq!(code, Some(0), "delivery {n}: {out}{err}");
        };
        let command = format!(
            "set -e; {WAITS}; git merge -q --ff-only refs/sandyard/yours/main; \
             git rev-parse HEAD > ~/taken; while [ ! -e ~/finish ]; do sleep 0.02; done; {action}"
        );
        let launcher = started(&owner, &["--rm"], &command);
        until("the run has begun", PATIENCE, || owner.yards() == [yard]);
        fs::write(project.join(".gitignore"), "ignored\n").unwrap();
        git(&project, &["add", ".gitignore"]);
        deliver(1);
        let first = git(&project, &["rev-parse", "HEAD"]);
        let home = owner.home(yard);
        fs::write(home.join("done"), "").unwrap();
        until("the agent took the first delivery", PATIENCE, || {
            fs::read_to_string(home.join("taken")).is_ok_and(|tip| tip == first)
        });
        for n in 2..=later + 1 {
            deliver(n);
        }
        let copy = copy(&owner, yard);
        assert_eq!(git(&copy, &["rev-parse", "HEAD"]), first);
        let last = git(&copy, &["rev-parse", "refs/sandyard/yours/main"]);
        assert_eq!(last, git(&project, &["rev-parse", "HEAD"]));
        fs::write(home.join("finish"), "").unwrap();
        let (code, _, err) = words(wait(launcher));
        assert_eq!(code, Some(0), "{later} later, {action}: {err}");
        owner.nothing_is_left();
        assert!(notes(&owner).is_empty());
        if reason.is_empty() {
            assert!(
                err.contains("Deleted the yard yard-1"),
                "{later} later: {err}"
            );
            assert!(owner.yards().is_empty());
            assert!(names(&owner.paths().reviews_dir).is_empty());
            assert_eq!(ended(&owner), (EndReason::CommandExited, Some(0), None));
        } else {
            stays(&owner, yard, &err, reason);
            if file == "orphan" {
                assert!(
                    !err.contains("something gives no clear answer"),
                    "orphan HEAD must not hide commit count: {err}"
                );
                assert_eq!(git(&copy, &["rev-parse", "refs/heads/main^"]), first);
            } else if file.is_empty() {
                assert_eq!(git(&copy, &["rev-parse", "HEAD^"]), first);
                assert_eq!(git(&copy, &["diff", "HEAD^", "HEAD"]), "");
            } else {
                assert_eq!(git(&copy, &["rev-parse", "HEAD"]), first);
                assert_eq!(fs::read_to_string(copy.join(file)).unwrap(), "agent\n");
            }
        }
    }
}

/// The first delivery survives on a branch in the copy. The owner amends
/// it and delivers the replacement. The working tree matches the owner.
fn two_deliveries(lab: &Lab, options: &[&str], same_files: bool, tagged: bool) -> String {
    let take = if same_files {
        "git merge -q --ff-only refs/sandyard/yours/main"
    } else {
        "git branch draft refs/sandyard/yours/main"
    };
    let finish = if same_files {
        "test \"$(cat file)\" = draft"
    } else {
        "git merge -q --ff-only refs/sandyard/yours/main && test \"$(git show draft:file)\" = draft"
    };
    let script = format!(
        "set -e; touch ~/accepting; while test ! -f ~/first; do sleep .02; done; {take}; touch ~/saved; {WAITS}; {finish}"
    );
    let launcher = started(lab, options, &script);
    let home = lab.paths().yards_dir.join("yard-1/home");
    until("the run has begun", PATIENCE, || {
        lab.yards() == ["yard-1"] && home.join("accepting").exists()
    });
    let project = lab.base.join("project");
    let sync = || {
        let (code, out, err) = end(lab.sandyard().arg("sync"));
        assert_eq!(code, Some(0), "{out}{err}");
    };
    fs::write(project.join("file"), "draft\n").unwrap();
    git(&project, &["commit", "-qam", "draft"]);
    let draft = git(&project, &["rev-parse", "HEAD"]);
    sync();
    fs::write(home.join("first"), "").unwrap();
    until("the copy kept the first delivery", PATIENCE, || {
        home.join("saved").exists()
    });
    if tagged {
        git(&project, &["tag", "saved"]);
    }
    if !same_files {
        fs::write(project.join("file"), "final\n").unwrap();
    }
    git(&project, &["commit", "--amend", "-qam", "final"]);
    let count = git(
        &project,
        &[
            "rev-list",
            "--count",
            draft.trim(),
            "--not",
            "--branches",
            "--tags",
        ],
    );
    assert_eq!(count.trim(), if tagged { "0" } else { "1" });
    sync();
    fs::write(home.join("done"), "").unwrap();
    let (code, _, err) = words(wait(launcher));
    assert_eq!(code, Some(0), "{err}");
    err
}

#[test]
fn delivered_history_on_another_branch_survives_rm_unless_tagged() {
    for tagged in [false, true] {
        let Some(lab) = Lab::new() else { return };
        let err = two_deliveries(&lab, &["--rm"], false, tagged);
        if tagged {
            assert!(err.contains("Deleted the yard yard-1"), "{err}");
            assert!(lab.yards().is_empty());
        } else {
            stays(&lab, "yard-1", &err, "delivered with `sandyard sync`");
            let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);
            let draft = draft.trim();
            let command = format!("git branch delivered-{} {draft}", &draft[..12]);
            assert!(err.contains(&command), "{err}");
            assert_eq!(
                git(&copy(&lab, "yard-1"), &["show", "draft:file"]),
                "draft\n"
            );
        }
    }
}

#[test]
fn delivered_history_survives_a_message_only_amend() {
    let Some(lab) = Lab::new() else { return };
    let err = two_deliveries(&lab, &["--rm"], true, false);
    stays(&lab, "yard-1", &err, "delivered with `sandyard sync`");
}

fn prune_entry(lab: &Lab) -> serde_json::Value {
    let (code, out, err) = end(lab.sandyard().args(["prune", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let value: serde_json::Value = serde_json::from_str(&out).unwrap();
    value["data"]["yards"][0].clone()
}

#[test]
fn delivered_history_allows_pruning_after_sync_and_landing() {
    let Some(lab) = Lab::new() else { return };
    let project = lab.base.join("project");
    let script = format!(
        "set -e; {WAITS}; git merge -q --ff-only refs/sandyard/yours/main; \
         echo agent >> file; git -c user.name=a -c user.email=a@b commit -qam agent"
    );
    let launcher = started(&lab, &[], &script);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    fs::write(project.join("file"), "owner\n").unwrap();
    git(&project, &["commit", "-qam", "owner"]);
    let (code, out, err) = end(lab.sandyard().arg("sync"));
    assert_eq!(code, Some(0), "{out}{err}");
    fs::write(copy(&lab, "yard-1").join("../home/done"), "").unwrap();
    let (code, _, err) = words(wait(launcher));
    assert_eq!(code, Some(0), "{err}");
    for action in ["diff", "land"] {
        let (code, out, err) = end(lab.sandyard().arg(action));
        assert_eq!(code, Some(0), "{action}: {out}{err}");
    }
    assert_eq!(git(&project, &["show", "HEAD:file"]), "owner\nagent\n");
    let free = prune_entry(&lab);
    assert_eq!(free["removable"], true, "{free}");
    let token = free["token"].as_str().unwrap();
    let (code, out, err) = end(lab.sandyard().args(["prune", "--yes", token]));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(lab.yards().is_empty());
}

#[test]
fn delivered_history_needs_a_branch_or_tag_also_at_prune_confirmation() {
    let Some(lab) = Lab::new() else { return };
    two_deliveries(&lab, &[], false, false);
    let project = lab.base.join("project");
    let kept = prune_entry(&lab);
    assert_eq!(kept["removable"], false, "{kept}");
    assert!(kept["token"].is_null());
    assert!(
        kept["keep"]
            .as_array()
            .unwrap()
            .iter()
            .any(|why| why["kind"] == "delivery")
    );
    let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);
    git(&project, &["tag", "saved", draft.trim()]);
    let free = prune_entry(&lab);
    assert_eq!(free["removable"], true, "{free}");
    let token = free["token"].as_str().unwrap();
    git(&project, &["tag", "-d", "saved"]);
    let (code, out, err) = end(lab.sandyard().args(["prune", "--json", "--yes", token]));
    assert_eq!(code, Some(1), "{out}{err}");
    let answer: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(answer["data"]["chosen"][0]["outcome"], "kept", "{out}");
    assert_eq!(lab.yards(), ["yard-1"]);
    assert_eq!(prune_entry(&lab)["removable"], false);
}

#[test]
fn delivered_history_names_a_loose_delivery_too() {
    let Some(lab) = Lab::new() else { return };
    let project = lab.base.join("project");
    let launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let mut draft = String::new();
    for (text, flag) in [("draft", "-q"), ("final", "--amend")] {
        fs::write(project.join("file"), text).unwrap();
        git(&project, &["commit", flag, "-am", text]);
        if text == "draft" {
            draft = git(&project, &["rev-parse", "HEAD"]);
        }
        let (code, out, err) = end(lab.sandyard().arg("sync"));
        assert_eq!(code, Some(0), "{out}{err}");
    }
    fs::write(copy(&lab, "yard-1").join("../home/done"), "").unwrap();
    let (code, _, err) = words(wait(launcher));
    assert_eq!(code, Some(0), "{err}");
    stays(&lab, "yard-1", &err, "delivered with `sandyard sync`");
    assert!(err.contains(draft.trim()), "{err}");
    assert!(!err.contains("only the copy has"), "{err}");
}

#[test]
fn delivered_history_is_named_when_another_branch_replaces_the_copy() {
    let Some(lab) = Lab::new() else { return };
    two_deliveries(&lab, &[], false, false);
    let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);
    let project = lab.base.join("project");
    git(&project, &["switch", "-qc", "next"]);
    let (code, out, err) = end(&mut script(
        &lab,
        &[],
        "test -z \"$(git branch --list draft)\"",
    ));
    assert_eq!(code, Some(0), "{out}{err}");
    check_delivery_advice(&project, draft.trim(), &err);
}

#[test]
fn delivered_history_is_named_when_undo_restores_a_checkpoint() {
    let Some(lab) = Lab::new() else { return };
    let (code, _, err) = end(&mut script(&lab, &[], "true"));
    assert_eq!(code, Some(0), "{err}");
    let (code, out, err) = end(lab.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    two_deliveries(&lab, &[], false, false);
    let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);
    let (code, out, err) = end(lab.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("Restored checkpoint"), "{out}");
    check_delivery_advice(&lab.base.join("project"), draft.trim(), &out);
}

#[track_caller]
fn check_delivery_advice(project: &Path, draft: &str, text: &str) {
    let branch = format!("delivered-{}", &draft[..12]);
    let command = format!("git branch {branch} {draft}");
    assert!(text.contains("delivered with `sandyard sync`"), "{text}");
    assert!(text.contains(&command), "{text}");
    git(project, &["branch", &branch, draft]);
    assert_eq!(git(project, &["rev-parse", &branch]).trim(), draft);
}

#[test]
fn a_checkpoint_refusal_still_names_the_delivery_and_ignored_files() {
    let Some(lab) = Lab::new() else { return };
    let project = lab.base.join("project");
    fs::write(project.join(".gitignore"), "build/\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(&project, &["commit", "-qm", "ignore build"]);
    let (code, _, err) = end(&mut script(
        &lab,
        &[],
        "mkdir build && touch build/a build/b",
    ));
    assert_eq!(code, Some(0), "{err}");
    let (code, out, err) = end(lab.sandyard().arg("checkpoint"));
    assert_eq!(code, Some(0), "{out}{err}");
    two_deliveries(&lab, &[], false, false);
    let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);

    let (code, out, err) = end(lab.sandyard().args(["delete", "--dry-run", "--json"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    let preview: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(preview["error"]["code"], "uncommitted-work");
    assert_eq!(preview["data"]["checkpoints"], 1);
    let look = &preview["data"]["copies"][0]["look"];
    assert_eq!(look["ignored"], 2);
    assert_eq!(look["folders"], serde_json::json!([["build", 2]]));
    let delivery = look["deliveries"][0].as_str().unwrap();
    assert!(delivery.contains(draft.trim()), "{delivery}");
    for args in [&["delete", "--dry-run"][..], &["delete"]] {
        let (code, out, err) = end(lab.sandyard().args(args));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
        assert!(
            err.contains("uncommitted-work") && err.contains("1 checkpoint"),
            "{err}"
        );
        assert!(err.contains(delivery), "{err}");
        assert!(
            err.contains("2 files that Git ignores, most of them in \"build\" (2)"),
            "{err}"
        );
    }
    check_delivery_advice(&project, draft.trim(), delivery);
}

#[test]
fn delivered_history_has_the_same_way_back_in_prune_and_delete_preview() {
    let Some(lab) = Lab::new() else { return };
    two_deliveries(&lab, &[], false, false);
    let draft = git(&copy(&lab, "yard-1"), &["rev-parse", "draft"]);
    let draft = draft.trim();
    let branch = format!("delivered-{}", &draft[..12]);
    let command = format!("git branch {branch} {draft}");
    let check = |args: &[&str]| {
        let (code, out, err) = end(lab.sandyard().args(args));
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(out.contains("delivered with `sandyard sync`"), "{out}");
        assert!(out.contains("no branch or tag"), "{out}");
        assert!(out.contains(&command), "{out}");
        assert!(!out.contains("not landed"), "{out}");
        assert!(!out.contains("since the saved base"), "{out}");
    };
    check(&["delete", "--dry-run"]);
    check(&["delete", "--dry-run", "--json"]);
    check(&["prune"]);
    check(&["prune", "--json"]);
    let project = lab.base.join("project");
    git(&project, &["branch", &branch, draft]);
    assert_eq!(prune_entry(&lab)["removable"], true);
    git(&project, &["branch", "-D", &branch]);
    check(&["delete"]);
    assert!(lab.yards().is_empty());
}

#[test]
fn a_detached_run_keeps_its_yard() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(24, 80);
    let text = with_no_auto_maintenance_sh(WAITS);
    let command = ["--rm", "--", "/bin/sh", "-c", &text];
    let mut launcher = window.start(&mut owner.run(&command));
    window.read_to("ready\r\n");
    window.type_in("\x1cd");
    assert_eq!(launcher.end().code(), Some(0));
    while window.look(50) {}
    let shown = window.shown();
    assert!(
        shown.contains("The yard yard-1 stays after the run"),
        "{shown}"
    );
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    owner.nothing_is_left_soon();
    assert_eq!(owner.yards(), ["yard-1"]);
    let (_, _, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    stays(&owner, "yard-1", &err, NOBODY);
}

#[test]
fn an_unattended_run_goes_only_if_its_end_was_seen_whole() {
    let Some(lab) = Lab::new() else { return };
    let before = signed_in(&lab);
    let (code, _, err) = end(&mut script(&lab, &["--rm", "--unattended"], "exit 7"));
    assert_eq!(code, Some(7), "{err}");
    assert!(err.contains("Deleted the yard yard-2"), "{err}");
    assert_eq!(lab.yards(), ["yard-1"]);

    // Its log is whole, so only the connection tells that something is missing.
    lab.fail("kill ClosingControl");
    let (_, _, err) = end(&mut script(&lab, &["--rm", "--unattended"], "true"));
    lab.fail("");
    stays(&lab, "yard-2", &err, "the connection to the run was lost");
    assert_eq!(ended(&lab).1, Some(0));
    is_unchanged(&lab, &before);
}

#[test]
fn a_failed_cleanup_keeps_its_yard() {
    let Some(lab) = Lab::new() else { return };
    let launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let yard = lab.paths().yards_dir.join("yard-1");
    let lock = fs::File::open(yard.join(".lock")).unwrap();
    fs::write(yard.join("home/done"), "").unwrap();
    // This waits for the supervisor, and is there before the cleanup.
    lock.lock().unwrap();
    let (code, _, err) = words(wait(launcher));
    drop(lock);
    assert_eq!(code, Some(0), "{err}");
    stays(&lab, "yard-1", &err, "the cleanup after the run has failed");
}

#[test]
fn a_run_between_the_end_and_the_question_keeps_the_yard() {
    let Some(lab) = Lab::new() else { return };
    let launcher = started(&lab, &["--rm"], WAITS);
    until("the run has begun", PATIENCE, || lab.yards() == ["yard-1"]);
    let run = runs(&lab).pop().unwrap();
    fs::write(lab.paths().yards_dir.join("yard-1/home/done"), "").unwrap();
    // It is held while it shows the work in the yard. The question comes after that.
    let unit = question(launcher.id());
    let held = Held::new(launcher.id());
    until("nobody looks any more", PATIENCE, || {
        property(&unit, "LoadState") == "not-found"
    });
    let (code, _, err) = end(&mut script(&lab, &["--yard", "yard-1"], "true"));
    assert_eq!(code, Some(0), "{err}");
    drop(held);
    let (code, _, err) = words(wait(launcher));
    assert_eq!(code, Some(0), "{err}");
    let reason = "another run has used the yard since";
    stays_after(&lab, &run, "yard-1", &err, reason);
}

#[test]
fn ctrl_c_ends_only_the_question() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(24, 80);
    let command = ["--rm", "--", "/bin/sh", "-c", "exit 7"];
    let mut launcher = window.start(&mut owner.run(&command));
    window.read_to("No new commits");
    let unit = question(launcher.0.id());
    signal_unit("--signal=STOP", &unit);
    window.type_in("\x03\x03");
    assert_eq!(launcher.end().code(), Some(7));
    while window.look(50) {}
    let reason = "you ended the last look at it with Ctrl-C";
    stays(&owner, "yard-1", &window.shown(), reason);
    assert_eq!(property(&unit, "LoadState"), "not-found");
    let (_, _, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    assert!(!err.contains("stays"), "{err}");
}

fn signal_unit(signal: &str, unit: &str) {
    let process = (signal == "--signal=KILL").then(|| {
        let pid: u32 = property(unit, "MainPID").parse().unwrap();
        assert_ne!(pid, 0);
        let path = PathBuf::from(format!("/proc/{pid}"));
        assert!(path.try_exists().unwrap());
        path
    });
    let out = Command::new("/usr/bin/systemctl")
        .env("LC_ALL", "C")
        .args(["--user", "kill", signal, unit])
        .output()
        .unwrap();
    let gone = process.is_some_and(|path| {
        let ended = || !path.try_exists().unwrap();
        until("the program has ended", PATIENCE, ended);
        true
    });
    let sent = signal_sent(unit, signal, out.status.code(), &out.stderr, gone);
    assert!(out.stdout.is_empty() && sent, "{out:?}");
}

fn signal_sent(unit: &str, signal: &str, code: Option<i32>, err: &[u8], gone: bool) -> bool {
    // Some versions report an error for the auxiliary processes after killing the main one.
    let error = format!(
        "Failed to kill unit {unit}: Failed to send signal SIGKILL to auxiliary processes: \
         Invalid argument\n"
    );
    code == Some(0)
        || (signal == "--signal=KILL" && code == Some(1) && gone && err == error.as_bytes())
}

#[test]
fn only_the_exact_auxiliary_error_after_death_counts_as_a_kill() {
    let unit = "sandyard-offline-123.service";
    let error = b"Failed to kill unit sandyard-offline-123.service: Failed to send signal SIGKILL \
                  to auxiliary processes: Invalid argument\n";
    let short = b"Failed to send signal SIGKILL to auxiliary processes: Invalid argument\n";
    let kill = "--signal=KILL";
    let other = "sandyard-offline-124.service";
    assert!(signal_sent(unit, kill, Some(0), b"", true));
    assert!(!signal_sent(unit, kill, Some(1), error, false));
    assert!(!signal_sent(unit, "--signal=STOP", Some(1), error, true));
    assert!(!signal_sent(unit, kill, Some(2), error, true));
    assert!(!signal_sent(
        unit,
        kill,
        Some(1),
        b"Invalid argument\n",
        true
    ));
    assert!(!signal_sent(unit, kill, Some(1), &error.repeat(2), true));
    assert!(!signal_sent(unit, kill, Some(1), short, true));
    assert!(!signal_sent(other, kill, Some(1), error, true));
    assert!(signal_sent(unit, kill, Some(1), error, true));
}

#[test]
fn ctrl_c_during_the_report_leaves_room_for_the_question() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(24, 80);
    let text = with_no_auto_maintenance_sh(WAITS);
    let command = ["--rm", "--", "/bin/sh", "-c", &format!("{text}; exit 7")];
    let mut launcher = window.start(&mut owner.run(&command));
    window.read_to("ready\r\n");
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    let unit = question(launcher.0.id());
    signal_unit("--signal=STOP", &unit);
    window.type_in("\x03");
    window.read_to("There is no short report. You have ended it.");
    assert_eq!(launcher.end().code(), Some(7));
    while window.look(50) {}
    let shown = window.shown();
    assert!(shown.contains("Deleted the yard yard-1"), "{shown}");
    assert_eq!((owner.yards(), notes(&owner)), (vec![], vec![]));
}

/// In a [`Lab`], this program is also the service that deletes the yard. With this file in the home of the owner,
/// the deletion loses the lock file first and then waits, so that it can be ended there.
const HOLD: &str = "hold-deletion";
const HELD: &str = "deletion-held";

/// Takes the place of the function of the C library, in this test program only.
///
/// # Safety
/// As for `unlink`.
#[unsafe(no_mangle)]
unsafe extern "C" fn unlink(path: *const libc::c_char) -> libc::c_int {
    // SAFETY: `SYS_unlinkat` with `AT_FDCWD` and flags `0` matches `unlink(path)` on both x86-64
    // and Arm64, and `path` is a live NUL-terminated C string supplied by the caller.
    let unlink = |path: *const libc::c_char| unsafe {
        libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, path, 0) as libc::c_int
    };
    if std::env::args_os()
        .nth(1)
        .is_some_and(|role| role == "internal-offline")
        && let Some(home) = std::env::home_dir()
        && home.join(HOLD).exists()
        && let rest = home.join("share/sandyard/yards/.tmp-yard-1")
        && rest.exists()
    {
        let lock = rest.join(".lock").into_os_string().into_string().unwrap();
        unlink(std::ffi::CString::new(lock).unwrap().as_ptr());
        fs::write(home.join(HELD), "").unwrap();
        std::thread::sleep(PATIENCE);
    }
    unlink(path)
}

#[test]
fn nothing_is_called_deleted_that_is_still_there() {
    let Some(lab) = Lab::new() else { return };
    let rest = lab.paths().yards_dir.join(".tmp-yard-1");
    for is_ctrl_c in [true, false] {
        fs::write(lab.base.join(HOLD), "").unwrap();
        let mut window = Window::new(24, 80);
        let sign_in = "mkdir ~/.claude; echo false > ~/.claude/.credentials.json; exit 7";
        let mut launcher = window.start(&mut run(&lab, &["--rm"], &["/bin/sh", "-c", sign_in]));
        let held = lab.base.join(HELD);
        until("the deletion has begun", PATIENCE, || held.exists());
        match is_ctrl_c {
            true => window.type_in("\x03"),
            false => {
                let unit = question(launcher.0.id());
                signal_unit("--signal=KILL", &unit);
            }
        }
        assert_eq!(launcher.end().code(), Some(7));
        while window.look(50) {}
        let shown = window.shown();
        assert!(
            shown.contains("The yard yard-1 may already be deleted."),
            "{shown}"
        );
        assert!(!shown.contains("Deleted the yard"), "{shown}");
        assert!(!shown.contains("stays, because"), "{shown}");
        assert!(rest.join("home/.claude/.credentials.json").exists());
        assert!(!rest.join(".lock").exists());
        assert_eq!(notes(&lab).len(), 2, "the note stays as long as the rest");

        fs::remove_file(lab.base.join(HOLD)).unwrap();
        fs::remove_file(held).unwrap();
        end(lab.sandyard().arg("diff"));
        assert_eq!((lab.yards(), notes(&lab)), (vec![], vec![]));
    }
}

#[test]
fn a_reason_that_nobody_could_read_comes_again() {
    let Some(lab) = Lab::new() else { return };
    let mut launcher = started(&lab, &["--rm"], "echo work > new");
    drop(launcher.stderr.take());
    wait(launcher);
    assert!(ended(&lab).2.unwrap().contains("new and not committed"));
    assert_eq!(notes(&lab).len(), 2);
    // A tool that asks for a result and throws away what it says beside uses up nothing.
    let result = ["result", "--json", "--yard", "yard-1"];
    let (_, _, err) = end(lab.sandyard().args(result));
    assert!(!err.contains("stays, because"), "{err}");
    assert_eq!(notes(&lab).len(), 2);
    let (_, _, err) = end(lab.sandyard().args(["diff", "--yard", "yard-1"]));
    stays(&lab, "yard-1", &err, "1 file new and not committed");
}

#[test]
fn a_run_that_another_terminal_takes_over_keeps_its_yard() {
    let Some(owner) = Owner::new() else { return };
    let (mut first, second) = (Window::new(24, 80), Window::new(24, 80));
    let mut launcher = first.start(&mut owner.run(&["--rm", "--", "/bin/sh", "-c", WAITS]));
    first.read_to("ready\r\n");
    let mut attach = second.start(owner.sandyard().arg("attach"));
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    while first.look(50) {}
    let shown = first.shown();
    let goes_on = "The yard yard-1 stays after the run";
    assert!(shown.contains(goes_on), "{shown}");
    fs::write(owner.home("yard-1").join("done"), "").unwrap();
    assert_eq!(attach.end().code(), Some(0));
    owner.nothing_is_left_soon();
    let (_, _, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    stays(&owner, "yard-1", &err, NOBODY);
}

#[test]
fn an_agent_without_a_sign_in_hears_that_an_old_one_does_not_help() {
    let Some(owner) = Owner::new() else { return };
    owner.program("tools/claude", "#!/bin/sh\ntouch ~/ran\n");
    owner.rules(&format!("tool_dirs = [{:?}]\n", owner.base.join("tools")));
    let (code, _, err) = end(&mut owner.run(&["--rm", "claude"]));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: sign-in-required\n"), "{err}");
    assert!(err.contains("With `--rm` every run begins"), "{err}");
    assert_eq!((owner.yards(), notes(&owner)), (vec![], vec![]));
}

/// After a sudden end of the computer, nobody has given the yard its name or cleaned up.
#[test]
fn a_yard_that_never_got_its_name_is_deleted_as_any_other() {
    let Some(lab) = Lab::new() else { return };
    let work = "echo work > new; mkdir -p ~/.claude; echo false > ~/.claude/.credentials.json";
    let (_, _, err) = end(&mut script(&lab, &["--rm"], work));
    stays(&lab, "yard-1", &err, "new and not committed");
    let yards = lab.paths().yards_dir;
    let (yard, first) = (yards.join("yard-1"), yards.join(".tmp-yard-1"));
    let before = files(&yard);
    let delete = |option: &[&str]| {
        fs::rename(&yard, &first).unwrap();
        fs::write(first.join("entered"), "").unwrap();
        let mut delete = lab.sandyard();
        let (code, out, err) = end(delete.args(["delete", "--yard", "yard-1"]).args(option));
        let err = out + &err;
        println!("{option:?}: {err}");
        assert!(!err.contains("rest of the yard"), "{err}");
        assert!(!err.contains("Nothing was changed."), "{err}");
        (code, err)
    };
    let (code, out) = delete(&["--dry-run", "--json"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}");
    let json: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/preview.json")).unwrap();
    assert!(jsonschema::is_valid(&schema, &json), "{json}");
    assert_eq!(json["data"]["named_first"], true);
    let said = json["error"]["message"].as_str().unwrap();
    assert!(said.contains("Nothing else was changed."), "{said}");
    for option in [&["--dry-run"][..], &[]] {
        let (code, err) = delete(option);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains("refused: uncommitted-work\n"), "{err}");
        assert!(err.contains("It has its name now."), "{err}");
        assert!(!err.contains("Deleted"), "{err}");
        assert_eq!(lab.yards(), ["yard-1"]);
        assert_eq!(files(&yard), before);
    }
    let (code, err) = delete(&["--force"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("Deleted the yard yard-1,"), "{err}");
    assert_eq!(lab.yards(), [""; 0]);
}
