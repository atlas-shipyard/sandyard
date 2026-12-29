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
        ("sandyard delete ", format!(" --yard {yard}")),
    ] {
        let is_it = |line: &str| line.contains(command) && line.ends_with(&end);
        assert!(text.lines().any(is_it), "{command}: {err}");
    }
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
            "1 commit not landed",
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
    launcher.wait().unwrap();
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
    let before = files(&lab.paths().yards_dir.join("yard-1"));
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
    assert_eq!(files(&lab.paths().yards_dir.join("yard-1")), before);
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
    systemctl(&["kill", "--signal=STOP", &unit]);
    window.type_in("\x03\x03");
    assert_eq!(launcher.end().code(), Some(7));
    while window.look(50) {}
    let reason = "you ended the last look at it with Ctrl-C";
    stays(&owner, "yard-1", &window.shown(), reason);
    assert_eq!(property(&unit, "LoadState"), "not-found");
    let (_, _, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    assert!(!err.contains("stays"), "{err}");
}

fn systemctl(words: &[&str]) {
    let mut command = Command::new("/usr/bin/systemctl");
    assert!(
        command
            .arg("--user")
            .args(words)
            .status()
            .unwrap()
            .success()
    );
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
    systemctl(&["kill", "--signal=STOP", &unit]);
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
    // SAFETY: the caller gives a live text.
    let unlink =
        |path: *const libc::c_char| unsafe { libc::syscall(libc::SYS_unlink, path) as libc::c_int };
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
                systemctl(&["kill", "--signal=KILL", &unit]);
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
