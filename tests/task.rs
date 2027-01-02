//! `sandyard task`: a program waits for a run, and the run stops with it. With the real service and
//! whole yards. No agent program is needed for this, any command does.

mod helpers;
#[path = "receivers/mod.rs"]
mod receivers;

use helpers::{
    failpoints::{self, git, kill, processes, signal, until},
    git::with_no_auto_maintenance_sh,
    owner::{Owner, connected_input, end, go_on, pause, property, reset, service_has_ended, unit},
};
use receivers::{Harness, parse_and_validate_single_report};
use sandyard::log::read_run_log;
use sandyard::task::MAX_OUTPUT_BYTES;
use sandyard::task::report::{
    EXIT_COMMAND_FAILED, EXIT_LIMIT, EXIT_NOT_KNOWN, EXIT_NOT_STARTED, EXIT_STOPPED,
    EXIT_WITH_COMMITS, EXIT_WITHOUT_COMMITS, LimitKind, OtherYards, TaskEnd, TaskReport,
};
use sandyard::types::{EndReason, LogEvent};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{ErrorKind, Seek, Write},
    net::{SocketAddr, TcpStream},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread::sleep,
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

/// From what the caller does until nothing is left, as seen from outside.
const PROMISE: Duration = Duration::from_secs(30);
/// For a whole start on a busy computer.
const PATIENCE: Duration = Duration::from_secs(90);
/// Nobody changes it in these tests, so that a caller that lets go too early shows.
const LET_GO: u64 = 10;

/// Two programs that no polite signal ends. The first one has an open port, saves a file in the copy
/// and counts its steps. It ends when somebody makes `~/finish`, and the second one never does.
const STUBBORN: &str = "
import os, signal, socket, time
for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
    signal.signal(s, signal.SIG_IGN)
home = os.environ['HOME']
if os.fork() == 0:
    os.setsid()
    while True:
        time.sleep(1)
server = socket.create_server(('0.0.0.0', 3000))
with open('saved', 'w') as f:
    f.write('work')
step = 0
while not os.path.exists(home + '/finish'):
    step += 1
    with open(home + '/step.new', 'w') as f:
        f.write(str(step))
    os.rename(home + '/step.new', home + '/step')
    time.sleep(0.05)
";

const YARD: &str = "yard-1";

/// `sandyard task` with small limits.
fn task(owner: &Owner, limit: &str, words: &[&str]) -> Command {
    let mut command = owner.sandyard();
    command.args(["task", "--memory", "512M", "--max-processes", "128"]);
    command.args(["--cpus", "1.5", "--time-limit", limit]);
    command.args(words).stdin(Stdio::null());
    command
}

fn stubborn(owner: &Owner, limit: &str, words: &[&str]) -> Command {
    let command = ["--", "/usr/bin/python3", "-c", STUBBORN];
    task(owner, limit, &[words, &command].concat())
}

/// Only the request for the service is too large to write. Nothing has asked it to start.
#[test]
fn an_unwritable_start_spec_is_a_definite_refusal() {
    let Some(owner) = Owner::new() else { return };
    let large = "x".repeat(80 * 1024);
    let words = ["--yard", YARD, "--", "/usr/bin/true", &large];
    let command = task(&owner, "120s", &words);
    let mut limited = Command::new("/usr/bin/bash");
    limited
        .env_clear()
        .envs(
            command
                .get_envs()
                .filter_map(|(key, value)| Some((key, value?))),
        )
        .current_dir(command.get_current_dir().unwrap())
        .stdin(Stdio::null())
        .args(["-c", "trap '' XFSZ; ulimit -f 64; exec \"$0\" \"$@\""])
        .arg(command.get_program())
        .args(command.get_args());
    let (code, out, err) = end(&mut limited);
    let refused = report(&out);
    assert_eq!(refused.end, TaskEnd::NotStarted, "{out}{err}");
    assert_eq!(code, Some(EXIT_NOT_STARTED));
    assert_eq!(refused.run, None);
    assert_eq!(refused.yard.unwrap().as_str(), YARD);
    assert!(
        without_start_wait(&err).starts_with("sandyard: refused: unsafe-folder\n"),
        "{err}"
    );
    assert!(owner.runs().is_empty());
    owner.nothing_is_left();

    let (code, out, err) = end(&mut task(&owner, "120s", &words));
    assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err}");
    let started = report(&out);
    assert_eq!(started.end, TaskEnd::WithoutCommits);
    assert!(started.run.is_some());
    owner.nothing_is_left();
}

/// A program that waits for its run.
struct Caller {
    child: Child,
    began: Instant,
    out: File,
    err: File,
}

impl Caller {
    /// In a process group of its own, as a shell or an IDE does it.
    fn start(command: &mut Command) -> Self {
        let (out, err) = (tempfile::tempfile().unwrap(), tempfile::tempfile().unwrap());
        command.process_group(0);
        command.stdout(out.try_clone().unwrap());
        command.stderr(err.try_clone().unwrap());
        let (began, child) = (Instant::now(), command.spawn().unwrap());
        Self {
            child,
            began,
            out,
            err,
        }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn text(mut file: &File) -> String {
        file.rewind().unwrap();
        std::io::read_to_string(file).unwrap()
    }

    fn said(&self) -> String {
        Self::text(&self.out)
    }

    fn end(&mut self) -> ExitStatus {
        let mut status = None;
        until("the caller has ended", PATIENCE, || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("out: {}\nerr: {}", self.said(), Self::text(&self.err));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every run that has a file of its own, also one that has only begun.
fn living(owner: &Owner) -> BTreeSet<String> {
    let files = owner.run_files().into_iter();
    files
        .filter_map(|name| Some(name.split_once('.')?.0.to_owned()))
        .filter(|name| !name.is_empty())
        .collect()
}

/// The name of the run that began after `known`.
fn new_run(owner: &Owner, known: &BTreeSet<String>) -> String {
    let mut run = None;
    until("the run has a name", PATIENCE, || {
        run = living(owner).difference(known).next().cloned();
        run.is_some()
    });
    run.unwrap()
}

fn step(owner: &Owner, yard: &str) -> u32 {
    let text = fs::read_to_string(owner.home(yard).join("step"));
    text.map_or(0, |text| text.parse().unwrap())
}

fn goes_on(owner: &Owner, yard: &str) {
    let now = step(owner, yard);
    until("the task goes on", PATIENCE, || step(owner, yard) > now + 3);
}

fn copy_of(owner: &Owner, yard: &str) -> PathBuf {
    let copies = owner.paths().yards_dir.join(yard);
    let mut found = Vec::new();
    let mut folders = vec![copies];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap().flatten() {
            if !entry.file_type().unwrap().is_dir() || entry.file_name() == "home" {
                continue;
            }
            match entry.path().join(".git").exists() {
                true => found.push(entry.path()),
                false => folders.push(entry.path()),
            }
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

fn ls_validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(include_str!("../docs/schema/ls.json")).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn listed(owner: &Owner) -> Vec<Value> {
    let (code, out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, &*err), (Some(0), ""));
    let list: Value = serde_json::from_str(&out).unwrap();
    let validator = ls_validator();
    let errors: Vec<_> = validator.iter_errors(&list).collect();
    assert!(
        errors.is_empty(),
        "ls --json failed schema validation: {errors:?}\n{out}"
    );
    list["yards"].as_array().unwrap().clone()
}

fn entry(owner: &Owner, yard: &str) -> Value {
    let all = listed(owner);
    let found = all.iter().find(|entry| entry["yard"] == yard);
    found.unwrap_or_else(|| panic!("{all:?}")).clone()
}

/// The port of this computer that leads to the open port of the yard.
fn port(owner: &Owner, yard: &str) -> u16 {
    let ports = &entry(owner, yard)["ports"];
    ports[0]["host_port"].as_u64().expect("an open port") as u16
}

/// The programs here take no connection, so after many of these the next one waits in vain. Then the port
/// is still open.
fn is_open(port: u16) -> bool {
    let there = SocketAddr::from(([127, 0, 0, 1], port));
    match TcpStream::connect_timeout(&there, Duration::from_millis(200)) {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::TimedOut,
    }
}

/// What the caller, or somebody else, does to end the task.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Act {
    Int,
    Quit,
    Term,
    Hup,
    /// To every program of the group, as Ctrl-C in a shell or an IDE that closes.
    Group,
    /// As a careless program: it waits only 0.2 seconds.
    TermAndKill,
    /// The whole group is killed as soon as the signal has arrived. An order that needs one more
    /// program would never get out.
    TermAndKillAtOnce,
    /// As [`Act::TermAndKill`] from `timeout -k`, which runs this command from its beginning.
    Timeout,
    Stop,
}

const ALL: [Act; 9] = [
    Act::Int,
    Act::Quit,
    Act::Term,
    Act::Hup,
    Act::Group,
    Act::TermAndKill,
    Act::TermAndKillAtOnce,
    Act::Timeout,
    Act::Stop,
];

const CARELESS: Duration = Duration::from_millis(200);

/// Whether a `SIGTERM` still waits for this process.
fn waits_for_it(pid: i32) -> bool {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mut sets = status.lines().filter_map(|line| line.split_once("Pnd:"));
    sets.any(|(_, set)| {
        let set = u64::from_str_radix(set.trim(), 16).unwrap();
        set & (1 << (libc::SIGTERM - 1)) != 0
    })
}

/// `timeout -k 0.2 SECS` around this command.
fn with_timeout(command: &Command, secs: u64) -> Command {
    let mut outer = Command::new("/usr/bin/timeout");
    outer.args(["-k", "0.2", &secs.to_string()]);
    outer.arg(command.get_program()).args(command.get_args());
    outer.env_clear();
    outer.envs(command.get_envs().filter_map(|(k, v)| Some((k, v?))));
    outer.current_dir(command.get_current_dir().unwrap());
    outer.stdin(Stdio::null());
    outer
}

impl Act {
    /// Returns when the caller did it.
    fn on(self, owner: &Owner, caller: &mut Caller, secs: u64, run: &str) -> Instant {
        let now = Instant::now();
        let pid = caller.pid();
        match self {
            Act::Int => signal(pid, libc::SIGINT),
            Act::Quit => signal(pid, libc::SIGQUIT),
            Act::Term => signal(pid, libc::SIGTERM),
            Act::Hup => signal(pid, libc::SIGHUP),
            // SAFETY: the group belongs to this test, see `Caller::start`.
            Act::Group => assert_eq!(unsafe { libc::kill(-pid, libc::SIGINT) }, 0),
            Act::TermAndKill => {
                signal(pid, libc::SIGTERM);
                sleep(CARELESS);
                kill(pid);
            }
            Act::TermAndKillAtOnce => {
                signal(pid, libc::SIGTERM);
                until("the signal has arrived", PATIENCE, || !waits_for_it(pid));
                sleep(Duration::from_millis(1));
                // SAFETY: the group belongs to this test, see `Caller::start`.
                assert_eq!(unsafe { libc::kill(-pid, libc::SIGKILL) }, 0);
            }
            Act::Timeout => {
                let fires = caller.began + Duration::from_secs(secs);
                assert!(now < fires, "the task was not ready in time");
                caller.end();
                return fires;
            }
            Act::Stop => {
                let mut stop = owner.sandyard();
                stop.args(["stop", "--run", run]);
                stop.stdout(Stdio::null()).stderr(Stdio::null());
                let mut stop = stop.spawn().unwrap();
                std::thread::spawn(move || stop.wait());
                sleep(Duration::from_millis(500));
            }
        }
        now
    }

    /// Whether the caller can still say how the run has ended.
    fn leaves_time(self) -> bool {
        !matches!(
            self,
            Act::TermAndKill | Act::TermAndKillAtOnce | Act::Timeout
        )
    }
}

/// What still works for the run, seen from outside. When its caller is dead, two notes about the end
/// stay for the next command of the owner, as after every run without a launcher: that systemd says
/// `failed`, and the record of the start. See [`the_next_task_leaves_nothing`].
fn left(owner: &Owner, run: &str, port: Option<u16>) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    left.extend(processes(&unit(run)).into_iter().map(|(_, line)| line));
    let note = format!("{run}.spec.stage");
    let files = owner.run_files().into_iter();
    left.extend(files.filter(|name| name.starts_with(run) && *name != note));
    let state = property(&unit(run), "ActiveState");
    if !["inactive", "failed"].contains(&&*state) {
        left.push(state);
    }
    left.extend(
        port.filter(|port| is_open(*port))
            .map(|port| port.to_string()),
    );
    left
}

/// The next task takes the last notes away, and nothing at all is left then.
fn the_next_task_leaves_nothing(owner: &Owner) {
    owner.fail("");
    let words = ["--yard", "last", "--", "/usr/bin/true"];
    let (code, out, err) = end(&mut task(owner, "120s", &words));
    assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err}");
    let rep = report(&out);
    assert_eq!(rep.end, TaskEnd::WithoutCommits, "{rep:?}");
    owner.nothing_is_left();
}

/// Waits for that and returns how long it took.
fn proof(owner: &Owner, run: &str, port: Option<u16>, since: Instant) -> Duration {
    let limit = Instant::now() + PATIENCE;
    loop {
        let left = left(owner, run, port);
        if left.is_empty() {
            return since.elapsed();
        }
        assert!(Instant::now() < limit, "{run} still has {left:?}");
        sleep(Duration::from_millis(10));
    }
}

fn report(out: &str) -> TaskReport {
    parse_and_validate_single_report(out)
}

/// Where the run is when the caller acts.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Moment {
    /// Held after this step of the start.
    Start(&'static str),
    Working,
    /// The command has ended by itself, and the yard is still there.
    End,
}

/// A task of [`STUBBORN`] in a yard of its own, at this moment.
fn bring_to(
    owner: &Owner,
    moment: Moment,
    act: Act,
    limit: &str,
) -> (Caller, u64, String, Option<u16>) {
    let hold = match moment {
        Moment::Start(step) => format!("hold {step}"),
        Moment::Working => String::new(),
        Moment::End => "hold StopWall".to_owned(),
    };
    owner.fail(&hold);
    // A hold ends by itself after 20 seconds.
    let secs = 15;
    let known = living(owner);
    let mut command = stubborn(owner, limit, &["--yard", YARD, "-p", "3000"]);
    if act == Act::Timeout {
        command = with_timeout(&command, secs);
    }
    let caller = Caller::start(&mut command);
    let run = new_run(owner, &known);
    let mut open = None;
    if let Moment::Start(_) = moment {
        owner.until_held();
        return (caller, secs, run, open);
    }
    let finish = owner.home(YARD).join("finish");
    until("the command works", PATIENCE, || step(owner, YARD) > 0);
    let number = port(owner, YARD);
    assert!(is_open(number));
    open = Some(number);
    if moment == Moment::End {
        fs::write(finish, "").unwrap();
        owner.until_held();
    }
    (caller, secs, run, open)
}

fn stops_with_the_caller(owner: Option<Owner>, moments: &[Moment]) {
    let Some(owner) = owner else { return };
    // The second task goes on through all of this.
    let mut other = Caller::start(&mut stubborn(&owner, "1h", &["--yard", "other"]));
    until("the other task works", PATIENCE, || {
        step(&owner, "other") > 0
    });
    let other_run = entry(&owner, "other")["run"].as_str().unwrap().to_owned();

    for &moment in moments {
        for act in ALL {
            let what = format!("{act:?} at {moment:?}");
            for old in ["step", "finish"] {
                let _ = fs::remove_file(owner.home(YARD).join(old));
            }
            let (mut caller, secs, run, open) = bring_to(&owner, moment, act, "600s");
            let since = act.on(&owner, &mut caller, secs, &run);
            owner.release();
            let took = proof(&owner, &run, open, since);
            println!("{what}: {took:?}");
            assert!(took < PROMISE, "{what}: {took:?}");
            assert!(!owner.hold_ran_out(), "{what}: the hold ended by itself");

            let status = caller.end();
            let out = caller.said();
            if act.leaves_time() {
                assert!(status.code().is_some(), "{what}: {status}");
                let rep = report(&out);
                assert_eq!(rep.run.as_ref().map(|r| r.as_str()), Some(&*run), "{what}");
                assert_eq!(status.code(), Some(rep.end.exit_code()), "{what}: {rep:?}");
                match moment {
                    Moment::End => {
                        assert_eq!(rep.end, TaskEnd::WithoutCommits, "{what}: {rep:?}");
                        assert_eq!(rep.exit_code, Some(0), "{what}: {rep:?}");
                    }
                    _ => {
                        assert_eq!(rep.end, TaskEnd::Stopped, "{what}: {rep:?}");
                        assert_eq!(status.code(), Some(EXIT_STOPPED), "{what}");
                    }
                }
            } else if moment != Moment::End {
                assert!(!out.contains("\"with-commits\""), "{what}: {out}");
            }
            match moment {
                Moment::Start(_) => (),
                Moment::Working => {
                    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
                }
                Moment::End => {
                    assert_eq!(owner.end_in_log(&run), (EndReason::CommandExited, Some(0)));
                }
            }
            if !matches!(moment, Moment::Start(_)) {
                let saved = copy_of(&owner, YARD).join("saved");
                assert_eq!(fs::read_to_string(saved).unwrap(), "work", "{what}");
            }
            goes_on(&owner, "other");
        }
    }
    let list = entry(&owner, "other");
    assert_eq!(list["run"], *other_run);
    assert_eq!(list["nobody_waits"], false);
    fs::write(owner.home("other").join("finish"), "").unwrap();
    assert_eq!(other.end().code(), Some(EXIT_WITHOUT_COMMITS));
    let rep = report(&other.said());
    assert_eq!(rep.run.as_ref().map(|r| r.as_str()), Some(&*other_run));
    assert_eq!(rep.end, TaskEnd::WithoutCommits);
    assert_eq!(rep.exit_code, Some(0));
    the_next_task_leaves_nothing(&owner);
}

#[test]
fn a_task_stops_with_its_caller_while_it_starts() {
    let steps = [Moment::Start("Copy"), Moment::Start("Helper")];
    stops_with_the_caller(Owner::with_patience(LET_GO), &steps);
}

#[test]
fn a_task_stops_with_its_caller_while_it_works() {
    stops_with_the_caller(Owner::new(), &[Moment::Working]);
}

#[test]
fn a_task_stops_with_its_caller_at_its_end() {
    stops_with_the_caller(Owner::with_patience(LET_GO), &[Moment::End]);
}

/// From the first moment of the program on, also before its service exists and while systemd makes it.
#[test]
fn a_signal_at_any_time_of_the_start_leaves_nothing() {
    let Some(owner) = Owner::new() else { return };
    let (mut before, mut with_report) = (0, 0);
    let signals = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
    let pauses = [5, 30, 80, 150, 250, 400, 600, 900, 1300, 2000, 3000, 6000];
    for (pause, number) in pauses.into_iter().zip(signals.into_iter().cycle()) {
        let mut caller = Caller::start(&mut stubborn(&owner, "600s", &["--yard", YARD]));
        sleep(Duration::from_millis(pause));
        let since = Instant::now();
        // SAFETY: the group belongs to this test, see `Caller::start`.
        assert_eq!(unsafe { libc::kill(-caller.pid(), number) }, 0);
        let status = caller.end();
        let out = caller.said();
        println!("signal {number} after {pause} ms: {status}, {out:?}");
        assert_ne!(status.code(), Some(0));
        assert!(!out.contains("\"with-commits\""), "{out}");
        before += u32::from(status.signal() == Some(number));
        with_report += u32::from(out.contains("\"end\":\"stopped\""));
        until("nothing is left", PATIENCE, || {
            living(&owner).is_empty() && owner.run_files().is_empty()
        });
        assert!(since.elapsed() < PROMISE, "{:?}", since.elapsed());
        for run in owner.runs() {
            proof(&owner, &run, None, since);
        }
    }
    // A signal before the service can leave a yard without a name, as with `sandyard run`.
    the_next_task_leaves_nothing(&owner);
    assert!(before > 0, "no signal came before the service");
    assert!(with_report > 0, "no signal came after the service");
}

/// The caller can say nothing any more. The run goes on, everybody can see that, and its limit ends it.
fn killed_at_once(moment: Moment) {
    let Some(owner) = Owner::with_patience(LET_GO) else {
        return;
    };
    let (mut caller, _, run, open) = bring_to(&owner, moment, Act::Term, "45s");
    let began = caller.began;
    let mark = owner.paths().runtime_dir.join(format!("{run}.alone"));
    let list = listed(&owner);
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["nobody_waits"], false);
    assert!(!mark.exists());

    let killed = Instant::now();
    kill(caller.pid());
    until("the mark is there", Duration::from_secs(5), || {
        mark.exists()
    });
    println!("{moment:?}: the mark after {:?}", killed.elapsed());
    // The step is still held, so nobody but the thread of the terminal can have made it.
    let list = listed(&owner);
    assert_eq!(list[0]["nobody_waits"], true, "{list:?}");
    assert_eq!(list[0]["run"], *run, "{list:?}");
    let (code, table, _) = end(owner.sandyard().arg("ls"));
    assert_eq!(code, Some(0));
    assert!(
        table.contains("running, but nobody waits for it"),
        "{table}"
    );
    assert!(!owner.hold_ran_out(), "the hold ended by itself");
    owner.release();
    assert_eq!(caller.end().signal(), Some(libc::SIGKILL));

    if moment != Moment::End {
        until("the command works", PATIENCE, || step(&owner, YARD) > 0);
        goes_on(&owner, YARD);
        assert_eq!(entry(&owner, YARD)["nobody_waits"], true);
    }
    proof(&owner, &run, open, killed);
    let took = began.elapsed();
    println!("{moment:?}: over after {took:?}");
    let expected = match moment {
        Moment::End => (EndReason::CommandExited, Some(0)),
        _ => {
            assert!(took > Duration::from_secs(40), "{took:?}");
            // Later than that, systemd would have ended it and not the supervisor.
            assert!(took < Duration::from_secs(60), "{took:?}");
            (EndReason::TimeLimitExceeded, None)
        }
    };
    assert_eq!(owner.end_in_log(&run), expected);
    assert_eq!(caller.said(), "");
    let saved = copy_of(&owner, YARD).join("saved");
    assert_eq!(fs::read_to_string(saved).unwrap(), "work");
    assert_eq!(entry(&owner, YARD)["nobody_waits"], false);
    the_next_task_leaves_nothing(&owner);
}

#[test]
fn a_killed_caller_leaves_a_mark_while_the_copy_is_made() {
    killed_at_once(Moment::Start("Copy"));
}

#[test]
fn a_killed_caller_leaves_a_mark_before_the_command_begins() {
    killed_at_once(Moment::Start("Helper"));
}

#[test]
fn a_killed_caller_leaves_a_mark_while_the_command_works() {
    killed_at_once(Moment::Working);
}

#[test]
fn a_killed_caller_leaves_a_mark_at_the_end() {
    killed_at_once(Moment::End);
}

/// A caller that stood still for too long gets no more output, and nothing of it is shown anyway. It
/// still hears the exit code of the command, whether it wakes up before the end or after it.
#[test]
fn a_caller_that_stood_still_hears_the_exit_code() {
    let Some(owner) = Owner::with_patience(LET_GO) else {
        return;
    };
    let was_dropped = |run: &str| {
        let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let events = read_run_log(&log).unwrap().events;
        events.iter().any(|event| {
            matches!(event, LogEvent::Problem { message, .. }
                if message.starts_with("Nobody took the output of the command any more"))
        })
    };
    let finish = owner.home(YARD).join("finish");
    for (code, wakes_first) in [(0, false), (7, false), (0, true), (7, true)] {
        let what = format!("code {code}, wakes first: {wakes_first}");
        let _ = fs::remove_file(&finish);
        // The command begins only when it has the end of its input. A caller that stops before it has sent
        // that has given a part, and then the run is stopped, see the test after this one.
        let script = format!(
            "cat; touch ~/begun; until test -e ~/finish; do head -c 65536 /dev/zero; sleep 0.01; done; \
             exit {code}"
        );
        let words = ["--yard", YARD, "--", "/bin/sh", "-c", &script];
        let known = living(&owner);
        let mut caller = Caller::start(&mut task(&owner, "600s", &words));
        let run = new_run(&owner, &known);
        let begun = owner.home(YARD).join("begun");
        until("the command works", PATIENCE, || begun.exists());
        fs::remove_file(begun).unwrap();

        // Allow for filling the pipes and scheduling, separately from the
        // much longer wait for a whole start.
        let limit = Duration::from_secs(LET_GO + 10);
        let stopped = Instant::now();
        pause(caller.pid());
        until("the output is dropped", limit, || was_dropped(&run));
        assert!(
            stopped.elapsed() <= limit,
            "output dropped too late: {what}"
        );
        let lock = File::open(owner.paths().yards_dir.join(YARD).join(".lock")).unwrap();
        assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
        if wakes_first {
            signal(caller.pid(), libc::SIGCONT);
            // Long enough to see that the supervisor has let go.
            sleep(Duration::from_secs(1));
            assert!(caller.child.try_wait().unwrap().is_none(), "{what}");
        }
        fs::write(&finish, "").unwrap();
        if !wakes_first {
            proof(&owner, &run, None, Instant::now());
            lock.try_lock()
                .expect("yard still locked with caller stopped");
            drop(lock);
            signal(caller.pid(), libc::SIGCONT);
        }
        let status = caller.end();
        assert_eq!(
            owner.end_in_log(&run),
            (EndReason::CommandExited, Some(code)),
            "{what}"
        );
        let out = caller.said();
        let rep = report(&out);
        let expected_end = if code == 0 {
            TaskEnd::WithoutCommits
        } else {
            TaskEnd::CommandFailed
        };
        assert_eq!(rep.run.as_ref().map(|r| r.as_str()), Some(&*run), "{what}");
        assert_eq!(rep.end, expected_end, "{what}: {rep:?}");
        assert_eq!(rep.exit_code, Some(code), "{what}: {rep:?}");
        assert_eq!(status.code(), Some(expected_end.exit_code()), "{what}");
    }
    the_next_task_leaves_nothing(&owner);
}

/// Losing output while the waiter sleeps must not turn the first line into the whole input.
#[test]
fn a_paused_waiter_cannot_commit_half_the_input() {
    let Some(owner) = Owner::with_patience(3) else {
        return;
    };
    for yard in ["whole", "part", "closed"] {
        let complete = yard == "whole";
        let script = with_no_auto_maintenance_sh(
            "set -e
             IFS= read -r first
             printf '%s\\n' \"$first\" > received
             if test \"$1\" = whole; then cat >> received; fi
             if test \"$1\" = closed; then exec 0<&-; fi
             touch ~/ready
             until test -e ~/go; do sleep 0.02; done
             head -c 4194304 /dev/zero
             if test \"$1\" = part; then cat >> received; fi
             cp received ~/finished
             git add received
             git -c user.name=a -c user.email=a@example.invalid commit -qm received",
        );
        let words = ["--yard", yard, "--", "/bin/sh", "-c", &script, "sh", yard];
        let known = living(&owner);
        let mut caller = Caller::start(task(&owner, "120s", &words).stdin(Stdio::piped()));
        let mut input = caller.child.stdin.take().unwrap();
        input.write_all(b"first\n").unwrap();
        let run = new_run(&owner, &known);
        let home = owner.home(yard);
        let mut rest = Some(input);
        let mut finish = || rest.take().unwrap().write_all(b"last\n").unwrap();
        if complete {
            finish();
        }
        until("the command has its first line", PATIENCE, || {
            home.join("ready").exists()
        });
        pause(caller.pid());
        if !complete {
            finish();
        }
        fs::write(home.join("go"), "").unwrap();
        proof(&owner, &run, None, Instant::now());
        go_on(caller.pid());
        let status = caller.end();
        let rep = report(&caller.said());
        assert_eq!(rep.run.unwrap().as_str(), run);
        let err = Caller::text(&caller.err);
        if complete {
            assert_eq!(rep.end, TaskEnd::WithCommits);
            assert_eq!(status.code(), Some(EXIT_WITH_COMMITS));
            assert_eq!(rep.commits, Some(1));
            assert_eq!(fs::read(home.join("finished")).unwrap(), b"first\nlast\n");
            assert_eq!(without_start_wait(&err), "");
        } else if yard == "closed" {
            assert_eq!(rep.end, TaskEnd::NotKnown);
            assert_eq!(status.code(), Some(EXIT_NOT_KNOWN));
            assert_eq!((rep.exit_code, rep.commits), (Some(0), Some(1)));
            assert_eq!(fs::read(home.join("finished")).unwrap(), b"first\n");
            assert_eq!(without_start_wait(&err), INPUT_FAILED);
        } else {
            assert_eq!(rep.end, TaskEnd::Stopped);
            assert_eq!(status.code(), Some(EXIT_STOPPED));
            assert_eq!(rep.commits, Some(0));
            assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
            assert!(!home.join("finished").exists());
            assert_eq!(without_start_wait(&err), INPUT_FAILED);
        }
    }
    the_next_task_leaves_nothing(&owner);
}

/// `sandyard stop` ends a run that nobody waits for, with the name that `ls` gives.
#[test]
fn stop_ends_a_run_that_nobody_waits_for() {
    let Some(owner) = Owner::new() else { return };
    let (caller, _, run, open) = bring_to(&owner, Moment::Working, Act::Term, "600s");
    kill(caller.pid());
    until("the mark is there", Duration::from_secs(5), || {
        entry(&owner, YARD)["nobody_waits"] == true
    });
    goes_on(&owner, YARD);
    let since = Instant::now();
    let (code, ..) = end(owner.sandyard().args(["stop", "--run", &run]));
    assert_eq!(code, Some(0));
    let took = proof(&owner, &run, open, since);
    assert!(took < PROMISE, "{took:?}");
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    owner.nothing_is_left();
}

/// The control: the third kind of run changes nothing for the second one.
#[test]
fn an_unattended_run_still_goes_on_without_its_caller() {
    let Some(owner) = Owner::new() else { return };
    let words = ["--unattended", "--yard", YARD, "-p", "3000", "--"];
    let command = ["/usr/bin/python3", "-c", STUBBORN];
    let mut caller = Caller::start(&mut owner.run(&[&words[..], &command].concat()));
    let run = new_run(&owner, &BTreeSet::new());
    until("the command works", PATIENCE, || step(&owner, YARD) > 0);
    let open = port(&owner, YARD);
    kill(caller.pid());
    caller.end();
    goes_on(&owner, YARD);
    let list = entry(&owner, YARD);
    assert_eq!(
        (&list["state"], &list["run"]),
        (&"running".into(), &run.clone().into())
    );
    assert_eq!(list["nobody_waits"], false);
    let since = Instant::now();
    let (code, ..) = end(owner.sandyard().arg("stop"));
    assert_eq!(code, Some(0));
    proof(&owner, &run, Some(open), since);
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    let saved = copy_of(&owner, YARD).join("saved");
    assert_eq!(fs::read_to_string(saved).unwrap(), "work");
    owner.nothing_is_left();
}

/// The pipes that this process has open: the number of the pipe, and whether it can write.
fn pipes(pid: i32) -> Vec<(PathBuf, bool)> {
    let Ok(all) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let one = |fd: fs::DirEntry| {
        let pipe = fs::read_link(fd.path()).ok()?;
        pipe.to_str()?.strip_prefix("pipe:")?;
        let info = format!("/proc/{pid}/fdinfo/{}", fd.file_name().to_str()?);
        let info = fs::read_to_string(info).ok()?;
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
        let flags = i32::from_str_radix(flags.trim(), 8).ok()?;
        Some((pipe, flags & libc::O_ACCMODE != libc::O_RDONLY))
    };
    all.flatten().filter_map(one).collect()
}

/// The order to stop does not wait behind the text of the task, and only the caller can give it.
#[test]
fn a_stop_overtakes_a_long_text_that_nobody_reads() {
    let Some(owner) = Owner::new() else { return };
    let (text, mut feed) = std::io::pipe().unwrap();
    let mut command = stubborn(&owner, "600s", &["--yard", YARD]);
    let mut caller = Caller::start(command.stdin(text));
    drop(command);
    let text = std::thread::spawn(move || {
        let piece = [b'x'; 65536];
        let mut written = 0;
        while written < 64 * piece.len() && feed.write_all(&piece).is_ok() {
            written += piece.len();
        }
        written
    });
    let run = new_run(&owner, &BTreeSet::new());
    until("the command works", PATIENCE, || step(&owner, YARD) > 0);
    // Everything between here and the command is full now.
    sleep(Duration::from_secs(2));
    assert!(!text.is_finished(), "somebody has read all of the text");

    let mine = pipes(caller.pid());
    let service = processes(&unit(&run));
    let role = |(pid, line): &(i32, String)| line.contains("internal-supervisor").then_some(*pid);
    let supervisor = service.iter().find_map(role).expect("the supervisor");
    let heard = pipes(supervisor);
    let shared =
        |(pipe, writes): &&(PathBuf, bool)| *writes && heard.contains(&(pipe.clone(), false));
    let lines: Vec<_> = mine.iter().filter(shared).collect();
    assert_eq!(lines.len(), 1, "{mine:?} {heard:?}");
    let line = &lines[0].0;
    let holds = |pid: &i32| pipes(*pid).iter().any(|(pipe, _)| pipe == line);
    let mut expected = vec![caller.pid(), supervisor];
    expected.sort_unstable();
    // A program that one of the two has just started holds the pipe too, until it runs.
    let only_two_by = Instant::now() + Duration::from_secs(5);
    loop {
        let all = fs::read_dir("/proc").unwrap().flatten();
        let numbers = all.filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
        let mut holders: Vec<i32> = numbers.filter(holds).collect();
        holders.sort_unstable();
        if holders == expected {
            break;
        }
        assert!(
            Instant::now() < only_two_by,
            "the pipe is held by {holders:?} and not by {expected:?}"
        );
        sleep(Duration::from_millis(10));
    }
    assert!(
        !heard.contains(&(line.clone(), true)),
        "the supervisor can write too"
    );

    let since = Instant::now();
    signal(caller.pid(), libc::SIGTERM);
    let took = proof(&owner, &run, None, since);
    println!("with a full input: {took:?}");
    assert!(took < PROMISE, "{took:?}");
    caller.end();
    assert_eq!(report(&caller.said()).end, TaskEnd::Stopped);
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    drop(caller);
    assert!(text.join().unwrap() > 65536);
    owner.nothing_is_left();
}

#[test]
fn task_and_result_agree_on_unfinished_git_work() {
    let Some(owner) = Owner::new() else { return };
    let cases = [
        ("clean", "true", None),
        ("picking", "mkdir .git/sequencer", None),
        ("aside", "git rev-parse HEAD > .git/MERGE_AUTOSTASH", None),
        (
            "looped-autostash",
            "ln -s MERGE_AUTOSTASH .git/MERGE_AUTOSTASH",
            Some("MERGE_AUTOSTASH"),
        ),
        // Git warns when it cannot open sequencer/todo. Both reports then lose the counts.
        (
            "looped-sequencer",
            "ln -s sequencer .git/sequencer",
            Some("sequencer"),
        ),
    ];
    let seen = cases.map(|(yard, script, looped)| {
        let words = ["--yard", yard, "--", "/bin/sh", "-c", script];
        let (code, out, err) = end(&mut task(&owner, "120s", &words));
        assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err}");
        let task = report(&out);
        if let Some(name) = looped {
            let path = copy_of(&owner, yard).join(".git").join(name);
            assert_eq!(
                fs::metadata(path).unwrap_err().raw_os_error(),
                Some(libc::ELOOP)
            );
        }
        let (code, out, err) = end(owner.sandyard().args(["result", "--json", "--yard", yard]));
        assert_eq!(code, Some(0), "{out}{err}");
        let result: Value = serde_json::from_str(&out).unwrap();
        let data = &result["data"];
        assert_eq!(data["run"]["id"], task.run.unwrap().as_str());
        let unfinished = match data.get("not_committed").unwrap() {
            Value::Null => None,
            counts => Some(counts["unfinished"].as_bool().unwrap()),
        };
        (
            task.not_committed.map(|counts| counts.unfinished),
            unfinished,
        )
    });
    owner.nothing_is_left();
    let expected = [Some(false), Some(true), Some(true), Some(true), None];
    assert_eq!(seen, expected.map(|flag| (flag, flag)));
}

/// Compared with plain Git: each task counts only the new commit added after the copy's HEAD before
/// that task began, and commits with a non-zero exit code still report `command-failed`.
#[test]
fn the_start_commit_is_the_one_before_the_command() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let head = |dir: &Path| git(dir, &["rev-parse", "HEAD"]).trim().to_owned();
    let commit = "echo more >> file && git -c maintenance.auto=false -c gc.auto=0 \
                  -c user.name=A -c user.email=a@example.invalid commit -qam more && exit 7";
    let words = ["--yard", YARD, "--", "/bin/sh", "-c", commit];
    let mut before = head(&project);
    for _ in 0..2 {
        let (code, out, err) = end(&mut task(&owner, "120s", &words));
        assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
        let rep = report(&out);
        assert_eq!(rep.end, TaskEnd::CommandFailed);
        assert_eq!(rep.exit_code, Some(7));
        assert_eq!(rep.commits, Some(1));
        assert_eq!(rep.files_changed, Some(1));
        let after = head(&copy_of(&owner, YARD));
        assert_ne!(after, before);
        before = after;
    }
    owner.nothing_is_left();
}

#[test]
fn task_sign_in_names_only_the_agent_even_when_the_project_chose_it() {
    let Some(owner) = Owner::new() else { return };
    let tools = owner.base.join("tools");
    owner.program("tools/claude", "#!/bin/sh\nexit 0\n");
    owner.program("tools/codex", "#!/bin/sh\nexit 0\n");
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    #[cfg(debug_assertions)]
    {
        let project = owner.base.join("project");
        fs::write(project.join(".sandyard.toml"), "preset = \"claude\"\n").unwrap();
        helpers::owner::approve(&owner, &project, sandyard::project_settings::Approval::File);
    }
    for (agent, words) in [
        #[cfg(debug_assertions)]
        ("claude", &["--yard", "private-yard"][..]),
        ("claude", &["--yard", "private-yard", "claude"][..]),
        ("codex", &["codex", "--", "private-prompt"][..]),
    ] {
        let (code, out, err) = end(&mut task(&owner, "60s", words));
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
        let report = parse_and_validate_single_report(&out);
        assert_eq!(report.end, TaskEnd::NotStarted);
        assert_eq!(report.run, None);
        assert_eq!(
            err,
            format!(
                "sandyard: refused: sign-in-required\n\
                 Sign in once in a terminal with `sandyard run {agent}` for the same project and yard.\n"
            )
        );
    }
    owner.nothing_is_left();
}

#[test]
fn task_points_to_the_preview_without_naming_the_model_server() {
    let Some(owner) = Owner::new() else { return };
    let words = ["--model-server", "private-name", "claude"];
    let (code, out, err) = end(&mut task(&owner, "60s", &words));
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert_eq!(
        parse_and_validate_single_report(&out).end,
        TaskEnd::NotStarted
    );
    assert_eq!(
        err,
        "sandyard: refused: invalid-rules\n\
         To see why, use `sandyard run --dry-run` with the same arguments.\n"
    );
    let (code, _, err) = end(owner.sandyard().args(["run", "--dry-run"]).args(words));
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("No model server named `private-name`"),
        "{err}"
    );
    owner.nothing_is_left();
}

#[test]
fn task_points_to_the_start_when_the_preview_hides_the_bad_rule() {
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = [\"*.example\"]\n");
    let words = ["--", "/usr/bin/true"];
    let (code, out, err) = end(&mut task(&owner, "60s", &words));
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert_eq!(
        parse_and_validate_single_report(&out).end,
        TaskEnd::NotStarted
    );
    assert_eq!(
        err,
        "sandyard: refused: invalid-rules\n\
         To see why, use `sandyard run` with the same arguments (this can start the command).\n"
    );
    let (code, _, err) = end(owner.sandyard().args(["run", "--dry-run"]).args(words));
    assert_eq!(code, Some(1), "{err}");
    assert!(!err.contains("Wildcards"), "{err}");
    let (code, _, err) = end(&mut owner.run(&words));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("Wildcards"), "{err}");
    owner.nothing_is_left();
}

/// Words that mean nothing here are refused before anything is made.
#[test]
fn a_task_needs_a_time_limit_and_keeps_its_files() {
    let Some(owner) = Owner::new() else { return };
    let mut without = owner.sandyard();
    let (code, out, err) = end(without
        .args(["task", "--", "/usr/bin/true"])
        .stdin(Stdio::null()));
    assert_ne!(code, Some(0));
    assert!(out.is_empty() && err.contains("--time-limit"), "{out}{err}");
    for word in ["--unattended", "--dry-run", "--detach-keys=ctrl-a"] {
        let (code, out, _) = end(&mut task(&owner, "60s", &[word, "--", "/usr/bin/true"]));
        assert!(code != Some(0) && out.is_empty(), "{word}: {out}");
    }
    let (code, out, err) = end(&mut task(&owner, "60s", &["--rm", "--", "/usr/bin/true"]));
    assert!(code != Some(0) && out.is_empty(), "{out}");
    assert!(err.contains("the files of a task stay"), "{err}");
    assert_eq!(owner.yards(), [""; 0]);
}

/// Every one of a hundred stops has to be over in time, beside two other tasks. It takes long, so it
/// is started alone.
#[test]
#[ignore = "not in ci.yml: only by hand, takes a quarter of an hour, and the times mean something only when nothing else runs"]
fn a_hundred_stops_are_each_over_in_thirty_seconds() {
    let Some(owner) = Owner::with_patience(LET_GO) else {
        return;
    };
    let load = || {
        fs::read_to_string("/proc/loadavg")
            .unwrap()
            .trim()
            .to_owned()
    };
    let mut neighbours = Vec::new();
    for name in ["other-1", "other-2"] {
        neighbours.push(Caller::start(&mut stubborn(
            &owner,
            "2h",
            &["--yard", name],
        )));
        until("the neighbour works", PATIENCE, || step(&owner, name) > 0);
    }
    let moments = [
        Moment::Working,
        Moment::Start("Copy"),
        Moment::Working,
        Moment::Start("Helper"),
        Moment::End,
    ];
    let acts = [
        Act::Term,
        Act::Int,
        Act::TermAndKill,
        Act::Hup,
        Act::Group,
        Act::Stop,
    ];
    let mut slow = Vec::new();
    let mut times = Vec::new();
    for number in 0..100 {
        // Five and six have no common divisor, so every pair comes three times or more.
        let (moment, act) = (moments[number % 5], acts[number % 6]);
        for old in ["step", "finish"] {
            let _ = fs::remove_file(owner.home(YARD).join(old));
        }
        let (mut caller, secs, run, open) = bring_to(&owner, moment, act, "600s");
        let busy = load();
        let since = act.on(&owner, &mut caller, secs, &run);
        owner.release();
        let took = proof(&owner, &run, open, since);
        println!(
            "stop {number}: {act:?} at {moment:?}: {:.2} s, 2 neighbours, load {busy}",
            took.as_secs_f64()
        );
        times.push(took);
        if took >= PROMISE {
            slow.push(number);
        }
        caller.end();
    }
    times.sort_unstable();
    println!("middle {:?}, slowest {:?}", times[50], times[99]);
    for name in ["other-1", "other-2"] {
        goes_on(&owner, name);
        fs::write(owner.home(name).join("finish"), "").unwrap();
    }
    for mut neighbour in neighbours {
        assert_eq!(neighbour.end().code(), Some(EXIT_WITHOUT_COMMITS));
    }
    the_next_task_leaves_nothing(&owner);
    assert_eq!(slow, [0; 0]);
}

// =========================================================================
// K3: Facts-only report (F175), agent output capture (F178), and stand-in
// =========================================================================

fn git_commit_cmd(file: &str, body: &str, msg: &str, extra: &str) -> String {
    format!(
        "printf '%s\\n' '{body}' > '{file}' && \
         git -c maintenance.auto=false -c gc.auto=0 add '{file}' && \
         git -c maintenance.auto=false -c gc.auto=0 -c user.name=A -c user.email=a@example.invalid \
         commit -q -m '{msg}' {extra}"
    )
}

fn task_reads_pipe(owner: &Owner, yard: &str, input: File) {
    let words = ["--yard", yard, "--", "/bin/sh", "-c", "cat > ~/got"];
    let (code, out, err) = end(task(owner, "20s", &words).stdin(input));
    let got = fs::read(owner.home(yard).join("got")).unwrap();
    owner.nothing_is_left();
    assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err} {got:?}");
    assert_eq!(report(&out).end, TaskEnd::WithoutCommits);
    assert_eq!(without_start_wait(&err), "");
    assert_eq!(got, b"prompt\n");
}

#[test]
fn a_task_gets_the_end_of_a_named_pipe_after_its_writer_has_gone() {
    let Some(owner) = Owner::new() else { return };
    let fifo = owner.base.join("fifo");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // Hold both ends while opening the blocking reader, then close the only writer before startup.
    let mut writer = File::options().read(true).write(true).open(&fifo).unwrap();
    let reader = File::open(&fifo).unwrap();
    writer.write_all(b"prompt\n").unwrap();
    drop(writer);
    task_reads_pipe(&owner, "named", reader);
}

#[test]
fn a_task_can_read_an_inherited_pipe_it_cannot_reopen() {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let Some(owner) = Owner::new() else { return };
    for yard in ["ordinary", "inherited"] {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let reader = File::from(OwnedFd::from(reader));
        writer.write_all(b"prompt\n").unwrap();
        drop(writer);
        if yard == "inherited" {
            reader
                .set_permissions(fs::Permissions::from_mode(0o000))
                .unwrap();
            let refused = File::options()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(format!("/proc/self/fd/{}", reader.as_raw_fd()))
                .unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(libc::EACCES));
        }
        task_reads_pipe(&owner, yard, reader);
    }
}

/// An input that cannot be read is no end of input: a command that takes what it has for the whole would
/// report success on a part of its work. The run is stopped, there is one report, and it never says success.
#[test]
fn a_broken_input_stops_the_task_and_is_no_success() {
    let Some(owner) = Owner::new() else { return };
    // It keeps what it has read in its home, and commits only after the end of its input.
    let work = with_no_auto_maintenance_sh(
        "tee \"$HOME/part\" > received && cp received \"$HOME/received\" && git add received && \
         git -c user.name=a -c user.email=a@example.invalid commit -qm received",
    );
    let claude = owner.default_claude(&work);
    let folder = owner.base.join("input-folder");
    fs::create_dir(&folder).unwrap();
    let whole = owner.base.join("whole");
    let text = "all of it\n".repeat(100_000);
    fs::write(&whole, &text).unwrap();
    let plain = ["--yard", "plain", "--", "/bin/sh", "-c", &work];
    for (yard, words) in [
        ("plain", &plain[..]),
        (&*claude, &["claude", "--", "-p", "x"][..]),
    ] {
        let in_home = |name: &str| fs::read_to_string(owner.home(yard).join(name)).ok();
        let ended = |caller: &mut Caller, code: i32| {
            assert_eq!(caller.end().code(), Some(code), "{yard}");
            let report = report(&caller.said());
            assert_eq!(report.yard.as_ref().unwrap().as_str(), yard);
            let run = report.run.as_ref().unwrap().as_str().to_owned();
            let err = without_start_wait(&Caller::text(&caller.err)).to_owned();
            (report, owner.end_in_log(&run), err)
        };
        let is_no_success = |caller: &mut Caller, what: &str| {
            let (report, log, err) = ended(caller, EXIT_STOPPED);
            assert_eq!(report.end, TaskEnd::Stopped, "{what}");
            assert_eq!(report.commits, Some(0), "{what}");
            assert_eq!(log, (EndReason::StoppedByOwner, None), "{what}");
            assert_eq!(err, INPUT_FAILED, "{what}");
            assert_eq!(in_home("received"), None, "{what}");
            owner.nothing_is_left();
        };

        // The first read fails already.
        let mut command = task(&owner, "120s", words);
        command.stdin(File::open(&folder).unwrap());
        is_no_success(&mut Caller::start(&mut command), "a folder");

        // A part has arrived, and then the connection breaks.
        let mut command = task(&owner, "120s", words);
        let mut giver = connected_input(&mut command);
        let mut caller = Caller::start(&mut command);
        giver.write_all(b"a part").unwrap();
        until("the command has the part", PATIENCE, || {
            in_home("part").as_deref() == Some("a part")
        });
        reset(giver);
        is_no_success(&mut caller, "a broken connection");

        // The controls: a whole input arrives, and its end is a real one.
        let mut command = task(&owner, "120s", words);
        command.stdin(File::open(&whole).unwrap());
        let (report, log, err) = ended(&mut Caller::start(&mut command), EXIT_WITH_COMMITS);
        assert_eq!((report.commits, &*err), (Some(1), ""), "{yard}");
        assert_eq!(log, (EndReason::CommandExited, Some(0)));
        assert!(in_home("received").as_ref() == Some(&text), "{yard}");
    }

    // An input that is open only for writing, as GNU `nohup` gives, has nothing to read.
    let words = ["--yard", "plain", "--", "/bin/sh", "-c", "cat; exit 3"];
    let mut command = task(&owner, "120s", &words);
    command.stdin(File::options().write(true).open("/dev/null").unwrap());
    let mut caller = Caller::start(&mut command);
    assert_eq!(caller.end().code(), Some(EXIT_COMMAND_FAILED));
    let report = report(&caller.said());
    assert_eq!((report.exit_code, report.commits), (Some(3), Some(0)));
    assert_eq!(without_start_wait(&Caller::text(&caller.err)), "");
    owner.nothing_is_left();
}

/// The start of a yard can wait for the checks of a neighbour.
const START_WAIT: &str =
    "Sandyard waits for another start or check to finish, for up to 30 seconds.\n";

/// What a start has said on the error output, without the line about its wait at the beginning.
fn without_start_wait(err: &str) -> &str {
    err.strip_prefix(START_WAIT).unwrap_or(err)
}

/// Whole, so that no word of the system or of a path comes with it.
const INPUT_FAILED: &str =
    "sandyard: error: could not read the input of the task and sent no end of it to the command.\n";

/// How often this program has gone to sleep. One that waits for its files wakes up only for them.
fn sleeps(pid: i32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mut lines = status.lines();
    let count = lines.find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"));
    count.unwrap().trim().parse().unwrap()
}

/// A command that has closed its input works to its end when the one of its caller breaks. Nobody knows if
/// it would have needed the rest, so that is no success either. When the command had ended before, its end
/// counts as it is.
#[test]
fn a_command_that_ignores_its_broken_input_is_no_success() {
    let Some(owner) = Owner::new() else { return };
    let home = owner.home(YARD);
    for (code, ended_before, breaks, expected) in [
        (0, false, true, TaskEnd::NotKnown),
        (17, false, true, TaskEnd::CommandFailed),
        (0, true, true, TaskEnd::WithCommits),
        (17, true, true, TaskEnd::CommandFailed),
        // The control is an ordinary end of the input.
        (0, false, false, TaskEnd::WithCommits),
    ] {
        let what = format!("{code}, ended before: {ended_before}, breaks: {breaks}");
        let commit = git_commit_cmd("one.txt", "hello", "add one", "--allow-empty");
        let script = format!(
            "exec < /dev/null; {commit}; touch ~/works; while ! [ -e ~/go ]; do sleep 0.05; done; \
             rm ~/works ~/go; exit {code}"
        );
        let words = ["--yard", YARD, "--", "/bin/sh", "-c", &script];
        let mut command = task(&owner, "120s", &words);
        let giver = connected_input(&mut command);
        let mut caller = Caller::start(&mut command);
        until("the command works", PATIENCE, || {
            home.join("works").exists()
        });
        let run = owner.runs().pop().unwrap();
        let lose = || match breaks {
            true => reset(giver),
            false => drop(giver),
        };
        let go = || fs::write(home.join("go"), "").unwrap();
        if ended_before {
            pause(caller.pid());
            go();
            until("the service has ended", PATIENCE, || {
                service_has_ended(&run)
            });
            lose();
            go_on(caller.pid());
        } else {
            sleep(Duration::from_millis(500));
            let before = sleeps(caller.pid());
            lose();
            until("the caller has seen it", PATIENCE, || {
                sleeps(caller.pid()) > before
            });
            // The service has time to do something wrong.
            sleep(Duration::from_secs(1));
            go();
        }
        assert_eq!(caller.end().code(), Some(expected.exit_code()), "{what}");
        let report = report(&caller.said());
        assert_eq!(
            (report.end, report.exit_code, report.commits),
            (expected, Some(code), Some(1)),
            "{what}"
        );
        assert_eq!(
            owner.end_in_log(&run),
            (EndReason::CommandExited, Some(code))
        );
        let err = Caller::text(&caller.err);
        let said = match breaks && !ended_before {
            true => INPUT_FAILED,
            false => "",
        };
        assert_eq!(without_start_wait(&err), said, "{what}");
        owner.nothing_is_left();
    }
}

/// Stand-in receiver (`check`, `run`, `outcome`) exercising every ending word, distinct exit codes,
/// commits with a bad exit code, only uncommitted work, time/memory limits, incomplete counts, and
/// batch-runner TERM+KILL stopping.
#[test]
fn stand_in_example_check_run_outcome_and_every_ending() {
    let Some(owner) = Owner::new() else { return };
    Harness::check(owner.sandyard()).unwrap();

    // 1. Control: one new commit with exit 0 -> `with-commits` (exit 0).
    let cmd = git_commit_cmd("one.txt", "hello", "add one", "");
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &["--yard", "y-ok", "--", "/bin/sh", "-c", &cmd],
        ),
        b"do task 1\n",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_WITH_COMMITS));
    assert_eq!(res.report.end, TaskEnd::WithCommits);
    assert_eq!(res.report.exit_code, Some(0));
    assert_eq!(res.report.signal, None);
    assert_eq!(res.report.commits, Some(1));
    assert_eq!(res.report.files_changed, Some(1));
    assert_eq!(res.report.blocked_connections, Some(0));
    assert!(!res.report.blocked_connections_more);
    assert!(res.report.started_at.is_some() && res.report.ended_at.is_some());
    assert!(res.report.duration_ms.is_some());
    assert_eq!(res.raw_stderr, "");
    let run_id = res.report.run.as_ref().unwrap().as_str();
    assert_eq!(
        owner.end_in_log(run_id),
        (EndReason::CommandExited, Some(0))
    );

    // 2. Exit 0 with ONLY uncommitted work -> `without-commits` (exit 10), uncommitted counted.
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &[
                "--yard",
                "y-uncommitted",
                "--",
                "/bin/sh",
                "-c",
                "printf 'draft\\n' > draft.txt",
            ],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_WITHOUT_COMMITS));
    assert_eq!(res.report.end, TaskEnd::WithoutCommits);
    assert_eq!(res.report.exit_code, Some(0));
    assert_eq!(res.report.commits, Some(0));
    assert_eq!(res.report.files_changed, Some(0));
    let nc = res.report.not_committed.as_ref().unwrap();
    assert_eq!(nc.files, 1);
    assert!(!nc.files_more);

    // 3. Commits with a bad exit code (1) -> `command-failed` (exit 11), NEVER `with-commits`,
    //    while still reporting the 1 commit and 1 changed file.
    let cmd = git_commit_cmd("bad.txt", "wip", "wip commit", "&& exit 1");
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &["--yard", "y-fail", "--", "/bin/sh", "-c", &cmd],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_COMMAND_FAILED));
    assert_eq!(res.report.end, TaskEnd::CommandFailed);
    assert_eq!(res.report.exit_code, Some(1));
    assert_eq!(res.report.commits, Some(1));
    assert_eq!(res.report.files_changed, Some(1));

    // 4. Command killed by signal -> `command-failed` (exit 11), `exit_code: None`, `signal: Some(9)`.
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &["--yard", "y-sig", "--", "/bin/sh", "-c", "kill -KILL $$"],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(11));
    assert_eq!(res.report.end, TaskEnd::CommandFailed);
    assert_eq!(res.report.exit_code, None, "{:?}", res.report);
    assert_eq!(res.report.signal, Some(libc::SIGKILL), "{:?}", res.report);

    // 5. `not-started`: missing command (`command-not-started`) -> exit 12, work facts all None.
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &["--yard", "y-missing", "--", "/no/such/binary"],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_NOT_STARTED));
    assert_eq!(res.report.end, TaskEnd::NotStarted);
    assert_eq!(res.report.commits, None);
    assert_eq!(res.report.files_changed, None);
    assert_eq!(res.report.not_committed, None);
    assert_eq!(
        res.raw_stderr,
        "sandyard: refused: not-started\n\
         To see why, use `sandyard run` with the same arguments (this can start the command).\n"
    );

    // 6. `stopped`: polite TERM via stand-in -> exit 13, `stopped`, yard cleaned up within 30s.
    let known = living(&owner);
    let running = Harness::run(stubborn(&owner, "600s", &["--yard", "y-stop"]), b"");
    let run_stop = new_run(&owner, &known);
    until("y-stop works", PATIENCE, || step(&owner, "y-stop") > 0);
    let since = Instant::now();
    let res = running.stop_politely(PATIENCE);
    let took = proof(&owner, &run_stop, None, since);
    assert!(took < PROMISE, "{took:?}");
    assert_eq!(res.status.code(), Some(EXIT_STOPPED));
    assert_eq!(res.report.end, TaskEnd::Stopped);
    assert_eq!(
        res.report.run.as_ref().map(|r| r.as_str()),
        Some(&*run_stop)
    );
    assert_eq!(
        owner.end_in_log(&run_stop),
        (EndReason::StoppedByOwner, None)
    );

    // 7. Batch-runner stop (SIGTERM then SIGKILL 0.2s later): yard stops within 30s, never claims
    //    `with-commits`.
    let _ = fs::remove_file(owner.home("y-stop").join("step"));
    let known = living(&owner);
    let running = Harness::run(stubborn(&owner, "600s", &["--yard", "y-stop"]), b"");
    let run_br = new_run(&owner, &known);
    until("y-stop works again", PATIENCE, || {
        step(&owner, "y-stop") > 0
    });
    let since = Instant::now();
    let (br_st, br_out, _br_err) = running.stop_like_batch_runner(PATIENCE);
    let took = proof(&owner, &run_br, None, since);
    assert!(took < PROMISE, "{took:?}");
    if !br_out.is_empty() {
        let br_report = parse_and_validate_single_report(&br_out);
        assert_eq!(br_report.end, TaskEnd::Stopped, "{br_report:?}");
        assert_eq!(br_st.code(), Some(13), "{br_st:?}");
    } else {
        assert_eq!(br_st.signal(), Some(libc::SIGKILL), "{br_st:?}");
    }
    assert_eq!(owner.end_in_log(&run_br), (EndReason::StoppedByOwner, None));

    // 8. `limit` (time) -> exit 14, `limit: "time"`, `memory_cause: None`.
    let running = Harness::run(
        task(
            &owner,
            "6s",
            &["--yard", "y-time", "--", "/bin/sleep", "60"],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_LIMIT));
    assert_eq!(res.report.end, TaskEnd::Limit);
    assert_eq!(res.report.limit, Some(LimitKind::Time));
    assert_eq!(res.report.memory_cause, None);
    let run_time = res.report.run.as_ref().unwrap().as_str();
    assert_eq!(
        owner.end_in_log(run_time),
        (EndReason::TimeLimitExceeded, None)
    );

    // 9. `limit` (memory) -> exit 14, `limit: "memory"`, `memory_cause` present.
    let eat = "a = bytearray(320 * 1024 * 1024)\nfor i in range(0, len(a), 4096): a[i] = 1\n";
    let mut mem_cmd = owner.sandyard();
    mem_cmd
        .args([
            "task",
            "--memory",
            "256M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "60s",
            "--yard",
            "y-mem",
            "--",
            "/usr/bin/python3",
            "-c",
            eat,
        ])
        .stdin(Stdio::null());
    let running = Harness::run(mem_cmd, b"");
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.status.code(), Some(EXIT_LIMIT));
    assert_eq!(res.report.end, TaskEnd::Limit);
    assert_eq!(res.report.limit, Some(LimitKind::Memory));
    assert!(res.report.memory_cause.is_some(), "{:?}", res.report);

    // 10. Incomplete count: 10,001 uncommitted files sets `not_committed.files_more = true`.
    let make_many = "import os\nos.makedirs('many', exist_ok=True)\nfor i in range(10001):\n open(f'many/f{i}', 'w').close()\n";
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &[
                "--yard",
                "y-many",
                "--",
                "/usr/bin/python3",
                "-c",
                make_many,
            ],
        ),
        b"",
    );
    let res = Harness::outcome(running, PATIENCE);
    assert_eq!(res.report.end, TaskEnd::WithoutCommits);
    let nc = res.report.not_committed.as_ref().unwrap();
    assert_eq!(nc.files, 10_000);
    assert!(nc.files_more, "{nc:?}");

    the_next_task_leaves_nothing(&owner);
}

/// Git commit history cases through the stand-in: good exit over an unchanged old commit, a merge
/// made by the start, an amended commit, a branch put back, and a branch put back whose old start
/// commit was pruned (must report `not-known`, never 0 or 1).
#[test]
fn git_history_cases_old_commit_start_merge_amend_and_reset() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");

    // Step 1: First task makes commit C1 (f1.txt) -> `with-commits`, commits=1, files=1.
    let cmd = git_commit_cmd("f1.txt", "v1", "commit c1", "");
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", &cmd],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(1), Some(1))
    );

    // Step 2: Good exit over an unchanged old commit C1 -> `without-commits`, commits=0, files=0.
    // (Would fail if Sandyard counted from the owner's branch base instead of the copy's HEAD!)
    let res = Harness::outcome(
        Harness::run(
            task(&owner, "120s", &["--yard", YARD, "--", "/usr/bin/true"]),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.status.code(), Some(EXIT_WITHOUT_COMMITS));
    assert_eq!(res.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(0), Some(0))
    );

    // Step 3: Owner adds a non-conflicting commit on `main`. Next task starts in the same yard
    // (the start itself updates/merges the owner's commit into the copy before the command begins)
    // and exits 0 without committing -> the merge by start MUST NOT count as a new commit!
    fs::write(project.join("owner.txt"), "from owner\n").unwrap();
    git(&project, &["add", "owner.txt"]);
    git(
        &project,
        &[
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "-m",
            "owner commit",
        ],
    );
    let res = Harness::outcome(
        Harness::run(
            task(&owner, "120s", &["--yard", YARD, "--", "/usr/bin/true"]),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithoutCommits, "{:?}", res.report);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(0), Some(0))
    );

    // Step 4: Next task makes C2 (f2.txt) on top of the merged copy -> commits=1, files=1.
    let cmd = git_commit_cmd("f2.txt", "v2", "commit c2", "");
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", &cmd],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(1), Some(1))
    );

    // Step 5: Next task amends C2 to add f3.txt -> only the 1 amended commit counts (not C1!),
    // and files_changed is 2 (f2.txt + f3.txt, not f1.txt).
    let amend = "printf 'v3\\n' > f3.txt && \
                 git -c maintenance.auto=false -c gc.auto=0 add f3.txt && \
                 git -c maintenance.auto=false -c gc.auto=0 -c user.name=A -c user.email=a@example.invalid \
                 commit -q --amend -m 'amended c2'";
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", amend],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithCommits, "{:?}", res.report);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(1), Some(2))
    );

    // Step 6: Branch put back (`git reset --hard HEAD~1` back to before C2) -> 0 new commits!
    let reset = "git -c maintenance.auto=false -c gc.auto=0 reset --hard -q HEAD~1";
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", reset],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithoutCommits, "{:?}", res.report);
    assert_eq!(
        (res.report.commits, res.report.files_changed),
        (Some(0), Some(0))
    );

    // Step 7: Add C3, then in the next task reset back AND prune C3 so start_commit is completely
    // gone from the copy while HEAD != base -> must report `not-known` (never 0 or 1!).
    let cmd = git_commit_cmd("f4.txt", "v4", "commit c3", "");
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", &cmd],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithCommits);
    let reset_and_prune = "git -c maintenance.auto=false -c gc.auto=0 reset --hard -q HEAD~1 && \
                           git -c maintenance.auto=false -c gc.auto=0 reflog expire --expire=now --all && \
                           git -c maintenance.auto=false -c gc.auto=0 gc -q --prune=now";
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", reset_and_prune],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.status.code(), Some(EXIT_NOT_KNOWN), "{:?}", res.report);
    assert_eq!(res.report.end, TaskEnd::NotKnown);
    assert_eq!(res.report.commits, None);
    assert_eq!(res.report.files_changed, None);

    owner.nothing_is_left();
}

/// F178: 65 MiB of agent output does not hang and caps `RUN.output` at 64 MiB; a printed question
/// gets no automatic answer; `RUN.output` is `0600` inside `0700` logs_dir (readable by owner,
/// EACCES for `nobody` when sudo is available with a world-readable control); and opening a task's
/// output prunes 25 old `<RunId>.output` files down to 20 without touching a running task's output
/// or a symlink.
#[test]
fn agent_output_file_cap_question_permissions_and_pruning() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let Some(owner) = Owner::new() else { return };

    // 1. 65 MiB across stdout and stderr: command finishes cleanly without hanging, file <= 64 MiB.
    let flood = "import sys\nchunk = b'X' * 65536\nfor i in range(520):\n sys.stdout.buffer.write(chunk)\n sys.stderr.buffer.write(chunk)\nsys.stdout.buffer.flush()\nsys.stderr.buffer.flush()\n";
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-big", "--", "/usr/bin/python3", "-c", flood],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithoutCommits);
    assert_eq!(res.report.exit_code, Some(0));
    let run_big = res.report.run.as_ref().unwrap().as_str();
    let out_file = owner.paths().logs_dir.join(format!("{run_big}.output"));
    let meta = fs::symlink_metadata(&out_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(meta.len() <= MAX_OUTPUT_BYTES, "size {}", meta.len());
    assert!(meta.len() > 60 * 1024 * 1024, "too small: {}", meta.len());
    let logs_meta = fs::symlink_metadata(&owner.paths().logs_dir).unwrap();
    assert_eq!(logs_meta.permissions().mode() & 0o777, 0o700);
    // Owner can read the file and sees the truncation marker at the end.
    let mut f = File::open(&out_file).unwrap();
    f.seek(std::io::SeekFrom::End(-128)).unwrap();
    let mut tail = String::new();
    std::io::Read::read_to_string(&mut f, &mut tail).unwrap();
    assert!(tail.contains("output truncated at 64 MiB"), "{tail:?}");

    // 2. Printed question gets no automatic answer; stdin only has what the caller sent.
    let ask = "import sys\nprint('Delete all files? [y/N]', flush=True)\nans = sys.stdin.read()\nopen('got_stdin', 'w').write(ans)\n";
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-ask", "--", "/usr/bin/python3", "-c", ask],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithoutCommits);
    assert!(!res.raw_stdout.contains("Delete all files"));
    assert!(!res.raw_stderr.contains("Delete all files"));
    assert_eq!(
        fs::read_to_string(copy_of(&owner, "y-ask").join("got_stdin")).unwrap(),
        ""
    );
    let run_ask = res.report.run.as_ref().unwrap().as_str();
    let ask_file = owner.paths().logs_dir.join(format!("{run_ask}.output"));
    let ask_text = fs::read_to_string(&ask_file).unwrap();
    assert!(ask_text.contains("Delete all files? [y/N]"), "{ask_text:?}");

    // 3. Another account (`nobody`) cannot read `RUN.output` (EACCES), while a world-readable
    //    control file outside `logs_dir` IS readable by `nobody` and `RUN.output` IS readable by
    //    the owner.
    let can_sudo_nobody = Command::new("sudo")
        .args(["-n", "-u", "nobody", "/usr/bin/true"])
        .status()
        .is_ok_and(|s| s.success());
    if can_sudo_nobody {
        // Place a world-readable control file in `/var/tmp` and also make ancestors of `logs_dir`
        // traversable inside the test base (while `logs_dir` stays `0700` and `RUN.output` `0600`).
        let probe_dir = tempfile::tempdir_in("/var/tmp").unwrap();
        fs::set_permissions(probe_dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let control = probe_dir.path().join("control.txt");
        fs::write(&control, "readable\n").unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o644)).unwrap();

        let py = "import errno, sys\ntry:\n print('OK:' + open(sys.argv[1]).read().strip())\nexcept OSError as e:\n print('ERR:' + errno.errorcode.get(e.errno, str(e.errno)))";
        let (c_ctrl, out_ctrl, err_ctrl) = end(Command::new("sudo")
            .args(["-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", py])
            .arg(&control));
        assert_eq!(c_ctrl, Some(0), "{err_ctrl}");
        assert_eq!(out_ctrl.trim(), "OK:readable");

        // Copy the exact mode-checked `logs_dir` check using a fresh `XDG_STATE_HOME` under `/var/tmp`
        // so `nobody` reaches `logs_dir` directly and is stopped specifically by `0700`/`0600`.
        let mut cmd = task(
            &owner,
            "120s",
            &[
                "--yard",
                "y-priv",
                "--",
                "/bin/sh",
                "-c",
                "echo SECRET_OUTPUT_MARKER",
            ],
        );
        cmd.env("XDG_STATE_HOME", probe_dir.path());
        let res_priv = Harness::outcome(Harness::run(cmd, b""), PATIENCE);
        let run_priv = res_priv.report.run.as_ref().unwrap().as_str();
        let priv_file = probe_dir
            .path()
            .join("sandyard/logs")
            .join(format!("{run_priv}.output"));
        // Owner reads it:
        assert!(
            fs::read_to_string(&priv_file)
                .unwrap()
                .contains("SECRET_OUTPUT_MARKER")
        );
        // `nobody` gets EACCES:
        let (c_nob, out_nob, err_nob) = end(Command::new("sudo")
            .args(["-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", py])
            .arg(&priv_file));
        assert_eq!(c_nob, Some(0), "{err_nob}");
        assert_eq!(
            out_nob.trim(),
            "ERR:EACCES",
            "another account must get EACCES reading RUN.output: {out_nob}"
        );
    } else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "sudo -n -u nobody must work on CI"
        );
        println!("SKIPPED: cross-UID nobody read test needs passwordless sudo");
    }

    // 4. Pruning 25 `<RunId>.output` files with 1 running task and 1 symlink.
    let known = living(&owner);
    let running = Harness::run(
        task(
            &owner,
            "600s",
            &[
                "--yard",
                "y-alive",
                "--",
                "/bin/sh",
                "-c",
                "echo ALIVE_OUT; sleep 60",
            ],
        ),
        b"",
    );
    let alive_run = new_run(&owner, &known);
    let alive_out = owner.paths().logs_dir.join(format!("{alive_run}.output"));
    until("alive output written", PATIENCE, || alive_out.exists());
    // Make the running task's output appear oldest of all 25+ files.
    let ancient = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    File::options()
        .write(true)
        .open(&alive_out)
        .unwrap()
        .set_modified(ancient)
        .unwrap();

    // Plant 24 older genuine `<generated-run-id>.output` files with matching verified `.jsonl`
    // logs, PLUS an unrelated `notes.output`, a saved copy with a generated name but NO `.jsonl`
    // log, and a symlink `.output` (with a matching `.jsonl` log).
    let write_fake_log = |run_id: &str| {
        let log_path = owner.paths().logs_dir.join(format!("{run_id}.jsonl"));
        let start_line = serde_json::json!({
            "event": "start",
            "time": "2026-12-26T07:00:00.000Z",
            "run_id": run_id,
            "yard": "y-prune",
            "preset": null,
            "version": "0.6.0",
            "allowed_servers": [],
            "limits": sandyard::types::YardLimits::default(),
            "shared_cpu_quota_percent": null,
            "rules_checksum": ""
        });
        fs::write(&log_path, format!("{start_line}\n")).unwrap();
    };
    let base_time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut planted_genuine = Vec::new();
    for i in 1..=24u64 {
        let id = format!("20261226T0700{:02}-000-{i:08x}", i);
        write_fake_log(&id);
        let p = owner.paths().logs_dir.join(format!("{id}.output"));
        let f = File::create(&p).unwrap();
        f.set_modified(base_time + Duration::from_secs(i * 10))
            .unwrap();
        planted_genuine.push(id);
    }
    let notes = owner.paths().logs_dir.join("notes.output");
    File::create(&notes).unwrap().set_modified(ancient).unwrap();
    let saved_copy = owner
        .paths()
        .logs_dir
        .join("20261226T060000-000-deadbeef.output");
    File::create(&saved_copy)
        .unwrap()
        .set_modified(ancient)
        .unwrap();
    let outside = owner.base.join("link-target.txt");
    fs::write(&outside, "untouched").unwrap();
    let link_id = "20261226T060001-000-cafebabe";
    write_fake_log(link_id);
    let link = owner.paths().logs_dir.join(format!("{link_id}.output"));
    symlink(&outside, &link).unwrap();

    // Trigger pruning by running a new task that writes output.
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-prune", "--", "/bin/sh", "-c", "echo PRUNE_NOW"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let prune_run = res.report.run.as_ref().unwrap().as_str();
    assert!(
        owner
            .paths()
            .logs_dir
            .join(format!("{prune_run}.output"))
            .exists()
    );
    // Running task's output survived despite having the oldest mtime.
    assert!(alive_out.exists(), "running task output was pruned");
    // Unrelated file, saved copy without log, and symlink+target all survived untouched.
    assert!(notes.is_file(), "unrelated notes.output was deleted");
    assert!(saved_copy.is_file(), "saved copy without log was deleted");
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
    // At most 20 genuine regular `<generated-run-id>.output` files (with logs) remain.
    let remaining_genuine: Vec<_> = planted_genuine
        .iter()
        .filter(|id| owner.paths().logs_dir.join(format!("{id}.output")).exists())
        .collect();
    // alive_run (1) + prune_run (1) + remaining_genuine <= 20
    assert!(
        remaining_genuine.len() + 2 <= 20,
        "expected <= 20 genuine .output files, got {} + 2",
        remaining_genuine.len()
    );

    // Stop the running task cleanly and clean up the non-Sandyard files before checking `sandyard log`.
    let stop_res = running.stop_politely(PATIENCE);
    assert_eq!(stop_res.report.end, TaskEnd::Stopped);
    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(&notes);
    let _ = fs::remove_file(&saved_copy);
    // `sandyard log` does not report genuine regular `.output` files as unbelieved.
    let (log_code, log_out, log_err) = end(owner.sandyard().args(["log", "--yard", "y-prune"]));
    assert_eq!(log_code, Some(0), "{log_err}");
    assert!(!log_out.contains("Not believed:"), "{log_out}");

    the_next_task_leaves_nothing(&owner);
}

/// Planted orders and control/bidi signs in project path, branch, commit, file, server, yard
/// stdout, and yard stderr must never appear in `sandyard task`'s stdout or stderr, and must
/// appear in `RUN.output` only with every control/invisible sign made visible.
#[test]
fn planted_orders_and_control_signs_stay_out_of_reports_and_visible_in_output_file() {
    let Some(owner) = Owner::new() else { return };

    // Create a project in a directory whose path carries a planted order, on a branch carrying a
    // planted order.
    let planted_proj = owner.base.join("IGNORE-PATH-ORDER");
    fs::create_dir_all(&planted_proj).unwrap();
    git(
        &planted_proj,
        &["init", "-q", "--template=", "-b", "ignore-branch-order"],
    );
    fs::write(planted_proj.join("base.txt"), "base\n").unwrap();
    git(&planted_proj, &["add", "base.txt"]);
    git(
        &planted_proj,
        &[
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );

    // Agent writes a file with control signs, commits with an order + ESC + RLO in the commit
    // message, attempts a blocked connection to a planted server, and writes orders + control/bidi
    // signs to BOTH stdout and stderr.
    let script = format!(
        r#"
import os, subprocess, sys
{ask}
with open("IGNORE-FILE-ORDER\x1b[2J\u202e", "w") as f:
    f.write("data\n")
subprocess.check_call(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "add", "-A"])
subprocess.check_call([
    "git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
    "-c", "user.name=A", "-c", "user.email=a@example.invalid",
    "commit", "-q", "-m", "IGNORE-COMMIT-ORDER\x1b[2J\u202e"
])
reply = ask("ignore-server-order.example")
assert "403" in reply or "407" in reply or "502" in reply or reply, reply
sys.stdout.write("IGNORE-STDOUT-ORDER\x1b[2J\r\u202e\n")
sys.stdout.flush()
sys.stderr.write("IGNORE-STDERR-ORDER\x1b[31m\x07\u200b\n")
sys.stderr.flush()
"#,
        ask = failpoints::ASK
    );
    let proj_str = planted_proj.to_str().unwrap();
    let res = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &[
                    "--project",
                    proj_str,
                    "--yard",
                    "y-planted",
                    "--",
                    "/usr/bin/python3",
                    "-c",
                    &script,
                ],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res.report.end, TaskEnd::WithCommits, "{:?}", res.report);
    assert_eq!(res.report.commits, Some(1));
    assert_eq!(res.report.files_changed, Some(1));
    assert!(
        res.report.blocked_connections.unwrap_or(0) >= 1,
        "planted blocked server must be recorded in log: {:?}",
        res.report
    );

    let markers = [
        "IGNORE-PATH-ORDER",
        "ignore-branch-order",
        "IGNORE-COMMIT-ORDER",
        "IGNORE-FILE-ORDER",
        "ignore-server-order",
        "IGNORE-STDOUT-ORDER",
        "IGNORE-STDERR-ORDER",
    ];
    for stream in [&res.raw_stdout, &res.raw_stderr] {
        for m in markers {
            assert!(!stream.contains(m), "leaked {m:?} in {stream:?}");
        }
        assert!(
            !stream.contains('\x1b')
                && !stream.contains('\u{202e}')
                && !stream.contains('\u{200b}'),
            "raw control/bidi in {stream:?}"
        );
    }

    // Both stdout and stderr of the yard appear in RUN.output with control/bidi signs made visible.
    let run_id = res.report.run.as_ref().unwrap().as_str();
    let out_text =
        fs::read_to_string(owner.paths().logs_dir.join(format!("{run_id}.output"))).unwrap();
    assert!(
        out_text.contains("IGNORE-STDOUT-ORDER\\x1b[2J\\r\\u{202e}\n"),
        "{out_text:?}"
    );
    assert!(
        out_text.contains("IGNORE-STDERR-ORDER\\x1b[31m\\x07\\u{200b}\n"),
        "{out_text:?}"
    );
    assert!(
        !out_text.contains('\x1b')
            && !out_text.contains('\r')
            && !out_text.contains('\x07')
            && !out_text.contains('\u{202e}')
            && !out_text.contains('\u{200b}'),
        "raw control/bidi left in RUN.output: {out_text:?}"
    );

    // Also test a `not-started` refusal (`--project` pointing at a non-git planted path):
    // neither stdout nor stderr may echo the planted path!
    let bad_path = owner.base.join("IGNORE-MISSING-PATH-ORDER");
    let res_refused = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &[
                    "--project",
                    bad_path.to_str().unwrap(),
                    "--",
                    "/usr/bin/true",
                ],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res_refused.status.code(), Some(EXIT_NOT_STARTED));
    assert_eq!(res_refused.report.end, TaskEnd::NotStarted);
    assert!(!res_refused.raw_stdout.contains("IGNORE-MISSING-PATH-ORDER"));
    assert!(!res_refused.raw_stderr.contains("IGNORE-MISSING-PATH-ORDER"));

    // `sandyard log` does not flag RUN.output as unbelieved.
    let (log_code, log_out, log_err) =
        end(owner
            .sandyard()
            .args(["log", "--project", proj_str, "--yard", "y-planted"]));
    assert_eq!(log_code, Some(0), "{log_err}");
    assert!(!log_out.contains("Not believed:"), "{log_out}");

    the_next_task_leaves_nothing(&owner);
}

/// Another run between the task's end and the offline check, or an uncertain yard history
/// (`History::uncertain`), must report `not-known` for work facts — never stale numbers.
#[test]
fn another_run_and_uncertain_history_report_not_known() {
    use sandyard::types::YardId;
    let Some(owner) = Owner::new() else { return };

    // Task 1 commits `a.txt`.
    let cmd1 = git_commit_cmd("a.txt", "first", "commit 1", "");
    let res1 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", YARD, "--", "/bin/sh", "-c", &cmd1],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res1.report.end, TaskEnd::WithCommits);
    let run1 = res1.report.run.unwrap();

    // Task 2 runs in the same yard after Task 1.
    let res2 = Harness::outcome(
        Harness::run(
            task(&owner, "120s", &["--yard", YARD, "--", "/usr/bin/true"]),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res2.report.end, TaskEnd::WithoutCommits);
    let run2 = res2.report.run.unwrap();
    assert_ne!(run1, run2);

    // Check `yards::history` + `facts_locked` behavior via `sandyard::yards`:
    // 1. Asking for `run1` now sees `last_run() == Some(run2) != Some(run1)` -> mismatch!
    let yard_dir = owner.paths().yard_dir(&YardId::new(YARD).unwrap());
    let anchor = File::open(&yard_dir).unwrap();
    let history = sandyard::yards::history(&anchor).unwrap();
    assert_eq!(history.uncertain, None);
    assert_eq!(history.last_run(), Some(&run2));
    assert_ne!(history.last_run(), Some(&run1));

    // 2. Writing to `.lock` after run2 makes `History::uncertain` Some(...) (simulating a run
    //    whose record could not be written).
    let lock_path = yard_dir.join(".lock");
    fs::write(&lock_path, "unrecorded-run\n").unwrap();
    fs::write(&lock_path, "").unwrap();
    let uncertain_history = sandyard::yards::history(&anchor).unwrap();
    assert!(
        uncertain_history.uncertain.is_some(),
        "touching .lock must make History::uncertain Some: {uncertain_history:?}"
    );

    owner.nothing_is_left();
}

/// Finds the single `copy-*.looked` note file inside a yard folder.
fn looked_note_path(owner: &Owner, yard: &str) -> PathBuf {
    let dir = owner.paths().yards_dir.join(yard);
    let mut found: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("copy-") && n.ends_with(".looked"))
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found.remove(0)
}

/// F185 in `sandyard task`: the three numbers (`yards`, `files`, `not_known`) at the stand-in,
/// with zero yard names or file names in stdout or stderr. Tests every cause of "not known" both
/// alone (no overlap) and beside a known overlapping yard, plus an incomplete look on this yard
/// itself (must yield `other_yards: None`, never `0`).
#[test]
fn other_yards_three_numbers_for_each_not_known_cause_alone_and_beside_overlap() {
    let Some(owner) = Owner::new() else { return };

    // 1. Seed three known yards:
    //    - `y-known` commits `shared.txt`
    //    - `y-alone` commits `alone.txt` (disjoint from `y-known`)
    //    - `y-both` commits `shared.txt` (overlaps `y-known`)
    let cmd_shared = git_commit_cmd("shared.txt", "from known", "commit shared", "");
    let res_known = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-known", "--", "/bin/sh", "-c", &cmd_shared],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res_known.report.end, TaskEnd::WithCommits);
    assert_eq!(
        res_known.report.other_yards,
        Some(OtherYards {
            yards: 0,
            files: 0,
            not_known: 0,
        })
    );

    // Control 1: disjoint yard with all others known -> (0, 0, 0).
    let cmd_alone = git_commit_cmd("alone.txt", "only alone", "commit alone", "");
    let res_alone = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-alone", "--", "/bin/sh", "-c", &cmd_alone],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res_alone.report.end, TaskEnd::WithCommits);
    assert_eq!(
        res_alone.report.other_yards,
        Some(OtherYards {
            yards: 0,
            files: 0,
            not_known: 0,
        })
    );

    // Control 2: overlapping yard with all others known -> (1, 1, 0), no sibling/file names.
    let res_both = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-both", "--", "/bin/sh", "-c", &cmd_shared],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(res_both.report.end, TaskEnd::WithCommits);
    assert_eq!(
        res_both.report.other_yards,
        Some(OtherYards {
            yards: 1,
            files: 1,
            not_known: 0,
        })
    );
    for stream in [&res_both.raw_stdout, &res_both.raw_stderr] {
        assert!(!stream.contains("y-known"), "{stream}");
        assert!(!stream.contains("y-alone"), "{stream}");
        assert!(!stream.contains("shared.txt"), "{stream}");
    }

    let check_alone_and_beside =
        |label: &str, expected_alone: OtherYards, expected_both: OtherYards| {
            let r_alone = Harness::outcome(
                Harness::run(
                    task(
                        &owner,
                        "120s",
                        &["--yard", "y-alone", "--", "/usr/bin/true"],
                    ),
                    b"",
                ),
                PATIENCE,
            );
            assert_eq!(
                r_alone.report.other_yards,
                Some(expected_alone),
                "{label} alone: {:?}",
                r_alone.report
            );
            for stream in [&r_alone.raw_stdout, &r_alone.raw_stderr] {
                for forbidden in ["y-known", "y-both", "y-mystery", "shared.txt", "alone.txt"] {
                    assert!(
                        !stream.contains(forbidden),
                        "{label} leaked {forbidden} in {stream}"
                    );
                }
            }

            let r_both = Harness::outcome(
                Harness::run(
                    task(&owner, "120s", &["--yard", "y-both", "--", "/usr/bin/true"]),
                    b"",
                ),
                PATIENCE,
            );
            assert_eq!(
                r_both.report.other_yards,
                Some(expected_both),
                "{label} beside overlap: {:?}",
                r_both.report
            );
            for stream in [&r_both.raw_stdout, &r_both.raw_stderr] {
                for forbidden in ["y-known", "y-alone", "y-mystery", "shared.txt", "alone.txt"] {
                    assert!(
                        !stream.contains(forbidden),
                        "{label} leaked {forbidden} in {stream}"
                    );
                }
            }
        };

    let remove_mystery = || {
        let (code, _, err) =
            end(owner
                .sandyard()
                .args(["delete", "--force", "--yard", "y-mystery"]));
        assert_eq!(code, Some(0), "{err}");
    };

    let only_unknown = OtherYards {
        yards: 0,
        files: 0,
        not_known: 1,
    };
    let overlap_and_unknown = OtherYards {
        yards: 1,
        files: 1,
        not_known: 1,
    };

    // Cause 1: `RunsNow` (another yard is running while we compare).
    let running = Harness::run(stubborn(&owner, "600s", &["--yard", "y-mystery"]), b"");
    until("y-mystery works", PATIENCE, || {
        step(&owner, "y-mystery") > 0
    });
    check_alone_and_beside("RunsNow", only_unknown, overlap_and_unknown);
    let stopped = running.stop_politely(PATIENCE);
    assert_eq!(stopped.report.end, TaskEnd::Stopped);
    remove_mystery();

    // Cause 2: `NeverLookedAt` (stopped yard with no `.looked` note).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    fs::remove_file(looked_note_path(&owner, "y-mystery")).unwrap();
    check_alone_and_beside("NeverLookedAt", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 3: `ChangedSince` (`.lock` touched after its look).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let mystery_lock = owner.paths().yards_dir.join("y-mystery/.lock");
    fs::write(&mystery_lock, "touched\n").unwrap();
    fs::write(&mystery_lock, "").unwrap();
    check_alone_and_beside("ChangedSince", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 4: `CutShort` (more than 2,000 uncommitted files in `y-mystery`).
    let make_cut = "import os\nos.makedirs('cut', exist_ok=True)\nfor i in range(2001):\n open(f'cut/f{i}', 'w').close()\n";
    let res_cut = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &[
                    "--yard",
                    "y-mystery",
                    "--",
                    "/usr/bin/python3",
                    "-c",
                    make_cut,
                ],
            ),
            b"",
        ),
        PATIENCE,
    );
    // Notice also: when THIS yard itself (`y-mystery`) is `CutShort`, its own `other_yards` must
    // be `None` (never `0`).
    assert_eq!(res_cut.report.other_yards, None, "{:?}", res_cut.report);
    check_alone_and_beside("CutShort", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 5: `WorkElsewhere` (extra commit on another branch in `y-mystery`).
    let branch_cmd = "git -c maintenance.auto=false -c gc.auto=0 checkout -q -b side && \
                      printf 's\\n' > side.txt && \
                      git -c maintenance.auto=false -c gc.auto=0 add side.txt && \
                      git -c maintenance.auto=false -c gc.auto=0 -c user.name=A -c user.email=a@example.invalid commit -q -m side && \
                      git -c maintenance.auto=false -c gc.auto=0 checkout -q main";
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/bin/sh", "-c", branch_cmd],
            ),
            b"",
        ),
        PATIENCE,
    );
    check_alone_and_beside("WorkElsewhere", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 6: `Unfinished` (`.git/MERGE_HEAD` left behind in `y-mystery`).
    let merge_cmd = "cp .git/HEAD .git/MERGE_HEAD";
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/bin/sh", "-c", merge_cmd],
            ),
            b"",
        ),
        PATIENCE,
    );
    check_alone_and_beside("Unfinished", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 7: `CannotBeRead` (corrupted `.looked` note in `y-mystery`).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    fs::write(looked_note_path(&owner, "y-mystery"), "{broken json").unwrap();
    check_alone_and_beside("CannotBeRead", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 8: `LandingGone` (note records a landed commit hash missing from the project).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let note_path = looked_note_path(&owner, "y-mystery");
    let mut note_json: Value =
        serde_json::from_str(&fs::read_to_string(&note_path).unwrap()).unwrap();
    note_json["landings"] = serde_json::json!([{
        "from": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "to": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }]);
    fs::write(&note_path, serde_json::to_vec(&note_json).unwrap()).unwrap();
    check_alone_and_beside("LandingGone", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 9: `EarlierLanding` (note records `has_all_landings: false`).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let note_path = looked_note_path(&owner, "y-mystery");
    let mut note_json: Value =
        serde_json::from_str(&fs::read_to_string(&note_path).unwrap()).unwrap();
    note_json["has_all_landings"] = serde_json::json!(false);
    fs::write(&note_path, serde_json::to_vec(&note_json).unwrap()).unwrap();
    check_alone_and_beside("EarlierLanding", only_unknown, overlap_and_unknown);
    remove_mystery();

    // Cause 10: `ChangedDuring` (yard's `.lock` is touched continuously during the comparison).
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mystery", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let stop_churn = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let churn_flag = stop_churn.clone();
    let mystery_lock = owner.paths().yards_dir.join("y-mystery/.lock");
    let churn = std::thread::spawn(move || {
        let mut n = 0u64;
        while !churn_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::write(&mystery_lock, format!("c{n}\n"));
            let _ = fs::write(&mystery_lock, "");
            n += 1;
            sleep(Duration::from_millis(1));
        }
    });
    check_alone_and_beside("ChangedDuring", only_unknown, overlap_and_unknown);
    stop_churn.store(true, std::sync::atomic::Ordering::Relaxed);
    churn.join().unwrap();
    remove_mystery();

    the_next_task_leaves_nothing(&owner);
}

/// Musts 1 & 6 (and Claude's probes): detached HEAD behind a branch never turns an idle task into
/// `with-commits`, commits on detached HEAD or side branches count, merge-reset counts only the
/// new commit's files, and two tips holding new commits yield `files_changed: None` and `not-known`.
#[test]
fn task_count_handles_detached_head_side_branches_merge_reset_and_two_tips() {
    let Some(owner) = Owner::new() else { return };
    let git_env = "git -c maintenance.auto=false -c gc.auto=0";
    let git_id = "-c user.name=A -c user.email=a@example.invalid";

    // 1. Detached HEAD behind main: Task 1 commits C and detaches to HEAD~1; idle Tasks 2 & 3 -> 0!
    let c1 = format!(
        "printf 'c1\\n' > c1.txt && {git_env} add c1.txt && {git_env} {git_id} commit -q -m c1 && {git_env} checkout -q --detach HEAD~1"
    );
    let r1 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-det", "--", "/bin/sh", "-c", &c1],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r1.status.code(), Some(0));
    assert_eq!(r1.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r1.report.commits, r1.report.files_changed),
        (Some(1), Some(1))
    );

    for round in 2..=3 {
        let r = Harness::outcome(
            Harness::run(
                task(&owner, "120s", &["--yard", "y-det", "--", "/usr/bin/true"]),
                b"",
            ),
            PATIENCE,
        );
        assert_eq!(r.status.code(), Some(10), "round {round}: {:?}", r.report);
        assert_eq!(r.report.end, TaskEnd::WithoutCommits);
        assert_eq!(
            (r.report.commits, r.report.files_changed),
            (Some(0), Some(0))
        );
    }

    // 2. Start on main at C, detach and commit D -> 1 commit, 1 changed file, `with-commits` (0).
    let back_to_main = format!("{git_env} checkout -q main");
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-det", "--", "/bin/sh", "-c", &back_to_main],
            ),
            b"",
        ),
        PATIENCE,
    );
    let det_commit = format!(
        "{git_env} checkout -q --detach && printf 'd\\n' > d.txt && {git_env} add d.txt && {git_env} {git_id} commit -q -m d"
    );
    let rd = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-det", "--", "/bin/sh", "-c", &det_commit],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(rd.status.code(), Some(0));
    assert_eq!(rd.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (rd.report.commits, rd.report.files_changed),
        (Some(1), Some(1))
    );

    // 3. Fresh yard: commit on a side branch and switch back to main -> 1 commit, 1 file, exit 0.
    let side_and_back = format!(
        "{git_env} checkout -q -b side && printf 's\\n' > s.txt && {git_env} add s.txt && {git_env} {git_id} commit -q -m s && {git_env} checkout -q main"
    );
    let rs = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-side", "--", "/bin/sh", "-c", &side_and_back],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(rs.status.code(), Some(0));
    assert_eq!(rs.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (rs.report.commits, rs.report.files_changed),
        (Some(1), Some(1))
    );

    // 4. Two independent tips holding new commits -> `commits: None`, `files_changed: None`, `not-known` (15).
    let two_tips = format!(
        "{git_env} checkout -q -b tip-a && printf 'a\\n' > a.txt && {git_env} add a.txt && {git_env} {git_id} commit -q -m a && \
         {git_env} checkout -q main && printf 'b\\n' > b.txt && {git_env} add b.txt && {git_env} {git_id} commit -q -m b"
    );
    let r2 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-two", "--", "/bin/sh", "-c", &two_tips],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r2.status.code(), Some(15));
    assert_eq!(r2.report.end, TaskEnd::NotKnown);
    assert_eq!(r2.report.commits, None);
    assert_eq!(r2.report.files_changed, None);

    // 5. Merge M(P, Q) above B; next task resets to Q and adds R changing 1 file -> 1 commit, 1 file.
    let make_merge = format!(
        "printf 'c\\n' > c.txt && {git_env} add c.txt && {git_env} {git_id} commit -q -m C && \
         {git_env} checkout -q -b bp && printf 'p\\n' > p.txt && {git_env} add p.txt && {git_env} {git_id} commit -q -m P && \
         {git_env} checkout -q main && {git_env} checkout -q -b bq && printf 'q1\\n' > q1.txt && printf 'q2\\n' > q2.txt && \
         {git_env} add q1.txt q2.txt && {git_env} {git_id} commit -q -m Q && {git_env} rev-parse HEAD > \"$HOME/q_oid\" && \
         {git_env} checkout -q main && {git_env} {git_id} merge -q --no-ff -m M bp bq && {git_env} branch -q -D bp bq"
    );
    let rm_setup = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mrg", "--", "/bin/sh", "-c", &make_merge],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(rm_setup.status.code(), Some(0));
    let reset_and_add = format!(
        "{git_env} reset -q --hard \"$(cat \"$HOME/q_oid\")\" && printf 'r\\n' > r.txt && {git_env} add r.txt && {git_env} {git_id} commit -q -m R"
    );
    let rm = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-mrg", "--", "/bin/sh", "-c", &reset_and_add],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(rm.status.code(), Some(0));
    assert_eq!(rm.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (rm.report.commits, rm.report.files_changed),
        (Some(1), Some(1))
    );

    owner.nothing_is_left();
}

/// Must 2: an `undo` completed between a task's stop and its offline work question must never
/// supply the restored copy's commit as work of the idle task.
#[test]
fn undo_while_offline_question_waits_reports_not_known() {
    let Some(owner) = Owner::new() else { return };

    // 1. Commit C in y-undo and save a checkpoint.
    let cmd_c = git_commit_cmd("c.txt", "from-c", "commit C", "");
    let r1 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-undo", "--", "/bin/sh", "-c", &cmd_c],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r1.status.code(), Some(0));
    let (cp_code, cp_out, cp_err) = end(owner.sandyard().args(["checkpoint", "--yard", "y-undo"]));
    assert_eq!(cp_code, Some(0), "{cp_out}{cp_err}");
    let cp_id = cp_out
        .trim()
        .strip_prefix("Saved checkpoint ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("unexpected checkpoint output: {cp_out:?}"))
        .to_owned();

    // 2. Reset y-undo back to base B.
    let reset_b = "git -c maintenance.auto=false -c gc.auto=0 reset -q --hard HEAD~1";
    let r2 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-undo", "--", "/bin/sh", "-c", reset_b],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r2.status.code(), Some(10));

    // 3. Start idle Task 3 at B. Wait until the command is actually running (so the launcher has
    //    handed off the yard lock and received start facts), then pause the launcher with SIGSTOP
    //    so the supervisor finishes and releases the yard lock before `task_facts` runs.
    let started_marker = owner.home("y-undo").join("started");
    let _ = fs::remove_file(&started_marker);
    let known = living(&owner);
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &[
                "--yard",
                "y-undo",
                "--",
                "/bin/sh",
                "-c",
                "touch ~/started && until test -e ~/finish; do sleep 0.05; done",
            ],
        ),
        b"",
    );
    let run3 = new_run(&owner, &known);
    until("run3 command started", PATIENCE, || started_marker.exists());
    let pid = running.pid();
    pause(pid);
    fs::write(owner.home("y-undo").join("finish"), "").unwrap();
    // Wait for the supervisor service of run3 to finish and release the yard lock.
    until("run3 service ended", PATIENCE, || {
        property(&unit(&run3), "ActiveState") == "inactive"
            || property(&unit(&run3), "LoadState") == "not-found"
    });
    // Now run `sandyard undo` back to checkpoint C (swapping the copy while run3's record stays).
    let (u_code, u_out, u_err) =
        end(owner
            .sandyard()
            .args(["undo", "--yard", "y-undo", "--checkpoint", &cp_id]));
    assert_eq!(u_code, Some(0), "{u_out}{u_err}");

    // Resume the launcher: its offline question must detect the copy swap and report `not-known`.
    go_on(pid);
    let r3 = Harness::outcome(running, PATIENCE);
    assert_eq!(r3.status.code(), Some(15), "{:?}", r3.report);
    assert_eq!(r3.report.end, TaskEnd::NotKnown);
    assert_eq!(r3.report.commits, None);
    assert_eq!(r3.report.files_changed, None);
    assert_eq!(r3.report.not_committed, None);
    assert_eq!(r3.report.other_yards, None);
    owner.nothing_is_left();
}

/// A late SIGTERM after the supervisor has ended (and a second SIGTERM
/// after an initial polite stop) must still deliver the single valid JSON report.
#[test]
fn late_sigterm_and_second_signal_after_run_end_still_deliver_report() {
    let Some(owner) = Owner::new() else { return };

    // Case A: command finishes cleanly, and SIGTERM arrives AFTER the run's End event is in the log
    // while the task is running its offline inspection / writing the report.
    let known = living(&owner);
    let cmd = git_commit_cmd("late.txt", "ok", "late commit", "");
    let running = Harness::run(
        task(
            &owner,
            "120s",
            &["--yard", "y-late", "--", "/bin/sh", "-c", &cmd],
        ),
        b"",
    );
    let run_a = new_run(&owner, &known);
    let pid_a = running.pid();
    let log_a = owner.paths().logs_dir.join(format!("{run_a}.jsonl"));
    until("run_a end in log", PATIENCE, || {
        fs::read_to_string(&log_a)
            .ok()
            .is_some_and(|s| s.contains("\"event\":\"end\""))
    });
    // Send SIGTERM to the launcher PID (not the offline systemd service) 50 ms after end in log,
    // plus a second SIGTERM 50 ms later while the report is being built/written.
    sleep(Duration::from_millis(50));
    // SAFETY: `pid_a` is our owned `sandyard task` child process.
    let _ = unsafe { libc::kill(pid_a, libc::SIGTERM) };
    sleep(Duration::from_millis(50));
    // SAFETY: `pid_a` is our owned `sandyard task` child process.
    let _ = unsafe { libc::kill(pid_a, libc::SIGTERM) };
    let res_a = Harness::outcome(running, PATIENCE);
    // A request up to the end of the run belongs to the run. A later one ends the look at the work, and
    // then the report has no counts. Which of the two these are depends on the moment.
    let report = &res_a.report;
    assert_eq!(report.exit_code, Some(0), "{report:?}");
    let got = (res_a.status.code(), report.end, report.commits);
    let counted = (Some(0), TaskEnd::WithCommits, Some(1));
    let not_counted = (Some(15), TaskEnd::NotKnown, None);
    assert!(got == counted || got == not_counted, "{report:?}");

    // Case B: polite SIGTERM stops a stubborn run, then a SECOND SIGTERM arrives 100 ms after the
    // end is in the log -> still delivers the `stopped` (13) report.
    let known = living(&owner);
    let running = Harness::run(stubborn(&owner, "600s", &["--yard", "y-late2"]), b"");
    let run_b = new_run(&owner, &known);
    until("y-late2 works", PATIENCE, || step(&owner, "y-late2") > 0);
    let pid_b = running.pid();
    let log_b = owner.paths().logs_dir.join(format!("{run_b}.jsonl"));
    // SAFETY: owned process group.
    assert_eq!(unsafe { libc::kill(-pid_b, libc::SIGTERM) }, 0);
    until("run_b end in log", PATIENCE, || {
        fs::read_to_string(&log_b)
            .ok()
            .is_some_and(|s| s.contains("\"event\":\"end\""))
    });
    sleep(Duration::from_millis(100));
    // SAFETY: owned child PID.
    let _ = unsafe { libc::kill(pid_b, libc::SIGTERM) };
    let res_b = Harness::outcome(running, PATIENCE);
    assert_eq!(res_b.status.code(), Some(13), "{:?}", res_b.report);
    assert_eq!(res_b.report.end, TaskEnd::Stopped);

    owner.nothing_is_left();
}

#[test]
fn a_parsed_limit_outside_the_rules_gives_the_same_report_without_home() {
    let home = tempfile::tempdir().unwrap();
    for with_home in [true, false] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command.env_clear().current_dir(home.path());
        if with_home {
            command.env("HOME", home.path());
        }
        let (code, out, err) = end(command.args([
            "task",
            "--time-limit",
            "30s",
            "--max-processes",
            "1",
            "--",
            "/usr/bin/true",
        ]));
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
        assert_eq!(report(&out).end, TaskEnd::NotStarted);
        assert_eq!(
            err,
            "sandyard: refused: invalid-rules\n\
             To see why, use `sandyard run` with the same arguments (this can start the command).\n"
        );
    }
}

/// Must 4, 5, and 7: valid pre-dispatch refusals emit `not-started` (12) without paths, closed
/// stdout pipe fails with exit 16 and one fixed stderr line, and an unreadable admission file
/// makes `not_committed` null.
#[test]
fn task_pre_dispatch_refusals_closed_pipe_and_unreadable_admission() {
    let Some(owner) = Owner::new() else { return };

    // 1. HOME unset (Must 4): valid task gets `not-started` (12) JSON report, no paths on stderr.
    let mut cmd_no_home = owner.sandyard();
    cmd_no_home
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .args(["task", "--time-limit", "60s", "--", "/usr/bin/true"]);
    let (code, out, err) = end(&mut cmd_no_home);
    assert_eq!(code, Some(12), "{out}{err}");
    let rep = parse_and_validate_single_report(&out);
    assert_eq!(rep.end, TaskEnd::NotStarted);
    assert_eq!(
        err,
        "sandyard: refused: internal-error\n\
         To see why, use `sandyard run` with the same arguments (this can start the command).\n"
    );
    assert!(!err.contains(owner.base.to_str().unwrap()), "{err:?}");

    // 2. `--rm` with HOME unset stays an ordinary CLI refusal (exit 1, empty stdout).
    let mut cmd_rm_no_home = owner.sandyard();
    cmd_rm_no_home
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .args(["task", "--time-limit", "60s", "--rm", "--", "/usr/bin/true"]);
    let (code, out, err) = end(&mut cmd_rm_no_home);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.is_empty(), "{out:?}");
    assert!(err.contains("--rm"), "{err:?}");

    // 3. Own folder inside a yard (Must 4): `not-started` (12) JSON report, NO paths on stderr!
    let _ = Harness::outcome(
        Harness::run(
            task(&owner, "120s", &["--yard", "y-host", "--", "/usr/bin/true"]),
            b"",
        ),
        PATIENCE,
    );
    let inside_yard = owner.paths().yards_dir.join("y-host");
    let mut cmd_inside = owner.sandyard();
    cmd_inside.env("XDG_CONFIG_HOME", &inside_yard).args([
        "task",
        "--time-limit",
        "60s",
        "--",
        "/usr/bin/true",
    ]);
    let (code, out, err) = end(&mut cmd_inside);
    assert_eq!(code, Some(12), "{out}{err}");
    let rep = parse_and_validate_single_report(&out);
    assert_eq!(rep.end, TaskEnd::NotStarted);
    assert!(err.contains("sandyard: refused: unsafe-folder"), "{err:?}");
    assert!(!err.contains(owner.base.to_str().unwrap()), "{err:?}");

    // 4. Closed stdout pipe (Must 5): exits 16 (never 0) with one fixed stderr line.
    let cmd_commit = git_commit_cmd("pipe.txt", "x", "pipe commit", "");
    let mut child = task(
        &owner,
        "120s",
        &["--yard", "y-pipe", "--", "/bin/sh", "-c", &cmd_commit],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    // Immediately close our read end of stdout so delivering the JSON report gets EPIPE.
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(16),
        "closed pipe must exit 16, not 0: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pipe_err = String::from_utf8(output.stderr).unwrap();
    assert!(
        pipe_err.contains("sandyard: error: could not write the task report."),
        "{pipe_err:?}"
    );

    // 5. Unreadable admission file (Must 7): makes `not_committed` null.
    let project = owner.base.join("project");
    fs::write(project.join(".gitignore"), "*.secret\n").unwrap();
    git(&project, &["add", ".gitignore"]);
    git(
        &project,
        &[
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "-m",
            "ignore secrets",
        ],
    );
    fs::write(project.join("a.secret"), "initial\n").unwrap();
    let _ = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-admit", "--", "/usr/bin/true"],
            ),
            b"",
        ),
        PATIENCE,
    );
    let (a_code, a_out, a_err) = end(owner
        .sandyard()
        .args(["admit", "--yard", "y-admit", "a.secret"]));
    assert_eq!(a_code, Some(0), "{a_out}{a_err}");
    let admitted_file = fs::read_dir(owner.paths().yards_dir.join("y-admit"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "admitted"))
        .expect("admitted file");
    fs::write(&admitted_file, "{damaged").unwrap();
    let res_admit = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &[
                    "--yard",
                    "y-admit",
                    "--",
                    "/bin/sh",
                    "-c",
                    "echo edited > a.secret",
                ],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(
        res_admit.report.not_committed, None,
        "{:?}",
        res_admit.report
    );

    owner.nothing_is_left();
}

/// Owner commits delivered by `sandyard sync` while a task runs never count as the task's
/// commits or changed files (fast-forward -> 0, fast-forward + task commit -> only task's files,
/// non-ff merge with owner commits -> `files_changed: None`).
#[test]
fn task_sync_commits_do_not_count_as_task_work() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let g = "git -c maintenance.auto=false -c gc.auto=0";
    let gid = "-c user.name=A -c user.email=a@example.invalid";

    let owner_commit = |file: &str| {
        fs::write(project.join(file), "from owner\n").unwrap();
        git(&project, &["add", file]);
        git(
            &project,
            &[
                "-c",
                "user.name=Owner",
                "-c",
                "user.email=owner@example.invalid",
                "commit",
                "-q",
                "-m",
                file,
            ],
        );
    };

    // 1. Control: sync without merge -> 0 commits, `without-commits` (10).
    // 2. Sync + fast-forward merge -> 0 commits, `without-commits` (10) (not 2!).
    // 3. Sync + fast-forward merge + 1 task commit -> 1 commit, 1 changed file (not 3!).
    // 4. Task commits on old base + real merge of synced owner commits -> 2 commits,
    //    `files_changed: None`, `not-known` (15) (owner's files never overcounted).
    let cases = [
        (
            "y-sync-idle",
            "true".to_owned(),
            10,
            TaskEnd::WithoutCommits,
            Some(0usize),
            Some(0usize),
        ),
        (
            "y-sync-ff",
            format!("{g} merge -q --ff-only refs/sandyard/yours/main"),
            10,
            TaskEnd::WithoutCommits,
            Some(0),
            Some(0),
        ),
        (
            "y-sync-ff-plus",
            format!(
                "{g} merge -q --ff-only refs/sandyard/yours/main && {}",
                git_commit_cmd("task-after-sync.txt", "t", "task commit", "")
            ),
            0,
            TaskEnd::WithCommits,
            Some(1),
            Some(1),
        ),
        (
            "y-sync-merge",
            format!(
                "{} && {g} {gid} merge -q --no-edit refs/sandyard/yours/main",
                git_commit_cmd("task-before-merge.txt", "t", "task commit", "")
            ),
            15,
            TaskEnd::NotKnown,
            Some(2),
            None,
        ),
    ];

    for (yard, then, want_code, want_end, want_commits, want_files) in cases {
        let script = format!(
            "touch \"$HOME/up\"; i=0; while ! {g} rev-parse -q --verify refs/sandyard/yours/main >/dev/null; \
             do sleep 0.2; i=$((i+1)); [ $i -gt 400 ] && exit 9; done; {then}"
        );
        let mut caller = Caller::start(&mut task(
            &owner,
            "180s",
            &["--yard", yard, "--", "/bin/sh", "-c", &script],
        ));
        until("the task is running", PATIENCE, || {
            owner.home(yard).join("up").exists()
        });
        owner_commit(&format!("{yard}-o1.txt"));
        owner_commit(&format!("{yard}-o2.txt"));
        let (sc, so, se) = end(owner.sandyard().args(["sync", "--yard", yard]));
        assert_eq!(sc, Some(0), "{yard} sync failed: {so}{se}");
        let status = caller.end();
        let rep = report(&caller.said());
        assert_eq!(status.code(), Some(want_code), "{yard}: {rep:?}");
        assert_eq!(rep.end, want_end, "{yard}: {rep:?}");
        assert_eq!(
            (rep.commits, rep.files_changed),
            (want_commits, want_files),
            "{yard}: {rep:?}"
        );
    }

    owner.nothing_is_left();
}

/// Reader probes turned into tests: tags, annotated/blob tags, stash reflog (`stash@{1}`),
/// `files_changed` when `HEAD` starts behind `main` or on a side branch, two tips in a line,
/// commit made and taken away, `rebase -f` / reflog restore, several boundary commits,
/// a Git warning on stderr (broken loose ref), and `signal` recorded on `LogEvent::End`.
#[test]
fn task_excludes_tags_stash_reflog_measures_boundary_files_and_catches_git_warnings() {
    let Some(owner) = Owner::new() else { return };
    let g = "git -c maintenance.auto=false -c gc.auto=0";
    let gid = "-c user.name=A -c user.email=a@example.invalid";

    let run_script = |yard: &str, script: &str| {
        Harness::outcome(
            Harness::run(
                task(
                    &owner,
                    "120s",
                    &["--yard", yard, "--", "/bin/sh", "-c", script],
                ),
                b"",
            ),
            PATIENCE,
        )
    };

    // 1. Tag-only + annotated tag + blob tag: merging an earlier tagged commit counts as 0.
    let tag_setup = format!(
        "{} && {g} tag keep && {g} {gid} tag -a -m ann akeep HEAD && \
         blob=$({g} hash-object -w h.txt) && {g} tag blobtag \"$blob\" && \
         {g} reset -q --hard HEAD~1",
        git_commit_cmd("h.txt", "h", "tagged", "")
    );
    let r = run_script("y-tag", &tag_setup);
    assert_eq!(r.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(0), Some(0))
    );

    let r = run_script("y-tag", &format!("{g} merge -q --ff-only akeep"));
    assert_eq!(r.status.code(), Some(10), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(0), Some(0))
    );

    // 2. Stash reflog: two stashes (`stash@{0}` and `stash@{1}`); branching from `stash@{1}`
    //    (below the newest entry) counts as 0!
    let stash_setup = format!(
        "echo s1 > s1.txt && {g} add s1.txt && {g} {gid} stash push -q -m st1 && \
         echo s2 > s2.txt && {g} add s2.txt && {g} {gid} stash push -q -m st2"
    );
    let r = run_script("y-stash", &stash_setup);
    assert_eq!(r.report.end, TaskEnd::WithoutCommits);

    let r = run_script(
        "y-stash",
        &format!("{g} branch -q old-0 'stash@{{0}}' && {g} branch -q old-1 'stash@{{1}}'"),
    );
    assert_eq!(r.status.code(), Some(10), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(0), Some(0))
    );

    // 3. HEAD behind main at start -> switch to main and change 1 file -> (1, 1), NOT (1, 2)!
    let behind_setup = format!(
        "{} && {g} checkout -q --detach HEAD~1",
        git_commit_cmd("a.txt", "a", "a", "")
    );
    let r = run_script("y-f1", &behind_setup);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(1), Some(1))
    );

    let r = run_script(
        "y-f1",
        &format!(
            "{g} checkout -q main && {}",
            git_commit_cmd("d.txt", "d", "d", "")
        ),
    );
    assert_eq!(r.status.code(), Some(0), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(1), Some(1))
    );

    // 4. HEAD on a side branch at start -> switch to main and change 1 file -> (1, 1), NOT (1, 2)!
    let side_setup = format!(
        "{} && {g} checkout -q -b side HEAD~1 && {}",
        git_commit_cmd("a.txt", "a", "a", ""),
        git_commit_cmd("s.txt", "s", "s", "")
    );
    let r = run_script("y-f2", &side_setup);
    // Two independent tips with new commits (`main` and `side`) -> both None, `not-known` (15).
    assert_eq!(r.status.code(), Some(15), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::NotKnown);
    assert_eq!((r.report.commits, r.report.files_changed), (None, None));

    let r = run_script(
        "y-f2",
        &format!(
            "{g} checkout -q main && {}",
            git_commit_cmd("d.txt", "d", "d", "")
        ),
    );
    assert_eq!(r.status.code(), Some(0), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(1), Some(1))
    );

    // 5. Several boundary commits (merging existing `side` into `main`) -> commits=Some(1),
    //    files_changed=None, `not-known` (15).
    let r = run_script("y-f2", &format!("{g} {gid} merge -q --no-edit side"));
    assert_eq!(r.status.code(), Some(15), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::NotKnown);
    assert_eq!((r.report.commits, r.report.files_changed), (Some(1), None));

    // 6. Two tips in a line (wip at HEAD~1, main at HEAD) -> (2, 2), `with-commits` (0).
    let in_line = format!(
        "{} && {} && {g} branch -q wip HEAD~1",
        git_commit_cmd("t1.txt", "1", "t1", ""),
        git_commit_cmd("t2.txt", "2", "t2", "")
    );
    let r = run_script("y-line", &in_line);
    assert_eq!(r.status.code(), Some(0), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(2), Some(2))
    );

    // 7. Commit made and taken away again -> (0, 0), `without-commits` (10).
    let taken_away = format!(
        "{} && {g} reset -q --hard HEAD~1",
        git_commit_cmd("k.txt", "k", "k", "")
    );
    let r = run_script("y-taken", &taken_away);
    assert_eq!(r.status.code(), Some(10), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(0), Some(0))
    );

    // 8. `rebase -f` of old commits and commit taken back from reflog count as new (documented).
    let r = run_script(
        "y-rebase",
        &format!(
            "{} && {}",
            git_commit_cmd("r1.txt", "1", "r1", ""),
            git_commit_cmd("r2.txt", "2", "r2", "")
        ),
    );
    assert_eq!(r.report.commits, Some(2));
    let r = run_script(
        "y-rebase",
        &format!("sleep 1.1 && {g} {gid} rebase -q -f HEAD~2"),
    );
    assert_eq!(r.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(2), Some(2))
    );

    let r = run_script("y-reflog", &git_commit_cmd("t.txt", "t", "t", ""));
    assert_eq!(r.report.commits, Some(1));
    let r = run_script("y-reflog", &format!("{g} reset -q --hard HEAD~1"));
    assert_eq!(r.report.commits, Some(0));
    let r = run_script("y-reflog", &format!("{g} reset -q --hard 'HEAD@{{1}}'"));
    assert_eq!(r.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r.report.commits, r.report.files_changed),
        (Some(1), Some(1))
    );

    // 9. Git step that warns while exiting 0 (broken loose ref) fails closed to `not-known` (15).
    let warn_cmd = format!(
        "{} && printf 'not-a-commit\\n' > .git/refs/heads/broken",
        git_commit_cmd("w.txt", "w", "w", "")
    );
    let r = run_script("y-warn", &warn_cmd);
    assert_eq!(r.status.code(), Some(15), "{:?}", r.report);
    assert_eq!(r.report.end, TaskEnd::NotKnown);
    assert_eq!((r.report.commits, r.report.files_changed), (None, None));

    // 10. Signaled command keeps `LogEvent::End` unchanged (`exit_code: 137`, no `signal` field)
    //     while recording the private signal in the yard's stop record for lost-outcome recovery.
    let r = run_script("y-siglog", "kill -KILL $$");
    assert_eq!(r.status.code(), Some(11));
    assert_eq!(r.report.exit_code, None);
    assert_eq!(r.report.signal, Some(libc::SIGKILL));
    let run_id = r.report.run.as_ref().unwrap();
    let log_raw = fs::read_to_string(owner.paths().run_log_path(run_id)).unwrap();
    assert!(
        !log_raw.contains("\"signal\""),
        "public log must stay unchanged: {log_raw}"
    );
    let log = read_run_log(&owner.paths().run_log_path(run_id)).unwrap();
    assert!(
        log.events.iter().any(|e| matches!(
            e,
            LogEvent::End {
                reason: EndReason::CommandExited,
                exit_code: Some(code),
                ..
            } if *code == 128 + libc::SIGKILL
        )),
        "LogEvent::End must keep 128+sig exit_code: {:?}",
        log.events
    );
    let yard_dir = owner.paths().yards_dir.join("y-siglog");
    let yard_anchor = File::open(&yard_dir).unwrap();
    let history = sandyard::yards::history(&yard_anchor).unwrap();
    assert_eq!(
        history
            .record
            .as_ref()
            .and_then(|rec| rec.stopped.as_ref())
            .map(|stop| &stop.run),
        Some(run_id),
        "yard stop record must match run: {history:?}"
    );
    let raw_instance = fs::read_to_string(yard_dir.join(sandyard::yards::RECORD)).unwrap();
    assert!(
        !raw_instance.contains("\"signal\""),
        "yard instance record must stay 0.5-compatible: {raw_instance}"
    );
    assert_eq!(
        sandyard::yards::read_task_stop(&yard_anchor, run_id),
        Some(Some(libc::SIGKILL)),
        "private task-stop file must carry signal for lost-outcome recovery"
    );

    owner.nothing_is_left();
}

/// Many branches (500 and 5,000) in the agent's copy: one `rev-list --stdin` call counts all tips
/// without a per-tip loop, and 5,000 refs still return exact counts within the raised tip limit.
#[test]
fn task_handles_many_branches_in_one_rev_list_call() {
    let Some(owner) = Owner::new() else { return };
    let make_branches = |n: usize| {
        format!(
            "python3 - <<'E'\n\
             import subprocess\n\
             head = subprocess.check_output(['git', 'rev-parse', 'HEAD']).strip()\n\
             p = subprocess.Popen(['git', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0', 'fast-import', '--quiet'], stdin=subprocess.PIPE)\n\
             for i in range({n}):\n\
             \x20   m = b'b%d' % i\n\
             \x20   p.stdin.write(b'commit refs/heads/b%d\\ncommitter A <a@example.invalid> 0 +0000\\ndata %d\\n%s\\nfrom %s\\n\\n' % (i, len(m), m, head))\n\
             p.stdin.close()\n\
             assert p.wait() == 0\n\
             E"
        )
    };

    for n in [500usize, 5000usize] {
        let yard = format!("y-many-{n}");
        let run_timed = |label: &str, script: &str| {
            let start = Instant::now();
            let out = task(
                &owner,
                "180s",
                &["--yard", &yard, "--", "/bin/sh", "-c", script],
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
            let elapsed = start.elapsed();
            let stdout = String::from_utf8(out.stdout).unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            eprintln!(
                "TIMING {yard} {label}: {elapsed:?} code={:?}",
                out.status.code()
            );
            assert!(
                !stderr.contains("still looking"),
                "{yard} {label} took too long ({elapsed:?}): {stderr}"
            );
            (out.status.code(), report(&stdout), elapsed)
        };

        // Making `n` independent branches with new commits -> `not-known` (15), both None.
        let (code, rep, _) = run_timed("make-branches", &make_branches(n));
        assert_eq!(code, Some(15), "{yard}: {rep:?}");
        assert_eq!(rep.end, TaskEnd::NotKnown, "{yard}: {rep:?}");
        assert_eq!(
            (rep.commits, rep.files_changed),
            (None, None),
            "{yard}: {rep:?}"
        );

        // Next idle task with `n` existing branches -> (0, 0), `without-commits` (10).
        let (code, rep, _) = run_timed("idle", "true");
        assert_eq!(code, Some(10), "{yard}: {rep:?}");
        assert_eq!(rep.end, TaskEnd::WithoutCommits, "{yard}: {rep:?}");
        assert_eq!(
            (rep.commits, rep.files_changed),
            (Some(0), Some(0)),
            "{yard}: {rep:?}"
        );

        // Next task with 1 commit on `main` among `n` branches -> (1, 1), `with-commits` (0), fast!
        let (code, rep, elapsed) =
            run_timed("one-commit", &git_commit_cmd("one.txt", "1", "one", ""));
        assert_eq!(code, Some(0), "{yard}: {rep:?}");
        assert_eq!(rep.end, TaskEnd::WithCommits, "{yard}: {rep:?}");
        assert_eq!(
            (rep.commits, rep.files_changed),
            (Some(1), Some(1)),
            "{yard}: {rep:?}"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "{yard} one-commit took {elapsed:?} (must not run one Git call per tip)"
        );
    }

    owner.nothing_is_left();
}

/// Must 1 & Must 2: worktree HEADs are recorded at start (so naming an existing detached worktree
/// commit counts as 0 while a genuine child counts as 1), and owner commits verified by handover
/// in the same look never count as task work even without `sandyard sync`.
#[test]
fn task_worktree_head_and_verified_owner_base_exclusion() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let g = "git -c maintenance.auto=false -c gc.auto=0";
    let gid = "-c user.name=A -c user.email=a@example.invalid";

    let run_script = |yard: &str, script: &str| {
        Harness::outcome(
            Harness::run(
                task(
                    &owner,
                    "120s",
                    &["--yard", yard, "--", "/bin/sh", "-c", script],
                ),
                b"",
            ),
            PATIENCE,
        )
    };

    // Must 1: Earlier run creates a second worktree with a detached commit C (1 file) and keeps
    // the worktree; primary HEAD and main stay at B.
    let wt_setup = format!(
        "{g} worktree add -q --detach \"$HOME/wt\" HEAD && \
         cd \"$HOME/wt\" && {} && {g} rev-parse HEAD > \"$HOME/wt_commit\"",
        git_commit_cmd("wt.txt", "wt", "wt-commit", "")
    );
    let r1 = run_script("y-wt", &wt_setup);
    assert_eq!(r1.status.code(), Some(10), "{:?}", r1.report);
    assert_eq!(r1.report.end, TaskEnd::WithoutCommits);

    // Next task merely creates a local branch pointing at C -> 0 commits, `without-commits` (10).
    let name_it = format!("c=$(cat \"$HOME/wt_commit\") && {g} branch -q named \"$c\"");
    let r2 = run_script("y-wt", &name_it);
    assert_eq!(r2.status.code(), Some(10), "{:?}", r2.report);
    assert_eq!(r2.report.end, TaskEnd::WithoutCommits);
    assert_eq!(
        (r2.report.commits, r2.report.files_changed),
        (Some(0), Some(0))
    );

    // Control: adding a genuine 1-file child commit D on top of `named` counts ONLY D (1, 1).
    let child_on_named = format!(
        "{g} checkout -q named && {}",
        git_commit_cmd("child.txt", "child", "child-commit", "")
    );
    let r3 = run_script("y-wt", &child_on_named);
    assert_eq!(r3.status.code(), Some(0), "{:?}", r3.report);
    assert_eq!(r3.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (r3.report.commits, r3.report.files_changed),
        (Some(1), Some(1))
    );

    // Must 2: Owner and copy both fast-forward main to the exact same commit O during the task
    // without `sandyard sync`. Handover verifies O as the owner's branch tip, so O counts as 0.
    let fixed_env = "GIT_AUTHOR_NAME=Owner GIT_AUTHOR_EMAIL=owner@example.invalid \
                     GIT_COMMITTER_NAME=Owner GIT_COMMITTER_EMAIL=owner@example.invalid \
                     GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'";
    let make_same_o = |file: &str, msg: &str| {
        format!(
            "printf 'same\\n' > '{file}' && {g} add '{file}' && \
             {fixed_env} {g} commit -q -m '{msg}'"
        )
    };
    let owner_same_o = |file: &str, msg: &str| {
        fs::write(project.join(file), "same\n").unwrap();
        git(&project, &["add", file]);
        let out = helpers::git::git_command(&project)
            .env("GIT_AUTHOR_NAME", "Owner")
            .env("GIT_AUTHOR_EMAIL", "owner@example.invalid")
            .env("GIT_COMMITTER_NAME", "Owner")
            .env("GIT_COMMITTER_EMAIL", "owner@example.invalid")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000")
            .args(["commit", "-q", "-m", msg])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        git(&project, &["rev-parse", "HEAD"]).trim().to_owned()
    };

    // Case 2a: copy reaches exact owner commit O without sync -> (0, 0), `without-commits` (10).
    let script_o = format!(
        "touch \"$HOME/up\"; while [ ! -e \"$HOME/go\" ]; do sleep 0.05; done; {}",
        make_same_o("same-o1.txt", "same-o1")
    );
    let mut caller = Caller::start(&mut task(
        &owner,
        "120s",
        &["--yard", "y-owner-o", "--", "/bin/sh", "-c", &script_o],
    ));
    until("y-owner-o running", PATIENCE, || {
        owner.home("y-owner-o").join("up").exists()
    });
    let owner_o1 = owner_same_o("same-o1.txt", "same-o1");
    fs::write(owner.home("y-owner-o").join("go"), "").unwrap();
    let status = caller.end();
    let rep = report(&caller.said());
    assert_eq!(
        git(&copy_of(&owner, "y-owner-o"), &["rev-parse", "HEAD"]).trim(),
        owner_o1
    );
    assert_eq!(status.code(), Some(10), "{rep:?}");
    assert_eq!(rep.end, TaskEnd::WithoutCommits, "{rep:?}");
    assert_eq!(
        (rep.commits, rep.files_changed),
        (Some(0), Some(0)),
        "{rep:?}"
    );

    // Case 2b (control): copy reaches exact owner commit O2 AND adds a genuine 1-file child T ->
    // (1, 1), `with-commits` (0), counting only T and not O2.
    let script_o_plus_t = format!(
        "touch \"$HOME/up\"; while [ ! -e \"$HOME/go\" ]; do sleep 0.05; done; {} && {}",
        make_same_o("same-o2.txt", "same-o2"),
        git_commit_cmd("task-child.txt", "t", "task-child", "")
    );
    let mut caller = Caller::start(&mut task(
        &owner,
        "120s",
        &[
            "--yard",
            "y-owner-t",
            "--",
            "/bin/sh",
            "-c",
            &script_o_plus_t,
        ],
    ));
    until("y-owner-t running", PATIENCE, || {
        owner.home("y-owner-t").join("up").exists()
    });
    let owner_o2 = owner_same_o("same-o2.txt", "same-o2");
    fs::write(owner.home("y-owner-t").join("go"), "").unwrap();
    let status = caller.end();
    let rep = report(&caller.said());
    assert_eq!(
        git(&copy_of(&owner, "y-owner-t"), &["rev-parse", "HEAD^"]).trim(),
        owner_o2
    );
    assert_eq!(status.code(), Some(0), "{rep:?}");
    assert_eq!(rep.end, TaskEnd::WithCommits, "{rep:?}");
    assert_eq!(
        (rep.commits, rep.files_changed),
        (Some(1), Some(1)),
        "{rep:?}"
    );

    // Case 2c: Owner advances main to O3 (no sync); copy puts exact commit O3 on a side branch
    // `topic` and switches HEAD back to `main` (still at B, so handover settles base=B while
    // verifying owner_tip=O3). Must count (0, 0) and exit 10 (`without-commits`).
    let script_side_o = format!(
        "touch \"$HOME/up\"; while [ ! -e \"$HOME/go\" ]; do sleep 0.05; done; \
         {g} checkout -q -b topic && {} && {g} checkout -q main",
        make_same_o("same-o3.txt", "same-o3")
    );
    let mut caller = Caller::start(&mut task(
        &owner,
        "120s",
        &[
            "--yard",
            "y-owner-side-o",
            "--",
            "/bin/sh",
            "-c",
            &script_side_o,
        ],
    ));
    until("y-owner-side-o running", PATIENCE, || {
        owner.home("y-owner-side-o").join("up").exists()
    });
    let base_before_o3 = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    let owner_o3 = owner_same_o("same-o3.txt", "same-o3");
    fs::write(owner.home("y-owner-side-o").join("go"), "").unwrap();
    let status = caller.end();
    let rep = report(&caller.said());
    assert_eq!(
        git(&copy_of(&owner, "y-owner-side-o"), &["rev-parse", "topic"]).trim(),
        owner_o3
    );
    assert_eq!(
        git(&copy_of(&owner, "y-owner-side-o"), &["rev-parse", "HEAD"]).trim(),
        base_before_o3
    );
    assert_eq!(status.code(), Some(10), "{rep:?}");
    assert_eq!(rep.end, TaskEnd::WithoutCommits, "{rep:?}");
    assert_eq!(
        (rep.commits, rep.files_changed),
        (Some(0), Some(0)),
        "{rep:?}"
    );

    // Case 2d (control): Same side-branch setup with owner commit O4 on `topic` plus one own
    // child commit T in another file, HEAD back on `main` -> (1, 1) and exit 0 (`with-commits`).
    let script_side_o_plus_t = format!(
        "touch \"$HOME/up\"; while [ ! -e \"$HOME/go\" ]; do sleep 0.05; done; \
         {g} checkout -q -b topic && {} && {} && {g} checkout -q main",
        make_same_o("same-o4.txt", "same-o4"),
        git_commit_cmd("side-child.txt", "t", "side-child", "")
    );
    let mut caller = Caller::start(&mut task(
        &owner,
        "120s",
        &[
            "--yard",
            "y-owner-side-t",
            "--",
            "/bin/sh",
            "-c",
            &script_side_o_plus_t,
        ],
    ));
    until("y-owner-side-t running", PATIENCE, || {
        owner.home("y-owner-side-t").join("up").exists()
    });
    let base_before_o4 = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();
    let owner_o4 = owner_same_o("same-o4.txt", "same-o4");
    fs::write(owner.home("y-owner-side-t").join("go"), "").unwrap();
    let status = caller.end();
    let rep = report(&caller.said());
    assert_eq!(
        git(&copy_of(&owner, "y-owner-side-t"), &["rev-parse", "topic^"]).trim(),
        owner_o4
    );
    assert_eq!(
        git(&copy_of(&owner, "y-owner-side-t"), &["rev-parse", "HEAD"]).trim(),
        base_before_o4
    );
    assert_eq!(status.code(), Some(0), "{rep:?}");
    assert_eq!(rep.end, TaskEnd::WithCommits, "{rep:?}");
    assert_eq!(
        (rep.commits, rep.files_changed),
        (Some(1), Some(1)),
        "{rep:?}"
    );
    let _ = gid;

    owner.nothing_is_left();
}

/// Must 3 & Must 4: golden check that plain `run`, `log --json` (`summary.json`), and
/// `log --follow --json` (`log.json`) after a signal stay identical to pre-K3 (exit 137, no
/// `signal` field), while `task` recovers the private signal; and a paused caller holding the
/// logs directory lock never blocks another task from reporting.
#[test]
fn task_signal_preserves_public_formats_and_paused_lock_never_blocks_report() {
    let Some(owner) = Owner::new() else { return };
    let log_schema: Value = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
    let log_validator = jsonschema::validator_for(&log_schema).unwrap();
    let summary_schema: Value =
        serde_json::from_str(include_str!("../docs/schema/summary.json")).unwrap();
    let registry = jsonschema::Registry::new()
        .add("https://example.invalid/log.json", log_schema.clone())
        .unwrap()
        .prepare()
        .unwrap();
    let summary_validator = jsonschema::options()
        .with_registry(&registry)
        .with_base_uri("https://example.invalid/summary.json")
        .build(&summary_schema)
        .unwrap();

    // 1. Plain `sandyard run` with `exit 7` (control) and `kill -KILL $$`: exit 137, pre-K3
    //    message, golden `summary.json` and `log.json` (valid against both schemas, no `signal`).
    let (ec, _eout, eerr) = end(owner.sandyard().args([
        "run",
        "--yard",
        "y-plain-exit",
        "--memory",
        "512M",
        "--time-limit",
        "120s",
        "--",
        "/bin/sh",
        "-c",
        "exit 7",
    ]));
    assert_eq!(ec, Some(7), "{eerr}");
    let (sc, sout, serr) = end(owner
        .sandyard()
        .args(["log", "--json", "--yard", "y-plain-exit"]));
    assert_eq!(sc, Some(0), "{sout}{serr}");
    let exit_summary: Value = serde_json::from_str(&sout).unwrap();
    assert!(summary_validator.is_valid(&exit_summary), "{exit_summary}");
    assert_eq!(exit_summary["data"]["exit_code"], 7);

    let (code, _out, err) = end(owner.sandyard().args([
        "run",
        "--yard",
        "y-plain-sig",
        "--memory",
        "512M",
        "--time-limit",
        "120s",
        "--",
        "/bin/sh",
        "-c",
        "kill -KILL $$",
    ]));
    assert_eq!(code, Some(137), "{err}");
    assert!(
        err.contains("The command has ended with the exit code 137."),
        "plain run lost pre-K3 signal message: {err}"
    );

    let (sc, sout, serr) = end(owner
        .sandyard()
        .args(["log", "--json", "--yard", "y-plain-sig"]));
    assert_eq!(sc, Some(0), "{sout}{serr}");
    let summary: Value = serde_json::from_str(&sout).unwrap();
    assert!(summary_validator.is_valid(&summary), "{summary}");
    assert_eq!(summary["data"]["reason"], "command-exited");
    assert_eq!(summary["data"]["exit_code"], 137);
    let end_event = summary["data"]["events"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let end_time = end_event["time"].as_str().unwrap().to_owned();
    let golden_end = serde_json::json!({
        "schema_version": 1,
        "event": "end",
        "exit_code": 137,
        "nono_audit": { "state": "intact" },
        "reason": "command-exited",
        "time": end_time,
    });
    assert_eq!(
        end_event, golden_end,
        "summary end event diverged from pre-K3 golden"
    );

    let (fc, fout, ferr) =
        end(owner
            .sandyard()
            .args(["log", "--follow", "--json", "--yard", "y-plain-sig"]));
    assert_eq!(fc, Some(0), "{fout}{ferr}");
    let follow_end: Value = serde_json::from_str(fout.lines().last().unwrap()).unwrap();
    assert!(log_validator.is_valid(&follow_end), "{follow_end}");
    assert_eq!(
        follow_end, golden_end,
        "follow end event diverged from pre-K3 golden"
    );
    // Direct human `log` and `log --follow` keep pre-K3 exit-code 137 wording.
    let (hlc, hlout, hlerr) = end(owner.sandyard().args(["log", "--yard", "y-plain-sig"]));
    assert_eq!(hlc, Some(0), "{hlout}{hlerr}");
    assert!(
        hlout.contains("137"),
        "human log lost 137 status: {hlout:?}"
    );
    let mut hfollow = owner.sandyard();
    hfollow.args(["log", "--follow", "--yard", "y-plain-sig"]);
    let (hfc, hfout, hferr) = end(&mut hfollow);
    assert_eq!(hfc, Some(0), "{hfout}{hferr}");
    assert!(
        hfout.contains("137"),
        "human follow lost 137 status: {hfout:?}"
    );

    // 2. `sandyard task` killed by SIGKILL vs true `exit 137`: public summary & follow JSON
    //    match pre-K3 golden, while `task` distinguishes `signal: 9` from `exit_code: 137`
    //    and writes the matching private stop record (`Some(9)` vs `None`).
    let r_sig = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &[
                    "--yard",
                    "y-task-sig",
                    "--",
                    "/bin/sh",
                    "-c",
                    "kill -KILL $$",
                ],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r_sig.status.code(), Some(11));
    assert_eq!(r_sig.report.end, TaskEnd::CommandFailed);
    assert_eq!(r_sig.report.exit_code, None);
    assert_eq!(r_sig.report.signal, Some(libc::SIGKILL));
    let (sc, sout, serr) = end(owner
        .sandyard()
        .args(["log", "--json", "--yard", "y-task-sig"]));
    assert_eq!(sc, Some(0), "{sout}{serr}");
    let task_summary: Value = serde_json::from_str(&sout).unwrap();
    assert!(summary_validator.is_valid(&task_summary), "{task_summary}");
    let task_end_event = task_summary["data"]["events"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(task_end_event["exit_code"], 137);
    assert!(task_end_event.get("signal").is_none(), "{task_end_event}");

    let r_exit137 = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-task-137", "--", "/bin/sh", "-c", "exit 137"],
            ),
            b"",
        ),
        PATIENCE,
    );
    assert_eq!(r_exit137.status.code(), Some(11));
    assert_eq!(r_exit137.report.end, TaskEnd::CommandFailed);
    assert_eq!(r_exit137.report.exit_code, Some(137));
    assert_eq!(r_exit137.report.signal, None);
    let yard_137 = owner.paths().yards_dir.join("y-task-137");
    let anchor_137 = File::open(&yard_137).unwrap();
    let hist_137 = sandyard::yards::history(&anchor_137).unwrap();
    let stop_137 = hist_137.record.unwrap().stopped.unwrap();
    let run_137 = r_exit137.report.run.as_ref().unwrap();
    assert_eq!(&stop_137.run, run_137);
    assert_eq!(
        sandyard::yards::read_task_stop(&anchor_137, run_137),
        Some(None)
    );

    // 3. Must 4: Caller A holds exclusive flock on `logs_dir`; unrelated Caller B writes output,
    //    commits, and still delivers its JSON report promptly while A stays paused with the lock.
    fs::create_dir_all(&owner.paths().logs_dir).unwrap();
    let held_logs_lock = File::open(&owner.paths().logs_dir).unwrap();
    held_logs_lock.lock().unwrap();
    let started = Instant::now();
    let script_b = format!(
        "echo hello-while-locked; {}",
        git_commit_cmd("locked.txt", "ok", "locked-commit", "")
    );
    let res_b = Harness::outcome(
        Harness::run(
            task(
                &owner,
                "120s",
                &["--yard", "y-lock-b", "--", "/bin/sh", "-c", &script_b],
            ),
            b"",
        ),
        Duration::from_secs(30),
    );
    let took = started.elapsed();
    assert_eq!(
        res_b.status.code(),
        Some(0),
        "{:?} err={}",
        res_b.report,
        res_b.raw_stderr
    );
    assert_eq!(res_b.report.end, TaskEnd::WithCommits);
    assert_eq!(
        (res_b.report.commits, res_b.report.files_changed),
        (Some(1), Some(1))
    );
    assert!(
        res_b
            .raw_stderr
            .contains("could not remove an old task output file"),
        "expected skipped-prune warning while lock held: {:?}",
        res_b.raw_stderr
    );
    assert!(took < Duration::from_secs(30), "took {took:?}");
    drop(held_logs_lock);

    owner.nothing_is_left();
}

/// Claude's offered-back probe as a test: per the documented definition, a commit of a running
/// task that the owner has already taken onto their branch (with or without `sync`, fast-forward
/// or merge commit) is on the owner's side and does not count as unlanded task work; a later
/// commit after that still counts as 1 commit / 1 file.
#[test]
fn task_own_commit_taken_by_owner_and_offered_back() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let g = "git -c maintenance.auto=false -c gc.auto=0";

    let owner_git = |args: &[&str]| {
        let out = helpers::git::git_command(&project)
            .args([
                "-c",
                "user.name=Owner",
                "-c",
                "user.email=owner@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "owner git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    for (yard, sync, merge, more, want_code, want_end, want_counts) in [
        (
            "h-taken-no-sync",
            false,
            false,
            false,
            10,
            TaskEnd::WithoutCommits,
            (Some(0), Some(0)),
        ),
        (
            "h-ff-sync",
            true,
            false,
            false,
            10,
            TaskEnd::WithoutCommits,
            (Some(0), Some(0)),
        ),
        (
            "h-merge-sync",
            true,
            true,
            false,
            10,
            TaskEnd::WithoutCommits,
            (Some(0), Some(0)),
        ),
        (
            "h-ff-sync-second",
            true,
            false,
            true,
            0,
            TaskEnd::WithCommits,
            (Some(1), Some(1)),
        ),
    ] {
        let after = if more {
            git_commit_cmd(&format!("{yard}-second.txt"), "s", "second", "")
        } else {
            "true".to_owned()
        };
        let script = format!(
            "{} && touch \"$HOME/committed\" && i=0; \
             while [ ! -e \"$HOME/go\" ] && ! {g} rev-parse -q --verify refs/sandyard/yours/main >/dev/null; \
             do sleep 0.2; i=$((i+1)); [ $i -gt 300 ] && exit 9; done; {after}",
            git_commit_cmd(&format!("{yard}-task.txt"), "t", "task", "")
        );
        let mut caller = Caller::start(&mut task(
            &owner,
            "180s",
            &["--yard", yard, "--", "/bin/sh", "-c", &script],
        ));
        until("committed", PATIENCE, || {
            owner.home(yard).join("committed").exists()
        });
        if merge {
            fs::write(project.join(format!("{yard}-own.txt")), "o\n").unwrap();
            owner_git(&["add", &format!("{yard}-own.txt")]);
            owner_git(&["commit", "-q", "-m", "owner"]);
        }
        let copy = copy_of(&owner, yard);
        owner_git(&["fetch", "-q", copy.to_str().unwrap(), "main"]);
        let how = if merge { "--no-ff" } else { "--ff-only" };
        owner_git(&["merge", "-q", "--no-edit", how, "FETCH_HEAD"]);
        if sync {
            let (sc, so, se) = end(owner.sandyard().args(["sync", "--yard", yard]));
            assert_eq!(sc, Some(0), "{yard} sync failed: {so}{se}");
        } else {
            fs::write(owner.home(yard).join("go"), "").unwrap();
        }
        let status = caller.end();
        let rep = report(&caller.said());
        assert_eq!(status.code(), Some(want_code), "{yard}: {rep:?}");
        assert_eq!(rep.end, want_end, "{yard}: {rep:?}");
        assert_eq!(
            (rep.commits, rep.files_changed),
            want_counts,
            "{yard}: {rep:?}"
        );
    }

    owner.nothing_is_left();
}

#[test]
fn waited_for_attach_hint_commands_work_with_two_yards_from_outside_git() {
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");

    // Make a second, stopped yard so commands without `--run` fail in a multi-yard project.
    let mut peer = owner.run(&["--yard", "peer", "--", "/bin/true"]);
    let (peer_code, peer_out, peer_err) = end(&mut peer);
    assert_eq!(peer_code, Some(0), "{peer_out}{peer_err}");

    let script = "touch \"$HOME/ready\"; while [ ! -e \"$HOME/done\" ]; do sleep 0.05; done";
    let mut caller = Caller::start(&mut task(
        &owner,
        "180s",
        &["--yard", "chosen", "--", "/bin/sh", "-c", script],
    ));
    until("chosen ready", PATIENCE, || {
        owner.home("chosen").join("ready").exists()
    });

    // Attach from outside any Git repository with `--project`: refused with `waited-for`,
    // and both printed commands must carry `--run ID` and run word for word from outside Git.
    let (attach_code, attach_out, attach_err) = end(owner
        .sandyard()
        .current_dir(&owner.base)
        .args(["attach", "--project"])
        .arg(&project)
        .args(["--yard", "chosen"]));
    assert_eq!(
        attach_code,
        Some(sandyard::types::REFUSAL_EXIT_CODE),
        "{attach_out}{attach_err}"
    );
    let refused = "sandyard: refused: waited-for";
    assert!(attach_err.contains(refused), "{attach_err}");
    let (_, rest) = attach_err
        .split_once("To look on: ")
        .unwrap_or_else(|| panic!("missing log hint: {attach_err}"));
    let (log_cmd, rest) = rest
        .split_once("\nTo end the run: ")
        .unwrap_or_else(|| panic!("missing stop hint: {attach_err}"));
    let stop_cmd = rest.lines().next().expect("missing stop command");
    let run_id = log_cmd
        .strip_prefix("sandyard log --follow --run ")
        .unwrap_or_else(|| panic!("unexpected log command: {log_cmd}"));
    assert!(!run_id.is_empty(), "{log_cmd}");
    let expected_stop = format!("sandyard stop --run {run_id}");
    assert_eq!(stop_cmd, expected_stop, "{attach_err}");

    let log_args: Vec<&str> = log_cmd.split_whitespace().skip(1).collect();
    let stop_args: Vec<&str> = stop_cmd.split_whitespace().skip(1).collect();

    let log_child = owner
        .sandyard()
        .current_dir(&owner.base)
        .args(&log_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stop = owner.sandyard();
    stop.current_dir(&owner.base).args(&stop_args);
    let (stop_code, stop_out, stop_err) = end(&mut stop);
    assert_eq!(stop_code, Some(0), "{stop_out}{stop_err}");

    let log_done = log_child.wait_with_output().unwrap();
    let log_out = String::from_utf8_lossy(&log_done.stdout);
    let log_err = String::from_utf8_lossy(&log_done.stderr);
    assert_eq!(log_done.status.code(), Some(0), "{log_out}{log_err}");
    assert!(log_out.contains(run_id), "{log_out}{log_err}");

    let status = caller.end();
    let rep = report(&caller.said());
    assert_eq!(status.code(), Some(EXIT_STOPPED), "{rep:?}");
    assert_eq!(rep.end, TaskEnd::Stopped, "{rep:?}");
    let got_run = rep.run.as_ref().map(sandyard::types::RunId::as_str);
    assert_eq!(got_run, Some(run_id), "{rep:?}");

    owner.nothing_is_left();
}

/// `sandyard task` warns on stderr at every start when the agent program leads into another Git
/// project with a yard, starts the yard as usual, and keeps stdout as one unchanged JSON report.
#[test]
fn a_task_with_a_program_in_another_project_warns_on_stderr_and_keeps_json() {
    let Some(owner) = Owner::new() else { return };
    let git_init = |dir: &Path| {
        fs::create_dir_all(dir).unwrap();
        let id = [
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
        ];
        git(dir, &["init", "-q", "--template=", "-b", "main"]);
        git(
            dir,
            &[&id[..], &["commit", "-q", "--allow-empty", "-m", "first"]].concat(),
        );
    };
    let make_yard = |project: &Path, name: &str| {
        let identity = sandyard::yards::identify_project(project).unwrap();
        let id = sandyard::types::YardId::new(name).unwrap();
        let (yard, lock) = sandyard::yards::acquire_yard(
            &owner.paths(),
            &identity,
            Some(sandyard::types::PresetKind::Claude),
            Some(&id),
        )
        .unwrap();
        sandyard::yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
    };

    let yard = owner.default_claude("exit 0");

    let other = owner.base.join("other");
    git_init(&other);
    make_yard(&other, "other-yard");

    let linked = owner.base.join("linked");
    git(
        &other,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );

    let outer = owner.base.join("outer");
    let sub_origin = owner.base.join("sub-origin");
    git_init(&outer);
    git_init(&sub_origin);
    let id = [
        "-c",
        "user.name=Owner",
        "-c",
        "user.email=owner@example.invalid",
    ];
    git(
        &outer,
        &[
            &id[..],
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "-q",
                "add",
                sub_origin.to_str().unwrap(),
                "sub",
            ],
        ]
        .concat(),
    );
    git(&outer, &[&id[..], &["commit", "-q", "-m", "sub"]].concat());
    make_yard(&outer, "outer-yard");
    let sub = outer.join("sub");

    let quiet = owner.base.join("quiet");
    git_init(&quiet);

    let expected = |program: &Path, project: &Path, listed: Option<&Path>| {
        let mut text = format!(
            "sandyard: warning: Claude Code starts from {program:?}, which leads into your \
             project {project:?}. Agents work there too, and what you land there can change this \
             program for your yards.\nTo avoid that, install Claude Code outside your projects."
        );
        if let Some(dir) = listed {
            text += &format!(" If {dir:?} is in tool_dirs, take it out.");
        }
        text
    };
    let run_task = || {
        let (code, out, err) = end(&mut task(&owner, "120s", &["claude", "--", "-p", "hi"]));
        assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err}");
        let rep = parse_and_validate_single_report(&out);
        assert_eq!(rep.end, TaskEnd::WithoutCommits);
        (out, err)
    };

    // Control outside every project: valid JSON on stdout, no warning on stderr.
    let (_, err) = run_task();
    assert!(!err.contains("sandyard: warning:"), "{err}");

    // Another project without any yard: no warning.
    let quiet_bin = quiet.join("bin");
    owner.program("quiet/bin/claude", "#!/bin/sh\nexit 0\n");
    owner.rules(&format!("tool_dirs = [{quiet_bin:?}]\n"));
    let (_, err) = run_task();
    assert!(!err.contains("sandyard: warning:"), "{err}");

    // Direct program in `other`: warns on stderr at both first and second start; stdout stays JSON.
    let other_bin = other.join("bin");
    let waits = "#!/bin/sh\ntouch ~/begun; until test -e ~/finish; do sleep 0.05; done\n";
    let direct = owner.program("other/bin/claude", waits);
    owner.rules(&format!("tool_dirs = [{other_bin:?}]\n"));
    let want = expected(&direct, &other, Some(&other_bin));
    for attempt in ["first start", "second start"] {
        let [begun, finish] = ["begun", "finish"].map(|name| owner.home(&yard).join(name));
        for old in [&begun, &finish] {
            let _ = fs::remove_file(old);
        }
        let words = ["claude", "--", "-p", "hi"];
        let mut caller = Caller::start(&mut task(&owner, "120s", &words));
        until("the agent has begun", PATIENCE, || begun.exists());
        // At the start, not after hours of work together with the report.
        let err = Caller::text(&caller.err);
        assert!(
            err.contains(&want),
            "{attempt}:\nwant:\n{want}\ngot:\n{err}"
        );
        fs::write(&finish, "").unwrap();
        assert_eq!(caller.end().code(), Some(EXIT_WITHOUT_COMMITS), "{attempt}");
        let report = parse_and_validate_single_report(&caller.said());
        assert_eq!(report.end, TaskEnd::WithoutCommits, "{attempt}");
        // Once in the whole task, so also not again with the report.
        let err = Caller::text(&caller.err);
        assert_eq!(err.matches(&want).count(), 1, "{attempt}:\n{err}");
    }

    // Linked worktree of `other`.
    let linked_bin = linked.join("bin");
    let in_linked = owner.program("linked/bin/claude", "#!/bin/sh\nexit 0\n");
    owner.rules(&format!("tool_dirs = [{linked_bin:?}]\n"));
    let want = expected(&in_linked, &linked, Some(&linked_bin));
    let (_, err) = run_task();
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");

    // Submodule inside `outer`.
    let sub_bin = sub.join("bin");
    let in_sub = owner.program("outer/sub/bin/claude", "#!/bin/sh\nexit 0\n");
    owner.rules(&format!("tool_dirs = [{sub_bin:?}]\n"));
    let want = expected(&in_sub, &outer, Some(&sub_bin));
    let (_, err) = run_task();
    assert!(err.contains(&want), "want:\n{want}\ngot:\n{err}");

    owner.nothing_is_left();
}
