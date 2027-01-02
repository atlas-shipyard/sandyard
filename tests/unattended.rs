//! Runs that go on when the terminal closes, and the warning about a logout, with the real program,
//! the real service and whole yards.
//!
//! The closed terminals here are the test's own. Nobody is logged out and no setting is changed,
//! except in `only_the_setting_lets_a_run_outlive_the_last_logout`, which needs a machine that is
//! thrown away.

mod helpers;

use helpers::{
    failpoints::{self, ASK, GONE, has_ended, processes, until},
    owner::{Owner, end, property, unit},
    terminal::{Guard, Window},
};
use sandyard::types::{EndReason, REFUSAL_EXIT_CODE, RunId};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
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

const STOPPED: &str = "\nThe run was stopped.\nThe record of nono could not be checked, because \
                       the run was ended early.\n";
const LOGOUT: &str = "log out everywhere";
/// A start can take some seconds on a busy computer, and so can a few steps.
const PATIENCE: Duration = Duration::from_secs(60);
/// The last lines of a run wait for the disk. This only ends a test that hangs.
const WRITTEN: Duration = Duration::from_secs(300);

/// A command that writes a megabyte, asks for one more server, notes the step in `~/step`, and
/// begins again. No pipe and no terminal holds a megabyte, so it stands still as soon as nobody
/// takes its output. When its input ends, it notes that in `~/input-ended`.
fn busy() -> [String; 4] {
    let script = format!(
        "{ASK}
import threading, time
def read():
    sys.stdin.read()
    open(os.environ['HOME'] + '/input-ended', 'w')
threading.Thread(target=read, daemon=True).start()
print('ready', flush=True)
step = 0
while True:
    step += 1
    for _ in range(16):
        sys.stdout.write('x' * 65535 + '\\n')
    sys.stdout.flush()
    ask(f'step-{{step}}.example')
    with open(os.environ['HOME'] + '/step.new', 'w') as f:
        f.write(str(step))
    os.rename(os.environ['HOME'] + '/step.new', os.environ['HOME'] + '/step')
    time.sleep(0.1)"
    );
    ["--".into(), "/usr/bin/python3".into(), "-c".into(), script]
}

fn busy_run(owner: &Owner, flags: &[&str]) -> Command {
    let busy = busy();
    let words: Vec<&str> = flags
        .iter()
        .copied()
        .chain(busy.iter().map(|w| &**w))
        .collect();
    owner.run(&words)
}

fn step(owner: &Owner) -> u32 {
    let text = fs::read_to_string(owner.home("yard-1").join("step"));
    text.map_or(0, |text| text.parse().unwrap())
}

fn input_ended(owner: &Owner) -> bool {
    owner.home("yard-1").join("input-ended").exists()
}

/// Whether the command of [`busy`] still runs. One that is killed and waits for the disk runs no
/// more of its program.
fn works(run: &str) -> bool {
    let killed = |pid: i32| {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let sets = status.lines().filter_map(|line| line.split_once("Pnd:"));
        sets.filter_map(|(_, set)| u64::from_str_radix(set.trim(), 16).ok())
            .any(|set| set & (1 << (libc::SIGKILL - 1)) != 0)
    };
    let command = |(_, line): &(i32, String)| line.starts_with("/usr/bin/python3 -c");
    let mut all = processes(&unit(run)).into_iter().filter(command);
    all.any(|(pid, _)| !has_ended(pid) && !killed(pid))
}

/// The run does several more steps, each with a megabyte, and `sandyard log` shows them.
fn goes_on(owner: &Owner, run: &str, patience: Duration) {
    let target = step(owner) + 8;
    until("the run goes on", patience, || step(owner) >= target);
    assert_eq!(property(&unit(run), "ActiveState"), "active");
    // The supervisor looks for what nono has refused ten times a second, and later on a busy computer.
    // So the line can come a moment after the step.
    let shown = format!("step-{}.example", target - 1);
    let limit = Instant::now() + patience;
    loop {
        let (code, out, err) = end(owner.sandyard().arg("log"));
        assert_eq!((code, &*err), (Some(0), ""));
        assert!(out.contains(&format!("Run {run}, yard yard-1")), "{out}");
        if out.contains(&shown) {
            break;
        }
        assert!(Instant::now() < limit, "{shown} is missing: {out}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The owner comes back in another window.
fn stop_from_a_new_terminal(owner: &Owner, run: &str) {
    let mut window = Window::new(30, 200);
    let mut stop = window.start(owner.sandyard().arg("stop"));
    window.read_to("The run has ended.\r\n");
    assert_eq!(stop.end().code(), Some(0));
    assert_eq!(owner.end_in_log(run), (EndReason::StoppedByOwner, None));
    owner.nothing_is_left();
}

fn the_run(owner: &Owner) -> String {
    let runs = owner.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs.into_iter().next().unwrap()
}

// ---------------------------------------------------------------------------
// The terminal closes
// ---------------------------------------------------------------------------

#[test]
fn an_unattended_run_works_on_when_its_terminal_closes() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut busy_run(&owner, &["--unattended"]));
    window.read_to("ready\r\n");
    let run = the_run(&owner);
    drop(window);
    launcher.end();
    goes_on(&owner, &run, PATIENCE);
    stop_from_a_new_terminal(&owner, &run);
}

/// As on a server, for example `ssh server sandyard run claude -- -p "..."`.
#[test]
fn a_run_without_any_terminal_works_on_when_its_launcher_is_killed() {
    let Some(owner) = Owner::new() else { return };
    let mut command = busy_run(&owner, &[]);
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut launcher = Guard(command.spawn().unwrap());
    let mut output = launcher.0.stdout.take().unwrap();
    output.read_exact(&mut [0; 6]).unwrap();
    let run = the_run(&owner);
    launcher.0.kill().unwrap();
    launcher.end();
    drop(output);
    goes_on(&owner, &run, PATIENCE);
    stop_from_a_new_terminal(&owner, &run);
}

/// A program gives the command its input and is killed in the middle, or before the end. The command
/// cannot tell that from the whole input, so the log, the end and the result say it. The controls
/// are the same runs with the end of the input, which say nothing.
#[test]
fn an_input_that_is_cut_off_is_told_and_the_run_goes_on() {
    const SAID: &str = "The input of the command was cut off, because the program that gave it was \
                        gone or hung before the end.";
    // `task` waits for the end, and goes on alone after such a kill. `waits` is a command that works
    // on after its input. The other one ends at once, so that the line comes with the last ones.
    for (task, whole, waits) in [
        (false, false, true),
        (false, true, true),
        (false, false, false),
        (true, false, false),
        (true, true, false),
    ] {
        let what = format!("task: {task}, whole: {whole}, waits: {waits}");
        let Some(owner) = Owner::new() else { return };
        let script = format!(
            "import os, sys, time
home = os.environ['HOME']
print('ready', flush=True)
text = os.read(0, 6)
open(home + '/part', 'w').close()
while more := os.read(0, 100): text += more
with open(home + '/input.new', 'wb') as f: f.write(text)
os.rename(home + '/input.new', home + '/input')
while {} and not os.path.exists(home + '/go'): time.sleep(0.05)",
            if waits { "True" } else { "False" }
        );
        let command = ["--", "/usr/bin/python3", "-c", &script];
        let mut launcher = if task {
            let mut task = owner.sandyard();
            task.args(["task", "--memory", "512M", "--max-processes", "128"]);
            task.args(["--cpus", "1.5", "--time-limit", "120s"]);
            task.args(command);
            task
        } else {
            owner.run(&[&["--unattended"][..], &command].concat())
        };
        launcher.stdin(Stdio::piped()).stdout(Stdio::null());
        let mut launcher = Guard(launcher.stderr(Stdio::null()).spawn().unwrap());
        let mut input = launcher.0.stdin.take().unwrap();
        input.write_all(b"a part").unwrap();
        let home = owner.home("yard-1");
        let there = |name: &str| home.join(name).exists();
        until("the command has a part", PATIENCE, || there("part"));
        let run = the_run(&owner);
        let input = (!whole).then_some(input);
        if whole {
            until("the command has it all", PATIENCE, || there("input"));
        }
        if waits || !whole {
            launcher.0.kill().unwrap();
        }
        launcher.end();
        drop(input);
        until("the run has gone on", PATIENCE, || there("input"));
        assert_eq!(fs::read(home.join("input")).unwrap(), b"a part", "{what}");

        if waits {
            // The owner comes back and sees the end.
            let errors = owner.base.join("errors");
            let mut attach = owner.sandyard();
            attach.arg("attach").stdin(Stdio::null());
            attach.stdout(Stdio::piped());
            attach.stderr(fs::File::create(&errors).unwrap());
            let mut attach = Guard(attach.spawn().unwrap());
            let mut output = attach.0.stdout.take().unwrap();
            output.read_exact(&mut [0; 6]).unwrap();
            fs::write(home.join("go"), "").unwrap();
            assert_eq!(attach.end().code(), Some(0), "{what}");
            let told = fs::read_to_string(errors).unwrap();
            assert!(told.contains("\nThe command has ended.\n"), "{told}");
            assert_eq!(told.contains(SAID), !whole, "{what}: {told}");
        }
        until("the run has ended", PATIENCE, || {
            !["active", "deactivating"].contains(&&*property(&unit(&run), "ActiveState"))
        });
        assert_eq!(
            owner.end_in_log(&run),
            (EndReason::CommandExited, Some(0)),
            "{what}"
        );
        let (code, log, err) = end(owner.sandyard().arg("log"));
        assert_eq!(code, Some(0), "{what}: {err}");
        assert_eq!(log.matches(SAID).count(), usize::from(!whole), "{log}");
        let (code, result, err) = end(owner.sandyard().arg("result"));
        assert_eq!(code, Some(0), "{what}: {err}");
        let line = "  input    cut off, so the command got only a part of it\n";
        assert_eq!(result.contains(line), !whole, "{what}: {result}");
        let (code, json, err) = end(owner.sandyard().args(["result", "--json"]));
        assert_eq!(code, Some(0), "{what}: {err}");
        assert_eq!(json.contains("\"input_cut\":true"), !whole, "{json}");
        let json = serde_json::from_str(&json).unwrap();
        let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
        assert!(jsonschema::validator_for(&schema).unwrap().is_valid(&json));
        owner.nothing_is_left();
        println!("{what}: as expected");
    }
}

#[test]
fn an_interactive_run_ends_with_its_terminal() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut busy_run(&owner, &[]));
    window.read_to("ready\r\n");
    let run = the_run(&owner);
    // The control: while the window is there, the same run works.
    let target = step(&owner) + 3;
    until("the run works", PATIENCE, || {
        while window.look(0) {}
        step(&owner) >= target
    });
    // Not when it has ended before, for example by its time limit.
    assert!(works(&run));
    drop(window);
    // The yard does not work on, also when the supervisor waits for a slow disk.
    until("nothing works in the yard", GONE, || !works(&run));
    // The launcher ends with its terminal, and never as after a success.
    assert_eq!(launcher.end().signal(), Some(libc::SIGHUP));
    until("the end is written", WRITTEN, || {
        property(&unit(&run), "ActiveState") == "failed"
    });
    assert_eq!(owner.end_in_log(&run), (EndReason::TerminalClosed, None));
    // Its launcher is gone, so the next command puts its last file away.
    assert_eq!(end(&mut owner.script("true")).0, Some(0));
    owner.nothing_is_left();
}

/// An output on a full disk is no closed terminal. The launcher names the error in the window, and
/// the run is stopped for it, so neither the log nor the last words speak of a closed terminal. The
/// control is [`an_interactive_run_ends_with_its_terminal`].
#[test]
fn an_interactive_run_whose_output_cannot_be_written_is_stopped_and_says_why() {
    let Some(owner) = Owner::new() else { return };
    let mut window = Window::new(30, 200);
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let mut command = busy_run(&owner, &[]);
    let mut launcher = window.start_with(&mut command, [None, Some(full.into()), None]);
    window.read_to("cannot be written here. Could not show the output: No space left on device");
    let run = the_run(&owner);
    let shown = window.read_to("The run was stopped.");
    assert!(!shown.contains("terminal"), "{shown}");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    until("nothing works in the yard", GONE, || !works(&run));
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    owner.nothing_is_left();
}

/// A command that has ended with 0 before its output failed keeps its reason and its code in the log
/// and in the words of the end, but the launcher does not end with 0: a part of the output is lost.
/// No word says that the run was stopped.
#[test]
fn a_command_that_ended_before_its_output_failed_does_not_end_the_launcher_with_0() {
    let Some(owner) = Owner::new() else { return };
    let shown = end_before_the_output_fails(&owner, &[]);
    assert!(!shown.contains("stays"), "{shown}");
}

/// With `--rm` the yard stays as well, because a part of the output is lost. The words name that, and
/// not an end that nobody knows: the line above has said the exit code.
#[test]
fn a_throwaway_yard_whose_output_failed_stays_for_the_lost_output() {
    let Some(owner) = Owner::new() else { return };
    let shown = end_before_the_output_fails(&owner, &["--rm"]);
    let yard = owner
        .yards()
        .into_iter()
        .find(|name| !name.starts_with('.'));
    let yard = yard.expect("the yard of --rm stays");
    let said = format!(
        "The yard {yard} stays, because of this: the connection to the run was lost, or a part of \
         its output."
    );
    assert!(shown.contains(&said), "{shown}");
    assert!(!shown.contains("not clear"), "{shown}");
}

/// Runs a command that writes more than a pipe holds and ends with 0, then closes the pipe of its
/// output. Returns what the window has shown from the failed write on.
fn end_before_the_output_fails(owner: &Owner, options: &[&str]) -> String {
    let mut window = Window::new(30, 200);
    // More than the pipe to the test holds, and less than the way before it, so the command ends.
    let script = "import os, sys
sys.stdout.write('x' * 100000)
sys.stdout.flush()
open(os.environ['HOME'] + '/ended', 'w')";
    let words = [options, &["--", "/usr/bin/python3", "-c", script]].concat();
    let mut command = owner.run(&words);
    let (reader, writer) = std::io::pipe().unwrap();
    let mut launcher = window.start_with(&mut command, [None, Some(writer.into()), None]);
    // With `--rm` the yard has its first name for a while.
    until("the command has written", PATIENCE, || {
        let mut yards = owner.yards().into_iter();
        yards.any(|name| owner.home(&name).join("ended").exists())
    });
    let run = the_run(owner);
    let gone = |(_, line): &(i32, String)| !line.starts_with("/usr/bin/python3 -c");
    until("the command has ended", PATIENCE, || {
        processes(&unit(&run)).iter().all(gone)
    });
    // The supervisor has heard the end of the command by now.
    std::thread::sleep(Duration::from_secs(2));
    drop(reader);
    window.read_to("cannot be written here. Could not show the output: Broken pipe");
    let mut shown = window.read_to("The command has ended with the exit code 0.");
    assert!(!shown.contains("stopped"), "{shown}");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    while window.look(0) {}
    shown += &window.shown();
    let (end, stays) = owner.end_and_why_it_stays(&run);
    assert_eq!(end, (EndReason::CommandExited, Some(0)));
    let lost = "the connection to the run was lost, or a part of its output";
    assert_eq!(stays.as_deref(), options.contains(&"--rm").then_some(lost));
    owner.nothing_is_left();
    shown
}

/// For how many seconds this process has run.
fn age(pid: &str) -> u64 {
    let mut ps = Command::new("/usr/bin/ps");
    let out = ps.args(["-o", "etimes=", "-p", pid]).output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The supervisor stands still, as it does when it waits for a disk. It is only held for 20 s, and its
/// own look at the terminal and the time comes after that. The time contains the start, which may take 30 s.
#[test]
fn a_yard_ends_while_its_supervisor_stands_still() {
    for (closes, limit, reason) in [
        (true, 120, EndReason::TerminalClosed),
        (false, 45, EndReason::TimeLimitExceeded),
    ] {
        let Some(owner) = Owner::with_patience(3) else {
            return;
        };
        owner.fail("later AskWall");
        let words = busy();
        let mut command = owner.sandyard();
        command.args(["run", "--memory", "512M", "--max-processes", "128"]);
        command.args(["--cpus", "1.5", "--time-limit", &format!("{limit}s")]);
        command.args(words);
        let mut window = Window::new(30, 200);
        let mut launcher = window.start(&mut command);
        window.read_to("ready\r\n");
        let run = the_run(&owner);
        if !closes {
            let supervisor = property(&unit(&run), "MainPID");
            until("the time is nearly over", GONE + PATIENCE, || {
                while window.look(0) {}
                age(&supervisor) >= limit - 12
            });
        }
        owner.hold_from_now();
        owner.until_held();
        // The control: the yard works on without its supervisor.
        std::thread::sleep(Duration::from_secs(1));
        assert!(works(&run), "{reason:?}");
        let mut window = Some(window);
        if closes {
            window = None;
        }
        until("nothing works in the yard", GONE, || !works(&run));
        assert!(!owner.hold_ran_out(), "{reason:?}");
        owner.release();
        // Its launcher shows the end in the window that is still there.
        until("the launcher has ended", PATIENCE, || {
            while window.as_mut().is_some_and(|window| window.look(0)) {}
            launcher.0.try_wait().unwrap().is_some()
        });
        if !closes {
            assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
        }
        until("the end is written", WRITTEN, || {
            property(&unit(&run), "ActiveState") != "active"
        });
        assert_eq!(owner.end_in_log(&run), (reason, None));
    }
}

// ---------------------------------------------------------------------------
// The terminal hangs
// ---------------------------------------------------------------------------

/// A connection that was cut does not close the terminal on the server: that can take a quarter of
/// an hour. Until then the launcher is there, and nobody takes what it shows.
#[test]
fn an_unattended_run_lets_go_of_a_terminal_that_hangs() {
    let Some(owner) = Owner::with_patience(3) else {
        return;
    };
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut busy_run(&owner, &["--unattended"]));
    let message = window.read_to("ready\r\n");
    let hint = "Output that nobody takes for 3 s, or for 10 s at the end, is dropped.";
    assert!(message.contains(hint), "{message}");
    let run = the_run(&owner);
    goes_on(&owner, &run, PATIENCE);
    assert!(launcher.0.try_wait().unwrap().is_none());
    assert_eq!(dropped(&owner), 1);

    // Somebody is there again, sees what had waited, and hears what has happened.
    let waited = window.read_to("\r\nNobody took the output for 3 s, so the run goes on alone, ");
    assert!(waited.contains("xxx"));
    window.read_to("the output since then is gone, and the command gets no more input.\r\n");
    window.read_to(&format!("To see the log: sandyard log --run {run}\r\n"));
    window.read_to(&format!("To end it: sandyard stop --run {run}\r\n"));
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    goes_on(&owner, &run, PATIENCE);
    // A terminal has no end that it could show. The command would wait.
    assert!(!input_ended(&owner));
    stop_from_a_new_terminal(&owner, &run);
    assert_eq!(dropped(&owner), 1);
}

/// The same without a terminal, and the launcher wakes up only after the end of the run. Here the
/// input of the command ends.
#[test]
fn a_launcher_that_wakes_up_after_the_end_says_so() {
    let Some(owner) = Owner::with_patience(3) else {
        return;
    };
    let errors = owner.base.join("errors");
    let mut command = busy_run(&owner, &[]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(fs::File::create(&errors).unwrap());
    let mut launcher = Guard(command.spawn().unwrap());
    let _open = launcher.0.stdin.take().unwrap();
    let mut output = launcher.0.stdout.take().unwrap();
    output.read_exact(&mut [0; 6]).unwrap();
    let run = the_run(&owner);
    assert!(!input_ended(&owner));
    goes_on(&owner, &run, PATIENCE);
    // Another thread of the command notes it.
    until("the input has ended", PATIENCE, || input_ended(&owner));
    assert_eq!(end(owner.sandyard().arg("stop")).0, Some(0));
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
    assert!(launcher.0.try_wait().unwrap().is_none());
    output.read_to_end(&mut Vec::new()).unwrap();
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    let said = fs::read_to_string(errors).unwrap();
    let last = format!(
        "\nNobody took the output for 3 s, so the run went on alone, the output since then is gone, \
         and the command got no more input. So this program ends with the exit code 1.\n{STOPPED}To see the log: sandyard log --run {run}\n"
    );
    assert!(said.ends_with(&last), "{said}");
    owner.nothing_is_left();
}

/// Four kilobytes a second are so slow that the launcher needs many times the patience for one
/// message of the supervisor.
#[test]
fn a_slow_reader_gets_everything() {
    read_slowly(0);
}

/// The command reads its input only at the end. Until then the input is in the way of everything
/// else that the launcher says, so the supervisor cannot know whether somebody reads.
#[test]
fn a_slow_reader_gets_everything_also_when_much_input_waits() {
    read_slowly(2_000_000);
}

fn read_slowly(input: usize) {
    let Some(owner) = Owner::with_patience(3) else {
        return;
    };
    let script = "import sys
print('ready', flush=True)
for i in range(200000): print(i)
print('all', len(sys.stdin.read()))";
    let mut command = owner.run(&["--", "/usr/bin/python3", "-c", script]);
    let file = owner.base.join("input");
    fs::write(&file, vec![b'.'; input]).unwrap();
    command.stdin(fs::File::open(file).unwrap());
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut launcher = Guard(command.spawn().unwrap());
    let mut output = launcher.0.stdout.take().unwrap();
    let mut all = Vec::new();
    for _ in 0..12 {
        let mut part = [0; 4096];
        output.read_exact(&mut part).unwrap();
        all.extend(part);
        std::thread::sleep(Duration::from_secs(1));
    }
    // The command still runs, because all this fits in no buffer. What is left at the end of a run
    // has less time.
    output.read_to_end(&mut all).unwrap();
    assert!(launcher.end().success());
    let numbers: String = (0..200000).map(|i| format!("{i}\n")).collect();
    assert!(String::from_utf8(all).unwrap() == format!("ready\n{numbers}all {input}\n"));
    assert_eq!(dropped(&owner), 0);
    owner.nothing_is_left();
}

#[test]
fn a_stop_after_a_group_kill_cannot_erase_its_reason() {
    if !failpoints::may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    assert!(
        Command::new("/usr/bin/python3")
            .args(["-c", "data = bytearray(544 << 20)"])
            .status()
            .unwrap()
            .success()
    );
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut owner.script(
        "echo ready; while [ ! -f ~/go ]; do sleep 0.05; done; python3 -c 'data = bytearray(544 << 20)'"
    ));
    window.read_to("ready\r\n");
    let run = the_run(&owner);
    launcher.signal(libc::SIGSTOP);
    until("the launcher is paused", GONE, || launcher.stopped());
    fs::write(owner.home("yard-1").join("go"), "").unwrap();
    until("the group kill", GONE, || {
        property(&unit(&run), "ActiveState") == "failed"
    });
    assert_eq!(
        end(owner.sandyard().args(["stop", "--run", &run])).0,
        Some(0)
    );
    assert_eq!(owner.run_files(), [""; 0]);
    launcher.signal(libc::SIGCONT);
    window.read_to("The yard was ended because memory ran out.\r\n");
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    assert_eq!(
        owner.end_in_log(&run),
        (EndReason::MemoryLimitExceeded, None)
    );
    owner.nothing_is_left();
}

/// Nothing waits here, so it does not matter that the launcher is asleep.
#[test]
fn a_run_without_output_keeps_its_launcher() {
    let Some(owner) = Owner::with_patience(1) else {
        return;
    };
    let mut window = Window::new(30, 200);
    let words = [
        "--unattended",
        "--",
        "/bin/sh",
        "-c",
        "echo ready; sleep 6; echo later",
    ];
    let mut launcher = window.start(&mut owner.run(&words));
    window.read_to("ready\r\n");
    launcher.signal(libc::SIGSTOP);
    std::thread::sleep(Duration::from_secs(4));
    launcher.signal(libc::SIGCONT);
    window.read_to("later\r\n");
    window.read_to("The command has ended.\r\n");
    assert_eq!(launcher.end().code(), Some(0));
    assert_eq!(dropped(&owner), 0);
    owner.nothing_is_left();
}

#[test]
fn an_interactive_run_waits_for_a_terminal_that_hangs() {
    let Some(owner) = Owner::with_patience(1) else {
        return;
    };
    let mut window = Window::new(30, 200);
    let mut launcher = window.start(&mut busy_run(&owner, &[]));
    window.read_to("ready\r\n");
    std::thread::sleep(Duration::from_secs(3));
    let before = step(&owner);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(step(&owner), before, "nobody has read the output");
    assert!(launcher.0.try_wait().unwrap().is_none());
    until("the run works again", PATIENCE, || {
        while window.look(0) {}
        step(&owner) >= before + 3
    });
    assert_eq!(dropped(&owner), 0);
    drop(window);
    launcher.end();
}

/// How often `sandyard log` says that output was dropped.
fn dropped(owner: &Owner) -> usize {
    let (code, out, _) = end(owner.sandyard().arg("log"));
    assert_eq!(code, Some(0));
    let during = "Nobody took the output of the command any more, so it was dropped from here on, \
                  and the command got no more input. The run went on.\n";
    let rest = "Nobody took the rest of the output in time at the end of the run, so it was \
                dropped.\n";
    out.matches(during).count() + out.matches(rest).count()
}

/// An agent writes its answer at the very end. Nobody takes it, and the launcher wakes up later.
/// Returns the run, the exit code and the last words of the launcher.
fn nobody_takes_the_end(owner: &Owner, script: &str, stop: bool) -> (String, Option<i32>, String) {
    let errors = owner.base.join("errors");
    let mut command = owner.run(&["--", "/usr/bin/python3", "-c", script]);
    command.stdout(Stdio::piped());
    command.stderr(fs::File::create(&errors).unwrap());
    let mut launcher = Guard(command.spawn().unwrap());
    let mut output = launcher.0.stdout.take().unwrap();
    output.read_exact(&mut [0; 6]).unwrap();
    let run = the_run(owner);
    if stop {
        // Until everything between the command and this test is full. The command counts what it has written.
        let written = owner.home("yard-1").join("written");
        let mut last = (0, Instant::now());
        until("everything is full", PATIENCE, || {
            let now = fs::metadata(&written).map_or(0, |file| file.len());
            if now != last.0 {
                last = (now, Instant::now());
            }
            now > 0 && last.1.elapsed() >= Duration::from_secs(1)
        });
        assert_eq!(end(owner.sandyard().arg("stop")).0, Some(0));
    }
    until("the run has ended", PATIENCE, || {
        !["active", "deactivating"].contains(&&*property(&unit(&run), "ActiveState"))
    });
    assert!(launcher.0.try_wait().unwrap().is_none());
    assert_eq!(dropped(owner), 1);

    let mut all = Vec::new();
    output.read_to_end(&mut all).unwrap();
    assert!(!all.ends_with(b"the answer\n"), "nothing was dropped");
    let code = launcher.end().code();
    owner.nothing_is_left();
    let said = fs::read_to_string(errors).unwrap();
    assert!(!said.contains("error in Sandyard"), "{said}");
    let gone = "\nNobody took the rest of the output within 10 s at the end, so it is gone. So this \
                program ends with the exit code 1.\n";
    let (_, last) = said.split_once(gone).unwrap_or_else(|| panic!("{said}"));
    (run, code, last.to_owned())
}

/// The same for a terminal that came later, and hears of the end only from the log.
#[test]
fn an_attached_program_that_nobody_reads_does_not_end_with_the_code_of_the_command() {
    let Some(owner) = Owner::new() else { return };
    let script = "import os, time
print('ready', flush=True)
while not os.path.exists(os.environ['HOME'] + '/go'): time.sleep(0.05)
print('x' * 300000)
print('the answer', flush=True)";
    let mut first = owner.run(&["--", "/usr/bin/python3", "-c", script]);
    first.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut first = Guard(first.spawn().unwrap());
    let mut output = first.0.stdout.take().unwrap();
    output.read_exact(&mut [0; 6]).unwrap();
    let run = the_run(&owner);

    let errors = owner.base.join("errors");
    let mut attach = owner.sandyard();
    attach.arg("attach").stdin(Stdio::null());
    attach.stdout(Stdio::piped());
    attach.stderr(fs::File::create(&errors).unwrap());
    let mut attach = Guard(attach.spawn().unwrap());
    let mut output = attach.0.stdout.take().unwrap();
    output.read_exact(&mut [0; 6]).unwrap();
    assert_eq!(first.end().code(), Some(REFUSAL_EXIT_CODE));
    fs::write(owner.home("yard-1").join("go"), "").unwrap();
    until("the run has ended", PATIENCE, || {
        !["active", "deactivating"].contains(&&*property(&unit(&run), "ActiveState"))
    });
    assert_eq!(dropped(&owner), 1);
    let mut all = Vec::new();
    output.read_to_end(&mut all).unwrap();
    assert!(!all.ends_with(b"the answer\n"), "nothing was dropped");
    let code = attach.end().code();
    let said = fs::read_to_string(errors).unwrap();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{said}");
    let gone = "\nNobody took the rest of the output within 10 s at the end, so it is gone. So this \
                program ends with the exit code 1.\n\nThe command has ended with the exit code 0.\n";
    assert!(said.contains(gone), "{said}");
    assert_eq!(owner.end_in_log(&run), (EndReason::CommandExited, Some(0)));
    owner.nothing_is_left();
}

const BEING_WRITTEN: &str = "\nThe yard has stopped, and nothing in it runs any more. Sandyard is \
                             still writing the end.\n";

/// Here the supervisor stands still as if it waited for a disk, right after the wall has ended.
#[test]
fn the_owner_hears_that_the_yard_has_stopped_while_the_end_is_written() {
    // The last one looks from a terminal at a yard that has none.
    for (has_tty, attached) in [(false, false), (true, false), (false, true)] {
        let Some(owner) = Owner::with_patience(120) else {
            return;
        };
        owner.fail("hold WallStopped");
        let errors = owner.base.join("errors");
        // Its error output ends in the middle of a title.
        let script = "echo ready; printf '\\033]0;half' >&2; exec sleep 612";
        let mut command = owner.run(&["--", "/bin/sh", "-c", script]);
        let mut window = Window::new(24, 200);
        let mut launcher = if has_tty {
            window.start(&mut command)
        } else {
            command.stdout(Stdio::null()).stdin(Stdio::null());
            command.stderr(fs::File::create(&errors).unwrap());
            Guard(command.spawn().unwrap())
        };
        until("the command runs", PATIENCE, || !owner.runs().is_empty());
        let unit = unit(&the_run(&owner));
        let in_the_yard = || {
            let all = failpoints::processes(&unit).into_iter();
            all.filter(|(_, line)| line.contains("sleep 612")).count()
        };
        until("the command runs", PATIENCE, || in_the_yard() > 0);
        if attached {
            let attach = window.start(owner.sandyard().arg("attach"));
            let mut first = std::mem::replace(&mut launcher, attach);
            assert_eq!(first.end().code(), Some(REFUSAL_EXIT_CODE));
        }
        let mut said = || {
            if has_tty || attached {
                while window.look(50) {}
                return window.shown();
            }
            fs::read_to_string(&errors).unwrap()
        };
        let word = match has_tty || attached {
            true => BEING_WRITTEN.replace('\n', "\r\n"),
            false => BEING_WRITTEN.to_owned(),
        };
        assert!(!said().contains(&word));
        let mut stop = owner.sandyard();
        stop.arg("stop").stdin(Stdio::null());
        stop.stdout(Stdio::null()).stderr(Stdio::null());
        let mut stop = Guard(stop.spawn().unwrap());
        owner.until_held();
        until("the launcher says it", Duration::from_secs(10), || {
            said().contains(&word)
        });
        assert_eq!(in_the_yard(), 0);
        assert!(!owner.hold_ran_out());
        assert!(launcher.0.try_wait().unwrap().is_none());
        owner.release();
        assert_eq!(stop.end().code(), Some(0));
        // As ever after that, and the line came once.
        assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
        let said = said();
        let (_, last) = said.split_once(&word).unwrap();
        assert!(last.contains("The run was stopped."), "{said}");
        assert!(!last.contains("still writing the end"), "{said}");
        owner.nothing_is_left();
    }
}

/// The supervisor has let go of a terminal that took nothing, and then the yard has ended. So the
/// connection breaks without a last message, and the log has no end yet.
#[test]
fn a_viewer_that_was_let_go_hears_that_the_yard_has_stopped() {
    for attached in [true, false] {
        let Some(owner) = Owner::with_patience(2) else {
            return;
        };
        owner.fail("hold WallStopped");
        let script = "import os, time
print('ready', flush=True)
while not os.path.exists(os.environ['HOME'] + '/go'): time.sleep(0.05)
print('x' * 300000)
print('the answer', flush=True)";
        let mut errors = owner.base.join("errors");
        let mut viewer = owner.run(&["--", "/usr/bin/python3", "-c", script]);
        viewer.stdout(Stdio::piped()).stdin(Stdio::null());
        viewer.stderr(fs::File::create(&errors).unwrap());
        let mut viewer = Guard(viewer.spawn().unwrap());
        let mut output = viewer.0.stdout.take().unwrap();
        output.read_exact(&mut [0; 6]).unwrap();
        let run = the_run(&owner);
        if attached {
            errors = owner.base.join("errors-of-attach");
            let mut attach = owner.sandyard();
            attach.arg("attach").stdin(Stdio::null());
            attach.stdout(Stdio::piped());
            attach.stderr(fs::File::create(&errors).unwrap());
            let mut attach = Guard(attach.spawn().unwrap());
            output = attach.0.stdout.take().unwrap();
            output.read_exact(&mut [0; 6]).unwrap();
            assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
            viewer = attach;
        }
        fs::write(owner.home("yard-1").join("go"), "").unwrap();
        owner.until_held();
        // Longer than the patience of the supervisor.
        std::thread::sleep(Duration::from_secs(3));
        let reader = std::thread::spawn(move || output.read_to_end(&mut Vec::new()));
        let said = || fs::read_to_string(&errors).unwrap();
        until("the viewer says something", Duration::from_secs(10), || {
            said().contains("still writing the end") || said().contains("and the run goes on")
        });
        assert!(!owner.hold_ran_out());
        assert!(said().ends_with(BEING_WRITTEN), "{}", said());
        assert!(viewer.0.try_wait().unwrap().is_none());
        owner.release();
        assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
        reader.join().unwrap().unwrap();
        let said = said();
        assert!(!said.contains("and the run goes on"), "{said}");
        let (_, last) = said.split_once(BEING_WRITTEN).unwrap();
        let end = "The command has ended with the exit code 0.\n";
        assert!(last.contains(end), "{said}");
        assert!(last.contains("so it is gone"), "{said}");
        let end = (EndReason::CommandExited, Some(0));
        assert_eq!(owner.end_in_log(&run), end);
        owner.nothing_is_left();
    }
}

/// `sandyard stop` has ended the yard, so systemd calls the service ending. The viewer waits once,
/// says that the end is missing, and takes nothing away from the supervisor that still writes it.
#[test]
fn a_viewer_waits_once_for_an_end_that_does_not_come() {
    for attached in [true, false] {
        let Some(owner) = Owner::with_patience(3) else {
            return;
        };
        fs::write(owner.base.join(failpoints::END_TIME), "2").unwrap();
        owner.fail("hold WallStopped");
        let script = "import os, time
print('ready', flush=True)
while not os.path.exists(os.environ['HOME'] + '/go'): time.sleep(0.05)
print('x' * 300000, flush=True)
open(os.environ['HOME'] + '/written', 'w')
time.sleep(612)";
        let mut errors = owner.base.join("errors");
        let mut viewer = owner.run(&["--", "/usr/bin/python3", "-c", script]);
        viewer.stdout(Stdio::piped()).stdin(Stdio::null());
        viewer.stderr(fs::File::create(&errors).unwrap());
        let mut viewer = Guard(viewer.spawn().unwrap());
        let mut output = viewer.0.stdout.take().unwrap();
        output.read_exact(&mut [0; 6]).unwrap();
        let run = the_run(&owner);
        if attached {
            errors = owner.base.join("errors-of-attach");
            let mut attach = owner.sandyard();
            attach.arg("attach").stdin(Stdio::null());
            attach.stdout(Stdio::piped());
            attach.stderr(fs::File::create(&errors).unwrap());
            let mut attach = Guard(attach.spawn().unwrap());
            output = attach.0.stdout.take().unwrap();
            output.read_exact(&mut [0; 6]).unwrap();
            assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
            viewer = attach;
        }
        let home = owner.home("yard-1");
        fs::write(home.join("go"), "").unwrap();
        until("the output is written", PATIENCE, || {
            home.join("written").exists()
        });
        let mut stop = owner.sandyard();
        stop.arg("stop").stdin(Stdio::null());
        stop.stdout(Stdio::null()).stderr(Stdio::null());
        let mut stop = Guard(stop.spawn().unwrap());
        owner.until_held();
        let state = property(&unit(&run), "ActiveState");
        assert_eq!(state, "deactivating");
        let files = owner.run_files();
        assert!(!files.is_empty());
        // Longer than the patience of the supervisor. All in all this stays well below the 15 s after
        // which systemd kills it.
        std::thread::sleep(Duration::from_millis(3500));
        let reader = std::thread::spawn(move || output.read_to_end(&mut Vec::new()));
        assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
        assert!(!owner.hold_ran_out());
        assert_eq!(owner.run_files(), files);
        let said = fs::read_to_string(&errors).unwrap();
        let (_, last) = said.split_once(BEING_WRITTEN).expect(&said);
        let wanted = format!(
            "\nThe end is still not written, and this program waits no longer.\n\
             To see it later: sandyard log --run {run}\n"
        );
        assert_eq!(last, wanted, "{said}");
        owner.release();
        assert_eq!(stop.end().code(), Some(0));
        reader.join().unwrap().unwrap();
        assert_eq!(owner.end_in_log(&run).0, EndReason::StoppedByOwner);
        owner.nothing_is_left_soon();
    }
}

/// Only the programs of this owner lose their way to it.
fn lose_systemd(owner: &Owner) -> [(PathBuf, PathBuf); 2] {
    ["bus", "systemd"].map(|name| {
        let link = owner.base.join("runtime").join(name);
        let real = fs::read_link(&link).unwrap();
        fs::remove_file(&link).unwrap();
        (real, link)
    })
}

fn give_back(systemd: [(PathBuf, PathBuf); 2]) {
    for (real, link) in systemd {
        std::os::unix::fs::symlink(real, link).unwrap();
    }
}

/// The supervisor and the systemd of the user are gone at once, as when a desktop ends. The socket entry
/// stays, so the viewer cannot know whether the yard has stopped, and no error in Sandyard is known.
#[test]
fn a_viewer_says_once_that_the_end_is_not_known() {
    for viewer in ["interactive", "unattended", "attach"] {
        let Some(owner) = Owner::with_patience(120) else {
            return;
        };
        fs::write(owner.base.join(failpoints::END_TIME), "2").unwrap();
        // The systemd of this computer still runs the cleanup, which would take the entry away.
        owner.rules("");
        let hold = (owner.paths().config_file).with_file_name("test-hold-cleanup");
        fs::write(&hold, "").unwrap();
        let mut words = vec![
            "--unattended",
            "--",
            "/bin/sh",
            "-c",
            "echo ready; exec sleep 612",
        ];
        if viewer == "interactive" {
            words.remove(0);
        }
        let mut window = Window::new(30, 200);
        let mut launcher = window.start(&mut owner.run(&words));
        window.read_to("ready\r\n");
        let run = the_run(&owner);
        let mut before = None;
        if viewer == "attach" {
            let second = Window::new(30, 200);
            let attach = second.start(owner.sandyard().arg("attach"));
            launcher.end();
            before = Some(std::mem::replace(&mut window, second));
            launcher = attach;
            window.read_to("ready\r\n");
        }
        let entry = (owner.paths()).run_socket_path(&RunId::new(&run).unwrap());
        let supervisor = property(&unit(&run), "MainPID").parse().unwrap();
        let systemd = lose_systemd(&owner);
        failpoints::kill(supervisor);
        // No script may take this for a success.
        assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE), "{viewer}");
        while window.look(50) {}
        let said = window.shown().replace("\r\n", "\n");
        assert!(entry.exists(), "{viewer}");
        let wanted = format!(
            "\nWhether and how the run has ended is not known: the connection to it broke, and the \
             systemd of your user does not answer. So this program ends with the exit code 1. The \
             yard and its copy stay.\n\
             When systemd answers again, for example after a new login, look at the log: \
             sandyard log --run {run}\n\
             Start the yard again with the same `sandyard run` command as before.\n"
        );
        assert!(said.ends_with(&wanted), "{viewer}: {said}");
        for other in ["error in Sandyard", "may not have ended"] {
            assert!(!said.contains(other), "{viewer}: {said}");
        }

        // What it advises works: the next run writes the last line.
        give_back(systemd);
        fs::remove_file(&hold).unwrap();
        until("the service has ended", failpoints::GONE, || {
            property(&unit(&run), "ActiveState") == "failed"
        });
        let (code, _, err) = end(&mut owner.script("exit 4"));
        assert_eq!(code, Some(4), "{viewer}: {err}");
        let last = (EndReason::SupervisorError, None);
        assert_eq!(owner.end_in_log(&run), last, "{viewer}");
        owner.nothing_is_left();
        drop(before);
    }
}

/// The yard has stopped, and then the systemd of the user is gone, for the viewer at least. It can
/// still know that the yard has stopped, but not whether anybody will write the end.
#[test]
fn a_viewer_says_when_systemd_does_not_answer_after_the_end_of_the_yard() {
    for attached in [false, true] {
        let Some(owner) = Owner::with_patience(2) else {
            return;
        };
        fs::write(owner.base.join(failpoints::END_TIME), "2").unwrap();
        owner.fail("hold WallStopped");
        let script = "import os, time
print('ready', flush=True)
while not os.path.exists(os.environ['HOME'] + '/go'): time.sleep(0.05)
print('x' * 300000)";
        let mut errors = owner.base.join("errors");
        let mut viewer = owner.run(&["--", "/usr/bin/python3", "-c", script]);
        viewer.stdout(Stdio::piped()).stdin(Stdio::null());
        viewer.stderr(fs::File::create(&errors).unwrap());
        let mut viewer = Guard(viewer.spawn().unwrap());
        let mut output = viewer.0.stdout.take().unwrap();
        output.read_exact(&mut [0; 6]).unwrap();
        let run = the_run(&owner);
        if attached {
            errors = owner.base.join("errors-of-attach");
            let mut attach = owner.sandyard();
            attach.arg("attach").stdin(Stdio::null());
            attach.stdout(Stdio::piped());
            attach.stderr(fs::File::create(&errors).unwrap());
            let mut attach = Guard(attach.spawn().unwrap());
            output = attach.0.stdout.take().unwrap();
            output.read_exact(&mut [0; 6]).unwrap();
            assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
            viewer = attach;
        }
        fs::write(owner.home("yard-1").join("go"), "").unwrap();
        owner.until_held();
        // Longer than the patience of the supervisor.
        std::thread::sleep(Duration::from_secs(3));
        let systemd = lose_systemd(&owner);
        let reader = std::thread::spawn(move || output.read_to_end(&mut Vec::new()));
        // No script may take this for a success.
        assert_eq!(viewer.end().code(), Some(REFUSAL_EXIT_CODE));
        let said = fs::read_to_string(&errors).unwrap();
        let (_, last) = said.split_once(BEING_WRITTEN).expect(&said);
        let wanted = format!(
            "\nThe yard has stopped, but the systemd of your user does not answer any more, so why \
             it ended may never be written. The yard and its copy stay.\n\
             To see the log: sandyard log --run {run}\n"
        );
        assert_eq!(last, wanted, "{said}");
        // The supervisor still has the yard, so the log does not say that nobody could write the end.
        let (code, out, err) = end(owner.sandyard().args(["log", "--run", &run]));
        assert_eq!((code, &*err), (Some(0), ""));
        assert!(
            out.ends_with("The run goes on, or it was killed.\n"),
            "{out}"
        );
        assert!(!owner.hold_ran_out());
        give_back(systemd);
        owner.release();
        reader.join().unwrap().unwrap();
        owner.nothing_is_left_soon();
        let end = (EndReason::CommandExited, Some(0));
        assert_eq!(owner.end_in_log(&run), end);
    }
}

/// Without the socket entry of a run, a viewer that has lost its connection says that nothing in the
/// yard runs any more.
#[test]
fn a_yard_that_could_not_be_stopped_keeps_its_socket_entry() {
    let Some(owner) = Owner::with_patience(120) else {
        return;
    };
    owner.fail("fail StopWall");
    let at_stop = owner.base.join(failpoints::LOG_AT_STOP);
    fs::write(&at_stop, "").unwrap();
    let mut window = Window::new(24, 200);
    let script = "echo ready; exec sleep 612";
    let mut launcher = window.start(&mut owner.run(&["--", "/bin/sh", "-c", script]));
    window.read_to("ready");
    let run = the_run(&owner);
    let unit = unit(&run);
    let entry = owner.paths().run_socket_path(&RunId::new(&run).unwrap());
    let is_alive = || {
        let all = failpoints::processes(&unit);
        all.iter().any(|(_, line)| line.contains("sleep 612"))
    };
    until("the command runs", PATIENCE, is_alive);
    // `sandyard stop` would also send this order to each process in the yard, and end it so.
    let mut order = Command::new("/bin/kill");
    order.args(["-TERM", &property(&unit, "MainPID")]);
    assert!(order.status().unwrap().success());
    until("the stop has failed", PATIENCE, || {
        fs::metadata(&at_stop).unwrap().len() > 0
    });
    let is_there = entry.exists();
    assert!(is_alive(), "the control: the yard outlives its stop");
    assert!(is_there, "the entry went before the yard");
    until("the entry is gone", failpoints::GONE, || {
        // In this order: what lives now has also lived when the entry was gone.
        let is_gone = !entry.exists();
        assert!(!(is_gone && is_alive()), "the entry went before the yard");
        is_gone
    });
    assert_eq!(launcher.end().code(), Some(REFUSAL_EXIT_CODE));
    while window.look(50) {}
    let said = window.shown();
    assert!(said.contains("The run was stopped."), "{said}");
    assert!(!said.contains("still writing the end"), "{said}");
    owner.nothing_is_left_soon();
}

/// A script that calls Sandyard sees only the exit code, and the output is not complete. So the
/// code is never 0, and the message and the log have the one of the command.
#[test]
fn the_end_of_a_command_that_nobody_reads_is_told() {
    for wanted in [0, 7] {
        let Some(owner) = Owner::new() else { return };
        // So much that not all of it gets to the launcher, and so little that the command can write
        // it and end although nobody reads.
        let script = format!(
            "print('ready', flush=True)
print('x' * 300000)
print('the answer', flush=True)
exit({wanted})"
        );
        let (run, code, last) = nobody_takes_the_end(&owner, &script, false);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        let said = format!("\nThe command has ended with the exit code {wanted}.\n");
        let log = format!("To see the log: sandyard log --run {run}\n");
        assert_eq!(last, format!("{said}{log}\nNo new commits.\n"));
        let end = (EndReason::CommandExited, Some(wanted));
        assert_eq!(owner.end_in_log(&run), end);
    }
}

#[test]
fn the_end_of_a_stopped_run_that_nobody_reads_is_told() {
    let Some(owner) = Owner::new() else { return };
    let script = "import os
written = open(os.environ['HOME'] + '/written', 'wb', buffering=0)
print('ready', flush=True)
while True:
    print('x' * 1000)
    written.write(b'.')";
    let (run, code, last) = nobody_takes_the_end(&owner, script, true);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    let log = format!("To see the log: sandyard log --run {run}\n");
    assert_eq!(last, format!("{STOPPED}{log}\nNo new commits.\n"));
    assert_eq!(owner.end_in_log(&run), (EndReason::StoppedByOwner, None));
}

// ---------------------------------------------------------------------------
// The kind of the run changes no protection
// ---------------------------------------------------------------------------

/// Reads and writes outside of the yard, and connects past the filter.
const ATTEMPTS: &str = "
import errno, socket, sys
def attempt(name, do):
    try:
        do()
        print(name, 'worked')
    except OSError as e:
        print(name, errno.errorcode[e.errno])
place, port = sys.argv[1], int(sys.argv[2])
attempt('read', lambda: open(place + '/marker').read())
attempt('write', lambda: open(place + '/project/new', 'w'))
attempt('connect', lambda: socket.create_connection(('127.0.0.1', port), 5))
for line in open('/proc/self/status'):
    if line.startswith(('Uid', 'Cap', 'NoNewPrivs', 'Seccomp:', 'NSpid')):
        print(line.strip())
";

/// What systemd holds a run to.
const HELD: &str = "MemoryMax,MemorySwapMax,TasksMax,CPUQuotaPerSecUSec,RuntimeMaxUSec,OOMPolicy,\
                    Delegate,DelegateSubgroup,KillMode,TimeoutStopUSec,Restart,Slice";

#[test]
fn both_kinds_of_runs_have_the_same_protections() {
    let Some(owner) = Owner::new() else { return };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    fs::write(owner.base.join("marker"), "planted").unwrap();
    let place = owner.base.to_str().unwrap();

    // The control: outside of a yard, each attempt works.
    let mut outside = Command::new("/usr/bin/python3");
    let (code, out, err) = end(outside.args(["-c", ATTEMPTS, place, &port]));
    assert_eq!(code, Some(0), "{err}");
    for name in ["read", "write", "connect"] {
        assert!(out.contains(&format!("{name} worked\n")), "{out}");
    }
    let new = owner.base.join("project/new");
    fs::remove_file(&new).unwrap();

    let script = format!(
        "/usr/bin/python3 -c \"$0\" '{place}' {port} >~/answers && echo ready && sleep 600"
    );
    let mut seen = Vec::new();
    for flags in [&["--unattended"][..], &[]] {
        let mut words = flags.to_vec();
        words.extend(["--", "/bin/sh", "-c", &script, ATTEMPTS]);
        let mut window = Window::new(30, 200);
        let mut launcher = window.start(&mut owner.run(&words));
        window.read_to("ready\r\n");
        let run = owner.runs().pop().unwrap();
        let answers = owner.home("yard-1").join("answers");
        let held = held(&run);
        seen.push((fs::read_to_string(&answers).unwrap(), held));
        fs::remove_file(answers).unwrap();
        assert_eq!(end(owner.sandyard().arg("stop")).0, Some(0));
        launcher.end();
    }
    let (answers, held) = &seen[0];
    println!("{answers}{held}");
    assert!(answers.starts_with("read ENOENT\nwrite ENOENT\nconnect "));
    assert!(!answers.contains("worked"), "{answers}");
    assert!(held.contains("MemoryMax=536870912\n"), "{held}");
    assert!(held.contains("TasksMax=128\n"), "{held}");
    assert!(held.contains("KillMode=control-group\n"), "{held}");
    for setting in [
        "OOMPolicy=continue",
        "Delegate=yes",
        "DelegateSubgroup=main",
    ] {
        assert!(held.lines().any(|line| line == setting), "{held}");
    }
    assert_eq!(seen[0], seen[1]);
    assert!(!Path::new(&new).exists());
    owner.nothing_is_left();
}

fn held(run: &str) -> String {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["--user", "show", "-p", HELD, &unit(run)]);
    String::from_utf8(show.output().unwrap().stdout).unwrap()
}

// ---------------------------------------------------------------------------
// The warning
// ---------------------------------------------------------------------------

fn my_name() -> String {
    end(Command::new("/usr/bin/id").arg("-un")).1.trim().into()
}

/// Where systemd keeps the setting. Sandyard asks loginctl instead.
fn lingers() -> bool {
    Path::new("/var/lib/systemd/linger")
        .join(my_name())
        .exists()
}

/// In ci.yml the setting is off here. The last test of this file switches it on.
#[test]
fn only_an_unattended_run_is_warned_and_only_with_the_setting_off() {
    let Some(owner) = Owner::new() else { return };
    let before = lingers();
    println!("the setting is on: {before}");
    let number = must("/usr/bin/id", &["-u"]);
    let warning = format!(
        "sandyard: warning: This run will end when you {LOGOUT}, also when your last connection \
         closes. systemd then ends everything that runs for you. To let your programs go on after \
         a logout: loginctl enable-linger {number}\n"
    );

    // Without a terminal, with the option in a terminal, and then an ordinary run in a terminal.
    // The first programs in PATH would say the opposite. Nobody asks them.
    let wrong = if before { "no" } else { "yes" };
    let lied = owner.base.join("lied");
    let lie = format!("#!/bin/sh\ntouch {}\necho Linger={wrong}\n", lied.display());
    for name in ["loginctl", "timeout"] {
        owner.program(&format!("first/{name}"), &lie);
    }
    let path = format!("{}:/usr/bin:/bin", owner.base.join("first").display());
    let (code, _, unseen) = end(owner.script("true").env("PATH", path));
    assert_eq!(code, Some(0), "{unseen}");
    assert!(!lied.exists());
    let window = |flags: &[&str]| {
        let mut window = Window::new(30, 200);
        let words = [flags, &["--", "/bin/true"]].concat();
        let mut launcher = window.start(&mut owner.run(&words));
        let said = window.read_to("The command has ended.\r\n");
        assert_eq!(launcher.end().code(), Some(0));
        said.replace("\r\n", "\n")
    };
    let (flagged, ordinary) = (window(&["--unattended"]), window(&[]));
    for said in [&unseen, &flagged] {
        println!("{said}");
        assert!(
            said.contains(
                "This run goes on when nobody watches it. Output that nobody takes for 2 min, or for 10 s"
            )
        );
        if before {
            assert!(!said.contains("enable-linger"), "{said}");
        } else {
            let at = said.find(&warning).unwrap_or_else(|| panic!("{said}"));
            assert!(at < said.find("Yard ready: ").unwrap(), "{said}");
            assert_eq!(said.matches("enable-linger").count(), 1);
        }
    }
    assert!(ordinary.contains("Yard ready: "), "{ordinary}");
    for word in ["enable-linger", "log out", "logout"] {
        assert!(!ordinary.contains(word), "{ordinary}");
    }
    assert_eq!(lingers(), before, "a start has changed the setting");
    owner.nothing_is_left();
}

/// Nobody reads the errors of this launcher, and there is no room for one more line. So it stands
/// still at the warning, and there one can see that nothing has been started yet.
#[test]
fn the_warning_comes_before_anything_runs() {
    if lingers() {
        return failpoints::skipped("the setting is on here, so there is no warning");
    }
    let Some(owner) = Owner::new() else { return };
    let (mut read, mut write) = std::io::pipe().unwrap();
    // SAFETY: takes plain numbers.
    let size = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
    write.write_all(&vec![b'.'; size as usize]).unwrap();
    let mut command = owner.script("true");
    let mut launcher = Guard(command.stderr(write).spawn().unwrap());
    // Only the launcher may hold the writing end.
    drop(command);
    let place = format!("/proc/{}/wchan", launcher.0.id());
    until("the launcher stands still", PATIENCE, || {
        assert!(launcher.0.try_wait().unwrap().is_none());
        fs::read_to_string(&place).unwrap().contains("pipe_write")
    });
    assert_eq!((owner.run_files(), owner.runs()), (vec![], vec![]));

    let mut said = String::new();
    read.read_to_string(&mut said).unwrap();
    let said = &said[size as usize..];
    let warning = "sandyard: warning: This run will end when you";
    assert!(said.starts_with(warning), "{said}");
    assert!(launcher.end().success(), "{said}");
    // The control: after the warning it did start.
    assert_eq!(owner.runs().len(), 1);
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// A real logout
// ---------------------------------------------------------------------------

/// Runs a program that has to work, and returns what it says.
fn must(program: &str, args: &[&str]) -> String {
    let (code, out, err) = end(Command::new(program).args(args));
    assert_eq!(code, Some(0), "{program} {args:?}: {out}{err}");
    out.trim().to_owned()
}

/// A login of this user, as through SSH. It ends with [`log_out`]. Without the two variables, PAM
/// calls it a session of the background, which is no login of a person.
fn log_in(name: &str) -> String {
    let unit = format!("login-of-a-test-{}.service", std::process::id());
    let (unit_arg, user) = (format!("--unit={unit}"), format!("--property=User={name}"));
    let login = [&*unit_arg, &user, "--property=PAMName=login", "--collect"];
    let person = [
        "--setenv=XDG_SESSION_CLASS=user",
        "--setenv=XDG_SESSION_TYPE=tty",
    ];
    let sleep = ["/usr/bin/sleep", "600"];
    let words = [&["/usr/bin/systemd-run"][..], &login, &person, &sleep].concat();
    must("/usr/bin/sudo", &words);
    until("the user's systemd answers", PATIENCE, || {
        let mut ask = Command::new("/usr/bin/systemctl");
        sessions(name) == ["user"]
            && end(ask.args(["--user", "show", "-p", "Version"])).0 == Some(0)
    });
    unit
}

fn log_out(name: &str, unit: &str) {
    must("/usr/bin/sudo", &["/usr/bin/systemctl", "stop", unit]);
    until("nobody is logged in", PATIENCE, || {
        sessions(name).is_empty()
    });
}

/// The classes of the sessions of this user. Only `user` is a login. The session that systemd 256
/// and newer open for the user's own systemd is left out. Any other one counts where nobody may be
/// logged in, because a session of the background keeps the user's systemd alive too.
///
/// systemd knows no user who is neither logged in nor has the setting, and says exactly that. Any
/// other failure is no answer.
fn sessions(name: &str) -> Vec<String> {
    let mut ask = Command::new("/usr/bin/loginctl");
    let (code, out, err) = end(ask.args(["show-user", name, "--property=Sessions", "--value"]));
    if code != Some(0) {
        assert!(err.contains("is not logged in or lingering"), "{err}");
        return Vec::new();
    }
    let class = |id: &str| {
        let mut ask = Command::new("/usr/bin/loginctl");
        let (code, class, err) = end(ask.args(["show-session", id, "--property=Class", "--value"]));
        if code != Some(0) {
            // The session can end between the list and this question.
            assert!(err.contains("No session") && err.contains("known"), "{err}");
            return None;
        }
        let class = class.trim();
        (class != "manager" && class != "manager-early").then(|| class.to_owned())
    };
    out.split_whitespace().filter_map(class).collect()
}

fn systemd_of_the_user_has_ended() {
    let me = format!("user@{}.service", must("/usr/bin/id", &["-u"]));
    until("the user's systemd ends", PATIENCE, || {
        must(
            "/usr/bin/systemctl",
            &["show", "-p", "ActiveState", "--value", &me],
        ) == "inactive"
    });
}

/// What the run saves before it gets busy: one commit, and a change without a commit.
const SAVE: &str = "echo $1 >>saved && git add saved && git commit -qm $1 && echo $1 >>draft";

/// The next run in the same yard finds the commits and the open changes of these runs.
fn finds_the_work_of(owner: &Owner, runs: &[&str]) {
    let look = "git log --format=%s | grep ^work; cat draft; git status --porcelain";
    let (code, out, err) = end(&mut owner.run(&["--yard", "yard-1", "--", "/bin/sh", "-c", look]));
    assert_eq!(code, Some(0), "{err}");
    let list = |names: &mut dyn Iterator<Item = &&str>| -> String {
        names.map(|name| format!("{name}\n")).collect()
    };
    let (commits, drafts) = (list(&mut runs.iter().rev()), list(&mut runs.iter()));
    assert_eq!(out, format!("{commits}{drafts}?? draft\n"), "{err}");
}

/// The warning tells the truth, and its command is the right one. The work is saved either way.
#[test]
#[ignore = "it logs this user out, so it runs only in ci.yml"]
fn only_the_setting_lets_a_run_outlive_the_last_logout() {
    assert!(
        std::env::var_os("GITHUB_ACTIONS").is_some(),
        "this ends everything that runs for the user, so it needs a machine that is thrown away"
    );
    assert!(
        Path::new("/usr/lib/systemd/system/polkit.service").exists(),
        "This test needs polkit, and this computer has none. Without it, systemd refuses \
         `loginctl enable-linger`."
    );
    let name = my_name();
    assert!(!lingers());
    until("nobody is logged in", PATIENCE, || {
        sessions(&name).is_empty()
    });
    systemd_of_the_user_has_ended();

    let login = log_in(&name);
    let owner = Owner::new().expect("a machine with the rule for yards");
    let start = |work: &str| {
        let errors = owner.base.join("errors");
        let [_, python, flag, busy] = busy();
        let script = format!("{SAVE} && exec \"$0\" {flag} \"$2\"");
        let words = ["--", "/bin/sh", "-c", &script, &python, work, &busy];
        let mut command = owner.run(&words);
        command.stdout(Stdio::piped());
        command.stderr(fs::File::create(&errors).unwrap());
        let mut launcher = Guard(command.spawn().unwrap());
        let mut output = launcher.0.stdout.take().unwrap();
        output.read_exact(&mut [0; 6]).unwrap();
        // Like the end of the connection, which would also take the launcher along.
        launcher.0.kill().unwrap();
        launcher.end();
        (
            owner.runs().pop().unwrap(),
            fs::read_to_string(errors).unwrap(),
        )
    };

    let (run, said) = start("work-1");
    let (warned, ready) = (said.find(LOGOUT), said.find("Yard ready: "));
    assert!(warned.is_some() && warned < ready, "{said}");
    goes_on(&owner, &run, PATIENCE);
    log_out(&name, &login);
    systemd_of_the_user_has_ended();
    let ended = owner.end_in_log(&run);
    println!("with the setting off: {ended:?}");
    assert_eq!(ended, (EndReason::StoppedByOwner, None));
    let last = step(&owner);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(step(&owner), last);

    // The owner does what the warning says, word for word and without administrator rights.
    let login = log_in(&name);
    finds_the_work_of(&owner, &["work-1"]);
    let command = said.lines().find_map(|l| l.split_once("after a logout: "));
    must("/bin/sh", &["-c", command.unwrap().1]);
    assert!(lingers());
    let (run, said) = start("work-2");
    assert!(said.contains("Yard ready: "), "{said}");
    assert!(!said.contains(LOGOUT) && !said.contains("linger"), "{said}");
    log_out(&name, &login);
    // Without the setting, everything ended after ten seconds.
    std::thread::sleep(Duration::from_secs(20));
    assert_eq!(sessions(&name), [""; 0]);
    goes_on(&owner, &run, PATIENCE);
    stop_from_a_new_terminal(&owner, &run);
    finds_the_work_of(&owner, &["work-1", "work-2"]);

    must(
        "/usr/bin/sudo",
        &["/usr/bin/loginctl", "disable-linger", &name],
    );
    systemd_of_the_user_has_ended();
}
