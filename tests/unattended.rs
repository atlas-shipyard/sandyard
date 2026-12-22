//! Runs that go on when the terminal closes, and the warning about a logout, with the real program,
//! the real service and whole yards.
//!
//! The closed terminals here are the test's own. Nobody is logged out and no setting is changed,
//! except in `only_the_setting_lets_a_run_outlive_the_last_logout`, which needs a machine that is
//! thrown away.

mod helpers;

use helpers::{
    failpoints::{self, ASK, GONE, until},
    owner::{Owner, end, property, unit},
    terminal::{Guard, Window},
};
use sandyard::types::{EndReason, REFUSAL_EXIT_CODE};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::fd::AsRawFd,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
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

/// The run does several more steps, each with a megabyte, and `sandyard log` shows them.
fn goes_on(owner: &Owner, run: &str, patience: Duration) {
    let target = step(owner) + 8;
    until("the run goes on", patience, || step(owner) >= target);
    assert_eq!(property(&unit(run), "ActiveState"), "active");
    let (code, out, err) = end(owner.sandyard().arg("log"));
    assert_eq!((code, &*err), (Some(0), ""));
    assert!(out.contains(&format!("Run {run}, yard yard-1")), "{out}");
    let shown = format!("step-{}.example", target - 1);
    assert!(out.contains(&shown), "{shown} is missing: {out}");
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
    drop(window);
    launcher.end();
    until("the run has ended", GONE, || {
        property(&unit(&run), "ActiveState") == "failed"
    });
    assert_eq!(owner.end_in_log(&run), (EndReason::TerminalClosed, None));
    // Its launcher is gone, so the next command puts its last file away.
    assert_eq!(end(&mut owner.script("true")).0, Some(0));
    owner.nothing_is_left();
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
    assert!(input_ended(&owner));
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
        // Until everything between the command and this test is full.
        std::thread::sleep(Duration::from_secs(1));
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
    let script = "print('ready', flush=True)
while True: print('x' * 1000)";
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

/// A login of this user, as through SSH. It ends with [`log_out`].
fn log_in(name: &str) -> String {
    let unit = format!("login-of-a-test-{}.service", std::process::id());
    let (unit_arg, user) = (format!("--unit={unit}"), format!("--property=User={name}"));
    let login = [&*unit_arg, &user, "--property=PAMName=login", "--collect"];
    let sleep = ["/usr/bin/sleep", "600"];
    let words = [&["/usr/bin/systemd-run"][..], &login, &sleep].concat();
    must("/usr/bin/sudo", &words);
    until("the user's systemd answers", PATIENCE, || {
        let mut ask = Command::new("/usr/bin/systemctl");
        sessions(name) == 1 && end(ask.args(["--user", "show", "-p", "Version"])).0 == Some(0)
    });
    unit
}

fn log_out(name: &str, unit: &str) {
    must("/usr/bin/sudo", &["/usr/bin/systemctl", "stop", unit]);
    until("nobody is logged in", PATIENCE, || sessions(name) == 0);
}

/// systemd knows no user who is neither logged in nor has the setting, and says exactly that. Any
/// other failure is no answer.
fn sessions(name: &str) -> usize {
    let mut ask = Command::new("/usr/bin/loginctl");
    let (code, out, err) = end(ask.args(["show-user", name, "--property=Sessions", "--value"]));
    if code != Some(0) {
        assert!(err.contains("is not logged in or lingering"), "{err}");
        return 0;
    }
    out.split_whitespace().count()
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

/// The warning tells the truth, and its command is the right one.
#[test]
#[ignore = "it logs this user out, so it runs only in ci.yml"]
fn only_the_setting_lets_a_run_outlive_the_last_logout() {
    assert!(
        std::env::var_os("GITHUB_ACTIONS").is_some(),
        "this ends everything that runs for the user, so it needs a machine that is thrown away"
    );
    let name = my_name();
    assert!(!lingers());
    until("nobody is logged in", PATIENCE, || sessions(&name) == 0);
    systemd_of_the_user_has_ended();

    let login = log_in(&name);
    let owner = Owner::new().expect("a machine with the rule for yards");
    let start = || {
        let errors = owner.base.join("errors");
        let mut command = busy_run(&owner, &[]);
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

    let (run, said) = start();
    assert!(said.contains(LOGOUT), "{said}");
    goes_on(&owner, &run, PATIENCE);
    log_out(&name, &login);
    systemd_of_the_user_has_ended();
    println!("with the setting off: {:?}", owner.end_in_log(&run));
    let last = step(&owner);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(step(&owner), last);

    // The owner does what the warning says, word for word and without administrator rights.
    let login = log_in(&name);
    let command = said.lines().find_map(|l| l.split_once("after a logout: "));
    must("/bin/sh", &["-c", command.unwrap().1]);
    assert!(lingers());
    let (run, said) = start();
    assert!(said.contains("Yard ready: "), "{said}");
    assert!(!said.contains(LOGOUT) && !said.contains("linger"), "{said}");
    log_out(&name, &login);
    // Without the setting, everything ended after ten seconds.
    std::thread::sleep(Duration::from_secs(20));
    assert_eq!(sessions(&name), 0);
    goes_on(&owner, &run, PATIENCE);
    stop_from_a_new_terminal(&owner, &run);

    must(
        "/usr/bin/sudo",
        &["/usr/bin/loginctl", "disable-linger", &name],
    );
    systemd_of_the_user_has_ended();
}
