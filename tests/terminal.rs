//! The connection between the launcher and the supervisor, and the owner's terminal.
//!
//! No test here starts a yard. The launcher is a process of its own in a terminal window that
//! the test made, and the test is the supervisor.
mod helpers;

use helpers::terminal::*;
use sandyard::{terminal::*, types::*, yards::*};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        launcher_role();
    }
    role
};

/// A launcher in a window, connected, with a running command.
struct Run {
    // The order matters: the launcher ends before its folder is deleted.
    launcher: Guard,
    command: Guard,
    session: TerminalSession,
    lock: YardLock,
    window: Window,
    before: (Vec<u32>, Vec<u8>),
    place: Place,
}

impl Run {
    fn start(script: &str) -> Self {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        let before = window.modes();
        let mut session = place.session(true);
        let launcher = window.start(&mut place.launcher());
        let lock = session.receive_yard_lock(&place.lock()).unwrap();
        assert_eq!(
            window.modes(),
            before,
            "nothing may change before the start"
        );
        let command = start_command(&mut session, true, script);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        // It stands before everything else, and the window is still the ordinary one: only that
        // adds a return to the end of the line.
        let first = format!("{START_MESSAGE}\r\n");
        assert_eq!(window.read_to(&first).trim_end_matches(&first), "");
        until("the window passes on every key", || window.is_raw());
        Self {
            launcher,
            command,
            session,
            lock,
            window,
            before,
            place,
        }
    }
}

fn assert_restored(window: &mut Window, before: &(Vec<u32>, Vec<u8>), after: &str) {
    assert_eq!(window.modes(), *before, "after {after}");
    for (text, meaning) in [
        ("\x1b[?25h", "the cursor is shown"),
        ("\x1b[?2004l", "pasted text comes as it is"),
        ("\x1b[?5l", "light and dark are not exchanged"),
        ("\x1b[4l", "new text replaces the old one"),
        ("\x1b[?9l", "the oldest kind of mouse reports"),
        ("\x1b]104\x1b\\", "the colours"),
        ("\x1b]111\x1b\\", "the background"),
        ("\x0f", "letters are no line drawings"),
    ] {
        println!("{meaning}");
        window.read_to(text);
    }
}

fn reason(outcome: SandyardResult<RunOutcome>) -> (EndReason, Option<i32>) {
    match outcome {
        Ok(RunOutcome::Finished(end)) => (end.reason, end.exit_code),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_terminal_session_works_from_the_first_to_the_last_line() {
    let script = "trap 'echo resized $(stty size)' WINCH; trap 'echo interrupted; go=on' INT
        echo size $(stty size); tty; read -r a; echo \"got $a\"
        while [ -z \"$go\" ]; do sleep 0.02; done
        printf '\\033[?25l\\033[?2004h'; seq 1 2000; echo last; exit 7";
    let mut run = Run::start(script);
    run.window.read_to("size 30 100\r\n");
    let inner = run.window.read_to("\r\n");
    assert!(inner.starts_with("/dev/pts/"), "{inner}");
    assert_ne!(Path::new(&inner), run.window.path(), "the owner's terminal");

    run.window.type_in("häuser\x7f\r");
    run.window.read_to("got häuse\r\n");
    run.window.resize(40, 120);
    run.window.read_to("resized 40 120\r\n");
    // Ctrl-C belongs to the command and does not end the launcher.
    run.window.type_in("\x03");
    run.window.read_to("interrupted\r\n");

    assert_eq!(run.command.end().code(), Some(7));
    // The launcher has seen nothing of the last lines yet. They still come before the end.
    let (mut session, mut window, mut launcher) = (run.session, run.window, run.launcher);
    let reader = thread::spawn(move || {
        let lines: String = (1..=2000).map(|n| format!("{n}\r\n")).collect();
        let got = window.read_to("last\r\n");
        assert_eq!(got.split_once("2004h").unwrap().1, lines);
        assert!(launcher.end().success());
        window
    });
    session.send_message(&ended(7)).unwrap();
    let mut window = reader.join().unwrap();
    assert_restored(&mut window, &run.before, "the end of the command");
    let end = (EndReason::CommandExited, Some(7));
    assert_eq!(reason(run.place.outcome()), end);
}

#[test]
fn without_a_terminal_every_byte_arrives_and_the_outputs_stay_separate() {
    let place = Place::new();
    let mut session = place.session(false);
    let mut launcher = place.launcher();
    launcher.stdin(Stdio::piped());
    launcher.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut launcher = launcher.spawn().unwrap();
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    // `cat` ends only when the end of the input arrives.
    let mut command = start_command(&mut session, false, "cat; echo error >&2; echo last");
    session.send_message(&SupervisorMessage::Ready).unwrap();

    let sent: Vec<u8> = (0..1 << 20)
        .map(|n: u32| (n * 31 + (n >> 8)) as u8)
        .collect();
    let mut stdin = launcher.stdin.take().unwrap();
    let bytes = sent.clone();
    let writer = thread::spawn(move || stdin.write_all(&bytes).unwrap());
    let reader = thread::spawn(move || launcher.wait_with_output().unwrap());
    assert!(command.end().success());
    session.send_message(&ended(0)).unwrap();
    writer.join().unwrap();
    let got = reader.join().unwrap();
    assert!(got.status.success());
    assert!(
        got.stdout == [&sent[..], b"last\n"].concat(),
        "other output"
    );
    assert_eq!(got.stderr, format!("{START_MESSAGE}\nerror\n").as_bytes());
    assert_eq!(reason(place.outcome()).1, Some(0));
}

/// The command has ended before anybody could read a line of it.
#[test]
fn output_that_waits_at_the_end_still_comes_before_the_reason() {
    let place = Place::new();
    let mut session = place.session(false);
    let mut launcher = place.launcher();
    launcher.stdin(Stdio::null()).stdout(Stdio::piped());
    let launcher = launcher.spawn().unwrap();
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let mut command = start_command(&mut session, false, "seq 1 5000");
    assert!(command.end().success());
    session.send_message(&SupervisorMessage::Ready).unwrap();
    session.send_message(&ended(0)).unwrap();
    let got = launcher.wait_with_output().unwrap().stdout;
    let lines: String = (1..=5000).map(|n| format!("{n}\n")).collect();
    assert!(got == lines.as_bytes(), "only {} bytes", got.len());
    assert_eq!(reason(place.outcome()).1, Some(0));
}

/// The supervisor tells the owner about the copy before the start is over, and nobody reads yet. It
/// must not stand still then, however long that is.
#[test]
fn what_comes_before_the_start_waits_and_holds_nothing_up() {
    let script = "seq 1 50000 >&2";
    let lines: String = (1..=50000).map(|n| format!("{n}\n")).collect();

    let place = Place::new();
    let mut session = place.session(false);
    let mut launcher = place.launcher();
    launcher.stdin(Stdio::null()).stderr(Stdio::piped());
    let launcher = launcher.spawn().unwrap();
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    assert!(start_command(&mut session, false, script).end().success());
    session.send_message(&SupervisorMessage::Ready).unwrap();
    let reader = thread::spawn(move || launcher.wait_with_output().unwrap());
    session.send_message(&ended(0)).unwrap();
    let got = reader.join().unwrap().stderr;
    let all = format!("{START_MESSAGE}\n{lines}");
    assert!(got == all.as_bytes(), "only {} bytes", got.len());

    let place = Place::new();
    let mut window = Window::new(30, 100);
    let mut session = place.session(true);
    let _launcher = window.start(&mut place.launcher());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    assert!(start_command(&mut session, true, script).end().success());
    session.send_message(&SupervisorMessage::Ready).unwrap();
    let shown = window.read_to("\r\n50000\r\n");
    let before = lines.strip_suffix("\n50000\n").unwrap();
    assert!(shown.ends_with(&before.replace('\n', "\r\n")));
}

/// Not `SIGQUIT`, whose usual end is a crash report.
#[test]
fn every_signal_that_ends_the_launcher_gives_the_terminal_back() {
    use std::os::unix::process::ExitStatusExt;
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        let mut run = Run::start("printf '\\033[?25l'; echo on; exec sleep 60");
        run.window.read_to("on\r\n");
        // What is typed while nobody reads must not become a command for the shell.
        run.launcher.signal(libc::SIGSTOP);
        until("the launcher stops", || run.launcher.stopped());
        run.window.type_in("typed ahead\r");
        run.launcher.signal(signal);
        run.launcher.signal(libc::SIGCONT);
        assert_eq!(run.launcher.end().signal(), Some(signal));
        assert_restored(&mut run.window, &run.before, "a signal");
        assert_eq!(run.window.waiting_input(), 0);
        until("the supervisor notices it", || {
            run.session.client_disconnected().unwrap()
        });
        assert!(
            run.command.0.try_wait().unwrap().is_none(),
            "the command ended"
        );
    }
}

#[test]
fn a_lost_supervisor_gives_the_terminal_back() {
    let Run {
        mut launcher,
        mut command,
        session,
        lock: _lock,
        mut window,
        before,
        place,
    } = Run::start("echo on; exec sleep 60");
    window.read_to("on\r\n");
    let ended = command.0.try_wait().unwrap();
    assert!(ended.is_none(), "the command ended first");
    drop(session);
    assert!(launcher.end().success());
    assert_restored(&mut window, &before, "the loss of the supervisor");
    assert_eq!(reason(place.outcome()).0, EndReason::SupervisorError);
}

#[test]
fn a_refusal_reaches_the_launcher_and_changes_nothing_in_the_window() {
    let place = Place::new();
    let mut window = Window::new(30, 100);
    let before = window.modes();
    let mut session = place.session(true);
    let mut launcher = window.start(&mut place.launcher());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let refusal = Refusal::new(RefusalKind::MissingProtection, "planted reason");
    let message = SupervisorMessage::Refused {
        refusal: refusal.clone(),
    };
    session.send_message(&message).unwrap();
    assert!(launcher.end().success());
    assert_eq!(place.outcome().unwrap(), RunOutcome::Refused(refusal));
    assert_eq!(window.modes(), before);
    assert!(!window.look(0), "something was written");
}

/// The terminal was there when the run was prepared, and the command runs already.
#[test]
fn a_terminal_that_is_gone_at_the_start_is_a_closed_one_and_no_refusal() {
    let place = Place::new();
    let mut session = place.session(true);
    let mut launcher = Guard(place.launcher().stdin(Stdio::null()).spawn().unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    session.send_message(&SupervisorMessage::Ready).unwrap();
    assert!(launcher.end().success());
    assert_eq!(reason(place.outcome()), (EndReason::TerminalClosed, None));
}

#[test]
fn a_supervisor_that_is_lost_before_the_start_is_a_refusal() {
    let place = Place::new();
    let mut session = place.session(false);
    let mut launcher = Guard(place.launcher().stdin(Stdio::null()).spawn().unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    drop(session);
    assert!(launcher.end().success());
    let refusal = place.outcome().unwrap_err();
    assert!(refusal.message.contains("before the command started"));
}

/// The launcher stops as with Ctrl-Z in the shell, and never goes on.
#[test]
fn a_stopped_launcher_holds_up_neither_the_supervisor_nor_the_lock() {
    let mut run = Run::start("echo on; read -r go; seq 1 200000");
    run.window.read_to("on\r\n");
    run.launcher.signal(libc::SIGTSTP);
    until("the launcher stops", || run.launcher.stopped());
    assert_eq!(
        run.window.modes(),
        run.before,
        "the shell needs its terminal"
    );
    run.launcher.signal(libc::SIGCONT);
    until("the launcher goes on", || run.window.is_raw());
    run.window.type_in("go\r");
    run.window.read_to("\r\n1\r\n");
    run.launcher.signal(libc::SIGSTOP);
    until("the launcher stops", || run.launcher.stopped());
    // Long enough to fill everything between the command and the launcher.
    thread::sleep(Duration::from_secs(1));
    // The launcher is still there, so the supervisor does not end the run on its own.
    assert!(!run.session.client_disconnected().unwrap());

    run.command.signal(libc::SIGKILL);
    run.command.end();
    let start = Instant::now();
    // In a thread, so that this test fails and does not hang if the limit is missing.
    let mut session = run.session;
    let last = thread::spawn(move || session.send_message(&ended(0)));
    until("the supervisor gives up", || last.is_finished());
    let late = last.join().unwrap().unwrap_err();
    assert!(late.message.contains("in time"), "{late}");
    assert!(start.elapsed() < Duration::from_secs(12));
    let busy = try_lock_yard(&run.place.yard()).unwrap_err();
    assert_eq!(busy.kind, RefusalKind::YardBusy);
    drop(run.lock);
    try_lock_yard(&run.place.yard()).expect("the launcher still has the lock");
    assert!(run.launcher.stopped());
}

/// During nonstop output there is always something to read, and a signal must still arrive.
#[test]
fn nonstop_output_holds_up_neither_the_terminal_nor_its_new_size() {
    let sizes = Place::new();
    let file = sizes.base.join("size");
    let script = format!(
        "trap 'stty size > {}; go=on' WINCH; echo on; cat /dev/zero &
        while [ -z \"$go\" ]; do sleep 0.02; done; kill $!; exec sleep 60",
        file.display()
    );
    let mut run = Run::start(&script);
    run.window.read_to("on\r\n");
    run.launcher.signal(libc::SIGTSTP);
    until("the launcher stops", || run.launcher.stopped());
    assert_eq!(run.window.modes(), run.before, "after a stop");
    run.launcher.signal(libc::SIGCONT);
    // Slower than the output comes, so that the launcher always has something to read.
    until("the window passes on every key again", || {
        run.window.look(0);
        run.window.is_raw()
    });
    run.window.resize(40, 120);
    until("the new size arrives", || {
        run.window.look(0);
        fs::read_to_string(&file).is_ok_and(|size| size == "40 120\n")
    });
}

/// The beginning of each stranger's visit is correct, and one thing is wrong.
#[test]
fn only_one_program_with_the_right_lock_gets_in() {
    let place = Place::new();
    let mut session = place.session(false);
    let dir = File::open(place.socket().parent().unwrap()).unwrap();
    let socket = format!("/proc/self/fd/{}/socket", dir.as_raw_fd());
    let visit = || UnixStream::connect(&socket).unwrap();
    let hello = [&[0, 0, 0, 0, 8][..], &[0; 8]].concat();
    let lock = try_lock_yard(&place.yard()).unwrap();

    let silent = visit();
    let mut nothing = visit();
    nothing.write_all(&hello).unwrap();
    let other = place.base.join("other");
    let mut strangers = vec![nothing];
    // As private as the right one, so only the comparison of the files can refuse it.
    let other = File::options()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(other);
    for (data, file) in [
        (&hello[..], other.unwrap()),
        (&hello[..], File::open(place.lock()).unwrap()),
        (&[0, 255, 255, 255, 255], File::open(place.lock()).unwrap()),
        (&[9, 0, 0, 0, 0], File::open(place.lock()).unwrap()),
    ] {
        let stranger = visit();
        send_file(&stranger, data, &file);
        strangers.push(stranger);
    }
    let path = place.socket();
    let launcher = thread::spawn(move || handoff_yard_lock(&path, lock).unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let _launcher = launcher.join().unwrap();
    for mut stranger in strangers.into_iter().chain([silent]) {
        let got = stranger.read(&mut [0; 8]);
        assert!(!matches!(got, Ok(1..)), "a stranger got an answer");
    }
    assert!(UnixStream::connect(&socket).is_err(), "a second launcher");
    assert!(session.receive_yard_lock(&place.lock()).is_err());
}

/// The launcher of these tests runs before `main`, where a panic could become a crash.
#[test]
fn a_test_launcher_that_fails_ends_with_an_exit_code() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        println!("SKIPPED: a mistake here would crash, so it runs only on GitHub");
        return;
    }
    let place = Place::new();
    let mut launcher = place.launcher();
    // Without its folder it can neither take the lock nor write down the outcome.
    drop(place);
    let out = launcher.output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{:?}", out.status);
}

/// Root passes every file mode, so here only the check of the user can refuse.
#[test]
fn a_program_of_another_user_gets_no_answer() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        println!("SKIPPED: needs another user, which only GitHub's machine has");
        return;
    }
    let place = Place::new();
    let mut session = place.session(false);
    let lock = try_lock_yard(&place.yard()).unwrap();
    let script = "import socket, sys, os
s = socket.socket(socket.AF_UNIX)
os.chdir(sys.argv[1])
s.connect('socket')
# The supervisor may close the connection before or after the lock is sent.
try:
    socket.send_fds(s, [bytes([0, 0, 0, 0, 8]) + bytes(8)], [0])
    print(len(s.recv(6)), end='')
except (BrokenPipeError, ConnectionResetError):
    print(0, end='')";
    let visit = |program: &[&str]| {
        let mut command = Command::new(program[0]);
        command.args(&program[1..]).args(["python3", "-c", script]);
        command.arg(place.socket().parent().unwrap());
        command.stdin(lock_file(&lock)).stdout(Stdio::piped());
        command.spawn().unwrap()
    };
    let root = visit(&["sudo", "-n"]);
    thread::scope(|all| {
        let supervisor = all.spawn(|| session.receive_yard_lock(&place.lock()).map(drop));
        let got = root.wait_with_output().unwrap();
        assert_eq!(got.stdout, b"0", "root got an answer");
        // The same program with the same lock is welcome when it belongs to the owner.
        let own = visit(&["env"]).wait_with_output().unwrap();
        assert_eq!(own.stdout, b"6");
        supervisor.join().unwrap().unwrap();
    });
}

fn lock_file(lock: &YardLock) -> Stdio {
    use std::os::fd::AsFd;
    lock.as_fd().try_clone_to_owned().unwrap().into()
}

#[test]
fn the_socket_lies_in_a_folder_of_the_owner_only() {
    let place = Place::new();
    let session = place.session(false);
    use std::os::unix::fs::PermissionsExt;
    let dir = place.socket().parent().unwrap().to_owned();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(place.socket().exists());
    drop(session);
    assert!(!place.socket().exists(), "the socket is left over");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    create_supervisor_io(&place.socket(), RunMode::Interactive, false).unwrap_err();
}
