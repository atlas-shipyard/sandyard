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

    // Every byte value arrives, except the ones that steer a terminal (see the filter tests).
    let sent: Vec<u8> = (0..1 << 20)
        .map(|n: u32| (n * 31 + (n >> 8)) as u8)
        .map(|b| match b {
            // Controls of 8 bits and lead bytes of letters are the filter's business.
            0x05 | 0x1b | 0x80..=0x9f | 0xc2..=0xf4 => b'A',
            _ => b,
        })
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
    assert_eq!(
        refusal.message,
        "The yard ended before it confirmed the start. The command may have run."
    );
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
    // After the lock handoff, the run socket stays open, but a second lock handoff is refused
    // without taking the lock or sending any byte back, and the first holder keeps the lock.
    let mut second = visit();
    second
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    send_file(&second, &hello, &File::open(place.lock()).unwrap());
    assert_eq!(
        second.read(&mut [0; 8]).unwrap(),
        0,
        "a second launcher got an answer"
    );
    let other_yard = place.base.join("other-yard");
    sandyard::folders::ensure_private_dir(&other_yard).unwrap();
    let other_lock = try_lock_yard(&other_yard).unwrap();
    assert!(
        handoff_yard_lock(&place.socket(), other_lock).is_err(),
        "a second lock handoff succeeded"
    );
    assert!(
        try_lock_yard(&other_yard).is_ok(),
        "the supervisor kept a second lock"
    );
    assert_eq!(
        try_lock_yard(&place.yard()).unwrap_err().kind,
        RefusalKind::YardBusy,
        "the first holder lost the lock"
    );
    let request_frame = |json: &[u8]| {
        let mut raw = vec![9u8];
        raw.extend_from_slice(&(json.len() as u32).to_be_bytes());
        raw.extend_from_slice(json);
        raw
    };
    for bad in [
        vec![99, 0, 0, 0, 0],
        vec![2, 0, 0, 0, 1, b'x'],
        vec![9, 0, 0, 0, 0],
        request_frame(b"{"),
        request_frame(br#"{"op":"unknown"}"#),
        request_frame(br#"{"op":"open_exec","command":[],"has_tty":false}"#),
        request_frame(br#"{"op":"open_port","port":0}"#),
        request_frame(br#"{"op":"open_port","port":8080,"extra":1}"#),
    ] {
        let mut late = visit();
        late.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = late.write_all(&bad);
        assert_eq!(
            late.read(&mut [0; 8]).unwrap_or(0),
            0,
            "a malformed post-handoff caller got an answer"
        );
    }
    let mut with_fd = visit();
    with_fd
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    send_file(
        &with_fd,
        &request_frame(br#"{"op":"open_port","port":8080}"#),
        &File::open("/dev/null").unwrap(),
    );
    assert_eq!(
        with_fd.read(&mut [0; 8]).unwrap_or(0),
        0,
        "a request with an unexpected descriptor got an answer"
    );
    let exec_ch = open_exec_session(&place.socket(), &["true".to_owned()], false, false).unwrap();
    assert_eq!(
        run_exec_collect(exec_ch, b"").unwrap_err().kind,
        RefusalKind::YardStopped
    );
    assert_eq!(
        open_port_stream(&place.socket(), 8080).unwrap_err().kind,
        RefusalKind::YardStopped
    );

    // Once post-handoff requests are enabled, a caller running under the owner's UID inside
    // another user namespace must still be dropped with 0 bytes and never forwarded, whereas the
    // same request from the owner's own user namespace is forwarded.
    session.enable_requests().unwrap();
    let valid_open_port = request_frame(br#"{"op":"open_port","port":8080}"#);
    let valid_hex: String = valid_open_port.iter().map(|b| format!("{b:02x}")).collect();
    let userns_caller = r#"
import os, socket, sys

sock_path, frame_hex = sys.argv[1], sys.argv[2]
os.unshare(os.CLONE_NEWUSER)
dir_fd = os.open(os.path.dirname(sock_path), os.O_RDONLY)
s = socket.socket(socket.AF_UNIX)
s.settimeout(2.0)
s.connect(f"/proc/self/fd/{dir_fd}/{os.path.basename(sock_path)}")
os.close(dir_fd)
try:
    s.sendall(bytes.fromhex(frame_hex))
    data = s.recv(64)
    state = f"RECV:{len(data)}"
except (BrokenPipeError, ConnectionResetError):
    state = "RECV:0"
except TimeoutError:
    state = "HELD_OPEN"
s.close()
print(state)
"#;
    let ns_out = Command::new("/usr/bin/python3")
        .args(["-I", "-c", userns_caller])
        .arg(place.socket())
        .arg(&valid_hex)
        .output()
        .unwrap();
    assert!(
        ns_out.status.success(),
        "userns caller failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&ns_out.stdout),
        String::from_utf8_lossy(&ns_out.stderr)
    );
    assert!(
        session.try_recv_request().is_none(),
        "a post-handoff caller from another user namespace reached the supervisor"
    );
    assert_eq!(String::from_utf8_lossy(&ns_out.stdout).trim(), "RECV:0");

    // Positive control: the exact same valid request from the owner's own user namespace arrives.
    let mut own_caller = visit();
    own_caller.write_all(&valid_open_port).unwrap();
    until("owner post-handoff request arrives", || {
        matches!(
            session.try_recv_request().map(|r| r.request),
            Some(RunSocketRequest::OpenPort { port: 8080 })
        )
    });
    drop(own_caller);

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

// ---------------------------------------------------------------------------
// The output filter (F82)
// ---------------------------------------------------------------------------

/// What the filter makes of the input, with one write.
fn whole(input: &[u8]) -> Vec<u8> {
    let mut filter = OutputFilter::new();
    let mut out = filter.filter(input);
    out.extend(filter.finish());
    out
}

/// The same input one byte at a time.
fn by_byte(input: &[u8]) -> Vec<u8> {
    let mut filter = OutputFilter::new();
    let mut out: Vec<u8> = input.iter().flat_map(|b| filter.filter(&[*b])).collect();
    out.extend(filter.finish());
    out
}

/// The same input cut into two writes at every place.
fn every_cut(input: &[u8]) -> Vec<Vec<u8>> {
    (0..=input.len())
        .map(|at| {
            let mut filter = OutputFilter::new();
            let mut out = filter.filter(&input[..at]);
            out.extend(filter.filter(&input[at..]));
            out.extend(filter.finish());
            out
        })
        .collect()
}

/// Checks one input in all three ways and returns what comes out.
fn check(input: &[u8], expected: &[u8]) {
    let shown = input.escape_ascii();
    assert_eq!(whole(input), expected, "whole: {shown}");
    assert_eq!(by_byte(input), expected, "byte by byte: {shown}");
    for (at, got) in every_cut(input).into_iter().enumerate() {
        assert_eq!(got, expected, "cut at {at}: {shown}");
    }
}

/// Text that stands before and after, so a sequence that eats too much or too little shows.
fn framed(sequence: &[u8]) -> Vec<u8> {
    [b"<<".as_slice(), sequence, b">>"].concat()
}

#[test]
fn what_steers_the_terminal_is_dropped_whole_and_split_in_every_way() {
    let big_clipboard = [b"\x1b]52;c;".as_slice(), &[b'Q'; 70_000], b"\x07"].concat();
    let dropped: Vec<(&str, Vec<u8>)> = vec![
        ("OSC 52 and BEL", b"\x1b]52;c;ZXZpbA==\x07".to_vec()),
        ("OSC 52 and ST", b"\x1b]52;c;ZXZpbA==\x1b\\".to_vec()),
        ("OSC 52 and 8-bit ST", b"\x1b]52;c;ZXZpbA==\x9c".to_vec()),
        ("OSC 52 read", b"\x1b]52;c;?\x07".to_vec()),
        ("8-bit OSC 52", b"\x9d52;c;ZXZpbA==\x07".to_vec()),
        ("8-bit OSC 52, ST", b"\x9d52;c;ZXZpbA==\x9c".to_vec()),
        ("UTF-8 OSC", "\u{9d}52;c;ZXZpbA==\u{9c}".as_bytes().to_vec()),
        ("title 0", b"\x1b]0;owned\x07".to_vec()),
        ("title 1", b"\x1b]1;owned\x1b\\".to_vec()),
        ("title 2", b"\x1b]2;owned\x07".to_vec()),
        ("title of Screen", b"\x1bkowned\x1b\\".to_vec()),
        (
            "title with letters",
            "\x1b]2;h\u{dc}x\x07".as_bytes().to_vec(),
        ),
        ("push the title", b"\x1b[22;0t".to_vec()),
        ("report the title", b"\x1b[21t".to_vec()),
        ("report the size", b"\x1b[18t".to_vec()),
        ("colour setting", b"\x1b]4;1;rgb:00/00/00\x07".to_vec()),
        ("colour query", b"\x1b]11;?\x07".to_vec()),
        ("hyperlink", b"\x1b]8;;http://example.invalid/\x07".to_vec()),
        ("device attributes", b"\x1b[c".to_vec()),
        ("device attributes 0", b"\x1b[0c".to_vec()),
        ("secondary attributes", b"\x1b[>c".to_vec()),
        ("tertiary attributes", b"\x1b[=c".to_vec()),
        ("8-bit device attributes", b"\x9bc".to_vec()),
        ("status", b"\x1b[5n".to_vec()),
        ("cursor position", b"\x1b[6n".to_vec()),
        ("private status", b"\x1b[?6n".to_vec()),
        ("version", b"\x1b[>0q".to_vec()),
        ("mode query", b"\x1b[?2004$p".to_vec()),
        ("plain mode query", b"\x1b[4$p".to_vec()),
        ("keyboard protocol query", b"\x1b[?u".to_vec()),
        ("keyboard protocol push", b"\x1b[>1u".to_vec()),
        ("keyboard lock", b"\x1b[2h".to_vec()),
        ("mode that is not known", b"\x1b[?1001h".to_vec()),
        (
            "one mode of two that is not known",
            b"\x1b[?25;1001h".to_vec(),
        ),
        ("parameters request", b"\x1b[1x".to_vec()),
        ("DCS request", b"\x1bP$qm\x1b\\".to_vec()),
        ("DCS and 8-bit", b"\x90$qm\x9c".to_vec()),
        (
            "DCS with a BEL inside",
            b"\x1bP1;2|abc\x07def\x1b\\".to_vec(),
        ),
        ("termcap request", b"\x1bP+q544e\x1b\\".to_vec()),
        ("APC", b"\x1b_Gi=1,a=q;AAAA\x1b\\".to_vec()),
        ("APC and 8-bit", b"\x9fGi=1;AAAA\x9c".to_vec()),
        ("PM", b"\x1b^private\x1b\\".to_vec()),
        ("PM and 8-bit", b"\x9eprivate\x9c".to_vec()),
        ("SOS", b"\x1bXstring\x1b\\".to_vec()),
        ("SOS and 8-bit", b"\x98string\x9c".to_vec()),
        ("identify", b"\x1bZ".to_vec()),
        ("8-bit identify", b"\x9a".to_vec()),
        ("answerback", b"\x05".to_vec()),
        ("8-bit controls on", b"\x1b G".to_vec()),
        ("8-bit controls off", b"\x1b F".to_vec()),
        ("other character set", b"\x1b%@".to_vec()),
        ("single shift", b"\x1bN".to_vec()),
        ("stray ST", b"\x1b\\".to_vec()),
        ("8-bit stray ST", b"\x9c".to_vec()),
        (
            "8-bit controls",
            b"\x84\x85\x88\x8d\x8e\x8f\x80\x81".to_vec(),
        ),
        ("8-bit control as UTF-8", "\u{9a}".as_bytes().to_vec()),
        (
            "a CSI with too many parameters",
            [b"\x1b[".as_slice(), &[b'1'; 1000], b"m"].concat(),
        ),
        ("a very long clipboard write", big_clipboard),
    ];
    for (what, sequence) in &dropped {
        println!("{what}");
        check(&framed(sequence), b"<<>>");
    }
    // The sequences after one another, with and without text between them.
    let all: Vec<u8> = dropped
        .iter()
        .take(dropped.len() - 1)
        .flat_map(|(_, s)| s.clone())
        .collect();
    check(&all, b"");
}

#[test]
fn colour_and_cursor_movement_pass_unchanged_and_split_in_every_way() {
    let passed: &[&[u8]] = &[
        b"\x1b[m",
        b"\x1b[0m",
        b"\x1b[1;31;42m",
        b"\x1b[38;5;208m",
        b"\x1b[38;2;10;20;30m",
        b"\x1b[38:2::10:20:30m",
        b"\x1b[4:3m",
        b"\x1b[A\x1b[3B\x1b[2C\x1b[D\x1b[2E\x1b[F\x1b[10G",
        b"\x1b[H\x1b[12;40H\x1b[1;1f\x1b[5d",
        b"\x1b[J\x1b[2J\x1b[K\x1b[2K\x1b[3P\x1b[2@\x1b[L\x1b[M",
        b"\x1b[S\x1b[T\x1b[1;24r\x1b[s\x1b[u",
        b"\x1b7\x1b8\x1bM\x1bD\x1bE\x1bH\x1b=\x1b>\x1bc",
        b"\x1b(B\x1b(0\x1b)0\x1b#8",
        b"\x1b[2 q",
        b"\x1b[?25l\x1b[?25h\x1b[?1049h\x1b[?1049l\x1b[?2004h\x1b[?2004l",
        b"\x1b[?1000;1006h\x1b[?2026h\x1b[?7l",
        b"plain text, a tab\t, a bell \x07, a line\r\n and \x08 \x7f",
        "h\u{e4}user \u{4e2d}\u{6587} \u{1f600} \u{a0} \u{ff}".as_bytes(),
    ];
    for sequence in passed {
        let shown = sequence.escape_ascii();
        println!("{shown}");
        check(&framed(sequence), &framed(sequence));
    }
    // Everything at once, as an agent with a progress bar prints it.
    let all: Vec<u8> = passed.concat();
    check(&all, &all);
}

#[test]
fn the_8_bit_form_of_a_harmless_control_comes_out_in_the_7_bit_form() {
    check(b"<\x9b31m>", b"<\x1b[31m>");
    check(b"<\x9b2;3H>", b"<\x1b[2;3H>");
    check("<\u{9b}31m>".as_bytes(), b"<\x1b[31m>");
}

#[test]
fn a_sequence_that_is_cut_off_ends_at_the_next_one_and_never_joins_it() {
    // A new ESC ends a sequence in progress, CAN and SUB end it too.
    check(b"<\x1b[31\x1b[1m>", b"<\x1b[1m>");
    check(b"<\x1b]52;c;AAAA\x1b[1m>", b"<\x1b[1m>");
    check(b"<\x1b]52;c;AAAA\x18>", b"<>");
    check(b"<\x1b]52;c;AAAA\x1a>", b"<>");
    check(b"<\x1b[31\x18m>", b"<m>");
    check(b"<\x1b]52;c;AAAA\x1b\x1b]0;x\x07>", b"<>");
    check(b"<\x1b\x1b[1m>", b"<\x1b[1m>");
    // ESC and then something that is not a sequence.
    check(b"<\x1bq>", b"<>");
    check(b"<\x1b\xc3\xa4>", "<\u{e4}>".as_bytes());
    // A control inside of a sequence is run at once by a terminal, and the sequence goes on.
    check(b"<\x1b[3\n1m>", b"<\n\x1b[31m>");
    check(b"<\x1b[3\x051m>", b"<\x1b[31m>");
    // The answerback byte is dropped also inside of a sequence that is not at its end.
    check(b"<\x1b\x05[1m>", b"<\x1b[1m>");
    check(b"<\x1b(\x05B>", b"<\x1b(B>");
    // A mode that is not on the list is dropped with `l` as with `h`, also among known ones.
    check(b"<\x1b[?1001l\x1b[?25;1001l\x1b[?25l>", b"<\x1b[?25l>");
    // A parameter after an intermediate, and a marker in the middle.
    check(b"<\x1b[ 2q\x1b[1?m\x1b[1$2m>", b"<>");
    // 8-bit controls inside of a sequence end it, and are themselves handled.
    check(b"<\x1b[3\x9b1m>", b"<\x1b[1m>");
    // Inside a string, a byte like this is a part of the string, as in the terminal.
    check(b"<\x1b]0;a\x9b1m\x07>", b"<>");
    // A CSI ends at its last byte, here `x`, and the rest is text.
    check(b"<\x1b[1x2m>", b"<2m>");
}

#[test]
fn a_sequence_without_an_end_swallows_the_rest_and_holds_little_memory() {
    for start in [
        b"\x1b]52;c;".as_slice(),
        b"\x1b]0;",
        b"\x1bP",
        b"\x1b_",
        b"\x1b^",
        b"\x1bX",
        b"\x1bk",
        b"\x9d",
        b"\x90",
        b"\xc2\x9d",
        b"\x1b[",
        b"\x1b[?",
        b"\x9b",
    ] {
        let mut filter = OutputFilter::new();
        let mut shown = filter.filter(b"before ");
        shown.extend(filter.filter(start));
        // 8 MiB of payload, in pieces.
        // Digits: in a sequence, a letter would be its last byte.
        let piece = [b'7'; 64 * 1024];
        for _ in 0..128 {
            shown.extend(filter.filter(&piece));
        }
        shown.extend(filter.finish());
        assert_eq!(shown, b"before ", "{}", start.escape_ascii());
    }
}

#[test]
fn letters_of_every_language_are_not_taken_for_controls() {
    // The second byte of many letters is in the range of the 8-bit controls.
    let text = "Ā ā Ś ś Ŝ \u{3a9} \u{436} \u{5d0} \u{627} \u{e01} \u{3042} \u{4e2d} \u{d55c} \u{1f4a9} \u{1f600}";
    check(text.as_bytes(), text.as_bytes());
    let all: String = (0xa0..0x800u32).filter_map(char::from_u32).collect();
    check(all.as_bytes(), all.as_bytes());
    // A lead byte at the end of a write comes out when the rest comes, or at the end.
    let mut filter = OutputFilter::new();
    assert_eq!(filter.filter(b"a\xc2"), b"a");
    // A letter that does not end shows as U+FFFD, and never as a lone lead byte.
    assert_eq!(filter.finish(), "\u{fffd}".as_bytes());
}

#[test]
fn after_every_possible_prefix_no_byte_that_steers_comes_out() {
    // A pseudo-random mix of the bytes that matter and some that do not.
    let alphabet: &[u8] =
        b"\x1b\x1b\x1b[[]]P_^Xk\\\x07\x18\x1a\x05\x9b\x9d\x9c\x90\x9f\xc2\xc3\xe2\
        \x80\x9c\xa0;:?>=<$ ' 0123456789mHhlcnqtuA\r\n(#";
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..300 {
        let input: Vec<u8> = (0..200)
            .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
            .collect();
        let got = whole(&input);
        // The same for every way of cutting the input.
        assert_eq!(by_byte(&input), got, "{}", input.escape_ascii());
        let cut = (next() % 200) as usize;
        let mut filter = OutputFilter::new();
        let mut again = filter.filter(&input[..cut]);
        again.extend(filter.filter(&input[cut..]));
        again.extend(filter.finish());
        assert_eq!(again, got, "{}", input.escape_ascii());
        // A second pass changes nothing: everything that came out is on the list.
        assert_eq!(whole(&got), got, "{}", input.escape_ascii());
        assert!(!got.contains(&0x05), "{}", got.escape_ascii());
        no_c1(&got);
        // Every ESC starts one of the sequences that are on the list.
        for (at, _) in got.iter().enumerate().filter(|(_, b)| **b == 0x1b) {
            let next = got.get(at + 1).copied().unwrap_or(b'?');
            assert!(b"[78=>DEHMc()*+#".contains(&next), "{}", got.escape_ascii());
        }
        for needle in [
            &b"\x1b]"[..],
            b"\x1bP",
            b"\x1b_",
            b"\x1b^",
            b"\x1bX",
            b"\x1bk",
        ] {
            assert!(
                !got.windows(2).any(|w| w == needle),
                "{}",
                got.escape_ascii()
            );
        }
    }
}

#[test]
fn a_window_shows_colour_and_cursor_movement_and_nothing_else_of_what_a_yard_prints() {
    // The command prints, in one go and in pieces, what an agent could print to reach the
    // clipboard, the title or the keyboard of the owner. The window plays the owner's terminal.
    let script = "printf 'a\\033]52;c;ZXZpbA==\\007b\\033[31mred\\033[0m\\033]0;t\\033\\\\c'
        printf '\\033[c\\033[6n\\033[>0q\\033[?2004$p\\033P$qm\\033\\\\d\\033[2;3He'
        printf '\\033]52;c'; sleep 0.1; printf ';AAAA'; sleep 0.1; printf '\\007f\\033'; sleep 0.1
        printf '[2'; sleep 0.1; printf '1tg\\033_x'; sleep 0.1; printf '\\033\\\\h'
        printf >&2 'e\\033]2;err\\007r\\n'; echo; echo end";
    let mut run = Run::start(script);
    let got = run.window.read_to("end");
    assert_eq!(got, "ab\x1b[31mred\x1b[0mcd\x1b[2;3Hefgher\r\n\r\n");
    run.command.end();
    run.session.send_message(&ended(0)).unwrap();
}

/// Nothing in this output is a control of 8 bits: no byte `80` to `9F` on its own, and no letter
/// U+0080 to U+009F in UTF-8 either.
fn no_c1(out: &[u8]) {
    for chunk in out.utf8_chunks() {
        assert!(
            !chunk
                .valid()
                .chars()
                .any(|c| ('\u{80}'..='\u{9f}').contains(&c)),
            "a control of UTF-8 in {}",
            out.escape_ascii()
        );
        assert!(
            !chunk.invalid().iter().any(|b| (0x80..0xA0).contains(b)),
            "a raw control in {}",
            out.escape_ascii()
        );
    }
}

#[test]
fn broken_letters_of_utf8_never_let_a_control_through() {
    let replaced = "\u{fffd}".as_bytes();
    // From the review: a second byte that no letter can have, then the control.
    for (input, expected) in [
        (&b"\xe0\x9d52;c;ZXZpbA==\x07"[..], &b"\xef\xbf\xbd"[..]),
        (b"\xe0\x80\x9d52;c;ZXZpbA==\x07", b"\xef\xbf\xbd"),
        (b"\xe0\x80\x9b6n", b"\xef\xbf\xbd"),
        (b"\xe0\x80\x9a", b"\xef\xbf\xbd"),
        (b"\xf0\x80\x80\x9d52;c;ZXZpbA==\x07", b"\xef\xbf\xbd"),
        (b"\xed\xa0\x9d52;c;ZXZpbA==\x07", b"\xef\xbf\xbd\xa0"),
        (b"\xf4\x90\x80\x9b6n", b"\xef\xbf\xbd"),
        (b"\xe2\x9b6n", b"\xef\xbf\xbd6n"),
        (b"\xc3\x9b6n", "\u{db}6n".as_bytes()),
    ] {
        check(input, expected);
        no_c1(&whole(input));
    }
    assert_eq!(whole(b"\xe2"), replaced);
    // The lead at the end of one write and the rest in the next.
    check(
        "\u{20ac}\u{1f600}\u{e9}".as_bytes(),
        "\u{20ac}\u{1f600}\u{e9}".as_bytes(),
    );
}

#[test]
fn every_lead_byte_followed_by_every_control_byte_gives_none() {
    for lead in 0x80..=0xFFu8 {
        for control in 0x80..=0x9Fu8 {
            for tail in [
                &b""[..],
                b"x",
                b"\x80",
                b"\x9d",
                b"\xa0",
                b"\x80\x80",
                b"\xbf\x9b",
            ] {
                let input = [&[lead, control][..], tail].concat();
                let got = whole(&input);
                no_c1(&got);
                assert_eq!(by_byte(&input), got, "{}", input.escape_ascii());
            }
            // Cut at every place, for the two bytes and with a sequence after them.
            let input = [lead, control, b'x'];
            for out in every_cut(&input) {
                no_c1(&out);
            }
            let input = [
                lead, control, 0x9d, b'5', b'2', b';', b'c', b';', b'A', 0x07, b'Z',
            ];
            let got = whole(&input);
            no_c1(&got);
            // Some of these are whole letters, and the rest is text; no check of the rest.
        }
    }
    // Three and four bytes: every lead, every second byte, every control as the last.
    for lead in 0xC0..=0xFFu8 {
        for second in 0x80..=0xBFu8 {
            for control in 0x80..=0x9Fu8 {
                let input = [lead, second, control, 0x9d, b'2', 0x07];
                let got = whole(&input);
                no_c1(&got);
                assert_eq!(by_byte(&input), got, "{}", input.escape_ascii());
            }
        }
    }
    // Every valid letter still passes: all of U+00A0 to U+10FFFF in a sample, and all around
    // the edges that the shortest form and the surrogates make.
    for c in (0xA0..=0x10FFFFu32)
        .step_by(97)
        .chain([0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x10FFFF])
    {
        if let Some(c) = char::from_u32(c) {
            let text = c.to_string();
            check(text.as_bytes(), text.as_bytes());
        }
    }
}

#[test]
fn a_very_long_sequence_of_any_kind_holds_little_memory_and_ends_in_text() {
    // The same bytes in the order of the controls that hold bytes back: none of them may grow.
    let piece = [b' '; 64 * 1024];
    for start in [
        &b"\x1b"[..],
        b"\x1b[",
        b"\x1b[1",
        b"\x1b(",
        b"\x1b#",
        b"\x1b[?",
    ] {
        let mut filter = OutputFilter::new();
        let mut shown = filter.filter(start);
        // 16 MiB of bytes in the range of the intermediates.
        for _ in 0..256 {
            shown.extend(filter.filter(&piece));
        }
        assert!(shown.is_empty(), "{}", start.escape_ascii());
        assert!(filter.held_capacity() < 4096, "{}", start.escape_ascii());
        // It ends, and what follows is text again.
        assert_eq!(
            filter.filter(b"p text"),
            b" text",
            "{}",
            start.escape_ascii()
        );
    }
}

#[test]
fn a_filter_used_again_after_a_stream_that_ends_in_a_sequence_starts_clean() {
    // Each stream ends in the middle of something: a sequence, a string, a letter, or a
    // parameter list that has grown too long. Then the same filter takes a new stream, which
    // must come out as it would from a new filter.
    let with_params = |head: &[u8], fill: u8| {
        let mut bytes = head.to_vec();
        bytes.extend([fill; 300]);
        bytes
    };
    let cut_off = [
        b"<\x1b[31".to_vec(),
        b"<\x1b]52;c;AAAA".to_vec(),
        b"<\x1b(".to_vec(),
        b"<\xc2".to_vec(),
        b"<\x1b]0;\xc2".to_vec(),
        with_params(b"<\x1b[", b' '),
        with_params(b"<\x1b(", b' '),
        with_params(b"<\x1b[1;", b'7'),
        // A string that ends in the first byte of a letter, so `more` is not zero.
        b"<\x1b]0;\xe0".to_vec(),
    ];
    let next = [
        &b"\x1b[1mafter \xc3\xa4\x1b[0m"[..],
        b"\x1b[\x9b31m>\x1b[1;2m<",
        b"plain \xe2\x82\xac text",
        b"\x9c\x1b[7mx",
        b"\x1b]\x9cX",
    ];
    for first in &cut_off {
        for second in next {
            let mut filter = OutputFilter::new();
            // What the first stream showed is not the subject here.
            let _ = filter.filter(first);
            let _ = filter.finish();
            let mut shown = filter.filter(second);
            shown.extend(filter.finish());
            assert_eq!(
                shown,
                whole(second),
                "{} then {}",
                first.escape_ascii(),
                second.escape_ascii()
            );
        }
    }
}

#[test]
fn without_a_terminal_the_error_output_is_filtered_as_well() {
    let place = Place::new();
    let mut session = place.session(false);
    let mut launcher = place.launcher();
    launcher.stdin(Stdio::null());
    launcher.stdout(Stdio::piped()).stderr(Stdio::piped());
    let launcher = launcher.spawn().unwrap();
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    // All on the error output, one sequence in two writes, and colour in the middle.
    let script = "printf >&2 'a\\033]52;c;ZXZpbA==\\007b\\033[31mred\\033[0m\\033]0;t\\033\\\\c'
        printf >&2 '\\033[c\\033[6n\\033[>0q\\033P$qm\\033\\\\d\\033]2;ti'; sleep 0.1
        printf >&2 'tle\\033\\\\e\\033[2'; sleep 0.1; printf >&2 '1tf\\n'; echo out";
    let mut command = start_command(&mut session, false, script);
    session.send_message(&SupervisorMessage::Ready).unwrap();
    assert!(command.end().success());
    session.send_message(&ended(0)).unwrap();
    let got = launcher.wait_with_output().unwrap();
    assert!(got.status.success());
    assert_eq!(got.stdout, b"out\n");
    let wanted = format!("{START_MESSAGE}\nab\x1b[31mred\x1b[0mcdef\n");
    assert_eq!(
        got.stderr,
        wanted.as_bytes(),
        "{}",
        got.stderr.escape_ascii()
    );
    assert_eq!(reason(place.outcome()).1, Some(0));
}
