//! The connection between the launcher and the supervisor, and the owner's terminal.
//!
//! No test here starts a yard. The launcher is a process of its own in a terminal window that
//! the test made, and the test is the supervisor.
mod helpers;

use helpers::terminal::*;
use sandyard::{terminal::*, types::*, yards::*};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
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
        until("the window is asked and answers", || {
            window.look(20);
            window.asked == 1
        });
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
        echo size $(stty size); echo $(tty); read -r a; echo \"got $a\"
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

    // Every byte value arrives, except the ones that steer a terminal (see the filter tests). One
    // that can be no part of a letter arrives as U+FFFD, in a pipe as on a terminal.
    let sent: Vec<u8> = (0..1 << 20)
        .map(|n: u32| (n * 31 + (n >> 8)) as u8)
        .map(|b| match b {
            // Controls of 8 bits and lead bytes of letters are the filter's business.
            0x05 | 0x1b | 0x80..=0x9f | 0xc2..=0xf4 => b'A',
            _ => b,
        })
        .collect();
    let arrives: Vec<u8> = sent
        .iter()
        .flat_map(|&b| match b {
            0xa0..=0xc1 | 0xf5..=0xff => "\u{fffd}".as_bytes().to_vec(),
            _ => vec![b],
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
        got.stdout == [&arrives[..], b"last\n"].concat(),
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

/// A command can paint the screen and leave the cursor high on it. Its lines below would then stand
/// around the words of Sandyard about the end, and could look like a part of them. So the last step
/// of the reset erases them: after the cursor is back in its place, and after the ground has its
/// ordinary colour, with which the terminal fills what it erases.
#[test]
fn what_stands_below_the_cursor_is_erased_at_the_end() {
    let script = r"printf 'top\nThe command has ended.\033[1A\033[41mon\n'";
    let mut run = Run::start(script);
    run.window.read_to("on\r\n");
    assert!(run.command.end().success());
    run.session.send_message(&ended(0)).unwrap();
    assert!(run.launcher.end().success());
    while run.window.look(100) {}
    let shown = run.window.shown();
    assert!(shown.ends_with("\x1b[0m\x1b[J"), "{shown:?}");
    assert!(shown.rfind("\x1b8") < shown.rfind("\x1b[J"), "{shown:?}");
    assert_eq!(shown.matches("\x1b[J").count(), 1, "{shown:?}");
}

/// The input or one output is no terminal, so the yard has none of its own. What it prints still
/// reaches the window, with the switches that the filter lets pass: the other screen, no cursor,
/// hidden text. Each output that is the window gets the reset once, after the last byte of the yard.
#[test]
fn a_window_that_only_shows_the_output_is_given_back_too() {
    let script = r"printf '\033[?1049h\033[?25l\033[8mon\n'; printf '\033[?25lon\n' >&2";
    for (part, resets) in [(0, 2), (1, 1), (2, 1)] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        let before = window.modes();
        let mut session = place.session(false);
        let mut launcher = window.start_without(&mut place.launcher(), part);
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut command = start_command(&mut session, false, script);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        assert!(command.end().success());
        session.send_message(&ended(0)).unwrap();
        assert!(launcher.end().success());
        assert_eq!(reason(place.outcome()).1, Some(0));
        while window.look(100) {}
        let shown = window.shown();
        let cursor = "\x1b[?25h";
        assert_eq!(shown.matches(cursor).count(), resets, "{part}: {shown:?}");
        assert!(
            shown.rfind("on\r\n") < shown.find(cursor),
            "{part}: {shown:?}"
        );
        assert_restored(&mut window, &before, "a run without a terminal of its own");
    }
}

/// A launcher behind another program, as after `sandyard run ... < file &`. The window belongs to
/// the program in front, which may have its own screen there: the reset would leave that screen
/// and erase below its cursor. And where the terminal stops a program that writes from behind
/// (`stty tostop`), the launcher would stand still before it has ended the yard.
#[test]
fn a_launcher_in_the_background_leaves_the_screen_alone_and_is_not_stopped() {
    // With `-m`, the shell stays in front and gives the launcher a group of its own.
    let plain = r#"set -m; "$0" </dev/null & wait"#;
    // Here every word in the window would stop the launcher, so the outputs are sorted: the words
    // of the launcher and of the command go away, and the window would get only the reset.
    let strict = r#"set -m; stty tostop; "$0" </dev/null 2>/dev/null & wait"#;
    let both = r"printf '\033[?25lon\n'; printf '\033[?25lon\n' >&2";
    for (behind, script, shown) in [(plain, both, 2), (strict, "echo on >&2", 0)] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        let mut session = place.session(false);
        let launcher = place.launcher();
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", behind]).arg(launcher.get_program());
        shell.envs(
            launcher
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        );
        let mut shell = window.start(&mut shell);
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut command = start_command(&mut session, false, script);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        assert!(command.end().success());
        session.send_message(&ended(0)).unwrap();
        assert!(shell.end().success());
        // A launcher that was stopped has written none, and the end of its shell has killed it.
        assert_eq!(reason(place.outcome()).1, Some(0), "{behind}");
        while window.look(100) {}
        let all = window.shown();
        assert_eq!(all.matches("on\r\n").count(), shown, "{behind}: {all:?}");
        assert!(!all.contains("\x1b[?25h"), "{behind}: {all:?}");
        assert_eq!(all.is_empty(), shown == 0, "{behind}: {all:?}");
    }
}

/// An output of the launcher can be the window of somebody else: `sandyard run ... > /dev/pts/5`.
/// That window shows what the yard prints, but it is not ours to reset, whoever is in front there.
/// The own window gets its reset as always.
#[test]
fn the_window_of_somebody_else_gets_the_output_and_no_reset() {
    let script = r"printf '\033[?25lon\n'; printf '\033[?25lon\n' >&2";
    let cursor = "\x1b[?25h";
    for with_input in [true, false] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        let mut other = Window::new(30, 100);
        let before = window.modes();
        let mut session = place.session(with_input);
        let input = (!with_input).then(Stdio::null);
        let streams = [input, Some(other.door().into()), None];
        let mut launcher = window.start_with(&mut place.launcher(), streams);
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut command = start_command(&mut session, with_input, script);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        assert!(command.end().success());
        session.send_message(&ended(0)).unwrap();
        assert!(launcher.end().success());
        assert_eq!(reason(place.outcome()).1, Some(0));
        while other.look(100) {}
        let there = other.shown();
        // With a terminal of its own, the command has one output for both. That terminal ends
        // the lines, and the other window, whose settings nobody changed, does it once more.
        let lines = if with_input { 2 } else { 1 };
        assert_eq!(there.matches("on\r").count(), lines, "{there:?}");
        assert!(!there.contains(cursor), "{with_input}: {there:?}");
        while window.look(100) {}
        let here = window.shown();
        // The own window was only borrowed for the error output, or not written to at all.
        let resets = if with_input { 0 } else { 1 };
        assert_eq!(
            here.matches(cursor).count(),
            resets,
            "{with_input}: {here:?}"
        );
        assert_eq!(window.modes(), before);
    }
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
    let second = visit();
    send_file(&second, &hello, &File::open(place.lock()).unwrap());
    assert_eq!(
        read_within(&second, Duration::from_secs(2)).unwrap(),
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
    // The end of the connection, and no other error, which would say nothing about an answer. It is
    // a reset when the supervisor has not read everything. The limit only ends a hang.
    let without_answer = |caller: &UnixStream, what: &str| {
        let got = read_within(caller, PATIENCE);
        let reset = |e: &io::Error| e.kind() == ErrorKind::ConnectionReset;
        assert!(
            matches!(got, Ok(0)) || got.as_ref().is_err_and(reset),
            "{what}: {got:?}"
        );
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
        let _ = late.write_all(&bad);
        without_answer(&late, "a malformed post-handoff caller");
    }
    let with_fd = visit();
    send_file(
        &with_fd,
        &request_frame(br#"{"op":"open_port","port":8080}"#),
        &File::open("/dev/null").unwrap(),
    );
    without_answer(&with_fd, "a request with an unexpected descriptor");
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
        ("erase the scrollback", b"\x1b[3J".to_vec()),
        ("erase the scrollback and more", b"\x1b[3;2J".to_vec()),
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
        b"\x1b[J\x1b[0J\x1b[1J\x1b[2J\x1b[K\x1b[2K\x1b[3P\x1b[2@\x1b[L\x1b[M",
        b"\x1b[S\x1b[T\x1b[1;24r\x1b[s\x1b[u",
        b"\x1b7\x1b8\x1bM\x1bD\x1bE\x1bH\x1b=\x1b>",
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

/// `ESC c` would erase the scrollback on many terminals. In its place comes what it sets back,
/// with an empty screen, so `reset` works in a yard.
#[test]
fn the_reset_of_the_terminal_keeps_the_scrollback() {
    let soft: &[u8] = b"\x1b[?6l\x1b[r\x1b[?2026l\x1b[?1l\x1b>\x1b[?7h\x1b[?25h\x1b[?2004l\
        \x1b[?1004l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\
        \x1b[?1015l\x1b(B\x0f\x1b[0m\x1b[H\x1b[2J";
    check(b"<\x1bc>", &[b"<", soft, b">"].concat());
    check(
        b"<\x1b[1;3r\x1b(0\x1bc>",
        &[b"<\x1b[1;3r\x1b(0", soft, b">"].concat(),
    );
    assert!(!soft.windows(3).any(|w| w == b"[3J"));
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

/// Letters whose bytes hold an 8-bit control, and what stands after it: a question for the place of
/// the cursor, one for the kind of terminal, a write to the clipboard, a title and a string of DCS.
const HIDDEN_CONTROLS: [&str; 5] = [
    "\u{201b}6n",
    "\u{201b}c",
    "\u{201d}52;c;QUJD\x07",
    "\u{201d}0;title\x07",
    "\u{1f41b}\u{2010}q",
];

#[test]
fn a_terminal_that_reads_single_bytes_gets_only_ascii() {
    for text in HIDDEN_CONTROLS {
        // The control: in UTF-8 these are letters like all others, and they come out.
        check(text.as_bytes(), text.as_bytes());
        let mut filter = OutputFilter::only_ascii();
        let got = filter.filter(text.as_bytes());
        let expected: String = text
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .collect();
        assert_eq!(got, expected.as_bytes(), "{}", got.escape_ascii());
    }
    // Every byte there is, in every place after every lead byte, and cut at every place.
    let leads = [
        &b""[..],
        b"\xc2",
        b"\xe2",
        b"\xe2\x80",
        b"\xf0\x9f\x90",
        b"\x1b[",
        b"\x1b]",
    ];
    // A letter that does not end becomes one `?` at the end.
    let mut filter = OutputFilter::only_ascii();
    assert_eq!(filter.filter(b"a\xc3"), b"a");
    assert_eq!(filter.finish(), b"?");
    for lead in leads {
        for byte in 0..=255 {
            let input = [lead, &[byte], b"6n"].concat();
            for at in 0..=input.len() {
                let mut filter = OutputFilter::only_ascii();
                let mut got = filter.filter(&input[..at]);
                got.extend(filter.filter(&input[at..]));
                got.extend(filter.finish());
                assert!(
                    got.is_ascii(),
                    "{} from {}",
                    got.escape_ascii(),
                    input.escape_ascii()
                );
            }
        }
    }
    // Sequences on the list still pass, and ASCII stays as it is.
    let mut filter = OutputFilter::only_ascii();
    let plain = b"\x1b[1;31mred\x1b[0m a\tb\r\n";
    assert_eq!(filter.filter(plain), plain);
}

/// What the owner reads at the end when letters came out as `?`: on a terminal without UTF-8, and on
/// one that only said late that it reads UTF-8.
const NOTE: &str = "This terminal does not read UTF-8, or it does not say so.";
const LATE_NOTE: &str = "At first, this terminal did not say whether it reads UTF-8.";

/// Each launcher asks its own terminal, and the answer counts, whatever the flag and the locale say. A
/// pipe or a file keeps the letters.
#[test]
fn letters_come_out_only_on_a_terminal_that_reads_utf8() {
    for (columns, flag, locale, letters) in [
        (Some(1), false, "C", true),
        (Some(2), true, "C.UTF-8", false),
        // Nobody knows yet, and the signs may be wrong.
        (None, true, "C.UTF-8", false),
    ] {
        let what = format!("columns {columns:?}, flag {flag}, locale {locale}");
        let place = Place::new();
        let mut window = Window::new(30, 100);
        window.shows_in(columns);
        window.reads_utf8(flag);
        let mut session = place.session(true);
        let mut launcher = window.start(place.launcher().env("LC_ALL", locale));
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut command = start_command(&mut session, true, r"printf '<\342\200\2336n>\n'");
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let shown = if letters { "<\u{201b}6n>" } else { "<?6n>" };
        window.read_to(shown);
        assert_eq!(command.end().code(), Some(0), "{what}");
        session.send_message(&ended(0)).unwrap();
        until("the launcher ends", || {
            window.look(20);
            launcher.0.try_wait().unwrap().is_some()
        });
        while window.look(0) {}
        assert_eq!(window.shown().contains(NOTE), !letters, "{what}");
        assert_eq!(window.asked, 1, "{what}");
    }

    let place = Place::new();
    let mut window = Window::new(30, 100);
    window.reads_utf8(false);
    let mut session = place.session(false);
    let (mut output, end) = pipe();
    let others = [None, Some(end.into()), None];
    let mut launcher = window.start_with(place.launcher().env("LC_ALL", "C"), others);
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let script = r"printf '<\342\200\2336n>'; printf '<\342\200\2336n>' >&2";
    let mut command = start_command(&mut session, false, script);
    session.send_message(&SupervisorMessage::Ready).unwrap();
    window.read_to("<?6n>");
    assert_eq!(command.end().code(), Some(0));
    session.send_message(&ended(0)).unwrap();
    let mut got = String::new();
    output.read_to_string(&mut got).unwrap();
    assert_eq!(got, "<\u{201b}6n>", "a pipe keeps the letters");
    assert_eq!(window.asked, 0, "nobody types there, so nobody is asked");
    until("the launcher ends", || {
        window.look(20);
        launcher.0.try_wait().unwrap().is_some()
    });
}

/// What the owner types during the question goes on to the command, in its order and with its Ctrl-C,
/// and the answer never does: at once, late, in two pieces or together with keys.
#[test]
fn keys_around_the_question_reach_the_command_and_the_answer_does_not() {
    let answer = Window::answer(1);
    let (begin, end) = answer.split_at(5);
    let late = Duration::from_millis(1500);
    // Shift and F3 send something that looks like an answer.
    let before = "a\x03\x1b[1;2Rb\x1b";
    for (what, first, pause, second) in [
        (
            "together",
            format!("{before}{answer}c"),
            Duration::ZERO,
            String::new(),
        ),
        (
            "in pieces",
            format!("{before}{begin}"),
            Duration::from_millis(20),
            format!("{end}c"),
        ),
        ("late", before.into(), late, format!("{answer}c")),
        ("late, in pieces", before.into(), late, format!("{end}c")),
    ] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        window.shows_in(None);
        window.reads_utf8(false);
        let mut session = place.session(true);
        let mut launcher = window.start(&mut place.launcher());
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let ready = place.base.join("ready");
        let script = format!(
            "stty raw -echo; : >'{}'; dd bs=1 count=11 2>/dev/null | od -An -tx1 -w20",
            ready.display()
        );
        let mut command = start_command(&mut session, true, &script);
        // Before that, its terminal would take the Ctrl-C for a signal.
        until("the command takes every key", || ready.exists());
        session.send_message(&SupervisorMessage::Ready).unwrap();
        until("the question is there", || {
            window.look(20);
            window.asked == 1
        });
        window.type_in(&first);
        std::thread::sleep(pause);
        if what == "late, in pieces" {
            // The launcher stands still until the first piece is there, so it reads that alone.
            until("the keys are read", || window.waiting_input() == 0);
            launcher.signal(libc::SIGSTOP);
            until("the launcher stands still", || launcher.stopped());
            window.type_in(begin);
            let all = begin.len() as i32;
            until("the first piece is there", || window.waiting_input() == all);
            launcher.signal(libc::SIGCONT);
            // Then the rest at once, because it waits only shortly for that.
            until("the first piece is read", || window.waiting_input() == 0);
        }
        window.type_in(&second);
        let keys = " 61 03 1b 5b 31 3b 32 52 62 1b 63";
        window.read_to(keys);
        assert_eq!(command.end().code(), Some(0), "{what}");
        session.send_message(&ended(0)).unwrap();
        until("the launcher ends", || {
            window.look(20);
            launcher.0.try_wait().unwrap().is_some()
        });
        assert_eq!(window.waiting_input(), 0, "{what}");
    }
}

/// A window that is too narrow for the question, one that only shows the output while the owner types
/// in another, and one with another program in front of it. The two signs count there.
#[test]
fn a_window_that_cannot_answer_is_not_asked() {
    // The shell stays in front, and the launcher in its own group may still change the terminal.
    let behind = r#"trap '' TTOU; set -m; "$0" & wait"#;
    for case in ["narrow", "other", "behind"] {
        let place = Place::new();
        let mut window = Window::new(30, if case == "narrow" { 23 } else { 100 });
        let mut other = Window::new(30, 100);
        window.shows_in(None);
        other.shows_in(None);
        let mut session = place.session(true);
        let mut launcher = place.launcher();
        let mut started = match case {
            "narrow" => window.start(&mut launcher),
            "other" => window.start_with(&mut launcher, [None, Some(other.door().into()), None]),
            _ => {
                let mut shell = Command::new("/bin/sh");
                shell.args(["-c", behind]).arg(launcher.get_program());
                let set = launcher.get_envs();
                shell.envs(set.filter_map(|(name, value)| Some((name, value?))));
                window.start(&mut shell)
            }
        };
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut command = start_command(&mut session, true, r"printf '<\303\247>'");
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let shows = if case == "other" {
            &mut other
        } else {
            &mut window
        };
        shows.read_to("<\u{e7}>");
        assert_eq!(command.end().code(), Some(0), "{case}");
        session.send_message(&ended(0)).unwrap();
        until("the launcher ends", || {
            window.look(20);
            started.0.try_wait().unwrap().is_some()
        });
        while window.look(0) || other.look(0) {}
        assert_eq!((window.asked, other.asked), (0, 0), "{case}");
    }
}

/// On a slow line, the first letters are lost at most, and the later ones are right. Until the answer is
/// there, no letter comes out, although the flag and the locale say UTF-8: they can be wrong.
#[test]
fn a_late_answer_still_counts() {
    for (columns, later, note) in [(1, "[\u{201b}6n]", LATE_NOTE), (2, "[?6n]", NOTE)] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        window.shows_in(None);
        let mut session = place.session(true);
        let mut launcher = window.start(&mut place.launcher());
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let script = r"printf '<\342\200\2336n>'; stty raw -echo; dd bs=1 count=1 >/dev/null 2>&1; printf '[\342\200\2336n]'";
        let mut command = start_command(&mut session, true, script);
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let first = window.read_to(">");
        assert!(first.ends_with("<?6n"), "{}", first.escape_debug());
        window.type_in(&format!("{}x", Window::answer(columns)));
        assert_eq!(window.read_to("]") + "]", later);
        assert_eq!(command.end().code(), Some(0));
        session.send_message(&ended(0)).unwrap();
        until("the launcher ends", || {
            window.look(20);
            launcher.0.try_wait().unwrap().is_some()
        });
        while window.look(0) {}
        assert!(window.shown().contains(note), "{}", window.shown());
    }
}

/// `attach` shows up to 256 KiB of old output at once, so on a slow line all of it comes before the
/// answer. The test is the supervisor here.
#[test]
fn a_replay_before_a_late_answer_holds_no_letters() {
    let frame = |kind: u8, content: &[u8]| {
        let length = (content.len() as u32).to_be_bytes();
        [&[kind][..], &length, content].concat()
    };
    // The numbers of the frames `Taken`, `Output`, `Message`, `ReplayOutput`, `ReplayEnd` and
    // `InputCredit`.
    let (taken, live, message, replay, replay_end, credit) = (1, 5, 7, 14, 16, 17);
    let say = |message: &SupervisorMessage| serde_json::to_vec(message).unwrap();
    let place = Place::new();
    let folder = place.socket().parent().unwrap().to_owned();
    sandyard::folders::ensure_private_dir(&folder).unwrap();
    // The path itself is too long for a socket.
    let door = File::open(&folder).unwrap();
    let short = format!("/proc/self/fd/{}/socket", door.as_raw_fd());
    let listener = UnixListener::bind(short).unwrap();
    let mut window = Window::new(30, 100);
    window.shows_in(None);
    let mut launcher = window.start(place.launcher().env(LATER, "1"));
    let (mut socket, _) = listener.accept().unwrap();
    let mut head = [0; 5];
    socket.read_exact(&mut head).unwrap();
    let length = u32::from_be_bytes(head[1..].try_into().unwrap());
    socket.read_exact(&mut vec![0; length as usize]).unwrap();

    let old = "<\u{201b}6n>".repeat(1000);
    let start = [
        frame(taken, &[1]),
        frame(message, &say(&SupervisorMessage::Ready)),
        frame(credit, &1000u32.to_be_bytes()),
        frame(replay, old.as_bytes()),
        frame(replay_end, &[]),
        frame(live, b"old\n"),
    ];
    socket.write_all(&start.concat()).unwrap();
    let shown = window.read_to("old");
    assert!(shown.ends_with(&"<?6n>".repeat(1000)), "{shown}");
    assert!(shown.is_ascii());

    // The key comes after the answer, so the answer has been read when the key is here.
    window.type_in(&format!("{}x", Window::answer(1)));
    let key = frame(2, b"x");
    let mut got: Vec<u8> = Vec::new();
    until("the key is here", || {
        let mut buffer = [0; 100];
        let n = socket.read(&mut buffer).unwrap();
        assert_ne!(n, 0, "the launcher has ended");
        got.extend(&buffer[..n]);
        got.windows(key.len()).any(|w| w == key)
    });
    socket
        .write_all(&frame(live, "new \u{e7}\n".as_bytes()))
        .unwrap();
    window.read_to("new \u{e7}");
    socket.write_all(&frame(message, &say(&ended(0)))).unwrap();
    until("the launcher ends", || {
        window.look(20);
        launcher.0.try_wait().unwrap().is_some()
    });
    assert_eq!(reason(place.outcome()), (EndReason::CommandExited, Some(0)));
}

/// A terminal that never answers counts as one without UTF-8 for ten seconds. After that, both the
/// terminal and the locale must say UTF-8.
#[test]
fn without_any_answer_the_two_signs_count_in_the_end() {
    let long = Duration::from_secs(10);
    let check = |flag: bool, locale: &str, letters: bool| {
        let what = format!("flag {flag}, locale {locale}");
        let place = Place::new();
        let mut window = Window::new(30, 100);
        window.shows_in(None);
        window.reads_utf8(flag);
        let mut session = place.session(true);
        let mut launcher = window.start(place.launcher().env("LC_ALL", locale));
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        // One letter for each key, until the key `q`.
        let script = r#"stty raw -echo; printf '<\303\247>'
            while [ "$(dd bs=1 count=1 2>/dev/null)" != q ]; do printf '<\303\247>'; done"#;
        let mut command = start_command(&mut session, true, script);
        let before = Instant::now();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let mut last = window.read_to(">");
        assert!(last.ends_with("<?"), "{what}: {last}");
        until("the time for an answer is over", || {
            thread::sleep(Duration::from_millis(200));
            window.type_in("x");
            last = window.read_to(">");
            let over = before.elapsed() > long + Duration::from_secs(1);
            last == "<\u{e7}" || over && !letters
        });
        assert_eq!(last, if letters { "<\u{e7}" } else { "<?" }, "{what}");
        assert!(before.elapsed() >= long, "{what}");
        window.type_in("q");
        assert_eq!(command.end().code(), Some(0), "{what}");
        session.send_message(&ended(0)).unwrap();
        until("the launcher ends", || {
            window.look(20);
            launcher.0.try_wait().unwrap().is_some()
        });
        while window.look(0) {}
        let note = if letters { LATE_NOTE } else { NOTE };
        assert!(window.shown().contains(note), "{what}: {}", window.shown());
        assert_eq!(window.asked, 1, "{what}");
    };
    thread::scope(|scope| {
        for (flag, locale, letters) in [
            (true, "C.UTF-8", true),
            (false, "C.UTF-8", false),
            (true, "C", false),
            // A locale that is not installed here counts as the C locale, whatever its name says.
            (true, "xx_XX.UTF-8", false),
        ] {
            scope.spawn(move || check(flag, locale, letters));
        }
    });
}

/// A launcher that is ended while it waits for the answer gives the terminal back as it was.
#[test]
fn an_end_during_the_question_gives_the_terminal_back() {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let place = Place::new();
        let mut window = Window::new(30, 100);
        window.shows_in(None);
        let before = window.modes();
        let mut session = place.session(true);
        let mut launcher = window.start(&mut place.launcher());
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        until("the question is there", || {
            window.look(20);
            window.asked == 1
        });
        assert!(window.is_raw(), "the control: it is changed meanwhile");
        launcher.signal(signal);
        launcher.end();
        assert_eq!(window.modes(), before, "{signal}");
    }
}

/// A window of GNU Screen in the C locale reads single bytes and answers the question that a letter
/// hides. It takes over the flag of the terminal around it, so that one says UTF-8.
#[test]
fn a_window_of_gnu_screen_in_the_c_locale_is_not_asked() {
    if !Path::new("/usr/bin/screen").exists() {
        println!("SKIPPED: needs GNU Screen (the package `screen`)");
        return;
    }
    let place = Place::new();
    // The path of a socket must be short, and the place of the tests can be deep.
    let sockets = tempfile::tempdir().unwrap();
    fs::set_permissions(sockets.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // It asks and writes down what comes back as typed input within two seconds. It looks at the flag
    // before `raw`, because the `stty` of GNU takes the flag away with it, and the one of uutils does
    // not.
    let ask = |answer: &Path| {
        format!(
            r"stty -a | grep -o -e '-*iutf8' >{0}.flag; stty raw -echo min 0 time 20
            printf '\342\200\2336n'; dd bs=32 count=1 2>/dev/null >{0}.new; mv {0}.new {0}",
            answer.display()
        )
    };
    let screen = |name: &str| {
        let mut command = Command::new("/usr/bin/screen");
        command.args(["-c", "/dev/null", "-S", name]);
        command
            .env("SCREENDIR", sockets.path())
            .env("TERM", "xterm");
        command.env("HOME", &place.base).env("LC_ALL", "C");
        command
    };
    let wait_for = |window: &mut Window, answer: &Path| {
        until("the answer is written down", || {
            window.look(20);
            answer.exists()
        });
        fs::read(answer).unwrap().escape_ascii().to_string()
    };

    // The control: without Sandyard, the window answers with the place of its cursor.
    let answer = place.base.join("direct");
    let mut window = Window::new(30, 100);
    let mut direct = window.start(screen("direct").args(["/bin/sh", "-c", &ask(&answer)]));
    let said = wait_for(&mut window, &answer);
    assert!(said.starts_with(r"\x1b[") && said.ends_with('R'), "{said}");
    let flag = fs::read_to_string(answer.with_extension("flag")).unwrap();
    assert_eq!(flag, "iutf8\n", "the window of Screen has the flag");
    until("Screen ends", || {
        window.look(20);
        direct.0.try_wait().unwrap().is_some()
    });

    // In the second round, the program in the window has a locale with UTF-8, so both signs are there
    // and wrong. In the third one the flag is missing, as in a terminal that never sets it.
    for (n, (flag, locale)) in [(true, "C"), (true, "C.UTF-8"), (false, "C.UTF-8")]
        .into_iter()
        .enumerate()
    {
        let place = Place::new();
        let answer = place.base.join("filtered");
        let mut window = Window::new(30, 100);
        window.reads_utf8(flag);
        let mut session = place.session(true);
        let launcher = place.launcher();
        let mut command = screen(&format!("filtered-{n}"));
        command.args(["/usr/bin/env", &format!("LC_ALL={locale}")]);
        command.arg(launcher.get_program());
        command.envs(
            launcher
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        );
        let mut around = window.start(&mut command);
        let _lock = session.receive_yard_lock(&place.lock()).unwrap();
        let mut asks = start_command(&mut session, true, &ask(&answer));
        session.send_message(&SupervisorMessage::Ready).unwrap();
        assert_eq!(wait_for(&mut window, &answer), "", "the window was asked");
        window.read_to("?6n");
        assert_eq!(asks.end().code(), Some(0));
        session.send_message(&ended(0)).unwrap();
        until("Screen ends", || {
            window.look(20);
            around.0.try_wait().unwrap().is_some()
        });
        assert_eq!(reason(place.outcome()), (EndReason::CommandExited, Some(0)));
    }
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
        // `A0` alone is no letter either.
        (
            b"\xed\xa0\x9d52;c;ZXZpbA==\x07",
            b"\xef\xbf\xbd\xef\xbf\xbd",
        ),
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

// ---------------------------------------------------------------------------
// What stands on the screen after a run
// ---------------------------------------------------------------------------

/// A small terminal that draws, after the description of xterm's control sequences. A sequence that
/// it does not know is a failed test, so none is passed over by accident.
struct Drawn {
    screens: [Vec<Vec<char>>; 2],
    /// 1 while the second screen is shown. The cursor is the same one on both.
    shown: usize,
    row: usize,
    col: usize,
    /// Each screen has a place of its own for the stored cursor.
    stored: [(usize, usize); 2],
    /// As tmux 3.5a does it: see [`Drawn::switch_in_tmux`].
    tmux: bool,
    stored_by_1049: Option<(usize, usize)>,
}

impl Drawn {
    const ROWS: usize = 30;
    const COLS: usize = 100;

    fn new(bytes: &str) -> Self {
        Self::on(false, bytes)
    }

    fn on(tmux: bool, bytes: &str) -> Self {
        let empty = vec![vec![' '; Self::COLS]; Self::ROWS];
        let mut new = Self {
            screens: [empty.clone(), empty],
            shown: 0,
            row: 0,
            col: 0,
            stored: [(0, 0); 2],
            tmux,
            stored_by_1049: None,
        };
        new.draw(bytes);
        new
    }

    /// The lines from the top to the last one with something in it.
    fn lines(&self) -> Vec<String> {
        let all = self.screens[self.shown].iter();
        let mut all: Vec<String> = all
            .map(|line| line.iter().collect::<String>().trim_end().to_owned())
            .collect();
        while all.last().is_some_and(String::is_empty) {
            all.pop();
        }
        all
    }

    fn erase(&mut self, from: (usize, usize), to: (usize, usize)) {
        for (row, line) in self.screens[self.shown].iter_mut().enumerate() {
            for (col, letter) in line.iter_mut().enumerate() {
                if (row, col) >= from && (row, col) < to {
                    *letter = ' ';
                }
            }
        }
    }

    fn line_feed(&mut self) {
        if self.row + 1 < Self::ROWS {
            self.row += 1;
            return;
        }
        self.screens[self.shown].remove(0);
        self.screens[self.shown].push(vec![' '; Self::COLS]);
    }

    fn store(&mut self) {
        let place = if self.tmux { 0 } else { self.shown };
        self.stored[place] = (self.row, self.col);
    }

    fn restore(&mut self) {
        let place = if self.tmux { 0 } else { self.shown };
        (self.row, self.col) = self.stored[place];
    }

    fn draw(&mut self, bytes: &str) {
        let mut rest = bytes.chars();
        while let Some(c) = rest.next() {
            match c {
                '\r' => self.col = 0,
                '\n' => self.line_feed(),
                // Ends a sequence that was cut off, and letters are the ordinary ones again.
                '\x18' | '\x0f' => (),
                '\x1b' => self.escape(&mut rest),
                c => {
                    assert!(!c.is_control(), "{c:?} in {bytes:?}");
                    assert!(self.col < Self::COLS, "a line that is too long");
                    self.screens[self.shown][self.row][self.col] = c;
                    self.col += 1;
                }
            }
        }
    }

    fn escape(&mut self, rest: &mut std::str::Chars) {
        match rest.next().unwrap() {
            '7' => self.store(),
            '8' => self.restore(),
            '>' => (),
            '(' => assert_eq!(rest.next(), Some('B')),
            // A colour of the terminal, up to `ESC \`.
            ']' => {
                assert!(rest.any(|c| c == '\x1b'));
                assert_eq!(rest.next(), Some('\\'));
            }
            '[' => {
                let mut params = String::new();
                let last = loop {
                    match rest.next().unwrap() {
                        c @ ('0'..='9' | ';' | '?' | '=' | '>') => params.push(c),
                        c => break c,
                    }
                };
                self.csi(&params, last);
            }
            c => panic!("ESC {c:?}"),
        }
    }

    fn csi(&mut self, params: &str, last: char) {
        let end = (Self::ROWS - 1, Self::COLS);
        match (params, last) {
            ("" | "0", 'J') => self.erase((self.row, self.col), end),
            ("2", 'J') => self.erase((0, 0), end),
            ("" | "0", 'K') => self.erase((self.row, self.col), (self.row, Self::COLS)),
            ("2", 'K') => self.erase((self.row, 0), (self.row, Self::COLS)),
            ("", 'H' | 'r') => (self.row, self.col) = (0, 0),
            (up, 'A') => self.row = self.row.saturating_sub(up.parse().unwrap()),
            (_, 'm') | ("=0", 'u') | ("4", 'l') => (),
            (modes, 'h' | 'l') => {
                for mode in modes.strip_prefix('?').unwrap().split(';') {
                    self.switch(mode.parse().unwrap(), last == 'h');
                }
            }
            _ => panic!("CSI {params} {last}"),
        }
    }

    /// tmux has one place for `ESC 7` and another one for 1049, and 47 and 1047 store nothing. It
    /// always comes to an empty second screen.
    fn switch_in_tmux(&mut self, mode: u32, on: bool) {
        if on && self.shown == 0 {
            if mode == 1049 {
                self.stored_by_1049 = Some((self.row, self.col));
            }
            self.shown = 1;
            self.erase((0, 0), (Self::ROWS - 1, Self::COLS));
        }
        if !on {
            self.shown = 0;
            if let (1049, Some(place)) = (mode, self.stored_by_1049) {
                (self.row, self.col) = place;
            }
        }
    }

    fn switch(&mut self, mode: u32, on: bool) {
        let all = ((0, 0), (Self::ROWS - 1, Self::COLS));
        if self.tmux && matches!(mode, 47 | 1047 | 1049) {
            return self.switch_in_tmux(mode, on);
        }
        match (mode, on) {
            (47, _) => self.shown = usize::from(on),
            (1047, true) => self.shown = 1,
            // Emptied when a program leaves it.
            (1047, false) => {
                if self.shown == 1 {
                    self.erase(all.0, all.1);
                }
                self.shown = 0;
            }
            (1048, true) => self.store(),
            (1048, false) => self.restore(),
            // Emptied when a program comes to it.
            (1049, true) => {
                self.store();
                self.shown = 1;
                self.erase(all.0, all.1);
            }
            (1049, false) => {
                self.shown = 0;
                self.restore();
            }
            (6, _) => (self.row, self.col) = (0, 0),
            (1 | 5 | 7 | 9 | 25 | 1000..=1006 | 1015 | 2004 | 2026, _) => (),
            _ => panic!("mode {mode}"),
        }
    }
}

/// What stood in the window before the run.
const BEFORE: &str = "old 1\r\nold 2\r\nold 3\r\n$ sandyard run\r\n";
const BEFORE_LINES: [&str; 4] = ["old 1", "old 2", "old 3", "$ sandyard run"];

/// Runs the script to its end in a window with a terminal of its own, and returns [`BEFORE`] with
/// everything that the window got after it.
fn shown_by(script: &str) -> String {
    let mut run = Run::start(script);
    assert!(run.command.end().success());
    run.session.send_message(&ended(0)).unwrap();
    assert!(run.launcher.end().success());
    while run.window.look(100) {}
    format!("{BEFORE}{}", run.window.shown())
}

/// The same for a yard without a terminal of its own, with one part of the launcher (0, 1 or 2) that is
/// no terminal. `WAIT` in the script waits until the window has shown `first`.
fn shown_by_outputs(part: usize, script: &str, first: &str) -> String {
    let place = Place::new();
    let mut window = Window::new(30, 100);
    let mut session = place.session(false);
    let mut launcher = window.start_without(&mut place.launcher(), part);
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let go = place.base.join("go");
    let wait = format!("while [ ! -e '{}' ]; do sleep 0.01; done", go.display());
    let waits = script.contains("WAIT");
    let mut command = start_command(&mut session, false, &script.replace("WAIT", &wait));
    session.send_message(&SupervisorMessage::Ready).unwrap();
    let mut shown = BEFORE.to_owned();
    if waits {
        shown += &window.read_to(first);
        shown += first;
        fs::write(&go, "").unwrap();
    }
    assert!(command.end().success());
    session.send_message(&ended(0)).unwrap();
    assert!(launcher.end().success());
    while window.look(100) {}
    shown += &window.shown();
    // The launcher says this at the start, on its error output.
    shown.replace(&format!("{START_MESSAGE}\r\n"), "")
}

/// The end of the reset with its line feed, to which the terminal adds a return because it has its
/// old settings again, and the end of the one without.
const DOWN_AND_ERASE: &str = "\x1b[0m\r\n\x1b[J";
const ERASE: &str = "\x1b[0m\x1b[J";

/// A progress line ends in a return, so the cursor stands on its first letter. The reset erases from
/// there on, and goes one line down before.
#[test]
fn a_last_line_that_ends_in_a_return_stays_on_the_screen() {
    let numbers: Vec<String> = (1..=40).map(|n| n.to_string()).collect();
    let mut full: Vec<&str> = numbers[12..].iter().map(String::as_str).collect();
    full.push("100%");
    let few = [&BEFORE_LINES[..], &["one", "100%"]].concat();
    for (what, script, lines) in [
        ("a few lines", r"printf 'one\n100%%\r'", &few),
        ("a full screen", r"seq 1 40; printf '100%%\r'", &full),
        (
            "a cursor high on the screen",
            r"printf 'one\n2\nThe command has ended.\nfalse\n\033[3A100%%\r'",
            &few,
        ),
        (
            "switches after the return",
            r"printf 'one\n\033[?25l\033[31m100%%\r\033[0m\033[?25h'",
            &few,
        ),
        (
            "a second screen after the return",
            r"printf 'one\n100%%\r\033[?1049h\033[Hpainted\n'",
            &few,
        ),
        (
            "a letter of UTF-8 before the return",
            r"printf 'one\n100%%\r\n\033[1A\342\234\223\r'",
            &[&BEFORE_LINES[..], &["one", "✓00%"]].concat(),
        ),
    ] {
        let shown = shown_by(script);
        println!("{what}: {}", shown.escape_debug());
        let drawn = Drawn::new(&shown);
        assert_eq!(&drawn.lines(), lines, "{what}");
        assert_eq!((drawn.row, drawn.col), (lines.len(), 0), "{what}");
        // The control: without the line feed, the last line is gone.
        assert_eq!(shown.matches(DOWN_AND_ERASE).count(), 1, "{what}");
        let erased = Drawn::new(&shown.replace(DOWN_AND_ERASE, ERASE));
        let (last, rest) = lines.split_last().unwrap();
        assert_eq!(
            erased.lines().last().unwrap(),
            rest.last().unwrap(),
            "{what}"
        );
        assert!(!erased.lines().iter().any(|line| line == last), "{what}");
    }
}

/// Where no line ends in a return, nothing changes: no gap before the words of Sandyard, and what
/// stands below the cursor goes away.
#[test]
fn no_line_feed_comes_without_a_last_line_that_ends_in_a_return() {
    for (what, script, own, cursor) in [
        ("a whole line", r"printf 'one\n'", &["one"][..], (5, 0)),
        ("a line without an end", r"printf 'one'", &["one"], (4, 3)),
        (
            "text after the return",
            r"printf '1%%\r100%%'",
            &["100%"],
            (4, 4),
        ),
        ("an erased line", r"printf '1%%\r\033[K'", &[], (4, 0)),
        (
            "a line erased before",
            r"printf '1%%\033[2K\r'",
            &[],
            (4, 0),
        ),
        (
            "a return in an empty line",
            r"printf 'one\n\r'",
            &["one"],
            (5, 0),
        ),
        (
            "a cursor high on the screen",
            r"printf 'one\n100%%\r\nThe command has ended.\n\033[2A\r'",
            &["one"],
            (5, 0),
        ),
        (
            "a return on the second screen",
            r"printf 'one\n\033[?1049h\033[Hpainted\r'",
            &["one"],
            (5, 0),
        ),
    ] {
        let shown = shown_by(script);
        println!("{what}: {}", shown.escape_debug());
        let drawn = Drawn::new(&shown);
        assert_eq!(drawn.lines(), [&BEFORE_LINES, own].concat(), "{what}");
        assert_eq!((drawn.row, drawn.col), cursor, "{what}");
        assert!(shown.ends_with(ERASE), "{what}");
        assert!(!shown.contains(DOWN_AND_ERASE), "{what}");
    }
}

/// The signal handler gives the terminal back then, and it knows about the return as well.
#[test]
fn a_last_line_that_ends_in_a_return_stays_after_a_signal() {
    use std::os::unix::process::ExitStatusExt;
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        let mut run = Run::start(r"printf 'one\n100%%\r'; exec sleep 60");
        let start = run.window.read_to("100%\r");
        run.launcher.signal(signal);
        assert_eq!(run.launcher.end().signal(), Some(signal));
        while run.window.look(100) {}
        let shown = format!("{BEFORE}{start}100%\r{}", run.window.shown());
        let lines = [&BEFORE_LINES[..], &["one", "100%"]].concat();
        assert_eq!(Drawn::new(&shown).lines(), lines, "{shown:?}");
        assert_eq!(shown.matches(DOWN_AND_ERASE).count(), 1, "{shown:?}");
    }
}

/// The yard has no terminal of its own, and each output that is the window gets the reset. Both
/// outputs are one screen then, so what counts is the last line of both, and one line feed is enough.
#[test]
fn a_last_line_of_either_output_stays_in_a_window_that_only_shows_it() {
    let on_errors = r"printf '100%%\r' >&2";
    let on_output = r"printf '100%%\r'";
    for (part, script, resets, down, own) in [
        (0, on_errors.to_owned(), 2, 1, "100%"),
        (0, on_output.to_owned(), 2, 1, "100%"),
        (1, on_errors.to_owned(), 1, 1, "100%"),
        (2, on_output.to_owned(), 1, 1, "100%"),
        // The window does not show this one.
        (1, format!("{on_output}; echo one >&2"), 1, 0, "one"),
        // The other output goes on in the same line and ends it.
        (0, format!("{on_errors}; WAIT; echo done"), 2, 0, "done"),
        // The other output says nothing in the line, so its return still counts.
        (
            0,
            format!(r"{on_errors}; WAIT; printf '\033[0m'"),
            2,
            1,
            "100%",
        ),
    ] {
        let shown = shown_by_outputs(part, &script, "100%\r");
        println!("{part}, {script}: {}", shown.escape_debug());
        assert_eq!(shown.matches("\x1b[?25h").count(), resets, "{shown:?}");
        let downs = shown.matches(DOWN_AND_ERASE).count();
        assert_eq!(downs, down, "{part}, {script}: {shown:?}");
        let drawn = Drawn::new(&shown);
        let lines = [&BEFORE_LINES[..], &[own]].concat();
        assert_eq!(drawn.lines(), lines, "{part}, {script}");
        assert_eq!((drawn.row, drawn.col), (5, 0), "{part}, {script}");
    }
}

/// The output is the window of somebody else, so its last line says nothing about the own one.
#[test]
fn a_return_in_the_window_of_somebody_else_moves_nothing_in_the_own_one() {
    let place = Place::new();
    let mut window = Window::new(30, 100);
    let mut other = Window::new(30, 100);
    let mut session = place.session(false);
    let streams = [None, Some(other.door().into()), None];
    let mut launcher = window.start_with(&mut place.launcher(), streams);
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let mut command = start_command(&mut session, false, r"printf '100%%\r'");
    session.send_message(&SupervisorMessage::Ready).unwrap();
    assert!(command.end().success());
    session.send_message(&ended(0)).unwrap();
    assert!(launcher.end().success());
    while other.look(100) {}
    assert_eq!(other.shown(), "100%\r");
    while window.look(100) {}
    assert!(window.shown().ends_with(ERASE), "{:?}", window.shown());
}

/// The two old switches to the second screen do not store the cursor. After the run, it stood at the
/// top of the first screen, and the reset erased everything that was there before the run.
#[test]
fn the_screen_before_a_second_screen_is_there_again_after_the_run() {
    let lines = [&BEFORE_LINES[..], &["one"]].concat();
    for mode in ["47", "1047", "1049"] {
        for (what, script, after) in [
            ("left by the reset", "ONpainted\\n\\nlow", None),
            (
                "left by the program",
                "ONpainted\\n\\nlowOFFafter\\n",
                Some("after"),
            ),
            // As the old descriptions of xterm say it.
            (
                "with a stored cursor",
                "\\0337ONpainted\\n\\nlow\\033[2JOFF\\0338after\\n",
                Some("after"),
            ),
        ] {
            let script = script
                .replace("ON", &format!("\\033[?{mode}h\\033[H\\033[J"))
                .replace("OFF", &format!("\\033[?{mode}l"));
            let shown = shown_by(&format!("printf 'one\\n{script}'"));
            println!("{mode}, {what}: {}", shown.escape_debug());
            let drawn = Drawn::new(&shown);
            let all: Vec<&str> = lines.iter().copied().chain(after).collect();
            assert_eq!(drawn.lines(), all, "{mode}, {what}");
            assert_eq!((drawn.row, drawn.col), (all.len(), 0), "{mode}, {what}");
            // The control: with the switch as the program wrote it, the screen is another one.
            let old = shown.replacen("\x1b[?1049h", &format!("\x1b[?{mode}h"), 1);
            let old = match after {
                Some(_) => old.replacen("\x1b[?1049l", &format!("\x1b[?{mode}l"), 1),
                None => old,
            };
            let same = mode == "1049" || what == "with a stored cursor";
            assert_eq!(Drawn::new(&old).lines() == all, same, "{mode}, {what}");
        }
    }
}

/// A program can go to the second screen more than once, and each time the place of the cursor on the
/// first one is another one. tmux stores it only for 1049.
#[test]
fn the_first_screen_is_there_again_after_a_second_visit_to_the_other_one() {
    let lines = [&BEFORE_LINES[..], &["one", "between"]].concat();
    for mode in ["47", "1047", "1049"] {
        let shown = shown_by(&format!(
            r"printf 'one\n\033[?{mode}h\033[H\033[Jpainted\033[?{mode}l'
            printf 'between\n\033[?{mode}h\033[H\nagain'"
        ));
        println!("{mode}: {}", shown.escape_debug());
        for tmux in [false, true] {
            let drawn = Drawn::on(tmux, &shown);
            assert_eq!(drawn.lines(), lines, "{mode}, tmux: {tmux}");
            assert_eq!((drawn.row, drawn.col), (6, 0), "{mode}, tmux: {tmux}");
        }
    }
}

const LEAVE: &str = "\x1b7\x1b[?1049l";

/// What the reset at the end is, with the step that every reset had before.
fn always_leaving(shown: &str) -> String {
    assert!(!shown.contains(&format!("\x18{LEAVE}")), "{shown:?}");
    shown.replace('\x18', &format!("\x18{LEAVE}"))
}

/// A program leaves its second screen by itself and prints lines. At `1049l`, tmux goes to the stored
/// place also when the first screen is shown already, so the reset would erase these lines.
#[test]
fn lines_after_a_second_screen_stay_in_tmux_as_well() {
    let before = [&BEFORE_LINES[..], &["one"]].concat();
    let lines = [&before[..], &["after", "last"]].concat();
    for mode in ["47", "1047", "1049"] {
        for (store, restore) in [("", ""), (r"\0337", r"\0338")] {
            let shown = shown_by(&format!(
                r"printf 'one\n{store}\033[?{mode}h\033[H\033[Jpainted\n\033[?{mode}l{restore}'
                printf 'after\nlast\n'"
            ));
            println!("{mode}{store}, then lines: {}", shown.escape_debug());
            for tmux in [false, true] {
                let drawn = Drawn::on(tmux, &shown);
                assert_eq!(drawn.lines(), lines, "{mode}, tmux: {tmux}");
                assert_eq!((drawn.row, drawn.col), (7, 0), "{mode}, tmux: {tmux}");
            }
            // The control: the reset of every run erases them there, and only there.
            let old = always_leaving(&shown);
            assert_eq!(Drawn::new(&old).lines(), lines, "{mode}");
            assert_eq!(Drawn::on(true, &old).lines(), before, "{mode}");
        }
    }
    // The second screen can also be the one of a program that ran in this window before.
    let shown = format!("\x1b[?1049h\x1b[?1049l{}", shown_by(r"printf 'one\n'"));
    assert_eq!(Drawn::on(true, &shown).lines(), before);
    let nothing: [&str; 0] = [];
    assert_eq!(Drawn::on(true, &always_leaving(&shown)).lines(), nothing);
}

/// Where the filter cannot be sure that the terminal has left the second screen, the reset does it.
#[test]
fn the_reset_leaves_the_second_screen_whenever_it_may_be_shown() {
    for (what, script, leaves) in [
        ("no second screen", r"printf 'one\n'", false),
        ("the second screen", r"printf '\033[?1049hon'", true),
        // An `attach` can come so late that the switch on is not in the kept output any more. Its
        // terminal has never left the first screen then.
        ("only the switch off", r"printf '\033[?1049lafter\n'", false),
        (
            "only an old switch off",
            r"printf '\033[?47lafter\n'",
            false,
        ),
        // The filter puts the switch off before the reset in its place, as a terminal leaves the
        // second screen for it. tmux would clear the screen and stay there.
        ("a whole reset", r"printf '\033[?1049hon\033c'", false),
        // A terminal can pass over a long list or a sign that does not belong there.
        (
            "off in a list",
            r"printf '\033[?1049hon\033[?25;1049l'",
            true,
        ),
        (
            "off with a sign",
            r"printf '\033[?1049hon\033[?+1049l'",
            true,
        ),
    ] {
        let shown = shown_by(script);
        let (program, reset) = shown.split_once('\x18').unwrap();
        if what == "a whole reset" {
            assert!(program.contains("on\x1b[?1049l\x1b[?6l"), "{shown:?}");
        }
        assert_eq!(reset.starts_with(LEAVE), leaves, "{what}: {shown:?}");
        assert_eq!(reset.matches("1049").count(), usize::from(leaves), "{what}");
        // Everything else is there for every run.
        let rest = reset.strip_prefix(LEAVE).unwrap_or(reset);
        assert!(
            rest.starts_with("\x1b7\x1b[?6l\x1b[r\x1b8"),
            "{what}: {shown:?}"
        );
        assert!(rest.ends_with(ERASE), "{what}: {shown:?}");
    }
}

/// Both outputs are the same screen: one of them can leave what the other one has switched on, and
/// two resets leave it once.
#[test]
fn two_outputs_of_one_window_leave_its_second_screen_once() {
    let on = r"printf 'one\n100%%\r\033[?1049h\033[Hpainted' >&2";
    for (what, script, own, leaves) in [
        ("left by the reset", on.to_owned(), &["one", "100%"][..], 1),
        (
            "text on the other output",
            format!("{on}; WAIT; echo more"),
            &["one", "100%"],
            1,
        ),
        (
            "left by the other output",
            format!(r"{on}; WAIT; printf '\033[?1049l\nafter\n'"),
            &["one", "100%", "after"],
            0,
        ),
    ] {
        let shown = shown_by_outputs(0, &script, "painted");
        println!("{what}: {}", shown.escape_debug());
        assert_eq!(shown.matches('\x18').count(), 2, "{what}: {shown:?}");
        let (_, resets) = shown.split_once('\x18').unwrap();
        assert_eq!(resets.matches(LEAVE).count(), leaves, "{what}: {shown:?}");
        for tmux in [false, true] {
            let lines = [&BEFORE_LINES[..], own].concat();
            assert_eq!(Drawn::on(tmux, &shown).lines(), lines, "{what}, {tmux}");
        }
    }
}

/// The signal handler leaves the second screen as well.
#[test]
fn a_signal_on_the_second_screen_brings_the_first_one_back() {
    use std::os::unix::process::ExitStatusExt;
    let lines = [&BEFORE_LINES[..], &["one", "100%"]].concat();
    for mode in ["47", "1047", "1049"] {
        let script = format!(r"printf 'one\n100%%\r\033[?{mode}h\033[Hpainted'; exec sleep 60");
        let mut run = Run::start(&script);
        let start = run.window.read_to("painted");
        run.launcher.signal(libc::SIGTERM);
        assert_eq!(run.launcher.end().signal(), Some(libc::SIGTERM));
        while run.window.look(100) {}
        let shown = format!("{BEFORE}{start}painted{}", run.window.shown());
        assert_eq!(shown.matches(LEAVE).count(), 1, "{shown:?}");
        for tmux in [false, true] {
            assert_eq!(Drawn::on(tmux, &shown).lines(), lines, "{mode}, {tmux}");
        }
    }
}

#[test]
fn the_old_switches_to_the_second_screen_come_out_as_the_new_one() {
    for (input, expected) in [
        ("\x1b[?47h", "\x1b[?1049h"),
        ("\x1b[?1047h", "\x1b[?1049h"),
        ("\u{9b}?47h", "\x1b[?1049h"),
        ("\x1b[?25;47;7h", "\x1b[?25;1049;7h"),
        ("\x1b[?47hx\x1b[?47l", "\x1b[?1049hx\x1b[?1049l"),
        ("\x1b[?1047hx\x1b[?1047l", "\x1b[?1049hx\x1b[?1049l"),
        ("\x1b[?1049hx\x1b[?47l", "\x1b[?1049hx\x1b[?1049l"),
        // On the first screen, 1049 would move the cursor, and this does nothing.
        ("\x1b[?47l\x1b[?1047l", "\x1b[?47l\x1b[?1047l"),
        // On the second one, 1049 would empty it, and this does nothing.
        ("\x1b[?47h\x1b[?47h", "\x1b[?1049h\x1b[?47h"),
        // Each visit stores the cursor.
        (
            "\x1b[?47h\x1b[?47l\x1b[?47h",
            "\x1b[?1049h\x1b[?1049l\x1b[?1049h",
        ),
        (
            "\x1b[?1047h\x1b[?1047l\x1b[?47h",
            "\x1b[?1049h\x1b[?1049l\x1b[?1049h",
        ),
        // One mode that is not on the list still takes the whole sequence with it.
        ("\x1b[?47;1001h\x1b[?1001;1047h\x1b[47h\x1b[?47$p", ""),
        ("\x1b[?47;1001h\x1b[?47l", "\x1b[?47l"),
    ] {
        check(&framed(input.as_bytes()), &framed(expected.as_bytes()));
    }
}
