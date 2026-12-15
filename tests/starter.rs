//! The starter alone, and then in a finished yard behind the real nono.
mod helpers;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use helpers::terminal::*;
use sandyard::{folders::*, nono::*, nono_words::STARTER, starter::*, types::*, wall::*};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use yard::{Yard, can_start, skipped};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        launcher_role();
    }
    role
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const SECRET: &str = "SANDYARD_TEST_SECRET";

fn starter(program: &str, expected: &[String], command: &[&str]) -> Vec<OsString> {
    let names = expected.iter().flat_map(|n| ["--expected-env", n]);
    let all = [program, "internal-starter"].into_iter().chain(names);
    let all = all.chain(["--"]).chain(command.iter().copied());
    all.map(OsString::from).collect()
}

/// Closes what the test program itself got from its caller. GitHub's runner leaves files open.
fn close_others(command: &mut Command) {
    let close = || {
        // SAFETY: takes plain numbers.
        unsafe { libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) };
        Ok(())
    };
    // SAFETY: the function makes only one system call.
    unsafe { command.pre_exec(close) };
}

/// These files stay open in the program that is started, whatever it is.
fn keep_open(command: &mut Command, files: Vec<RawFd>) {
    let keep = move || {
        for file in &files {
            // SAFETY: takes plain numbers.
            if unsafe { libc::fcntl(*file, libc::F_SETFD, 0) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: the function makes only system calls.
    unsafe { command.pre_exec(keep) };
}

/// Linux `ETXTBSY`, "Text file busy".
const ETXTBSY: i32 = 26;

/// Starts a program that may have been written just before. The copy is made by a child process
/// (see `helpers::install`), so this process should not hold it open for writing. As a second
/// guard, an exec that fails with `ETXTBSY` is tried again up to five times, 50 ms apart. Any
/// other error is returned at once.
fn spawn_retrying(command: &mut Command) -> std::io::Result<std::process::Child> {
    for _ in 0..5 {
        match command.spawn() {
            Err(e) if e.raw_os_error() == Some(ETXTBSY) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            other => return other,
        }
    }
    command.spawn()
}

fn start(command: &mut Command, link: &mut StartLink) -> Guard {
    let output = link.take_yard_output().unwrap();
    command.stdin(Stdio::null());
    command.stdout(output.try_clone().unwrap()).stderr(output);
    let child = spawn_retrying(command).unwrap();
    // The command would keep a copy of the output.
    command.stdout(Stdio::null()).stderr(Stdio::null());
    Guard(child)
}

/// The input is empty, and the two outputs can be read.
fn stdio() -> ((OwnedFd, OwnedFd, OwnedFd), File, File) {
    let (stdout, theirs) = pipe();
    let (stderr, theirs_too) = pipe();
    let null = File::open("/dev/null").unwrap().into();
    ((null, theirs, theirs_too), stdout, stderr)
}

fn all(mut file: File) -> String {
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    text
}

// ---------------------------------------------------------------------------
// The starter alone
// ---------------------------------------------------------------------------

/// Starts the starter without a yard, with two variables.
fn alone(command: &[&str], change: impl FnOnce(&mut Command)) -> (StartLink, Guard) {
    let mut link = StartLink::new().unwrap();
    let args = starter(PROGRAM, &["PATH", "HOME"].map(str::to_owned), command);
    let mut program = Command::new(&args[0]);
    program.args(&args[1..]).env_clear();
    program.env("PATH", "/usr/bin:/bin").env("HOME", "/");
    close_others(&mut program);
    change(&mut program);
    let guard = start(&mut program, &mut link);
    (link, guard)
}

#[test]
fn the_starter_becomes_the_command() {
    let (mut link, mut guard) = alone(&["sh", "-c", "echo out; echo err >&2; exit 7"], |_| ());
    link.wait_until_checked(PATIENCE).unwrap();
    let (theirs, stdout, stderr) = stdio();
    let started = link.start_command(theirs, PATIENCE).unwrap();
    assert_eq!(started, CommandStart::Running);
    assert_eq!((&*all(stdout), &*all(stderr)), ("out\n", "err\n"));
    assert_eq!(guard.end().code(), Some(7));
}

#[test]
fn a_start_without_a_command_is_refused() {
    let (mut link, mut guard) = alone(&[], |_| ());
    let refusal = link.wait_until_checked(PATIENCE).unwrap_err();
    let reason = "There is no command to start.";
    assert!(refusal.message.contains(reason), "{refusal}");
    assert_eq!(guard.end().code(), Some(REFUSAL_EXIT_CODE));
}

/// Takes the starter's place on the connection: it says `checked` like one, takes the three
/// files, and then writes `sys.argv[1]`.
const PRETEND: &str = r#"
import os, socket, sys
channel = socket.socket(fileno=2)
ready = socket.recv_fds(channel, 1, 1)[1][0]
os.write(ready, b"checked\n")
socket.recv_fds(channel, 1, 3)
os.write(ready, sys.argv[1].encode())
"#;

#[test]
fn only_the_known_words_of_the_starter_count() {
    let started = |words: &str| {
        let mut link = StartLink::new().unwrap();
        let mut pretend = Command::new("/usr/bin/python3");
        pretend.args(["-I", "-c", PRETEND, words]);
        close_others(&mut pretend);
        let mut guard = start(&mut pretend, &mut link);
        link.wait_until_checked(PATIENCE).unwrap();
        let started = link.start_command(stdio().0, PATIENCE);
        guard.end();
        started
    };
    // The controls: the words of a starter.
    assert_eq!(started("started\n").unwrap(), CommandStart::Running);
    let errno = libc::ENOENT;
    let not_started = started(&format!("started\n{errno}\n")).unwrap();
    assert_eq!(not_started, CommandStart::NotStarted { errno });
    for (words, reason) in [
        ("started\nbanana\n".to_owned(), "an unknown word"),
        (format!("started\n{}", "1".repeat(2000)), "sent too much"),
    ] {
        let refusal = started(&words).unwrap_err();
        assert!(refusal.message.contains(reason), "{refusal}");
    }
}

/// Outside, so that only the starter can notice it. In a yard nono closes such files first.
#[test]
fn an_open_file_or_another_variable_stops_the_start() {
    let place = Place::new();
    let witness = place.base.join("witness");
    let command = ["touch", witness.to_str().unwrap()];
    let file = File::open("/dev/null").unwrap();
    let (named, pair) = (place.base.join("named"), UnixStream::pair().unwrap());
    let listener = std::os::unix::net::UnixListener::bind(&named).unwrap();
    let named = UnixStream::connect(&named).unwrap();
    // The other end of that connection: it has the name, and its far end has none.
    let (accepted, _) = listener.accept().unwrap();
    let pairs = vec![pair.0.as_raw_fd(), pair.1.as_raw_fd()];
    let files = "A file that does not belong to the yard";
    type Change = Box<dyn FnOnce(&mut Command)>;
    let open = |files: Vec<RawFd>| -> Change { Box::new(|c| keep_open(c, files)) };
    let cases: [(Change, &str); 6] = [
        (open(vec![file.as_raw_fd()]), files),
        (open(vec![named.as_raw_fd()]), files),
        (open(vec![accepted.as_raw_fd()]), files),
        (open(pairs), files),
        (
            Box::new(|c| {
                c.env(SECRET, "planted");
            }),
            "Not expected: [SANDYARD_TEST_SECRET]. Missing: []",
        ),
        (
            Box::new(|c| {
                c.env_remove("PATH");
            }),
            "Missing: [PATH]",
        ),
    ];
    for (change, reason) in cases {
        let (mut link, mut guard) = alone(&command, change);
        let refusal = link.wait_until_checked(PATIENCE).unwrap_err();
        assert!(refusal.message.contains(reason), "{refusal}");
        assert!(!refusal.message.contains("planted"), "{refusal}");
        assert_eq!(guard.end().code(), Some(REFUSAL_EXIT_CODE));
        assert!(!witness.exists(), "the command ran");
    }
    // The control: one nameless connection is allowed, as nono leaves one.
    let one = vec![pair.0.as_raw_fd()];
    let (mut link, mut guard) = alone(&command, |c| keep_open(c, one));
    link.wait_until_checked(PATIENCE).unwrap();
    let started = link.start_command(stdio().0, PATIENCE).unwrap();
    assert_eq!(started, CommandStart::Running);
    assert!(guard.end().success() && witness.exists());
}

#[test]
fn a_command_that_cannot_start_is_not_a_refusal() {
    for (command, errno, code) in [
        ("no-such-command", libc::ENOENT, 127),
        ("/etc/passwd", libc::EACCES, 126),
    ] {
        let (mut link, mut guard) = alone(&[command], |_| ());
        link.wait_until_checked(PATIENCE).unwrap();
        let (theirs, stdout, stderr) = stdio();
        let started = link.start_command(theirs, PATIENCE).unwrap();
        assert_eq!(started, CommandStart::NotStarted { errno });
        let said = all(stderr);
        let want = format!("sandyard: could not start \"{command}\": ");
        assert!(said.starts_with(&want), "{said}");
        assert_eq!(all(stdout), "");
        assert_eq!(guard.end().code(), Some(code));
    }
}

/// The supervisor has no terminal, but the protection must not depend on that.
#[test]
fn a_command_with_pipes_cannot_reach_the_terminal_of_its_caller() {
    let window = Window::new(24, 80);
    let terminal = File::options()
        .read(true)
        .custom_flags(libc::O_NOCTTY)
        .open(window.path())
        .unwrap();
    let terminal = terminal.as_raw_fd();
    // The shell becomes the first process of a session with this terminal.
    let caller = |script: &str| {
        let mut caller = Command::new("/bin/sh");
        caller.args(["-c", script, "sh"]);
        let take = move || {
            // SAFETY: both calls take plain numbers.
            if unsafe { libc::setsid() < 0 || libc::ioctl(terminal, libc::TIOCSCTTY, 0) < 0 } {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        // SAFETY: the function makes only two system calls.
        unsafe { caller.pre_exec(take) };
        close_others(&mut caller);
        caller
    };
    let command = [
        "sh",
        "-c",
        "(: < /dev/tty) 2>/dev/null && echo opened; echo end",
    ];
    let outside = caller("\"$@\"; exit $?").args(command).output().unwrap();
    assert_eq!(outside.stdout, b"opened\nend\n", "the control failed");

    let mut link = StartLink::new().unwrap();
    let args = starter(PROGRAM, &["PATH", "HOME"].map(str::to_owned), &command);
    let script = "env -i PATH=/usr/bin:/bin HOME=/ \"$@\"; exit $?";
    let mut guard = start(caller(script).args(args), &mut link);
    link.wait_until_checked(PATIENCE).unwrap();
    let (theirs, stdout, _stderr) = stdio();
    let started = link.start_command(theirs, PATIENCE).unwrap();
    assert_eq!(started, CommandStart::Running);
    assert_eq!(all(stdout), "end\n");
    assert!(guard.end().success());
}

/// The limit counts for a whole process, so this test starts itself again as one of its own.
#[test]
fn without_a_thread_for_the_output_of_nono_the_command_does_not_start() {
    const ALONE: &str = "SANDYARD_TEST_NO_THREADS";
    if std::env::var_os(ALONE).is_none() {
        let name = "without_a_thread_for_the_output_of_nono_the_command_does_not_start";
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", name, "--nocapture"]).env(ALONE, "1");
        let out = again.output().unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{text}");
        return;
    }
    // SAFETY: the structure holds only numbers, and it is live during both calls.
    let set_limit = |most: Option<libc::rlim_t>| unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NPROC, &raw mut limit), 0);
        limit.rlim_cur = most.unwrap_or(limit.rlim_max);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NPROC, &raw const limit), 0);
    };
    let place = Place::new();
    let witness = place.base.join("witness");
    for (limit, starts) in [(Some(0), false), (None, true)] {
        let (mut link, mut guard) = alone(&["touch", witness.to_str().unwrap()], |_| ());
        link.wait_until_checked(PATIENCE).unwrap();
        set_limit(limit);
        let started = link.start_command(stdio().0, PATIENCE);
        set_limit(None);
        assert_eq!(guard.end().success(), starts);
        assert_eq!(witness.exists(), starts);
        match started {
            Ok(started) => assert!(starts && started == CommandStart::Running),
            Err(e) => assert!(!starts && e.message.contains("make a thread"), "{e}"),
        }
    }
}

/// The pipe closes in both cases, as it does when the command begins.
#[test]
fn a_starter_that_is_killed_has_not_started_the_command() {
    let (mut link, guard) = alone(&["true"], |_| ());
    link.wait_until_checked(PATIENCE).unwrap();
    guard.signal(libc::SIGKILL);
    drop(guard);
    let refusal = link.start_command(stdio().0, PATIENCE).unwrap_err();
    assert!(refusal.message.contains("before the command started"));
}

/// The helper, bubblewrap or nono can fail before there is a starter.
#[test]
fn the_text_of_a_failed_start_is_kept_short_and_shown_without_control_characters() {
    let mut link = StartLink::new().unwrap();
    let script = "printf 'bwrap: planted \\033[31m reason\\n' >&2; seq 1 5000 >&2; exit 1";
    let mut guard = start(Command::new("sh").args(["-c", script]), &mut link);
    let refusal = link.wait_until_checked(PATIENCE).unwrap_err();
    guard.end();
    let shown = refusal.to_string();
    assert!(shown.contains("bwrap: planted"), "{shown}");
    assert!(!shown.contains('\x1b'), "{shown}");
    assert!((4000..4400).contains(&refusal.message.len()));
}

/// Far more than a connection keeps, so somebody must read it. Nobody may see it.
#[test]
fn what_nono_writes_after_the_start_never_waits_and_is_dropped() {
    let mut link = StartLink::new().unwrap();
    let args = starter(
        PROGRAM,
        &["PATH", "HOME"].map(str::to_owned),
        &["echo", "out"],
    );
    let mut nono = Command::new("/bin/sh");
    let script = "env -i PATH=/usr/bin HOME=/ \"$@\"; seq 1 200000 >&2; exit 5";
    nono.args(["-c", script, "sh"]).args(args);
    close_others(&mut nono);
    let mut guard = start(&mut nono, &mut link);
    link.wait_until_checked(PATIENCE).unwrap();
    let (theirs, stdout, stderr) = stdio();
    link.start_command(theirs, PATIENCE).unwrap();
    assert_eq!((&*all(stdout), &*all(stderr)), ("out\n", ""));
    assert_eq!(guard.end().code(), Some(5));
}

#[test]
fn a_start_that_hangs_is_refused_after_the_limit() {
    let mut link = StartLink::new().unwrap();
    let _guard = start(Command::new("sleep").arg("60"), &mut link);
    let limit = Duration::from_millis(300);
    // In a thread, so that this test fails and does not hang if the limit is missing.
    let waiting = thread::spawn(move || link.wait_until_checked(limit));
    until("the start is refused", || waiting.is_finished());
    let refusal = waiting.join().unwrap().unwrap_err();
    assert!(refusal.message.contains("in time"), "{refusal}");
}

/// Processes of this computer, so the folder of a yard is not there.
#[test]
fn the_record_is_only_taken_from_the_one_first_process_of_a_yard() {
    let link = StartLink::new().unwrap();
    for (script, reason) in [
        ("echo; read x", "exactly one first process"),
        (
            "sleep 60 & sleep 60 & echo; wait",
            "exactly one first process",
        ),
        ("sleep 60 & echo; wait", "Could not open the folder"),
    ] {
        let mut command = Command::new("sh");
        command.args(["-c", script]).process_group(0);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut guard = Guard(command.spawn().unwrap());
        let mut stdout = BufReader::new(guard.0.stdout.take().unwrap());
        stdout.read_line(&mut String::new()).unwrap();
        let refusal = link.open_record_folder(guard.0.id()).unwrap_err();
        // SAFETY: the group is ours, and its first process has not been waited for.
        unsafe { libc::kill(-(guard.0.id() as i32), libc::SIGKILL) };
        assert!(refusal.message.contains(reason), "{refusal}");
    }
}

// ---------------------------------------------------------------------------
// The starter in a yard
// ---------------------------------------------------------------------------

/// The checked nono and its place in the yard. On Ubuntu, the test-only wall rule knows only the
/// nono beside its helper.
fn nono() -> (CheckedFile, PathBuf) {
    let installed = std::env::var_os("SANDYARD_TEST_DOOR")
        .map(|door| PathBuf::from(door).with_file_name("nono"))
        .filter(|path| path.starts_with("/usr/lib"));
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/nono/nono");
    let nono = verify_nono_binary(installed.as_ref().unwrap_or(&own)).unwrap();
    let place = installed.unwrap_or_else(|| place_in_yard(&nono).into());
    (nono, place)
}

/// bubblewrap with a network of its own. On Ubuntu only the helper can start it, and we get the
/// two ends of the connection to the helper.
fn wall(
    args: &[OsString],
    mut files: Vec<RawFd>,
) -> (Command, Option<UnixStream>, Option<UnixStream>) {
    let Some(door) = std::env::var_os("SANDYARD_TEST_DOOR") else {
        let mut program = Command::new("bwrap");
        program.arg("--unshare-net").args(args);
        keep_open(&mut program, files);
        return (program, None, None);
    };
    let (ours, theirs) = UnixStream::pair().unwrap();
    (&ours).write_all(b"Y").unwrap();
    files.push(theirs.as_raw_fd());
    // The helper puts its port into one argument. Without one, it gets a useless one.
    let port = args.iter().position(|a| a == "127.0.0.1:3128");
    let port = port.map_or(5, |p| p + 6).to_string();
    let mut program = Command::new(door);
    program.args([theirs.as_raw_fd().to_string(), port]);
    program.args(["--setenv", "DOOR", "PORT"]).args(args);
    keep_open(&mut program, files);
    (program, Some(ours), Some(theirs))
}

struct InYard {
    link: StartLink,
    wall: Guard,
    doorway: Option<TcpListener>,
}

impl InYard {
    fn start(yard: &Yard, command: &[&str]) -> Self {
        Self::start_with(yard, false, command, |_| (), |_| ())
    }

    fn start_with(
        yard: &Yard,
        offline: bool,
        command: &[&str],
        change_names: impl FnOnce(&mut Vec<String>),
        change: impl FnOnce(&mut Command),
    ) -> Self {
        let base = &yard.base;
        let mut names = expected_env_names(None, offline).unwrap();
        let profile = base.join("profile.json");
        // From the last start of the same yard.
        let _ = fs::remove_file(&profile);
        let mut rules = EffectiveRules {
            rules: Rules::default(),
            preset: None,
            checksum_sha256: String::new(),
        };
        rules.rules.allowed_servers = vec![AllowedServer {
            host: "allowed.test".to_owned(),
            port: 443,
        }];
        write_profile(&profile, &rules, &names, offline).unwrap();
        change_names(&mut names);
        let (nono, place) = nono();
        let command = starter(STARTER[0], &names, command);
        let profile = Path::new("/run/profile.json");
        // One link only: Cargo leaves a second name for the program that it has built.
        helpers::install(Path::new(PROGRAM), &base.join("sandyard"));
        let file = |name: &str| open_checked_file(base, name.as_ref(), true).unwrap();
        let mut files = vec![
            (file("profile.json"), profile),
            (file("sandyard"), Path::new(STARTER[0])),
        ];
        if place.starts_with("/run") {
            files.push((nono, &place));
        }
        fs::create_dir_all(yard.home.join(".tmp")).unwrap();
        let mut inputs = yard.inputs(&[]).unwrap();
        inputs.env = build_clean_env(Path::new(INSIDE_CA_BUNDLE), None, offline).unwrap();
        inputs.inner_command = vec![place.clone().into()];
        let words = build_nono_args(profile, offline, &command);
        inputs.inner_command.extend(words);
        inputs.run_files = files
            .into_iter()
            .map(|(file, target)| VerifiedMount {
                source: CheckedHandle::File(file),
                target: target.into(),
                access: MountAccess::ReadOnly,
            })
            .collect();
        let plan = build_mount_plan(inputs).unwrap();

        let (mut program, ours, _theirs) = wall(plan.bwrap_args(), plan.inherited_fds());
        program.env(SECRET, "planted");
        change(&mut program);
        let mut link = StartLink::new().unwrap();
        let wall = start(&mut program, &mut link);
        let doorway = ours.map(|ours| receive_listener(&ours));
        Self {
            link,
            wall,
            doorway,
        }
    }

    /// Goes through the whole start and returns the folder with nono's record.
    fn run(mut self, files: (OwnedFd, OwnedFd, OwnedFd)) -> (Guard, OwnedFd, CommandStart) {
        self.link.wait_until_checked(PATIENCE).unwrap();
        let record = self.link.open_record_folder(self.wall.0.id()).unwrap();
        let start = self.link.start_command(files, PATIENCE).unwrap();
        (self.wall, record, start)
    }

    fn output(self) -> (i32, String, String) {
        let (files, stdout, stderr) = stdio();
        let (mut wall, _, start) = self.run(files);
        assert_eq!(start, CommandStart::Running);
        let errors = thread::spawn(|| all(stderr));
        let text = all(stdout);
        let code = wall.end().code().unwrap();
        (code, text, errors.join().unwrap())
    }
}

/// The doorway of the helper, which listens in the yard's network.
fn receive_listener(from: &UnixStream) -> TcpListener {
    let mut byte = 0u8;
    let mut part = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = [0usize; 4];
    // SAFETY: the buffers are live and aligned, and the one descriptor gets one owner.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        let flags = libc::MSG_CMSG_CLOEXEC;
        assert_eq!(libc::recvmsg(from.as_raw_fd(), &raw mut message, flags), 1);
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        assert!(!head.is_null());
        TcpListener::from_raw_fd(libc::CMSG_DATA(head).cast::<i32>().read_unaligned())
    }
}

/// The names that nono has refused.
fn blocked(events: &[LogEvent]) -> Vec<&str> {
    let blocked = events.iter().filter_map(|event| match event {
        LogEvent::Connection {
            host,
            decision: ConnectionDecision::Blocked,
            ..
        } => Some(host.as_str()),
        _ => None,
    });
    blocked.collect()
}

fn success((code, stdout, stderr): (i32, String, String)) -> String {
    assert_eq!(code, 0, "{stdout}{stderr}");
    stdout
}

#[test]
fn the_command_gets_only_its_three_files_and_the_listed_variables() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let program = helpers::probe(&yard.base);
    helpers::install(&program, &yard.copy.join("probe"));
    let marker = helpers::marker(&yard.base);
    let file = File::open(&marker).unwrap();
    let (connection, _peer) = UnixStream::pair().unwrap();
    let planted = [file.as_raw_fd(), connection.as_raw_fd()];

    let mut outside = Command::new(&program);
    outside.arg("fds");
    keep_open(&mut outside, planted.to_vec());
    outside
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = spawn_retrying(&mut outside).unwrap();
    let seen = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    for number in planted {
        let line = format!("\n{number} ");
        assert!(seen.contains(&line), "the control failed: {seen}");
    }

    for offline in [false, true] {
        let start = |command: &[&str]| {
            let keep = |c: &mut Command| keep_open(c, planted.to_vec());
            let run = InYard::start_with(&yard, offline, command, |_| (), keep);
            success(run.output())
        };
        let files = start(&["/work/shop/probe", "fds"]);
        let files: Vec<&str> = files.lines().collect();
        let expected = ["0 /dev/null", "1 pipe:", "2 pipe:"];
        assert_eq!(files.len(), 3, "{files:?}");
        for (file, want) in files.iter().zip(expected) {
            assert!(file.starts_with(want), "{files:?}");
        }
        let mut names = expected_env_names(None, offline).unwrap();
        names.sort();
        let found = start(&["/work/shop/probe", "vars"]);
        assert_eq!(found.lines().collect::<Vec<_>>(), names);
        let values = start(&["printenv", "HOME", "PATH", "TMPDIR", "TERM"]);
        let want = "/home/yard\n/usr/local/bin:/usr/bin:/bin\n/home/yard/.tmp\nxterm-256color\n";
        assert_eq!(values, want);
    }
}

#[test]
fn a_refusal_in_the_yard_reaches_the_supervisor() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let less = |names: &mut Vec<String>| names.retain(|n| n != "TERM");
    let command = ["touch", "/work/shop/witness"];
    let mut run = InYard::start_with(&yard, false, &command, less, |_| ());
    let refusal = run.link.wait_until_checked(PATIENCE).unwrap_err();
    assert!(
        refusal.message.contains("Not expected: [TERM]"),
        "{refusal}"
    );
    run.wall.end();
    assert!(!yard.copy.join("witness").exists());
    let run = InYard::start(&yard, &command);
    success(run.output());
    assert!(yard.copy.join("witness").exists(), "the control failed");
}

#[test]
fn the_exit_code_and_the_record_are_there_after_the_end() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    for (script, code) in [
        (
            "curl -s https://blocked.test; echo out; echo err >&2; exit 7",
            7,
        ),
        ("no-such-command", 127),
    ] {
        let missing = script == "no-such-command";
        let command = if missing {
            vec![script]
        } else {
            vec!["sh", "-c", script]
        };
        let (files, stdout, stderr) = stdio();
        let (mut wall, record, start) = InYard::start(&yard, &command).run(files);
        let (stdout, stderr) = (all(stdout), all(stderr));
        if missing {
            let errno = libc::ENOENT;
            assert_eq!(start, CommandStart::NotStarted { errno });
            let text = "could not start \"no-such-command\": No such file";
            assert!(stderr.contains(text), "{stderr}");
        } else {
            assert_eq!(start, CommandStart::Running);
            assert_eq!((&*stdout, &*stderr), ("out\n", "err\n"));
        }
        assert_eq!(wall.end().code(), Some(code));
        let mut record = NonoRecord::new(record);
        let events = record.finish().unwrap();
        let names = blocked(&events);
        assert!(
            names.iter().all(|n| *n == "blocked.test") && names.is_empty() == missing,
            "{names:?}"
        );
        let run_dir = yard.base.join("run");
        let status = record.verify(&nono().0, &run_dir);
        assert_eq!(status, NonoAuditStatus::Intact);
    }
}

/// Runs inside and outside. It tries to take a file from, to signal and to debug a process,
/// and to connect to a local pathname socket in `/tmp`.
const TAKE: &str = r#"
import ctypes, glob, os, signal, socket, subprocess, sys, tempfile
libc = ctypes.CDLL(None, use_errno=True)
def attempt(name, action):
    try:
        action()
        print(name, 'worked')
    except OSError as e:
        print(name, 'errno', e.errno)
def call(*args):
    result = libc.syscall(*args)
    if result < 0:
        raise OSError(ctypes.get_errno(), '')
    return result
def connect_unix(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)
def take(pid):
    for number in (1, 2):
        attempt(f'open {number}', lambda: os.open(f'/proc/{pid}/fd/{number}', os.O_WRONLY))
    attempt('memory', lambda: os.open(f'/proc/{pid}/mem', os.O_RDWR))
    attempt('pidfd_getfd', lambda: call(438, os.pidfd_open(pid), 2, 0))
    attempt('debug', lambda: call(101, 16, pid, 0, 0))
    attempt('stop', lambda: os.kill(pid, signal.SIGSTOP))
    attempt('kill', lambda: os.kill(pid, signal.SIGKILL))
if sys.argv[1] == 'own':
    child = subprocess.Popen(['sleep', '60'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # A pipe can be opened again, a connection cannot. Both can be taken.
    take(child.pid)
    child.kill()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 's')
        with socket.socket(socket.AF_UNIX) as srv:
            srv.bind(path)
            srv.listen(1)
            attempt('tmp socket', lambda: connect_unix(path))
else:
    for pid in (p for p in os.listdir('/proc') if p.isdigit()):
        name = open(f'/proc/{pid}/comm').read().strip()
        if name in ('bwrap', 'nono'):
            print('#', name)
            take(int(pid))
    socks = glob.glob('/tmp/nono-url-sock-*/supervisor.sock')
    assert socks, f'no nono socket in /tmp: {os.listdir("/tmp")}'
    attempt('tmp socket', lambda: connect_unix(socks[0]))
"#;

#[test]
fn the_command_cannot_reach_nono_or_the_first_process() {
    if !can_start() {
        return;
    }
    let out = Command::new("python3").args(["-c", TAKE, "own"]).output();
    let control = String::from_utf8(out.unwrap().stdout).unwrap();
    assert_eq!(control.matches("worked").count(), 8, "{control}");

    let yard = Yard::new();
    let got = success(InYard::start(&yard, &["python3", "-c", TAKE, "others"]).output());
    println!("{got}");
    for name in ["# bwrap", "# nono"] {
        assert!(got.contains(name), "{got}");
    }
    assert!(!got.contains("worked"), "{got}");
    assert!(got.contains("tmp socket errno 13\n"), "{got}");
    assert_eq!(got.matches("errno").count(), 15, "{got}");
}

/// The same folder with another size, as if somebody had put it there.
#[test]
fn another_folder_is_not_taken_for_the_one_of_nono() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let right = "--size 67108864 --tmpfs";
    let other = "not the expected one";
    for (record, refused) in [
        (format!("{right} /run/nono-state"), None),
        (
            "--size 33554432 --tmpfs /run/nono-state".to_owned(),
            Some(other),
        ),
        // A folder on another file system (not tmpfs).
        (
            format!("--bind {} /run/nono-state", yard.home.to_str().unwrap()),
            Some(other),
        ),
        // A link to a folder that would pass.
        (
            format!("{right} /run/other --symlink other /run/nono-state"),
            Some("Could not open the folder"),
        ),
    ] {
        let root = yard.root.to_str().unwrap();
        let args = format!(
            "--ro-bind {root} / --ro-bind /usr /usr --tmpfs /run {record} --proc /proc \
             --dev /dev --unshare-pid --die-with-parent -- sh -c"
        );
        let mut args: Vec<OsString> = args.split_whitespace().map(OsString::from).collect();
        args.push("echo ready; sleep 60".into());
        let (mut program, _ours, _theirs) = wall(&args, Vec::new());
        let mut guard = Guard(program.stdout(Stdio::piped()).spawn().unwrap());
        let mut stdout = BufReader::new(guard.0.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        let folder = StartLink::new().unwrap().open_record_folder(guard.0.id());
        match folder {
            Ok(_) => assert!(refused.is_none(), "another folder was taken: {record}"),
            Err(e) => assert!(refused.is_some_and(|r| e.message.contains(r)), "{e}"),
        }
    }
}

#[test]
fn programs_and_terminals_outside_are_not_there() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    // Split, so that the search does not find itself.
    let script = "for f in /proc/[0-9]*/cmdline; do
            line=; read -r line < $f; case $line in *\"$1$2\"*) echo found;; esac
        done 2>/dev/null; (: < \"$3\") 2>/dev/null && echo opened; echo end";
    let window = Window::new(24, 80);
    let path = window.path();
    let halves = ["sandyard-marked-", "program"];
    let mut marked = Command::new("sleep");
    let _marked = Guard(marked.arg0(halves.concat()).arg("60").spawn().unwrap());
    let command = [
        "sh",
        "-c",
        script,
        "sh",
        halves[0],
        halves[1],
        path.to_str().unwrap(),
    ];
    let outside = Command::new(command[0])
        .args(&command[1..])
        .output()
        .unwrap();
    assert_eq!(
        outside.stdout, b"found\nopened\nend\n",
        "the control failed"
    );
    assert_eq!(success(InYard::start(&yard, &command).output()), "end\n");
}

/// The terminals of all processes that this one has started.
fn terminals_below(pid: u32) -> Vec<u64> {
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
    let children = children.split_whitespace().map(|c| c.parse().unwrap());
    let below = children.flat_map(|child| {
        let stat = fs::read_to_string(format!("/proc/{child}/stat")).unwrap();
        let fields = stat.rsplit_once(") ").unwrap().1;
        let own = fields.split(' ').nth(4).unwrap().parse().unwrap();
        [vec![own], terminals_below(child)].concat()
    });
    below.collect()
}

/// Types letters into its terminal, as another program could, and makes a terminal of its own.
const TYPE: &str = r#"
import fcntl, os, pty, sys, termios
for place in (0, '/dev/tty'):
    fd = place if place == 0 else os.open(place, os.O_RDWR)
    try:
        for letter in b'evil\n':
            fcntl.ioctl(fd, termios.TIOCSTI, bytes([letter]))
        print('typed')
    except OSError as e:
        print('errno', e.errno)
outer, inner = pty.openpty()
os.write(inner, b'own')
print(os.read(outer, 3).decode(), 'terminal')
"#;

/// The whole way: a launcher in the owner's window, the supervisor, and a command in the yard.
#[test]
fn the_owners_window_shows_the_yard_and_cannot_be_typed_into() {
    if !can_start() {
        return;
    }
    let (yard, place, mut window) = (Yard::new(), Place::new(), Window::new(30, 100));
    let before = window.modes();

    let control = window.start(Command::new("python3").args(["-c", TYPE]));
    let typed = window.read_to("own terminal\r\n").contains("typed");
    drop(control);
    if typed {
        assert_ne!(window.waiting_input(), 0, "the control failed");
        window.forget_input();
    } else {
        skipped("this computer forbids every program to type into a terminal");
    }
    while window.look(100) {}

    let mut session = place.session(true);
    let mut launcher = window.start(&mut place.launcher());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();
    let script = "stty size; python3 -c \"$0\"; echo ready; exec sleep 60";
    let run = InYard::start(&yard, &["sh", "-c", script, TYPE]);
    let (wall, _record, start) = run.run(session.child_stdio().unwrap());
    assert_eq!(start, CommandStart::Running);
    session.send_message(&SupervisorMessage::Ready).unwrap();
    let text = window.read_to("ready\r\n");
    let first = format!("{START_MESSAGE}\r\n30 100\r\n");
    assert!(text.starts_with(&first), "{text}");
    assert!(text.contains("own terminal\r\n"), "{text}");
    assert_eq!(window.waiting_input(), 0, "the yard typed into the window");
    // Every process of the yard has either no terminal or the one that the supervisor made.
    let terminals = terminals_below(wall.0.id());
    let owners = fs::metadata(window.path()).unwrap().rdev();
    assert!(terminals.iter().any(|t| *t != 0), "{terminals:?}");
    assert!(!terminals.contains(&owners), "{terminals:?}");

    // The yard is killed in the middle of a line.
    window.type_in("half a li");
    drop(wall);
    let mut end = ended(0);
    if let SupervisorMessage::Ended { end } = &mut end {
        (end.reason, end.exit_code) = (EndReason::WallDied, None);
    }
    session.send_message(&end).unwrap();
    assert!(launcher.end().success());
    assert_eq!(window.modes(), before);
    assert_eq!(
        window.waiting_input(),
        0,
        "something would run in the shell"
    );
    let Ok(RunOutcome::Finished(end)) = place.outcome() else {
        panic!("{:?}", place.outcome());
    };
    assert_eq!(end.reason, EndReason::WallDied);
    let echo = window.start(Command::new("sh").args(["-c", "read -r line; echo \"got $line\""]));
    window.type_in("words\n");
    window.read_to("got words\r\n");
    drop(echo);
}

/// Asks nono's proxy for an allowed connection, and meanwhile for forbidden names from eight
/// threads: so many each, or without an end.
const ASK: &str = r#"
import base64, os, socket, sys, threading, time
from urllib.parse import urlsplit
proxy = urlsplit(os.environ['HTTPS_PROXY'])
login = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
def connect(name):
    s = socket.create_connection((proxy.hostname, proxy.port), 20)
    s.sendall(f'CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n'
              f'Proxy-Authorization: Basic {login}\r\n\r\n'.encode())
    answer = b''
    while b'\r\n\r\n' not in answer:
        got = s.recv(1024)
        if not got:
            break
        answer += got
    return s, answer.split(b'\r\n')[0]
refused = []
count = int(sys.argv[1]) if len(sys.argv) > 1 else sys.maxsize
long = '.'.join(['x' * 60] * 3)
def flood(thread):
    for n in range(count):
        s, answer = connect(f'n{n}-{thread}.{long}.forbidden.test')
        refused.append(b' 200 ' not in answer)
        s.close()
def errors():
    while True:
        os.write(2, b'x' * 65536)
s, answer = connect('allowed.test')
assert b' 200 ' in answer, answer
threading.Thread(target=errors, daemon=True).start()
threads = [threading.Thread(target=flood, args=[n]) for n in range(8)]
for t in threads: t.start()
longest = 0
while any(t.is_alive() for t in threads):
    begin = time.monotonic()
    s.sendall(b'ping')
    assert s.recv(4) == b'ping'
    other, answer = connect('allowed.test')
    assert b' 200 ' in answer, answer
    other.close()
    longest = max(longest, time.monotonic() - begin)
for t in threads: t.join()
print('refused', len(refused), all(refused), 'longest', round(longest, 3), flush=True)
assert longest < 5
os._exit(9)
"#;

/// When the last bytes came over the first allowed connection, and the longest wait for them.
type Pulse = Arc<Mutex<(Instant, Duration)>>;

/// Answers behind nono like the filter: it allows every connection and sends all bytes back.
fn answer(doorway: TcpListener) -> Pulse {
    let pulse = Pulse::new(Mutex::new((Instant::now(), Duration::ZERO)));
    let seen = pulse.clone();
    thread::spawn(move || {
        for (number, connection) in doorway.incoming().flatten().enumerate() {
            let pulse = (number == 0).then(|| seen.clone());
            thread::spawn(move || echo(connection, pulse));
        }
    });
    pulse
}

/// An error means that the other side has gone, which is the end of every connection here.
fn echo(mut connection: TcpStream, pulse: Option<Pulse>) -> std::io::Result<()> {
    let mut reader = BufReader::new(connection.try_clone()?);
    let mut line = String::new();
    while line != "\r\n" {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
    }
    connection.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
    let mut bytes = [0; 64];
    while let n @ 1.. = reader.read(&mut bytes)? {
        connection.write_all(&bytes[..n])?;
        if let Some(pulse) = &pulse {
            let (last, longest) = &mut *pulse.lock().unwrap();
            *longest = last.elapsed().max(*longest);
            *last = Instant::now();
        }
    }
    Ok(())
}

fn may_flood() -> bool {
    let may = std::env::var_os("GITHUB_ACTIONS").is_some();
    if can_start() && !may {
        skipped("a flood runs only on GitHub's machines");
    }
    may && std::env::var_os("SANDYARD_TEST_DOOR").is_some()
}

/// Nobody reads the error output of the command or nono's record meanwhile.
#[test]
fn a_flood_of_forbidden_names_and_errors_stalls_nothing() {
    if !may_flood() {
        return;
    }
    let yard = Yard::new();
    let mut run = InYard::start(&yard, &["python3", "-c", ASK, "500"]);
    answer(run.doorway.take().unwrap());
    let (files, stdout, stderr) = stdio();
    let (mut wall, record, start) = run.run(files);
    assert_eq!(start, CommandStart::Running);
    let text = all(stdout);
    assert!(text.starts_with("refused 4000 True"), "{text}");
    println!("{text}");
    assert_eq!(wall.end().code(), Some(9));
    drop(stderr);
    let events = NonoRecord::new(record).finish().unwrap();
    assert_eq!(blocked(&events).len(), 4000);
}

/// The whole way to the launcher. The test is the supervisor: it reads the record every 100
/// milliseconds, and ends the yard when the record is full.
#[test]
fn a_flood_without_an_end_ends_the_yard_with_its_reason() {
    if !may_flood() {
        return;
    }
    let (yard, place) = (Yard::new(), Place::new());
    let mut session = place.session(false);
    let mut launcher = place.launcher();
    launcher.stdin(Stdio::null()).stdout(Stdio::null());
    let mut launcher = Guard(launcher.stderr(Stdio::null()).spawn().unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();

    let mut run = InYard::start(&yard, &["python3", "-c", ASK]);
    let pulse = answer(run.doorway.take().unwrap());
    let (mut wall, record, start) = run.run(session.child_stdio().unwrap());
    assert_eq!(start, CommandStart::Running);
    session.send_message(&SupervisorMessage::Ready).unwrap();

    let mut record = NonoRecord::new(record);
    let (begin, mut names) = (Instant::now(), 0);
    let refusal = loop {
        match record.drain() {
            Ok(events) => names += blocked(&events).len(),
            Err(refusal) => break refusal,
        }
        assert!(wall.0.try_wait().unwrap().is_none(), "the yard ended early");
        assert!(begin.elapsed() < Duration::from_secs(120), "{names} names");
        thread::sleep(Duration::from_millis(100));
    };
    let (last, longest) = *pulse.lock().unwrap();
    let longest = longest.max(last.elapsed());
    let time = begin.elapsed();
    println!("{names} names in {time:?}, longest wait of the allowed connection {longest:?}");
    assert_eq!(refusal.kind, RefusalKind::LogLimitExceeded, "{refusal}");
    assert!(names > 1000 && longest < Duration::from_secs(5));

    wall.signal(libc::SIGKILL);
    wall.end();
    let mut message = ended(0);
    if let SupervisorMessage::Ended { end } = &mut message {
        (end.reason, end.exit_code) = (EndReason::LogLimitExceeded, None);
    }
    session.send_message(&message).unwrap();
    assert!(launcher.end().success());
    let Ok(RunOutcome::Finished(end)) = place.outcome() else {
        panic!("{:?}", place.outcome());
    };
    assert_eq!(end.reason, EndReason::LogLimitExceeded);
}

const CHECK_TMPFS: &str = r#"
import errno, os, sys
if sys.argv[1] == 'control':
    with open(sys.argv[2], 'wb') as f:
        f.write(b'x' * (2 << 20))
    print('ok')
    sys.exit(0)
bad = []
for line in open('/proc/self/mountinfo'):
    mount, kind = line.split(' - ', 1)
    fields = mount.split(' ')
    opts = fields[5].split(',')
    if kind.startswith('tmpfs ') and 'ro' not in opts and 'size=' not in kind:
        bad.append(f'{fields[4]}: {kind.strip()}')
if bad:
    print('unsized:', '; '.join(bad))
else:
    print('sized')
for path in sys.argv[2:]:
    try:
        with open(path, 'wb') as f:
            for _ in range(32):
                f.write(b'x' * (64 << 10))
        print('wrote', path)
    except OSError as e:
        print(errno.errorcode[e.errno], path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
print('alive')
"#;

#[test]
fn every_temporary_folder_has_a_size_and_refuses_overflow_in_a_real_yard() {
    if !can_start() {
        return;
    }
    let mut yard = Yard::new();
    yard.tmp = 1 << 20;
    let control = yard.base.join("control-fill");
    let outside = Command::new("/usr/bin/python3")
        .args(["-I", "-c", CHECK_TMPFS, "control"])
        .arg(&control)
        .output()
        .unwrap();
    assert!(outside.status.success(), "{outside:?}");
    assert_eq!(outside.stdout, b"ok\n", "the control failed");
    fs::remove_file(&control).unwrap();

    let got = success(
        InYard::start(
            &yard,
            &[
                "/usr/bin/python3",
                "-I",
                "-c",
                CHECK_TMPFS,
                "inside",
                "/tmp/fill",
                "/dev/shm/fill",
            ],
        )
        .output(),
    );
    assert_eq!(
        got,
        "sized\nENOSPC /tmp/fill\nENOSPC /dev/shm/fill\nalive\n"
    );
}
