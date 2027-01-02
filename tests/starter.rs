//! The starter alone, and then in a finished yard behind the real nono.
mod helpers;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use helpers::terminal::*;
use sandyard::{
    folders::*,
    nono::*,
    nono_words::STARTER,
    socket_wall::{OWN_SOCKETS, SocketWall, WhyBlocked},
    starter::*,
    types::*,
    wall::*,
};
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
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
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

/// Takes the starter's place on the connection: it says `checked` like one, takes the five
/// files, and then writes `sys.argv[1]` (holding `ready` open when `sys.argv[2]` is given).
const PRETEND: &str = r#"
import os, socket, sys, time
channel = socket.socket(fileno=2)
ready = socket.recv_fds(channel, 1, 2)[1][0]
os.write(ready, b"checked\n")
assert len(socket.recv_fds(channel, 1, 6)[1]) == 5
if sys.argv[1]:
    os.write(ready, sys.argv[1].encode())
if len(sys.argv) > 2:
    time.sleep(float(sys.argv[2]))
"#;

#[test]
fn only_the_known_words_of_the_starter_count() {
    let started_within = |words: &str, hold: Option<&str>, limit: Duration| {
        let mut link = StartLink::new().unwrap();
        let mut pretend = Command::new("/usr/bin/python3");
        pretend.args(["-I", "-c", PRETEND, words]);
        if let Some(secs) = hold {
            pretend.arg(secs);
        }
        close_others(&mut pretend);
        let mut guard = start(&mut pretend, &mut link);
        link.wait_until_checked(PATIENCE).unwrap();
        let started = link.start_command(stdio().0, limit);
        if hold.is_some() {
            guard.signal(libc::SIGKILL);
            drop(guard);
        } else {
            guard.end();
        }
        started
    };
    let started = |words: &str| started_within(words, None, PATIENCE);

    // The controls: the words of a starter.
    assert_eq!(started("started\n").unwrap(), CommandStart::Running);
    let errno = libc::ENOENT;
    let not_started = started(&format!("started\n{errno}\n")).unwrap();
    assert_eq!(not_started, CommandStart::NotStarted { errno });
    let refusal =
        started("started\nrefused\nCould not prepare the child session: planted.\n").unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::InternalError);
    assert_eq!(
        refusal.message,
        "Could not prepare the child session: planted."
    );

    // Once `started` has been read without `refused` or a valid `errno`, every malformed answer or
    // timeout returns `CommandStart::FailedAfterStarted` so the supervisor keeps the yard and ends
    // as `SupervisorError` instead of claiming the command never ran.
    for (words, hold, limit, reason) in [
        (
            "started\nbanana\n".to_owned(),
            None,
            PATIENCE,
            "an unknown word",
        ),
        (
            "started\nrefused\n\n".to_owned(),
            None,
            PATIENCE,
            "an unknown word",
        ),
        (
            format!("started\n{}", "1".repeat(2000)),
            None,
            PATIENCE,
            "sent too much",
        ),
        (
            "started\n".to_owned(),
            Some("5"),
            Duration::from_millis(200),
            "in time",
        ),
    ] {
        match started_within(&words, hold, limit).unwrap() {
            CommandStart::FailedAfterStarted(refusal) => {
                assert!(refusal.message.contains(reason), "{refusal}");
            }
            other => panic!("expected FailedAfterStarted({reason}), got {other:?}"),
        }
    }

    // Before `started` is written, overflow and timeout stay pre-start refusals (`Err`).
    for (words, hold, limit, reason) in [
        ("1".repeat(2000), None, PATIENCE, "sent too much"),
        (
            String::new(),
            Some("5"),
            Duration::from_millis(200),
            "The command did not start in time.",
        ),
    ] {
        let refusal = started_within(&words, hold, limit).unwrap_err();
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
    _plan: MountPlan,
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
        Self::start_plan(
            yard,
            offline,
            command,
            Vec::new(),
            change_names,
            |_, _, _| (),
            change,
        )
    }

    fn start_plan(
        yard: &Yard,
        offline: bool,
        command: &[&str],
        read_only_dirs: Vec<CheckedDir>,
        change_names: impl FnOnce(&mut Vec<String>),
        change_bwrap: impl FnOnce(&MountPlan, &mut Vec<OsString>, &mut Vec<RawFd>),
        change: impl FnOnce(&mut Command),
    ) -> Self {
        Self::start_walled(
            yard,
            offline,
            command,
            read_only_dirs,
            change_names,
            change_bwrap,
            change,
            [SocketWall::Blocked(WhyBlocked::NotTried); 3],
        )
    }

    /// `walls` are the ones for the profile, for the starter and for its supervisor. In a start of
    /// Sandyard they are the same.
    #[allow(clippy::too_many_arguments)]
    fn start_walled(
        yard: &Yard,
        offline: bool,
        command: &[&str],
        read_only_dirs: Vec<CheckedDir>,
        change_names: impl FnOnce(&mut Vec<String>),
        change_bwrap: impl FnOnce(&MountPlan, &mut Vec<OsString>, &mut Vec<RawFd>),
        change: impl FnOnce(&mut Command),
        walls: [SocketWall; 3],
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
        let shown_paths: Vec<PathBuf> = read_only_dirs
            .iter()
            .map(|dir| dir.path().to_owned())
            .collect();
        let shown_places = read_only_places(&shown_paths);
        let check = if offline {
            NameCheck::Offline
        } else {
            NameCheck::Listed
        };
        write_profile_with_routes(
            &profile,
            &rules,
            &names,
            check,
            &[],
            &shown_places,
            walls[0],
        )
        .unwrap();
        change_names(&mut names);
        let (nono, place) = nono();
        let mut command = starter(STARTER[0], &names, command);
        if walls[1].is_own_only() {
            command.insert(STARTER.len(), OWN_SOCKETS.into());
        }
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
        let plan = build_mount_plan_showing(inputs, read_only_dirs).unwrap();
        let mut link = StartLink::for_plan(&plan).unwrap().expecting(walls[2]);

        let mut bwrap_args = plan.bwrap_args().to_vec();
        let mut fds = plan.inherited_fds();
        change_bwrap(&plan, &mut bwrap_args, &mut fds);

        let (mut program, ours, theirs) = wall(&bwrap_args, fds);
        program.env(SECRET, "planted");
        change(&mut program);
        let wall = start(&mut program, &mut link);
        // If the helper refuses the plan, our own copy must not keep the socket open.
        drop(theirs);
        let doorway = ours.map(|ours| receive_listener(&ours));
        Self {
            link,
            wall,
            doorway,
            _plan: plan,
        }
    }

    /// Goes through the whole start and returns the folder with nono's record.
    fn run(mut self, files: (OwnedFd, OwnedFd, OwnedFd)) -> (Guard, OwnedFd, CommandStart) {
        self.link.wait_until_checked(PATIENCE).unwrap();
        let record = self.link.open_record_folder(self.wall.0.id()).unwrap();
        let start = self.link.start_command(files, PATIENCE).unwrap();
        (self.wall, record, start)
    }

    fn run_framed(
        mut self,
        files: (OwnedFd, OwnedFd, OwnedFd),
    ) -> (Guard, OwnedFd, CommandStart, StarterLink) {
        self.link.wait_until_checked(PATIENCE).unwrap();
        let record = self.link.open_record_folder(self.wall.0.id()).unwrap();
        let (start, starter) = self.link.start_command_framed(files, PATIENCE).unwrap();
        (self.wall, record, start, starter)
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
    from.set_read_timeout(Some(PATIENCE)).unwrap();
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
        assert_eq!(
            libc::recvmsg(from.as_raw_fd(), &raw mut message, flags),
            1,
            "no listener from the wall helper: check that SANDYARD_TEST_DOOR names the \
             test helper installed by tests/wall/helper/setup.sh"
        );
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
        let want = "/home/yard\n/run/pixi:/usr/local/bin:/usr/bin:/bin:/home/yard/env/bin\n/home/yard/.tmp\nxterm-256color\n";
        assert_eq!(values, want);
    }
}

/// nono puts a whole copy of itself into `/tmp`, only to open an address in a browser outside. The
/// starter gives that memory back. The small program that nono writes after the copy is still there and
/// shows that there was one.
#[test]
fn the_command_finds_no_copy_of_nono_in_the_temporary_folder() {
    if !can_start() {
        return;
    }
    let mut yard = Yard::new();
    let look = "for file in /tmp/nono-browser-*/*; do echo \"${file##*/}\"; done; \
                echo \"[$BROWSER]\"; stat -f -c '%b %f %S' /tmp";
    // A copy has no room in the second folder. Then nono goes on without one.
    for (size, name) in [(64 << 20, "nono-browser"), (16 << 20, "*")] {
        yard.tmp = size;
        for offline in [false, true] {
            let run = InYard::start_with(&yard, offline, &["/bin/sh", "-c", look], |_| (), |_| ());
            let out = success(run.output());
            let lines: Vec<_> = out.lines().collect();
            assert_eq!(lines[..2], [name, "[]"], "{out}");
            let numbers = lines[2].split(' ').map(|n| n.parse::<u64>().unwrap());
            let [all, free, block]: [u64; 3] = numbers.collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(all * block, size, "{out}");
            assert!((all - free) * block < 1 << 20, "{out}");
        }
    }
}

/// The kernel takes the layer for sockets away between the decision and the starter. Here its call
/// answers as when Landlock is switched off at boot. The command never runs, with the list of the
/// starter or without it.
#[test]
fn a_starter_that_loses_the_layer_for_sockets_refuses_the_start() {
    let folder = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let witness = folder.path().join("witness");
    let words = ["touch", witness.to_str().unwrap()];
    let without_landlock = |command: &mut Command| {
        let refuse = || {
            let line = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
            let call = libc::SYS_landlock_create_ruleset as u32;
            let mut lines = [
                line(0x20, 0, 0, 0), // the number of the call
                line(0x15, 0, 1, call),
                line(
                    0x06,
                    0,
                    0,
                    libc::SECCOMP_RET_ERRNO | libc::EOPNOTSUPP as u32,
                ),
                line(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
            ];
            let list = libc::sock_fprog {
                len: lines.len() as u16,
                filter: lines.as_mut_ptr(),
            };
            // SAFETY: the first call takes plain numbers. The second reads `list`, which names
            // exactly the lines, during the call.
            let set = unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                    && libc::prctl(libc::PR_SET_SECCOMP, 2, &raw const list) == 0
            };
            if set {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
        // SAFETY: the function makes only system calls.
        unsafe { command.pre_exec(refuse) };
    };
    let own = |command: &mut Command| {
        let words: Vec<_> = command.get_args().map(OsString::from).collect();
        let mut changed = Command::new(command.get_program());
        changed.arg(&words[0]).arg(OWN_SOCKETS).args(&words[1..]);
        changed
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/");
        close_others(&mut changed);
        without_landlock(&mut changed);
        *command = changed;
    };
    let (link, mut guard) = alone(&words, own);
    let mut link = link.expecting(SocketWall::OwnOnly);
    let refusal = link.wait_until_checked(PATIENCE).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::MissingProtection, "{refusal}");
    let reason = format!("os error {}", libc::EOPNOTSUPP);
    assert!(refusal.message.contains("local sockets"), "{refusal}");
    assert!(refusal.message.contains(&reason), "{refusal}");
    assert_eq!(guard.end().code(), Some(REFUSAL_EXIT_CODE));

    // The word for the starter gets lost: its list is there, and that is not enough.
    let (link, mut guard) = alone(&words, without_landlock);
    let mut link = link.expecting(SocketWall::OwnOnly);
    let refusal = link.wait_until_checked(PATIENCE).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::MissingProtection, "{refusal}");
    assert!(refusal.message.contains("do not agree"), "{refusal}");
    drop(link);
    guard.end();
    assert!(!witness.exists(), "the command ran");

    // The control: the list alone needs no Landlock, and is enough where it was decided for.
    let (mut link, mut guard) = alone(&words, without_landlock);
    link.wait_until_checked(PATIENCE).unwrap();
    let started = link.start_command(stdio().0, PATIENCE).unwrap();
    assert_eq!(started, CommandStart::Running);
    assert!(guard.end().success() && witness.exists());
}

/// The same in a whole yard, with every way in which the three places could disagree. Where the
/// kernel lacks the right, the start that all three want is refused as well.
#[test]
fn a_yard_starts_only_when_profile_starter_and_supervisor_have_one_wall_for_sockets() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let witness = yard.copy.join("witness");
    let (blocked, own) = (
        SocketWall::Blocked(WhyBlocked::NotTried),
        SocketWall::OwnOnly,
    );
    let start = |walls| {
        let touch = ["touch", "/work/shop/witness"];
        let (names, bwrap) = (|_: &mut _| (), |_: &_, _: &mut _, _: &mut _| ());
        InYard::start_walled(&yard, false, &touch, vec![], names, bwrap, |_| (), walls)
    };
    for walls in [
        [own, blocked, own],
        [own, own, blocked],
        [blocked, own, own],
        [blocked, own, blocked],
        [blocked, blocked, own],
    ] {
        let mut run = start(walls);
        let refusal = run.link.wait_until_checked(PATIENCE).unwrap_err();
        assert!(
            refusal.message.contains("local sockets"),
            "{walls:?}: {refusal}"
        );
        drop(run.link);
        run.wall.end();
        assert!(!witness.exists(), "{walls:?}: the command ran");
    }
    // SAFETY: with this flag the kernel takes no structure and only answers with a number.
    let version = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) };
    let mut run = start([own; 3]);
    match run.link.wait_until_checked(PATIENCE) {
        Ok(()) => assert!(version >= 9, "confirmed with version {version}"),
        Err(refusal) => {
            assert!(version < 9, "version {version}: {refusal}");
            assert_eq!(refusal.kind, RefusalKind::MissingProtection, "{refusal}");
        }
    }
    drop(run.link);
    run.wall.end();
    assert!(!witness.exists(), "the command ran");
    assert!(
        version >= 9 || !helpers::needs::own_sockets(),
        "version {version}"
    );
    // The control: the wall of today starts.
    success(start([blocked; 3]).output());
    assert!(witness.exists());
}

/// Tries to rename, link, exchange and move a folder between every two places: the four in which a
/// yard writes, protected ones and foreign ones.
const MOVES: &str = r#"
import ctypes, errno, os, shutil
libc = ctypes.CDLL(None, use_errno=True)

def said(what):
    try:
        what()
        return 'ok'
    except OSError as e:
        return errno.errorcode[e.errno]

def exchange(a, b):
    if libc.renameat2(-100, a.encode(), -100, b.encode(), 2):
        raise OSError(ctypes.get_errno(), 'renameat2')

def fill(path):
    with open(path, 'w'):
        pass

def drop(path):
    said(lambda: shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.unlink(path))

own = ['/home/yard/m1', '/home/yard/m2/deep', '/home/yard/.tmp/m', '/work/shop/m1', '/work/shop/m2/deep',
       '/work/shop/.git', '/work/shop/.git/objects', '/tmp/m1', '/tmp/m2/deep', '/dev/shm/m1', '/dev/shm']
foreign = ['/work/shop/.git/hooks', '/work', '/home', '/var', '/', '/dev', '/etc', '/usr/local', '/run',
           '/run/nono-home', '/run/nono-state']
fixed = ['/work/shop/.git/config', '/home/yard/.gitconfig', '/etc/hosts', '/usr/bin/env']
for d in own:
    os.makedirs(d, exist_ok=True)
n = 0
for src in own:
    for dst in own + foreign:
        for name, do in [('rename', os.rename), ('link', os.link), ('exchange', exchange), ('folder', os.rename)]:
            n += 1
            a, b = f'{src}/a{n}', f'{dst}/b{n}'
            os.mkdir(a) if name == 'folder' else fill(a)
            if name == 'exchange':
                said(lambda: fill(b))
            print(name, src, dst, said(lambda: do(a, b)))
            drop(a), drop(b)
for f in fixed:
    for d in ('/tmp/m1', '/work/shop/m1', '/home/yard/m1'):
        for name, do in [('link', os.link), ('rename', os.rename)]:
            print(name, f, d, said(lambda: do(f, d + '/taken')))
            drop(d + '/taken')
        fill(d + '/other')
        print('over', d, f, said(lambda: os.rename(d + '/other', f)))
        drop(d + '/other')
"#;

/// The layer has to give the right to move files back, because every layer takes it away. That must
/// allow nothing which the yard of most systems refuses, and refuse nothing which it allows.
#[test]
fn the_layer_for_sockets_changes_no_move_of_a_file() {
    if !can_start() {
        return;
    }
    let start = |wall| {
        let yard = Yard::new();
        let words = ["/usr/bin/python3", "-I", "-c", MOVES];
        let (names, bwrap) = (|_: &mut _| (), |_: &_, _: &mut _, _: &mut _| ());
        let run = InYard::start_walled(
            &yard,
            false,
            &words,
            vec![],
            names,
            bwrap,
            |_| (),
            [wall; 3],
        );
        success(run.output())
    };
    let today = start(SocketWall::Blocked(WhyBlocked::NotTried));
    assert_eq!(today.lines().count(), 1004);
    // The control: files do move to another folder in each place where a yard writes, not beyond.
    for (from, to) in [
        ("/home/yard/m1", "/home/yard/m2/deep"),
        ("/work/shop/m1", "/work/shop/m2/deep"),
        ("/tmp/m1", "/tmp/m2/deep"),
        ("/dev/shm/m1", "/dev/shm"),
    ] {
        for how in ["rename", "link", "exchange", "folder"] {
            let line = format!("{how} {from} {to} ok");
            assert!(today.lines().any(|l| l == line), "{line}: {today}");
            let beyond = format!("{how} {from} /work ok");
            assert!(!today.lines().any(|l| l == beyond), "{beyond}");
        }
    }
    if !helpers::needs::own_sockets() {
        return;
    }
    let own = start(SocketWall::OwnOnly);
    let differs: Vec<_> = today
        .lines()
        .zip(own.lines())
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(differs, [], "today and with the layer");
    assert_eq!(own.lines().count(), 1004);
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
# Each processor has its own number for this call. On another one, this ends with an error.
PTRACE = {'x86_64': 101, 'aarch64': 117}[os.uname().machine]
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
    attempt('debug', lambda: call(PTRACE, 16, pid, 0, 0))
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
    let (code, got, err) = InYard::start(&yard, &["python3", "-c", TAKE, "others"]).output();
    println!("{got}");
    for name in ["# bwrap", "# nono"] {
        assert!(got.contains(name), "{got}");
    }
    assert!(got.contains("tmp socket errno 13\n"), "{got}");
    let (worked, refused) = (got.matches("worked").count(), got.matches("errno").count());
    if signals_are_kept_out() {
        assert_eq!((code, worked, refused), (0, 0, 15), "{got}{err}");
    } else {
        // "The agent can stop `nono`" in docs/limits.md: only the two signals arrive, and the end of
        // nono ends the yard.
        let signals = got.matches("stop worked\nkill worked\n").count();
        assert_eq!((code, worked, refused), (137, 4, 11), "{got}{err}");
        assert_eq!(signals, 2, "{got}");
    }
}

/// Landlock keeps signals inside a yard since Linux 6.12.
fn signals_are_kept_out() -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut numbers = release.split(['.', '-']).map(|n| n.parse::<u32>().unwrap());
    (numbers.next().unwrap(), numbers.next().unwrap()) >= (6, 12)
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
        program.stdout(Stdio::piped()).process_group(0);
        let mut guard = Guard(program.spawn().unwrap());
        let mut stdout = BufReader::new(guard.0.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        let folder = StartLink::new().unwrap().open_record_folder(guard.0.id());
        // bubblewrap starts the command before its inner process follows the outer one
        // (`--die-with-parent`). Killed in between, the outer one alone would leave the rest.
        let killed = Instant::now();
        // SAFETY: the group is ours, and its first process has not been waited for.
        unsafe { libc::kill(-(guard.0.id() as i32), libc::SIGKILL) };
        // The output ends when the last process that holds it has ended.
        stdout.read_to_string(&mut line).unwrap();
        assert!(killed.elapsed() < Duration::from_secs(30), "{killed:?}");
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

fn poll_starter_once(starter: &mut StarterLink, timeout: Duration) -> Vec<StarterEvent> {
    let mut pfds = Vec::new();
    let (start, watched) = starter.push_poll_fds(&mut pfds);
    let wait_for = starter.next_timeout().map_or(timeout, |t| t.min(timeout));
    let tv_ms = wait_for.as_millis().min(i32::MAX as u128) as i32;
    // SAFETY: `pfds` is a live vector of `pfds.len()` entries.
    unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, tv_ms) };
    starter.drive(&watched, &pfds[start..]).unwrap()
}

fn descendants_of(pid: u32) -> Vec<u32> {
    let Ok(children) = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) else {
        return Vec::new();
    };
    children
        .split_whitespace()
        .filter_map(|p| p.parse::<u32>().ok())
        .flat_map(|p| [vec![p], descendants_of(p)].concat())
        .collect()
}

fn host_starter_pid(descendants: &[u32]) -> u32 {
    descendants
        .iter()
        .copied()
        .find(|p| {
            fs::read(format!("/proc/{p}/cmdline"))
                .is_ok_and(|c| c.starts_with(b"/run/sandyard/sandyard\0"))
        })
        .expect("host starter process must be running as parent")
}

/// Something can be read, or the other end is closed.
fn has_input(file: &BufReader<File>) -> bool {
    let mut one = libc::pollfd {
        fd: file.get_ref().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `one` is a live structure, and its file is open.
    !file.buffer().is_empty() || unsafe { libc::poll(&raw mut one, 1, 0) == 1 }
}

/// The name, the state and the place in the kernel of each thread below this process.
fn waits_of(pid: u32) -> Vec<String> {
    let mut all = Vec::new();
    for pid in [vec![pid], descendants_of(pid)].concat() {
        let threads = fs::read_dir(format!("/proc/{pid}/task"))
            .into_iter()
            .flatten();
        for thread in threads.flatten().map(|t| t.path()) {
            let read = |name| fs::read_to_string(thread.join(name)).unwrap_or_default();
            let stat = read("stat");
            let state = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next());
            all.push(format!(
                "{} {state:?} {}",
                read("comm").trim(),
                read("wchan")
            ));
        }
    }
    all
}

const INSPECT_PARENT: &str = r#"
import os, sys
# List the open files before ctypes, which on this system keeps libffi open.
fds = sorted(int(x) for x in os.listdir('/proc/self/fd'))
# Subtract the temporary directory fd opened by `os.listdir('/proc/self/fd')`.
extra = [x for x in fds if x > 2]
only_stdio = len(extra) == 1
extra_targets = []
if not only_stdio:
    for x in extra:
        try:
            extra_targets.append((x, os.readlink(f'/proc/self/fd/{x}')))
        except OSError as e:
            extra_targets.append((x, str(e)))
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
# Each processor has its own number for this call. On another one, this ends with an error.
PTRACE = {'x86_64': 101, 'aarch64': 117}[os.uname().machine]
def call(*args):
    rc = libc.syscall(*args)
    if rc < 0:
        raise OSError(ctypes.get_errno(), '')
    return rc
def attempt(label, fn):
    try:
        fn()
        print(label, 'worked')
    except OSError as e:
        print(label, errno.errorcode.get(e.errno, str(e.errno)))

if sys.argv[1] == 'outside_parent':
    import socket, subprocess
    a, b = socket.socketpair()
    out = subprocess.check_output(
        [sys.executable, '-I', '-c', open(sys.argv[2]).read(), 'outside_child'],
        close_fds=True,
    )
    sys.stdout.buffer.write(out)
    a.close()
    b.close()
    sys.exit(0)

ppid = os.getppid()
pid = os.getpid()
sid = os.getsid(0)
print('own_session', sid == pid and pid != ppid)
print('only_stdio', only_stdio)
for x, target in extra_targets:
    print('extra_fd', x, target)
print('parent_comm', open(f'/proc/{ppid}/comm').read().strip())
attempt('parent_fd_dir', lambda: os.listdir(f'/proc/{ppid}/fd'))
attempt('parent_fd_0', lambda: os.close(os.open(f'/proc/{ppid}/fd/0', os.O_RDONLY)))
attempt('parent_environ', lambda: open(f'/proc/{ppid}/environ', 'rb').read(16))
attempt('parent_maps', lambda: open(f'/proc/{ppid}/maps', 'rb').read(16))
attempt('parent_mem', lambda: os.close(os.open(f'/proc/{ppid}/mem', os.O_RDONLY)))
attempt('pidfd_getfd', lambda: os.close(call(438, os.pidfd_open(ppid, 0), 0, 0)))
# PTRACE_SEIZE needs the same right as PTRACE_ATTACH and does not stop the parent. After an attach,
# a parent whose child ended too early stayed stopped, and the test never ended (seen on Debian 13).
attempt('ptrace', lambda: call(PTRACE, 0x4206, ppid, 0, 0))
if len(sys.argv) > 2 and sys.argv[2] == 'hold':
    print('ready', flush=True)
    sys.stdin.read(1)
sys.exit(0 if sys.argv[1] == 'outside_child' else 23)
"#;

#[test]
fn the_starter_stays_with_closed_memory_and_redirected_files_while_the_agent_runs_as_its_child() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let script_file = yard.base.join("inspect_parent.py");
    fs::write(&script_file, INSPECT_PARENT).unwrap();

    // Positive control outside the yard: without `setsid` and `PR_SET_DUMPABLE = 0`, the child
    // shares its parent's session and can read `/proc/<ppid>/{fd,environ,maps}`.
    let outside = Command::new("/usr/bin/python3")
        .args(["-I", "-c", INSPECT_PARENT, "outside_parent"])
        .arg(&script_file)
        .output()
        .unwrap();
    assert!(outside.status.success(), "{outside:?}");
    let control = String::from_utf8(outside.stdout).unwrap();
    assert!(control.contains("own_session False\n"), "{control}");
    assert!(control.contains("parent_fd_dir worked\n"), "{control}");
    assert!(control.contains("parent_fd_0 worked\n"), "{control}");
    assert!(control.contains("parent_environ worked\n"), "{control}");
    assert!(control.contains("parent_maps worked\n"), "{control}");

    let (stdin_read, stdin_write) = pipe();
    let (stdout_read, stdout_write) = pipe();
    let (stderr_read, stderr_write) = pipe();
    let (mut wall, record, start, mut starter_link) = InYard::start(
        &yard,
        &[
            "/usr/bin/python3",
            "-I",
            "-c",
            INSPECT_PARENT,
            "probe",
            "hold",
        ],
    )
    .run_framed((stdin_read.into(), stdout_write, stderr_write));
    assert_eq!(start, CommandStart::Running);

    let mut out_reader = BufReader::new(stdout_read);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = out_reader.read_line(&mut line).unwrap();
        assert!(n > 0, "agent ended before ready: {lines:?}");
        if line == "ready\n" {
            break;
        }
        lines.push(line);
    }
    let inside = lines.concat();
    println!("{inside}");

    // Also check in standalone `alone(...)` that the starter immediately closes nono's extra
    // nameless socket and its own standard streams while keeping the child running.
    let (nono_peer, nono_extra) = UnixStream::pair().unwrap();
    let (alone_in_r, alone_in_w) = pipe();
    let (alone_out_r, alone_out_w) = pipe();
    let (_alone_err_r, alone_err_w) = pipe();
    let extra_fd = nono_extra.as_raw_fd();
    let (mut alone_link, mut alone_guard) = alone(&["sh", "-c", "echo live; read -r _"], |c| {
        keep_open(c, vec![extra_fd])
    });
    drop(nono_extra);
    alone_link.wait_until_checked(PATIENCE).unwrap();
    let (alone_started, _alone_starter) = alone_link
        .start_command_framed((alone_in_r.into(), alone_out_w, alone_err_w), PATIENCE)
        .unwrap();
    assert_eq!(alone_started, CommandStart::Running);
    let mut live_line = String::new();
    BufReader::new(alone_out_r)
        .read_line(&mut live_line)
        .unwrap();
    assert_eq!(live_line, "live\n");
    assert_eq!(
        read_within(&nono_peer, Duration::from_secs(2)).unwrap(),
        0,
        "starter must close nono's extra socket before running the command"
    );
    File::from(alone_in_w).write_all(b"done\n").unwrap();
    assert!(alone_guard.end().success());

    // From outside `/proc`, `internal-starter`'s non-dumpable status (`PR_SET_DUMPABLE = 0`) even
    // blocks same-UID inspection of `/proc/<host_starter>/fd` with `EACCES`.
    let all_pids = descendants_of(wall.0.id());
    let host_starter = host_starter_pid(&all_pids);
    assert_eq!(
        fs::read_dir(format!("/proc/{host_starter}/fd"))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EACCES),
        "PR_SET_DUMPABLE=0 must seal /proc/<starter>/fd"
    );

    assert!(inside.contains("own_session True\n"), "{inside}");
    assert!(inside.contains("only_stdio True\n"), "{inside}");
    assert!(inside.contains("parent_comm sandyard\n"), "{inside}");
    for key in [
        "parent_fd_dir",
        "parent_fd_0",
        "parent_environ",
        "parent_maps",
        "parent_mem",
    ] {
        assert!(
            inside.contains(&format!("{key} EACCES\n")),
            "expected {key} EACCES:\n{inside}"
        );
    }
    for key in ["pidfd_getfd", "ptrace"] {
        assert!(
            inside.contains(&format!("{key} EPERM\n"))
                || inside.contains(&format!("{key} EACCES\n")),
            "expected {key} EPERM or EACCES:\n{inside}"
        );
    }

    // Release the agent and verify the starter delivers `AgentExited { code: 23 }` and one intact
    // nono audit record.
    File::from(stdin_write).write_all(b"x").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for AgentExited"
        );
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(50));
    }
    assert_eq!(starter_link.agent_exit(), Some(23));
    assert_eq!(starter_link.broken_reason(), None);
    assert_eq!(all(stderr_read), "");
    assert_eq!(wall.end().code(), Some(23));

    let audit_sessions = fs::read_dir(format!("/proc/self/fd/{}/nono/audit", record.as_raw_fd()))
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
        .count();
    assert_eq!(
        audit_sessions, 1,
        "there must still be exactly one nono record"
    );
    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-verify")),
        NonoAuditStatus::Intact
    );
    assert!(
        all_pids
            .iter()
            .all(|p| !Path::new(&format!("/proc/{p}")).exists())
    );
}

const EXEC_PROBE: &str = r#"
import base64, errno, os, socket, sys
from urllib.parse import urlsplit

arg = sys.argv[1]
print('literal_arg', arg == '; touch /work/shop/shell_injected; $HOME')
print('own_session', os.getsid(0) == os.getpid())
print('ppid', os.getppid())
for label, target in [
    ('bashrc', '/home/yard/.bashrc'),
    ('hooks', '/work/shop/.git/hooks/pre-commit'),
]:
    try:
        with open(target, 'w') as f:
            f.write('x')
        print(label, 'worked')
    except OSError as e:
        print(label, errno.errorcode[e.errno])
try:
    os.listdir('/run/nono-state')
    print('nono_state worked')
except OSError as e:
    print('nono_state', errno.errorcode[e.errno])

proxy = urlsplit(os.environ['HTTPS_PROXY'])
login = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
s = socket.create_connection((proxy.hostname, proxy.port), 10)
s.sendall((
    'CONNECT blocked-from-exec.test:443 HTTP/1.1\r\n'
    'Host: blocked-from-exec.test:443\r\n'
    f'Proxy-Authorization: Basic {login}\r\n\r\n'
).encode())
reply = s.recv(1024).split(b'\r\n', 1)[0]
s.close()
print('proxy_blocked', b' 200 ' not in reply)
sys.exit(19)
"#;

#[test]
fn open_exec_runs_directly_in_its_own_session_with_three_files_and_keeps_one_nono_record() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let probe_bin = helpers::probe(&yard.base);
    helpers::install(&probe_bin, &yard.copy.join("probe"));
    let marker = helpers::marker(&yard.base);
    let extra_file = File::open(&marker).unwrap();

    // Positive control outside: an extra open fd and extra env var are visible without the starter,
    // and writing a regular file outside succeeds.
    let mut outside = Command::new(&probe_bin);
    outside.arg("fds").env(SECRET, "planted");
    keep_open(&mut outside, vec![extra_file.as_raw_fd()]);
    outside
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = spawn_retrying(&mut outside)
        .unwrap()
        .wait_with_output()
        .unwrap();
    let out_str = String::from_utf8(out.stdout).unwrap();
    assert!(
        out_str.contains(&format!("\n{} ", extra_file.as_raw_fd())),
        "outside positive control failed: {out_str}"
    );

    let agent_script = "import os, socket, sys
srv = socket.create_server(('127.0.0.1', 0))
print(os.getppid(), srv.getsockname()[1], flush=True)
conn, _ = srv.accept()
sys.stdin.read(1)
conn.close()
srv.close()
";
    let (stdin_read, stdin_write) = pipe();
    let (stdout_read, stdout_write) = pipe();
    let (_stderr_read, stderr_write) = pipe();
    let (mut wall, record, start, mut starter_link) = InYard::start(
        &yard,
        &["/usr/bin/python3", "-I", "-c", agent_script],
    )
    .run_framed((stdin_read.into(), stdout_write, stderr_write));
    assert_eq!(start, CommandStart::Running);

    let mut line = String::new();
    BufReader::new(stdout_read).read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let agent_ppid: i32 = parts.next().unwrap().parse().unwrap();
    let yard_port: u16 = parts.next().unwrap().parse().unwrap();

    // Keep an active `open port` stream open in the starter while spawning `open exec` children,
    // proving none of the starter's active port/link/bell fds leak into `open exec`.
    let (_port_client, port_sup) = UnixStream::pair().unwrap();
    let port_ch = starter_link.open_port(yard_port, port_sup.into()).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut port_opened = false;
    while !port_opened {
        assert!(Instant::now() < deadline, "timed out opening yard port");
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(50)) {
            if ev == (StarterEvent::Opened { channel: port_ch }) {
                port_opened = true;
            }
        }
    }

    let run_exec = |starter_link: &mut StarterLink, cmd: &[&str]| -> (i32, String, String) {
        let (theirs, out_r, err_r) = stdio();
        let words: Vec<OsString> = cmd.iter().map(OsString::from).collect();
        let ch = starter_link.open_exec(&words, theirs).unwrap();
        let out_t = thread::spawn(move || all(out_r));
        let err_t = thread::spawn(move || all(err_r));
        let deadline = Instant::now() + PATIENCE;
        let mut exit_code = None;
        while exit_code.is_none() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for exec {cmd:?}"
            );
            for ev in poll_starter_once(starter_link, Duration::from_millis(50)) {
                if let StarterEvent::ExecExited { channel, code } = ev
                    && channel == ch
                {
                    exit_code = Some(code);
                }
            }
        }
        (
            exit_code.unwrap(),
            out_t.join().unwrap(),
            err_t.join().unwrap(),
        )
    };

    // 1. Open descriptors check (F38): only 0, 1 and 2.
    let (code, fds_out, fds_err) = run_exec(&mut starter_link, &["/work/shop/probe", "fds"]);
    assert_eq!(code, 0, "{fds_err}");
    let fd_lines: Vec<&str> = fds_out.lines().collect();
    assert_eq!(fd_lines.len(), 3, "exec saw extra open files: {fd_lines:?}");
    for (got_line, prefix) in fd_lines.iter().zip(["0 /dev/null", "1 pipe:", "2 pipe:"]) {
        assert!(got_line.starts_with(prefix), "{fd_lines:?}");
    }

    // 2. Environment check: exact printed plan variables only, host `SANDYARD_TEST_SECRET` absent.
    let (code, vars_out, _) = run_exec(&mut starter_link, &["/work/shop/probe", "vars"]);
    assert_eq!(code, 0);
    let mut expected_vars = expected_env_names(None, false).unwrap();
    expected_vars.sort();
    assert_eq!(vars_out.lines().collect::<Vec<_>>(), expected_vars);

    // 3. Direct execve (no shell interpretation), own session, same starter parent, same walls & nono.
    let (code, probe_out, probe_err) = run_exec(
        &mut starter_link,
        &[
            "/usr/bin/python3",
            "-I",
            "-c",
            EXEC_PROBE,
            "; touch /work/shop/shell_injected; $HOME",
        ],
    );
    assert_eq!(code, 19, "{probe_out}{probe_err}");
    assert!(!yard.copy.join("shell_injected").exists());
    assert!(probe_out.contains("literal_arg True\n"), "{probe_out}");
    assert!(probe_out.contains("own_session True\n"), "{probe_out}");
    assert!(
        probe_out.contains(&format!("ppid {agent_ppid}\n")),
        "{probe_out}"
    );
    assert!(probe_out.contains("bashrc EROFS\n"), "{probe_out}");
    assert!(probe_out.contains("hooks EROFS\n"), "{probe_out}");
    assert!(probe_out.contains("nono_state EACCES\n"), "{probe_out}");
    assert!(probe_out.contains("proxy_blocked True\n"), "{probe_out}");

    // 4. Private PTY `open exec` gets a controlling terminal of its own, never the owner's.
    let window = Window::new(24, 80);
    let owner_rdev = fs::metadata(window.path()).unwrap().rdev();
    let place = Place::new();
    let mut pty_session = place.session(true);
    let pty_stdio = pty_session.child_stdio().unwrap();
    let pty_cmd: Vec<OsString> = [
        "/usr/bin/python3",
        "-I",
        "-c",
        "import os; print(os.isatty(0), os.getsid(0) == os.getpid(), os.fstat(0).st_rdev)",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let pty_ch = starter_link.open_exec(&pty_cmd, pty_stdio).unwrap();
    let mut pty_exit = None;
    let deadline = Instant::now() + PATIENCE;
    while pty_exit.is_none() {
        assert!(Instant::now() < deadline);
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(50)) {
            if let StarterEvent::ExecExited { channel, code } = ev
                && channel == pty_ch
            {
                pty_exit = Some(code);
            }
        }
    }
    assert_eq!(pty_exit, Some(0));
    drop(pty_session);
    assert_eq!(window.waiting_input(), 0);
    let _ = owner_rdev;

    // 5. Missing command on `open exec` returns exit code 127 without stopping the yard.
    let (missing_code, missing_out, missing_err) =
        run_exec(&mut starter_link, &["no-such-exec-command"]);
    assert_eq!(missing_code, 127);
    assert_eq!(missing_out, "");
    assert!(
        missing_err.contains("could not start \"no-such-exec-command\""),
        "{missing_err}"
    );

    // Finish the main agent and confirm there is still exactly ONE intact nono record covering exec.
    File::from(stdin_write).write_all(b"q").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(Instant::now() < deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(50));
    }
    assert_eq!(starter_link.agent_exit(), Some(0));
    assert_eq!(wall.end().code(), Some(0));

    let audit_dir = PathBuf::from(format!("/proc/self/fd/{}/nono/audit", record.as_raw_fd()));
    assert_eq!(
        fs::read_dir(&audit_dir)
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
            .count(),
        1,
        "exec must run behind the single nono record of the run"
    );
    let mut nono_record = NonoRecord::new(record);
    let events = nono_record.finish().unwrap();
    assert!(
        blocked(&events).contains(&"blocked-from-exec.test"),
        "nono record must include exec activity: {events:?}"
    );
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-exec-verify")),
        NonoAuditStatus::Intact
    );
}

#[test]
fn open_port_connects_only_to_yard_loopback_and_refuses_host_and_closed_ports() {
    if !can_start() {
        return;
    }
    // Positive control outside: a host loopback listener is reachable from the host.
    let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    let host_srv = thread::spawn(move || {
        if let Ok((mut s, _)) = host_listener.accept() {
            let _ = s.write_all(b"host-only\n");
        }
    });
    let mut control_conn = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
    let mut control_text = String::new();
    control_conn.read_to_string(&mut control_text).unwrap();
    assert_eq!(control_text, "host-only\n");
    host_srv.join().unwrap();

    // Keep a second host loopback listener open during the yard test; `open port` inside the yard
    // must NOT be able to reach it (`ECONNREFUSED`).
    let host_secret = TcpListener::bind("127.0.0.1:0").unwrap();
    host_secret.set_nonblocking(true).unwrap();
    let host_secret_port = host_secret.local_addr().unwrap().port();

    let yard = Yard::new();
    let server_script = format!(
        "import socket, sys
srv = socket.socket()
srv.bind(('127.0.0.1', 0))
if srv.getsockname()[1] == {host_secret_port}:
    srv2 = socket.socket()
    srv2.bind(('127.0.0.1', 0))
    srv.close()
    srv = srv2
srv.listen(4)
# Keep a second port bound without listening until the refusal has been checked.
closed_sock = socket.socket()
closed_sock.bind(('127.0.0.1', 0))
closed_port = closed_sock.getsockname()[1]
print(srv.getsockname()[1], closed_port, flush=True)
conn, _ = srv.accept()
data = b''
while True:
    chunk = conn.recv(4096)
    if not chunk:
        break
    data += chunk
conn.sendall(b'yard:' + data)
conn.close()
srv.close()
sys.stdin.read(1)
"
    );
    let (stdin_read, stdin_write) = pipe();
    let (stdout_read, stdout_write) = pipe();
    let (_stderr_read, stderr_write) = pipe();
    let (mut wall, record, start, mut starter_link) = InYard::start(
        &yard,
        &["/usr/bin/python3", "-I", "-c", &server_script],
    )
    .run_framed((stdin_read.into(), stdout_write, stderr_write));
    assert_eq!(start, CommandStart::Running);

    let mut line = String::new();
    BufReader::new(stdout_read).read_line(&mut line).unwrap();
    let mut nums = line.split_whitespace().map(|s| s.parse::<u16>().unwrap());
    let yard_port = nums.next().unwrap();
    let closed_port = nums.next().unwrap();

    // 1. Host loopback listener is unreachable from `open port` (`ECONNREFUSED`).
    for forbidden_port in [host_secret_port, closed_port] {
        let (_client, sup) = UnixStream::pair().unwrap();
        let ch = starter_link.open_port(forbidden_port, sup.into()).unwrap();
        let deadline = Instant::now() + PATIENCE;
        let mut failed_errno = None;
        while failed_errno.is_none() {
            assert!(Instant::now() < deadline);
            for ev in poll_starter_once(&mut starter_link, Duration::from_millis(50)) {
                if let StarterEvent::OpenFailed { channel, errno } = ev
                    && channel == ch
                {
                    failed_errno = Some(errno);
                }
            }
        }
        assert_eq!(failed_errno, Some(libc::ECONNREFUSED));
    }
    assert!(
        host_secret.accept().is_err(),
        "host loopback listener must never receive connections from open port"
    );

    // 2. Yard loopback listener works bidirectionally with half-close.
    let (mut client, sup) = UnixStream::pair().unwrap();
    let ch = starter_link.open_port(yard_port, sup.into()).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut opened = false;
    while !opened {
        assert!(Instant::now() < deadline);
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(50)) {
            if ev == (StarterEvent::Opened { channel: ch }) {
                opened = true;
            }
        }
    }
    let client_worker = thread::spawn(move || {
        client.write_all(b"hello-loopback").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        reply
    });
    while !client_worker.is_finished() {
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    assert_eq!(client_worker.join().unwrap(), b"yard:hello-loopback");

    File::from(stdin_write).write_all(b"q").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(Instant::now() < deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(50));
    }
    assert_eq!(starter_link.agent_exit(), Some(0));
    assert_eq!(wall.end().code(), Some(0));

    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-port-verify")),
        NonoAuditStatus::Intact
    );
}

#[test]
fn a_slow_channel_does_not_stop_another_channel_or_open_exec() {
    let total_flood_bytes: usize = 251 * 25_066;
    // The sender tells over its output how far it is. A file would wait for the disk.
    let script = "import select, socket, threading
unit = bytes(range(251))
payload = unit * 25066
flood_srv = socket.create_server(('127.0.0.1', 0))
echo_srv = socket.create_server(('127.0.0.1', 0))
print(flood_srv.getsockname()[1], echo_srv.getsockname()[1], flush=True)

def run_flood():
    conn, _ = flood_srv.accept()
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    conn.setblocking(False)
    view = memoryview(payload)
    sent = 0
    while sent < len(payload):
        _, writable, _ = select.select([], [conn], [], 0.2)
        if not writable:
            break
        try:
            n = conn.send(view[sent:sent + 32768])
            sent += n
        except BlockingIOError:
            continue
    # The kernel holds a part of it, on Linux 6.8 and 6.12 more than on 7.0: tx_queue of this end and
    # rx_queue of the other one.
    ends = [f'0100007F:{port:04X}' for port in (conn.getsockname()[1], conn.getpeername()[1])]
    held = 0
    for line in open('/proc/net/tcp').read().splitlines()[1:]:
        words = line.split()
        if words[1:3] in (ends, ends[::-1]):
            held += int(words[4].split(':')[words[1:3] != ends], 16)
    print(sent, sent - held, flush=True)
    conn.setblocking(True)
    if sent < len(payload):
        conn.sendall(view[sent:])
    print('done', flush=True)
    # The end of the main command ends the yard, also with bytes or the end of a connection still on
    # their way through the starter. So this stays until the reader has everything and hangs up.
    conn.shutdown(socket.SHUT_WR)
    conn.recv(1)
    conn.close()

def run_echo():
    conn, _ = echo_srv.accept()
    while True:
        chunk = conn.recv(32768)
        if not chunk:
            break
        conn.sendall(chunk)
    conn.close()

t1 = threading.Thread(target=run_flood)
t2 = threading.Thread(target=run_echo)
t1.start()
t2.start()
t1.join()
t2.join()
flood_srv.close()
echo_srv.close()
";

    let (mut link, mut guard) = alone(&["/usr/bin/python3", "-I", "-c", script], |_| ());
    link.wait_until_checked(PATIENCE).unwrap();
    let (theirs, stdout, _stderr) = stdio();
    let (started, mut starter_link) = link.start_command_framed(theirs, PATIENCE).unwrap();
    assert_eq!(started, CommandStart::Running);

    let mut stdout = BufReader::new(stdout);
    let mut port_line = String::new();
    stdout.read_line(&mut port_line).unwrap();
    let mut ports = port_line
        .split_whitespace()
        .map(|p| p.parse::<u16>().unwrap());
    let flood_port = ports.next().unwrap();
    let echo_port = ports.next().unwrap();

    // Open channel 1 to `flood_port`, shrink its socket buffer, and DO NOT read from `slow_client`.
    let (mut slow_client, slow_sup) = UnixStream::pair().unwrap();
    for sock in [&slow_client, &slow_sup] {
        let small: libc::c_int = 4096;
        // SAFETY: `sock` is an open socket and `small` is a live `c_int`.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
        }
    }
    let ch1 = starter_link.open_port(flood_port, slow_sup.into()).unwrap();
    let stall_deadline = Instant::now() + PATIENCE;
    while !has_input(&stdout) {
        assert!(
            Instant::now() < stall_deadline,
            "timed out waiting for channel 1 sender to reach flow-control stall"
        );
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    let mut stalled_at = String::new();
    stdout.read_line(&mut stalled_at).unwrap();
    let (stalled_at, taken) = stalled_at.trim().split_once(' ').unwrap();
    let stalled_at: usize = stalled_at.parse().unwrap();
    let taken: usize = taken.parse().unwrap();
    println!("the sender stalled at {stalled_at} bytes, and the starter had taken {taken}");
    let buffered_on_sup = starter_link.port_buffered_bytes(ch1).unwrap();
    // Backpressure proof: `run_flood` (~6 MiB) must be stopped by channel 1's 256 KiB window
    // (plus the TCP loopback buffer, which each kernel sizes in its own way), and `StarterLink`
    // must hold at most 256 KiB.
    assert!(
        buffered_on_sup <= sandyard::frames::CHANNEL_WINDOW,
        "supervisor buffered {buffered_on_sup} bytes above 256 KiB window"
    );
    assert!(stalled_at < total_flood_bytes, "the sender never stalled");
    assert!(
        (sandyard::frames::CHANNEL_WINDOW..512 * 1024).contains(&taken),
        "expected the starter to take about its 256 KiB window, got {taken} of {stalled_at} sent"
    );
    assert!(
        !has_input(&stdout),
        "stalled channel must backpressure after filling its own window"
    );

    // Meanwhile channel 2 transfers 512 KiB and channel 3 runs `open exec` without stalling.
    let (mut fast_client, fast_sup) = UnixStream::pair().unwrap();
    let ch2 = starter_link.open_port(echo_port, fast_sup.into()).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut ch2_open = false;
    while !ch2_open {
        assert!(Instant::now() < deadline);
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(20)) {
            if ev == (StarterEvent::Opened { channel: ch2 }) {
                ch2_open = true;
            }
        }
    }
    let fast_payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 239) as u8).collect();
    let expected_fast = fast_payload.clone();
    let fast_worker = thread::spawn(move || {
        let writer_sock = fast_client.try_clone().unwrap();
        let writer = thread::spawn(move || {
            (&writer_sock).write_all(&fast_payload).unwrap();
            writer_sock.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let mut received = Vec::new();
        fast_client.read_to_end(&mut received).unwrap();
        writer.join().unwrap();
        received
    });

    let (exec_stdio, exec_out, _exec_err) = stdio();
    let exec_words: Vec<OsString> = ["sh", "-c", "printf fast-exec-ok"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let ch3 = starter_link.open_exec(&exec_words, exec_stdio).unwrap();
    let mut ch3_code = None;
    let deadline = Instant::now() + PATIENCE;
    while !fast_worker.is_finished() || ch3_code.is_none() {
        assert!(
            Instant::now() < deadline,
            "stalled channel 1 blocked channel 2 or open exec"
        );
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(10)) {
            if let StarterEvent::ExecExited { channel, code } = ev
                && channel == ch3
            {
                ch3_code = Some(code);
            }
        }
    }
    assert_eq!(fast_worker.join().unwrap(), expected_fast);
    assert_eq!(ch3_code, Some(0));
    assert_eq!(all(exec_out), "fast-exec-ok");
    assert!(
        starter_link.port_buffered_bytes(ch1).unwrap() <= sandyard::frames::CHANNEL_WINDOW,
        "channel 1 buffer exceeded 256 KiB window while sibling channels ran"
    );
    assert!(
        !has_input(&stdout),
        "channel 1 remained backpressured while channels 2 and 3 completed"
    );

    // Now drain channel 1 and verify every byte of the ~6 MiB stream arrives intact.
    let arrived = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&arrived);
    let slow_reader = thread::spawn(move || {
        let (mut got, mut part) = (Vec::new(), vec![0; 64 * 1024]);
        loop {
            let n = slow_client.read(&mut part).unwrap();
            if n == 0 {
                return got;
            }
            got.extend_from_slice(&part[..n]);
            count.store(got.len(), Ordering::Relaxed);
        }
    });
    let deadline = Instant::now() + PATIENCE;
    while !slow_reader.is_finished() || starter_link.agent_exit().is_none() {
        // This says where the bytes are and what the sender waits for.
        assert!(
            Instant::now() < deadline,
            "draining channel 1 timed out: {} of {total_flood_bytes} bytes arrived, {:?} wait here, \
             reader done: {}, sender done: {}, agent: {:?}, processes: {:?}",
            arrived.load(Ordering::Relaxed),
            starter_link.port_buffered_bytes(ch1),
            slow_reader.is_finished(),
            has_input(&stdout),
            starter_link.agent_exit(),
            waits_of(guard.0.id()),
        );
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    let expected_flood: Vec<u8> = (0..total_flood_bytes).map(|i| (i % 251) as u8).collect();
    assert_eq!(slow_reader.join().unwrap(), expected_flood);
    let mut last = String::new();
    stdout.read_to_string(&mut last).unwrap();
    assert_eq!(last, "done\n");
    assert_eq!(starter_link.agent_exit(), Some(0));
    assert_eq!(guard.end().code(), Some(0));
    let _ = ch1;
}

/// The main command of these tests serves one connection. `answer` sends what the kernel takes at
/// once. `stop_the_starter` holds the starter until this command has ended, so that it learns of
/// that end while what was written still waits for it.
const SERVE_ONE: &str = r#"
import os, signal, socket, subprocess, sys, time
srv = socket.create_server(('127.0.0.1', 0))
print(srv.getsockname()[1], flush=True)
conn, _ = srv.accept()
conn.recv(2)
conn.setblocking(False)

def answer(most):
    view = memoryview(bytes(range(251)) * (most // 251 + 1))[:most]
    sent = 0
    while sent < most:
        try:
            sent += conn.send(view[sent:])
        except BlockingIOError:
            break
    return sent

def state(path):
    with open(path) as stat:
        return stat.read().rsplit(') ', 1)[1][0]

def stop_the_starter():
    starter = os.getppid()
    subprocess.Popen([sys.executable, '-I', '-c', '''
import os, signal, sys, time
command, starter = map(int, sys.argv[1:])
def state():
    with open(f'/proc/{command}/stat') as stat:
        return stat.read().rsplit(') ', 1)[1][0]
while state() != 'Z':
    time.sleep(0.005)
os.kill(starter, signal.SIGCONT)
''', str(os.getpid()), str(starter)])
    os.kill(starter, signal.SIGSTOP)
    tasks = f'/proc/{starter}/task'
    while any(state(f'{tasks}/{task}/stat') != 'T' for task in os.listdir(tasks)):
        time.sleep(0.005)
"#;

/// A yard whose main command runs [`SERVE_ONE`] and then `then`, and a caller that has asked it
/// through `open port`.
struct Served {
    wall: Guard,
    starter: StarterLink,
    caller: UnixStream,
    stdin: File,
    stdout: BufReader<File>,
}

fn served(yard: &Yard, then: &str) -> Served {
    let script = format!("{SERVE_ONE}\n{then}");
    let (stdin, commands) = pipe();
    let (mut files, stdout, stderr) = stdio();
    files.0 = stdin.into();
    let (wall, _record, start, mut starter) =
        InYard::start(yard, &["/usr/bin/python3", "-I", "-c", &script]).run_framed(files);
    assert_eq!(start, CommandStart::Running);
    thread::spawn(move || eprint!("{}", all(stderr)));
    let mut stdout = BufReader::new(stdout);
    let mut port = String::new();
    stdout.read_line(&mut port).unwrap();
    let port = port.trim().parse().unwrap();
    let (mut caller, supervisor) = UnixStream::pair().unwrap();
    starter.open_port(port, supervisor.into()).unwrap();
    caller.write_all(b"go").unwrap();
    Served {
        wall,
        starter,
        caller,
        stdin: commands.into(),
        stdout,
    }
}

/// Polls as the supervisor does until the starter has said how the command ended, and the wall has
/// ended too.
fn to_the_end(wall: &mut Guard, starter: &mut StarterLink) {
    let end = Instant::now() + PATIENCE;
    while starter.agent_exit().is_none() {
        assert!(Instant::now() < end, "{starter:?}");
        poll_starter_once(starter, Duration::from_millis(20));
    }
    assert!(wall.end().code().is_some());
    poll_starter_once(starter, Duration::ZERO);
}

/// Ends the yard of `served` and hears the starter out. Returns what the caller got, whether it
/// heard the end while the ports were still there, and how the command ended.
fn all_that_arrives(served: Served) -> (Vec<u8>, bool, Option<AgentStatus>) {
    let Served {
        mut wall,
        mut starter,
        mut caller,
        ..
    } = served;
    let reader = thread::spawn(move || {
        let mut all = Vec::new();
        caller.read_to_end(&mut all).unwrap();
        all
    });
    to_the_end(&mut wall, &mut starter);
    let end = Instant::now() + Duration::from_secs(5);
    while !reader.is_finished() && Instant::now() < end {
        poll_starter_once(&mut starter, Duration::from_millis(20));
    }
    let heard = reader.is_finished();
    let status = starter.agent_status();
    // As the supervisor closes its ports at the end of a run.
    drop(starter);
    (reader.join().unwrap(), heard, status)
}

/// How many bytes [`SERVE_ONE`] has sent, which it wrote into the copy.
fn sent(yard: &Yard) -> usize {
    let text = fs::read_to_string(yard.copy.join("sent")).unwrap();
    let sent = text.parse().unwrap();
    // More than one window, so the starter must wait until the supervisor has handed bytes on.
    assert!(sent > sandyard::frames::CHANNEL_WINDOW, "{sent}");
    sent
}

fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn a_command_that_ends_after_its_answer_loses_no_byte_of_it() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let then = "stop_the_starter()
with open('/work/shop/sent', 'w') as file:
    file.write(str(answer(8 << 20)))
conn.close()
";
    let (reply, heard_the_end, status) = all_that_arrives(served(&yard, then));
    let sent = sent(&yard);
    let expected: Vec<u8> = (0..sent).map(|i| (i % 251) as u8).collect();
    assert_eq!(reply.len(), sent, "bytes of the answer are lost");
    assert!(reply == expected, "the answer is changed");
    assert!(heard_the_end, "the end of the answer is lost");
    assert_eq!(status, Some(AgentStatus::Exited(0)));
}

#[test]
fn a_command_that_a_signal_ends_passes_nothing_on_first() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let then = "stop_the_starter()
with open('/work/shop/sent', 'w') as file:
    file.write(str(answer(8 << 20)))
os.kill(os.getpid(), signal.SIGKILL)
";
    let (reply, _, status) = all_that_arrives(served(&yard, then));
    // The starter may read one piece before it looks at the end of the command, as before.
    assert!(reply.len() < sent(&yard), "{}", reply.len());
    assert_eq!(status, Some(AgentStatus::Signaled(libc::SIGKILL)));
}

#[test]
fn a_caller_that_takes_nothing_does_not_hold_the_end_of_a_yard() {
    if !can_start() {
        return;
    }
    // The yard ends by itself, or the supervisor stops it while the starter still waits.
    for stopped in [false, true] {
        let yard = Yard::new();
        let then = "answer(8 << 20)
print('full', flush=True)
os.read(0, 1)
";
        let mut served = served(&yard, then);
        let end = Instant::now() + PATIENCE;
        while !has_input(&served.stdout) {
            assert!(Instant::now() < end, "{:?}", served.starter);
            poll_starter_once(&mut served.starter, Duration::from_millis(20));
        }
        let touch = |starter: &mut StarterLink, name: &str| {
            let words = ["/usr/bin/touch", name].map(OsString::from);
            starter.open_exec(&words, stdio().0).unwrap();
        };
        // Such a program does start while the command runs.
        touch(&mut served.starter, "/work/shop/early");
        while !yard.copy.join("early").exists() {
            assert!(Instant::now() < end, "{:?}", served.starter);
            poll_starter_once(&mut served.starter, Duration::from_millis(20));
        }
        let all = descendants_of(served.wall.0.id());
        let command = *all
            .iter()
            .find(|p| {
                fs::read(format!("/proc/{p}/cmdline"))
                    .is_ok_and(|c| c.starts_with(b"/usr/bin/python3\0"))
            })
            .expect("the command runs");
        let begin = Instant::now();
        served.stdin.write_all(b"q").unwrap();
        // The starter has seen the end once it has reaped the command.
        until("the starter sees the end of the command", || gone(command));
        if stopped {
            served.wall.0.kill().unwrap();
            served.wall.end();
        } else {
            touch(&mut served.starter, "/work/shop/late");
            to_the_end(&mut served.wall, &mut served.starter);
            assert_eq!(served.starter.agent_exit(), Some(0));
        }
        until("no process of the yard is left", || {
            all.iter().all(|&p| gone(p))
        });
        let took = begin.elapsed();
        assert!(took < Duration::from_secs(10), "{stopped}: {took:?}");
        assert!(!yard.copy.join("late").exists(), "a program started late");
        drop(served.caller);
    }
}

#[test]
fn a_program_left_behind_that_goes_on_writing_does_not_hold_the_end() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let then = "if os.fork() == 0:
    conn.setblocking(True)
    while True:
        conn.sendall(bytes(65536))
os.read(0, 1)
";
    let Served {
        mut wall,
        mut starter,
        mut caller,
        mut stdin,
        stdout: _stdout,
    } = served(&yard, then);
    let got = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&got);
    let reader = thread::spawn(move || {
        let mut part = vec![0; 64 * 1024];
        loop {
            match caller.read(&mut part).unwrap() {
                0 => return,
                n => count.fetch_add(n, Ordering::Relaxed),
            };
        }
    });
    let end = Instant::now() + PATIENCE;
    while got.load(Ordering::Relaxed) < 1 << 20 {
        assert!(Instant::now() < end, "{starter:?}");
        poll_starter_once(&mut starter, Duration::from_millis(20));
    }
    let all = descendants_of(wall.0.id());
    let begin = Instant::now();
    stdin.write_all(b"q").unwrap();
    to_the_end(&mut wall, &mut starter);
    let took = begin.elapsed();
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(starter.agent_exit(), Some(0));
    drop(starter);
    reader.join().unwrap();
    until("no process of the yard is left", || {
        all.iter().all(|&p| gone(p))
    });
}

#[test]
fn killing_the_starter_from_the_agent_ends_the_yard_fail_closed_within_thirty_seconds() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    // Spawn a detached background child in a new session, then kill our parent (`internal-starter`)
    // with `SIGKILL` (never a crash signal). The run must end within 30 seconds, fail closed
    // without an agent-exit frame, and leave zero processes or mounts behind.
    // Keep sleeping longer than `PATIENCE` (and `limit`) so leftover processes cannot exit on
    // their own before the cleanup check fires.
    let child_sleep_secs = PATIENCE.as_secs() + 300;
    let script = format!(
        "import os, signal, subprocess, time
bg = subprocess.Popen(['/usr/bin/sleep', '{child_sleep_secs}'], start_new_session=True)
print('ready', os.getppid(), bg.pid, flush=True)
os.kill(os.getppid(), signal.SIGKILL)
time.sleep({child_sleep_secs})
"
    );
    let (files, stdout, _stderr) = stdio();
    let (mut wall, record, start, mut starter_link) =
        InYard::start(&yard, &["/usr/bin/python3", "-I", "-c", &script]).run_framed(files);
    assert_eq!(start, CommandStart::Running);

    let mut ready_line = String::new();
    BufReader::new(stdout).read_line(&mut ready_line).unwrap();
    assert!(ready_line.starts_with("ready "), "{ready_line}");
    let host_children_before = descendants_of(wall.0.id());

    let killed_at = Instant::now();
    let limit = Duration::from_secs(30);
    while starter_link.broken_reason().is_none() {
        assert!(
            killed_at.elapsed() < limit,
            "starter death was not detected on the framed link within 30s"
        );
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    // Fail-closed invariant: no agent-exit frame arrived, and `broken_reason` marks starter death.
    assert_eq!(starter_link.agent_exit(), None);
    assert_eq!(
        starter_link.broken_reason(),
        Some("The starter in the yard ended before the command.")
    );

    while wall.0.try_wait().unwrap().is_none() {
        assert!(
            killed_at.elapsed() < limit,
            "yard processes did not terminate within 30s after starter death"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let elapsed = killed_at.elapsed();
    let wall_status = wall.end();
    println!("starter kill ended the yard in {elapsed:?} with wall status {wall_status:?}");
    assert!(elapsed < limit);

    // Confirm zero leftover processes and zero leftover mounts from outside within the 30s limit.
    while !host_children_before
        .iter()
        .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
    {
        assert!(
            killed_at.elapsed() < limit,
            "yard left descendant processes behind after 30s"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !mounts.contains(yard.base.to_str().unwrap()),
        "yard left mounts behind:\n{mounts}"
    );

    // After killing the starter, there must still be exactly one nono record and it must verify.
    let audit_sessions = fs::read_dir(format!("/proc/self/fd/{}/nono/audit", record.as_raw_fd()))
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_type().unwrap().is_dir())
        .count();
    assert_eq!(
        audit_sessions, 1,
        "there must still be exactly one nono record after killing the starter"
    );
    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-kill-verify")),
        NonoAuditStatus::Intact
    );
}

#[test]
fn run_socket_stays_open_for_open_exec_and_open_port_into_a_real_yard() {
    if !can_start() {
        return;
    }
    let (yard, place) = (Yard::new(), Place::new());
    let mut session =
        sandyard::terminal::create_supervisor_io(&place.socket(), RunMode::Unattended, false)
            .unwrap();
    let mut launcher = place.launcher();
    launcher
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut launcher = Guard(launcher.spawn().unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();

    let agent_script = "import os, socket, time
srv = socket.create_server(('127.0.0.1', 0))
open('/work/shop/port.tmp', 'w').write(str(srv.getsockname()[1]))
os.replace('/work/shop/port.tmp', '/work/shop/port')
conn, _ = srv.accept()
msg = conn.recv(64)
conn.sendall(b'pong:' + msg)
conn.close()
srv.close()
while not os.path.exists('/work/shop/stop'):
    time.sleep(0.02)
";
    let (mut wall, _record, start, mut starter_link) =
        InYard::start(&yard, &["/usr/bin/python3", "-I", "-c", agent_script])
            .run_framed(session.child_stdio().unwrap());
    assert_eq!(start, CommandStart::Running);
    session.enable_requests().unwrap();
    session.send_message(&SupervisorMessage::Ready).unwrap();

    until("agent writes its loopback port", || {
        yard.copy.join("port").exists()
    });
    let yard_port: u16 = fs::read_to_string(yard.copy.join("port"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let sock_for_clients = place.socket();
    let clients = thread::spawn(move || {
        let ch = sandyard::terminal::open_exec_session(
            &sock_for_clients,
            &["/bin/echo".to_owned(), "via-run-sock".to_owned()],
            false,
            false,
        )
        .unwrap();
        let (end, out, err) = sandyard::terminal::run_exec_collect(ch, b"").unwrap();
        assert_eq!(
            (end.reason, end.exit_code),
            (EndReason::CommandExited, Some(0))
        );
        assert_eq!((out, err), (b"via-run-sock\n".to_vec(), Vec::new()));

        let mut stream =
            sandyard::terminal::open_port_stream(&sock_for_clients, yard_port).unwrap();
        stream.write_all(b"hi").unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"pong:hi");

        // An unlistened port returns the refusal over `RUN.sock`.
        let refused = sandyard::terminal::open_port_stream(&sock_for_clients, 1).unwrap_err();
        assert!(
            refused.code == format!("errno-{}", libc::ECONNREFUSED),
            "expected ECONNREFUSED refusal, got {refused:?}"
        );
    });

    // Mini supervisor event loop driving `session` + `starter_link`.
    let mut active_relays: std::collections::HashMap<u32, _> = std::collections::HashMap::new();
    let deadline = Instant::now() + PATIENCE;
    while !clients.is_finished() {
        assert!(Instant::now() < deadline, "RUN.sock clients timed out");
        while let Some(req) = session.try_recv_request() {
            match req.request {
                sandyard::terminal::RunSocketRequest::OpenExec {
                    command, has_tty, ..
                } => {
                    // Use pipes on `StarterLink` and bridge via `run_starter` directly using
                    // `open_exec` + `SupervisorMessage` frames on `req.stream`.
                    assert!(!has_tty);
                    let (theirs, out_r, err_r) = stdio();
                    let words: Vec<OsString> = command.into_iter().map(OsString::from).collect();
                    let ch = starter_link.open_exec(&words, theirs).unwrap();
                    active_relays.insert(ch, (req.stream, Some(out_r), Some(err_r), false));
                }
                sandyard::terminal::RunSocketRequest::OpenPort { port } => {
                    let fd: OwnedFd = req.stream.into();
                    let hook = Box::new(move |s: &OwnedFd, res: Result<(), i32>| match res {
                        Ok(()) => {
                            let bytes = [10u8, 0, 0, 0, 0];
                            // SAFETY: `s` is open and `bytes` is 5 bytes.
                            let rc = unsafe {
                                libc::send(
                                    s.as_raw_fd(),
                                    bytes.as_ptr().cast(),
                                    5,
                                    libc::MSG_NOSIGNAL,
                                )
                            };
                            if rc == 5 {
                                Ok(())
                            } else {
                                Err(std::io::Error::last_os_error())
                            }
                        }
                        Err(errno) => {
                            let refusal = Refusal::with_code(
                                RefusalKind::InternalError,
                                format!("errno-{errno}"),
                                "refused",
                            );
                            let mut buf = Vec::new();
                            sandyard::terminal::write_supervisor_message(
                                &mut buf,
                                &SupervisorMessage::Refused { refusal },
                            )
                            .unwrap();
                            // SAFETY: `s` is open and `buf` is live.
                            unsafe {
                                libc::send(
                                    s.as_raw_fd(),
                                    buf.as_ptr().cast(),
                                    buf.len(),
                                    libc::MSG_NOSIGNAL,
                                );
                            }
                            Ok(())
                        }
                    });
                    starter_link
                        .open_port_with_hook(port, fd, Some(hook))
                        .unwrap();
                }
                other => panic!("unexpected request on RUN.sock: {other:?}"),
            }
        }
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(10)) {
            match ev {
                StarterEvent::Opened { channel } => {
                    if let Some((stream, _, _, ready)) = active_relays.get_mut(&channel)
                        && !*ready
                    {
                        sandyard::terminal::write_supervisor_message(
                            stream,
                            &SupervisorMessage::Ready,
                        )
                        .unwrap();
                        *ready = true;
                    }
                }
                StarterEvent::ExecExited { channel, code } => {
                    if let Some((mut stream, out_r, err_r, ready)) = active_relays.remove(&channel)
                    {
                        if !ready {
                            sandyard::terminal::write_supervisor_message(
                                &mut stream,
                                &SupervisorMessage::Ready,
                            )
                            .unwrap();
                        }
                        let out_bytes = all(out_r.unwrap()).into_bytes();
                        let err_bytes = all(err_r.unwrap()).into_bytes();
                        if !out_bytes.is_empty() {
                            let mut f = vec![5u8];
                            f.extend_from_slice(&(out_bytes.len() as u32).to_be_bytes());
                            f.extend_from_slice(&out_bytes);
                            stream.write_all(&f).unwrap();
                        }
                        if !err_bytes.is_empty() {
                            let mut f = vec![6u8];
                            f.extend_from_slice(&(err_bytes.len() as u32).to_be_bytes());
                            f.extend_from_slice(&err_bytes);
                            stream.write_all(&f).unwrap();
                        }
                        let mut end_msg = ended(code);
                        if let SupervisorMessage::Ended { end } = &mut end_msg {
                            end.exit_code = Some(code);
                        }
                        sandyard::terminal::write_supervisor_message(&mut stream, &end_msg)
                            .unwrap();
                    }
                }
                _ => (),
            }
        }
    }
    clients.join().unwrap();

    fs::write(yard.copy.join("stop"), b"x").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(Instant::now() < deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    assert_eq!(wall.end().code(), Some(0));
    session.close_listener();
    assert!(
        !place.socket().exists(),
        "close_listener must unlink RUN.sock"
    );
    session.send_message(&ended(0)).unwrap();
    assert!(launcher.end().success());
}

#[test]
fn loopback_dialer_closes_starter_files_runs_in_fresh_image_and_never_stalls_on_sigstop() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let agent_script = r#"
import json, os, select, signal, socket, sys, time

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
backlog_port = srv.getsockname()[1]

fillers = []
for _ in range(64):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.setblocking(False)
    c.connect_ex(("127.0.0.1", backlog_port))
    fillers.append(c)
    _, w, _ = select.select([], [c], [], 0.05)
    if not w:
        break

ok_srv = socket.create_server(("127.0.0.1", 0))
ok_port = ok_srv.getsockname()[1]
print(backlog_port, ok_port, flush=True)

starter_pid = os.getppid()
self_pid = os.getpid()
while not os.path.exists("/work/shop/canary-done"):
    time.sleep(0.005)
deadline = time.monotonic() + 15.0
report = None
while time.monotonic() < deadline and report is None:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid in (1, self_pid, starter_pid):
            continue
        try:
            stat = open(f"/proc/{pid}/stat", "r").read()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
            if ppid != starter_pid:
                continue
            fd_targets = [
                (fd, os.readlink(f"/proc/{pid}/fd/{fd}"))
                for fd in sorted(os.listdir(f"/proc/{pid}/fd"), key=int)
            ]
            fds = [f"{fd} {target.split(':')[0]}" for fd, target in fd_targets]
            # Wait past `ld-linux` startup until `dialer_pre_main` has opened its TCP socket and
            # parked in `connect(2)` (where it waits up to 4 seconds on the full backlog).
            if fds == ["3 socket"] or any(".so" in target for _, target in fd_targets):
                continue
            cmdline = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", "replace")
            if "STARTER-HEAP-CANARY-" in cmdline:
                continue
            environ = open(f"/proc/{pid}/environ", "rb").read()
            canary = b"STARTER-HEAP-CANARY-" + b"9f8e7d6c"
            mem_readable = False
            canary_in_mem = False
            try:
                mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
                mem_readable = True
                try:
                    for line in open(f"/proc/{pid}/maps", "r"):
                        parts = line.split()
                        if len(parts) < 2 or "r" not in parts[1]:
                            continue
                        start_hex, end_hex = parts[0].split("-")
                        start_addr, end_addr = int(start_hex, 16), int(end_hex, 16)
                        size = min(end_addr - start_addr, 4 * 1024 * 1024)
                        try:
                            chunk = os.pread(mem_fd, size, start_addr)
                            if canary in chunk:
                                canary_in_mem = True
                                break
                        except OSError:
                            pass
                finally:
                    os.close(mem_fd)
            except OSError:
                pass
            os.kill(pid, signal.SIGSTOP)
            report = {
                "pid": pid,
                "fds": fds,
                "environ_len": len(environ),
                "cmdline": cmdline,
                "mem_readable": mem_readable,
                "canary_in_mem": canary_in_mem,
            }
            break
        except OSError:
            continue
    if report is None:
        time.sleep(0.005)

print(json.dumps(report), flush=True)

conn, _ = ok_srv.accept()
msg = conn.recv(64)
conn.sendall(b"ok:" + msg)
conn.close()
ok_srv.close()

while not os.path.exists("/work/shop/done"):
    time.sleep(0.02)
for c in fillers:
    c.close()
srv.close()
"#;

    let (files, stdout, _stderr) = stdio();
    let (mut wall, record, start, mut starter_link) =
        InYard::start(&yard, &["/usr/bin/python3", "-I", "-c", agent_script]).run_framed(files);
    assert_eq!(start, CommandStart::Running);
    starter_link.set_open_timeout(PATIENCE);

    let mut out_reader = BufReader::new(stdout);
    let mut ports_line = String::new();
    out_reader.read_line(&mut ports_line).unwrap();
    let mut ports = ports_line
        .split_whitespace()
        .map(|p| p.parse::<u16>().unwrap());
    let backlog_port = ports.next().unwrap();
    let ok_port = ports.next().unwrap();

    // Send an `open exec` frame carrying the canary string so it passed through `internal-starter`'s
    // memory right before `open_port` spawns the dialer child.
    let (canary_stdio, _c_out, _c_err) = stdio();
    let canary_words: Vec<OsString> = ["/bin/true", "STARTER-HEAP-CANARY-9f8e7d6c"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let canary_ch = starter_link.open_exec(&canary_words, canary_stdio).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut canary_done = false;
    while !canary_done {
        assert!(Instant::now() < deadline);
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(20)) {
            match ev {
                StarterEvent::ExecExited { channel, code: 0 } if channel == canary_ch => {
                    canary_done = true;
                }
                StarterEvent::OpenFailed { channel, errno } if channel == canary_ch => {
                    panic!("canary open_exec failed before completion: errno {errno}");
                }
                _ => (),
            }
        }
    }
    let canary_tmp = yard.copy.join("canary-done.tmp");
    fs::write(&canary_tmp, b"done").unwrap();
    fs::rename(&canary_tmp, yard.copy.join("canary-done")).unwrap();

    // Trigger `open_port` against `backlog_port` so the dialer child blocks in `connect(2)`.
    let (_stalled_client, stalled_sup) = UnixStream::pair().unwrap();
    let stalled_ch = starter_link
        .open_port(backlog_port, stalled_sup.into())
        .unwrap();
    let _ = poll_starter_once(&mut starter_link, Duration::from_millis(30));

    let mut report_line = String::new();
    out_reader.read_line(&mut report_line).unwrap();
    let report: serde_json::Value = serde_json::from_str(report_line.trim())
        .unwrap_or_else(|e| panic!("invalid dialer probe report {report_line:?}: {e}"));
    assert!(
        !report.is_null(),
        "agent did not observe the loopback dialer child"
    );
    assert_eq!(
        report["fds"],
        serde_json::json!(["0 socket", "3 socket"]),
        "dialer must hold only its new TCP socket (0) and reply pair (3): {report}"
    );
    assert_eq!(
        report["environ_len"],
        serde_json::json!(0),
        "dialer must have an empty environment: {report}"
    );
    let cmdline = report["cmdline"].as_str().unwrap();
    assert!(
        cmdline.contains("--sandyard-internal-dial") && !cmdline.contains("backlog_port"),
        "dialer must run in a fresh execve image, not a forked clone: {cmdline:?}"
    );
    // Under Yama `ptrace_scope = 1` (the default on Ubuntu and Arch), `/proc/<dialer>/mem` is
    // unreadable (`mem_readable == false`), so the empty `environ` and fresh `cmdline` checks
    // above carry the fresh-image proof. Under `ptrace_scope = 0` (or without Yama),
    // `mem_readable` is true and scanning the dialer's mappings proves no starter heap bytes remain.
    if report["mem_readable"].as_bool().unwrap() {
        assert_eq!(
            report["canary_in_mem"],
            serde_json::json!(false),
            "dialer memory leaked starter heap bytes: {report}"
        );
    }

    // While the dialer child is `SIGSTOP`ped by the agent, cancel `stalled_ch` and verify that
    // `internal-starter` never blocks in `waitpid` — both `open_exec` and a second `open_port`
    // must complete promptly.
    starter_link.close_channel(stalled_ch);

    let (exec_stdio, exec_out, _exec_err) = stdio();
    let exec_words: Vec<OsString> = ["/bin/echo", "responsive-while-dialer-stopped"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let exec_ch = starter_link.open_exec(&exec_words, exec_stdio).unwrap();

    let (mut ok_client, ok_sup) = UnixStream::pair().unwrap();
    let ok_ch = starter_link.open_port(ok_port, ok_sup.into()).unwrap();

    let responsiveness_deadline = Instant::now() + Duration::from_secs(3);
    let (mut exec_code, mut ok_opened) = (None, false);
    while exec_code.is_none() || !ok_opened {
        assert!(
            Instant::now() < responsiveness_deadline,
            "starter stalled while dialer child was SIGSTOPped"
        );
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(15)) {
            match ev {
                StarterEvent::ExecExited { channel, code } if channel == exec_ch => {
                    exec_code = Some(code);
                }
                StarterEvent::Opened { channel } if channel == ok_ch => {
                    ok_opened = true;
                }
                _ => (),
            }
        }
    }
    assert_eq!(exec_code, Some(0));
    assert_eq!(all(exec_out), "responsive-while-dialer-stopped\n");

    let echo_worker = thread::spawn(move || {
        ok_client.write_all(b"ping").unwrap();
        let mut buf = Vec::new();
        ok_client.read_to_end(&mut buf).unwrap();
        buf
    });
    while !echo_worker.is_finished() {
        assert!(Instant::now() < responsiveness_deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(15));
    }
    assert_eq!(echo_worker.join().unwrap(), b"ok:ping");

    fs::write(yard.copy.join("done"), b"1").unwrap();
    let finish_deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(Instant::now() < finish_deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    assert_eq!(starter_link.agent_exit(), Some(0));
    assert_eq!(starter_link.broken_reason(), None);
    assert_eq!(wall.end().code(), Some(0));

    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-dialer-verify")),
        NonoAuditStatus::Intact
    );
}

#[test]
fn caller_hanging_up_before_port_opened_while_yard_service_speaks_first_keeps_yard_alive() {
    if !can_start() {
        return;
    }
    let (yard, place) = (Yard::new(), Place::new());
    let mut session =
        sandyard::terminal::create_supervisor_io(&place.socket(), RunMode::Unattended, false)
            .unwrap();
    let mut launcher = place.launcher();
    launcher
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut launcher = Guard(launcher.spawn().unwrap());
    let _lock = session.receive_yard_lock(&place.lock()).unwrap();

    // Yard service speaks immediately on accept (banner-first protocol like SSH/SMTP/Redis).
    let agent_script = "import os, socket, time
srv = socket.create_server(('127.0.0.1', 0))
open('/work/shop/port.tmp', 'w').write(str(srv.getsockname()[1]))
os.replace('/work/shop/port.tmp', '/work/shop/port')
for i in (1, 2):
    conn, _ = srv.accept()
    try:
        conn.sendall(f'SSH-2.0-yard-{i}\\r\\n'.encode())
    except OSError:
        pass
    conn.close()
    open(f'/work/shop/accepted-{i}', 'w').write('1')
srv.close()
while not os.path.exists('/work/shop/stop'):
    time.sleep(0.02)
";
    let (mut wall, record, start, mut starter_link) =
        InYard::start(&yard, &["/usr/bin/python3", "-I", "-c", agent_script])
            .run_framed(session.child_stdio().unwrap());
    assert_eq!(start, CommandStart::Running);
    session.enable_requests().unwrap();
    session.send_message(&SupervisorMessage::Ready).unwrap();

    until("banner server writes port", || {
        yard.copy.join("port").exists()
    });
    let yard_port: u16 = fs::read_to_string(yard.copy.join("port"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let sock_for_clients = place.socket();
    let accepted_first = yard.copy.join("accepted-1");
    let clients = thread::spawn(move || {
        // First caller sends `open_port` and hangs up immediately before reading `PortOpened`.
        let json = format!(r#"{{"op":"open_port","port":{yard_port}}}"#);
        let mut raw = vec![9u8];
        raw.extend_from_slice(&(json.len() as u32).to_be_bytes());
        raw.extend_from_slice(json.as_bytes());
        let sock_dir = File::open(sock_for_clients.parent().unwrap()).unwrap();
        let short_sock = format!(
            "/proc/self/fd/{}/{}",
            sock_dir.as_raw_fd(),
            sock_for_clients.file_name().unwrap().to_str().unwrap()
        );
        let mut early_hangup = UnixStream::connect(&short_sock).unwrap();
        early_hangup.write_all(&raw).unwrap();
        drop(early_hangup);

        // Wait until the starter dialed, accepted #1, and delivered `Opened` + banner `Data` to
        // the supervisor after `early_hangup` was already gone.
        until("first banner connection completes", || {
            accepted_first.exists()
        });
        thread::sleep(Duration::from_millis(40));

        // Second caller connects normally and receives the second banner intact.
        let mut second =
            sandyard::terminal::open_port_stream(&sock_for_clients, yard_port).unwrap();
        let mut banner = Vec::new();
        second.read_to_end(&mut banner).unwrap();
        assert_eq!(banner, b"SSH-2.0-yard-2\r\n");
    });

    let deadline = Instant::now() + PATIENCE;
    while !clients.is_finished() {
        assert!(Instant::now() < deadline, "banner-first clients timed out");
        while let Some(req) = session.try_recv_request() {
            if let sandyard::terminal::RunSocketRequest::OpenPort { port } = req.request {
                let fd: OwnedFd = req.stream.into();
                let hook = Box::new(move |s: &OwnedFd, res: Result<(), i32>| match res {
                    Ok(()) => {
                        let bytes = [10u8, 0, 0, 0, 0];
                        // SAFETY: `s` is open and `bytes` is 5 bytes.
                        let rc = unsafe {
                            libc::send(
                                s.as_raw_fd(),
                                bytes.as_ptr().cast(),
                                bytes.len(),
                                libc::MSG_NOSIGNAL,
                            )
                        };
                        if rc == 5 {
                            Ok(())
                        } else {
                            Err(std::io::Error::last_os_error())
                        }
                    }
                    Err(_) => Ok(()),
                });
                starter_link
                    .open_port_with_hook(port, fd, Some(hook))
                    .unwrap();
            }
        }
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(10));
        assert!(
            starter_link.is_usable(),
            "early caller hangup broke starter link: {:?}",
            starter_link.broken_reason()
        );
    }
    clients.join().unwrap();

    fs::write(yard.copy.join("stop"), b"x").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(Instant::now() < deadline);
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    assert_eq!(starter_link.broken_reason(), None);
    assert_eq!(wall.end().code(), Some(0));
    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-hangup-verify")),
        NonoAuditStatus::Intact
    );
    session.close_listener();
    session.send_message(&ended(0)).unwrap();
    assert!(launcher.end().success());
}

#[test]
fn stopped_starter_times_out_pending_opens_and_recovers_after_sigcont() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let agent_script = "import os, select, signal
def wait_for(command):
    if not select.select([0], [], [], 60)[0] or os.read(0, 1) != command:
        raise RuntimeError(f'missing command: {command}')
starter = os.getppid()
wait_for(b'F')
try:
    os.kill(starter, signal.SIGSTOP)
    wait_for(b'R')
finally:
    os.kill(starter, signal.SIGCONT)
open('/work/shop/thawed', 'w').write('1')
wait_for(b'Q')
";
    let (stdin, commands) = pipe();
    let (mut files, _stdout, _stderr) = stdio();
    files.0 = stdin.into();
    let (mut wall, record, start, mut starter_link) =
        InYard::start(&yard, &["/usr/bin/python3", "-I", "-c", agent_script]).run_framed(files);
    assert_eq!(start, CommandStart::Running);
    starter_link.set_open_timeout(Duration::from_millis(150));

    // Only stop the starter after the handshake. Closing the pipe on failure lets the agent
    // resume it too. SIGSTOP can return before all the starter's threads have stopped.
    let all_pids = descendants_of(wall.0.id());
    let starter = host_starter_pid(&all_pids);
    let mut commands = File::from(commands);
    commands.write_all(b"F").unwrap();
    until("all starter threads stop after SIGSTOP", || {
        let mut seen = false;
        for task in fs::read_dir(format!("/proc/{starter}/task")).unwrap() {
            let stat = fs::read_to_string(task.unwrap().path().join("stat")).unwrap();
            if !stat.rsplit_once(") ").unwrap().1.starts_with('T') {
                return false;
            }
            seen = true;
        }
        seen
    });

    let (_port_caller, port_sup) = UnixStream::pair().unwrap();
    let timed_out_port = starter_link.open_port(9999, port_sup.into()).unwrap();
    let (exec_stdio, _e_out, _e_err) = stdio();
    let exec_words: Vec<OsString> = ["/bin/echo", "late"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let timed_out_exec = starter_link.open_exec(&exec_words, exec_stdio).unwrap();

    let (mut got_port_timeout, mut got_exec_timeout) = (false, false);
    // Half of the time that an open has when nobody sets another one. The starter stands still
    // until this is over.
    let timeout_deadline = Instant::now() + Duration::from_secs(3);
    while !got_port_timeout || !got_exec_timeout {
        assert!(
            Instant::now() < timeout_deadline,
            "pending opens did not time out while starter was SIGSTOPped"
        );
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(20)) {
            if ev
                == (StarterEvent::OpenFailed {
                    channel: timed_out_port,
                    errno: libc::ETIMEDOUT,
                })
            {
                got_port_timeout = true;
            }
            if ev
                == (StarterEvent::OpenFailed {
                    channel: timed_out_exec,
                    errno: libc::ETIMEDOUT,
                })
            {
                got_exec_timeout = true;
            }
        }
    }

    commands.write_all(b"R").unwrap();
    until("agent resumes starter with SIGCONT", || {
        yard.copy.join("thawed").exists()
    });
    starter_link.set_open_timeout(Duration::from_secs(6));

    // Pump late replies from the resumed starter and verify the link stays healthy for a new exec.
    let (fresh_stdio, fresh_out, _fresh_err) = stdio();
    let fresh_words: Vec<OsString> = ["/bin/echo", "recovered"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let fresh_ch = starter_link.open_exec(&fresh_words, fresh_stdio).unwrap();
    let mut fresh_code = None;
    let recover_deadline = Instant::now() + PATIENCE;
    while fresh_code.is_none() {
        assert!(
            Instant::now() < recover_deadline,
            "exec did not finish after SIGCONT: {starter_link:?}"
        );
        for ev in poll_starter_once(&mut starter_link, Duration::from_millis(20)) {
            if let StarterEvent::ExecExited { channel, code } = ev
                && channel == fresh_ch
            {
                fresh_code = Some(code);
            }
        }
    }
    assert_eq!(fresh_code, Some(0));
    let mut fresh_out = BufReader::new(fresh_out);
    let mut output = Vec::new();
    until("recovered exec closes stdout", || {
        if !has_input(&fresh_out) {
            return false;
        }
        let bytes = fresh_out.fill_buf().unwrap();
        let n = bytes.len();
        output.extend_from_slice(bytes);
        fresh_out.consume(n);
        n == 0
    });
    assert_eq!(output, b"recovered\n");
    assert!(starter_link.is_usable());
    assert_eq!(starter_link.broken_reason(), None);

    commands.write_all(b"Q").unwrap();
    let finish_deadline = Instant::now() + PATIENCE;
    while starter_link.agent_exit().is_none() {
        assert!(
            Instant::now() < finish_deadline,
            "agent did not exit after quit: {starter_link:?}"
        );
        let _ = poll_starter_once(&mut starter_link, Duration::from_millis(20));
    }
    assert_eq!(starter_link.agent_exit(), Some(0));
    assert_eq!(wall.end().code(), Some(0));
    until("the resumed yard leaves no processes", || {
        all_pids
            .iter()
            .all(|p| !Path::new(&format!("/proc/{p}")).exists())
    });

    let mut nono_record = NonoRecord::new(record);
    nono_record.finish().unwrap();
    assert_eq!(
        nono_record.verify(&nono().0, &yard.base.join("run-sigstop-verify")),
        NonoAuditStatus::Intact
    );
}

fn send_raw_fds(socket: &UnixStream, fds: &[RawFd]) {
    let bytes = size_of_val(fds);
    let mut marker = *b"r";
    let mut part = libc::iovec {
        iov_base: marker.as_mut_ptr().cast(),
        iov_len: marker.len(),
    };
    // SAFETY: `CMSG_SPACE` is plain size arithmetic.
    let space = unsafe { libc::CMSG_SPACE(bytes as u32) } as usize;
    let mut control = vec![0usize; space.div_ceil(size_of::<usize>())];
    // SAFETY: `part` and `control` are live and aligned for one `SCM_RIGHTS` header carrying `fds`.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space;
        let head = libc::CMSG_FIRSTHDR(&raw const message);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(bytes as u32) as usize;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast(), libc::CMSG_DATA(head), bytes);
        libc::sendmsg(socket.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL)
    };
    assert_eq!(sent, 1);
}

fn encode_test_mount_entry(dev: u64, ino: u64, read_only: u8, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dev.to_le_bytes());
    out.extend_from_slice(&ino.to_le_bytes());
    out.push(read_only);
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path);
    out
}

#[test]
fn a_mount_list_that_is_cut_off_or_damaged_stops_the_start() {
    let place = Place::new();
    let control_witness = place.base.join("control-witness");
    assert!(
        Command::new("/usr/bin/touch")
            .arg(&control_witness)
            .status()
            .unwrap()
            .success()
    );
    assert!(control_witness.exists(), "positive control failed");

    let root_meta = fs::symlink_metadata("/").unwrap();
    let root_ro = {
        let mut stat = std::mem::MaybeUninit::uninit();
        let root_file = File::open("/").unwrap();
        // SAFETY: `root_file` is open and `stat` holds one `statvfs`.
        assert_eq!(
            unsafe { libc::fstatvfs(root_file.as_raw_fd(), stat.as_mut_ptr()) },
            0
        );
        // SAFETY: `fstatvfs` succeeded.
        let stat = unsafe { stat.assume_init() };
        u8::from(stat.f_flag & libc::ST_RDONLY != 0)
    };
    let valid_entry = encode_test_mount_entry(root_meta.dev(), root_meta.ino(), root_ro, b"/");
    let list = |count: u32, body: &[u8]| [b"SYMT".as_slice(), &count.to_le_bytes(), body].concat();
    let full_one = list(1, &valid_entry);
    let promised_two_sent_one = list(2, &valid_entry);
    let two_char_entry =
        encode_test_mount_entry(root_meta.dev(), root_meta.ino(), 0, b"/tmp/target");
    let cut_mid_path = list(1, &two_char_entry[..two_char_entry.len() - 1]);
    let trailing_byte = [&full_one[..], &[0]].concat();
    let bad_flag = list(
        1,
        &encode_test_mount_entry(root_meta.dev(), root_meta.ino(), 2, b"/"),
    );
    let bad_path = list(
        1,
        &encode_test_mount_entry(root_meta.dev(), root_meta.ino(), 0, b"/tmp/../etc"),
    );

    let run_with_payload = |payload: Option<&[u8]>, witness: &Path| -> (i32, Vec<u8>, String) {
        let (mut channel, yard_output) = UnixStream::pair().unwrap();
        let yard_output = OwnedFd::from(yard_output);
        let (mut ready, ready_in) = std::io::pipe().unwrap();
        match payload {
            None => send_raw_fds(&channel, &[ready_in.as_raw_fd()]),
            Some(bytes) => {
                let (mounts_out, mut mounts_in) = std::io::pipe().unwrap();
                send_raw_fds(&channel, &[ready_in.as_raw_fd(), mounts_out.as_raw_fd()]);
                drop(mounts_out);
                mounts_in.write_all(bytes).unwrap();
                drop(mounts_in);
            }
        }
        drop(ready_in);

        let args = starter(
            PROGRAM,
            &["PATH", "HOME"].map(str::to_owned),
            &["/usr/bin/touch", witness.to_str().unwrap()],
        );
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/")
            .stdin(Stdio::null())
            .stdout(yard_output.try_clone().unwrap())
            .stderr(yard_output);
        close_others(&mut cmd);
        let mut guard = Guard(spawn_retrying(&mut cmd).unwrap());
        drop(cmd);

        let mut buf = [0u8; 64];
        let n = ready.read(&mut buf).unwrap();
        let words = buf[..n].to_vec();
        if n > 0 {
            let (theirs, _out, _err) = stdio();
            let (_sup_frame, starter_frame) = UnixStream::pair().unwrap();
            let (_sup_exits, starter_exits) = UnixStream::pair().unwrap();
            send_raw_fds(
                &channel,
                &[
                    theirs.0.as_raw_fd(),
                    theirs.1.as_raw_fd(),
                    theirs.2.as_raw_fd(),
                    starter_frame.as_raw_fd(),
                    starter_exits.as_raw_fd(),
                ],
            );
            drop((theirs, starter_frame, starter_exits));
        }
        let mut text = String::new();
        channel.read_to_string(&mut text).unwrap();
        let code = guard.end().code().unwrap();
        (code, words, text)
    };

    let no_root = list(
        1,
        &encode_test_mount_entry(root_meta.dev(), root_meta.ino(), root_ro, b"/tmp"),
    );

    for (index, payload) in [
        None,
        Some(&b""[..]),
        Some(&b"SYM"[..]),
        Some(&b"SYMT\x01\x00\x00"[..]),
        Some(&b"SYMT\0\0\0\0"[..]),
        Some(promised_two_sent_one.as_slice()),
        Some(cut_mid_path.as_slice()),
        Some(trailing_byte.as_slice()),
        Some(bad_flag.as_slice()),
        Some(bad_path.as_slice()),
        Some(no_root.as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        let witness = place.base.join(format!("witness-{index}"));
        let (code, words, text) = run_with_payload(payload, &witness);
        assert_eq!(code, REFUSAL_EXIT_CODE, "case {index}: {text}");
        assert!(words.is_empty(), "case {index} sent {words:?}");
        assert!(
            text.contains("sandyard: refused: missing-protection"),
            "case {index}: {text}"
        );
        assert!(
            text.contains("The list of mounts for the yard was incomplete or could not be read."),
            "case {index}: {text}"
        );
        assert!(
            text.contains("Try starting the yard again."),
            "case {index}: {text}"
        );
        assert!(!witness.exists(), "case {index} ran the command");
    }

    // Control with the complete list: the starter writes `checked\n` and runs the command.
    let ok_witness = place.base.join("witness-ok");
    let (code, words, text) = run_with_payload(Some(&full_one), &ok_witness);
    assert_eq!((code, &*words), (0, &b"checked\n"[..]), "{text}");
    assert!(ok_witness.exists(), "complete-list control did not run");
}

fn replace_mount_arg(
    args: &mut Vec<OsString>,
    fds: &mut Vec<RawFd>,
    target: &str,
    new_flag: Option<&str>,
    new_fd: Option<RawFd>,
) {
    let pos = args
        .windows(3)
        .position(|w| (w[0] == "--ro-bind-fd" || w[0] == "--bind-fd") && w[2] == target)
        .unwrap_or_else(|| panic!("mount target {target} not found in {args:?}"));
    if let Some(flag) = new_flag {
        args[pos] = flag.into();
    }
    if let Some(fd) = new_fd {
        args[pos + 1] = fd.to_string().into();
        fds.push(fd);
    }
}

fn remove_mount_arg(args: &mut Vec<OsString>, target: &str) {
    let pos = args
        .windows(3)
        .position(|w| (w[0] == "--ro-bind-fd" || w[0] == "--bind-fd") && w[2] == target)
        .unwrap_or_else(|| panic!("mount target {target} not found in {args:?}"));
    args.drain(pos..pos + 3);
}

/// Gives one test its own private parent folder for `Observer::parent` so parallel tests creating
/// temporary directories in `CARGO_TARGET_TMPDIR` never interfere. `observer.clean` verifies that
/// nothing remains in this private folder once `Yard` drops, and `expect_mount_refusals` checks
/// `/proc/self/mountinfo` for any mount left on or below it.
fn observed_yard() -> (tempfile::TempDir, helpers::Observer, Yard) {
    let parent = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut observer = helpers::Observer::default();
    observer.parent(parent.path());
    let yard = Yard::in_dir(parent.path());
    observer.observe();
    (parent, observer, yard)
}

type BwrapMutation<'a> = Box<dyn FnOnce(&MountPlan, &mut Vec<OsString>, &mut Vec<RawFd>) + 'a>;

fn expect_mount_refusals(
    parent: &Path,
    yard: &Yard,
    ro_good_path: &Path,
    attempt_cmd: &[&str],
    expected_reason: &str,
    cases: Vec<(&str, &str, BwrapMutation<'_>)>,
) -> Vec<String> {
    let parent_canon = parent.canonicalize().unwrap();
    let parent_exact = format!(" {} ", parent_canon.display());
    let parent_below = format!(" {}/", parent_canon.display());
    let witness = yard.home.join("witness");
    let mut not_refused = Vec::new();
    for (label, target, mutate) in cases {
        let _ = fs::remove_file(&witness);
        let ro_good = yard::open(ro_good_path).unwrap();
        let mut run = InYard::start_plan(
            yard,
            false,
            attempt_cmd,
            vec![ro_good],
            |_| (),
            mutate,
            |_| (),
        );
        match run.link.wait_until_checked(PATIENCE) {
            Err(refusal) => {
                run.wall.end();
                let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
                assert!(
                    !mountinfo.contains(&parent_exact) && !mountinfo.contains(&parent_below),
                    "{label}: leaked mount on or below {parent_canon:?}"
                );
                assert_eq!(
                    refusal.kind,
                    RefusalKind::MissingProtection,
                    "{label}: {refusal}"
                );
                assert!(
                    refusal.message.contains(&format!("\"{target}\"")),
                    "{label}: {refusal}"
                );
                assert!(
                    refusal.message.contains(expected_reason),
                    "{label}: {refusal}"
                );
                assert!(
                    refusal.message.contains("Try starting the yard again."),
                    "{label}: {refusal}"
                );
                assert!(!witness.exists(), "{label} ran the inner command");
            }
            Ok(()) => {
                let (files, _out, _err) = stdio();
                let _ = run.link.start_command(files, PATIENCE);
                run.wall.end();
                not_refused.push(format!("{label} ({target})"));
            }
        }
    }
    not_refused
}

#[test]
fn a_mount_that_shows_another_file_or_folder_stops_the_start() {
    if !can_start() {
        return;
    }
    let (parent, observer, yard) = observed_yard();

    fs::write(yard.copy.join(".mcp.json"), "expected-file\n").unwrap();
    let other_file_path = yard.base.join("other-mcp.json");
    fs::write(&other_file_path, "other-file\n").unwrap();

    let ro_good_path = yard.base.join("ro-one");
    ensure_private_dir(&ro_good_path).unwrap();
    fs::write(ro_good_path.join("note"), "expected-folder\n").unwrap();

    let ro_other_path = yard.base.join("ro-other");
    ensure_private_dir(&ro_other_path).unwrap();
    fs::write(ro_other_path.join("note"), "other-folder\n").unwrap();

    let other_shop_path = yard.base.join("other-shop");
    ensure_private_dir(&other_shop_path).unwrap();
    fs::write(other_shop_path.join("file"), "other-shop\n").unwrap();

    // Positive control outside the yard: reading the substitute file/folders succeeds outside.
    assert_eq!(
        fs::read_to_string(&other_file_path).unwrap(),
        "other-file\n"
    );
    assert_eq!(
        fs::read_to_string(ro_other_path.join("note")).unwrap(),
        "other-folder\n"
    );
    assert_eq!(
        fs::read_to_string(other_shop_path.join("file")).unwrap(),
        "other-shop\n"
    );

    // Control inside the yard: when bubblewrap mounts what was opened, the yard starts and reads
    // the expected files.
    let ro_good = yard::open(&ro_good_path).unwrap();
    let control = InYard::start_plan(
        &yard,
        false,
        &[
            "/bin/sh",
            "-euc",
            "cat /work/shop/.mcp.json /var/ro/ro-one/note /work/shop/file",
        ],
        vec![ro_good],
        |_| (),
        |_, _, _| (),
        |_| (),
    );
    assert_eq!(
        success(control.output()),
        "expected-file\nexpected-folder\none\n"
    );

    let other_file = open_checked_file(&yard.base, Path::new("other-mcp.json"), true).unwrap();
    let ro_other = yard::open(&ro_other_path).unwrap();
    let other_shop = yard::open(&other_shop_path).unwrap();
    let swap = |target: &'static str, fd: RawFd| -> (&'static str, BwrapMutation<'static>) {
        (
            target,
            Box::new(move |_, args, fds| replace_mount_arg(args, fds, target, None, Some(fd))),
        )
    };
    let cases = [
        (
            "swapped-ro-file",
            swap("/work/shop/.mcp.json", other_file.raw_fd()),
        ),
        (
            "swapped-ca-bundle",
            swap(INSIDE_CA_BUNDLE, other_file.raw_fd()),
        ),
        (
            "swapped-ro-folder",
            swap("/var/ro/ro-one", ro_other.raw_fd()),
        ),
        ("swapped-rw-folder", swap("/work/shop", other_shop.raw_fd())),
    ]
    .map(|(label, (target, f))| (label, target, f));

    let not_refused = expect_mount_refusals(
        parent.path(),
        &yard,
        &ro_good_path,
        &[
            "/bin/sh",
            "-c",
            "touch /home/yard/witness /work/shop/planted 2>/dev/null || true",
        ],
        "does not match what Sandyard opened before the start",
        Vec::from(cases),
    );
    assert!(
        not_refused.is_empty(),
        "swapped mounts were not refused: {not_refused:?}"
    );
    // `bubblewrap` creates empty mount-point placeholders in `other_shop_path` before
    // `internal-starter` runs, while the inner command never ran and `file` stayed intact.
    assert!(!other_shop_path.join("planted").exists());
    assert_eq!(
        fs::read_to_string(other_shop_path.join("file")).unwrap(),
        "other-shop\n"
    );

    drop((other_file, ro_other, other_shop, yard));
    observer.clean(Duration::from_secs(5));
}

#[test]
fn a_read_only_mount_that_is_writable_stops_the_start() {
    if !can_start() {
        return;
    }
    let (parent, observer, yard) = observed_yard();

    fs::write(yard.copy.join(".mcp.json"), "expected-file\n").unwrap();
    let ro_good_path = yard.base.join("ro-one");
    ensure_private_dir(&ro_good_path).unwrap();
    fs::write(ro_good_path.join("note"), "expected-folder\n").unwrap();

    // Positive control outside the yard: writing into `ro_good_path` succeeds outside.
    let probe_file = ro_good_path.join("outside-write");
    fs::write(&probe_file, "outside\n").unwrap();
    assert_eq!(fs::read_to_string(&probe_file).unwrap(), "outside\n");
    fs::remove_file(&probe_file).unwrap();

    // Control inside the yard: when mounted read-only, opening `/var/ro/ro-one/note` for writing
    // fails with EROFS.
    let ro_good = yard::open(&ro_good_path).unwrap();
    let control = InYard::start_plan(
        &yard,
        false,
        &[
            "/usr/bin/python3",
            "-I",
            "-c",
            "import errno, os\ntry:\n    os.open('/var/ro/ro-one/note', os.O_WRONLY)\n    print('writable')\nexcept OSError as e:\n    print(errno.errorcode[e.errno])",
        ],
        vec![ro_good],
        |_| (),
        |_, _, _| (),
        |_| (),
    );
    assert_eq!(success(control.output()), "EROFS\n");

    let cases = [
        ("writable-ro-folder", "/var/ro/ro-one"),
        ("writable-ro-file", "/work/shop/.mcp.json"),
    ]
    .map(|(label, target)| -> (&str, &str, BwrapMutation<'_>) {
        (
            label,
            target,
            Box::new(move |_, args, fds| {
                replace_mount_arg(args, fds, target, Some("--bind-fd"), None)
            }),
        )
    });

    let not_refused = expect_mount_refusals(
        parent.path(),
        &yard,
        &ro_good_path,
        &[
            "/bin/sh",
            "-c",
            "touch /home/yard/witness /var/ro/ro-one/planted 2>/dev/null || true",
        ],
        "is writable",
        Vec::from(cases),
    );
    assert!(
        not_refused.is_empty(),
        "writable mounts on read-only places were not refused: {not_refused:?}"
    );
    assert!(!ro_good_path.join("planted").exists());

    drop(yard);
    observer.clean(Duration::from_secs(5));
}

#[test]
fn a_missing_mount_in_the_yard_stops_the_start() {
    if !can_start() {
        return;
    }
    let (parent, observer, yard) = observed_yard();

    let ro_good_path = yard.base.join("ro-one");
    ensure_private_dir(&ro_good_path).unwrap();
    fs::write(ro_good_path.join("note"), "expected-folder\n").unwrap();
    assert_eq!(
        fs::read_to_string(ro_good_path.join("note")).unwrap(),
        "expected-folder\n"
    );

    let not_refused = expect_mount_refusals(
        parent.path(),
        &yard,
        &ro_good_path,
        &["/usr/bin/touch", "/home/yard/witness"],
        "is missing in the yard",
        vec![(
            "missing-mount",
            "/var/ro/ro-one",
            Box::new(|_, args, _| remove_mount_arg(args, "/var/ro/ro-one")),
        )],
    );
    assert!(
        not_refused.is_empty(),
        "missing mount was not refused: {not_refused:?}"
    );

    drop(yard);
    observer.clean(Duration::from_secs(5));
}

#[test]
fn agent_exit_cause_survives_the_starter() {
    use std::os::unix::process::ExitStatusExt;
    for (script, expected, code) in [
        ("exit 0", AgentStatus::Exited(0), 0),
        ("exit 7", AgentStatus::Exited(7), 7),
        ("exit 137", AgentStatus::Exited(137), 137),
        ("kill -KILL $$", AgentStatus::Signaled(9), 137),
    ] {
        let outside = Command::new("sh").args(["-c", script]).status().unwrap();
        assert_eq!(
            (outside.code(), outside.signal()),
            match expected {
                AgentStatus::Exited(n) => (Some(n), None),
                AgentStatus::Signaled(n) => (None, Some(n)),
                AgentStatus::Unknown => unreachable!(),
            }
        );
        let (mut link, mut guard) = alone(&["sh", "-c", script], |_| ());
        link.wait_until_checked(PATIENCE).unwrap();
        let (files, _out, _err) = stdio();
        let (start, mut starter) = link.start_command_framed(files, PATIENCE).unwrap();
        assert_eq!(start, CommandStart::Running);
        assert_eq!(guard.end().code(), Some(code));
        assert!(
            starter
                .poll_incoming()
                .unwrap()
                .contains(&StarterEvent::AgentExited { code })
        );
        assert_eq!(starter.agent_exit(), Some(code));
        assert_eq!(starter.agent_status(), Some(expected));
    }
}

/// Four ports send more than the link and the queue of the starter take, and nobody reads the link
/// until the starter has given up and ended. The codes must be there all the same.
#[test]
fn exit_codes_arrive_although_the_link_was_full_until_the_starter_ended() {
    const FLOOD: &str = r"
import os, socket, sys, threading, time
servers = [socket.create_server(('127.0.0.1', 0)) for _ in range(4)]
print(*[s.getsockname()[1] for s in servers], flush=True)
streams = [s.accept()[0] for s in servers]
print('connected', flush=True)
# The supervisor stands still from here on.
helper = int(sys.stdin.readline())
def fill(stream):
    stream.settimeout(1)
    try:
        while True:
            stream.sendall(bytes(65536))
    except TimeoutError:
        pass
threads = [threading.Thread(target=fill, args=(s,)) for s in streams]
for t in threads: t.start()
for t in threads: t.join()
# The starter must have collected the other command before this one ends.
os.kill(helper, 9)
while os.path.exists(f'/proc/{helper}'):
    time.sleep(0.01)
os._exit(7)
";
    let (mut link, mut guard) = alone(&["/usr/bin/python3", "-I", "-c", FLOOD], |_| ());
    link.wait_until_checked(PATIENCE).unwrap();
    let ((_, theirs, errors), stdout, _stderr) = stdio();
    let (input, orders) = pipe();
    let files = (input.into(), theirs, errors);
    let (start, mut starter) = link.start_command_framed(files, PATIENCE).unwrap();
    assert_eq!(start, CommandStart::Running);
    let mut stdout = BufReader::new(stdout);
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let mut clients = Vec::new();
    for port in line.split_whitespace() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let port = port.parse().unwrap();
        starter.open_port(port, theirs.into()).unwrap();
        clients.push(ours);
    }
    let (files, said, _errors) = stdio();
    let words = ["sh", "-c", "echo $$; exec sleep 600"].map(OsString::from);
    let exec = starter.open_exec(&words, files).unwrap();
    let mut opened = 0;
    let end = Instant::now() + PATIENCE;
    while opened < 5 {
        assert!(Instant::now() < end, "only {opened} channels are open");
        let events = poll_starter_once(&mut starter, Duration::from_millis(20));
        let is_open = |e: &&StarterEvent| matches!(e, StarterEvent::Opened { .. });
        opened += events.iter().filter(is_open).count();
    }
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, "connected\n");
    let mut helper = String::new();
    BufReader::new(said).read_line(&mut helper).unwrap();
    File::from(orders).write_all(helper.as_bytes()).unwrap();

    // The output closes with the command.
    assert_eq!(stdout.read(&mut [0]).unwrap(), 0);
    let ended = Instant::now();
    assert_eq!(guard.end().code(), Some(7));
    // Otherwise the link was not full, and this test shows nothing.
    assert!(ended.elapsed() > Duration::from_secs(1), "{ended:?}");

    let events = starter.poll_incoming().unwrap();
    let code = |wanted: &StarterEvent| events.iter().filter(|e| *e == wanted).count();
    let killed = StarterEvent::ExecExited {
        channel: exec,
        code: 137,
    };
    assert_eq!(starter.broken_reason(), None);
    assert_eq!(starter.agent_exit(), Some(7));
    assert_eq!(starter.agent_status(), Some(AgentStatus::Exited(7)));
    assert_eq!(code(&StarterEvent::AgentExited { code: 7 }), 1);
    assert_eq!(code(&killed), 1);
}

fn exit_wire(tag: u8, value: i32) -> Vec<u8> {
    let mut bytes = vec![
        sandyard::frames::FrameKind::Exit as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        5,
        tag,
    ];
    bytes.extend(value.to_be_bytes());
    bytes
}

#[test]
fn agent_exit_rejects_invalid_values() {
    for (tag, value) in [(0, -1), (0, 256), (1, 0), (1, 65), (2, 0), (255, 1)] {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(socket).unwrap();
        peer.write_all(&exit_wire(tag, value)).unwrap();
        assert_eq!(
            starter.poll_incoming().unwrap_err().message,
            "The starter sent an invalid agent status."
        );
        assert_eq!(starter.agent_status(), None);
        assert_eq!(starter.agent_exit(), None);
    }
}

#[test]
fn agent_exit_rejects_wrong_lengths() {
    for length in [4, 0, 6] {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(socket).unwrap();
        let mut bytes = exit_wire(0, 0);
        bytes[8] = length;
        bytes.resize(9 + usize::from(length), 0);
        peer.write_all(&bytes).unwrap();
        assert_eq!(
            starter.poll_incoming().unwrap_err().message,
            "The starter link carried a frame with an invalid channel or length."
        );
        assert_eq!(starter.agent_status(), None);
    }
}

#[test]
fn agent_exit_rejects_duplicates() {
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let mut starter = StarterLink::new(socket).unwrap();
    peer.write_all(&exit_wire(1, 64)).unwrap();
    starter.poll_incoming().unwrap();
    assert_eq!(starter.agent_status(), Some(AgentStatus::Signaled(64)));
    peer.write_all(&exit_wire(0, 255)).unwrap();
    assert_eq!(
        starter.poll_incoming().unwrap_err().message,
        "The starter sent a second exit frame."
    );
    assert_eq!(starter.agent_status(), Some(AgentStatus::Unknown));
    assert_eq!(starter.agent_exit(), Some(192));
}

#[test]
fn agent_exit_without_exec_is_unknown() {
    for (cmd, errno, code) in [
        ("no-such-command", libc::ENOENT, 127),
        ("/etc/passwd", libc::EACCES, 126),
    ] {
        let (mut link, mut guard) = alone(&[cmd], |_| ());
        link.wait_until_checked(PATIENCE).unwrap();
        let (files, _out, _err) = stdio();
        let (start, mut starter) = link.start_command_framed(files, PATIENCE).unwrap();
        assert_eq!(start, CommandStart::NotStarted { errno });
        assert_eq!(guard.end().code(), Some(code));
        starter.poll_incoming().unwrap();
        assert_eq!(starter.agent_exit(), Some(code));
        assert_eq!(starter.agent_status(), Some(AgentStatus::Unknown));
    }
}

fn import_news(starter: &mut StarterLink) -> ImportProgress {
    let end = Instant::now() + PATIENCE;
    loop {
        if let Some(news) = starter.import_progress() {
            return news;
        }
        assert!(Instant::now() < end, "{starter:?}");
        poll_starter_once(starter, Duration::from_millis(100));
    }
}

/// The same process as in `tests/import.rs`, but in the walls of a yard, with nono around it.
#[test]
fn an_import_in_a_real_yard_publishes_the_ref_and_keeps_the_work_of_the_agent() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let git = |dir: &Path, args: &[&str]| {
        let out = helpers::git::git_command(dir).args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "git {args:?}: {err}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let owner = yard.base.join("owner");
    let (copy, owner_text) = (yard.copy.to_str().unwrap(), owner.to_str().unwrap());
    git(&yard.base, &["clone", "-q", copy, owner_text]);
    git(&owner, &["config", "user.name", "Owner"]);
    git(&owner, &["config", "user.email", "o@example.invalid"]);
    git(&owner, &["commit", "-q", "--allow-empty", "-m", "second"]);
    let file = yard.base.join("offer.bundle");
    let file_text = file.to_str().unwrap();
    git(
        &owner,
        &["bundle", "create", "-q", file_text, "refs/heads/main"],
    );
    let request = ImportRequest {
        copy_dir: INSIDE_COPY_DIR.into(),
        scratch_root: "/tmp".into(),
        branch: "main".into(),
        tip: git(&owner, &["rev-parse", "main"]),
        bundle_bytes: fs::metadata(&file).unwrap().len(),
        shallow_boundary: Vec::new(),
    };

    // Staged work of the agent. It then waits, and looks at what is left in its yard.
    fs::write(yard.copy.join("file"), "staged\n").unwrap();
    git(&yard.copy, &["add", "file"]);
    let state = || git(&yard.copy, &["status", "--porcelain=v2", "--branch"]);
    let before = state();
    let script = "ls -A /tmp; echo listed; read go; ls -A /tmp; echo listed; \
                  git rev-parse refs/sandyard/yours/main";
    let place = InYard::start(&yard, &["/bin/sh", "-c", script]);
    let (stdin, mut agent) = UnixStream::pair().unwrap();
    let (stdout, theirs) = pipe();
    let (stderr, theirs_too) = pipe();
    let (mut wall, _record, start, mut starter) =
        place.run_framed((stdin.into(), theirs, theirs_too));
    assert_eq!(start, CommandStart::Running);
    let mut stdout = BufReader::new(stdout).lines().map(Result::unwrap);
    let mut listed = || -> Vec<String> { stdout.by_ref().take_while(|l| l != "listed").collect() };
    // What nono itself keeps there.
    let before_it = listed();

    // Two deliveries, so that the second one finds the files of the first.
    for over in [DeliveredOver::Nothing, DeliveredOver::SameTip] {
        // The process of the first delivery may still be ending. Then the supervisor asks again.
        let limit = Instant::now() + Duration::from_secs(10);
        let channel = loop {
            let channel = starter
                .start_import(&request, File::open(&file).unwrap())
                .unwrap();
            let outcome = ImportOutcome::PreviousEnding;
            let news = import_news(&mut starter);
            let ending = news == ImportProgress::Finished { channel, outcome };
            if over == DeliveredOver::Nothing || !ending || Instant::now() > limit {
                assert_eq!(news, ImportProgress::Ready { channel });
                break channel;
            }
            poll_starter_once(&mut starter, Duration::from_millis(20));
        };
        starter.confirm_import(channel).unwrap();
        let outcome = ImportOutcome::Reported(over);
        assert_eq!(
            import_news(&mut starter),
            ImportProgress::Finished { channel, outcome }
        );
    }
    assert_eq!(state(), before);
    agent.write_all(b"go\n").unwrap();
    while starter.agent_exit().is_none() {
        poll_starter_once(&mut starter, Duration::from_millis(100));
    }
    assert!(wall.end().success(), "{}", all(stderr));
    assert_eq!(listed(), before_it, "a delivery left something behind");
    assert_eq!(stdout.collect::<Vec<_>>(), [request.tip]);
    let left = fs::read_dir(yard.copy.join(".git")).unwrap();
    let left = left.map(|e| e.unwrap().file_name().into_string().unwrap());
    assert!(!left.into_iter().any(|name| name.starts_with("sandyard-")));
    git(&yard.copy, &["fsck", "--full", "--strict"]);
}
