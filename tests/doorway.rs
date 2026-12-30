//! The doorway: the filter belongs to exactly one yard, and nobody else can use it.
//!
//! The yards here are started with the real wall helper, the finished plan of mounts, the real
//! filter and the pinned nono. Ubuntu allows that only with Sandyard's rule, which the workflow
//! `ci.yml` installs. Its step "All tests of the doorway" fails when it finds the word SKIPPED.

mod helpers;
#[path = "../src/bin/sandyard-wall.rs"]
#[allow(dead_code)]
mod program;
#[path = "wall/yard.rs"]
#[allow(dead_code)]
mod yard;

use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::os::unix::thread::JoinHandleExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use helpers::needs::{self, Need};
use helpers::servers::{self, Killed, WAIT, private_network, read_events, until};
use helpers::terminal::read_within;
use sandyard::doorway::*;
use sandyard::filter::{FilterHandle, spawn_filter_program};
use sandyard::folders::open_checked_file;
use sandyard::nono::*;
use sandyard::nono_words::{CLOSE, DOORWAY_PORT, PROGRAM, STARTER};
use sandyard::types::*;
use sandyard::wall::{build_mount_plan, open_root_dir};
use yard::{Yard, can_start_with, skipped};

const DOOR: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, DOORWAY_PORT);
/// Not below `/run/sandyard`, which the command can read.
const PROFILE: &str = "/run/profile.json";
const REFUSED: Option<i32> = Some(125);
/// nono lets this name through in all yards here, and the lists of the filters differ.
const NAME: &str = "shop.example";

// ---------------------------------------------------------------------------
// A yard that is started like the supervisor will do it
// ---------------------------------------------------------------------------

/// Here the tests start the wall helper themselves, not bubblewrap.
fn can_start() -> bool {
    can_start_with(&[Need::BuiltHelper])
}

/// The installed helper, which Ubuntu's rule knows, or the one that Cargo has just built.
fn helper() -> PathBuf {
    let installed = std::env::var_os("SANDYARD_TEST_DOOR");
    installed.map_or_else(|| env!("CARGO_BIN_EXE_sandyard-wall").into(), Into::into)
}

fn run_file(dir: &Path, name: &str, target: &str) -> VerifiedMount {
    let file = open_checked_file(dir, name.as_ref(), true).unwrap();
    VerifiedMount {
        source: CheckedHandle::File(file),
        target: target.into(),
        access: MountAccess::ReadOnly,
    }
}

/// The finished plan, put together like the supervisor will do it. nono itself allows `names`.
fn plan(yard: &Yard, names: &[&str], command: &[&str]) -> MountPlan {
    // It stands for the starter, which is a part of its own: it only starts the command.
    let starter = yard.base.join("starter");
    helpers::write(&starter, "#!/bin/sh\nshift\nexec \"$@\"\n", 0o700);

    let mut rules = EffectiveRules {
        rules: Rules::default(),
        preset: None,
        checksum_sha256: String::new(),
    };
    let server = |name: &&str| AllowedServer {
        host: (*name).to_owned(),
        port: 443,
    };
    rules.rules.allowed_servers = names.iter().map(server).collect();
    // The profile must be a new file, and some tests start the same yard again.
    static NUMBER: AtomicUsize = AtomicUsize::new(0);
    let profile = format!("profile-{}", NUMBER.fetch_add(1, Ordering::Relaxed));
    let variables = ["PATH", "LC_ALL"].map(str::to_owned);
    write_profile(&yard.base.join(&profile), &rules, &variables, false).unwrap();

    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.env = [("PATH", "/usr/local/bin:/usr/bin"), ("LC_ALL", "C")]
        .into_iter()
        .chain(nono_environment())
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    for (name, place) in [(profile.as_str(), PROFILE), ("starter", STARTER[0])] {
        inputs.run_files.push(run_file(&yard.base, name, place));
    }
    // The installed one, which Ubuntu's rule names, or the one of the tests.
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/nono/nono");
    let nono = locate_verified_nono(&[PROGRAM[0].into(), tests]).unwrap();
    let place = place_in_yard(&nono);
    if place != PROGRAM[0] {
        inputs.run_files.push(VerifiedMount {
            source: CheckedHandle::File(nono),
            target: place.into(),
            access: MountAccess::ReadOnly,
        });
    }
    inputs.inner_command = nono_command(place, false, command);
    build_mount_plan(inputs).unwrap()
}

fn nono_command(nono: &str, offline: bool, command: &[&str]) -> Vec<OsString> {
    // As the supervisor and `offline.rs` start it.
    let before = if offline { &CLOSE[..] } else { &STARTER };
    let command: Vec<_> = before.iter().chain(command).map(Into::into).collect();
    let args = build_nono_args(Path::new(PROFILE), offline, &command);
    [vec![nono.into()], args].concat()
}

/// The helper after its start, and what the supervisor holds.
struct Wall {
    process: DoorwayProcess,
    /// The filter's end of the private pair.
    handoff: Option<OwnedFd>,
    /// Output and error output of the yard, also of the helper.
    output: UnixStream,
}

impl Wall {
    fn start(plan: MountPlan) -> Self {
        let (ours, theirs) = create_handoff_socketpair().unwrap();
        let (output, yard) = UnixStream::pair().unwrap();
        let process = spawn_wall_program(&helper(), plan, theirs, yard.into()).unwrap();
        Self {
            process,
            handoff: Some(ours),
            output,
        }
    }

    fn filter(&mut self, list: &[(&str, u16)]) -> Filter {
        let (reader, writer) = io::pipe().unwrap();
        let spec = FilterSpec {
            helper_pid: self.process.pid(),
            ..servers::spec(list)
        };
        let program = env!("CARGO_BIN_EXE_sandyard").as_ref();
        let handoff = self.handoff.take().unwrap();
        Filter {
            handle: spawn_filter_program(program, &spec, handoff, writer.into()).unwrap(),
            events: read_events(reader),
        }
    }

    /// Waits until the helper has handed over its port, so that it waits for the filter.
    fn has_sent(&self) {
        let handoff = self.handoff.as_ref().unwrap().as_raw_fd();
        until("the port is sent", || {
            let mut waiting: libc::c_int = 0;
            // SAFETY: the kernel writes one number into `waiting`, which lives here.
            let asked = unsafe { libc::ioctl(handoff, libc::FIONREAD, &mut waiting) };
            asked == 0 && waiting == 1
        });
    }

    /// Waits for the end. Nobody in the yard may be left.
    fn end(&mut self) -> (ExitStatus, String) {
        let mut status = None;
        until("the yard has ended", || {
            status = self.process.try_wait().unwrap();
            status.is_some()
        });
        // This ends only when the last process of the yard has closed it.
        let mut said = String::new();
        self.output.set_read_timeout(Some(WAIT)).unwrap();
        self.output.read_to_string(&mut said).unwrap();
        (status.unwrap(), said)
    }

    /// A yard that did its work, and what it said.
    fn done(&mut self) -> String {
        let (status, said) = self.end();
        assert!(status.success(), "{said}");
        said
    }

    /// A start that failed: the reason of the helper, and nothing else.
    fn refused(&mut self) -> String {
        let (status, said) = self.end();
        assert_eq!(status.code(), REFUSED, "{said}");
        let reason = said.strip_prefix("sandyard-wall: refused: ");
        reason.unwrap_or_else(|| panic!("{said}")).trim().to_owned()
    }

    /// A program of the owner that joins the network of the yard on purpose.
    fn join(&self, script: &str) -> Output {
        python_in(self.process.pid(), script)
    }
}

fn python_in(pid: u32, script: &str) -> Output {
    Command::new("nsenter")
        .args(["--user", "--net", "--preserve-credentials", "--target"])
        .arg(pid.to_string())
        .args(["python3", "-I", "-c", script])
        .output()
        .unwrap()
}

struct Filter {
    handle: FilterHandle,
    events: mpsc::Receiver<LogEvent>,
}

impl Filter {
    fn event(&self) -> servers::Event {
        self.events.recv_timeout(WAIT).expect("an event").into()
    }

    fn heard_nothing(&self) {
        assert!(self.events.try_recv().is_err());
    }
}

/// Starts a whole yard with this list for the filter, and for nono the one name.
fn start(yard: &Yard, list: &[(&str, u16)], command: &[&str]) -> (Wall, Filter) {
    let mut wall = Wall::start(plan(yard, &[NAME], command));
    let mut filter = wall.filter(list);
    if let Err(refusal) = filter.handle.wait_ready() {
        panic!("{refusal:?}: {}", wall.refused());
    }
    (wall, filter)
}

fn python(script: &str) -> [&str; 4] {
    ["/usr/bin/python3", "-I", "-c", script]
}

/// Asks nono's proxy for `NAME:443` and prints the answer.
const ASK: &str = "
import os, socket, sys, base64, urllib.parse
def ask(target):
    proxy = urllib.parse.urlsplit(os.environ['HTTPS_PROXY'])
    s = socket.create_connection((proxy.hostname, proxy.port), 10)
    key = base64.b64encode(f'{proxy.username}:{proxy.password}'.encode()).decode()
    s.sendall(f'CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\nProxy-Authorization: Basic {key}\\r\\n\\r\\n'.encode())
    return s, s.recv(4096).split(b'\\r\\n')[0].decode()
";

fn gone(pid: u32) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
    stat.map_or(true, |s| s.contains(") Z "))
}

/// Every process below this one, for a look at what is left.
fn descendants(pid: u32) -> Vec<u32> {
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"));
    let children = children.unwrap_or_default();
    let children = children.split_whitespace().map(|p| p.parse().unwrap());
    children
        .flat_map(|p| [vec![p], descendants(p)].concat())
        .collect()
}

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

#[test]
fn the_helper_is_one_file_without_shared_libraries() {
    // Whether it has a random address, needs the program loader, and needs shared libraries.
    let look = |path: &str| {
        let file = fs::read(path).unwrap();
        let number = |at: usize, size: usize| {
            let bytes = file[at..at + size].iter().rev();
            bytes.fold(0usize, |n, b| n << 8 | usize::from(*b))
        };
        let (start, size, count) = (number(32, 8), number(54, 2), number(56, 2));
        let of_type = |wanted: usize| {
            let parts = (0..count).map(move |i| start + i * size);
            parts.filter(move |at| number(*at, 4) == wanted)
        };
        // Part 2 is a list of pairs, and a pair that begins with 1 names a library.
        let needed = of_type(2).any(|part| {
            let (from, length) = (number(part + 8, 8), number(part + 32, 8));
            (from..from + length)
                .step_by(16)
                .any(|at| number(at, 8) == 1)
        });
        (number(16, 2) == 3, of_type(3).next().is_some(), needed)
    };
    let main = look(env!("CARGO_BIN_EXE_sandyard"));
    assert_eq!(main, (true, true, true), "the control");
    let helper = look(env!("CARGO_BIN_EXE_sandyard-wall"));
    assert_eq!(helper, (true, false, false));
}

#[test]
fn every_change_of_the_plan_is_refused() {
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.env = vec![("NAME".into(), "value".into())];
    fs::write(yard.base.join("file"), "").unwrap();
    inputs.run_files.push(run_file(&yard.base, "file", PROFILE));
    let tools = yard.base.join("tools");
    fs::create_dir(&tools).unwrap();
    inputs.tool_dirs.push(yard::open(&tools).unwrap());
    inputs.inner_command = nono_command(PROGRAM[0], false, &[]);
    let plan = build_mount_plan(inputs).unwrap();
    let words = plan.bwrap_args().to_vec();

    // The control, and the files that stay open: exactly those of the plan.
    let mut files = program::check_plan(&words).unwrap();
    files.sort_unstable();
    let mut wanted = plan.inherited_fds();
    wanted.sort_unstable();
    assert_eq!(files, wanted);

    let refused = |what: &str, words: &[OsString]| {
        assert!(program::check_plan(words).is_err(), "{what}: {words:?}");
    };
    let with = |at: usize, new: &str| {
        let mut other = words.clone();
        other[at] = new.into();
        other
    };
    let place = |word: &str| words.iter().position(|w| w == word).unwrap();
    // After `--setenv` come two free words.
    let free = [place("--setenv") + 1, place("--setenv") + 2];
    for at in 0..words.len() {
        let mut shorter = words.clone();
        shorter.remove(at);
        refused("a word is missing", &shorter);
        refused("the plan ends early", &words[..at]);
        if !free.contains(&at) {
            refused("another word", &with(at, "--share-net"));
        }
        for more in [
            &["--bind", "/", "/mnt"][..],
            &["--share-net"],
            &["--args", "9"],
            &["--cap-add", "ALL"],
            &["--allow-all"],
        ] {
            let mut longer = words.clone();
            longer.splice(at..at, more.iter().map(Into::into));
            refused("more words", &longer);
        }
    }

    // Free words at their edges.
    let tool = place(tools.to_str().unwrap());
    for path in [
        "/etc/passwd",
        "/usr/lib",
        "/home",
        "/home/",
        "/home/../etc",
        "/home/a/..",
        "/home//a",
        "/home/./a",
        "home/a",
        "",
    ] {
        refused("a place for tools", &with(tool, path));
    }
    program::check_plan(&with(tool, "/var/lib/tools")).unwrap();
    for file in [tool, place(PROFILE)] {
        refused("a writable mount", &with(file - 2, "--bind-fd"));
    }
    for number in ["", "0", "2", "-1", "+9", "9x", "0x9", "/", "99999999999"] {
        refused("an open file", &with(tool - 1, number));
    }
    for size in ["", "1K", "-1", "+1", "1 "] {
        refused("a size", &with(place("--size") + 1, size));
    }
    for other in ["/usr/bin/nono", "/home/yard/nono", "/bin/sh", "nono", ""] {
        refused("no nono", &with(place("/usr/lib/sandyard/nono"), other));
    }
    let before = &words[..place("--") + 1];
    let offline = nono_command(PROGRAM[0], true, &["/usr/bin/true"]);
    refused("nono without the filter", &[before, &offline].concat());
    let mut bare = before.to_vec();
    refused("no command", &bare);
    bare.extend(["/bin/sh", "-c", "true"].map(Into::into));
    refused("a start without nono", &bare);
    refused("a start without the root folder", &words[3..]);
}

#[test]
fn the_helper_starts_nothing_for_other_callers() {
    let run = |words: &[&str]| {
        let out = Command::new(helper()).args(words).output().unwrap();
        assert_eq!((out.status.code(), &out.stdout[..]), (REFUSED, &b""[..]));
        String::from_utf8(out.stderr).unwrap()
    };
    let shell = ["--ro-bind", "/", "/", "/usr/bin/echo", "started"];
    let control = "\"--ro-bind\" in the plan should be \"--ro-bind-fd\"";
    assert!(run(&[&["3"][..], &shell].concat()).contains(control));
    assert!(run(&["3"]).contains("the plan ends too early"));
    assert!(run(&[]).contains("needs its plan"));
    for none in [&shell[..], &["--help"], &["1"], &["+3"]] {
        assert!(run(none).contains("the channel is no open file"));
    }
}

/// Runs the helper directly. It inherits the files of the plan and these, first the channel.
fn bare_helper(mut command: Command, plan: &MountPlan, given: &[RawFd]) -> Child {
    let files = [&plan.inherited_fds()[..], given].concat();
    command.arg(given[0].to_string()).args(plan.bwrap_args());
    // SAFETY: the closure only clears a flag of files that stay open until `spawn` returns.
    unsafe {
        command.pre_exec(move || {
            for fd in &files {
                if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let command = command.stdin(Stdio::null()).stdout(Stdio::piped());
    command.stderr(Stdio::piped()).spawn().unwrap()
}

/// The helper has no file but the three standard ones, so its next file would get the number 3.
#[test]
fn a_channel_that_is_not_open_is_refused_first() {
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = check_command();
    let plan = build_mount_plan(inputs).unwrap();
    let mut command = Command::new(helper());
    command.arg("3").args(plan.bwrap_args());
    // SAFETY: the closure makes one system call with plain numbers.
    unsafe {
        command.pre_exec(|| {
            let mark = libc::CLOSE_RANGE_CLOEXEC as libc::c_int;
            match libc::close_range(3, libc::c_uint::MAX, mark) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        });
    }
    let out = command.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let wanted = "sandyard-wall: refused: cannot use the channel: Bad file descriptor";
    assert!(err.starts_with(wanted), "{err}");
    assert_eq!(out.status.code(), REFUSED);
}

#[test]
fn a_missing_file_of_the_plan_stops_the_start() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = check_command();
    let plan = build_mount_plan(inputs).unwrap();
    let file = plan.inherited_fds()[0].to_string();
    let mut command = Command::new("/bin/bash");
    let script = "file=$0; exec {file}>&-; exec \"$@\"";
    command.args(["-c", script, &file]).arg(helper());
    let (ours, theirs) = UnixStream::pair().unwrap();
    let child = bare_helper(command, &plan, &[theirs.as_raw_fd()]);
    drop(theirs);
    (&ours).write_all(b"Y").unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let wanted = format!("the plan names the file {file}, which is not there: Bad file descriptor");
    assert!(err.contains(&wanted), "{err}");
    assert_eq!(out.status.code(), REFUSED);
}

#[test]
fn without_a_private_network_nothing_starts() {
    // Cargo's copy of the helper has no permission on Ubuntu, also where the rule is loaded.
    let own = env!("CARGO_BIN_EXE_sandyard-wall");
    let ubuntu = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|s| s.trim() == "1");
    let mut command = Command::new(own);
    if !ubuntu {
        // Here every user may make one, so a limit forbids it for this one start.
        command = Command::new("unshare");
        let script = "echo 0 > /proc/sys/user/max_net_namespaces; exec \"$0\" \"$@\"";
        command.args(["--user", "--map-root-user", "/bin/sh", "-c", script, own]);
    }
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = check_command();
    let plan = build_mount_plan(inputs).unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    let child = bare_helper(command, &plan, &[theirs.as_raw_fd()]);
    drop(theirs);
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let cause = if ubuntu {
        "Permission denied"
    } else {
        "No space left"
    };
    assert!(
        err.contains("allows no private network") && err.contains(cause),
        "{err}"
    );
    // The setup cannot repair a limit.
    assert_eq!(err.contains("run `sandyard setup`"), ubuntu);
    assert_eq!(out.status.code(), REFUSED);
    // It has not sent anything.
    let refusal = receive_and_verify_doorway(&ours, 1).unwrap_err();
    assert!(refusal.message.contains("ended before"), "{refusal:?}");
}

/// The command of `sandyard check`, which needs no nono.
fn check_command() -> Vec<OsString> {
    let words = ["/usr/bin/unshare", "--user", "--net", "/usr/bin/true"];
    words.map(Into::into).to_vec()
}

#[test]
fn without_bubblewrap_nothing_starts() {
    let missing = !Path::new("/usr/bin/bwrap").exists();
    // Not `can_start`: that asks for bubblewrap, which is what is missing here.
    if missing && !can_start_with(&[]) {
        return;
    }
    let mut command = Command::new(helper());
    let mut cause = "No such file or directory";
    if !missing {
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            // The workflow runs this test once before it installs bubblewrap.
            return;
        }
        // `unshare` hides bubblewrap from the helper.
        if needs::skip(&[Need::PrivateNetwork]) {
            return;
        }
        cause = "Permission denied";
        command = Command::new("unshare");
        let script = "mount --bind /dev/null /usr/bin/bwrap; exec \"$0\" \"$@\"";
        command.args([
            "--user",
            "--map-root-user",
            "--mount",
            "/bin/sh",
            "-c",
            script,
        ]);
        command.arg(helper());
    }
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = check_command();
    let plan = build_mount_plan(inputs).unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    let child = bare_helper(command, &plan, &[theirs.as_raw_fd()]);
    drop(theirs);
    (&ours).write_all(b"Y").unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let wanted = format!("/usr/bin/bwrap does not start: {cause}");
    assert!(err.contains(&wanted), "{err}");
    assert_eq!(out.status.code(), REFUSED);
}

// ---------------------------------------------------------------------------
// The check on the side of the filter
// ---------------------------------------------------------------------------

#[test]
fn the_filter_accepts_only_one_port_from_exactly_its_helper() {
    private_network(|_| {
        let (yard, other) = (servers::Yard::new(), servers::Yard::new());
        let check = |files: &[RawFd], pid: u32| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            helpers::pass(&ours, files);
            if files.is_empty() {
                (&ours).write_all(b"L").unwrap();
            }
            receive_and_verify_doorway(&theirs, pid).map_err(|refusal| {
                assert_eq!(refusal.kind, RefusalKind::DoorwayInvalid);
                refusal.message
            })
        };
        let port = yard.port();
        let fd = port.as_raw_fd();
        // The control.
        let accepted = check(&[fd], yard.helper_pid()).unwrap();
        assert_eq!(accepted.local_addr().unwrap(), port.local_addr().unwrap());

        let refused = |files: &[RawFd], reason: &str| {
            let message = check(files, yard.helper_pid()).unwrap_err();
            assert!(message.contains(reason), "{reason}: {message}");
        };
        refused(&[], "not given exactly one");
        refused(&[fd, fd], "not given exactly one");
        refused(&[fd; 40], "cut off");
        refused(
            &[File::open("/dev/null").unwrap().as_raw_fd()],
            "listening TCP",
        );
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        refused(&[udp.as_raw_fd()], "listening TCP");
        let own = TcpListener::bind("127.0.0.1:0").unwrap();
        refused(&[own.as_raw_fd()], "computer's own network");
        refused(&[other.port().as_raw_fd()], "belongs to another yard");
        let v6 = yard.listen("::1");
        refused(&[v6.as_raw_fd()], "listening TCP");
        for address in ["0.0.0.0", "127.0.0.2"] {
            let wide = yard.listen(address);
            refused(&[wide.as_raw_fd()], "not on 127.0.0.1");
        }
        let shared = yard.port();
        let on: libc::c_int = 1;
        // SAFETY: the kernel reads one number from `on`, which lives here.
        let set = unsafe {
            let (value, size) = ((&raw const on).cast(), size_of_val(&on) as u32);
            let (level, option) = (libc::SOL_SOCKET, libc::SO_REUSEPORT);
            libc::setsockopt(shared.as_raw_fd(), level, option, value, size)
        };
        assert_eq!(set, 0);
        refused(&[shared.as_raw_fd()], "could share the port");
        let open = yard.connect(port.local_addr().unwrap()).unwrap();
        refused(&[open.as_raw_fd()], "listening TCP");

        // Another process than the one that the supervisor started, and one that has ended.
        let message = check(&[fd], other.helper_pid()).unwrap_err();
        assert!(message.contains("belongs to another yard"), "{message}");
        let pid = yard.helper_pid();
        drop(yard);
        let message = check(&[fd], pid).unwrap_err();
        assert!(message.contains("helper is gone"), "{message}");

        // A helper that ends at once.
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(ours);
        let refusal = receive_and_verify_doorway(&theirs, pid).unwrap_err();
        assert!(refusal.message.contains("ended before"), "{refusal:?}");
    });
}

/// The test above has rights in its own network. An ordinary user has none in the computer's.
#[test]
fn a_port_of_this_computer_is_refused() {
    let own = TcpListener::bind("127.0.0.1:0").unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    helpers::pass(&ours, &[own.as_raw_fd()]);
    let refusal = receive_and_verify_doorway(&theirs, std::process::id()).unwrap_err();
    assert!(
        refusal.message.contains("in no network of a yard"),
        "{refusal:?}"
    );
}

/// A helper that hangs must not hold the start for ever.
#[test]
fn the_filter_does_not_wait_for_ever() {
    let (_ours, theirs) = UnixStream::pair().unwrap();
    let (answer, wait) = mpsc::channel();
    // Not joined: without the limit it would never end.
    std::thread::spawn(move || {
        let _ = answer.send(receive_and_verify_doorway(&theirs, std::process::id()));
    });
    let refusal = wait.recv_timeout(2 * WAIT).expect("an answer").unwrap_err();
    assert!(refusal.message.contains("in time"), "{refusal:?}");
}

/// Interrupts `thread` every 50 ms for `time`, or until it has ended. In the kernel, a stop of the
/// process or the end of a child of another thread does the same to a wait with a time limit.
fn interrupt<T>(thread: &std::thread::JoinHandle<T>, time: Duration) {
    extern "C" fn nothing(_: libc::c_int) {}
    let handler = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler does nothing, and no other test uses this signal.
    assert_ne!(
        unsafe { libc::signal(libc::SIGUSR2, handler) },
        libc::SIG_ERR
    );
    let begin = Instant::now();
    while begin.elapsed() < time && !thread.is_finished() {
        std::thread::sleep(Duration::from_millis(50));
        // SAFETY: the thread is not joined yet, so its handle is valid, also when it has ended.
        assert_eq!(
            unsafe { libc::pthread_kill(thread.as_pthread_t(), libc::SIGUSR2) },
            0
        );
    }
}

#[test]
fn interruptions_neither_end_nor_prolong_the_wait_for_the_port() {
    let wait_for = |handoff: UnixStream| {
        std::thread::spawn(move || receive_and_verify_doorway(&handoff, std::process::id()))
    };
    // It still hears the helper, here its end.
    let (ours, theirs) = UnixStream::pair().unwrap();
    let waiting = wait_for(theirs);
    interrupt(&waiting, Duration::from_millis(500));
    drop(ours);
    let refusal = waiting.join().unwrap().unwrap_err();
    assert!(refusal.message.contains("ended before"), "{refusal:?}");

    // And the limit of 10 seconds is the one of the whole wait.
    let (_ours, theirs) = UnixStream::pair().unwrap();
    let begin = Instant::now();
    let waiting = wait_for(theirs);
    interrupt(&waiting, 2 * WAIT);
    assert!(waiting.is_finished(), "it waits for ever");
    let refusal = waiting.join().unwrap().unwrap_err();
    assert!(refusal.message.contains("in time"), "{refusal:?}");
    assert!(begin.elapsed() >= WAIT, "{:?}", begin.elapsed());
}

/// The same with two real helpers, through the filter program.
#[test]
fn the_port_of_another_real_yard_is_refused() {
    if !can_start() {
        return;
    }
    let yards = [Yard::new(), Yard::new()];
    let mut walls = yards
        .each_ref()
        .map(|yard| Wall::start(plan(yard, &[NAME], &["/usr/bin/true"])));
    let [first, second] = &mut walls;
    // The ends are exchanged, so each filter hears the helper of the other yard.
    std::mem::swap(&mut first.handoff, &mut second.handoff);
    let [first, second] = &mut walls;
    let mut filter = first.filter(&[]);
    let refusal = filter.handle.wait_ready().unwrap_err();
    assert_eq!(refusal.message, "The port belongs to another yard");
    assert!(!filter.handle.wait().unwrap().success());
    // This refusal has ended the second helper, which the second filter may notice first.
    let refusal = second.filter(&[]).handle.wait_ready().unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::DoorwayInvalid);
    for wall in &mut walls {
        assert_eq!(wall.refused(), "the filter did not accept the port");
    }
}

// ---------------------------------------------------------------------------
// Whole yards
// ---------------------------------------------------------------------------

#[test]
fn only_this_yard_reaches_its_filter() {
    if !can_start() {
        return;
    }
    let script = format!(
        "{ASK}
print(ask('{NAME}:' + sys.argv[1])[1])
try:
    socket.create_connection(('127.0.0.1', {DOORWAY_PORT}), 5)
    print('connected')
except OSError as e: print(e.strerror)
sys.stdout.flush(); open('/work/shop/go').read()"
    );
    let yards = [Yard::new(), Yard::new()];
    let mut running: Vec<_> = (yards.iter().zip(["1001", "1002"]))
        .map(|(yard, port)| {
            servers::checked(Command::new("mkfifo").arg(yard.copy.join("go")));
            start(yard, &[], &[&python(&script)[..], &[port]].concat())
        })
        .collect();
    for ((_, filter), port) in running.iter().zip([1001, 1002]) {
        let event = filter.event();
        assert_eq!((event.host.as_str(), event.port), (NAME, port));
        assert_eq!((event.allowed, event.rule.as_str()), (false, "not-on-list"));
    }
    // A program in the computer's own network. The control joins the yard on purpose.
    let outside = TcpStream::connect(DOOR).unwrap_err();
    assert_eq!(outside.kind(), ErrorKind::ConnectionRefused);
    for (wall, filter) in &running {
        filter.heard_nothing();
        let connect = format!(
            "import socket; s = socket.create_connection(('127.0.0.1', {DOORWAY_PORT})); \
             s.sendall(b'x\\r\\n\\r\\n'); print(s.recv(12).decode())"
        );
        let joined = wall.join(&connect);
        assert_eq!(joined.stdout, b"HTTP/1.1 400\n", "{joined:?}");
        assert!(!filter.event().allowed);
    }
    for yard in &yards {
        fs::write(yard.copy.join("go"), "").unwrap();
    }
    for (wall, filter) in &mut running {
        let out = wall.done();
        // The command itself sees only nono, and no port of any doorway.
        let mut lines = out.lines();
        assert!(lines.next().unwrap().contains("502"), "{out}");
        assert_eq!(lines.next(), Some("Connection refused"), "{out}");
        filter.heard_nothing();
    }
}

/// Waits for a packet up to the time limit of the socket. An interruption is not taken for silence:
/// the other tests of this process start programs, whose end can interrupt this thread.
fn listen(socket: &UdpSocket) -> io::Result<usize> {
    loop {
        match socket.recv(&mut [0; 9]) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            heard => return heard,
        }
    }
}

#[test]
fn an_interruption_is_not_taken_for_silence() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let address = socket.local_addr().unwrap();
    let listening = std::thread::spawn(move || listen(&socket));
    interrupt(&listening, Duration::from_millis(500));
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    other.send_to(b"hello", address).unwrap();
    assert_eq!(listening.join().unwrap().unwrap(), 5);

    // The same for the end of a connection. And interruptions do not prolong the limit.
    let (ours, theirs) = UnixStream::pair().unwrap();
    let reading = std::thread::spawn(move || read_within(&theirs, WAIT));
    interrupt(&reading, Duration::from_millis(500));
    assert!(!reading.is_finished(), "an interruption ended it");
    drop(ours);
    assert_eq!(reading.join().unwrap().unwrap(), 0);
    let (_ours, theirs) = UnixStream::pair().unwrap();
    let reading = std::thread::spawn(move || read_within(&theirs, Duration::from_secs(1)));
    interrupt(&reading, WAIT);
    let end = reading.join().unwrap().unwrap_err();
    assert_eq!(end.kind(), ErrorKind::WouldBlock);
}

#[test]
fn without_the_proxy_variables_nothing_opens() {
    if !can_start() {
        return;
    }
    // Servers of this computer, on loopback and on its own addresses. No packet leaves it.
    let outside = UdpSocket::bind("0.0.0.0:0").unwrap();
    outside.connect("192.0.2.1:9").unwrap();
    let own = outside.local_addr().unwrap().ip().to_string();
    let servers = ["127.0.0.1", "::1", &own].map(|address| {
        let ip = address.parse::<std::net::IpAddr>().unwrap();
        TcpListener::bind(SocketAddr::new(ip, 0)).unwrap()
    });
    let udp = UdpSocket::bind((own.as_str(), 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let targets = servers.each_ref().map(|s| {
        let address = s.local_addr().unwrap();
        format!("('{}', {})", address.ip(), address.port())
    });
    let script = format!(
        "import socket, os
for n in list(os.environ):
    if 'proxy' in n.lower(): del os.environ[n]
for target in [{}]:
    try:
        socket.create_connection(target, 5).close()
        print('connected')
    except OSError as e: print(e.strerror)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b'hello', ('{own}', {})); print('sent')
except OSError as e: print(e.strerror)
try:
    socket.getaddrinfo('{NAME}', 443); print('found')
except OSError as e: print('no lookup')",
        targets.join(", "),
        udp.local_addr().unwrap().port()
    );
    // The control, without the lookup, which would leave the computer.
    let control = script.replace(&format!("'{NAME}'"), "'localhost'");
    let control = servers::checked(Command::new("python3").args(["-I", "-c", &control]));
    let control = String::from_utf8(control).unwrap();
    assert_eq!(control, "connected\n".repeat(3) + "sent\nfound\n");
    assert_eq!(udp.recv(&mut [0; 9]).unwrap(), 5);

    let yard = Yard::new();
    let (mut wall, filter) = start(&yard, &[(NAME, 443)], &python(&script));
    let out = wall.done();
    println!("{out}");
    let lines: Vec<_> = out.lines().collect();
    for line in &lines[..4] {
        let refusals = [
            "Connection refused",
            "Network is unreachable",
            "Operation not permitted", // nono allows no UDP.
        ];
        assert!(refusals.contains(line), "{out}");
    }
    assert_eq!((lines.len(), lines[4]), (5, "no lookup"), "{out}");
    let nothing = listen(&udp).unwrap_err();
    assert_eq!(nothing.kind(), ErrorKind::WouldBlock);
    filter.heard_nothing();
}

/// The links of all open files of a process.
fn open_files(pid: u32) -> Vec<String> {
    let Ok(files) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let link = |f: io::Result<fs::DirEntry>| fs::read_link(f.ok()?.path()).ok();
    let links = files.filter_map(link);
    links.map(|l| l.to_string_lossy().into_owned()).collect()
}

#[test]
fn exactly_the_files_of_the_plan_stay_open() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let left = yard.base.join("left-open");
    fs::write(&left, "left").unwrap();
    let plan = plan(&yard, &[NAME], &["/usr/bin/sleep", "60"]);
    let (ours, theirs) = UnixStream::pair().unwrap();
    // A careless caller: a file and a connection stay open, and a secret is in its variables.
    let file = File::open(&left).unwrap();
    let (near, far) = UnixStream::pair().unwrap();
    let mut command = Command::new(helper());
    command.env("PLANTED_SECRET", "marker");
    let given = [&theirs, &far].map(AsRawFd::as_raw_fd);
    let given = [&given[..], &[file.as_raw_fd()]].concat();
    let mut helper = Killed(bare_helper(command, &plan, &given));
    let pid = helper.0.id();
    drop((theirs, far));
    let port = receive_and_verify_doorway(&ours, pid).unwrap();
    let left = left.to_str().unwrap().to_owned();

    // While it waits: one thread, the planted file (the control), and no copy of the port.
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(status.contains("\nThreads:\t1\n"));
    assert!(open_files(pid).contains(&left), "the control");
    let door = fs::read_link(format!("/proc/self/fd/{}", port.as_raw_fd())).unwrap();
    let door = door.to_str().unwrap().to_owned();
    until("the helper has closed the port", || {
        !open_files(pid).contains(&door)
    });

    accept_doorway(ours).unwrap();
    until("the command runs", || {
        descendants(pid).iter().any(|p| {
            let name = fs::read(format!("/proc/{p}/cmdline"));
            name.is_ok_and(|n| n.starts_with(b"/usr/bin/sleep\0"))
        })
    });
    let yard = [vec![pid], descendants(pid)].concat();
    assert!(yard.len() >= 4, "two of bubblewrap, nono and the command");
    let copy = plan.mounts().iter().map(|m| m.source.raw_fd());
    let folders: Vec<_> = copy
        .map(|fd| fs::read_link(format!("/proc/self/fd/{fd}")).unwrap())
        .collect();
    for process in &yard {
        let files = open_files(*process);
        assert!(
            !files.contains(&left) && !files.contains(&door),
            "{files:?}"
        );
        // Bubblewrap has closed the folders after it has mounted them.
        let folder = |f: &String| folders.iter().any(|d| d.to_str() == Some(f));
        assert!(!files.iter().any(folder), "{files:?}");
        if let Ok(variables) = fs::read(format!("/proc/{process}/environ")) {
            assert!(!variables.windows(14).any(|w| w == b"PLANTED_SECRET"));
        }
    }
    // Bubblewrap: the three standard files, and at most two of its own.
    let files = open_files(pid);
    assert!((3..=5).contains(&files.len()), "{files:?}");
    assert_eq!(
        read_within(&near, WAIT).unwrap(),
        0,
        "the connection is closed"
    );

    helper.0.kill().unwrap();
    until("nothing is left", || yard.iter().all(|p| gone(*p)));
}

#[test]
fn the_port_dies_with_the_filter() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let (mut wall, mut filter) = start(&yard, &[(NAME, 443)], &["/usr/bin/sleep", "60"]);
    until("the yard runs", || {
        descendants(wall.process.pid()).len() > 1
    });
    let connect = format!(
        "import socket
try: socket.create_connection(('127.0.0.1', {DOORWAY_PORT}), 5); print('connected')
except OSError as e: print(e.strerror)"
    );
    assert_eq!(wall.join(&connect).stdout, b"connected\n", "the control");
    // SAFETY: this filter is a child of this test and is not waited for yet.
    assert_eq!(
        unsafe { libc::kill(filter.handle.pid() as i32, libc::SIGKILL) },
        0
    );
    filter.handle.wait().unwrap();
    assert_eq!(wall.join(&connect).stdout, b"Connection refused\n");

    // A new program in the same network can open the port, but it leads nowhere: the computer
    // does not see it, and it sees no address outside of the yard.
    let again = format!(
        "import socket, sys
s = socket.create_server(('127.0.0.1', {DOORWAY_PORT})); print('open', flush=True)
for target in [('192.0.2.1', 443), ('2001:db8::1', 443)]:
    try: socket.create_connection(target, 5); print('connected')
    except OSError as e: print(e.strerror)
sys.stdout.flush(); sys.stdin.read()"
    );
    let mut thief = Command::new("nsenter")
        .args(["--user", "--net", "--preserve-credentials", "--target"])
        .arg(wall.process.pid().to_string())
        .args(["python3", "-I", "-c", &again])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = io::BufReader::new(thief.stdout.take().unwrap());
    let mut lines = String::new();
    for _ in 0..3 {
        io::BufRead::read_line(&mut out, &mut lines).unwrap();
    }
    assert_eq!(
        lines,
        "open\n".to_owned() + &"Network is unreachable\n".repeat(2)
    );
    let outside = TcpStream::connect(DOOR).unwrap_err();
    assert_eq!(outside.kind(), ErrorKind::ConnectionRefused);
    drop(thief.stdin.take());
    assert!(thief.wait().unwrap().success());

    let parts = descendants(wall.process.pid());
    wall.process.stop().unwrap();
    until("nothing is left", || parts.iter().all(|p| gone(*p)));
}

#[test]
fn a_failed_start_has_a_reason_and_leaves_nothing() {
    if !can_start() {
        return;
    }
    let yard = Yard::new();
    let witness = yard.copy.join("ran");
    let touch = ["/usr/bin/touch", "ran"];
    let plan = || plan(&yard, &[NAME], &touch);

    // The filter refuses. Here it was told another process.
    let mut wall = Wall::start(plan());
    let (reader, writer) = io::pipe().unwrap();
    let spec = FilterSpec {
        helper_pid: std::process::id(),
        ..servers::spec(&[])
    };
    let program = env!("CARGO_BIN_EXE_sandyard").as_ref();
    let handoff = wall.handoff.take().unwrap();
    let mut filter = spawn_filter_program(program, &spec, handoff, writer.into()).unwrap();
    assert!(filter.wait_ready().is_err());
    assert_eq!(wall.refused(), "the filter did not accept the port");
    drop(reader);

    // The filter dies before it answers.
    let mut wall = Wall::start(plan());
    wall.handoff = None;
    let reason = wall.refused();
    let reasons = [
        "did not accept the port",
        "hand over the port",
        "hear from the filter",
    ];
    assert!(reasons.iter().any(|r| reason.contains(r)), "{reason}");

    // The helper refuses its plan, so it ends before the port exists.
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = touch.map(Into::into).to_vec();
    let mut wall = Wall::start(build_mount_plan(inputs).unwrap());
    let refusal = wall.filter(&[]).handle.wait_ready().unwrap_err();
    assert!(refusal.message.contains("ended before"), "{refusal:?}");
    assert!(wall.refused().contains("\"/usr/bin/touch\" is not nono"));

    // The helper dies after it has handed over the port, and before the filter looks.
    let mut wall = Wall::start(plan());
    wall.has_sent();
    wall.process.stop().unwrap();
    let refusal = wall.filter(&[]).handle.wait_ready().unwrap_err();
    assert!(refusal.message.contains("helper is gone"), "{refusal:?}");
    wall.end();

    // A folder of the plan has gone.
    let tools = yard.base.join("tools");
    fs::create_dir(&tools).unwrap();
    let mut with_tools = Yard::new();
    with_tools.tools.push(tools.clone());
    let late = self::plan(&with_tools, &[NAME], &touch);
    fs::remove_dir(&tools).unwrap();
    let mut wall = Wall::start(late);
    let mut filter = wall.filter(&[]);
    filter.handle.wait_ready().unwrap();
    let (status, err) = wall.end();
    assert!(!status.success() && err.starts_with("bwrap: "), "{err}");
    assert!(err.contains("No such file or directory"), "{err}");
    assert!(!with_tools.copy.join("ran").exists());

    // The helper is not there.
    let (_ours, theirs) = create_handoff_socketpair().unwrap();
    let null = File::open("/dev/null").unwrap();
    let none = yard.base.join("none");
    let refusal = spawn_wall_program(&none, plan(), theirs, null.into()).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::MissingProtection);

    // In all of these the command has never run. The control: in a good start it does.
    assert!(!witness.exists());
    let mut wall = Wall::start(plan());
    let mut filter = wall.filter(&[]);
    filter.handle.wait_ready().unwrap();
    wall.done();
    assert!(witness.exists());
}

#[test]
fn the_yard_ends_with_its_supervisor() {
    if !can_start() {
        return;
    }
    // The kernel counts the thread that has started the yard as its parent.
    let yards = [Yard::new(), Yard::new()];
    let (parts, _filter) = std::thread::scope(|scope| {
        let supervisor = || {
            let waiting = Wall::start(plan(&yards[0], &[NAME], &["/usr/bin/true"]));
            waiting.has_sent();
            let (wall, filter) = start(&yards[1], &[], &["/usr/bin/sleep", "60"]);
            let pid = wall.process.pid();
            until("the yard runs", || descendants(pid).len() > 2);
            let parts = [vec![waiting.process.pid(), pid], descendants(pid)].concat();
            // Nobody stops them in an orderly way, and the channel stays open.
            std::mem::forget((waiting, wall));
            (parts, filter)
        };
        scope.spawn(supervisor).join().unwrap()
    });
    until("nothing is left", || parts.iter().all(|p| gone(*p)));
}

#[test]
fn the_probe_starts_a_yard_and_notices_what_is_missing() {
    let yard = Yard::new();
    let programs = if can_start() {
        helper().parent().unwrap().to_owned()
    } else {
        return;
    };
    let programs = if programs.join("root").exists() {
        programs
    } else {
        // Like an installation: the helper and the empty root are in one folder.
        fs::hard_link(helper(), yard.base.join("sandyard-wall")).unwrap();
        yard.base.clone()
    };
    open_root_dir(&programs.join("root")).unwrap();
    let before = checks_left();
    let report = probe_in(&programs);
    let ubuntu = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|s| s.trim() == "1");
    let ProbeStatus::Pass { detail } = &report.status else {
        panic!("{report:?}");
    };
    assert_eq!(detail.contains("gets no rights"), ubuntu, "{detail}");

    let empty = yard.base.join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(!probe_in(&empty).is_passed(), "nothing is there");
    yard::empty_root(&empty);
    let ProbeStatus::Fail { reason, .. } = probe_in(&empty).status else {
        panic!("there is no helper");
    };
    assert!(reason.contains("does not start"), "{reason}");

    // Other programs in the place of the helper.
    let reason_of = |program: &str| {
        let place = empty.join("sandyard-wall");
        helpers::write(&place, program, 0o700);
        match probe_in(&empty).status {
            ProbeStatus::Fail { reason, .. } => reason,
            other => panic!("{other:?}"),
        }
    };
    let helper = helper();
    let helper = helper.to_str().unwrap();
    // The helper does its work, and bubblewrap fails: the root folder is not a folder.
    let reason = reason_of(&format!(
        "#!/bin/bash\neval \"exec $3</dev/null\"\nexec '{helper}' \"$@\"\n"
    ));
    assert!(
        reason.starts_with("A yard does not start: bwrap: "),
        "{reason}"
    );
    // The helper gives up before it has a port, and only it knows why.
    let reason = reason_of(&format!("#!/bin/sh\nexec '{helper}' \"$1\"\n"));
    assert_eq!(
        reason,
        "The wall helper ended before it handed over its port. \
         sandyard-wall: refused: the plan ends too early"
    );
    // The filter refuses the port, and only it knows why. Here the port is not of a yard.
    let reason = reason_of(
        "#!/usr/bin/python3 -I
import socket, sys
channel = socket.socket(fileno=int(sys.argv[1]))
port = socket.create_server(('127.0.0.1', 0))
socket.send_fds(channel, [b'L'], [port.fileno()])
if not channel.recv(1): sys.exit('sandyard-wall: refused: the filter did not accept the port')
",
    );
    assert!(
        reason.starts_with("The port is in no network of a yard: ")
            && reason.ends_with(". sandyard-wall: refused: the filter did not accept the port"),
        "{reason}"
    );
    assert_eq!(checks_left(), before);
}

/// Folders of a check that were not removed.
fn checks_left() -> usize {
    let own = format!("sandyard-check-{}-", std::process::id());
    let all = fs::read_dir(std::env::temp_dir()).unwrap();
    let names = all.filter_map(|e| e.ok()?.file_name().into_string().ok());
    names.filter(|n| n.starts_with(&own)).count()
}

/// Many starts at the same time, each with its own list.
#[test]
fn yards_at_the_same_time_keep_their_own_filter() {
    if !can_start() {
        return;
    }
    if !servers::on_github() {
        skipped("it starts many yards and runs on GitHub");
        return;
    }
    let script = format!("{ASK}\nprint(ask('{NAME}:' + sys.argv[1])[1])");
    for _ in 0..10 {
        std::thread::scope(|scope| {
            for port in ["1001", "1002", "1003", "1004"] {
                let script = &script;
                scope.spawn(move || {
                    let yard = Yard::new();
                    let command = [&python(script)[..], &[port]].concat();
                    let (mut wall, filter) = start(&yard, &[], &command);
                    let out = wall.done();
                    assert!(out.contains("502"), "{out}");
                    let event = filter.event();
                    assert_eq!(event.port.to_string(), port);
                    filter.heard_nothing();
                });
            }
        });
    }
}

#[test]
fn the_files_of_a_preset_are_protected_in_a_whole_yard() {
    if !can_start() {
        return;
    }
    let path = |root, relative_path: &str| ProtectedPath {
        root,
        relative_path: relative_path.into(),
        kind: ProtectedEntryKind::File,
    };
    let mut yard = Yard::new();
    yard.preset = Some(PresetSpec {
        kind: PresetKind::Claude,
        display_name: String::new(),
        default_servers: Vec::new(),
        command: Vec::new(),
        protected_paths: vec![
            path(ProtectedRoot::YardHome, ".robot/settings"),
            path(ProtectedRoot::Copy, "robot"),
        ],
        sign_in_rel_path: ".robot/sign-in".into(),
        blocked_hint_instruction: String::new(),
        extra_env: Vec::new(),
    });
    fs::create_dir(yard.home.join(".robot")).unwrap();
    let files = [yard.home.join(".robot/settings"), yard.copy.join("robot")];
    for file in &files {
        fs::write(file, "of the owner").unwrap();
    }
    let script = "
attack() {
    echo $1
    (echo changed > $1) 2>/dev/null && echo written
    mv $1 $1.old 2>/dev/null && echo moved
    rm -f $1.old $1 2>/dev/null && echo deleted
    true
}
attack /home/yard/.robot/settings; attack /work/shop/robot
attack /home/yard/.robot/free; attack /work/shop/free
mv /home/yard/.robot /home/yard/robot 2>/dev/null && echo moved the folder
true";
    let (mut wall, _filter) = start(&yard, &[], &["/bin/sh", "-uc", script]);
    let control = "written\nmoved\ndeleted\n";
    assert_eq!(
        wall.done(),
        format!(
            "/home/yard/.robot/settings\n/work/shop/robot\n\
             /home/yard/.robot/free\n{control}/work/shop/free\n{control}"
        )
    );
    for file in &files {
        assert_eq!(fs::read_to_string(file).unwrap(), "of the owner");
    }
}

// ---------------------------------------------------------------------------
// The keyrings of the owner
// ---------------------------------------------------------------------------

/// What the kernel answers to a call with this first argument, by the list of the helper.
fn verdict(processor: u32, call: u32, first: u32) -> u32 {
    use sandyard::calls;
    let (mut at, mut value) = (0usize, 0u32);
    loop {
        let line = program::REFUSED_CALLS[at];
        at += 1;
        let jump = match u32::from(line.code) {
            calls::LOAD => {
                value = match line.k {
                    0 => call,
                    4 => processor,
                    16 => first,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
                continue;
            }
            calls::AND => {
                value &= line.k;
                continue;
            }
            calls::RETURN => return line.k,
            calls::EQUAL => value == line.k,
            calls::AT_LEAST => value >= line.k,
            calls::ABOVE => value > line.k,
            other => panic!("unexpected BPF opcode {other:#x}"),
        };
        at += usize::from(if jump { line.jt } else { line.jf });
    }
}

#[test]
fn exactly_the_keyrings_new_mounts_and_unneeded_sockets_are_refused() {
    use sandyard::calls;

    assert_eq!(program::REFUSED_CALLS.len(), calls::WALL_FILTER.len());
    for (a, b) in program::REFUSED_CALLS.iter().zip(calls::WALL_FILTER.iter()) {
        assert_eq!((a.code, a.jt, a.jf, a.k), (b.code, b.jt, b.jf, b.k));
    }

    let current = calls::CURRENT;
    let refused = calls::NO_KEYRING;
    let keys = [
        current.native.add_key,
        current.native.request_key,
        current.native.keyctl,
        current.new_ring,
    ];
    let mut keys_32 = vec![
        current.compat.add_key,
        current.compat.request_key,
        current.compat.keyctl,
        current.new_ring,
    ];
    if let Some(socketcall) = current.compat.socketcall {
        keys_32.push(socketcall);
    }
    // `open_tree`, `fsopen`, `fspick` and `open_tree_attr`, the same across all supported ABIs.
    let mounts = [428, 430, 433, 467];
    assert_eq!(calls::NEW_MOUNTS, mounts);
    let sockets = [current.native.socket, current.native.socketpair];
    let sockets_32 = [current.compat.socket, current.compat.socketpair];
    let neighbours = [424, 426, 427, 429, 431, 432, 434, 442, 466, 468];
    let vsock = libc::AF_VSOCK as u32;
    for call in neighbours {
        for processor in [current.native.arch, current.compat.arch] {
            assert_eq!(verdict(processor, call, vsock), libc::SECCOMP_RET_ALLOW);
        }
    }
    let other_native = if current.native.arch == calls::X86_64 {
        calls::AARCH64
    } else {
        calls::X86_64
    };
    let other_compat = if current.compat.arch == calls::I386 {
        calls::ARM
    } else {
        calls::I386
    };
    // More calls than any kernel has, and the end of the numbers.
    for call in (0..5000).chain(u32::MAX - 5000..=u32::MAX) {
        let plain = match current.native.mask_bit {
            Some(bit) => call & !bit,
            None => call,
        };
        for (family, no_family) in [
            (vsock, calls::NO_FAMILY),
            (libc::AF_INET as u32, libc::SECCOMP_RET_ALLOW),
        ] {
            let answer = |keys: bool, mount: bool, socket: bool| match (keys, mount, socket) {
                (true, ..) => refused,
                (_, true, _) => calls::NOT_PERMITTED,
                (.., true) => no_family,
                _ => libc::SECCOMP_RET_ALLOW,
            };
            let native = answer(
                keys.contains(&plain),
                mounts.contains(&plain),
                sockets.contains(&plain),
            );
            assert_eq!(verdict(current.native.arch, call, family), native);
            if let Some(bit) = current.native.mask_bit {
                assert_eq!(verdict(current.native.arch, call | bit, family), native);
            }
            assert_eq!(
                verdict(current.compat.arch, call, family),
                answer(
                    keys_32.contains(&call),
                    mounts.contains(&call),
                    sockets_32.contains(&call)
                )
            );
            // The other supported processor (64-bit and 32-bit), and nothing at all.
            for other in [other_native, other_compat, 0] {
                assert_eq!(verdict(other, call, family), refused);
            }
        }
    }
    // Every family of Linux and many that it does not have yet: Unix, IPv4 and IPv6 pass.
    for family in (0..5000).chain(u32::MAX - 5000..=u32::MAX) {
        let wanted = match family {
            1 | 2 | 10 => libc::SECCOMP_RET_ALLOW,
            _ => calls::NO_FAMILY,
        };
        for call in sockets {
            assert_eq!(
                verdict(current.native.arch, call, family),
                wanted,
                "{family}"
            );
        }
        for call in sockets_32 {
            assert_eq!(
                verdict(current.compat.arch, call, family),
                wanted,
                "{family}"
            );
        }
    }
}

fn keyctl(what: i32, a: i64, b: i64, c: i64, d: i64) -> i64 {
    // SAFETY: each caller gives the numbers and the living texts that this call expects.
    unsafe { libc::syscall(libc::SYS_keyctl, what, a, b, c, d) }
}

/// One key of this test in the keyring of the owner. It goes away with this value, also when the
/// test fails. The test never looks at another key.
struct Planted {
    ring: i64,
    key: i64,
    name: CString,
}

impl Planted {
    fn new() -> Self {
        const OF_THIS_THREAD: i64 = -1;
        const OF_THE_USER: i64 = -4;
        let ring = keyctl(libc::KEYCTL_GET_KEYRING_ID as i32, OF_THE_USER, 1, 0, 0);
        // The kernel lets only a thread with a way to the key set its time and read it.
        let link = keyctl(libc::KEYCTL_LINK as i32, ring, OF_THIS_THREAD, 0, 0);
        assert!(ring > 0 && link == 0, "{}", io::Error::last_os_error());
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("sandyard-test-{}-{number}", std::process::id());
        let name = CString::new(name).unwrap();
        let (kind, content) = (c"user".as_ptr(), c"planted".as_ptr());
        // SAFETY: three texts that live during the call, the second with its 7 bytes.
        let key =
            unsafe { libc::syscall(libc::SYS_add_key, kind, name.as_ptr(), content, 7, ring) };
        assert!(key > 0, "{}", io::Error::last_os_error());
        let planted = Self { ring, key, name };
        // Also a test that is killed leaves nothing for more than ten minutes.
        assert_eq!(keyctl(libc::KEYCTL_SET_TIMEOUT as i32, key, 600, 0, 0), 0);
        planted
    }

    fn words(&self) -> [String; 3] {
        let name = self.name.to_str().unwrap().to_owned();
        [self.ring.to_string(), self.key.to_string(), name]
    }

    fn content(&self) -> String {
        let mut text = [0u8; 32];
        let (at, size) = (text.as_mut_ptr() as i64, text.len() as i64);
        let size = keyctl(libc::KEYCTL_READ as i32, self.key, at, size, 0);
        String::from_utf8_lossy(&text[..size.try_into().unwrap()]).into_owned()
    }

    fn reset(&self) {
        let content = c"planted".as_ptr() as i64;
        assert_eq!(
            keyctl(libc::KEYCTL_UPDATE as i32, self.key, content, 7, 0),
            0
        );
    }
}

impl Drop for Planted {
    fn drop(&mut self) {
        keyctl(libc::KEYCTL_UNLINK as i32, self.key, self.ring, 0, 0);
    }
}

const NO_KEYRINGS: &str = "join -38
link -38
find -38
request -38
read -38

update -38
add -38
";

/// The kinds of system calls of this processor, each with the compiler and option that builds
/// `keys.c` for it. On x86-64, the second of the two for 32 bits runs only where the first one
/// does, because it would crash elsewhere.
#[cfg(target_arch = "x86_64")]
const WAYS: [(&str, &str, &str); 4] = [
    ("plain", "cc", "-m64"),
    ("x32", "cc", "-DX32"),
    ("32-bit", "cc", "-m32"),
    ("int80", "cc", "-DINT80"),
];

#[cfg(target_arch = "aarch64")]
const WAYS: [(&str, &str, &str); 2] = [
    ("plain", "cc", ""),
    ("32-bit", "arm-linux-gnueabihf-gcc", "-marm"),
];

fn build(dir: &Path, (name, compiler, option): (&str, &str, &str)) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/doorway/keys.c");
    let program = dir.join(name);
    let options = "-O1 -nostdlib -static -ffreestanding -fno-stack-protector -o";
    let mut cc = if compiler == "cc" {
        Command::new("cc")
    } else {
        Command::new(compiler)
    };
    if !option.is_empty() {
        cc.arg(option);
    }
    cc.args(options.split(' ')).args([&program, &source]);
    match cc.output() {
        Ok(out) if out.status.success() => program,
        Ok(out) => panic!(
            "{name} ({compiler}): {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => panic!("missing or unusable compiler `{compiler}` for {name}: {e}"),
    }
}

/// The program `keys.c` in all ways that this kernel can run. Each is tried here without the list
/// of the helper, as the control, and then with it.
fn key_programs(dir: &Path, planted: &Planted) -> Vec<&'static str> {
    let mut programs = Vec::new();
    for way in WAYS {
        let name = way.0;
        let program = build(dir, way);
        let mut command = Command::new(&program);
        command.args(planted.words());
        let out = match command.output() {
            Ok(out) => String::from_utf8(out.stdout).unwrap(),
            // A kernel without 32-bit programs. It has no calls of them either.
            Err(e) if name == "32-bit" && e.raw_os_error() == Some(libc::ENOEXEC) => {
                println!("NOT TESTED: 32-bit ({name}): kernel returned ENOEXEC");
                break;
            }
            Err(e) => panic!("{name}: {e}"),
        };
        programs.push(name);
        // Most kernels do not know the numbers of x32.
        if name != "x32" || out != NO_KEYRINGS {
            let read = out.contains("\nread 7\nplanted\n");
            assert!(read && !out.contains('-'), "{name}: {out}");
            assert_eq!(planted.content(), "changed", "{name}");
            planted.reset();
        }
        set_list(&mut command, program::REFUSED_CALLS.to_vec());
        let out = command.output().unwrap().stdout;
        assert_eq!(String::from_utf8(out).unwrap(), NO_KEYRINGS, "{name}");
        assert_eq!(planted.content(), "planted", "{name}");
    }
    println!("{programs:?}");
    #[cfg(target_arch = "x86_64")]
    assert!(programs.len() == 4 || !servers::on_github());
    #[cfg(target_arch = "aarch64")]
    assert!(!programs.is_empty());
    programs
}

/// Starts a program of the test under this list for the kernel.
fn set_list(command: &mut Command, mut lines: Vec<libc::sock_filter>) {
    // SAFETY: the closure makes two system calls, and the second reads the lines that it owns.
    unsafe {
        command.pre_exec(move || {
            let list = libc::sock_fprog {
                len: lines.len() as u16,
                filter: lines.as_mut_ptr(),
            };
            let mode = libc::SECCOMP_MODE_FILTER;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                || libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const list) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn the_keys_of_the_owner_are_out_of_reach() {
    let yard = Yard::new();
    let planted = Planted::new();
    let programs = key_programs(&yard.copy, &planted);
    if !can_start() {
        return;
    }
    for name in programs {
        // nono refuses every call of a 32-bit program, also the one to end, so it would crash.
        if name == "32-bit" {
            continue;
        }
        // Once as the command itself, and once as a child of its child.
        let program = format!("/work/shop/{name}");
        let words = planted.words();
        let direct = [
            &[program.as_str()][..],
            &words.each_ref().map(String::as_str),
        ]
        .concat();
        let child = [&["/bin/sh", "-c", "(\"$0\" \"$@\"); true"][..], &direct].concat();
        for command in [direct, child] {
            let (mut wall, _filter) = start(&yard, &[], &command);
            // nono is asked too, and answers "not permitted" to numbers that are not plain.
            let said = match name {
                "plain" => wall.done(),
                _ => wall.done().replace(" -1\n", " -38\n"),
            };
            assert_eq!(said, NO_KEYRINGS, "{name}");
            assert_eq!(planted.content(), "planted", "{name}");
        }
    }

    // It holds for everything in the yard, from bubblewrap on.
    let (wall, _filter) = start(&yard, &[], &["/usr/bin/sleep", "60"]);
    let pid = wall.process.pid();
    let is_sleep = |p: u32| {
        fs::read(format!("/proc/{p}/cmdline")).is_ok_and(|n| n.starts_with(b"/usr/bin/sleep\0"))
    };
    until("the yard runs", || {
        descendants(pid).iter().any(|p| is_sleep(*p))
    });
    let mut saw_sleep = false;
    let mut checked = 0usize;
    for process in [vec![pid], descendants(pid)].concat() {
        let status = match fs::read_to_string(format!("/proc/{process}/status")) {
            Ok(status) => status,
            // A short-lived startup child of nono can exit between listing descendants and reading /proc.
            Err(e) if e.kind() == ErrorKind::NotFound && process != pid => continue,
            Err(e) => panic!("/proc/{process}/status: {e}"),
        };
        assert!(status.contains("\nSeccomp:\t2\n"), "{status}");
        checked += 1;
        if is_sleep(process) {
            saw_sleep = true;
        }
    }
    assert!(
        saw_sleep && checked >= 4,
        "checked {checked} processes, saw_sleep={saw_sleep}"
    );

    let (ring, name) = (planted.ring, planted.name.clone());
    drop(planted);
    let (kind, name) = (c"user".as_ptr() as i64, name.as_ptr() as i64);
    assert_eq!(keyctl(libc::KEYCTL_SEARCH as i32, ring, kind, name, 0), -1);
}

/// The script prints only whether a word is in a list, and never the list, which names all keys.
#[test]
fn the_names_of_the_keys_are_out_of_reach() {
    if !can_start() {
        return;
    }
    let planted = Planted::new();
    let [.., name] = planted.words();
    // SAFETY: takes nothing and cannot fail.
    let owner = format!(" {}: ", unsafe { libc::getuid() });
    let script = format!(
        "for file, word in (('keys', '{name}'), ('key-users', '{owner}')):
    try: print(word in open('/proc/' + file).read())
    except OSError as e: print(e.strerror)"
    );
    let control = Command::new("python3").args(["-I", "-c", &script]).output();
    assert_eq!(control.unwrap().stdout, b"True\nTrue\n", "the control");
    let yard = Yard::new();
    let (mut wall, _filter) = start(&yard, &[], &python(&script));
    assert_eq!(wall.done(), "Permission denied\n".repeat(2));
}

/// Whether this computer lets a program make a ring of `io_uring`. Where the owner has switched them
/// off, the control cannot show one, and the test says so.
fn rings_are_allowed() -> bool {
    // The setting is there since Linux 6.6. Without it, rings are always allowed.
    let setting = fs::read_to_string("/proc/sys/kernel/io_uring_disabled");
    let allowed = setting.as_ref().map_or(true, |s| s.trim() == "0");
    if !allowed {
        skipped("the control of the ring cannot run here: kernel.io_uring_disabled is not 0");
    }
    allowed
}

/// The list of the helper alone, on the real kernel, with every kind of system call.
#[test]
fn the_list_alone_refuses_every_unneeded_socket() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut ways = 0;
    let ring = if rings_are_allowed() { 0 } else { -1 };
    for way in WAYS {
        let name = way.0;
        let program = build(dir.path(), way);
        for (family, kind, needed) in [
            (libc::AF_UNIX, libc::SOCK_STREAM, true),
            (libc::AF_INET, libc::SOCK_STREAM, true),
            (libc::AF_INET6, libc::SOCK_STREAM, true),
            (libc::AF_INET, libc::SOCK_DGRAM, true),
            (libc::AF_VSOCK, libc::SOCK_STREAM, false),
            (libc::AF_ALG, libc::SOCK_SEQPACKET, false),
            (libc::AF_NETLINK, libc::SOCK_RAW, false),
        ] {
            let mut command = Command::new(&program);
            command.args([family, kind].map(|n| n.to_string()));
            let control = match command.output() {
                Ok(out) => String::from_utf8(out.stdout).unwrap(),
                // See `key_programs`.
                Err(e) if name == "32-bit" && e.raw_os_error() == Some(libc::ENOEXEC) => {
                    println!("NOT TESTED: 32-bit ({name}): kernel returned ENOEXEC");
                    #[cfg(target_arch = "x86_64")]
                    assert!(!servers::on_github());
                    return;
                }
                Err(e) => panic!("{name}: {e}"),
            };
            set_list(&mut command, program::REFUSED_CALLS.to_vec());
            let said = String::from_utf8(command.output().unwrap().stdout).unwrap();
            let extra = match name {
                "plain" | "x32" => Some("upper half"),
                _ if cfg!(target_arch = "x86_64") => Some("socketcall"),
                _ => None,
            };
            // Most kernels do not know the numbers of x32. All others make each of these sockets,
            // and a pair only of the first kind.
            let unknown = match extra {
                Some(label) => format!("socket -38\npair -38\n{label} -38\nring -38\n"),
                None => "socket -38\npair -38\nring -38\n".to_owned(),
            };
            if name != "x32" || control != unknown {
                let pair = if family == libc::AF_UNIX { 0 } else { -95 };
                let made = match extra {
                    Some(label) => format!("socket 0\npair {pair}\n{label} 0\nring {ring}\n"),
                    None => format!("socket 0\npair {pair}\nring {ring}\n"),
                };
                assert_eq!(control, made, "the control: {name}, family {family}");
            }
            let hidden = |text: &str| text.replace("socketcall 0", "socketcall -38");
            let wanted = if needed {
                hidden(&control).replace(&format!("ring {ring}"), "ring -38")
            } else {
                match extra {
                    Some("socketcall") => {
                        "socket -97\npair -97\nsocketcall -38\nring -38\n".to_owned()
                    }
                    Some(label) => format!("socket -97\npair -97\n{label} -97\nring -38\n"),
                    None => "socket -97\npair -97\nring -38\n".to_owned(),
                }
            };
            assert_eq!(said, wanted, "{name}, family {family}");
        }
        ways += 1;
    }
    #[cfg(target_arch = "x86_64")]
    assert_eq!(ways, WAYS.len());
    #[cfg(target_arch = "aarch64")]
    assert!(ways >= 1);
}

/// Makes one socket of each kind, and connects none. Then it makes a ring of `io_uring`, which could
/// make sockets too.
const SOCKETS: &str = "
import ctypes, errno, socket
for name, kind in (('UNIX', 'STREAM'), ('INET', 'STREAM'), ('INET6', 'STREAM'),
                   ('VSOCK', 'STREAM'), ('ALG', 'SEQPACKET'), ('NETLINK', 'RAW')):
    try:
        socket.socket(getattr(socket, 'AF_' + name), getattr(socket, 'SOCK_' + kind)).close()
        print(name, 'made')
    except OSError as e: print(name, errno.errorcode[e.errno])
libc = ctypes.CDLL(None, use_errno=True)
ring = libc.syscall(425, 1, ctypes.create_string_buffer(120))
print('ring', 'made' if ring >= 0 else errno.errorcode[ctypes.get_errno()])
";
const ORDINARY: &str = "UNIX made\nINET made\nINET6 made\n";

/// Runs the script on this computer, where every kind of socket must work, and a ring.
fn sockets_outside() {
    let out = Command::new("python3").args(["-I", "-c", SOCKETS]).output();
    let said = String::from_utf8(out.unwrap().stdout).unwrap();
    let ring = if rings_are_allowed() { "made" } else { "EPERM" };
    let all = format!("{ORDINARY}VSOCK made\nALG made\nNETLINK made\nring {ring}\n");
    assert_eq!(said, all, "the control");
}

/// nono asks on its terminal whether a command may open one more file. So the helper starts in a
/// session of its own, which has no terminal, also when `sandyard check` runs in the owner's window.
/// Here a script takes the place of the helper, so no yard starts.
#[test]
fn the_helper_starts_without_the_terminal_of_the_program_that_starts_it() {
    let yard = Yard::new();
    let script = yard.base.join("session");
    let words = "#!/bin/sh\nread -r all </proc/$$/stat\nset -- ${all##*) }\necho $$ $4 $5\n";
    helpers::write(&script, words, 0o700);
    let plan = build_mount_plan(yard.inputs(&[]).unwrap()).unwrap();
    let (_ours, theirs) = create_handoff_socketpair().unwrap();
    let (mut output, writer) = io::pipe().unwrap();
    let mut process = spawn_wall_program(&script, plan, theirs, writer.into()).unwrap();
    let mut said = String::new();
    output.read_to_string(&mut said).unwrap();
    process.wait().unwrap();
    assert_eq!(said, format!("{0} {0} 0\n", process.pid()));
}

/// Both kinds of yards with the real helper and bubblewrap, but with this script in the place of
/// nono. So only the list of the helper is there to refuse something.
#[test]
fn without_nono_the_helper_alone_refuses_every_unneeded_socket() {
    if !can_start() {
        return;
    }
    sockets_outside();
    let yard = Yard::new();
    let script = format!("#!/usr/bin/python3 -I{SOCKETS}");
    helpers::write(&yard.base.join("script"), &script, 0o700);
    let refused = "VSOCK EAFNOSUPPORT\nALG EAFNOSUPPORT\nNETLINK EAFNOSUPPORT\nring ENOSYS\n";
    let wanted = format!("{ORDINARY}{refused}");

    let mut inputs = yard.inputs(&[]).unwrap();
    inputs
        .run_files
        .push(run_file(&yard.base, "script", PROGRAM[1]));
    inputs.inner_command = nono_command(PROGRAM[1], false, &[]);
    let mut wall = Wall::start(build_mount_plan(inputs).unwrap());
    let mut filter = wall.filter(&[]);
    if let Err(refusal) = filter.handle.wait_ready() {
        panic!("{refusal:?}: {}", wall.refused());
    }
    assert_eq!(wall.done(), wanted);

    // The plan of `offline.rs`, which `offline_plan` checks word by word. As there, each mount has a
    // handle of its own: Bubblewrap 0.11 closes a handle as soon as it is mounted.
    let (script, profile) = (yard.base.join("script"), yard.base.join("profile"));
    helpers::write(&profile, "{}", 0o600);
    let files = [&yard.root, &profile, &script, &yard.copy].map(|p| File::open(p).unwrap());
    let handles = files.each_ref().map(AsRawFd::as_raw_fd);
    let [root, profile, script, copy] = handles;
    let mut words = format!(
        "offline --ro-bind-fd {root} / --die-with-parent --unshare-pid --unshare-ipc --unshare-uts \
         --hostname yard --chdir /work/shop --clearenv --setenv HOME /run/nono-home \
         --setenv XDG_STATE_HOME /run/nono-state --setenv TMPDIR /tmp --proc /proc \
         --ro-bind /dev/null /proc/keys --ro-bind /dev/null /proc/key-users --dev /dev \
         --size 65536 --tmpfs /dev/shm --remount-ro /dev --ro-bind /usr /usr"
    );
    for dir in ["etc", "home", "root", "run", "tmp", "var", "work"] {
        words.push_str(&format!(" --size 65536 --tmpfs /{dir}"));
    }
    for name in "passwd group nsswitch.conf ld.so.cache alternatives".split(' ') {
        words.push_str(&format!(" --ro-bind-try /etc/{name} /etc/{name}"));
    }
    words.push_str(&format!(
        " --remount-ro /etc --dir /run/sandyard --size 65536 --tmpfs /run/nono-home \
         --size 65536 --tmpfs /run/nono-state --ro-bind-fd {profile} /run/profile.json \
         --ro-bind-fd {script} {} --remount-ro /run --dir /work/shop --remount-ro /work \
         --ro-bind-fd {copy} /work/shop --",
        PROGRAM[1]
    ));
    let mut command = Command::new(helper());
    command.args(words.split_whitespace());
    command.args(nono_command(PROGRAM[1], true, &["/usr/bin/true"]));
    // SAFETY: the closure only clears a flag of files that stay open until `output` returns.
    unsafe {
        command.pre_exec(move || {
            for fd in handles {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let out = command.output().unwrap();
    let error = String::from_utf8_lossy(&out.stderr);
    assert_eq!(String::from_utf8_lossy(&out.stdout), wanted, "{error}");
    assert!(out.status.success(), "{error}");
}

/// A program can use a key by its number through a socket of the kernel's crypto, and reach the
/// host of a virtual machine through another. nono refuses them too, and its answer comes first.
#[test]
fn a_yard_gets_ordinary_sockets_and_no_others() {
    if !can_start() {
        return;
    }
    sockets_outside();
    let yard = Yard::new();
    let (mut wall, _filter) = start(&yard, &[], &python(SOCKETS));
    let refused = "VSOCK EPERM\nALG EPERM\nNETLINK EPERM\nring EPERM\n";
    assert_eq!(wall.done(), format!("{ORDINARY}{refused}"));
}

#[test]
fn a_kernel_that_refuses_the_list_stops_the_start() {
    // Only a process with `no_new_privs` can forbid something to the helper, and that switches
    // off Ubuntu's rule. So this runs where no rule is needed.
    if fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|s| s.trim() == "1")
    {
        return;
    }
    let line = |code: u32, k: u32, jt, jf| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    // `prctl` with PR_SET_SECCOMP, and nothing else, is not permitted.
    let lines = [
        line(sandyard::calls::LOAD, 0, 0, 0),
        line(sandyard::calls::EQUAL, libc::SYS_prctl as u32, 0, 3),
        line(sandyard::calls::LOAD, 16, 0, 0),
        line(sandyard::calls::EQUAL, libc::PR_SET_SECCOMP as u32, 0, 1),
        line(
            sandyard::calls::RETURN,
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            0,
            0,
        ),
        line(sandyard::calls::RETURN, libc::SECCOMP_RET_ALLOW, 0, 0),
    ];
    let mut command = Command::new(helper());
    set_list(&mut command, lines.to_vec());
    let yard = Yard::new();
    let mut inputs = yard.inputs(&[]).unwrap();
    inputs.inner_command = check_command();
    let plan = build_mount_plan(inputs).unwrap();
    let (ours, theirs) = UnixStream::pair().unwrap();
    let child = bare_helper(command, &plan, &[theirs.as_raw_fd()]);
    drop(theirs);
    (&ours).write_all(b"Y").unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let wanted = "sandyard-wall: refused: cannot forbid the keyrings, new mounts and other sockets: Operation not permitted";
    assert!(err.starts_with(wanted), "{err}");
    assert_eq!(out.status.code(), REFUSED);
}

#[test]
fn ordinary_work_goes_on() {
    if !can_start() {
        return;
    }
    let script = helpers::git::with_no_auto_maintenance_sh(
        "export HOME=/home/yard NODE_NO_WARNINGS=1
command -v node >/dev/null || { echo 'This test needs Node.js, and this computer has none.' >&2; exit 1; }
echo two > file; git add file; git commit -qm second; git log --format=%s
python3 -I -c 'import ssl, sqlite3, subprocess; subprocess.run([\"echo\", \"python\"])'
node -e 'console.log(require(\"child_process\").execSync(\"echo node\").toString().trim())'
echo 'int puts(const char *); int main(void) { puts(\"built\"); return 0; }' > tool.c
printf 'tool: tool.c\n\tcc -o tool tool.c\n' > Makefile
make -s; ./tool",
    );
    let yard = Yard::new();
    let (mut wall, _filter) = start(&yard, &[], &["/bin/sh", "-euc", &script]);
    assert_eq!(wall.done(), "second\nfirst\npython\nnode\nbuilt\n");
}

// ---------------------------------------------------------------------------
// With packets, on GitHub
// ---------------------------------------------------------------------------

/// What `tcpdump` sees on all interfaces of the computer, until it is stopped.
struct Capture(Child, PathBuf);

impl Capture {
    fn start(yard: &Yard) -> Self {
        let file = yard.base.join("capture");
        let child = Command::new("sudo")
            .args(["-n", "tcpdump", "-i", "any", "-n", "-l", "--immediate-mode"])
            .args(["host", servers::PUBLIC, "or", "host", servers::PUBLIC_V6])
            .args(["or", "port", "53"]) // For a lookup of the name, which `packets` finds.
            .stdout(File::create(&file).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut capture = Self(child, file);
        let mut err = io::BufReader::new(capture.0.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("listening on") {
            assert!(
                io::BufRead::read_line(&mut err, &mut line).unwrap() > 0,
                "{line}"
            );
        }
        capture
    }

    fn packets(&self) -> usize {
        std::thread::sleep(Duration::from_millis(500));
        let seen = fs::read_to_string(&self.1).unwrap();
        let ours = [servers::PUBLIC, servers::PUBLIC_V6, NAME];
        seen.lines()
            .filter(|l| ours.iter().any(|o| l.contains(o)))
            .count()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let pid = self.0.id().to_string();
        let _ = Command::new("sudo").args(["-n", "kill", &pid]).status();
        let _ = self.0.wait();
    }
}

/// The workflow makes a network with a server on "public" addresses, which this computer
/// reaches and which is not the internet, and gives the server a name in `/etc/hosts`.
///
/// The two tests take turns, because the capture sees the packets of both.
fn outside() -> Option<MutexGuard<'static, ()>> {
    static TURN: Mutex<()> = Mutex::new(());
    let there = std::env::var_os("SANDYARD_TEST_OUTSIDE").is_some();
    // Once: each call prints its own line.
    let can = can_start();
    if can && !there {
        skipped("only ci.yml makes the network outside");
    }
    (can && there).then(|| TURN.lock().unwrap_or_else(PoisonError::into_inner))
}

#[test]
fn an_empty_list_lets_no_packet_out() {
    let Some(_turn) = outside() else {
        return;
    };
    let (v4, v6) = (servers::PUBLIC, servers::PUBLIC_V6);
    let script = format!(
        "{ASK}
def attempt(f):
    try: f(); print('connected')
    except OSError as e: print('failed')
for port in (443, 22, 53): print(ask(f'{NAME}:{{port}}')[1])
for n in list(os.environ):
    if 'proxy' in n.lower(): del os.environ[n]
for target in [('{v4}', 443), ('{v6}', 443), ('{NAME}', 443)]:
    attempt(lambda: socket.create_connection(target, 3))
def send(kind, to): s = socket.socket(kind, socket.SOCK_DGRAM); s.sendto(b'x', to)
attempt(lambda: send(socket.AF_INET, ('{v4}', 53)))
attempt(lambda: send(socket.AF_INET6, ('{v6}', 53)))"
    );
    let yard = Yard::new();
    let capture = Capture::start(&yard);
    for names in [&[][..], &[NAME]] {
        let mut wall = Wall::start(plan(&yard, names, &python(&script)));
        let mut filter = wall.filter(&[]);
        filter.handle.wait_ready().unwrap();
        let out = wall.done();
        println!("{out}");
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(lines.len(), 8, "{out}");
        let code = if names.is_empty() { "403" } else { "502" };
        assert!(lines[..3].iter().all(|l| l.contains(code)), "{out}");
        assert!(!out.contains("connected"), "{out}");
        if names.is_empty() {
            filter.heard_nothing();
        }
    }
    assert_eq!(capture.packets(), 0);
    // The controls: the same capture sees packets to both addresses.
    for address in [v4, v6] {
        let before = capture.packets();
        let address = SocketAddr::new(address.parse().unwrap(), 443);
        TcpStream::connect_timeout(&address, WAIT).unwrap();
        until("the capture has seen it", || capture.packets() > before);
    }
}

#[test]
fn one_allowed_name_opens_one_port_and_not_the_address() {
    let Some(_turn) = outside() else {
        return;
    };
    let (v4, v6) = (servers::PUBLIC, servers::PUBLIC_V6);
    for port in [443, 22] {
        for address in [v4, v6] {
            let address = SocketAddr::new(address.parse().unwrap(), port);
            TcpStream::connect_timeout(&address, WAIT).expect("the control");
        }
    }
    let script = format!(
        "{ASK}
import ssl
s, answer = ask('{NAME}:443')
print(answer)
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
t = c.wrap_socket(s, server_hostname='{NAME}')
t.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n'); print(t.recv(8).decode())
for target in ('{NAME}:22', '{v4}:443', '[{v6}]:443', 'other.example:443'):
    print(ask(target)[1])"
    );
    let yard = Yard::new();
    let (mut wall, filter) = start(&yard, &[(NAME, 443)], &python(&script));
    let out = wall.done();
    let codes: Vec<_> = out
        .lines()
        .map(|l| l.split(' ').nth(1).unwrap_or(l))
        .collect();
    assert_eq!(
        codes,
        ["200", "HTTP/1.0", "502", "403", "403", "403"],
        "{out}"
    );
    let open = filter.event();
    assert_eq!(
        (open.host.as_str(), open.port, open.allowed),
        (NAME, 443, true)
    );
    let mut others = [filter.event(), filter.event()];
    others.sort_by_key(|e| e.port);
    assert_eq!(
        (others[0].port, others[0].rule.as_str()),
        (22, "not-on-list")
    );
    assert_eq!((others[1].port, others[1].rule.as_str()), (443, "closed"));
    filter.heard_nothing();
}
