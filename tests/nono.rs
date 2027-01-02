//! nono 0.83.0, its profile, its command line and its record.
//!
//! The tests use the real program from `target/nono/nono` and refuse to run without it. Most of
//! them start it in [`Yard`], a small copy of the outer wall. Everything that nono writes stays in
//! that wall or in a folder of the test.

mod helpers;

use helpers::needs::{self, Need};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use sandyard::nono::*;
use sandyard::nono_words::{PROGRAM, TO_THE_FILTER};
use sandyard::socket_wall::{SocketWall, WhyBlocked};
use sandyard::types::{
    AllowedServer, CheckedFile, ConnectionDecision, EffectiveRules, EventSource, LogEvent,
    NonoAuditStatus, RefusalKind,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const SECRET: &str = "planted-secret";
const DENIED: &str = "Permission denied";

/// A folder of this test, which is deleted at its end.
fn folder() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

fn program() -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let path = target.join("nono/nono");
    assert!(
        path.is_file(),
        "put nono 0.83.0 at {path:?}, see the CI file"
    );
    path
}

fn nono() -> CheckedFile {
    verify_nono_binary(&program()).unwrap()
}

fn rules(servers: &[(&str, u16)], tool_dirs: &[&str]) -> EffectiveRules {
    let mut rules = EffectiveRules {
        rules: Default::default(),
        preset: None,
        checksum_sha256: String::new(),
    };
    rules.rules.tool_dirs = tool_dirs.iter().map(PathBuf::from).collect();
    rules.rules.allowed_servers = servers
        .iter()
        .map(|&(host, port)| AllowedServer {
            host: host.to_owned(),
            port,
        })
        .collect();
    rules
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

#[test]
fn the_first_file_with_the_name_counts() {
    let dir = folder();
    let place = |name: &str, content: &[u8]| {
        fs::create_dir(dir.path().join(name)).unwrap();
        let path = dir.path().join(name).join("nono");
        fs::write(&path, content).unwrap();
        path
    };
    let right = place("right", &fs::read(program()).unwrap());
    let wrong = place("wrong", b"not the program");
    let missing = dir.path().join("missing");
    for places in [[&wrong, &right], [&missing, &wrong]] {
        let e = locate_verified_nono(&places.map(PathBuf::clone)).unwrap_err();
        assert!(e.message.contains(wrong.to_str().unwrap()), "{}", e.message);
        assert!(e.message.contains("is not nono 0.83.0: its checksum is"));
    }
    // Skipped: a file that does not exist, and one whose folder is a file.
    let below_a_file = wrong.join("nono");
    let places = [&missing, &below_a_file, &right].map(PathBuf::clone);
    assert_eq!(locate_verified_nono(&places).unwrap().path(), right);

    let e = locate_verified_nono(&places[..2]).unwrap_err();
    assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
    let names = format!(
        "It must be one of these files: {}, {}.",
        missing.display(),
        below_a_file.display()
    );
    assert_eq!(e.message, format!("nono is not installed. {names}"));
    let hint = e.hint.unwrap();
    assert!(
        hint.starts_with("Install Sandyard again, or get nono-v0.83.0-"),
        "{hint}"
    );
    assert!(hint.contains(sandyard::nono::NONO_ARCHIVE_NAME));
    assert!(hint.contains(NONO_BINARY_SHA256));
}

#[test]
fn only_the_unchanged_program_that_nobody_else_can_write_is_accepted() {
    let dir = folder();
    let path = dir.path().join("nono");
    fs::copy(program(), &path).unwrap();
    verify_nono_binary(&path).unwrap();
    let refused = |part: &str| {
        let e = verify_nono_binary(&path).unwrap_err();
        assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
        assert!(e.message.contains(part), "{}", e.message);
    };

    set_mode(&path, 0o757);
    refused("others can write to it");
    set_mode(&path, 0o755);
    set_mode(dir.path(), 0o777);
    refused("others can write to the folder");
    set_mode(dir.path(), 0o700);

    let mut content = fs::read(&path).unwrap();
    *content.last_mut().unwrap() ^= 1;
    fs::write(&path, content).unwrap();
    refused("its checksum is");
    File::create(&path).unwrap().set_len(65 << 20).unwrap();
    refused("too large");

    fs::remove_file(&path).unwrap();
    symlink(program(), &path).unwrap();
    refused("it is a link");
    // Opening a named pipe would wait for ever.
    fs::remove_file(&path).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    refused("no ordinary file");
}

#[test]
fn the_open_file_stays_the_checked_one_when_the_path_is_exchanged() {
    let dir = folder();
    let path = dir.path().join("nono");
    helpers::install(&program(), &path);
    let checked = verify_nono_binary(&path).unwrap();
    fs::remove_file(&path).unwrap();
    helpers::write(&path, "#!/bin/sh\necho another program\n", 0o755);
    let version = |program: &Path| {
        let output = Command::new(program).arg("--version").output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(version(&path), "another program\n");
    let open = format!("/proc/{}/fd/{}", std::process::id(), checked.raw_fd());
    assert_eq!(version(Path::new(&open)), "nono 0.83.0\n");
}

// ---------------------------------------------------------------------------
// The profile and the command line
// ---------------------------------------------------------------------------

#[test]
fn the_profile_is_exactly_this() {
    let dir = folder();
    let written = |name: &str, servers: &[(&str, u16)], offline| -> Value {
        let path = dir.path().join(name);
        let rules = rules(servers, &["/home/owner/tools"]);
        write_profile(&path, &rules, &["PATH".to_owned()], offline).unwrap();
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let expected = |network: Value| {
        json!({
            "meta": { "name": "sandyard", "version": "1" },
            "filesystem": {
                "allow": ["/home/yard", "/work", "/tmp", "/dev/shm"],
                "read": ["/usr", "/run/sandyard", "/run/pixi", "/home/owner/tools"],
                "deny": ["/run/nono-home", "/run/nono-state"],
            },
            "environment": { "allow_vars": ["PATH"] },
            "network": network,
            "linux": {
                "af_unix_mediation": "pathname",
                "isolate": {
                    "network": true, "ipc": true, "uts": true, "mounts": false, "loopback": true,
                },
            },
        })
    };
    let servers = [("b.test", 443), ("A.test", 22), ("b.test", 8443)];
    let names = json!({ "allow_domain": ["a.test", "b.test"] });
    assert_eq!(written("online", &servers, false), expected(names));
    let nobody = json!({ "allow_domain": [], "deny_domain": ["*"] });
    assert_eq!(written("empty", &[], false), expected(nobody));
    let offline = json!({ "block": true });
    assert_eq!(written("offline", &servers, true), expected(offline));
}

#[test]
fn af_unix_mediation_is_pathname_in_ordinary_live_and_offline_profiles() {
    let dir = folder();
    let servers = [("b.test", 443), ("a.test", 8443)];
    let routes = ["git.sandyard.internal".to_owned()];
    let shown = [PathBuf::from("/var/ro/lib")];
    let vars = ["PATH".to_owned()];
    let today = SocketWall::Blocked(WhyBlocked::NotTried);

    let cases = [
        ("ordinary-listed", &servers[..], NameCheck::Listed, &[][..]),
        ("ordinary-empty", &[][..], NameCheck::Listed, &[][..]),
        (
            "ordinary-routes",
            &servers[..],
            NameCheck::Listed,
            &routes[..],
        ),
        ("live-listed", &servers[..], NameCheck::FilterAlone, &[][..]),
        ("live-empty", &[][..], NameCheck::FilterAlone, &[][..]),
        (
            "live-routes",
            &servers[..],
            NameCheck::FilterAlone,
            &routes[..],
        ),
        ("offline-listed", &servers[..], NameCheck::Offline, &[][..]),
        ("offline-empty", &[][..], NameCheck::Offline, &[][..]),
    ];

    for (name, list, check, run_routes) in cases {
        let path = dir.path().join(format!("{name}.json"));
        let effective = rules(list, &["/home/owner/tools"]);
        if run_routes.is_empty() {
            write_profile_for(&path, &effective, &vars, check).unwrap();
        } else {
            write_profile_with_routes(&path, &effective, &vars, check, run_routes, &shown, today)
                .unwrap();
        }
        let raw = fs::read(&path).unwrap();
        check_written_profile(&raw, check, today).unwrap();
        let parsed: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            parsed["linux"]["af_unix_mediation"], "pathname",
            "{name}: unexpected af_unix_mediation in {parsed}"
        );
        // OMP (WhyBlocked::Agent) keeps pathname everywhere too.
        let agent_path = dir.path().join(format!("{name}-agent.json"));
        let agent_block = SocketWall::Blocked(WhyBlocked::Agent);
        write_profile_with_routes(
            &agent_path,
            &effective,
            &vars,
            check,
            run_routes,
            &shown,
            agent_block,
        )
        .unwrap();
        let agent_raw = fs::read(&agent_path).unwrap();
        check_written_profile(&agent_raw, check, agent_block).unwrap();
        let agent_parsed: Value = serde_json::from_slice(&agent_raw).unwrap();
        assert_eq!(
            agent_parsed["linux"]["af_unix_mediation"], "pathname",
            "{name}: unexpected af_unix_mediation for Agent block"
        );
        // OwnOnly switches af_unix_mediation to "off" for ordinary/live yards and is refused offline.
        let own_path = dir.path().join(format!("{name}-own.json"));
        let own = write_profile_with_routes(
            &own_path,
            &effective,
            &vars,
            check,
            run_routes,
            &shown,
            SocketWall::OwnOnly,
        );
        if check == NameCheck::Offline {
            assert!(own.is_err(), "{name}: offline profile must refuse OwnOnly");
            assert!(!own_path.exists());
        } else {
            own.unwrap();
            let own_raw = fs::read(&own_path).unwrap();
            check_written_profile(&own_raw, check, SocketWall::OwnOnly).unwrap();
            assert!(check_written_profile(&own_raw, check, today).is_err());
            let own_parsed: Value = serde_json::from_slice(&own_raw).unwrap();
            assert_eq!(
                own_parsed["linux"]["af_unix_mediation"], "off",
                "{name}: unexpected af_unix_mediation for OwnOnly"
            );
        }
    }
}

#[test]
fn a_name_that_means_more_than_itself_is_refused() {
    let dir = folder();
    let path = dir.path().join("profile.json");
    for server in [
        ("*.a.test", 443),
        (".a.test", 443),
        ("10.0.0.1", 443),
        ("a.test", 80),
    ] {
        let e = write_profile(&path, &rules(&[server], &[]), &[], false).unwrap_err();
        assert_eq!(e.kind, RefusalKind::InvalidRules, "{server:?}");
        assert!(!path.exists());
    }
}

#[test]
fn the_profile_is_a_new_file_for_the_owner_alone() {
    let dir = folder();
    let write = |name: &str| write_profile(&dir.path().join(name), &rules(&[], &[]), &[], true);
    // SAFETY: both take plain numbers. After the first one, the umask of this thread is its own.
    unsafe {
        assert_eq!(libc::unshare(libc::CLONE_FS), 0);
        libc::umask(0o777);
    }
    write("new").unwrap();
    let mode = dir.path().join("new").metadata().unwrap().mode();
    assert_eq!(mode & 0o7777, 0o600);

    let other = dir.path().join("other");
    fs::write(&other, "").unwrap();
    symlink(&other, dir.path().join("link")).unwrap();
    for name in ["other", "link"] {
        let e = write(name).unwrap_err();
        assert!(e.message.contains("File exists"), "{}", e.message);
    }
    assert_eq!(other.metadata().unwrap().len(), 0);

    set_mode(dir.path(), 0o777);
    let e = write("shared").unwrap_err();
    assert!(e.message.contains("others can write"), "{}", e.message);
}

#[test]
fn the_command_line_is_fixed_and_the_command_stands_behind_it() {
    let words = |offline| {
        let command = ["--allow-cwd", "--", "run"].map(OsString::from);
        let args = build_nono_args(Path::new("/run/profile.json"), offline, &command);
        let args: Vec<_> = args.into_iter().map(|a| a.into_string().unwrap()).collect();
        args.join(" ")
    };
    let fixed = "run --silent --profile /run/profile.json --trust-override --no-rollback \
                 --no-rollback-prompt --suppress-save-prompt /";
    let command = "-- --allow-cwd -- run";
    let filter = "--upstream-proxy 127.0.0.1:3128";
    assert_eq!(words(false), format!("{fixed} {filter} {command}"));
    assert_eq!(words(true), format!("{fixed} {command}"));
}

// ---------------------------------------------------------------------------
// A small yard
// ---------------------------------------------------------------------------

/// What differs between the yards of these tests.
struct Plan<'a> {
    rules: EffectiveRules,
    offline: bool,
    /// The port of the test's own filter.
    filter: u16,
    /// Without nono, the same yard is the control.
    with_nono: bool,
    /// Options of bubblewrap: `(option, folder of the test, place in the yard)`.
    mounts: &'a [(&'a str, PathBuf, &'a str)],
}

impl Plan<'_> {
    /// bubblewrap and its words. The yard shares the network of the test, so that nono reaches
    /// the test's filter. The command has only the network that nono gives it.
    fn command(&self, dir: &Path, nono: &CheckedFile, command: &[&str]) -> Vec<OsString> {
        let check = if self.offline {
            NameCheck::Offline
        } else {
            NameCheck::Listed
        };
        self.command_for(dir, nono, check, command)
    }

    fn command_for(
        &self,
        dir: &Path,
        nono: &CheckedFile,
        check: NameCheck,
        command: &[&str],
    ) -> Vec<OsString> {
        let offline = check == NameCheck::Offline;
        let mut words: Vec<OsString> = "/usr/bin/bwrap --die-with-parent --unshare-user \
            --unshare-pid --unshare-ipc --unshare-uts --clearenv --setenv PATH /usr/bin:/bin \
            --proc /proc --dev /dev --size 67108864 --tmpfs /dev/shm --ro-bind /usr /usr \
            --ro-bind-try /etc/alternatives /etc/alternatives --ro-bind-try /etc/ld.so.cache \
            /etc/ld.so.cache --size 67108864 --tmpfs /tmp --tmpfs /run --dir /run/nono-home --size 67108864 --tmpfs \
            /run/nono-state --dir /home/yard --dir /work/shop --chdir /work/shop"
            .split_whitespace()
            .map(Into::into)
            .collect();
        let mut add = |more: &[&str]| words.extend(more.iter().map(Into::into));
        for name in ["bin", "lib", "lib64", "sbin"] {
            let link = match fs::read_link(Path::new("/").join(name)) {
                // Ubuntu on Arm64 has no such folder. The root folder of a real yard has the link
                // there too, and it leads nowhere.
                Err(e)
                    if cfg!(target_arch = "aarch64")
                        && name == "lib64"
                        && e.kind() == std::io::ErrorKind::NotFound =>
                {
                    "usr/lib64".into()
                }
                link => link.unwrap(),
            };
            add(&["--symlink", link.to_str().unwrap(), &format!("/{name}")]);
        }
        for (name, value) in nono_environment() {
            add(&["--setenv", name, value]);
        }
        for (option, from, to) in self.mounts {
            add(&[option, from.to_str().unwrap(), to]);
        }
        let file = nono.raw_fd().to_string();
        assert_eq!(place_in_yard(nono), PROGRAM[1]);
        add(&["--ro-bind-fd", &file, PROGRAM[1]]);
        let profile = dir.join("profile.json");
        let _ = fs::remove_file(&profile);
        let vars = ["PATH".to_owned()];
        write_profile_for(&profile, &self.rules, &vars, check).unwrap();
        add(&[
            "--ro-bind",
            profile.to_str().unwrap(),
            "/run/profile.json",
            "--",
        ]);
        let command: Vec<OsString> = command.iter().map(Into::into).collect();
        if !self.with_nono {
            words.extend(command);
            return words;
        }
        words.push(PROGRAM[1].into());
        let filter = format!("127.0.0.1:{}", self.filter);
        for word in build_nono_args(Path::new("/run/profile.json"), offline, &command) {
            let real = word == TO_THE_FILTER[1];
            words.push(if real { (&filter).into() } else { word });
        }
        words
    }

    fn start(&self, command: &[&str]) -> Yard {
        self.start_changed(command, |_| ())
    }

    fn start_for(&self, check: NameCheck, command: &[&str]) -> Yard {
        let dir = folder();
        let nono = nono();
        let words = self.command_for(dir.path(), &nono, check, command);
        let (mut output, theirs) = std::io::pipe().unwrap();
        let mut child = keep(&nono, Command::new(&words[0]).args(&words[1..]))
            .stdin(Stdio::piped())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs)
            .spawn()
            .unwrap();
        let (sender, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(&mut output).lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        Yard {
            input: child.stdin.take(),
            child,
            lines,
            _dir: dir,
        }
    }

    fn says_for(&self, check: NameCheck, command: &[&str]) -> Vec<String> {
        let mut yard = self.start_for(check, command);
        drop(yard.input.take());
        let (lines, status) = yard.end();
        assert_eq!(status.code(), Some(0), "{lines:?}");
        lines
    }

    /// Changes the words first, for a control.
    fn start_changed(&self, command: &[&str], change: impl Fn(&mut Vec<OsString>)) -> Yard {
        let dir = folder();
        let nono = nono();
        let mut words = self.command(dir.path(), &nono, command);
        change(&mut words);
        let (mut output, theirs) = std::io::pipe().unwrap();
        let mut child = keep(&nono, Command::new(&words[0]).args(&words[1..]))
            .stdin(Stdio::piped())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs)
            .spawn()
            .unwrap();
        let (sender, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(&mut output).lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        Yard {
            input: child.stdin.take(),
            child,
            lines,
            _dir: dir,
        }
    }

    /// Everything that a command says, which must end with code 0.
    fn says(&self, command: &[&str]) -> Vec<String> {
        let mut yard = self.start(command);
        drop(yard.input.take());
        let (lines, status) = yard.end();
        assert_eq!(status.code(), Some(0), "{lines:?}");
        lines
    }
}

/// The program that `command` starts keeps the open file of nono.
fn keep<'a>(nono: &CheckedFile, command: &'a mut Command) -> &'a mut Command {
    let file = nono.raw_fd();
    // SAFETY: fcntl with plain numbers is allowed between fork and exec.
    unsafe {
        command.pre_exec(move || {
            libc::fcntl(file, libc::F_SETFD, 0);
            Ok(())
        })
    }
}

struct Yard {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    _dir: TempDir,
}

impl Yard {
    fn line(&self) -> String {
        let line = self.lines.recv_timeout(Duration::from_secs(15));
        line.expect("the yard says nothing more")
    }

    fn go_on(&mut self) {
        self.input.as_mut().unwrap().write_all(b"\n").unwrap();
    }

    /// Opens nono's folder like the supervisor: from outside, through bubblewrap's child.
    fn state(&self) -> File {
        File::open(self.first().join("root").join(&NONO_STATE[1..])).unwrap()
    }

    fn namespace(&self, name: &str) -> String {
        let link = fs::read_link(self.first().join("ns").join(name)).unwrap();
        link.into_os_string().into_string().unwrap()
    }

    /// bubblewrap's child, the first process in the yard.
    fn first(&self) -> PathBuf {
        let pid = self.child.id();
        let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
        Path::new("/proc").join(children.trim())
    }

    fn end(mut self) -> (Vec<String>, ExitStatus) {
        let mut lines = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(15)) {
            lines.push(line);
        }
        // The last line can come a moment before the end.
        let limit = Instant::now() + Duration::from_secs(15);
        let ended = loop {
            if let Some(ended) = self.child.try_wait().unwrap() {
                break ended;
            }
            assert!(Instant::now() < limit, "the yard does not end");
            thread::sleep(Duration::from_millis(10));
        };
        (lines, ended)
    }
}

impl Drop for Yard {
    fn drop(&mut self) {
        // Does nothing after the end. bubblewrap takes the whole yard along.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A filter that lets everything through and counts. It answers each tunnel and one request.
fn filter() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let hits = count.clone();
    let answer = |mut stream: TcpStream| {
        let mut request = [0; 4096];
        for answer in ["200 Connected\r\n", "200 OK\r\nContent-Length: 0\r\n"] {
            if !stream.read(&mut request).is_ok_and(|n| n > 0) {
                return;
            }
            let _ = write!(stream, "HTTP/1.1 {answer}\r\n");
        }
    };
    thread::spawn(move || {
        for stream in listener.incoming() {
            hits.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || answer(stream.unwrap()));
        }
    });
    (port, count)
}

/// Sends each request to nono's proxy, as a program in the yard would, and prints the code of
/// the answer. Then it waits for a line, and sends the last one.
const ASK: &str = "
import base64, os, socket, sys, urllib.parse
proxy = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
user = urllib.parse.unquote(f'{proxy.username or \"\"}:{proxy.password or \"\"}')
word = base64.b64encode(user.encode()).decode()
def ask(request):
    with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
        s.sendall(f'{request} HTTP/1.1\\r\\nHost: a.test\\r\\nProxy-Authorization: Basic {word}\\r\\n\\r\\n'.encode())
        print(request.split('?')[0], s.recv(99).split()[1].decode(), flush=True)
for request in sys.argv[2:-1]: ask(request)
input()
ask(sys.argv[-1])
";

// ---------------------------------------------------------------------------
// The walls
// ---------------------------------------------------------------------------

#[test]
fn the_command_reads_and_writes_only_what_the_profile_names() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let dir = folder();
    let at = |name: &str| dir.path().join(name);
    for name in ["home", "shop", "tool", "sandyard"] {
        fs::create_dir(at(name)).unwrap();
        fs::write(at(name).join("file"), "text").unwrap();
    }
    fs::write(at("marker"), SECRET).unwrap();
    let places = [
        "/run/nono-home/m",
        "/run/nono-state/m",
        "/run/m",
        "/var/m",
        "/tmp/m",
    ];
    let mut mounts = vec![
        ("--bind", at("home"), "/home/yard"),
        ("--bind", at("shop"), "/work/shop"),
        ("--bind", at("tool"), "/var/tool"),
        // The outer wall gives this one for reading only. Here nono alone must do it.
        ("--bind", at("sandyard"), "/run/sandyard"),
    ];
    mounts.extend(places.map(|place| ("--bind", at("marker"), place)));
    let script = "
        say() { [ $? = 0 ] && echo \"$1 $2: yes\" || echo \"$1 $2: ${3##*: }\"; }
        for f in /usr/include/stdio.h /home/yard/file /work/shop/file /var/tool/file \
                 /run/sandyard/file /run/profile.json \"$@\"; do
            e=$(cat $f 2>&1 >/dev/null); say read $f \"$e\"
        done
        for f in /home/yard/new /work/shop/new /tmp/new /var/tool/file /run/sandyard/file \
                 /run/sandyard/new /run/nono-state/m; do
            e=$( (echo x >>$f) 2>&1); say write $f \"$e\"
        done";
    let command = [&["/usr/bin/sh", "-c", script, "sh"], &places[..]].concat();
    let mut plan = Plan {
        rules: rules(&[], &["/var/tool"]),
        offline: true,
        filter: 0,
        with_nono: false,
        mounts: &mounts,
    };
    let control = plan.says(&command);
    assert_eq!(control.len(), 18);
    assert!(
        control.iter().all(|line| line.ends_with(": yes")),
        "{control:#?}"
    );

    plan.with_nono = true;
    let found = plan.says(&command);
    let expected = |line: &String| {
        let refusal = match line.strip_suffix(": yes").unwrap() {
            "read /usr/include/stdio.h"
            | "read /home/yard/file"
            | "read /work/shop/file"
            | "read /var/tool/file"
            | "read /run/sandyard/file"
            | "read /tmp/m" => "yes",
            "write /home/yard/new" | "write /work/shop/new" | "write /tmp/new" => "yes",
            _ => DENIED,
        };
        line.replace("yes", refusal)
    };
    assert_eq!(found, control.iter().map(expected).collect::<Vec<_>>());
}

#[test]
fn a_local_socket_is_refused_even_in_a_writable_folder() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let dir = folder();
    let _listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let script = "
import socket
try:
    socket.socket(socket.AF_UNIX).connect('/home/yard/socket')
    print('connected')
except OSError as e:
    print(e.strerror)";
    let says = |with_nono| {
        let plan = Plan {
            rules: rules(&[], &[]),
            offline: true,
            filter: 0,
            with_nono,
            mounts: &[("--bind", dir.path().into(), "/home/yard")],
        };
        plan.says(&["/usr/bin/python3", "-I", "-c", script])
    };
    assert_eq!(says(false), ["connected"]);
    assert_eq!(says(true), [DENIED]);
}

#[test]
fn named_unix_sockets_are_refused_in_ordinary_live_and_offline_profiles() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;

    let dir = folder();
    let sock_path = dir.path().join("outside.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let stop_bg = stop.clone();
    let hits_bg = hits.clone();
    let server = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut conn) = stream {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = conn.write_all(b"pong\n");
            }
        }
    });

    // Positive control from outside the yard: the listener answers.
    let ping_outside = || {
        let mut s = UnixStream::connect(&sock_path).unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "pong\n");
    };
    ping_outside();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let probe = "
import errno, os, socket
def check_bind(path):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(path)
        s.listen(1)
        c = socket.socket(socket.AF_UNIX)
        c.connect(path)
        c.close()
        s.close()
        os.unlink(path)
        print(f'bind {path}: ok')
    except OSError as e:
        s.close()
        print(f'bind {path}: errno={e.errno}')

def check_connect(path):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
        data = s.recv(32).decode().strip()
        s.close()
        print(f'connect {path}: {data}')
    except OSError as e:
        s.close()
        print(f'connect {path}: errno={e.errno}')

check_bind('/home/yard/new.sock')
check_bind('/tmp/new.sock')
check_connect('/home/yard/outside.sock')
";
    let (port, _) = filter();
    let run = |with_nono, check| {
        let plan = Plan {
            rules: rules(&[("a.test", 443)], &[]),
            offline: check == NameCheck::Offline,
            filter: port,
            with_nono,
            mounts: &[("--bind", dir.path().into(), "/home/yard")],
        };
        plan.says_for(check, &["/usr/bin/python3", "-I", "-c", probe])
    };

    // Control without nono: bind and connect succeed.
    assert_eq!(
        run(false, NameCheck::Offline),
        [
            "bind /home/yard/new.sock: ok",
            "bind /tmp/new.sock: ok",
            "connect /home/yard/outside.sock: pong",
        ]
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Released profiles (ordinary, live, offline): every named Unix socket fails with EACCES.
    let refused = [
        format!("bind /home/yard/new.sock: errno={}", libc::EACCES),
        format!("bind /tmp/new.sock: errno={}", libc::EACCES),
        format!("connect /home/yard/outside.sock: errno={}", libc::EACCES),
    ];
    for check in [
        NameCheck::Listed,
        NameCheck::FilterAlone,
        NameCheck::Offline,
    ] {
        assert_eq!(run(true, check), refused, "profile {check:?}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "no yard under nono may reach the outside listener"
    );

    // Post-refusal positive control: listener still answers outside.
    ping_outside();
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&sock_path);
    server.join().unwrap();
}

/// Everything that only a look from inside shows, in one yard.
#[test]
fn the_command_is_alone_and_gets_no_other_variable() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let script = "
import os, socket
for name in ('net', 'ipc', 'uts'): print(os.readlink(f'/proc/self/ns/{name}'))
with socket.create_server(('127.0.0.1', 0)) as s: print('listens')
print(*sorted(os.environ), flush=True)
input()";
    let look = |with_nono| {
        let plan = Plan {
            rules: rules(&[("a.test", 443)], &[]),
            offline: true,
            filter: 0,
            with_nono,
            mounts: &[("--setenv", "PLANTED".into(), SECRET)],
        };
        let mut yard = plan.start(&["/usr/bin/python3", "-I", "-c", script]);
        let shares = ["net", "ipc", "uts"].map(|name| yard.line() == yard.namespace(name));
        assert_eq!(yard.line(), "listens");
        let names = yard.line();
        yard.go_on();
        assert_eq!(yard.end().1.code(), Some(0));
        (shares, names)
    };
    let (shares, names) = look(false);
    assert_eq!(shares, [true; 3]);
    assert!(names.contains("PLANTED"), "{names}");
    // nono adds the first and the third, and Python the second. Not even a proxy is named,
    // because an offline yard has none.
    let added = "BROWSER LC_CTYPE NONO_CAP_FILE PATH";
    assert_eq!(look(true), ([false; 3], added.to_owned()));
}

#[test]
fn programs_share_memory_in_a_folder_of_the_yard() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let outside = tempfile::tempdir_in("/dev/shm").unwrap();
    let script = "
import multiprocessing, os, sys
multiprocessing.get_context('fork').Lock()
print('locked', os.listdir('/dev/shm'))
open('/dev/shm/' + sys.argv[1], 'w').close()";
    let inside = format!("{}-new", outside.path().file_name().unwrap().display());
    for with_nono in [false, true] {
        let plan = Plan {
            rules: rules(&[], &[]),
            offline: true,
            filter: 0,
            with_nono,
            mounts: &[],
        };
        let said = plan.says(&["/usr/bin/python3", "-I", "-c", script, &inside]);
        assert_eq!(said, ["locked []"]);
        assert!(!Path::new("/dev/shm").join(&inside).exists());
    }
}

#[test]
fn a_file_in_the_project_does_not_configure_nono() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let policy = |enforcement: &str| {
        let policy = json!({
            "predicate": "https://nono.sh/attestation/trust-policy/v1",
            "includes": ["CLAUDE.md"],
            "publishers": [],
            "blocklist": { "digests": [] },
            "enforcement": enforcement,
        });
        policy.to_string()
    };
    let refused = "failed trust verification";
    for (name, text, warning) in [
        ("trust-policy.json", "x".to_owned(), "failed to parse"),
        (".nono-trust.bundle", String::new(), refused),
        ("trust-policy.json", policy("deny"), refused),
        ("trust-policy.json", policy("audit"), "Warning"),
    ] {
        let shop = folder();
        fs::write(shop.path().join("CLAUDE.md"), "text").unwrap();
        fs::write(shop.path().join(name), text).unwrap();
        let plan = Plan {
            rules: rules(&[], &[]),
            offline: true,
            filter: 0,
            with_nono: true,
            mounts: &[("--bind", shop.path().into(), "/work/shop")],
        };
        let command = ["/usr/bin/echo", "started"];
        assert_eq!(plan.says(&command), ["started"], "{name}");
        // The control: without the word, nono reads the file.
        let without = |words: &mut Vec<OsString>| words.retain(|word| word != "--trust-override");
        let (lines, _) = plan.start_changed(&command, without).end();
        assert!(lines.concat().contains(warning), "{name}: {lines:?}");
    }
}

#[test]
fn nono_keeps_nothing_to_undo_the_work() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let names = |undo: bool| {
        let plan = Plan {
            rules: rules(&[], &[]),
            offline: true,
            filter: 0,
            with_nono: true,
            mounts: &[],
        };
        let script = "echo one > file; echo ready; read line; echo two > file";
        let mut yard = plan.start_changed(&["/usr/bin/sh", "-c", script], |words| {
            let word = words.iter_mut().find(|word| *word == "--no-rollback");
            if undo {
                *word.unwrap() = "--rollback".into();
            }
        });
        assert_eq!(yard.line(), "ready");
        let state = yard.state();
        yard.go_on();
        assert_eq!(yard.end().1.code(), Some(0));
        let nonos = format!("/proc/self/fd/{}/nono", state.as_raw_fd());
        let names = fs::read_dir(nonos).unwrap();
        let mut names: Vec<_> = names.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    assert_eq!(names(false), ["audit", "sessions"]);
    assert_eq!(names(true), ["audit", "rollbacks", "sessions"]);
}

#[test]
fn an_empty_list_opens_nothing() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let (port, hits) = filter();
    let codes = |servers: &[(&str, u16)]| {
        let plan = Plan {
            rules: rules(servers, &[]),
            offline: false,
            filter: port,
            with_nono: true,
            mounts: &[],
        };
        let request = "CONNECT a.test:443";
        let mut yard = plan.start(&["/usr/bin/python3", "-c", ASK, "", request, request]);
        yard.go_on();
        yard.end().0
    };
    let twice = |code| {
        [
            format!("CONNECT a.test:443 {code}"),
            format!("CONNECT a.test:443 {code}"),
        ]
    };
    assert_eq!(codes(&[]), twice(403));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(codes(&[("a.test", 443)]), twice(200));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn no_question_appears_after_a_blocked_file_even_when_enter_waits() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let dir = folder();
    let marker = dir.path().join("marker");
    fs::write(&marker, SECRET).unwrap();
    let nono = nono();
    let plan = Plan {
        rules: rules(&[], &[]),
        offline: true,
        filter: 0,
        with_nono: true,
        mounts: &[("--ro-bind", marker, "/var/marker")],
    };
    let words = plan.command(dir.path(), &nono, &["/usr/bin/cat", "/var/marker"]);
    let says = |words: &[OsString], seconds: &str| {
        let quoted = |word: &OsString| format!("'{}'", word.to_str().unwrap());
        let line = words.iter().map(quoted).collect::<Vec<_>>().join(" ");
        // `script` gives the yard a terminal, and types what it gets as input.
        let mut script = Command::new("/usr/bin/timeout");
        script.args([
            "-k1",
            seconds,
            "/usr/bin/script",
            "-qec",
            &line,
            "/dev/null",
        ]);
        let (input, mut enter) = std::io::pipe().unwrap();
        enter.write_all(b"\n\n\n").unwrap();
        let script = script.env("SHELL", "/bin/sh").stdin(input);
        let output = keep(&nono, script).output().unwrap();
        drop(enter);
        String::from_utf8(output.stdout).unwrap()
    };

    // The control: without these words, nono offers to open the file for later runs,
    // and waits for an answer until the time is over.
    let quiet = ["--silent", "--no-rollback-prompt", "--suppress-save-prompt"];
    let mut loud = words.clone();
    let place = loud.iter().position(|word| word == quiet[2]).unwrap();
    assert_eq!(loud.remove(place + 1), "/");
    loud.retain(|word| !quiet.iter().any(|q| word == q));
    assert!(says(&loud, "5").contains("Review denied paths"));

    let text = says(&words, "20");
    // At its end nono resets the terminal. Those codes hold no word, unlike a question.
    let codes = |line: &str| line.starts_with('\x1b') && !line.contains(' ');
    let lines = text.lines().map(str::trim);
    let lines: Vec<_> = lines
        .filter(|line| !line.is_empty() && !codes(line))
        .collect();
    // The terminal shows the waiting Enter anywhere in the answer, also in the middle of a word.
    let solid = |text: &str| text.split_whitespace().collect::<String>();
    let said = solid(&lines.concat());
    let expected = solid(&format!("cat: /var/marker: {DENIED}"));
    assert_eq!(said.trim_start_matches("/usr/bin/"), expected);
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

fn record_in(state: &Path) -> NonoRecord {
    NonoRecord::new(File::open(state).unwrap().into())
}

/// `(name, port, allowed)` of each connection.
fn seen(events: Vec<LogEvent>) -> Vec<(String, u16, bool)> {
    let connection = |event| match event {
        LogEvent::Connection {
            host,
            port,
            decision,
            ..
        } => (host, port, decision == ConnectionDecision::Allowed),
        other => panic!("{other:?}"),
    };
    events.into_iter().map(connection).collect()
}

#[test]
fn the_record_of_a_yard_is_read_from_outside_and_checked() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let (port, _) = filter();
    let plan = Plan {
        rules: rules(&[("a.test", 443)], &[]),
        offline: false,
        filter: port,
        with_nono: true,
        mounts: &[],
    };
    // nono writes the arguments and the query into its record. The long one makes a long line.
    let long = SECRET.repeat(7000);
    let plain = format!("GET http://a.test:8080/?{SECRET}");
    let requests = [
        "CONNECT me@x.test:443",
        "CONNECT x.test:0",
        &plain,
        "CONNECT a.test:443",
    ];
    let last = "CONNECT last.test:22";
    let command = [
        &["/usr/bin/python3", "-c", ASK, &long],
        &requests[..],
        &[last],
    ]
    .concat();
    let mut yard = plan.start(&command);
    let codes = [
        "me@x.test:443 403",
        "x.test:0 403",
        "http://a.test:8080/ 200",
        "a.test:443 200",
    ];
    for code in codes {
        assert!(yard.line().ends_with(code));
    }
    let state = yard.state();
    let mut record = NonoRecord::new(state.try_clone().unwrap().into());
    // nono writes down an allowed connection only after its answer.
    let mut events = Vec::new();
    let end = Instant::now() + Duration::from_secs(5);
    while events.len() < 3 && Instant::now() < end {
        events.extend(record.drain().unwrap());
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!format!("{events:?}").contains(SECRET));
    // The plain request has no port in the record. The filter logs it.
    let name = |name: &str, port, allowed| (name.to_owned(), port, allowed);
    let first = [
        name("x.test", 443, false),
        name("x.test", 0, false),
        name("a.test", 443, true),
    ];
    assert_eq!(seen(events), first);
    assert!(record.drain().unwrap().is_empty());

    yard.go_on();
    let (lines, status) = yard.end();
    assert_eq!(lines, [format!("{last} 403")]);
    assert_eq!(status.code(), Some(0));
    // The yard is gone, and the open folder still shows the rest.
    assert_eq!(
        seen(record.finish().unwrap()),
        [name("last.test", 22, false)]
    );

    let run_dir = folder();
    let nono = nono();
    let check = |record: &NonoRecord| {
        let status = record.verify(&nono, run_dir.path());
        assert_eq!(
            fs::read_dir(run_dir.path()).unwrap().count(),
            0,
            "a copy is left"
        );
        status
    };
    assert_eq!(check(&record), NonoAuditStatus::Intact);

    // The same record, changed in a copy of the test.
    let copy = folder();
    let nonos = format!("/proc/{}/fd/{}/nono", std::process::id(), state.as_raw_fd());
    let copied = Command::new("cp")
        .arg("-r")
        .arg(nonos)
        .arg(copy.path())
        .status();
    assert!(copied.unwrap().success());
    let mut again = record_in(copy.path());
    again.finish().unwrap();
    assert_eq!(check(&again), NonoAuditStatus::Intact);
    let audit = copy.path().join("nono/audit");
    let is_dir = |path: &PathBuf| path.is_dir();
    let session = fs::read_dir(&audit)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(is_dir)
        .unwrap();
    let events = session.join("audit-events.ndjson");
    let text = fs::read_to_string(&events).unwrap();
    fs::write(&events, text.replace("last.test", "lost.test")).unwrap();
    assert!(matches!(check(&again), NonoAuditStatus::Tampered { .. }));
    fs::write(&events, text).unwrap();
    assert_eq!(check(&again), NonoAuditStatus::Intact);

    let unavailable = |status, part: &str| match status {
        NonoAuditStatus::Unavailable { detail } => assert!(detail.contains(part), "{detail}"),
        other => panic!("{other:?}"),
    };
    let summary = session.join("session.json");
    let whole = fs::read(&summary).unwrap();
    let file = File::options().append(true).open(&summary).unwrap();
    file.set_len(NONO_RECORD_LIMIT_BYTES).unwrap();
    unavailable(check(&again), "too large");
    // What a killed nono leaves: empty or cut files, or none.
    fs::write(&summary, &whole).unwrap();
    assert_eq!(check(&again), NonoAuditStatus::Intact);
    for path in [&summary, &audit.join("ledger.ndjson")] {
        let whole = fs::read(path).unwrap();
        for length in [0, whole.len() / 2] {
            fs::write(path, &whole[..length]).unwrap();
            unavailable(check(&again), "nono did not finish it");
        }
        fs::write(path, whole).unwrap();
    }
    fs::remove_file(&summary).unwrap();
    unavailable(check(&again), "No such file");
    let empty = record_in(run_dir.path());
    unavailable(empty.verify(&nono, run_dir.path()), "there is none");
}

/// Git asks first without the sign-in of the proxy, and then again with it. The real nono writes
/// the first one down as a refusal, and the log may not take it for a blocked server.
#[test]
fn a_request_without_the_sign_in_has_a_rule_of_its_own() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    const LIKE_GIT: &str = "
import base64, os, socket, urllib.parse
proxy = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
user = urllib.parse.unquote(f'{proxy.username or \"\"}:{proxy.password or \"\"}')
word = base64.b64encode(user.encode()).decode()
for name in ['a.test', 'x.test']:
    for sign_in in ['', f'Proxy-Authorization: Basic {word}\\r\\n']:
        with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
            s.sendall(f'CONNECT {name}:443 HTTP/1.1\\r\\nHost: {name}\\r\\n{sign_in}\\r\\n'.encode())
            print(name, s.recv(99).split()[1].decode(), flush=True)
input()
";
    let (port, _) = filter();
    let plan = Plan {
        rules: rules(&[("a.test", 443)], &[]),
        offline: false,
        filter: port,
        with_nono: true,
        mounts: &[],
    };
    let mut yard = plan.start(&["/usr/bin/python3", "-c", LIKE_GIT]);
    for answer in ["a.test 407", "a.test 200", "x.test 407", "x.test 403"] {
        assert_eq!(yard.line(), answer);
    }
    let mut record = NonoRecord::new(yard.state().into());
    yard.go_on();
    assert_eq!(yard.end().1.code(), Some(0));
    let events = record.finish().unwrap();
    let mut seen: Vec<_> = events
        .iter()
        .map(|event| match event {
            LogEvent::Connection {
                host,
                decision,
                rule,
                ..
            } => (&**host, *decision == ConnectionDecision::Allowed, &**rule),
            other => panic!("{other:?}"),
        })
        .collect();
    // nono writes down an allowed connection only after its answer.
    seen.sort();
    assert_eq!(
        seen,
        [
            ("a.test", false, "no-sign-in"),
            ("a.test", true, "nono"),
            ("x.test", false, "no-sign-in"),
            ("x.test", false, "nono"),
        ]
    );
}

/// Lines that nono 0.83.0 wrote, without the fields that nobody reads.
fn network(target: &str, port: &str, decision: &str) -> String {
    format!(
        r#"{{"event":{{"type":"network","event":{{"timestamp_unix_ms":1797080974250,"decision":"{decision}","target":"{target}","port":{port}}}}}}}"#
    ) + "\n"
}

/// Like [`network`], with a `denial_category` written as raw JSON, or none at all.
fn network_with_denial_category(
    target: &str,
    port: &str,
    decision: &str,
    denial_category: Option<&str>,
) -> String {
    let category = match denial_category {
        Some(raw) => format!(r#","denial_category":{raw}"#),
        None => String::new(),
    };
    format!(
        r#"{{"event":{{"type":"network","event":{{"timestamp_unix_ms":1797080974250,"decision":"{decision}","target":"{target}","port":{port}{category}}}}}}}"#
    ) + "\n"
}

/// An empty record of nono, and the folder that holds it.
fn written_record() -> (TempDir, PathBuf, File) {
    let dir = folder();
    let session = dir.path().join("nono/audit/session");
    fs::create_dir_all(&session).unwrap();
    let path = session.join("audit-events.ndjson");
    let file = File::create(&path).unwrap();
    (dir, path, file)
}

#[test]
fn only_connections_are_passed_on_and_a_half_line_waits() {
    let (dir, path, _) = written_record();
    fs::remove_file(&path).unwrap();
    let mut record = record_in(dir.path());
    assert!(record.drain().unwrap().is_empty(), "there is no record yet");

    let mut file = File::create(&path).unwrap();
    let text = [
        format!("{{\"event\":{{\"type\":\"session_started\",\"command\":[\"{SECRET}\"]}}}}\n"),
        network(
            "unix:/run/systemd/resolve/io.systemd.Resolve",
            "null",
            "deny",
        ),
        network("network syscalls (suppressed)", "null", "deny"),
        network("a.test", "null", "allow"),
        network("a.test", "443", "allow"),
        network("a/b?c d\\n.test", "0", "deny"),
    ];
    let text = text.concat();
    let (first, second) = text.split_at(text.len() - 20);
    file.write_all(first.as_bytes()).unwrap();
    let one = ("a.test".to_owned(), 443, true);
    assert_eq!(seen(record.drain().unwrap()), [one]);
    file.write_all(second.as_bytes()).unwrap();
    let events = record.finish().unwrap();
    let LogEvent::Connection { time, .. } = &events[0] else {
        panic!("{events:?}")
    };
    assert_eq!(time.unix_ms(), 1797080974250);
    assert_eq!(seen(events), [("a/b?c d\n.test".to_owned(), 0, false)]);
}

/// Only `authentication_failed` on a deny is the missing sign-in of the proxy. Every other
/// category, none at all, or one that is not text stays `nono`, and an allowed line never is. A
/// refusal of the filter is none of nono, see [`a_refusal_of_the_filter_is_no_refusal_of_nono`].
#[test]
fn only_a_deny_without_the_proxy_sign_in_gets_the_new_rule() {
    let (dir, _, mut file) = written_record();
    let lines = [
        network_with_denial_category(
            "git.sandyard.internal",
            "80",
            "deny",
            Some(r#""authentication_failed""#),
        ),
        network_with_denial_category("a.test", "443", "deny", Some(r#""host_denied""#)),
        network_with_denial_category("b.test", "443", "deny", Some(r#""endpoint_policy""#)),
        network_with_denial_category("c.test", "443", "deny", None),
        network_with_denial_category("d.test", "443", "deny", Some("42")),
        network_with_denial_category("e.test", "443", "allow", Some(r#""authentication_failed""#)),
    ];
    file.write_all(lines.concat().as_bytes()).unwrap();
    let events = record_in(dir.path()).finish().unwrap();
    let decisions_and_rules: Vec<_> = events
        .iter()
        .map(|event| match event {
            LogEvent::Connection { decision, rule, .. } => (*decision, rule.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        decisions_and_rules,
        [
            (ConnectionDecision::Blocked, "no-sign-in".to_owned()),
            (ConnectionDecision::Blocked, "nono".to_owned()),
            (ConnectionDecision::Blocked, "nono".to_owned()),
            (ConnectionDecision::Blocked, "nono".to_owned()),
            (ConnectionDecision::Blocked, "nono".to_owned()),
            (ConnectionDecision::Allowed, "nono".to_owned()),
        ]
    );
}

/// nono has let these pass, and the filter has logged its refusal itself. Only what says so in every
/// part is left out: each other line stays, with nono as the one that refused.
#[test]
fn a_refusal_of_the_filter_is_no_refusal_of_nono() {
    let (dir, _, mut file) = written_record();
    // As nono 0.83.0 writes it for a tunnel and for a plain request.
    let line = |target: &str, port: u16, decision: &str, category: &str, reason: &str| {
        let event = json!({
            "timestamp_unix_ms": 1797080974250u64, "decision": decision, "target": target,
            "port": port, "denial_category": category, "reason": reason,
        });
        json!({ "event": { "type": "network", "event": event } }).to_string() + "\n"
    };
    let status = |target: &str, port: u16, status: u16| {
        format!("enterprise proxy rejected CONNECT to {target}:{port} with status {status}")
    };
    let said = |target: &str, port: u16| status(target, port, 403);
    let (tunnel, plain) = ("external_proxy_rejected", "upstream_connect_failed");
    let of = |target: &str| format!("Upstream connect to {target} failed: {}", said(target, 80));
    let silent = "failed to read response from external proxy: connection reset";
    let lines = [
        line(
            "tunnel.test",
            8443,
            "deny",
            tunnel,
            &said("tunnel.test", 8443),
        ),
        line("plain.test", 80, "deny", plain, &of("plain.test")),
        // The filter has not answered, so it has perhaps written nothing.
        line("silent.test", 80, "deny", plain, silent),
        // The answer to another connection.
        line("other.test", 80, "deny", plain, &of("plain.test")),
        line("port.test", 8080, "deny", plain, &of("port.test")),
        // The filter did not know the server, and only this line names it.
        line(
            "a_b.test",
            443,
            "deny",
            tunnel,
            &status("a_b.test", 443, 400),
        ),
        line(
            "slow.test",
            443,
            "deny",
            tunnel,
            &status("slow.test", 443, 408),
        ),
        line(
            "busy.test",
            443,
            "deny",
            tunnel,
            &status("busy.test", 443, 503),
        ),
        // A route that does not answer is named by the filter.
        line(
            "a.sandyard.internal",
            80,
            "deny",
            plain,
            &status("a.sandyard.internal", 80, 503),
        ),
        // Nobody knows what such an answer means.
        line(
            "odd.test",
            443,
            "deny",
            tunnel,
            &status("odd.test", 443, 500),
        ),
        line(
            "mute.test",
            443,
            "deny",
            tunnel,
            "enterprise proxy rejected CONNECT",
        ),
        // nono itself, whatever the agent has put into the name.
        line(
            "host.test",
            443,
            "deny",
            "host_denied",
            &said("host.test", 443),
        ),
        line(
            "sign.test",
            443,
            "deny",
            "authentication_failed",
            &said("sign.test", 443),
        ),
        line("open.test", 443, "allow", tunnel, &said("open.test", 443)),
    ];
    file.write_all(lines.concat().as_bytes()).unwrap();
    let events = record_in(dir.path()).finish().unwrap();
    let who = events.iter().map(|event| match event {
        LogEvent::Connection { source, rule, .. } => (*source, rule.as_str()),
        other => panic!("{other:?}"),
    });
    let who: Vec<_> = who.collect();
    let (nono, filter) = (EventSource::Nono, EventSource::Filter);
    let expected = [
        ("silent.test", 80, false, nono, "nono"),
        ("other.test", 80, false, nono, "nono"),
        ("port.test", 8080, false, nono, "nono"),
        ("a_b.test", 443, false, filter, "unclear-request"),
        ("slow.test", 443, false, filter, "request-timeout"),
        ("busy.test", 443, false, filter, "too-many-connections"),
        ("odd.test", 443, false, nono, "nono"),
        ("mute.test", 443, false, nono, "nono"),
        ("host.test", 443, false, nono, "nono"),
        ("sign.test", 443, false, nono, "no-sign-in"),
        ("open.test", 443, true, nono, "nono"),
    ];
    assert_eq!(who, expected.map(|(.., source, rule)| (source, rule)));
    let names = expected.map(|(name, port, allowed, ..)| (name.to_owned(), port, allowed));
    assert_eq!(seen(events), names);
}

/// The rule and the hint of each connection.
fn rules_and_hints(events: &[LogEvent]) -> Vec<(String, u16, String, bool)> {
    let one = |event: &LogEvent| match event {
        LogEvent::Connection {
            source: EventSource::Nono,
            decision: ConnectionDecision::Blocked,
            host,
            port,
            rule,
            ..
        } => {
            let hint = sandyard::hints::blocked_hint(event, &[]);
            let no_route = hint.as_ref().is_some_and(|hint| {
                hint.reason
                    .starts_with("No route of this run has this name")
            });
            assert_eq!(hint.is_some(), no_route, "{hint:?}");
            (host.clone(), *port, rule.clone(), no_route)
        }
        other => panic!("{other:?}"),
    };
    events.iter().map(one).collect()
}

/// nono says `deny` also when a route of the run was there and the connection to it ended. Every
/// line that does not say so in each part stays a refusal.
#[test]
fn a_connection_to_a_route_that_ended_is_no_missing_route() {
    let (dir, _, mut file) = written_record();
    let line = |target: &str, decision: &str, category: &str, reason: &str| {
        // As nono 0.83.0 writes it for a plain request.
        let event = json!({
            "timestamp_unix_ms": 1797080974250u64, "mode": "reverse", "decision": decision,
            "denial_category": category, "target": target, "port": 80, "method": null,
            "path": null, "status": null, "reason": reason,
        });
        json!({ "event": { "type": "network", "event": event } }).to_string() + "\n"
    };
    let (model, other) = ("model.sandyard.internal", "other.sandyard.internal");
    let failed = "upstream_connect_failed";
    let reset = "I/O error: Connection reset by peer (os error 104)";
    let lines = [
        line(model, "deny", failed, reset),
        line(
            model,
            "deny",
            failed,
            "I/O error: Broken pipe (os error 32)",
        ),
        // Not on nono's list, also when the reason is made to look like the other one.
        line(other, "deny", "host_denied", "not in the allowlist"),
        line(other, "deny", "host_denied", reset),
        // The filter is gone or did not answer, so nobody has reached the route.
        line(
            model,
            "deny",
            failed,
            "Upstream connection failed to model.sandyard.internal: cannot connect to external \
             proxy 127.0.0.1:1: Connection refused (os error 111)",
        ),
        line(
            model,
            "deny",
            failed,
            "Upstream connection failed to model.sandyard.internal: failed to read response from \
             external proxy: I/O error: Connection reset by peer (os error 104)",
        ),
    ];
    file.write_all(lines.concat().as_bytes()).unwrap();
    let events = record_in(dir.path()).finish().unwrap();
    let expected = [
        (model, "route-connection-ended", false),
        (model, "route-connection-ended", false),
        (other, "nono", true),
        (other, "nono", true),
        (model, "nono", true),
        (model, "nono", true),
    ];
    assert_eq!(
        rules_and_hints(&events),
        expected.map(|(name, rule, no_route)| (name.to_owned(), 80, rule.to_owned(), no_route))
    );

    // A server is no route, and an open connection is none that ended.
    let (dir, _, mut file) = written_record();
    let lines = [
        line("a.test", "deny", failed, reset),
        line(model, "allow", failed, reset),
    ];
    file.write_all(lines.concat().as_bytes()).unwrap();
    for event in record_in(dir.path()).finish().unwrap() {
        assert!(
            matches!(&event, LogEvent::Connection { rule, .. } if rule == "nono"),
            "{event:?}"
        );
    }
}

/// The same with the real nono: a program that hangs up in the middle of a long answer of a route,
/// and beside it a request to a route that the run does not have.
#[test]
fn the_real_nono_says_which_connection_to_a_route_has_ended() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let filter = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 200 Connected\r\n\r\n");
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            // An answer that goes on until nono closes the connection.
            while stream.write_all(&[b'a'; 1024]).is_ok() {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });
    let (model, other) = ("model.sandyard.internal", "other.sandyard.internal");
    let plan = Plan {
        rules: rules(&[(model, 443)], &[]),
        offline: false,
        filter,
        with_nono: true,
        mounts: &[],
    };
    // `ask` reads the beginning of an answer and closes.
    let requests = [
        format!("GET http://{model}/"),
        format!("GET http://{other}/"),
        format!("GET http://{other}/again"),
    ];
    let command = [
        "/usr/bin/python3",
        "-c",
        ASK,
        "",
        &requests[0],
        &requests[1],
        &requests[2],
    ];
    let mut yard = plan.start(&command);
    assert_eq!(yard.line(), format!("GET http://{model}/ 200"));
    assert_eq!(yard.line(), format!("GET http://{other}/ 403"));
    let mut record = NonoRecord::new(yard.state().into());
    let mut events = Vec::new();
    let limit = Instant::now() + Duration::from_secs(15);
    while events.len() < 2 {
        assert!(Instant::now() < limit, "{events:?}");
        events.extend(record.drain().unwrap());
        thread::sleep(Duration::from_millis(10));
    }
    yard.go_on();
    assert_eq!(yard.end().1.code(), Some(0));
    events.extend(record.finish().unwrap());
    let mut found = rules_and_hints(&events);
    // The program goes on before nono has noticed that it hung up.
    found.sort();
    let ended = (
        model.to_owned(),
        80,
        "route-connection-ended".to_owned(),
        false,
    );
    let missing = (other.to_owned(), 80, "nono".to_owned(), true);
    assert_eq!(found, [ended, missing.clone(), missing]);
}

/// The same with the real nono, and with a filter that refuses, one that closes at once, and none.
#[test]
fn the_real_nono_says_which_refusal_is_the_one_of_the_filter() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let answering = |answer: &'static str| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        port
    };
    let refusing = answering("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    // The answer to a name that the filter does not take. Only nono can say which one it was.
    let unclear = answering("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
    let closing = answering("");
    // Keep the port bound without listening so nobody else can answer there.
    let gone = tokio::net::TcpSocket::new_v4().unwrap();
    gone.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let none = gone.local_addr().unwrap().port();
    let blocked = |name: &str, port| (name.to_owned(), port, false);
    let unlisted = blocked("x.test", 443);
    let both = [
        blocked("a.test", 443),
        blocked("a.test", 80),
        unlisted.clone(),
    ];
    for (filter, expected) in [
        (refusing, &[unlisted][..]),
        (unclear, &both),
        (closing, &both),
        (none, &both),
    ] {
        let plan = Plan {
            rules: rules(&[("a.test", 443)], &[]),
            offline: false,
            filter,
            with_nono: true,
            mounts: &[],
        };
        let requests = [
            "CONNECT a.test:443",
            "GET http://a.test/",
            "CONNECT x.test:443",
        ];
        let command = [&["/usr/bin/python3", "-c", ASK, ""], &requests[..]].concat();
        let mut yard = plan.start(&command);
        assert_eq!(yard.line(), "CONNECT a.test:443 502");
        assert_eq!(yard.line(), "GET http://a.test/ 502");
        let mut record = NonoRecord::new(yard.state().into());
        yard.go_on();
        assert_eq!(yard.end().1.code(), Some(0));
        assert_eq!(seen(record.finish().unwrap()), expected);
    }
}

#[test]
fn a_damaged_record_is_an_error() {
    let good = network("a.test", "443", "deny");
    let half = &good[..good.len() - 1];
    let blocked = ("a.test".to_owned(), 443, false);
    for (text, reason) in [
        ("no JSON\n", "a line is damaged"),
        ("\n", "a line is damaged"),
        ("{\"event\":{}}\n", "a line is damaged"),
        (
            &network("a.test", "443", "maybe"),
            "a connection is incomplete",
        ),
        (
            &network("a.test", "70000", "deny"),
            "a connection is incomplete",
        ),
        (half, "its last line has no end"),
    ] {
        let (dir, _, mut file) = written_record();
        // The complete lines before the damage are not lost.
        file.write_all((good.repeat(2) + text).as_bytes()).unwrap();
        let mut record = record_in(dir.path());
        let e = record.finish().unwrap_err();
        assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
        assert!(e.message.contains(reason), "{text:?}: {}", e.message);
        assert_eq!(seen(record.left_over()), [blocked.clone(), blocked.clone()]);
        assert!(record.left_over().is_empty());
    }

    let (dir, path, mut file) = written_record();
    file.write_all(good.as_bytes()).unwrap();
    let mut record = record_in(dir.path());
    assert_eq!(record.drain().unwrap().len(), 1);
    file.set_len(10).unwrap();
    let e = record.drain().unwrap_err();
    assert!(e.message.contains("it became shorter"), "{}", e.message);

    file.set_len(0).unwrap();
    file.write_at(good.as_bytes(), 0).unwrap();
    file.set_len(NONO_RECORD_LIMIT_BYTES).unwrap();
    let mut record = record_in(dir.path());
    let e = record.drain().unwrap_err();
    assert_eq!(e.kind, RefusalKind::LogLimitExceeded);
    assert_eq!(seen(record.left_over()), [blocked]);

    // A second record is noticed at once, and also after the first one is open.
    file.set_len(good.len() as u64).unwrap();
    let mut record = record_in(dir.path());
    record.drain().unwrap();
    let second = dir.path().join("nono/audit/second");
    fs::create_dir(&second).unwrap();
    fs::write(second.join("audit-events.ndjson"), &good).unwrap();
    for mut record in [record, record_in(dir.path())] {
        let e = record.drain().unwrap_err();
        assert!(e.message.contains("there are two"), "{}", e.message);
    }

    fs::remove_dir_all(&second).unwrap();
    fs::rename(&path, dir.path().join("elsewhere")).unwrap();
    symlink(dir.path().join("elsewhere"), &path).unwrap();
    let e = record_in(dir.path()).drain().unwrap_err();
    assert!(e.message.contains("symbolic links"), "{}", e.message);

    // A folder in place of the record ends at once with an error.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let e = record_in(dir.path()).drain().unwrap_err();
    assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
    assert!(e.message.contains("invalid data"), "{}", e.message);

    // A FIFO in place of the record ends at once instead of blocking on open.
    fs::remove_dir(&path).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let state = dir.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let _ = tx.send(record_in(&state).drain());
    });
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Err(e)) => {
            worker.join().unwrap();
            assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
            assert!(e.message.contains("invalid data"), "{}", e.message);
        }
        Ok(Ok(events)) => {
            worker.join().unwrap();
            panic!("FIFO record was accepted: {events:?}");
        }
        Err(_) => {
            // Unblock the stuck reader cleanly before failing the test.
            let _ = File::options().write(true).open(&path);
            let _ = worker.join();
            panic!("opening a FIFO in place of a record did not fail at once");
        }
    }
}

// ---------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------

#[test]
fn the_probe_runs_in_an_offline_yard() {
    if needs::skip(&[Need::Bubblewrap]) {
        return;
    }
    let dir = folder();
    let binary = nono();
    let run = |with_nono| {
        let plan = Plan {
            rules: rules(&[], &[]),
            offline: true,
            filter: 0,
            with_nono,
            mounts: &[],
        };
        let words = plan.command(dir.path(), &binary, &PROBE_COMMAND);
        keep(&binary, Command::new(&words[0]).args(&words[1..]))
            .output()
            .unwrap()
    };
    let control = run(false);
    assert!(control.status.success() && control.stderr.is_empty());
    judge_probe(&run(true)).unwrap();
    dir.close().unwrap();
}

#[test]
fn the_probe_fails_without_the_exact_refusal() {
    let judge = |code: i32, stdout: &str, stderr: &str| {
        judge_probe(&Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    };
    let name = "/usr/bin/ls\n";
    let refusal = "/usr/bin/ls: cannot open directory '/': Permission denied\n";
    judge(2, name, refusal).unwrap();
    for (code, stdout, stderr) in [
        // nono let the command see the folder.
        (0, "/usr/bin/ls\n\n/:\nusr\n", ""),
        (2, "/usr/bin/ls\n\n/:\nusr\n", refusal),
        // nono itself did not start.
        (
            1,
            "",
            "nono: writing the user namespace id maps failed (Permission denied)\n",
        ),
        (2, "", refusal),
        (124, name, refusal),
        (2, name, &format!("nono: a warning\n{refusal}")),
        (2, name, "ls: cannot access '/': Permission denied\n"),
    ] {
        let e = judge(code, stdout, stderr).unwrap_err();
        assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
    }
}

#[test]
fn nono_pins_match_x86_64_and_arm64_and_refuse_wrong_checksum() {
    let (x86_archive, x86_sum) = nono_pin_for("x86_64").unwrap();
    let (arm_archive, arm_sum) = nono_pin_for("aarch64").unwrap();
    assert_eq!(x86_archive, "nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz");
    assert_eq!(arm_archive, "nono-v0.83.0-aarch64-unknown-linux-gnu.tar.gz");
    assert_eq!(x86_sum, NONO_X86_64_BINARY_SHA256);
    assert_eq!(arm_sum, NONO_AARCH64_BINARY_SHA256);
    // Pinned Arm64 binary checksum from nolabs-ai/nono v0.83.0 release archive
    // `nono-v0.83.0-aarch64-unknown-linux-gnu.tar.gz` (archive SHA-256
    // `32916356a4c3a4d73a0ebe49586fddab0e8bd9d09652add359785ea02da5bed2`).
    assert_eq!(
        arm_sum,
        "60bcd7192048e11ea586064e3d2c7cb224a1502b3c99387849ec5b4ab0963b20"
    );
    assert_ne!(arm_sum, x86_sum);
    assert_ne!(
        arm_sum,
        "32916356a4c3a4d73a0ebe49586fddab0e8bd9d09652add359785ea02da5bed2"
    );
    assert!(nono_pin_for("riscv64").is_none());

    // Positive control: the binary of this computer verifies against the pin of its processor.
    let (here, here_archive, other, other_archive, other_sum) = match std::env::consts::ARCH {
        "x86_64" => ("x86_64", x86_archive, "aarch64", arm_archive, arm_sum),
        _ => ("aarch64", arm_archive, "x86_64", x86_archive, x86_sum),
    };
    verify_nono_binary_for(&program(), here).unwrap();

    // It must fail verification against the pin of the other processor, and the hint names the
    // archive and checksum of that one.
    let err = verify_nono_binary_for(&program(), other).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NonoVerificationFailed);
    assert!(err.message.contains("its checksum is"), "{err}");
    let hint = err.hint.as_deref().unwrap();
    assert!(hint.contains(other_archive), "{hint}");
    assert!(hint.contains(other_sum), "{hint}");
    assert!(!hint.contains(here_archive), "{hint}");

    let err = verify_nono_binary_for(&program(), "riscv64").unwrap_err();
    assert_eq!(err.kind, RefusalKind::NonoVerificationFailed);
    assert!(err.message.contains("riscv64"), "{err}");
}
