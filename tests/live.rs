//! Yards started with `--live` (F49, F52, and the changed F5, F12 and F13).
//!
//! In a `--live` yard nono's list of names is open and Sandyard's filter decides alone, so that
//! `sandyard allow` opens a name while the yard runs. Every other yard keeps both checks. The
//! trap: behind another proxy, nono takes an empty list as "every name", so these tests look at
//! the profile that is really on the disk, for each kind of yard.
//!
//! Three groups, each where it can run:
//! - command line and rules: anywhere;
//! - a small yard of bubblewrap and the real nono, with a filter of the test that lets every name
//!   through (a filter without its list check): only where nono may make user namespaces, which
//!   is the step "Run tests" of `ci.yml`, or an owner's computer;
//! - the real filter in a private network, and whole yards through the real program: the step
//!   "All tests of the supervisor".

mod helpers;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use helpers::{
    failpoints::{ASK, outside, roles, skipped, until},
    needs::{self, Need},
    owner::{Owner, end, wait, words},
    servers::{PUBLIC, SILENT_INSIDE, client_hello, private_network},
};
use sandyard::cli::{Command as Cli, parse_args};
use sandyard::log::read_run_log;
use sandyard::nono::{
    NONO_STATE, NameCheck, NonoRecord, build_nono_args, nono_environment, place_in_yard,
    verify_nono_binary, write_profile_for,
};
use sandyard::nono_words::{PROGRAM, TO_THE_FILTER};
use sandyard::rules::load_effective_rules;
use sandyard::types::{
    AllowedServer, CheckedFile, ConnectionDecision, EffectiveRules, EndReason, EventSource,
    LogEvent, NonoAuditStatus, RefusalKind, RunOverrides, SandyardPaths,
};
use serde_json::{Value, json};
use tempfile::TempDir;

/// What the start says of each kind. The texts are spelt out here, so that a change shows.
const LIVE_YARD: &str = "This yard runs with --live: only Sandyard's filter checks the names of \
    servers, and `allow` opens a name at once. nono's list is open here, so nono does not check \
    them a second time";
const ORDINARY_YARD: &str = "Both nono and Sandyard's filter check each name, and nono reads its \
    list only at the start, so `allow` works from the next start.";

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

fn folder() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

fn listing(servers: &[&str]) -> EffectiveRules {
    let mut rules = EffectiveRules {
        rules: Default::default(),
        preset: None,
        checksum_sha256: String::new(),
    };
    for (host, port) in servers
        .iter()
        .map(|s| s.split_once(':').unwrap_or((s, "443")))
    {
        rules.rules.allowed_servers.push(AllowedServer {
            host: host.to_owned(),
            port: port.parse().unwrap(),
        });
    }
    rules
}

// ---------------------------------------------------------------------------
// The command line and the rules
// ---------------------------------------------------------------------------

/// `--live` has one spelling. Any other is refused by the command line, before anything is done,
/// and a run without it is an ordinary one.
#[test]
fn the_flag_has_one_spelling_and_nothing_else_makes_a_yard_live() {
    let live = |words: &[&str]| match parse_args(words).map(|cli| cli.command) {
        Ok(Cli::Run { live, .. }) => Ok(live),
        Ok(_) => panic!("{words:?}"),
        Err(e) => Err(e.to_string()),
    };
    assert_eq!(live(&["sandyard", "run", "--live", "--", "true"]), Ok(true));
    assert_eq!(live(&["sandyard", "run", "--", "true"]), Ok(false));
    assert_eq!(live(&["sandyard", "run", "codex"]), Ok(false));
    // After `--`, the word belongs to the command.
    assert_eq!(live(&["sandyard", "run", "--", "--live"]), Ok(false));
    for wrong in [
        "--live=true",
        "--live=false",
        "--live=1",
        "--Live",
        "--LIVE",
        "--liv",
        "-l",
        "--live-yard",
    ] {
        let said = live(&["sandyard", "run", wrong, "--", "true"]);
        assert!(said.is_err(), "{wrong}: {said:?}");
    }
}

/// Neither the owner's settings nor the rules of a yard know `live`: it is refused there, and
/// so the next start of such a yard is refused instead of opening anything.
#[test]
fn no_rules_file_can_make_a_yard_live() {
    let dir = folder();
    let paths = SandyardPaths::with_base(dir.path());
    let yard_dir = dir.path().join("yard");
    fs::create_dir(&yard_dir).unwrap();
    fs::set_permissions(&yard_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let yard_rules = yard_dir.join("rules.toml");
    // The file that says which project the yard belongs to. Without it Sandyard refuses the yard
    // before it reads any rule.
    let identity = format!(
        "{{\"project_id\":\"{}\",\"preset\":null,\"project\":\"/nowhere\"}}",
        "a".repeat(64)
    );
    fs::write(yard_dir.join("identity"), identity).unwrap();
    fs::set_permissions(yard_dir.join("identity"), fs::Permissions::from_mode(0o600)).unwrap();
    for text in [
        "live = true\n",
        "[network]\nlive = true\n",
        "allowed_servers = []\nlive = 1\n",
    ] {
        fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        fs::write(&paths.config_file, text).unwrap();
        let e = load_effective_rules(&paths, None, None, &RunOverrides::default()).unwrap_err();
        assert_eq!(e.kind, RefusalKind::InvalidRules, "{text}: {e}");
        assert!(e.message.contains("unknown field"), "{text}: {e}");
        fs::remove_file(&paths.config_file).unwrap();
        fs::write(&yard_rules, text).unwrap();
        fs::set_permissions(&yard_rules, fs::Permissions::from_mode(0o600)).unwrap();
        let rules = Some(&*yard_rules);
        let e = load_effective_rules(&paths, rules, None, &RunOverrides::default()).unwrap_err();
        assert_eq!(e.kind, RefusalKind::InvalidRules, "{text}: {e}");
        assert!(e.message.contains("unknown field"), "{text}: {e}");
    }
    // The control: the same files without the word are read.
    fs::write(&yard_rules, "allowed_servers = []\n").unwrap();
    let rules = Some(&*yard_rules);
    load_effective_rules(&paths, rules, None, &RunOverrides::default()).unwrap();
}

// ---------------------------------------------------------------------------
// A small yard: bubblewrap, the real nono, and a filter of the test that checks no name
// ---------------------------------------------------------------------------

/// nono may make user namespaces only in the step "Run tests" of `ci.yml`, not in the step of
/// the whole yards, which sets `SANDYARD_TEST_DOOR`. These tests run in the first one, which
/// checks that they did; the other step leaves them out with `--skip`.
fn small_yard_can_start() -> bool {
    let here = std::env::var_os("SANDYARD_TEST_DOOR").is_none();
    if !here {
        skipped("nono may make user namespaces only in the step \"Run tests\" of ci.yml");
    }
    here && !needs::skip(&[Need::Bubblewrap])
}

fn nono() -> CheckedFile {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let path = target.join("nono/nono");
    assert!(
        path.is_file(),
        "put nono 0.83.0 at {path:?}, see the CI file"
    );
    verify_nono_binary(&path).unwrap()
}

/// A filter that lets every name through and counts the tunnels: the filter of a test build
/// without the list check.
fn filter_without_list_check() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let hits = count.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            hits.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut stream: TcpStream = stream.unwrap();
                let mut request = [0; 4096];
                if std::io::Read::read(&mut stream, &mut request).is_ok_and(|n| n > 0) {
                    let _ = write!(stream, "HTTP/1.1 200 Connected\r\n\r\n");
                }
            });
        }
    });
    (port, count)
}

/// Asks nono's proxy for each target, prints its answer code, and waits for a line before the
/// end, so that the test can open nono's record from outside meanwhile.
const ASK_EACH: &str = "
import base64, os, socket, sys, urllib.parse
proxy = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
user = urllib.parse.unquote(f'{proxy.username or \"\"}:{proxy.password or \"\"}')
word = base64.b64encode(user.encode()).decode()
for target in sys.argv[1:]:
    with socket.create_connection((proxy.hostname, proxy.port), 5) as s:
        s.sendall(f'CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\nProxy-Authorization: Basic {word}\\r\\n\\r\\n'.encode())
        print(target, s.recv(99).split()[1].decode(), flush=True)
input()
";

struct SmallYard {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<String>,
    _dir: TempDir,
}

impl SmallYard {
    /// The same outer wall as the small yard of `tests/nono.rs`, with the profile that the
    /// supervisor writes for `check`, and nono's filter at `filter`.
    fn start(rules: &EffectiveRules, check: NameCheck, filter: u16, targets: &[&str]) -> Self {
        let dir = folder();
        let nono = nono();
        let mut words: Vec<OsString> = "/usr/bin/bwrap --die-with-parent --unshare-user \
            --unshare-pid --unshare-ipc --unshare-uts --clearenv --setenv PATH /usr/bin:/bin \
            --proc /proc --dev /dev --size 67108864 --tmpfs /dev/shm --ro-bind /usr /usr \
            --ro-bind-try /etc/alternatives /etc/alternatives --ro-bind-try /etc/ld.so.cache \
            /etc/ld.so.cache --size 67108864 --tmpfs /tmp --tmpfs /run --dir /run/nono-home \
            --size 67108864 --tmpfs /run/nono-state --dir /home/yard --dir /work/shop \
            --chdir /work/shop"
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
        let file = nono.raw_fd().to_string();
        assert_eq!(place_in_yard(&nono), PROGRAM[1]);
        add(&["--ro-bind-fd", &file, PROGRAM[1]]);
        let profile = dir.path().join("profile.json");
        write_profile_for(&profile, rules, &["PATH".to_owned()], check).unwrap();
        add(&[
            "--ro-bind",
            profile.to_str().unwrap(),
            "/run/profile.json",
            "--",
        ]);
        words.push(PROGRAM[1].into());
        let mut command: Vec<OsString> = ["/usr/bin/python3", "-c", ASK_EACH]
            .iter()
            .map(Into::into)
            .collect();
        command.extend(targets.iter().map(Into::into));
        let real = format!("127.0.0.1:{filter}");
        for word in build_nono_args(Path::new("/run/profile.json"), false, &command) {
            let is_filter = word == TO_THE_FILTER[1];
            words.push(if is_filter { (&real).into() } else { word });
        }
        let (mut output, theirs) = std::io::pipe().unwrap();
        let raw = nono.raw_fd();
        let mut start = Command::new(&words[0]);
        start.args(&words[1..]);
        // SAFETY: fcntl with plain numbers is allowed between fork and exec.
        unsafe {
            start.pre_exec(move || {
                libc::fcntl(raw, libc::F_SETFD, 0);
                Ok(())
            });
        }
        let mut child = start
            .stdin(Stdio::piped())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs)
            .spawn()
            .unwrap();
        drop(nono);
        let (sender, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(&mut output).lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        Self {
            input: child.stdin.take(),
            child,
            lines,
            _dir: dir,
        }
    }

    fn line(&self) -> String {
        let line = self.lines.recv_timeout(Duration::from_secs(15));
        line.expect("the small yard says nothing more")
    }

    /// nono's folder, opened from outside through bubblewrap's child.
    fn state(&self) -> File {
        let pid = self.child.id();
        let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();
        let first = Path::new("/proc").join(children.trim());
        File::open(first.join("root").join(&NONO_STATE[1..])).unwrap()
    }

    /// Lets the command end, and waits until nothing in the yard holds its output any more:
    /// nono finishes its record only then.
    fn end(mut self) {
        self.input.as_mut().unwrap().write_all(b"\n").unwrap();
        let ended = Instant::now() + Duration::from_secs(15);
        while self.lines.recv_timeout(Duration::from_secs(15)).is_ok() {
            assert!(Instant::now() < ended, "the small yard goes on talking");
        }
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < ended, "the small yard does not end");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for SmallYard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// F5 and F12, first half: in an ordinary yard nono holds on its own. With a filter that lets
/// every name through, an unlisted name is still refused by nono and never reaches the filter.
#[test]
fn in_an_ordinary_yard_nono_refuses_what_a_filter_without_its_check_would_pass() {
    if !small_yard_can_start() {
        return;
    }
    let (port, hits) = filter_without_list_check();
    let ordinary = NameCheck::of_run(false);
    for listed in [&["listed.test"][..], &[]] {
        let yard = SmallYard::start(&listing(listed), ordinary, port, &["unlisted.test:443"]);
        assert_eq!(yard.line(), "unlisted.test:443 403", "{listed:?}");
        yard.end();
        assert_eq!(hits.load(Ordering::SeqCst), 0, "{listed:?}");
    }
    // The control: the same filter passes a listed name, so it really checks nothing.
    let yard = SmallYard::start(
        &listing(&["listed.test"]),
        ordinary,
        port,
        &["listed.test:443"],
    );
    assert_eq!(yard.line(), "listed.test:443 200");
    yard.end();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// F5 and F12, second half: in a `--live` yard nono passes every name to the filter, so the
/// filter alone holds (see the whole yards below), and nono's record is still written and still
/// checked: a changed record is found.
#[test]
fn in_a_live_yard_nono_passes_every_name_and_its_record_is_still_checked() {
    if !small_yard_can_start() {
        return;
    }
    let (port, hits) = filter_without_list_check();
    let live = NameCheck::of_run(true);
    let targets = ["unlisted.test:443", "listed.test:443"];
    let yard = SmallYard::start(&listing(&["listed.test"]), live, port, &targets);
    for target in targets {
        assert_eq!(yard.line(), format!("{target} 200"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let state = yard.state();
    let mut record = NonoRecord::new(state.try_clone().unwrap().into());
    let mut events = Vec::new();
    let by = Instant::now() + Duration::from_secs(5);
    while events.len() < 2 && Instant::now() < by {
        events.extend(record.drain().unwrap());
        thread::sleep(Duration::from_millis(10));
    }
    let names: Vec<_> = events
        .iter()
        .map(|event| match event {
            LogEvent::Connection { host, decision, .. } => (host.clone(), *decision),
            other => panic!("{other:?}"),
        })
        .collect();
    let allowed = ConnectionDecision::Allowed;
    let expected = [
        ("unlisted.test".to_owned(), allowed),
        ("listed.test".to_owned(), allowed),
    ];
    assert_eq!(names, expected);

    // nono finishes its record at the end. A copy of it is checked as the supervisor checks it,
    // and then changed.
    yard.end();
    record.finish().unwrap();
    let copy = folder();
    let nonos = format!("/proc/{}/fd/{}/nono", std::process::id(), state.as_raw_fd());
    let copied = Command::new("cp")
        .arg("-r")
        .arg(nonos)
        .arg(copy.path())
        .status();
    assert!(copied.unwrap().success());
    let run_dir = folder();
    let nono = nono();
    assert_eq!(
        record.verify(&nono, run_dir.path()),
        NonoAuditStatus::Intact
    );
    let mut again = NonoRecord::new(File::open(copy.path()).unwrap().into());
    again.finish().unwrap();
    assert_eq!(again.verify(&nono, run_dir.path()), NonoAuditStatus::Intact);
    let audit = copy.path().join("nono/audit");
    let session: PathBuf = fs::read_dir(&audit)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    let events = session.join("audit-events.ndjson");
    let text = fs::read_to_string(&events).unwrap();
    assert!(text.contains("unlisted.test"));
    fs::write(&events, text.replace("unlisted.test", "unlisted.tess")).unwrap();
    assert!(matches!(
        again.verify(&nono, run_dir.path()),
        NonoAuditStatus::Tampered { .. }
    ));
}

// ---------------------------------------------------------------------------
// F52: the real filter, with a name allowed while it runs
// ---------------------------------------------------------------------------

/// A name allowed live goes through the same filter as one allowed at the start: the refused
/// addresses of F28, port 80 and plain HTTP of F30, and after `deny`, no lookup at all (F29).
/// `FilterHandle::allow_server` is what the supervisor of a `--live` yard calls.
#[test]
fn a_name_allowed_live_passes_every_check_of_a_start() {
    private_network(|net| {
        let inside = net.servers_inside();
        let far = net.server(PUBLIC, 443, "");
        let mut filter = net.filter(&[]);
        let mut capture = net.capture();
        let live = |filter: &mut helpers::servers::Filter, name: &str, port| {
            let server = AllowedServer {
                host: name.to_owned(),
                port,
            };
            filter.handle.allow_server(&server).unwrap();
        };

        // Before `allow`, the filter alone refuses, without a lookup.
        filter.refuses("open.example:443", "not-on-list");
        assert_eq!(capture.seen(b"\x04open\x07example"), 0);

        // Every inside address stays refused for a name allowed live.
        let addresses: Vec<&str> = inside
            .iter()
            .map(|(a, _)| *a)
            .chain(SILENT_INSIDE)
            .collect();
        for (number, address) in addresses.iter().enumerate() {
            let name = format!("inside-{number}.example");
            net.name(&name, &[address]);
            live(&mut filter, &name, 443);
            filter.refuses(&format!("{name}:443"), "address-refused");
            net.name(&name, &[PUBLIC, address]);
            filter.refuses(&format!("{name}:443"), "address-refused");
        }
        for server in inside.iter().map(|(_, s)| s) {
            assert_eq!(server.seen().len(), 0);
        }

        // Port 80 can never be allowed, also not live, and plain HTTP never passes on 443.
        let plain = AllowedServer {
            host: "open.example".to_owned(),
            port: 80,
        };
        let e = filter.handle.allow_server(&plain).unwrap_err();
        assert_eq!(e.kind, RefusalKind::InvalidRules);
        net.name("open.example", &[PUBLIC]);
        live(&mut filter, "open.example", 443);
        filter.refuses("open.example:80", "plain-http");
        let (status, mut yard) = filter.ask("open.example:443");
        assert_eq!(status, 200);
        yard.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(helpers::servers::read_rest(&mut yard), b"");
        assert_eq!(filter.event().rule, "not-tls");
        assert_eq!(far.seen().len(), 0);

        // The control: the name allowed live reaches the server.
        let (status, mut yard) = filter.ask("open.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        helpers::servers::until("the server is reached", || !far.seen().is_empty());
        drop(yard);

        // `deny` takes it away again, and the next request makes no lookup.
        let server = AllowedServer {
            host: "open.example".to_owned(),
            port: 443,
        };
        filter.handle.deny_server(&server).unwrap();
        let _ = capture.seen(b"\x04open\x07example");
        let before = far.seen().len();
        loop {
            // Events of the connection above may still come.
            let (status, _) = filter.ask("open.example:443");
            assert_eq!(status, 403);
            let event = filter.event();
            if event.rule == "not-on-list" && event.host == "open.example" {
                break;
            }
        }
        assert_eq!(capture.seen(b"\x04open\x07example"), 0);
        assert_eq!(far.seen().len(), before);
    });
}

// ---------------------------------------------------------------------------
// Whole yards through the real program
// ---------------------------------------------------------------------------

/// Waits in the yard until the test lets it end, after saying that it is ready.
const HOLD: &str = "touch /home/yard/ready; while [ ! -e /home/yard/go ]; do sleep 0.05; done";

/// The newest run of this owner, which has a log as soon as it starts.
fn newest_run(owner: &Owner) -> String {
    owner.runs().pop().expect("a run")
}

/// Starts `words` in the yard that the run makes or takes, and reads the profile of nono that
/// its supervisor has written, while the run goes on.
fn profile_of_run(owner: &Owner, yard: &str, words: &[&str]) -> (Value, String) {
    let home = owner.paths().yards_dir.join(yard).join("home");
    for name in ["ready", "go"] {
        let _ = fs::remove_file(home.join(name));
    }
    let mut all = words.to_vec();
    all.extend(["--", "/bin/sh", "-c", HOLD]);
    let run = owner
        .run(&all)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("the yard is ready", Duration::from_secs(60), || {
        home.join("ready").exists()
    });
    let id = newest_run(owner);
    let path = owner.paths().runtime_dir.join(&id).join("profile.json");
    let profile: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    fs::write(home.join("go"), "").unwrap();
    let (code, _, err) = words_of(run);
    assert_eq!(code, Some(0), "{err}");
    (profile, err)
}

fn words_of(run: Child) -> (Option<i32>, String, String) {
    words(wait(run))
}

fn network(profile: &Value) -> Value {
    profile["network"].clone()
}

fn without_network(profile: &Value) -> Value {
    let mut profile = profile.clone();
    profile.as_object_mut().unwrap().remove("network");
    profile
}

/// The trap of the card: only a run started with `--live` gets nono's open list, whatever came
/// before it. Each profile is read from the disk while its run goes on.
#[test]
fn only_a_run_started_with_live_writes_an_open_profile() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let open = json!({ "allow_domain": [] });
    let nobody = json!({ "allow_domain": [], "deny_domain": ["*"] });

    // An empty list: nothing in an ordinary yard, everything to the filter in a live one.
    let (first, err) = profile_of_run(&owner, "yard-1", &[]);
    assert_eq!(network(&first), nobody);
    assert!(err.contains(ORDINARY_YARD), "{err}");
    let (live, err) = profile_of_run(&owner, "yard-1", &["--live"]);
    assert_eq!(network(&live), open);
    assert!(err.contains(LIVE_YARD), "{err}");
    assert!(!err.contains(ORDINARY_YARD), "{err}");
    // Every other setting is the same: the walls, the variables, the local sockets.
    assert_eq!(without_network(&first), without_network(&live));

    // A name on the list, from the owner's settings and from the yard's own rules.
    let (code, _, err) = end(owner.sandyard().args(["allow", "--global", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = end(owner.sandyard().args(["allow", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    let listed = json!({ "allow_domain": ["chatgpt.com", "shop.example"] });
    let (again, _) = profile_of_run(&owner, "yard-1", &[]);
    assert_eq!(network(&again), listed);
    let (live, _) = profile_of_run(&owner, "yard-1", &["--live"]);
    assert_eq!(network(&live), open);
    // A restart without `--live` after a live run is ordinary again.
    let (after_live, _) = profile_of_run(&owner, "yard-1", &[]);
    assert_eq!(network(&after_live), listed);

    // `allow`, also with `--global`, never changes the profile of a running ordinary yard, and
    // nono there still refuses the name.
    let home = owner.paths().yards_dir.join("yard-1").join("home");
    for name in ["ready", "go", "asked"] {
        let _ = fs::remove_file(home.join(name));
    }
    let script = format!(
        "{ASK}
import os, time
open('/home/yard/ready', 'w').close()
while not os.path.exists('/home/yard/go'): time.sleep(0.05)
open('/home/yard/asked', 'w').write(ask('platform.claude.com') + '|' + ask('api.anthropic.com'))
"
    );
    let run = owner
        .run(&["--", "/usr/bin/python3", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("the yard is ready", Duration::from_secs(60), || {
        home.join("ready").exists()
    });
    let id = newest_run(&owner);
    let path = owner.paths().runtime_dir.join(&id).join("profile.json");
    let before = fs::read(&path).unwrap();
    let (code, out, err) = end(owner
        .sandyard()
        .args(["allow", "--global", "platform.claude.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.starts_with(
            "platform.claude.com:443 is on the global list from the next start.\n\
             For later starts, the global list alone does not open it in yard yard-1. To add it there, run "
        ),
        "{out}"
    );
    let keeps = "This changes nothing in 1 running yard without --live while it runs:";
    assert!(out.contains(keeps), "{out}");
    let (code, out, err) = end(owner.sandyard().args(["allow", "api.anthropic.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Yard yard-1 runs without --live"), "{out}");
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::write(home.join("go"), "").unwrap();
    let (code, _, err) = words_of(run);
    assert_eq!(code, Some(0), "{err}");
    let asked = fs::read_to_string(home.join("asked")).unwrap();
    assert!(!asked.contains(" 200 "), "{asked}");
    // platform.claude.com has a list of yard-1 against it, which `--global` does not change.
    let both = json!({ "allow_domain": ["api.anthropic.com", "chatgpt.com", "shop.example"] });
    let (next, _) = profile_of_run(&owner, "yard-1", &[]);
    assert_eq!(network(&next), both);

    // The owner's settings cannot ask for it: the start is refused, and nothing starts.
    let config = owner.paths().config_file;
    let settings = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("live = true\n{settings}")).unwrap();
    let (code, _, err) = end(&mut owner.script("touch /home/yard/started"));
    assert_ne!(code, Some(0));
    assert!(err.contains("invalid-rules"), "{err}");
    assert!(!home.join("started").exists());
    fs::write(&config, settings).unwrap();

    owner.nothing_is_left();
}

/// The agent of yard-1, -2 and -3: asks once, tells the test, waits for its word, asks again.
/// In yard-1 it then holds a slow download for `deny`.
fn agent(slow: bool) -> String {
    let mut script = format!(
        "{ASK}
import os, subprocess, time
home = '/home/yard/'
def note(name, text):
    with open(home + name + '.new', 'w') as f: f.write(text)
    os.rename(home + name + '.new', home + name)
def wait(name):
    while not os.path.exists(home + name): time.sleep(0.01)
note('before', ask('chatgpt.com'))
blocked = ''
end = time.time() + 15
while 'chatgpt.com' not in blocked and time.time() < end:
    blocked = open('/run/sandyard/blocked').read()
    time.sleep(0.05)
note('blocked', blocked)
wait('allowed')
note('after', ask('chatgpt.com'))
"
    );
    if slow {
        script += "
out = open(home + 'stream', 'wb')
slow = subprocess.Popen(['curl', '-skN', 'https://chatgpt.com/slow'], stdout=out, stderr=subprocess.DEVNULL)
while os.path.getsize(home + 'stream') == 0: time.sleep(0.01)
note('streaming', '')
note('cut', str(slow.wait()))
new = subprocess.run(['curl', '-skS', '--max-time', '5', 'https://chatgpt.com/page'], capture_output=True)
note('new', f'{new.returncode} {len(new.stdout)}')
";
    }
    script + "wait('finish')\n"
}

fn start_agent(owner: &Owner, words: &[&str], slow: bool) -> Child {
    let script = agent(slow);
    let mut all = words.to_vec();
    all.extend(["--", "/usr/bin/python3", "-c", &script]);
    owner
        .run(&all)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn read(owner: &Owner, yard: &str, name: &str) -> String {
    let path = owner.home(yard).join(name);
    until(
        &format!("{yard} writes {name}"),
        Duration::from_secs(60),
        || path.exists(),
    );
    fs::read_to_string(path).unwrap()
}

fn touch(owner: &Owner, yard: &str, name: &str) {
    fs::write(owner.home(yard).join(name), "").unwrap();
}

/// F49, F13 and `deny` in a `--live` yard: `allow` opens the name for the same agent process
/// within two seconds in its own `--live` yard, while a second `--live` yard and an ordinary one
/// stay closed. It stays for later starts. `deny` still cuts at once.
#[test]
fn allow_opens_a_name_within_two_seconds_in_its_live_yard_alone() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let ok = "HTTP/1.1 200";

    // Three running yards of one project: two with `--live`, one without.
    let one = start_agent(&owner, &["--live"], true);
    read(&owner, "yard-1", "blocked");
    let two = start_agent(&owner, &["--live"], false);
    read(&owner, "yard-2", "blocked");
    let three = start_agent(&owner, &[], false);
    read(&owner, "yard-3", "blocked");
    for yard in ["yard-1", "yard-2", "yard-3"] {
        let before = read(&owner, yard, "before");
        assert!(!before.starts_with(ok), "{yard}: {before}");
    }

    // F13: what the agent reads in /run/sandyard/blocked.
    let at_once = "To allow it at once, while this --live yard runs: sandyard allow";
    let next = "To allow it from the next start: sandyard allow";
    // The first yard was alone at its start, so its commands name no yard, and the list says how
    // to add it. The later ones name their yard, and the list asks for no second `--yard`.
    let which = "if the project has several yards, add `--yard=NAME` to select this yard";
    for (yard, option) in [("yard-1", ""), ("yard-2", " --yard yard-2")] {
        let blocked = read(&owner, yard, "blocked");
        assert!(blocked.starts_with("This yard runs with --live: only Sandyard's filter"));
        assert!(
            blocked.contains(&format!("{at_once} chatgpt.com{option}\n")),
            "{yard}: {blocked}"
        );
        assert_eq!(
            blocked.contains(which),
            option.is_empty(),
            "{yard}: {blocked}"
        );
    }
    let blocked = read(&owner, "yard-3", "blocked");
    assert!(
        blocked.contains(&format!("{next} chatgpt.com --yard yard-3\n")),
        "{blocked}"
    );
    assert!(!blocked.contains(which), "{blocked}");
    assert!(!blocked.contains("--live"), "{blocked}");

    // F49: within two seconds, in yard-1 alone.
    let began = Instant::now();
    let (code, out, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", "chatgpt.com"]));
    let answered = began.elapsed();
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "Allowed: chatgpt.com:443. It is open now in yard yard-1, which runs with --live, and \
         stays on the list for later starts.\n"
    );
    // F13, before either agent connects again: `allow` has rewritten the file that yard-1 shows
    // before it answered, so the agent no longer reads that chatgpt.com is blocked, while yard-2
    // still names it with its hint. The test reads the files from outside.
    let shown = |yard: &str| {
        let lock = owner.paths().yards_dir.join(yard).join(".lock");
        let run = fs::read_to_string(lock).unwrap();
        let path = owner.paths().runtime_dir.join(run).join("shown/blocked");
        fs::read_to_string(path).unwrap()
    };
    let refused = "  blocked  chatgpt.com, port 443. Not on the list.";
    let hint = format!("{at_once} chatgpt.com\n");
    let first = shown("yard-1");
    assert!(!first.contains("chatgpt.com"), "{first}");
    assert!(
        first.ends_with("There are no blocked names to show now.\n"),
        "{first}"
    );
    let second = shown("yard-2");
    let named = format!("{at_once} chatgpt.com --yard yard-2\n");
    assert!(
        second.contains(refused) && second.contains(&named),
        "{second}"
    );

    touch(&owner, "yard-1", "allowed");
    touch(&owner, "yard-2", "allowed");
    let after = read(&owner, "yard-1", "after");
    let opened = began.elapsed();
    assert!(after.starts_with(ok), "{after}");
    assert!(opened < Duration::from_secs(2), "{answered:?} {opened:?}");
    let other = read(&owner, "yard-2", "after");
    assert!(!other.starts_with(ok), "yard-2: {other}");
    // The probe of `ask` closes its tunnel without TLS, so yard-1 may name chatgpt.com again for
    // that, with another reason, but not as a name that is not on the list.
    let first = shown("yard-1");
    assert!(
        !first.contains(refused) && !first.contains(&hint),
        "{first}"
    );

    // The ordinary yard: `allow` says "from the next start", and nono keeps it closed.
    let (code, out, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-3", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.starts_with("Allowed from the next start: chatgpt.com:443\n"),
        "{out}"
    );
    assert!(out.contains(
        "Yard yard-3 runs without --live, so this takes effect there from the next start"
    ));
    assert!(!out.contains("stays refused"), "{out}");
    thread::sleep(Duration::from_millis(2500));
    touch(&owner, "yard-3", "allowed");
    let closed = read(&owner, "yard-3", "after");
    assert!(!closed.starts_with(ok), "yard-3: {closed}");

    // `deny` still wins at once in a `--live` yard.
    read(&owner, "yard-1", "streaming");
    let began = Instant::now();
    let (code, _, err) = end(owner
        .sandyard()
        .args(["deny", "--yard", "yard-1", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    read(&owner, "yard-1", "cut");
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    let stream = fs::read_to_string(owner.home("yard-1").join("stream")).unwrap();
    assert!(
        stream.contains("part\n") && !stream.contains("all\n"),
        "{stream:?}"
    );
    let new = read(&owner, "yard-1", "new");
    assert!(!new.starts_with("0 "), "{new}");

    for yard in ["yard-1", "yard-2", "yard-3"] {
        touch(&owner, yard, "finish");
    }
    let mut errors = Vec::new();
    for (yard, run) in [("yard-1", one), ("yard-2", two), ("yard-3", three)] {
        let (code, _, err) = words_of(run);
        assert_eq!(code, Some(0), "{yard}: {err}");
        errors.push((yard, err));
    }
    // The owner's hint and the start message say the same.
    for (yard, err) in &errors {
        if *yard == "yard-3" {
            assert!(
                err.contains(ORDINARY_YARD) && err.contains(next),
                "{yard}: {err}"
            );
        } else {
            assert!(
                err.contains(LIVE_YARD) && err.contains(at_once),
                "{yard}: {err}"
            );
        }
    }

    // The logs: in yard-1 the filter refused first while nono let the name through, then the
    // `allow` and the `deny` with their times, and nono's record is intact. No other yard has
    // an `allow`.
    let runs = owner.runs();
    assert_eq!(runs.len(), 3, "{runs:?}");
    let mut live_allows = 0;
    for run in &runs {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let at = |find: &dyn Fn(&LogEvent) -> bool| log.events.iter().position(find);
        let allowed = at(
            &|e| matches!(e, LogEvent::ServerAllowed { host, port: 443, .. } if host == "chatgpt.com"),
        );
        let Some(allowed) = allowed else { continue };
        live_allows += 1;
        let refused = at(&|e| {
            matches!(e, LogEvent::Connection {
                source: EventSource::Filter,
                decision: ConnectionDecision::Blocked,
                host, rule, ..
            } if host == "chatgpt.com" && rule == "not-on-list")
        })
        .expect("the filter refused before the allow");
        let denied =
            at(&|e| matches!(e, LogEvent::ServerDenied { host, .. } if host == "chatgpt.com"))
                .expect("the deny is logged");
        assert!(refused < allowed && allowed < denied, "{:?}", log.events);
        let time = |e: &LogEvent| match e {
            LogEvent::ServerAllowed { time, .. }
            | LogEvent::ServerDenied { time, .. }
            | LogEvent::Connection { time, .. } => *time,
            other => panic!("{other:?}"),
        };
        assert!(time(&log.events[refused]) <= time(&log.events[allowed]));
        assert!(time(&log.events[allowed]) <= time(&log.events[denied]));
        match log.events.last() {
            Some(LogEvent::End {
                reason: EndReason::CommandExited,
                nono_audit,
                ..
            }) => assert_eq!(*nono_audit, NonoAuditStatus::Intact),
            other => panic!("{other:?}"),
        }
        let (code, shown, err) = end(owner.sandyard().args(["log", "--run", run]));
        assert_eq!(code, Some(0), "{err}");
        assert!(shown.contains("  allow  chatgpt.com, port 443, while the yard runs.\n"));
    }
    assert_eq!(live_allows, 1);

    // Later starts: yard-1 had `allow` and then `deny`, so it is closed; yard-3 got it from
    // its rules; yard-2 never did. Then `allow` once more for yard-2, which stays for its next
    // start without another `allow`.
    let ask = format!("{ASK}\nprint(ask('chatgpt.com'))");
    let asks = |yard: &str, live: bool| {
        let mut words = vec!["--yard", yard];
        if live {
            words.push("--live");
        }
        words.extend(["--", "/usr/bin/python3", "-c", &ask]);
        let (code, out, err) = end(&mut owner.run(&words));
        assert_eq!(code, Some(0), "{yard}: {err}");
        out.starts_with(ok)
    };
    assert!(!asks("yard-1", true));
    assert!(asks("yard-3", false));
    assert!(!asks("yard-2", true));
    let (code, _, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-2", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(asks("yard-2", true));
    assert!(asks("yard-2", false));

    owner.nothing_is_left();
}

/// A running yard without `--live` can already have the name. `allow` then still answers
/// `not-live`, and it must not say that the yard goes on refusing the name.
#[test]
fn allow_does_not_say_an_ordinary_yard_refuses_a_name_it_already_has() {
    let Some(owner) = Owner::new() else { return };
    let (first, _) = profile_of_run(&owner, "yard-1", &[]);
    assert_eq!(
        network(&first),
        json!({ "allow_domain": [], "deny_domain": ["*"] })
    );
    let (code, _, err) = end(owner.sandyard().args(["allow", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");

    let home = owner.paths().yards_dir.join("yard-1").join("home");
    for name in ["ready", "go"] {
        let _ = fs::remove_file(home.join(name));
    }
    let run = owner
        .run(&["--yard", "yard-1", "--", "/bin/sh", "-c", HOLD])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    until("the yard is ready", Duration::from_secs(60), || {
        home.join("ready").exists()
    });
    let id = newest_run(&owner);
    let path = owner.paths().runtime_dir.join(&id).join("profile.json");
    let profile: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        network(&profile),
        json!({ "allow_domain": ["chatgpt.com"] }),
        "the control: the running yard already has the name"
    );

    let (code, out, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(
            "Yard yard-1 runs without --live, so this takes effect there from the next start"
        ),
        "{out}"
    );
    assert!(!out.contains("stays refused"), "{out}");
    assert!(!out.contains("refused there"), "{out}");

    fs::write(home.join("go"), "").unwrap();
    let (code, _, err) = words_of(run);
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
}

/// `allow --global` reaches running `--live` yards without a list of their own, and only them.
#[test]
fn a_global_allow_opens_only_live_yards_that_follow_the_global_list() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let ok = "HTTP/1.1 200";
    // yard-1 gets a list of its own; yard-2 follows the global list; yard-3 is ordinary.
    let one = start_agent(&owner, &["--live"], false);
    read(&owner, "yard-1", "blocked");
    let (code, _, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", "shop.example"]));
    assert_eq!(code, Some(0), "{err}");
    let two = start_agent(&owner, &["--live"], false);
    read(&owner, "yard-2", "blocked");
    let three = start_agent(&owner, &[], false);
    read(&owner, "yard-3", "blocked");

    let began = Instant::now();
    let (code, out, err) = end(owner.sandyard().args(["allow", "--global", "chatgpt.com"]));
    assert_eq!(code, Some(0), "{err}");
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    for part in [
        "Allowed: chatgpt.com:443. It is open now in 1 running yard with --live",
        "This changes nothing in 1 running yard without --live while it runs: ",
        "1 running yard with --live has a list of its own. This change did not add chatgpt.com:443 there.",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
    for yard in ["yard-1", "yard-2", "yard-3"] {
        touch(&owner, yard, "allowed");
    }
    assert!(read(&owner, "yard-2", "after").starts_with(ok));
    assert!(!read(&owner, "yard-1", "after").starts_with(ok));
    assert!(!read(&owner, "yard-3", "after").starts_with(ok));
    for yard in ["yard-1", "yard-2", "yard-3"] {
        touch(&owner, yard, "finish");
    }
    for run in [one, two, three] {
        let (code, _, err) = words_of(run);
        assert_eq!(code, Some(0), "{err}");
    }
    owner.nothing_is_left();
}

/// A `--live` yard of a preset whose own list leaves out a server of the preset, which the owner
/// has taken away with `deny`: no `allow` of another name, no `allow --global` of that server and
/// no `Allow` sent to `RUN.ctl` opens it again while the yard runs, and none of them writes it
/// into the yard's list. The next start is refused until the owner allows the server again, as
/// `deny` says.
#[test]
fn an_allow_never_brings_back_a_server_of_the_preset_that_was_denied() {
    use helpers::terminal::Window;
    use sandyard::control::{ControlRequest, ControlResponse, send_control_request};
    use sandyard::supervisor::NOT_ON_THIS_LIST;
    use sandyard::types::RunId;
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    // A Codex that signs in once, in a window, and then runs what the test asks.
    let program = owner.program(
        "tools/codex",
        "#!/bin/sh\n\
         if [ ! -e ~/.codex/auth.json ]; then\n\
         echo 'agent: open the link'; read -r code\n\
         mkdir -p ~/.codex; echo \"$code\" > ~/.codex/auth.json; echo 'agent: signed in'; exit 0\n\
         fi\n\
         exec /usr/bin/python3 ~/agent.py\n",
    );
    owner.rules(&format!("tool_dirs = [{:?}]\n", program.parent().unwrap()));
    let window = Window::new(50, 200);
    let mut launcher = window.start(&mut owner.run(&["codex"]));
    let mut window = window;
    window.read_to("agent: open the link\r\n");
    window.type_in("planted account\r");
    window.read_to("agent: signed in\r\n");
    assert_eq!(launcher.end().code(), Some(0));
    let home = owner.home("codex-1");
    fs::write(
        home.join("agent.py"),
        "import os, subprocess, time
home = '/home/yard/'
n = 0
while True:
    asked = home + f'q{n}'
    while not os.path.exists(asked): time.sleep(0.01)
    name = open(asked).read()
    if name == 'finish': break
    got = subprocess.run(['curl', '-skS', '--max-time', '5', f'https://{name}/page'],
                         capture_output=True)
    with open(home + f'a{n}.new', 'w') as f: f.write(f'{got.returncode}')
    os.rename(home + f'a{n}.new', home + f'a{n}')
    n += 1
",
    )
    .unwrap();
    // Whether the agent reaches the server, from the same process each time.
    let asked = std::cell::Cell::new(0);
    let opens = |name: &str| {
        let n = asked.replace(asked.get() + 1);
        fs::write(home.join(format!("q{n}.new")), name).unwrap();
        fs::rename(home.join(format!("q{n}.new")), home.join(format!("q{n}"))).unwrap();
        read(&owner, "codex-1", &format!("a{n}")) == "0"
    };
    let finish = |run: Child| {
        let n = asked.replace(0);
        fs::write(home.join(format!("q{n}.new")), "finish").unwrap();
        fs::rename(home.join(format!("q{n}.new")), home.join(format!("q{n}"))).unwrap();
        let (code, _, err) = words_of(run);
        assert_eq!(code, Some(0), "{err}");
        for i in 0..=n {
            let _ = fs::remove_file(home.join(format!("q{i}")));
            let _ = fs::remove_file(home.join(format!("a{i}")));
        }
    };
    let start = || {
        owner
            .run(&["--live", "codex"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let sandyard = |words: &[&str]| {
        let (code, out, err) = end(owner.sandyard().args(words));
        assert_eq!(code, Some(0), "{words:?}: {err}");
        (out, err)
    };

    let run = start();
    assert!(opens("chatgpt.com"), "a server of the preset");
    assert!(!opens("shop.example"));
    // The yard gets a list of its own, and the owner takes a server of the preset away.
    let (_, err) = sandyard(&["allow", "--yard", "codex-1", "shop.example"]);
    assert!(
        err.contains("now has its own allowed_servers list"),
        "{err}"
    );
    assert!(opens("shop.example"));
    // The preset already opens this server, independently of the yard's own list.
    let (out, _) = sandyard(&["allow", "--global", "chatgpt.com"]);
    let own = "1 running yard with --live has a list of its own. This change did not add chatgpt.com:443 there.";
    assert!(out.contains(own) && !out.contains("stays closed"), "{out}");
    assert!(opens("chatgpt.com"));
    let (_, err) = sandyard(&["deny", "--yard", "codex-1", "chatgpt.com"]);
    let needed = "preset codex (used by yard codex-1) requires chatgpt.com:443, so its next start \
        will refuse until you run";
    assert!(err.contains(needed), "{err}");
    assert!(!opens("chatgpt.com"));

    // Another name for all yards: it stays out of the yard's own list, and chatgpt.com stays out.
    let (out, _) = sandyard(&["allow", "--global", "api.anthropic.com"]);
    assert!(
        out.contains("This change did not add api.anthropic.com:443 there."),
        "{out}"
    );
    assert!(!opens("api.anthropic.com"));
    assert!(!opens("chatgpt.com"));
    // The denied server itself, for all yards: the yard's own list does not hold it.
    let (out, _) = sandyard(&["allow", "--global", "chatgpt.com"]);
    assert!(out.contains(own), "{out}");
    assert!(!opens("chatgpt.com"));
    // The other server of the preset, taken away for all yards and then asked for on `RUN.ctl`.
    sandyard(&["deny", "--global", "auth.openai.com"]);
    assert!(!opens("auth.openai.com"));
    let lock = owner.paths().yards_dir.join("codex-1").join(".lock");
    let id = RunId::new(fs::read_to_string(lock).unwrap()).unwrap();
    let server = AllowedServer {
        host: "auth.openai.com".to_owned(),
        port: 443,
    };
    let answer = send_control_request(&owner.paths(), &id, &ControlRequest::Allow { server });
    match answer.unwrap() {
        ControlResponse::Refused { refusal } => assert_eq!(refusal.code, NOT_ON_THIS_LIST),
        other => panic!("{other:?}"),
    }
    assert!(!opens("auth.openai.com"));
    assert!(
        opens("shop.example"),
        "the control: the yard still reaches its own list"
    );
    let rules = owner.paths().yards_dir.join("codex-1").join("rules.toml");
    let written = fs::read_to_string(&rules).unwrap();
    assert!(written.contains("\"shop.example\""), "{written}");
    for name in ["chatgpt.com", "api.anthropic.com", "auth.openai.com"] {
        assert!(!written.contains(name), "{written}");
    }
    finish(run);

    // The next start: refused while one server that the preset needs is still denied.
    let refused = |server: &str, excluded: &str| {
        let (code, _, err) = end(&mut owner.run(&["--live", "codex"]));
        assert_ne!(code, Some(0), "{err}");
        let why =
            format!("requires {server}:443, which is excluded {excluded}. Nothing was started.");
        assert!(err.contains(&why), "{err}");
    };
    sandyard(&["allow", "--global", "auth.openai.com"]);
    refused("chatgpt.com", "for yard codex-1");
    sandyard(&["deny", "--global", "auth.openai.com"]);
    sandyard(&["allow", "--yard", "codex-1", "chatgpt.com"]);
    refused("auth.openai.com", "globally");
    sandyard(&["allow", "--global", "auth.openai.com"]);

    // Both are allowed again: the yard starts, and its own list still holds.
    let run = start();
    assert!(opens("shop.example"));
    assert!(!opens("api.anthropic.com"));
    assert!(opens("chatgpt.com"));
    assert!(opens("auth.openai.com"));
    finish(run);
    owner.nothing_is_left();
}

/// An `allow` that has opened the name in the filter but cannot finish leaves the filter, the
/// list or the log in an unknown state, so the `--live` run ends at once. Here the list of
/// blocked names that the agent reads cannot be written.
#[test]
fn an_allow_that_cannot_finish_ends_the_live_run() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let mut run = start_agent(&owner, &["--live"], false);
    let blocked = read(&owner, "yard-1", "blocked");
    assert!(
        blocked.contains("sandyard allow chatgpt.com\n"),
        "{blocked}"
    );
    let lock = owner.paths().yards_dir.join("yard-1").join(".lock");
    let id = fs::read_to_string(lock).unwrap();
    let new = owner.paths().runtime_dir.join(id).join("shown/blocked.new");
    fs::write(&new, "").unwrap();
    fs::set_permissions(&new, fs::Permissions::from_mode(0o400)).unwrap();

    let (code, out, err) = end(owner
        .sandyard()
        .args(["allow", "--yard", "yard-1", "chatgpt.com"]));
    assert_ne!(code, Some(0), "{out}{err}");
    assert!(err.contains("yard-not-confirmed"), "{err}");
    // The run ends by itself. If it goes on, the owner stops it before the test fails.
    let end_by = Instant::now() + Duration::from_secs(20);
    while run.try_wait().unwrap().is_none() {
        if Instant::now() > end_by {
            end(owner.sandyard().arg("stop"));
            panic!("the run goes on: {:?}", words_of(run));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (code, _, err) = words_of(run);
    assert_ne!(code, Some(0), "{err}");
    let runs = owner.runs();
    assert_eq!(owner.end_in_log(&runs[0]).0, EndReason::SupervisorError);
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{}.jsonl", runs[0]))).unwrap();
    let said = |e: &LogEvent| {
        matches!(e, LogEvent::Problem { message, .. }
            if message.contains("Could not write the list of blocked names"))
    };
    assert!(log.events.iter().any(said), "{:?}", log.events);
    owner.nothing_is_left_soon();
}
