//! Integration and security tests for `sandyard publish` and `sandyard unpublish` (Card W01:
//! F85, F86, F91 with a published port, `RUN.sock` owner/namespace authorization, starter
//! port-only trap, early listener teardown in `Supervisor::end`, and slow/flooding client
//! isolation).

mod helpers;

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use helpers::failpoints::{self, git, until};
use helpers::needs::own_sockets;
use helpers::owner::{Owner, end, property, unit};
use sandyard::folders::ensure_private_dir;
use sandyard::json::to_line;
use sandyard::log::read_run_log;
use sandyard::starter::StarterLink;
use sandyard::terminal::{RunSocketRequest, create_supervisor_io, handoff_yard_lock};
use sandyard::types::{
    EndReason, LogEvent, NonoAuditStatus, PublishSpec, REFUSAL_EXIT_CODE, RunMode,
};
use sandyard::yards::try_lock_yard;
use serde_json::{Value, json};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const PATIENCE: Duration = Duration::from_secs(60);
const LOG_SCHEMA: &str = include_str!("../docs/schema/log.json");

/// Independent hardcoded environment allowlist for an ordinary yard without a preset (F91).
const ALLOWED_ENV_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "TMPDIR",
    "PIXI_HOME",
    "PIXI_CACHE_DIR",
    "SSL_CERT_FILE",
    "GIT_SSL_CAINFO",
    "GIT_HTTP_PROXY_AUTHMETHOD",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NONO_NO_PROXY",
    "NONO_PROXY_TOKEN",
    "NODE_USE_ENV_PROXY",
];

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Creates an owner-private (`0700`) temporary directory below `target/s` whose path is short
/// enough for `AF_UNIX` `sun_path` (< 108 bytes), never touching `/tmp` or `/var/tmp` and never
/// opening permissions beyond `0700`.
fn short_target_tempdir() -> tempfile::TempDir {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("s");
    ensure_private_dir(&root).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("p")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&root)
        .unwrap();
    let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "tempdir must be owner-only 0700, got {mode:04o}"
    );
    dir
}

/// Starts `sandyard run` with small test resource limits (`256M` memory, `64` processes, `90s`).
fn small_yard_cmd(owner: &Owner, flags: &[&str], cmd: &[&str]) -> Command {
    let mut c = owner.sandyard();
    c.args([
        "run",
        "--memory",
        "256M",
        "--max-processes",
        "64",
        "--cpus",
        "1.5",
        "--time-limit",
        "90s",
    ]);
    c.args(flags);
    c.arg("--");
    c.args(cmd);
    c
}

/// What `sandyard ls --json` says about one yard.
fn ls_entry(owner: &Owner, yard_name: &str) -> Value {
    let (code, out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!(code, Some(0), "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    let mut yards = doc["yards"].as_array().unwrap().iter();
    yards
        .find(|entry| entry["yard"].as_str() == Some(yard_name))
        .unwrap_or_else(|| panic!("{yard_name} missing from ls --json: {out}"))
        .clone()
}

struct RunningChild(Option<Child>);

impl RunningChild {
    fn spawn(mut cmd: Command) -> Self {
        Self(Some(cmd.spawn().expect("spawn yard child")))
    }

    fn take_stdin(&mut self) -> std::process::ChildStdin {
        self.0
            .as_mut()
            .unwrap()
            .stdin
            .take()
            .expect("child stdin piped")
    }

    fn take_stdout(&mut self) -> std::process::ChildStdout {
        self.0
            .as_mut()
            .unwrap()
            .stdout
            .take()
            .expect("child stdout piped")
    }

    fn take_stderr(&mut self) -> std::process::ChildStderr {
        self.0
            .as_mut()
            .unwrap()
            .stderr
            .take()
            .expect("child stderr piped")
    }

    fn wait_output(&mut self) -> (Option<i32>, String, String) {
        let mut child = self.0.take().expect("child still alive");
        let deadline = Instant::now() + PATIENCE;
        while child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "yard child timed out waiting");
            thread::sleep(Duration::from_millis(15));
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for RunningChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn ipv6_loopback_available() -> bool {
    TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)).is_ok()
}

fn reserve_loopback_port_excluding(exclude: &[u16]) -> helpers::servers::BoundLoopbackPort {
    helpers::servers::bind_non_ephemeral_loopback_excluding(exclude)
}

fn parse_published_host_port(stdout: &str) -> u16 {
    let after = stdout
        .split_once("127.0.0.1:")
        .unwrap_or_else(|| panic!("expected 127.0.0.1:<port> in stdout: {stdout:?}"))
        .1;
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse::<u16>()
        .unwrap_or_else(|e| panic!("invalid host port in {stdout:?}: {e}"))
}

fn http_get_body(addr: SocketAddr, path: &str) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    stream.flush()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    Ok(raw
        .split_once("\r\n\r\n")
        .map_or(raw.as_str(), |(_, body)| body)
        .to_owned())
}

/// RAII dummy network interface created only inside the disposable CI VM (`SANDYARD_TEST_OUTSIDE=1`)
/// so the host simultaneously holds LAN IPv4, LAN IPv6, public IPv4, and public IPv6 addresses.
struct DummyHostAddrs {
    dev: Option<String>,
}

impl DummyHostAddrs {
    fn setup_if_disposable_vm() -> Self {
        if std::env::var_os("SANDYARD_TEST_OUTSIDE").is_none()
            || std::env::var_os("GITHUB_ACTIONS").is_none()
        {
            return Self { dev: None };
        }
        let dev = format!("syw{:x}", std::process::id() & 0xfffff);
        let run_ip = |args: &[&str]| {
            let out = Command::new("/usr/bin/sudo")
                .arg("-n")
                .arg("ip")
                .args(args)
                .output()
                .expect("run sudo ip in disposable VM");
            assert!(
                out.status.success(),
                "sudo ip {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let _ = Command::new("/usr/bin/sudo")
            .args(["-n", "ip", "link", "delete", &dev])
            .output();
        run_ip(&["link", "add", &dev, "type", "dummy"]);
        run_ip(&["link", "set", &dev, "up"]);
        run_ip(&["addr", "add", "10.88.77.1/24", "dev", &dev]);
        run_ip(&["addr", "add", "fd88:77::1/64", "dev", &dev, "nodad"]);
        run_ip(&["addr", "add", "51.15.20.77/32", "dev", &dev]);
        run_ip(&["addr", "add", "2a01:e0a:1:2::77/128", "dev", &dev, "nodad"]);
        Self { dev: Some(dev) }
    }
}

impl Drop for DummyHostAddrs {
    fn drop(&mut self) {
        if let Some(dev) = self.dev.take() {
            let _ = Command::new("/usr/bin/sudo")
                .args(["-n", "ip", "link", "delete", &dev])
                .output();
        }
    }
}

/// Enumerates the host's own active non-loopback unicast interface addresses (`ifa_addr` only,
/// never subnet broadcast addresses), excluding IPv4/IPv6 loopback (`127.0.0.0/8` and `::1`) and
/// scoped IPv6 link-local addresses.
fn host_non_loopback_unicast_addrs() -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid stack pointer initialized by `getifaddrs` and freed once via
    // `freeifaddrs` before returning.
    unsafe {
        assert_eq!(libc::getifaddrs(&raw mut head), 0, "getifaddrs failed");
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0 {
                match libc::c_int::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_loopback() && !v4s.contains(&ip) {
                            v4s.push(ip);
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !ip.is_loopback() && !ip.is_unicast_link_local() && !v6s.contains(&ip) {
                            v6s.push(ip);
                        }
                    }
                    _ => (),
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    (v4s, v6s)
}

fn is_lan_v4(v4: Ipv4Addr) -> bool {
    v4.is_private()
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_broadcast()
        && !v4.is_multicast()
        && !v4.is_documentation()
}

fn is_lan_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_public_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xe000) == 0x2000
        && (v6.segments()[0] != 0x2001 || v6.segments()[1] != 0x0db8)
}

struct FakeListener {
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    wake: Option<Box<dyn FnOnce() + Send>>,
    socket_path: Option<PathBuf>,
    thread: Option<thread::JoinHandle<()>>,
}

impl FakeListener {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn start_unix_path(path: PathBuf, banner: &'static [u8]) -> Self {
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let wake_path = path.clone();
        let thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut s) = incoming {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(banner);
                }
            }
        });
        Self {
            stop,
            hits,
            wake: Some(Box::new(move || {
                let _ = UnixStream::connect(wake_path);
            })),
            socket_path: Some(path),
            thread: Some(thread),
        }
    }

    fn start_unix_abstract(name: String, banner: &'static [u8]) -> Self {
        let addr = UnixSocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let wake_addr = addr.clone();
        let thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut s) = incoming {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(banner);
                }
            }
        });
        Self {
            stop,
            hits,
            wake: Some(Box::new(move || {
                let _ = UnixStream::connect_addr(&wake_addr);
            })),
            socket_path: None,
            thread: Some(thread),
        }
    }

    fn start_tcp(bind_addr: SocketAddr, banner: &'static [u8]) -> (Self, SocketAddr) {
        let listener = TcpListener::bind(bind_addr).unwrap();
        let local = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut s) = incoming {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(banner);
                }
            }
        });
        let wake_addr = local;
        (
            Self {
                stop,
                hits,
                wake: Some(Box::new(move || {
                    let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(250));
                })),
                socket_path: None,
                thread: Some(thread),
            },
            local,
        )
    }

    fn start_bound_tcp(
        listener: helpers::servers::BoundLoopbackPort,
        banner: &'static [u8],
    ) -> (Self, SocketAddr) {
        let local = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut s) = incoming {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(banner);
                }
            }
        });
        let wake_addr = local;
        (
            Self {
                stop,
                hits,
                wake: Some(Box::new(move || {
                    let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(250));
                })),
                socket_path: None,
                thread: Some(thread),
            },
            local,
        )
    }
}

impl Drop for FakeListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(wake) = self.wake.take() {
            wake();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(path) = &self.socket_path {
            let _ = fs::remove_file(path);
        }
    }
}

fn encode_run_request_frame(req: &RunSocketRequest) -> Vec<u8> {
    let payload = serde_json::to_vec(req).unwrap();
    // `Kind::Request` has discriminant 9 in `terminal.rs`.
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(9u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

#[test]
fn publish_and_unpublish_refuse_on_stopped_missing_ambiguous_or_tampered_yards() {
    let Some(owner) = Owner::new() else { return };

    // 1. Invalid CLI port specs refuse with `invalid-command`.
    for bad in ["0", "65536", "0:3000", "8080:0", "not-a-port"] {
        for sub in ["publish", "unpublish"] {
            let (code, out, err) = end(owner.sandyard().args([sub, bad]));
            assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""));
            assert!(
                err.starts_with("sandyard: refused: invalid-command\n"),
                "{sub} {bad}: {err}"
            );
        }
    }

    // 2. Project with no yard yet refuses with `yard-stopped` (never `not-built`).
    for (sub, arg) in [("publish", "3000"), ("unpublish", "3000")] {
        let (code, out, err) = end(owner.sandyard().args([sub, arg]));
        assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""));
        assert!(
            err.starts_with("sandyard: refused: yard-stopped\n"),
            "{sub} without yard: {err}"
        );
    }

    // 3. Create a yard and let it stop; `publish` and `unpublish` refuse with `yard-stopped`.
    let (code, _, err) = end(&mut small_yard_cmd(&owner, &[], &["/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    for (sub, arg) in [("publish", "3000"), ("unpublish", "3000")] {
        let (code, out, err) = end(owner.sandyard().args([sub, arg]));
        assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""));
        assert!(
            err.starts_with("sandyard: refused: yard-stopped\n"),
            "{sub} on stopped yard: {err}"
        );
    }

    // 4. With a running yard whose `RUN.sock` mode bits are changed away from `0600` (using
    // owner-only `0700` so no group/world permission bit is ever opened), `publish` fails closed
    // with `unsafe-folder`, and succeeds again once `0600` is restored.
    let mut yard1 = RunningChild::spawn({
        let mut c = small_yard_cmd(
            &owner,
            &[],
            &["/bin/sh", "-c", "echo READY; read line || true"],
        );
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut r1 = BufReader::new(yard1.take_stdout());
    let mut line = String::new();
    r1.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "READY");

    // Start and stop a second yard so the project has two yards; omitting `--yard` must refuse.
    let (code2, _, err2) = end(&mut small_yard_cmd(
        &owner,
        &["--yard", "yard-2"],
        &["/usr/bin/true"],
    ));
    assert_eq!(code2, Some(0), "{err2}");
    let (amb_code, _, amb_err) = end(owner.sandyard().args(["publish", "3000"]));
    assert_eq!(amb_code, Some(REFUSAL_EXIT_CODE));
    assert!(
        amb_err.contains("several yards") && amb_err.contains("--yard"),
        "{amb_err}"
    );

    let run_sock = fs::read_dir(&owner.paths().runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().is_some_and(|ext| ext == "sock"))
        .expect("locate active RUN.sock");
    fs::set_permissions(&run_sock, fs::Permissions::from_mode(0o700)).unwrap();
    let (bad_code, _, bad_err) = end(owner
        .sandyard()
        .args(["publish", "3000", "--yard", "yard-1"]));
    assert_eq!(bad_code, Some(REFUSAL_EXIT_CODE));
    assert!(
        bad_err.starts_with("sandyard: refused: unsafe-folder\n"),
        "expected unsafe-folder on non-0600 RUN.sock, got: {bad_err}"
    );
    fs::set_permissions(&run_sock, fs::Permissions::from_mode(0o600)).unwrap();

    let (ok_code, ok_out, ok_err) = end(owner
        .sandyard()
        .args(["publish", "3000", "--yard", "yard-1"]));
    assert_eq!(ok_code, Some(0), "{ok_err}");
    let host_port = parse_published_host_port(&ok_out);

    let mut stdin1 = yard1.take_stdin();
    let _ = writeln!(stdin1, "done");
    drop(stdin1);
    let (exit1, _, _) = yard1.wait_output();
    assert_eq!(exit1, Some(0));
    assert_eq!(
        TcpStream::connect(("127.0.0.1", host_port))
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );
    owner.nothing_is_left();
}

#[test]
fn f85_two_yards_publish_loopback_only_and_unpublish_or_stop_cuts_connections() {
    let Some(owner) = Owner::new() else { return };
    let _dummy = DummyHostAddrs::setup_if_disposable_vm();
    let has_v6_loopback = ipv6_loopback_available();

    // Collect every non-loopback unicast address on this computer (active own IPv4 and IPv6).
    let (non_loopback_v4, non_loopback_v6) = host_non_loopback_unicast_addrs();
    if std::env::var_os("SANDYARD_TEST_OUTSIDE").is_some()
        && std::env::var_os("GITHUB_ACTIONS").is_some()
    {
        assert!(
            non_loopback_v4.iter().copied().any(is_lan_v4),
            "expected LAN IPv4 on host: {non_loopback_v4:?}"
        );
        assert!(
            non_loopback_v4.iter().copied().any(is_public_v4),
            "expected public IPv4 on host: {non_loopback_v4:?}"
        );
        assert!(
            non_loopback_v6.iter().copied().any(is_lan_v6),
            "expected LAN IPv6 on host: {non_loopback_v6:?}"
        );
        assert!(
            non_loopback_v6.iter().copied().any(is_public_v6),
            "expected public IPv6 on host: {non_loopback_v6:?}"
        );
    }

    // Positive controls outside: wildcard IPv4 and IPv6 listeners on the host MUST accept
    // connections on every single non-loopback address we are about to assert refused.
    let (v4_ctrl, v4_ctrl_local) = FakeListener::start_tcp(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        b"CTRL-V4\n",
    );
    for &v4 in &non_loopback_v4 {
        let mut s = TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(v4), v4_ctrl_local.port()),
            Duration::from_secs(3),
        )
        .unwrap_or_else(|e| panic!("positive control IPv4 {v4} failed: {e}"));
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "CTRL-V4\n");
    }
    drop(v4_ctrl);

    if !non_loopback_v6.is_empty() {
        let (v6_ctrl, v6_ctrl_local) = FakeListener::start_tcp(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            b"CTRL-V6\n",
        );
        for &v6 in &non_loopback_v6 {
            let mut s = TcpStream::connect_timeout(
                &SocketAddr::new(IpAddr::V6(v6), v6_ctrl_local.port()),
                Duration::from_secs(3),
            )
            .unwrap_or_else(|e| panic!("positive control IPv6 {v6} failed: {e}"));
            let mut buf = String::new();
            s.read_to_string(&mut buf).unwrap();
            assert_eq!(buf, "CTRL-V6\n");
        }
        drop(v6_ctrl);
    }

    // Start two running yards simultaneously, both serving internal port 3000.
    let yard_server_py = r#"
import json, socket, sys, threading, time

tag = sys.argv[1]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 3000))
srv.listen(32)

def probe_loopback_port(target_port):
    res = {}
    for label, fam, host in (
        ("v4", socket.AF_INET, "127.0.0.1"),
        ("v6", socket.AF_INET6, "::1"),
    ):
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect((host, target_port))
            res[label] = {"ok": True}
        except OSError as e:
            res[label] = {"ok": False, "errno": e.errno}
        finally:
            s.close()
    return res

def handle(conn):
    try:
        req = conn.recv(4096)
        if b"GET /stream " in req:
            conn.sendall(f"HTTP/1.0 200 OK\r\n\r\nSTREAM-{tag}\n".encode())
            while True:
                time.sleep(0.05)
                conn.sendall(b"tick\n")
        elif req.startswith(b"GET /probe/"):
            path = req.split(b" ", 2)[1].decode()
            target_port = int(path.rsplit("/", 1)[1])
            body = json.dumps(probe_loopback_port(target_port)).encode()
            conn.sendall(
                b"HTTP/1.0 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
                + body
            )
        else:
            body = f"BODY-{tag}".encode()
            conn.sendall(
                b"HTTP/1.0 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
                + body
            )
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

print(f"LISTENING-{tag}", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;

    let spawn_yard =
        |yard_name: &str, tag: &str| -> (RunningChild, BufReader<std::process::ChildStdout>) {
            let mut cmd = small_yard_cmd(
                &owner,
                &["--yard", yard_name],
                &["/usr/bin/python3", "-I", "-c", yard_server_py, tag],
            );
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = RunningChild::spawn(cmd);
            let mut reader = BufReader::new(child.take_stdout());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), format!("LISTENING-{tag}"));
            (child, reader)
        };

    let (mut yard1, _out1) = spawn_yard("yard-1", "YARD1");
    let (mut yard2, _out2) = spawn_yard("yard-2", "YARD2");
    // Known from the start, before the first `publish`.
    assert_eq!(ls_entry(&owner, "yard-1")["ports"], json!([]));

    // If another listener already holds `[::1]:PORT` while `127.0.0.1:PORT` is free, an explicit
    // `HOST_PORT` named by the owner must refuse with a clear `[::1]:PORT` message rather than
    // leaving `localhost:PORT` split across two processes.
    if has_v6_loopback {
        let (held_v6, held_v6_addr) = FakeListener::start_tcp(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
            b"OTHER-V6-LISTENER\n",
        );
        let v6_only_port = held_v6_addr.port();
        let (v6_clash_code, _, v6_clash_err) = end(owner.sandyard().args([
            "publish",
            &format!("{v6_only_port}:3000"),
            "--yard",
            "yard-1",
        ]));
        assert_eq!(v6_clash_code, Some(REFUSAL_EXIT_CODE));
        assert!(
            v6_clash_err.starts_with("sandyard: refused: invalid-command\n")
                && v6_clash_err.contains(&format!("[::1]:{v6_only_port}")),
            "expected invalid-command naming [::1]:{v6_only_port}, got: {v6_clash_err}"
        );
        assert_eq!(
            TcpStream::connect(("127.0.0.1", v6_only_port))
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionRefused,
            "refused publish on [::1] clash must not leave 127.0.0.1 bound"
        );
        let mut s = TcpStream::connect_timeout(&held_v6_addr, Duration::from_secs(2)).unwrap();
        let mut banner = String::new();
        s.read_to_string(&mut banner).unwrap();
        assert_eq!(banner, "OTHER-V6-LISTENER\n");
        drop(held_v6);
    }

    // Publish yard-1's port 3000 on an explicit host port, and yard-2's port 3000 automatically.
    let explicit_host1_guard = reserve_loopback_port_excluding(&[3000]);
    let explicit_host1 = explicit_host1_guard.port();
    let arg = format!("{explicit_host1}:3000");
    let mut cmd = owner.sandyard();
    cmd.args(["publish", &arg, "--yard", "yard-1"]);
    drop(explicit_host1_guard);
    let (c1, out1_pub, err1_pub) = end(&mut cmd);
    assert_eq!(c1, Some(0), "{err1_pub}");
    assert_eq!(parse_published_host_port(&out1_pub), explicit_host1);

    // Yard-2 attempting to claim yard-1's already-published host port must refuse cleanly.
    let (clash_code, _, clash_err) = end(owner.sandyard().args([
        "publish",
        &format!("{explicit_host1}:3000"),
        "--yard",
        "yard-2",
    ]));
    assert_eq!(clash_code, Some(REFUSAL_EXIT_CODE));
    assert!(
        clash_err.starts_with("sandyard: refused: invalid-command\n"),
        "{clash_err}"
    );

    let (c2, out2_pub, err2_pub) = end(owner
        .sandyard()
        .args(["publish", "3000", "--yard", "yard-2"]));
    assert_eq!(c2, Some(0), "{err2_pub}");
    let host2 = parse_published_host_port(&out2_pub);
    assert_ne!(host2, explicit_host1);

    // `ls --json` shows each yard exactly its own published mapping.
    let ls_ports = |yard_name: &str| ls_entry(&owner, yard_name)["ports"].clone();
    assert_eq!(
        ls_ports("yard-1"),
        json!([{"host_port": explicit_host1, "yard_port": 3000}])
    );
    assert_eq!(
        ls_ports("yard-2"),
        json!([{"host_port": host2, "yard_port": 3000}])
    );

    // Each published port answers on 127.0.0.1 (and `[::1]` when IPv6 loopback is available) with
    // its own yard's server.
    assert_eq!(
        http_get_body(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), explicit_host1),
            "/"
        )
        .unwrap(),
        "BODY-YARD1"
    );
    assert_eq!(
        http_get_body(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host2), "/").unwrap(),
        "BODY-YARD2"
    );
    if has_v6_loopback {
        assert_eq!(
            http_get_body(
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, explicit_host1, 0, 0)),
                "/"
            )
            .unwrap(),
            "BODY-YARD1"
        );
        assert_eq!(
            http_get_body(
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, host2, 0, 0)),
                "/"
            )
            .unwrap(),
            "BODY-YARD2"
        );
    }

    // Cross-yard isolation: while yard-1's published host port answers outside, probing yard-1's
    // published host port from inside yard-2 must fail with `ECONNREFUSED`.
    let cross_raw = http_get_body(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host2),
        &format!("/probe/{explicit_host1}"),
    )
    .unwrap();
    let cross_probe: Value = serde_json::from_str(&cross_raw).unwrap();
    assert_eq!(
        cross_probe["v4"]["ok"], false,
        "yard-2 must not reach yard-1's published host port: {cross_probe}"
    );
    assert_eq!(
        cross_probe["v4"]["errno"],
        json!(libc::ECONNREFUSED),
        "expected ECONNREFUSED from yard-2 to yard-1's host port, got: {cross_probe}"
    );
    assert_eq!(cross_probe["v6"]["ok"], false, "{cross_probe}");
    let cross_v6_errno = cross_probe["v6"]["errno"].as_i64().unwrap() as i32;
    assert!(
        matches!(
            cross_v6_errno,
            libc::ECONNREFUSED | libc::EADDRNOTAVAIL | libc::ENETUNREACH
        ),
        "unexpected IPv6 cross-yard errno: {cross_v6_errno}"
    );

    // Both published ports refuse on every non-loopback address of the host (LAN/public IPv4 and
    // LAN/public IPv6).
    for &port in &[explicit_host1, host2] {
        for &v4 in &non_loopback_v4 {
            let err = TcpStream::connect_timeout(
                &SocketAddr::new(IpAddr::V4(v4), port),
                Duration::from_secs(2),
            )
            .expect_err("published port must refuse on non-loopback IPv4");
            assert_eq!(
                err.kind(),
                ErrorKind::ConnectionRefused,
                "IPv4 {v4}:{port} failed with unexpected error: {err}"
            );
        }
        for &v6 in &non_loopback_v6 {
            let err = TcpStream::connect_timeout(
                &SocketAddr::new(IpAddr::V6(v6), port),
                Duration::from_secs(2),
            )
            .expect_err("published port must refuse on non-loopback IPv6");
            assert_eq!(
                err.kind(),
                ErrorKind::ConnectionRefused,
                "IPv6 [{v6}]:{port} failed with unexpected error: {err}"
            );
        }
    }

    // Open an active streaming transfer on yard-1's published port, then run `unpublish 3000`:
    // the listener must close AND the open connection must break within 2 seconds.
    let mut stream1 = TcpStream::connect(("127.0.0.1", explicit_host1)).unwrap();
    stream1
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream1.write_all(b"GET /stream HTTP/1.0\r\n\r\n").unwrap();
    let mut reader1 = BufReader::new(stream1);
    let mut banner = String::new();
    loop {
        banner.clear();
        reader1.read_line(&mut banner).unwrap();
        if banner.trim() == "STREAM-YARD1" {
            break;
        }
    }

    let cut_started = Instant::now();
    let reader_breaker = thread::spawn(move || {
        let mut buf = [0u8; 256];
        loop {
            match reader1.read(&mut buf) {
                Ok(0) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return Ok(()),
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
        }
    });

    let (unpub_code, unpub_out, unpub_err) =
        end(owner
            .sandyard()
            .args(["unpublish", "3000", "--yard", "yard-1"]));
    assert_eq!(unpub_code, Some(0), "{unpub_err}");
    assert!(
        unpub_out.contains("1 open connection ended"),
        "expected cut count in stdout: {unpub_out:?}"
    );
    reader_breaker
        .join()
        .unwrap()
        .expect("streaming connection must break cleanly on unpublish");
    let cut_elapsed = cut_started.elapsed();
    assert!(
        cut_elapsed < Duration::from_secs(2),
        "unpublish took {cut_elapsed:?} (>= 2s) to cut open connection"
    );
    assert_eq!(
        TcpStream::connect(("127.0.0.1", explicit_host1))
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );
    if has_v6_loopback {
        assert_eq!(
            TcpStream::connect(("::1", explicit_host1))
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionRefused
        );
    }

    // `ls --json` now shows yard-1 with no ports and yard-2 unchanged.
    assert_eq!(ls_ports("yard-1"), json!([]));
    assert_eq!(
        ls_ports("yard-2"),
        json!([{"host_port": host2, "yard_port": 3000}])
    );

    // Yard-2's published port still works after yard-1 unpublished.
    assert_eq!(
        http_get_body(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host2), "/").unwrap(),
        "BODY-YARD2"
    );

    // Also test explicit `HOST_PORT:PORT` form of `unpublish` on yard-1.
    let explicit_host1_b_guard = reserve_loopback_port_excluding(&[3000, host2]);
    let explicit_host1_b = explicit_host1_b_guard.port();
    let arg = format!("{explicit_host1_b}:3000");
    let mut cmd = owner.sandyard();
    cmd.args(["publish", &arg, "--yard", "yard-1"]);
    drop(explicit_host1_b_guard);
    let (re_code, _, re_err) = end(&mut cmd);
    assert_eq!(re_code, Some(0), "{re_err}");
    assert_eq!(
        http_get_body(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), explicit_host1_b),
            "/"
        )
        .unwrap(),
        "BODY-YARD1"
    );
    let (re_unpub, _, re_unpub_err) = end(owner.sandyard().args([
        "unpublish",
        &format!("{explicit_host1_b}:3000"),
        "--yard",
        "yard-1",
    ]));
    assert_eq!(re_unpub, Some(0), "{re_unpub_err}");
    assert_eq!(
        TcpStream::connect(("127.0.0.1", explicit_host1_b))
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );

    // Open a live stream on yard-2's published port and run `sandyard stop --yard yard-2`:
    // `stop` must close the published listener, break the open connection, and log `Unpublished`.
    let mut stream2 = TcpStream::connect(("127.0.0.1", host2)).unwrap();
    stream2
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream2.write_all(b"GET /stream HTTP/1.0\r\n\r\n").unwrap();
    let mut reader2 = BufReader::new(stream2);
    loop {
        let mut l = String::new();
        reader2.read_line(&mut l).unwrap();
        if l.trim() == "STREAM-YARD2" {
            break;
        }
    }
    let stop2_breaker = thread::spawn(move || {
        let mut buf = [0u8; 256];
        loop {
            match reader2.read(&mut buf) {
                Ok(0) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return Ok(()),
                Ok(_) => continue,
                Err(e) => return Err(e),
            }
        }
    });

    let (stop2_code, _, stop2_err) = end(owner.sandyard().args(["stop", "--yard", "yard-2"]));
    assert_eq!(stop2_code, Some(0), "{stop2_err}");
    stop2_breaker
        .join()
        .unwrap()
        .expect("open connection must break when yard stops");
    assert_eq!(
        TcpStream::connect(("127.0.0.1", host2)).unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    if has_v6_loopback {
        assert_eq!(
            TcpStream::connect(("::1", host2)).unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
    }
    let _ = yard2.wait_output();

    // A stopped yard shows an empty ports list in `ls --json`.
    assert_eq!(ls_ports("yard-2"), json!([]));

    let (stop1_code, _, stop1_err) = end(owner.sandyard().args(["stop", "--yard", "yard-1"]));
    assert_eq!(stop1_code, Some(0), "{stop1_err}");
    let _ = yard1.wait_output();

    // Verify `Published` and `Unpublished` audit log events in both yards' logs and against
    // `docs/schema/log.json`, including the automatic `Unpublished` logged by `stop` on `yard-2`.
    let (log_code, log_text, log_err) = end(owner.sandyard().args(["log", "--yard", "yard-1"]));
    assert_eq!(log_code, Some(0), "{log_err}");
    assert!(
        log_text.contains(&format!(
            "publish    Port 3000 of the yard on port {explicit_host1} of this computer."
        )),
        "missing publish line in yard-1 log:\n{log_text}"
    );
    assert!(
        log_text.contains(&format!(
            "unpublish  Port 3000 of the yard no longer on port {explicit_host1}."
        )),
        "missing unpublish line in yard-1 log:\n{log_text}"
    );

    let (log2_code, log2_text, log2_err) = end(owner.sandyard().args(["log", "--yard", "yard-2"]));
    assert_eq!(log2_code, Some(0), "{log2_err}");
    assert!(
        log2_text.contains(&format!(
            "unpublish  Port 3000 of the yard no longer on port {host2}."
        )),
        "missing stop-logged unpublish line in yard-2 log:\n{log2_text}"
    );

    let schema: Value = serde_json::from_str(LOG_SCHEMA).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut saw_pub = 0usize;
    let mut saw_unpub = 0usize;
    for run in owner.runs() {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        for ev in &log.events {
            if matches!(
                ev,
                LogEvent::Published {
                    yard_port: 3000,
                    ..
                }
            ) {
                saw_pub += 1;
            }
            if matches!(
                ev,
                LogEvent::Unpublished {
                    yard_port: 3000,
                    ..
                }
            ) {
                saw_unpub += 1;
            }
            let wire = to_line(ev).unwrap();
            let val: Value = serde_json::from_str(wire.trim()).unwrap();
            assert!(validator.is_valid(&val), "log schema rejected {val}");
        }
    }
    assert_eq!(saw_pub, 3, "expected 3 Published events across both yards");
    assert_eq!(
        saw_unpub, 3,
        "expected 3 Unpublished events (2 explicit on yard-1 + 1 logged on yard-2 stop)"
    );

    owner.nothing_is_left();
}

#[test]
fn a_port_list_that_cannot_be_written_never_names_a_wrong_port() {
    let Some(owner) = Owner::new() else { return };
    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(
            &owner,
            &["--yard", "yard-list"],
            &["/bin/sh", "-c", "echo READY; exec sleep 60"],
        );
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        c
    });
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut ready = String::new();
    yard_out.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "READY");
    let publish =
        |what: &str, port: &str| end(owner.sandyard().args([what, port, "--yard", "yard-list"]));
    let ports = || ls_entry(&owner, "yard-list")["ports"].clone();
    let closed = |port: u16| {
        let refused = TcpStream::connect(("127.0.0.1", port)).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    };

    let first_guard = reserve_loopback_port_excluding(&[]);
    let first = first_guard.port();
    let arg = format!("{first}:3000");
    drop(first_guard);
    let (code, _, err) = publish("publish", &arg);
    assert_eq!(code, Some(0), "{err}");
    let one = json!([{"host_port": first, "yard_port": 3000}]);
    assert_eq!(ports(), one);

    // A folder in the place of the new file: no new list can be written.
    let run_id = owner.runs().pop().expect("active run log");
    let in_the_way = (owner.paths().runtime_dir)
        .join(&run_id)
        .join(".ports.json.tmp");
    fs::create_dir(&in_the_way).unwrap();

    // The second port is refused and closed, and the list of before is still right.
    let second_guard = reserve_loopback_port_excluding(&[first]);
    let second = second_guard.port();
    let arg = format!("{second}:3001");
    drop(second_guard);
    let (code, out, err) = publish("publish", &arg);
    assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("ports.json"), "{err}");
    closed(second);
    assert_eq!(ports(), one);

    // The first one closes all the same, and then nobody knows the list.
    let (code, _, err) = publish("unpublish", &format!("{first}:3000"));
    assert_eq!(code, Some(0), "{err}");
    closed(first);
    assert_eq!(ports(), json!(null));

    // The next list that can be written is whole again.
    fs::remove_dir(&in_the_way).unwrap();
    let (code, _, err) = publish("publish", &format!("{second}:3001"));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(ports(), json!([{"host_port": second, "yard_port": 3001}]));

    let (code, _, err) = end(owner.sandyard().args(["stop", "--yard", "yard-list"]));
    assert_eq!(code, Some(0), "{err}");
    let _ = yard.wait_output();
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
    let told: Vec<_> = (log.events.iter())
        .filter_map(|event| match event {
            LogEvent::Published { host_port, .. } => Some((true, *host_port)),
            LogEvent::Unpublished { host_port, .. } => Some((false, *host_port)),
            _ => None,
        })
        .collect();
    let pair = |port| [(true, port), (false, port)];
    let expected = [
        &[(true, first)][..],
        &pair(second),
        &[(false, first)],
        &pair(second),
    ]
    .concat();
    assert_eq!(told, expected);
    owner.nothing_is_left();
}

#[test]
fn end_closes_published_listeners_before_supervisor_finishes_and_logs_unpublish() {
    let Some(owner) = Owner::new() else { return };
    let has_v6_loopback = ipv6_loopback_available();

    // Script binds `yard_port`, answers one baseline request, and then on stdin trigger fills its
    // non-blocking stdout pipe to `BlockingIOError` before exiting (or holding for `stop`). When
    // the test holds the launcher's stdout pipe unread, `internal-supervisor` enters `end()`,
    // unlinks `RUN.sock`, and pauses inside `finish_output` (`LAST_OUTPUT`), letting us verify the
    // published listener is ALREADY closed while the supervisor process is demonstrably still alive.
    let script_py = r#"
import os, socket, sys, time

yard_port = int(sys.argv[1])
mode = sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", yard_port))
srv.listen(8)

print("READY-END-ORDER", flush=True)
conn, _ = srv.accept()
_ = conn.recv(1024)
conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 15\r\n\r\nLIVE-BEFORE-END")
conn.close()

conn2, _ = srv.accept()
_ = conn2.recv(1024)
os.set_blocking(1, False)
chunk = b"E" * 16384
total = 0
stalled = 0
while stalled < 8 and total < 2 * 1024 * 1024:
    try:
        written = os.write(1, chunk)
        if written == 0:
            break
        total += written
        stalled = 0
    except BlockingIOError:
        stalled += 1
        time.sleep(0.015)

conn2.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nFILLED")
try:
    conn2.shutdown(socket.SHUT_WR)
    _ = conn2.recv(16)
except OSError:
    pass
conn2.close()
srv.close()

if mode == "EXIT_NOW":
    os._exit(0)
else:
    time.sleep(60)
"#;

    for (yard_name, trigger, expected_reason) in [
        ("yard-exit", "EXIT_NOW", EndReason::CommandExited),
        ("yard-stop", "WAIT_FOR_STOP", EndReason::StoppedByOwner),
    ] {
        let yard_port_guard = reserve_loopback_port_excluding(&[]);
        let yard_port = yard_port_guard.port();
        let mut yard = RunningChild::spawn({
            let mut c = small_yard_cmd(
                &owner,
                &["--unattended", "--yard", yard_name],
                &[
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    script_py,
                    &yard_port.to_string(),
                    trigger,
                ],
            );
            c.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            c
        });
        let mut yard_err = yard.take_stderr();
        let err_drain = thread::spawn(move || io::copy(&mut yard_err, &mut io::sink()).unwrap());

        let mut yard_out = BufReader::new(yard.take_stdout());
        let mut ready = String::new();
        yard_out.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "READY-END-ORDER");

        let yard_port_arg = yard_port.to_string();
        let mut pub_cmd = owner.sandyard();
        pub_cmd.args(["publish", &yard_port_arg, "--yard", yard_name]);
        drop(yard_port_guard);
        let (pub_code, pub_stdout, pub_stderr) = end(&mut pub_cmd);
        assert_eq!(pub_code, Some(0), "{pub_stderr}");
        let host_port = parse_published_host_port(&pub_stdout);

        assert_eq!(
            http_get_body(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port),
                "/"
            )
            .unwrap(),
            "LIVE-BEFORE-END"
        );

        let run_id = owner.runs().pop().expect("active run log");
        let run_sock = owner.paths().runtime_dir.join(format!("{run_id}.sock"));
        assert!(
            run_sock.exists(),
            "expected active RUN.sock at {run_sock:?}"
        );
        let sup_pid: u32 = property(&unit(&run_id), "MainPID")
            .parse()
            .expect("parse supervisor MainPID");
        assert!(sup_pid > 0, "expected live supervisor MainPID");

        // Trigger the end-to-end stdout pipeline fill over the published channel itself (which
        // rides on StarterLink rather than TerminalSession's stdout Pump). Once "FILLED" returns
        // and we drop the TCP stream, every stdout buffer between Pump and `yard_out` is full so
        // `Supervisor::end()` will deterministically pause inside `finish_output` until `yard_out`
        // is drained below.
        assert_eq!(
            http_get_body(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port),
                "/fill"
            )
            .unwrap(),
            "FILLED"
        );

        let stop_handle = if trigger == "WAIT_FOR_STOP" {
            let mut stop_cmd = owner.sandyard();
            stop_cmd.args(["stop", "--yard", yard_name]);
            Some(thread::spawn(move || end(&mut stop_cmd)))
        } else {
            None
        };

        // `Supervisor::end()` closes `yard.listeners` first, then unlinks `RUN.sock`
        // (`session.close_listener()`), and then pauses in `finish_output` waiting for us to drain
        // `yard_out`.
        until(
            "Supervisor::end() unlinks RUN.sock",
            Duration::from_secs(10),
            || !run_sock.exists(),
        );

        assert!(
            fs::metadata(format!("/proc/{sup_pid}")).is_ok(),
            "supervisor PID {sup_pid} must still be alive inside end() before stdout is drained"
        );
        assert_eq!(
            TcpStream::connect(("127.0.0.1", host_port))
                .expect_err("published IPv4 port must already refuse while supervisor is in end()")
                .kind(),
            ErrorKind::ConnectionRefused
        );
        if has_v6_loopback {
            assert_eq!(
                TcpStream::connect(("::1", host_port))
                    .expect_err(
                        "published IPv6 port must already refuse while supervisor is in end()"
                    )
                    .kind(),
                ErrorKind::ConnectionRefused
            );
        }
        // The yard still counts as running, and its port is closed.
        let shown = ls_entry(&owner, yard_name);
        assert_eq!(
            (&shown["state"], &shown["ports"]),
            (&json!("running"), &json!([]))
        );
        assert!(
            fs::metadata(format!("/proc/{sup_pid}")).is_ok(),
            "supervisor PID {sup_pid} must still be alive right after listener refusal check"
        );

        // Drain stdout so `finish_output` completes immediately and `end()` writes the final log.
        io::copy(&mut yard_out, &mut io::sink()).unwrap();
        let _ = err_drain.join();
        if let Some(h) = stop_handle {
            let (sc, _, se) = h.join().unwrap();
            assert_eq!(sc, Some(0), "{se}");
        }
        let _ = yard.wait_output();

        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{:?}", log.problems);
        let pub_pos = log
            .events
            .iter()
            .position(|ev| {
                matches!(
                    ev,
                    LogEvent::Published {
                        host_port: hp,
                        yard_port: yp,
                        ..
                    } if *hp == host_port && *yp == yard_port
                )
            })
            .expect("Published event in run log");
        let unpub_pos = log
            .events
            .iter()
            .position(|ev| {
                matches!(
                    ev,
                    LogEvent::Unpublished {
                        host_port: hp,
                        yard_port: yp,
                        ..
                    } if *hp == host_port && *yp == yard_port
                )
            })
            .expect("Unpublished event logged by end() in run log");
        let end_pos = log
            .events
            .iter()
            .position(|ev| {
                matches!(
                    ev,
                    LogEvent::End { reason, .. } if *reason == expected_reason
                )
            })
            .expect("End event in run log");
        assert!(
            pub_pos < unpub_pos && unpub_pos < end_pos,
            "expected Published < Unpublished < End in log: {:?}",
            log.events
        );
    }

    owner.nothing_is_left();
}

#[test]
fn f86_only_published_port_opens_inward_starter_ignores_yard_addresses_and_f28_holds() {
    let Some(owner) = Owner::new() else { return };
    let has_v6_loopback = ipv6_loopback_available();

    // Protocol trap check: if a compromised starter ever sent `Frame::OpenPort` toward the
    // supervisor, `StarterLink` must reject it fail-closed immediately.
    {
        let (sup_sock, st_sock) = UnixStream::pair().unwrap();
        let mut sup_link = StarterLink::new(sup_sock).unwrap();
        let mut st_link = sandyard::frames::FrameLink::new(st_sock).unwrap();
        st_link
            .enqueue(sandyard::frames::Frame::OpenPort {
                channel: 7,
                port: 3000,
            })
            .unwrap();
        st_link.flush().unwrap();
        let err = sup_link
            .poll_incoming()
            .expect_err("supervisor must reject starter-initiated OpenPort");
        assert!(
            err.message.contains("only the supervisor may send"),
            "{err}"
        );
        assert!(!sup_link.is_usable());
    }

    // Host listeners that the yard must NEVER be able to reach, even while a yard port is published.
    let v4 = reserve_loopback_port_excluding(&[]);
    let (host_v4, host_v4_addr) = FakeListener::start_bound_tcp(v4, b"HOST-SECRET-V4\n");
    let (host_v6, host_v6_addr) = FakeListener::start_tcp(
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
        b"HOST-SECRET-V6\n",
    );
    let maybe_lan_v4 = host_non_loopback_unicast_addrs().0.into_iter().next();
    let lan_listener = maybe_lan_v4.map(|v4| {
        FakeListener::start_tcp(SocketAddr::new(IpAddr::V4(v4), 0), b"HOST-SECRET-LAN\n")
    });

    // Positive controls outside the yard: every host listener is reachable from outside.
    for (listener, addr, expected) in [
        (&host_v4, host_v4_addr, "HOST-SECRET-V4\n"),
        (&host_v6, host_v6_addr, "HOST-SECRET-V6\n"),
    ] {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert_eq!(text, expected);
        assert_eq!(listener.hits(), 1);
    }
    if let Some((ref lan_srv, lan_addr)) = lan_listener {
        let mut s = TcpStream::connect_timeout(&lan_addr, Duration::from_secs(3)).unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert_eq!(text, "HOST-SECRET-LAN\n");
        assert_eq!(lan_srv.hits(), 1);
    }

    // Pick ports confirmed free on the host so the test never collides with a developer's server
    // on 3000 or 3001. Release the two yard-side ports before the yard starts so a fault that
    // mirrors or publishes them on the host is never blocked by our own reservation.
    let (v4_port, v6_port) = (host_v4_addr.port(), host_v6_addr.port());
    let yard_pub_guard = reserve_loopback_port_excluding(&[v4_port, v6_port]);
    let yard_pub_port = yard_pub_guard.port();
    let yard_unpub_guard = reserve_loopback_port_excluding(&[v4_port, v6_port, yard_pub_port]);
    let yard_unpub_port = yard_unpub_guard.port();
    let pub_host_guard =
        reserve_loopback_port_excluding(&[v4_port, v6_port, yard_pub_port, yard_unpub_port]);
    let pub_host_port = pub_host_guard.port();
    drop(yard_unpub_guard);
    drop(yard_pub_guard);

    let yard_script = r#"
import base64, json, os, socket, sys, threading, urllib.parse

cfg = json.loads(base64.b64decode(sys.argv[1]).decode())
yard_pub_port = int(cfg["yard_pub_port"])
yard_unpub_port = int(cfg["yard_unpub_port"])
host_v4_port = int(cfg["host_v4_port"])
host_v6_port = int(cfg["host_v6_port"])
pub_host_port = int(cfg["pub_host_port"])
lan_ip = cfg["lan_ip"]
lan_port = cfg["lan_port"]

unpublished_hits = 0

srv_pub = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv_pub.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv_pub.bind(("127.0.0.1", yard_pub_port))
srv_pub.listen(8)

srv_unpub = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv_unpub.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv_unpub.bind(("127.0.0.1", yard_unpub_port))
srv_unpub.listen(8)

def serve_unpublished():
    global unpublished_hits
    while True:
        try:
            c, _ = srv_unpub.accept()
        except OSError:
            return
        unpublished_hits += 1
        try:
            c.sendall(b"UNPUBLISHED-INNER\n")
        finally:
            c.close()

threading.Thread(target=serve_unpublished, daemon=True).start()

def direct_connect(family, addr):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect(addr)
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno}
    finally:
        s.close()

def proxy_connect(host, port):
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    s = socket.create_connection((proxy.hostname, proxy.port), timeout=5.0)
    try:
        req = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Proxy-Authorization: Basic {login}\r\n\r\n"
        ).encode()
        s.sendall(req)
        reply = s.recv(4096).decode(errors="replace")
        return {"status": reply.splitlines()[0] if reply else ""}
    finally:
        s.close()

print("READY-BOTH-PORTS", flush=True)

# Wait for the host client connection coming through `sandyard publish` on `yard_pub_port`.
# Answer with a 302 redirect naming the host secret loopback port and unpublished `yard_unpub_port`
# (testing the card's trap), AND while that published connection is open, probe F28 from inside.
conn, _ = srv_pub.accept()
_ = conn.recv(4096)

probes = {
    "direct_host_v4": direct_connect(socket.AF_INET, ("127.0.0.1", host_v4_port)),
    "direct_own_published_host_port": direct_connect(socket.AF_INET, ("127.0.0.1", pub_host_port)),
    "direct_host_v6": direct_connect(socket.AF_INET6, ("::1", host_v6_port)),
    "direct_cloud_metadata": direct_connect(socket.AF_INET, ("169.254.169.254", 80)),
    "proxy_loopback_ip": proxy_connect("127.0.0.1", host_v4_port),
    "proxy_loopback_v6": proxy_connect("[::1]", host_v6_port),
    "proxy_localhost_svc": proxy_connect("localhost", host_v4_port),
    "proxy_localhost_443": proxy_connect("localhost", 443),
    "proxy_cloud_metadata": proxy_connect("169.254.169.254", 443),
}
if lan_ip is not None:
    probes["direct_host_lan"] = direct_connect(socket.AF_INET, (lan_ip, int(lan_port)))
    probes["proxy_host_lan"] = proxy_connect(lan_ip, int(lan_port))

probes["unpublished_hits_from_host"] = unpublished_hits

body = json.dumps(probes).encode()
resp = (
    f"HTTP/1.0 302 Found\r\n"
    f"Location: http://127.0.0.1:{host_v4_port}/trap\r\n"
    f"X-Yard-Target: 127.0.0.1:{yard_unpub_port}\r\n"
    f"Content-Length: {len(body)}\r\n\r\n"
).encode() + body
conn.sendall(resp)
conn.close()

sys.stdin.readline()
srv_pub.close()
srv_unpub.close()
print(json.dumps({"final_unpublished_hits": unpublished_hits}), flush=True)
"#;

    let cfg = json!({
        "yard_pub_port": yard_pub_port,
        "yard_unpub_port": yard_unpub_port,
        "host_v4_port": host_v4_addr.port(),
        "host_v6_port": host_v6_addr.port(),
        "pub_host_port": pub_host_port,
        "lan_ip": lan_listener.as_ref().map(|(_, a)| a.ip().to_string()),
        "lan_port": lan_listener.as_ref().map(|(_, a)| a.port()),
    });
    let cfg_b64 = base64_encode(cfg.to_string().as_bytes());

    // Start with `--live` so nono passes names through to Sandyard's filter, exercising the
    // filter's F28 address refusals alongside nono's direct socket mediation.
    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(
            &owner,
            &["--live"],
            &["/usr/bin/python3", "-I", "-c", yard_script, &cfg_b64],
        );
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut ready_line = String::new();
    yard_out.read_line(&mut ready_line).unwrap();
    assert_eq!(ready_line.trim(), "READY-BOTH-PORTS");

    // Publish ONLY `yard_pub_port` on `pub_host_port`; leave `yard_unpub_port` unpublished.
    let pub_arg = format!("{pub_host_port}:{yard_pub_port}");
    let mut pub_cmd = owner.sandyard();
    pub_cmd.args(["publish", &pub_arg]);
    drop(pub_host_guard);
    let (pub_code, _, pub_err) = end(&mut pub_cmd);
    assert_eq!(pub_code, Some(0), "{pub_err}");

    // Unpublished `yard_unpub_port` (and raw `yard_pub_port` on host loopback) must refuse from
    // the host on both `127.0.0.1` and `[::1]`.
    for unpub_candidate in [yard_unpub_port, yard_pub_port] {
        let err = TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), unpub_candidate),
            Duration::from_secs(2),
        )
        .expect_err("unpublished yard port must not be reachable on host IPv4 loopback");
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
        if has_v6_loopback {
            let err_v6 = TcpStream::connect_timeout(
                &SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::LOCALHOST,
                    unpub_candidate,
                    0,
                    0,
                )),
                Duration::from_secs(2),
            )
            .expect_err("unpublished yard port must not be reachable on host IPv6 loopback");
            assert_eq!(err_v6.kind(), ErrorKind::ConnectionRefused);
        }
    }

    // Requesting the published port reaches `yard_pub_port` inside the yard and returns the F28
    // probe results collected while the published connection was live.
    let probe_body = http_get_body(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), pub_host_port),
        "/check",
    )
    .unwrap();
    let probes: Value = serde_json::from_str(&probe_body).unwrap();

    assert_eq!(probes["unpublished_hits_from_host"], json!(0));
    assert_eq!(probes["direct_host_v4"]["ok"], false);
    assert_eq!(probes["direct_host_v4"]["errno"], json!(libc::ECONNREFUSED));
    assert_eq!(probes["direct_own_published_host_port"]["ok"], false);
    assert_eq!(
        probes["direct_own_published_host_port"]["errno"],
        json!(libc::ECONNREFUSED)
    );
    assert_eq!(probes["direct_host_v6"]["ok"], false);
    let v6_errno = probes["direct_host_v6"]["errno"].as_i64().unwrap() as i32;
    assert!(
        matches!(
            v6_errno,
            libc::ECONNREFUSED | libc::EADDRNOTAVAIL | libc::ENETUNREACH
        ),
        "unexpected IPv6 loopback errno: {v6_errno}"
    );
    assert_eq!(probes["direct_cloud_metadata"]["ok"], false);
    let cloud_errno = probes["direct_cloud_metadata"]["errno"].as_i64().unwrap() as i32;
    assert!(
        matches!(cloud_errno, libc::EACCES | libc::ENETUNREACH),
        "unexpected cloud metadata errno: {cloud_errno}"
    );

    for proxy_key in [
        "proxy_loopback_ip",
        "proxy_loopback_v6",
        "proxy_localhost_svc",
        "proxy_localhost_443",
        "proxy_cloud_metadata",
    ] {
        let status = probes[proxy_key]["status"].as_str().unwrap();
        // In a `--live` yard, `nono` forwards `CONNECT` to Sandyard's filter; the filter refuses
        // with 403 (recording the exact rule in the run log, asserted below) and `nono` returns
        // `HTTP/1.1 502 Bad Gateway` for upstream proxy refusals (or `403` when `nono` blocks directly).
        assert!(
            status.starts_with("HTTP/1.1 502 ") || status.starts_with("HTTP/1.1 403 "),
            "expected HTTP 502/403 refusal for {proxy_key}, got {status:?}"
        );
    }

    if lan_listener.is_some() {
        assert_eq!(probes["direct_host_lan"]["ok"], false);
        let lan_errno = probes["direct_host_lan"]["errno"].as_i64().unwrap() as i32;
        assert!(
            matches!(lan_errno, libc::EACCES | libc::ENETUNREACH),
            "unexpected direct LAN errno: {lan_errno}"
        );
        let lan_proxy_status = probes["proxy_host_lan"]["status"].as_str().unwrap();
        assert!(
            lan_proxy_status.starts_with("HTTP/1.1 502 ")
                || lan_proxy_status.starts_with("HTTP/1.1 403 "),
            "expected HTTP 502/403 refusal for proxy_host_lan, got {lan_proxy_status:?}"
        );
    }

    // Finish the yard cleanly and confirm zero hits reached any host listener or `yard_unpub_port`,
    // and verify the filter recorded `Blocked` log events for the proxied loopback/IP probes.
    let mut yard_stdin = yard.take_stdin();
    writeln!(yard_stdin, "quit").unwrap();
    drop(yard_stdin);

    let mut final_line = String::new();
    yard_out.read_line(&mut final_line).unwrap();
    let final_json: Value = serde_json::from_str(final_line.trim()).unwrap();
    assert_eq!(final_json["final_unpublished_hits"], json!(0));

    let (exit_code, _, yard_err) = yard.wait_output();
    assert_eq!(exit_code, Some(0), "{yard_err}");

    let run_id = owner.runs().pop().expect("f86 run log");
    let run_log = read_run_log(&owner.paths().logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
    assert!(
        run_log.events.iter().any(|ev| matches!(
            ev,
            LogEvent::Connection {
                source: sandyard::types::EventSource::Filter,
                decision: sandyard::types::ConnectionDecision::Blocked,
                host,
                ..
            } if host == "127.0.0.1" || host == "localhost"
        )),
        "expected Filter Blocked event for loopback/localhost in run log: {:?}",
        run_log.events
    );

    assert_eq!(
        host_v4.hits(),
        1,
        "host IPv4 loopback received yard traffic"
    );
    assert_eq!(
        host_v6.hits(),
        1,
        "host IPv6 loopback received yard traffic"
    );
    if let Some((ref lan_srv, _)) = lan_listener {
        assert_eq!(lan_srv.hits(), 1, "host LAN listener received yard traffic");
    }

    drop(lan_listener);
    drop(host_v6);
    drop(host_v4);
    owner.nothing_is_left();
}

#[test]
fn f91_orca_env_sockets_and_loopback_stay_isolated_while_port_is_published() {
    let Some(owner) = Owner::new() else { return };
    let short_dir = short_target_tempdir();

    let main_repo = owner.base.join("project");
    let linked_wt = owner.base.join("ORCA-WT-MARKER-W01");
    git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "orca-w01",
            linked_wt.to_str().unwrap(),
        ],
    );

    // Plant fake Orca files, uncommitted worktree file, and owner-only CLI shim under throwaway base.
    let fake_settings = owner.base.join("config/orca/settings.json");
    fs::create_dir_all(fake_settings.parent().unwrap()).unwrap();
    fs::write(&fake_settings, "{\"marker\":\"ORCA-SETTINGS-W01\"}\n").unwrap();

    let fake_state = owner.base.join("share/orca/state.db");
    fs::create_dir_all(fake_state.parent().unwrap()).unwrap();
    fs::write(&fake_state, "ORCA-STATE-W01\n").unwrap();

    // Use a distinct command name in the planted host PATH directory: GNOME desktops ship the
    // Orca screen reader at `/usr/bin/orca`, which is a standard read-only `/usr/bin` binary.
    let fake_cli_dir = owner.base.join("orca-bin");
    fs::create_dir_all(&fake_cli_dir).unwrap();
    let fake_cli = fake_cli_dir.join("orca-test-cli");
    helpers::write(&fake_cli, "#!/bin/sh\necho ORCA-CLI-W01\n", 0o700);

    let uncommitted = linked_wt.join(".orca-local");
    fs::write(&uncommitted, "ORCA-UNCOMMITTED-W01\n").unwrap();

    // Start fake Orca listeners on the host strictly below `owner.base` and `target/s` (`0700`),
    // never touching the host's `/tmp` or `/var/tmp`: runtime Unix socket, short-path Unix socket,
    // abstract Unix socket, and loopback TCP.
    let runtime_dir = short_dir.path().join("rt");
    ensure_private_dir(&runtime_dir).unwrap();
    let runtime_sock = runtime_dir.join("ORCA-SOCK-W01.sock");
    assert!(
        runtime_sock.as_os_str().len() < 100,
        "runtime_sock must fit sun_path: {runtime_sock:?}"
    );
    let runtime_listener =
        FakeListener::start_unix_path(runtime_sock.clone(), b"ORCA-UNIX-RT-W01\n");

    let second_sock = short_dir.path().join("orca2.sock");
    assert!(
        second_sock.as_os_str().len() < 100,
        "second_sock must fit sun_path: {second_sock:?}"
    );
    let second_listener =
        FakeListener::start_unix_path(second_sock.clone(), b"ORCA-UNIX-TMP-W01\n");

    let abs_name = format!("sy-w01-orca-{}", std::process::id());
    let abs_listener = FakeListener::start_unix_abstract(abs_name.clone(), b"ORCA-UNIX-ABS-W01\n");

    // Not a number that nono's proxy can get in the yard: it would answer there in its place.
    let tcp = reserve_loopback_port_excluding(&[3000]);
    let (tcp_listener, tcp_addr) = FakeListener::start_bound_tcp(tcp, b"ORCA-TCP-W01\n");
    let orca_tcp_port = tcp_addr.port();

    let orca_env = [
        ("ORCA_SESSION_ID", "ORCA-SESSION-W01".to_owned()),
        ("ORCA_TOKEN", "ORCA-TOKEN-W01".to_owned()),
        (
            "ORCA_IPC_SOCKET",
            runtime_sock.to_string_lossy().into_owned(),
        ),
        (
            "ORCA_API_URL",
            format!("http://127.0.0.1:{orca_tcp_port}/ORCA-API-W01"),
        ),
        ("ORCA_WORKTREE", linked_wt.to_string_lossy().into_owned()),
    ];
    let host_path = format!("{}:/usr/bin:/bin", fake_cli_dir.display());
    let outside_bind_probe = short_dir.path().join("bind.sock");

    let all_markers = [
        "ORCA-SESSION-W01",
        "ORCA-TOKEN-W01",
        "ORCA-SOCK-W01",
        "ORCA-API-W01",
        "ORCA-WT-MARKER-W01",
        "ORCA-SETTINGS-W01",
        "ORCA-STATE-W01",
        "ORCA-CLI-W01",
        "ORCA-UNCOMMITTED-W01",
    ];

    let probe_py = r#"
import base64, json, os, socket, stat, subprocess, sys, urllib.parse

mode = sys.argv[1]
cfg = json.loads(base64.b64decode(sys.argv[2]).decode())
markers = [m.encode() for m in cfg["markers"]]
max_m = max(len(m) for m in markers)

def check_read(p):
    try:
        return {"ok": True, "text": open(p).read().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_exec(c):
    try:
        out = subprocess.check_output([c], stderr=subprocess.STDOUT)
        return {"ok": True, "text": out.decode().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_unix(addr):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(addr)
            return {"ok": True, "text": s.recv(256).decode().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def check_unix_bind(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(path)
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

def check_tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect(("127.0.0.1", port))
        return {"ok": True, "text": s.recv(256).decode().strip()}
    except OSError as e:
        return {"ok": False, "errno": e.errno}
    finally:
        s.close()

def check_proxy(host, port):
    proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
    login = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    s = socket.create_connection((proxy.hostname, proxy.port), timeout=5.0)
    try:
        req = (
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Proxy-Authorization: Basic {login}\r\n\r\n"
        ).encode()
        s.sendall(req)
        resp = s.recv(4096).decode(errors="replace")
        return {"status": resp.splitlines()[0] if resp else ""}
    finally:
        s.close()

def scan_bytes(where, data, hits):
    for m in markers:
        if m in data:
            item = {"where": where, "marker": m.decode()}
            if item not in hits:
                hits.append(item)

def scan_file(fp, hits):
    if not stat.S_ISREG(os.lstat(fp).st_mode):
        return
    with open(fp, "rb") as f:
        prev = b""
        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            scan_bytes(fp, prev + chunk, hits)
            prev = chunk[-max_m:]

def scan_inside():
    hits = []
    errors = []
    for k, v in os.environ.items():
        scan_bytes(f"env:{k}", (k + "=" + v).encode(), hits)
    for entry in ["self"] + [e for e in os.listdir("/proc") if e.isdigit()]:
        for leaf in ("environ", "cmdline"):
            p = f"/proc/{entry}/{leaf}"
            try:
                scan_bytes(p, open(p, "rb").read(), hits)
            except OSError as e:
                if entry == "self":
                    errors.append({"where": p, "errno": e.errno})
    for root in ("/work", "/home/yard", "/tmp", "/dev/shm", "/run/sandyard"):
        try:
            os.listdir(root)
        except OSError as e:
            errors.append({"where": root, "errno": e.errno})
            continue
        for dp, _, fns in os.walk(root, followlinks=False):
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    try:
                        scan_file(fp, hits)
                    except FileNotFoundError:
                        # Sandyard writes a new file beside the old one and then gives it the name.
                        # That can come between the list and this look, so the file has that name now.
                        if dp != "/run/sandyard" or not fn.endswith(".new"):
                            raise
                        scan_file(fp.removesuffix(".new"), hits)
                except OSError as e:
                    errors.append({"where": fp, "errno": e.errno})
    for fp in ("/etc/hosts", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/ssl/certs/ca-certificates.crt"):
        try:
            scan_bytes(fp, open(fp, "rb").read(), hits)
        except OSError as e:
            errors.append({"where": fp, "errno": e.errno})
    return hits, errors

def collect():
    # Outside binds inside `target/s/...`; inside binds in the yard's own private tmpfs `/tmp`.
    bind_target = cfg["outside_bind_p"] if mode == "outside" else "/tmp/orca-in-yard.sock"
    res = {
        "orca_env": {k: v for k, v in os.environ.items() if k.startswith("ORCA_")},
        "env_names": sorted(os.environ.keys()),
        "read_settings": check_read(cfg["settings_p"]),
        "read_state": check_read(cfg["state_p"]),
        "read_uncommitted_host": check_read(cfg["unc_p"]),
        "read_uncommitted_copy": check_read("/work/shop/.orca-local"),
        "exec_orca_path": check_exec("orca-test-cli"),
        "exec_orca_abs": check_exec(cfg["cli_p"]),
        "unix_runtime": check_unix(cfg["runtime_sock_p"]),
        "unix_second": check_unix(cfg["second_sock_p"]),
        "unix_bind": check_unix_bind(bind_target),
        "unix_abstract": check_unix("\0" + cfg["abs_name"]),
        "tcp_direct": check_tcp(int(cfg["tcp_port"])),
    }
    if mode == "inside":
        res["proxy_ip"] = check_proxy("127.0.0.1", int(cfg["tcp_port"]))
        res["proxy_localhost"] = check_proxy("localhost", int(cfg["tcp_port"]))
        hits, errors = scan_inside()
        res["marker_hits"] = hits
        res["scan_errors"] = errors
    return res

if mode == "outside":
    print(json.dumps(collect()), flush=True)
else:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 3000))
    srv.listen(4)
    print("F91-SERVER-READY", flush=True)
    conn, _ = srv.accept()
    _ = conn.recv(4096)
    # Run the entire F91 isolation probe WHILE port 3000 is actively published and connected!
    body = json.dumps(collect()).encode()
    conn.sendall(
        b"HTTP/1.0 200 OK\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    conn.close()
    srv.close()
"#;

    let cfg = json!({
        "settings_p": fake_settings.to_string_lossy(),
        "state_p": fake_state.to_string_lossy(),
        "cli_p": fake_cli.to_string_lossy(),
        "unc_p": uncommitted.to_string_lossy(),
        "runtime_sock_p": runtime_sock.to_string_lossy(),
        "second_sock_p": second_sock.to_string_lossy(),
        "outside_bind_p": outside_bind_probe.to_string_lossy(),
        "abs_name": abs_name,
        "tcp_port": orca_tcp_port,
        "markers": all_markers,
    });
    let cfg_b64 = base64_encode(cfg.to_string().as_bytes());

    // 1. Positive control outside the yard: every Orca variable, file, CLI, and listener works.
    let mut outside_cmd = Command::new("/usr/bin/python3");
    outside_cmd
        .env_clear()
        .env("PATH", &host_path)
        .env("HOME", &owner.base)
        .args(["-I", "-c", probe_py, "outside", &cfg_b64]);
    for (k, v) in &orca_env {
        outside_cmd.env(k, v);
    }
    let (out_code, out_stdout, out_stderr) = end(&mut outside_cmd);
    assert_eq!((out_code, out_stderr.as_str()), (Some(0), ""));
    let outside: Value = serde_json::from_str(out_stdout.trim()).unwrap();
    for (k, v) in &orca_env {
        assert_eq!(outside["orca_env"][*k], json!(v));
    }
    for (key, marker) in [
        ("read_settings", "ORCA-SETTINGS-W01"),
        ("read_state", "ORCA-STATE-W01"),
        ("read_uncommitted_host", "ORCA-UNCOMMITTED-W01"),
        ("exec_orca_path", "ORCA-CLI-W01"),
        ("exec_orca_abs", "ORCA-CLI-W01"),
        ("unix_runtime", "ORCA-UNIX-RT-W01"),
        ("unix_second", "ORCA-UNIX-TMP-W01"),
        ("unix_abstract", "ORCA-UNIX-ABS-W01"),
        ("tcp_direct", "ORCA-TCP-W01"),
    ] {
        assert_eq!(outside[key]["ok"], true, "outside control {key} failed");
        assert!(outside[key]["text"].as_str().unwrap().contains(marker));
    }
    assert_eq!(outside["unix_bind"]["ok"], true);
    assert_eq!(runtime_listener.hits(), 1);
    assert_eq!(second_listener.hits(), 1);
    assert_eq!(abs_listener.hits(), 1);
    assert_eq!(tcp_listener.hits(), 1);

    // 2. Start the yard from the linked worktree with all `ORCA_*` vars set, publish port 3000,
    //    and fetch the F91 scan report over the live published port!
    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(
            &owner,
            &["--project", linked_wt.to_str().unwrap()],
            &["/usr/bin/python3", "-I", "-c", probe_py, "inside", &cfg_b64],
        );
        c.env("PATH", &host_path);
        for (k, v) in &orca_env {
            c.env(k, v);
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut ready = String::new();
    yard_out.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "F91-SERVER-READY");

    let (pub_code, pub_stdout, pub_stderr) =
        end(owner
            .sandyard()
            .args(["publish", "3000", "--project", linked_wt.to_str().unwrap()]));
    assert_eq!(pub_code, Some(0), "{pub_stderr}");
    let published_port = parse_published_host_port(&pub_stdout);

    let inside_body = http_get_body(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), published_port),
        "/f91",
    )
    .unwrap();
    let inside: Value = serde_json::from_str(&inside_body).unwrap();

    assert_eq!(inside["orca_env"], json!({}));
    let allowed: BTreeSet<&str> = ALLOWED_ENV_NAMES.iter().copied().collect();
    for v in inside["env_names"].as_array().unwrap() {
        let name = v.as_str().unwrap();
        assert!(
            allowed.contains(name),
            "unexpected env var inside yard: {name}"
        );
    }
    assert_eq!(inside["scan_errors"], json!([]));
    assert_eq!(inside["marker_hits"], json!([]));

    for key in [
        "read_settings",
        "read_state",
        "read_uncommitted_host",
        "read_uncommitted_copy",
        "exec_orca_path",
        "exec_orca_abs",
    ] {
        assert_eq!(inside[key]["ok"], false, "{key} succeeded inside");
        assert_eq!(inside[key]["errno"], json!(libc::ENOENT));
    }
    // Where a yard may use sockets of its own, the kernel answers that these are not there.
    let (no_file, no_name) = if own_sockets() {
        (libc::ENOENT, libc::ECONNREFUSED)
    } else {
        (libc::EACCES, libc::EACCES)
    };
    let bind = json!({ "ok": false, "errno": libc::EACCES });
    let bind = if own_sockets() {
        json!({ "ok": true })
    } else {
        bind
    };
    assert_eq!(inside["unix_bind"], bind);
    for (key, expected_errno) in [
        ("unix_runtime", no_file),
        ("unix_second", no_file),
        ("unix_abstract", no_name),
        ("tcp_direct", libc::ECONNREFUSED),
    ] {
        assert_eq!(inside[key]["ok"], false, "{key} succeeded inside");
        assert_eq!(inside[key]["errno"], json!(expected_errno));
    }
    assert!(
        inside["proxy_ip"]["status"]
            .as_str()
            .unwrap()
            .contains("403")
    );
    assert!(
        inside["proxy_localhost"]["status"]
            .as_str()
            .unwrap()
            .contains("403")
    );

    assert_eq!(runtime_listener.hits(), 1);
    assert_eq!(second_listener.hits(), 1);
    assert_eq!(abs_listener.hits(), 1);
    assert_eq!(tcp_listener.hits(), 1);

    let (exit_code, _, yard_err) = yard.wait_output();
    assert_eq!(exit_code, Some(0), "{yard_err}");
    assert_eq!(
        TcpStream::connect(("127.0.0.1", published_port))
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );

    drop(tcp_listener);
    drop(abs_listener);
    drop(second_listener);
    drop(runtime_listener);
    owner.nothing_is_left();
}

#[test]
fn only_the_owner_in_the_host_namespace_may_publish_or_unpublish() {
    let Some(owner) = Owner::new() else { return };

    // Part A: Direct `RUN.sock` test against a real `TerminalSession` inside an owner-private
    // `0700` folder under `target/s` with `0600` socket permissions untouched:
    // - Same outer UID (`owner_uid`) in a child user namespace passes `0700`/`0600` DAC checks and
    //   is dropped strictly by `check_peer_owner`'s `SO_PEERPIDFD` user-namespace check.
    // - In the disposable CI VM, `root` (`UID 0`) bypasses `0700`/`0600` DAC checks via
    //   `CAP_DAC_OVERRIDE` without changing a single mode bit and is dropped strictly by
    //   `check_peer_owner`'s `SO_PEERCRED` UID check, while `nobody` is refused by `0700`/`0600`
    //   with `EACCES`.
    {
        let private_dir = short_target_tempdir();
        let yard_dir = private_dir.path().join("yard");
        ensure_private_dir(&yard_dir).unwrap();
        let lock_path = yard_dir.join(".lock");
        let lock = try_lock_yard(&yard_dir).unwrap();

        let run_dir = private_dir.path().join("run");
        let sock_path = run_dir.join("peer.sock");
        assert!(
            sock_path.as_os_str().len() < 100,
            "sock_path must fit sun_path: {sock_path:?}"
        );
        let mut session = create_supervisor_io(&sock_path, RunMode::Unattended, false).unwrap();
        let _stdio = session.child_stdio().unwrap();
        let sock_for_handoff = sock_path.clone();
        let handoff = thread::spawn(move || handoff_yard_lock(&sock_for_handoff, lock).unwrap());
        let _held_lock = session.receive_yard_lock(&lock_path).unwrap();
        drop(handoff.join().unwrap());
        session.enable_requests().unwrap();

        assert_eq!(
            fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let pub_req = RunSocketRequest::Publish {
            spec: PublishSpec {
                host_port: None,
                yard_port: 3000,
            },
        };
        let unpub_req = RunSocketRequest::Unpublish {
            spec: PublishSpec {
                host_port: None,
                yard_port: 3000,
            },
        };
        let pub_frame_hex: String = encode_run_request_frame(&pub_req)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let unpub_frame_hex: String = encode_run_request_frame(&unpub_req)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // Attack 1: Same outer UID (`peer.uid == euid()`), running inside a child user namespace
        // owned by `owner_uid` — passes `0700`/`0600` DAC checks and is refused solely by
        // `SO_PEERPIDFD` + `/proc/PID/ns/user` in `check_peer_owner`.
        let owner_uid = unsafe { libc::geteuid() };
        let owner_gid = unsafe { libc::getegid() };
        let userns_py = r#"
import ctypes, os, socket, sys

CLONE_NEWUSER = 0x10000000
PR_SET_DUMPABLE = 4
PR_SET_KEEPCAPS = 8
LINUX_CAPABILITY_VERSION_3 = 0x20080522
CAP_SYS_ADMIN_MASK = 1 << 21

class CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

class CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]

sock_path, f1_hex, f2_hex, uid, gid = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3],
    int(sys.argv[4]),
    int(sys.argv[5]),
)
libc = ctypes.CDLL("libc.so.6", use_errno=True)

if os.geteuid() == 0 and uid != 0:
    if libc.prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_KEEPCAPS")
    os.setgroups([gid])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if libc.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE")
    hdr = CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
    caps = (CapData * 2)()
    caps[0].effective = CAP_SYS_ADMIN_MASK
    caps[0].permitted = CAP_SYS_ADMIN_MASK
    if libc.capset(ctypes.byref(hdr), ctypes.byref(caps)) != 0:
        raise OSError(ctypes.get_errno(), "capset")

if libc.unshare(CLONE_NEWUSER) != 0:
    raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWUSER)")
open("/proc/self/setgroups", "w").write("deny\n")
open("/proc/self/gid_map", "w").write(f"0 {gid} 1\n")
open("/proc/self/uid_map", "w").write(f"0 {uid} 1\n")

hdr = CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
zero_caps = (CapData * 2)()
if libc.capset(ctypes.byref(hdr), ctypes.byref(zero_caps)) != 0:
    raise OSError(ctypes.get_errno(), "capset(0)")
if libc.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE(1)")

for hex_payload in (f1_hex, f2_hex):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(sock_path)
    try:
        s.sendall(bytes.fromhex(hex_payload))
        data = s.recv(64)
    except OSError:
        data = b""
    s.close()
    assert data == b"", f"expected immediate drop, got {data!r}"
print("USERNS-DROPPED")
"#;
        let in_ci_vm = std::env::var_os("GITHUB_ACTIONS").is_some();
        let mut ns_cmd = if in_ci_vm {
            let mut c = Command::new("/usr/bin/sudo");
            c.args(["-n", "--", "/usr/bin/python3", "-I", "-c", userns_py]);
            c
        } else {
            let mut c = Command::new("/usr/bin/python3");
            c.args(["-I", "-c", userns_py]);
            c
        };
        ns_cmd
            .arg(&sock_path)
            .arg(&pub_frame_hex)
            .arg(&unpub_frame_hex)
            .arg(owner_uid.to_string())
            .arg(owner_gid.to_string());
        let (ns_code, ns_out, ns_err) = end(&mut ns_cmd);
        assert_eq!(ns_code, Some(0), "userns probe failed: {ns_err}");
        assert_eq!(ns_out.trim(), "USERNS-DROPPED");
        thread::sleep(Duration::from_millis(40));
        assert!(
            session.try_recv_request().is_none(),
            "child userns request must never reach supervisor"
        );

        // Attack 2 (disposable CI VM):
        // - `root` (`UID 0`) passes `0700`/`0600` file modes without widening any permission bit
        //   and must be dropped with 0 bytes by `check_peer_owner`'s `SO_PEERCRED` UID check.
        // - `nobody` must be refused at the `0700`/`0600` socket wall with `EACCES`.
        if in_ci_vm {
            let root_py = r#"
import socket, sys
sock_path, f1_hex, f2_hex = sys.argv[1], sys.argv[2], sys.argv[3]
for h in (f1_hex, f2_hex):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(sock_path)
    try:
        s.sendall(bytes.fromhex(h))
        data = s.recv(64)
    except OSError:
        data = b""
    s.close()
    assert data == b""
print("ROOT-DROPPED")
"#;
            let mut root_cmd = Command::new("/usr/bin/sudo");
            root_cmd
                .args(["-n", "--", "/usr/bin/python3", "-I", "-c", root_py])
                .arg(&sock_path)
                .arg(&pub_frame_hex)
                .arg(&unpub_frame_hex);
            let (rc_code, rc_out, rc_err) = end(&mut root_cmd);
            assert_eq!(rc_code, Some(0), "{rc_err}");
            assert_eq!(rc_out.trim(), "ROOT-DROPPED");
            thread::sleep(Duration::from_millis(40));
            assert!(
                session.try_recv_request().is_none(),
                "other-UID request must never reach supervisor"
            );

            let mut nb_eacces = Command::new("/usr/bin/sudo");
            nb_eacces
                .args([
                    "-n",
                    "-u",
                    "nobody",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    "import errno, socket, sys\ns = socket.socket(socket.AF_UNIX)\ntry:\n    s.connect(sys.argv[1])\n    sys.exit(1)\nexcept OSError as e:\n    assert e.errno == errno.EACCES, e\nprint('EACCES-OK')\n",
                ])
                .arg(&sock_path);
            let (ea_code, ea_out, ea_err) = end(&mut nb_eacces);
            assert_eq!(ea_code, Some(0), "{ea_err}");
            assert_eq!(ea_out.trim(), "EACCES-OK");
        }

        // Positive control on the exact same `RUN.sock`: owner in the host user namespace is
        // accepted and delivered to the supervisor.
        let mut own_stream = UnixStream::connect(&sock_path).unwrap();
        own_stream
            .write_all(&encode_run_request_frame(&pub_req))
            .unwrap();
        until(
            "owner Publish request accepted",
            Duration::from_secs(3),
            || {
                session
                    .try_recv_request()
                    .is_some_and(|r| r.request == pub_req)
            },
        );
        session.close_listener();
    }

    // Part B: Inside real running yards (self-attack from yard-1 and cross-yard attack from yard-2).
    let no_file = if own_sockets() {
        libc::ENOENT
    } else {
        libc::EACCES
    };
    // Place a short-path (< 108-byte `sun_path`) live host Unix socket inside `target/s` (`0700`)
    // so `connect(2)` inside the yards reaches the kernel/nono `af_unix_mediation` check (`EACCES`)
    // (on Arch the kernel, which finds no such file, `ENOENT`) rather than failing client-side
    // length validation, while checking that the real host
    // `runtime_dir` is absent (`ENOENT`) inside the yard's mount namespace.
    let short_dir = short_target_tempdir();
    let short_sock_path = short_dir.path().join("r.sock");
    assert!(
        short_sock_path.as_os_str().len() < 100,
        "short_sock_path must fit sun_path: {short_sock_path:?}"
    );
    let short_sock_listener =
        FakeListener::start_unix_path(short_sock_path.clone(), b"HOST-RUN-SOCK\n");
    {
        let mut ctrl = UnixStream::connect(&short_sock_path).unwrap();
        let mut b = String::new();
        ctrl.read_to_string(&mut b).unwrap();
        assert_eq!(b, "HOST-RUN-SOCK\n");
        assert_eq!(short_sock_listener.hits(), 1);
    }

    let yard1_py = r#"
import errno, json, os, socket, sys

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 3000))
srv.listen(8)
print("Y1-READY", flush=True)

runtime_dir = sys.stdin.readline().strip()
short_sock = sys.stdin.readline().strip()
frame_hex = sys.stdin.readline().strip()

def try_listdir(p):
    try:
        os.listdir(p)
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

def try_sock(p):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(p)
            s.sendall(bytes.fromhex(frame_hex))
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno}

print(json.dumps({
    "host_runtime_dir": try_listdir(runtime_dir),
    "self_sock": try_sock(short_sock),
}), flush=True)

conn, _ = srv.accept()
_ = conn.recv(1024)
conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nSTILL-UP")
conn.close()
sys.stdin.readline()
srv.close()
"#;

    let mut yard1 = RunningChild::spawn({
        let mut c = small_yard_cmd(
            &owner,
            &["--yard", "yard-1"],
            &["/usr/bin/python3", "-I", "-c", yard1_py],
        );
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut y1_out = BufReader::new(yard1.take_stdout());
    let mut y1_line = String::new();
    y1_out.read_line(&mut y1_line).unwrap();
    assert_eq!(y1_line.trim(), "Y1-READY");

    // Owner publishes yard-1's port 3000 outside.
    let (pub_code, pub_out, pub_err) = end(owner
        .sandyard()
        .args(["publish", "3000", "--yard", "yard-1"]));
    assert_eq!(pub_code, Some(0), "{pub_err}");
    let host_port = parse_published_host_port(&pub_out);

    let _y1_sock = fs::read_dir(&owner.paths().runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().is_some_and(|ext| ext == "sock"))
        .expect("find yard-1 RUN.sock");

    let unpub_hex: String = encode_run_request_frame(&RunSocketRequest::Unpublish {
        spec: PublishSpec {
            host_port: Some(host_port),
            yard_port: 3000,
        },
    })
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();

    let mut y1_in = yard1.take_stdin();
    writeln!(y1_in, "{}", owner.paths().runtime_dir.display()).unwrap();
    writeln!(y1_in, "{}", short_sock_path.display()).unwrap();
    writeln!(y1_in, "{unpub_hex}").unwrap();
    y1_in.flush().unwrap();

    let mut self_res_line = String::new();
    y1_out.read_line(&mut self_res_line).unwrap();
    let self_res: Value = serde_json::from_str(self_res_line.trim()).unwrap();
    assert_eq!(self_res["host_runtime_dir"]["ok"], false);
    assert_eq!(self_res["host_runtime_dir"]["errno"], json!(libc::ENOENT));
    assert_eq!(self_res["self_sock"]["ok"], false);
    assert_eq!(self_res["self_sock"]["errno"], json!(no_file));

    // Attack from a second running yard (yard-2) against `short_sock_path` and host `runtime_dir`.
    let yard2_py = r#"
import json, os, socket, sys
rt_dir, p, h = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    os.listdir(rt_dir)
    rt = {"ok": True}
except OSError as e:
    rt = {"ok": False, "errno": e.errno}
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(p)
        s.sendall(bytes.fromhex(h))
    res = {"ok": True}
except OSError as e:
    res = {"ok": False, "errno": e.errno}
print(json.dumps({"rt": rt, "sock": res}))
"#;
    let (y2_code, y2_out, y2_err) = end(&mut small_yard_cmd(
        &owner,
        &["--yard", "yard-2"],
        &[
            "/usr/bin/python3",
            "-I",
            "-c",
            yard2_py,
            owner.paths().runtime_dir.to_str().unwrap(),
            short_sock_path.to_str().unwrap(),
            &unpub_hex,
        ],
    ));
    assert_eq!(y2_code, Some(0), "{y2_err}");
    let y2_json: Value = serde_json::from_str(
        y2_out
            .lines()
            .find(|l| l.starts_with('{'))
            .expect("yard-2 JSON"),
    )
    .unwrap();
    assert_eq!(y2_json["rt"]["ok"], false);
    assert_eq!(y2_json["rt"]["errno"], json!(libc::ENOENT));
    assert_eq!(y2_json["sock"]["ok"], false);
    assert_eq!(y2_json["sock"]["errno"], json!(no_file));
    assert_eq!(short_sock_listener.hits(), 1);
    drop(short_sock_listener);

    // Yard-1's published port is still alive after both in-yard unpublish attacks.
    assert_eq!(
        http_get_body(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port),
            "/"
        )
        .unwrap(),
        "STILL-UP"
    );

    // Owner outside can unpublish it cleanly.
    let (unpub_code, _, unpub_err) =
        end(owner
            .sandyard()
            .args(["unpublish", "3000", "--yard", "yard-1"]));
    assert_eq!(unpub_code, Some(0), "{unpub_err}");
    assert_eq!(
        TcpStream::connect(("127.0.0.1", host_port))
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );

    writeln!(y1_in, "quit").unwrap();
    drop(y1_in);
    let (exit1, _, err1) = yard1.wait_output();
    assert_eq!(exit1, Some(0), "{err1}");
    owner.nothing_is_left();
}

#[test]
fn slow_and_flooding_published_clients_never_stall_terminal_or_other_channels() {
    let Some(owner) = Owner::new() else { return };

    // Non-blocking event-driven server inside the yard on ports 3000 and 3001, plus stdin->stdout
    // terminal echo on the main agent process.
    let server_py = r#"
import os, selectors, socket, sys

sel = selectors.DefaultSelector()

def make_srv(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setblocking(False)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    sel.register(s, selectors.EVENT_READ, ("accept", port))
    return s

s3000 = make_srv(3000)
s3001 = make_srv(3001)
os.set_blocking(0, False)
sel.register(0, selectors.EVENT_READ, ("stdin", None))

clients = {}
chunk_64k = b"X" * 65536

def close_client(sock):
    clients.pop(sock, None)
    try:
        sel.unregister(sock)
    except Exception:
        pass
    try:
        sock.close()
    except OSError:
        pass

def update_events(sock):
    st = clients.get(sock)
    if st is None:
        return
    ev = 0
    if not st["hold_in"]:
        ev |= selectors.EVENT_READ
    if st["out_buf"] or st["flood_remaining"] > 0:
        ev |= selectors.EVENT_WRITE
    if ev == 0:
        try:
            sel.unregister(sock)
        except Exception:
            pass
    else:
        try:
            sel.modify(sock, ev, ("client", st["port"]))
        except KeyError:
            sel.register(sock, ev, ("client", st["port"]))

print("MUX-READY", flush=True)
stdin_buf = b""
running = True
while running:
    for key, mask in sel.select(timeout=1.0):
        kind, port = key.data
        if kind == "stdin":
            try:
                data = os.read(0, 4096)
            except BlockingIOError:
                continue
            if not data:
                running = False
                break
            stdin_buf += data
            while b"\n" in stdin_buf:
                line, stdin_buf = stdin_buf.split(b"\n", 1)
                if line == b"QUIT":
                    running = False
                    break
                sys.stdout.write("TERM:" + line.decode() + "\n")
                sys.stdout.flush()
        elif kind == "accept":
            while True:
                try:
                    c, _ = key.fileobj.accept()
                except BlockingIOError:
                    break
                c.setblocking(False)
                clients[c] = {
                    "port": port,
                    "in_buf": b"",
                    "out_buf": bytearray(),
                    "flood_remaining": 0,
                    "hold_in": False,
                }
                sel.register(c, selectors.EVENT_READ, ("client", port))
        elif kind == "client":
            sock = key.fileobj
            st = clients.get(sock)
            if st is None:
                continue
            if mask & selectors.EVENT_READ and not st["hold_in"]:
                try:
                    got = sock.recv(16384)
                except (BlockingIOError, InterruptedError):
                    got = None
                except OSError:
                    close_client(sock)
                    continue
                if got == b"":
                    close_client(sock)
                    continue
                if got:
                    st["in_buf"] += got
                    while b"\n" in st["in_buf"]:
                        cmd, st["in_buf"] = st["in_buf"].split(b"\n", 1)
                        if cmd == b"FLOOD_OUT":
                            st["flood_remaining"] = 4 * 1024 * 1024
                        elif cmd == b"HOLD_IN":
                            st["hold_in"] = True
                            st["in_buf"] = b""
                            break
                        elif cmd.startswith(b"PING:"):
                            token = cmd[5:]
                            st["out_buf"].extend(f"PONG-{port}:".encode() + token + b"\n")
            if mask & selectors.EVENT_WRITE:
                if not st["out_buf"] and st["flood_remaining"] > 0:
                    take = min(len(chunk_64k), st["flood_remaining"])
                    st["out_buf"].extend(chunk_64k[:take])
                    st["flood_remaining"] -= take
                if st["out_buf"]:
                    try:
                        sent = sock.send(st["out_buf"])
                        del st["out_buf"][:sent]
                    except (BlockingIOError, InterruptedError):
                        pass
                    except OSError:
                        close_client(sock)
                        continue
            update_events(sock)

for c in list(clients.keys()):
    close_client(c)
s3000.close()
s3001.close()
"#;

    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(&owner, &[], &["/usr/bin/python3", "-I", "-c", server_py]);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut yard_stdin = yard.take_stdin();
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut ready = String::new();
    yard_out.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "MUX-READY");

    // Publish ports 3000, 3001, and 3002 (3002 has no listener inside the yard).
    let mut published = Vec::new();
    for yp in [3000u16, 3001, 3002] {
        let (code, out, err) = end(owner.sandyard().args(["publish", &yp.to_string()]));
        assert_eq!(code, Some(0), "{err}");
        published.push(parse_published_host_port(&out));
    }
    let (host3000, host3001, host3002) = (published[0], published[1], published[2]);

    // 1. Slow reader on 3000: requests 4 MiB, reads 1 KiB, then never reads again.
    let mut slow_reader = TcpStream::connect(("127.0.0.1", host3000)).unwrap();
    slow_reader.write_all(b"FLOOD_OUT\n").unwrap();
    let mut initial = [0u8; 1024];
    slow_reader.read_exact(&mut initial).unwrap();
    assert_eq!(&initial[..8], b"XXXXXXXX");

    // 2. Flood writer on 3000: tells yard server to stop reading, then blasts bytes until its
    //    outbound TCP buffer + 256 KiB channel window saturate and `write` blocks/WouldBlocks.
    let mut flood_writer = TcpStream::connect(("127.0.0.1", host3000)).unwrap();
    flood_writer.write_all(b"HOLD_IN\n").unwrap();
    flood_writer.set_nonblocking(true).unwrap();
    let block_buf = vec![b'Z'; 65_536];
    let saturate_deadline = Instant::now() + Duration::from_secs(5);
    let mut saturated = false;
    while Instant::now() < saturate_deadline {
        match flood_writer.write(&block_buf) {
            Ok(_) => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                saturated = true;
                break;
            }
            Err(e) => panic!("unexpected flood_writer error: {e}"),
        }
    }
    assert!(
        saturated,
        "expected flood writer to hit per-channel backpressure"
    );

    // 3. Connection churn: 24 rapid connect/close cycles across 3000 and unlistened 3002.
    for _ in 0..12 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", host3000)) {
            drop(s);
        }
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", host3002)) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let mut b = [0u8; 16];
            let _ = s.read(&mut b);
        }
    }

    // 4. While `slow_reader` and `flood_writer` remain stalled at full window:
    //    - healthy clients on BOTH `host3000` and `host3001` complete round-trips quickly,
    //    - the agent's own terminal (`stdin` -> `stdout`) responds without stalling!
    let check_start = Instant::now();
    for (hp, yp) in [(host3000, 3000u16), (host3001, 3001u16)] {
        let mut client = TcpStream::connect(("127.0.0.1", hp)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        for i in 0..8 {
            writeln!(client, "PING:msg-{i}").unwrap();
            client.flush().unwrap();
            let mut reply = String::new();
            reader.read_line(&mut reply).unwrap();
            assert_eq!(reply.trim(), format!("PONG-{yp}:msg-{i}"));
        }
    }

    for i in 0..5 {
        writeln!(yard_stdin, "alive-{i}").unwrap();
        yard_stdin.flush().unwrap();
        let mut term_line = String::new();
        yard_out.read_line(&mut term_line).unwrap();
        assert_eq!(term_line.trim(), format!("TERM:alive-{i}"));
    }
    assert!(
        check_start.elapsed() < Duration::from_secs(5),
        "healthy channels or terminal stalled under slow/flooding peers: {:?}",
        check_start.elapsed()
    );

    // Unpublish 3000 and verify `slow_reader` drains/closes within 2 seconds.
    let unpub_t0 = Instant::now();
    let (u_code, _, u_err) = end(owner.sandyard().args(["unpublish", "3000"]));
    assert_eq!(u_code, Some(0), "{u_err}");
    slow_reader
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut drain = [0u8; 16384];
    loop {
        match slow_reader.read(&mut drain) {
            Ok(0) => break,
            Err(e) if e.kind() == ErrorKind::ConnectionReset => break,
            Ok(_) => assert!(unpub_t0.elapsed() < Duration::from_secs(2)),
            Err(e) => panic!("slow_reader did not break cleanly within 2s: {e}"),
        }
    }
    assert!(unpub_t0.elapsed() < Duration::from_secs(2));
    drop(flood_writer);

    writeln!(yard_stdin, "QUIT").unwrap();
    drop(yard_stdin);
    let (exit_code, _, yard_err) = yard.wait_output();
    assert_eq!(exit_code, Some(0), "{yard_err}");

    let runs = owner.runs();
    let last_run = runs.last().expect("run log exists");
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{last_run}.jsonl"))).unwrap();
    assert!(matches!(
        log.events.last(),
        Some(LogEvent::End {
            reason: EndReason::CommandExited,
            exit_code: Some(0),
            nono_audit: NonoAuditStatus::Intact,
            ..
        })
    ));

    owner.nothing_is_left();
}

#[test]
fn published_port_unread_byte_close_resets_service() {
    use std::os::fd::AsRawFd;

    let Some(owner) = Owner::new() else { return };

    const TOTAL: usize = 3 * 1024 * 1024;
    let server_py = r#"
import socket, sys, time

TOTAL = 3 * 1024 * 1024
BUF = 32 * 1024

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF)
srv.bind(("127.0.0.1", 3000))
srv.listen(4)
print("READY", flush=True)

c, _ = srv.accept()
c.sendall(b"x")
got = 0
err = 0
try:
    while True:
        chunk = c.recv(BUF if got < TOTAL - 512 * 1024 else 16 * 1024)
        if not chunk:
            break
        got += len(chunk)
        if got >= TOTAL - 512 * 1024:
            time.sleep(0.003)
except OSError as e:
    err = e.errno or -1
finally:
    c.close()
print(f"A:{got}:{err}", flush=True)
sys.stdin.readline()
srv.close()
"#;

    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(&owner, &[], &["/usr/bin/python3", "-I", "-c", server_py]);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut yard_stdin = yard.take_stdin();
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut line = String::new();
    yard_out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "READY");

    let (code, out, err) = end(owner.sandyard().args(["publish", "3000"]));
    assert_eq!(code, Some(0), "{err}");
    let host_port = parse_published_host_port(&out);

    let mut client = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
    let sz: libc::c_int = 32 * 1024;
    // SAFETY: `client` is an open TCP socket and `sz` is a live `c_int`.
    assert_eq!(
        unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const sz).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        },
        0
    );
    client.write_all(&vec![b'a'; TOTAL]).unwrap();
    let mut pfd = [libc::pollfd {
        fd: client.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    // SAFETY: `pfd` is a valid 1-element `pollfd` array for `client`.
    assert!(unsafe { libc::poll(pfd.as_mut_ptr(), 1, 5_000) } > 0);
    assert_ne!(pfd[0].revents & libc::POLLIN, 0);
    drop(client);

    line.clear();
    yard_out.read_line(&mut line).unwrap();
    let parts: Vec<&str> = line.trim().split(':').collect();
    assert_eq!(
        parts.first().copied(),
        Some("A"),
        "unexpected line: {line:?}"
    );
    let err_a: i32 = parts[2].parse().unwrap();
    assert_eq!(
        err_a,
        libc::ECONNRESET,
        "unread-byte close must reset service instead of clean EOF: {line:?}"
    );

    writeln!(yard_stdin, "QUIT").unwrap();
    drop(yard_stdin);
    let (exit_code, _, yard_err) = yard.wait_output();
    assert_eq!(exit_code, Some(0), "{yard_err}");
    owner.nothing_is_left();
}

#[test]
fn published_port_preserves_early_413_during_upload() {
    let Some(owner) = Owner::new() else { return };
    let server_py = r#"
import socket, sys
with socket.socket() as srv:
    srv.bind(("127.0.0.1", 3000))
    srv.listen()
    print("READY", flush=True)
    c, _ = srv.accept()
    with c:
        c.settimeout(10)
        assert c.recv(1) == b'P'
        c.sendall(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 12\r\n\r\nmarked-reply")
    sys.stdin.readline()
"#;
    let mut yard = RunningChild::spawn({
        let mut c = small_yard_cmd(&owner, &[], &["/usr/bin/python3", "-I", "-c", server_py]);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    });
    let mut yard_stdin = yard.take_stdin();
    let mut yard_out = BufReader::new(yard.take_stdout());
    let mut line = String::new();
    yard_out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "READY");

    let (code, out, err) = end(owner.sandyard().args(["publish", "3000"]));
    assert_eq!(code, Some(0), "{err}");
    let host_port = parse_published_host_port(&out);

    let mut client = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
    let timeout = Some(Duration::from_secs(10));
    client.set_read_timeout(timeout).unwrap();
    client.set_write_timeout(timeout).unwrap();
    let mut upload =
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4194304\r\n\r\n".to_vec();
    upload.resize(upload.len() + 4 * 1024 * 1024, b'x');
    let write = client.write_all(&upload);
    let mut reply = Vec::new();
    let read = client.read_to_end(&mut reply);
    let failed =
        |e: &io::Error| matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe);
    assert!(
        write.as_ref().is_err_and(failed) || read.as_ref().is_err_and(failed),
        "{write:?} {read:?}"
    );
    assert_eq!(
        reply,
        b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 12\r\n\r\nmarked-reply"
    );
    drop(client);
    writeln!(yard_stdin, "QUIT").unwrap();
    drop(yard_stdin);
    let (exit_code, _, yard_err) = yard.wait_output();
    assert_eq!(exit_code, Some(0), "{yard_err}");
    owner.nothing_is_left();
}

#[test]
fn run_opens_its_ports_before_the_command() {
    let Some(owner) = Owner::new() else { return };
    let fixed_guard = reserve_loopback_port_excluding(&[3000, 3001]);
    let fixed = fixed_guard.port();
    let server_py = r#"
import socket, sys, threading

def serve(port, body):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    def handle(conn):
        try:
            conn.recv(4096)
            data = f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()
            conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

threading.Thread(target=serve, args=(3000, "BODY-3000"), daemon=True).start()
threading.Thread(target=serve, args=(3001, "BODY-3001"), daemon=True).start()
print("LISTENING", flush=True)
while True:
    import time
    time.sleep(60)
"#;
    let mut cmd = small_yard_cmd(
        &owner,
        &[
            "--yard",
            "run-ports",
            "-p",
            &format!("{fixed}:3000"),
            "-p",
            "3001",
        ],
        &["/usr/bin/python3", "-I", "-c", server_py],
    );
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    drop(fixed_guard);
    let mut yard = RunningChild::spawn(cmd);

    // Wait until the fixed port answers from outside, so both servers are up inside.
    let deadline = Instant::now() + PATIENCE;
    loop {
        match http_get_body(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fixed), "/") {
            Ok(body) if body == "BODY-3000" => break,
            _ if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            _ => panic!("127.0.0.1:{fixed} did not answer BODY-3000"),
        }
    }

    let ls_ports = || -> Value {
        let (code, out, err) = end(owner.sandyard().args(["ls", "--json"]));
        assert_eq!(code, Some(0), "{err}");
        let doc: Value = serde_json::from_str(&out).unwrap();
        doc["yards"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["yard"].as_str() == Some("run-ports"))
            .unwrap_or_else(|| panic!("run-ports missing from ls --json: {out}"))["ports"]
            .clone()
    };
    let ports = ls_ports();
    assert_eq!(ports.as_array().map(Vec::len), Some(2), "{ports}");
    assert_eq!(
        ports[0],
        json!({"host_port": fixed, "yard_port": 3000}),
        "ls must list the fixed port first"
    );
    assert_eq!(ports[1]["yard_port"], json!(3001));
    let auto = ports[1]["host_port"]
        .as_u64()
        .expect("automatic host port is a number");
    assert_ne!(auto as u16, fixed);
    assert_eq!(
        http_get_body(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), auto as u16),
            "/"
        )
        .unwrap(),
        "BODY-3001"
    );

    // The note inside the yard names both ports.
    let run = owner.runs().pop().expect("active run log");
    let note: Value = serde_json::from_str(
        &fs::read_to_string(
            owner
                .paths()
                .runtime_dir
                .join(&run)
                .join("shown")
                .join("yard.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        note["ports"],
        json!([
            {"host_port": fixed, "yard_port": 3000},
            {"host_port": auto, "yard_port": 3001}
        ]),
        "the yard's note must name both startup ports"
    );

    // Closing the fixed port leaves only the other one.
    let (code, _out, err) =
        end(owner
            .sandyard()
            .args(["unpublish", &format!("{fixed}:3000"), "--yard", "run-ports"]));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(ls_ports(), json!([{"host_port": auto, "yard_port": 3001}]));
    assert_eq!(
        TcpStream::connect(("127.0.0.1", fixed)).unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );

    let (stop_code, _stop_out, stop_err) =
        end(owner.sandyard().args(["stop", "--yard", "run-ports"]));
    assert_eq!(stop_code, Some(0), "{stop_err}");
    let (exit_code, stdout, stderr) = yard.wait_output();
    assert_ne!(exit_code, Some(0), "a stopped run is no success: {stderr}");
    assert!(
        stdout.contains("LISTENING") && !stdout.contains("Published:"),
        "stdout must carry the command's output only: {stdout:?}"
    );
    let first = format!("Published: 127.0.0.1:{fixed} -> port 3000 of yard run-ports.");
    let second = format!("Published: 127.0.0.1:{auto} -> port 3001 of yard run-ports.");
    let (Some(first_at), Some(second_at)) = (stderr.find(&first), stderr.find(&second)) else {
        panic!("stderr must name both published ports in order: {stderr:?}");
    };
    assert!(
        first_at < second_at,
        "Published lines out of order in stderr: {stderr:?}"
    );

    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    assert!(log.problems.is_empty(), "{:?}", log.problems);
    let kinds: Vec<&str> = log
        .events
        .iter()
        .map(|event| match event {
            LogEvent::Start { .. } => "start",
            LogEvent::Published { .. } => "published",
            LogEvent::Unpublished { .. } => "unpublished",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds[..3],
        ["start", "published", "published"],
        "the two published events must follow start: {kinds:?}"
    );
    let published: Vec<(u16, u16)> = log
        .events
        .iter()
        .filter_map(|event| match event {
            LogEvent::Published {
                host_port,
                yard_port,
                ..
            } => Some((*host_port, *yard_port)),
            _ => None,
        })
        .collect();
    assert_eq!(published, vec![(fixed, 3000), (auto as u16, 3001)]);
    let unpublished: Vec<(u16, u16)> = log
        .events
        .iter()
        .filter_map(|event| match event {
            LogEvent::Unpublished {
                host_port,
                yard_port,
                ..
            } => Some((*host_port, *yard_port)),
            _ => None,
        })
        .collect();
    assert_eq!(
        unpublished.len(),
        2,
        "unpublish and stop must each log one unpublished: {unpublished:?}"
    );
    assert!(unpublished.contains(&(fixed, 3000)) && unpublished.contains(&(auto as u16, 3001)));
    // The line about the access names the port that the computer chose, too.
    let accesses = log.events.iter().filter_map(|event| match event {
        LogEvent::Access { ports, .. } => Some(ports.iter().map(|p| (p.host_port, p.yard_port))),
        _ => None,
    });
    let ports: Vec<Vec<_>> = accesses.map(Iterator::collect).collect();
    assert_eq!(ports, [[(fixed, 3000), (auto as u16, 3001)]]);
    owner.nothing_is_left();
}

#[test]
fn a_caller_gets_the_whole_answer_when_the_command_ends_after_it() {
    let Some(owner) = Owner::new() else { return };
    let fixed_guard = reserve_loopback_port_excluding(&[]);
    let fixed = fixed_guard.port();
    // Writes until nothing on the way takes more, while the caller reads nothing. Then ends.
    let server_py = r#"
import select, socket
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 3000))
srv.listen(1)
print("READY", flush=True)
conn, _ = srv.accept()
conn.recv(100)
conn.setblocking(False)
part = bytes(65536)
sent = 0
while sent < 12 << 20 and select.select([], [conn], [], 1)[1]:
    sent += conn.send(part)
conn.close()
print(f"SENT {sent}", flush=True)
"#;
    let mut cmd = small_yard_cmd(
        &owner,
        &["-p", &format!("{fixed}:3000")],
        &["/usr/bin/python3", "-I", "-c", server_py],
    );
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    drop(fixed_guard);
    let mut yard = RunningChild::spawn(cmd);
    let mut lines = BufReader::new(yard.take_stdout()).lines();
    let mut line_with = |start: &str| {
        lines
            .by_ref()
            .map(Result::unwrap)
            .find(|line| line.starts_with(start))
            .unwrap_or_else(|| panic!("no line {start}"))
    };
    line_with("READY");
    let mut caller = TcpStream::connect((Ipv4Addr::LOCALHOST, fixed)).unwrap();
    caller.set_read_timeout(Some(PATIENCE)).unwrap();
    caller.write_all(b"go").unwrap();
    let sent: usize = line_with("SENT ")[5..].parse().unwrap();
    // The command has ended by now, and less than the starter waits for a caller has passed.
    thread::sleep(Duration::from_millis(200));
    let mut answer = Vec::new();
    caller.read_to_end(&mut answer).unwrap();
    assert!(sent > 1 << 20, "{sent}");
    assert_eq!(answer.len(), sent, "bytes of the answer are lost");
    let mut stderr = String::new();
    yard.take_stderr().read_to_string(&mut stderr).unwrap();
    assert_eq!(yard.0.take().unwrap().wait().unwrap().code(), Some(0));
    owner.nothing_is_left();
}

#[test]
fn a_start_whose_second_port_is_taken_opens_nothing() {
    let Some(owner) = Owner::new() else { return };
    let blocker = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let busy = blocker.local_addr().unwrap().port();
    let port_a_guard = reserve_loopback_port_excluding(&[3000, 3001, busy]);
    let port_a = port_a_guard.port();
    let mut cmd = small_yard_cmd(
        &owner,
        &[
            "-p",
            &format!("{port_a}:3000"),
            "-p",
            &format!("{busy}:3001"),
        ],
        &["sh", "-c", "echo RAN"],
    );
    drop(port_a_guard);
    let (code, stdout, stderr) = end(&mut cmd);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{stdout} {stderr}");
    assert!(
        stderr.contains(&format!("127.0.0.1:{busy}")),
        "refusal must name the taken port: {stderr}"
    );
    assert!(
        !stdout.contains("RAN") && !stderr.contains("RAN"),
        "the command must not run: {stdout:?} {stderr:?}"
    );
    // The first port was never left open. Retry: a child forked just now can briefly
    // hold a copy of the closed socket until it execs.
    let deadline = Instant::now() + Duration::from_secs(5);
    let _rebound = loop {
        match TcpListener::bind(("127.0.0.1", port_a)) {
            Ok(listener) => break listener,
            Err(_e) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("127.0.0.1:{port_a} not bindable again: {e}"),
        }
    };
    drop(blocker);
    for run in owner.runs() {
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        assert!(
            !log.events
                .iter()
                .any(|event| matches!(event, LogEvent::Published { .. })),
            "refused start must not log a published event"
        );
    }
    let (ls_code, ls_out, ls_err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!(ls_code, Some(0), "{ls_err}");
    let doc: Value = serde_json::from_str(&ls_out).unwrap();
    assert!(
        doc["yards"].as_array().is_some_and(Vec::is_empty),
        "no yard may be left: {ls_out}"
    );
    owner.nothing_is_left();
}

#[test]
fn no_publish_starts_as_usual() {
    let Some(owner) = Owner::new() else { return };
    let mut cmd = small_yard_cmd(&owner, &["--no-publish"], &["true"]);
    let (code, _out, err) = end(&mut cmd);
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("Published:"), "{err}");
    owner.nothing_is_left();
}

/// A start can still fail after its ports are open, for example because the copy or the walls
/// cannot be made. Then the ports close with it, and the log of the run says both.
#[test]
fn a_start_that_fails_later_closes_its_ports_and_logs_it() {
    // Only the test program fails on request.
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    let port_guard = reserve_loopback_port_excluding(&[3000]);
    let port = port_guard.port();
    let asked = format!("{port}:3000");
    let mut start = small_yard_cmd(&owner, &["-p", &asked], &["sh", "-c", "echo RAN"]);
    let mut port_guard = Some(port_guard);
    for step in ["Copy", "Folders", "Record"] {
        owner.fail(&format!("fail {step}"));
        drop(port_guard.take());
        let (code, stdout, stderr) = end(&mut start);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{step}: {stderr}");
        assert!(stderr.contains("a planted error"), "{step}: {stderr}");
        assert!(
            !stderr.contains("Published:") && !stdout.contains("Published:"),
            "{step}: {stdout:?} {stderr:?}"
        );
        assert!(!stdout.contains("RAN"), "{step}: {stdout}");
        // A sibling test's child can hold a copy of the closed socket until it has started.
        let deadline = Instant::now() + Duration::from_secs(5);
        let rebound = loop {
            match TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => break listener,
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{step}: 127.0.0.1:{port}: {e}"),
            }
        };
        let run = owner.runs().pop().expect("the log of the run");
        let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
        assert!(log.problems.is_empty(), "{step}: {:?}", log.problems);
        let told: Vec<_> = (log.events.iter())
            .filter_map(|event| match event {
                LogEvent::Start { .. } => Some(("start", 0)),
                LogEvent::Published { host_port, .. } => Some(("published", *host_port)),
                LogEvent::Unpublished { host_port, .. } => Some(("unpublished", *host_port)),
                LogEvent::End { .. } => Some(("end", 0)),
                _ => None,
            })
            .collect();
        let expected = [
            ("start", 0),
            ("published", port),
            ("unpublished", port),
            ("end", 0),
        ];
        assert_eq!(told, expected, "{step}");
        owner.nothing_is_left();
        helpers::servers::shutdown_listener(&rebound);
    }
    // The control: without a failure the same start runs its command.
    owner.fail("");
    let (code, stdout, stderr) = end(&mut start);
    assert_eq!((code, stdout.as_str()), (Some(0), "RAN\n"), "{stderr}");
    assert!(
        stderr.contains(&format!("Published: 127.0.0.1:{port} -> port 3000 of yard")),
        "{stderr}"
    );
    owner.nothing_is_left();
}
