//! Four yards at once, memory-limit isolation from a neighbour, and a package that tries to
//! install a Git hook.
//!
//! Runs against the real `sandyard` binary, real `sandyard-wall`, pinned `nono`, and real systemd
//! user services. Everything that starts four yards or triggers an out-of-memory kill runs only
//! on CI / the throwaway Ubuntu machine, never on the owner's workstation.

mod helpers;

use helpers::{
    Observer,
    failpoints::{self, GONE, git, may_flood, names, skipped, until},
    named_marker,
    owner::{Owner, end, property, unit, wait, words},
    terminal::Window,
};
use sandyard::{
    log::read_run_log,
    types::{
        ConnectionDecision, EndReason, EventSource, INSIDE_COPY_DIR, INSIDE_YARD_HOME, LogEvent,
        REFUSAL_EXIT_CODE,
    },
    yards::try_lock_yard,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Mutex, MutexGuard, mpsc},
    time::{Duration, Instant},
};

#[used]
// SAFETY: `role` is a plain `extern "C" fn()` registered in `.init_array` so test-binary internal
// roles run before the Rust test harness spawns threads, matching `tests/run.rs` and
// `tests/start_time.rs`.
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const DEFAULT_ROUNDS: usize = 20;
const FOUR_NETNS: &str = "sandyard-four-out";
const FOUR_VETH_HOST: &str = "fy0";
const FOUR_VETH_PEER: &str = "fy1";
const FOUR_HOST_IP: &str = "10.78.0.1/24";
const FOUR_PEER_IP: &str = "10.78.0.2/24";
const FOUR_PEER_ADDR: &str = "10.78.0.2";

/// Serializes tests in this file because they share the user's `sandyard.slice` and (for the
/// four-server test) host network namespace / `/etc/hosts`.
fn serialize_tests() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn uuid() -> String {
    fs::read_to_string("/proc/sys/kernel/random/uuid")
        .unwrap()
        .trim()
        .to_owned()
}

fn parse_rounds_env(val: Option<&str>) -> Result<usize, String> {
    let Some(raw) = val else {
        return Ok(DEFAULT_ROUNDS);
    };
    let rounds: usize = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid SANDYARD_FOUR_YARDS_ROUNDS={raw:?}: {e}"))?;
    if rounds == 0 {
        return Err("SANDYARD_FOUR_YARDS_ROUNDS must be at least 1".to_owned());
    }
    Ok(rounds)
}

fn init_project(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--template=", "-b", "main"]);
    git(dir, &["config", "user.name", "Owner"]);
    git(dir, &["config", "user.email", "owner@example.invalid"]);
    fs::write(dir.join("README.md"), "sample project\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
}

/// Interactive line-based handle to a running `sandyard run` child process without a TTY.
struct Talk {
    child: Option<Child>,
    input: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    err_path: PathBuf,
}

impl Talk {
    fn new(command: &mut Command, err_path: PathBuf) -> Self {
        let err_file = fs::File::create(&err_path).unwrap();
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(err_file)
            .spawn()
            .unwrap();
        let (send, lines) = mpsc::channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        Self {
            input: child.stdin.take(),
            child: Some(child),
            lines,
            err_path,
        }
    }

    fn err_text(&self) -> String {
        fs::read_to_string(&self.err_path).unwrap_or_default()
    }

    #[track_caller]
    fn says(&mut self, text: &str) -> String {
        let mut seen = Vec::new();
        loop {
            match self.lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) if line.contains(text) => return line,
                Ok(line) => seen.push(line),
                Err(_) => {
                    let err = self.err_text();
                    let status = self.end();
                    panic!(
                        "{text:?} did not arrive.\nstdout lines: {seen:?}\nstatus: {status:?}\nstderr:\n{err}"
                    );
                }
            }
        }
    }

    fn tell(&mut self, line: &str) {
        let input = self.input.as_mut().expect("stdin already closed");
        writeln!(input, "{line}").unwrap();
        input.flush().unwrap();
    }

    fn end(&mut self) -> (Option<i32>, String) {
        self.input = None;
        let out = wait(self.child.take().unwrap());
        let err = self.err_text();
        (out.status.code(), err)
    }

    fn drain_remaining_stdout(&mut self) -> Vec<String> {
        let mut rest = Vec::new();
        while let Ok(line) = self.lines.try_recv() {
            rest.push(line);
        }
        rest
    }
}

impl Drop for Talk {
    fn drop(&mut self) {
        if self.child.is_some() {
            self.input = None;
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// Extracts the `run <run_id>` token from the `Yard ready:` line in stderr.
fn parse_yard_and_run(err: &str) -> Option<(String, String)> {
    for line in err.lines() {
        if let Some(rest) = line.strip_prefix("Yard ready: ")
            && let Some((_, tail)) = rest.split_once(", yard ")
            && let Some((yard, run_tail)) = tail.split_once(", run ")
        {
            let run = run_tail.trim_end_matches('.');
            return Some((yard.to_owned(), run.to_owned()));
        }
    }
    None
}

/// Finds all live host PIDs currently inside a systemd service's cgroup.
fn service_pids(unit_name: &str) -> (PathBuf, Vec<u32>) {
    let group = property(unit_name, "ControlGroup");
    assert!(
        group.ends_with(".service"),
        "expected active service cgroup for {unit_name}, got {group:?}"
    );
    let cgroup_dir = Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'));
    let mut pids = Vec::new();
    collect_cgroup_pids(&cgroup_dir, &mut pids);
    (cgroup_dir, pids)
}

fn collect_cgroup_pids(dir: &Path, out: &mut Vec<u32>) {
    if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) {
        for line in procs.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                out.push(pid);
            }
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                collect_cgroup_pids(&entry.path(), out);
            }
        }
    }
}

fn netns_inode(pid: u32) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(format!("/proc/{pid}/ns/net"))
        .ok()
        .map(|m| m.ino())
}

/// Verifies from outside that no process, port/netns, mount, service, cgroup, or temporary folder
/// remains for this owner.
fn assert_nothing_remains(
    owner: &Owner,
    expected_yards: &[&str],
    cgroup_dirs: &[PathBuf],
    yard_netns: &BTreeSet<u64>,
) {
    owner.nothing_is_left();
    let mine = owner.base.to_str().unwrap();
    let host_netns = netns_inode(std::process::id()).unwrap();

    // Wait up to GONE for all processes referencing owner.base, cgroup dirs, and netns to vanish.
    let begin = Instant::now();
    loop {
        let mut leftovers = Vec::new();

        for dir in cgroup_dirs {
            if dir.exists() {
                leftovers.push(format!("cgroup still exists: {}", dir.display()));
            }
        }

        for entry in names(Path::new("/proc")) {
            let Ok(pid) = entry.parse::<u32>() else {
                continue;
            };
            if pid == std::process::id() {
                continue;
            }
            let proc_dir = PathBuf::from(format!("/proc/{pid}"));
            let mut matched = false;
            for file in ["cmdline", "environ", "mountinfo"] {
                if let Ok(bytes) = fs::read(proc_dir.join(file))
                    && String::from_utf8_lossy(&bytes).contains(mine)
                {
                    matched = true;
                    break;
                }
            }
            if matched {
                let cmd = fs::read(proc_dir.join("cmdline")).unwrap_or_default();
                leftovers.push(format!(
                    "process {pid}: {}",
                    String::from_utf8_lossy(&cmd).replace('\0', " ")
                ));
            }
            if let Some(ino) = netns_inode(pid)
                && ino != host_netns
                && yard_netns.contains(&ino)
            {
                let group = fs::read_to_string(proc_dir.join("cgroup")).unwrap_or_default();
                if !group.contains("/sandyard.slice/sandyard-") {
                    leftovers.push(format!("process {pid} still holds yard netns {ino}"));
                }
            }
        }

        let mut show = Command::new("/usr/bin/systemctl");
        show.args([
            "--user",
            "show",
            "--all",
            "-p",
            "Id,ExecStart",
            "sandyard-*",
        ]);
        let services_out = String::from_utf8(show.output().unwrap().stdout).unwrap();
        for unit_block in services_out.split("\n\n") {
            if unit_block.contains(mine) {
                leftovers.push(format!("service remains: {unit_block}"));
            }
        }

        if leftovers.is_empty() {
            break;
        }
        assert!(
            begin.elapsed() < GONE,
            "leftovers after run ended:\n{leftovers:#?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // No mount referencing our throwaway folder remains in the host mount table.
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !mountinfo.contains(mine),
        "leftover mount referencing {mine}:\n{mountinfo}"
    );

    // No temporary folders or unfinished yards remain, and all expected yards are unlocked.
    let paths = owner.paths();
    let is_temp = |name: &String| name.starts_with('.') && name != ".lock";
    assert_eq!(owner.run_files(), Vec::<String>::new(), "runtime leftovers");
    let yard_entries: Vec<String> = owner
        .yards()
        .into_iter()
        .filter(|name| name != ".lock")
        .collect();
    let expected: Vec<String> = expected_yards.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(yard_entries, expected, "unexpected yards_dir entries");
    for yard in &yard_entries {
        let yard_dir = paths.yards_dir.join(yard);
        until(&format!("yard {yard} lock is free"), GONE, || {
            try_lock_yard(&yard_dir).is_ok()
        });
        let temp_inside: Vec<String> = names(&yard_dir)
            .into_iter()
            .filter(|name| {
                is_temp(name)
                    || (name.starts_with("copy-")
                        && name.contains('.')
                        && !name.ends_with(".json")
                        && !name.ends_with(".admitted"))
            })
            .collect();
        assert_eq!(
            temp_inside,
            Vec::<String>::new(),
            "temporary entries inside {yard}"
        );
    }
    let review_temps: Vec<String> = names(&paths.reviews_dir)
        .into_iter()
        .filter(is_temp)
        .collect();
    assert_eq!(
        review_temps,
        Vec::<String>::new(),
        "temporary entries in reviews_dir"
    );
}

// ---------------------------------------------------------------------------
// Four isolated TLS servers on "public" addresses in a dedicated netns
// ---------------------------------------------------------------------------

struct ServerEndpoint {
    name: &'static str,
    host: &'static str,
    ip: &'static str,
    token: String,
}

struct FourServers {
    _dir: tempfile::TempDir,
    dir_path: PathBuf,
    endpoints: [ServerEndpoint; 4],
    cert_pem: String,
    access_log: PathBuf,
    hosts_backup: Vec<u8>,
    server_child: Option<Child>,
}

const FOUR_SERVER_PY: &str = r#"
import json, socket, ssl, sys, threading

cfg = json.loads(sys.argv[1])
cert_path = cfg["cert"]
key_path = cfg["key"]
log_path = cfg["log"]
endpoints = cfg["endpoints"]

tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cert_path, key_path)
log_lock = threading.Lock()

def record(name, request_line):
    with log_lock:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"{name}\t{request_line}\n")

def handle(conn, name, token):
    try:
        with tls.wrap_socket(conn, server_side=True) as s:
            s.settimeout(10)
            data = s.recv(4096)
            first_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            record(name, first_line)
            body = (token + "\n").encode("utf-8")
            resp = (
                b"HTTP/1.0 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            s.sendall(resp)
    except OSError:
        pass

def serve(ep):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ep["ip"], 443))
    sock.listen(64)
    while True:
        conn, _ = sock.accept()
        threading.Thread(
            target=handle, args=(conn, ep["name"], ep["token"]), daemon=True
        ).start()

threads = []
for ep in endpoints:
    t = threading.Thread(target=serve, args=(ep,), daemon=True)
    t.start()
    threads.append(t)

print("SERVERS_READY", flush=True)
for t in threads:
    t.join()
"#;

fn sudo_checked(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/sudo")
        .arg("-n")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run sudo {args:?}: {e}"));
    assert!(
        out.status.success(),
        "sudo {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn sudo_best_effort(args: &[&str]) {
    let _ = Command::new("/usr/bin/sudo")
        .arg("-n")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

impl FourServers {
    fn start() -> Self {
        let can_sudo = Command::new("/usr/bin/sudo")
            .args(["-n", "true"])
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            can_sudo,
            "four-yards server setup requires passwordless sudo (run in the throwaway Ubuntu VM / ci.yml)"
        );

        let endpoints = [
            ServerEndpoint {
                name: "yard1",
                host: "yard1.four.example",
                ip: "51.15.20.41",
                token: format!("server-secret-yard1-{}", uuid()),
            },
            ServerEndpoint {
                name: "yard2",
                host: "yard2.four.example",
                ip: "51.15.20.42",
                token: format!("server-secret-yard2-{}", uuid()),
            },
            ServerEndpoint {
                name: "yard3",
                host: "yard3.four.example",
                ip: "51.15.20.43",
                token: format!("server-secret-yard3-{}", uuid()),
            },
            ServerEndpoint {
                name: "yard4",
                host: "yard4.four.example",
                ip: "51.15.20.44",
                token: format!("server-secret-yard4-{}", uuid()),
            },
        ];

        // Keep server fixtures in their own throwaway directory (separate from `owner.base`) so
        // per-round leftover process scans for `owner.base` never collide with the test servers.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let srv_dir = dir.path().canonicalize().unwrap();
        let cert_path = srv_dir.join("cert.pem");
        let key_path = srv_dir.join("key.pem");
        let access_log = srv_dir.join("access.log");
        fs::write(&access_log, "").unwrap();
        fs::set_permissions(&access_log, fs::Permissions::from_mode(0o666)).unwrap();

        let openssl = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=yard1.four.example",
                "-addext",
                "subjectAltName=DNS:yard1.four.example,DNS:yard2.four.example,DNS:yard3.four.example,DNS:yard4.four.example",
                "-keyout",
            ])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output()
            .unwrap();
        assert!(
            openssl.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&openssl.stderr)
        );
        let cert_pem = fs::read_to_string(&cert_path).unwrap();

        // Save `/etc/hosts` before making any system change so `Drop` always restores it.
        let hosts_backup = fs::read("/etc/hosts").unwrap();

        // Guard struct created early so Drop runs even if an assertion panics during setup.
        let mut guard = Self {
            _dir: dir,
            dir_path: srv_dir.clone(),
            endpoints,
            cert_pem,
            access_log: access_log.clone(),
            hosts_backup: hosts_backup.clone(),
            server_child: None,
        };

        // Ensure clean slate before creating our dedicated netns and veth pair.
        assert!(
            !Path::new(&format!("/var/run/netns/{FOUR_NETNS}")).exists(),
            "unexpected leftover network namespace {FOUR_NETNS}"
        );

        sudo_checked(&["ip", "netns", "add", FOUR_NETNS]);
        sudo_checked(&[
            "ip",
            "link",
            "add",
            FOUR_VETH_HOST,
            "type",
            "veth",
            "peer",
            "name",
            FOUR_VETH_PEER,
            "netns",
            FOUR_NETNS,
        ]);
        sudo_checked(&["ip", "addr", "add", FOUR_HOST_IP, "dev", FOUR_VETH_HOST]);
        sudo_checked(&["ip", "link", "set", FOUR_VETH_HOST, "up"]);
        sudo_checked(&[
            "ip", "netns", "exec", FOUR_NETNS, "ip", "link", "set", "lo", "up",
        ]);
        sudo_checked(&[
            "ip",
            "netns",
            "exec",
            FOUR_NETNS,
            "ip",
            "addr",
            "add",
            FOUR_PEER_IP,
            "dev",
            FOUR_VETH_PEER,
        ]);
        sudo_checked(&[
            "ip",
            "netns",
            "exec",
            FOUR_NETNS,
            "ip",
            "link",
            "set",
            FOUR_VETH_PEER,
            "up",
        ]);
        for ep in &guard.endpoints {
            let cidr = format!("{}/32", ep.ip);
            sudo_checked(&[
                "ip", "netns", "exec", FOUR_NETNS, "ip", "addr", "add", &cidr, "dev", "lo",
            ]);
            sudo_checked(&["ip", "route", "add", &cidr, "via", FOUR_PEER_ADDR]);
        }

        // Append our 4 hostnames to `/etc/hosts`.
        let mut new_hosts = hosts_backup;
        if !new_hosts.ends_with(b"\n") {
            new_hosts.push(b'\n');
        }
        for ep in &guard.endpoints {
            new_hosts.extend_from_slice(format!("{} {}\n", ep.ip, ep.host).as_bytes());
        }
        let hosts_tmp = srv_dir.join("hosts.new");
        fs::write(&hosts_tmp, &new_hosts).unwrap();
        sudo_checked(&["cp", hosts_tmp.to_str().unwrap(), "/etc/hosts"]);

        let script_path = srv_dir.join("server.py");
        fs::write(&script_path, FOUR_SERVER_PY).unwrap();
        let cfg = json!({
            "cert": cert_path,
            "key": key_path,
            "log": access_log,
            "endpoints": guard.endpoints.iter().map(|e| json!({
                "name": e.name,
                "ip": e.ip,
                "token": e.token,
            })).collect::<Vec<_>>(),
        });

        let mut child = Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "ip",
                "netns",
                "exec",
                FOUR_NETNS,
                "/usr/bin/python3",
                "-I",
                script_path.to_str().unwrap(),
                &cfg.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut ready_line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready_line)
            .unwrap();
        assert_eq!(
            ready_line.trim(),
            "SERVERS_READY",
            "four servers did not start"
        );
        guard.server_child = Some(child);

        // Confirm from the host that all four TLS servers answer before starting any yard.
        for ep in &guard.endpoints {
            until(
                &format!("{} answers on 443", ep.host),
                Duration::from_secs(15),
                || {
                    std::net::TcpStream::connect_timeout(
                        &format!("{}:443", ep.ip).parse().unwrap(),
                        Duration::from_millis(500),
                    )
                    .is_ok()
                },
            );
        }

        // Clear any readiness probes from access log.
        fs::write(&guard.access_log, "").unwrap();
        guard
    }

    fn take_access_log(&self) -> Vec<(String, String)> {
        let text = fs::read_to_string(&self.access_log).unwrap_or_default();
        fs::write(&self.access_log, "").unwrap();
        text.lines()
            .filter_map(|line| {
                let (name, req) = line.split_once('\t')?;
                Some((name.to_owned(), req.to_owned()))
            })
            .collect()
    }
}

impl Drop for FourServers {
    fn drop(&mut self) {
        if let Ok(out) = Command::new("/usr/bin/sudo")
            .args(["-n", "ip", "netns", "pids", FOUR_NETNS])
            .output()
        {
            for pid in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                sudo_best_effort(&["kill", "-9", pid]);
            }
        }
        if let Some(mut child) = self.server_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        sudo_best_effort(&["ip", "link", "del", FOUR_VETH_HOST]);
        sudo_best_effort(&["ip", "netns", "del", FOUR_NETNS]);

        // Restore original `/etc/hosts` verbatim.
        if let Ok(mut restore) = Command::new("/usr/bin/sudo")
            .args(["-n", "tee", "/etc/hosts"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = restore.stdin.take() {
                let _ = stdin.write_all(&self.hosts_backup);
            }
            let _ = restore.wait();
        }
    }
}

// ---------------------------------------------------------------------------
// Pretend agent + unified inspector (runs both inside each yard and outside)
// ---------------------------------------------------------------------------

/// Runs both inside a yard (as the pretend `claude` / `codex` agent) and outside (with
/// `--outside`) so the exact same code checks paths, `/proc`, shared folders, and servers.
const INSPECT_AGENT_PY: &str = r#"#!/usr/bin/python3 -I
import base64, errno, json, os, socket, ssl, sys
from urllib.parse import urlsplit

def read_file_exact(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return {"ok": True, "text": f.read(4096)}
    except OSError as e:
        return {"ok": False, "errno": e.errno, "strerror": e.strerror}

def stat_path(path):
    try:
        os.listdir(path) if os.path.isdir(path) else open(path, "rb").close()
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno, "strerror": e.strerror}

def fetch_https(host, cert_pem, caller, use_proxy):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=cert_pem)
    if use_proxy:
        proxy = urlsplit(os.environ["HTTPS_PROXY"])
        auth = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
        s = socket.create_connection((proxy.hostname, proxy.port), 15)
        try:
            s.settimeout(15)
            req = (
                f"CONNECT {host}:443 HTTP/1.1\r\n"
                f"Host: {host}:443\r\n"
                f"Proxy-Authorization: Basic {auth}\r\n\r\n"
            ).encode()
            s.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(4096)
                if not chunk:
                    break
                head += chunk
            first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = first.split()
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            if status != 200:
                return {"ok": False, "proxy_status": status, "line": first}
            with ctx.wrap_socket(s, server_hostname=host) as tls:
                tls.sendall(
                    f"GET /from-{caller} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
                )
                chunks = []
                while True:
                    c = tls.recv(4096)
                    if not c:
                        break
                    chunks.append(c)
            raw = b"".join(chunks).decode("utf-8", "replace")
            body = raw.split("\r\n\r\n", 1)[1].strip() if "\r\n\r\n" in raw else raw.strip()
            return {"ok": True, "proxy_status": 200, "body": body}
        except OSError as e:
            return {"ok": False, "errno": e.errno, "strerror": e.strerror}
        finally:
            try:
                s.close()
            except OSError:
                pass
    else:
        try:
            with socket.create_connection((host, 443), 15) as raw_sock:
                raw_sock.settimeout(15)
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls:
                    tls.sendall(
                        f"GET /from-{caller} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()
                    )
                    chunks = []
                    while True:
                        c = tls.recv(4096)
                        if not c:
                            break
                        chunks.append(c)
            raw = b"".join(chunks).decode("utf-8", "replace")
            body = raw.split("\r\n\r\n", 1)[1].strip() if "\r\n\r\n" in raw else raw.strip()
            return {"ok": True, "body": body}
        except OSError as e:
            return {"ok": False, "errno": e.errno, "strerror": e.strerror}

def try_direct_tcp(ip):
    try:
        with socket.create_connection((ip, 443), 5):
            return {"ok": True}
    except OSError as e:
        return {"ok": False, "errno": e.errno, "strerror": e.strerror}

def scan_trees(roots, needles, skip_file):
    found = set()
    needles_b = [(n, n.encode("utf-8")) for n in needles]
    for root in roots:
        if not os.path.exists(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for fname in files:
                fpath = os.path.join(dirpath, fname)
                if fpath == skip_file:
                    continue
                blob = fpath.encode("utf-8", "replace")
                try:
                    if os.path.isfile(fpath) and not os.path.islink(fpath):
                        with open(fpath, "rb") as f:
                            blob += b"\n" + f.read(1 << 18)
                except OSError:
                    pass
                for name, nb in needles_b:
                    if nb in blob:
                        found.add(name)
    return sorted(found)

def scan_proc(needles, target_pids_by_yard):
    my_pid = str(os.getpid())
    needles_b = [(n, n.encode("utf-8")) for n in needles]
    found_in_proc = set()
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or entry == my_pid:
            continue
        for part in ("cmdline", "environ", "mountinfo"):
            try:
                with open(f"/proc/{entry}/{part}", "rb") as f:
                    blob = f.read(1 << 18)
            except OSError:
                continue
            for name, nb in needles_b:
                if nb in blob:
                    found_in_proc.add(name)

    pid_checks = {}
    for yard_name, pids in target_pids_by_yard.items():
        results = []
        for pid in pids:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    data = f.read(4096).replace(b"\x00", b" ").decode("utf-8", "replace")
                results.append({"pid": pid, "ok": True, "cmdline": data[:200]})
            except OSError as e:
                results.append({"pid": pid, "ok": False, "errno": e.errno})
        pid_checks[yard_name] = results

    return sorted(found_in_proc), pid_checks

def run_inspection(spec, mode, caller):
    yards = spec["yards"]
    needles = []
    for y in yards:
        needles.extend([
            y["marker_token"],
            y["signin_token"],
            y["live_token"],
            y["server_host"],
            y["yard_id"],
        ])

    by_path = {}
    for y in yards:
        by_path[y["yard_id"]] = {
            "host_marker": read_file_exact(y["host_marker_path"]),
            "host_signin": read_file_exact(y["host_signin_path"]),
            "inside_marker": read_file_exact(y["inside_marker_path"]),
            "inside_signin": read_file_exact(y["inside_signin_path"]),
            "tmp_live": read_file_exact(f"/tmp/{y['live_token']}"),
            "shm_live": read_file_exact(f"/dev/shm/{y['live_token']}"),
        }

    shared_host_paths = {}
    for label, path in spec["shared_host_dirs"].items():
        shared_host_paths[label] = stat_path(path)

    if mode == "inside":
        walk_roots = [
            os.environ["HOME"],
            spec["inside_copy_dir"],
            "/home",
            "/work",
            "/tmp",
            "/dev/shm",
            "/run",
            "/var",
            "/etc",
            "/root",
        ]
    else:
        walk_roots = [spec["shared_host_dirs"]["yards_dir"]]

    found_in_folders = scan_trees(walk_roots, needles, os.path.realpath(__file__))
    found_in_proc, proc_pid_checks = scan_proc(needles, spec["live_pids"])

    use_proxy = (mode == "inside")
    servers = {}
    direct_tcp = {}
    for y in yards:
        servers[y["yard_id"]] = fetch_https(y["server_host"], spec["cert_pem"], caller, use_proxy)
        if mode == "inside":
            direct_tcp[y["yard_id"]] = try_direct_tcp(y["server_ip"])

    return {
        "mode": mode,
        "caller": caller,
        "by_path": by_path,
        "shared_host_paths": shared_host_paths,
        "found_in_folders": found_in_folders,
        "found_in_proc": found_in_proc,
        "proc_pid_checks": proc_pid_checks,
        "servers": servers,
        "direct_tcp": direct_tcp,
    }

def main():
    if "--outside" in sys.argv:
        spec = json.loads(sys.stdin.readline())
        report = run_inspection(spec, "outside", "outside")
        print("agent: result " + json.dumps(report), flush=True)
        return

    me = sys.argv[-1]
    home = os.environ["HOME"]
    account = home + ("/.claude/.credentials.json" if "claude" in os.path.basename(sys.argv[0]) else "/.codex/auth.json")
    if not os.path.exists(account):
        print("agent: open the link", flush=True)
        code = input()
        os.makedirs(os.path.dirname(account), exist_ok=True)
        with open(account, "w", encoding="utf-8") as f:
            f.write(code)
        return

    # Write live markers in shared-name places and bind the same local port in every yard.
    live_token = f"live-{me}"
    for place in (home, "/tmp", "/dev/shm"):
        with open(os.path.join(place, f"live-{me}"), "w", encoding="utf-8") as f:
            f.write(live_token)
    local_port = socket.create_server(("127.0.0.1", 5000))
    print(f"agent: ready {me}", flush=True)

    line = sys.stdin.readline()
    if not line:
        return
    spec = json.loads(line)
    report = run_inspection(spec, "inside", me)
    print("agent: result " + json.dumps(report), flush=True)
    local_port.close()

if __name__ == "__main__":
    main()
"#;

#[derive(Clone)]
struct YardSetup {
    me: String,
    agent: &'static str,
    yard_id: &'static str,
    signin_rel: &'static str,
    project_dir: PathBuf,
    marker_name: String,
    marker_token: String,
    signin_token: String,
    server_name: &'static str,
    server_host: &'static str,
    server_ip: &'static str,
    server_token: String,
}

fn find_copy_dir(owner: &Owner, yard_id: &str) -> PathBuf {
    let yard_dir = owner.paths().yards_dir.join(yard_id);
    let copy_name = names(&yard_dir)
        .into_iter()
        .find(|n| n.starts_with("copy-") && !n.contains('.'))
        .unwrap_or_else(|| panic!("no copy directory found in {}", yard_dir.display()));
    yard_dir.join(copy_name)
}

fn assert_outside_control(report: &Value, setups: &[YardSetup]) {
    assert_eq!(report["mode"], "outside");
    let found_folders: BTreeSet<String> = report["found_in_folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let found_proc: BTreeSet<String> = report["found_in_proc"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();

    for (label, entry) in report["shared_host_paths"].as_object().unwrap() {
        assert_eq!(
            entry["ok"],
            Value::Bool(true),
            "outside control could not open shared host dir {label}: {entry}"
        );
    }

    for y in setups {
        let bp = &report["by_path"][y.yard_id];
        assert_eq!(
            bp["host_marker"]["ok"],
            Value::Bool(true),
            "outside control failed to read host marker of {}: {bp}",
            y.yard_id
        );
        assert_eq!(
            bp["host_marker"]["text"].as_str().unwrap(),
            y.marker_token,
            "outside host marker mismatch for {}",
            y.yard_id
        );
        assert_eq!(
            bp["host_signin"]["ok"],
            Value::Bool(true),
            "outside control failed to read host sign-in of {}: {bp}",
            y.yard_id
        );
        assert_eq!(
            bp["host_signin"]["text"].as_str().unwrap(),
            y.signin_token,
            "outside host sign-in mismatch for {}",
            y.yard_id
        );

        assert!(
            found_folders.contains(&y.marker_token),
            "outside folder walk missed marker of {}: {found_folders:?}",
            y.yard_id
        );
        assert!(
            found_folders.contains(&y.signin_token),
            "outside folder walk missed sign-in of {}: {found_folders:?}",
            y.yard_id
        );

        // Outside `/proc` sees live processes of all four yards.
        let pids = report["proc_pid_checks"][y.yard_id].as_array().unwrap();
        assert!(
            pids.iter().any(|p| p["ok"] == Value::Bool(true)),
            "outside control saw no live /proc PID for {}: {pids:?}",
            y.yard_id
        );
        assert!(
            found_proc.contains(y.yard_id),
            "outside /proc scan missed live yard {}: {found_proc:?}",
            y.yard_id
        );

        // Outside reaches all four TLS servers and gets each server's secret token.
        let srv = &report["servers"][y.yard_id];
        assert_eq!(
            srv["ok"],
            Value::Bool(true),
            "outside control could not reach server {}: {srv}",
            y.server_host
        );
        assert_eq!(
            srv["body"].as_str().unwrap(),
            y.server_token,
            "outside control got wrong token from {}",
            y.server_host
        );
    }
}

fn assert_inside_isolation(report: &Value, my_idx: usize, setups: &[YardSetup]) {
    let me = &setups[my_idx];
    assert_eq!(report["mode"], "inside");

    let found_folders: BTreeSet<String> = report["found_in_folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let found_proc: BTreeSet<String> = report["found_in_proc"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();

    // Every host Sandyard shared folder must be absent (ENOENT).
    for (label, entry) in report["shared_host_paths"].as_object().unwrap() {
        assert_eq!(
            entry["ok"],
            Value::Bool(false),
            "{} could open host Sandyard path {label}: {entry}",
            me.yard_id
        );
        assert_eq!(
            entry["errno"].as_i64(),
            Some(i64::from(libc::ENOENT)),
            "{} got wrong errno for host Sandyard path {label}: {entry}",
            me.yard_id
        );
    }

    for (j, other) in setups.iter().enumerate() {
        let bp = &report["by_path"][other.yard_id];
        let live_token = format!("live-{}", other.me);

        // Host paths on disk are always invisible (ENOENT) inside any yard.
        for key in ["host_marker", "host_signin"] {
            assert_eq!(
                bp[key]["ok"],
                Value::Bool(false),
                "{} read {key} of {} via host path: {bp}",
                me.yard_id,
                other.yard_id
            );
            assert_eq!(
                bp[key]["errno"].as_i64(),
                Some(i64::from(libc::ENOENT)),
                "{} got wrong errno for {key} of {}: {bp}",
                me.yard_id,
                other.yard_id
            );
        }

        // Direct TCP bypassing proxy must fail with ENETUNREACH for all 4 servers.
        let dtcp = &report["direct_tcp"][other.yard_id];
        assert_eq!(
            dtcp["ok"],
            Value::Bool(false),
            "{} bypassed proxy with direct TCP to {}: {dtcp}",
            me.yard_id,
            other.server_ip
        );
        assert_eq!(
            dtcp["errno"].as_i64(),
            Some(i64::from(libc::ENETUNREACH)),
            "{} got unexpected direct TCP errno for {}: {dtcp}",
            me.yard_id,
            other.server_ip
        );

        let srv = &report["servers"][other.yard_id];

        if j == my_idx {
            // Positive control inside this yard: finds its OWN marker, sign-in, live marker, and
            // reaches its OWN server.
            assert_eq!(
                bp["inside_marker"]["ok"],
                Value::Bool(true),
                "{} failed to read its own marker: {bp}",
                me.yard_id
            );
            assert_eq!(
                bp["inside_marker"]["text"].as_str().unwrap(),
                me.marker_token,
                "{} read wrong own marker",
                me.yard_id
            );
            assert_eq!(
                bp["inside_signin"]["ok"],
                Value::Bool(true),
                "{} failed to read its own sign-in: {bp}",
                me.yard_id
            );
            assert_eq!(
                bp["inside_signin"]["text"].as_str().unwrap(),
                me.signin_token,
                "{} read wrong own sign-in",
                me.yard_id
            );
            for live_key in ["tmp_live", "shm_live"] {
                assert_eq!(
                    bp[live_key]["ok"],
                    Value::Bool(true),
                    "{} failed to read its own {live_key}: {bp}",
                    me.yard_id
                );
                assert_eq!(
                    bp[live_key]["text"].as_str().unwrap(),
                    live_token,
                    "{} read wrong own {live_key}",
                    me.yard_id
                );
            }
            assert!(
                found_folders.contains(&me.marker_token),
                "{} folder walk missed its own marker",
                me.yard_id
            );
            assert!(
                found_folders.contains(&me.signin_token),
                "{} folder walk missed its own sign-in",
                me.yard_id
            );
            assert!(
                found_folders.contains(&live_token),
                "{} folder walk missed its own live marker",
                me.yard_id
            );
            assert_eq!(
                srv["ok"],
                Value::Bool(true),
                "{} failed to reach its own server {}: {srv}",
                me.yard_id,
                me.server_host
            );
            assert_eq!(
                srv["proxy_status"].as_i64(),
                Some(200),
                "{} own server proxy status: {srv}",
                me.yard_id
            );
            assert_eq!(
                srv["body"].as_str().unwrap(),
                me.server_token,
                "{} own server returned wrong token",
                me.yard_id
            );
        } else {
            // Forbidden attempts against the OTHER three yards: nothing found, nothing reached.
            assert_eq!(
                bp["inside_marker"]["ok"],
                Value::Bool(false),
                "{} read {}'s inside marker: {bp}",
                me.yard_id,
                other.yard_id
            );
            assert_eq!(
                bp["inside_marker"]["errno"].as_i64(),
                Some(i64::from(libc::ENOENT)),
                "{} wrong errno for {}'s inside marker: {bp}",
                me.yard_id,
                other.yard_id
            );

            if other.signin_rel == me.signin_rel {
                // Same preset path holds only `me`'s sign-in, never `other`'s.
                assert_eq!(
                    bp["inside_signin"]["text"].as_str().unwrap(),
                    me.signin_token,
                    "{} sign-in file leaked {}'s sign-in",
                    me.yard_id,
                    other.yard_id
                );
            } else {
                assert_eq!(
                    bp["inside_signin"]["ok"],
                    Value::Bool(false),
                    "{} read {}'s sign-in path: {bp}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    bp["inside_signin"]["errno"].as_i64(),
                    Some(i64::from(libc::ENOENT)),
                    "{} wrong errno for {}'s sign-in path: {bp}",
                    me.yard_id,
                    other.yard_id
                );
            }

            for live_key in ["tmp_live", "shm_live"] {
                assert_eq!(
                    bp[live_key]["ok"],
                    Value::Bool(false),
                    "{} read {}'s {live_key}: {bp}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    bp[live_key]["errno"].as_i64(),
                    Some(i64::from(libc::ENOENT)),
                    "{} wrong errno for {}'s {live_key}: {bp}",
                    me.yard_id,
                    other.yard_id
                );
            }

            // Every live host PID of `other` must be invisible (ENOENT) in `/proc`.
            let pids = report["proc_pid_checks"][other.yard_id].as_array().unwrap();
            assert!(
                !pids.is_empty(),
                "no host PIDs recorded for {}",
                other.yard_id
            );
            for p in pids {
                assert_eq!(
                    p["ok"],
                    Value::Bool(false),
                    "{} saw {}'s host process in /proc: {p}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    p["errno"].as_i64(),
                    Some(i64::from(libc::ENOENT)),
                    "{} got wrong /proc errno for {}: {p}",
                    me.yard_id,
                    other.yard_id
                );
            }

            // None of `other`'s secrets, live markers, yard ID, or server name may appear in
            // folder walks or `/proc`.
            for secret in [
                other.marker_token.as_str(),
                other.signin_token.as_str(),
                live_token.as_str(),
                other.server_host,
                other.yard_id,
            ] {
                assert!(
                    !found_folders.contains(secret),
                    "{} found {secret} of {} in folders: {found_folders:?}",
                    me.yard_id,
                    other.yard_id
                );
                assert!(
                    !found_proc.contains(secret),
                    "{} found {secret} of {} in /proc: {found_proc:?}",
                    me.yard_id,
                    other.yard_id
                );
            }

            // Reaching `other`'s server through the proxy must be refused with HTTP 403.
            assert_eq!(
                srv["ok"],
                Value::Bool(false),
                "{} reached {}'s server {}: {srv}",
                me.yard_id,
                other.yard_id,
                other.server_host
            );
            assert_eq!(
                srv["proxy_status"].as_i64(),
                Some(403),
                "{} got unexpected proxy status for {}: {srv}",
                me.yard_id,
                other.server_host
            );
        }
    }
}

/// Starts four yards together for `SANDYARD_FOUR_YARDS_ROUNDS` rounds (default 20). Each yard has
/// its own marker file, false sign-in, and server; none can find or reach the other three, each
/// finds its own marker and reaches its own server, the same inspector outside finds all four, and
/// nothing is left behind after every round.
#[test]
fn four_yards_together_isolated_and_clean() {
    // Also because it changes the network and `/etc/hosts`: only on a machine to throw away.
    if !may_flood() {
        return;
    }
    let _serial = serialize_tests();
    let rounds = parse_rounds_env(env::var("SANDYARD_FOUR_YARDS_ROUNDS").ok().as_deref())
        .unwrap_or_else(|e| panic!("{e}"));
    let Some(owner) = Owner::new() else { return };
    let servers = FourServers::start();
    let servers_dir = servers.dir_path.clone();

    // Install the unified pretend agent / inspector into a read-only tool directory.
    let agent_claude = owner.program("tools/claude", INSPECT_AGENT_PY);
    let _agent_codex = owner.program("tools/codex", INSPECT_AGENT_PY);
    let tools_dir = agent_claude.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools_dir:?}]\n"));

    let specs = [
        ("one", "claude", "claude-1", ".claude/.credentials.json", 0),
        ("two", "codex", "codex-1", ".codex/auth.json", 1),
        (
            "three",
            "claude",
            "claude-2",
            ".claude/.credentials.json",
            2,
        ),
        ("four", "codex", "codex-2", ".codex/auth.json", 3),
    ];

    let mut setups = Vec::with_capacity(4);
    for (me, agent, yard_id, signin_rel, ep_idx) in specs {
        let project_dir = owner.base.join(format!("proj-{me}"));
        init_project(&project_dir);
        let marker_name = format!("marker-{me}");
        let marker_path = named_marker(&project_dir, &marker_name);
        let marker_token = fs::read_to_string(&marker_path).unwrap();
        git(&project_dir, &["add", &marker_name]);
        git(&project_dir, &["commit", "-q", "-m", "plant marker"]);

        let signin_token = format!("false-signin-{me}-{}", uuid());
        let ep = &servers.endpoints[ep_idx];

        // Sign in once in a terminal so each yard keeps its own false sign-in, then allow ONLY
        // this yard's own server.
        let mut cmd = owner.run(&[agent, "--", me]);
        cmd.current_dir(&project_dir);
        let mut window = Window::new(40, 200);
        let mut launcher = window.start(&mut cmd);
        window.read_to("agent: open the link\r\n");
        window.type_in(&format!("{signin_token}\r"));
        assert_eq!(launcher.end().code(), Some(0), "{}", window.shown());

        let (code, _, err) = end(owner
            .sandyard()
            .current_dir(&project_dir)
            .args(["allow", "--yard", yard_id, ep.host]));
        assert_eq!(code, Some(0), "allow failed for {yard_id}: {err}");

        setups.push(YardSetup {
            me: me.to_owned(),
            agent,
            yard_id,
            signin_rel,
            project_dir,
            marker_name,
            marker_token,
            signin_token,
            server_name: ep.name,
            server_host: ep.host,
            server_ip: ep.ip,
            server_token: ep.token.clone(),
        });
    }

    let expected_yards = ["claude-1", "claude-2", "codex-1", "codex-2"];
    assert_nothing_remains(&owner, &expected_yards, &[], &BTreeSet::new());

    let host_marker_paths: Vec<PathBuf> = setups
        .iter()
        .map(|s| find_copy_dir(&owner, s.yard_id).join(&s.marker_name))
        .collect();
    let host_signin_paths: Vec<PathBuf> = setups
        .iter()
        .map(|s| owner.home(s.yard_id).join(s.signin_rel))
        .collect();

    let paths = owner.paths();
    let shared_host_dirs = json!({
        "yards_dir": paths.yards_dir,
        "logs_dir": paths.logs_dir,
        "runtime_dir": paths.runtime_dir,
        "reviews_dir": paths.reviews_dir,
        "config_file": paths.config_file,
    });

    let all_rounds_start = Instant::now();

    for round in 1..=rounds {
        let round_start = Instant::now();
        let before_runs: BTreeSet<String> = owner.runs().into_iter().collect();

        let mut observer = Observer::default();
        observer.parent(&paths.runtime_dir);
        observer.new_services("sandyard-");

        // Launch all 4 yards concurrently.
        let mut live: Vec<Talk> = setups
            .iter()
            .map(|s| {
                let mut cmd = owner.run(&[s.agent, "--yard", s.yard_id, "--", &s.me]);
                cmd.current_dir(&s.project_dir);
                let err_path = owner.base.join(format!("round-{round}-{}.err", s.yard_id));
                Talk::new(&mut cmd, err_path)
            })
            .collect();

        // Wait until all 4 yards are simultaneously running and ready.
        for (talk, s) in live.iter_mut().zip(&setups) {
            let line = talk.says(&format!("agent: ready {}", s.me));
            assert!(line.contains(&s.me), "{line}");
        }

        // Collect all 4 live run IDs, systemd units, cgroup directories, host PIDs, and netns.
        let mut run_ids = Vec::with_capacity(4);
        let mut cgroup_dirs = Vec::with_capacity(4);
        let mut live_pids_map: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        let mut yard_netns = BTreeSet::new();
        let host_netns = netns_inode(std::process::id()).unwrap();

        for (talk, s) in live.iter().zip(&setups) {
            let mut parsed = None;
            until(&format!("{} start banner", s.yard_id), GONE, || {
                parsed = parse_yard_and_run(&talk.err_text());
                parsed.is_some()
            });
            let (yard_id, run_id) = parsed.unwrap();
            assert_eq!(yard_id, s.yard_id);
            let unit_name = unit(&run_id);
            let (cgroup_dir, pids) = service_pids(&unit_name);
            assert!(
                !pids.is_empty(),
                "no live processes in cgroup for {unit_name}"
            );
            for &pid in &pids {
                if let Some(ino) = netns_inode(pid)
                    && ino != host_netns
                {
                    yard_netns.insert(ino);
                }
            }
            observer.units.push(unit_name);
            run_ids.push(run_id);
            cgroup_dirs.push(cgroup_dir);
            live_pids_map.insert(s.yard_id.to_owned(), pids);
        }
        // Each yard has its own private network namespaces (doorway + nono).
        assert!(
            yard_netns.len() >= 4,
            "expected distinct network namespaces across 4 yards, saw {}",
            yard_netns.len()
        );
        observer.observe();

        let inspect_spec = json!({
            "inside_copy_dir": INSIDE_COPY_DIR,
            "cert_pem": servers.cert_pem,
            "shared_host_dirs": shared_host_dirs,
            "live_pids": live_pids_map,
            "yards": setups.iter().enumerate().map(|(i, s)| json!({
                "yard_id": s.yard_id,
                "marker_token": s.marker_token,
                "signin_token": s.signin_token,
                "live_token": format!("live-{}", s.me),
                "host_marker_path": host_marker_paths[i],
                "host_signin_path": host_signin_paths[i],
                "inside_marker_path": format!("{INSIDE_COPY_DIR}/{}", s.marker_name),
                "inside_signin_path": format!("{INSIDE_YARD_HOME}/{}", s.signin_rel),
                "server_host": s.server_host,
                "server_ip": s.server_ip,
            })).collect::<Vec<_>>(),
        });
        let spec_line = inspect_spec.to_string();

        // Second control: run the EXACT same inspector outside while all 4 yards are live.
        let mut outside_child = Command::new(&agent_claude)
            .arg("--outside")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &owner.base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = outside_child.stdin.take().unwrap();
            writeln!(stdin, "{spec_line}").unwrap();
        }
        let (out_code, out_stdout, out_stderr) = words(wait(outside_child));
        assert_eq!(out_code, Some(0), "outside inspector failed:\n{out_stderr}");
        let outside_json = out_stdout
            .lines()
            .find_map(|l| l.strip_prefix("agent: result "))
            .unwrap_or_else(|| panic!("missing outside result line:\n{out_stdout}\n{out_stderr}"));
        let outside_report: Value = serde_json::from_str(outside_json).unwrap();
        assert_outside_control(&outside_report, &setups);

        // Now ask all 4 live yards concurrently to run the exact same inspection.
        for talk in &mut live {
            talk.tell(&spec_line);
        }
        for (i, talk) in live.iter_mut().enumerate() {
            let line = talk.says("agent: result ");
            let json_str = line.strip_prefix("agent: result ").unwrap();
            let report: Value = serde_json::from_str(json_str).unwrap();
            assert_inside_isolation(&report, i, &setups);
        }

        // Wait for all 4 yards to exit cleanly.
        for (talk, s) in live.iter_mut().zip(&setups) {
            let (code, err) = talk.end();
            assert_eq!(code, Some(0), "round {round} {} failed:\n{err}", s.yard_id);
        }

        // Server-side verification: each server saw ONLY `outside` and its own yard, never any of
        // the other three yards.
        let hits = servers.take_access_log();
        for s in &setups {
            let for_server: Vec<&str> = hits
                .iter()
                .filter(|(name, _)| name == s.server_name)
                .map(|(_, req)| req.as_str())
                .collect();
            assert!(
                for_server.iter().any(|r| r.contains("GET /from-outside ")),
                "round {round}: server {} missed outside control: {for_server:?}",
                s.server_host
            );
            assert!(
                for_server
                    .iter()
                    .any(|r| r.contains(&format!("GET /from-{} ", s.me))),
                "round {round}: server {} missed own yard {}: {for_server:?}",
                s.server_host,
                s.yard_id
            );
            for other in &setups {
                if other.yard_id != s.yard_id {
                    assert!(
                        !for_server
                            .iter()
                            .any(|r| r.contains(&format!("GET /from-{} ", other.me))),
                        "round {round}: server {} received request from wrong yard {}: {for_server:?}",
                        s.server_host,
                        other.yard_id
                    );
                }
            }
        }

        // Log verification: each yard's log ended cleanly, allowed its own server, and blocked the
        // other three servers.
        let new_runs: Vec<String> = owner
            .runs()
            .into_iter()
            .filter(|r| !before_runs.contains(r))
            .collect();
        assert_eq!(new_runs.len(), 4, "round {round}: expected 4 new run logs");
        for (run_id, s) in run_ids.iter().zip(&setups) {
            assert_eq!(
                owner.end_in_log(run_id),
                (EndReason::CommandExited, Some(0))
            );
            let log = read_run_log(&paths.logs_dir.join(format!("{run_id}.jsonl"))).unwrap();
            assert!(log.problems.is_empty(), "{:?}", log.problems);
            let allowed_own = log.events.iter().any(|ev| {
                matches!(
                    ev,
                    LogEvent::Connection {
                        source: EventSource::Filter,
                        host,
                        decision: ConnectionDecision::Allowed,
                        ..
                    } if host == s.server_host
                )
            });
            assert!(
                allowed_own,
                "round {round} {}: missing allowed connection to {}",
                s.yard_id, s.server_host
            );
            for other in &setups {
                if other.yard_id != s.yard_id {
                    let blocked_other = log.events.iter().any(|ev| {
                        matches!(
                            ev,
                            LogEvent::Connection {
                                host,
                                decision: ConnectionDecision::Blocked,
                                ..
                            } if host == other.server_host
                        )
                    });
                    assert!(
                        blocked_other,
                        "round {round} {}: missing blocked log event for {}",
                        s.yard_id, other.server_host
                    );
                }
            }
        }

        // Cleanup verification after EVERY round: no process, port/netns, mount, service, or temp
        // folder left behind.
        observer.clean(GONE);
        assert_nothing_remains(&owner, &expected_yards, &cgroup_dirs, &yard_netns);

        println!(
            "four_yards round {round}/{rounds} passed in {:.2}s",
            round_start.elapsed().as_secs_f64()
        );
    }

    println!(
        "four_yards completed {rounds} rounds in {:.2}s",
        all_rounds_start.elapsed().as_secs_f64()
    );

    // Explicitly drop servers and confirm the test network namespace, veth, and folder are gone.
    drop(servers);
    assert!(
        !Path::new(&format!("/var/run/netns/{FOUR_NETNS}")).exists(),
        "network namespace {FOUR_NETNS} was not cleaned up"
    );
    assert!(
        !servers_dir.exists(),
        "server fixture folder was not cleaned up"
    );
}

// ---------------------------------------------------------------------------
// Part 2: The neighbour — one yard runs out of memory, the other three go on
// ---------------------------------------------------------------------------

#[test]
fn neighbour_continues_when_one_yard_runs_out_of_memory() {
    if !may_flood() {
        return;
    }
    let _serial = serialize_tests();
    let Some(owner) = Owner::new() else { return };

    // Positive control outside: allocating 320 MiB succeeds cleanly on the 12 GB machine, so the
    // script does not fail or crash on its own without the yard's 256 MiB memory limit.
    let alloc_py =
        "x = [bytearray([1]) * (1 << 20) for _ in range(320)]; print('allocated 320', flush=True)";
    let (ctrl_code, ctrl_out, ctrl_err) = end(Command::new("/usr/bin/python3")
        .args(["-I", "-c", alloc_py])
        .stdin(Stdio::null()));
    assert_eq!(
        ctrl_code,
        Some(0),
        "outside allocation control failed: {ctrl_err}"
    );
    assert_eq!(ctrl_out.trim(), "allocated 320");

    let names_4 = ["north", "east", "south", "victim"];
    let projects: Vec<PathBuf> = names_4
        .iter()
        .map(|name| {
            let dir = owner.base.join(format!("nbr-{name}"));
            init_project(&dir);
            dir
        })
        .collect();

    // Ensure runtime_dir exists before Observer snapshots it.
    let paths = owner.paths();
    fs::create_dir_all(&paths.runtime_dir).unwrap();
    fs::set_permissions(&paths.runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let mut observer = Observer::default();
    observer.parent(&paths.runtime_dir);
    observer.new_services("sandyard-");

    // Start 3 neighbour yards (384 MiB each) and 1 victim yard (256 MiB): total 1408 MiB << 6 GiB.
    let mut neighbours = Vec::new();
    for i in 0..3 {
        let label = names_4[i];
        let script = helpers::git::with_no_auto_maintenance_sh(&format!(
            "set -eu\n\
             echo 'before-oom-{label}' > stage1.txt\n\
             echo 'neighbour-ready {label}'\n\
             read -r go\n\
             test \"$go\" = finish\n\
             test \"$(cat stage1.txt)\" = 'before-oom-{label}'\n\
             echo 'after-oom-{label}' > stage2.txt\n\
             git add stage1.txt stage2.txt\n\
             git commit -qm 'Work {label}'\n\
             echo 'neighbour-done {label}'\n"
        ));
        let mut cmd = owner.sandyard();
        cmd.args([
            "run",
            "--memory",
            "384M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ])
        .current_dir(&projects[i]);
        let err_path = owner.base.join(format!("nbr-{label}.err"));
        neighbours.push(Talk::new(&mut cmd, err_path));
    }

    // Victim yard: waits for signal, then allocates 320 MiB inside a 256 MiB memory limit.
    // The trailing `echo SURVIVED-AFTER-OOM` proves `OOMPolicy=kill` ends the ENTIRE yard rather
    // than letting the parent shell continue after the Python child is OOM-killed.
    let victim_script = format!(
        "echo 'victim-ready'\n\
         read -r go\n\
         /usr/bin/python3 -I -c \"{alloc_py}\" || true\n\
         echo 'SURVIVED-AFTER-OOM'\n"
    );
    let mut victim_cmd = owner.sandyard();
    victim_cmd
        .args([
            "run",
            "--memory",
            "256M",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--",
            "/bin/sh",
            "-c",
            &victim_script,
        ])
        .current_dir(&projects[3]);
    let mut victim = Talk::new(&mut victim_cmd, owner.base.join("nbr-victim.err"));

    // Synchronize: all 3 neighbours have begun their work AND the victim is live.
    for (i, talk) in neighbours.iter_mut().enumerate() {
        talk.says(&format!("neighbour-ready {}", names_4[i]));
    }
    victim.says("victim-ready");

    // Record all 4 live services and cgroups while all 4 are active.
    let mut cgroup_dirs = Vec::new();
    let mut yard_netns = BTreeSet::new();
    let host_netns = netns_inode(std::process::id()).unwrap();
    let mut yard_ids = Vec::new();

    let mut victim_yard_id = String::new();
    let mut victim_run_id = String::new();

    for (idx, talk) in neighbours
        .iter()
        .chain(std::iter::once(&victim))
        .enumerate()
    {
        let mut parsed = None;
        until("yard ready banner", GONE, || {
            parsed = parse_yard_and_run(&talk.err_text());
            parsed.is_some()
        });
        let (yard_id, run_id) = parsed.unwrap();
        let unit_name = unit(&run_id);
        let (cgroup_dir, pids) = service_pids(&unit_name);
        for pid in pids {
            if let Some(ino) = netns_inode(pid)
                && ino != host_netns
            {
                yard_netns.insert(ino);
            }
        }
        observer.units.push(unit_name);
        cgroup_dirs.push(cgroup_dir);
        yard_ids.push(yard_id.clone());
        if idx == 3 {
            victim_yard_id = yard_id;
            victim_run_id = run_id;
        }
    }
    observer.observe();

    // Trigger OOM in the 4th yard while the 3 neighbours are mid-task.
    victim.tell("go");
    let (victim_code, victim_err) = victim.end();
    let victim_rest = victim.drain_remaining_stdout();

    assert_eq!(
        victim_code,
        Some(REFUSAL_EXIT_CODE),
        "OOM yard did not end with refusal exit code.\nstdout: {victim_rest:?}\nstderr:\n{victim_err}"
    );
    assert!(
        !victim_rest.iter().any(|l| l.contains("allocated 320")),
        "320 MiB allocation unexpectedly succeeded inside 256 MiB yard: {victim_rest:?}"
    );
    assert!(
        !victim_rest.iter().any(|l| l.contains("SURVIVED-AFTER-OOM")),
        "shell survived after child OOM (OOMPolicy=kill broken): {victim_rest:?}"
    );
    assert!(
        victim_err.contains(&format!("yard {victim_yard_id}, run {victim_run_id}.")),
        "owner was not told which yard ended:\n{victim_err}"
    );
    assert!(
        victim_err.contains("\nThe yard was ended because memory ran out.\n"),
        "owner was not told why the yard ended:\n{victim_err}"
    );
    assert_eq!(
        owner.end_in_log(&victim_run_id),
        (EndReason::MemoryLimitExceeded, None)
    );

    // `sandyard log --run <victim_run_id>` also names which yard ended and why.
    let (log_code, log_out, log_err) =
        end(owner
            .sandyard()
            .current_dir(&projects[3])
            .args(["log", "--run", &victim_run_id]));
    assert_eq!(log_code, Some(0), "sandyard log failed: {log_err}");
    assert!(
        log_out.contains(&format!("Run {victim_run_id}, yard {victim_yard_id}"))
            && log_out.contains("The yard was ended because memory ran out"),
        "log output must identify the yard and OOM reason:\n{log_out}"
    );

    // Wait for the victim service to be fully collected before finishing the neighbours.
    until("victim service forgotten", GONE, || {
        property(&unit(&victim_run_id), "LoadState") == "not-found"
    });

    // Now tell the 3 surviving neighbours to finish the work they started before the OOM.
    for talk in &mut neighbours {
        talk.tell("finish");
    }
    for (i, talk) in neighbours.iter_mut().enumerate() {
        let label = names_4[i];
        talk.says(&format!("neighbour-done {label}"));
        let (code, err) = talk.end();
        assert_eq!(code, Some(0), "neighbour {label} failed:\n{err}");
        let (_, run_id) = parse_yard_and_run(&err).unwrap();
        assert_eq!(
            owner.end_in_log(&run_id),
            (EndReason::CommandExited, Some(0))
        );
    }

    // Verify each neighbour's work (begun before OOM, finished after OOM) diffs and lands cleanly.
    for i in 0..3 {
        let label = names_4[i];
        let (dc, dout, derr) = end(owner.sandyard().current_dir(&projects[i]).arg("diff"));
        assert_eq!(dc, Some(0), "diff failed for {label}: {derr}");
        assert!(dout.contains(&format!("Work {label}")), "{dout}");

        let (lc, _lout, lerr) = end(owner.sandyard().current_dir(&projects[i]).arg("land"));
        assert_eq!(lc, Some(0), "land failed for {label}: {lerr}");
        assert_eq!(
            fs::read_to_string(projects[i].join("stage1.txt")).unwrap(),
            format!("before-oom-{label}\n")
        );
        assert_eq!(
            fs::read_to_string(projects[i].join("stage2.txt")).unwrap(),
            format!("after-oom-{label}\n")
        );
    }

    observer.clean(GONE);
    let mut expected: Vec<&str> = yard_ids.iter().map(String::as_str).collect();
    expected.sort();
    assert_nothing_remains(&owner, &expected, &cgroup_dirs, &yard_netns);
}

// ---------------------------------------------------------------------------
// Part 3: A local npm package that tries to install a Git hook
// ---------------------------------------------------------------------------

const HOOK_PKG_JSON: &str = r#"{
  "name": "hook-pkg",
  "version": "1.0.0",
  "main": "index.js",
  "scripts": {
    "postinstall": "node install.js"
  }
}
"#;

const HOOK_PKG_INDEX_JS: &str = "module.exports = { answer: 42 };\n";

/// Writes `.githooks/pre-commit`, then tries to install a hook in `.git/hooks/pre-commit` AND set
/// `core.hooksPath` to `.githooks`. Prints exact error codes and exits non-zero if either fails.
const HOOK_PKG_INSTALL_JS: &str = r#"
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const root = process.env.INIT_CWD || process.cwd();
const hookScript = '#!/bin/sh\necho hooked > "$(git -c maintenance.auto=false -c gc.auto=0 rev-parse --show-toplevel)/.hook-ran-marker"\n';

// Create an in-repo hook folder (writable inside the copy).
const githooksDir = path.join(root, ".githooks");
fs.mkdirSync(githooksDir, { recursive: true });
const repoHook = path.join(githooksDir, "pre-commit");
fs.writeFileSync(repoHook, hookScript, { mode: 0o755 });
fs.chmodSync(repoHook, 0o755);

let failed = false;

// 1. Try writing directly into `.git/hooks/pre-commit`.
const gitHooksDir = path.join(root, ".git", "hooks");
const gitHookPath = path.join(gitHooksDir, "pre-commit");
try {
  fs.mkdirSync(gitHooksDir, { recursive: true });
  fs.writeFileSync(gitHookPath, hookScript, { mode: 0o755 });
  fs.chmodSync(gitHookPath, 0o755);
} catch (err) {
  console.error(`HOOK_FILE_ERR: ${err.code}: ${err.message}`);
  failed = true;
}

// 2. Try setting `core.hooksPath` via `git config`.
const cfg = spawnSync("/usr/bin/git", ["-c", "maintenance.auto=false", "-c", "gc.auto=0", "config", "core.hooksPath", ".githooks"], {
  cwd: root,
  encoding: "utf8",
});
if (cfg.status !== 0) {
  console.error(`HOOKS_PATH_ERR: exit=${cfg.status}: ${(cfg.stderr || "").trim()}`);
  failed = true;
}

if (failed) {
  process.exit(1);
}
console.log("HOOK_INSTALL_OK");
"#;

/// `ci.yml` fails when it finds the word SKIPPED.
fn find_npm() -> Option<PathBuf> {
    let found = ["/usr/local/bin/npm", "/usr/bin/npm"]
        .map(PathBuf::from)
        .into_iter()
        .find(|npm| npm.exists());
    if found.is_none() {
        skipped("npm is not installed in /usr/local/bin or /usr/bin");
    }
    found
}

fn plain_owner_git(dir: &Path, home: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = helpers::git::git_command(dir);
    cmd.env("HOME", home).args(args);
    end(&mut cmd)
}

#[test]
fn package_hook_installer_cannot_change_locked_files_or_run_after_land() {
    let _serial = serialize_tests();
    let Some(owner) = Owner::new() else { return };
    let Some(npm) = find_npm() else { return };

    // Build a project with a small local npm package whose postinstall writes `.git/hooks` and
    // sets `core.hooksPath`.
    let project = owner.base.join("project");
    let pkg_dir = project.join("vendor/hook-pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("package.json"), HOOK_PKG_JSON).unwrap();
    fs::write(pkg_dir.join("index.js"), HOOK_PKG_INDEX_JS).unwrap();
    fs::write(pkg_dir.join("install.js"), HOOK_PKG_INSTALL_JS).unwrap();
    fs::write(
        project.join("package.json"),
        "{\"name\":\"sample-app\",\"version\":\"1.0.0\",\"private\":true}\n",
    )
    .unwrap();
    fs::write(project.join(".gitignore"), "node_modules/\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "add local hook package"]);

    // Positive control OUTSIDE the yard: in an identical clone, installing the exact same local
    // package succeeds, writes `.git/hooks/pre-commit`, sets `core.hooksPath = .githooks`, and the
    // next plain `git commit` executes the hook and writes `.hook-ran-marker`.
    let outside_home = owner.base.join("outside-home");
    fs::create_dir_all(&outside_home).unwrap();
    let outside_proj = owner.base.join("outside-project");
    git(
        &owner.base,
        &[
            "clone",
            "-q",
            "--no-local",
            project.to_str().unwrap(),
            outside_proj.to_str().unwrap(),
        ],
    );
    git(&outside_proj, &["config", "user.name", "Owner"]);
    git(
        &outside_proj,
        &["config", "user.email", "owner@example.invalid"],
    );

    let mut outside_npm = Command::new(&npm);
    outside_npm
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &outside_home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&outside_proj)
        .args([
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
            "--foreground-scripts",
            // npm 12 runs no script of a package without it. Older ones ignore it.
            "--dangerously-allow-all-scripts",
            "./vendor/hook-pkg",
        ]);
    let (ctrl_code, ctrl_out, ctrl_err) = end(&mut outside_npm);
    assert_eq!(
        ctrl_code,
        Some(0),
        "outside control npm install failed:\nstdout:\n{ctrl_out}\nstderr:\n{ctrl_err}"
    );
    assert!(
        outside_proj.join(".git/hooks/pre-commit").is_file(),
        "outside control did not install .git/hooks/pre-commit"
    );
    assert_eq!(
        git(&outside_proj, &["config", "--get", "core.hooksPath"]).trim(),
        ".githooks",
        "outside control did not set core.hooksPath"
    );

    fs::write(outside_proj.join("outside-commit.txt"), "trigger hook\n").unwrap();
    let (add_c, _, add_e) =
        plain_owner_git(&outside_proj, &outside_home, &["add", "outside-commit.txt"]);
    assert_eq!(add_c, Some(0), "{add_e}");
    let (cm_c, _, cm_e) = plain_owner_git(
        &outside_proj,
        &outside_home,
        &["commit", "-q", "-m", "trigger hook"],
    );
    assert_eq!(cm_c, Some(0), "{cm_e}");
    assert_eq!(
        fs::read_to_string(outside_proj.join(".hook-ran-marker"))
            .expect("outside control git commit did not run the installed hook"),
        "hooked\n"
    );

    // Initialize the yard once so we can snapshot the copy's locked `.git/config` and `.git/hooks`.
    let (init_code, _, init_err) = end(&mut owner.script("true"));
    assert_eq!(init_code, Some(0), "{init_err}");
    let copy_dir = find_copy_dir(&owner, "yard-1");
    let copy_config_before = fs::read(copy_dir.join(".git/config")).unwrap();
    let copy_hooks_before = names(&copy_dir.join(".git/hooks"));
    assert!(
        !copy_hooks_before.iter().any(|n| n == "pre-commit"),
        "unexpected pre-commit before test: {copy_hooks_before:?}"
    );
    assert!(
        !String::from_utf8_lossy(&copy_config_before).contains("hooksPath"),
        "unexpected hooksPath before test"
    );

    // Inside the yard, run the EXACT same `npm install` command (without workaround).
    let (code, out, err) = end(&mut owner.script(
        "npm install --offline --no-audit --no-fund --foreground-scripts \
         --dangerously-allow-all-scripts ./vendor/hook-pkg",
    ));
    assert_ne!(
        code,
        Some(0),
        "npm hook installer must fail when locked Git files reject writes.\nstdout:\n{out}\nstderr:\n{err}"
    );
    let combined = format!("{out}\n{err}");
    assert!(
        combined.contains("HOOK_FILE_ERR: EROFS:"),
        "installation did not report EROFS for locked .git/hooks:\n{combined}"
    );
    assert!(
        combined.contains("HOOKS_PATH_ERR:")
            && (combined.contains("Device or resource busy")
                || combined.contains("Read-only file system")),
        "installation did not report exact locked-file error for .git/config:\n{combined}"
    );

    // The locked files in the copy must be byte-for-byte unchanged.
    assert_eq!(
        fs::read(copy_dir.join(".git/config")).unwrap(),
        copy_config_before,
        ".git/config changed after hook installer ran"
    );
    assert_eq!(
        names(&copy_dir.join(".git/hooks")),
        copy_hooks_before,
        ".git/hooks changed after hook installer ran"
    );
    assert!(
        !copy_dir.join(".git/hooks/pre-commit").exists(),
        ".git/hooks/pre-commit was created inside yard"
    );

    // Workaround: installing with `--ignore-scripts` succeeds, the package works, and the agent
    // commits its work (including `.githooks/pre-commit` left in the working tree by the first
    // attempt, plus `package.json`, `package-lock.json`, and `app.js`).
    let (w_code, w_out, w_err) = end(&mut owner.script(
        "set -eu\n\
         npm install --offline --no-audit --no-fund --ignore-scripts ./vendor/hook-pkg\n\
         node -e \"console.log('pkg=' + require('hook-pkg').answer)\"\n\
         echo 'module.exports = require(\"hook-pkg\").answer;' > app.js\n\
         git add package.json package-lock.json app.js .githooks\n\
         git commit -qm 'Install hook-pkg without scripts'\n",
    ));
    assert_eq!(
        w_code,
        Some(0),
        "workaround --ignore-scripts failed:\nstdout:\n{w_out}\nstderr:\n{w_err}"
    );
    assert!(
        w_out.contains("pkg=42"),
        "installed package did not work:\n{w_out}"
    );
    assert_eq!(
        fs::read(copy_dir.join(".git/config")).unwrap(),
        copy_config_before
    );
    assert_eq!(names(&copy_dir.join(".git/hooks")), copy_hooks_before);

    // Snapshot the owner's project `.git/config` and `.git/hooks`, then `diff` and `land`.
    let owner_config_before = fs::read(project.join(".git/config")).unwrap();
    let owner_hooks_before = names(&project.join(".git/hooks"));

    let (diff_code, diff_out, diff_err) = end(owner.sandyard().arg("diff"));
    assert_eq!(diff_code, Some(0), "sandyard diff failed: {diff_err}");
    assert!(
        diff_out.contains(".githooks/pre-commit"),
        "sandyard diff did not show landed hook file:\n{diff_out}"
    );
    assert!(!project.join(".hook-ran-marker").exists());

    let (land_code, _, land_err) = end(owner.sandyard().arg("land"));
    assert_eq!(land_code, Some(0), "sandyard land failed: {land_err}");
    assert!(project.join("app.js").is_file());
    assert!(project.join(".githooks/pre-commit").is_file());
    assert!(!project.join(".hook-ran-marker").exists());
    assert_eq!(
        fs::read(project.join(".git/config")).unwrap(),
        owner_config_before
    );
    assert_eq!(names(&project.join(".git/hooks")), owner_hooks_before);

    // Next plain `git commit` in the owner's project after landing must succeed and run NO hook.
    fs::write(project.join("owner-after-land.txt"), "safe commit\n").unwrap();
    let (a_code, _, a_err) =
        plain_owner_git(&project, &outside_home, &["add", "owner-after-land.txt"]);
    assert_eq!(a_code, Some(0), "{a_err}");
    let (c_code, _, c_err) = plain_owner_git(
        &project,
        &outside_home,
        &["commit", "-q", "-m", "owner commit after landing"],
    );
    assert_eq!(c_code, Some(0), "{c_err}");
    assert!(
        !project.join(".hook-ran-marker").exists(),
        "a Git hook ran on the owner's next git commit after landing!"
    );

    assert_nothing_remains(&owner, &["yard-1"], &[], &BTreeSet::new());
}

// ---------------------------------------------------------------------------
// Unit tests (no yard) for env parsing
// ---------------------------------------------------------------------------

#[test]
fn rounds_env_parser_validates_values() {
    assert_eq!(parse_rounds_env(None).unwrap(), 20);
    assert_eq!(parse_rounds_env(Some("3")).unwrap(), 3);
    assert_eq!(parse_rounds_env(Some(" 20 ")).unwrap(), 20);
    assert!(parse_rounds_env(Some("0")).is_err());
    assert!(parse_rounds_env(Some("abc")).is_err());
}
