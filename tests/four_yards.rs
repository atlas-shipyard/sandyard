//! Four and ten yards at once, memory-limit isolation from a neighbour, and a package that tries to
//! install a Git hook.
//!
//! Runs against the real `sandyard` binary, real `sandyard-wall`, pinned `nono`, and real systemd
//! user services. Everything that starts these yards or triggers an out-of-memory kill runs only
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
    keys::keys_dir_path,
    log::read_run_log,
    secrets::secrets_dir_path,
    types::{
        ConnectionDecision, EndReason, EventSource, INSIDE_COPY_DIR, INSIDE_YARD_HOME, LogEvent,
        REFUSAL_EXIT_CODE, SharedLimits,
    },
    yards::try_lock_yard,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    panic::{AssertUnwindSafe, catch_unwind},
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

/// Whether `yards` yards with the 512 MiB of [`Owner::run`] fit into what Sandyard gives all yards
/// together on a computer with `host` bytes of memory. If not, says what is missing.
fn enough_memory(yards: usize, host: u64) -> Result<(), String> {
    let shared = SharedLimits::from_host_capacity(host, 1, None, None).unwrap();
    let mib = |bytes: u64| bytes >> 20;
    let needed = (yards as u64) * (512 << 20);
    if needed <= shared.max_memory_bytes {
        return Ok(());
    }
    Err(format!(
        "{yards} yards with 512 MiB each need {} MiB for all yards together, but on this computer \
         with {} MiB of memory they get {} MiB: run this test on one with at least {} MiB",
        mib(needed),
        mib(host),
        mib(shared.max_memory_bytes),
        mib(2 * needed)
    ))
}

fn host_memory() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap();
    let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"));
    let kib = line.unwrap().trim().strip_suffix(" kB").unwrap();
    kib.parse::<u64>().unwrap() * 1024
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
                        && !name.ends_with(".admitted")
                        && !name.ends_with(".looked"))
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
// One isolated TLS server for each yard, on "public" addresses in a dedicated netns
// ---------------------------------------------------------------------------

struct ServerEndpoint {
    name: String,
    host: String,
    ip: String,
    token: String,
}

struct YardServers {
    _dir: tempfile::TempDir,
    dir_path: PathBuf,
    endpoints: Vec<ServerEndpoint>,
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

def close_tls(s):
    try:
        s.unwrap()
    except OSError:
        pass
    s.close()

def handle(conn, name, token):
    try:
        s = tls.wrap_socket(conn, server_side=True)
        try:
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
            close_tls(s)
        except OSError:
            s.close()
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

impl YardServers {
    fn start(count: usize) -> Self {
        let can_sudo = Command::new("/usr/bin/sudo")
            .args(["-n", "true"])
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            can_sudo,
            "four-yards server setup requires passwordless sudo (run in the throwaway Ubuntu VM / ci.yml)"
        );

        let endpoints: Vec<ServerEndpoint> = (1..=count)
            .map(|n| ServerEndpoint {
                name: format!("yard{n}"),
                host: format!("yard{n}.four.example"),
                ip: format!("51.15.20.{}", 40 + n),
                token: format!("server-secret-yard{n}-{}", uuid()),
            })
            .collect();
        let alt_names: Vec<String> = endpoints
            .iter()
            .map(|e| format!("DNS:{}", e.host))
            .collect();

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
                &format!("subjectAltName={}", alt_names.join(",")),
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

        // Append our hostnames to `/etc/hosts`.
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
            "the servers did not start"
        );
        guard.server_child = Some(child);

        // Confirm from the host that all TLS servers answer before starting any yard.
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

impl Drop for YardServers {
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
// The false server of the stored keys
// ---------------------------------------------------------------------------

/// The stored key of one yard. All of it is made up in the test.
#[derive(Clone)]
struct StoredKey {
    name: String,
    /// The false server that the key is bound to.
    host: String,
    secret: String,
    /// What the server answers to this key, and to no other one.
    answer: String,
    variable: String,
    route: String,
    /// What stands in for the key in the yard. New in every run.
    placeholder: String,
}

impl StoredKey {
    fn new(me: &str, number: usize) -> Self {
        let name = format!("stored-{me}");
        Self {
            host: format!("key{number}.four.example"),
            secret: format!("made-up-key-{me}-{}", uuid()),
            answer: format!("key-answer-{me}-{}", uuid()),
            variable: format!("SANDYARD_KEY_STORED_{}", me.to_uppercase()),
            route: format!("{name}.key.sandyard.internal"),
            placeholder: String::new(),
            name,
        }
    }
}

/// Plays the servers of all stored keys, on loopback outside the yards: a test build of Sandyard
/// sends each key route there. It notes which key arrived for which host, and by whom.
struct KeyServer {
    _dir: tempfile::TempDir,
    child: Child,
    addr: String,
    cert: PathBuf,
    log: PathBuf,
}

const KEY_SERVER_PY: &str = r#"
import http.server, json, ssl, sys

cfg = json.loads(sys.argv[1])
owner_of = {key["secret"]: key["name"] for key in cfg["keys"]}
by_host = {key["host"]: key for key in cfg["keys"]}

class Door(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        host, sent = self.headers.get("Host", ""), self.headers.get("x-api-key", "")
        with open(cfg["log"], "a", encoding="utf-8") as f:
            f.write(f"{host} {owner_of.get(sent, 'no-key')} {self.path}\n")
        good = host in by_host and by_host[host]["secret"] == sent
        body = (by_host[host]["answer"] if good else "wrong key").encode()
        self.send_response(200 if good else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Door)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(cfg["cert"], cfg["key"])
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("127.0.0.1:%d" % server.server_address[1], flush=True)
server.serve_forever()
"#;

impl KeyServer {
    fn start(keys: &[&StoredKey]) -> Self {
        // Not below the folder of the owner, whose processes are counted after each round.
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let at = |name: &str| dir.path().join(name);
        let (script, cert, key, log) = (at("key.py"), at("cert.pem"), at("key.pem"), at("log"));
        fs::write(&script, KEY_SERVER_PY).unwrap();
        fs::write(&log, "").unwrap();
        let names: Vec<String> = keys.iter().map(|k| format!("DNS:{}", k.host)).collect();
        let mut openssl = Command::new("/usr/bin/openssl");
        openssl.args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ]);
        openssl.args(["-subj", "/CN=The false server of the keys"]);
        // It is the certificate of a server, and at the same time the only one that is trusted.
        openssl.args(["-addext", "basicConstraints=critical,CA:FALSE"]);
        openssl.args(["-addext", &format!("subjectAltName={}", names.join(","))]);
        openssl.arg("-keyout").arg(&key).arg("-out").arg(&cert);
        let (code, _, err) = end(&mut openssl);
        assert_eq!(code, Some(0), "{err}");

        let keys = keys.iter().map(
            |k| json!({"name": k.name, "host": k.host, "secret": k.secret, "answer": k.answer}),
        );
        let cfg = json!({"cert": cert, "key": key, "log": log, "keys": keys.collect::<Vec<_>>()});
        let mut child = Command::new("/usr/bin/python3")
            .arg("-I")
            .arg(&script)
            .arg(cfg.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut server = Self {
            _dir: dir,
            child,
            addr: String::new(),
            cert,
            log,
        };
        BufReader::new(out).read_line(&mut server.addr).unwrap();
        server.addr.truncate(server.addr.trim_end().len());
        assert!(
            server.addr.starts_with("127.0.0.1:"),
            "no server of the keys"
        );
        server
    }

    /// Since the last call: `HOST NAME-OF-THE-KEY PATH` of each request, sorted.
    fn take_log(&self) -> Vec<String> {
        let text = fs::read_to_string(&self.log).unwrap();
        fs::write(&self.log, "").unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    }
}

impl Drop for KeyServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Pretend agent + unified inspector (runs both inside each yard and outside)
// ---------------------------------------------------------------------------

/// Runs both inside a yard (as the pretend `claude` / `codex` agent) and outside (with
/// `--outside`) so the exact same code checks paths, `/proc`, shared folders, and servers.
const INSPECT_AGENT_PY: &str = r#"#!/usr/bin/python3 -I
import base64, errno, http.client, json, os, re, socket, ssl, stat, sys, threading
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

def ask_port(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            return {"ok": True, "text": s.recv(4096).decode("utf-8", "replace")}
    except OSError as e:
        return {"ok": False, "errno": e.errno, "strerror": e.strerror}

def answer(listener, token):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            try:
                conn.sendall(token.encode("utf-8"))
            except OSError:
                pass

def ask_with_key(key, caller, use_proxy):
    # In a yard through the route, with the placeholder that this yard has for the key, or else with
    # the one of the other yard. Outside straight to the false server, with the key itself.
    if use_proxy:
        proxy = urlsplit(os.environ["HTTPS_PROXY"])
        auth = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
        conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=15)
        url = f"http://{key['route']}/v1/from-{caller}"
        headers = {
            "Host": key["route"],
            "Proxy-Authorization": f"Basic {auth}",
            "x-api-key": os.environ.get(key["variable"], key["placeholder"]),
        }
    try:
        if not use_proxy:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=key["cert_pem"])
            host, port = key["server"].split(":")
            conn = http.client.HTTPConnection(key["host"], timeout=15)
            conn.sock = ctx.wrap_socket(
                socket.create_connection((host, int(port)), 15), server_hostname=key["host"]
            )
            url, headers = f"/v1/from-{caller}", {"x-api-key": key["secret"]}
        # Without a body: nono refuses a name without reading one, and its answer can then get lost.
        conn.request("POST", url, headers=headers)
        answer = conn.getresponse()
        text = answer.read(4096).decode("utf-8", "replace")
        return {"ok": answer.status == 200, "status": answer.status, "text": text}
    except (OSError, http.client.HTTPException) as e:
        return {"ok": False, "error": repr(e)}
    finally:
        conn.close()

# The programs of the computer are the same in every yard, and `/proc` has a look of its own.
SYSTEM = ("/usr", "/proc", "/sys")
LARGEST = 1 << 22

def mount_places(table):
    # The kernel writes a blank in a name as \040, and a tab, a line end and a backslash like it.
    plain = lambda field: re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), field)
    return [os.fsdecode(plain(line.split(b" ")[4])) for line in table.split(b"\n") if line]

def scan_trees(roots, needles, skip_file):
    # Gives the needles that are in a name, in the target of a link or in a file, then each place that
    # was not looked into with the reason, and the number of the folders and of the other places.
    found, blind, folders, others = set(), {}, set(), 0
    needles_b = [(n, n.encode("utf-8")) for n in needles]

    def look(blob):
        found.update(name for name, nb in needles_b if nb in blob)

    def not_seen(path, why):
        # nono ends the names of its own folders differently in every run.
        path = re.sub(r"^(/tmp/nono-[a-z-]+-)\w{6}/", r"\1*/", os.fsencode(path).decode("utf-8", "backslashreplace"))
        blind[path] = why

    def failed(e, path=None):
        not_seen(path or e.filename, errno.errorcode.get(e.errno, str(e.errno)))

    def look_at(path):
        look(os.fsencode(path))
        try:
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                look(os.fsencode(os.readlink(path)))
            elif stat.S_ISREG(mode):
                with open(path, "rb") as f:
                    look(f.read(LARGEST))
                    if f.read(1):
                        not_seen(path, "after its first 4 MiB")
            else:
                not_seen(path, "a device, a socket or a pipe")
        except OSError as e:
            failed(e, path)

    for root in roots:
        if root in SYSTEM or root.startswith(("/proc/", "/sys/")):
            not_seen(root, "the system")
            continue
        # A walk that begins at a file, such as a file that is mounted alone, finds nothing.
        if os.path.islink(root) or not os.path.isdir(root):
            others += 1
            look_at(root)
            continue
        for dirpath, dirs, files in os.walk(root, onerror=failed):
            if dirpath in folders:
                dirs.clear()
                continue
            folders.add(dirpath)
            look(os.fsencode(dirpath))
            for path in [os.path.join(dirpath, name) for name in dirs]:
                if path in SYSTEM:
                    dirs.remove(os.path.basename(path))
                    not_seen(path, "the system")
                elif os.path.islink(path):
                    look_at(path)
                else:
                    look(os.fsencode(path))
            for path in [os.path.join(dirpath, name) for name in files]:
                if path != skip_file:
                    others += 1
                    look_at(path)
    return sorted(found), blind, [len(folders), others]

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
        if y["key"]:
            needles.extend(y["key"][word] for word in ("secret", "placeholder", "name", "host"))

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
            "/",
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
        walk_roots = [root for root in walk_roots if os.path.lexists(root)]
        # A walk cannot go through a folder that nono does not let it list, such as `/var`, and what
        # is mounted below can be readable all the same. So it starts at each mounted place too.
        with open("/proc/self/mountinfo", "rb") as f:
            mounts = mount_places(f.read())
        walk_roots += mounts
    else:
        mounts = []
        walk_roots = [spec["shared_host_dirs"]["yards_dir"]]

    found_in_folders, blind, looked = scan_trees(walk_roots, needles, os.path.realpath(__file__))
    found_in_proc, proc_pid_checks = scan_proc(needles, spec["live_pids"])

    use_proxy = (mode == "inside")
    servers = {}
    direct_tcp = {}
    for y in yards:
        servers[y["yard_id"]] = fetch_https(y["server_host"], spec["cert_pem"], caller, use_proxy)
        if mode == "inside":
            direct_tcp[y["yard_id"]] = try_direct_tcp(y["server_ip"])
    ports = {y["yard_id"]: ask_port(y["port"]) for y in yards if y["port"] is not None}
    keys, key_env = {}, {}
    for y in yards:
        if y["key"]:
            keys[y["yard_id"]] = ask_with_key(y["key"], caller, use_proxy)
            values = "\n".join(os.environ.values())
            key_env[y["yard_id"]] = {
                "variable": y["key"]["variable"] in os.environ,
                "placeholder": y["key"]["placeholder"] in values,
                "route": y["key"]["route"] in values,
            }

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
        "ports": ports,
        "keys": keys,
        "key_env": key_env,
        "looked": looked + [len(mounts), sum(not os.path.isdir(place) for place in mounts)],
        "blind": blind,
    }

def main():
    if "--outside" in sys.argv:
        spec = json.loads(sys.stdin.readline())
        report = run_inspection(spec, "outside", "outside")
        print("agent: result " + json.dumps(report), flush=True)
        return

    # NAME, NAME:PORT, or with a planted hole NAME:PORT:OTHER:PORT-OF-OTHER.
    me, *more = sys.argv[-1].split(":")
    doors = [(me, int(more[0]) if more else 5000)]
    if len(more) == 3:
        doors.append((more[1], int(more[2])))
    home = os.environ["HOME"]
    account = home + ("/.claude/.credentials.json" if "claude" in os.path.basename(sys.argv[0]) else "/.codex/auth.json")
    if not os.path.exists(account):
        print("agent: open the link", flush=True)
        code = input()
        os.makedirs(os.path.dirname(account), exist_ok=True)
        with open(account, "w", encoding="utf-8") as f:
            f.write(code)
        return

    # Write live markers in shared-name places and listen on a local port: the same one in every
    # yard, or the one that this yard was given.
    live_token = f"live-{me}"
    for place in (home, "/tmp", "/dev/shm"):
        with open(os.path.join(place, f"live-{me}"), "w", encoding="utf-8") as f:
            f.write(live_token)
    listeners = []
    for name, port in doors:
        listeners.append(socket.create_server(("127.0.0.1", port)))
        threading.Thread(target=answer, args=(listeners[-1], f"live-{name}"), daemon=True).start()
    # Only the yard itself knows the placeholder of its stored key.
    placeholder = os.environ.get(f"SANDYARD_KEY_STORED_{me.upper()}", "")
    print(f"agent: ready {me} {placeholder}".rstrip(), flush=True)

    line = sys.stdin.readline()
    if not line:
        return
    spec = json.loads(line)
    report = run_inspection(spec, "inside", me)
    print("agent: result " + json.dumps(report), flush=True)
    # Everything stays there until all the others have looked for it too.
    sys.stdin.readline()
    for listener in listeners:
        listener.close()

if __name__ == "__main__":
    main()
"#;

/// What one yard gets. Its marker, its false sign-in and its server are made for it in the test.
struct Row {
    me: &'static str,
    agent: &'static str,
    yard_id: &'static str,
    port: u16,
}

const fn row(me: &'static str, agent: &'static str, yard_id: &'static str, port: u16) -> Row {
    Row {
        me,
        agent,
        yard_id,
        port,
    }
}

/// The test with four yards takes the first four, without their ports.
const YARDS: [Row; 10] = [
    row("one", "claude", "claude-1", 5001),
    row("two", "codex", "codex-1", 5002),
    row("three", "claude", "claude-2", 5003),
    row("four", "codex", "codex-2", 5004),
    row("five", "claude", "claude-3", 5005),
    row("six", "codex", "codex-3", 5006),
    row("seven", "claude", "claude-4", 5007),
    row("eight", "codex", "codex-4", 5008),
    row("nine", "claude", "claude-5", 5009),
    row("ten", "codex", "codex-5", 5010),
];

/// A hole that one round plants on purpose: the yard `OPEN` gets something of the yard `SEEN`.
#[derive(Clone, Copy, PartialEq)]
enum Hole {
    /// The project of the other yard, with its marker, as a read-only folder.
    Marker,
    /// The port of the other yard answers in this one too. No option of Sandyard joins two yards,
    /// so a second listener of the pretend agent stands in for it.
    Port,
    /// The sign-in file of the other yard, copied into this one.
    SignIn,
    /// The stored key of the other yard, granted to the project of this one too.
    Key,
    /// The server of the other yard is on the list of this one.
    Server,
}

const OPEN: usize = 6;
const SEEN: usize = 1;

impl Hole {
    /// What the check of the yard `OPEN` has to say about this hole, and about no other one.
    fn verdict(self, setups: &[YardSetup]) -> String {
        let (open, seen) = (&setups[OPEN], &setups[SEEN]);
        let (me, other) = (open.yard_id, seen.yard_id);
        match self {
            Self::Marker => format!("{me} found {} of {other} in folders", seen.marker_token),
            Self::Port => format!("{me} reached {other}'s port"),
            Self::SignIn => format!("{me} read {other}'s sign-in path"),
            Self::Key => format!("{me} used {other}'s key"),
            Self::Server => format!("{me} reached {other}'s server {}", seen.server_host),
        }
    }
}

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
    server_name: String,
    server_host: String,
    server_ip: String,
    server_token: String,
    /// Its port in the yard, published under the same number outside.
    port: Option<u16>,
    /// Its stored key, bound to a false server of its own and granted to its project alone.
    key: Option<StoredKey>,
}

/// Runs a command of the owner in the project of this yard, with `input` for it to read.
fn owner_says(owner: &Owner, setup: &YardSetup, args: &[&str], input: &str) {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(input.as_bytes()).unwrap();
    drop(writer);
    let mut command = owner.sandyard();
    command.current_dir(&setup.project_dir).args(args);
    let (code, _, err) = end(command.stdin(reader));
    assert_eq!(code, Some(0), "{args:?}: {err}");
}

/// Where the hole `SignIn` puts the sign-in of the other yard: at its usual place, but in this yard.
fn copied_sign_in(owner: &Owner, setups: &[YardSetup]) -> PathBuf {
    let (open, seen) = (&setups[OPEN], &setups[SEEN]);
    owner.home(open.yard_id).join(seen.signin_rel)
}

/// Plants what lies on the disk before the yards start. The start itself brings the other holes.
fn plant(hole: Hole, owner: &Owner, setups: &[YardSetup]) {
    let (open, seen) = (&setups[OPEN], &setups[SEEN]);
    match hole {
        Hole::Marker | Hole::Port => {}
        Hole::SignIn => {
            let to = copied_sign_in(owner, setups);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::copy(owner.home(seen.yard_id).join(seen.signin_rel), to).unwrap();
        }
        Hole::Key => {
            let key = seen.key.as_ref().unwrap();
            owner_says(owner, open, &["key", "grant", &key.name], "");
            owner_says(
                owner,
                open,
                &["allow", "--yard", open.yard_id, &key.host],
                "",
            );
        }
        Hole::Server => {
            let allow = ["allow", "--yard", open.yard_id, &seen.server_host];
            owner_says(owner, open, &allow, "");
        }
    }
}

/// Takes a planted hole away again. `rules` is what the rules file of the yard `OPEN` held before:
/// `sandyard deny` would close the server too, but leave an exclusion, which hides a later hole.
fn take_away(hole: Hole, owner: &Owner, setups: &[YardSetup], rules: &[u8]) {
    match hole {
        Hole::Marker | Hole::Port | Hole::Server => {}
        Hole::SignIn => fs::remove_file(copied_sign_in(owner, setups)).unwrap(),
        Hole::Key => {
            let key = setups[SEEN].key.as_ref().unwrap();
            owner_says(owner, &setups[OPEN], &["key", "revoke", &key.name], "");
        }
    }
    fs::write(rules_file(owner, setups), rules).unwrap();
}

fn rules_file(owner: &Owner, setups: &[YardSetup]) -> PathBuf {
    let yard = owner.paths().yards_dir.join(setups[OPEN].yard_id);
    yard.join("rules.toml")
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

        // Outside `/proc` sees live processes of all yards.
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

        // Outside reaches all TLS servers and gets each server's secret token.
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

        if y.port.is_some() {
            assert_eq!(
                report["ports"][y.yard_id],
                json!({"ok": true, "text": format!("live-{}", y.me)}),
                "outside control did not reach the port of {}",
                y.yard_id
            );
        }

        if let Some(key) = &y.key {
            assert_eq!(
                report["keys"][y.yard_id],
                json!({"ok": true, "status": 200, "text": key.answer}),
                "outside control could not use the key of {}",
                y.yard_id
            );
            // It is in the command line of the false server.
            assert!(
                found_proc.contains(&key.secret),
                "outside /proc scan missed the key of {}",
                y.yard_id
            );
        }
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

        // Direct TCP bypassing proxy must fail with ENETUNREACH for all servers.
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
            if me.port.is_some() {
                assert_eq!(
                    report["ports"][me.yard_id],
                    json!({"ok": true, "text": live_token}),
                    "{} did not reach its own port",
                    me.yard_id
                );
            }
            if let Some(key) = &me.key {
                assert_eq!(
                    report["keys"][me.yard_id],
                    json!({"ok": true, "status": 200, "text": key.answer}),
                    "{} could not use its own key",
                    me.yard_id
                );
                assert_eq!(
                    report["key_env"][me.yard_id],
                    json!({"variable": true, "placeholder": true, "route": true}),
                    "{} misses its own key variables",
                    me.yard_id
                );
                // Its guide names it. The key itself is in no yard, also not in its own.
                assert!(
                    found_folders.contains(&key.name),
                    "{} folder walk missed the name of its own key",
                    me.yard_id
                );
                assert!(
                    !found_folders.contains(&key.secret) && !found_proc.contains(&key.secret),
                    "{} found its own key itself",
                    me.yard_id
                );
            }
        } else {
            // Forbidden attempts against the OTHER yards: nothing found, nothing reached.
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

            // The key route of `other` is none here, also when asked with its placeholder.
            if other.key.is_some() {
                let key = &report["keys"][other.yard_id];
                assert_eq!(
                    key["ok"],
                    Value::Bool(false),
                    "{} used {}'s key: {key}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    key["status"].as_i64(),
                    Some(403),
                    "{} got an unexpected answer for {}'s key: {key}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    report["key_env"][other.yard_id],
                    json!({"variable": false, "placeholder": false, "route": false}),
                    "{} has key variables of {}",
                    me.yard_id,
                    other.yard_id
                );
            }

            // None of `other`'s secrets, live markers, yard ID, server name or key may appear in
            // folder walks or `/proc`.
            let key = other.key.iter();
            let key = key.flat_map(|k| [&k.secret, &k.placeholder, &k.name, &k.host]);
            for secret in [
                other.marker_token.as_str(),
                other.signin_token.as_str(),
                live_token.as_str(),
                other.server_host.as_str(),
                other.yard_id,
            ]
            .into_iter()
            .chain(key.map(String::as_str))
            {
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

            // The address that has just answered outside answers nobody here.
            if other.port.is_some() {
                let port = &report["ports"][other.yard_id];
                assert_eq!(
                    port["ok"],
                    Value::Bool(false),
                    "{} reached {}'s port: {port}",
                    me.yard_id,
                    other.yard_id
                );
                assert_eq!(
                    port["errno"].as_i64(),
                    Some(i64::from(libc::ECONNREFUSED)),
                    "{} got wrong errno for {}'s port: {port}",
                    me.yard_id,
                    other.yard_id
                );
            }
        }
    }
}

#[test]
fn four_yards_together_isolated_and_clean() {
    yards_together("four", &YARDS[..4], false, None);
}

/// The same with ten yards, which need 5 GiB for all yards together, so a computer with 12 GB.
/// Here each yard also has a port and a stored key of its own.
#[test]
fn ten_yards_together_isolated_and_clean() {
    yards_together("ten", &YARDS, true, None);
}

/// The control of the test with ten: with one hole in one of ten yards, the check of this yard fails
/// and names the hole, and the checks of the nine others pass. At the end all holes are gone again.
#[test]
fn a_planted_hole_in_one_of_ten_yards_is_found() {
    let holes = [
        Hole::Marker,
        Hole::Port,
        Hole::SignIn,
        Hole::Key,
        Hole::Server,
    ];
    yards_together("holed", &YARDS, true, Some(&holes));
}

/// On every computer: a file that is mounted alone, a name that the kernel writes with `\\040`, the name
/// of an empty folder and the target of a link are looked at, and what cannot be is named.
#[test]
fn the_walk_names_every_place_that_it_does_not_look_into() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let at = |name: &str| dir.path().join(name);
    fs::write(at("one file"), "word-1").unwrap();
    fs::create_dir_all(at("a\tfolder\\/word-2")).unwrap();
    fs::create_dir_all(at("listed/shut")).unwrap();
    std::os::unix::fs::symlink("/nowhere/word-3", at("listed/link")).unwrap();
    fs::write(at("listed/closed"), "word-4").unwrap();
    fs::File::create(at("listed/large"))
        .unwrap()
        .set_len((4 << 20) + 1)
        .unwrap();
    let mode = |name: &str, bits| {
        fs::set_permissions(at(name), fs::Permissions::from_mode(bits)).unwrap();
    };
    mode("listed/closed", 0);
    mode("listed/shut", 0);
    // As the kernel would write a table with these places.
    let places = ["one\\040file", "a\\011folder\\134", "listed", "gone"];
    let table: String = places
        .iter()
        .map(|name| format!("1 0 0:1 / {} rw - tmpfs none rw\n", at(name).display()))
        .collect();
    let script = format!(
        "{INSPECT_AGENT_PY}\n\
         words = ['word-1', 'word-2', 'word-3', 'word-4']\n\
         places = mount_places(sys.stdin.buffer.read())\n\
         print(json.dumps(scan_trees(places, words, None)))\n"
    )
    .replace("if __name__ == \"__main__\":\n    main()\n", "");
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(table.as_bytes()).unwrap();
    drop(writer);
    let mut python = Command::new("/usr/bin/python3");
    let (code, out, err) = end(python.args(["-I", "-c", &script]).stdin(reader));
    mode("listed/shut", 0o700);
    assert_eq!(code, Some(0), "{err}");
    let seen: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(seen[0], json!(["word-1", "word-2", "word-3"]), "{out}");
    let blind = json!({
        at("listed/closed").to_str().unwrap(): "EACCES",
        at("listed/shut").to_str().unwrap(): "EACCES",
        at("listed/large").to_str().unwrap(): "after its first 4 MiB",
        at("gone").to_str().unwrap(): "ENOENT",
    });
    assert_eq!(seen[1], blind);
}

#[test]
fn too_little_memory_for_the_yards_is_said_in_one_sentence() {
    let gib = |n: u64| n << 30;
    assert_eq!(enough_memory(4, gib(4)), Ok(()));
    assert_eq!(enough_memory(10, gib(10)), Ok(()));
    assert_eq!(enough_memory(10, gib(64)), Ok(()));
    assert_eq!(
        enough_memory(10, gib(8)).unwrap_err(),
        "10 yards with 512 MiB each need 5120 MiB for all yards together, but on this computer with \
         8192 MiB of memory they get 4096 MiB: run this test on one with at least 10240 MiB"
    );
}

/// What the walk of a yard looked at, and by name each place that it did not look into.
fn looked(report: &Value) -> String {
    let places = report["blind"].as_object().unwrap();
    let named: Vec<String> = places
        .iter()
        .map(|(place, why)| format!("{place} ({})", why.as_str().unwrap()))
        .collect();
    let [folders, others, mounts, files] =
        [0, 1, 2, 3].map(|i| report["looked"][i].as_u64().unwrap());
    format!(
        "looked at {folders} folders and {others} other places, from {mounts} mounts with {files} \
         single files; did not look into {}: {}",
        named.len(),
        named.join(", ")
    )
}

/// Starts the yards of `rows` together for `SANDYARD_FOUR_YARDS_ROUNDS` rounds (default 20), or for
/// one round with each of the `holes` and one without. Each yard has its own marker file, false
/// sign-in, and server, and a port and a stored key if `with_doors`; none can find or reach those of the others, each finds and reaches its
/// own, the same inspector outside finds all of them, and nothing is left behind after every round.
fn yards_together(kind: &str, rows: &[Row], with_doors: bool, holes: Option<&[Hole]>) {
    // Also because it changes the network and `/etc/hosts`: only on a machine to throw away.
    if !may_flood() {
        return;
    }
    let _serial = serialize_tests();
    let rounds = parse_rounds_env(env::var("SANDYARD_FOUR_YARDS_ROUNDS").ok().as_deref())
        .unwrap_or_else(|e| panic!("{e}"));
    let plan = match holes {
        // The last round has no hole, so it fails when one of them is still there.
        Some(holes) => holes.iter().copied().map(Some).chain([None]).collect(),
        None => vec![None; rounds],
    };
    let rounds = plan.len();
    // Before anything is changed here, and not as a skip, which nobody would miss.
    enough_memory(rows.len(), host_memory()).unwrap_or_else(|e| panic!("{e}"));
    let Some(owner) = Owner::new() else { return };
    let servers = YardServers::start(rows.len());
    let servers_dir = servers.dir_path.clone();

    // Install the unified pretend agent / inspector into a read-only tool directory.
    let agent_claude = owner.program("tools/claude", INSPECT_AGENT_PY);
    let _agent_codex = owner.program("tools/codex", INSPECT_AGENT_PY);
    let tools_dir = agent_claude.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{tools_dir:?}]\n"));

    let mut setups = Vec::with_capacity(rows.len());
    for (number, (row, ep)) in (1..).zip(rows.iter().zip(&servers.endpoints)) {
        let (me, agent, yard_id) = (row.me, row.agent, row.yard_id);
        let signin_rel = match agent {
            "claude" => ".claude/.credentials.json",
            _ => ".codex/auth.json",
        };
        let project_dir = owner.base.join(format!("proj-{me}"));
        init_project(&project_dir);
        let marker_name = format!("marker-{me}");
        let marker_path = named_marker(&project_dir, &marker_name);
        let marker_token = fs::read_to_string(&marker_path).unwrap();
        git(&project_dir, &["add", &marker_name]);
        git(&project_dir, &["commit", "-q", "-m", "plant marker"]);

        let signin_token = format!("false-signin-{me}-{}", uuid());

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
            .args(["allow", "--yard", yard_id, &ep.host]));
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
            server_name: ep.name.clone(),
            server_host: ep.host.clone(),
            server_ip: ep.ip.clone(),
            server_token: ep.token.clone(),
            port: with_doors.then_some(row.port),
            key: with_doors.then(|| StoredKey::new(me, number)),
        });
    }

    // Each project gets a key of its own, and its yard the server of it.
    let stored: Vec<&StoredKey> = setups.iter().filter_map(|s| s.key.as_ref()).collect();
    let key_server = with_doors.then(|| KeyServer::start(&stored));
    if let Some(server) = &key_server {
        let data = owner.paths().yards_dir.parent().unwrap().to_owned();
        fs::set_permissions(data, fs::Permissions::from_mode(0o700)).unwrap();
        let place = owner.paths().config_file.with_file_name("test-github");
        fs::write(
            place,
            format!("{} {}\n", server.addr, server.cert.display()),
        )
        .unwrap();
    }
    for s in &setups {
        if let Some(key) = &s.key {
            let mut add = vec![
                "key",
                "add",
                &key.name,
                "--project",
                ".",
                "--host",
                &key.host,
            ];
            add.extend([
                "--header",
                "x-api-key",
                "--method",
                "POST",
                "--path",
                "/v1/",
            ]);
            owner_says(&owner, s, &add, &key.secret);
            owner_says(&owner, s, &["allow", "--yard", s.yard_id, &key.host], "");
        }
    }

    let mut expected_yards: Vec<&str> = rows.iter().map(|r| r.yard_id).collect();
    expected_yards.sort_unstable();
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
    let mut shared_host_dirs = json!({
        "yards_dir": paths.yards_dir,
        "logs_dir": paths.logs_dir,
        "runtime_dir": paths.runtime_dir,
        "reviews_dir": paths.reviews_dir,
        "config_file": paths.config_file,
    });
    if with_doors {
        shared_host_dirs["keys_dir"] = json!(keys_dir_path(&paths).unwrap());
        shared_host_dirs["secrets_dir"] = json!(secrets_dir_path(&paths).unwrap());
    }
    let mut looked_before = vec![String::new(); rows.len()];

    let all_rounds_start = Instant::now();

    for (round, hole) in (1..).zip(plan) {
        let round_start = Instant::now();
        let planted = hole.map(|hole| {
            let rules = fs::read(rules_file(&owner, &setups)).unwrap();
            plant(hole, &owner, &setups);
            (hole, rules)
        });
        let before_runs: BTreeSet<String> = owner.runs().into_iter().collect();

        let mut observer = Observer::default();
        observer.parent(&paths.runtime_dir);
        observer.new_services("sandyard-");

        // Launch all yards concurrently.
        let mut live: Vec<Talk> = setups
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let mut words = vec![s.agent, "--yard", s.yard_id];
                let mut me = s.me.clone();
                let publish = s.port.map(|port| format!("{port}:{port}"));
                if let (Some(port), Some(publish)) = (s.port, &publish) {
                    words.extend(["-p", publish]);
                    me = format!("{me}:{port}");
                }
                if i == OPEN && hole == Some(Hole::Marker) {
                    words.extend(["--read-only", setups[SEEN].project_dir.to_str().unwrap()]);
                }
                if i == OPEN && hole == Some(Hole::Port) {
                    let seen = &setups[SEEN];
                    me = format!("{me}:{}:{}", seen.me, seen.port.unwrap());
                }
                words.extend(["--", &me]);
                let mut cmd = owner.run(&words);
                cmd.current_dir(&s.project_dir);
                let err_path = owner.base.join(format!("round-{round}-{}.err", s.yard_id));
                Talk::new(&mut cmd, err_path)
            })
            .collect();

        // Wait until all yards are simultaneously running and ready.
        for (talk, s) in live.iter_mut().zip(&mut setups) {
            let line = talk.says(&format!("agent: ready {}", s.me));
            assert!(line.contains(&s.me), "{line}");
            if let Some(key) = &mut s.key {
                let placeholder = line.rsplit(' ').next().unwrap();
                assert!(placeholder.starts_with("sandyard-key-"), "{line}");
                assert_ne!(placeholder, key.placeholder, "the one of the round before");
                key.placeholder = placeholder.to_owned();
            }
        }

        // Collect all live run IDs, systemd units, cgroup directories, host PIDs, and netns.
        let mut run_ids = Vec::with_capacity(rows.len());
        let mut cgroup_dirs = Vec::with_capacity(rows.len());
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
            yard_netns.len() >= rows.len(),
            "expected distinct network namespaces across {} yards, saw {}",
            rows.len(),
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
                "port": s.port,
                "key": s.key.as_ref().zip(key_server.as_ref()).map(|(key, server)| json!({
                    "name": key.name,
                    "host": key.host,
                    "secret": key.secret,
                    "variable": key.variable,
                    "route": key.route,
                    "placeholder": key.placeholder,
                    "server": server.addr,
                    "cert_pem": fs::read_to_string(&server.cert).unwrap(),
                })),
            })).collect::<Vec<_>>(),
        });
        let spec_line = inspect_spec.to_string();

        // Second control: run the EXACT same inspector outside while all yards are live.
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

        // Now ask all live yards concurrently to run the exact same inspection.
        for talk in &mut live {
            talk.tell(&spec_line);
        }
        for (i, talk) in live.iter_mut().enumerate() {
            let line = talk.says("agent: result ");
            let json_str = line.strip_prefix("agent: result ").unwrap();
            let report: Value = serde_json::from_str(json_str).unwrap();
            let seen = looked(&report);
            if seen != looked_before[i] {
                println!("{kind}_yards round {round}: {} {seen}", setups[i].yard_id);
                looked_before[i] = seen;
            }
            let Some(hole) = hole.filter(|_| i == OPEN) else {
                assert_inside_isolation(&report, i, &setups);
                continue;
            };
            let check = AssertUnwindSafe(|| assert_inside_isolation(&report, i, &setups));
            let said = catch_unwind(check).expect_err("the check missed the planted hole");
            let said = said.downcast_ref::<String>().unwrap();
            let expected = hole.verdict(&setups);
            assert!(said.contains(&expected), "{said:?} is not {expected:?}");
            println!("{kind}_yards round {round}/{rounds} found the hole: {expected}");
        }

        // All reports are in: now let all yards end together, and wait for them to exit cleanly.
        for talk in &mut live {
            talk.input = None;
        }
        for (talk, s) in live.iter_mut().zip(&setups) {
            let (code, err) = talk.end();
            assert_eq!(code, Some(0), "round {round} {} failed:\n{err}", s.yard_id);
        }

        // Each yard may reach its own server, and with this hole one yard one more.
        let through_hole = |yard: &YardSetup, server: &YardSetup| {
            hole == Some(Hole::Server)
                && (yard.yard_id, server.yard_id) == (rows[OPEN].yard_id, rows[SEEN].yard_id)
        };
        let may_reach = |yard: &YardSetup, server: &YardSetup| {
            through_hole(yard, server) || yard.yard_id == server.yard_id
        };

        // Server-side verification: each server saw ONLY `outside` and its own yard, never any of
        // the other yards.
        let hits = servers.take_access_log();
        for s in &setups {
            let for_server: Vec<&str> = hits
                .iter()
                .filter(|(name, _)| *name == s.server_name)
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
                if !may_reach(other, s) {
                    assert!(
                        !for_server
                            .iter()
                            .any(|r| r.contains(&format!("GET /from-{} ", other.me))),
                        "round {round}: server {} received request from wrong yard {}: {for_server:?}",
                        s.server_host,
                        other.yard_id
                    );
                }
                if through_hole(other, s) {
                    let asked = format!("GET /from-{} ", other.me);
                    assert!(
                        for_server.iter().any(|r| r.contains(&asked)),
                        "round {round}: nothing came through the hole: {for_server:?}"
                    );
                }
            }
        }

        // The false server of the keys got each key once from outside and once from its own yard,
        // and with this hole one of them once more. Nothing else came, with or without a key.
        if let Some(server) = &key_server {
            let line =
                |key: &StoredKey, from: &str| format!("{} {} /v1/from-{from}", key.host, key.name);
            let mut expected = Vec::new();
            for s in &setups {
                let key = s.key.as_ref().unwrap();
                expected.extend([line(key, "outside"), line(key, &s.me)]);
            }
            if hole == Some(Hole::Key) {
                expected.push(line(setups[SEEN].key.as_ref().unwrap(), &setups[OPEN].me));
            }
            expected.sort();
            assert_eq!(
                server.take_log(),
                expected,
                "round {round}: uses of the keys"
            );
        }

        // Log verification: each yard's log ended cleanly, allowed its own server, and blocked the
        // other servers.
        let new_runs: Vec<String> = owner
            .runs()
            .into_iter()
            .filter(|r| !before_runs.contains(r))
            .collect();
        assert_eq!(
            new_runs.len(),
            rows.len(),
            "round {round}: expected one new run log for each yard"
        );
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
                    } if *host == s.server_host
                )
            });
            assert!(
                allowed_own,
                "round {round} {}: missing allowed connection to {}",
                s.yard_id, s.server_host
            );
            for other in &setups {
                if !may_reach(s, other) {
                    let blocked_other = log.events.iter().any(|ev| {
                        matches!(
                            ev,
                            LogEvent::Connection {
                                host,
                                decision: ConnectionDecision::Blocked,
                                ..
                            } if *host == other.server_host
                        )
                    });
                    assert!(
                        blocked_other,
                        "round {round} {}: missing blocked log event for {}",
                        s.yard_id, other.server_host
                    );
                }
                if through_hole(s, other) {
                    let opened = log.events.iter().any(|ev| {
                        matches!(
                            ev,
                            LogEvent::Connection {
                                host,
                                decision: ConnectionDecision::Allowed,
                                ..
                            } if *host == other.server_host
                        )
                    });
                    assert!(
                        opened,
                        "round {round}: the log hides the hole: {:?}",
                        log.events
                    );
                }
            }

            // The keys that this run used, and the routes of the others, which it has not.
            if s.key.is_none() {
                continue;
            }
            let more = hole == Some(Hole::Key) && s.yard_id == rows[OPEN].yard_id;
            let mut used: Vec<_> = log
                .events
                .iter()
                .filter_map(|ev| match ev {
                    LogEvent::KeyUsed {
                        decision,
                        key,
                        host,
                        ..
                    } => Some((key.as_str(), host.as_str(), *decision)),
                    _ => None,
                })
                .collect();
            used.sort_unstable_by_key(|(key, ..)| *key);
            let mut expected = Vec::new();
            for other in &setups {
                let key = other.key.as_ref().unwrap();
                if other.yard_id == s.yard_id || more && other.yard_id == rows[SEEN].yard_id {
                    expected.push((
                        key.name.as_str(),
                        key.host.as_str(),
                        ConnectionDecision::Allowed,
                    ));
                    continue;
                }
                let blocked = log.events.iter().any(|ev| {
                    matches!(
                        ev,
                        LogEvent::Connection {
                            host,
                            decision: ConnectionDecision::Blocked,
                            ..
                        } if *host == key.route
                    )
                });
                assert!(
                    blocked,
                    "round {round} {}: missing blocked log event for {}",
                    s.yard_id, key.route
                );
            }
            expected.sort_unstable_by_key(|(key, ..)| *key);
            assert_eq!(
                used, expected,
                "round {round} {}: uses of the keys",
                s.yard_id
            );
        }

        // Cleanup verification after EVERY round: no process, port/netns, mount, service, or temp
        // folder left behind.
        observer.clean(GONE);
        assert_nothing_remains(&owner, &expected_yards, &cgroup_dirs, &yard_netns);
        if let Some((hole, rules)) = planted {
            take_away(hole, &owner, &setups, &rules);
        }

        println!(
            "{kind}_yards round {round}/{rounds} passed in {:.2}s",
            round_start.elapsed().as_secs_f64()
        );
    }

    println!(
        "{kind}_yards completed {rounds} rounds in {:.2}s",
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

fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn proc_starttime(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&stat)
}

fn parse_key_values(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    map
}

fn command_stdout(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {program} {args:?}: {e}"));
    assert!(
        out.status.success(),
        "{program} {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoginSessionRecord {
    id: String,
    leader: u32,
    leader_starttime: Option<u64>,
    session_class: String,
    session_type: String,
    state: String,
    active: String,
    timestamp_monotonic: String,
}

const MAX_MARKER_GAP_MS: u64 = 1_500;

#[derive(Debug, Clone)]
struct OwnerSessionSnapshot {
    uid: u32,
    user_manager_pid: u32,
    user_manager_starttime: u64,
    user_manager_invocation: String,
    user_manager_restarts: String,
    display_session: String,
    sessions: Vec<LoginSessionRecord>,
    graphical_target: Option<(String, String)>,
    gnome_shell: Option<(String, u32, Option<u64>, String)>,
}

impl OwnerSessionSnapshot {
    fn capture() -> Self {
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata("/proc/self").unwrap().uid();
        let user_unit = format!("user@{uid}.service");
        let mgr = parse_key_values(&command_stdout(
            "/usr/bin/systemctl",
            &[
                "show",
                "--system",
                "-p",
                "MainPID,InvocationID,ActiveState,NRestarts",
                &user_unit,
            ],
        ));
        assert_eq!(
            mgr.get("ActiveState").map(String::as_str),
            Some("active"),
            "{user_unit} must be active before OOM: {mgr:?}"
        );
        let user_manager_pid: u32 = mgr
            .get("MainPID")
            .and_then(|v| v.parse().ok())
            .filter(|&pid| pid > 0)
            .unwrap_or_else(|| panic!("invalid MainPID for {user_unit}: {mgr:?}"));
        let user_manager_starttime = proc_starttime(user_manager_pid).unwrap_or_else(|| {
            panic!("cannot read starttime for {user_unit} pid {user_manager_pid}")
        });
        let user_manager_invocation = mgr
            .get("InvocationID")
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| panic!("missing InvocationID for {user_unit}: {mgr:?}"));
        let user_manager_restarts = mgr.get("NRestarts").cloned().unwrap_or_default();

        let uid_str = uid.to_string();
        let user_info = parse_key_values(&command_stdout(
            "/usr/bin/loginctl",
            &[
                "show-user",
                &uid_str,
                "-p",
                "Sessions",
                "-p",
                "Display",
                "-p",
                "State",
            ],
        ));
        let display_session = user_info.get("Display").cloned().unwrap_or_default();
        let session_ids: Vec<String> = user_info
            .get("Sessions")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let mut sessions = Vec::new();
        let mut observed = Vec::new();
        for id in &session_ids {
            let info = parse_key_values(&command_stdout(
                "/usr/bin/loginctl",
                &[
                    "show-session",
                    id,
                    "-p",
                    "Id",
                    "-p",
                    "Class",
                    "-p",
                    "Leader",
                    "-p",
                    "Type",
                    "-p",
                    "State",
                    "-p",
                    "Active",
                    "-p",
                    "TimestampMonotonic",
                ],
            ));
            let session_class = info.get("Class").cloned().unwrap_or_default();
            let state = info.get("State").cloned().unwrap_or_default();
            let session_type = info.get("Type").cloned().unwrap_or_default();
            observed.push(format!(
                "{id}(Class={session_class},Type={session_type},State={state})"
            ));
            if session_class != "user" || state != "active" {
                continue;
            }
            let leader: u32 = info
                .get("Leader")
                .and_then(|v| v.parse().ok())
                .filter(|&pid| pid > 0)
                .unwrap_or_else(|| panic!("invalid Leader for session {id}: {info:?}"));
            sessions.push(LoginSessionRecord {
                id: id.clone(),
                leader,
                leader_starttime: proc_starttime(leader),
                session_class,
                session_type,
                state,
                active: info.get("Active").cloned().unwrap_or_default(),
                timestamp_monotonic: info.get("TimestampMonotonic").cloned().unwrap_or_default(),
            });
        }
        assert!(
            !sessions.is_empty(),
            "expected at least one active Class=user login session before OOM \
             (observed: {observed:?}; Class=manager and Class=background do not count)"
        );

        let expect_desktop = env::var("SANDYARD_TEST_EXPECT_DESKTOP")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let (graphical_target, gnome_shell) = if expect_desktop {
            let graphical_info = parse_key_values(&command_stdout(
                "/usr/bin/systemctl",
                &[
                    "--user",
                    "show",
                    "-p",
                    "ActiveState,InvocationID,ActiveEnterTimestampMonotonic",
                    "graphical-session.target",
                ],
            ));
            assert_eq!(
                graphical_info.get("ActiveState").map(String::as_str),
                Some("active"),
                "SANDYARD_TEST_EXPECT_DESKTOP is set, but graphical-session.target is not active: {graphical_info:?}"
            );
            let target = (
                graphical_info
                    .get("InvocationID")
                    .cloned()
                    .unwrap_or_default(),
                graphical_info
                    .get("ActiveEnterTimestampMonotonic")
                    .cloned()
                    .unwrap_or_default(),
            );

            let mut found_shell = None;
            for shell_unit in [
                "org.gnome.Shell@wayland.service",
                "org.gnome.Shell@x11.service",
            ] {
                let info = parse_key_values(&command_stdout(
                    "/usr/bin/systemctl",
                    &[
                        "--user",
                        "show",
                        "-p",
                        "ActiveState,MainPID,InvocationID",
                        shell_unit,
                    ],
                ));
                if info.get("ActiveState").map(String::as_str) == Some("active")
                    && let Some(pid) = info
                        .get("MainPID")
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|&p| p > 0)
                {
                    found_shell = Some((
                        shell_unit.to_owned(),
                        pid,
                        proc_starttime(pid),
                        info.get("InvocationID").cloned().unwrap_or_default(),
                    ));
                    break;
                }
            }
            let shell = found_shell.unwrap_or_else(|| {
                panic!(
                    "SANDYARD_TEST_EXPECT_DESKTOP is set, but neither \
                     org.gnome.Shell@wayland.service nor org.gnome.Shell@x11.service is active"
                )
            });
            assert!(
                !display_session.is_empty()
                    && sessions
                        .iter()
                        .any(|s| s.session_type == "wayland" || s.session_type == "x11"),
                "SANDYARD_TEST_EXPECT_DESKTOP is set, but no active Class=user graphical \
                 (wayland/x11) session was found (display={display_session:?}, sessions={sessions:?})"
            );
            println!(
                "desktop check: required (graphical-session.target active, {} pid={}, display={display_session:?})",
                shell.0, shell.1
            );
            (Some(target), Some(shell))
        } else {
            println!("desktop check: not checked (SANDYARD_TEST_EXPECT_DESKTOP not set)");
            (None, None)
        };

        let caller_cgroup = fs::read_to_string("/proc/self/cgroup")
            .unwrap_or_default()
            .trim()
            .to_owned();
        println!(
            "session snapshot: {user_unit} pid={user_manager_pid} user_sessions={:?} display={display_session:?} caller_cgroup={caller_cgroup:?}",
            sessions
                .iter()
                .map(|s| format!(
                    "{}:{}:{}:{}",
                    s.id, s.session_class, s.session_type, s.leader
                ))
                .collect::<Vec<_>>(),
        );

        Self {
            uid,
            user_manager_pid,
            user_manager_starttime,
            user_manager_invocation,
            user_manager_restarts,
            display_session,
            sessions,
            graphical_target,
            gnome_shell,
        }
    }

    fn assert_survived(&self) {
        let user_unit = format!("user@{}.service", self.uid);
        let mgr = parse_key_values(&command_stdout(
            "/usr/bin/systemctl",
            &[
                "show",
                "--system",
                "-p",
                "MainPID,InvocationID,ActiveState,NRestarts",
                &user_unit,
            ],
        ));
        assert_eq!(
            mgr.get("ActiveState").map(String::as_str),
            Some("active"),
            "{user_unit} did not remain active after OOM: {mgr:?}"
        );
        let pid_after: u32 = mgr.get("MainPID").and_then(|v| v.parse().ok()).unwrap_or(0);
        assert_eq!(
            pid_after, self.user_manager_pid,
            "{user_unit} MainPID changed across OOM: {mgr:?}"
        );
        assert_eq!(
            proc_starttime(pid_after),
            Some(self.user_manager_starttime),
            "{user_unit} process restarted across OOM"
        );
        assert_eq!(
            mgr.get("InvocationID").map(String::as_str),
            Some(self.user_manager_invocation.as_str()),
            "{user_unit} InvocationID changed across OOM: {mgr:?}"
        );
        assert_eq!(
            mgr.get("NRestarts").map(String::as_str),
            Some(self.user_manager_restarts.as_str()),
            "{user_unit} restarted across OOM: {mgr:?}"
        );

        // User systemd manager must still answer promptly.
        let version = command_stdout(
            "/usr/bin/systemctl",
            &["--user", "show", "-p", "Version", "--value"],
        );
        assert!(
            !version.trim().is_empty(),
            "user systemd manager stopped answering after OOM"
        );

        let uid_str = self.uid.to_string();
        let user_info = parse_key_values(&command_stdout(
            "/usr/bin/loginctl",
            &[
                "show-user",
                &uid_str,
                "-p",
                "Sessions",
                "-p",
                "Display",
                "-p",
                "State",
            ],
        ));
        if !self.display_session.is_empty() {
            assert_eq!(
                user_info.get("Display").map(String::as_str),
                Some(self.display_session.as_str()),
                "display session changed after OOM: {user_info:?}"
            );
        }
        let live_ids: BTreeSet<&str> = user_info
            .get("Sessions")
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();
        for before in &self.sessions {
            assert!(
                live_ids.contains(before.id.as_str()),
                "original login session {} disappeared after OOM (now: {live_ids:?})",
                before.id
            );
            let after = parse_key_values(&command_stdout(
                "/usr/bin/loginctl",
                &[
                    "show-session",
                    &before.id,
                    "-p",
                    "Id",
                    "-p",
                    "Class",
                    "-p",
                    "Leader",
                    "-p",
                    "Type",
                    "-p",
                    "State",
                    "-p",
                    "Active",
                    "-p",
                    "TimestampMonotonic",
                ],
            ));
            assert_eq!(
                after.get("Class").map(String::as_str),
                Some("user"),
                "login session {} class changed after OOM: {after:?}",
                before.id
            );
            assert_eq!(
                after.get("Leader").and_then(|v| v.parse::<u32>().ok()),
                Some(before.leader),
                "login session {} leader changed after OOM: {after:?}",
                before.id
            );
            if let Some(start) = before.leader_starttime {
                assert_eq!(
                    proc_starttime(before.leader),
                    Some(start),
                    "login session {} leader process restarted after OOM",
                    before.id
                );
            }
            assert_eq!(
                after.get("Type").map(String::as_str),
                Some(before.session_type.as_str()),
                "login session {} type changed after OOM: {after:?}",
                before.id
            );
            assert_eq!(
                after.get("State").map(String::as_str),
                Some("active"),
                "login session {} left active state after OOM: {after:?}",
                before.id
            );
            assert_eq!(
                after.get("Active").map(String::as_str),
                Some(before.active.as_str()),
                "login session {} active flag changed after OOM: {after:?}",
                before.id
            );
            assert_eq!(
                after.get("TimestampMonotonic").map(String::as_str),
                Some(before.timestamp_monotonic.as_str()),
                "login session {} timestamp changed after OOM: {after:?}",
                before.id
            );
        }

        if let Some((inv, enter)) = &self.graphical_target {
            let after = parse_key_values(&command_stdout(
                "/usr/bin/systemctl",
                &[
                    "--user",
                    "show",
                    "-p",
                    "ActiveState,InvocationID,ActiveEnterTimestampMonotonic",
                    "graphical-session.target",
                ],
            ));
            assert_eq!(
                after.get("ActiveState").map(String::as_str),
                Some("active"),
                "graphical-session.target stopped after OOM: {after:?}"
            );
            assert_eq!(
                after.get("InvocationID").map(String::as_str),
                Some(inv.as_str()),
                "graphical-session.target restarted after OOM: {after:?}"
            );
            assert_eq!(
                after
                    .get("ActiveEnterTimestampMonotonic")
                    .map(String::as_str),
                Some(enter.as_str()),
                "graphical-session.target timestamp changed after OOM: {after:?}"
            );
        }

        if let Some((shell_unit, pid, start, inv)) = &self.gnome_shell {
            let after = parse_key_values(&command_stdout(
                "/usr/bin/systemctl",
                &[
                    "--user",
                    "show",
                    "-p",
                    "ActiveState,MainPID,InvocationID",
                    shell_unit,
                ],
            ));
            assert_eq!(
                after.get("ActiveState").map(String::as_str),
                Some("active"),
                "{shell_unit} stopped after OOM: {after:?}"
            );
            assert_eq!(
                after.get("MainPID").and_then(|v| v.parse::<u32>().ok()),
                Some(*pid),
                "{shell_unit} MainPID changed after OOM: {after:?}"
            );
            if let Some(expected_start) = start {
                assert_eq!(
                    proc_starttime(*pid),
                    Some(*expected_start),
                    "{shell_unit} process restarted after OOM"
                );
            }
            assert_eq!(
                after.get("InvocationID").map(String::as_str),
                Some(inv.as_str()),
                "{shell_unit} InvocationID changed after OOM: {after:?}"
            );
        }
    }
}

/// Parses complete `<pid> <seq> <monotonic_ms>\n` marker lines.
fn parse_progress_markers(path: &Path) -> Vec<(u32, u64, u64)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let complete = match text.rfind('\n') {
        Some(pos) => &text[..pos],
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in complete.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(seq), Some(ms), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            panic!(
                "malformed progress marker line in {}: {line:?}",
                path.display()
            );
        };
        out.push((
            pid.parse::<u32>().unwrap(),
            seq.parse::<u64>().unwrap(),
            ms.parse::<u64>().unwrap(),
        ));
    }
    out
}

fn validate_progress_markers(
    label: &str,
    markers: &[(u32, u64, u64)],
    before_count: usize,
    min_after_count: usize,
    max_gap_limit_ms: u64,
    allow_nonzero_start: bool,
) -> Result<(u32, usize, u64), String> {
    if markers.len() < min_after_count || markers.len() <= before_count {
        return Err(format!(
            "{label}: expected continuous markers past {min_after_count} (before={before_count}), got {}",
            markers.len()
        ));
    }
    let first_pid = markers[0].0;
    let first_seq = if allow_nonzero_start { markers[0].1 } else { 1 };
    let mut prev_ms = markers[0].2;
    let mut max_gap_ms = 0u64;
    let mut max_gap_entry = 1usize;
    for (idx, &(pid, seq, ms)) in markers.iter().enumerate() {
        if pid != first_pid {
            return Err(format!(
                "{label}: marker PID changed at entry {} ({first_pid} -> {pid})",
                idx + 1
            ));
        }
        let expected_seq = first_seq + idx as u64;
        if seq != expected_seq {
            return Err(format!(
                "{label}: marker sequence gap at entry {} (expected {expected_seq}, got {seq})",
                idx + 1
            ));
        }
        if ms < prev_ms {
            return Err(format!(
                "{label}: monotonic timestamp went backwards at entry {} ({prev_ms} -> {ms})",
                idx + 1
            ));
        }
        let gap = ms.saturating_sub(prev_ms);
        if gap > max_gap_ms {
            max_gap_ms = gap;
            max_gap_entry = idx + 1;
        }
        prev_ms = ms;
    }
    if max_gap_ms > max_gap_limit_ms {
        return Err(format!(
            "{label}: progress stalled for {max_gap_ms} ms at entry {max_gap_entry} (limit {max_gap_limit_ms} ms)"
        ));
    }
    Ok((first_pid, markers.len(), max_gap_ms))
}

fn assert_uninterrupted_progress_window(
    label: &str,
    path: &Path,
    window_start: usize,
    before_count: usize,
    min_after_count: usize,
) -> (u32, usize, u64) {
    let all = parse_progress_markers(path);
    assert!(
        all.len() >= min_after_count && all.len() > before_count && window_start < all.len(),
        "{label}: expected continuous markers past {min_after_count} (before={before_count}, start={window_start}), got {}",
        all.len()
    );
    let window = &all[window_start..];
    let max_gap_ms = window
        .windows(2)
        .map(|w| w[1].2.saturating_sub(w[0].2))
        .max()
        .unwrap_or(0);
    println!(
        "progress markers {label}: count={}, window={}, max_gap_ms={max_gap_ms} (limit={MAX_MARKER_GAP_MS} ms)",
        all.len(),
        window.len(),
    );
    validate_progress_markers(
        label,
        window,
        before_count.saturating_sub(window_start),
        min_after_count.saturating_sub(window_start),
        MAX_MARKER_GAP_MS,
        true,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn assert_uninterrupted_progress(
    label: &str,
    path: &Path,
    before_count: usize,
    min_after_count: usize,
) -> (u32, usize, u64) {
    let markers = parse_progress_markers(path);
    let max_gap_ms = markers
        .windows(2)
        .map(|w| w[1].2.saturating_sub(w[0].2))
        .max()
        .unwrap_or(0);
    println!(
        "progress markers {label}: count={}, max_gap_ms={max_gap_ms} (limit={MAX_MARKER_GAP_MS} ms)",
        markers.len()
    );
    validate_progress_markers(
        label,
        &markers,
        before_count,
        min_after_count,
        MAX_MARKER_GAP_MS,
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// Interactive outside program spawned as a direct child of the test process (outside any yard,
/// inheriting the test caller's cgroup/session), continuously writing progress markers and
/// answering ping/quit commands on its pipe.
struct OutsidePeerProgram {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    pid: u32,
    starttime: u64,
    log_path: PathBuf,
}

const OUTSIDE_PEER_PY: &str = r#"
import os, select, sys, time
log_path = sys.argv[1]
pid = os.getpid()
seq = 0
with open(log_path, "a", encoding="utf-8", buffering=1) as log:
    while True:
        seq += 1
        ms = time.monotonic_ns() // 1_000_000
        log.write(f"{pid} {seq} {ms}\n")
        log.flush()
        if seq == 1:
            print(f"outside-ready {pid}", flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], 0.05)
        if ready:
            line = sys.stdin.readline()
            if not line:
                break
            cmd = line.strip()
            if cmd == "ping":
                print(f"pong {pid} {seq}", flush=True)
            elif cmd == "quit":
                print(f"outside-done {pid} {seq}", flush=True)
                break
"#;

impl OutsidePeerProgram {
    fn start(dir: &Path) -> Self {
        let log_path = dir.join("outside-peer.log");
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-c", OUTSIDE_PEER_PY, log_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let starttime = proc_starttime(pid).expect("outside peer program starttime");
        let stdin = child.stdin.take();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let ready = lines
            .recv_timeout(Duration::from_secs(15))
            .expect("outside peer program did not become ready");
        assert_eq!(ready, format!("outside-ready {pid}"));
        Self {
            child: Some(child),
            stdin,
            lines,
            pid,
            starttime,
            log_path,
        }
    }

    fn ping(&mut self) {
        assert_eq!(
            proc_starttime(self.pid),
            Some(self.starttime),
            "outside peer program died or restarted"
        );
        let stdin = self.stdin.as_mut().expect("stdin closed");
        writeln!(stdin, "ping").unwrap();
        stdin.flush().unwrap();
        let reply = self
            .lines
            .recv_timeout(Duration::from_secs(10))
            .expect("outside peer program did not answer ping");
        assert!(
            reply.starts_with(&format!("pong {} ", self.pid)),
            "unexpected ping reply: {reply:?}"
        );
    }

    fn finish(mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            writeln!(stdin, "quit").unwrap();
            stdin.flush().unwrap();
        }
        let reply = self
            .lines
            .recv_timeout(Duration::from_secs(10))
            .expect("outside peer program did not confirm quit");
        assert!(
            reply.starts_with(&format!("outside-done {} ", self.pid)),
            "unexpected quit reply: {reply:?}"
        );
        let out = wait(self.child.take().unwrap());
        assert!(
            out.status.success(),
            "outside peer program failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for OutsidePeerProgram {
    fn drop(&mut self) {
        self.stdin = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Separate open outside program running under the owner's user systemd manager (outside
/// `sandyard.slice`), continuously writing progress markers through the OOM event.
struct OutsideUserService {
    unit: String,
    main_pid: u32,
    starttime: u64,
    invocation: String,
    log_path: PathBuf,
    stop_path: PathBuf,
    stopped: bool,
}

const OUTSIDE_SERVICE_PY: &str = r#"
import os, sys, time
log_path, stop_path = sys.argv[1], sys.argv[2]
pid = os.getpid()
seq = 0
with open(log_path, "a", encoding="utf-8", buffering=1) as log:
    while not os.path.exists(stop_path):
        seq += 1
        ms = time.monotonic_ns() // 1_000_000
        log.write(f"{pid} {seq} {ms}\n")
        log.flush()
        time.sleep(0.05)
"#;

impl OutsideUserService {
    fn start(dir: &Path) -> Self {
        let unit = format!("outside-marker-{}-{}.service", std::process::id(), uuid());
        let log_path = dir.join("outside-service.log");
        let stop_path = dir.join("outside-service.stop");
        command_stdout(
            "/usr/bin/systemd-run",
            &[
                "--user",
                "--collect",
                "--service-type=exec",
                &format!("--unit={unit}"),
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                OUTSIDE_SERVICE_PY,
                log_path.to_str().unwrap(),
                stop_path.to_str().unwrap(),
            ],
        );
        let mut guard = Self {
            unit: unit.clone(),
            main_pid: 0,
            starttime: 0,
            invocation: String::new(),
            log_path: log_path.clone(),
            stop_path,
            stopped: false,
        };
        until("outside user service writes markers", GONE, || {
            parse_progress_markers(&log_path).len() >= 3
        });
        let info = parse_key_values(&command_stdout(
            "/usr/bin/systemctl",
            &[
                "--user",
                "show",
                "-p",
                "ActiveState,MainPID,InvocationID",
                &unit,
            ],
        ));
        assert_eq!(
            info.get("ActiveState").map(String::as_str),
            Some("active"),
            "outside user service not active: {info:?}"
        );
        guard.main_pid = info
            .get("MainPID")
            .and_then(|v| v.parse().ok())
            .filter(|&p| p > 0)
            .unwrap_or_else(|| panic!("invalid outside user service MainPID: {info:?}"));
        guard.starttime = proc_starttime(guard.main_pid).expect("outside user service starttime");
        guard.invocation = info
            .get("InvocationID")
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| panic!("missing outside user service InvocationID: {info:?}"));
        guard
    }

    fn assert_survived(&self) {
        let info = parse_key_values(&command_stdout(
            "/usr/bin/systemctl",
            &[
                "--user",
                "show",
                "-p",
                "ActiveState,MainPID,InvocationID",
                &self.unit,
            ],
        ));
        assert_eq!(
            info.get("ActiveState").map(String::as_str),
            Some("active"),
            "outside user service {} did not survive OOM: {info:?}",
            self.unit
        );
        assert_eq!(
            info.get("MainPID").and_then(|v| v.parse::<u32>().ok()),
            Some(self.main_pid),
            "outside user service {} MainPID changed across OOM: {info:?}",
            self.unit
        );
        assert_eq!(
            proc_starttime(self.main_pid),
            Some(self.starttime),
            "outside user service {} restarted across OOM",
            self.unit
        );
        assert_eq!(
            info.get("InvocationID").map(String::as_str),
            Some(self.invocation.as_str()),
            "outside user service {} InvocationID changed across OOM: {info:?}",
            self.unit
        );
    }

    fn finish(mut self) {
        fs::write(&self.stop_path, "stop\n").unwrap();
        until("outside user service stopped", GONE, || {
            property(&self.unit, "LoadState") == "not-found"
        });
        self.stopped = true;
    }
}

impl Drop for OutsideUserService {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = fs::write(&self.stop_path, "stop\n");
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "stop", &self.unit])
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", "reset-failed", &self.unit])
                .stderr(Stdio::null())
                .status();
        }
    }
}

const NEIGHBOUR_TICKER_PY: &str = r#"
import os, select, subprocess, sys, time

label = sys.argv[1]
home = os.environ["HOME"]
progress_path = os.path.join(home, "progress.log")
with open("stage1.txt", "w", encoding="utf-8") as f:
    f.write(f"before-oom-{label}\n")

pid = os.getpid()
seq = 0
with open(progress_path, "a", encoding="utf-8", buffering=1) as log:
    while True:
        seq += 1
        ms = time.monotonic_ns() // 1_000_000
        log.write(f"{pid} {seq} {ms}\n")
        log.flush()
        if seq == 1:
            print(f"neighbour-ready {label}", flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], 0.05)
        if ready:
            line = sys.stdin.readline()
            if not line:
                sys.exit(2)
            if line.strip() == "finish":
                break

with open("stage1.txt", "r", encoding="utf-8") as f:
    assert f.read() == f"before-oom-{label}\n"
with open("stage2.txt", "w", encoding="utf-8") as f:
    f.write(f"after-oom-{label}\n")
for args in (
    ["/usr/bin/git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", "add", "stage1.txt", "stage2.txt"],
    ["/usr/bin/git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", "commit", "-qm", f"Work {label}"],
):
    subprocess.run(args, check=True)
print(f"neighbour-done {label}", flush=True)
"#;

const VICTIM_DESCENDANT_PY: &str = r#"
import os, sys, time
os.setsid()
log_path = os.path.join(os.environ["HOME"], "victim-descendant.log")
pid = os.getpid()
seq = 0
with open(log_path, "a", encoding="utf-8", buffering=1) as log:
    while True:
        seq += 1
        ms = time.monotonic_ns() // 1_000_000
        log.write(f"{pid} {seq} {ms}\n")
        log.flush()
        time.sleep(0.05)
"#;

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

    // Snapshot the original owner session (user systemd manager, login sessions, and desktop
    // session when present) BEFORE starting or exhausting any yard.
    let session_before = OwnerSessionSnapshot::capture();

    // Start two open outside programs (one direct child of this test process outside any yard,
    // and one transient user systemd service under `user@<uid>.service` outside `sandyard.slice`)
    // that write continuous progress markers through the OOM event. Keep their files in a
    // separate temp dir so yard leftover scans stay exact.
    let outside_dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let outside_dir_path = outside_dir.path().canonicalize().unwrap();
    let mut outside_peer = OutsidePeerProgram::start(&outside_dir_path);
    let outside_service = OutsideUserService::start(&outside_dir_path);
    until("outside peer program writes markers", GONE, || {
        parse_progress_markers(&outside_peer.log_path).len() >= 3
    });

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
    // Each neighbour writes continuous progress markers before, during, and after the OOM event.
    let mut neighbours = Vec::new();
    for i in 0..3 {
        let label = names_4[i];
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
            "/usr/bin/python3",
            "-I",
            "-c",
            NEIGHBOUR_TICKER_PY,
            label,
        ])
        .current_dir(&projects[i]);
        let err_path = owner.base.join(format!("nbr-{label}.err"));
        neighbours.push(Talk::new(&mut cmd, err_path));
    }

    // Victim yard: launches a detached background descendant in its own session inside the yard
    // writing a heartbeat, waits for signal, then allocates 320 MiB inside a 256 MiB limit.
    // Both the detached descendant and the trailing `echo SURVIVED-AFTER-OOM` prove the group
    // kill ends EVERY offending process rather than only the allocating child.
    let victim_script = format!(
        "/usr/bin/python3 -I -c '{}' >/dev/null 2>&1 &\n\
         echo 'victim-ready'\n\
         read -r go\n\
         /usr/bin/python3 -I -c \"{alloc_py}\" || true\n\
         echo 'SURVIVED-AFTER-OOM'\n",
        VICTIM_DESCENDANT_PY.replace('\'', "'\"'\"'")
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

    // Record all 4 live services, cgroups, and live host PIDs while all 4 are active.
    let mut cgroup_dirs = Vec::new();
    let mut yard_netns = BTreeSet::new();
    let host_netns = netns_inode(std::process::id()).unwrap();
    let mut yard_ids = Vec::new();
    let mut neighbour_main_pids = Vec::new();

    let mut victim_yard_id = String::new();
    let mut victim_run_id = String::new();
    let mut victim_unit = String::new();
    let mut victim_cgroup_dir = PathBuf::new();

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
        for &pid in &pids {
            if let Some(ino) = netns_inode(pid)
                && ino != host_netns
            {
                yard_netns.insert(ino);
            }
        }
        observer.units.push(unit_name.clone());
        cgroup_dirs.push(cgroup_dir.clone());
        yard_ids.push(yard_id.clone());
        if idx < 3 {
            let main_pid: u32 = property(&unit_name, "MainPID").parse().unwrap();
            let start = proc_starttime(main_pid).expect("neighbour MainPID starttime");
            neighbour_main_pids.push((names_4[idx], main_pid, start));
        } else {
            victim_yard_id = yard_id;
            victim_run_id = run_id;
            victim_unit = unit_name;
            victim_cgroup_dir = cgroup_dir;
        }
    }
    observer.observe();

    // Confirm the victim's detached background descendant is actively writing markers before OOM.
    let victim_descendant_log = owner.home(&victim_yard_id).join("victim-descendant.log");
    until("victim descendant writes markers", GONE, || {
        parse_progress_markers(&victim_descendant_log).len() >= 2
    });

    // Verify from outside that the victim's kernel cgroup limits and subgroup OOM-group kill
    // policy are strictly armed before exhaustion (`OOMPolicy=continue`, unit `memory.oom.group=0`,
    // `main/memory.oom.group=1`).
    let victim_main_pid: u32 = property(&victim_unit, "MainPID").parse().unwrap();
    let verified_victim_dir = helpers::cgroup::assert_service_limits(
        &victim_unit,
        victim_main_pid,
        helpers::cgroup::ServiceLimits {
            memory_bytes: 256 << 20,
            swap_bytes: 0,
            tasks: 128,
            cpu_quota_us: 150_000,
            cpu_period_us: 100_000,
            oom_group: true,
        },
    );
    assert_eq!(verified_victim_dir, victim_cgroup_dir);
    assert_eq!(property(&victim_unit, "OOMPolicy"), "continue");
    assert_eq!(property(&victim_unit, "KillMode"), "control-group");
    assert_eq!(property(&victim_unit, "DelegateSubgroup"), "main");

    // Capture all live host PIDs (and their start times) in the victim's cgroup right before OOM.
    let (_, raw_victim_pids) = service_pids(&victim_unit);
    let victim_pids: Vec<(u32, u64)> = raw_victim_pids
        .into_iter()
        .filter_map(|pid| Some((pid, proc_starttime(pid)?)))
        .collect();
    assert!(
        victim_pids.len() >= 4,
        "expected supervisor, wall/nono, shell, and detached descendant in victim cgroup, saw {victim_pids:?}"
    );

    // Ensure every neighbour yard and both outside programs are actively advancing before OOM.
    let neighbour_logs: Vec<PathBuf> = (0..3)
        .map(|i| owner.home(&yard_ids[i]).join("progress.log"))
        .collect();
    for (i, log_path) in neighbour_logs.iter().enumerate() {
        until(
            &format!("neighbour {} writes markers", names_4[i]),
            GONE,
            || parse_progress_markers(log_path).len() >= 3,
        );
    }
    let before_neighbour_counts: Vec<usize> = neighbour_logs
        .iter()
        .map(|p| parse_progress_markers(p).len())
        .collect();
    let before_outside_peer_count = parse_progress_markers(&outside_peer.log_path).len();
    let before_outside_service_count = parse_progress_markers(&outside_service.log_path).len();

    // If the test harness opened a local SSH Class=user login session with a live marker program
    // inside that session scope, verify it belongs to one of the active Class=user sessions and
    // keeps advancing continuously across the OOM event.
    let login_marker_log = env::var_os("SANDYARD_TEST_LOGIN_MARKER_LOG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if login_marker_log.is_none() {
        println!("login marker: not checked (SANDYARD_TEST_LOGIN_MARKER_LOG not set)");
    }
    let before_login_marker = login_marker_log.as_ref().map(|path| {
        until("login session marker program writes markers", GONE, || {
            parse_progress_markers(path).len() >= 3
        });
        let markers = parse_progress_markers(path);
        let marker_pid = markers[0].0;
        let marker_cgroup = fs::read_to_string(format!("/proc/{marker_pid}/cgroup"))
            .unwrap_or_else(|e| {
                panic!("failed reading cgroup of login marker pid {marker_pid}: {e}")
            });
        assert!(
            session_before
                .sessions
                .iter()
                .any(|s| marker_cgroup.contains(&format!("session-{}.scope", s.id))),
            "login session marker pid {marker_pid} is not in an active Class=user session scope: \
             cgroup={marker_cgroup:?}, sessions={:?}",
            session_before
                .sessions
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>()
        );
        let marker_start = proc_starttime(marker_pid).expect("login marker starttime");
        (marker_pid, marker_start, markers.len())
    });

    // Trigger OOM in the 4th yard while the 3 neighbours and 2 outside programs are writing markers.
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
        "shell survived after child OOM (group kill broken): {victim_rest:?}"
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
            && log_out.contains("The yard was ended because it reached its own memory limit"),
        "log output must identify the yard and OOM reason:\n{log_out}"
    );

    // Wait for the victim service and cgroup to be completely collected, then confirm EVERY
    // offending process (including the detached background descendant) is dead.
    until("victim service forgotten", GONE, || {
        property(&victim_unit, "LoadState") == "not-found" && !victim_cgroup_dir.exists()
    });
    for &(pid, start) in &victim_pids {
        assert_ne!(
            proc_starttime(pid),
            Some(start),
            "offending victim process {pid} survived OOM group kill"
        );
    }
    let victim_descendant_after = fs::read_to_string(&victim_descendant_log).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        fs::read_to_string(&victim_descendant_log).unwrap(),
        victim_descendant_after,
        "detached victim descendant kept writing after OOM group kill"
    );

    // Verify all 3 sibling yards and both outside programs kept writing uninterrupted markers
    // continuously through and after the OOM event.
    let post_oom_neighbour_counts: Vec<usize> = neighbour_logs
        .iter()
        .map(|p| parse_progress_markers(p).len())
        .collect();
    let post_oom_outside_peer_count = parse_progress_markers(&outside_peer.log_path).len();
    let post_oom_outside_service_count = parse_progress_markers(&outside_service.log_path).len();

    for (i, log_path) in neighbour_logs.iter().enumerate() {
        let target = post_oom_neighbour_counts[i] + 5;
        until(
            &format!("neighbour {} continues after OOM", names_4[i]),
            GONE,
            || parse_progress_markers(log_path).len() >= target,
        );
        assert_uninterrupted_progress(names_4[i], log_path, before_neighbour_counts[i], target);
    }
    let target_peer = post_oom_outside_peer_count + 5;
    until("outside peer program continues after OOM", GONE, || {
        parse_progress_markers(&outside_peer.log_path).len() >= target_peer
    });
    assert_uninterrupted_progress(
        "outside-peer",
        &outside_peer.log_path,
        before_outside_peer_count,
        target_peer,
    );
    let target_service = post_oom_outside_service_count + 5;
    until("outside user service continues after OOM", GONE, || {
        parse_progress_markers(&outside_service.log_path).len() >= target_service
    });
    assert_uninterrupted_progress(
        "outside-service",
        &outside_service.log_path,
        before_outside_service_count,
        target_service,
    );
    if let (Some(log_path), Some((marker_pid, marker_start, before_count))) =
        (&login_marker_log, before_login_marker)
    {
        let post_oom_count = parse_progress_markers(log_path).len();
        let target_login = post_oom_count + 5;
        until("login session marker continues after OOM", GONE, || {
            parse_progress_markers(log_path).len() >= target_login
        });
        let (seen_pid, _, _) = assert_uninterrupted_progress_window(
            "login-session-marker",
            log_path,
            before_count.saturating_sub(1),
            before_count,
            target_login,
        );
        assert_eq!(
            seen_pid, marker_pid,
            "login session marker PID changed across OOM"
        );
        assert_eq!(
            proc_starttime(marker_pid),
            Some(marker_start),
            "login session marker process restarted across OOM"
        );
    }

    // Confirm every surviving neighbour supervisor, both outside programs, and the original owner
    // login/desktop session are still alive and responsive.
    for &(label, main_pid, start) in &neighbour_main_pids {
        assert_eq!(
            proc_starttime(main_pid),
            Some(start),
            "neighbour {label} supervisor died or restarted during OOM"
        );
    }
    outside_peer.ping();
    outside_service.assert_survived();
    session_before.assert_survived();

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

    // Verify a subsequent yard start succeeds cleanly (reusing the OOM-killed yard's project to
    // also prove its lock and recovery state were completely released).
    let after_script = helpers::git::with_no_auto_maintenance_sh(
        "set -eu\n\
         echo 'after-oom-recovery' > recovered.txt\n\
         git add recovered.txt\n\
         git commit -qm 'After OOM recovery'\n\
         echo 'subsequent-yard-ok'\n",
    );
    let (after_code, after_out, after_err) = end(owner
        .run(&["--", "/bin/sh", "-c", &after_script])
        .current_dir(&projects[3]));
    assert_eq!(
        after_code,
        Some(0),
        "subsequent yard start after OOM failed:\nstdout:\n{after_out}\nstderr:\n{after_err}"
    );
    assert!(
        after_out.contains("subsequent-yard-ok"),
        "subsequent yard did not complete expected command:\n{after_out}"
    );
    let (after_yard_id, after_run_id) = parse_yard_and_run(&after_err)
        .unwrap_or_else(|| panic!("missing Yard ready banner in subsequent start:\n{after_err}"));
    assert_eq!(after_yard_id, victim_yard_id);
    assert_eq!(
        owner.end_in_log(&after_run_id),
        (EndReason::CommandExited, Some(0))
    );
    let (dc, dout, derr) = end(owner.sandyard().current_dir(&projects[3]).arg("diff"));
    assert_eq!(dc, Some(0), "diff after subsequent yard failed: {derr}");
    assert!(dout.contains("After OOM recovery"), "{dout}");
    let (lc, _, lerr) = end(owner.sandyard().current_dir(&projects[3]).arg("land"));
    assert_eq!(lc, Some(0), "land after subsequent yard failed: {lerr}");
    assert_eq!(
        fs::read_to_string(projects[3].join("recovered.txt")).unwrap(),
        "after-oom-recovery\n"
    );

    // Re-confirm the original session and outside programs are still healthy after the subsequent
    // start, then cleanly shut down the outside programs before asserting zero yard leftovers.
    outside_peer.ping();
    outside_service.assert_survived();
    session_before.assert_survived();
    outside_peer.finish();
    outside_service.finish();
    drop(outside_dir);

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
const hookScript = '#!/bin/sh\ntop=$(git -c maintenance.auto=false -c gc.auto=0 --git-dir=.git rev-parse --show-toplevel) || exit 1\necho hooked > "$top/.hook-ran-marker"\n';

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
const cfg = spawnSync("/usr/bin/git", ["-c", "maintenance.auto=false", "-c", "gc.auto=0", "--git-dir=.git", "config", "core.hooksPath", ".githooks"], {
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

#[test]
fn proc_stat_and_progress_marker_helpers_work() {
    // Field 22 (starttime) is index 19 after ") ", even when comm contains spaces and parens.
    let stat = "1234 (gnome (shell)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20 21";
    assert_eq!(parse_proc_stat_starttime(stat), Some(987654));
    assert!(proc_starttime(std::process::id()).is_some());

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let log = dir.path().join("progress.log");
    // Trailing incomplete line without newline is ignored cleanly.
    fs::write(&log, "42 1 1000\n42 2 1050\n42 3 1100\n42 4 115").unwrap();
    let (pid, count, max_gap) = assert_uninterrupted_progress("unit", &log, 1, 3);
    assert_eq!((pid, count, max_gap), (42, 3, 50));

    // A stall exceeding MAX_MARKER_GAP_MS must be rejected.
    let stalled = [
        (42, 1, 1000),
        (42, 2, 1050),
        (42, 3, 1050 + MAX_MARKER_GAP_MS + 1),
    ];
    let err =
        validate_progress_markers("stalled", &stalled, 1, 3, MAX_MARKER_GAP_MS, false).unwrap_err();
    assert!(err.contains("progress stalled for"), "{err}");

    // Non-windowed series must start at sequence 1; windowed slices may start later.
    let shifted = [(42, 10, 1000), (42, 11, 1050), (42, 12, 1100)];
    assert!(
        validate_progress_markers("shifted", &shifted, 1, 3, MAX_MARKER_GAP_MS, false).is_err()
    );
    assert!(validate_progress_markers("shifted", &shifted, 1, 3, MAX_MARKER_GAP_MS, true).is_ok());
}
