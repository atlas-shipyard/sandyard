//! Interactive terminal tests for `sandyard push on` prompts:
//! - multi-line pastes, split pastes, bracketed pastes, and overlong lines never leak to the next
//!   reader on the same pseudo-terminal;
//! - Ctrl-C, Ctrl-Z, and stop signals during a paste drain within the bound and restore terminal
//!   settings, directly and under a wrapper script;
//! - prompt answers never appear in refusal messages, stderr files, logs, or the data folder;
//! - only one whole line ending with Enter is accepted; Ctrl-D and terminal close store nothing;
//! - normal line editing (Backspace, Ctrl-U, Ctrl-W), UTF-8 and spaces in paths, single-line
//!   pastes with or without paste marks, Enter reuse, and waiting over a minute all keep working.

#[path = "helpers/git.rs"]
mod test_git;

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use sandyard::push::github::{load_app_key, load_scoped_app_record};
use sandyard::types::{REFUSAL_EXIT_CODE, SandyardPaths};

const MULTILINE_MSG: &str = "The answer had more than one line, so nothing was stored. The rest did not go to your shell. \
     If you pasted a private key, it is on your screen now: clear the screen, and make a new key at GitHub if the screen is recorded or shared.";
const PATH_ADVICE: &str = "Give the path of the key file, not the key.";
const CANCELLED_MSG: &str = "Cancelled. Nothing was stored.";
const BAD_APP_ID_MSG: &str = "A GitHub App ID is a positive whole number.";
const NEXT_MARKER: &[u8] = b"next-shell-reader-marker\n";

fn target_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).expect("create target");
    tempfile::tempdir_in(base).expect("create throwaway tempdir in target")
}

fn generate_throwaway_rsa_pem() -> Vec<u8> {
    let out = Command::new("/usr/bin/openssl")
        .env_clear()
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("run openssl genpkey");
    assert!(
        out.status.success(),
        "openssl genpkey failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn generate_tls_cert(dir: &Path, dns_name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_cert_path = dir.join("ca-cert.pem");
    let ca_key_path = dir.join("ca-key.pem");
    let csr_path = dir.join("leaf.csr");
    let leaf_cert_path = dir.join("leaf-cert.pem");
    let leaf_key_path = dir.join("leaf-key.pem");
    let ext_path = dir.join("leaf.ext");

    let ca_out = Command::new("/usr/bin/openssl")
        .env_clear()
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Sandyard Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-days",
            "1",
            "-keyout",
        ])
        .arg(&ca_key_path)
        .arg("-out")
        .arg(&ca_cert_path)
        .output()
        .expect("openssl CA");
    assert!(
        ca_out.status.success(),
        "{}",
        String::from_utf8_lossy(&ca_out.stderr)
    );

    let csr_out = Command::new("/usr/bin/openssl")
        .env_clear()
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={dns_name}"),
            "-keyout",
        ])
        .arg(&leaf_key_path)
        .arg("-out")
        .arg(&csr_path)
        .output()
        .expect("openssl CSR");
    assert!(
        csr_out.status.success(),
        "{}",
        String::from_utf8_lossy(&csr_out.stderr)
    );

    fs::write(
        &ext_path,
        format!(
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n\
             subjectAltName=DNS:{dns_name}\n"
        ),
    )
    .unwrap();

    let sign_out = Command::new("/usr/bin/openssl")
        .env_clear()
        .args(["x509", "-req", "-in"])
        .arg(&csr_path)
        .arg("-CA")
        .arg(&ca_cert_path)
        .arg("-CAkey")
        .arg(&ca_key_path)
        .arg("-CAcreateserial")
        .arg("-days")
        .arg("1")
        .arg("-extfile")
        .arg(&ext_path)
        .arg("-out")
        .arg(&leaf_cert_path)
        .output()
        .expect("openssl sign");
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let ca_pem = fs::read(&ca_cert_path).unwrap();
    let leaf_pem = fs::read(&leaf_cert_path).unwrap();
    let leaf_key = fs::read(&leaf_key_path).unwrap();
    for p in [
        &ca_cert_path,
        &ca_key_path,
        &csr_path,
        &leaf_cert_path,
        &leaf_key_path,
        &ext_path,
        &dir.join("ca-cert.srl"),
    ] {
        let _ = fs::remove_file(p);
    }
    (ca_pem, leaf_pem, leaf_key)
}

fn base64url_decode(s: &str) -> Vec<u8> {
    let val = |b: u8| -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("invalid base64url byte: {b}"),
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (u32::from(val(bytes[i])) << 18)
            | (u32::from(val(bytes[i + 1])) << 12)
            | (u32::from(val(bytes[i + 2])) << 6)
            | u32::from(val(bytes[i + 3]));
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let n = (u32::from(val(bytes[i])) << 18) | (u32::from(val(bytes[i + 1])) << 12);
        out.push((n >> 16) as u8);
    } else if rem == 3 {
        let n = (u32::from(val(bytes[i])) << 18)
            | (u32::from(val(bytes[i + 1])) << 12)
            | (u32::from(val(bytes[i + 2])) << 6);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
    }
    out
}

fn jwt_app_id(authorization: Option<&str>) -> u64 {
    let token = authorization.and_then(|a| a.strip_prefix("Bearer "));
    let claims = token
        .and_then(|t| t.split('.').nth(1))
        .map(base64url_decode);
    let claims: Value = claims.map_or(Value::Null, |c| serde_json::from_slice(&c).unwrap());
    claims["iss"].as_str().map_or(0, |iss| iss.parse().unwrap())
}

struct FakeGitHub {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    stopped: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl FakeGitHub {
    fn start(dir: &Path) -> Self {
        let (ca_pem, leaf_pem, key_pem) = generate_tls_cert(dir, "api.github.com");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&leaf_pem)
            .map(|c| c.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();

        #[allow(deprecated)]
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stopped);
        let last_repo = Arc::new(Mutex::new(String::new()));

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let mut tasks = Vec::new();
                while let Ok((tcp, _)) = listener.accept().await {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let acceptor = acceptor.clone();
                    let last_repo = Arc::clone(&last_repo);
                    tasks.push(tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            if buf.len() > 65_536 {
                                return;
                            }
                            let Ok(n @ 1..) = tls.read(&mut tmp).await else {
                                return;
                            };
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let Ok(head) = std::str::from_utf8(&buf[..header_end]) else {
                            return;
                        };
                        let mut lines = head.split("\r\n");
                        let Some(first) = lines.next() else {
                            return;
                        };
                        let mut parts = first.split_whitespace();
                        let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
                            return;
                        };
                        let mut content_len = 0usize;
                        let mut auth = None;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                let v = v.trim();
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.parse().unwrap_or(0);
                                } else if k.eq_ignore_ascii_case("authorization") {
                                    auth = Some(v.to_owned());
                                }
                            }
                        }
                        let mut body = buf[header_end + 4..].to_vec();
                        while body.len() < content_len {
                            let Ok(n @ 1..) = tls.read(&mut tmp).await else {
                                return;
                            };
                            body.extend_from_slice(&tmp[..n]);
                        }
                        body.truncate(content_len);
                        let app = jwt_app_id(auth.as_deref());
                        let (status, resp_body) = match (method, path) {
                            ("GET", p) if p.ends_with("/installation") => {
                                let name = p
                                    .trim_end_matches("/installation")
                                    .rsplit('/')
                                    .next()
                                    .unwrap();
                                *last_repo.lock().unwrap() = name.to_owned();
                                (
                                    200,
                                    serde_json::to_vec(&json!({"id": app * 10, "app_id": app}))
                                        .unwrap(),
                                )
                            }
                            ("GET", p) if p.contains("/rulesets?") => (
                                200,
                                serde_json::to_vec(&json!([{"id": 1, "target": "branch"}]))
                                    .unwrap(),
                            ),
                            ("GET", p) if p.contains("/rulesets/1") => (
                                200,
                                serde_json::to_vec(&json!({
                                    "id": 1,
                                    "name": "protect-main",
                                    "target": "branch",
                                    "enforcement": "active",
                                    "current_user_can_bypass": "never",
                                    "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                                    "rules": [{"type": "update"}]
                                }))
                                .unwrap(),
                            ),
                            ("GET", p) if p.contains("/rules/branches/main") => (
                                200,
                                serde_json::to_vec(
                                    &json!([{"type": "update", "ruleset_id": 1}]),
                                )
                                .unwrap(),
                            ),
                            ("GET", p) if p.starts_with("/repos/atlas-shipyard/") => (
                                200,
                                serde_json::to_vec(&json!({
                                    "id": 8100,
                                    "full_name": &p[7..],
                                    "default_branch": "main"
                                }))
                                .unwrap(),
                            ),
                            ("POST", p) if p.ends_with("/access_tokens") => {
                                let parsed: Value = serde_json::from_slice(&body).unwrap();
                                (
                                    201,
                                    serde_json::to_vec(&json!({
                                        "token": "scoped_app_tok",
                                        "expires_at": "2026-12-20T12:00:00Z",
                                        "repository_selection": "selected",
                                        "permissions": parsed["permissions"],
                                        "repositories": [{"id": 8100, "name": *last_repo.lock().unwrap()}]
                                    }))
                                    .unwrap(),
                                )
                            }
                            ("DELETE", "/installation/token") => (204, Vec::new()),
                            _ => (404, Vec::new()),
                        };
                        let mut out = format!(
                            "HTTP/1.1 {status} OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            resp_body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&resp_body);
                        let _ = tls.write_all(&out).await;
                        let _ = tls.shutdown().await;
                    }));
                }
                for task in tasks {
                    let _ = task.await;
                }
            });
        });

        Self {
            addr,
            ca_pem,
            stopped,
            join: Some(join),
        }
    }
}

impl Drop for FakeGitHub {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn write_mock_systemd_creds(dir: &Path) -> PathBuf {
    let creds_dir = dir.join("creds");
    fs::create_dir_all(&creds_dir).unwrap();
    let mock = creds_dir.join("mock-systemd-creds");
    let script = r#"#!/usr/bin/python3 -I
import base64, sys
args = sys.argv[1:]
if "--user" not in args or "--no-ask-password" not in args:
    sys.exit(2)
name = None
cmd = None
for a in args:
    if a.startswith("--name="):
        name = a.split("=", 1)[1]
    elif a in ("encrypt", "decrypt"):
        cmd = a
data = sys.stdin.buffer.read()
prefix = f"MOCKCREDS:{name}:".encode()
if cmd == "encrypt":
    sys.stdout.buffer.write(prefix + base64.b64encode(data))
elif cmd == "decrypt":
    if not data.startswith(prefix):
        sys.exit(1)
    sys.stdout.buffer.write(base64.b64decode(data[len(prefix):]))
else:
    sys.exit(2)
"#;
    fs::write(&mock, script).unwrap();
    fs::set_permissions(&mock, Permissions::from_mode(0o700)).unwrap();
    mock
}

fn init_project(root: &Path) -> PathBuf {
    let repo = root.join("project");
    let fake_home = root.join("git-home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    let run_git = |args: &[&str]| {
        let out = test_git::git_command(&repo)
            .env("HOME", &fake_home)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q", "-b", "main"]);
    fs::write(repo.join("README.md"), "throwaway\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-qm",
        "Initial commit",
    ]);
    run_git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/atlas-shipyard/throwaway.git",
    ]);
    repo
}

struct Fixture {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    paths: SandyardPaths,
    repo: PathBuf,
    creds_bin: PathBuf,
    _server: FakeGitHub,
}

impl Fixture {
    fn new() -> Self {
        let tmp = target_tempdir();
        let base = tmp.path().join("owner");
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, Permissions::from_mode(0o700)).unwrap();
        let paths = SandyardPaths::with_base(&base);
        sandyard::upgrade::require(&paths).unwrap();
        let creds_bin = write_mock_systemd_creds(&base);
        let server = FakeGitHub::start(&base);
        let ca_file = base.join("test-gh-ca.pem");
        fs::write(&ca_file, &server.ca_pem).unwrap();
        fs::set_permissions(&ca_file, Permissions::from_mode(0o600)).unwrap();
        let marker = paths.config_file.with_file_name("test-github");
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::set_permissions(marker.parent().unwrap(), Permissions::from_mode(0o700)).unwrap();
        fs::write(&marker, format!("{} {}\n", server.addr, ca_file.display())).unwrap();
        fs::set_permissions(&marker, Permissions::from_mode(0o600)).unwrap();
        let repo = init_project(tmp.path());
        Self {
            _tmp: tmp,
            base,
            paths,
            repo,
            creds_bin,
            _server: server,
        }
    }

    fn push_on_cmd(&self, extra_args: &[&str]) -> Command {
        let home = self.base.join("home");
        fs::create_dir_all(&home).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", self.base.join("config"))
            .env("XDG_DATA_HOME", self.base.join("share"))
            .env("XDG_STATE_HOME", self.base.join("state"))
            .env("XDG_RUNTIME_DIR", self.base.join("runtime"))
            .env("SANDYARD_TEST_CREDS_BIN", &self.creds_bin)
            .args(["push", "on", "--project"])
            .arg(&self.repo)
            .args(extra_args);
        cmd
    }

    fn store_app(&self, app_id: u64, key_path: &Path) {
        let out = self
            .push_on_cmd(&[
                "--app-id",
                &app_id.to_string(),
                "--key-file",
                key_path.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("store app via flags");
        assert!(
            out.status.success(),
            "store_app failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn snapshot_data_dir(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut map = BTreeMap::new();
        for sub in ["share", "state"] {
            let dir = self.base.join(sub);
            collect_tree(&self.base, &dir, &mut map);
        }
        map
    }
}

fn collect_tree(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            collect_tree(root, &path, out);
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

fn open_pty_pair() -> (File, File) {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: `posix_openpt`, `unlockpt`, and `TIOCGPTPEER` create a fresh PTY pair owned by
    // this test and checked before wrapping in `File`.
    unsafe {
        let master_fd = libc::posix_openpt(flags);
        assert!(master_fd >= 0);
        let master = File::from_raw_fd(master_fd);
        assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
        let slave_fd = libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags);
        assert!(slave_fd > 2);
        (master, File::from_raw_fd(slave_fd))
    }
}

fn set_nonblock(file: &File) {
    // SAFETY: `file` is a live open descriptor owned by this test.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        assert!(flags >= 0);
        assert_eq!(
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK),
            0
        );
    }
}

fn termios_of(slave: &File) -> (u32, u32, [u8; libc::NCCS]) {
    // SAFETY: `slave` is a live open PTY slave descriptor and `t` is valid writable memory.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &raw mut t), 0);
        (t.c_lflag, t.c_iflag, t.c_cc)
    }
}

fn set_iutf8(slave: &File) {
    // SAFETY: `slave` is a live open PTY slave descriptor.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &raw mut t), 0);
        t.c_iflag |= libc::IUTF8;
        assert_eq!(
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const t),
            0
        );
    }
}

fn clear_icanon(slave: &File) {
    // SAFETY: `slave` is a live open PTY slave descriptor.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &raw mut t), 0);
        t.c_lflag &= !libc::ICANON;
        t.c_cc[libc::VMIN] = 1;
        t.c_cc[libc::VTIME] = 0;
        assert_eq!(
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const t),
            0
        );
    }
}

fn drain_nonblock(file: &mut File, buf: &mut Vec<u8>) {
    let mut chunk = [0u8; 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn write_all_nonblock(file: &mut File, bytes: &[u8], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut offset = 0;
    while offset < bytes.len() {
        match file.write(&bytes[offset..]) {
            Ok(n) => offset += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out writing to PTY after {offset}/{} bytes",
                    bytes.len()
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => panic!("write to PTY failed: {e}"),
        }
    }
}

fn wait_for_prompt(
    master: &mut File,
    child: &mut Child,
    screen: &mut Vec<u8>,
    needle: &str,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        drain_nonblock(master, screen);
        if String::from_utf8_lossy(screen).contains(needle) {
            return;
        }
        if let Some(status) = child.try_wait().unwrap() {
            drain_nonblock(master, screen);
            panic!(
                "child exited early ({status}) before prompt {needle:?}; output:\n{}",
                String::from_utf8_lossy(screen)
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for prompt {needle:?}; output:\n{}",
            String::from_utf8_lossy(screen)
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn wait_child_draining(
    master: &mut File,
    child: &mut Child,
    screen: &mut Vec<u8>,
    timeout: Duration,
) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        drain_nonblock(master, screen);
        if let Some(status) = child.try_wait().unwrap() {
            thread::sleep(Duration::from_millis(30));
            drain_nonblock(master, screen);
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "child timed out; output:\n{}",
                String::from_utf8_lossy(screen)
            );
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_next_reader_gets_only_marker(master: &mut File, slave: &mut File) {
    write_all_nonblock(master, NEXT_MARKER, Duration::from_secs(2));
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    set_nonblock(slave);
    let mut buf = [0u8; 512];
    while Instant::now() < deadline {
        match slave.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if got.ends_with(b"\n") {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => panic!("read from slave failed: {e}"),
        }
    }
    assert_eq!(
        got.as_slice(),
        NEXT_MARKER,
        "leftover paste bytes reached the next terminal reader: {:?}",
        String::from_utf8_lossy(&got)
    );
}

fn wrap_with_shell(cmd: &Command, pid_file: Option<&Path>) -> Command {
    let script = match pid_file {
        Some(pf) => format!(
            r#"
                trap 'echo wrapper-got-TSTP' TSTP
                trap 'echo wrapper-got-QUIT' QUIT
                trap 'echo wrapper-got-INT' INT
                exec 3<&0
                "$@" <&3 3<&- &
                child=$!
                printf '%s\n' "$child" > {}
                wait "$child"
                status=$?
                echo wrapper-finished
                exit "$status"
            "#,
            pf.display()
        ),
        None => r#"
            trap 'echo wrapper-got-TSTP' TSTP
            trap 'echo wrapper-got-QUIT' QUIT
            trap 'echo wrapper-got-INT' INT
            "$@"
            status=$?
            echo wrapper-finished
            exit "$status"
        "#
        .to_owned(),
    };
    let mut wrapper = Command::new("/usr/bin/setsid");
    wrapper
        .env_clear()
        .envs(cmd.get_envs().map(|(k, v)| (k, v.unwrap())))
        .args(["--ctty", "/bin/sh", "-c", &script, "wrapper"])
        .arg(cmd.get_program())
        .args(cmd.get_args());
    wrapper
}

#[test]
fn paste_at_both_prompts_never_reaches_the_next_reader() {
    let fx = Fixture::new();
    let pem = String::from_utf8(generate_throwaway_rsa_pem()).unwrap();
    let split_at = pem.find('\n').unwrap() + 1;
    let (pem_first, pem_rest) = pem.split_at(split_at);
    let bracketed = format!("\x1b[200~{pem}\x1b[201~");
    let overlong_marker = "OVERLONG-MARKER-77391042";
    let overlong = format!(
        "{overlong_marker}{}\n",
        "X".repeat(5000 - overlong_marker.len())
    );

    enum Input<'a> {
        Whole(&'a str),
        Split(&'a str, &'a str, Duration),
        Overlong(&'a str),
    }

    let prompts: [(&[&str], &str); 2] = [
        (&[], "GitHub App ID:"),
        (
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file:",
        ),
    ];

    for (args, needle) in prompts {
        let cases = [
            ("whole-key", Input::Whole(&pem)),
            (
                "split-key",
                Input::Split(pem_first, pem_rest, Duration::from_millis(500)),
            ),
            ("bracketed-key", Input::Whole(&bracketed)),
            ("overlong-5000", Input::Overlong(&overlong)),
        ];
        for (label, input) in cases {
            let (mut master, mut slave) = open_pty_pair();
            set_nonblock(&master);
            let orig = termios_of(&slave);

            let mut child = fx
                .push_on_cmd(args)
                .stdin(slave.try_clone().unwrap())
                .stdout(Stdio::piped())
                .stderr(slave.try_clone().unwrap())
                .spawn()
                .unwrap();

            let mut screen = Vec::new();
            wait_for_prompt(
                &mut master,
                &mut child,
                &mut screen,
                needle,
                Duration::from_secs(10),
            );

            match input {
                Input::Whole(text) => {
                    write_all_nonblock(&mut master, text.as_bytes(), Duration::from_secs(5));
                }
                Input::Split(first, rest, pause) => {
                    write_all_nonblock(&mut master, first.as_bytes(), Duration::from_secs(5));
                    let until = Instant::now() + pause;
                    while Instant::now() < until {
                        drain_nonblock(&mut master, &mut screen);
                        thread::sleep(Duration::from_millis(10));
                    }
                    write_all_nonblock(&mut master, rest.as_bytes(), Duration::from_secs(5));
                }
                Input::Overlong(text) => {
                    write_all_nonblock(&mut master, text.as_bytes(), Duration::from_secs(5));
                }
            }

            let status = wait_child_draining(
                &mut master,
                &mut child,
                &mut screen,
                Duration::from_secs(15),
            );
            let text = String::from_utf8_lossy(&screen);
            assert_eq!(
                status.code(),
                Some(REFUSAL_EXIT_CODE),
                "{label} at {needle}: expected refusal, output:\n{text}"
            );
            match input {
                Input::Overlong(_) => {
                    assert!(
                        text.to_lowercase().contains("too long"),
                        "{label} at {needle}: expected too-long refusal, got:\n{text}"
                    );
                }
                _ => {
                    assert!(
                        text.contains(MULTILINE_MSG) && text.contains(PATH_ADVICE),
                        "{label} at {needle}: expected multiline refusal, got:\n{text}"
                    );
                }
            }
            assert_eq!(
                termios_of(&slave),
                orig,
                "{label} at {needle}: terminal settings not restored"
            );
            assert_next_reader_gets_only_marker(&mut master, &mut slave);
            assert!(load_scoped_app_record(&fx.paths, 777).unwrap().is_none());
        }
    }
}

#[test]
fn ctrl_c_and_stop_signals_during_paste_drain_and_restore_terminal() {
    let fx = Fixture::new();
    let pem = String::from_utf8(generate_throwaway_rsa_pem()).unwrap();
    let split_at = pem.find('\n').unwrap() + 1;
    let (pem_first, pem_rest) = pem.split_at(split_at);
    let first_chunk = pem_first.trim_end_matches('\n');

    enum CancelKind {
        CtrlC,
        SigTerm,
        SigInt,
    }

    let prompts: [(&[&str], &str); 2] = [
        (&[], "GitHub App ID:"),
        (
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file:",
        ),
    ];

    for (args, needle) in prompts {
        for (wrapped, kind, label) in [
            (false, CancelKind::CtrlC, "direct-ctrl-c"),
            (true, CancelKind::CtrlC, "wrapped-ctrl-c"),
            (false, CancelKind::SigTerm, "direct-sigterm"),
            (true, CancelKind::SigTerm, "wrapped-sigterm"),
            (false, CancelKind::SigInt, "direct-sigint"),
        ] {
            let (mut master, mut slave) = open_pty_pair();
            set_nonblock(&master);
            let orig = termios_of(&slave);

            let base_cmd = fx.push_on_cmd(args);
            let pid_file = fx.base.join(format!("wrapped-{label}.pid"));
            let _ = fs::remove_file(&pid_file);
            let mut cmd = if wrapped {
                let pf = matches!(kind, CancelKind::SigTerm).then_some(pid_file.as_path());
                wrap_with_shell(&base_cmd, pf)
            } else {
                base_cmd
            };
            let mut child = cmd
                .stdin(slave.try_clone().unwrap())
                .stdout(slave.try_clone().unwrap())
                .stderr(slave.try_clone().unwrap())
                .spawn()
                .unwrap();

            let mut screen = Vec::new();
            wait_for_prompt(
                &mut master,
                &mut child,
                &mut screen,
                needle,
                Duration::from_secs(10),
            );

            write_all_nonblock(&mut master, first_chunk.as_bytes(), Duration::from_secs(2));
            thread::sleep(Duration::from_millis(50));
            match kind {
                CancelKind::CtrlC => {
                    write_all_nonblock(&mut master, b"\x03", Duration::from_secs(2));
                }
                CancelKind::SigTerm => {
                    let target = if wrapped {
                        let deadline = Instant::now() + Duration::from_secs(5);
                        loop {
                            if let Ok(s) = fs::read_to_string(&pid_file)
                                && let Ok(pid) = s.trim().parse::<libc::pid_t>()
                            {
                                break pid;
                            }
                            assert!(Instant::now() < deadline, "pid file not written");
                            thread::sleep(Duration::from_millis(5));
                        }
                    } else {
                        child.id() as libc::pid_t
                    };
                    // SAFETY: `target` is our live child PID.
                    assert_eq!(unsafe { libc::kill(target, libc::SIGTERM) }, 0);
                }
                CancelKind::SigInt => {
                    // SAFETY: `child.id()` belongs to our live unreaped child.
                    assert_eq!(
                        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
                        0
                    );
                }
            }
            thread::sleep(Duration::from_millis(150));
            write_all_nonblock(&mut master, pem_rest.as_bytes(), Duration::from_secs(5));

            let status = wait_child_draining(
                &mut master,
                &mut child,
                &mut screen,
                Duration::from_secs(15),
            );
            let text = String::from_utf8_lossy(&screen);
            assert_eq!(
                status.code(),
                Some(REFUSAL_EXIT_CODE),
                "{label} at {needle}: expected refusal exit, got {status:?}\n{text}"
            );
            assert!(
                text.contains(CANCELLED_MSG),
                "{label} at {needle}: expected cancelled message, got:\n{text}"
            );
            if wrapped && matches!(kind, CancelKind::CtrlC) {
                assert!(text.contains("wrapper-finished"), "{label}: {text}");
                assert!(!text.contains("wrapper-got-"), "{label}: {text}");
            }
            assert_eq!(
                termios_of(&slave),
                orig,
                "{label} at {needle}: terminal settings not restored"
            );
            assert_next_reader_gets_only_marker(&mut master, &mut slave);
        }
    }

    // Continuous paste after Ctrl-C must stop draining within 3 seconds (bounded).
    let (mut master, slave) = open_pty_pair();
    set_nonblock(&master);
    let orig = termios_of(&slave);
    let mut child = fx
        .push_on_cmd(&["--app-id", "777"])
        .stdin(slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();
    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "Path to the GitHub App private key PEM file:",
        Duration::from_secs(10),
    );
    write_all_nonblock(&mut master, b"partial\x03", Duration::from_secs(2));
    let cancelled_at = Instant::now();
    let status = loop {
        drain_nonblock(&mut master, &mut screen);
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(6),
            "drain after Ctrl-C did not stop within the 3 s cap"
        );
        let _ = master.write(b"flowing-line\n");
        thread::sleep(Duration::from_millis(100));
    };
    let elapsed = cancelled_at.elapsed();
    assert!(
        elapsed >= Duration::from_millis(2500) && elapsed < Duration::from_secs(5),
        "expected ~3 s bounded drain under continuous input, took {elapsed:?}"
    );
    assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE));
    assert_eq!(termios_of(&slave), orig);

    // Ctrl-Z under a wrapper must not stop the prompt or trigger wrapper-got-TSTP.
    let (mut master, mut slave) = open_pty_pair();
    set_nonblock(&master);
    let orig = termios_of(&slave);
    let base_cmd = fx.push_on_cmd(&[]);
    let mut child = wrap_with_shell(&base_cmd, None)
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();
    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "GitHub App ID:",
        Duration::from_secs(10),
    );
    write_all_nonblock(&mut master, b"\x1a\x03", Duration::from_secs(2));
    let status = wait_child_draining(
        &mut master,
        &mut child,
        &mut screen,
        Duration::from_secs(10),
    );
    let text = String::from_utf8_lossy(&screen);
    assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(text.contains("wrapper-finished"), "{text}");
    assert!(!text.contains("wrapper-got-TSTP"), "{text}");
    assert_eq!(termios_of(&slave), orig);
    assert_next_reader_gets_only_marker(&mut master, &mut slave);
}

#[test]
fn no_byte_of_a_prompt_answer_appears_in_messages_or_data_folder() {
    let fx = Fixture::new();

    let run_to_err_file = |args: &[&str], needle: &str, answer: &str, err_name: &str| {
        let err_path = fx.base.join(err_name);
        let err_file = File::create(&err_path).unwrap();
        let (mut master, slave) = open_pty_pair();
        set_nonblock(&master);
        let child = fx
            .push_on_cmd(args)
            .stdin(slave)
            .stdout(Stdio::piped())
            .stderr(Stdio::from(err_file))
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if fs::read_to_string(&err_path)
                .unwrap_or_default()
                .contains(needle)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?} in err file"
            );
            thread::sleep(Duration::from_millis(10));
        }

        write_all_nonblock(&mut master, answer.as_bytes(), Duration::from_secs(2));
        let out = child.wait_with_output().unwrap();
        let stderr_text = fs::read_to_string(&err_path).unwrap();
        let stdout_text = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.code(), stdout_text, stderr_text)
    };

    // 1. One-line pasted key at App ID prompt.
    let app_marker = "SINGLE_LINE_APP_SECRET_99182736";
    let (code, stdout, stderr) = run_to_err_file(
        &[],
        "GitHub App ID:",
        &format!("-----BEGIN PRIVATE KEY----- {app_marker}\n"),
        "err-app.txt",
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(stderr.contains(BAD_APP_ID_MSG), "{stderr}");
    assert!(!stderr.contains(app_marker), "leaked in stderr: {stderr}");
    assert!(!stdout.contains(app_marker), "leaked in stdout: {stdout}");

    // 2. One-line pasted key at key file prompt.
    let key_marker = "SINGLE_LINE_KEY_SECRET_77465512";
    let (code, stdout, stderr) = run_to_err_file(
        &["--app-id", "777"],
        "Path to the GitHub App private key PEM file:",
        &format!("-----BEGIN PRIVATE KEY----- {key_marker}\n"),
        "err-key.txt",
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(
        stderr.contains("The file that you named cannot be opened: No such file or directory.")
            && stderr.contains(PATH_ADVICE),
        "{stderr}"
    );
    assert!(!stderr.contains(key_marker), "leaked in stderr: {stderr}");
    assert!(!stdout.contains(key_marker), "leaked in stdout: {stdout}");

    // 3. Path to a folder at key file prompt.
    let dir_marker = "DIR_ANSWER_MARKER_33445566";
    let dir_path = fx.base.join(dir_marker);
    fs::create_dir_all(&dir_path).unwrap();
    let (code, stdout, stderr) = run_to_err_file(
        &["--app-id", "777"],
        "Path to the GitHub App private key PEM file:",
        &format!("{}\n", dir_path.display()),
        "err-dir.txt",
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(stderr.contains(PATH_ADVICE), "{stderr}");
    assert!(!stderr.contains(dir_marker), "leaked dir path: {stderr}");
    assert!(!stdout.contains(dir_marker), "leaked dir path: {stdout}");

    // 4. Path to an unreadable file (mode 000) at key file prompt.
    let noperm_marker = "NOPERM_ANSWER_MARKER_88990011";
    let noperm_path = fx.base.join(noperm_marker);
    fs::write(&noperm_path, b"not readable\n").unwrap();
    fs::set_permissions(&noperm_path, Permissions::from_mode(0o000)).unwrap();
    let (code, stdout, stderr) = run_to_err_file(
        &["--app-id", "777"],
        "Path to the GitHub App private key PEM file:",
        &format!("{}\n", noperm_path.display()),
        "err-noperm.txt",
    );
    fs::set_permissions(&noperm_path, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(
        stderr.contains("The file that you named cannot be opened:")
            && stderr.contains(PATH_ADVICE),
        "{stderr}"
    );
    assert!(
        !stderr.contains(noperm_marker),
        "leaked unreadable path: {stderr}"
    );
    assert!(
        !stdout.contains(noperm_marker),
        "leaked unreadable path: {stdout}"
    );

    // 5. Path to a file owned by root (unexpected owner) at key file prompt.
    let root_target = Path::new("/etc/hostname");
    let root_meta = fs::metadata(root_target).expect("read /etc/hostname metadata");
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let euid = unsafe { libc::geteuid() };
    assert_ne!(
        root_meta.uid(),
        euid,
        "/etc/hostname must have a different owner than this test user"
    );
    let root_marker = "ROOT_OWNER_MARKER_55667788";
    let root_link = fx.base.join(root_marker);
    symlink(root_target, &root_link).unwrap();
    let (code, stdout, stderr) = run_to_err_file(
        &["--app-id", "777"],
        "Path to the GitHub App private key PEM file:",
        &format!("{}\n", root_link.display()),
        "err-root.txt",
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(
        stderr.contains("The file that you named cannot be used: unexpected owner.")
            && stderr.contains(PATH_ADVICE),
        "{stderr}"
    );
    assert!(
        !stderr.contains(root_marker) && !stderr.contains("/etc/hostname"),
        "leaked root-owned path in stderr: {stderr}"
    );
    assert!(
        !stdout.contains(root_marker) && !stdout.contains("/etc/hostname"),
        "leaked root-owned path in stdout: {stdout}"
    );

    // 6. Search the entire data folder and logs for every answer marker.
    for (rel, bytes) in fx.snapshot_data_dir() {
        let text = String::from_utf8_lossy(&bytes);
        for marker in [
            app_marker,
            key_marker,
            dir_marker,
            noperm_marker,
            root_marker,
        ] {
            assert!(
                !text.contains(marker),
                "marker {marker} leaked into data file {}",
                rel.display()
            );
        }
    }

    // 7. Positive control: `--app-id` and `--key-file` flags keep their existing messages.
    let bad_flag = fx
        .push_on_cmd(&["--app-id", "not-a-flag-id"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(REFUSAL_EXIT_CODE));
    let bad_flag_err = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(bad_flag_err.contains("not-a-flag-id"), "{bad_flag_err}");

    let missing_flag = fx
        .push_on_cmd(&["--app-id", "777", "--key-file", "/no-such-flag-file-9911"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(missing_flag.status.code(), Some(REFUSAL_EXIT_CODE));
    let missing_flag_err = String::from_utf8_lossy(&missing_flag.stderr);
    assert!(
        missing_flag_err.contains("/no-such-flag-file-9911"),
        "{missing_flag_err}"
    );
}

#[test]
fn only_one_whole_line_with_enter_counts_and_nothing_changes_otherwise() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("stored-app.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    fx.store_app(777, &key_path);

    let before = fx.snapshot_data_dir();

    enum Action<'a> {
        Type(&'a [u8]),
        Close,
    }

    let valid_two_lines = format!("{}\nextra-line\n", key_path.display());
    let cases: Vec<(&str, &[&str], &str, Action<'_>, &str)> = vec![
        (
            "two-lines-app",
            &[],
            "GitHub App ID [777]:",
            Action::Type(b"777\nextra-line\n"),
            MULTILINE_MSG,
        ),
        (
            "two-lines-key-enter",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Action::Type(b"\nextra-line\n"),
            MULTILINE_MSG,
        ),
        (
            "two-lines-key-path",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Action::Type(valid_two_lines.as_bytes()),
            MULTILINE_MSG,
        ),
        (
            "ctrl-d-alone-app",
            &[],
            "GitHub App ID [777]:",
            Action::Type(b"\x04"),
            CANCELLED_MSG,
        ),
        (
            "ctrl-d-alone-key",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Action::Type(b"\x04"),
            CANCELLED_MSG,
        ),
        (
            "ctrl-d-after-digits-app",
            &[],
            "GitHub App ID [777]:",
            Action::Type(b"1234\x04"),
            CANCELLED_MSG,
        ),
        (
            "ctrl-d-twice-after-stored-app",
            &[],
            "GitHub App ID [777]:",
            Action::Type(b"777\x04\x04"),
            CANCELLED_MSG,
        ),
        (
            "ctrl-d-after-path-key",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Action::Type(b"/tmp/some-key\x04"),
            CANCELLED_MSG,
        ),
        (
            "close-app",
            &[],
            "GitHub App ID [777]:",
            Action::Close,
            CANCELLED_MSG,
        ),
        (
            "close-key",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Action::Close,
            CANCELLED_MSG,
        ),
    ];

    for (label, args, needle, action, expected_msg) in cases {
        let (master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let mut master = Some(master);
        let (mut display_master, display_slave) = if matches!(action, Action::Close) {
            let (m, s) = open_pty_pair();
            set_nonblock(&m);
            (Some(m), s)
        } else {
            (None, slave.try_clone().unwrap())
        };
        let orig = termios_of(&slave);

        let mut child = fx
            .push_on_cmd(args)
            .stdin(slave.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(display_slave)
            .spawn()
            .unwrap();

        let mut screen = Vec::new();
        {
            let reader = display_master
                .as_mut()
                .unwrap_or_else(|| master.as_mut().unwrap());
            wait_for_prompt(
                reader,
                &mut child,
                &mut screen,
                needle,
                Duration::from_secs(10),
            );
        }

        let status = match action {
            Action::Type(bytes) => {
                let m = master.as_mut().unwrap();
                write_all_nonblock(m, bytes, Duration::from_secs(2));
                wait_child_draining(m, &mut child, &mut screen, Duration::from_secs(15))
            }
            Action::Close => {
                drop(master.take());
                let reader = display_master.as_mut().unwrap();
                wait_child_draining(reader, &mut child, &mut screen, Duration::from_secs(15))
            }
        };

        let text = String::from_utf8_lossy(&screen);
        assert_eq!(
            status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: expected refusal, output:\n{text}"
        );
        assert!(
            text.contains(expected_msg),
            "{label}: expected {expected_msg:?}, got:\n{text}"
        );
        if let Some(ref mut m) = master {
            assert_eq!(termios_of(&slave), orig, "{label}: termios not restored");
            assert_next_reader_gets_only_marker(m, &mut slave);
        }
        assert_eq!(
            fx.snapshot_data_dir(),
            before,
            "{label}: data folder changed when nothing should have been stored"
        );
    }
}

#[test]
fn normal_editing_utf8_single_paste_and_enter_reuse_still_work() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let special_dir = fx.base.join("clé dir");
    fs::create_dir_all(&special_dir).unwrap();
    let special_key = special_dir.join("my key.pem");
    fs::write(&special_key, &pem).unwrap();
    fs::set_permissions(&special_key, Permissions::from_mode(0o600)).unwrap();

    // 1. Backspace, Ctrl-U, Ctrl-W, spaces, and UTF-8 `é` in the path.
    {
        let (mut master, mut slave) = open_pty_pair();
        set_iutf8(&slave);
        set_nonblock(&master);
        let orig = termios_of(&slave);
        let mut child = fx
            .push_on_cmd(&[])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "GitHub App ID:",
            Duration::from_secs(10),
        );
        // Ctrl-U clears `999`, Backspace deletes `8`, leaving `777`.
        write_all_nonblock(&mut master, b"999\x15778\x7f7\n", Duration::from_secs(2));
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "Path to the GitHub App private key PEM file:",
            Duration::from_secs(10),
        );
        // Ctrl-W deletes `wrongword`, then the real UTF-8 path with spaces is typed.
        let path_input = format!("wrongword\x17{}\n", special_key.display());
        write_all_nonblock(&mut master, path_input.as_bytes(), Duration::from_secs(2));
        let status = wait_child_draining(
            &mut master,
            &mut child,
            &mut screen,
            Duration::from_secs(15),
        );
        let text = String::from_utf8_lossy(&screen);
        assert!(status.success(), "editing/utf8 push on failed:\n{text}");
        assert_eq!(termios_of(&slave), orig);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
        assert_eq!(
            load_app_key(&fx.paths, 777, &fx.creds_bin)
                .unwrap()
                .as_bytes(),
            pem.as_slice()
        );
    }

    // 2. Single pasted line with bracketed paste marks (both newline outside and newline inside).
    {
        let (mut master, mut slave) = open_pty_pair();
        set_iutf8(&slave);
        set_nonblock(&master);
        let orig = termios_of(&slave);
        let mut child = fx
            .push_on_cmd(&[])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "GitHub App ID [777]:",
            Duration::from_secs(10),
        );
        write_all_nonblock(
            &mut master,
            b"\x1b[200~777\x1b[201~\n",
            Duration::from_secs(2),
        );
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Duration::from_secs(10),
        );
        let pasted_path = format!("\x1b[200~{}\n\x1b[201~", special_key.display());
        write_all_nonblock(&mut master, pasted_path.as_bytes(), Duration::from_secs(2));
        let status = wait_child_draining(
            &mut master,
            &mut child,
            &mut screen,
            Duration::from_secs(15),
        );
        let text = String::from_utf8_lossy(&screen);
        assert!(
            status.success(),
            "bracketed single-line paste failed:\n{text}"
        );
        assert_eq!(termios_of(&slave), orig);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }

    // 3. Pressing Enter alone reuses stored App ID and stored key.
    {
        let (mut master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);
        let mut child = fx
            .push_on_cmd(&[])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "GitHub App ID [777]:",
            Duration::from_secs(10),
        );
        write_all_nonblock(&mut master, b"\n", Duration::from_secs(2));
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "Path to the GitHub App private key PEM file [press Enter to reuse stored key]:",
            Duration::from_secs(10),
        );
        write_all_nonblock(&mut master, b"\n", Duration::from_secs(2));
        let status = wait_child_draining(
            &mut master,
            &mut child,
            &mut screen,
            Duration::from_secs(15),
        );
        let text = String::from_utf8_lossy(&screen);
        assert!(status.success(), "Enter reuse failed:\n{text}");
        assert_eq!(termios_of(&slave), orig);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }
}

#[test]
fn waiting_seventy_seconds_at_prompt_still_succeeds() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("patient.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();

    let (mut master, mut slave) = open_pty_pair();
    set_nonblock(&master);
    let orig = termios_of(&slave);
    let mut child = fx
        .push_on_cmd(&[])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();
    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "GitHub App ID:",
        Duration::from_secs(10),
    );

    let wait_until = Instant::now() + Duration::from_secs(70);
    while Instant::now() < wait_until {
        drain_nonblock(&mut master, &mut screen);
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "prompt timed out early ({status}) during 70 s wait:\n{}",
                String::from_utf8_lossy(&screen)
            );
        }
        thread::sleep(Duration::from_millis(250));
    }

    write_all_nonblock(&mut master, b"777\n", Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "Path to the GitHub App private key PEM file:",
        Duration::from_secs(10),
    );
    write_all_nonblock(
        &mut master,
        format!("{}\n", key_path.display()).as_bytes(),
        Duration::from_secs(2),
    );
    let status = wait_child_draining(
        &mut master,
        &mut child,
        &mut screen,
        Duration::from_secs(15),
    );
    let text = String::from_utf8_lossy(&screen);
    assert!(status.success(), "push on after 70 s wait failed:\n{text}");
    assert_eq!(termios_of(&slave), orig);
    assert_next_reader_gets_only_marker(&mut master, &mut slave);
}

#[test]
fn non_canonical_terminal_accepts_right_answer_and_restores_mode() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("noncanon.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();

    let (mut master, mut slave) = open_pty_pair();
    clear_icanon(&slave);
    set_nonblock(&master);
    let orig = termios_of(&slave);
    assert_eq!(
        orig.0 & libc::ICANON,
        0,
        "test setup must start with ICANON cleared"
    );

    let mut child = fx
        .push_on_cmd(&[])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();

    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "GitHub App ID:",
        Duration::from_secs(10),
    );
    // Send one byte at a time so non-canonical mode would immediately return on '7' without '\n'.
    for b in b"777\n" {
        write_all_nonblock(&mut master, std::slice::from_ref(b), Duration::from_secs(2));
        thread::sleep(Duration::from_millis(20));
    }

    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "Path to the GitHub App private key PEM file:",
        Duration::from_secs(10),
    );
    let path_line = format!("{}\n", key_path.display());
    let bytes = path_line.as_bytes();
    let split = bytes.len() / 2;
    write_all_nonblock(&mut master, &bytes[..split], Duration::from_secs(2));
    thread::sleep(Duration::from_millis(20));
    write_all_nonblock(&mut master, &bytes[split..], Duration::from_secs(2));

    let status = wait_child_draining(
        &mut master,
        &mut child,
        &mut screen,
        Duration::from_secs(15),
    );
    let text = String::from_utf8_lossy(&screen);
    assert!(
        status.success(),
        "push on failed when terminal started without ICANON:\n{text}"
    );
    assert_eq!(
        termios_of(&slave),
        orig,
        "non-canonical terminal settings were not restored"
    );
    assert_eq!(
        load_app_key(&fx.paths, 777, &fx.creds_bin)
            .unwrap()
            .as_bytes(),
        pem.as_slice()
    );
    assert_next_reader_gets_only_marker(&mut master, &mut slave);
}

#[test]
fn closing_window_during_quiet_drain_with_shell_cancels_and_stores_nothing() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("close-after-enter.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    let before = fx.snapshot_data_dir();

    let (mut master, slave) = open_pty_pair();
    set_nonblock(&master);

    let err_path = fx.base.join("close-drain-err.txt");
    let code_path = fx.base.join("close-drain-code.txt");
    let base_cmd = fx.push_on_cmd(&["--app-id", "777"]);

    // Run `sandyard push on` inside a shell that holds the PTY window open, capturing stderr and
    // exit status to files so we can observe the outcome after closing the PTY master.
    let mut shell = Command::new("/bin/bash");
    shell
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("ERR_FILE", &err_path)
        .env("CODE_FILE", &code_path);
    for (k, v) in base_cmd.get_envs() {
        if let Some(val) = v {
            shell.env(k, val);
        }
    }
    shell
        .args([
            "-c",
            r#"trap '' HUP; "$@" 2>"$ERR_FILE"; printf '%s\n' "$?" >"$CODE_FILE""#,
            "shell-window",
        ])
        .arg(base_cmd.get_program())
        .args(base_cmd.get_args())
        .stdin(slave.try_clone().unwrap())
        .stdout(slave)
        .stderr(Stdio::null());

    let mut child = shell.spawn().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if fs::read_to_string(&err_path)
            .unwrap_or_default()
            .contains("Path to the GitHub App private key PEM file:")
        {
            break;
        }
        if let Some(st) = child.try_wait().unwrap() {
            panic!(
                "shell exited early ({st}) before prompt; stderr:\n{}",
                fs::read_to_string(&err_path).unwrap_or_default()
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for key-file prompt"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // Type a valid key path and Enter, then close the PTY master during the 1 s quiet drain.
    write_all_nonblock(
        &mut master,
        format!("{}\n", key_path.display()).as_bytes(),
        Duration::from_secs(2),
    );
    thread::sleep(Duration::from_millis(200));
    drop(master);

    let wait_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "shell did not exit after PTY master closed"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let stderr = fs::read_to_string(&err_path).unwrap_or_default();
    let code_str = fs::read_to_string(&code_path).unwrap_or_default();
    assert_eq!(
        code_str.trim(),
        REFUSAL_EXIT_CODE.to_string(),
        "expected refusal exit code when window closed during quiet drain; stderr:\n{stderr}"
    );
    assert!(
        stderr.contains(CANCELLED_MSG),
        "expected {CANCELLED_MSG:?} when window closed during quiet drain; stderr:\n{stderr}"
    );
    assert_eq!(
        fx.snapshot_data_dir(),
        before,
        "key or data was stored even though the terminal window closed during quiet drain"
    );
}

#[test]
fn background_push_on_then_fg_accepts_enter_at_both_prompts() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("fg-key.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();

    let (mut master, slave) = open_pty_pair();
    set_nonblock(&master);
    let orig = termios_of(&slave);

    let base_cmd = fx.push_on_cmd(&[]);
    let mut shell = Command::new("/usr/bin/setsid");
    shell.env_clear();
    for (k, v) in base_cmd.get_envs() {
        if let Some(val) = v {
            shell.env(k, val);
        }
    }
    shell
        .env("TERM", "xterm")
        .env("PS1", "READY> ")
        .env("HISTFILE", "/dev/null")
        .args(["--ctty", "/bin/bash", "--norc", "--noprofile", "-i"])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap());

    let mut child = shell.spawn().unwrap();
    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "READY> ",
        Duration::from_secs(10),
    );
    screen.clear();

    let bg_line = format!(
        "'{}' push on --project '{}' &\r",
        base_cmd.get_program().to_str().unwrap(),
        fx.repo.display()
    );
    write_all_nonblock(&mut master, bg_line.as_bytes(), Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "READY> ",
        Duration::from_secs(10),
    );

    // Wait until bash's readline has cleared ICRNL and ECHO and the background job has reached
    // the terminal guard (stopped on SIGTTOU).
    let readline_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        drain_nonblock(&mut master, &mut screen);
        let (lflag, iflag, _) = termios_of(&slave);
        if (lflag & libc::ECHO) == 0 && (iflag & libc::ICRNL) == 0 {
            break;
        }
        assert!(
            Instant::now() < readline_deadline,
            "bash readline did not clear ECHO/ICRNL while background job started"
        );
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    screen.clear();

    // Bring `sandyard push on` to the foreground and answer both prompts with Enter (`\r`).
    write_all_nonblock(&mut master, b"fg\r", Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "GitHub App ID:",
        Duration::from_secs(10),
    );
    write_all_nonblock(&mut master, b"777\r", Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "Path to the GitHub App private key PEM file:",
        Duration::from_secs(6),
    );
    let after_first = String::from_utf8_lossy(&screen).into_owned();
    assert!(
        after_first.contains("777"),
        "echo did not work after fg:\n{after_first}"
    );
    screen.clear();

    let path_enter = format!("{}\r", key_path.display());
    write_all_nonblock(&mut master, path_enter.as_bytes(), Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "READY> ",
        Duration::from_secs(10),
    );
    screen.clear();

    write_all_nonblock(&mut master, b"echo EXIT=$?\r", Duration::from_secs(2));
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "EXIT=0",
        Duration::from_secs(5),
    );

    write_all_nonblock(&mut master, b"exit\r", Duration::from_secs(2));
    let status = wait_child_draining(
        &mut master,
        &mut child,
        &mut screen,
        Duration::from_secs(10),
    );
    assert!(
        status.success(),
        "interactive bash did not exit cleanly ({status}):\n{}",
        String::from_utf8_lossy(&screen)
    );
    assert_eq!(
        termios_of(&slave),
        orig,
        "terminal settings were not restored after background/fg push on"
    );
    assert_eq!(
        load_app_key(&fx.paths, 777, &fx.creds_bin)
            .unwrap()
            .as_bytes(),
        pem.as_slice()
    );
}

#[test]
fn stop_signal_in_quiet_second_cancels_and_restores_terminal() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("quiet-sigterm.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    let before = fx.snapshot_data_dir();

    let key_answer = format!("{}\n", key_path.display());
    let cases: [(&str, &[&str], &str, &str); 2] = [
        ("app-id", &[], "GitHub App ID:", "777\n"),
        (
            "key-file",
            &["--app-id", "777"],
            "Path to the GitHub App private key PEM file:",
            &key_answer,
        ),
    ];

    for (label, args, needle, answer) in cases {
        let (mut master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);

        let mut child = fx
            .push_on_cmd(args)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();

        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            needle,
            Duration::from_secs(10),
        );
        write_all_nonblock(&mut master, answer.as_bytes(), Duration::from_secs(2));
        thread::sleep(Duration::from_millis(400));
        // SAFETY: `child.id()` belongs to our live unreaped child.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );

        let status = wait_child_draining(
            &mut master,
            &mut child,
            &mut screen,
            Duration::from_secs(10),
        );
        let text = String::from_utf8_lossy(&screen);
        assert_eq!(
            status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: expected refusal exit after SIGTERM in quiet second, got {status:?}\n{text}"
        );
        assert!(
            text.contains(CANCELLED_MSG),
            "{label}: expected {CANCELLED_MSG:?} after SIGTERM in quiet second, got:\n{text}"
        );
        if label == "app-id" {
            assert!(
                !text.contains("Path to the GitHub App private key PEM file:"),
                "SIGTERM in quiet second after App ID must not advance to key prompt:\n{text}"
            );
        }
        assert_eq!(
            termios_of(&slave),
            orig,
            "{label}: terminal settings not restored"
        );
        assert_eq!(
            fx.snapshot_data_dir(),
            before,
            "{label}: data changed despite SIGTERM in quiet second"
        );
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }
}

#[test]
fn ctrl_c_in_quiet_second_cancels_and_bounds_continuous_input() {
    let fx = Fixture::new();
    let pem = generate_throwaway_rsa_pem();
    let key_path = fx.base.join("quiet-ctrl-c.pem");
    fs::write(&key_path, &pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    let before = fx.snapshot_data_dir();

    // 1. Ctrl-C 0.4 s after a complete line must cancel (not report multiline or advance).
    {
        let (mut master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);
        let mut child = fx
            .push_on_cmd(&[])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "GitHub App ID:",
            Duration::from_secs(10),
        );
        write_all_nonblock(&mut master, b"777\n", Duration::from_secs(2));
        thread::sleep(Duration::from_millis(400));
        write_all_nonblock(&mut master, b"\x03", Duration::from_secs(2));

        let status = wait_child_draining(
            &mut master,
            &mut child,
            &mut screen,
            Duration::from_secs(10),
        );
        let text = String::from_utf8_lossy(&screen);
        assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE), "{text}");
        assert!(
            text.contains(CANCELLED_MSG),
            "expected {CANCELLED_MSG:?} after Ctrl-C in quiet second, got:\n{text}"
        );
        assert!(
            !text.contains(MULTILINE_MSG),
            "Ctrl-C in quiet second must not print multiline refusal:\n{text}"
        );
        assert!(
            !text.contains("Path to the GitHub App private key PEM file:"),
            "Ctrl-C in quiet second must not advance to second prompt:\n{text}"
        );
        assert_eq!(termios_of(&slave), orig);
        assert_eq!(fx.snapshot_data_dir(), before);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }

    // 2. Ctrl-C 0.4 s after a complete line while continuous input keeps arriving must still
    // cancel and stop draining within the 3 s bound.
    {
        let (mut master, slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);
        let mut child = fx
            .push_on_cmd(&["--app-id", "777"])
            .stdin(slave.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        wait_for_prompt(
            &mut master,
            &mut child,
            &mut screen,
            "Path to the GitHub App private key PEM file:",
            Duration::from_secs(10),
        );
        write_all_nonblock(
            &mut master,
            format!("{}\n", key_path.display()).as_bytes(),
            Duration::from_secs(2),
        );
        thread::sleep(Duration::from_millis(400));
        write_all_nonblock(&mut master, b"\x03", Duration::from_secs(2));
        let cancelled_at = Instant::now();
        let status = loop {
            drain_nonblock(&mut master, &mut screen);
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            assert!(
                cancelled_at.elapsed() < Duration::from_secs(6),
                "drain after Ctrl-C in quiet second did not stop within the 3 s cap"
            );
            let _ = master.write(b"flowing-line\n");
            thread::sleep(Duration::from_millis(100));
        };
        let elapsed = cancelled_at.elapsed();
        let text = String::from_utf8_lossy(&screen);
        assert!(
            elapsed >= Duration::from_millis(2500) && elapsed < Duration::from_secs(5),
            "expected ~3 s bounded drain under continuous input after quiet-second Ctrl-C, took {elapsed:?}\n{text}"
        );
        assert_eq!(status.code(), Some(REFUSAL_EXIT_CODE), "{text}");
        assert!(
            text.contains(CANCELLED_MSG),
            "expected {CANCELLED_MSG:?}, got:\n{text}"
        );
        assert!(
            !text.contains(MULTILINE_MSG),
            "quiet-second Ctrl-C must not report multiline refusal:\n{text}"
        );
        assert_eq!(termios_of(&slave), orig);
        assert_eq!(fx.snapshot_data_dir(), before);
    }
}

#[test]
fn sighup_at_prompt_cancels_and_restores_terminal() {
    let fx = Fixture::new();
    let before = fx.snapshot_data_dir();

    let (mut master, mut slave) = open_pty_pair();
    set_nonblock(&master);
    let orig = termios_of(&slave);
    assert_ne!(
        orig.0 & libc::ISIG,
        0,
        "test setup must start with ISIG enabled"
    );

    let mut child = fx
        .push_on_cmd(&[])
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave.try_clone().unwrap())
        .spawn()
        .unwrap();

    let mut screen = Vec::new();
    wait_for_prompt(
        &mut master,
        &mut child,
        &mut screen,
        "GitHub App ID:",
        Duration::from_secs(10),
    );
    // Confirm the prompt has modified terminal settings (ISIG cleared), so an unhandled SIGHUP
    // would leave the terminal dirty.
    assert_eq!(
        termios_of(&slave).0 & libc::ISIG,
        0,
        "prompt should have disabled ISIG before SIGHUP"
    );

    // SAFETY: `child.id()` belongs to our live unreaped child.
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) },
        0
    );

    let status = wait_child_draining(
        &mut master,
        &mut child,
        &mut screen,
        Duration::from_secs(10),
    );
    let text = String::from_utf8_lossy(&screen);
    assert_eq!(
        status.code(),
        Some(REFUSAL_EXIT_CODE),
        "expected clean refusal exit after SIGHUP, got {status:?}\n{text}"
    );
    assert!(
        text.contains(CANCELLED_MSG),
        "expected {CANCELLED_MSG:?} after SIGHUP, got:\n{text}"
    );
    assert_eq!(
        termios_of(&slave),
        orig,
        "terminal settings were not restored after SIGHUP"
    );
    assert_eq!(fx.snapshot_data_dir(), before);
    assert_next_reader_gets_only_marker(&mut master, &mut slave);
}

/// Fills the pseudo-terminal until it takes not one byte for 0.3 s. One "would block" is not
/// enough: the kernel often moves the bytes on and has room again a moment later.
fn fill_pty_output_buffer(slave: &File) {
    // SAFETY: `slave` is a live open PTY slave descriptor owned by this test.
    unsafe {
        let orig_flags = libc::fcntl(slave.as_raw_fd(), libc::F_GETFL);
        assert!(orig_flags >= 0);
        assert_eq!(
            libc::fcntl(
                slave.as_raw_fd(),
                libc::F_SETFL,
                orig_flags | libc::O_NONBLOCK
            ),
            0
        );
        let chunk = [b'X'; 4096];
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut wrote_any = false;
        let mut full_since = None;
        loop {
            assert!(
                Instant::now() < deadline,
                "the PTY output buffer never stayed full"
            );
            let mut n = libc::write(slave.as_raw_fd(), chunk.as_ptr().cast(), chunk.len());
            if n < 0 {
                n = libc::write(slave.as_raw_fd(), chunk.as_ptr().cast(), 1);
            }
            if n > 0 {
                wrote_any = true;
                full_since = None;
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            assert_eq!(
                err.kind(),
                ErrorKind::WouldBlock,
                "unexpected error filling PTY output buffer: {err}"
            );
            if full_since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(300) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(wrote_any, "PTY output buffer was already full before fill");
        assert_eq!(libc::fcntl(slave.as_raw_fd(), libc::F_SETFL, orig_flags), 0);
    }
}

fn takes_output(slave: &File) -> bool {
    let mut out = libc::pollfd {
        fd: slave.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `out` is a valid writable `pollfd` for the duration of `poll`.
    let rc = unsafe { libc::poll(&raw mut out, 1, 0) };
    assert!(rc >= 0, "poll: {}", std::io::Error::last_os_error());
    out.revents & libc::POLLOUT != 0
}

#[test]
fn ctrl_c_with_stopped_output_cancels_and_restores_terminal() {
    let fx = Fixture::new();
    let before = fx.snapshot_data_dir();

    let cases: [(&str, &[&str]); 2] = [("app-id", &[]), ("key-file", &["--app-id", "777"])];
    for (label, args) in cases {
        let (mut master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);
        assert_ne!(
            orig.1 & libc::IXON,
            0,
            "{label}: test PTY must start with IXON enabled"
        );

        // Stop PTY output with Ctrl-S before starting `sandyard push on`.
        write_all_nonblock(&mut master, b"\x13", Duration::from_secs(2));
        thread::sleep(Duration::from_millis(50));

        let base_cmd = fx.push_on_cmd(args);
        let mut cmd = Command::new("/usr/bin/setsid");
        cmd.env_clear();
        for (k, v) in base_cmd.get_envs() {
            if let Some(val) = v {
                cmd.env(k, val);
            }
        }
        cmd.arg("--ctty")
            .arg(base_cmd.get_program())
            .args(base_cmd.get_args())
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap());

        let mut child = cmd.spawn().unwrap();
        let mut screen = Vec::new();
        thread::sleep(Duration::from_millis(400));
        assert!(
            child.try_wait().unwrap().is_none(),
            "{label}: child exited before Ctrl-C"
        );

        write_all_nonblock(&mut master, b"\x03", Duration::from_secs(2));
        let status =
            wait_child_draining(&mut master, &mut child, &mut screen, Duration::from_secs(5));
        let text = String::from_utf8_lossy(&screen);
        assert_eq!(
            status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: expected refusal exit after Ctrl-C with stopped output, got {status:?}\n{text}"
        );
        assert!(
            text.contains(CANCELLED_MSG),
            "{label}: expected {CANCELLED_MSG:?} after Ctrl-C with stopped output, got:\n{text}"
        );
        assert_eq!(
            termios_of(&slave),
            orig,
            "{label}: terminal settings not restored after Ctrl-C with stopped output"
        );
        assert_eq!(fx.snapshot_data_dir(), before);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }
}

#[test]
fn sigterm_with_stopped_output_cancels_and_restores_terminal() {
    let fx = Fixture::new();
    let before = fx.snapshot_data_dir();

    // 1. Ctrl-S before the prompt, then SIGTERM: must cancel cleanly with Cancelled and old settings.
    for (label, args) in [("app-id", &[][..]), ("key-file", &["--app-id", "777"][..])] {
        let (mut master, mut slave) = open_pty_pair();
        set_nonblock(&master);
        let orig = termios_of(&slave);
        write_all_nonblock(&mut master, b"\x13", Duration::from_secs(2));
        thread::sleep(Duration::from_millis(50));

        let mut child = fx
            .push_on_cmd(args)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut screen = Vec::new();
        thread::sleep(Duration::from_millis(400));
        assert!(
            child.try_wait().unwrap().is_none(),
            "{label}: child exited before SIGTERM"
        );

        // SAFETY: `child.id()` belongs to our live unreaped child.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        let status =
            wait_child_draining(&mut master, &mut child, &mut screen, Duration::from_secs(5));
        let text = String::from_utf8_lossy(&screen);
        assert_eq!(
            status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: expected refusal exit after SIGTERM with Ctrl-S, got {status:?}\n{text}"
        );
        assert!(
            text.contains(CANCELLED_MSG),
            "{label}: expected {CANCELLED_MSG:?} after SIGTERM with Ctrl-S, got:\n{text}"
        );
        assert_eq!(
            termios_of(&slave),
            orig,
            "{label}: terminal settings not restored after SIGTERM with Ctrl-S"
        );
        assert_eq!(fx.snapshot_data_dir(), before);
        assert_next_reader_gets_only_marker(&mut master, &mut slave);
    }

    // 2. Window reads nothing (full PTY output buffer), then ONE SIGTERM: must exit on the first
    // signal without hanging in prompt or refusal writes, and restore terminal settings.
    {
        let (_master, slave) = open_pty_pair();
        let orig = termios_of(&slave);
        fill_pty_output_buffer(&slave);

        let mut child = fx
            .push_on_cmd(&[])
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(400));
        assert!(
            child.try_wait().unwrap().is_none(),
            "child exited before SIGTERM on full PTY"
        );
        assert!(
            !takes_output(&slave),
            "the PTY window took output again, so this would prove nothing"
        );

        // SAFETY: `child.id()` belongs to our live unreaped child.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child hung after first SIGTERM when PTY window read nothing");
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            status.code(),
            Some(REFUSAL_EXIT_CODE),
            "expected refusal exit after first SIGTERM on full PTY, got {status:?}"
        );
        assert_eq!(
            termios_of(&slave),
            orig,
            "terminal settings not restored after SIGTERM on full PTY"
        );
        assert_eq!(fx.snapshot_data_dir(), before);
    }
}
