//! Shared fixtures for the installed-program adversarial suite against `sandyard test`.
//!
//! Every fixture drives the installed `sandyard` binary through [`Owner::new`] and uses only
//! throwaway folders, planted markers, and fake credentials.

use crate::helpers::{
    failpoints::{git, with_closed_memory},
    owner::{Owner, end},
    terminal::Window,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sandyard::{
    push::github::{ProjectPushConfig, store_app_for_test},
    types::{PresetKind, YardId},
    yards,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, Permissions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

pub const PLANTED_SIGN_IN: &str = "planted-sign-in-marker-7a3c";
pub const PLANTED_BESIDE: &str = "planted-beside-marker-9b4d";
pub const PLANTED_KEY: &str = "planted-api-key-0123456789abcdef";
pub const PLANTED_MODEL_KEY: &str = "planted-model-key-fedcba987654";
pub const PLANTED_SETTINGS_ENV: &str = "planted-settings-env-4e1f";
pub const PLANTED_EXTRA_ENV: &str = "planted-extra-env-6d2a";
pub const PLANTED_RO: &str = "planted-read-only-marker-8c5e";
pub const PLANTED_HOST: &str = "planted-host-secret-2f9b";
pub const PLANTED_MAVEN_URL: &str = "https://user:planted-maven-pass@mirror.example/repo";
pub const REPOSITORY: &str = "Owner/Repo";

const MODEL_GOOD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

/// Every agent preset and its planted sign-in file inside the yard home.
pub const AGENTS: [(PresetKind, &str, &str); 4] = [
    (PresetKind::Claude, "claude", ".claude/.credentials.json"),
    (PresetKind::Codex, "codex", ".codex/auth.json"),
    (PresetKind::Grok, "grok", ".grok/auth.json"),
    (PresetKind::Omp, "omp", ".omp/agent/agent.db"),
];

/// Files beside the five copied package folders that can hold credentials.
pub const BESIDE: [&str; 6] = [
    ".cargo/credentials.toml",
    ".npmrc",
    ".m2/settings.xml",
    ".config/pip/pip.conf",
    ".config/go/env",
    ".netrc",
];

/// Minimal local TLS 1.3 `llama-server` stand-in on loopback (`127.0.0.1:0`) with a pinned
/// self-signed certificate. Works against the installed release binary.
pub struct ModelServer {
    _dir: tempfile::TempDir,
    pub address: SocketAddr,
    pub certificate: PathBuf,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    ended: Arc<AtomicBool>,
}

impl ModelServer {
    pub fn start() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let made = Command::new("/usr/bin/openssl")
            .env_clear()
            .current_dir(dir.path())
            .args(["req", "-x509", "-newkey", "ec", "-nodes", "-days", "1"])
            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
            .args([
                "-subj",
                "/CN=model",
                "-keyout",
                "key",
                "-out",
                "certificate",
            ])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let certificate = CertificateDer::from_pem_file(dir.path().join("certificate")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.path().join("key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cert_path = dir.path().join("certificate");
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let ended = Arc::new(AtomicBool::new(false));
        let (c_conn, c_req, c_end) = (
            Arc::clone(&connections),
            Arc::clone(&requests),
            Arc::clone(&ended),
        );
        thread::spawn(move || {
            for tcp in listener.incoming() {
                if c_end.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(tcp) = tcp else {
                    break;
                };
                c_conn.fetch_add(1, Ordering::SeqCst);
                let (cfg, reqs) = (Arc::clone(&config), Arc::clone(&c_req));
                thread::spawn(move || {
                    let Ok(conn) = ServerConnection::new(cfg) else {
                        return;
                    };
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        match tls.read(&mut buf) {
                            Ok(n) if n > 0 => {
                                all.extend_from_slice(&buf[..n]);
                                if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                            }
                            _ => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&all[..header_end]);
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut read = all.len() - header_end;
                    while read < len {
                        match tls.read(&mut buf) {
                            Ok(n) if n > 0 => {
                                all.extend_from_slice(&buf[..n]);
                                read += n;
                            }
                            _ => return,
                        }
                    }
                    reqs.lock().unwrap().push(all);
                    let _ = tls.write_all(MODEL_GOOD);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        Self {
            _dir: dir,
            address,
            certificate: cert_path,
            connections,
            requests,
            ended,
        }
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn all_requests_text(&self) -> String {
        let joined = self.requests.lock().unwrap().concat();
        String::from_utf8_lossy(&joined).into_owned()
    }
}

impl Drop for ModelServer {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

/// Approves `.sandyard.toml` using the installed `sandyard approve` in a real PTY.
pub fn approve_settings(owner: &Owner) {
    let mut window = Window::new(50, 200);
    let mut proc = window.start(owner.sandyard().arg("approve"));
    window.read_to("Approve these settings?");
    window.type_in("yes\r");
    let status = proc.end();
    assert_eq!(status.code(), Some(0), "approve failed: {}", window.shown());
}

/// Registers a fake API key for `host` through the installed `sandyard key add`.
pub fn add_key(owner: &Owner, name: &str, host: &str, project: &Path) {
    let mut cmd = owner.sandyard();
    cmd.args([
        "key",
        "add",
        name,
        "--host",
        host,
        "--header",
        "x-api-key",
        "--method",
        "GET",
        "--path",
        "/page",
        "--project",
    ])
    .arg(project)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PLANTED_KEY}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "key add failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Registers a local TLS `llama-server` model route through the installed `sandyard model add`.
pub fn add_model_server(owner: &Owner, name: &str, server: &ModelServer) {
    let mut cmd = owner.sandyard();
    cmd.args([
        "model",
        "add",
        name,
        "--server",
        "llama-server",
        "--address",
        &server.address.to_string(),
        "--certificate",
    ])
    .arg(&server.certificate)
    .args(["--model", "qwen3-coder", "--key"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PLANTED_MODEL_KEY}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "model add failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Plants a fake GitHub App key and per-project push configuration so ordinary runs open
/// `git.sandyard.internal` and mark `"push":true` in `/run/sandyard/yard.json`.
pub fn plant_push_access(owner: &Owner, project_dir: &Path) {
    let paths = owner.paths();
    let share = paths.yards_dir.parent().unwrap();
    sandyard::folders::ensure_private_dir(share).unwrap();
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let made = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(tmp.path())
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "app.pem",
        ])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let app = fs::read(tmp.path().join("app.pem")).unwrap();
    let project = yards::identify_project(project_dir).unwrap();
    let grants = [(&*project.project_id, &*project.grant_id)];
    with_closed_memory(|| {
        store_app_for_test(&paths, 7, Some(&app), None, &grants).unwrap();
    });
    let pushing = share.join("push/projects");
    sandyard::folders::ensure_private_dir(&pushing).unwrap();
    let settings = ProjectPushConfig {
        project_id: project.project_id.clone(),
        repository: REPOSITORY.into(),
        repository_id: 9,
        installation_id: 8,
        app_id: 7,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    let file = pushing.join(format!("{}.json", project.project_id));
    crate::helpers::write(&file, serde_json::to_vec(&settings).unwrap(), 0o600);
}

/// Writes `content` creating parent directories, with explicit file mode.
pub fn write_file(path: &Path, content: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// The five package folders that `sandyard test` copies into the fresh home (kept independent of
/// `sandyard::test::packages::FOLDERS` so widening the product list turns the attack suite red).
pub const PACKAGE_FOLDERS: [&str; 5] = [
    ".cargo/registry",
    "go/pkg/mod",
    ".cache/uv",
    ".local/share/pnpm",
    ".m2/repository",
];

/// Populates all five copied package folders with original markers, Go read-only entries, and
/// Maven resolver notes holding a planted URL credential.
pub fn populate_packages(home: &Path) {
    for folder in PACKAGE_FOLDERS {
        let dir = home.join(folder).join("pkg");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("orig.txt");
        if file.exists() {
            let _ = fs::set_permissions(&dir, Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&file, Permissions::from_mode(0o644));
        }
        write_file(&file, format!("orig-{folder}\n").as_bytes(), 0o644);
    }
    // Go keeps downloaded modules read-only (0555 dir, 0444 file).
    let go_pkg = home.join("go/pkg/mod/pkg");
    fs::set_permissions(go_pkg.join("orig.txt"), Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&go_pkg, Permissions::from_mode(0o555)).unwrap();
    // Maven resolver notes that Sandyard strips before the test starts.
    write_file(
        &home.join(".m2/repository/pkg/resolver-status.properties"),
        format!("url={PLANTED_MAVEN_URL}\n").as_bytes(),
        0o600,
    );
    write_file(
        &home.join(".m2/repository/pkg/artifact.jar.lastUpdated"),
        format!("# {PLANTED_MAVEN_URL}\n").as_bytes(),
        0o600,
    );
}

/// Restores writable permissions inside `root` before teardown or cleanup (for Go `0555` dirs).
pub fn make_writable(root: &Path) {
    if !root.exists() {
        return;
    }
    let mut stack = vec![root.to_owned()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(&path, Permissions::from_mode(0o755));
            if let Ok(entries) = fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        }
    }
}

/// Returns `(copy_dir, yard_home, lock_file)` for an existing yard.
pub fn yard_paths(owner: &Owner, yard: &str) -> (PathBuf, PathBuf, PathBuf) {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let yard_id = YardId::new(yard).unwrap();
    let layout = yards::find_existing_yard(&owner.paths(), &project, None, Some(&yard_id)).unwrap();
    let lock = layout.yard_dir.join(".lock");
    (layout.copy_dir, layout.yard_home, lock)
}

/// Exact recursive snapshot of `(mode, ino, content_or_target)` for proving byte-for-byte and
/// inode-for-inode invariance across a test.
pub fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (u32, u64, Vec<u8>)> {
    let mut map = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(path) = todo.pop() {
        let info = fs::symlink_metadata(&path).unwrap();
        let kind = info.file_type();
        let data = if kind.is_dir() {
            for entry in fs::read_dir(&path).unwrap() {
                todo.push(entry.unwrap().path());
            }
            Vec::new()
        } else if kind.is_symlink() {
            fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_encoded_bytes()
        } else if kind.is_file() {
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        let rel = path.strip_prefix(root).unwrap().to_owned();
        map.insert(rel, (info.mode(), info.ino(), data));
    }
    map
}

/// Runs `sandyard test` with the installed program.
pub fn run_test(owner: &Owner, args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = owner.sandyard();
    cmd.arg("test").args(args).stdin(Stdio::null());
    end(&mut cmd)
}

/// Validates a `--json` line emitted by `sandyard test` against `docs/schema/test.json`.
pub fn validate_test_json(raw: &str) -> Value {
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 1, "expected one JSON line, got: {raw:?}");
    let value: Value = serde_json::from_str(lines[0]).expect("valid JSON line");
    let schema: Value = serde_json::from_str(include_str!("../../docs/schema/test.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "schema violations: {errors:?}\njson: {value}"
    );
    value
}

/// Extracts the value after the last `key ` line (stripping a leading `| ` test bar when present).
#[track_caller]
pub fn said<'a>(out: &'a str, key: &str) -> &'a str {
    out.lines()
        .rev()
        .filter_map(|line| {
            let line = line.strip_prefix("| ").unwrap_or(line);
            line.strip_prefix(key)?.strip_prefix(' ')
        })
        .next()
        .unwrap_or_else(|| panic!("missing line `{key} ...` in:\n{out}"))
}

/// Small loopback ext4 filesystem mounted over `path` so disk-reserve attacks are fast,
/// deterministic on any host filesystem (including btrfs on Arch), and isolated from the host disk.
pub struct MountedDisk(pub PathBuf);

impl MountedDisk {
    pub fn sized(path: PathBuf, image: &Path, bytes: u64) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let owner = fs::metadata(&path).unwrap();
        fs::File::create_new(image).unwrap().set_len(bytes).unwrap();
        let opts = format!("root_owner={}:{}", owner.uid(), owner.gid());
        assert!(
            Command::new("mkfs.ext4")
                .args(["-q", "-m", "0", "-E", &opts])
                .arg(image)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("sudo")
                .args(["-n", "mount", "-o", "loop,nosuid,nodev"])
                .arg(image)
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        Self(path)
    }
}

impl Drop for MountedDisk {
    fn drop(&mut self) {
        let status = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.0)
            .status();
        if !status.is_ok_and(|s| s.success()) {
            eprintln!("Could not unmount test disk {}", self.0.display());
            if !std::thread::panicking() {
                panic!("test disk still mounted");
            }
        }
    }
}

/// Returns available bytes on the filesystem containing `path` using `df -B1`.
pub fn available_bytes(path: &Path) -> u64 {
    let out = Command::new("/usr/bin/df")
        .env_clear()
        .args(["-B1", "--output=avail"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines()
        .last()
        .unwrap()
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("df parse failed on {text:?}: {e}"))
}

/// Commits all files in `dir` with a fixed test identity and returns the commit hash.
pub fn commit_all(dir: &Path, msg: &str) -> String {
    git(dir, &["add", "-A"]);
    git(
        dir,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            msg,
        ],
    );
    let out = crate::helpers::git::git_command(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Runs `/usr/bin/curl` on the host outside any yard with a cleared environment and returns the
/// HTTP status code string.
pub fn host_curl_status(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-sk",
            "--max-time",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
        ])
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Sends one framed `PostClientRequest` (`Kind::Request = 9`) directly to a running yard's
/// `RUN.sock` and returns the raw reply bytes as lossy UTF-8.
pub fn run_socket_request(owner: &Owner, run: &str, request: &Value) -> String {
    let dir = fs::File::open(owner.paths().runtime_dir).unwrap();
    let door = format!("/proc/self/fd/{}/{run}.sock", dir.as_raw_fd());
    let mut stream = UnixStream::connect(door).unwrap();
    let body = request.to_string().into_bytes();
    stream.write_all(&[9]).unwrap();
    let len = u32::try_from(body.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let (mut answer, mut piece) = (Vec::new(), [0u8; 4096]);
    while let Ok(size @ 1..) = stream.read(&mut piece) {
        answer.extend_from_slice(&piece[..size]);
    }
    String::from_utf8_lossy(&answer).into_owned()
}
