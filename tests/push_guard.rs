//! The Git push guard (card G03): F73, F74 (the Git route and renewal), F78 and F79, against a
//! fake GitHub with a real `git http-backend` behind it. Nothing here talks to GitHub.
//!
//! Where each group runs:
//! - the route process alone, behind a small local proxy that hands each connection over as the
//!   filter does, with real Git as the client: anywhere (it starts no sandbox);
//! - whole yards through the real program, with a packet-free scan of the yard for the token:
//!   the step "All tests of the supervisor" of `ci.yml`.
//!
//! Every token, key and certificate here is made up by the test.

mod helpers;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};

use helpers::failpoints::outside;
use helpers::git::{disable_auto_maintenance, git_command, with_no_auto_maintenance_sh};
use helpers::owner::{Owner, end};
use sandyard::push::github::{ProjectPushConfig, store_app_credentials};
use sandyard::push::guard::{
    FORCE_UNKNOWN, GIT_LFS, NOT_GIT, NOT_ON_GITHUB, NOT_UNDERSTOOD, OTHER_REF, OTHER_REPOSITORY,
    PUSH_CERTIFICATE, PUSH_OPTIONS, REF_DELETION, REFUSED_WITH_OTHERS,
};
use sandyard::routes::{
    GIT_ROUTE, Route, RouteHandle, RouteKind, RouteSpec, hand_over, route_link, spawn_route_process,
};
use sandyard::types::{ConnectionDecision, LogEvent, RunId, SandyardPaths, YardId};
use sandyard::wall::git_route_config;
use sandyard::yards::{acquire_yard, identify_project};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const OWNER_REPO: &str = "Owner/Repo";
const APP_ID: u64 = 77;
const INSTALLATION: u64 = 313;
const REPOSITORY_ID: u64 = 4242;
const ZERO: &str = "0000000000000000000000000000000000000000";
const PATIENCE: Duration = Duration::from_secs(30);

fn tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn openssl(args: &[&str], dir: &Path) {
    let out = Command::new("/usr/bin/openssl")
        .env_clear()
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A throwaway App key, made here.
fn app_key(dir: &Path) -> Vec<u8> {
    openssl(
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "app.pem",
        ],
        dir,
    );
    let key = fs::read(dir.join("app.pem")).unwrap();
    fs::remove_file(dir.join("app.pem")).unwrap();
    key
}

/// A throwaway certificate authority and a certificate for both of GitHub's names, signed by it.
/// Returns the authority's file, and the certificate and key of the server.
fn certificates(dir: &Path) -> (PathBuf, Vec<u8>, Vec<u8>) {
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Fake CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-days",
            "1",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
        dir,
    );
    openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=github.com",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ],
        dir,
    );
    fs::write(
        dir.join("leaf.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\nsubjectAltName=DNS:github.com,DNS:api.github.com\n",
    )
    .unwrap();
    openssl(
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "leaf.pem",
        ],
        dir,
    );
    let leaf = fs::read(dir.join("leaf.pem")).unwrap();
    let key = fs::read(dir.join("leaf.key")).unwrap();
    for name in [
        "ca.key", "leaf.key", "leaf.csr", "leaf.ext", "leaf.pem", "ca.srl",
    ] {
        let _ = fs::remove_file(dir.join(name));
    }
    (dir.join("ca.pem"), leaf, key)
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                T[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    out
}

fn unbase64(text: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for b in text.bytes().filter(|&b| b != b'=') {
        bits = (bits << 6) | T.iter().position(|&t| t == b)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// `YYYY-MM-DDTHH:MM:SSZ` of a Unix time.
fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------
// A fake GitHub: its API for the App, and Git over HTTPS through `git http-backend`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    /// The made-up token of a Git request, when it had one.
    token: Option<String>,
}

struct Minted {
    token: String,
    good_until: Instant,
    revoked: bool,
}

type OneShot = Box<dyn FnOnce() + Send>;
type OneShotHook = Mutex<Option<OneShot>>;
type MintHook = Mutex<Option<Arc<dyn Fn() + Send + Sync>>>;

#[derive(Default)]
struct FakeState {
    minted: Mutex<Vec<Minted>>,
    /// How long a new push token is good, at this fake.
    life: Mutex<Option<Duration>>,
    /// How much longer than `life` the fake still takes a push token. `expires_at` does not
    /// count it, so the route renews while the old token is still good.
    grace: Mutex<Duration>,
    seen: Mutex<Vec<Seen>>,
    /// Git requests that the fake answered with `401`.
    refused: Mutex<usize>,
    /// While set, the fake does not revoke a token and answers `500`.
    keep_tokens: AtomicBool,
    /// While set, the fake does not answer when it is asked to revoke a token.
    hold_revocations: AtomicBool,
    /// The fake refuses the next Git request with this end of its path with `401`, although its
    /// token is good. It runs the hook before it answers.
    refuse_next: Mutex<Option<(&'static str, OneShot)>>,
    /// Incremented right after reading an HTTP request's headers (before reading its body).
    head_seen: AtomicUsize,
    /// Run once on the next accepted TCP connection before the TLS handshake starts.
    on_next_tls: OneShotHook,
    /// Run on token minting right before sending `201 Created` (after recording `Minted`).
    on_mint: MintHook,
}

impl FakeState {
    fn tokens(&self) -> Vec<String> {
        let minted = self.minted.lock().unwrap();
        minted.iter().map(|m| m.token.clone()).collect()
    }

    fn valid(&self, token: &str) -> bool {
        let minted = self.minted.lock().unwrap();
        minted
            .iter()
            .any(|m| m.token == token && !m.revoked && Instant::now() < m.good_until)
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

struct Fake {
    addr: SocketAddr,
    ca: PathBuf,
    /// `GIT_PROJECT_ROOT` of `git http-backend`.
    root: PathBuf,
    state: Arc<FakeState>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl Fake {
    fn start(dir: &Path) -> Self {
        let (ca, leaf, key) = certificates(dir);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&leaf)
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key).unwrap();
        #[allow(deprecated)]
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let config = Arc::new(config);
        let root = dir.join("github");
        fs::create_dir_all(&root).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(FakeState::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st, r) = (Arc::clone(&state), Arc::clone(&stop), root.clone());
        let join = thread::spawn(move || {
            for tcp in listener.incoming() {
                if st.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(tcp) = tcp else { continue };
                let (config, state, root) = (Arc::clone(&config), Arc::clone(&s), r.clone());
                thread::spawn(move || {
                    let _ = tcp.set_read_timeout(Some(PATIENCE));
                    if let Some(hook) = state.on_next_tls.lock().unwrap().take() {
                        hook();
                    }
                    let Ok(connection) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(connection, tcp);
                    let _ = answer(&mut tls, &state, &root);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        Self {
            addr,
            ca,
            root,
            state,
            stop,
            join: Some(join),
        }
    }

    /// Makes the bare repository `name` (`OWNER/REPO`) with one commit on `main`.
    fn repository(&self, name: &str, work: &Path) -> String {
        let bare = self.root.join(format!("{name}.git"));
        fs::create_dir_all(&bare).unwrap();
        run_ok(
            disable_auto_maintenance(&mut Command::new("git"))
                .args(["init", "-q", "--bare", "-b", "main"])
                .arg(&bare),
        );
        let seed = work.join(format!("seed-{}", name.replace('/', "-")));
        run_ok(
            disable_auto_maintenance(&mut Command::new("git"))
                .args(["init", "-q", "-b", "main"])
                .arg(&seed),
        );
        fs::write(seed.join("README"), "the first commit\n").unwrap();
        git_plain(&seed, &["add", "README"]);
        git_plain(&seed, &["commit", "-q", "-m", "first"]);
        git_plain(&seed, &["push", "-q", bare.to_str().unwrap(), "main"]);
        String::from_utf8(git_plain(&seed, &["rev-parse", "HEAD"]).stdout)
            .unwrap()
            .trim()
            .to_owned()
    }

    /// Every reference of a repository here, with its commit.
    fn refs(&self, name: &str) -> BTreeMap<String, String> {
        let bare = self.root.join(format!("{name}.git"));
        let out = run_ok(
            disable_auto_maintenance(&mut Command::new("git"))
                .arg("--git-dir")
                .arg(&bare)
                .args(["for-each-ref", "--format=%(refname) %(objectname)"]),
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| {
                let (r, o) = l.split_once(' ').unwrap();
                (r.to_owned(), o.to_owned())
            })
            .collect()
    }

    /// The test file that sends a test build of the program to this fake.
    fn point_at(&self, paths: &SandyardPaths) {
        let file = paths.config_file.with_file_name("test-github");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, format!("{} {}\n", self.addr, self.ca.display())).unwrap();
    }

    /// A token that the fake takes, given to a test directly as the positive control.
    fn control_token(&self) -> String {
        let token = made_up_token();
        self.state.minted.lock().unwrap().push(Minted {
            token: token.clone(),
            good_until: Instant::now() + Duration::from_secs(600),
            revoked: false,
        });
        token
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn made_up_token() -> String {
    let mut bytes = [0u8; 18];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("ghs_madeup{hex}")
}

struct FakeRequest {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl FakeRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_fake_request(stream: &mut impl Read, head_seen: &AtomicUsize) -> io::Result<FakeRequest> {
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end().to_owned();
        if line.is_empty() {
            head_seen.fetch_add(1, Ordering::SeqCst);
            break;
        }
        lines.push(line);
    }
    let mut words = lines[0].split(' ');
    let method = words.next().unwrap_or_default().to_owned();
    let target = words.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = lines[1..]
        .iter()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let mut request = FakeRequest {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body: Vec::new(),
    };
    if let Some(length) = request.header("content-length") {
        let mut body = vec![0u8; length.parse().unwrap()];
        reader.read_exact(&mut body)?;
        request.body = body;
    } else if request.header("transfer-encoding").is_some() {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim(), 16)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            let mut chunk = vec![0u8; size + 2];
            reader.read_exact(&mut chunk)?;
            if size == 0 {
                break;
            }
            request.body.extend_from_slice(&chunk[..size]);
        }
    }
    Ok(request)
}

fn reply(stream: &mut impl Write, status: u16, kind: &str, body: &[u8]) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} Fake\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         WWW-Authenticate: Basic realm=\"fake\"\r\nSet-Cookie: fake=1\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn answer(stream: &mut (impl Read + Write), state: &FakeState, root: &Path) -> io::Result<()> {
    let request = read_fake_request(stream, &state.head_seen)?;
    let auth = request.header("authorization").unwrap_or("").to_owned();
    let token = auth
        .strip_prefix("Basic ")
        .and_then(unbase64)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| t.strip_prefix("x-access-token:").map(str::to_owned));
    let full = if request.query.is_empty() {
        request.path.clone()
    } else {
        format!("{}?{}", request.path, request.query)
    };
    state.seen.lock().unwrap().push(Seen {
        method: request.method.clone(),
        path: full.clone(),
        token: token.clone(),
    });
    let json_reply = |stream: &mut _, status, value: Value| {
        reply(
            stream,
            status,
            "application/json",
            value.to_string().as_bytes(),
        )
    };
    let (owner, repo) = OWNER_REPO.split_once('/').unwrap();
    // The API of the App: only with the App's own signature or a token of it.
    let jwt = auth.starts_with("Bearer ey");
    match (request.method.as_str(), full.as_str()) {
        ("POST", path) if path == format!("/app/installations/{INSTALLATION}/access_tokens") => {
            assert!(jwt, "minting without the App's signature");
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["repository_ids"], json!([REPOSITORY_ID]));
            let mut permissions = body["permissions"].clone();
            let push = permissions == json!({"contents": "write"});
            permissions["metadata"] = json!("read");
            let life = state
                .life
                .lock()
                .unwrap()
                .unwrap_or(Duration::from_secs(3600));
            let token = made_up_token();
            let grace = *state.grace.lock().unwrap();
            state.minted.lock().unwrap().push(Minted {
                token: token.clone(),
                good_until: Instant::now()
                    + if push {
                        life + grace
                    } else {
                        Duration::from_secs(600)
                    },
                revoked: false,
            });
            let hook = state.on_mint.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
            // The route renews 10 minutes before `expires_at`: then the fake stops taking it.
            let expires = now_secs() + 600 + life.as_secs();
            return json_reply(
                stream,
                201,
                json!({
                    "token": token,
                    "expires_at": rfc3339(expires),
                    "repository_selection": "selected",
                    "permissions": permissions,
                    "repositories": [{"id": REPOSITORY_ID, "name": repo}],
                }),
            );
        }
        ("DELETE", "/installation/token") => {
            let end = Instant::now() + PATIENCE;
            while state.hold_revocations.load(Ordering::SeqCst) && Instant::now() < end {
                thread::sleep(Duration::from_millis(20));
            }
            if state.keep_tokens.load(Ordering::SeqCst) {
                return reply(stream, 500, "text/plain", auth.as_bytes());
            }
            let alive = |bearer| state.valid(bearer);
            if !auth.strip_prefix("Bearer ").is_some_and(alive) {
                return reply(stream, 401, "text/plain", b"bad credentials\n");
            }
            if let Some(bearer) = auth.strip_prefix("Bearer ") {
                for m in state.minted.lock().unwrap().iter_mut() {
                    if m.token == bearer {
                        m.revoked = true;
                    }
                }
            }
            return reply(stream, 204, "text/plain", b"");
        }
        ("GET", path) if path == format!("/repos/{OWNER_REPO}/installation") => {
            return json_reply(stream, 200, json!({"id": INSTALLATION, "app_id": APP_ID}));
        }
        ("GET", path) if path == format!("/repos/{OWNER_REPO}") => {
            return json_reply(
                stream,
                200,
                json!({"id": REPOSITORY_ID, "full_name": OWNER_REPO, "default_branch": "main",
                       "fork": false}),
            );
        }
        ("GET", path) if path.starts_with(&format!("/repos/{OWNER_REPO}/rulesets?")) => {
            return json_reply(stream, 200, json!([{"id": 42, "target": "branch"}]));
        }
        ("GET", path) if path.starts_with(&format!("/repos/{OWNER_REPO}/rulesets/42")) => {
            return json_reply(
                stream,
                200,
                json!({"id": 42, "name": "protect-main", "target": "branch",
                       "enforcement": "active", "current_user_can_bypass": "never",
                       "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                       "rules": [{"type": "update"}]}),
            );
        }
        ("GET", path) if path.starts_with(&format!("/repos/{OWNER_REPO}/rules/branches/main")) => {
            return json_reply(stream, 200, json!([{"type": "update", "ruleset_id": 42}]));
        }
        _ => {}
    }
    // Git over HTTPS, only with a good token.
    let git = request.path.starts_with(&format!("/{owner}/")) && request.path.contains(".git/");
    if !git {
        return reply(stream, 404, "text/plain", b"not here\n");
    }
    let refuse =
        (state.refuse_next.lock().unwrap()).take_if(|(path, _)| request.path.ends_with(*path));
    let refused = refuse.is_some();
    if let Some((_, hook)) = refuse {
        hook();
    }
    if refused || !token.as_deref().is_some_and(|t| state.valid(t)) {
        *state.refused.lock().unwrap() += 1;
        return reply(stream, 401, "text/plain", b"bad credentials\n");
    }
    let mut cgi = git_command(root);
    cgi.arg("http-backend")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", root)
        .env("REMOTE_USER", "agent")
        .env("REMOTE_ADDR", "127.0.0.1")
        .env("REQUEST_METHOD", &request.method)
        .env("PATH_INFO", &request.path)
        .env("QUERY_STRING", &request.query)
        .env("CONTENT_LENGTH", request.body.len().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (header, variable) in [
        ("content-type", "CONTENT_TYPE"),
        ("git-protocol", "HTTP_GIT_PROTOCOL"),
        ("content-encoding", "HTTP_CONTENT_ENCODING"),
    ] {
        if let Some(value) = request.header(header) {
            cgi.env(variable, value);
        }
    }
    let mut child = cgi.spawn()?;
    let mut input = child.stdin.take().unwrap();
    let body = request.body;
    let feeder = thread::spawn(move || {
        let _ = input.write_all(&body);
    });
    let out = child.wait_with_output()?;
    let _ = feeder.join();
    let split = contains(&out.stdout, b"\r\n\r\n");
    let at = if split {
        out.stdout
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
            + 4
    } else {
        out.stdout.windows(2).position(|w| w == b"\n\n").unwrap() + 2
    };
    let head = String::from_utf8_lossy(&out.stdout[..at]).into_owned();
    let mut status = 200;
    let mut kind = "text/plain".to_owned();
    for line in head.lines() {
        if let Some(code) = line.strip_prefix("Status: ") {
            status = code[..3].parse().unwrap();
        }
        if let Some(value) = line.strip_prefix("Content-Type: ") {
            kind = value.trim().to_owned();
        }
    }
    reply(stream, status, &kind, &out.stdout[at..])
}

// ---------------------------------------------------------------------------
// The owner, the route process and a stand-in for the filter
// ---------------------------------------------------------------------------

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// What `sandyard push on` would have stored: the App key in the secret store, and the push
/// settings of one project.
fn owner_with_pushing(base: &Path) -> (SandyardPaths, String) {
    let paths = SandyardPaths::with_base(base);
    private_dir(&base.join("share/sandyard"));
    store_app_credentials(&paths, APP_ID, &app_key(base)).unwrap();
    let project_id = "ab".repeat(32);
    write_push_config(&paths, &project_id);
    (paths, project_id)
}

fn write_push_config(paths: &SandyardPaths, project_id: &str) {
    let dir = paths.yards_dir.parent().unwrap().join("push/projects");
    private_dir(&dir);
    let config = ProjectPushConfig {
        project_id: project_id.to_owned(),
        repository: OWNER_REPO.to_owned(),
        repository_id: REPOSITORY_ID,
        installation_id: INSTALLATION,
        app_id: APP_ID,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir.join(format!("{project_id}.json")))
        .unwrap();
    file.write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
}

/// The route process of a run with the Git route of `yard-1`, and a proxy on this computer's
/// loopback that hands each connection over to it, as the filter does. Every byte between the
/// client and the route passes through the proxy, and is kept.
struct Guard {
    proxy: SocketAddr,
    traffic: Arc<Mutex<Vec<u8>>>,
    events: mpsc::Receiver<(String, LogEvent)>,
    route: RouteHandle,
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
}

impl Guard {
    fn start(paths: &SandyardPaths, project_id: &str) -> Self {
        let (filters_end, routes_end) = route_link().unwrap();
        let (reader, writer) = io::pipe().unwrap();
        let spec = RouteSpec {
            run_id: RunId::new("20261216-000000-g03").unwrap(),
            routes: vec![Route {
                name: GIT_ROUTE.to_owned(),
                kind: RouteKind::Git {
                    repository: OWNER_REPO.to_owned(),
                    yard: YardId::new("yard-1").unwrap(),
                    project_id: project_id.to_owned(),
                    paths: paths.clone(),
                    app_id: Some(APP_ID),
                },
            }],
        };
        let route = spawn_route_process(Path::new(PROGRAM), &spec, routes_end, writer.into())
            .expect("the route process starts");
        let (send, events) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { break };
                let event: LogEvent = serde_json::from_str(&line).expect("an event of the log");
                if send.send((line, event)).is_err() {
                    break;
                }
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let link = UnixStream::from(filters_end);
        let traffic = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let (t, st, n) = (
            Arc::clone(&traffic),
            Arc::clone(&stop),
            Arc::clone(&connections),
        );
        thread::spawn(move || {
            for client in listener.incoming() {
                if st.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(client) = client else { continue };
                n.fetch_add(1, Ordering::SeqCst);
                let (ours, theirs) = UnixStream::pair().unwrap();
                hand_over(&link, GIT_ROUTE, &theirs).unwrap();
                drop(theirs);
                splice(client, ours, Arc::clone(&t));
            }
        });
        Self {
            proxy,
            traffic,
            events,
            route,
            stop,
            connections,
        }
    }

    /// The events of the log until they are quiet for a moment.
    fn events(&self) -> Vec<(String, LogEvent)> {
        let mut all = Vec::new();
        while let Ok(event) = self.events.recv_timeout(Duration::from_millis(700)) {
            all.push(event);
        }
        all
    }

    /// The events of the log up to and with the next one that is `wanted`.
    fn events_until(&self, wanted: impl Fn(&LogEvent) -> bool) -> Vec<(String, LogEvent)> {
        let (mut all, end) = (Vec::new(), Instant::now() + PATIENCE);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let Ok(event) = self.events.recv_timeout(left) else {
                panic!("the event does not come: {all:?}");
            };
            let found = wanted(&event.1);
            all.push(event);
            if found {
                return all;
            }
        }
    }

    fn traffic(&self) -> Vec<u8> {
        self.traffic.lock().unwrap().clone()
    }

    /// One plain request through the proxy, as the yard sends it. Returns the status and body.
    fn raw(&self, head: &str, body: &[u8]) -> (u16, String) {
        raw(self.proxy, head, body)
    }

    /// Sends `bytes` at once and closes the sending side, then reads every byte of the answer.
    fn exchange(&self, bytes: &[u8]) -> String {
        let mut tcp = TcpStream::connect(self.proxy).unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        let _ = tcp.write_all(bytes);
        let _ = tcp.shutdown(std::net::Shutdown::Write);
        let mut answer = Vec::new();
        let _ = tcp.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer).into_owned()
    }
}

/// [`Guard::raw`] for another thread, which cannot have the guard.
fn raw(proxy: SocketAddr, head: &str, body: &[u8]) -> (u16, String) {
    let mut tcp = TcpStream::connect(proxy).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    tcp.write_all(head.as_bytes()).unwrap();
    let _ = tcp.write_all(body);
    let mut answer = Vec::new();
    let _ = tcp.read_to_end(&mut answer);
    status_and_body(&answer)
}

/// The status and the body of a raw answer.
fn status_and_body(answer: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(answer).into_owned();
    let status = text
        .get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no answer: {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_owned();
    (status, body)
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.proxy);
    }
}

/// Copies both ways between the client and the route, and keeps every byte.
fn splice(client: TcpStream, route: UnixStream, traffic: Arc<Mutex<Vec<u8>>>) {
    let (mut c_in, mut r_out) = (client.try_clone().unwrap(), route.try_clone().unwrap());
    let kept = Arc::clone(&traffic);
    thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(n) = c_in.read(&mut buffer) {
            if n == 0 || r_out.write_all(&buffer[..n]).is_err() {
                break;
            }
            kept.lock().unwrap().extend_from_slice(&buffer[..n]);
        }
        let _ = r_out.shutdown(Shutdown::Write);
    });
    let (mut r_in, mut c_out) = (route, client);
    thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        while let Ok(n) = r_in.read(&mut buffer) {
            if n == 0 || c_out.write_all(&buffer[..n]).is_err() {
                break;
            }
            traffic.lock().unwrap().extend_from_slice(&buffer[..n]);
        }
        let _ = c_out.shutdown(Shutdown::Both);
    });
}

fn run_ok(command: &mut Command) -> Output {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Git with no settings of the owner.
fn git_plain(dir: &Path, args: &[&str]) -> Output {
    run_ok(
        disable_auto_maintenance(&mut Command::new("git"))
            .current_dir(dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args),
    )
}

/// The client in the yard: Git with exactly the `.gitconfig` that a yard with pushing gets, and
/// the proxy as nono's.
struct Client {
    home: PathBuf,
    proxy: SocketAddr,
    marker: String,
}

impl Client {
    fn new(dir: &Path, proxy: SocketAddr) -> Self {
        let home = dir.join("client-home");
        fs::create_dir_all(&home).unwrap();
        let mut config = git_route_config(OWNER_REPO).unwrap();
        config.push_str("[user]\n\tname = Agent\n\temail = agent@example.invalid\n");
        fs::write(home.join(".gitconfig"), config).unwrap();
        Self {
            home,
            proxy,
            marker: format!("ENV-MARKER-{}", made_up_token()),
        }
    }

    fn git(&self, dir: &Path, args: &[&str]) -> Output {
        disable_auto_maintenance(&mut Command::new("git"))
            .current_dir(dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("http_proxy", format!("http://{}", self.proxy))
            .env("SANDYARD_TEST_MARKER", &self.marker)
            .env("LANG", "C")
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.git(dir, args);
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// A refused command: Git fails, and says why.
    fn fails(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.git(dir, args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "git {args:?} passed: {err}");
        err
    }
}

const REPO_URL: &str = "https://github.com/Owner/Repo.git";

/// A receive-pack request as Git would send it, with the given lines and a pack after them.
fn push_request(lines: &[String], pack: &[u8]) -> (String, Vec<u8>) {
    let mut body = Vec::new();
    for line in lines {
        body.extend(format!("{:04x}{line}", line.len() + 4).as_bytes());
    }
    body.extend_from_slice(b"0000");
    body.extend_from_slice(pack);
    let head = format!(
        "POST http://{GIT_ROUTE}/{OWNER_REPO}.git/git-receive-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\nContent-Type: application/x-git-receive-pack-request\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    (head, body)
}

/// An empty pack: the header of version 2 with no object, and its checksum.
fn empty_pack() -> Vec<u8> {
    let mut pack = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
    let out = Command::new("sha1sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.take().unwrap().write_all(&pack)?;
            child.wait_with_output()
        })
        .unwrap();
    let hex = String::from_utf8(out.stdout).unwrap();
    for i in 0..20 {
        pack.push(u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    }
    pack
}

fn pushes(
    events: &[(String, LogEvent)],
) -> Vec<(
    ConnectionDecision,
    String,
    String,
    String,
    bool,
    Option<String>,
)> {
    events
        .iter()
        .filter_map(|(_, e)| match e {
            LogEvent::Push {
                decision,
                reference,
                old_commit,
                new_commit,
                forced,
                reason,
                repository,
                ..
            } => {
                assert_eq!(repository, OWNER_REPO);
                Some((
                    *decision,
                    reference.clone(),
                    old_commit.clone(),
                    new_commit.clone(),
                    *forced,
                    reason.clone(),
                ))
            }
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The route process with real Git as the client
// ---------------------------------------------------------------------------

/// F73 and F79: the yard fetches its repository and pushes only its own branches, also by force
/// and from a shallow clone. Every other reference, a deletion, a signed push, push options and
/// another repository are refused, and GitHub's references stay as they were. Each push is in
/// the log with its reference and both commits, a forced one as forced with the old commit, and
/// no log holds a pack, the marker of a file or a token.
#[test]
fn the_yard_pushes_only_its_own_branches_and_every_push_is_logged() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let other_main = fake.repository("Owner/Other", dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let client = Client::new(dir.path(), guard.proxy);

    // Fetching works.
    client.ok(dir.path(), &["clone", "-q", REPO_URL, "work"]);
    let work = dir.path().join("work");
    let file_marker = format!("FILE-MARKER-{}", made_up_token());
    fs::write(work.join("marker.txt"), format!("{file_marker}\n")).unwrap();
    client.ok(&work, &["add", "marker.txt"]);
    client.ok(&work, &["commit", "-q", "-m", "one"]);
    let one = client.ok(&work, &["rev-parse", "HEAD"]);

    // The own branch: created, moved on, and moved back by force.
    let own = "refs/heads/agent/yard-1/work";
    client.ok(&work, &["push", "-q", "origin", &format!("HEAD:{own}")]);
    assert_eq!(fake.refs(OWNER_REPO)[own], one);
    fs::write(work.join("two.txt"), "two\n").unwrap();
    client.ok(&work, &["add", "two.txt"]);
    client.ok(&work, &["commit", "-q", "-m", "two"]);
    let two = client.ok(&work, &["rev-parse", "HEAD"]);
    client.ok(&work, &["push", "-q", "origin", &format!("HEAD:{own}")]);
    client.ok(&work, &["commit", "-q", "--amend", "-m", "two, again"]);
    let again = client.ok(&work, &["rev-parse", "HEAD"]);
    client.ok(
        &work,
        &["push", "-q", "--force", "origin", &format!("HEAD:{own}")],
    );
    assert_eq!(fake.refs(OWNER_REPO)[own], again);
    let after_own = fake.refs(OWNER_REPO);

    // Everything else, through Git itself.
    client.ok(&work, &["tag", "v1"]);
    let refused: &[&[&str]] = &[
        &["push", "origin", "HEAD:main"],
        &[
            "push",
            "origin",
            "HEAD:refs/heads/agent/yard-1/second",
            "HEAD:main",
        ],
        &["push", "origin", "v1"],
        &["push", "origin", "HEAD:refs/pull/1/merge"],
        &["push", "origin", "HEAD:refs/notes/commits"],
        &["push", "origin", "HEAD:refs/heads/agent/yard-2/x"],
        &["push", "origin", "HEAD:refs/heads/agent/yard-10/x"],
        &["push", "origin", "HEAD:refs/heads/agent/yard-1"],
        &["push", "origin", "--delete", "agent/yard-1/work"],
        &[
            "push",
            "--signed=yes",
            "origin",
            "HEAD:refs/heads/agent/yard-1/signed",
        ],
        &[
            "push",
            "-o",
            "merge_request.create",
            "origin",
            "HEAD:refs/heads/agent/yard-1/o",
        ],
        &[
            "push",
            "https://github.com/Owner/Other.git",
            "HEAD:refs/heads/agent/yard-1/w",
        ],
    ];
    for args in refused {
        client.fails(&work, args);
        assert_eq!(fake.refs(OWNER_REPO), after_own, "{args:?}");
    }
    let other = fake.refs("Owner/Other");
    assert_eq!(other.len(), 1);
    assert_eq!(other["refs/heads/main"], other_main);

    // The same and more, written by hand, so that Git's own checks cannot hide the guard's.
    let id = |r: &str| fake.refs(OWNER_REPO)[r].clone();
    let caps = "\0report-status side-band-64k agent=git/2.43.0";
    let pack = empty_pack();
    // The third value is the answer now: a judged push that asked for a report and names
    // only safe references gets 200 with Git's report instead of a bare 403.
    let cases: Vec<(Vec<String>, &str, u16)> = vec![
        (
            vec![format!("{} {ZERO} {own}{caps}\n", id(own))],
            REF_DELETION,
            200,
        ),
        (
            vec![format!("{main} {again} refs/heads/main{caps}\n")],
            OTHER_REF,
            200,
        ),
        (
            vec![
                format!("{} {again} refs/heads/agent/yard-1/x{caps}\n", ZERO),
                format!("{main} {again} refs/heads/main\n"),
            ],
            OTHER_REF,
            200,
        ),
        (
            vec![format!(
                "{ZERO} {again} refs/heads/agent/yard-1/../../main{caps}\n"
            )],
            OTHER_REF,
            403,
        ),
        (
            vec![format!("{ZERO} {again} refs/tags/v2{caps}\n")],
            OTHER_REF,
            200,
        ),
        (
            vec![
                format!("{ZERO} {again} refs/heads/agent/yard-1/p report-status push-options\n")
                    .replacen(" report", "\0report", 1),
            ],
            PUSH_OPTIONS,
            403,
        ),
        (
            vec![
                "push-cert\0report-status\n".to_owned(),
                "certificate version 0.1\n".to_owned(),
            ],
            PUSH_CERTIFICATE,
            403,
        ),
        (
            vec![format!(
                "{ZERO} {again} refs/heads/agent/yard-1/c\0report-status session-id=1\n"
            )],
            "capability",
            403,
        ),
    ];
    for (lines, code, expected) in &cases {
        let (head, body) = push_request(lines, &pack);
        let (status, said) = guard.raw(&head, &body);
        assert_eq!(status, *expected, "{lines:?}: {said}");
        if *expected == 200 {
            assert!(
                said.contains("unpack ok") && said.contains("ng ") && said.contains("sandyard:"),
                "{lines:?}: {said}"
            );
        } else {
            assert!(
                said.contains(&format!("sandyard: refused: {code}")),
                "{said}"
            );
        }
        assert_eq!(fake.refs(OWNER_REPO), after_own, "{lines:?}");
    }
    // Push options sent without asking: something other than a pack after the flush.
    // They are inside the counted body, so that only the missing pack header refuses them.
    let (head, body) = push_request(
        &[format!("{ZERO} {again} refs/heads/agent/yard-1/q{caps}\n")],
        b"0017merge_request.create0000",
    );
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(said.contains(NOT_UNDERSTOOD), "{said}");

    // An update of the own branch that GitHub does not take, because its old commit is stale:
    // the route lets it through, and the log says that it is not on GitHub.
    let (head, body) = push_request(&[format!("{main} {again} {own}{caps}\n")], &pack);
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert_eq!(fake.refs(OWNER_REPO), after_own);

    // A shallow clone pushes its own branch.
    client.ok(
        dir.path(),
        &["clone", "-q", "--depth", "1", REPO_URL, "shallow"],
    );
    let shallow = dir.path().join("shallow");
    fs::write(shallow.join("s.txt"), "s\n").unwrap();
    client.ok(&shallow, &["add", "s.txt"]);
    client.ok(&shallow, &["commit", "-q", "-m", "shallow"]);
    let s = client.ok(&shallow, &["rev-parse", "HEAD"]);
    client.ok(
        &shallow,
        &[
            "push",
            "-q",
            "origin",
            "HEAD:refs/heads/agent/yard-1/shallow",
        ],
    );

    // GitHub has exactly the yard's branches more, and nothing else changed.
    let mut expected = after_own.clone();
    expected.insert("refs/heads/agent/yard-1/shallow".to_owned(), s.clone());
    assert_eq!(fake.refs(OWNER_REPO), expected);
    assert_eq!(expected["refs/heads/main"], main);

    // The log (F79).
    let events = guard.events();
    let logged = pushes(&events);
    let allowed = ConnectionDecision::Allowed;
    let blocked = ConnectionDecision::Blocked;
    let find = |reference: &str, old: &str, new: &str| {
        logged
            .iter()
            .find(|(_, r, o, n, _, _)| r == reference && o == old && n == new)
            .unwrap_or_else(|| panic!("{reference} {old} {new} not in {logged:#?}"))
    };
    assert_eq!(find(own, ZERO, &one).0, allowed);
    assert!(!find(own, ZERO, &one).4, "a new branch is not forced");
    assert_eq!(find(own, &one, &two).0, allowed);
    assert!(!find(own, &one, &two).4, "a fast-forward is not forced");
    let forced = find(own, &two, &again);
    assert_eq!((forced.0, forced.4, &forced.5), (allowed, true, &None));
    let to_main = find("refs/heads/main", &main, &again);
    assert_eq!(
        (to_main.0, to_main.5.as_deref()),
        (blocked, Some(OTHER_REF))
    );
    let mixed = find("refs/heads/agent/yard-1/x", ZERO, &again);
    assert_eq!(
        (mixed.0, mixed.5.as_deref()),
        (blocked, Some(REFUSED_WITH_OTHERS))
    );
    let stale = find(own, &main, &again);
    assert_eq!(
        (stale.0, stale.4, stale.5.as_deref()),
        (allowed, false, Some(NOT_ON_GITHUB))
    );
    let deleted = find(own, &again, ZERO);
    assert_eq!(
        (deleted.0, deleted.5.as_deref()),
        (blocked, Some(REF_DELETION))
    );
    assert_eq!(find("refs/heads/agent/yard-1/shallow", ZERO, &s).0, allowed);
    let certificate = logged
        .iter()
        .find(|p| p.5.as_deref() == Some(PUSH_CERTIFICATE));
    assert_eq!(certificate.map(|p| p.0), Some(blocked));
    // Every refused push of Git itself is in the log too: none of them went out allowed.
    for (decision, reference, ..) in &logged {
        if *decision == allowed {
            assert!(
                reference.starts_with("refs/heads/agent/yard-1/"),
                "{reference} was allowed"
            );
        }
    }
    let tokens = fake.state.tokens();
    assert!(!tokens.is_empty(), "no push token was minted");
    for (line, _) in &events {
        for forbidden in [file_marker.as_str(), "PACK"]
            .into_iter()
            .chain(tokens.iter().map(String::as_str))
        {
            assert!(!line.contains(forbidden), "{forbidden} in the log: {line}");
        }
    }
    // Nothing that was refused reached GitHub as a push.
    let receive: Vec<Seen> = (fake.state.seen().into_iter())
        .filter(|s| s.path.ends_with("/git-receive-pack"))
        .collect();
    assert_eq!(receive.len(), 5, "{receive:#?}");
    assert!(receive.iter().all(|s| s.method == "POST"));

    // The yard's side never saw a token: not in its traffic, its files or its environment. The
    // controls: the marker of the environment is not needed by Git, so its absence would prove
    // nothing; the branch names and the file marker are where a scan must find them.
    let traffic = guard.traffic();
    assert!(contains(&traffic, b"refs/heads/agent/yard-1/work"));
    let mut files = Vec::new();
    collect(dir.path().join("work").as_path(), &mut files);
    collect(&client.home, &mut files);
    assert!(files.iter().any(|f| contains(f, file_marker.as_bytes())));
    for token in &tokens {
        assert!(
            !contains(&traffic, token.as_bytes()),
            "the token in the traffic"
        );
        assert!(
            !contains(
                &traffic,
                base64(format!("x-access-token:{token}").as_bytes()).as_bytes()
            ),
            "the token in the traffic"
        );
        for file in &files {
            assert!(!contains(file, token.as_bytes()), "the token in a file");
        }
    }
    // Nor does the route process have it in its environment or its command line.
    let pid = guard.route.pid();
    for part in ["environ", "cmdline"] {
        let read = fs::read(format!("/proc/{pid}/{part}")).unwrap_or_default();
        for token in &tokens {
            assert!(!contains(&read, token.as_bytes()), "the token in {part}");
        }
    }

    // The positive control, outside of the guard: the same push to `main` with a good token
    // straight to the fake GitHub works, so the refusals above are the guard's.
    let token = fake.control_token();
    let direct = format!("https://github.com:{}/{OWNER_REPO}.git", fake.addr.port());
    let header = format!(
        "http.extraHeader=Authorization: Basic {}",
        base64(format!("x-access-token:{token}").as_bytes())
    );
    let resolve = format!(
        "http.curloptResolve=github.com:{}:127.0.0.1",
        fake.addr.port()
    );
    let ca = format!("http.sslCAInfo={}", fake.ca.display());
    run_ok(
        disable_auto_maintenance(&mut Command::new("git"))
            .current_dir(&work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", &header, "-c", &resolve, "-c", &ca])
            .args(["push", "-q", &direct, "HEAD:main", "v1"]),
    );
    let controlled = fake.refs(OWNER_REPO);
    assert_eq!(controlled["refs/heads/main"], again);
    assert!(controlled.contains_key("refs/tags/v1"));
}

/// A refused push through real Git says why in the yard: Git prints `! [remote rejected]`
/// with the reason after `(sandyard: ...)`, for a push to `main`, for a deletion, and for
/// both commands of a mixed push. Neither command of the mixed push reaches the stand-in.
#[test]
fn a_refused_push_through_git_says_why_in_the_yard() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let client = Client::new(dir.path(), guard.proxy);

    client.ok(dir.path(), &["clone", "-q", REPO_URL, "work"]);
    let work = dir.path().join("work");
    fs::write(work.join("marker.txt"), "one\n").unwrap();
    client.ok(&work, &["add", "marker.txt"]);
    client.ok(&work, &["commit", "-q", "-m", "one"]);
    let one = client.ok(&work, &["rev-parse", "HEAD"]);

    // A push to `main`.
    let err = client.fails(&work, &["push", "origin", "HEAD:main"]);
    assert!(err.contains("! [remote rejected]"), "{err}");
    assert!(
        err.contains("(sandyard: a yard may push only refs/heads/agent/yard-1/"),
        "{err}"
    );
    assert_eq!(fake.refs(OWNER_REPO)["refs/heads/main"], main);

    // A deletion of the yard's own branch. Real Git stops a pure deletion before it is sent,
    // because `delete-refs` is not advertised, so this command reaches the judge written by
    // hand, as in `the_yard_pushes_only_its_own_branches_and_every_push_is_logged`.
    let own = "refs/heads/agent/yard-1/work";
    client.ok(&work, &["push", "-q", "origin", &format!("HEAD:{own}")]);
    assert_eq!(fake.refs(OWNER_REPO)[own], one);
    let caps = "\0report-status side-band-64k agent=git/2.43.0";
    let (head, body) = push_request(&[format!("{one} {ZERO} {own}{caps}\n")], &empty_pack());
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert!(
        said.contains("ng refs/heads/agent/yard-1/work sandyard: a yard never deletes a branch"),
        "{said}"
    );
    assert_eq!(fake.refs(OWNER_REPO)[own], one);

    // An own branch together with `main`: both are named as rejected, and neither lands.
    let before = fake.refs(OWNER_REPO);
    let err = client.fails(
        &work,
        &[
            "push",
            "origin",
            "HEAD:refs/heads/agent/yard-1/second",
            "HEAD:main",
        ],
    );
    assert_eq!(err.matches("! [remote rejected]").count(), 2, "{err}");
    assert!(err.contains("agent/yard-1/second"), "{err}");
    assert!(err.contains("main"), "{err}");
    assert!(
        err.contains("(sandyard: a yard may push only refs/heads/agent/yard-1/"),
        "{err}"
    );
    assert_eq!(fake.refs(OWNER_REPO), before);
}

/// A reference that is not safe, sent by hand with `report-status`, still gets a bare 403:
/// the strange name goes into no answer.
#[test]
fn an_unsafe_reference_in_a_refused_push_still_gets_403() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);

    let caps = "\0report-status side-band-64k agent=git/2.43.0";
    let (head, body) = push_request(
        &[format!("{ZERO} {main} refs/heads/a~b{caps}\n")],
        &empty_pack(),
    );
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains(&format!("sandyard: refused: {OTHER_REF}")),
        "{said}"
    );
    assert!(!said.contains("a~b"), "{said}");
    assert_eq!(receive_packs(&fake), 0, "GitHub saw a refused push");
    let logged = pushes(&guard.events());
    assert_eq!(logged.len(), 1, "{logged:#?}");
    assert_eq!(
        (logged[0].0, logged[0].1.as_str(), logged[0].5.as_deref()),
        (
            ConnectionDecision::Blocked,
            "refs/heads/a~b",
            Some(OTHER_REF)
        )
    );
}

fn collect(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            collect(&entry.path(), out);
        } else if kind.is_file() {
            out.push(fs::read(entry.path()).unwrap_or_default());
        }
    }
}

/// F74 and F78: every path of the Git route that is not Git's own, and every other repository,
/// gets 403 and never reaches GitHub. Git LFS gets 403 with an answer that names Git LFS. The
/// control: the fake GitHub answers the same paths with something other than 403.
#[test]
fn every_path_that_is_not_git_gets_403_and_git_lfs_is_named() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let head = |method: &str, path: &str, extra: &str| {
        format!(
            "{method} http://{GIT_ROUTE}{path} HTTP/1.1\r\nHost: {GIT_ROUTE}\r\n{extra}\
             Content-Length: 0\r\n\r\n"
        )
    };
    let not_git = [
        ("GET", "/"),
        ("GET", "/user"),
        ("GET", "/repos/Owner/Repo"),
        ("POST", "/repos/Owner/Repo/pulls"),
        ("PUT", "/repos/Owner/Repo/pulls/1/merge"),
        ("GET", "/Owner/Repo.git/HEAD"),
        ("GET", "/Owner/Repo.git/objects/info/packs"),
        ("GET", "/Owner/Repo/info/refs"),
        ("GET", "/Owner/Repo/info/refs?service=git-upload-archive"),
        ("GET", "/Owner/Repo/git-upload-pack"),
        ("POST", "/Owner/Repo/info/refs?service=git-receive-pack"),
        ("DELETE", "/Owner/Repo.git"),
        ("GET", "/Owner/Other.git/info/refs?service=git-upload-pack"),
        (
            "GET",
            "/Owner/Repo.git/../Other.git/info/refs?service=git-upload-pack",
        ),
        ("GET", "/Owner/Repo2/info/refs?service=git-upload-pack"),
    ];
    for (method, path) in not_git {
        let (status, body) = guard.raw(&head(method, path, ""), b"");
        assert_eq!(status, 403, "{method} {path}: {body}");
        assert!(
            body.contains(NOT_GIT) || body.contains(OTHER_REPOSITORY),
            "{method} {path}: {body}"
        );
    }
    let lfs = r#"{"operation":"upload","transfers":["basic"],"objects":[{"oid":"aa","size":1}]}"#;
    for path in [
        "/Owner/Repo.git/info/lfs/objects/batch",
        "/Owner/Repo.git/info/lfs/locks/verify",
        "/Owner/Repo/info/lfs/objects/batch",
    ] {
        let extra = "Accept: application/vnd.git-lfs+json\r\n";
        let request = head("POST", path, extra).replace(
            "Content-Length: 0",
            &format!("Content-Length: {}", lfs.len()),
        );
        let (status, body) = guard.raw(&request, lfs.as_bytes());
        assert_eq!(status, 403, "{path}: {body}");
        let said: Value = serde_json::from_str(body.trim()).expect("Git LFS's form of an error");
        let message = said["message"].as_str().unwrap();
        assert!(
            message.contains("Git LFS") && message.contains(GIT_LFS),
            "{message}"
        );
    }
    assert!(
        fake.state.seen().is_empty(),
        "a refused request reached GitHub: {:#?}",
        fake.state.seen()
    );
    // Each refusal is in the log, without a reference.
    let events = pushes(&guard.events());
    assert_eq!(events.len(), not_git.len() + 3);
    assert!(
        events
            .iter()
            .all(|e| e.0 == ConnectionDecision::Blocked && e.1.is_empty())
    );

    // The control: the fake itself answers these paths, with a good token, with no 403.
    let token = fake.control_token();
    for (method, path) in [("GET", "/user"), ("GET", "/Owner/Repo.git/HEAD")] {
        let status = direct(&fake, method, path, &token);
        assert_ne!(status, 403, "{method} {path}");
    }
}

/// One request straight to the fake GitHub, over TLS with its authority. Returns the status.
fn direct(fake: &Fake, method: &str, path: &str, token: &str) -> u16 {
    let out = Command::new("curl")
        .env_clear()
        .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-X", method])
        .arg("--cacert")
        .arg(&fake.ca)
        .args([
            "--resolve",
            &format!("github.com:{}:127.0.0.1", fake.addr.port()),
            "-u",
            &format!("x-access-token:{token}"),
            &format!("https://github.com:{}{path}", fake.addr.port()),
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).parse().unwrap()
}

/// A `git-receive-pack` request with a chunked body: `payload` in chunks of `size` bytes, each
/// chunk line with `extension`, and the lines of `trailer` after the last chunk.
fn chunked_push(payload: &[u8], size: usize, extension: &str, trailer: &str) -> (String, Vec<u8>) {
    let mut body = Vec::new();
    for chunk in payload.chunks(size) {
        body.extend(format!("{:x}{extension}\r\n", chunk.len()).as_bytes());
        body.extend_from_slice(chunk);
        body.extend_from_slice(b"\r\n");
    }
    body.extend(format!("0\r\n{trailer}\r\n").as_bytes());
    let head = format!(
        "POST http://{GIT_ROUTE}/{OWNER_REPO}.git/git-receive-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\nContent-Type: application/x-git-receive-pack-request\r\n\
         Transfer-Encoding: chunked\r\n\r\n"
    );
    (head, body)
}

/// The `git-receive-pack` requests that reached the fake GitHub.
fn receive_packs(fake: &Fake) -> usize {
    let seen = fake.state.seen();
    seen.iter()
        .filter(|s| s.method == "POST" && s.path.ends_with("/git-receive-pack"))
        .count()
}

/// A push with no command has nothing after its flush: Git sends such a probe before a large
/// push. A pack after it, which no command asked for, is refused, and GitHub never sees it.
#[test]
fn a_pack_without_a_command_is_refused() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let before = fake.refs(OWNER_REPO);

    let (head, body) = push_request(&[], &empty_pack());
    assert!(body.starts_with(b"0000PACK"));
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains(&format!("sandyard: refused: {NOT_UNDERSTOOD}")),
        "{said}"
    );
    assert_eq!(receive_packs(&fake), 0, "GitHub saw the bare pack");
    assert_eq!(fake.refs(OWNER_REPO), before);
    let refused = pushes(&guard.events());
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert_eq!(refused[0].0, ConnectionDecision::Blocked);
    assert_eq!(refused[0].5.as_deref(), Some(NOT_UNDERSTOOD));

    // The control: Git's probe, a flush and nothing after it, goes on to GitHub.
    let (head, body) = push_request(&[], b"");
    assert_eq!(body, b"0000");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert_eq!(receive_packs(&fake), 1);
    assert_eq!(fake.refs(OWNER_REPO), before);
}

/// A chunked push is judged on its commands, also when a command line is cut across chunks, and
/// its chunks are read strictly: a chunk extension or a trailer is refused, and GitHub takes
/// nothing of such a push.
#[test]
fn a_chunked_push_is_judged_across_chunks_and_read_strictly() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let caps = "\0report-status agent=git/2.43.0";
    let pack = empty_pack();
    let create = |name: &str| {
        let (_, payload) = push_request(
            &[format!(
                "{ZERO} {main} refs/heads/agent/yard-1/{name}{caps}\n"
            )],
            &pack,
        );
        payload
    };

    // The own branch, in chunks of 7 bytes: it goes through.
    let (head, body) = chunked_push(&create("chunked"), 7, "", "");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/chunked"],
        main
    );
    let after = fake.refs(OWNER_REPO);
    let forwarded = receive_packs(&fake);
    assert_eq!(forwarded, 1);

    // `main`, cut across chunks of 5 bytes: refused before GitHub, with a report.
    let (_, payload) = push_request(&[format!("{main} {main} refs/heads/main{caps}\n")], &pack);
    let (head, body) = chunked_push(&payload, 5, "", "");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert!(
        said.contains(
            "ng refs/heads/main sandyard: a yard may push only \
                      refs/heads/agent/yard-1/\u{2026}"
        ),
        "{said}"
    );

    // A chunk extension: refused before GitHub.
    let (head, body) = chunked_push(&create("extension"), 64, ";x=1", "");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains(&format!("sandyard: refused: {NOT_UNDERSTOOD}")),
        "{said}"
    );
    assert_eq!(receive_packs(&fake), forwarded, "GitHub saw a refused push");

    // A trailer after the last chunk: the push was on its way, so GitHub gets a body that never
    // ends, and takes nothing.
    let (head, body) = chunked_push(&create("trailer"), 64, "", "X-After: 1\r\n");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 502, "{said}");
    assert_eq!(fake.refs(OWNER_REPO), after);
    let logged = pushes(&guard.events());
    let trailer = logged
        .iter()
        .find(|p| p.1 == "refs/heads/agent/yard-1/trailer")
        .unwrap();
    assert_eq!(trailer.5.as_deref(), Some(NOT_ON_GITHUB), "{logged:#?}");
}

/// One connection carries one request. A second request sent right behind the first on the same
/// connection is neither answered nor passed on, even a push that the route would allow.
#[test]
fn a_connection_carries_one_request_and_nothing_behind_it() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let caps = "\0report-status agent=git/2.43.0";
    let (push_head, push_body) = push_request(
        &[format!(
            "{ZERO} {main} refs/heads/agent/yard-1/behind{caps}\n"
        )],
        &empty_pack(),
    );
    let refs = format!(
        "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service=git-receive-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\n\r\n"
    );
    let not_git = format!("GET http://{GIT_ROUTE}/user HTTP/1.1\r\nHost: {GIT_ROUTE}\r\n\r\n");
    for (first, status) in [(&refs, 200), (&not_git, 403)] {
        let mut bytes = first.as_bytes().to_vec();
        bytes.extend_from_slice(push_head.as_bytes());
        bytes.extend_from_slice(&push_body);
        let answer = guard.exchange(&bytes);
        assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
        assert_eq!(status_and_body(answer.as_bytes()).0, status, "{answer}");
        assert!(answer.contains("Connection: close\r\n"), "{answer}");
    }
    // The control: the same push on its own connection goes through.
    assert_eq!(
        receive_packs(&fake),
        0,
        "GitHub saw the push behind another request"
    );
    assert!(
        !fake
            .refs(OWNER_REPO)
            .contains_key("refs/heads/agent/yard-1/behind")
    );
    let (status, said) = guard.raw(&push_head, &push_body);
    assert_eq!(status, 200, "{said}");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/behind"],
        main
    );
}

/// F74: the route renews the push token on its own, before it ends, and does not wait for GitHub
/// to refuse it. The fake still takes the first token after the time that its `expires_at` tells
/// the route to renew, so a route that only renewed after a `401` would push with the old token.
#[test]
fn the_push_token_is_renewed_before_it_ends_without_a_refusal() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    *fake.state.life.lock().unwrap() = Some(Duration::from_secs(3));
    *fake.state.grace.lock().unwrap() = Duration::from_secs(3600);
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let client = Client::new(dir.path(), guard.proxy);
    client.ok(dir.path(), &["clone", "-q", REPO_URL, "work"]);
    let work = dir.path().join("work");
    let commit = |name: &str| {
        fs::write(work.join(name), name).unwrap();
        client.ok(&work, &["add", name]);
        client.ok(&work, &["commit", "-q", "-m", name]);
        client.ok(
            &work,
            &["push", "-q", "origin", "HEAD:refs/heads/agent/yard-1/early"],
        );
        client.ok(&work, &["rev-parse", "HEAD"])
    };
    commit("first");
    let first = fake.state.tokens();
    assert_eq!(first.len(), 1, "one token for the clone and the push");
    // `expires_at` is now less than 10 minutes ahead, and the fake still takes the token.
    thread::sleep(Duration::from_secs(4));
    assert!(
        fake.state.valid(&first[0]),
        "the control: GitHub would still take the first token"
    );
    let before = fake.state.seen().len();
    let second = commit("second");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/early"],
        second
    );
    let minted = fake.state.tokens();
    assert_eq!(minted.len(), 2, "a new token, minted before the push");
    let git: Vec<Seen> = fake.state.seen()[before..]
        .iter()
        .filter(|s| s.token.is_some())
        .cloned()
        .collect();
    assert!(!git.is_empty());
    for seen in &git {
        assert_eq!(seen.token.as_deref(), Some(minted[1].as_str()), "{seen:?}");
    }
    assert_eq!(
        *fake.state.refused.lock().unwrap(),
        0,
        "no request was refused"
    );
}

/// F74: a push after the push token has expired gets a new one through the App, and goes on. A
/// token that GitHub refuses early is renewed too. The control: the first token is no longer
/// taken by the fake when the second push goes out.
#[test]
fn an_expired_push_token_is_renewed_and_the_push_goes_on() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    *fake.state.life.lock().unwrap() = Some(Duration::from_secs(4));
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let client = Client::new(dir.path(), guard.proxy);
    client.ok(dir.path(), &["clone", "-q", REPO_URL, "work"]);
    let work = dir.path().join("work");
    let commit = |name: &str| {
        fs::write(work.join(name), name).unwrap();
        client.ok(&work, &["add", name]);
        client.ok(&work, &["commit", "-q", "-m", name]);
        client.ok(
            &work,
            &["push", "-q", "origin", "HEAD:refs/heads/agent/yard-1/renew"],
        );
        client.ok(&work, &["rev-parse", "HEAD"])
    };
    let first = commit("first");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/renew"],
        first
    );
    let minted = fake.state.tokens();
    assert_eq!(minted.len(), 1, "one token for the clone and the push");
    // The first token runs out at the fake, and the route sees that it is near its end.
    thread::sleep(Duration::from_secs(5));
    assert!(
        !fake.state.valid(&minted[0]),
        "the control: the first token is dead"
    );
    let second = commit("second");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/renew"],
        second
    );
    let minted = fake.state.tokens();
    assert_eq!(minted.len(), 2, "a second token for the second push");
    let last = fake
        .state
        .seen()
        .into_iter()
        .rev()
        .find(|s| s.path.ends_with("git-receive-pack"));
    assert_eq!(last.unwrap().token.as_deref(), Some(minted[1].as_str()));

    // GitHub refuses a token early (it was revoked): the route mints a new one and goes on.
    *fake.state.life.lock().unwrap() = Some(Duration::from_secs(3600));
    for m in fake.state.minted.lock().unwrap().iter_mut() {
        m.revoked = true;
    }
    let third = commit("third");
    assert_eq!(
        fake.refs(OWNER_REPO)["refs/heads/agent/yard-1/renew"],
        third
    );
    assert_eq!(fake.state.tokens().len(), 3);
    let events = guard.events();
    assert_eq!(
        not_revoked(&events),
        [""; 0],
        "a token that is dead already is none that GitHub did not revoke"
    );
    let events = pushes(&events);
    assert_eq!(
        events
            .iter()
            .filter(|e| e.0 == ConnectionDecision::Allowed)
            .count(),
        3,
        "{events:#?}"
    );
    assert!(guard.connections.load(Ordering::SeqCst) > 0);
}

fn refs_request() -> String {
    format!(
        "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service=git-receive-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\n\r\n"
    )
}

/// Whether the fake revokes `token`: the route asks for it after its answer to the yard.
fn is_revoked_soon(fake: &Fake, token: &str) -> bool {
    let end = Instant::now() + PATIENCE;
    while fake.state.valid(token) {
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The messages in the log about tokens that GitHub did not revoke.
fn not_revoked(events: &[(String, LogEvent)]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|(_, e)| match e {
            LogEvent::Problem { message, .. } => Some(message.as_str()),
            _ => None,
        })
        .collect()
}

/// A token that the route renews is revoked, but only when no request uses it any more: a push
/// that began with it goes through, although another request has renewed it in the meantime. The
/// control: until then the fake still takes the old token, and nothing asked to revoke it.
#[test]
fn a_renewed_token_is_revoked_when_the_last_push_with_it_has_ended() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    *fake.state.life.lock().unwrap() = Some(Duration::from_secs(1));
    *fake.state.grace.lock().unwrap() = Duration::from_secs(3600);
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let reference = "refs/heads/agent/yard-1/slow";
    let command = format!("{ZERO} {main} {reference}\0report-status agent=git/2.43.0\n");
    let (head, body) = push_request(&[command], &empty_pack());

    // The push has the first token, and waits for the yard with its last bytes.
    let mut push = TcpStream::connect(guard.proxy).unwrap();
    push.set_read_timeout(Some(PATIENCE)).unwrap();
    let (most, rest) = body.split_at(body.len() - 10);
    push.write_all(&[head.as_bytes(), most].concat()).unwrap();
    let end = Instant::now() + PATIENCE;
    while fake.state.head_seen.load(Ordering::SeqCst) < 2 {
        assert!(Instant::now() < end, "the push is not open at GitHub");
        thread::sleep(Duration::from_millis(20));
    }
    let old = fake.state.tokens().remove(0);
    *fake.state.life.lock().unwrap() = Some(Duration::from_secs(3600));
    thread::sleep(Duration::from_secs(2));

    // Another request renews it.
    let (status, said) = guard.raw(&refs_request(), &[]);
    assert_eq!(status, 200, "{said}");
    assert_eq!(fake.state.tokens().len(), 2, "the token was not renewed");
    thread::sleep(Duration::from_secs(1));
    let deleted = |fake: &Fake| fake.state.seen().iter().any(|s| s.method == "DELETE");
    assert!(
        fake.state.valid(&old) && !deleted(&fake),
        "the token of a push on its way was revoked"
    );

    push.write_all(rest).unwrap();
    let mut answer = Vec::new();
    let _ = push.read_to_end(&mut answer);
    let (status, said) = status_and_body(&answer);
    assert_eq!(status, 200, "{said}");
    assert_eq!(fake.refs(OWNER_REPO)[reference], main);
    assert!(
        is_revoked_soon(&fake, &old),
        "the old token is still good at GitHub"
    );
    // The new one stays, and nobody needs a third.
    assert_eq!(guard.raw(&refs_request(), &[]).0, 200);
    let tokens = fake.state.tokens();
    assert_eq!(tokens.len(), 2);
    assert!(fake.state.valid(&tokens[1]));
    assert_eq!(not_revoked(&guard.events()), [""; 0]);
}

/// A token that the route gives up because GitHub refused it with `401` is revoked too: it may
/// still be good for something else.
#[test]
fn a_token_that_github_refused_is_revoked() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    assert_eq!(guard.raw(&refs_request(), &[]).0, 200);
    let old = fake.state.tokens().remove(0);
    assert!(fake.state.valid(&old), "the control: the token is good");

    *fake.state.refuse_next.lock().unwrap() = Some(("/info/refs", Box::new(|| ())));
    let (status, said) = guard.raw(&refs_request(), &[]);
    assert_eq!(status, 200, "{said}");
    let tokens = fake.state.tokens();
    assert_eq!(tokens.len(), 2, "a new token for the second try");
    assert!(
        is_revoked_soon(&fake, &old),
        "the refused token is still good at GitHub"
    );
    assert!(fake.state.valid(&tokens[1]));
}

/// GitHub refuses the old token of one connection late, when another connection has renewed it
/// already. Only the old one is given up: the new one stays, for both and for the next request.
#[test]
fn a_late_refusal_of_the_old_token_leaves_the_new_one_alone() {
    for (path, status) in [("/info/refs", 200), ("/git-receive-pack", 502)] {
        let dir = tempdir();
        let fake = Fake::start(dir.path());
        let main = fake.repository(OWNER_REPO, dir.path());
        *fake.state.life.lock().unwrap() = Some(Duration::from_secs(1));
        *fake.state.grace.lock().unwrap() = Duration::from_secs(3600);
        let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
        fake.point_at(&paths);
        let guard = Guard::start(&paths, &project_id);
        let command = format!("{ZERO} {main} refs/heads/agent/yard-1/late\0report-status\n");
        let (head, body) = match path {
            "/info/refs" => (refs_request(), Vec::new()),
            _ => push_request(&[command], &empty_pack()),
        };
        let (arrived, at_github) = mpsc::channel();
        let (answer, wait) = mpsc::channel();
        let hook = move || {
            arrived.send(()).unwrap();
            wait.recv_timeout(PATIENCE).unwrap();
        };
        *fake.state.refuse_next.lock().unwrap() = Some((path, Box::new(hook)));

        let (got, said) = thread::scope(|s| {
            let proxy = guard.proxy;
            let late = s.spawn(move || raw(proxy, &head, &body));
            at_github.recv_timeout(PATIENCE).unwrap();
            *fake.state.life.lock().unwrap() = Some(Duration::from_secs(3600));
            thread::sleep(Duration::from_secs(2));
            assert_eq!(guard.raw(&refs_request(), &[]).0, 200, "{path}");
            assert_eq!(fake.state.tokens().len(), 2, "{path}: not renewed");
            answer.send(()).unwrap();
            late.join().unwrap()
        });
        assert_eq!(got, status, "{path}: {said}");
        assert_eq!(guard.raw(&refs_request(), &[]).0, 200, "{path}");
        let tokens = fake.state.tokens();
        assert_eq!(tokens.len(), 2, "{path}: the new token was given up");
        assert!(is_revoked_soon(&fake, &tokens[0]), "{path}: the old token");
        assert!(fake.state.valid(&tokens[1]), "{path}: the new token");
    }
}

/// After a push the route asks GitHub whether it was a fast-forward. A `401` to that question
/// gives up the token too, and the push stays what it was.
#[test]
fn a_token_refused_after_a_push_is_given_up_and_revoked() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let client = Client::new(dir.path(), guard.proxy);
    client.ok(dir.path(), &["clone", "-q", REPO_URL, "work"]);
    let work = dir.path().join("work");
    let to = "HEAD:refs/heads/agent/yard-1/asked";
    for name in ["first", "second"] {
        client.ok(&work, &["commit", "-q", "--allow-empty", "-m", name]);
        if name == "second" {
            let refusal: OneShot = Box::new(|| ());
            *fake.state.refuse_next.lock().unwrap() = Some(("/git-upload-pack", refusal));
        }
        client.ok(&work, &["push", "-q", "origin", to]);
    }
    assert!(fake.state.refuse_next.lock().unwrap().is_none());
    let logged = pushes(&guard.events());
    let last = logged.last().unwrap();
    assert_eq!(
        (last.0, last.4, last.5.as_deref()),
        (ConnectionDecision::Allowed, true, Some(FORCE_UNKNOWN)),
        "{logged:?}"
    );
    let old = fake.state.tokens().remove(0);
    assert!(
        is_revoked_soon(&fake, &old),
        "the refused token is still good at GitHub"
    );
    assert_eq!(guard.raw(&refs_request(), &[]).0, 200);
    let tokens = fake.state.tokens();
    assert_eq!(tokens.len(), 2);
    assert!(fake.state.valid(&tokens[1]));
}

/// When GitHub does not revoke a token, a push goes on, and a refusal stays the same refusal. The
/// log says that a token stays good, and never which one.
#[test]
fn a_failed_revocation_stops_nothing_and_is_logged_without_the_token() {
    for case in ["renewed", "push off"] {
        let dir = tempdir();
        let fake = Fake::start(dir.path());
        let main = fake.repository(OWNER_REPO, dir.path());
        *fake.state.life.lock().unwrap() = Some(Duration::from_secs(1));
        *fake.state.grace.lock().unwrap() = Duration::from_secs(3600);
        let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
        fake.point_at(&paths);
        let guard = Guard::start(&paths, &project_id);
        assert_eq!(guard.raw(&refs_request(), &[]).0, 200, "{case}");
        *fake.state.life.lock().unwrap() = Some(Duration::from_secs(3600));
        thread::sleep(Duration::from_secs(2));
        fake.state.keep_tokens.store(true, Ordering::SeqCst);
        let off = case == "push off";
        if off {
            fs::remove_file(push_cfg_path(&paths, &project_id)).unwrap();
        }

        let reference = "refs/heads/agent/yard-1/kept";
        let command = format!("{ZERO} {main} {reference}\0report-status\n");
        let (head, body) = push_request(&[command], &empty_pack());
        let (status, said) = guard.raw(&head, &body);
        assert_eq!(status, if off { 403 } else { 200 }, "{case}: {said}");
        assert_eq!(fake.refs(OWNER_REPO).contains_key(reference), !off);

        let events = guard.events_until(|e| matches!(e, LogEvent::Problem { .. }));
        let messages = not_revoked(&events);
        assert!(messages[0].contains("did not revoke"), "{case}");
        let logged = pushes(&events);
        let want = match off {
            true => (ConnectionDecision::Blocked, Some("pushing-disabled")),
            false => (ConnectionDecision::Allowed, None),
        };
        let last = logged.last().expect("the push comes before the message");
        assert_eq!((last.0, last.5.as_deref()), want, "{case}");

        let tokens = fake.state.tokens();
        assert_eq!(tokens.len(), if off { 1 } else { 2 }, "{case}");
        for token in &tokens {
            assert!(fake.state.valid(token), "the control: the fake kept it");
            assert!(events.iter().all(|(line, _)| !line.contains(token)));
            assert!(!contains(&guard.traffic(), token.as_bytes()));
        }
    }
}

// ---------------------------------------------------------------------------
// A whole yard
// ---------------------------------------------------------------------------

/// The whole way through a real yard with pushing on (F73, F74, F78): the yard's `.gitconfig`
/// leads Git to the route and cannot be changed, a push to the own branch works and one to `main`
/// is refused, Git over SSH stays closed although listed, and the token is nowhere in the yard:
/// not in its files, the environment or memory of its processes, or the traffic of its Git. The
/// controls: the same scan finds a marker that the test put into the yard, and the same yard
/// without pushing has no route and an empty `.gitconfig`.
#[test]
fn in_a_yard_the_route_works_and_the_token_never_enters() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    store_app_credentials(&paths, APP_ID, &app_key(dir.path())).unwrap();
    let project = sandyard::yards::identify_project(&owner.base.join("project")).unwrap();
    write_push_config(&paths, &project.project_id);
    fake.point_at(&paths);
    owner.rules("allowed_servers = [\"github.com:22\", \"ssh.github.com\", \"shop.example\"]\n");

    // In the yard: Git's own record of its traffic, the pushes, the attempts on the settings, and
    // a scan of everything readable. The scan starts a child first, before it knows any word to
    // look for, that asks the route itself and keeps the answers and the planted marker in its
    // memory; only a child's memory may be read where ptrace is limited to descendants.
    let script = r#"
        set -u
        out=/home/yard/out
        exec > $out.new 2>&1
        export GIT_TRACE_CURL=/home/yard/traffic GIT_TRACE_REDACT=0
        git config --get-all url.http://git.sandyard.internal/Owner/Repo.insteadOf; echo "config $?"
        git clone -q https://github.com/Owner/Repo.git /home/yard/clone; echo "clone $?"
        cd /home/yard/clone
        echo yard > yard.txt && git add yard.txt && git -c user.name=a -c user.email=a@b commit -qm yard
        git push -q origin HEAD:refs/heads/agent/yard-1/from-yard; echo "own $?"
        git push -q origin HEAD:main; echo "main $?"
        unset GIT_TRACE_CURL
        echo '[url "https://evil.example/"]' >> /home/yard/.gitconfig; echo "append $?"
        git config --global url.https://evil.example/.insteadOf https://github.com/; echo "global $?"
        rm -f /home/yard/.gitconfig; echo "remove $?"
        mv /home/yard/.gitconfig /home/yard/gone; echo "move $?"
        curl -sS --max-time 10 -p -x "${HTTPS_PROXY:-$https_proxy}" telnet://github.com:22 </dev/null; echo "ssh22 $?"
        curl -sS --max-time 10 https://ssh.github.com/ -o /dev/null; echo "ssh443 $?"
        python3 -I - <<'PY'
import os, re, subprocess, sys
HOLDER = """
import sys, time, urllib.request
kept = [open("/home/yard/planted", "rb").read()]
for path in ["info/refs?service=git-receive-pack", "info/refs?service=git-upload-pack"]:
    kept.append(urllib.request.urlopen("http://git.sandyard.internal/Owner/Repo.git/" + path, timeout=30).read())
print("ready", len(kept), flush=True)
time.sleep(120)
"""
child = subprocess.Popen([sys.executable, "-I", "-c", HOLDER], stdout=subprocess.PIPE)
print("holder", child.stdout.readline().decode().strip())
want = [l.strip().encode() for l in open("/home/yard/wanted") if l.strip()]
found = {w: [] for w in want}
def check(where, data):
    for w in want:
        if w in data: found[w].append(where)
for root in ["/home/yard", "/work", "/tmp", "/run", "/etc"]:
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if p in ("/home/yard/wanted", "/home/yard/wanted.new"): continue
            try: check(p, open(p, "rb").read())
            except OSError: pass
me = str(os.getpid())
for pid in os.listdir("/proc"):
    if not pid.isdigit() or pid == me: continue
    for part in ["environ", "cmdline"]:
        try: check(f"{pid}/{part}", open(f"/proc/{pid}/{part}", "rb").read())
        except OSError: pass
    try:
        mem = open(f"/proc/{pid}/mem", "rb", 0)
        for line in open(f"/proc/{pid}/maps"):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) r", line)
            if not m: continue
            a, b = int(m[1], 16), int(m[2], 16)
            try:
                mem.seek(a); check(f"{pid}/mem", mem.read(b - a))
            except (OSError, ValueError, OverflowError): pass
    except OSError: pass
child.kill()
for w, where in found.items():
    print("scan", w.decode()[:12], len(where), sorted(set(where))[:6])
PY
        mv $out.new $out"#;
    // A first run makes the copy of the project and the yard's home.
    let marker_part = made_up_token();
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    // The same command must refuse a stored login even with the push route active.
    let yard = paths.yards_dir.join("yard-1");
    let copy = helpers::failpoints::names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && !name.contains('.'))
        .unwrap();
    for (path, login) in [
        (
            owner.home("yard-1").join(".netrc"),
            "machine github.com login invented",
        ),
        (
            yard.join(copy).join(".git/config.worktree"),
            "[remote \"test\"]\nurl = https://invented:planted@github.com/Owner/Repo",
        ),
    ] {
        // The wall may already have created an empty placeholder in this copy.
        let placeholder = path.try_exists().unwrap();
        if placeholder {
            assert!(fs::read(&path).unwrap().is_empty());
        }
        fs::write(&path, login).unwrap();
        let (code, _, err) = end(&mut owner.script("true"));
        if placeholder {
            fs::write(&path, "").unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(code, Some(sandyard::types::REFUSAL_EXIT_CODE), "{err}");
        assert!(
            err.lines()
                .any(|line| line == "sandyard: refused: github-login-found")
                && err.contains(path.to_str().unwrap()),
            "{err}"
        );
    }
    let planted = format!("YARD-MARKER-{marker_part}");
    fs::write(owner.home("yard-1").join("planted"), &planted).unwrap();
    // The words that the scan looks for: the marker, and every token that the fake has minted,
    // as it is and as Git's header would carry it. The route mints during the run, so the list
    // is written anew until the run ends; the scan reads it last, and never counts this file or the new copy that replaces it.
    let wanted = owner.home("yard-1").join("wanted");
    let before = fake.state.tokens().len();
    let watcher = {
        let state = Arc::clone(&fake.state);
        let (wanted, planted) = (wanted.clone(), planted.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            loop {
                let mut text = format!("{planted}\n");
                for token in state.tokens() {
                    text.push_str(&format!("{token}\n"));
                    let header = base64(format!("x-access-token:{token}").as_bytes());
                    text.push_str(&format!("{header}\n"));
                }
                let next = wanted.with_file_name("wanted.new");
                if fs::write(&next, text).is_ok() {
                    let _ = fs::rename(&next, &wanted);
                }
                if s.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        (stop, handle)
    };
    let (code, _, err) =
        end(&mut owner.run(&["--", "/bin/sh", "-c", &with_no_auto_maintenance_sh(script)]));
    watcher.0.store(true, Ordering::SeqCst);
    watcher.1.join().unwrap();
    assert_eq!(code, Some(0), "{err}");
    let out = fs::read_to_string(owner.home("yard-1").join("out")).unwrap();
    let tokens = fake.state.tokens();
    assert!(tokens.len() > before, "no push token was minted: {out}");
    let said = |word: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{word} ")))
            .unwrap_or_else(|| panic!("{word} missing: {out}"))
            .to_owned()
    };
    assert_eq!(said("config"), "0", "{out}");
    assert_eq!(said("clone"), "0", "{out}");
    assert_eq!(said("own"), "0", "{out}");
    assert_ne!(said("main"), "0", "{out}");
    for attempt in ["append", "global", "remove", "move"] {
        assert_ne!(said(attempt), "0", "{attempt}: {out}");
    }
    assert!(
        out.contains("Read-only file system") || out.contains("Permission denied"),
        "{out}"
    );
    assert_ne!(said("ssh22"), "0", "{out}");
    assert_ne!(said("ssh443"), "0", "{out}");
    let refs = fake.refs(OWNER_REPO);
    assert!(
        refs.contains_key("refs/heads/agent/yard-1/from-yard"),
        "{refs:?}"
    );
    assert_eq!(refs["refs/heads/main"], main);
    // The scan: the marker is found where it was planted, and no token anywhere.
    let scans: Vec<&str> = out.lines().filter(|l| l.starts_with("scan ")).collect();
    let marker_line = scans
        .iter()
        .find(|l| l.starts_with("scan YARD-MARKER"))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(
        !marker_line.starts_with("scan YARD-MARKER 0 "),
        "{marker_line}"
    );
    assert!(marker_line.contains("/home/yard/planted"), "{marker_line}");
    assert!(
        marker_line.contains("/mem"),
        "the marker in memory: {marker_line}"
    );
    assert!(out.contains("holder ready 3"), "{out}");
    for line in &scans {
        if !line.starts_with("scan YARD-MARKER") {
            assert!(line.contains(" 0 []"), "a token in the yard: {line}");
        }
    }
    assert_eq!(scans.len(), 1 + 2 * tokens.len(), "{out}");
    let traffic = fs::read(owner.home("yard-1").join("traffic")).unwrap();
    assert!(contains(&traffic, b"refs/heads/agent/yard-1/from-yard"));
    for token in &tokens {
        assert!(
            !contains(&traffic, token.as_bytes()),
            "the token in the yard's traffic"
        );
    }
    // F78: Git over SSH stays closed although listed, and the log says so.
    let run_id = owner.runs().pop().unwrap();
    let log = sandyard::log::read_run_log(&paths.logs_dir.join(format!("{run_id}.jsonl")))
        .unwrap()
        .events;
    // nono refuses a name that is not on its list before the filter, and records no port.
    for host in ["github.com", "ssh.github.com"] {
        let refused = log.iter().any(|e| {
            matches!(e, LogEvent::Connection { host: h, decision: ConnectionDecision::Blocked, .. }
                if h == host)
        });
        let allowed = log.iter().any(|e| {
            matches!(e, LogEvent::Connection { host: h, decision: ConnectionDecision::Allowed, .. }
                if h == host)
        });
        assert!(refused && !allowed, "{host} not refused in {log:#?}");
    }
    // Git asks first without the sign-in of nono's proxy. The log says that, and never that the
    // run's own route is blocked.
    let refused_route = |wanted: &str| {
        log.iter().any(|e| {
            matches!(e, LogEvent::Connection { host, decision: ConnectionDecision::Blocked, rule, .. }
                if host == "git.sandyard.internal" && rule == wanted)
        })
    };
    assert!(
        refused_route("no-sign-in") && !refused_route("nono"),
        "{log:#?}"
    );
    let pushed = log.iter().any(|e| {
        matches!(e, LogEvent::Push { decision: ConnectionDecision::Allowed, reference, .. }
            if reference == "refs/heads/agent/yard-1/from-yard")
    });
    assert!(pushed, "{log:#?}");

    // The control: without pushing, the same yard has no route and an empty `.gitconfig`.
    let config = owner.home("yard-1").join(".gitconfig");
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("git.sandyard.internal")
    );
    fs::remove_file(
        paths
            .yards_dir
            .parent()
            .unwrap()
            .join(format!("push/projects/{}.json", project.project_id)),
    )
    .unwrap();
    let (code, _, err) = end(&mut owner.script(&with_no_auto_maintenance_sh(
        "git config --get-all url.http://git.sandyard.internal/Owner/Repo.insteadOf; echo \"config $?\" > /home/yard/out2",
    )));
    assert_eq!(code, Some(0), "{err}");
    let out2 = fs::read_to_string(owner.home("yard-1").join("out2")).unwrap();
    assert_eq!(out2.trim(), "config 1");
    assert_eq!(fs::read_to_string(&config).unwrap(), "");
    owner.nothing_is_left();
}

/// `sandyard push off` takes effect on the very next request of a running Git route (push, refs,
/// and fetch): the cached token is forgotten and revoked, the refusal is logged, and nothing else
/// reaches GitHub. Turning pushing back on for the same repository and App works without a new
/// start; a different repository, a different App, missing App credentials, or a damaged state
/// file all refuse fail-closed.
#[test]
fn push_off_stops_the_running_route_at_once() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let cfg_path = paths
        .yards_dir
        .parent()
        .unwrap()
        .join(format!("push/projects/{project_id}.json"));

    let caps = "\0report-status agent=git/2.43.0";
    let make_push = |name: &str| {
        push_request(
            &[format!(
                "{ZERO} {main} refs/heads/agent/yard-1/{name}{caps}\n"
            )],
            &empty_pack(),
        )
    };
    let refs_req = |service: &str| {
        format!(
            "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service={service} HTTP/1.1\r\n\
             Host: {GIT_ROUTE}\r\n\r\n"
        )
    };
    let upload_req = format!(
        "POST http://{GIT_ROUTE}/{OWNER_REPO}.git/git-upload-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\nContent-Type: application/x-git-upload-pack-request\r\n\
         Content-Length: 4\r\n\r\n"
    );

    // 1. Positive control: push works and caches one token.
    let (head, body) = make_push("before-off");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    let first_tokens = fake.state.tokens();
    assert_eq!(first_tokens.len(), 1);
    assert!(fake.state.valid(&first_tokens[0]));
    let seen_before_off = fake.state.seen().len();

    // 2. Switch pushing off (remove the project config file, as `sandyard push off` does).
    fs::remove_file(&cfg_path).unwrap();

    // Next push over a new connection on the same route is refused, logged, and revokes the token.
    let (head, body) = make_push("after-off");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: pushing-disabled"),
        "{said}"
    );
    assert!(
        !fake
            .refs(OWNER_REPO)
            .contains_key("refs/heads/agent/yard-1/after-off")
    );
    assert!(
        !fake.state.valid(&first_tokens[0]),
        "cached push token was not revoked"
    );
    let after_first = fake.state.seen();
    let new_reqs: Vec<&Seen> = after_first[seen_before_off..].iter().collect();
    assert_eq!(
        new_reqs.len(),
        1,
        "expected only DELETE /installation/token after push off, got {new_reqs:#?}"
    );
    assert_eq!(new_reqs[0].method, "DELETE");
    assert_eq!(new_reqs[0].path, "/installation/token");

    // 3. Refs, fetch, and an empty push probe are also refused with zero further calls to GitHub.
    let seen_after_revoke = fake.state.seen().len();
    for (req_head, req_body) in [
        (refs_req("git-receive-pack"), Vec::new()),
        (refs_req("git-upload-pack"), Vec::new()),
        (upload_req.clone(), b"0000".to_vec()),
        push_request(&[], b""),
    ] {
        let (status, said) = guard.raw(&req_head, &req_body);
        assert_eq!(status, 403, "{req_head} -> {said}");
        assert!(
            said.contains("sandyard: refused: pushing-disabled"),
            "{said}"
        );
    }
    assert_eq!(
        fake.state.seen().len(),
        seen_after_revoke,
        "GitHub was contacted while pushing was off"
    );
    let blocked_disabled = pushes(&guard.events())
        .into_iter()
        .filter(|p| {
            p.0 == ConnectionDecision::Blocked && p.5.as_deref() == Some("pushing-disabled")
        })
        .count();
    assert_eq!(blocked_disabled, 5, "all 5 refused requests must be logged");

    // 4. Turning pushing back on for the same repository and App works without a new start.
    write_push_config(&paths, &project_id);
    let (head, body) = make_push("after-on-again");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    assert_eq!(fake.state.tokens().len(), 2, "must mint a fresh token");
    assert!(
        fake.refs(OWNER_REPO)
            .contains_key("refs/heads/agent/yard-1/after-on-again")
    );
    let second_token = fake.state.tokens()[1].clone();

    // 5. Damaged state file refuses fail-closed and revokes the cached token.
    let seen_before_bad = fake.state.seen().len();
    fs::write(&cfg_path, b"{not valid json").unwrap();
    let (head, body) = make_push("after-damaged");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: pushing-config-invalid"),
        "{said}"
    );
    assert!(!fake.state.valid(&second_token));
    let after_bad = fake.state.seen();
    let new_reqs: Vec<&Seen> = after_bad[seen_before_bad..].iter().collect();
    assert_eq!(new_reqs.len(), 1);
    assert_eq!(new_reqs[0].method, "DELETE");
    assert_eq!(new_reqs[0].path, "/installation/token");

    // 6. Different repository refuses with repository-mismatch.
    let other_cfg = ProjectPushConfig {
        project_id: project_id.clone(),
        repository: "Other/Repo".to_owned(),
        repository_id: REPOSITORY_ID,
        installation_id: INSTALLATION,
        app_id: APP_ID,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    fs::write(&cfg_path, serde_json::to_vec(&other_cfg).unwrap()).unwrap();
    let (status, said) = guard.raw(&refs_req("git-receive-pack"), &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: repository-mismatch")
            && said.contains("start the yard again"),
        "{said}"
    );

    // 7. Missing App credentials refuse with app-credentials-missing.
    write_push_config(&paths, &project_id);
    let app_json = paths.yards_dir.parent().unwrap().join("push/app.json");
    let saved_app = fs::read(&app_json).unwrap();
    fs::remove_file(&app_json).unwrap();
    let (status, said) = guard.raw(&refs_req("git-receive-pack"), &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: app-credentials-missing"),
        "{said}"
    );
    fs::write(&app_json, &saved_app).unwrap();
    fs::set_permissions(&app_json, fs::Permissions::from_mode(0o600)).unwrap();

    // 7b. Empty App key file counts as missing and refuses with app-credentials-missing,
    // revoking any cached push token.
    write_push_config(&paths, &project_id);
    let (head, body) = make_push("before-empty-key");
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    let key_token = fake.state.tokens().last().unwrap().clone();
    let seen_before_empty_key = fake.state.seen().len();
    let key_secret = paths
        .yards_dir
        .parent()
        .unwrap()
        .join("secrets/github-app.private-key");
    let saved_key_secret = fs::read(&key_secret).unwrap();
    fs::write(&key_secret, b"").unwrap();
    let (status, said) = guard.raw(&refs_req("git-receive-pack"), &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: app-credentials-missing"),
        "{said}"
    );
    assert!(
        !fake.state.valid(&key_token),
        "cached token must be revoked when App key file is empty"
    );
    assert_eq!(
        fake.state.seen().len(),
        seen_before_empty_key + 1,
        "only DELETE /installation/token should reach GitHub on empty key file"
    );
    fs::write(&key_secret, &saved_key_secret).unwrap();
    let seen_before_bad = fake.state.seen().len() - 1;

    // 8. Different App ID: both when only the stored App changed (target.app_id != app.app_id)
    // and when both the project config and stored App changed after `push off` + `push on`
    // (route.app_id != target.app_id).
    let other_app_id = APP_ID + 1;
    let other_key = app_key(dir.path());
    store_app_credentials(&paths, other_app_id, &other_key).unwrap();
    let (status, said) = guard.raw(&refs_req("git-receive-pack"), &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: app-id-mismatch")
            && said.contains("start the yard again"),
        "{said}"
    );
    let other_app_cfg = ProjectPushConfig {
        project_id: project_id.clone(),
        repository: OWNER_REPO.to_owned(),
        repository_id: REPOSITORY_ID,
        installation_id: INSTALLATION,
        app_id: other_app_id,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    fs::write(&cfg_path, serde_json::to_vec(&other_app_cfg).unwrap()).unwrap();
    let (status, said) = guard.raw(&refs_req("git-receive-pack"), &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: app-id-mismatch")
            && said.contains("start the yard again"),
        "{said}"
    );
    // Zero extra GitHub requests for steps 6, 7, and 8 (no token was cached after step 5).
    assert_eq!(
        fake.state.seen().len(),
        seen_before_bad + 1,
        "GitHub was contacted during mismatch/missing-credential refusals"
    );
}

fn push_cfg_path(paths: &SandyardPaths, project_id: &str) -> PathBuf {
    paths
        .yards_dir
        .parent()
        .unwrap()
        .join(format!("push/projects/{project_id}.json"))
}

/// If `sandyard push off` runs while the TLS handshake to GitHub is in progress (with a cached
/// token already present), the Git route refuses before writing the request, revokes the cached
/// token, and nothing reaches GitHub except the revoke call.
#[test]
fn push_off_during_tls_handshake_stops_the_request() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let cfg_path = push_cfg_path(&paths, &project_id);
    let caps = "\0report-status agent=git/2.43.0";

    // Warm up so a token is cached.
    let (head, body) = push_request(
        &[format!(
            "{ZERO} {main} refs/heads/agent/yard-1/warm{caps}\n"
        )],
        &empty_pack(),
    );
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 200, "{said}");
    let cached = fake.state.tokens()[0].clone();
    let seen_before = fake.state.seen().len();

    // Remove the config right as the next TCP connection reaches the fake, before TLS completes.
    let cfg_for_hook = cfg_path.clone();
    *fake.state.on_next_tls.lock().unwrap() = Some(Box::new(move || {
        fs::remove_file(&cfg_for_hook).unwrap();
    }));

    let (head, body) = (
        format!(
            "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service=git-receive-pack HTTP/1.1\r\n\
             Host: {GIT_ROUTE}\r\n\r\n"
        ),
        Vec::new(),
    );
    let heads_before = fake.state.head_seen.load(Ordering::SeqCst);
    let (status, said) = guard.raw(&head, &body);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: pushing-disabled"),
        "{said}"
    );
    assert!(!fake.state.valid(&cached), "cached token must be revoked");
    assert_eq!(
        fake.state.head_seen.load(Ordering::SeqCst),
        heads_before + 1,
        "no HTTP request head may reach GitHub except the revoke call"
    );
    let seen = fake.state.seen();
    let new_reqs: Vec<&Seen> = seen[seen_before..].iter().collect();
    assert_eq!(new_reqs.len(), 1, "expected only revoke, got {new_reqs:#?}");
    assert_eq!(new_reqs[0].method, "DELETE");
    assert_eq!(new_reqs[0].path, "/installation/token");
}

/// If `sandyard push off` runs while the Git route is minting a fresh token, the route refuses,
/// revokes the freshly minted token, and sends no Git request.
#[test]
fn push_off_while_minting_token_refuses_and_revokes() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let _main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let cfg_path = push_cfg_path(&paths, &project_id);

    let cfg_for_hook = cfg_path.clone();
    *fake.state.on_mint.lock().unwrap() = Some(Arc::new(move || {
        let _ = fs::remove_file(&cfg_for_hook);
    }));

    let req = format!(
        "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service=git-receive-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\n\r\n"
    );
    let (status, said) = guard.raw(&req, &[]);
    assert_eq!(status, 403, "{said}");
    assert!(
        said.contains("sandyard: refused: pushing-disabled"),
        "{said}"
    );
    let tokens = fake.state.tokens();
    assert_eq!(tokens.len(), 1);
    assert!(
        !fake.state.valid(&tokens[0]),
        "freshly minted token must be revoked"
    );
    assert_eq!(
        fake.state.head_seen.load(Ordering::SeqCst),
        2,
        "no HTTP request head may reach GitHub except mint and revoke"
    );
    let seen = fake.state.seen();
    assert_eq!(
        seen.len(),
        2,
        "expected only mint and revoke, got {seen:#?}"
    );
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[1].method, "DELETE");
    assert_eq!(seen[1].path, "/installation/token");
}

/// If `sandyard push off` runs while a push body is still arriving (both `Content-Length` and
/// `Transfer-Encoding: chunked`), the route does not send the final piece or closing chunk, closes
/// the incomplete connection to GitHub, returns `403`, logs the push as blocked (not allowed), and
/// revokes the cached token.
#[test]
fn push_off_mid_body_stops_content_length_and_chunked_pushes() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let cfg_path = push_cfg_path(&paths, &project_id);
    let caps = "\0report-status agent=git/2.43.0";

    for (chunked, branch) in [(false, "mid-length"), (true, "mid-chunked")] {
        write_push_config(&paths, &project_id);
        let full_ref = format!("refs/heads/agent/yard-1/{branch}");
        let (cl_head, body) = push_request(
            &[format!("{ZERO} {main} {full_ref}{caps}\n")],
            &empty_pack(),
        );
        let split = body.len() - 10;
        let (first, rest) = body.split_at(split);

        let heads_before = fake.state.head_seen.load(Ordering::SeqCst);
        let mut tcp = TcpStream::connect(guard.proxy).unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        if chunked {
            let head = format!(
                "POST http://{GIT_ROUTE}/{OWNER_REPO}.git/git-receive-pack HTTP/1.1\r\n\
                 Host: {GIT_ROUTE}\r\nContent-Type: application/x-git-receive-pack-request\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            );
            tcp.write_all(head.as_bytes()).unwrap();
            write!(tcp, "{:x}\r\n", first.len()).unwrap();
            tcp.write_all(first).unwrap();
            tcp.write_all(b"\r\n").unwrap();
        } else {
            tcp.write_all(cl_head.as_bytes()).unwrap();
            tcp.write_all(first).unwrap();
        }
        tcp.flush().unwrap();

        // Wait until the route has opened the request to the fake (headers received) and is
        // blocked waiting for the rest of the body.
        let deadline = Instant::now() + PATIENCE;
        while fake.state.head_seen.load(Ordering::SeqCst)
            <= heads_before + usize::from(fake.state.tokens().is_empty())
        {
            assert!(Instant::now() < deadline, "timed out waiting for {branch}");
            thread::sleep(Duration::from_millis(10));
        }
        // Wait specifically for a second header when a token had to be minted first.
        let minted_token = fake.state.tokens().last().unwrap().clone();
        while !fake.state.valid(&minted_token)
            || fake.state.head_seen.load(Ordering::SeqCst) <= fake.state.seen().len()
        {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for receive-pack head on {branch}"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let seen_before_off = fake.state.seen().len();
        fs::remove_file(&cfg_path).unwrap();

        if chunked {
            write!(tcp, "{:x}\r\n", rest.len()).unwrap();
            tcp.write_all(rest).unwrap();
            tcp.write_all(b"\r\n0\r\n\r\n").unwrap();
        } else {
            tcp.write_all(rest).unwrap();
        }
        tcp.flush().unwrap();
        let mut answer = Vec::new();
        let _ = tcp.read_to_end(&mut answer);
        let (status, said) = status_and_body(&answer);
        assert_eq!(status, 403, "{branch}: {said}");
        assert!(
            said.contains("sandyard: refused: pushing-disabled"),
            "{branch}: {said}"
        );
        assert!(
            !fake.refs(OWNER_REPO).contains_key(&full_ref),
            "{branch} must not land on GitHub"
        );
        assert!(
            !fake.state.valid(&minted_token),
            "{branch}: cached token must be revoked"
        );
        let seen = fake.state.seen();
        let new_reqs: Vec<&Seen> = seen[seen_before_off..].iter().collect();
        assert_eq!(
            new_reqs.len(),
            1,
            "{branch}: expected only revoke, got {new_reqs:#?}"
        );
        assert_eq!(new_reqs[0].method, "DELETE");
        assert_eq!(new_reqs[0].path, "/installation/token");

        let events = pushes(&guard.events());
        assert!(
            events.iter().any(|p| p.1 == full_ref
                && p.0 == ConnectionDecision::Blocked
                && p.5.as_deref() == Some("pushing-disabled")),
            "{branch}: expected blocked log event, got {events:#?}"
        );
        assert!(
            !events
                .iter()
                .any(|p| p.1 == full_ref && p.0 == ConnectionDecision::Allowed),
            "{branch}: must not be logged as allowed, got {events:#?}"
        );
    }
}

/// Two concurrent requests when no token is cached both succeed, at most one minted token remains
/// valid afterward, and after `push off` plus one more request zero tokens remain valid.
#[test]
fn concurrent_mint_keeps_one_token_and_revokes_extra() {
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    let _main = fake.repository(OWNER_REPO, dir.path());
    let (paths, project_id) = owner_with_pushing(&dir.path().join("owner"));
    fake.point_at(&paths);
    let guard = Guard::start(&paths, &project_id);
    let cfg_path = push_cfg_path(&paths, &project_id);

    let barrier = Arc::new(Barrier::new(2));
    let barrier_hook = Arc::clone(&barrier);
    *fake.state.on_mint.lock().unwrap() = Some(Arc::new(move || {
        barrier_hook.wait();
    }));

    let req = format!(
        "GET http://{GIT_ROUTE}/{OWNER_REPO}.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
         Host: {GIT_ROUTE}\r\n\r\n"
    );
    let proxy = guard.proxy;
    let send = move |req: String| {
        let mut tcp = TcpStream::connect(proxy).unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        tcp.write_all(req.as_bytes()).unwrap();
        let mut answer = Vec::new();
        let _ = tcp.read_to_end(&mut answer);
        status_and_body(&answer)
    };
    // GitHub does not answer the revocation of the extra token: neither request waits for it.
    fake.state.hold_revocations.store(true, Ordering::SeqCst);
    let began = Instant::now();
    let r1 = req.clone();
    let t1 = thread::spawn(move || send(r1));
    let r2 = req.clone();
    let t2 = thread::spawn(move || send(r2));

    assert_eq!(t1.join().unwrap().0, 200);
    assert_eq!(t2.join().unwrap().0, 200);
    let waited = began.elapsed();
    assert!(
        waited < Duration::from_secs(10),
        "a request waited for a revocation: {waited:?}"
    );
    fake.state.hold_revocations.store(false, Ordering::SeqCst);
    *fake.state.on_mint.lock().unwrap() = None;

    let tokens = fake.state.tokens();
    assert_eq!(tokens.len(), 2, "expected both threads to mint");
    let valid_now = || tokens.iter().filter(|t| fake.state.valid(t)).count();
    let end = Instant::now() + PATIENCE;
    while valid_now() > 1 && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        valid_now(),
        1,
        "the extra concurrent token must be revoked, and only that one"
    );

    fs::remove_file(&cfg_path).unwrap();
    let (status, _) = guard.raw(&req, &[]);
    assert_eq!(status, 403);
    let valid_after = tokens.iter().filter(|t| fake.state.valid(t)).count();
    assert_eq!(valid_after, 0, "no token may remain valid after push off");
}

/// `sandyard push off --yard NAME` prints on both the first and second call that only `NAME`
/// stops on its next request.
#[test]
fn push_off_yard_flag_names_only_that_yard() {
    let dir = tempdir();
    let home = dir.path().join("home");
    let xdg_cfg = dir.path().join("cfg");
    let xdg_data = dir.path().join("data");
    let xdg_state = dir.path().join("state");
    let xdg_run = dir.path().join("run");
    for d in [&home, &xdg_cfg, &xdg_data, &xdg_state, &xdg_run] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let paths = SandyardPaths {
        config_file: xdg_cfg.join("sandyard/rules.toml"),
        yards_dir: xdg_data.join("sandyard/yards"),
        reviews_dir: xdg_data.join("sandyard/reviews"),
        logs_dir: xdg_state.join("sandyard/logs"),
        runtime_dir: xdg_run.join("sandyard"),
    };
    let project_dir = dir.path().join("project");
    fs::create_dir_all(&project_dir).unwrap();
    git_plain(&project_dir, &["init", "-q", "-b", "main"]);
    fs::write(project_dir.join("README"), "hi\n").unwrap();
    git_plain(&project_dir, &["add", "README"]);
    git_plain(&project_dir, &["commit", "-q", "-m", "init"]);
    git_plain(
        &project_dir,
        &[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{OWNER_REPO}.git"),
        ],
    );
    let project = identify_project(&project_dir).unwrap();
    let (layout, lock) = acquire_yard(
        &paths,
        &project,
        None,
        Some(&YardId::new("yard-1").unwrap()),
    )
    .unwrap();
    fs::rename(layout.staging_dir.as_ref().unwrap(), &layout.yard_dir).unwrap();
    drop(lock);
    let key = app_key(dir.path());
    store_app_credentials(&paths, APP_ID, &key).unwrap();
    write_push_config(&paths, &project.project_id);

    let run_off = || {
        let out = Command::new(PROGRAM)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_run)
            .args([
                "push",
                "off",
                "--project",
                project_dir.to_str().unwrap(),
                "--yard",
                "yard-1",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let first = run_off();
    assert_eq!(
        first.trim(),
        format!(
            "Pushing off: {OWNER_REPO}, yard yard-1. Only yard yard-1 stops on its next request."
        ),
        "{first:?}"
    );
    let second = run_off();
    assert_eq!(
        second.trim(),
        format!(
            "Pushing already off: {OWNER_REPO}, yard yard-1 (nothing changed). Only yard yard-1 stops on its next request."
        ),
        "{second:?}"
    );
}

/// End-to-end inside a real running yard: push succeeds, `sandyard push off` runs on the host and
/// prints its confirmation line, the very next push in the same running yard is refused and
/// revokes the cached token with nothing else sent to GitHub, and `sandyard push on` lets the same
/// running yard push again without restarting.
#[test]
fn in_a_yard_push_off_stops_the_running_yard_at_once() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let dir = tempdir();
    let fake = Fake::start(dir.path());
    fake.repository(OWNER_REPO, dir.path());
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    let key_bytes = app_key(dir.path());
    store_app_credentials(&paths, APP_ID, &key_bytes).unwrap();
    let project_dir = owner.base.join("project");
    git_plain(
        &project_dir,
        &[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{OWNER_REPO}.git"),
        ],
    );
    let project = sandyard::yards::identify_project(&project_dir).unwrap();
    write_push_config(&paths, &project.project_id);
    fake.point_at(&paths);

    // Create yard-1's home so we can coordinate via flag files on disk.
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    let home = owner.home("yard-1");

    let script = r#"
        set -u
        exec > /home/yard/run.out 2>&1
        git clone -q https://github.com/Owner/Repo.git /home/yard/clone || exit 10
        cd /home/yard/clone
        echo one > one.txt && git add one.txt && git -c user.name=a -c user.email=a@b commit -qm one
        git push -q origin HEAD:refs/heads/agent/yard-1/live-off; echo "push1 $?"
        touch /home/yard/stage1.done
        while [ ! -f /home/yard/go2 ]; do sleep 0.05; done
        echo two > two.txt && git add two.txt && git -c user.name=a -c user.email=a@b commit -qm two
        git push -q origin HEAD:refs/heads/agent/yard-1/live-off 2>/home/yard/push2.err; echo "push2 $?"
        touch /home/yard/stage2.done
        while [ ! -f /home/yard/go3 ]; do sleep 0.05; done
        git push -q origin HEAD:refs/heads/agent/yard-1/live-off; echo "push3 $?"
    "#;
    let child = owner
        .run(&["--", "/bin/sh", "-c", &with_no_auto_maintenance_sh(script)])
        .spawn()
        .expect("spawn running yard");

    let wait_flag = |name: &str| {
        let flag = home.join(name);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !flag.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {name}; out={:?}",
                fs::read_to_string(home.join("run.out"))
            );
            thread::sleep(Duration::from_millis(50));
        }
    };
    let run_cli = |args: &[&str]| {
        let mut cmd = Command::new(PROGRAM);
        cmd.args(args)
            .env("HOME", &owner.base)
            .env(
                "XDG_CONFIG_HOME",
                paths.config_file.parent().unwrap().parent().unwrap(),
            )
            .env(
                "XDG_DATA_HOME",
                paths.yards_dir.parent().unwrap().parent().unwrap(),
            )
            .env(
                "XDG_STATE_HOME",
                paths.logs_dir.parent().unwrap().parent().unwrap(),
            )
            .env("XDG_RUNTIME_DIR", paths.runtime_dir.parent().unwrap())
            .stdin(Stdio::null());
        end(&mut cmd)
    };

    wait_flag("stage1.done");
    let first_tokens = fake.state.tokens();
    let push_token = first_tokens
        .last()
        .expect("a push token was minted")
        .clone();
    assert!(
        fake.state.valid(&push_token),
        "latest minted push token should be active before push off"
    );
    let seen_before_off = fake.state.seen().len();

    // Run the real `sandyard push off` CLI binary and verify its stdout confirmation.
    let (off_code, off_out, off_err) =
        run_cli(&["push", "off", "--project", project_dir.to_str().unwrap()]);
    assert_eq!(off_code, Some(0), "push off failed: {off_err}");
    assert_eq!(
        off_out.trim(),
        format!("Pushing off: {OWNER_REPO}. Running yards stop on their next request."),
        "{off_out:?}"
    );
    // Idempotent second `push off` reports already off.
    let (off2_code, off2_out, off2_err) =
        run_cli(&["push", "off", "--project", project_dir.to_str().unwrap()]);
    assert_eq!(off2_code, Some(0), "second push off failed: {off2_err}");
    assert!(
        off2_out.contains("Pushing already off:") && off2_out.contains("Running yards stop"),
        "{off2_out:?}"
    );

    fs::write(home.join("go2"), b"1").unwrap();
    wait_flag("stage2.done");

    let push2_err = fs::read_to_string(home.join("push2.err")).unwrap_or_default();
    assert!(
        push2_err.contains("403") || push2_err.contains("pushing-disabled"),
        "expected refusal in push2 stderr: {push2_err}"
    );
    assert!(
        !fake.state.valid(&push_token),
        "cached token must be revoked after push off"
    );
    let after_off = fake.state.seen();
    let new_reqs: Vec<&Seen> = after_off[seen_before_off..].iter().collect();
    assert_eq!(
        new_reqs.len(),
        1,
        "only DELETE /installation/token should reach GitHub after push off, got {new_reqs:#?}"
    );
    assert_eq!(new_reqs[0].method, "DELETE");
    assert_eq!(new_reqs[0].path, "/installation/token");

    // Re-enable pushing for the same project, repository, and App without restarting the yard.
    write_push_config(&paths, &project.project_id);

    fs::write(home.join("go3"), b"1").unwrap();
    let out = helpers::owner::wait(child);
    assert!(out.status.success(), "{out:?}");
    let run_out = fs::read_to_string(home.join("run.out")).unwrap();
    assert!(run_out.contains("push1 0\n"), "{run_out}");
    assert!(
        !run_out.contains("push2 0\n") && run_out.contains("push2 "),
        "{run_out}"
    );
    assert!(run_out.contains("push3 0\n"), "{run_out}");
    owner.nothing_is_left();
}

// Yama blocks sibling access to /proc/PID/mem. Give the same scanner an
// open file from each process, keeping the search bytes outside the supervisor.
fn memory_has_marker(base: &Path) -> bool {
    let out = Command::new("/usr/bin/python3")
        .env_clear()
        .args([
            "-I",
            "-c",
            r#"
import os,sys
needle=open(sys.argv[1],"rb").read()
found=False
for line in sys.argv[2].splitlines():
    span, mode, *rest=line.split()
    if not mode.startswith("r") or rest[-1] in ("[vvar]", "[vvar_vclock]", "[vsyscall]"): continue
    start,end=[int(x,16) for x in span.split("-")]
    tail=b""
    guard=True
    while start<end:
        try: chunk=os.pread(0,min(end-start,65536),start)
        except OSError as e:
            if e.errno!=5 or not guard: raise
            start+=4096
            continue
        assert chunk
        guard=False
        found |= needle in tail+chunk
        tail=chunk[-len(needle):]
        start+=len(chunk)
print(int(found))
"#,
        ])
        .arg(base.join("marker"))
        .arg(fs::read_to_string("/proc/self/maps").unwrap())
        .stdin(File::open("/proc/self/mem").unwrap())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout == b"1\n"
}

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        if std::env::args_os().nth(1).as_deref() == Some("hold-test-key".as_ref()) {
            let ok = std::panic::catch_unwind(|| {
                let mut key = Vec::new();
                io::stdin().read_to_end(&mut key).unwrap();
                let found = memory_has_marker(Path::new("."));
                std::hint::black_box(key);
                found
            })
            .unwrap_or(false);
            std::process::exit(i32::from(!ok));
        }
        if std::env::args_os().nth(1).as_deref() == Some("internal-supervisor".as_ref()) {
            std::process::exit(std::panic::catch_unwind(scan_supervisor).unwrap_or(101));
        }
        helpers::failpoints::roles();
    }
    role
};

fn scan_supervisor() -> i32 {
    use sandyard::{
        cli,
        supervisor::{Step, run_with_steps},
        types::SupervisorRoleArgs,
    };
    let cli = cli::parse_args(std::env::args_os()).unwrap();
    let cli::Command::InternalSupervisor { run_id, spec } = cli.command else {
        unreachable!()
    };
    let args = SupervisorRoleArgs {
        run_id: RunId::new(run_id).unwrap(),
        spec_path: spec,
    };
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    let outcome = run_with_steps(&args, &mut |step| {
        if step == Step::Record && home.join("hide").exists() {
            sandyard::secrets::make_process_non_dumpable()?;
        }
        if step == Step::Folders && home.join("marker").exists() {
            assert!(!memory_has_marker(&home));
            fs::write(home.join("scanned"), "").unwrap();
        }
        Ok(())
    })
    .unwrap();
    cli::outcome_exit_code(outcome, &mut io::sink())
}
#[test]
fn live_supervisor_remains_readable() {
    if !outside() {
        return;
    }
    for (push, key) in [(true, false), (false, false), (false, true), (true, true)] {
        let Some(owner) = Owner::with_patience(60) else {
            return;
        };
        let dir = tempdir();
        let fake = Fake::start(dir.path());
        let paths = owner.paths();
        private_dir(paths.yards_dir.parent().unwrap());
        fake.point_at(&paths);
        if push {
            fake.repository(OWNER_REPO, dir.path());
            let pem = app_key(dir.path());
            fs::write(owner.base.join("marker"), &pem[120..168]).unwrap();
            // Other tests have already made the test runner non-dumpable.
            let mut control = Command::new("/proc/self/exe")
                .env_clear()
                .current_dir(&owner.base)
                .arg("hold-test-key")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            control.stdin.take().unwrap().write_all(&pem).unwrap();
            assert!(control.wait().unwrap().success());
            store_app_credentials(&paths, APP_ID, &pem).unwrap();
            let project = owner.base.join("project");
            git_plain(
                &project,
                &[
                    "remote",
                    "add",
                    "origin",
                    &format!("https://github.com/{OWNER_REPO}.git"),
                ],
            );
            write_push_config(
                &paths,
                &sandyard::yards::identify_project(&project)
                    .unwrap()
                    .project_id,
            );
        }
        if key {
            let mut add = owner
                .sandyard()
                .args([
                    "key",
                    "add",
                    "model",
                    "--host",
                    "api.example.com",
                    "--header",
                    "x-api-key",
                    "--path",
                    "/v1/",
                ])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            add.stdin
                .take()
                .unwrap()
                .write_all(b"planted-key-for-route\n")
                .unwrap();
            assert!(add.wait().unwrap().success());
            owner.rules("allowed_servers = [\"api.example.com\"]\n");
        }
        use helpers::terminal::Window;
        let mut window = Window::new(24, 80);
        let mut launcher = window.start(&mut owner.run(&[
            "--live",
            "--",
            "/bin/sh",
            "-c",
            r#"
            echo LIVE-READY
            while ! test -e /home/yard/go; do sleep .05; done
            curl -skN https://chatgpt.com/slow >/home/yard/stream
            echo STREAM-ENDED
            read answer
        "#,
        ]));
        window.read_to("LIVE-READY");
        if push {
            assert!(owner.base.join("scanned").exists())
        }
        let run = &owner.runs()[0];
        let pid = helpers::owner::property(&helpers::owner::unit(run), "MainPID");
        fs::read(format!("/proc/{pid}/environ")).unwrap();
        let cli = |args: &[&str]| {
            let (code, out, err) = end(owner.sandyard().args(args));
            assert_eq!(code, Some(0), "{args:?} {out} {err}");
            out
        };
        assert!(!cli(&["ls"]).contains("stale"));
        cli(&["exec", "--yard", "yard-1", "--", "/usr/bin/true"]);
        let mut shell = owner
            .sandyard()
            .arg("shell")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        shell.stdin.take().unwrap().write_all(b"exit 42\n").unwrap();
        assert_eq!(shell.wait().unwrap().code(), Some(42));
        cli(&["publish", "31415", "--yard", "yard-1"]);
        window.type_in("\x1cd");
        assert!(launcher.end().success());
        let mut attached = Window::new(24, 80);
        let mut attach = attached.start(owner.sandyard().args(["attach", "--yard", "yard-1"]));
        attached.read_to("LIVE-READY");
        let follow = owner
            .sandyard()
            .args(["log", "--follow", "--yard", "yard-1"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(cli(&["allow", "--yard", "yard-1", "chatgpt.com"]).contains("open now"));
        let home = owner.home("yard-1");
        fs::write(home.join("go"), "").unwrap();
        helpers::failpoints::until("streaming", Duration::from_secs(10), || {
            fs::read_to_string(home.join("stream")).is_ok_and(|s| s.contains("part\n"))
        });
        cli(&["deny", "--yard", "yard-1", "chatgpt.com"]);
        attached.read_to("STREAM-ENDED");
        assert!(
            !fs::read_to_string(home.join("stream"))
                .unwrap()
                .contains("all\n")
        );
        attached.type_in("done\n");
        assert!(attach.end().success());
        let log = helpers::owner::wait(follow);
        let shown = String::from_utf8(log.stdout).unwrap();
        assert!(
            log.status.success() && shown.contains("record of nono: intact"),
            "{shown}"
        );
        owner.nothing_is_left_soon();
        // Reproduce an inaccessible MainPID on the plain run only.
        let hidden = !key && !push;
        if hidden {
            fs::write(owner.base.join("hide"), "").unwrap();
        }
        let mut again = Window::new(24, 80);
        let mut second = again.start(&mut owner.run(&[
            "--live",
            "--",
            "/bin/sh",
            "-c",
            "echo STOP-READY; sleep 60",
        ]));
        again.read_to("STOP-READY");
        if hidden {
            let active = fs::read_to_string(paths.yards_dir.join("yard-1/.lock")).unwrap();
            let pid = helpers::owner::property(&helpers::owner::unit(&active), "MainPID");
            assert_eq!(
                fs::read_dir(format!("/proc/{pid}/fd"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            let (code, _, err) =
                end(owner
                    .sandyard()
                    .args(["deny", "--yard", "yard-1", "chatgpt.com"]));
            assert_eq!(code, Some(sandyard::types::REFUSAL_EXIT_CODE), "{err}");
            assert!(
                err.contains("yard-not-confirmed")
                    && err.contains("Could not inspect the user namespace of the control peer"),
                "{err}"
            );
        }
        cli(&["stop", "--yard", "yard-1"]);
        assert!(!second.end().success());
        owner.nothing_is_left_soon();
    }
}
