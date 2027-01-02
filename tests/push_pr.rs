//! Integration and security tests for the pull-request route (`pulls.sandyard.internal`, `F75`).
//!
//! Covers:
//! - Opening pull requests from the yard's own branches (`agent/<yard>/...`), both plain and with
//!   matching `owner:branch` prefix (stripping the owner before forwarding).
//! - Optional `base` branch (validated plain branch name when given; repository's `default_branch`
//!   when omitted), optional `body`, optional `draft`, and `Expect: 100-continue`.
//! - Refusing forks and wrong owners (`other:agent/<yard>/...`, `owner/other:branch`, `:branch`),
//!   other branches (`main`, `agent/yard-2/...`, `refs/heads/...`, `..` traversal), non-POST
//!   methods (`GET`, `PUT`, `PATCH`, `DELETE`), non-`/` paths (`/repos/.../merge`, `/graphql`,
//!   `/pulls`, query strings), unknown JSON fields, duplicate JSON keys, oversized bodies (>64 KiB),
//!   invalid `base` branches, `Transfer-Encoding`, `Content-Encoding`, and non-JSON content types
//!   — all with zero requests sent to GitHub.
//! - Upstream verified-TLS refusal (untrusted CA, wrong hostname), private-IP refusal, 307
//!   redirect refusal, pushing-disabled refusal, immediate token revocation, and token scrubbing.
//! - Real `internal-filter` + real `internal-route` in a private network namespace with packet
//!   capture proving zero token bytes and zero DNS lookups leave the route boundary.
//! - End-to-end real yard (`sandyard run` through systemd, AppArmor, bubblewrap, nono, starter,
//!   filter, and route process) against a local fake GitHub TLS server, including a four-place
//!   in-yard scan (files, environment, readable process memory, and in-yard HTTP traffic) with
//!   positive controls proving the pull-request token never enters the yard.

mod helpers;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use helpers::owner::{Owner, end};
use helpers::servers::{
    Killed, WAIT, private_network, read_rest, request as connect_request, spec as filter_spec,
    status as connect_status,
};
use sandyard::filter::{FilterRoutes, spawn_filter_routed};
use sandyard::log::{RunLog, read_run_log, show as show_run_log};
use sandyard::push::github::{
    GitHubEndpoint, change_app_grant, load_scoped_app_record, push_target_for_project,
    run_push_off, run_push_on_with, store_app_for_test,
};
use sandyard::push::pr::{
    CreatedPullRequest, MAX_REQUEST_BODY_BYTES, PULLS_URL_ENV, PullRequestRoute, serve_against,
};
use sandyard::routes::{PULLS_ROUTE, Route, RouteKind, RouteSpec, route_link, spawn_route_process};
use sandyard::types::{
    ConnectionDecision, EndReason, GrantChange, LogEvent, RunId, SandyardPaths, Timestamp, YardId,
};
use sandyard::yards::identify_project;

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const APP_ID: u64 = 424_242;
const INSTALLATION_ID: u64 = 777_001;
const REPO_ID: u64 = 999_001;
const REPO_OWNER: &str = "acme";
const REPO_NAME: &str = "widget";
const REPO_SLUG: &str = "acme/widget";
const FAKE_SERVER_NAME: &str = "api.github.com";

/// Creates a throwaway test workspace below `target/` (never `/tmp` or the real home).
fn target_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).expect("create target");
    tempfile::tempdir_in(base).expect("create throwaway tempdir in target")
}

/// Generates a fresh throwaway 2048-bit RSA keypair in PKCS#8 PEM format in memory.
fn generate_throwaway_rsa_pem() -> Vec<u8> {
    let generated = Command::new("/usr/bin/openssl")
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
        generated.status.success(),
        "openssl genpkey failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    generated.stdout
}

/// Generates a throwaway Root CA (`CA:TRUE`) and an end-entity TLS server certificate signed by it.
/// Returns `(ca_cert_pem, leaf_cert_pem, leaf_key_pem)`.
fn generate_tls_cert(dir: &Path, label: &str, dns_name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_cert_path = dir.join(format!("{label}-ca-cert.pem"));
    let ca_key_path = dir.join(format!("{label}-ca-key.pem"));
    let csr_path = dir.join(format!("{label}-leaf.csr"));
    let leaf_cert_path = dir.join(format!("{label}-leaf-cert.pem"));
    let leaf_key_path = dir.join(format!("{label}-leaf-key.pem"));
    let ext_path = dir.join(format!("{label}-leaf.ext"));

    let ca_out = Command::new("/usr/bin/openssl")
        .env_clear()
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=Sandyard PR Test CA",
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
        .expect("run openssl req CA");
    assert!(
        ca_out.status.success(),
        "openssl CA failed: {}",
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
        .expect("run openssl req CSR");
    assert!(
        csr_out.status.success(),
        "openssl CSR failed: {}",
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
        .expect("run openssl x509 sign");
    assert!(
        sign_out.status.success(),
        "openssl x509 sign failed: {}",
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
        &dir.join(format!("{label}-ca-cert.srl")),
    ] {
        let _ = fs::remove_file(p);
    }
    (ca_pem, leaf_pem, leaf_key)
}

fn root_store_from_pem(cert_pem: &[u8]) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem) {
        store.add(cert.expect("parse cert pem")).expect("add root");
    }
    store
}

fn init_git_project(root: &Path, remote_url: &str) -> PathBuf {
    let repo = root.join("project");
    let fake_home = root.join("git-empty-home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    let run_git = |args: &[&str]| {
        let out = helpers::git::git_command(&repo)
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
    fs::write(repo.join("README.md"), "throwaway fixture\n").unwrap();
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
    run_git(&["remote", "add", "origin", remote_url]);
    repo
}

// ---------------------------------------------------------------------------
// Local Verified-TLS Fake GitHub Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedGitHubRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
enum PullsBehavior {
    Create { next_number: u64 },
    Redirect { location: String },
    EchoTokenInUrl { number: u64 },
    Error422 { message: String },
    Error422RawBody { raw_body: Vec<u8> },
    Malformed201,
    ZeroNumber201,
    DropAfterPost,
    HoldAfterPost,
    ErrorStatus { status: &'static str, body: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostTcpFault {
    None,
    /// Accept TCP for POST /pulls and hold it without starting the TLS handshake until shutdown.
    HoldBeforeTls,
    /// Accept TCP for POST /pulls, send non-TLS bytes, and close so TLS handshake fails at once.
    CorruptTls,
    /// Close the listening socket before returning the minted token so POST /pulls hits ECONNREFUSED.
    CloseListenerAfterMint,
}

enum FakeAction {
    Reply(FakeHttpResponse),
    Drop,
    Hold,
}

#[derive(Debug, Clone)]
enum RepoMetaBehavior {
    Normal,
    Override {
        id: u64,
        full_name: String,
        default_branch: String,
    },
    Error500 {
        message: String,
    },
}

type OneShotHook = Box<dyn FnOnce() + Send>;

struct FakeGitHubState {
    pr_token: String,
    admin_token: String,
    default_branch: String,
    repo_meta_behavior: RepoMetaBehavior,
    pulls_behavior: PullsBehavior,
    armed_post_fault: PostTcpFault,
    next_tcp_fault: Arc<Mutex<PostTcpFault>>,
    requests: Vec<RecordedGitHubRequest>,
    on_next_mint: Option<OneShotHook>,
    /// While set, the fake revokes no token and answers `500`.
    keep_tokens: bool,
    /// While set, no token is made, and this status and body are the answer.
    no_token: Option<(&'static str, Value)>,
    on_next_repo_meta: Option<OneShotHook>,
    armed_post_tls_hook: Option<OneShotHook>,
    next_tls_hook: Arc<Mutex<Option<OneShotHook>>>,
}

struct FakeGitHub {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    state: Arc<Mutex<FakeGitHubState>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl FakeGitHub {
    #[allow(deprecated)]
    fn start(dir: &Path, label: &str, dns_name: &str, pr_token: &str) -> Self {
        let (ca_pem, leaf_pem, leaf_key) = generate_tls_cert(dir, label, dns_name);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&leaf_pem)
            .map(|r| r.expect("leaf cert"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&leaf_key).expect("leaf key");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("single cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

        let next_tcp_fault = Arc::new(Mutex::new(PostTcpFault::None));
        let next_tls_hook: Arc<Mutex<Option<OneShotHook>>> = Arc::new(Mutex::new(None));
        let close_listener_req = Arc::new(AtomicBool::new(false));
        let close_listener_done = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(FakeGitHubState {
            pr_token: pr_token.to_owned(),
            admin_token: format!("ghs_FAKE_ADMIN_RULE_CHECK_{}", std::process::id()),
            default_branch: "main".to_owned(),
            repo_meta_behavior: RepoMetaBehavior::Normal,
            pulls_behavior: PullsBehavior::Create { next_number: 42 },
            armed_post_fault: PostTcpFault::None,
            next_tcp_fault: Arc::clone(&next_tcp_fault),
            requests: Vec::new(),
            on_next_mint: None,
            keep_tokens: false,
            no_token: None,
            on_next_repo_meta: None,
            armed_post_tls_hook: None,
            next_tls_hook: Arc::clone(&next_tls_hook),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();

        let state_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);
        let fault_bg = Arc::clone(&next_tcp_fault);
        let tls_hook_bg = Arc::clone(&next_tls_hook);
        let close_req_bg = Arc::clone(&close_listener_req);
        let close_done_bg = Arc::clone(&close_listener_done);
        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("fake github runtime");
            rt.block_on(async move {
                let mut listener = Some(
                    TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("bind fake github"),
                );
                let addr = listener.as_ref().unwrap().local_addr().unwrap();
                tx.send(addr).unwrap();
                while !stop_bg.load(Ordering::Relaxed) {
                    if close_req_bg.load(Ordering::SeqCst) && listener.is_some() {
                        listener = None;
                        close_done_bg.store(true, Ordering::SeqCst);
                    }
                    let Some(active_listener) = listener.as_ref() else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    let accept =
                        tokio::time::timeout(Duration::from_millis(20), active_listener.accept())
                            .await;
                    let Ok(Ok((mut stream, _))) = accept else {
                        continue;
                    };
                    let fault = {
                        let mut guard = fault_bg.lock().unwrap();
                        std::mem::replace(&mut *guard, PostTcpFault::None)
                    };
                    match fault {
                        PostTcpFault::HoldBeforeTls => {
                            // Hold the raw TCP connection without starting the TLS handshake until
                            // the server stops so the client times out before sending any HTTP bytes.
                            let stop_hold = Arc::clone(&stop_bg);
                            tokio::spawn(async move {
                                let _held = stream;
                                while !stop_hold.load(Ordering::Relaxed) {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            });
                            continue;
                        }
                        PostTcpFault::CorruptTls => {
                            // Write non-TLS bytes and close so TLS handshake fails immediately.
                            tokio::spawn(async move {
                                let _ = stream.write_all(b"HTTP/1.0 400 Bad Request\r\n\r\n").await;
                                let _ = stream.shutdown().await;
                            });
                            continue;
                        }
                        PostTcpFault::None | PostTcpFault::CloseListenerAfterMint => {}
                    }
                    let acceptor = acceptor.clone();
                    let st = Arc::clone(&state_bg);
                    let stop_conn = Arc::clone(&stop_bg);
                    let close_req_conn = Arc::clone(&close_req_bg);
                    let close_done_conn = Arc::clone(&close_done_bg);
                    let tls_hook = tls_hook_bg.lock().unwrap().take();
                    tokio::spawn(async move {
                        if let Some(hook) = tls_hook {
                            hook();
                        }
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Some(req) = read_fake_http_request(&mut tls).await else {
                            return;
                        };
                        let (action, close_before_reply) = respond_fake_github(&st, req);
                        if close_before_reply {
                            close_req_conn.store(true, Ordering::SeqCst);
                            while !close_done_conn.load(Ordering::SeqCst)
                                && !stop_conn.load(Ordering::Relaxed)
                            {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                        }
                        let (status, extra_headers, body) = match action {
                            FakeAction::Reply(reply) => reply,
                            FakeAction::Drop => {
                                // Simulate connection drop right after receiving the request.
                                drop(tls);
                                return;
                            }
                            FakeAction::Hold => {
                                // Keep the TLS stream open without writing any byte until shutdown
                                // so the client times out after the full POST was written.
                                while !stop_conn.load(Ordering::Relaxed) {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                                drop(tls);
                                return;
                            }
                        };
                        let mut resp = format!(
                            "HTTP/1.1 {status}\r\n\
                             Content-Type: application/json\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n",
                            body.len()
                        );
                        for (k, v) in extra_headers {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                        resp.push_str("\r\n");
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.write_all(&body).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });

        let addr = rx.recv().expect("fake github addr");
        Self {
            addr,
            ca_pem,
            state,
            stop,
            join: Some(join),
        }
    }

    fn endpoint(&self, server_name: &str) -> GitHubEndpoint {
        GitHubEndpoint::for_test(self.addr, server_name, root_store_from_pem(&self.ca_pem))
            .expect("test endpoint")
    }

    fn write_test_endpoint_file(&self, paths: &SandyardPaths) {
        let file = paths.config_file.with_file_name("test-github");
        let ca_file = paths.config_file.with_file_name("test-github-ca.pem");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&ca_file, &self.ca_pem).unwrap();
        fs::write(file, format!("{} {}\n", self.addr, ca_file.display())).unwrap();
    }

    fn set_pulls_behavior(&self, behavior: PullsBehavior) {
        self.state.lock().unwrap().pulls_behavior = behavior;
    }

    fn set_repo_meta_behavior(&self, behavior: RepoMetaBehavior) {
        self.state.lock().unwrap().repo_meta_behavior = behavior;
    }

    fn arm_post_tcp_fault(&self, fault: PostTcpFault) {
        let mut st = self.state.lock().unwrap();
        st.armed_post_fault = fault;
        *st.next_tcp_fault.lock().unwrap() = PostTcpFault::None;
    }

    fn requests(&self) -> Vec<RecordedGitHubRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    fn clear_requests(&self) {
        self.state.lock().unwrap().requests.clear();
    }

    fn refuse_mints(&self, status: &'static str, body: Value) {
        self.state.lock().unwrap().no_token = Some((status, body));
    }

    fn allow_mints(&self) {
        self.state.lock().unwrap().no_token = None;
    }

    fn on_next_mint(&self, hook: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().on_next_mint = Some(Box::new(hook));
    }

    fn on_next_repo_meta(&self, hook: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().on_next_repo_meta = Some(Box::new(hook));
    }

    fn on_next_post_tls(&self, hook: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().armed_post_tls_hook = Some(Box::new(hook));
    }
}

impl Drop for FakeGitHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

async fn read_fake_http_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<RecordedGitHubRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head_str = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut authorization = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some(RecordedGitHubRequest {
        method,
        path,
        authorization,
        body,
    })
}

type FakeHttpResponse = (&'static str, Vec<(String, String)>, Vec<u8>);

fn respond_fake_github(
    state: &Arc<Mutex<FakeGitHubState>>,
    req: RecordedGitHubRequest,
) -> (FakeAction, bool) {
    let mut st = state.lock().unwrap();
    st.requests.push(req.clone());

    let mut close_listener_before_reply = false;
    let path_only = req.path.split('?').next().unwrap_or(&req.path);
    let reply = match (req.method.as_str(), path_only) {
        ("GET", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}/installation") => {
            let body = serde_json::to_vec(&json!({
                "id": INSTALLATION_ID,
                "app_id": APP_ID,
            }))
            .unwrap();
            ("200 OK", Vec::new(), body)
        }
        ("POST", p)
            if p == format!("/app/installations/{INSTALLATION_ID}/access_tokens")
                && st.no_token.is_some() =>
        {
            let (status, body) = st.no_token.clone().unwrap();
            (status, Vec::new(), serde_json::to_vec(&body).unwrap())
        }
        ("POST", p) if p == format!("/app/installations/{INSTALLATION_ID}/access_tokens") => {
            let parsed: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let perms = parsed
                .get("permissions")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            let mut perms_map = BTreeMap::new();
            for (k, v) in &perms {
                if let Some(s) = v.as_str() {
                    perms_map.insert(k.clone(), s.to_owned());
                }
            }
            perms_map.insert("metadata".to_owned(), "read".to_owned());

            let token = if perms_map.get("pull_requests").map(String::as_str) == Some("write") {
                if let Some(hook) = st.on_next_mint.take() {
                    hook();
                }
                if let Some(hook) = st.armed_post_tls_hook.take() {
                    *st.next_tls_hook.lock().unwrap() = Some(hook);
                }
                let fault = std::mem::replace(&mut st.armed_post_fault, PostTcpFault::None);
                match fault {
                    PostTcpFault::HoldBeforeTls | PostTcpFault::CorruptTls => {
                        *st.next_tcp_fault.lock().unwrap() = fault;
                    }
                    PostTcpFault::CloseListenerAfterMint => {
                        close_listener_before_reply = true;
                    }
                    PostTcpFault::None => {}
                }
                st.pr_token.clone()
            } else {
                st.admin_token.clone()
            };
            let expires =
                Timestamp::from_unix_ms(Timestamp::now().unix_ms() + 3_600_000).to_rfc3339();
            let body = serde_json::to_vec(&json!({
                "token": token,
                "expires_at": expires,
                "repository_selection": "selected",
                "permissions": perms_map,
                "repositories": [{ "id": REPO_ID, "name": REPO_NAME }],
            }))
            .unwrap();
            ("201 Created", Vec::new(), body)
        }
        ("DELETE", "/installation/token") if st.keep_tokens => {
            ("500 Internal Server Error", Vec::new(), Vec::new())
        }
        ("DELETE", "/installation/token") => ("204 No Content", Vec::new(), Vec::new()),
        ("GET", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}") => {
            if let Some(hook) = st.on_next_repo_meta.take() {
                hook();
            }
            match &st.repo_meta_behavior {
                RepoMetaBehavior::Normal => {
                    let body = serde_json::to_vec(&json!({
                        "id": REPO_ID,
                        "full_name": REPO_SLUG,
                        "default_branch": st.default_branch,
                        "fork": false,
                    }))
                    .unwrap();
                    ("200 OK", Vec::new(), body)
                }
                RepoMetaBehavior::Override {
                    id,
                    full_name,
                    default_branch,
                } => {
                    let body = serde_json::to_vec(&json!({
                        "id": *id,
                        "full_name": full_name,
                        "default_branch": default_branch,
                        "fork": false,
                    }))
                    .unwrap();
                    ("200 OK", Vec::new(), body)
                }
                RepoMetaBehavior::Error500 { message } => {
                    let body = serde_json::to_vec(&json!({ "message": message })).unwrap();
                    ("500 Internal Server Error", Vec::new(), body)
                }
            }
        }
        ("GET", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}/rulesets") => {
            let body = serde_json::to_vec(&json!([
                { "id": 101, "target": "branch" }
            ]))
            .unwrap();
            ("200 OK", Vec::new(), body)
        }
        ("GET", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}/rulesets/101") => {
            let body = serde_json::to_vec(&json!({
                "id": 101,
                "name": "protect-main",
                "target": "branch",
                "enforcement": "active",
                "current_user_can_bypass": "never",
                "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
                "rules": [{ "type": "update" }],
            }))
            .unwrap();
            ("200 OK", Vec::new(), body)
        }
        ("GET", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}/rules/branches/main") => {
            let body = serde_json::to_vec(&json!([
                { "type": "update", "ruleset_id": 101 }
            ]))
            .unwrap();
            ("200 OK", Vec::new(), body)
        }
        ("POST", p) if p == format!("/repos/{REPO_OWNER}/{REPO_NAME}/pulls") => {
            let expected_auth = format!("Bearer {}", st.pr_token);
            if req.authorization.as_deref() != Some(expected_auth.as_str()) {
                let body = serde_json::to_vec(&json!({ "message": "Bad credentials" })).unwrap();
                return (
                    FakeAction::Reply(("401 Unauthorized", Vec::new(), body)),
                    false,
                );
            }
            let req_json: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let draft = req_json
                .get("draft")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pr_token = st.pr_token.clone();
            match &mut st.pulls_behavior {
                PullsBehavior::Create { next_number } => {
                    let num = *next_number;
                    *next_number += 1;
                    let body = serde_json::to_vec(&json!({
                        "number": num,
                        "html_url": format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/pull/{num}"),
                        "draft": draft,
                    }))
                    .unwrap();
                    ("201 Created", Vec::new(), body)
                }
                PullsBehavior::Redirect { location } => (
                    "307 Temporary Redirect",
                    vec![("Location".into(), location.clone())],
                    b"{}".to_vec(),
                ),
                PullsBehavior::EchoTokenInUrl { number } => {
                    let num = *number;
                    let body = serde_json::to_vec(&json!({
                        "number": num,
                        "html_url": format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/pull/{num}/{pr_token}"),
                        "draft": draft,
                    }))
                    .unwrap();
                    ("201 Created", Vec::new(), body)
                }
                PullsBehavior::Error422 { message } => {
                    let body = serde_json::to_vec(&json!({ "message": message.clone() })).unwrap();
                    ("422 Unprocessable Entity", Vec::new(), body)
                }
                PullsBehavior::Error422RawBody { raw_body } => {
                    ("422 Unprocessable Entity", Vec::new(), raw_body.clone())
                }
                PullsBehavior::Malformed201 => {
                    ("201 Created", Vec::new(), b"not-valid-json".to_vec())
                }
                PullsBehavior::ZeroNumber201 => (
                    "201 Created",
                    Vec::new(),
                    serde_json::to_vec(&json!({
                        "number": 0,
                        "html_url": format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/pull/0"),
                    }))
                    .unwrap(),
                ),
                PullsBehavior::DropAfterPost => return (FakeAction::Drop, false),
                PullsBehavior::HoldAfterPost => return (FakeAction::Hold, false),
                PullsBehavior::ErrorStatus { status, body } => (*status, Vec::new(), body.clone()),
            }
        }
        _ => {
            let body = serde_json::to_vec(&json!({ "message": "Not Found" })).unwrap();
            ("404 Not Found", Vec::new(), body)
        }
    };
    (FakeAction::Reply(reply), close_listener_before_reply)
}

// ---------------------------------------------------------------------------
// Direct Request Harness
// ---------------------------------------------------------------------------

struct DirectFixture {
    _tmp: tempfile::TempDir,
    paths: SandyardPaths,
    project_dir: PathBuf,
    route: PullRequestRoute,
    github: FakeGitHub,
    pr_token: String,
}

impl DirectFixture {
    fn new(label: &str) -> Self {
        Self::new_in(label, target_tempdir())
    }

    fn new_in(label: &str, tmp: tempfile::TempDir) -> Self {
        let base = tmp.path();
        let paths = SandyardPaths::with_base(base);
        sandyard::upgrade::require(&paths).unwrap();
        let project_dir = init_git_project(base, &format!("https://github.com/{REPO_SLUG}.git"));
        let project = identify_project(&project_dir).expect("identify project");

        let pr_token = format!("ghs_FAKE_PR_TOKEN_{label}_{}", std::process::id());
        let github = FakeGitHub::start(base, label, FAKE_SERVER_NAME, &pr_token);
        let endpoint = github.endpoint(FAKE_SERVER_NAME);

        let pem = generate_throwaway_rsa_pem();
        let key_file = base.join("app.pem");
        fs::write(&key_file, &pem).unwrap();

        let mut stderr = Vec::new();
        let mut stdin = Cursor::new(Vec::<u8>::new());
        run_push_on_with(
            &paths,
            Some(&APP_ID.to_string()),
            Some(&key_file),
            false,
            Some(&project_dir),
            None,
            Path::new("/usr/bin/systemd-creds"),
            &endpoint,
            false,
            &mut stdin,
            &mut Vec::new(),
            &mut stderr,
        )
        .expect("enable pushing against fake GitHub");
        let _ = fs::remove_file(&key_file);
        github.clear_requests();

        let yard = YardId::new("yard-1").unwrap();
        let target = push_target_for_project(&paths, &project, &yard).unwrap();
        let route = PullRequestRoute {
            generation: target.expect("pushing is on").generation,
            repository: REPO_SLUG.to_owned(),
            project_id: project.project_id,
            grant_id: project.grant_id,
            yard_id: yard,
            paths: paths.clone(),
            app_id: None,
        };
        Self {
            _tmp: tmp,
            paths,
            project_dir,
            route,
            github,
            pr_token,
        }
    }

    fn send_raw_against(
        &self,
        raw_http: &[u8],
        endpoint: &GitHubEndpoint,
    ) -> (String, Vec<LogEvent>) {
        let (mut client, server) = UnixStream::pair().unwrap();
        let route = self.route.clone();
        let ep = endpoint.clone();
        let handle = thread::spawn(move || {
            let mut events = Vec::new();
            serve_against(server, &route, &ep, |ev| {
                events.push(ev.clone());
                true
            })
            .expect("serve_against");
            events
        });
        client.write_all(raw_http).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        let events = handle.join().unwrap();
        (String::from_utf8(resp).unwrap(), events)
    }

    fn send_raw(&self, raw_http: &[u8]) -> (String, Vec<LogEvent>) {
        let ep = self.github.endpoint(FAKE_SERVER_NAME);
        self.send_raw_against(raw_http, &ep)
    }

    fn post_json(&self, json_body: &str) -> (String, Vec<LogEvent>) {
        let raw = format!(
            "POST / HTTP/1.1\r\n\
             Host: {PULLS_ROUTE}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n\
             {json_body}",
            json_body.len()
        );
        self.send_raw(raw.as_bytes())
    }
}

fn split_http_response(raw: &str) -> (&str, &str) {
    let pos = raw.find("\r\n\r\n").expect("http response separator");
    (&raw[..pos], &raw[pos + 4..])
}

// ---------------------------------------------------------------------------
// 1. Direct Pull-Request Route Tests (run anywhere)
// ---------------------------------------------------------------------------

#[test]
fn opens_pull_request_for_own_branch_owner_prefix_default_base_and_100_continue() {
    let fx = DirectFixture::new("allow");

    // 1. Plain own branch with explicit base, body, and draft.
    let req_body = json!({
        "title": "Add gateway pull request route",
        "head": "agent/yard-1/feature",
        "base": "main",
        "body": "Automated change from yard-1.",
        "draft": true,
    })
    .to_string();
    let (resp, events) = fx.post_json(&req_body);
    let (head, body) = split_http_response(&resp);
    assert!(head.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    let created: CreatedPullRequest = serde_json::from_str(body).expect("parse 201 body");
    assert_eq!(created.number, 42);
    assert_eq!(created.head, "agent/yard-1/feature");
    assert_eq!(created.base, "main");
    assert!(created.draft);
    assert_eq!(
        created.html_url.as_deref(),
        Some("https://github.com/acme/widget/pull/42")
    );
    assert!(!resp.contains(&fx.pr_token));

    // Verify narrow token minting, PR creation payload, and immediate token revocation.
    let gh_reqs = fx.github.requests();
    let mint = gh_reqs
        .iter()
        .find(|r| r.method == "POST" && r.path.ends_with("/access_tokens"))
        .expect("token mint request");
    let mint_json: Value = serde_json::from_slice(&mint.body).unwrap();
    assert_eq!(mint_json["repository_ids"], json!([REPO_ID]));
    assert_eq!(
        mint_json["permissions"],
        json!({ "contents": "read", "pull_requests": "write" })
    );

    let pr_req = gh_reqs
        .iter()
        .find(|r| r.method == "POST" && r.path == "/repos/acme/widget/pulls")
        .expect("create pull request call");
    assert_eq!(
        pr_req.authorization.as_deref(),
        Some(format!("Bearer {}", fx.pr_token).as_str())
    );
    let pr_json: Value = serde_json::from_slice(&pr_req.body).unwrap();
    assert_eq!(pr_json["head"], "agent/yard-1/feature");
    assert_eq!(pr_json["base"], "main");
    assert_eq!(pr_json["title"], "Add gateway pull request route");
    assert_eq!(pr_json["draft"], true);

    assert!(
        gh_reqs
            .iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "PR token must be revoked immediately after use"
    );

    assert_eq!(events.len(), 1);
    assert!(matches!(
        &events[0],
        LogEvent::PullRequest {
            decision: ConnectionDecision::Allowed,
            repository,
            branch,
            number: Some(42),
            reason: None,
            ..
        } if repository == REPO_SLUG && branch == "agent/yard-1/feature"
    ));

    // 2. Matching `owner:branch` (both exact and different ASCII case) strips owner before
    //    forwarding to GitHub.
    fx.github.clear_requests();
    for head_spec in [
        "acme:agent/yard-1/owner-ok",
        "ACME:agent/yard-1/owner-upper",
    ] {
        let req_body = json!({
            "title": "Owner-prefixed head",
            "head": head_spec,
            "base": "main",
        })
        .to_string();
        let (resp, _) = fx.post_json(&req_body);
        assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    }
    let forwarded_heads: Vec<String> = fx
        .github
        .requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path == "/repos/acme/widget/pulls")
        .map(|r| {
            serde_json::from_slice::<Value>(&r.body).unwrap()["head"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        forwarded_heads,
        vec!["agent/yard-1/owner-ok", "agent/yard-1/owner-upper"]
    );

    // 3. Omitting `base` fetches the repository's default branch (`main`).
    fx.github.clear_requests();
    let (resp, _) = fx.post_json(
        &json!({
            "title": "Use default base",
            "head": "agent/yard-1/default-base",
        })
        .to_string(),
    );
    let (head, body) = split_http_response(&resp);
    assert!(head.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    let created: CreatedPullRequest = serde_json::from_str(body).unwrap();
    assert_eq!(created.base, "main");
    assert!(
        fx.github
            .requests()
            .iter()
            .any(|r| r.method == "GET" && r.path == "/repos/acme/widget")
    );

    // 4. `Expect: 100-continue` with body > 1 KiB (as `curl` sends for larger PR descriptions).
    fx.github.clear_requests();
    let long_body = "x".repeat(2048);
    let json_payload = json!({
        "title": "Large description",
        "head": "agent/yard-1/large-desc",
        "body": long_body,
        "base": "main",
    })
    .to_string();
    let (mut client, server) = UnixStream::pair().unwrap();
    let route = fx.route.clone();
    let ep = fx.github.endpoint(FAKE_SERVER_NAME);
    let join = thread::spawn(move || serve_against(server, &route, &ep, |_| true));
    let head_only = format!(
        "POST / HTTP/1.1\r\n\
         Host: {PULLS_ROUTE}\r\n\
         Content-Type: application/json\r\n\
         Expect: 100-continue\r\n\
         Content-Length: {}\r\n\r\n",
        json_payload.len()
    );
    client.write_all(head_only.as_bytes()).unwrap();
    let mut interim = [0u8; 64];
    let n = client.read(&mut interim).unwrap();
    assert_eq!(&interim[..n], b"HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(json_payload.as_bytes()).unwrap();
    let _ = client.shutdown(std::net::Shutdown::Write);
    let mut rest = String::new();
    client.read_to_string(&mut rest).unwrap();
    join.join().unwrap().unwrap();
    assert!(rest.starts_with("HTTP/1.1 201 Created\r\n"), "{rest}");
}

#[test]
fn refuses_fork_wrong_owner_and_other_head_branches() {
    let fx = DirectFixture::new("heads");

    // Positive control: own owner + own yard branch succeeds.
    let (ok_resp, _) = fx.post_json(
        &json!({ "title": "Control", "head": "acme:agent/yard-1/ok", "base": "main" }).to_string(),
    );
    assert!(ok_resp.starts_with("HTTP/1.1 201 Created\r\n"), "{ok_resp}");
    fx.github.clear_requests();

    // Card trap: forks, wrong owners, repository-qualified owners, empty owner, double colon.
    for (bad_head, expected_code) in [
        ("fork-owner:agent/yard-1/ok", "head-owner-mismatch"),
        ("other-org:agent/yard-1/ok", "head-owner-mismatch"),
        ("acme/other-repo:agent/yard-1/ok", "head-owner-mismatch"),
        (":agent/yard-1/ok", "head-owner-mismatch"),
        ("acme:evil:agent/yard-1/ok", "invalid-head-branch"),
    ] {
        let (resp, events) = fx.post_json(
            &json!({ "title": "Bad owner", "head": bad_head, "base": "main" }).to_string(),
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{bad_head}: {resp}"
        );
        assert!(
            resp.contains(&format!("sandyard: refused: {expected_code}:")),
            "{bad_head}: {resp}"
        );
        assert!(resp.contains("hint:"), "{bad_head}: {resp}");
        assert!(matches!(
            events.as_slice(),
            [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), number: None, .. }]
                if r == expected_code
        ));
    }

    // Other branches, other yards, refs/..., and path traversal.
    for (bad_head, expected_code) in [
        ("main", "head-branch-not-allowed"),
        ("acme:main", "head-branch-not-allowed"),
        ("agent/yard-2/ok", "head-branch-not-allowed"),
        ("acme:agent/yard-2/ok", "head-branch-not-allowed"),
        ("agent/yard-10/ok", "head-branch-not-allowed"),
        ("agent/yard-1", "head-branch-not-allowed"),
        ("agent/yard-1/", "invalid-head-branch"),
        ("refs/heads/agent/yard-1/ok", "invalid-head-branch"),
        ("acme:refs/heads/agent/yard-1/ok", "invalid-head-branch"),
        ("agent/yard-1/../main", "invalid-head-branch"),
        ("agent/yard-1/a..b", "invalid-head-branch"),
        ("agent/yard-1/.hidden", "invalid-head-branch"),
        ("agent/yard-1/bad.lock", "invalid-head-branch"),
    ] {
        let (resp, events) = fx.post_json(
            &json!({ "title": "Bad head", "head": bad_head, "base": "main" }).to_string(),
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{bad_head}: {resp}"
        );
        assert!(
            resp.contains(&format!("sandyard: refused: {expected_code}:")),
            "{bad_head}: {resp}"
        );
        assert!(matches!(
            events.as_slice(),
            [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), number: None, .. }]
                if r == expected_code
        ));
    }

    // Not a single request may have been sent to GitHub for any refused head.
    assert!(
        fx.github.requests().is_empty(),
        "refused heads contacted GitHub: {:?}",
        fx.github.requests()
    );
}

#[test]
fn refuses_non_pr_methods_paths_unknown_fields_duplicates_and_oversized_bodies() {
    let fx = DirectFixture::new("strict");

    // Positive control.
    let (ok_resp, _) = fx.post_json(
        &json!({ "title": "Control", "head": "agent/yard-1/ok", "base": "main" }).to_string(),
    );
    assert!(ok_resp.starts_with("HTTP/1.1 201 Created\r\n"), "{ok_resp}");
    fx.github.clear_requests();

    // Non-POST methods (including merge, merge-async, branch protection, ref deletion) -> 405.
    for (method, path) in [
        ("GET", "/"),
        ("PUT", "/repos/acme/widget/pulls/42/merge"),
        ("PUT", "/repos/acme/widget/pulls/42/merge-async"),
        ("PATCH", "/repos/acme/widget/branches/main/protection"),
        ("DELETE", "/repos/acme/widget/git/refs/heads/main"),
        ("PATCH", "/"),
    ] {
        let raw = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {PULLS_ROUTE}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\r\n{{}}"
        );
        let (resp, events) = fx.send_raw(raw.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{method} {path}: {resp}"
        );
        assert!(resp.contains("Allow: POST\r\n"), "{resp}");
        assert!(resp.contains("sandyard: refused: method-not-allowed:"));
        assert!(resp.contains("hint:"));
        assert!(matches!(
            events.as_slice(),
            [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
                if r == "method-not-allowed"
        ));
    }

    // POST to any path other than `/` -> 403 path-not-allowed.
    for path in [
        "/repos/acme/widget/pulls",
        "/repos/acme/widget/pulls/42/merge",
        "/repos/acme/widget/merges",
        "/repos/acme/widget/branches/main/protection",
        "/graphql",
        "/pulls",
        "/?base=main",
        "//",
    ] {
        let body = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
        let raw = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {PULLS_ROUTE}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (resp, _) = fx.send_raw(raw.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{path}: {resp}"
        );
        assert!(resp.contains("sandyard: refused: path-not-allowed:"));
        assert!(resp.contains("hint:"));
    }

    // Wrong Host, Transfer-Encoding, Content-Encoding, non-JSON Content-Type, oversized body.
    let valid_json = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
    let header_cases = [
        (
            format!(
                "POST / HTTP/1.1\r\nHost: api.github.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_json}",
                valid_json.len()
            ),
            "HTTP/1.1 403 Forbidden\r\n",
            "host-not-allowed",
        ),
        (
            format!(
                "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n{valid_json}",
                valid_json.len()
            ),
            "HTTP/1.1 400 Bad Request\r\n",
            "transfer-encoding-refused",
        ),
        (
            format!(
                "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{valid_json}",
                valid_json.len()
            ),
            "HTTP/1.1 415 Unsupported Media Type\r\n",
            "content-encoding-refused",
        ),
        (
            format!(
                "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{valid_json}",
                valid_json.len()
            ),
            "HTTP/1.1 415 Unsupported Media Type\r\n",
            "content-type-not-allowed",
        ),
        (
            format!(
                "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                MAX_REQUEST_BODY_BYTES + 1
            ),
            "HTTP/1.1 413 Payload Too Large\r\n",
            "body-too-large",
        ),
    ];
    for (raw, want_status, want_code) in header_cases {
        let (resp, _) = fx.send_raw(raw.as_bytes());
        assert!(resp.starts_with(want_status), "{want_code}: {resp}");
        assert!(
            resp.contains(&format!("sandyard: refused: {want_code}:")),
            "{want_code}: {resp}"
        );
    }

    // Unknown JSON fields -> 403 unknown-field.
    for unknown_body in [
        r#"{"title":"T","head":"agent/yard-1/ok","maintainer_can_modify":true}"#,
        r#"{"title":"T","head":"agent/yard-1/ok","issue":12}"#,
        r#"{"title":"T","head":"agent/yard-1/ok","head_repo":"evil/repo"}"#,
        r#"{"title":"T","head":"agent/yard-1/ok","merge_method":"squash"}"#,
        r#"{"title":"T","head":"agent/yard-1/ok","state":"closed"}"#,
    ] {
        let (resp, _) = fx.post_json(unknown_body);
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
        assert!(resp.contains("sandyard: refused: unknown-field:"), "{resp}");
    }

    // Duplicate JSON key -> 400 duplicate-json-key.
    let (dup_resp, _) = fx.post_json(r#"{"title":"T","head":"agent/yard-1/ok","head":"main"}"#);
    assert!(
        dup_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{dup_resp}"
    );
    assert!(dup_resp.contains("sandyard: refused: duplicate-json-key:"));

    // Invalid `base` branch -> 403 invalid-base-branch.
    for bad_base in ["acme:main", "other:main", "refs/heads/main", "../main"] {
        let (resp, _) = fx.post_json(
            &json!({ "title": "T", "head": "agent/yard-1/ok", "base": bad_base }).to_string(),
        );
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{bad_base}: {resp}"
        );
        assert!(resp.contains("sandyard: refused: invalid-base-branch:"));
    }

    // Trailing JSON data, non-object JSON, empty title, multiline title -> 400.
    for bad_body in [
        r#"{"title":"T","head":"agent/yard-1/ok"} {"extra":1}"#,
        r#"["not","an","object"]"#,
        r#"{"title":"","head":"agent/yard-1/ok"}"#,
        "{\"title\":\"line1\\nline2\",\"head\":\"agent/yard-1/ok\"}",
    ] {
        let (resp, _) = fx.post_json(bad_body);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{bad_body}: {resp}"
        );
    }

    assert!(
        fx.github.requests().is_empty(),
        "refused requests contacted GitHub: {:?}",
        fx.github.requests()
    );
}

#[test]
fn refuses_untrusted_tls_redirect_private_ip_disabled_push_and_scrubs_echoed_token() {
    let fx = DirectFixture::new("tls");
    let valid_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#.len(),
        r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#
    );

    // 1. Untrusted CA (system roots do not trust our throwaway test CA) -> refused before token.
    let system_roots_ep =
        GitHubEndpoint::with_system_roots_for_test(fx.github.addr, FAKE_SERVER_NAME).unwrap();
    let (resp, _) = fx.send_raw_against(valid_http.as_bytes(), &system_roots_ep);
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(!resp.contains(&fx.pr_token));
    assert!(fx.github.requests().is_empty());

    // 2. Wrong hostname on TLS certificate -> refused before sending any request.
    let wrong_host_ep = fx.github.endpoint("wrong-host.github.test");
    let (resp, _) = fx.send_raw_against(valid_http.as_bytes(), &wrong_host_ep);
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(fx.github.requests().is_empty());

    // 3. Private IP DNS lookup -> refused before connecting.
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    ] {
        let private_ep = GitHubEndpoint::for_test_with_lookup(
            FAKE_SERVER_NAME,
            443,
            root_store_from_pem(&fx.github.ca_pem),
            vec![bad_ip],
        )
        .unwrap();
        let (resp, _) = fx.send_raw_against(valid_http.as_bytes(), &private_ep);
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    }
    assert!(fx.github.requests().is_empty());

    // 4. 307 redirect from GitHub on `/pulls` -> refused (`github-redirect-refused`) and never followed.
    fx.github.set_pulls_behavior(PullsBehavior::Redirect {
        location: "https://evil.example/steal".into(),
    });
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: github-redirect-refused:"),
        "redirect must report github-redirect-refused: {resp}"
    );
    assert!(
        !resp.contains("was sent to GitHub") && !resp.contains("result unknown"),
        "redirect must be a plain refusal: {resp}"
    );
    assert!(!resp.contains(&fx.pr_token));
    assert!(
        matches!(
            events.as_slice(),
            [LogEvent::PullRequest {
                decision: ConnectionDecision::Blocked,
                number: None,
                reason: Some(r),
                ..
            }] if r == "github-redirect-refused"
        ),
        "redirect must log Blocked + github-redirect-refused, got {events:?}"
    );
    assert!(
        fx.github
            .requests()
            .iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "token must still be revoked after redirect refusal"
    );

    // 5. Evil GitHub echoing token inside `html_url` -> stripped from yard response.
    fx.github.clear_requests();
    fx.github
        .set_pulls_behavior(PullsBehavior::EchoTokenInUrl { number: 77 });
    let (resp, _) = fx.send_raw(valid_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    assert!(
        !resp.contains(&fx.pr_token),
        "echoed token leaked into yard response: {resp}"
    );
    let (_, body) = split_http_response(&resp);
    let created: CreatedPullRequest = serde_json::from_str(body).unwrap();
    assert_eq!(created.number, 77);
    assert_eq!(created.html_url, None);

    // 6. Evil GitHub echoing token inside 422 error `message` — including straddling the
    //    160-character truncation boundary AND JSON-escaped (`\u0067...`) — must be scrubbed
    //    BEFORE cutting so not even a partial prefix leaks to the yard.
    let token_prefix = &fx.pr_token[..12];
    let straddle_padding = "x".repeat(145);
    let escaped_first = format!("\\u{:04x}{}", fx.pr_token.as_bytes()[0], &fx.pr_token[1..]);
    let raw_escaped_body =
        format!(r#"{{"message":"{straddle_padding}{escaped_first}"}}"#).into_bytes();
    for behavior in [
        PullsBehavior::Error422 {
            message: format!("Validation Failed: leaked {}", fx.pr_token),
        },
        PullsBehavior::Error422 {
            message: format!("{straddle_padding}{}", fx.pr_token),
        },
        PullsBehavior::Error422RawBody {
            raw_body: raw_escaped_body,
        },
    ] {
        fx.github.clear_requests();
        fx.github.set_pulls_behavior(behavior);
        let (resp, events) = fx.send_raw(valid_http.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 422 Unprocessable Entity\r\n"),
            "{resp}"
        );
        assert!(
            !resp.contains(token_prefix),
            "token prefix leaked across scrub/cut in 422: {resp}"
        );
        assert!(resp.contains("[redacted]"), "{resp}");
        let ev_json = serde_json::to_string(&events).unwrap();
        assert!(!ev_json.contains(token_prefix));
    }

    // 6b. Same scrub-before-cut check on `GET /repos/{owner}/{repo}` error when `base` is omitted.
    fx.github
        .set_pulls_behavior(PullsBehavior::Create { next_number: 79 });
    fx.github
        .set_repo_meta_behavior(RepoMetaBehavior::Error500 {
            message: format!("{straddle_padding}{}", fx.pr_token),
        });
    let no_base_json = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
    let no_base_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{no_base_json}",
        no_base_json.len()
    );
    let (resp, events) = fx.send_raw(no_base_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(
        !resp.contains(token_prefix),
        "token prefix leaked across scrub/cut in default-branch error: {resp}"
    );
    assert!(resp.contains("[redacted]"), "{resp}");
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains(token_prefix)
    );
    fx.github.set_repo_meta_behavior(RepoMetaBehavior::Normal);

    // 7. Switching pushing off immediately refuses PR requests with zero GitHub traffic.
    fx.github
        .set_pulls_behavior(PullsBehavior::Create { next_number: 80 });
    fx.github.clear_requests();
    run_push_off(&fx.paths, Some(&fx.project_dir), None).expect("push off");
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(resp.contains("sandyard: refused: pushing-disabled:"));
    assert!(fx.github.requests().is_empty());
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "pushing-disabled"
    ));
}

/// Dedicated tests for the four checks that must each turn red when switched off:
/// 1. Stored App ID matches the project push target's App ID (`app-id-mismatch`).
/// 2. Stored push target repository matches the route's repository (`repository-mismatch`).
/// 3. Default-branch metadata reply verifies `id`, `full_name`, and valid `default_branch`.
/// 4. Fail-closed logging: no HTTP response is written when `log_event` returns `false`.
#[test]
fn enforces_app_id_repo_match_default_branch_metadata_and_fail_closed_logging() {
    let fx = DirectFixture::new("four-checks");
    let ep = fx.github.endpoint(FAKE_SERVER_NAME);
    let valid_body = r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#;
    let valid_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
        valid_body.len()
    );
    let no_base_body = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
    let no_base_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{no_base_body}",
        no_base_body.len()
    );

    // 1. Repository mismatch between route spec and stored project push target -> 403, zero GitHub.
    fx.github.clear_requests();
    let mut wrong_repo_route = fx.route.clone();
    wrong_repo_route.repository = "acme/other-repo".to_owned();
    let (mut client, server) = UnixStream::pair().unwrap();
    let ep_clone = ep.clone();
    let handle = thread::spawn(move || {
        let mut events = Vec::new();
        serve_against(server, &wrong_repo_route, &ep_clone, |ev| {
            events.push(ev.clone());
            true
        })
        .unwrap();
        events
    });
    client.write_all(valid_http.as_bytes()).unwrap();
    let _ = client.shutdown(std::net::Shutdown::Write);
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    let events = handle.join().unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: repository-mismatch:"),
        "{resp}"
    );
    assert!(fx.github.requests().is_empty());
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "repository-mismatch"
    ));

    // 2. The project's settings now name another App than the route -> 403, zero GitHub.
    fx.github.clear_requests();
    let fresh_pem = generate_throwaway_rsa_pem();
    let cfg_path = fx
        .paths
        .yards_dir
        .parent()
        .unwrap()
        .join(format!("push/projects/{}.json", fx.route.project_id));
    let saved_cfg = fs::read(&cfg_path).unwrap();
    let mut other: Value = serde_json::from_slice(&saved_cfg).unwrap();
    other["app_id"] = (APP_ID + 1).into();
    fs::write(&cfg_path, serde_json::to_vec(&other).unwrap()).unwrap();
    let grants = [(fx.route.project_id.as_str(), fx.route.grant_id.as_str())];
    store_app_for_test(&fx.paths, APP_ID + 1, Some(&fresh_pem), None, &grants).unwrap();
    let mut fx = fx;
    fx.route.app_id = Some(APP_ID);
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: app-id-mismatch:")
            && resp.contains("Start the yard again"),
        "{resp}"
    );
    assert!(fx.github.requests().is_empty());
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "app-id-mismatch"
    ));
    // Restore the settings for the remaining checks.
    fs::write(&cfg_path, &saved_cfg).unwrap();
    fx.route.app_id = None;

    // 3. Default-branch metadata reply checks: wrong `id`, wrong `full_name`, invalid branch.
    for (label, id, full_name, default_branch) in [
        ("wrong-id", REPO_ID + 999, REPO_SLUG, "main"),
        ("wrong-name", REPO_ID, "evil/widget", "main"),
        ("invalid-branch", REPO_ID, REPO_SLUG, "evil:main"),
    ] {
        fx.github.clear_requests();
        fx.github
            .set_repo_meta_behavior(RepoMetaBehavior::Override {
                id,
                full_name: full_name.to_owned(),
                default_branch: default_branch.to_owned(),
            });
        let (resp, events) = fx.send_raw(no_base_http.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{label}: {resp}"
        );
        assert!(
            resp.contains("sandyard: refused: github-malformed-response:"),
            "{label}: {resp}"
        );
        let gh_reqs = fx.github.requests();
        assert!(
            !gh_reqs
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/pulls")),
            "{label}: must not POST /pulls after bad repo metadata"
        );
        assert!(
            gh_reqs
                .iter()
                .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
            "{label}: must revoke minted token"
        );
        assert!(matches!(
            events.as_slice(),
            [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
                if r == "github-malformed-response"
        ));
    }
    fx.github.set_repo_meta_behavior(RepoMetaBehavior::Normal);

    // 4. Fail-closed logging: when `log_event` returns `false`, ZERO bytes are written to the yard
    //    (tested on both an allowed PR and a refused request).
    let get_http = format!("GET / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\n\r\n");
    for (label, raw_req) in [
        ("allowed", valid_http.as_bytes()),
        ("refused", get_http.as_bytes()),
    ] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let route = fx.route.clone();
        let ep_clone = ep.clone();
        let handle = thread::spawn(move || {
            serve_against(server, &route, &ep_clone, |_| false).unwrap();
        });
        client.write_all(raw_req).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        handle.join().unwrap();
        assert!(
            resp.is_empty(),
            "{label}: expected empty response when event logging fails, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 5. Direct oversized 900 KiB body upload: route drains bounded upload and delivers full 413.
    let big_len = 900 * 1024;
    let mut big_req = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {big_len}\r\n\r\n"
    )
    .into_bytes();
    big_req.resize(big_req.len() + big_len, b'a');
    let (mut client, server) = UnixStream::pair().unwrap();
    let route = fx.route.clone();
    let ep_clone = ep.clone();
    let handle = thread::spawn(move || {
        let mut events = Vec::new();
        serve_against(server, &route, &ep_clone, |ev| {
            events.push(ev.clone());
            true
        })
        .unwrap();
        events
    });
    let writer_client = client.try_clone().unwrap();
    let write_join = thread::spawn(move || {
        let mut w = writer_client;
        let _ = w.write_all(&big_req);
        let _ = w.shutdown(std::net::Shutdown::Write);
    });
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    let _ = write_join.join();
    let events = handle.join().unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{resp}"
    );
    assert!(
        resp.contains("sandyard: refused: body-too-large:"),
        "{resp}"
    );
    assert!(resp.contains("hint:"), "{resp}");
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "body-too-large"
    ));
}

/// Verifies pre-POST vs. post-POST failure classification and the words `sandyard log` prints:
/// - Opened pull request -> `pull   opened: ..., number N.`
/// - Failure held before the TLS handshake of the POST -> plain refusal (`Blocked`, `REFUSED`,
///   and the yard is NOT told the call was sent)
/// - Lost answer after the POST, HTTP 502 after the POST, malformed 201, and number-0 201 ->
///   "result unknown" (`Allowed` with `number: None` and `result-unknown-*`; `sandyard log` prints
///   `pull   result unknown:` and never `opened` or `REFUSED`)
/// - Non-5xx refusal (HTTP 422) -> plain refusal (`Blocked`, `REFUSED`, `github-rejected`)
#[test]
fn logs_uncertain_outcome_as_allowed_not_blocked_after_post_reaches_github() {
    let fx = DirectFixture::new("uncertain");
    let valid_body = r#"{"title":"Uncertain","head":"agent/yard-1/uncertain","base":"main"}"#;
    let valid_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
        valid_body.len()
    );
    let render_log = |events: &[LogEvent]| {
        show_run_log(&RunLog {
            events: events.to_vec(),
            problems: Vec::new(),
        })
    };

    // Positive control: an opened pull request renders as `pull   opened:` with its number.
    fx.github.clear_requests();
    fx.github
        .set_pulls_behavior(PullsBehavior::Create { next_number: 77 });
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    let rendered = render_log(&events);
    assert!(
        rendered
            .contains("pull   opened: acme/widget, branch \"agent/yard-1/uncertain\", number 77."),
        "expected opened log line, got: {rendered}"
    );
    assert!(
        !rendered.contains("result unknown") && !rendered.contains("REFUSED"),
        "{rendered}"
    );

    // 1. Pre-send failures on POST /pulls (held before TLS handshake, corrupt TLS handshake, and
    //    TCP connection refused): every one must be a plain refusal (`Blocked`, `github-request-failed`,
    //    yard NOT told the call was sent, log prints `REFUSED` and never `opened` or `result unknown`).
    for (label, fault) in [
        ("held-before-tls", PostTcpFault::HoldBeforeTls),
        ("corrupt-post-tls", PostTcpFault::CorruptTls),
    ] {
        fx.github.clear_requests();
        fx.github
            .set_pulls_behavior(PullsBehavior::Create { next_number: 88 });
        fx.github.arm_post_tcp_fault(fault);
        let (resp, events) = fx.send_raw(valid_http.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{label}: {resp}"
        );
        assert!(
            resp.contains("sandyard: refused: github-request-failed:"),
            "{label}: {resp}"
        );
        assert!(
            !resp.contains("was sent to GitHub") && !resp.contains("result unknown"),
            "{label} must not tell the yard the call was sent: {resp}"
        );
        assert!(
            matches!(
                events.as_slice(),
                [LogEvent::PullRequest {
                    decision: ConnectionDecision::Blocked,
                    number: None,
                    reason: Some(r),
                    branch,
                    ..
                }] if r == "github-request-failed" && branch == "agent/yard-1/uncertain"
            ),
            "{label}: expected Blocked + github-request-failed, got {events:?}"
        );
        let rendered = render_log(&events);
        assert!(
            rendered.contains(
                "pull   REFUSED: acme/widget, branch \"agent/yard-1/uncertain\". Why: github-request-failed."
            ),
            "{label} log text: {rendered}"
        );
        assert!(
            !rendered.contains("opened") && !rendered.contains("result unknown"),
            "{label} log text: {rendered}"
        );
        assert!(
            !fx.github
                .requests()
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/pulls")),
            "{label}: POST /pulls must never have reached GitHub: {:?}",
            fx.github.requests()
        );
        assert!(
            fx.github
                .requests()
                .iter()
                .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
            "{label}: token must still be revoked"
        );
    }

    // 1b. TCP connection refused on POST /pulls (listener closes right after minting the token).
    {
        let gh_refused = FakeGitHub::start(
            fx._tmp.path(),
            "post-conn-refused",
            FAKE_SERVER_NAME,
            &fx.pr_token,
        );
        gh_refused.arm_post_tcp_fault(PostTcpFault::CloseListenerAfterMint);
        let ep_refused = gh_refused.endpoint(FAKE_SERVER_NAME);
        let (resp, events) = fx.send_raw_against(valid_http.as_bytes(), &ep_refused);
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "conn-refused-on-post: {resp}"
        );
        assert!(
            resp.contains("sandyard: refused: github-request-failed:"),
            "conn-refused-on-post: {resp}"
        );
        assert!(
            !resp.contains("was sent to GitHub") && !resp.contains("result unknown"),
            "conn-refused-on-post must not tell the yard the call was sent: {resp}"
        );
        // GitHub is gone after it made the token, so it cannot revoke it either: the log says
        // that too, after the line of the request.
        assert!(
            matches!(
                events.as_slice(),
                [LogEvent::PullRequest {
                    decision: ConnectionDecision::Blocked,
                    number: None,
                    reason: Some(r),
                    branch,
                    ..
                }, LogEvent::Problem { message, .. }]
                    if r == "github-request-failed"
                        && branch == "agent/yard-1/uncertain"
                        && message.starts_with("GitHub did not revoke a pull-request token")
            ),
            "conn-refused-on-post: expected Blocked + github-request-failed, got {events:?}"
        );
        let rendered = render_log(&events);
        assert!(
            rendered.contains(
                "pull   REFUSED: acme/widget, branch \"agent/yard-1/uncertain\". Why: github-request-failed."
            ),
            "conn-refused-on-post log text: {rendered}"
        );
        assert!(
            !rendered.contains("opened") && !rendered.contains("result unknown"),
            "conn-refused-on-post log text: {rendered}"
        );
        assert!(
            !gh_refused
                .requests()
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/pulls")),
            "conn-refused-on-post: POST /pulls must never have reached GitHub"
        );
    }

    // 1c. HTTP 307 redirect on POST /pulls: plain refusal (`github-redirect-refused`), never
    //     "result unknown" or "opened".
    fx.github.clear_requests();
    fx.github.set_pulls_behavior(PullsBehavior::Redirect {
        location: "https://evil.example/steal".into(),
    });
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "redirect-on-post: {resp}"
    );
    assert!(
        resp.contains("sandyard: refused: github-redirect-refused:"),
        "redirect-on-post: {resp}"
    );
    assert!(
        !resp.contains("was sent to GitHub") && !resp.contains("result unknown"),
        "redirect-on-post must not report result unknown: {resp}"
    );
    assert!(
        matches!(
            events.as_slice(),
            [LogEvent::PullRequest {
                decision: ConnectionDecision::Blocked,
                number: None,
                reason: Some(r),
                branch,
                ..
            }] if r == "github-redirect-refused" && branch == "agent/yard-1/uncertain"
        ),
        "redirect-on-post: expected Blocked + github-redirect-refused, got {events:?}"
    );
    let rendered = render_log(&events);
    assert!(
        rendered.contains(
            "pull   REFUSED: acme/widget, branch \"agent/yard-1/uncertain\". Why: github-redirect-refused."
        ),
        "redirect-on-post log text: {rendered}"
    );
    assert!(
        !rendered.contains("opened") && !rendered.contains("result unknown"),
        "redirect-on-post log text: {rendered}"
    );
    assert!(
        fx.github
            .requests()
            .iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "redirect-on-post: token must still be revoked"
    );

    // 2. Post-POST uncertain outcomes: POST written and never answered (client times out), lost
    //    answer after POST, HTTP 502 after POST, malformed 201, and number-0 201 must all report
    //    "result unknown" to both the yard and `sandyard log`.
    for (label, behavior, want_reason, extra_needle) in [
        (
            "hold-after-post-timeout",
            PullsBehavior::HoldAfterPost,
            "result-unknown-after-post",
            "Timed out",
        ),
        (
            "drop-after-post",
            PullsBehavior::DropAfterPost,
            "result-unknown-after-post",
            "was sent to GitHub",
        ),
        (
            "http-502-after-post",
            PullsBehavior::ErrorStatus {
                status: "502 Bad Gateway",
                body: serde_json::to_vec(&json!({ "message": "upstream gateway error" })).unwrap(),
            },
            "result-unknown-after-post",
            "HTTP 502",
        ),
        // A request that timed out or was given up, as with `git push`, and an answer of the
        // `2xx` kind other than `201`: nothing in them says what became of the pull request.
        (
            "http-408-after-post",
            PullsBehavior::ErrorStatus {
                status: "408 Request Timeout",
                body: serde_json::to_vec(&json!({ "message": "timeout" })).unwrap(),
            },
            "result-unknown-after-post",
            "HTTP 408",
        ),
        (
            "http-499-after-post",
            PullsBehavior::ErrorStatus {
                status: "499 Client Closed Request",
                body: Vec::new(),
            },
            "result-unknown-after-post",
            "HTTP 499",
        ),
        (
            "http-200-after-post",
            PullsBehavior::ErrorStatus {
                status: "200 OK",
                body: serde_json::to_vec(&json!({ "number": 7 })).unwrap(),
            },
            "result-unknown-after-post",
            "HTTP 200",
        ),
        (
            "http-202-after-post",
            PullsBehavior::ErrorStatus {
                status: "202 Accepted",
                body: Vec::new(),
            },
            "result-unknown-after-post",
            "HTTP 202",
        ),
        (
            "malformed-201",
            PullsBehavior::Malformed201,
            "result-unknown-malformed-201",
            "HTTP 201 Created",
        ),
        (
            "zero-number-201",
            PullsBehavior::ZeroNumber201,
            "result-unknown-malformed-201",
            "number 0",
        ),
    ] {
        fx.github.clear_requests();
        fx.github.set_pulls_behavior(behavior);
        let (resp, events) = fx.send_raw(valid_http.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{label}: {resp}"
        );
        assert!(
            resp.contains(&format!("sandyard: refused: {want_reason}:")),
            "{label}: {resp}"
        );
        assert!(
            resp.contains("result unknown")
                && resp.contains(extra_needle)
                && resp.contains("hint:"),
            "{label}: {resp}"
        );
        assert!(
            matches!(
                events.as_slice(),
                [LogEvent::PullRequest {
                    decision: ConnectionDecision::Allowed,
                    number: None,
                    reason: Some(r),
                    branch,
                    ..
                }] if r == want_reason && branch == "agent/yard-1/uncertain"
            ),
            "{label}: expected Allowed + number None + {want_reason}, got {events:?}"
        );
        let rendered = render_log(&events);
        assert!(
            rendered.contains(&format!(
                "pull   result unknown: acme/widget, branch \"agent/yard-1/uncertain\". Why: {want_reason}."
            )),
            "{label}: expected `pull   result unknown:` in log, got: {rendered}"
        );
        assert!(
            !rendered.contains("opened") && !rendered.contains("REFUSED"),
            "{label}: log must never say opened or REFUSED, got: {rendered}"
        );
        assert!(
            fx.github
                .requests()
                .iter()
                .any(|r| r.method == "POST" && r.path.ends_with("/pulls")),
            "{label}: POST /pulls must have reached GitHub"
        );
        assert!(
            fx.github
                .requests()
                .iter()
                .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
            "{label}: token must still be revoked"
        );
    }

    // 3. Control: non-5xx GitHub refusal (HTTP 422) remains a plain refusal in yard and log.
    fx.github.clear_requests();
    fx.github.set_pulls_behavior(PullsBehavior::Error422 {
        message: "A pull request already exists".to_owned(),
    });
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 422 Unprocessable Entity\r\n"),
        "422 control: {resp}"
    );
    let rendered = render_log(&events);
    assert!(
        rendered.contains(
            "pull   REFUSED: acme/widget, branch \"agent/yard-1/uncertain\". Why: github-rejected."
        ),
        "422 control log text: {rendered}"
    );
    assert!(
        !rendered.contains("opened") && !rendered.contains("result unknown"),
        "422 control log text: {rendered}"
    );

    // 4. Control: another refusal of the `4xx` kind (HTTP 403) stays a refusal too.
    fx.github.clear_requests();
    fx.github.set_pulls_behavior(PullsBehavior::ErrorStatus {
        status: "403 Forbidden",
        body: serde_json::to_vec(&json!({ "message": "Resource not accessible" })).unwrap(),
    });
    let (resp, events) = fx.send_raw(valid_http.as_bytes());
    assert!(
        resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n")
            && resp.contains("sandyard: refused: github-error:")
            && resp.contains("HTTP 403"),
        "403 control: {resp}"
    );
    let rendered = render_log(&events);
    assert!(
        rendered.contains(
            "pull   REFUSED: acme/widget, branch \"agent/yard-1/uncertain\". Why: github-error."
        ),
        "403 control log text: {rendered}"
    );
    assert!(
        !rendered.contains("opened") && !rendered.contains("result unknown"),
        "403 control log text: {rendered}"
    );
}

// ---------------------------------------------------------------------------
// 2. Real Filter + Real Route Process in a Private Network Namespace (Traffic Scan)
// ---------------------------------------------------------------------------

/// Spawns the real `sandyard internal-route` binary with `RouteKind::Pulls` and hands connections
/// over `route_link` (runs anywhere without needing `unshare --user`).
/// When GitHub makes no pull-request token, the yard and the log get the reason in Sandyard's own
/// words with the status number. What GitHub wrote does not reach either of them.
#[test]
fn a_refused_pull_request_token_is_explained_in_sandyards_own_words() {
    let fx = DirectFixture::new("no-pr-token");
    let body = r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#;
    let http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let cases = [
        (
            "401 Unauthorized",
            "'Issued at' claim ('iat') must be an Integer representing the time that the \
             assertion was issued",
            "the clock of this computer is wrong",
        ),
        (
            "403 Forbidden",
            "You have exceeded a secondary rate limit.",
            "limit of requests is reached",
        ),
        ("404 Not Found", "Not Found", "its installation is gone"),
    ];
    for (status, message, words) in cases {
        let message = format!("{message} \u{1b}[31mTEXT-OF-GITHUB");
        fx.github
            .refuse_mints(status, json!({ "message": message }));
        let (resp, events) = fx.send_raw(http.as_bytes());
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
        let number = format!("(HTTP {})", &status[..3]);
        assert!(
            resp.contains("sandyard: refused: token-mint-failed:")
                && resp.contains(words)
                && resp.contains(&number),
            "{resp}"
        );
        assert!(!resp.contains("TEXT-OF-GITHUB"), "{resp}");
        let [
            LogEvent::PullRequest {
                decision: ConnectionDecision::Blocked,
                reason: Some(reason),
                ..
            },
            LogEvent::Problem { message, .. },
        ] = events.as_slice()
        else {
            panic!("{events:?}");
        };
        assert_eq!(reason, "token-mint-failed");
        assert!(
            message.starts_with("GitHub made no pull-request token. ")
                && message.contains(words)
                && message.contains(&number),
            "{message}"
        );
        assert!(!format!("{events:?}").contains("TEXT-OF-GITHUB"));
        let reqs = fx.github.requests();
        assert!(
            !reqs.iter().any(|r| r.path.ends_with("/pulls")),
            "{reqs:#?}"
        );
    }

    // The control: when GitHub makes the token, the same request opens the pull request.
    fx.github.allow_mints();
    let (resp, _) = fx.send_raw(http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
}

/// A pull-request token that GitHub does not revoke is written into the log, as a push token is.
#[test]
fn a_pull_request_token_that_github_does_not_revoke_is_logged_without_the_token() {
    let fx = DirectFixture::new("kept-pr-token");
    let body = r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#;
    let http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    fx.github.state.lock().unwrap().keep_tokens = true;
    let (resp, events) = fx.send_raw(http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    let reqs = fx.github.requests();
    assert!(
        reqs.iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "the control: Sandyard asked GitHub to revoke it: {reqs:#?}"
    );
    let [
        LogEvent::PullRequest {
            decision: ConnectionDecision::Allowed,
            ..
        },
        LogEvent::Problem { message, .. },
    ] = events.as_slice()
    else {
        panic!("{events:?}");
    };
    assert_eq!(
        message,
        "GitHub did not revoke a pull-request token of this run when Sandyard asked for it. The \
         token never was in the yard, and ends by itself within the hour."
    );
    assert!(!format!("{events:?}").contains("ghs_"), "{events:?}");

    // The control: a token that GitHub revokes leaves no such line.
    fx.github.state.lock().unwrap().keep_tokens = false;
    let (resp, events) = fx.send_raw(http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
    assert_eq!(events.len(), 1, "{events:?}");
}

#[test]
fn push_off_during_mint_and_before_post_stops_pull_request() {
    let fx = DirectFixture::new("push-off-pr");
    let cfg_path = fx
        .paths
        .yards_dir
        .parent()
        .unwrap()
        .join(format!("push/projects/{}.json", fx.route.project_id));
    let saved_cfg = fs::read(&cfg_path).unwrap();
    let no_base_body = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
    let no_base_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{no_base_body}",
        no_base_body.len()
    );

    // 1. Pushing switched off while minting the PR token: neither GET /repos nor POST /pulls is
    // sent, and the freshly minted token is revoked.
    fx.github.clear_requests();
    let cfg_a = cfg_path.clone();
    fx.github.on_next_mint(move || {
        fs::remove_file(&cfg_a).unwrap();
    });
    let (resp, events) = fx.send_raw(no_base_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: pushing-disabled:"),
        "{resp}"
    );
    let reqs = fx.github.requests();
    assert!(
        !reqs
            .iter()
            .any(|r| r.method == "GET" && r.path == format!("/repos/{REPO_OWNER}/{REPO_NAME}")),
        "GET /repos must not be sent after push off during mint: {reqs:#?}"
    );
    assert!(
        !reqs.iter().any(|r| r.path.ends_with("/pulls")),
        "POST /pulls must not be sent after push off during mint: {reqs:#?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "freshly minted PR token must be revoked: {reqs:#?}"
    );
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "pushing-disabled"
    ));

    // 2. Pushing switched off while fetching the default branch (directly before POST /pulls):
    // POST /pulls is not sent, and the token is revoked.
    fs::write(&cfg_path, &saved_cfg).unwrap();
    fs::set_permissions(
        &cfg_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    fx.github.clear_requests();
    let cfg_b = cfg_path.clone();
    fx.github.on_next_repo_meta(move || {
        fs::remove_file(&cfg_b).unwrap();
    });
    let (resp, events) = fx.send_raw(no_base_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: pushing-disabled:"),
        "{resp}"
    );
    let reqs = fx.github.requests();
    assert!(
        reqs.iter()
            .any(|r| r.method == "GET" && r.path == format!("/repos/{REPO_OWNER}/{REPO_NAME}")),
        "expected GET /repos before push off: {reqs:#?}"
    );
    assert!(
        !reqs.iter().any(|r| r.path.ends_with("/pulls")),
        "POST /pulls must not be sent after push off during GET /repos: {reqs:#?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "PR token must be revoked: {reqs:#?}"
    );
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "pushing-disabled"
    ));

    // 3. Pushing switched off while the TLS handshake for POST /pulls is in flight (with explicit
    // base so POST is the connection right after minting): no POST arrives, yard gets 403, and
    // the token is revoked.
    fs::write(&cfg_path, &saved_cfg).unwrap();
    fs::set_permissions(
        &cfg_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let with_base_body = r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#;
    let with_base_http = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{with_base_body}",
        with_base_body.len()
    );
    fx.github.clear_requests();
    let cfg_c = cfg_path.clone();
    fx.github.on_next_post_tls(move || {
        fs::remove_file(&cfg_c).unwrap();
    });
    let (resp, events) = fx.send_raw(with_base_http.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(
        resp.contains("sandyard: refused: pushing-disabled:"),
        "{resp}"
    );
    let reqs = fx.github.requests();
    assert!(
        !reqs.iter().any(|r| r.path.ends_with("/pulls")),
        "POST /pulls must not be sent after push off during TLS handshake: {reqs:#?}"
    );
    assert!(
        reqs.iter()
            .any(|r| r.method == "DELETE" && r.path == "/installation/token"),
        "PR token must be revoked after push off during TLS handshake: {reqs:#?}"
    );
    assert!(matches!(
        events.as_slice(),
        [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
            if r == "pushing-disabled"
    ));
}

/// The App that signed `request`, from the claims of its token.
fn signing_app(request: &RecordedGitHubRequest) -> Option<String> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let claims = request.authorization.as_deref()?.split('.').nth(1)?;
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for b in claims.bytes() {
        bits = (bits << 6) | T.iter().position(|&t| t == b)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
        }
    }
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    Some(claims["iss"].as_str()?.to_owned())
}

/// A permission that was taken away and given again during a run has another number. The route of
/// that run opens no pull request any more, wherever the change hits it, and a token that it
/// already got is revoked. Only the route of a new start works.
#[test]
fn a_permission_given_again_opens_no_pull_request_of_the_old_run() {
    let mut fx = DirectFixture::new("regrant-pr");
    let body = r#"{"title":"T","head":"agent/yard-1/ok"}"#;
    let cfg_path = fx.paths.yards_dir.with_file_name("push");
    let cfg_path = cfg_path.join(format!("projects/{}.json", fx.route.project_id));
    let (paths, project) = (fx.paths.clone(), fx.project_dir.clone());
    let take_and_give_again = move || {
        let settings = fs::read(&cfg_path).unwrap();
        for change in [GrantChange::Revoke, GrantChange::Grant] {
            change_app_grant(&paths, APP_ID, &project, change, &mut Vec::new()).unwrap();
        }
        fs::write(&cfg_path, settings).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let project = identify_project(&fx.project_dir).unwrap();
    let new_start = |fx: &DirectFixture| {
        let target = push_target_for_project(&fx.paths, &project, &fx.route.yard_id).unwrap();
        target.expect("pushing is on").generation
    };
    let repo = format!("/repos/{REPO_OWNER}/{REPO_NAME}");
    for (case, reached) in [
        ("before", 0),
        ("while the token is made", 2),
        ("while the repository is read", 3),
        ("while the last connection opens", 2),
    ] {
        fx.route.generation = new_start(&fx);
        let (resp, _) = fx.post_json(body);
        assert!(resp.starts_with("HTTP/1.1 201 "), "{case}, control: {resp}");
        fx.github.clear_requests();
        let change = take_and_give_again.clone();
        match case {
            "before" => change(),
            "while the token is made" => fx.github.on_next_mint(change),
            "while the repository is read" => fx.github.on_next_repo_meta(change),
            _ => fx.github.on_next_post_tls(change),
        }
        // With a base, the connection after the one for the token is that of the pull request.
        let with_base = r#"{"title":"T","head":"agent/yard-1/ok","base":"main"}"#;
        let last = case == "while the last connection opens";
        let (resp, events) = fx.post_json(if last { with_base } else { body });
        assert!(resp.starts_with("HTTP/1.1 403 "), "{case}: {resp}");
        assert!(
            resp.contains("sandyard: refused: pushing-disabled:")
                && resp.contains("start the yard again"),
            "{case}: {resp}"
        );
        assert!(matches!(
            events.as_slice(),
            [LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason: Some(r), .. }]
                if r == "pushing-disabled"
        ));
        let seen = fx.github.requests();
        let seen: Vec<_> = seen.iter().map(|r| (&*r.method, &*r.path)).collect();
        assert_eq!(seen.len(), reached, "{case}: {seen:?}");
        assert!(
            !seen.contains(&("POST", &format!("{repo}/pulls"))),
            "{case}"
        );
        if reached > 0 {
            assert_eq!(
                seen[reached - 1],
                ("DELETE", "/installation/token"),
                "{case}"
            );
        }
    }

    // A route without a number has no permission at all.
    fx.github.clear_requests();
    fx.route.generation = None;
    let (resp, _) = fx.post_json(body);
    assert!(
        resp.contains("sandyard: refused: pushing-disabled:"),
        "{resp}"
    );
    assert!(fx.github.requests().is_empty());
    fx.route.generation = new_start(&fx);

    // Another project with another App signs with its own App.
    let (other, second) = ("cd".repeat(32), APP_ID + 1);
    let pem = generate_throwaway_rsa_pem();
    let grants = [(other.as_str(), other.as_str())];
    store_app_for_test(&fx.paths, second, Some(&pem), None, &grants).unwrap();
    let rec = load_scoped_app_record(&fx.paths, second).unwrap().unwrap();
    let settings = fx.paths.yards_dir.with_file_name("push").join("projects");
    let mut cfg: Value = serde_json::from_slice(
        &fs::read(settings.join(format!("{}.json", fx.route.project_id))).unwrap(),
    )
    .unwrap();
    cfg["project_id"] = other.clone().into();
    cfg["app_id"] = second.into();
    let file = settings.join(format!("{other}.json"));
    fs::write(&file, cfg.to_string()).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let own = fx.route.clone();
    let theirs = PullRequestRoute {
        generation: Some(rec.grants[0].project_generation),
        project_id: other.clone(),
        grant_id: other,
        ..own.clone()
    };
    for (route, app) in [(own, APP_ID), (theirs, second)] {
        fx.github.clear_requests();
        fx.route = route;
        let (resp, _) = fx.post_json(body);
        assert!(resp.starts_with("HTTP/1.1 201 "), "{app}: {resp}");
        let apps: Vec<_> = fx
            .github
            .requests()
            .iter()
            .filter_map(signing_app)
            .collect();
        assert_eq!(apps, [app.to_string()]);
    }
}

#[test]
fn real_route_process_serves_pr_and_refuses_bad_requests() {
    let fx = DirectFixture::new("route-proc");
    fx.github.write_test_endpoint_file(&fx.paths);

    let (filters_end, routes_end) = route_link().unwrap();
    let handoff = UnixStream::from(filters_end);
    let (reader, writer) = std::io::pipe().unwrap();
    let route_spec = RouteSpec {
        run_id: RunId::new("pr-route-proc-test").unwrap(),
        routes: vec![Route {
            name: PULLS_ROUTE.to_owned(),
            kind: RouteKind::Pulls(fx.route.clone()),
        }],
    };
    let mut route_handle =
        spawn_route_process(Path::new(PROGRAM), &route_spec, routes_end, writer.into())
            .expect("spawn real internal-route");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<LogEvent>();
    let ev_thread = thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(reader)) {
            let event: LogEvent = serde_json::from_str(&line.unwrap()).expect("event json");
            let _ = ev_tx.send(event);
        }
    });

    let send_via_route = |raw_http: &[u8]| -> String {
        let (mut client, server) = UnixStream::pair().unwrap();
        sandyard::routes::hand_over(&handoff, PULLS_ROUTE, &server).unwrap();
        drop(server);
        client.write_all(raw_http).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    };

    // 1. Valid PR opens through the real `internal-route` binary.
    let ok_body = json!({
        "title": "Via internal-route",
        "head": "acme:agent/yard-1/route-proc",
        "base": "main",
    })
    .to_string();
    let ok_req = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_body}",
        ok_body.len()
    );
    let ok_resp = send_via_route(ok_req.as_bytes());
    assert!(ok_resp.starts_with("HTTP/1.1 201 Created\r\n"), "{ok_resp}");
    assert!(!ok_resp.contains(&fx.pr_token));

    // 2. Fork head refused through the real `internal-route` binary with zero GitHub traffic.
    fx.github.clear_requests();
    let bad_body = json!({
        "title": "Fork PR",
        "head": "evil:agent/yard-1/route-proc",
        "base": "main",
    })
    .to_string();
    let bad_req = format!(
        "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_body}",
        bad_body.len()
    );
    let bad_resp = send_via_route(bad_req.as_bytes());
    assert!(
        bad_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "{bad_resp}"
    );
    assert!(bad_resp.contains("sandyard: refused: head-owner-mismatch:"));
    assert!(fx.github.requests().is_empty());

    assert!(!route_handle.has_ended());
    drop(handoff);
    drop(route_handle);
    let _ = ev_thread.join();
    let events: Vec<LogEvent> = ev_rx.try_iter().collect();
    assert!(events.iter().any(|e| matches!(
        e,
        LogEvent::PullRequest {
            decision: ConnectionDecision::Allowed,
            number: Some(42),
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        LogEvent::PullRequest {
            decision: ConnectionDecision::Blocked,
            reason: Some(r),
            ..
        } if r == "head-owner-mismatch"
    )));
}

#[test]
fn behind_filter_and_route_process_pr_opens_and_traffic_has_no_token() {
    if !helpers::servers::on_github() {
        helpers::failpoints::skipped(
            "private_network uses unprivileged userns locally where `/` maps to overflowuid; runs under sudo unshare in ci.yml",
        );
        return;
    }
    private_network(|net| {
        let tmp = if helpers::servers::on_github() {
            // Inside `private_network`'s private mount namespace under `sudo unshare` (UID 0),
            // mount a throwaway tmpfs on `/mnt` so ancestor ownership checks see UID 0 without
            // touching host `/tmp` or `/mnt`.
            helpers::servers::checked(Command::new("mount").args([
                "-t",
                "tmpfs",
                "-o",
                "size=16M,mode=0755",
                "tmpfs",
                "/mnt",
            ]));
            tempfile::tempdir_in("/mnt").expect("tempdir in private tmpfs")
        } else {
            target_tempdir()
        };
        let fx = DirectFixture::new_in("netns", tmp);
        fx.github.write_test_endpoint_file(&fx.paths);

        let helper = net.in_yard(|| Killed(Command::new("sleep").arg("600").spawn().unwrap()));
        let port = net.in_yard(|| StdTcpListener::bind("127.0.0.1:0").unwrap());
        let door_addr = port.local_addr().unwrap();
        let (channel, door_end) = UnixStream::pair().unwrap();
        helpers::pass(&channel, &[port.as_raw_fd()]);
        drop(port);

        let (filters_end, routes_end) = route_link().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let route_events: OwnedFd = writer.try_clone().unwrap().into();
        let pr_route = Route {
            name: PULLS_ROUTE.to_owned(),
            kind: RouteKind::Pulls(fx.route.clone()),
        };
        let route_spec = RouteSpec {
            run_id: RunId::new("pr-netns-test").unwrap(),
            routes: vec![pr_route],
        };
        let mut route_handle =
            spawn_route_process(Path::new(PROGRAM), &route_spec, routes_end, route_events)
                .expect("spawn real internal-route");

        let mut fspec = filter_spec(&[]);
        fspec.helper_pid = helper.0.id();
        let mut filter = spawn_filter_routed(
            Path::new(PROGRAM),
            &fspec,
            FilterRoutes {
                names: vec![PULLS_ROUTE.to_owned()],
                bound_servers: Vec::new(),
                link: Some(filters_end),
                model_link: None,
            },
            door_end.into(),
            writer.into(),
        )
        .expect("spawn real internal-filter");
        filter.wait_ready().unwrap();

        let (ev_tx, ev_rx) = std::sync::mpsc::channel::<LogEvent>();
        let ev_thread = thread::spawn(move || {
            for line in std::io::BufRead::lines(std::io::BufReader::new(reader)) {
                let event: LogEvent = serde_json::from_str(&line.unwrap()).expect("event json");
                let _ = ev_tx.send(event);
            }
        });

        let mut capture = net.capture();
        let control_marker = format!("SANDYARD_PR_TRAFFIC_CONTROL_{}", std::process::id());
        let mut yard_wire = Vec::new();

        // Allowed PR through real filter -> real route process -> fake GitHub.
        let pr_body = json!({
            "title": "Through filter and route",
            "head": "acme:agent/yard-1/via-filter",
            "base": "main",
            "body": control_marker,
        })
        .to_string();
        let mut yard = net.in_yard(move || TcpStream::connect(door_addr).unwrap());
        yard.set_read_timeout(Some(WAIT)).unwrap();
        yard.write_all(connect_request(&format!("{PULLS_ROUTE}:80")).as_bytes())
            .unwrap();
        assert_eq!(connect_status(&mut yard), 200);
        let http = format!(
            "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{pr_body}",
            pr_body.len()
        );
        yard_wire.extend_from_slice(http.as_bytes());
        yard.write_all(http.as_bytes()).unwrap();
        let resp_bytes = read_rest(&mut yard);
        yard_wire.extend_from_slice(&resp_bytes);
        let resp = String::from_utf8(resp_bytes).unwrap();
        assert!(resp.starts_with("HTTP/1.1 201 Created\r\n"), "{resp}");
        assert!(!resp.contains(&fx.pr_token));

        // Refused fork head through real filter -> real route process.
        fx.github.clear_requests();
        let bad_body = json!({
            "title": "Fork PR",
            "head": "attacker:agent/yard-1/via-filter",
            "base": "main",
        })
        .to_string();
        let mut yard2 = net.in_yard(move || TcpStream::connect(door_addr).unwrap());
        yard2.set_read_timeout(Some(WAIT)).unwrap();
        yard2
            .write_all(connect_request(&format!("{PULLS_ROUTE}:80")).as_bytes())
            .unwrap();
        assert_eq!(connect_status(&mut yard2), 200);
        let http2 = format!(
            "POST / HTTP/1.1\r\nHost: {PULLS_ROUTE}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        );
        yard_wire.extend_from_slice(http2.as_bytes());
        yard2.write_all(http2.as_bytes()).unwrap();
        let resp2_bytes = read_rest(&mut yard2);
        yard_wire.extend_from_slice(&resp2_bytes);
        let resp2 = String::from_utf8(resp2_bytes).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp2}");
        assert!(resp2.contains("sandyard: refused: head-owner-mismatch:"));
        assert!(fx.github.requests().is_empty());

        // Traffic proof:
        // - positive control: the control marker WAS present in the yard's HTTP wire traffic;
        // - security proof: ZERO PR token bytes on the yard wire OR on the external interface `v0`,
        //   and ZERO DNS queries for `sandyard.internal` on `v0`.
        assert!(
            yard_wire
                .windows(control_marker.len())
                .any(|w| w == control_marker.as_bytes()),
            "control marker must appear in yard-side HTTP traffic"
        );
        assert!(
            !yard_wire
                .windows(fx.pr_token.len())
                .any(|w| w == fx.pr_token.as_bytes()),
            "PR token appeared in yard-side HTTP traffic!"
        );
        assert_eq!(
            capture.seen(fx.pr_token.as_bytes()),
            0,
            "PR token leaked onto external interface!"
        );
        assert_eq!(
            capture.seen(b"\x08sandyard\x08internal"),
            0,
            "DNS lookup for route name leaked!"
        );

        assert!(!route_handle.has_ended());
        filter.stop().unwrap();
        drop(route_handle);
        drop((helper, channel));
        let _ = ev_thread.join();
        let events: Vec<LogEvent> = ev_rx.try_iter().collect();
        assert!(events.iter().any(|e| matches!(
            e,
            LogEvent::PullRequest {
                decision: ConnectionDecision::Allowed,
                number: Some(42),
                ..
            }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            LogEvent::PullRequest {
                decision: ConnectionDecision::Blocked,
                reason: Some(r),
                ..
            } if r == "head-owner-mismatch"
        )));
    });
}

// ---------------------------------------------------------------------------
// 3. Full End-to-End Real Yard Test (systemd + AppArmor + bwrap + nono + filter + route)
// ---------------------------------------------------------------------------

fn xor_mask_hex(bytes: &[u8], key: u8) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b ^ key);
    }
    out
}

/// Starts a real yard with pushing enabled against our local fake GitHub TLS server:
/// - Opens PRs for `agent/yard-1/...` and `acme:agent/yard-1/...` via `http://pulls.sandyard.internal/`.
/// - Refuses fork heads, other branches, other yards, merge endpoints, other paths, unknown fields,
///   and duplicate JSON keys with zero upstream GitHub traffic.
/// - Scans ALL FOUR places inside the running yard (files, environment, readable process memory,
///   and captured in-yard HTTP traffic) using XOR-masked needles so the plaintext token never
///   enters the yard: asserts planted control markers ARE found in all four places and the PR
///   token and App private key have ZERO matches in all four places and in `sandyard log`.
/// - Verifies complete cleanup (`owner.nothing_is_left()`).
#[test]
fn real_yard_opens_pr_refuses_other_heads_and_keeps_token_out_of_yard() {
    let Some(owner) = Owner::new() else { return };

    // Configure GitHub origin remote on the owner's throwaway project.
    let project_dir = owner.base.join("project");
    let git_out = helpers::git::git_command(&project_dir)
        .args([
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{REPO_SLUG}.git"),
        ])
        .output()
        .expect("git remote add origin");
    assert!(
        git_out.status.success(),
        "git remote add failed: {}",
        String::from_utf8_lossy(&git_out.stderr)
    );

    let pr_token = format!("ghs_FAKE_YARD_PR_TOKEN_{}", std::process::id());
    let github = FakeGitHub::start(&owner.base, "real-yard", FAKE_SERVER_NAME, &pr_token);
    let paths = owner.paths();
    github.write_test_endpoint_file(&paths);

    let app_pem = generate_throwaway_rsa_pem();
    let app_pem_marker = String::from_utf8(app_pem.clone())
        .unwrap()
        .lines()
        .nth(2)
        .unwrap()
        .to_owned();
    let key_file = owner.base.join("throwaway-app.pem");
    fs::write(&key_file, &app_pem).unwrap();

    let mut stderr = Vec::new();
    let mut stdin = Cursor::new(Vec::<u8>::new());
    run_push_on_with(
        &paths,
        Some(&APP_ID.to_string()),
        Some(&key_file),
        false,
        Some(&project_dir),
        None,
        Path::new("/usr/bin/systemd-creds"),
        &github.endpoint(FAKE_SERVER_NAME),
        false,
        &mut stdin,
        &mut Vec::new(),
        &mut stderr,
    )
    .expect("enable pushing for real yard");
    let _ = fs::remove_file(&key_file);
    github.clear_requests();

    // Pass ONLY XOR-masked secret needles into the yard so no literal token or private-key bytes
    // ever enter the yard's argv, environment, files, or memory.
    let mask_key: u8 = 0x5A;
    let masked_token_hex = xor_mask_hex(pr_token.as_bytes(), mask_key);
    let masked_key_hex = xor_mask_hex(app_pem_marker.as_bytes(), mask_key);

    let ctrl_file = format!("CTRL_FILE_MARKER_{}", std::process::id());
    let ctrl_env = format!("CTRL_ENV_MARKER_{}", std::process::id());
    let ctrl_mem = format!("CTRL_MEM_MARKER_{}", std::process::id());
    let ctrl_traffic = format!("CTRL_TRAFFIC_MARKER_{}", std::process::id());

    // Python probe run inside the real yard:
    // 1. Spawns a child process inside the yard that holds `ctrl_env` in its env and `ctrl_mem` in
    //    its heap, sends all HTTP requests to `http://pulls.sandyard.internal/` through
    //    `HTTP_PROXY`, captures all raw in-yard HTTP request & response bytes (traffic), plants
    //    `ctrl_file` in `/home/yard/control-marker`, and waits while the parent scans all 4 places!
    // 2. Parent scans:
    //    - Files: `/work`, `/home/yard`, `/tmp`, `/dev/shm`, `/run/sandyard`, mounted `/etc/*`
    //    - Env: `os.environ`, `/proc/self/environ`, `/proc/<child>/environ`
    //    - Memory: EVERY readable mapping of `/proc/<child>/maps` + `/proc/<child>/mem`
    //      (failing loud on any unreadable non-guard page)
    //    - Traffic: all raw HTTP request & response bytes captured on the in-yard proxy socket
    //    Comparing against XOR-masked secret bytes without ever materializing plaintext secrets!
    let probe = r#"
import base64, json, os, socket, stat, subprocess, sys, time
from urllib.parse import urlsplit

cfg = json.loads(sys.argv[1])
MASK = cfg["mask"]
SECRET_NEEDLES = {
    name: bytes.fromhex(h)
    for name, h in cfg["masked_secrets"].items()
}
CTRL_FILE = cfg["ctrl_file"].encode()
CTRL_ENV = cfg["ctrl_env"].encode()
CTRL_MEM = cfg["ctrl_mem"].encode()
CTRL_TRAFFIC = cfg["ctrl_traffic"].encode()

def contains_masked(data: bytes, masked_needle: bytes) -> bool:
    nlen = len(masked_needle)
    if nlen == 0 or len(data) < nlen:
        return False
    first = masked_needle[0] ^ MASK
    pos = data.find(first)
    while pos != -1 and pos + nlen <= len(data):
        ok = True
        for i in range(1, nlen):
            if (data[pos + i] ^ MASK) != masked_needle[i]:
                ok = False
                break
        if ok:
            return True
        pos = data.find(first, pos + 1)
    return False

child_code = r'''
import base64, json, os, socket, subprocess, sys, time
from urllib.parse import urlsplit

cfg = json.loads(sys.argv[1])
mem_hold = ("HEAP_HOLD:" + cfg["ctrl_mem"]).encode()
with open("/home/yard/control-marker", "wb") as f:
    f.write(b"FILE_HOLD:" + cfg["ctrl_file"].encode() + b"\n")

proxy = urlsplit(os.environ["HTTP_PROXY"])
login = ""
if proxy.username is not None:
    raw_auth = f"{proxy.username}:{proxy.password or ''}".encode()
    login = f"Proxy-Authorization: Basic {base64.b64encode(raw_auth).decode()}\r\n"

traffic = bytearray()

def raw_http_via_proxy(method: str, path: str, body: bytes, content_type="application/json"):
    s = socket.create_connection((proxy.hostname, proxy.port), 15)
    connect_req = (
        f"CONNECT pulls.sandyard.internal:80 HTTP/1.1\r\n"
        f"Host: pulls.sandyard.internal:80\r\n"
        f"{login}\r\n"
    ).encode()
    s.sendall(connect_req)
    connect_resp = b""
    while b"\r\n\r\n" not in connect_resp:
        chunk = s.recv(4096)
        if not chunk:
            break
        connect_resp += chunk
    first_line = connect_resp.split(b"\r\n", 1)[0].decode("latin1")
    if " 200 " not in first_line:
        s.close()
        return {"connect": first_line, "status": 0, "raw": connect_resp.decode("latin1")}

    req = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: pulls.sandyard.internal\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + body
    traffic.extend(req)
    s.sendall(req)
    resp = bytearray()
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        resp.extend(chunk)
    s.close()
    traffic.extend(resp)
    text = resp.decode("utf-8", errors="replace")
    head, _, rbody = text.partition("\r\n\r\n")
    status_line = head.split("\r\n", 1)[0]
    parts = status_line.split(" ", 2)
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return {"connect": first_line, "status": code, "head": head, "body": rbody}

results = {}
results["pr_plain"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "PR from real yard",
        "head": "agent/yard-1/feature",
        "base": "main",
        "body": "Contains " + cfg["ctrl_traffic"],
        "draft": False,
    }).encode(),
)
results["pr_owner_prefix"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "PR with matching owner prefix",
        "head": "acme:agent/yard-1/owner-prefixed",
    }).encode(),
)
results["refuse_fork"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "Fork head",
        "head": "fork-owner:agent/yard-1/feature",
        "base": "main",
    }).encode(),
)
results["refuse_main"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "Main head",
        "head": "main",
        "base": "main",
    }).encode(),
)
results["refuse_other_yard"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "Other yard",
        "head": "agent/yard-2/feature",
        "base": "main",
    }).encode(),
)
results["refuse_merge"] = raw_http_via_proxy(
    "PUT", "/repos/acme/widget/pulls/42/merge", b"{}",
)
results["refuse_other_path"] = raw_http_via_proxy(
    "POST", "/repos/acme/widget/pulls",
    json.dumps({"title": "Wrong path", "head": "agent/yard-1/feature"}).encode(),
)
results["refuse_unknown_field"] = raw_http_via_proxy(
    "POST", "/",
    json.dumps({
        "title": "Unknown field",
        "head": "agent/yard-1/feature",
        "maintainer_can_modify": True,
    }).encode(),
)
results["pulls_url_env"] = os.environ.get("SANDYARD_PULLS_URL")
results["refuse_dup_key"] = raw_http_via_proxy(
    "POST", "/",
    b'{"title":"Dup","head":"agent/yard-1/feature","head":"main"}',
)

# Real `curl` inside the yard using `$SANDYARD_PULLS_URL` with a 900 KiB body (both with
# `-H Expect:` blasting the full body immediately and with default curl): must receive HTTP 413
# with refusal text and hint, never `curl: (52) Empty reply from server`.
big_payload_path = "/tmp/big-900k.json"
with open(big_payload_path, "wb") as f:
    f.write(b'{"title":"Big","head":"agent/yard-1/feature","body":"')
    f.write(b"A" * (900 * 1024))
    f.write(b'"}')

for label, extra in [("curl_900k_no_expect", ["-H", "Expect:"]), ("curl_900k_default", [])]:
    proc = subprocess.run(
        [
            "/usr/bin/curl",
            "-sS",
            "-i",
            "--max-time",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            *extra,
            "--data-binary",
            f"@{big_payload_path}",
            os.environ["SANDYARD_PULLS_URL"],
        ],
        capture_output=True,
        text=True,
    )
    results[label] = {
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
os.remove(big_payload_path)

with open("/tmp/pr-results.json", "w") as f:
    json.dump(results, f)
with open("/tmp/pr-traffic.bin", "wb") as f:
    f.write(traffic)
with open("/tmp/child-ready", "w") as f:
    f.write("ready\n")

# Stay alive holding `mem_hold` and `results` in memory until parent finishes scanning us.
while not os.path.exists("/tmp/child-done"):
    time.sleep(0.05)
# Keep mem_hold referenced so it is never GC'd before scan.
assert len(mem_hold) > 0
'''

child_env = dict(os.environ)
child_env["SANDYARD_PR_CTRL_ENV"] = cfg["ctrl_env"]
child = subprocess.Popen(
    [sys.executable, "-I", "-c", child_code, json.dumps({
        "ctrl_file": cfg["ctrl_file"],
        "ctrl_mem": cfg["ctrl_mem"],
        "ctrl_traffic": cfg["ctrl_traffic"],
    })],
    env=child_env,
)

deadline = time.monotonic() + 30.0
while not os.path.exists("/tmp/child-ready"):
    if child.poll() is not None:
        raise RuntimeError(f"child exited early with code {child.returncode}")
    if time.monotonic() > deadline:
        child.kill()
        raise RuntimeError("timed out waiting for child-ready")
    time.sleep(0.05)

scan_errors = []
secret_hits = []
ctrl_found = {"files": False, "env": False, "memory": False, "traffic": False}

def check_blob(where: str, data: bytes, category: str, ctrl: bytes):
    if ctrl in data:
        ctrl_found[category] = True
    for sname, masked in SECRET_NEEDLES.items():
        if contains_masked(data, masked):
            secret_hits.append({"where": where, "secret": sname})

# 1. Scan yard files (fail loud on any unreadable regular file or directory).
scan_dirs = ("/work", "/home/yard", "/tmp", "/dev/shm", "/run/sandyard")
scan_files = (
    "/etc/hosts",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/ssl/certs/ca-certificates.crt",
)
scanned_files = 0
for root_dir in scan_dirs:
    def on_err(e, r=root_dir):
        scan_errors.append({"where": getattr(e, "filename", None) or r, "err": str(e)})
    for dirpath, _, filenames in os.walk(root_dir, followlinks=False, onerror=on_err):
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                st = os.lstat(fp)
            except OSError as e:
                scan_errors.append({"where": fp, "err": str(e)})
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                data = open(fp, "rb").read()
            except OSError as e:
                scan_errors.append({"where": fp, "err": str(e)})
                continue
            scanned_files += 1
            check_blob(f"file:{fp}", data, "files", CTRL_FILE)
for fp in scan_files:
    try:
        data = open(fp, "rb").read()
    except OSError as e:
        scan_errors.append({"where": fp, "err": str(e)})
        continue
    scanned_files += 1
    check_blob(f"file:{fp}", data, "files", CTRL_FILE)

# 2. Scan environment (own env, /proc/self/environ, and child /proc/<pid>/environ).
for k, v in os.environ.items():
    check_blob(f"env:{k}", f"{k}={v}".encode(), "env", CTRL_ENV)
for p in ("/proc/self/environ", f"/proc/{child.pid}/environ"):
    try:
        data = open(p, "rb").read()
    except OSError as e:
        scan_errors.append({"where": p, "err": str(e)})
        continue
    check_blob(p, data, "env", CTRL_ENV)

# 3. Scan EVERY readable memory mapping of child process `/proc/<pid>/mem` (fail loud on
#    unreadable non-guard pages).
maps_path = f"/proc/{child.pid}/maps"
mem_path = f"/proc/{child.pid}/mem"
scanned_pages = 0
try:
    maps_lines = open(maps_path, "r").read().splitlines()
    mem_fd = os.open(mem_path, os.O_RDONLY)
    try:
        for line in maps_lines:
            fields = line.split()
            if len(fields) < 2 or not fields[1].startswith("r"):
                continue
            name = fields[5] if len(fields) >= 6 else ""
            if name in ("[vvar]", "[vvar_vclock]", "[vsyscall]"):
                continue
            start_hex, end_hex = fields[0].split("-")
            start, end = int(start_hex, 16), int(end_hex, 16)
            guard = True
            prev_tail = b""
            for addr in range(start, end, 4096):
                try:
                    page = os.pread(mem_fd, 4096, addr)
                except OSError as e:
                    if e.errno == 5 and guard:
                        continue
                    scan_errors.append({"where": f"mem:{line}@{addr:x}", "err": str(e)})
                    break
                guard = False
                scanned_pages += 1
                chunk = prev_tail + page
                check_blob(f"mem:{name or fields[0]}", chunk, "memory", CTRL_MEM)
                prev_tail = page[-128:]
    finally:
        os.close(mem_fd)
except OSError as e:
    scan_errors.append({"where": mem_path, "err": str(e)})

# 4. Scan captured in-yard HTTP traffic.
try:
    traffic_bytes = open("/tmp/pr-traffic.bin", "rb").read()
    check_blob("traffic", traffic_bytes, "traffic", CTRL_TRAFFIC)
except OSError as e:
    scan_errors.append({"where": "/tmp/pr-traffic.bin", "err": str(e)})

# Release child and collect results.
with open("/tmp/child-done", "w") as f:
    f.write("done\n")
rc = child.wait(timeout=15)
assert rc == 0, f"child failed with {rc}"

results = json.load(open("/tmp/pr-results.json"))
output = {
    "results": results,
    "ctrl_found": ctrl_found,
    "secret_hits": secret_hits,
    "scan_errors": scan_errors,
    "scanned_files": scanned_files,
    "scanned_pages": scanned_pages,
}
with open("/home/yard/probe-output.json", "w") as f:
    json.dump(output, f)
"#;

    let probe_cfg = json!({
        "mask": mask_key,
        "masked_secrets": {
            "pr_token": masked_token_hex,
            "app_key": masked_key_hex,
        },
        "ctrl_file": ctrl_file,
        "ctrl_env": ctrl_env,
        "ctrl_mem": ctrl_mem,
        "ctrl_traffic": ctrl_traffic,
    })
    .to_string();

    let (code, stdout, stderr_out) =
        end(&mut owner.run(&["--", "/usr/bin/python3", "-I", "-c", probe, &probe_cfg]));
    assert_eq!(
        code,
        Some(0),
        "real yard probe failed:\nstdout:\n{stdout}\nstderr:\n{stderr_out}"
    );
    let shown_vars = stderr_out
        .lines()
        .find(|l| l.starts_with("Variables inside: "))
        .expect("start message prints Variables inside");
    assert!(
        shown_vars.contains(PULLS_URL_ENV),
        "start message must list {PULLS_URL_ENV}: {shown_vars}"
    );

    let out_text = fs::read_to_string(owner.home("yard-1").join("probe-output.json"))
        .expect("read probe-output.json");
    let out: Value = serde_json::from_str(&out_text).expect("parse probe-output.json");

    // Verify zero scan errors and substantial scan coverage.
    assert_eq!(
        out["scan_errors"],
        json!([]),
        "scan errors inside yard: {}",
        out["scan_errors"]
    );
    assert!(out["scanned_files"].as_u64().unwrap() > 0);
    assert!(out["scanned_pages"].as_u64().unwrap() > 0);

    // Positive controls: all four surfaces MUST have found their planted control marker.
    assert_eq!(out["ctrl_found"]["files"], json!(true), "{out}");
    assert_eq!(out["ctrl_found"]["env"], json!(true), "{out}");
    assert_eq!(out["ctrl_found"]["memory"], json!(true), "{out}");
    assert_eq!(out["ctrl_found"]["traffic"], json!(true), "{out}");

    // Security proof: ZERO secret matches across files, env, memory, and in-yard traffic.
    assert_eq!(
        out["secret_hits"],
        json!([]),
        "SECRET LEAKED INTO YARD: {}",
        out["secret_hits"]
    );

    // Verify allowed PR responses inside the yard.
    let res = &out["results"];
    assert_eq!(res["pr_plain"]["status"], json!(201), "{res}");
    let pr1: CreatedPullRequest =
        serde_json::from_str(res["pr_plain"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(pr1.number, 42);
    assert_eq!(pr1.head, "agent/yard-1/feature");
    assert_eq!(pr1.base, "main");

    assert_eq!(res["pr_owner_prefix"]["status"], json!(201), "{res}");
    let pr2: CreatedPullRequest =
        serde_json::from_str(res["pr_owner_prefix"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(pr2.number, 43);
    assert_eq!(pr2.head, "agent/yard-1/owner-prefixed");
    assert_eq!(pr2.base, "main");

    // Verify all refused requests inside the yard.
    assert_eq!(res["refuse_fork"]["status"], json!(403), "{res}");
    assert!(
        res["refuse_fork"]["body"]
            .as_str()
            .unwrap()
            .contains("head-owner-mismatch")
    );
    assert_eq!(res["refuse_main"]["status"], json!(403), "{res}");
    assert!(
        res["refuse_main"]["body"]
            .as_str()
            .unwrap()
            .contains("head-branch-not-allowed")
    );
    assert_eq!(res["refuse_other_yard"]["status"], json!(403), "{res}");
    assert!(
        res["refuse_other_yard"]["body"]
            .as_str()
            .unwrap()
            .contains("head-branch-not-allowed")
    );
    assert_eq!(res["refuse_merge"]["status"], json!(405), "{res}");
    assert!(
        res["refuse_merge"]["body"]
            .as_str()
            .unwrap()
            .contains("method-not-allowed")
    );
    assert_eq!(res["refuse_other_path"]["status"], json!(403), "{res}");
    assert!(
        res["refuse_other_path"]["body"]
            .as_str()
            .unwrap()
            .contains("path-not-allowed")
    );
    assert_eq!(res["refuse_unknown_field"]["status"], json!(403), "{res}");
    assert!(
        res["refuse_unknown_field"]["body"]
            .as_str()
            .unwrap()
            .contains("unknown-field")
    );
    assert_eq!(res["refuse_dup_key"]["status"], json!(400), "{res}");
    assert!(
        res["refuse_dup_key"]["body"]
            .as_str()
            .unwrap()
            .contains("duplicate-json-key")
    );
    assert_eq!(
        res["pulls_url_env"],
        json!(format!("http://{PULLS_ROUTE}/")),
        "{res}"
    );
    for label in ["curl_900k_no_expect", "curl_900k_default"] {
        let entry = &res[label];
        assert_eq!(entry["rc"], json!(0), "{label}: {entry}");
        let out_str = entry["stdout"].as_str().unwrap();
        assert!(
            out_str.contains("413 Payload Too Large"),
            "{label}: {out_str}"
        );
        assert!(
            out_str.contains("sandyard: refused: body-too-large:"),
            "{label}: {out_str}"
        );
        assert!(out_str.contains("hint:"), "{label}: {out_str}");
    }

    // Verify fake GitHub saw ONLY the two valid PR creations (plus start-time rule check and token
    // revocations), and ZERO merge/settings/fork calls.
    let gh_reqs = github.requests();
    let pr_creates: Vec<Value> = gh_reqs
        .iter()
        .filter(|r| r.method == "POST" && r.path == "/repos/acme/widget/pulls")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(pr_creates.len(), 2, "{pr_creates:?}");
    assert_eq!(pr_creates[0]["head"], "agent/yard-1/feature");
    assert_eq!(pr_creates[1]["head"], "agent/yard-1/owner-prefixed");
    assert!(
        !gh_reqs
            .iter()
            .any(|r| r.path.contains("/merge") || r.path.contains("/protection")),
        "forbidden upstream call reached fake GitHub: {gh_reqs:?}"
    );

    // Verify `sandyard log` recorded both opened PRs, all 7 refusals, clean exit, and zero tokens.
    let run = owner.runs().pop().unwrap();
    let log_path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
    let raw_log = fs::read_to_string(&log_path).unwrap();
    assert!(!raw_log.contains(&pr_token), "PR token leaked into log!");
    assert!(
        !raw_log.contains(&app_pem_marker),
        "App key leaked into log!"
    );

    let events = read_run_log(&log_path).unwrap().events;
    let allowed_nums: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            LogEvent::PullRequest {
                decision: ConnectionDecision::Allowed,
                number: Some(n),
                ..
            } => Some(*n),
            _ => None,
        })
        .collect();
    assert_eq!(allowed_nums, vec![42, 43]);

    let blocked_reasons: Vec<String> = events
        .iter()
        .filter_map(|e| match e {
            LogEvent::PullRequest {
                decision: ConnectionDecision::Blocked,
                reason: Some(r),
                ..
            } => Some(r.clone()),
            _ => None,
        })
        .collect();
    for expected in [
        "head-owner-mismatch",
        "head-branch-not-allowed",
        "method-not-allowed",
        "path-not-allowed",
        "unknown-field",
        "duplicate-json-key",
    ] {
        assert!(
            blocked_reasons.iter().any(|r| r == expected),
            "missing blocked reason `{expected}` in {blocked_reasons:?}"
        );
    }

    let (end_reason, exit_code) = owner.end_in_log(&run);
    assert_eq!((end_reason, exit_code), (EndReason::CommandExited, Some(0)));

    // Verify zero leftover processes, services, sockets, mounts, or run files.
    owner.nothing_is_left();
}
