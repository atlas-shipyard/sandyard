//! Integration and security tests for the secret store and GitHub App pushing setup:
//! - Secret store (`src/secrets.rs`, F66 store half)
//! - GitHub App key handling, RS256 JWTs, and narrow single-repository installation tokens (`F74`)
//! - Default-branch ruleset checks using a short-lived `administration: read` token (`F76`,
//!   including `current_user_can_bypass == "never"` across repository and organization rulesets)
//! - Workflow trigger warnings on `.github/workflows` (`F77`)
//! - Absence of secrets from environment variables, command line, logs, errors, debug strings, and
//!   non-secret state files

#[path = "helpers/install.rs"]
mod install;
#[path = "helpers/locks.rs"]
mod locks;
#[path = "helpers/git.rs"]
mod test_git;

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, Permissions};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use sandyard::cli::run_with_args;
use sandyard::push::github::{
    GitHubEndpoint, PermissionAccess, ProjectPushConfig, PushTarget, TOKEN_RENEWAL_AGE,
    TokenMintRequest, change_app_grant, check_project_workflows, check_rule_for_app_against,
    load_app_key, load_scoped_app_record, mint_installation_token, move_app_store_with,
    parse_rsa_key_pair, rule_tokens_not_revoked_in, run_push_off, run_push_on_with, sign_app_jwt,
    store_app_for_test, verify_active_push_for_test,
};
use sandyard::routes::plan_project_routes;
use sandyard::secrets::{
    SecretBytes, SecretScope, StorageMode, list_scoped, list_secrets, read_scoped, read_secret,
    read_secret_with_creds_bin, remove_scoped, remove_secret, secret_exists_scoped,
    secrets_dir_path, store_scoped, store_scoped_with_creds_bin, store_secret,
    store_secret_with_creds_bin,
};
use sandyard::types::{
    GrantChange, NOT_BUILT_EXIT_CODE, ProjectIdentity, REFUSAL_EXIT_CODE, RefusalKind, Rules,
    SandyardPaths, SandyardResult, Timestamp, YardId,
};
use sandyard::yards::{acquire_yard, identify_project};

const SYSTEM_CREDS: &str = "/usr/bin/systemd-creds";

/// What a start of `yard` in `project` would take over for pushing.
fn target_for(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<Option<PushTarget>> {
    let plan = plan_project_routes(paths, project, yard, &Rules::default(), None, &[])?;
    Ok(plan.pushing_target)
}

/// Creates a throwaway test workspace below `target/` (never `/tmp` or the real home).
fn target_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).expect("create target");
    tempfile::tempdir_in(base).expect("create throwaway tempdir in target")
}

/// Generates a fresh throwaway 2048-bit RSA keypair in PKCS#8 PEM format (and optionally PKCS#1
/// traditional PEM format) in memory using `/usr/bin/openssl`, never touching any host key.
fn generate_throwaway_rsa_pem(pkcs1: bool) -> Vec<u8> {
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
    if !pkcs1 {
        return generated.stdout;
    }
    let mut child = Command::new("/usr/bin/openssl")
        .env_clear()
        .args(["pkey", "-traditional"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run openssl pkey -traditional");
    {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&generated.stdout)
            .expect("feed pkcs8 to openssl pkey");
    }
    let out = child.wait_with_output().expect("wait openssl pkey");
    assert!(
        out.status.success(),
        "openssl pkey -traditional failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Generates a throwaway Root CA (`CA:TRUE`) and an RFC-5280 end-entity TLS server certificate
/// (`CA:FALSE`, `serverAuth`, `subjectAltName=DNS:<dns_name>`) signed by that Root CA. Returns
/// `(ca_cert_pem, leaf_cert_pem, leaf_key_pem)`.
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

/// Initializes a clean throwaway Git repository with an initial commit and `origin` remote, never
/// touching the owner's `$HOME` or `$XDG_CONFIG_HOME`.
fn init_git_project(root: &Path, remote_url: Option<&str>) -> PathBuf {
    let repo = root.join("project");
    let fake_home = root.join("git-empty-home");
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
    if let Some(url) = remote_url {
        run_git(&["remote", "add", "origin", url]);
    }
    repo
}

// ---------------------------------------------------------------------------
// Local Verified-TLS Fake GitHub Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct CannedReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    chunked: bool,
}

impl CannedReply {
    fn json(status: u16, val: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(val).unwrap(),
            chunked: false,
        }
    }

    fn json_chunked(status: u16, val: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(val).unwrap(),
            chunked: true,
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            chunked: false,
        }
    }
}

type HandlerFn = Arc<dyn Fn(&RecordedRequest) -> CannedReply + Send + Sync>;

struct FakeGitHubServer {
    addr: SocketAddr,
    cert_pem: Vec<u8>,
    tcp_connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stopped: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl FakeGitHubServer {
    fn start(dir: &Path, dns_name: &str, handler: HandlerFn) -> Self {
        let (ca_pem, leaf_pem, key_pem) = generate_tls_cert(dir, "fake-gh", dns_name);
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

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();

        let tcp_connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let tcp_counter = Arc::clone(&tcp_connections);
        let req_log = Arc::clone(&requests);
        let stop_flag = Arc::clone(&stopped);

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
                    tcp_counter.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let req_log = Arc::clone(&req_log);
                    let handler = Arc::clone(&handler);
                    tasks.push(tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        if let Some(req) = read_one_http_request(&mut tls).await {
                            let reply = handler(&req);
                            req_log.lock().unwrap().push(req);
                            let _ = write_http_reply(&mut tls, &reply).await;
                            let _ = tls.shutdown().await;
                        }
                    }));
                }
                for task in tasks {
                    let _ = task.await;
                }
            });
        });

        Self {
            addr,
            cert_pem: ca_pem,
            tcp_connections,
            requests,
            stopped,
            join: Some(join),
        }
    }

    fn trusted_endpoint(&self, server_name: &str) -> GitHubEndpoint {
        GitHubEndpoint::for_test(self.addr, server_name, root_store_from_pem(&self.cert_pem))
            .unwrap()
    }

    fn connection_count(&self) -> usize {
        self.tcp_connections.load(Ordering::SeqCst)
    }

    fn take_requests(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

impl Drop for FakeGitHubServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

async fn read_one_http_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<RecordedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 65_536 {
            return None;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut content_len = 0usize;
    let mut authorization = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().ok()?;
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.to_owned());
            }
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some(RecordedRequest {
        method,
        path,
        authorization,
        body,
    })
}

async fn write_http_reply<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    reply: &CannedReply,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {} OK\r\nConnection: close\r\n", reply.status).into_bytes();
    for (k, v) in &reply.headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if reply.chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        let mid = reply.body.len() / 2;
        for part in [&reply.body[..mid], &reply.body[mid..]] {
            if !part.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                out.extend_from_slice(part);
                out.extend_from_slice(b"\r\n");
            }
        }
        out.extend_from_slice(b"0\r\n\r\n");
    } else {
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", reply.body.len()).as_bytes());
        out.extend_from_slice(&reply.body);
    }
    stream.write_all(&out).await?;
    stream.flush().await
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
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match bytes.len() - i {
        0 => {}
        2 => {
            let n = (u32::from(val(bytes[i])) << 18) | (u32::from(val(bytes[i + 1])) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let n = (u32::from(val(bytes[i])) << 18)
                | (u32::from(val(bytes[i + 1])) << 12)
                | (u32::from(val(bytes[i + 2])) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        other => panic!("unexpected base64url tail length {other}"),
    }
    out
}

/// Cryptographically verifies a `Bearer <JWT>` header against `rsa_pem` and `expected_app_id`.
fn verify_bearer_jwt(auth_header: &str, rsa_pem: &[u8], expected_app_id: u64) {
    let jwt = auth_header
        .strip_prefix("Bearer ")
        .expect("Authorization header must start with Bearer ");
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 segments");

    let header: Value = serde_json::from_slice(&base64url_decode(parts[0])).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "JWT");

    let payload: Value = serde_json::from_slice(&base64url_decode(parts[1])).unwrap();
    assert_eq!(payload["iss"], expected_app_id.to_string());
    let iat = payload["iat"].as_u64().expect("numeric iat");
    let exp = payload["exp"].as_u64().expect("numeric exp");
    assert!(exp > iat && exp - iat <= 600, "iat={iat} exp={exp}");

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig = base64url_decode(parts[2]);
    let kp = parse_rsa_key_pair(rsa_pem).unwrap();
    let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, kp.public().as_ref());
    verifier
        .verify(signing_input.as_bytes(), &sig)
        .expect("RS256 JWT signature must verify under the App's RSA public key");
}

// ---------------------------------------------------------------------------
// 1. Secret Store Tests (F66 store half)
// ---------------------------------------------------------------------------

#[test]
fn secret_store_enforces_owner_only_permissions_and_systemd_creds_encryption() {
    let tmp = target_tempdir();
    let paths = SandyardPaths::with_base(tmp.path().join("store-a").as_path());
    let no_creds = Path::new("/nonexistent/systemd-creds");

    // 1. Private-file fallback (0600 inside 0700) when `systemd-creds --user` is unavailable.
    let mode = store_secret_with_creds_bin(
        &paths,
        "github-app.private-key",
        b"raw-marker-alpha",
        no_creds,
    )
    .unwrap();
    assert_eq!(mode, StorageMode::PrivateFile);
    let sdir = secrets_dir_path(&paths).unwrap();
    assert_eq!(fs::metadata(&sdir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(
        fs::metadata(sdir.join("github-app.private-key"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap()
            .as_bytes(),
        b"raw-marker-alpha"
    );

    // Weakening file mode (`0644`), adding a second hard link, planting a symlinked secret file,
    // or weakening the `secrets` folder mode (`0755`) must each refuse with `UnsafeFolder`.
    let raw_file = sdir.join("github-app.private-key");
    fs::set_permissions(&raw_file, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&raw_file, Permissions::from_mode(0o600)).unwrap();

    let extra_link = sdir.join(".second-link");
    fs::hard_link(&raw_file, &extra_link).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&extra_link).unwrap();

    let sym_target = tmp.path().join("outside-secret");
    fs::write(&sym_target, b"sandyard-secret-v1:raw\noutside").unwrap();
    fs::set_permissions(&sym_target, Permissions::from_mode(0o600)).unwrap();
    symlink(&sym_target, sdir.join("symlinked-secret")).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "symlinked-secret", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(sdir.join("symlinked-secret")).unwrap();

    fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap()
            .as_bytes(),
        b"raw-marker-alpha"
    );

    // Other-writable `sandyard` parent folder (`0757`) must be refused on both read and store.
    let sandyard_parent = sdir.parent().unwrap();
    fs::set_permissions(sandyard_parent, Permissions::from_mode(0o757)).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&paths, "github-app.private-key", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        store_secret_with_creds_bin(&paths, "other", b"v", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(sandyard_parent, Permissions::from_mode(0o700)).unwrap();

    // Calling the production `store_secret` / `read_secret` probes the real `/usr/bin/systemd-creds`
    // without administrator rights (falling back to a `0600` private file where `--user` is
    // uninitialized, and encrypting where configured).
    let real_probe_paths = SandyardPaths::with_base(tmp.path().join("store-real-probe").as_path());
    let _real_mode = store_secret(&real_probe_paths, "real-probe", b"real-probe-value").unwrap();
    assert_eq!(
        read_secret(&real_probe_paths, "real-probe")
            .unwrap()
            .as_bytes(),
        b"real-probe-value"
    );

    // Scoped helpers keep GitHub App keys separate from `sandyard key` API keys even when the
    // user names an API key `private-key`.
    store_scoped(
        &paths,
        SecretScope::GitHubApp,
        "private-key",
        b"app-secret-1",
    )
    .unwrap();
    store_scoped(&paths, SecretScope::ApiKey, "private-key", b"api-secret-2").unwrap();
    assert_eq!(
        read_scoped(&paths, SecretScope::GitHubApp, "private-key")
            .unwrap()
            .as_bytes(),
        b"app-secret-1"
    );
    assert_eq!(
        read_scoped(&paths, SecretScope::ApiKey, "private-key")
            .unwrap()
            .as_bytes(),
        b"api-secret-2"
    );
    assert_eq!(
        list_scoped(&paths, SecretScope::ApiKey).unwrap(),
        vec!["private-key".to_owned()]
    );
    assert!(secret_exists_scoped(&paths, SecretScope::ApiKey, "private-key").unwrap());
    assert!(remove_scoped(&paths, SecretScope::ApiKey, "private-key").unwrap());
    assert!(!secret_exists_scoped(&paths, SecretScope::ApiKey, "private-key").unwrap());
    assert_eq!(
        read_scoped(&paths, SecretScope::GitHubApp, "private-key")
            .unwrap()
            .as_bytes(),
        b"app-secret-1"
    );

    // 2. `systemd-creds --user` backend (simulated via a strict mock binary in `target/` so the
    //    encrypted path, `env_clear()` environment scrubbing, and fail-closed tamper/rename checks
    //    run on Ubuntu 24.04 systemd 255 too).
    let mock_creds = tmp.path().join("mock-systemd-creds");
    let mock_script = r#"#!/usr/bin/python3 -I
import base64, hashlib, os, sys

# Verify `run_creds_subprocess` cleared the inherited parent environment (`CARGO_MANIFEST_DIR`,
# `HOME`, etc. must NOT reach `systemd-creds`; CPython's PEP-538 startup may add `LC_CTYPE`).
extra_env = set(os.environ.keys()) - {"PATH", "XDG_RUNTIME_DIR", "LC_CTYPE"}
if extra_env:
    sys.exit(99)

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
if not name or not cmd or args[-2:] != ["-", "-"]:
    sys.exit(3)

data = sys.stdin.buffer.read()
mask = hashlib.sha256(("mock-host-key:" + name).encode()).digest()
def xor_stream(buf):
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        block = hashlib.sha256(mask + i.to_bytes(8, "little")).digest()
        out[i] = b ^ block[0]
    return bytes(out)

if cmd == "encrypt":
    ct = xor_stream(data)
    tag = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    sys.stdout.buffer.write(base64.b64encode(tag + b":" + ct))
else:
    if "--refuse-null" not in args or "--newline=no" not in args:
        sys.exit(4)
    try:
        raw = base64.b64decode(data.strip(), validate=True)
        tag, ct = raw.split(b":", 1)
    except Exception:
        sys.exit(5)
    want = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    if tag != want:
        sys.exit(6)
    sys.stdout.buffer.write(xor_stream(ct))
"#;
    install::write(&mock_creds, mock_script, 0o700);

    let enc_paths = SandyardPaths::with_base(tmp.path().join("store-enc").as_path());
    let planted_secret = b"PLANTED_ENCRYPTED_KEY_MARKER_73194628";
    let control_marker = b"PLANTED_CONTROL_DISK_MARKER_11223344";

    let enc_mode =
        store_secret_with_creds_bin(&enc_paths, "my-key", planted_secret, &mock_creds).unwrap();
    assert_eq!(enc_mode, StorageMode::SystemdCredsUser);

    let enc_sdir = secrets_dir_path(&enc_paths).unwrap();
    let on_disk = fs::read(enc_sdir.join("my-key")).unwrap();
    let control_buf = control_marker.to_vec();
    assert!(
        control_buf
            .windows(control_marker.len())
            .any(|w| w == control_marker),
        "positive control scan must find control marker"
    );
    assert!(
        !on_disk
            .windows(planted_secret.len())
            .any(|w| w == planted_secret),
        "plaintext secret marker must not appear on disk when systemd-creds --user works"
    );
    assert_eq!(
        fs::metadata(enc_sdir.join("my-key")).unwrap().mode() & 0o7777,
        0o600
    );

    // Roundtrip decryption returns the exact secret.
    let loaded = read_secret_with_creds_bin(&enc_paths, "my-key", &mock_creds).unwrap();
    assert_eq!(loaded.as_bytes(), planted_secret);

    // Renaming the encrypted file (`my-key` -> `renamed-key`) must fail decryption because
    // `--name` is cryptographically bound. The service cannot decrypt it, and says so as for a
    // busy one: a protection is missing.
    fs::copy(enc_sdir.join("my-key"), enc_sdir.join("renamed-key")).unwrap();
    fs::set_permissions(enc_sdir.join("renamed-key"), Permissions::from_mode(0o600)).unwrap();
    let rename_err =
        read_secret_with_creds_bin(&enc_paths, "renamed-key", &mock_creds).unwrap_err();
    assert_eq!(rename_err.kind, RefusalKind::MissingProtection);
    remove_secret(&enc_paths, "renamed-key").unwrap();

    // Flipping one byte in the stored ciphertext must fail closed (`MissingProtection`) and never
    // return ciphertext as if it were the key.
    let mut tampered = on_disk.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 0x01;
    fs::write(enc_sdir.join("my-key"), &tampered).unwrap();
    fs::set_permissions(enc_sdir.join("my-key"), Permissions::from_mode(0o600)).unwrap();
    let tamper_err = read_secret_with_creds_bin(&enc_paths, "my-key", &mock_creds).unwrap_err();
    assert_eq!(tamper_err.kind, RefusalKind::MissingProtection);

    // Restoring original bytes succeeds again (positive control).
    fs::write(enc_sdir.join("my-key"), &on_disk).unwrap();
    fs::set_permissions(enc_sdir.join("my-key"), Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_secret_with_creds_bin(&enc_paths, "my-key", &mock_creds)
            .unwrap()
            .as_bytes(),
        planted_secret
    );

    // 3. World-writable ancestor folder, symlinked `secrets` directory, and root-owned path must
    //    all refuse with `UnsafeFolder`.
    let world_parent = tmp.path().join("world-writable");
    fs::create_dir_all(&world_parent).unwrap();
    fs::set_permissions(&world_parent, Permissions::from_mode(0o777)).unwrap();
    let unsafe_paths = SandyardPaths::with_base(&world_parent);
    assert_eq!(
        store_secret_with_creds_bin(&unsafe_paths, "k", b"v", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&world_parent, Permissions::from_mode(0o700)).unwrap();

    // Symlinked `secrets` directory below `share/sandyard/` is refused by `openat2`
    // (`RESOLVE_NO_SYMLINKS`).
    let sym_base = tmp.path().join("sym-store");
    let sym_paths = SandyardPaths::with_base(&sym_base);
    let sym_sandyard = sym_base.join("share/sandyard");
    let real_target = tmp.path().join("elsewhere");
    fs::create_dir_all(&sym_sandyard).unwrap();
    fs::create_dir_all(&real_target).unwrap();
    fs::set_permissions(&sym_sandyard, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&real_target, Permissions::from_mode(0o700)).unwrap();
    symlink(&real_target, sym_sandyard.join("secrets")).unwrap();
    assert_eq!(
        store_secret_with_creds_bin(&sym_paths, "k", b"v", no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        list_secrets(&sym_paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );

    // Broken symlink in XDG prefix is refused (`UnsafeFolder`), never treated as "no secrets".
    let broken_xdg = tmp.path().join("broken-xdg-share");
    symlink(tmp.path().join("nowhere-target"), &broken_xdg).unwrap();
    let broken_paths = SandyardPaths {
        yards_dir: broken_xdg.join("sandyard/yards"),
        ..SandyardPaths::with_base(tmp.path())
    };
    assert_eq!(
        list_secrets(&broken_paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );

    // Even root cannot own the data folder. Name the owner who can change its permissions.
    let owner = fs::metadata("/usr").unwrap().uid();
    if owner != fs::metadata(tmp.path()).unwrap().uid() {
        let root_paths = SandyardPaths {
            yards_dir: PathBuf::from("/usr/yards"),
            ..SandyardPaths::with_base(tmp.path())
        };
        let refusal = list_secrets(&root_paths).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
        assert_eq!(
            refusal.message,
            format!("the owner {owner} can change the permissions of the folder \"/usr\"")
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Token Minting, Pre-Request Refusals, JWT, and TLS Verification (F74)
// ---------------------------------------------------------------------------

#[test]
fn minting_refuses_missing_repo_or_permissions_before_any_request_and_verifies_jwt_and_tls() {
    let tmp = target_tempdir();
    let rsa_pkcs8 = generate_throwaway_rsa_pem(false);
    let rsa_pkcs1 = generate_throwaway_rsa_pem(true);
    let app_id = 90421u64;

    let rsa_for_server = rsa_pkcs8.clone();
    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |req| {
            verify_bearer_jwt(
                req.authorization.as_deref().expect("auth header"),
                &rsa_for_server,
                app_id,
            );
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/app/installations/77/access_tokens");
            let req_json: Value = serde_json::from_slice(&req.body).unwrap();
            let mut returned_perms = req_json["permissions"].clone();
            // Real GitHub automatically includes `metadata: read` on every installation token.
            returned_perms["metadata"] = json!("read");
            CannedReply::json_chunked(
                201,
                &json!({
                    "token": "fake_minted_tok_001122334455",
                    "expires_at": "2026-12-15T12:00:00Z",
                    "repository_selection": "selected",
                    "permissions": returned_perms,
                    "repositories": [{"id": 4242, "name": "throwaway"}]
                }),
            )
        }),
    );
    let endpoint = server.trusted_endpoint("api.github.test");

    // 1. Every invalid or overly broad mint request MUST refuse BEFORE opening a single TCP
    //    connection to GitHub (`F74`).
    let mut valid_perms = BTreeMap::new();
    valid_perms.insert("contents".to_owned(), PermissionAccess::Write);

    let bad_requests = [
        // Missing installation ID.
        TokenMintRequest {
            installation_id: 0,
            repository_ids: vec![4242],
            permissions: valid_perms.clone(),
        },
        // Missing repository ID (`[]`).
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![],
            permissions: valid_perms.clone(),
        },
        // Zero repository ID.
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![0],
            permissions: valid_perms.clone(),
        },
        // Multiple repository IDs.
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242, 4243],
            permissions: valid_perms.clone(),
        },
        // Empty permissions (`{}`).
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::new(),
        },
        // Forbidden `workflows: write` (`F77`).
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([("workflows".into(), PermissionAccess::Write)]),
        },
        // Forbidden `secrets: read` (`F77`).
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([("secrets".into(), PermissionAccess::Read)]),
        },
        // Forbidden `administration: write` (`F76`/`F77`).
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([("administration".into(), PermissionAccess::Write)]),
        },
        // Mixed permission sets wider than any single named token.
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([
                ("contents".into(), PermissionAccess::Write),
                ("administration".into(), PermissionAccess::Read),
            ]),
        },
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([
                ("contents".into(), PermissionAccess::Write),
                ("pull_requests".into(), PermissionAccess::Write),
            ]),
        },
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([
                ("contents".into(), PermissionAccess::Write),
                ("pull_requests".into(), PermissionAccess::Write),
                ("administration".into(), PermissionAccess::Read),
                ("metadata".into(), PermissionAccess::Read),
            ]),
        },
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([
                ("administration".into(), PermissionAccess::Read),
                ("metadata".into(), PermissionAccess::Read),
            ]),
        },
        // Incomplete pull-request token (`pull_requests: write` without `contents: read`) or
        // unrequested `contents: read` alone.
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([("pull_requests".into(), PermissionAccess::Write)]),
        },
        TokenMintRequest {
            installation_id: 77,
            repository_ids: vec![4242],
            permissions: BTreeMap::from([("contents".into(), PermissionAccess::Read)]),
        },
    ];

    for bad in &bad_requests {
        let err = mint_installation_token(&endpoint, app_id, &rsa_pkcs8, bad).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules, "{bad:?}");
    }
    assert_eq!(
        server.connection_count(),
        0,
        "invalid mint requests must be refused before opening any connection"
    );

    // 2. Positive control: narrow push token, PR token, and rule-check token succeed over verified
    //    TLS (including chunked responses) and send exact `repository_ids` and `permissions`.
    let push_req = TokenMintRequest::for_push(77, 4242);
    let push_tok = mint_installation_token(&endpoint, app_id, &rsa_pkcs8, &push_req).unwrap();
    assert_eq!(push_tok.token_bytes(), b"fake_minted_tok_001122334455");
    assert_eq!(push_tok.repository_id(), 4242);

    // Renewal threshold: 50 minutes old or within 10 minutes of `expires_at`.
    let issued_ts = Timestamp::parse_rfc3339("2026-12-15T11:00:00.000Z").unwrap();
    assert!(!push_tok.needs_renewal_at(Duration::from_secs(49 * 60), issued_ts));
    assert!(push_tok.needs_renewal_at(TOKEN_RENEWAL_AGE, issued_ts));
    let near_expiry = Timestamp::parse_rfc3339("2026-12-15T11:51:00.000Z").unwrap();
    assert!(push_tok.needs_renewal_at(Duration::from_secs(10), near_expiry));

    let pr_req = TokenMintRequest::for_pull_request(77, 4242);
    let _pr_tok = mint_installation_token(&endpoint, app_id, &rsa_pkcs8, &pr_req).unwrap();

    let rule_req = TokenMintRequest::for_rule_check(77, 4242);
    let _rule_tok = mint_installation_token(&endpoint, app_id, &rsa_pkcs8, &rule_req).unwrap();

    let recorded = server.take_requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        serde_json::from_slice::<Value>(&recorded[0].body).unwrap(),
        json!({"repository_ids": [4242], "permissions": {"contents": "write"}})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&recorded[1].body).unwrap(),
        json!({"repository_ids": [4242], "permissions": {"contents": "read", "pull_requests": "write"}})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&recorded[2].body).unwrap(),
        json!({"repository_ids": [4242], "permissions": {"administration": "read"}})
    );

    // PKCS#1 traditional RSA private keys (`BEGIN RSA PRIVATE KEY`, as GitHub downloads) also sign
    // verifiable RS256 JWTs.
    let jwt_pkcs1 = sign_app_jwt(app_id, &rsa_pkcs1, 1_765_800_000).unwrap();
    let header_str = format!(
        "Bearer {}",
        std::str::from_utf8(jwt_pkcs1.as_bytes()).unwrap()
    );
    verify_bearer_jwt(&header_str, &rsa_pkcs1, app_id);

    // 3. TLS verification controls: untrusted CA and wrong hostname must both fail before any HTTP
    //    request reaches the server.
    let (other_ca_pem, _, _) = generate_tls_cert(tmp.path(), "untrusted-ca", "api.github.test");
    let untrusted_ep = GitHubEndpoint::for_test(
        server.addr,
        "api.github.test",
        root_store_from_pem(&other_ca_pem),
    )
    .unwrap();
    let tls_err =
        mint_installation_token(&untrusted_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
    assert_eq!(tls_err.kind, RefusalKind::NetworkBlocked);
    assert!(
        server.take_requests().is_empty(),
        "no HTTP request or JWT may be sent over an untrusted TLS connection"
    );

    let wrong_host_ep = GitHubEndpoint::for_test(
        server.addr,
        "wrong-name.github.test",
        root_store_from_pem(&server.cert_pem),
    )
    .unwrap();
    let host_err =
        mint_installation_token(&wrong_host_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
    assert_eq!(host_err.kind, RefusalKind::NetworkBlocked);
    assert!(
        server.take_requests().is_empty(),
        "no HTTP request or JWT may be sent when TLS server name does not match certificate"
    );

    // 3b. Private-address refusal after DNS (`check_looked_up` / `resolve_and_check_host_for_tests`):
    //     when DNS resolves the GitHub API host to loopback (`127.0.0.1`) or RFC-1918 (`10.0.0.1`),
    //     Sandyard must refuse before opening any TCP connection.
    let before_conns = server.connection_count();
    for forbidden_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ] {
        let dns_ep = GitHubEndpoint::for_test_with_lookup(
            "api.github.test",
            server.addr.port(),
            root_store_from_pem(&server.cert_pem),
            vec![forbidden_ip],
        )
        .unwrap();
        let dns_err = mint_installation_token(&dns_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
        assert_eq!(dns_err.kind, RefusalKind::AddressRefused, "{forbidden_ip}");
    }
    assert_eq!(
        server.connection_count(),
        before_conns,
        "post-DNS private/loopback IP refusal must stop before opening any socket"
    );

    // 4. Server returning an empty token, `repository_selection: "all"`, missing `repositories`,
    //    multi-repository `repositories`, wrong `repositories[0].id`, wider `permissions`, or an
    //    HTTP redirect is refused fail-closed, revoking every non-empty token.
    let bad_replies = Arc::new(Mutex::new(VecDeque::from([
        // (a) Empty token -> refused immediately, no revocation call with empty bearer.
        CannedReply::json(
            201,
            &json!({
                "token": "",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "selected",
                "permissions": {"contents": "write"},
                "repositories": [{"id": 4242}]
            }),
        ),
        // (b) Multi-repository token -> refused + revoked.
        CannedReply::json(
            201,
            &json!({
                "token": "too_wide_tok",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "selected",
                "permissions": {"contents": "write"},
                "repositories": [{"id": 4242}, {"id": 9999}]
            }),
        ),
        CannedReply::empty(204),
        // (c) Wrong repository ID (`8888 != 4242`) -> refused + revoked.
        CannedReply::json(
            201,
            &json!({
                "token": "wrong_repo_id_tok",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "selected",
                "permissions": {"contents": "write"},
                "repositories": [{"id": 8888}]
            }),
        ),
        CannedReply::empty(204),
        // (d) `repository_selection: "all"` -> refused + revoked.
        CannedReply::json(
            201,
            &json!({
                "token": "all_selection_tok",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "all",
                "permissions": {"contents": "write"},
                "repositories": [{"id": 4242}]
            }),
        ),
        CannedReply::empty(204),
        // (e) Missing `repositories` field -> refused + revoked.
        CannedReply::json(
            201,
            &json!({
                "token": "missing_repos_tok",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "selected",
                "permissions": {"contents": "write"}
            }),
        ),
        CannedReply::empty(204),
        // (f) Wider permissions than requested -> refused + revoked.
        CannedReply::json(
            201,
            &json!({
                "token": "wider_perms_tok",
                "expires_at": "2026-12-15T12:00:00Z",
                "repository_selection": "selected",
                "permissions": {"contents": "write", "administration": "write", "workflows": "write"},
                "repositories": [{"id": 4242}]
            }),
        ),
        CannedReply::empty(204),
        // (g) HTTP 307 redirect -> refused (`NetworkBlocked`).
        CannedReply {
            status: 307,
            headers: vec![("Location".into(), "http://evil.invalid/steal".into())],
            body: Vec::new(),
            chunked: false,
        },
    ])));
    let bad_server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |_req| {
            bad_replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| CannedReply::empty(500))
        }),
    );
    let bad_ep = bad_server.trusted_endpoint("api.github.test");

    let empty_err = mint_installation_token(&bad_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
    assert_eq!(empty_err.kind, RefusalKind::MissingProtection);
    assert!(
        empty_err
            .message
            .contains("empty installation access token"),
        "{}",
        empty_err.message
    );
    assert_eq!(bad_server.take_requests().len(), 1);

    for expected_substr in [
        "covering 2 repositories",
        "unexpected repository ID",
        "repository_selection",
        "repositories",
        "permissions do not match",
    ] {
        let scope_err =
            mint_installation_token(&bad_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
        assert_eq!(
            scope_err.kind,
            RefusalKind::MissingProtection,
            "{expected_substr}: {scope_err}"
        );
        assert!(
            scope_err.message.contains(expected_substr),
            "expected `{expected_substr}` in `{}`",
            scope_err.message
        );
        let reqs = bad_server.take_requests();
        assert_eq!(
            reqs.len(),
            2,
            "mismatched token for `{expected_substr}` must be revoked immediately"
        );
        assert_eq!(reqs[1].method, "DELETE");
        assert_eq!(reqs[1].path, "/installation/token");
    }

    let redir_err = mint_installation_token(&bad_ep, app_id, &rsa_pkcs8, &push_req).unwrap_err();
    assert_eq!(redir_err.kind, RefusalKind::NetworkBlocked);
    assert!(redir_err.message.contains("redirect"));
}

#[test]
fn ssl_cert_file_and_ssl_cert_dir_env_vars_never_replace_system_tls_roots() {
    // Runs in a clean child execution of this test binary with `SSL_CERT_FILE` and `SSL_CERT_DIR`
    // pointing directly at a fake GitHub server's Root CA so we never mutate environment variables
    // in the multi-threaded test runner and never connect to real `api.github.com`.
    if std::env::var_os("SANDYARD_INNER_SSL_ENV_TEST").is_none() {
        let tmp = target_tempdir();
        let out = Command::new(std::env::current_exe().expect("current test binary"))
            .env("SANDYARD_INNER_SSL_ENV_TEST", "1")
            .env("TMPDIR", tmp.path())
            .args([
                "--exact",
                "ssl_cert_file_and_ssl_cert_dir_env_vars_never_replace_system_tls_roots",
                "--nocapture",
            ])
            .output()
            .expect("spawn child test process");
        assert!(
            out.status.success(),
            "child SSL_CERT_FILE/SSL_CERT_DIR check failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let tmp = target_tempdir();
    let rsa_pem = generate_throwaway_rsa_pem(false);
    let app_id = 31337u64;
    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |_req| {
            CannedReply::json(
                201,
                &json!({
                    "token": "should_never_be_issued",
                    "expires_at": "2026-12-15T12:00:00Z",
                    "repository_selection": "selected",
                    "permissions": {"contents": "write"},
                    "repositories": [{"id": 1, "name": "r"}]
                }),
            )
        }),
    );

    let ca_file = tmp.path().join("attacker-ca.pem");
    let ca_dir = tmp.path().join("attacker-ca-dir");
    fs::create_dir_all(&ca_dir).unwrap();
    fs::write(&ca_file, &server.cert_pem).unwrap();
    fs::write(ca_dir.join("ca.pem"), &server.cert_pem).unwrap();

    // If we are not yet in the second hop that received `SSL_CERT_FILE`/`SSL_CERT_DIR` at process
    // start, re-exec once with both variables set before the process starts (zero `unsafe` `set_var`).
    if std::env::var_os("SANDYARD_INNER_SSL_ENV_READY").is_none() {
        let out = Command::new(std::env::current_exe().expect("current test binary"))
            .env("SANDYARD_INNER_SSL_ENV_TEST", "1")
            .env("SANDYARD_INNER_SSL_ENV_READY", "1")
            .env("SSL_CERT_FILE", &ca_file)
            .env("SSL_CERT_DIR", &ca_dir)
            .env("SANDYARD_FAKE_GH_ADDR", server.addr.to_string())
            .args([
                "--exact",
                "ssl_cert_file_and_ssl_cert_dir_env_vars_never_replace_system_tls_roots",
                "--nocapture",
            ])
            .output()
            .expect("spawn child with SSL_CERT_FILE/SSL_CERT_DIR");
        assert!(
            out.status.success(),
            "SSL env test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            server.take_requests().is_empty(),
            "App JWT must never be transmitted when SSL_CERT_FILE points to an untrusted CA"
        );
        return;
    }

    let addr: SocketAddr = std::env::var("SANDYARD_FAKE_GH_ADDR")
        .unwrap()
        .parse()
        .unwrap();
    assert!(std::env::var_os("SSL_CERT_FILE").is_some());
    assert!(std::env::var_os("SSL_CERT_DIR").is_some());

    // `with_system_roots_for_test` loads its trust store via `GitHubEndpoint::github_com()`.
    // Even with `SSL_CERT_FILE` and `SSL_CERT_DIR` pointing at the fake server's CA, TLS handshake
    // MUST fail because Sandyard reads only the root-owned system CA bundle.
    let sys_ep = GitHubEndpoint::with_system_roots_for_test(addr, "api.github.test").unwrap();
    let req = TokenMintRequest::for_push(1, 1);
    let err = mint_installation_token(&sys_ep, app_id, &rsa_pem, &req).unwrap_err();
    assert_eq!(err.kind, RefusalKind::NetworkBlocked);
    assert!(
        err.message
            .contains("TLS verification of GitHub API failed"),
        "{}",
        err.message
    );
}

// ---------------------------------------------------------------------------
// 3. Branch Rule Check Tests (F76, including `current_user_can_bypass`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum FakeRuleScenario {
    AppNotInstalled,
    InstallationWrongAppId,
    InstallationMissingAppId,
    MintReturnsWideUnscopedToken,
    MetadataWrongFullName,
    MetadataIdDisagreesWithToken,
    NoRulesets,
    OnlyOtherBranchAndTagRulesets,
    SlashDefaultBranchWithSingleStarRuleset,
    OnlyAmbiguousIncludeRuleset,
    OnlyAmbiguousExcludeRuleset,
    RulesetDisabled,
    RulesetEvaluate,
    ActiveWithoutUpdateRestriction,
    ActiveRulesetButBranchRulesEmpty,
    BranchRulesUpdateMissingRulesetIdAlongsideKnown,
    BranchRulesUpdateMissingRulesetIdAlone,
    ExtraBranchRuleIsInactive,
    DuplicateRulesetIdAcrossPages,
    RulesetFetchHttp500,
    RulesetIdMismatch,
    EndlessPagination,
    CrossOriginLinkHeader,
    WrongRepositoryIdInLinkHeader,
    BypassMissingField,
    BypassNullField,
    BypassNonStringField,
    BypassUnexpectedString,
    BypassAlways,
    BypassPullRequestsOnly,
    BypassExempt,
    RepoNeverButOrgRulesetCanBypass,
    AmbiguousBareIncludeBypassAlways,
    AmbiguousBracketIncludeBypassAlways,
    AmbiguousExcludeOnAllIncludeBypassAlways,
    BranchRulesNamesExtraBypassableRuleset,
    PaginatedViaLinkHeader,
    PaginatedViaRepositoryIdLinkHeader,
    RepoAndOrgBothNeverAllowed,
}

#[test]
fn rule_check_uses_narrow_admin_read_token_and_verifies_every_f76_and_bypass_case() {
    let tmp = target_tempdir();
    let paths = SandyardPaths::with_base(tmp.path().join("rule-paths").as_path());
    let rsa_pem = generate_throwaway_rsa_pem(true);
    let app_id = 55123u64;
    sandyard::upgrade::require(&paths).unwrap();
    store_app_for_test(&paths, app_id, Some(&rsa_pem), None, &[]).unwrap();

    let scenario = Arc::new(Mutex::new(FakeRuleScenario::AppNotInstalled));
    let scenario_srv = Arc::clone(&scenario);
    let rsa_srv = rsa_pem.clone();
    let revoked_count = Arc::new(AtomicUsize::new(0));
    let revoked_srv = Arc::clone(&revoked_count);

    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |req| {
            let mode = *scenario_srv.lock().unwrap();
            let auth = req.authorization.as_deref().expect("Authorization header");

            if req.method == "GET" && req.path == "/repos/atlas-shipyard/throwaway/installation" {
                verify_bearer_jwt(auth, &rsa_srv, app_id);
                return match mode {
                    FakeRuleScenario::AppNotInstalled => {
                        CannedReply::json(404, &json!({"message": "Not Found"}))
                    }
                    FakeRuleScenario::InstallationWrongAppId => {
                        CannedReply::json(200, &json!({"id": 313, "app_id": app_id + 1}))
                    }
                    FakeRuleScenario::InstallationMissingAppId => {
                        CannedReply::json(200, &json!({"id": 313}))
                    }
                    _ => CannedReply::json(200, &json!({"id": 313, "app_id": app_id})),
                };
            }

            if req.method == "POST" && req.path == "/app/installations/313/access_tokens" {
                verify_bearer_jwt(auth, &rsa_srv, app_id);
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                // Must request ONLY `administration: read` and ONLY this one repository!
                assert_eq!(body["permissions"], json!({"administration": "read"}));
                let single_repo = body["repositories"] == json!(["throwaway"])
                    || body["repository_ids"] == json!([8801]);
                assert!(single_repo, "unexpected repo scope in mint body: {body}");
                if matches!(mode, FakeRuleScenario::MintReturnsWideUnscopedToken) {
                    return CannedReply::json(
                        201,
                        &json!({
                            "token": "rogue_wide_tok_9911",
                            "expires_at": "2026-12-15T12:00:00Z",
                            "permissions": {
                                "administration": "write",
                                "contents": "write",
                                "workflows": "write"
                            },
                            "repository_selection": "all"
                        }),
                    );
                }
                return CannedReply::json(
                    201,
                    &json!({
                        "token": "short_lived_admin_read_tok_9911",
                        "expires_at": "2026-12-15T12:00:00Z",
                        "repository_selection": "selected",
                        "permissions": {"administration": "read", "metadata": "read"},
                        "repositories": [{"id": 8801, "name": "throwaway"}]
                    }),
                );
            }

            if req.method == "DELETE" && req.path == "/installation/token" {
                assert!(
                    auth == "Bearer short_lived_admin_read_tok_9911"
                        || auth == "Bearer rogue_wide_tok_9911"
                );
                revoked_srv.fetch_add(1, Ordering::SeqCst);
                return CannedReply::empty(204);
            }

            // Every repository/ruleset endpoint must authenticate with the short-lived
            // `administration: read` installation token, never the App JWT.
            assert_eq!(auth, "Bearer short_lived_admin_read_tok_9911");

            if req.method == "GET" && req.path == "/repos/atlas-shipyard/throwaway" {
                let (meta_id, full_name, default_branch) = match mode {
                    FakeRuleScenario::MetadataWrongFullName => {
                        (8801u64, "other-org/other-repo", "main")
                    }
                    FakeRuleScenario::MetadataIdDisagreesWithToken => {
                        (9999u64, "atlas-shipyard/throwaway", "main")
                    }
                    FakeRuleScenario::SlashDefaultBranchWithSingleStarRuleset => {
                        (8801u64, "atlas-shipyard/throwaway", "release/main")
                    }
                    _ => (8801u64, "atlas-shipyard/throwaway", "main"),
                };
                return CannedReply::json(
                    200,
                    &json!({
                        "id": meta_id,
                        "full_name": full_name,
                        "default_branch": default_branch,
                        "fork": false
                    }),
                );
            }

            if req.method == "GET"
                && (req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets?includes_parents=true")
                    || req.path.starts_with("/repositories/8801/rulesets")
                    || req.path.starts_with("/repositories/9999/rulesets"))
            {
                return match mode {
                    FakeRuleScenario::NoRulesets => CannedReply::json(200, &json!([])),
                    FakeRuleScenario::OnlyOtherBranchAndTagRulesets => CannedReply::json(
                        200,
                        &json!([
                            {"id": 10, "target": "tag"},
                            {"id": 11, "target": "branch"}
                        ]),
                    ),
                    FakeRuleScenario::SlashDefaultBranchWithSingleStarRuleset => {
                        CannedReply::json(200, &json!([{"id": 12, "target": "branch"}]))
                    }
                    FakeRuleScenario::EndlessPagination => {
                        let page_num: usize = req
                            .path
                            .rsplit("page=")
                            .next()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(1);
                        let next_page = page_num + 1;
                        let mut reply = CannedReply::json(
                            200,
                            &json!([{"id": 1000 + page_num as u64, "target": "tag"}]),
                        );
                        reply.headers.push((
                            "Link".into(),
                            format!(
                                "<https://api.github.test/repos/atlas-shipyard/throwaway/rulesets?includes_parents=true&per_page=100&page={next_page}>; rel=\"next\""
                            ),
                        ));
                        reply
                    }
                    FakeRuleScenario::DuplicateRulesetIdAcrossPages => {
                        if req.path.ends_with("&page=1") {
                            let mut reply =
                                CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]));
                            reply.headers.push((
                                "Link".into(),
                                "<https://api.github.test/repos/atlas-shipyard/throwaway/rulesets?includes_parents=true&per_page=100&page=2>; rel=\"next\"".into(),
                            ));
                            reply
                        } else {
                            CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]))
                        }
                    }
                    FakeRuleScenario::CrossOriginLinkHeader => {
                        if req.path.ends_with("&page=1") {
                            let mut reply =
                                CannedReply::json(200, &json!([{"id": 10, "target": "tag"}]));
                            reply.headers.push((
                                "Link".into(),
                                "<https://evil.example/repos/atlas-shipyard/throwaway/rulesets?includes_parents=true&per_page=100&page=2>; rel=\"next\"".into(),
                            ));
                            reply
                        } else {
                            CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]))
                        }
                    }
                    FakeRuleScenario::WrongRepositoryIdInLinkHeader => {
                        if req.path.ends_with("&page=1") {
                            let mut reply =
                                CannedReply::json(200, &json!([{"id": 10, "target": "tag"}]));
                            reply.headers.push((
                                "Link".into(),
                                "<https://api.github.test/repositories/9999/rulesets?includes_parents=true&per_page=100&page=2>; rel=\"next\"".into(),
                            ));
                            reply
                        } else {
                            CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]))
                        }
                    }
                    FakeRuleScenario::PaginatedViaLinkHeader => {
                        if req.path.ends_with("&page=1") {
                            let mut reply =
                                CannedReply::json(200, &json!([{"id": 10, "target": "tag"}]));
                            reply.headers.push((
                                "Link".into(),
                                "<https://api.github.test/repos/atlas-shipyard/throwaway/rulesets?includes_parents=true&per_page=100&page=2>; rel=\"next\"".into(),
                            ));
                            reply
                        } else {
                            CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]))
                        }
                    }
                    FakeRuleScenario::PaginatedViaRepositoryIdLinkHeader => {
                        if req.path.starts_with("/repos/") && req.path.ends_with("&page=1") {
                            let mut reply =
                                CannedReply::json(200, &json!([{"id": 10, "target": "tag"}]));
                            reply.headers.push((
                                "Link".into(),
                                "<https://api.github.test/repositories/8801/rulesets?includes_parents=true&per_page=100&page=2>; rel=\"next\"".into(),
                            ));
                            reply
                        } else {
                            CannedReply::json(200, &json!([{"id": 42, "target": "branch"}]))
                        }
                    }
                    FakeRuleScenario::RepoNeverButOrgRulesetCanBypass
                    | FakeRuleScenario::RepoAndOrgBothNeverAllowed => CannedReply::json(
                        200,
                        &json!([
                            {"id": 42, "target": "branch"},
                            {"id": 77, "target": "branch"}
                        ]),
                    ),
                    FakeRuleScenario::AmbiguousBareIncludeBypassAlways
                    | FakeRuleScenario::AmbiguousBracketIncludeBypassAlways
                    | FakeRuleScenario::AmbiguousExcludeOnAllIncludeBypassAlways => {
                        CannedReply::json(
                            200,
                            &json!([
                                {"id": 42, "target": "branch"},
                                {"id": 78, "target": "branch"}
                            ]),
                        )
                    }
                    _ => CannedReply::json(200, &json!([{"id": 42, "target": "branch"}])),
                };
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/11")
            {
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 11,
                        "name": "release-only",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": "never",
                        "conditions": {"ref_name": {"include": ["refs/heads/release/*"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/12")
            {
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 12,
                        "name": "top-level-branches-only",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": "never",
                        "conditions": {"ref_name": {"include": ["refs/heads/*"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/77")
            {
                let org_bypass = match mode {
                    FakeRuleScenario::RepoNeverButOrgRulesetCanBypass => "pull_requests_only",
                    FakeRuleScenario::RepoAndOrgBothNeverAllowed => "never",
                    _ => unreachable!(),
                };
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 77,
                        "name": "org-protect-defaults",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": org_bypass,
                        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/78")
            {
                let ref_name = match mode {
                    FakeRuleScenario::AmbiguousBareIncludeBypassAlways => {
                        json!({"include": ["main"], "exclude": []})
                    }
                    FakeRuleScenario::AmbiguousBracketIncludeBypassAlways => {
                        json!({"include": ["refs/heads/[m]ain"], "exclude": []})
                    }
                    FakeRuleScenario::AmbiguousExcludeOnAllIncludeBypassAlways => {
                        json!({"include": ["~ALL"], "exclude": ["refs/heads/[x]"]})
                    }
                    _ => unreachable!(),
                };
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 78,
                        "name": "ambiguous-org-rule",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": "always",
                        "conditions": {"ref_name": ref_name},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/88")
            {
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 88,
                        "name": "extra-branch-rule",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": "always",
                        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/89")
            {
                return CannedReply::json(
                    200,
                    &json!({
                        "id": 89,
                        "name": "stale-evaluate-rule",
                        "target": "branch",
                        "enforcement": "evaluate",
                        "current_user_can_bypass": "never",
                        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                );
            }

            if req.method == "GET"
                && req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rulesets/42")
            {
                if matches!(mode, FakeRuleScenario::RulesetFetchHttp500) {
                    return CannedReply::json(500, &json!({"message": "Backend unavailable"}));
                }
                let returned_id = if matches!(mode, FakeRuleScenario::RulesetIdMismatch) {
                    999u64
                } else {
                    42u64
                };
                let (enforcement, rules) = match mode {
                    FakeRuleScenario::RulesetDisabled => ("disabled", json!([{"type": "update"}])),
                    FakeRuleScenario::RulesetEvaluate => ("evaluate", json!([{"type": "update"}])),
                    FakeRuleScenario::ActiveWithoutUpdateRestriction => (
                        "active",
                        json!([{"type": "deletion"}, {"type": "non_fast_forward"}]),
                    ),
                    _ => ("active", json!([{"type": "deletion"}, {"type": "update"}])),
                };
                let ref_name = match mode {
                    FakeRuleScenario::OnlyAmbiguousIncludeRuleset => {
                        json!({"include": ["refs/heads/[m]ain"], "exclude": []})
                    }
                    FakeRuleScenario::OnlyAmbiguousExcludeRuleset => {
                        json!({"include": ["~ALL"], "exclude": ["refs/heads/[x]"]})
                    }
                    _ => json!({"include": ["~DEFAULT_BRANCH"], "exclude": []}),
                };
                let mut obj = json!({
                    "id": returned_id,
                    "name": "protect-main",
                    "target": "branch",
                    "enforcement": enforcement,
                    "conditions": {"ref_name": ref_name},
                    "rules": rules
                });
                match mode {
                    FakeRuleScenario::BypassMissingField => {}
                    FakeRuleScenario::BypassNullField => {
                        obj["current_user_can_bypass"] = Value::Null;
                    }
                    FakeRuleScenario::BypassNonStringField => {
                        obj["current_user_can_bypass"] = json!(true);
                    }
                    FakeRuleScenario::BypassUnexpectedString => {
                        obj["current_user_can_bypass"] = json!("sometimes");
                    }
                    FakeRuleScenario::BypassAlways => {
                        obj["current_user_can_bypass"] = json!("always");
                    }
                    FakeRuleScenario::BypassPullRequestsOnly => {
                        obj["current_user_can_bypass"] = json!("pull_requests_only");
                    }
                    FakeRuleScenario::BypassExempt => {
                        obj["current_user_can_bypass"] = json!("exempt");
                    }
                    _ => {
                        obj["current_user_can_bypass"] = json!("never");
                    }
                }
                return CannedReply::json(200, &obj);
            }

            if req.method == "GET"
                && (req
                    .path
                    .starts_with("/repos/atlas-shipyard/throwaway/rules/branches/main")
                    || req
                        .path
                        .starts_with("/repositories/8801/rules/branches/main"))
            {
                if matches!(mode, FakeRuleScenario::ActiveRulesetButBranchRulesEmpty) {
                    return CannedReply::json(
                        200,
                        &json!([{"type": "deletion", "ruleset_id": 42}]),
                    );
                }
                if matches!(
                    mode,
                    FakeRuleScenario::BranchRulesUpdateMissingRulesetIdAlongsideKnown
                ) {
                    return CannedReply::json(
                        200,
                        &json!([
                            {"type": "update", "ruleset_id": 42},
                            {"type": "update"}
                        ]),
                    );
                }
                if matches!(
                    mode,
                    FakeRuleScenario::BranchRulesUpdateMissingRulesetIdAlone
                ) {
                    return CannedReply::json(200, &json!([{"type": "update"}]));
                }
                if matches!(mode, FakeRuleScenario::ExtraBranchRuleIsInactive) {
                    return CannedReply::json(
                        200,
                        &json!([
                            {"type": "update", "ruleset_id": 42},
                            {"type": "update", "ruleset_id": 89}
                        ]),
                    );
                }
                if matches!(
                    mode,
                    FakeRuleScenario::BranchRulesNamesExtraBypassableRuleset
                ) {
                    return CannedReply::json(
                        200,
                        &json!([
                            {"type": "update", "ruleset_id": 42},
                            {"type": "update", "ruleset_id": 88}
                        ]),
                    );
                }
                if matches!(mode, FakeRuleScenario::PaginatedViaRepositoryIdLinkHeader)
                    && req.path.starts_with("/repos/")
                {
                    let mut reply =
                        CannedReply::json(200, &json!([{"type": "deletion", "ruleset_id": 42}]));
                    reply.headers.push((
                        "Link".into(),
                        "<https://api.github.test/repositories/8801/rules/branches/main?per_page=100&page=2>; rel=\"next\"".into(),
                    ));
                    return reply;
                }
                return CannedReply::json(
                    200,
                    &json!([
                        {"type": "deletion", "ruleset_id": 42},
                        {"type": "update", "ruleset_id": 42}
                    ]),
                );
            }

            panic!(
                "unexpected fake GitHub request: {} {}",
                req.method, req.path
            );
        }),
    );

    let endpoint = server.trusted_endpoint("api.github.test");

    // Case 1a: App not installed -> MissingProtection.
    *scenario.lock().unwrap() = FakeRuleScenario::AppNotInstalled;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(err.message.contains("not installed"), "{}", err.message);

    // Case 1b: Installation `app_id` does not match or is omitted -> MissingProtection.
    for bad_inst in [
        FakeRuleScenario::InstallationWrongAppId,
        FakeRuleScenario::InstallationMissingAppId,
    ] {
        *scenario.lock().unwrap() = bad_inst;
        let err =
            check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
                .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            err.message.contains("does not match the configured App ID"),
            "{}",
            err.message
        );
    }
    assert_eq!(revoked_count.load(Ordering::SeqCst), 0);

    // Case 1c: Mint response returns wide permissions + `repository_selection: all`
    // and no `repositories` -> refused immediately at the mint and revoked!
    *scenario.lock().unwrap() = FakeRuleScenario::MintReturnsWideUnscopedToken;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message.contains("repository_selection"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), 1);

    // Case 1d: Repository metadata `full_name` mismatch -> refused + discovery token revoked.
    *scenario.lock().unwrap() = FakeRuleScenario::MetadataWrongFullName;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("repository metadata that did not match"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), 2);

    // Case 1e: Repository metadata `id` disagrees with minted token's `repository_id` -> refused + revoked.
    *scenario.lock().unwrap() = FakeRuleScenario::MetadataIdDisagreesWithToken;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("disagreed with the installation token's repository ID"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), 3);

    // Case 2a: No ruleset at all -> MissingProtection ("No branch ruleset protects..."),
    // both discovery and ID-scoped tokens revoked.
    let mut prev_revoked = revoked_count.load(Ordering::SeqCst);
    *scenario.lock().unwrap() = FakeRuleScenario::NoRulesets;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("No branch ruleset protects the default branch `main`"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 2b: Only a tag ruleset and a branch ruleset for `release/*` -> `main` still unprotected.
    *scenario.lock().unwrap() = FakeRuleScenario::OnlyOtherBranchAndTagRulesets;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("No branch ruleset protects the default branch `main`"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 2c (`FNM_PATHNAME`): Default branch `release/main` is NOT matched by `refs/heads/*`
    // because `*` does not cross `/`.
    *scenario.lock().unwrap() = FakeRuleScenario::SlashDefaultBranchWithSingleStarRuleset;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("No branch ruleset protects the default branch `release/main`"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 2d: Ambiguous `include` or `exclude` ref patterns (`refs/heads/[m]ain` or `~ALL` with
    // `exclude: ["refs/heads/[x]"]`) never count as provable branch protection on their own.
    for unprovable in [
        FakeRuleScenario::OnlyAmbiguousIncludeRuleset,
        FakeRuleScenario::OnlyAmbiguousExcludeRuleset,
    ] {
        *scenario.lock().unwrap() = unprovable;
        let err =
            check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
                .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            err.message
                .contains("No branch ruleset protects the default branch `main`"),
            "{}",
            err.message
        );
        assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
        prev_revoked += 2;
    }

    // Case 3a: Ruleset targets `main`, but is `disabled` -> MissingProtection naming `not active` and `disabled`.
    *scenario.lock().unwrap() = FakeRuleScenario::RulesetDisabled;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message.contains("is not active") && err.message.contains("disabled"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 3b: Ruleset targets `main`, but is `evaluate` -> MissingProtection naming `not active` and `evaluate`.
    *scenario.lock().unwrap() = FakeRuleScenario::RulesetEvaluate;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message.contains("is not active") && err.message.contains("evaluate"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 4a: Active ruleset targets `main`, but lacks `Restrict updates` -> MissingProtection.
    *scenario.lock().unwrap() = FakeRuleScenario::ActiveWithoutUpdateRestriction;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message.contains("does not restrict updates"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 4b: Ruleset detail claims `update`, but GitHub's `/rules/branches/main` endpoint reports
    // no active `update` rule in force -> cross-check refuses with MissingProtection!
    *scenario.lock().unwrap() = FakeRuleScenario::ActiveRulesetButBranchRulesEmpty;
    let err =
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        err.message
            .contains("no active `Restrict updates` rule in force"),
        "{}",
        err.message
    );
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
    prev_revoked += 2;

    // Case 4c: Error, missing `ruleset_id` on `/rules/branches/main`, inactive extra ruleset on
    // `/rules/branches/main`, duplicate ruleset IDs across pages, mismatched ruleset ID, unbounded
    // pagination, off-origin `Link` header, and wrong `/repositories/{id}/...` ID in `Link` header
    // all refuse fail-closed with their specific reasons and revoke the read tokens.
    for (bad_case, expected_substr) in [
        (
            FakeRuleScenario::BranchRulesUpdateMissingRulesetIdAlongsideKnown,
            "without a valid `ruleset_id`",
        ),
        (
            FakeRuleScenario::BranchRulesUpdateMissingRulesetIdAlone,
            "without a valid `ruleset_id`",
        ),
        (
            FakeRuleScenario::ExtraBranchRuleIsInactive,
            "is not an active update-restricting ruleset",
        ),
        (
            FakeRuleScenario::DuplicateRulesetIdAcrossPages,
            "duplicate ruleset ID 42",
        ),
        (FakeRuleScenario::RulesetFetchHttp500, "HTTP 500"),
        (FakeRuleScenario::RulesetIdMismatch, "mismatched ID"),
        (
            FakeRuleScenario::EndlessPagination,
            "pagination that could not finish",
        ),
        (
            FakeRuleScenario::CrossOriginLinkHeader,
            "pointed to a different host",
        ),
        (
            FakeRuleScenario::WrongRepositoryIdInLinkHeader,
            "pointed outside the expected API path",
        ),
    ] {
        *scenario.lock().unwrap() = bad_case;
        let err =
            check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
                .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            err.message.contains(expected_substr),
            "expected `{expected_substr}` in `{}`",
            err.message
        );
        assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
        prev_revoked += 2;
    }

    // Case 5: Every non-`"never"` `current_user_can_bypass` answer (`"always"`,
    // `"pull_requests_only"`, `"exempt"`, missing field, `null`, non-string JSON, odd string,
    // organization ruleset able to bypass while repository ruleset says `"never"`, ambiguous-glob
    // ruleset able to bypass even when `/rules/branches/main` names only the `"never"` ruleset, or
    // extra `ruleset_id` on `/rules/branches/main` able to bypass) refuses fail-closed with its
    // reason and revokes the short-lived `administration: read` tokens.
    for (bypass_case, expected_substr) in [
        (
            FakeRuleScenario::BypassMissingField,
            "omitted `current_user_can_bypass`",
        ),
        (
            FakeRuleScenario::BypassNullField,
            "omitted `current_user_can_bypass`",
        ),
        (
            FakeRuleScenario::BypassNonStringField,
            "non-string `current_user_can_bypass`",
        ),
        (
            FakeRuleScenario::BypassUnexpectedString,
            "unexpected `current_user_can_bypass` value `sometimes`",
        ),
        (
            FakeRuleScenario::BypassAlways,
            "`current_user_can_bypass` is `always`, expected `never`",
        ),
        (
            FakeRuleScenario::BypassPullRequestsOnly,
            "`current_user_can_bypass` is `pull_requests_only`, expected `never`",
        ),
        (
            FakeRuleScenario::BypassExempt,
            "`current_user_can_bypass` is `exempt`, expected `never`",
        ),
        (
            FakeRuleScenario::RepoNeverButOrgRulesetCanBypass,
            "`org-protect-defaults` (id 77) on `main` (`current_user_can_bypass` is `pull_requests_only`",
        ),
        (
            FakeRuleScenario::AmbiguousBareIncludeBypassAlways,
            "`ambiguous-org-rule` (id 78) on `main` (`current_user_can_bypass` is `always`",
        ),
        (
            FakeRuleScenario::AmbiguousBracketIncludeBypassAlways,
            "`ambiguous-org-rule` (id 78) on `main` (`current_user_can_bypass` is `always`",
        ),
        (
            FakeRuleScenario::AmbiguousExcludeOnAllIncludeBypassAlways,
            "`ambiguous-org-rule` (id 78) on `main` (`current_user_can_bypass` is `always`",
        ),
        (
            FakeRuleScenario::BranchRulesNamesExtraBypassableRuleset,
            "`extra-branch-rule` (id 88) on `main` (`current_user_can_bypass` is `always`",
        ),
    ] {
        *scenario.lock().unwrap() = bypass_case;
        let err =
            check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
                .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            err.message.contains(expected_substr),
            "expected `{expected_substr}` in `{}`",
            err.message
        );
        assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
        prev_revoked += 2;
    }

    // Case 6a: Paginated rulesets where page 1 has fewer than 100 items and advertises page 2 via
    // `Link: <...>; rel="next"` (both `/repos/{owner}/{repo}/...` and GitHub's
    // `/repositories/{repository_id}/...` form), and page 2's active update-restricting ruleset
    // reports `current_user_can_bypass: "never"` -> succeeds and revokes the read tokens!
    for paginated_ok in [
        FakeRuleScenario::PaginatedViaLinkHeader,
        FakeRuleScenario::PaginatedViaRepositoryIdLinkHeader,
    ] {
        *scenario.lock().unwrap() = paginated_ok;
        check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
            .expect(
                "active update-restricting ruleset with `current_user_can_bypass: never` must pass",
            );
        assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
        prev_revoked += 2;
    }

    // Case 6b: Both repository ruleset (id 42) and organization ruleset (id 77, via
    // `includes_parents=true`) restrict updates on `main` and BOTH report
    // `current_user_can_bypass: "never"` -> succeeds and revokes the read tokens!
    *scenario.lock().unwrap() = FakeRuleScenario::RepoAndOrgBothNeverAllowed;
    check_rule_for_app_against(&paths, app_id, "atlas-shipyard/throwaway", None, &endpoint)
        .expect("repository + organization rulesets both reporting `never` must pass");
    assert_eq!(revoked_count.load(Ordering::SeqCst), prev_revoked + 2);
}

// ---------------------------------------------------------------------------
// 4. Workflow Trigger Warnings (F77), End-to-End `push on`, and `push off`
// ---------------------------------------------------------------------------

#[test]
fn push_on_emits_f77_workflow_warnings_and_push_off_manages_project_and_yard_state() {
    let tmp = target_tempdir();
    let paths = SandyardPaths::with_base(tmp.path().join("wf-paths").as_path());
    sandyard::upgrade::require(&paths).unwrap();
    let repo_dir = init_git_project(
        tmp.path(),
        Some("https://github.com/atlas-shipyard/throwaway.git"),
    );

    let rsa_pem = generate_throwaway_rsa_pem(false);
    let key_path = tmp.path().join("app-key.pem");
    fs::write(&key_path, &rsa_pem).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();

    let bypass_mode = Arc::new(Mutex::new("always"));
    let bypass_srv = Arc::clone(&bypass_mode);
    let discovery_mints = Arc::new(AtomicUsize::new(0));
    let discovery_srv = Arc::clone(&discovery_mints);
    let id_mints = Arc::new(AtomicUsize::new(0));
    let id_srv = Arc::clone(&id_mints);

    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/repos/atlas-shipyard/throwaway/installation") => {
                CannedReply::json(200, &json!({"id": 91, "app_id": 777}))
            }
            ("POST", "/app/installations/91/access_tokens") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["permissions"], json!({"administration": "read"}));
                if body.get("repositories").is_some() {
                    discovery_srv.fetch_add(1, Ordering::SeqCst);
                } else if body["repository_ids"] == json!([5001]) {
                    id_srv.fetch_add(1, Ordering::SeqCst);
                } else {
                    panic!("unexpected token mint body: {body}");
                }
                CannedReply::json(
                    201,
                    &json!({
                        "token": "wf_admin_tok_1",
                        "expires_at": "2026-12-15T12:00:00Z",
                        "repository_selection": "selected",
                        "permissions": {"administration": "read"},
                        "repositories": [{"id": 5001, "name": "throwaway"}]
                    }),
                )
            }
            ("DELETE", "/installation/token") => CannedReply::empty(204),
            ("GET", "/repos/atlas-shipyard/throwaway") => CannedReply::json(
                200,
                &json!({
                    "id": 5001,
                    "full_name": "atlas-shipyard/throwaway",
                    "default_branch": "main"
                }),
            ),
            ("GET", p) if p.starts_with("/repos/atlas-shipyard/throwaway/rulesets?") => {
                CannedReply::json(200, &json!([{"id": 1, "target": "branch"}]))
            }
            ("GET", p) if p.starts_with("/repos/atlas-shipyard/throwaway/rulesets/1") => {
                let bypass = *bypass_srv.lock().unwrap();
                CannedReply::json(
                    200,
                    &json!({
                        "id": 1,
                        "name": "main-lock",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": bypass,
                        "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                )
            }
            ("GET", p) if p.starts_with("/repos/atlas-shipyard/throwaway/rules/branches/main") => {
                CannedReply::json(200, &json!([{"type": "update", "ruleset_id": 1}]))
            }
            _ => panic!("unexpected request: {} {}", req.method, req.path),
        }),
    );
    let endpoint = server.trusted_endpoint("api.github.test");

    // 1. Positive warning + bypass-refusal case: workflow running on every `push` and
    //    `pull_request` prints the F77 warning, while `current_user_can_bypass: "always"` causes
    //    `run_push_on_with` to refuse with `MissingProtection` without storing the App key or
    //    enabling pushing.
    let wf_dir = repo_dir.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  push:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();

    let mut stderr = Vec::new();
    let mut prompt_in = Cursor::new(format!("777\n{}\n", key_path.display()).into_bytes());
    let res = run_push_on_with(
        &paths,
        None,
        None,
        false,
        Some(&repo_dir),
        None,
        Path::new(SYSTEM_CREDS),
        &endpoint,
        true,
        &mut prompt_in,
        &mut Vec::new(),
        &mut stderr,
    );
    let err = res.unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(err.message.contains("always"), "{}", err.message);
    let stderr_text = String::from_utf8(stderr).unwrap();
    assert!(
        stderr_text.contains("sandyard: warning: workflow `.github/workflows/ci.yml`")
            && stderr_text.contains("agent/**"),
        "expected F77 warning, got: {stderr_text}"
    );

    // 1b. Flow mappings, multi-line flow forms, YAML anchors, partial agent branch globs,
    //     single-yard `branches-ignore`, and double-quoted backslash escapes in `.github/workflows/`
    //     must all emit F77 warnings.
    for warn_wf in [
        "name: Flow\non: {push: {}, pull_request: {}}\njobs:\n  t:\n    runs-on: ubuntu-24.04\n",
        "name: MultiFlow\non: {\n  push: {},\n  pull_request: {}\n}\njobs: {}\n",
        "name: Anchored\non: &t\n  push:\n    branches: [main]\njobs: {}\n",
        "name: Feat\non:\n  push:\n    branches: ['agent/*/feat-*']\njobs: {}\n",
        "name: Rel\non:\n  push:\n    branches: ['agent/**/release']\njobs: {}\n",
        "name: Fix\non:\n  push:\n    branches: ['*/*/fix-*']\njobs: {}\n",
        "name: Hotfix\non:\n  push:\n    branches: ['**/hotfix']\njobs: {}\n",
        "name: OneYard\non:\n  push:\n    branches: ['agent/yard-2/**']\njobs: {}\n",
        "name: IgnoreOneYard\non:\n  push:\n    branches-ignore: ['agent/yard-1/**']\njobs: {}\n",
        "name: Escaped\non:\n  push:\n    branches: [\"agent/\\x2a\\x2a\"]\njobs: {}\n",
        "name: EscapedPrefix\non:\n  push:\n    branches: [\"\\x61gent/**\"]\njobs: {}\n",
    ] {
        fs::write(wf_dir.join("ci.yml"), warn_wf).unwrap();
        let warnings = check_project_workflows(&repo_dir).unwrap();
        assert_eq!(warnings.len(), 1, "expected warning for:\n{warn_wf}");
        assert!(warnings[0].contains("ci.yml"), "{}", warnings[0]);
    }

    // Because `run_push_on_with` refused when the App could bypass the ruleset, neither the App
    // credentials nor any yard push target may be stored on disk.
    let project_id = identify_project(&repo_dir).unwrap();
    let yard_a = YardId::new("claude-1").unwrap();
    assert!(load_scoped_app_record(&paths, 777).unwrap().is_none());
    assert_eq!(target_for(&paths, &project_id, &yard_a).unwrap(), None);

    // Symlinked workflow file inside `.github/workflows` is refused (`UnsafeFolder`) rather than
    // followed.
    let outside_wf = tmp.path().join("outside.yml");
    fs::write(&outside_wf, "on: push\n").unwrap();
    symlink(&outside_wf, wf_dir.join("linked.yml")).unwrap();
    assert_eq!(
        check_project_workflows(&repo_dir).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(wf_dir.join("linked.yml")).unwrap();

    // 2. End-to-end success case: workflow restricted to `branches: [main]` produces zero warnings,
    //    and `current_user_can_bypass: "never"` lets `run_push_on_with` succeed, store the App key
    //    in `0600` `secrets/`, and enable pushing for the project!
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\n  workflow_dispatch:\n",
    )
    .unwrap();
    assert!(check_project_workflows(&repo_dir).unwrap().is_empty());
    *bypass_mode.lock().unwrap() = "never";

    let mut clean_stdout = Vec::new();
    let mut clean_stderr = Vec::new();
    let mut empty_in = Cursor::new(Vec::<u8>::new());
    run_push_on_with(
        &paths,
        Some("777"),
        Some(&key_path),
        false,
        Some(&repo_dir),
        None,
        Path::new(SYSTEM_CREDS),
        &endpoint,
        false,
        &mut empty_in,
        &mut clean_stdout,
        &mut clean_stderr,
    )
    .expect("push on must succeed when ruleset restricts updates and bypass is `never`");
    let clean_out = String::from_utf8(clean_stdout).unwrap();
    assert_eq!(
        clean_out.trim(),
        "Pushing on: atlas-shipyard/throwaway. A running yard that was started without pushing, for another repository or App, or before `push off` or `push revoke`, needs a new start.",
        "{clean_out:?}"
    );
    let clean_text = String::from_utf8(clean_stderr).unwrap();
    assert!(
        !clean_text.contains("sandyard: warning:"),
        "unexpected warning on main-only workflow: {clean_text}"
    );

    let stored_key = load_app_key(&paths, 777, Path::new(SYSTEM_CREDS)).expect("stored App key");
    assert_eq!(stored_key.as_bytes(), rsa_pem.as_slice());

    // 3. Create two real yard entries (`yard-1` and `yard-2`) and verify pushing is enabled for
    //    both, that a subsequent `check_rule_against` (step 4 of yard start) reuses the stored
    //    numeric `repository_id` without minting another name-scoped discovery token, that
    //    interactive `push on` pressing Enter twice reuses the stored App ID and key, and that
    //    per-yard and project-wide `sandyard push off` work via CLI while keeping the shared key.
    let (layout_1, lock_1) = acquire_yard(
        &paths,
        &project_id,
        None,
        Some(&YardId::new("yard-1").unwrap()),
    )
    .unwrap();
    let stage_1 = layout_1.staging_dir.as_ref().unwrap();
    fs::rename(stage_1, &layout_1.yard_dir).unwrap();
    drop(lock_1);
    locks::wait_until_lock_free(&layout_1.yard_dir.join(".lock"));

    let (layout_2, lock_2) = acquire_yard(
        &paths,
        &project_id,
        None,
        Some(&YardId::new("yard-2").unwrap()),
    )
    .unwrap();
    let stage_2 = layout_2.staging_dir.as_ref().unwrap();
    fs::rename(stage_2, &layout_2.yard_dir).unwrap();
    drop(lock_2);
    locks::wait_until_lock_free(&layout_2.yard_dir.join(".lock"));

    let y1 = YardId::new("yard-1").unwrap();
    let y2 = YardId::new("yard-2").unwrap();
    let target_1 = target_for(&paths, &project_id, &y1).unwrap().unwrap();
    assert_eq!(
        (
            target_1.repository.as_str(),
            target_1.repository_id,
            target_1.installation_id,
            target_1.app_id,
            target_1.grant_id.as_str(),
        ),
        (
            "atlas-shipyard/throwaway",
            5001,
            91,
            777,
            project_id.grant_id.as_str()
        )
    );
    assert_eq!(
        target_for(&paths, &project_id, &y2).unwrap(),
        Some(target_1)
    );

    let disc_before = discovery_mints.load(Ordering::SeqCst);
    let id_before = id_mints.load(Ordering::SeqCst);
    let planned_start = plan_project_routes(&paths, &project_id, &y1, &Rules::default(), None, &[])
        .expect("plan_project_routes for yard-1");
    planned_start
        .check_pushing(&paths, |p, aid, repo, known| {
            check_rule_for_app_against(p, aid, repo, known, &endpoint)
        })
        .expect("start-time check_pushing must pass with stored repository_id");
    assert_eq!(
        discovery_mints.load(Ordering::SeqCst),
        disc_before,
        "subsequent check_pushing must use stored numeric repository_id without name-scoped discovery"
    );
    assert_eq!(id_mints.load(Ordering::SeqCst), id_before + 1);

    // Interactive `push on` pressing Enter twice reuses stored App ID (777) and stored private key.
    let mut reuse_stdout = Vec::new();
    let mut reuse_stderr = Vec::new();
    let mut reuse_in = Cursor::new(b"\n\n".to_vec());
    run_push_on_with(
        &paths,
        None,
        None,
        false,
        Some(&repo_dir),
        Some(&y1),
        Path::new(SYSTEM_CREDS),
        &endpoint,
        true,
        &mut reuse_in,
        &mut reuse_stdout,
        &mut reuse_stderr,
    )
    .expect("interactive push on reusing stored App ID and key must succeed");
    let reuse_out = String::from_utf8(reuse_stdout).unwrap();
    assert_eq!(
        reuse_out.trim(),
        "Pushing on: atlas-shipyard/throwaway, yard yard-1. A running yard that was started without pushing, for another repository or App, or before `push off` or `push revoke`, needs a new start.",
        "{reuse_out:?}"
    );

    // Disable pushing for `yard-1` only via the CLI (`sandyard push off --project ... --yard yard-1`).
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with_args(
        [
            "sandyard",
            "push",
            "off",
            "--project",
            repo_dir.to_str().unwrap(),
            "--yard",
            "yard-1",
        ],
        &paths,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert!(target_for(&paths, &project_id, &y1).unwrap().is_none());
    assert!(target_for(&paths, &project_id, &y2).unwrap().is_some());

    // Disable pushing for the whole project via CLI (`sandyard push off --project ...`).
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with_args(
        [
            "sandyard",
            "push",
            "off",
            "--project",
            repo_dir.to_str().unwrap(),
        ],
        &paths,
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert!(target_for(&paths, &project_id, &y1).unwrap().is_none());
    assert!(target_for(&paths, &project_id, &y2).unwrap().is_none());
    // Project-wide `push off` keeps the shared GitHub App key in `secrets/` intact.
    assert!(load_app_key(&paths, 777, Path::new(SYSTEM_CREDS)).is_ok());

    // Running `push off` again when already off is idempotent (exit 0).
    run_push_off(&paths, Some(&repo_dir), None).unwrap();

    // Passing a non-existent `--yard` to `push off` refuses cleanly (`InvalidCommand`).
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let bad_code = run_with_args(
        [
            "sandyard",
            "push",
            "off",
            "--project",
            repo_dir.to_str().unwrap(),
            "--yard",
            "missing-yard",
        ],
        &paths,
        &mut out,
        &mut err,
    );
    assert_eq!(bad_code, REFUSAL_EXIT_CODE);

    // Non-TTY `sandyard push on` without `--app-id` / `--key-file` refuses with `invalid-command`
    // (no longer `not-built`!). Run with `Stdio::null()` stdin so this stays non-TTY even when
    // `cargo test` itself runs in a terminal.
    let empty_home = tmp.path().join("cli-home");
    fs::create_dir_all(&empty_home).unwrap();
    let bin_out = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", &empty_home)
        .args(["push", "on", "--project", repo_dir.to_str().unwrap()])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run sandyard push on with null stdin");
    assert_eq!(bin_out.status.code(), Some(REFUSAL_EXIT_CODE));
    assert_ne!(bin_out.status.code(), Some(NOT_BUILT_EXIT_CODE));
    let err_str = String::from_utf8(bin_out.stderr).unwrap();
    assert!(
        err_str.starts_with("sandyard: refused: invalid-command\n"),
        "{err_str}"
    );
}

// ---------------------------------------------------------------------------
// 5. Exhaustive Secret Non-Leakage Scan
// ---------------------------------------------------------------------------

#[test]
fn secrets_never_appear_in_env_cmdline_logs_errors_debug_text_or_panics() {
    let tmp = target_tempdir();
    let paths = SandyardPaths::with_base(tmp.path().join("leak-paths").as_path());
    let repo_dir = init_git_project(
        tmp.path(),
        Some("https://github.com/atlas-shipyard/throwaway.git"),
    );

    let rsa_pem = generate_throwaway_rsa_pem(true);
    let pem_text = String::from_utf8(rsa_pem.clone()).unwrap();
    // Collect every non-header base64 line of the throwaway RSA private key as sensitive needles.
    let mut secret_needles: Vec<Vec<u8>> = pem_text
        .lines()
        .filter(|l| !l.starts_with("-----") && l.len() >= 16)
        .map(|l| l.as_bytes().to_vec())
        .collect();
    assert!(
        secret_needles.len() >= 10,
        "expected >= 10 private key body lines"
    );

    let minted_canary = "minted_tok_secret_canary_998877665544332211";
    let bad_file_canary = "accidentally_passed_other_secret_key_5544332211";
    secret_needles.push(minted_canary.as_bytes().to_vec());
    secret_needles.push(bad_file_canary.as_bytes().to_vec());

    let jwt = sign_app_jwt(4400, &rsa_pem, 1_765_800_000).unwrap();
    // Signature segment of the JWT is secret-derived material too.
    let jwt_str = std::str::from_utf8(jwt.as_bytes()).unwrap();
    let jwt_sig = jwt_str.rsplit('.').next().unwrap().as_bytes().to_vec();
    secret_needles.push(jwt_sig);

    let key_file = tmp.path().join("throwaway-app.pem");
    fs::write(&key_file, &rsa_pem).unwrap();
    fs::set_permissions(&key_file, Permissions::from_mode(0o600)).unwrap();

    let bad_key_file = tmp.path().join("not-an-rsa-key.pem");
    fs::write(&bad_key_file, bad_file_canary.as_bytes()).unwrap();
    fs::set_permissions(&bad_key_file, Permissions::from_mode(0o600)).unwrap();

    let token_str = minted_canary.to_owned();
    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/app/installations/12/access_tokens") => CannedReply::json(
                201,
                &json!({
                    "token": token_str,
                    "expires_at": "2026-12-15T12:00:00Z",
                    "repository_selection": "selected",
                    "permissions": {"contents": "write"},
                    "repositories": [{"id": 77, "name": "throwaway"}]
                }),
            ),
            ("GET", "/repos/atlas-shipyard/throwaway/installation") => {
                CannedReply::json(401, &json!({"message": "Bad credentials"}))
            }
            _ => CannedReply::json(500, &json!({"message": "Internal failure"})),
        }),
    );
    let endpoint = server.trusted_endpoint("api.github.test");

    let mut inspected_texts: Vec<Vec<u8>> = Vec::new();

    // Exercise storing/loading App credentials, Debug formatting, minting, API failures, bad PEM
    // errors, and panic catching.
    sandyard::upgrade::require(&paths).unwrap();
    store_app_for_test(&paths, 4400, Some(&rsa_pem), None, &[]).unwrap();
    let info = load_scoped_app_record(&paths, 4400).unwrap().unwrap();
    let loaded_key = load_app_key(&paths, 4400, Path::new(SYSTEM_CREDS)).unwrap();
    let minted = mint_installation_token(
        &endpoint,
        4400,
        loaded_key.as_bytes(),
        &TokenMintRequest::for_push(12, 77),
    )
    .unwrap();

    inspected_texts.push(format!("{info:?}").into_bytes());
    inspected_texts.push(format!("{loaded_key:?}").into_bytes());
    inspected_texts.push(format!("{minted:?}").into_bytes());
    inspected_texts.push(format!("{endpoint:?}").into_bytes());
    inspected_texts.push(format!("{:?}", SecretBytes::new(rsa_pem.clone())).into_bytes());

    let bad_pem_err = parse_rsa_key_pair(bad_file_canary.as_bytes()).unwrap_err();
    inspected_texts.push(bad_pem_err.to_string().into_bytes());

    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    let _ = run_with_args(
        [
            "sandyard",
            "push",
            "on",
            "--project",
            repo_dir.to_str().unwrap(),
            "--app-id",
            "4400",
            "--key-file",
            bad_key_file.to_str().unwrap(),
        ],
        &paths,
        &mut cli_out,
        &mut cli_err,
    );
    inspected_texts.push(cli_out);
    inspected_texts.push(cli_err);

    let mut push_err_buf = Vec::new();
    let mut empty_in = Cursor::new(Vec::<u8>::new());
    let api_401 = run_push_on_with(
        &paths,
        Some("4400"),
        Some(&key_file),
        false,
        Some(&repo_dir),
        None,
        Path::new(SYSTEM_CREDS),
        &endpoint,
        false,
        &mut empty_in,
        &mut Vec::new(),
        &mut push_err_buf,
    )
    .unwrap_err();
    inspected_texts.push(api_401.to_string().into_bytes());
    inspected_texts.push(push_err_buf);

    // Catch a panic around secret-bearing values dropped during unwinding and inspect panic text.
    let unwind_res: Result<(), _> = std::panic::catch_unwind(|| {
        let _held_key = SecretBytes::new(rsa_pem.clone());
        panic!("deliberate test panic without secrets");
    });
    let payload = unwind_res.expect_err("expected deliberate panic");
    if let Some(s) = payload.downcast_ref::<&str>() {
        inspected_texts.push(s.as_bytes().to_vec());
    } else if let Some(s) = payload.downcast_ref::<String>() {
        inspected_texts.push(s.as_bytes().to_vec());
    }

    // Collect environment, `/proc/self/environ`, `/proc/self/cmdline`, and every non-secret file
    // under `paths` (`logs_dir`, `runtime_dir`, `config_file`, and `share/sandyard/push`).
    for (k, v) in std::env::vars_os() {
        inspected_texts.push(k.into_encoded_bytes());
        inspected_texts.push(v.into_encoded_bytes());
    }
    for arg in std::env::args_os() {
        inspected_texts.push(arg.into_encoded_bytes());
    }
    let proc_env_err = fs::read("/proc/self/environ")
        .expect_err("non-dumpable secret-holding process must block /proc/self/environ reads");
    assert_eq!(proc_env_err.kind(), std::io::ErrorKind::PermissionDenied);
    inspected_texts.push(fs::read("/proc/self/cmdline").expect("read /proc/self/cmdline"));

    let push_dir = paths.yards_dir.parent().unwrap().join("push");
    for root in [&paths.logs_dir, &paths.runtime_dir, &push_dir] {
        collect_files_recursively(root, &mut inspected_texts);
    }

    let contains_any_needle = |haystacks: &[Vec<u8>], needles: &[Vec<u8>]| -> bool {
        haystacks.iter().any(|h| {
            needles
                .iter()
                .any(|n| !n.is_empty() && h.windows(n.len()).any(|w| w == n.as_slice()))
        })
    };

    // Positive control: prove the scanner catches a planted needle.
    let control_needle = vec![b"PLANTED_SCANNER_POSITIVE_CONTROL_918273".to_vec()];
    let control_haystack = vec![b"prefix PLANTED_SCANNER_POSITIVE_CONTROL_918273 suffix".to_vec()];
    assert!(
        contains_any_needle(&control_haystack, &control_needle),
        "positive control for leak scanner must match"
    );

    // Zero matches for any secret needle anywhere outside the secret store itself.
    assert!(
        !contains_any_needle(&inspected_texts, &secret_needles),
        "found leaked secret material in env, cmdline, logs, state files, debug output, or errors"
    );
}

fn collect_files_recursively(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read dir entry");
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).expect("stat entry");
        if meta.is_dir() {
            collect_files_recursively(&path, out);
        } else if meta.is_file() {
            out.push(fs::read(&path).expect("read non-secret file"));
        }
    }
}

// ---------------------------------------------------------------------------
// 6. One record and one key for each App, project grants, numbers, and the move of 0.2
// ---------------------------------------------------------------------------

/// A stand-in for `systemd-creds --user` that binds each secret to its `--name`, as the real one
/// does. Beside it, it notes each call in `calls.log`. One decryption takes the file `gate` and
/// waits in the middle until `release` is there; with `barrier` (holding a number N) every
/// decryption waits until N of them are inside at once.
fn write_mock_systemd_creds_script(dir: &Path) -> PathBuf {
    let dir = dir.join("creds");
    fs::create_dir_all(&dir).unwrap();
    let mock_creds = dir.join("mock-systemd-creds");
    let mock_script = r#"#!/usr/bin/python3 -I
import base64, hashlib, os, sys, time

extra_env = set(os.environ.keys()) - {"PATH", "XDG_RUNTIME_DIR", "LC_CTYPE"}
if extra_env:
    sys.exit(99)
here = os.path.dirname(os.path.abspath(sys.argv[0]))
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
if not name or not cmd or args[-2:] != ["-", "-"]:
    sys.exit(3)
with open(os.path.join(here, "calls.log"), "a") as log:
    log.write(cmd + " " + name + "\n")

def wait_for(test):
    for _ in range(2000):
        if test():
            return
        time.sleep(0.01)
    sys.exit(7)

data = sys.stdin.buffer.read()
mask = hashlib.sha256(("mock-host-key:" + name).encode()).digest()
def xor_stream(buf):
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        block = hashlib.sha256(mask + i.to_bytes(8, "little")).digest()
        out[i] = b ^ block[0]
    return bytes(out)

if cmd == "encrypt":
    ct = xor_stream(data)
    tag = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    sys.stdout.buffer.write(base64.b64encode(tag + b":" + ct))
else:
    if "--refuse-null" not in args or "--newline=no" not in args:
        sys.exit(4)
    try:
        os.rename(os.path.join(here, "gate"), os.path.join(here, "gate-taken"))
        open(os.path.join(here, "decrypt-started"), "w").close()
        wait_for(lambda: os.path.exists(os.path.join(here, "release")))
    except FileNotFoundError:
        pass
    barrier = os.path.join(here, "barrier")
    if os.path.exists(barrier):
        n = int(open(barrier).read())
        open(os.path.join(here, "in-%d" % os.getpid()), "w").close()
        wait_for(lambda: len([f for f in os.listdir(here) if f.startswith("in-")]) >= n)
    try:
        raw = base64.b64decode(data.strip(), validate=True)
        tag, ct = raw.split(b":", 1)
    except Exception:
        sys.exit(5)
    want = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    if tag != want:
        sys.exit(6)
    sys.stdout.buffer.write(xor_stream(ct))
"#;
    install::write(&mock_creds, mock_script, 0o700);
    mock_creds
}

fn creds_file(mock: &Path, name: &str) -> PathBuf {
    mock.parent().unwrap().join(name)
}

fn creds_calls(mock: &Path) -> String {
    fs::read_to_string(creds_file(mock, "calls.log")).unwrap_or_default()
}

fn init_named_git_project(root: &Path, name: &str, remote_url: &str) -> PathBuf {
    let sub = root.join(name);
    fs::create_dir_all(&sub).unwrap();
    init_git_project(&sub, Some(remote_url))
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(path.parent().unwrap(), Permissions::from_mode(0o700)).unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn point_test_github(paths: &SandyardPaths, server: &FakeGitHubServer, dir: &Path) {
    let ca_file = dir.join("test-gh-ca.pem");
    fs::write(&ca_file, &server.cert_pem).unwrap();
    fs::set_permissions(&ca_file, Permissions::from_mode(0o600)).unwrap();
    let marker = paths.config_file.with_file_name("test-github");
    write_private_file(
        &marker,
        format!("{} {}\n", server.addr, ca_file.display()).as_bytes(),
    );
}

/// The App number in a request's JWT, which the stand-in trusts without checking the key.
fn jwt_app_id(authorization: Option<&str>) -> u64 {
    let token = authorization.and_then(|a| a.strip_prefix("Bearer "));
    let claims = token
        .and_then(|t| t.split('.').nth(1))
        .map(base64url_decode);
    let claims: Value = claims.map_or(Value::Null, |c| serde_json::from_slice(&c).unwrap());
    claims["iss"].as_str().map_or(0, |iss| iss.parse().unwrap())
}

/// A stand-in for GitHub where every repository of `atlas-shipyard` has the App of the request
/// installed, with installation `10 * APP`, repository ID 8100 and a branch rule nobody bypasses.
fn start_fake_github_for_apps(tmp_dir: &Path) -> FakeGitHubServer {
    let last_repo = Arc::new(Mutex::new(String::new()));
    let base = tmp_dir.to_owned();
    FakeGitHubServer::start(
        tmp_dir,
        "api.github.com",
        Arc::new(move |req| {
            let app = jwt_app_id(req.authorization.as_deref());
            // While this file is there, the rule lets the owner of the token go around it.
            let bypass = match base.join("rule-with-bypass").exists() {
                true => "always",
                false => "never",
            };
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", p) if p.ends_with("/installation") => {
                    let name = p
                        .trim_end_matches("/installation")
                        .rsplit('/')
                        .next()
                        .unwrap();
                    *last_repo.lock().unwrap() = name.to_owned();
                    CannedReply::json(200, &json!({"id": app * 10, "app_id": app}))
                }
                ("GET", p) if p.contains("/rulesets?") => {
                    if let Ok(dir) = fs::read_to_string(base.join("revoke-during-check")) {
                        change_app_grant(
                            &SandyardPaths::with_base(&base),
                            100,
                            Path::new(&dir),
                            GrantChange::Revoke,
                            &mut Vec::new(),
                        )
                        .unwrap();
                    }
                    CannedReply::json(200, &json!([{"id": 1, "target": "branch"}]))
                }
                ("GET", p) if p.contains("/rulesets/1") => CannedReply::json(
                    200,
                    &json!({
                        "id": 1,
                        "name": "protect-main",
                        "target": "branch",
                        "enforcement": "active",
                        "current_user_can_bypass": bypass,
                        "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                        "rules": [{"type": "update"}]
                    }),
                ),
                ("GET", p) if p.contains("/rules/branches/main") => {
                    CannedReply::json(200, &json!([{"type": "update", "ruleset_id": 1}]))
                }
                ("GET", p) if p.starts_with("/repos/atlas-shipyard/") => CannedReply::json(
                    200,
                    &json!({"id": 8100, "full_name": &p[7..], "default_branch": "main"}),
                ),
                ("POST", p) if p.ends_with("/access_tokens") => {
                    let body: Value = serde_json::from_slice(&req.body).unwrap();
                    CannedReply::json(
                        201,
                        &json!({
                            "token": "scoped_app_tok",
                            "expires_at": "2026-12-20T12:00:00Z",
                            "repository_selection": "selected",
                            "permissions": body["permissions"],
                            "repositories": [{"id": 8100, "name": *last_repo.lock().unwrap()}]
                        }),
                    )
                }
                ("DELETE", "/installation/token") if base.join("keep-tokens").exists() => {
                    CannedReply::empty(500)
                }
                ("DELETE", "/installation/token") => CannedReply::empty(204),
                _ => panic!("unexpected request: {} {}", req.method, req.path),
            }
        }),
    )
}

fn create_yard_folder(paths: &SandyardPaths, project: &ProjectIdentity, yard: &str) {
    let yard = YardId::new(yard).unwrap();
    let (layout, lock) = acquire_yard(paths, project, None, Some(&yard)).unwrap();
    if let Some(ref stage) = layout.staging_dir {
        fs::rename(stage, &layout.yard_dir).unwrap();
    }
    drop(lock);
    locks::wait_until_lock_free(&layout.yard_dir.join(".lock"));
}

/// Runs the real program with only loopback stand-ins, in folders of the test.
fn run_sandyard_subcommand_isolated(
    base: &Path,
    creds_bin: &Path,
    args: &[&str],
    stop_at_write: Option<usize>,
) -> std::process::Output {
    assert!(base.join("config/sandyard/test-github").is_file());
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .env("SANDYARD_TEST_CREDS_BIN", creds_bin)
        .stdin(std::process::Stdio::null())
        .args(args);
    if let Some(n) = stop_at_write {
        cmd.env("SANDYARD_TEST_APP_WRITE_STOP", n.to_string());
    }
    cmd.output().expect("spawn sandyard")
}

/// A computer of one owner, with the stand-ins for GitHub and `systemd-creds`.
struct Owner {
    base: PathBuf,
    paths: SandyardPaths,
    mock: PathBuf,
    endpoint: GitHubEndpoint,
    server: FakeGitHubServer,
}

impl Owner {
    fn new(tmp: &Path, name: &str) -> Self {
        let base = tmp.join(name);
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, Permissions::from_mode(0o700)).unwrap();
        let paths = SandyardPaths::with_base(&base);
        // The stores have the form of this version before anything is in them.
        sandyard::upgrade::require(&paths).unwrap();
        let mock = write_mock_systemd_creds_script(&base);
        let server = start_fake_github_for_apps(&base);
        point_test_github(&paths, &server, &base);
        Self {
            endpoint: server.trusted_endpoint("api.github.com"),
            base,
            paths,
            mock,
            server,
        }
    }

    fn push_on(
        &self,
        app: u64,
        key_file: Option<&Path>,
        replace: bool,
        project: &Path,
        yard: Option<&str>,
    ) -> SandyardResult<String> {
        let yard = yard.map(|y| YardId::new(y).unwrap());
        let mut err = Vec::new();
        run_push_on_with(
            &self.paths,
            Some(&app.to_string()),
            key_file,
            replace,
            Some(project),
            yard.as_ref(),
            &self.mock,
            &self.endpoint,
            key_file.is_none(),
            &mut Cursor::new(b"\n"),
            &mut Vec::new(),
            &mut err,
        )?;
        Ok(String::from_utf8(err).unwrap())
    }

    fn cli(&self, args: &[&str], stop: Option<usize>) -> std::process::Output {
        run_sandyard_subcommand_isolated(&self.base, &self.mock, args, stop)
    }

    fn change(&self, app: u64, project: &Path, change: GrantChange) -> String {
        let mut out = Vec::new();
        change_app_grant(&self.paths, app, project, change, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn target(&self, project: &ProjectIdentity, yard: &str) -> SandyardResult<Option<PushTarget>> {
        target_for(&self.paths, project, &YardId::new(yard).unwrap())
    }

    fn number(&self, project: &ProjectIdentity, yard: &str) -> u64 {
        self.target(project, yard)
            .unwrap()
            .unwrap()
            .generation
            .unwrap()
    }

    fn route(
        &self,
        project: &ProjectIdentity,
        yard: &str,
        number: Option<u64>,
    ) -> Result<PushTarget, &'static str> {
        // The repository that the start took over, from the project's settings.
        let settings = self.data(&format!("push/projects/{}.json", project.project_id));
        let repository =
            fs::read(settings).map_or_else(|_| String::new(), |cfg| settings_from(&cfg).repository);
        verify_active_push_for_test(
            &self.paths,
            &project.project_id,
            &project.grant_id,
            &YardId::new(yard).unwrap(),
            &repository,
            None,
            number,
            &self.mock,
        )
    }

    fn data(&self, rel: &str) -> PathBuf {
        self.paths.yards_dir.parent().unwrap().join(rel)
    }

    fn write_settings(&self, cfg: &ProjectPushConfig) {
        write_private_file(
            &self.data(&format!("push/projects/{}.json", cfg.project_id)),
            &serde_json::to_vec_pretty(cfg).unwrap(),
        );
    }
}

fn settings(
    project: &ProjectIdentity,
    repo: &str,
    app_id: u64,
    disabled: &[&str],
) -> ProjectPushConfig {
    ProjectPushConfig {
        project_id: project.project_id.clone(),
        repository: format!("atlas-shipyard/{repo}"),
        repository_id: 8100,
        installation_id: app_id * 10,
        app_id,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: disabled.iter().map(|d| (*d).to_owned()).collect(),
    }
}

/// What Sandyard 0.2 leaves: `push/app.json` for App 100, its key in the form `key`, and push
/// settings. A is on except in yard `two`; B's folder is gone; C names App 300; F's `.git` is younger
/// than its settings; D was made again
/// in the same place after its settings were written; E is off.
struct OldStore {
    a: ProjectIdentity,
    d: ProjectIdentity,
    f: ProjectIdentity,
    a_dir: PathBuf,
    f_dir: PathBuf,
    pem: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum OldKey {
    Encrypted,
    PrivateFile,
    Missing,
    Damaged,
}

fn old_store(owner: &Owner, key: OldKey) -> OldStore {
    let root = owner.base.join("projects");
    let project = |name: &str| {
        let dir = init_named_git_project(
            &root,
            name,
            &format!("https://github.com/atlas-shipyard/{name}.git"),
        );
        let id = identify_project(&dir).unwrap();
        create_yard_folder(&owner.paths, &id, &format!("{name}-one"));
        (dir, id)
    };
    let (a_dir, a) = project("a");
    create_yard_folder(&owner.paths, &a, "two");
    let (b_dir, b) = project("b");
    let (_, c) = project("c");
    let (d_dir, d_old) = project("d");
    let (_, e) = project("e");
    let (f_dir, f) = project("f");
    owner.write_settings(&settings(&a, "a", 100, &["two"]));
    owner.write_settings(&settings(&b, "b", 100, &[]));
    owner.write_settings(&settings(&c, "c", 300, &[]));
    owner.write_settings(&settings(&d_old, "d", 100, &[]));
    let mut off = settings(&e, "e", 100, &[]);
    off.all_yards = false;
    owner.write_settings(&off);
    // F's settings say they were written before its `.git` was made.
    owner.write_settings(&settings(&f, "f", 100, &[]));
    let f_settings = owner.data(&format!("push/projects/{}.json", f.project_id));
    let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let f_file = fs::File::options().write(true).open(&f_settings).unwrap();
    f_file.set_modified(long_ago).unwrap();
    fs::remove_dir_all(&b_dir).unwrap();
    // Another repository in D's place, younger than D's settings, with the same inode on ext4.
    std::thread::sleep(Duration::from_millis(20));
    fs::remove_dir_all(&d_dir).unwrap();
    let d_dir = init_git_project(
        &root.join("d"),
        Some("https://github.com/atlas-shipyard/d.git"),
    );
    let d = identify_project(&d_dir).unwrap();
    write_private_file(&owner.data("push/app.json"), br#"{"app_id": 100}"#);
    let pem = generate_throwaway_rsa_pem(false);
    match key {
        OldKey::Encrypted => {
            store_scoped_with_creds_bin(
                &owner.paths,
                SecretScope::GitHubApp,
                "private-key",
                &pem,
                &owner.mock,
            )
            .unwrap();
        }
        OldKey::PrivateFile => {
            let none = Path::new("/nonexistent/systemd-creds");
            store_scoped_with_creds_bin(
                &owner.paths,
                SecretScope::GitHubApp,
                "private-key",
                &pem,
                none,
            )
            .unwrap();
        }
        OldKey::Missing => {}
        OldKey::Damaged => {
            write_private_file(&owner.data("secrets/github-app.private-key"), b"damaged")
        }
    }
    OldStore {
        a,
        d,
        f,
        a_dir,
        f_dir,
        pem,
    }
}

fn old_key_file(owner: &Owner) -> Option<(Vec<u8>, u64)> {
    use std::os::unix::fs::MetadataExt;
    let path = owner.data("secrets/github-app.private-key");
    let meta = fs::symlink_metadata(&path).ok()?;
    Some((fs::read(&path).unwrap(), meta.ino()))
}

#[test]
fn the_move_grants_only_checked_projects_and_never_touches_the_key() {
    let tmp = target_tempdir();
    for key in [
        OldKey::Encrypted,
        OldKey::PrivateFile,
        OldKey::Missing,
        OldKey::Damaged,
    ] {
        let owner = Owner::new(tmp.path(), &format!("{key:?}"));
        let old = old_store(&owner, key);
        let before = old_key_file(&owner);
        let calls = creds_calls(&owner.mock);
        let mut said = Vec::new();
        move_app_store_with(&owner.paths, &mut said).unwrap();
        let said = String::from_utf8(said).unwrap();

        // The key: byte for byte and inode for inode the same, and `systemd-creds` never called.
        assert_eq!(old_key_file(&owner), before, "{key:?}");
        assert_eq!(creds_calls(&owner.mock), calls, "{key:?}");
        assert!(!owner.data("push/app.json").exists());
        let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
        assert!(rec.key_from_0_2);
        assert_eq!(rec.grants.len(), 1, "{rec:?}");
        assert_eq!(rec.grants[0].project.id, old.a.grant_id);
        assert!(
            rec.next_generation > 1_700_000_000_000,
            "numbers start at the present time"
        );

        // Only A's enabled yard pushes; its disabled yard stays off.
        assert_eq!(owner.target(&old.a, "two").unwrap(), None);
        assert_eq!(owner.target(&old.d, "d-one").unwrap(), None);
        assert_eq!(owner.target(&old.f, "f-one").unwrap(), None);
        let f = shell_like(&old.f_dir);
        assert!(
            said.contains(&format!("sandyard push grant --app-id 100 --project {f}")),
            "{said}"
        );
        assert!(said.contains("no yard records its folder"), "{said}");
        assert!(said.contains("atlas-shipyard/b"), "{said}");
        assert!(
            said.contains("then `sandyard push on --app-id 100`"),
            "{said}"
        );
        assert!(said.contains("GitHub App 300"), "{said}");
        match key {
            OldKey::Encrypted | OldKey::PrivateFile => {
                assert_eq!(owner.target(&old.a, "a-one").unwrap().unwrap().app_id, 100);
                owner.route(&old.a, "a-one", None).unwrap();
                let stored = load_app_key(&owner.paths, 100, &owner.mock).unwrap();
                assert_eq!(stored.as_bytes(), old.pem.as_slice());
            }
            // Refuses only for the projects of this App, when they are used.
            OldKey::Missing => {
                assert_eq!(
                    owner.target(&old.a, "a-one").unwrap_err().kind,
                    RefusalKind::MissingProtection
                );
                assert_eq!(
                    owner.route(&old.a, "a-one", None).unwrap_err(),
                    "app-credentials-missing"
                );
            }
            // A preview refuses it as the start does, which reads the key for its check.
            OldKey::Damaged => {
                assert_eq!(
                    owner.target(&old.a, "a-one").unwrap_err().kind,
                    RefusalKind::MissingProtection
                );
                assert_eq!(
                    owner.route(&old.a, "a-one", None).unwrap_err(),
                    "app-credentials-missing"
                );
            }
        }
        // A record names the old key: it is no leftover, and nothing says to delete it.
        assert!(!said.contains("github-app.private-key"), "{said}");
    }
}

fn shell_like(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

/// Runs the move in a process of its own when the test that starts it asks for it.
#[test]
fn move_in_a_child() {
    let Some(base) = std::env::var_os("SANDYARD_TEST_MOVE_BASE") else {
        return;
    };
    let paths = SandyardPaths::with_base(Path::new(&base));
    move_app_store_with(&paths, &mut std::io::stderr()).unwrap();
}

fn move_stopped_at(owner: &Owner, stop: usize) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "move_in_a_child", "--test-threads=1"])
        .env("SANDYARD_TEST_MOVE_BASE", &owner.base)
        .env("SANDYARD_TEST_APP_WRITE_STOP", stop.to_string())
        .output()
        .unwrap()
}

#[test]
fn a_stop_at_each_write_of_the_move_and_of_moving_the_key_finishes_on_the_next_run() {
    let tmp = target_tempdir();
    // The move writes the record and then takes `push/app.json` away.
    for stop in 1..=2 {
        let owner = Owner::new(tmp.path(), &format!("move-{stop}"));
        let old = old_store(&owner, OldKey::Encrypted);
        let before = old_key_file(&owner);
        let stopped = move_stopped_at(&owner, stop);
        assert_eq!(stopped.status.code(), Some(99));
        if stop == 2 {
            assert!(String::from_utf8_lossy(&stopped.stderr).contains("atlas-shipyard/b"));
        }
        assert_eq!(owner.target(&old.d, "d-one").unwrap(), None);
        let extra = init_named_git_project(
            &owner.base,
            "extra",
            "https://github.com/atlas-shipyard/extra.git",
        );
        let id = identify_project(&extra).unwrap();
        create_yard_folder(&owner.paths, &id, "extra-one");
        owner.write_settings(&settings(&id, "extra", 100, &[]));
        let mut lines = Vec::new();
        move_app_store_with(&owner.paths, &mut lines).unwrap();
        let lines = String::from_utf8(lines).unwrap();
        assert!(
            !lines.contains("github-app.private-key") && !lines.contains("names no stored"),
            "{lines}"
        );
        assert!(
            lines.contains("atlas-shipyard/b") && lines.contains(&shell_like(&extra)),
            "{lines}"
        );
        assert!(!lines.contains(&shell_like(&old.a_dir)), "{lines}");
        assert!(!owner.data("push/app.json").exists());
        let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
        assert_eq!((rec.grants.len(), rec.key_from_0_2), (1, true));
        assert_eq!(old_key_file(&owner), before);
        owner.route(&old.a, "a-one", None).unwrap();
    }
    // `push on --key-file` writes the key under the App's own name, then the record without the
    // field, then the settings, then removes the old file.
    let writes = [
        "push-on-key",
        "push-on-record",
        "push-on-settings",
        "push-on-old-key-removed",
    ];
    for stop in 1..=writes.len() {
        let owner = Owner::new(tmp.path(), &format!("key-{stop}"));
        let old = old_store(&owner, OldKey::Encrypted);
        move_app_store_with(&owner.paths, &mut std::io::sink()).unwrap();
        let key_file = owner.base.join("key.pem");
        write_private_file(&key_file, &old.pem);
        let args = [
            "push",
            "on",
            "--app-id",
            "100",
            "--key-file",
            key_file.to_str().unwrap(),
            "--project",
            old.a_dir.to_str().unwrap(),
        ];
        let stopped = owner.cli(&args, Some(stop));
        assert_eq!(
            stopped.status.code(),
            Some(99),
            "{}: {}",
            writes[stop - 1],
            String::from_utf8_lossy(&stopped.stderr)
        );
        // The record always names a key that is there and whole.
        owner.route(&old.a, "a-one", None).unwrap();
        let done = owner.cli(&args, None);
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
        let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
        assert!(!rec.key_from_0_2);
        assert_eq!(old_key_file(&owner), None, "{}", writes[stop - 1]);
        assert!(owner.data("secrets/github-app.app.100").is_file());
        owner.route(&old.a, "a-one", None).unwrap();
    }
}

#[test]
fn switching_apps_keeps_the_old_yards_until_the_new_settings_are_written() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "switch");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let project = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &project, "one");
    create_yard_folder(&owner.paths, &project, "two");
    let key = owner.base.join("key.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    let old = owner.number(&project, "two");
    let args = [
        "push",
        "on",
        "--app-id",
        "200",
        "--key-file",
        key.to_str().unwrap(),
        "--project",
        dir.to_str().unwrap(),
        "--yard",
        "one",
    ];
    let stopped = owner.cli(&args, Some(2));
    assert_eq!(stopped.status.code(), Some(99), "{stopped:?}");
    assert_eq!(owner.route(&project, "two", Some(old)).unwrap().app_id, 100);
    assert_eq!(owner.target(&project, "one").unwrap().unwrap().app_id, 100);

    let done = owner.cli(&args, None);
    assert!(done.status.success(), "{done:?}");
    assert_eq!(owner.target(&project, "one").unwrap().unwrap().app_id, 200);
    assert_eq!(owner.target(&project, "two").unwrap(), None);
    let note = String::from_utf8(done.stderr).unwrap();
    assert!(
        note.contains("GitHub App 100") && note.contains("off for all other yards"),
        "{note}"
    );
    let again = owner
        .push_on(200, Some(&key), false, &dir, Some("one"))
        .unwrap();
    assert!(!again.contains("off for all other yards"), "{again}");
}

#[test]
fn interrupted_push_on_never_revives_stale_yards() {
    let tmp = target_tempdir();
    for migrated in [true, false] {
        // A migrated key adds a key write at the start and retirement at the end.
        let settings_write = if migrated { 4 } else { 3 };
        for stop in 1..=if migrated { 5 } else { 3 } {
            let owner = Owner::new(tmp.path(), &format!("case-{migrated}-{stop}"));
            let key = owner.base.join("key.pem");
            let (dir, project, one, two) = if migrated {
                let old = old_store(&owner, OldKey::Encrypted);
                create_yard_folder(&owner.paths, &old.f, "f-two");
                move_app_store_with(&owner.paths, &mut Vec::new()).unwrap();
                write_private_file(&key, &old.pem);
                (old.f_dir, old.f, "f-one", "f-two")
            } else {
                let dir = init_named_git_project(
                    &owner.base,
                    "a",
                    "https://github.com/atlas-shipyard/a.git",
                );
                let a = identify_project(&dir).unwrap();
                create_yard_folder(&owner.paths, &a, "one");
                create_yard_folder(&owner.paths, &a, "two");
                write_private_file(&key, &generate_throwaway_rsa_pem(false));
                owner.push_on(100, Some(&key), false, &dir, None).unwrap();
                assert!(owner.target(&a, "two").unwrap().is_some());
                assert_eq!(
                    owner
                        .cli(
                            &[
                                "push",
                                "revoke",
                                "--app-id",
                                "100",
                                "--project",
                                dir.to_str().unwrap()
                            ],
                            Some(1)
                        )
                        .status
                        .code(),
                    Some(99)
                );
                (dir, a, "one", "two")
            };
            let args = [
                "push",
                "on",
                "--app-id",
                "100",
                "--key-file",
                key.to_str().unwrap(),
                "--project",
                dir.to_str().unwrap(),
                "--yard",
                one,
            ];
            assert_eq!(owner.target(&project, two).unwrap(), None);
            let stopped = owner.cli(&args, Some(stop));
            assert_eq!(stopped.status.code(), Some(99), "{stopped:?}");
            assert_eq!(
                owner.target(&project, two).unwrap(),
                None,
                "migration={migrated} stop={stop}"
            );
            assert_eq!(
                owner.target(&project, one).unwrap().is_some(),
                stop >= settings_write
            );
            let done = owner.cli(&args, None);
            assert!(done.status.success(), "{done:?}");
            assert!(owner.target(&project, one).unwrap().is_some());
            assert_eq!(owner.target(&project, two).unwrap(), None);
        }
    }
}

#[test]
fn move_and_yard_off_work_with_260_projects() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "many");
    let old = old_store(&owner, OldKey::Encrypted);
    for i in 1..260 {
        let root = owner.base.join(format!("repo-{i}"));
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::create_dir(root.join(".git/refs")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let project = identify_project(&root).unwrap();
        create_yard_folder(&owner.paths, &project, &format!("yard-{i}"));
        owner.write_settings(&settings(&project, &format!("repo-{i}"), 100, &[]));
    }
    move_app_store_with(&owner.paths, &mut Vec::new()).unwrap();
    assert_eq!(
        load_scoped_app_record(&owner.paths, 100)
            .unwrap()
            .unwrap()
            .grants
            .len(),
        260
    );
    assert!(owner.target(&old.a, "a-one").unwrap().is_some());
    run_push_off(
        &owner.paths,
        Some(&old.a_dir),
        Some(&YardId::new("a-one").unwrap()),
    )
    .unwrap();
    assert_eq!(owner.target(&old.a, "a-one").unwrap(), None);
}

#[test]
fn damaged_app_and_partial_yard_settings_are_named() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "messages");
    let old = old_store(&owner, OldKey::Encrypted);
    let record = owner.data("push/apps/100.json");
    write_private_file(&record, b"{");
    let mut lines = Vec::new();
    move_app_store_with(&owner.paths, &mut lines).unwrap();
    let said = String::from_utf8(lines).unwrap();
    assert!(
        said.lines()
            .any(|l| l.contains("GitHub App 100") && l.contains("100.json"))
    );
    assert!(owner.data("push/app.json").exists());
    let key = owner.base.join("key.pem");
    write_private_file(&key, &old.pem);
    let said = owner
        .push_on(100, Some(&key), false, &old.a_dir, Some("a-one"))
        .unwrap();
    assert!(said.contains("other yards"), "{said}");
    owner.change(100, &old.a_dir, GrantChange::Revoke);
    let mut cfg = settings(&old.a, "a", 100, &[]);
    cfg.all_yards = false;
    cfg.enabled_yards.insert("a-one".into());
    owner.write_settings(&cfg);
    let said = owner.change(100, &old.a_dir, GrantChange::Grant);
    assert!(said.contains("a-one") && said.contains("--yard"), "{said}");
}

/// Pushing is on before the key of 0.2 goes, so a key that cannot go is a note and no failure.
#[test]
fn an_old_key_that_cannot_be_removed_does_not_fail_push_on() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "old-key");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &a, "one");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    let said = owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    assert!(!said.contains("could not be removed"), "{said}");

    // Others can read it, so the store refuses to touch it.
    let old = owner.data("secrets/github-app.private-key");
    write_private_file(&old, b"an old key");
    fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
    let said = owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    assert!(
        said.contains("note: pushing is on, but the key of Sandyard 0.2 could not be removed"),
        "{said}"
    );
    assert!(owner.target(&a, "one").unwrap().is_some());
    assert!(old.exists());
}

#[test]
fn a_named_yard_does_not_inherit_settings_without_a_grant() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "young");
    let old = old_store(&owner, OldKey::Encrypted);
    create_yard_folder(&owner.paths, &old.f, "f-two");
    move_app_store_with(&owner.paths, &mut Vec::new()).unwrap();
    let key = owner.base.join("key.pem");
    write_private_file(&key, &old.pem);
    owner
        .push_on(100, Some(&key), false, &old.f_dir, Some("f-one"))
        .unwrap();
    assert!(owner.target(&old.f, "f-one").unwrap().is_some());
    assert_eq!(owner.target(&old.f, "f-two").unwrap(), None);
    owner
        .push_on(100, Some(&key), false, &old.f_dir, Some("f-two"))
        .unwrap();
    assert!(owner.target(&old.f, "f-one").unwrap().is_some());
    assert!(owner.target(&old.f, "f-two").unwrap().is_some());
}

#[test]
fn a_named_yard_after_a_stopped_revoke_starts_with_no_other_yards() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "stopped");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &a, "one");
    create_yard_folder(&owner.paths, &a, "two");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    assert!(owner.target(&a, "two").unwrap().is_some());
    let args = [
        "push",
        "revoke",
        "--app-id",
        "100",
        "--project",
        dir.to_str().unwrap(),
    ];
    assert_eq!(owner.cli(&args, Some(1)).status.code(), Some(99));
    owner
        .push_on(100, Some(&key), false, &dir, Some("one"))
        .unwrap();
    assert!(owner.target(&a, "one").unwrap().is_some());
    assert_eq!(owner.target(&a, "two").unwrap(), None);
}

/// Enter at the question for the key reuses a stored App only for a project with a grant for it.
/// Any other project is told the command for a grant, and nothing is signed with the key, also
/// after the upgrade from Sandyard 0.2.
#[test]
fn another_project_cannot_reuse_a_stored_app_by_pressing_enter() {
    let tmp = target_tempdir();
    let refused_until_granted = |owner: &Owner, dir: &Path| {
        let project = identify_project(dir).unwrap();
        let settings = owner.data(&format!("push/projects/{}.json", project.project_id));
        let before = fs::read(&settings).ok();
        owner.server.take_requests();
        let err = owner.push_on(100, None, false, dir, None).unwrap_err();
        assert_eq!(err.kind, RefusalKind::GrantRequired);
        assert!(owner.server.take_requests().is_empty(), "GitHub was asked");
        let command = format!(
            "sandyard push grant --app-id 100 --project {}",
            shell_like(dir)
        );
        assert!(err.hint.as_ref().unwrap().contains(&command), "{err:?}");
        assert_eq!(fs::read(&settings).ok(), before);
        assert_eq!(owner.target(&project, "one").unwrap(), None);

        let said = owner.change(100, dir, GrantChange::Grant);
        let next = format!(
            "`sandyard push on --app-id 100 --project {}`",
            shell_like(dir)
        );
        assert!(said.contains(&next), "{said}");
        owner.push_on(100, None, false, dir, None).unwrap();
        assert!(owner.target(&project, "one").unwrap().is_some());
        assert!(!owner.server.take_requests().is_empty());
    };

    let owner = Owner::new(tmp.path(), "enter");
    let [a, b] = ["a", "b"].map(|name| {
        let url = format!("https://github.com/atlas-shipyard/{name}.git");
        init_named_git_project(&owner.base, name, &url)
    });
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &a, None).unwrap();
    refused_until_granted(&owner, &b);

    let owner = Owner::new(tmp.path(), "enter-0-2");
    let old = old_store(&owner, OldKey::Encrypted);
    move_app_store_with(&owner.paths, &mut Vec::new()).unwrap();
    refused_until_granted(&owner, &old.f_dir);
}

/// The App of Sandyard 0.2 stays stored when no project had pushing on, and nobody may use it.
#[test]
fn an_upgrade_with_no_enabled_project_leaves_an_app_without_grants() {
    let tmp = target_tempdir();
    for projects in [0, 1] {
        let owner = Owner::new(tmp.path(), &format!("none-{projects}"));
        let off = (projects == 1).then(|| {
            let url = "https://github.com/atlas-shipyard/off.git";
            let dir = init_named_git_project(&owner.base, "off", url);
            let project = identify_project(&dir).unwrap();
            create_yard_folder(&owner.paths, &project, "one");
            let mut cfg = settings(&project, "off", 100, &["one"]);
            cfg.all_yards = false;
            owner.write_settings(&cfg);
            project
        });
        write_private_file(&owner.data("push/app.json"), br#"{"app_id": 100}"#);
        let pem = generate_throwaway_rsa_pem(false);
        let (scope, mock) = (SecretScope::GitHubApp, &owner.mock);
        store_scoped_with_creds_bin(&owner.paths, scope, "private-key", &pem, mock).unwrap();
        let key = old_key_file(&owner);

        let mut said = Vec::new();
        move_app_store_with(&owner.paths, &mut said).unwrap();
        assert_eq!(String::from_utf8(said).unwrap(), "");
        let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
        assert!(rec.key_from_0_2 && rec.grants.is_empty(), "{rec:?}");
        assert_eq!(old_key_file(&owner), key);
        assert!(!owner.data("push/app.json").exists());
        if let Some(project) = off {
            assert_eq!(owner.target(&project, "one").unwrap(), None);
        }
    }
}

#[test]
fn revoke_during_the_github_check_wins_over_interactive_reuse() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "race");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    owner.push_on(100, None, false, &dir, None).unwrap();
    fs::write(
        owner.base.join("revoke-during-check"),
        dir.as_os_str().as_encoded_bytes(),
    )
    .unwrap();
    let err = owner.push_on(100, None, false, &dir, None).unwrap_err();
    assert_eq!(err.kind, RefusalKind::GrantRequired);
    assert!(
        load_scoped_app_record(&owner.paths, 100)
            .unwrap()
            .unwrap()
            .grants
            .is_empty()
    );
    assert_eq!(owner.target(&a, "one").unwrap(), None);
}

#[test]
fn a_damaged_record_prevents_cleanup_and_deletion_advice() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "cleanup");
    let old = old_store(&owner, OldKey::Encrypted);
    move_app_store_with(&owner.paths, &mut Vec::new()).unwrap();
    let before = old_key_file(&owner);
    let key = owner.base.join("key.pem");
    write_private_file(&key, &old.pem);
    write_private_file(&owner.data("push/apps/200.json"), b"damaged");
    let said = owner
        .push_on(100, Some(&key), false, &old.a_dir, None)
        .unwrap();
    assert!(!said.contains("github-app.private-key"), "{said}");
    assert_eq!(old_key_file(&owner), before);
    let mut lines = Vec::new();
    move_app_store_with(&owner.paths, &mut lines).unwrap();
    assert!(
        !String::from_utf8(lines)
            .unwrap()
            .contains("github-app.private-key")
    );
    fs::remove_file(owner.data("push/apps/200.json")).unwrap();
    let said = owner
        .push_on(100, Some(&key), false, &old.a_dir, None)
        .unwrap();
    assert!(said.contains("github-app.private-key"), "{said}");
    assert_eq!(old_key_file(&owner), None);
}

#[test]
fn oversize_record_leaves_the_previous_grants_readable() {
    let tmp = target_tempdir();
    let paths = SandyardPaths::with_base(tmp.path());
    let ids: Vec<_> = (1..=4000).map(|i| format!("{i:064x}")).collect();
    let grants: Vec<_> = ids.iter().map(|id| (id.as_str(), id.as_str())).collect();
    store_app_for_test(&paths, 100, None, None, &grants[..1]).unwrap();
    let before = load_scoped_app_record(&paths, 100).unwrap();
    let err = store_app_for_test(&paths, 100, None, None, &grants).unwrap_err();
    assert!(
        err.message.contains("4000 projects") && err.message.contains("1048576"),
        "{err:?}"
    );
    assert_eq!(load_scoped_app_record(&paths, 100).unwrap(), before);
}

#[test]
fn unreadable_keys_require_explicit_replacement() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "repair");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    let stored = owner.data("secrets/github-app.app.100");
    let hidden = owner.base.join("hidden");
    fs::rename(&owner.mock, &hidden).unwrap();
    let err = owner
        .push_on(100, Some(&key), false, &dir, None)
        .unwrap_err();
    assert!(
        err.message.contains("systemd-creds") && err.message.contains("start"),
        "{err:?}"
    );
    assert!(!err.hint.unwrap_or_default().contains("--replace-key"));
    fs::rename(hidden, &owner.mock).unwrap();
    let mut corrupt = fs::read(&stored).unwrap();
    corrupt.push(b'!');
    for (bytes, reason) in [
        (b"broken".to_vec(), "valid Sandyard secret header"),
        (corrupt, "could not be decrypted"),
    ] {
        write_private_file(&stored, &bytes);
        let err = owner
            .push_on(100, Some(&key), false, &dir, None)
            .unwrap_err();
        assert!(
            err.message.contains("github-app.app.100") && err.message.contains(reason),
            "{err:?}"
        );
        assert!(
            err.hint.as_deref().unwrap().contains(&format!(
                "sandyard push on --app-id 100 --key-file {} --replace-key",
                shell_like(&key)
            )),
            "{err:?}"
        );
        assert_eq!(fs::read(&stored).unwrap(), bytes);
        owner.push_on(100, Some(&key), true, &dir, None).unwrap();
        assert_eq!(
            load_app_key(&owner.paths, 100, &owner.mock)
                .unwrap()
                .as_bytes(),
            fs::read(&key).unwrap()
        );
    }
}

/// The plain key of Sandyard 0.2, in a store that now encrypts: `push on` with Enter stores it
/// encrypted under the App's own name, and then no plain copy is left. Stopped after the new key
/// was written, before or after the record, the next `push on` with Enter removes the old file.
#[test]
fn enter_leaves_no_plain_copy_of_a_key_of_0_2() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "old-plain");
    let old = old_store(&owner, OldKey::PrivateFile);
    move_app_store_with(&owner.paths, &mut std::io::sink()).unwrap();
    let old_file = owner.data("secrets/github-app.private-key");
    let record = owner.data("push/apps/100.json");
    let plain = fs::read(&old_file).unwrap();
    assert!(plain.starts_with(b"sandyard-secret-v1:raw\n"));
    let moved = fs::read(&record).unwrap();
    // The store is pinned by one key that is stored encrypted.
    store_scoped_with_creds_bin(
        &owner.paths,
        SecretScope::ApiKey,
        "model",
        b"made-up-api-key-of-the-test",
        &owner.mock,
    )
    .unwrap();
    let new_file = owner.data("secrets/github-app.app.100");
    let encrypted_and_same = || {
        let written = fs::read(&new_file).unwrap();
        assert!(written.starts_with(b"sandyard-secret-v1:systemd-creds\n"));
        let key = load_app_key(&owner.paths, 100, &owner.mock).unwrap();
        assert_eq!(key.as_bytes(), old.pem.as_slice());
    };
    // The control: before, the plain file is there and nothing else.
    assert!(!new_file.exists());

    owner.push_on(100, None, false, &old.a_dir, None).unwrap();
    encrypted_and_same();
    assert!(!old_file.exists(), "a plain copy is left");
    let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
    assert!(!rec.key_from_0_2);

    // Stopped after the new key and the record were written.
    write_private_file(&old_file, &plain);
    owner.push_on(100, None, false, &old.a_dir, None).unwrap();
    encrypted_and_same();
    assert!(!old_file.exists(), "after a stop behind the record");

    // Stopped after the new key, before the record.
    write_private_file(&old_file, &plain);
    write_private_file(&record, &moved);
    assert!(
        load_scoped_app_record(&owner.paths, 100)
            .unwrap()
            .unwrap()
            .key_from_0_2
    );
    owner.push_on(100, None, false, &old.a_dir, None).unwrap();
    encrypted_and_same();
    assert!(!old_file.exists(), "after a stop before the record");
    owner.route(&old.a, "a-one", None).unwrap();
}

/// A key of the App that was stored without encryption, as on Ubuntu 24.04, stops pushing once
/// another key is stored encrypted after an upgrade to systemd 256. `push on` with Enter stores the
/// same key again, encrypted, so the owner needs no new key, and nothing prints it.
#[test]
fn a_plain_app_key_in_a_store_that_now_encrypts_is_stored_again_without_a_new_key() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "upgraded");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &a, "one");
    let key = owner.base.join("k.pem");
    let pem = generate_throwaway_rsa_pem(false);
    write_private_file(&key, &pem);
    // Before the upgrade: this computer cannot encrypt.
    let none = Path::new("/nonexistent/systemd-creds");
    run_push_on_with(
        &owner.paths,
        Some("100"),
        Some(&key),
        false,
        Some(&dir),
        None,
        none,
        &owner.endpoint,
        false,
        &mut Cursor::new(b""),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap();
    let stored = owner.data("secrets/github-app.app.100");
    assert!(
        fs::read(&stored)
            .unwrap()
            .starts_with(b"sandyard-secret-v1:raw\n")
    );
    owner.route(&a, "one", None).unwrap();
    // As the guide says, the owner deletes the file of the key.
    fs::remove_file(&key).unwrap();

    // After the upgrade, one key is stored encrypted, and the store is pinned to it.
    store_scoped_with_creds_bin(
        &owner.paths,
        SecretScope::ApiKey,
        "model",
        b"made-up-api-key-of-the-test",
        &owner.mock,
    )
    .unwrap();
    // The control: the plain key is given to no yard any more.
    assert_eq!(
        owner.route(&a, "one", None).unwrap_err(),
        "app-credentials-missing"
    );
    let err = load_app_key(&owner.paths, 100, &owner.mock).unwrap_err();
    assert!(err.message.contains("unencrypted"), "{err:?}");

    let said = owner.push_on(100, None, false, &dir, None).unwrap();
    let written = fs::read(&stored).unwrap();
    assert!(
        written.starts_with(b"sandyard-secret-v1:systemd-creds\n"),
        "{}",
        String::from_utf8_lossy(&written[..40.min(written.len())])
    );
    assert_eq!(
        load_app_key(&owner.paths, 100, &owner.mock)
            .unwrap()
            .as_bytes(),
        pem.as_slice()
    );
    owner.route(&a, "one", None).unwrap();
    // No line of the key is printed.
    for line in String::from_utf8(pem).unwrap().lines() {
        if line.len() > 16 {
            assert!(!said.contains(line), "{said}");
        }
    }
}

/// A key of the App stored without encryption in a store that nothing has pinned yet: `push on`
/// with Enter stores it encrypted once this computer can encrypt, and leaves it as it is while it
/// cannot.
#[test]
fn enter_encrypts_a_plain_app_key_once_this_computer_can() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "unpinned");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let key = owner.base.join("k.pem");
    let pem = generate_throwaway_rsa_pem(false);
    write_private_file(&key, &pem);
    let none = Path::new("/nonexistent/systemd-creds");
    let push_on = |creds: &Path, key_file: Option<&Path>| {
        run_push_on_with(
            &owner.paths,
            Some("100"),
            key_file,
            false,
            Some(&dir),
            None,
            creds,
            &owner.endpoint,
            key_file.is_none(),
            &mut Cursor::new(b"\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
    };
    push_on(none, Some(&key)).unwrap();
    fs::remove_file(&key).unwrap();
    let stored = owner.data("secrets/github-app.app.100");
    let plain = fs::read(&stored).unwrap();
    assert!(plain.starts_with(b"sandyard-secret-v1:raw\n"));

    // This computer cannot encrypt: Enter works, and the file stays the same.
    push_on(none, None).unwrap();
    assert_eq!(fs::read(&stored).unwrap(), plain);

    // Now it can.
    push_on(&owner.mock, None).unwrap();
    let written = fs::read(&stored).unwrap();
    assert!(
        written.starts_with(b"sandyard-secret-v1:systemd-creds\n"),
        "{}",
        String::from_utf8_lossy(&written[..40.min(written.len())])
    );
    assert_eq!(
        load_app_key(&owner.paths, 100, &owner.mock)
            .unwrap()
            .as_bytes(),
        pem.as_slice()
    );
    // An encrypted key stays the one file that it is.
    let ino = || {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&stored).unwrap().ino()
    };
    let before = ino();
    push_on(&owner.mock, None).unwrap();
    assert_eq!(ino(), before);
}

#[test]
fn rotation_last_revoke_and_a_leftover_key_that_blocks_nothing() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "rotation");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    let (key_1, key_2) = (owner.base.join("1.pem"), owner.base.join("2.pem"));
    write_private_file(&key_1, &generate_throwaway_rsa_pem(false));
    write_private_file(&key_2, &generate_throwaway_rsa_pem(true));
    owner.push_on(100, Some(&key_1), false, &dir, None).unwrap();
    let first = owner.number(&a, "one");

    // Another key without `--replace-key` refuses before GitHub is asked; with it, it rotates.
    let err = owner
        .push_on(100, Some(&key_2), false, &dir, None)
        .unwrap_err();
    assert!(
        err.hint
            .as_deref()
            .unwrap_or_default()
            .contains("--replace-key"),
        "{err:?}"
    );
    owner.push_on(100, Some(&key_2), true, &dir, None).unwrap();
    let stored = load_app_key(&owner.paths, 100, &owner.mock).unwrap();
    assert_eq!(stored.as_bytes(), fs::read(&key_2).unwrap().as_slice());
    assert_eq!(
        owner.number(&a, "one"),
        first,
        "same App and repository: the same number"
    );

    // The last revoke leaves the App and its key, and takes the project's settings.
    let said = owner.change(100, &dir, GrantChange::Revoke);
    assert!(said.contains("revoked access"), "{said}");
    assert!(
        load_scoped_app_record(&owner.paths, 100)
            .unwrap()
            .unwrap()
            .grants
            .is_empty()
    );
    assert_eq!(owner.target(&a, "one").unwrap(), None);
    assert!(
        !owner
            .data(&format!("push/projects/{}.json", a.project_id))
            .exists()
    );
    assert!(load_app_key(&owner.paths, 100, &owner.mock).is_ok());
    owner.change(100, &dir, GrantChange::Grant);
    assert_eq!(
        owner.target(&a, "one").unwrap(),
        None,
        "a grant alone turns nothing on"
    );
    owner.push_on(100, Some(&key_2), false, &dir, None).unwrap();
    assert!(owner.number(&a, "one") > first);

    // A key of 0.2 that no record names blocks nothing, and one line names it.
    store_scoped_with_creds_bin(
        &owner.paths,
        SecretScope::GitHubApp,
        "private-key",
        b"other",
        &owner.mock,
    )
    .unwrap();
    let said = owner.push_on(100, Some(&key_2), false, &dir, None).unwrap();
    assert!(
        said.contains("github-app.private-key` is left from Sandyard 0.2"),
        "{said}"
    );
    assert!(old_key_file(&owner).is_some(), "another key there stays");
    run_push_off(&owner.paths, Some(&dir), None).unwrap();
}

#[test]
fn replacing_the_app_key_keeps_the_selected_project_and_yard() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "replacement");
    let dir = init_named_git_project(
        &owner.base,
        "our project",
        "https://github.com/atlas-shipyard/a.git",
    );
    let project = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &project, "-one");
    create_yard_folder(&owner.paths, &project, "two");
    let key = owner.base.join("new key.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner
        .push_on(100, Some(&key), false, &dir, Some("-one"))
        .unwrap();
    let number = owner.number(&project, "-one");
    write_private_file(&key, &generate_throwaway_rsa_pem(true));
    let err = owner
        .push_on(100, Some(&key), false, &dir, Some("-one"))
        .unwrap_err();
    assert!(err.message.contains("different private key"), "{err:?}");
    let hint = err.hint.unwrap();
    assert!(hint.contains(&format!("sandyard push on --app-id 100 --key-file '{}' --replace-key --project '{}' --yard=-one`", key.display(), dir.display())), "{hint}");
    let out = owner.cli(
        &[
            "push",
            "on",
            "--app-id",
            "100",
            "--key-file",
            key.to_str().unwrap(),
            "--replace-key",
            "--project",
            dir.to_str().unwrap(),
            "--yard=-one",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(owner.number(&project, "-one"), number);
    assert_eq!(owner.target(&project, "two").unwrap(), None);
}

#[test]
fn revoking_the_old_app_names_the_app_that_still_serves_the_project() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "two-apps");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let project = identify_project(&dir).unwrap();
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    owner.push_on(200, Some(&key), false, &dir, None).unwrap();
    let number = owner.number(&project, "one");
    let said = owner.change(100, &dir, GrantChange::Revoke);
    assert_eq!(
        owner.route(&project, "one", Some(number)).unwrap().app_id,
        200
    );
    assert!(
        said.contains("Pushing with GitHub App 200 is unchanged"),
        "{said}"
    );
    assert!(!said.contains("stop pushing"), "{said}");

    let said = owner.change(200, &dir, GrantChange::Revoke);
    assert_eq!(
        owner.route(&project, "one", Some(number)),
        Err("pushing-disabled")
    );
    assert!(
        said.contains("stop pushing") && said.contains("need a new start"),
        "{said}"
    );
    assert!(!said.contains("is unchanged"), "{said}");
}

#[test]
fn numbers_never_come_back_and_a_damaged_record_is_put_aside() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "numbers");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &a, "one");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    let mut seen = vec![];
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    seen.push(owner.number(&a, "one"));

    // Another App and back, another repository and back: each time a new number.
    owner
        .push_on(200, Some(&key), false, &dir, Some("one"))
        .unwrap();
    assert_eq!(owner.target(&a, "two").unwrap(), None);
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    seen.push(owner.number(&a, "one"));
    let git = |args: &[&str]| {
        assert!(
            test_git::git_command(&dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/atlas-shipyard/b.git",
    ]);
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    seen.push(owner.number(&a, "one"));
    git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/atlas-shipyard/a.git",
    ]);
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    seen.push(owner.number(&a, "one"));
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "{seen:?}");

    // A damaged record refuses only for its projects. `push on --key-file` puts it aside and
    // starts again with numbers that were never given.
    let record = owner.data("push/apps/100.json");
    fs::write(&record, b"").unwrap();
    assert_eq!(
        owner.target(&a, "one").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    let said = owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    assert!(
        said.contains("put aside") && said.contains("sandyard push grant --app-id 100"),
        "{said}"
    );
    let aside: Vec<_> = fs::read_dir(record.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        aside
            .iter()
            .any(|n| n.to_string_lossy().starts_with("100.json.damaged-")),
        "{aside:?}"
    );
    let renewed = owner.number(&a, "one");
    assert!(renewed > *seen.last().unwrap());

    // `push off` and `push revoke` work with a damaged record: the settings alone close it.
    fs::write(&record, b"{").unwrap();
    run_push_off(&owner.paths, Some(&dir), Some(&YardId::new("one").unwrap())).unwrap();
    let cfg = settings_from(
        &fs::read(owner.data(&format!("push/projects/{}.json", a.project_id))).unwrap(),
    );
    assert!(!cfg.is_enabled_for_yard(&YardId::new("one").unwrap()));
    let said = owner.change(100, &dir, GrantChange::Revoke);
    assert!(said.contains("could not be read"), "{said}");
    assert!(
        !owner
            .data(&format!("push/projects/{}.json", a.project_id))
            .exists()
    );

    // Two grants with one project ID: the record counts as damaged. A new grant takes the other.
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    let mut rec: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let mut twin = rec["grants"][0].clone();
    twin["project"]["id"] = "f".repeat(64).into();
    rec["grants"].as_array_mut().unwrap().push(twin);
    fs::write(&record, serde_json::to_vec(&rec).unwrap()).unwrap();
    assert_eq!(
        owner.target(&a, "one").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&record).unwrap();
    store_app_for_test(
        &owner.paths,
        100,
        Some(&fs::read(&key).unwrap()),
        Some(&owner.mock),
        &[(&a.project_id, &"f".repeat(64))],
    )
    .unwrap();
    owner.change(100, &dir, GrantChange::Grant);
    let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
    assert_eq!(rec.grants.len(), 1);
    assert_eq!(rec.grants[0].project.id, a.grant_id);
}

#[test]
fn push_off_writes_the_new_number_before_it_takes_the_permission_away() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "off-order");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    create_yard_folder(&owner.paths, &a, "one");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    let old = owner.number(&a, "one");
    let args = [
        "push",
        "off",
        "--project",
        dir.to_str().unwrap(),
        "--yard",
        "one",
    ];
    let stopped = owner.cli(&args, Some(1));
    assert_eq!(
        stopped.status.code(),
        Some(99),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    // Stopped after its first write, yard `one` is off or on with a new number, never the old.
    if let Some(t) = owner.target(&a, "one").unwrap() {
        assert!(t.generation.unwrap() > old);
    }
    assert!(owner.cli(&args, None).status.success());
    owner
        .push_on(100, Some(&key), false, &dir, Some("one"))
        .unwrap();
    assert!(
        owner.number(&a, "one") > old,
        "the yard started with the old number must start again"
    );
    assert_eq!(
        owner.route(&a, "one", Some(old)).unwrap_err(),
        "pushing-disabled"
    );
    let settings = owner.data(&format!("push/projects/{}.json", a.project_id));
    write_private_file(&settings, b"broken");
    let off = owner.cli(&args, None);
    assert!(off.status.success());
    let said = String::from_utf8(off.stdout).unwrap();
    assert!(
        said.contains("whole project") && !said.contains("Only yard"),
        "{said}"
    );
    assert!(!settings.exists());
}

/// The push settings of a project: as this version writes them, with `format_version` 1 beside the
/// fields, or as 0.2 to 0.4 did, without it.
fn settings_from(bytes: &[u8]) -> ProjectPushConfig {
    let mut value: Value = serde_json::from_slice(bytes).unwrap();
    let version = value.as_object_mut().unwrap().remove("format_version");
    assert!(
        matches!(version, None | Some(Value::Number(_))),
        "{version:?}"
    );
    assert!(
        version.is_none_or(|v| v == 1),
        "a format that this version does not write"
    );
    serde_json::from_value(value).unwrap()
}

/// The names that `push on --yard` has put into the settings of `project`.
fn named_yards(owner: &Owner, project: &ProjectIdentity) -> Vec<String> {
    let settings = owner.data(&format!("push/projects/{}.json", project.project_id));
    match fs::read(settings) {
        Ok(cfg) => settings_from(&cfg).enabled_yards.into_iter().collect(),
        Err(_) => Vec::new(),
    }
}

/// A project with the yards `one` and `two`, each with pushing switched on by its name.
fn two_named_yards(owner: &Owner) -> (PathBuf, ProjectIdentity) {
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    for (yard, key) in [("one", Some(&*key)), ("two", None)] {
        create_yard_folder(&owner.paths, &a, yard);
        owner.push_on(100, key, false, &dir, Some(yard)).unwrap();
    }
    assert_eq!(named_yards(owner, &a), ["one", "two"]);
    (dir, a)
}

/// As a version before this one deleted a yard: the folder goes, and the settings keep the name.
fn delete_as_before(owner: &Owner, yard: &str) {
    fs::remove_dir_all(owner.paths.yard_dir(&YardId::new(yard).unwrap())).unwrap();
}

/// What `push on --yard NAME` gave to a yard must not pass on to a later yard with its name.
#[test]
fn a_deleted_yard_takes_its_name_out_of_the_push_settings() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "delete-name");
    let (dir, a) = two_named_yards(&owner);
    // The control: both yards push, with the number of the project.
    let old = owner.number(&a, "one");
    assert_eq!(owner.number(&a, "two"), old);
    let delete = |yard| {
        let project = dir.to_str().unwrap();
        owner.cli(&["delete", "--project", project, "--yard", yard], None)
    };

    // While the settings cannot be changed, the yard keeps its name, and so no other one gets it.
    let store = fs::File::open(owner.data("push")).unwrap();
    store.lock().unwrap();
    let refused = delete("one");
    assert_eq!(refused.status.code(), Some(REFUSAL_EXIT_CODE));
    let said = String::from_utf8(refused.stderr).unwrap();
    assert!(said.starts_with("sandyard: refused: yard-busy\n"), "{said}");
    assert!(
        said.contains("the settings of pushing") && said.contains("Nothing was deleted."),
        "{said}"
    );
    // By the time the owner tries again, the same name may belong to another yard.
    let project = sandyard::escape::shell_name(dir.as_os_str().as_encoded_bytes());
    let hint = format!(
        "Run `sandyard push off --project {project} --yard one`. Before deleting anything, \
         run `sandyard ls` to inspect your yards, choose the yard again, and run \
         `sandyard delete --dry-run --yard=NAME` for a fresh preview.\n"
    );
    assert!(said.ends_with(&hint), "{said}");
    assert!(owner.paths.yard_dir(&YardId::new("one").unwrap()).exists());
    assert_eq!(named_yards(&owner, &a), ["one", "two"]);
    drop(store);

    let deleted = delete("one");
    assert!(
        deleted.status.success(),
        "{}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert_eq!(named_yards(&owner, &a), ["two"]);
    // A new yard gets the name, and nothing with it.
    create_yard_folder(&owner.paths, &a, "one");
    assert_eq!(owner.target(&a, "one").unwrap(), None);
    assert_eq!(
        owner.route(&a, "one", Some(old)).unwrap_err(),
        "pushing-disabled"
    );
    // The other yard is as it was.
    assert_eq!(owner.number(&a, "two"), old);
    // Pushing switched on for the new yard is another permission than the one that is gone.
    owner.push_on(100, None, false, &dir, Some("one")).unwrap();
    assert!(owner.number(&a, "one") > old);

    // With the last name the settings go, as after `push off`.
    assert!(delete("two").status.success());
    assert!(delete("one").status.success());
    assert!(
        !owner
            .data(&format!("push/projects/{}.json", a.project_id))
            .exists()
    );
}

/// A version before this one, and a `push on --yard` that ended after its yard was deleted, leave
/// the name of a yard that is gone in the settings.
#[test]
fn a_new_yard_takes_nothing_over_from_an_earlier_one_with_its_name() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "new-name");
    let (_, a) = two_named_yards(&owner);
    let old = owner.number(&a, "one");
    delete_as_before(&owner, "one");
    // The control: this is what the next yard `one` would take over.
    assert_eq!(owner.number(&a, "one"), old);

    create_yard_folder(&owner.paths, &a, "one");
    assert_eq!(named_yards(&owner, &a), ["two"]);
    assert_eq!(owner.target(&a, "one").unwrap(), None);
    assert_eq!(
        owner.route(&a, "one", Some(old)).unwrap_err(),
        "pushing-disabled"
    );
    assert_eq!(owner.number(&a, "two"), old);

    // While the settings cannot be changed, no yard gets a name that they hold.
    delete_as_before(&owner, "two");
    let store = fs::File::open(owner.data("push")).unwrap();
    store.lock().unwrap();
    let two = YardId::new("two").unwrap();
    let refused = acquire_yard(&owner.paths, &a, None, Some(&two)).unwrap_err();
    assert!(
        refused.message.contains("the settings of pushing")
            && refused.message.ends_with("No yard was made."),
        "{refused:?}"
    );
    let hint = refused.hint.unwrap();
    assert!(hint.contains("sandyard push off --yard two"), "{hint}");
    // The settings were busy, and they stop every name: another name is no way out.
    assert!(
        hint.starts_with("Start again.") && !hint.contains("another name"),
        "{hint}"
    );
    let left: Vec<_> = fs::read_dir(&owner.paths.yards_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["one"]);
    assert_eq!(named_yards(&owner, &a), ["two"]);
    drop(store);
    create_yard_folder(&owner.paths, &a, "two");
    assert_eq!(owner.target(&a, "two").unwrap(), None);
}

/// The project can be gone when the owner deletes its yard, and come back later. The number of the
/// yard is another one then too, so nothing that a run of the old yard held works again.
#[test]
fn a_yard_of_a_project_that_was_moved_away_loses_its_number_too() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "moved-away");
    let (dir, a) = two_named_yards(&owner);
    let old = owner.number(&a, "one");
    let away = dir.with_file_name("away");
    fs::rename(&dir, &away).unwrap();
    let deleted = owner.cli(&["delete", "--yard", "one"], None);
    assert!(
        deleted.status.success(),
        "{}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert_eq!(named_yards(&owner, &a), ["two"]);

    fs::rename(&away, &dir).unwrap();
    assert_eq!(identify_project(&dir).unwrap().grant_id, a.grant_id);
    create_yard_folder(&owner.paths, &a, "one");
    owner.push_on(100, None, false, &dir, Some("one")).unwrap();
    assert!(owner.number(&a, "one") > old);
    assert_eq!(
        owner.route(&a, "one", Some(old)).unwrap_err(),
        "pushing-disabled"
    );
    // The other yard is as it was.
    assert_eq!(owner.number(&a, "two"), old);
}

#[test]
fn push_on_refuses_a_yard_that_cannot_name_a_branch() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "branch-name");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let project = identify_project(&dir).unwrap();
    let key = owner.base.join("key.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    for yard in ["build.lock", "v1..v2"] {
        create_yard_folder(&owner.paths, &project, yard);
        let err = owner
            .push_on(100, Some(&key), false, &dir, Some(yard))
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert!(
            err.message.contains(&format!("agent/{yard}/"))
                && err.message.contains("no valid Git branch"),
            "{err}"
        );
        assert!(owner.target(&project, yard).unwrap().is_none());
        assert!(!owner.data("secrets/github-app.app.100").exists());
    }
    create_yard_folder(&owner.paths, &project, "v1.2");
    owner
        .push_on(100, Some(&key), false, &dir, Some("v1.2"))
        .unwrap();
    assert_eq!(owner.target(&project, "v1.2").unwrap().unwrap().app_id, 100);
}

#[test]
fn a_project_wide_push_plan_warns_when_no_branch_can_use_the_yard_name() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "branch-plan");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let key = owner.base.join("key.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    let preview = |yard, push: &str, warn| {
        let out = owner.cli(
            &[
                "run",
                "--dry-run",
                "--project",
                dir.to_str().unwrap(),
                "--yard",
                yard,
                "--",
                "true",
            ],
            None,
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said = String::from_utf8(out.stdout).unwrap();
        assert!(
            said.contains(&format!("new yard {yard}")) && said.contains(&format!("Push: {push}\n")),
            "{said}"
        );
        assert_eq!(said.contains("no valid Git branch"), warn, "{said}");
        if warn {
            assert!(
                said.contains(&format!("agent/{yard}/")) && said.contains("pull requests"),
                "{said}"
            );
        }
    };
    preview("build.lock", "off", false);
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    preview("v1.2", "on", false);
    preview("build.lock", "on", true);
    preview("v1..v2", "on", true);
}

/// A preview writes nothing, so the name of a yard that was deleted by hand is still in the
/// settings. The start takes it out before it makes the yard, and the preview says the same.
#[test]
fn a_preview_of_a_new_yard_shows_no_pushing_of_an_earlier_one() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "preview-name");
    let (dir, a) = two_named_yards(&owner);
    let preview = |yard| {
        let project = dir.to_str().unwrap();
        let words = [
            "run",
            "--dry-run",
            "--project",
            project,
            "--yard",
            yard,
            "--",
            "true",
        ];
        let done = owner.cli(&words, None);
        let said = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{said}");
        String::from_utf8(done.stdout).unwrap()
    };
    let shows = |yard, new: bool, push: &str| {
        let said = preview(yard);
        assert_eq!(said.contains(&format!("new yard {yard}")), new, "{said}");
        for line in ["Push", "Pull requests"] {
            assert!(said.contains(&format!("\n{line}: {push}\n")), "{said}");
        }
    };
    // The control: the yard is there and pushes.
    shows("one", false, "on");
    delete_as_before(&owner, "one");
    shows("one", true, "off");
    shows("two", false, "on");
    assert_eq!(named_yards(&owner, &a), ["one", "two"]);

    // Pushing for the whole project is on for a new yard too.
    owner.push_on(100, None, false, &dir, None).unwrap();
    shows("one", true, "on");
    // And the start itself agrees.
    create_yard_folder(&owner.paths, &a, "one");
    assert!(owner.target(&a, "one").unwrap().is_some());
    assert_eq!(named_yards(&owner, &a), ["two"]);
}

/// Runs its closure when `push on` asks the owner for the key, and answers with Enter.
struct Meanwhile<F: FnMut()>(F);

impl<F: FnMut()> std::io::Read for Meanwhile<F> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        (self.0)();
        buffer[0] = b'\n';
        Ok(1)
    }
}

/// `push on --yard NAME` is for the yard that has this name when the owner types it. It can wait
/// for the owner and for GitHub, and a yard that gets the name meanwhile gets no pushing.
#[test]
fn push_on_for_a_yard_that_is_replaced_meanwhile_opens_nothing() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "replaced");
    let (dir, a) = two_named_yards(&owner);
    let one = YardId::new("one").unwrap();
    let project = dir.to_str().unwrap();
    let off = ["push", "off", "--project", project, "--yard", "one"];
    let push_on = |meanwhile: &mut dyn FnMut()| {
        assert!(owner.cli(&off, None).status.success());
        assert_eq!(named_yards(&owner, &a), ["two"]);
        run_push_on_with(
            &owner.paths,
            Some("100"),
            None,
            false,
            Some(&dir),
            Some(&one),
            &owner.mock,
            &owner.endpoint,
            true,
            &mut std::io::BufReader::with_capacity(1, Meanwhile(meanwhile)),
            &mut Vec::new(),
            &mut Vec::new(),
        )
    };
    // The control: the same command for a yard that stays.
    push_on(&mut || ()).unwrap();
    assert_eq!(named_yards(&owner, &a), ["one", "two"]);

    let replace = || {
        delete_as_before(&owner, "one");
        create_yard_folder(&owner.paths, &a, "one");
    };
    let delete = || delete_as_before(&owner, "one");
    for meanwhile in [&replace as &dyn Fn(), &delete] {
        let refused = push_on(&mut || meanwhile()).unwrap_err();
        assert!(
            refused.message.contains("yard one was deleted while")
                && refused.message.ends_with("Nothing was changed."),
            "{refused:?}"
        );
        assert_eq!(named_yards(&owner, &a), ["two"]);
        assert_eq!(owner.target(&a, "one").unwrap(), None);
    }
}

/// The owner can take such a name out by hand, although no yard has it.
#[test]
fn push_off_takes_out_the_name_of_a_yard_that_is_gone() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "off-gone");
    let (dir, a) = two_named_yards(&owner);
    delete_as_before(&owner, "one");
    let off = |yard| {
        let project = dir.to_str().unwrap();
        owner.cli(&["push", "off", "--project", project, "--yard", yard], None)
    };
    // The control: a name that the settings do not hold needs its yard, so a slip is noticed.
    let slip = off("oen");
    assert_eq!(slip.status.code(), Some(REFUSAL_EXIT_CODE));
    assert_eq!(named_yards(&owner, &a), ["one", "two"]);

    let gone = off("one");
    assert!(
        gone.status.success(),
        "{}",
        String::from_utf8_lossy(&gone.stderr)
    );
    let said = String::from_utf8(gone.stdout).unwrap();
    assert!(said.starts_with("Pushing off: "), "{said}");
    assert!(said.contains("yard one"), "{said}");
    assert_eq!(named_yards(&owner, &a), ["two"]);
    assert_eq!(owner.target(&a, "one").unwrap(), None);
    assert!(owner.target(&a, "two").unwrap().is_some());

    // Settings that cannot be read may hold the name: then `push off` closes the whole project.
    delete_as_before(&owner, "two");
    let settings = owner.data(&format!("push/projects/{}.json", a.project_id));
    write_private_file(&settings, b"broken");
    assert!(off("two").status.success());
    assert!(!settings.exists());
}

/// A security chip that is busy leaves the key where it is. The route then says "try again", as a
/// key route does (`key-internal`), and not that the owner must store the key again. And a
/// refusal with these words does not take back the tokens of the run.
#[test]
fn an_app_key_that_is_not_decrypted_at_the_moment_is_not_called_missing() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "busy-chip");
    let (_, a) = two_named_yards(&owner);
    let number = owner.number(&a, "one");
    let route_with = |creds: &Path| {
        verify_active_push_for_test(
            &owner.paths,
            &a.project_id,
            &a.grant_id,
            &YardId::new("one").unwrap(),
            "atlas-shipyard/a",
            None,
            Some(number),
            creds,
        )
    };
    // The control: the key is read.
    route_with(&owner.mock).unwrap();

    let busy = owner.base.join("busy-creds");
    install::write(
        &busy,
        "#!/bin/sh\necho 'Device or resource busy' >&2\nexit 1\n",
        0o700,
    );
    let key = owner.data("secrets/github-app.app.100");
    let stored = fs::read(&key).unwrap();
    assert_eq!(route_with(&busy).unwrap_err(), "yard-busy");
    assert_eq!(fs::read(&key).unwrap(), stored);
    // The chip is free again, and nothing had to be stored again.
    route_with(&owner.mock).unwrap();

    // A key that is gone, and one that is no key, are still called missing.
    write_private_file(&key, b"damaged");
    assert_eq!(route_with(&busy).unwrap_err(), "app-credentials-missing");
    fs::remove_file(&key).unwrap();
    assert_eq!(route_with(&busy).unwrap_err(), "app-credentials-missing");
}

/// GitHub can fail to revoke the short-lived tokens of the rule check and of finding the
/// repository. They were never in a yard, and the owner still reads that one is left: with
/// `push on` in the terminal (a start writes the same sentence into the log of its run).
#[test]
fn a_token_of_the_rule_check_that_github_does_not_revoke_is_reported() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "kept-check-token");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    let revocations = || {
        let all = owner.server.requests.lock().unwrap();
        all.iter().filter(|r| r.method == "DELETE").count()
    };

    // The fake keeps every token and answers 500. The first `push on` finds the repository
    // with one token and checks the rule with another.
    fs::write(owner.base.join("keep-tokens"), "").unwrap();
    let said = owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    assert_eq!(revocations(), 2, "the control: Sandyard asked for both");
    assert!(
        said.contains(
            "sandyard: note: GitHub did not revoke 2 short-lived tokens of the rule check when \
             Sandyard asked for it. They never were in a yard, and each ends by itself within \
             the hour."
        ),
        "{said}"
    );
    // The repository is known now, so the next check has one token.
    let said = owner.push_on(100, None, false, &dir, None).unwrap();
    assert!(
        said.contains(
            "sandyard: note: GitHub did not revoke a short-lived token of the rule check when \
             Sandyard asked for it. It never was in a yard, and ends by itself within the hour."
        ),
        "{said}"
    );

    // A check that refuses says it too, and the log of a start reads the fixed words out of that
    // refusal, with nothing else of it.
    let one = "GitHub did not revoke a short-lived token of the rule check when Sandyard asked \
               for it. It never was in a yard, and ends by itself within the hour.";
    fs::write(owner.base.join("rule-with-bypass"), "").unwrap();
    let refused = owner.push_on(100, None, false, &dir, None).unwrap_err();
    assert!(refused.message.ends_with(one), "{refused:?}");
    assert!(refused.message.len() > one.len() + 20, "{refused:?}");
    assert_eq!(rule_tokens_not_revoked_in(&refused).as_deref(), Some(one));

    // The control: a token that GitHub revokes is not spoken of.
    fs::remove_file(owner.base.join("keep-tokens")).unwrap();
    let before = revocations();
    let refused = owner.push_on(100, None, false, &dir, None).unwrap_err();
    assert_eq!(
        revocations(),
        before + 1,
        "the control: the check had a token"
    );
    assert!(!refused.message.contains("did not revoke"), "{refused:?}");
    assert_eq!(rule_tokens_not_revoked_in(&refused), None);
    fs::remove_file(owner.base.join("rule-with-bypass")).unwrap();
    let said = owner.push_on(100, None, false, &dir, None).unwrap();
    assert!(!said.contains("did not revoke"), "{said}");
}

#[test]
fn a_grant_removes_settings_that_a_stopped_revoke_left() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "grant-settings");
    let dir = init_named_git_project(
        &owner.base,
        "a's shop",
        "https://github.com/atlas-shipyard/a.git",
    );
    let a = identify_project(&dir).unwrap();
    let key = owner.base.join("k.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    owner.write_settings(&settings(&a, "a", 100, &["two", "three"]));
    let args = [
        "push",
        "revoke",
        "--app-id",
        "100",
        "--project",
        dir.to_str().unwrap(),
    ];
    assert_eq!(owner.cli(&args, Some(1)).status.code(), Some(99));
    assert!(
        owner
            .data(&format!("push/projects/{}.json", a.project_id))
            .exists()
    );
    assert_eq!(owner.target(&a, "one").unwrap(), None);
    let said = owner.change(100, &dir, GrantChange::Grant);
    let folder = sandyard::escape::shell_name(dir.as_os_str().as_encoded_bytes());
    let next = format!("`sandyard push on --app-id 100 --yard NAME --project {folder}`");
    assert!(said.contains(&next), "{said}");
    assert!(
        said.contains("does not switch pushing on") && said.contains("three, two"),
        "{said}"
    );
    // Only the next `push on` says what is on.
    assert_eq!(owner.target(&a, "one").unwrap(), None);
}

/// Starts a reader that decrypts through the gate, waits until it is inside the decryption, and
/// returns it with what `during` gave.
fn while_decrypting<T: Send + 'static, R>(
    owner: &Owner,
    reader: impl FnOnce() -> T + Send + 'static,
    during: impl FnOnce() -> R,
) -> (T, R) {
    fs::write(creds_file(&owner.mock, "gate"), b"").unwrap();
    let reading = thread::spawn(reader);
    let started = creds_file(&owner.mock, "decrypt-started");
    while !started.exists() {
        thread::sleep(Duration::from_millis(5));
    }
    let done = during();
    // Everything above ran while the reader was still inside its decryption.
    assert!(!reading.is_finished());
    fs::write(creds_file(&owner.mock, "release"), b"").unwrap();
    let read = reading.join().unwrap();
    for name in ["gate-taken", "decrypt-started", "release"] {
        fs::remove_file(creds_file(&owner.mock, name)).unwrap();
    }
    (read, done)
}

#[test]
fn a_reader_decrypts_without_the_lock_and_compares_number_and_key_again() {
    let tmp = target_tempdir();
    let owner = Owner::new(tmp.path(), "readers");
    let dir = init_named_git_project(&owner.base, "a", "https://github.com/atlas-shipyard/a.git");
    let a = identify_project(&dir).unwrap();
    let (key_1, key_2) = (owner.base.join("1.pem"), owner.base.join("2.pem"));
    write_private_file(&key_1, &generate_throwaway_rsa_pem(false));
    write_private_file(&key_2, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key_1), false, &dir, None).unwrap();
    let number = owner.number(&a, "one");
    let owner = Arc::new(owner);

    // Off and on while a route decrypts: the number changed, so the old one is refused.
    let reader = Arc::clone(&owner);
    let a_read = a.clone();
    let (read, ()) = while_decrypting(
        &owner,
        move || reader.route(&a_read, "one", Some(number)),
        || {
            run_push_off(&owner.paths, Some(&dir), None).unwrap();
            owner.push_on(100, Some(&key_1), false, &dir, None).unwrap();
        },
    );
    assert_eq!(read.unwrap_err(), "pushing-disabled");

    // The same without a number to compare: the reader looks again and takes the new number.
    let before = owner.number(&a, "one");
    let reader = Arc::clone(&owner);
    let a_read = a.clone();
    let (read, ()) = while_decrypting(
        &owner,
        move || reader.route(&a_read, "one", None),
        || {
            run_push_off(&owner.paths, Some(&dir), None).unwrap();
            owner.push_on(100, Some(&key_1), false, &dir, None).unwrap();
        },
    );
    let now = owner.number(&a, "one");
    assert!(now > before);
    assert_eq!(read.unwrap().generation, Some(now));

    // The key replaced while a reader decrypts: it decrypts again and gets the new key.
    let reader = Arc::clone(&owner);
    let (read, ()) = while_decrypting(
        &owner,
        move || load_app_key(&reader.paths, 100, &reader.mock).unwrap(),
        || {
            owner.push_on(100, Some(&key_2), true, &dir, None).unwrap();
        },
    );
    assert_eq!(read.as_bytes(), fs::read(&key_2).unwrap().as_slice());

    // A revoke ends while a reader decrypts, and the reader is refused.
    let reader = Arc::clone(&owner);
    let a_read = a.clone();
    let (read, said) = while_decrypting(
        &owner,
        move || reader.route(&a_read, "one", None),
        || owner.change(100, &dir, GrantChange::Revoke),
    );
    assert!(said.contains("revoked access"), "{said}");
    assert_eq!(read.unwrap_err(), "pushing-disabled");

    // Eight yards are inside their decryption at the same moment, and all get their answer.
    owner.change(100, &dir, GrantChange::Grant);
    owner.push_on(100, Some(&key_2), false, &dir, None).unwrap();
    fs::write(creds_file(&owner.mock, "barrier"), b"8").unwrap();
    let readers: Vec<_> = (1..=8)
        .map(|i| {
            let (owner, a) = (Arc::clone(&owner), a.clone());
            thread::spawn(move || owner.route(&a, &format!("yard-{i}"), None))
        })
        .collect();
    for reader in readers {
        assert_eq!(reader.join().unwrap().unwrap().app_id, 100);
    }
}

#[test]
fn connect_blocking_restores_caller_idle_after_handshake() {
    let tmp = target_tempdir();
    let server = FakeGitHubServer::start(
        tmp.path(),
        "api.github.test",
        Arc::new(|_req| CannedReply::json(200, &json!({}))),
    );
    let endpoint = server.trusted_endpoint("api.github.test");
    // After the handshake, the caller's own limit holds.
    let stream = endpoint.connect_blocking(Duration::from_secs(77)).unwrap();
    assert_eq!(
        stream.sock.read_timeout().unwrap(),
        Some(Duration::from_secs(77))
    );
    assert_eq!(
        stream.sock.write_timeout().unwrap(),
        Some(Duration::from_secs(77))
    );
    drop(stream);
}

/// An App grant given in a linked worktree records that path too, and `push revoke --project` with
/// it takes the grant back after the worktree is gone. A folder that holds another repository now
/// means that one first; the grant of the earlier repository goes only when it has none, with a
/// note.
#[test]
fn an_app_grant_from_a_linked_worktree_is_revoked_by_its_path_after_it_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let owner = Owner::new(tmp.path(), "worktrees");
    let url = "https://github.com/atlas-shipyard/a.git";
    let dir = init_named_git_project(&owner.base, "a", url);
    let git = |args: &[&str]| {
        let out = test_git::git_command(&dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let linked = owner.base.join("a-feature");
    let other = owner.base.join("a-other");
    git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "feature",
        linked.to_str().unwrap(),
    ]);
    git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "other",
        other.to_str().unwrap(),
    ]);
    let key = owner.base.join("key.pem");
    write_private_file(&key, &generate_throwaway_rsa_pem(false));
    owner.push_on(100, Some(&key), false, &dir, None).unwrap();
    let grant = || {
        let rec = load_scoped_app_record(&owner.paths, 100).unwrap().unwrap();
        rec.grants.first().map(|g| g.project.clone())
    };
    assert!(grant().unwrap().worktrees.is_empty());
    let number = owner.number(&identify_project(&dir).unwrap(), "one");

    // `push grant` in one worktree and `push on` in another: one grant, both paths.
    let said = owner.change(100, &linked, GrantChange::Grant);
    assert!(said.contains("already has access"), "{said}");
    owner.push_on(100, None, false, &other, None).unwrap();
    let recorded = grant().unwrap();
    assert_eq!(recorded.folder, dir);
    assert_eq!(recorded.worktrees, [linked.clone(), other.clone()]);
    assert_eq!(
        owner.number(&identify_project(&linked).unwrap(), "one"),
        number,
        "a path changes no permission"
    );

    git(&["worktree", "remove", "--force", linked.to_str().unwrap()]);
    git(&["worktree", "remove", "--force", other.to_str().unwrap()]);
    let never = owner.base.join("a-never");
    // Positive control: a path that granted nothing finds nothing.
    let said = owner.change(100, &never, GrantChange::Revoke);
    assert!(
        said.contains("No recorded folder matched. Nothing was revoked."),
        "{said}"
    );
    let said = owner.change(100, &linked, GrantChange::Revoke);
    assert!(said.contains("revoked access"), "{said}");
    assert!(!said.contains("no longer at"), "{said}");
    assert_eq!(grant(), None);

    // Another repository at the path of the main checkout, without a grant.
    owner.change(100, &dir, GrantChange::Grant);
    fs::rename(owner.base.join("a"), owner.base.join("a-moved")).unwrap();
    let again = init_named_git_project(&owner.base, "a", url);
    assert_eq!(again, dir);
    let said = owner.change(100, &dir, GrantChange::Revoke);
    assert!(
        said.contains(&format!(
            "That grant was of a repository that is no longer at `{}`. The repository there now \
             had no grant for GitHub App 100.",
            dir.display()
        )),
        "{said}"
    );
    assert_eq!(grant(), None);
}
