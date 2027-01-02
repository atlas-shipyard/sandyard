//! The key route (card K02): F66 (the scan of a running yard), F67 to F71, and F30's verified
//! HTTPS upstream, against fake servers with good and bad certificates. Nothing here talks to a
//! real service, and every key, certificate and marker is made up by the test.
//!
//! Where each group runs:
//! - the plan, and the real route process with a stand-in for the filter that hands each request
//!   over as the filter does: anywhere (it starts no sandbox);
//! - whole yards through the real program, with the scan of the yard for the key: the step "All
//!   tests of the supervisor" of `ci.yml`, which has `shop.example` on a "public" address.
//!
//! The fake servers are reached through the test file `test-github` of the owner (one line
//! `ADDRESS:PORT CA_FILE`), which a test build of the route process reads at each request. The
//! certificate is still checked against the key's host, and against that one authority only.

mod helpers;

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use helpers::failpoints::outside;
use helpers::owner::{Owner, end};
use helpers::terminal::Window;
use sandyard::keys::{
    keys_dir_path, run_key_add_scoped_with, run_key_add_with, run_key_grant_change_with,
    run_key_ls_with, run_key_rm_with, scoped_keys_dir_path,
};
use sandyard::routes::{
    KEY_ROUTE_DOMAIN, RouteHandle, RouteKind, RoutePlan, RouteSpec, SkippedKey, hand_over,
    plan_project_routes, plan_told_routes, route_link, spawn_route_process,
};
use sandyard::types::{
    AllowedServer, ConnectionDecision, GrantChange, KeyBinding, LogEvent, PresetKind,
    ProjectIdentity, RefusalKind, Rules, RunId, SandyardPaths, SandyardResult, StartAccess,
    ToldRoutes, YardId,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const HOST: &str = "model.example.com";
const OTHER_HOST: &str = "other.example.com";
const PATIENCE: Duration = Duration::from_secs(30);

fn tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn random_hex(bytes: usize) -> String {
    let mut random = vec![0u8; bytes];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    random.iter().map(|b| format!("{b:02x}")).collect()
}

/// A made-up key that no other text has, from its first character on.
fn made_up_key() -> String {
    format!("sk-{}-madeup-key", random_hex(24))
}

fn base64(bytes: &[u8], url: bool) -> String {
    let table: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Certificates, made here
// ---------------------------------------------------------------------------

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

/// A throwaway authority `NAME-ca.pem` with its key `NAME-ca.key`.
fn authority(dir: &Path, name: &str) -> PathBuf {
    let (pem, key) = (format!("{name}-ca.pem"), format!("{name}-ca.key"));
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN=Fake {name} CA"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-days",
            "1",
            "-keyout",
            &key,
            "-out",
            &pem,
        ],
        dir,
    );
    dir.join(pem)
}

/// A server certificate for `names`, signed by the authority `ca` (see [`authority`]). Returns
/// the files of the certificate and its key.
fn leaf(dir: &Path, ca: &str, file: &str, names: &[&str]) -> (PathBuf, PathBuf) {
    let (pem, key, csr, ext) = (
        format!("{file}.pem"),
        format!("{file}.key"),
        format!("{file}.csr"),
        format!("{file}.ext"),
    );
    openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            &format!("/CN={}", names[0]),
            "-keyout",
            &key,
            "-out",
            &csr,
        ],
        dir,
    );
    let sans: Vec<String> = names.iter().map(|n| format!("DNS:{n}")).collect();
    fs::write(
        dir.join(&ext),
        format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\nsubjectAltName={}\n",
            sans.join(",")
        ),
    )
    .unwrap();
    openssl(
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &format!("{ca}-ca.pem"),
            "-CAkey",
            &format!("{ca}-ca.key"),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            &ext,
            "-out",
            &pem,
        ],
        dir,
    );
    (dir.join(pem), dir.join(key))
}

struct Pki {
    /// The authority that the route is told to trust.
    ca: PathBuf,
    /// For both hosts of the keys, by that authority.
    good: (PathBuf, PathBuf),
    /// For another name, by that authority.
    wrong_name: (PathBuf, PathBuf),
    /// For both hosts, by an authority that nobody trusts.
    untrusted: (PathBuf, PathBuf),
    /// The other authority, for the control only.
    other_ca: PathBuf,
}

impl Pki {
    fn new(dir: &Path) -> Self {
        let ca = authority(dir, "trusted");
        let other_ca = authority(dir, "other");
        Self {
            good: leaf(dir, "trusted", "good", &[HOST, OTHER_HOST, "shop.example"]),
            wrong_name: leaf(dir, "trusted", "wrong", &["wrong.example.com"]),
            untrusted: leaf(
                dir,
                "other",
                "untrusted",
                &[HOST, OTHER_HOST, "shop.example"],
            ),
            ca,
            other_ca,
        }
    }
}

// ---------------------------------------------------------------------------
// Fake servers
// ---------------------------------------------------------------------------

/// What a fake server answers.
#[derive(Clone, Debug)]
enum Answer {
    /// 200, and echoes the credential it got: in a header, plain, in base64 at three positions, in
    /// base64url, split between two chunks, and cut after its first part at the end.
    Echo,
    /// A redirection to this address.
    Redirect(u16, String),
    /// A compressed answer.
    Gzip,
    /// No answer: the server reads the request and closes.
    Nothing,
    /// 200, with the credential that it got in the name of a header, in capitals if `true`.
    KeyInName(bool),
    /// A head longer than the route reads.
    LongHead,
    /// A first line that is no status.
    BadStatus,
    /// 200, and only the end of the connection ends the answer. With `false` the server stops
    /// without closing TLS.
    UntilTheEnd(bool),
    /// 206, with the credential that it got from its fifth character on, as a part of an answer
    /// would have it.
    Partial,
}

#[derive(Default)]
struct Seen {
    /// Each request as the server read it, after TLS.
    requests: Vec<Vec<u8>>,
    /// Every byte that came in on a plain server, before anything else.
    raw: Vec<u8>,
}

struct Fake {
    addr: SocketAddr,
    seen: Arc<Mutex<Seen>>,
    answer: Arc<Mutex<Answer>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

fn server_config(cert: &Path, key: &Path) -> Arc<rustls::ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    Arc::new(config)
}

/// Reads one request head and its body of `Content-Length`.
fn read_request(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&all[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if all.len() >= end + 4 + length {
                return Ok(all);
            }
        }
        let size = stream.read(&mut buffer)?;
        if size == 0 {
            return Ok(all);
        }
        all.extend_from_slice(&buffer[..size]);
    }
}

fn header_of(request: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    let head = text.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

fn echo_answer(request: &[u8]) -> Vec<u8> {
    let got = header_of(request, "x-api-key")
        .or_else(|| header_of(request, "authorization"))
        .unwrap_or_default();
    let got = got.strip_prefix("Bearer ").unwrap_or(&got).to_owned();
    let key = got.as_bytes();
    let (half, start) = (key.len() / 2, &key[..12.min(key.len())]);
    let mut body = Vec::new();
    for part in [
        format!("plain={got}\n"),
        format!("b64={}\n", base64(key, false)),
        format!("b64a={}\n", base64(&[b"a", key].concat(), false)),
        format!("b64ab={}\n", base64(&[b"ab", key].concat(), false)),
        format!("url={}\n", base64(key, true)),
    ] {
        let size = format!("{:x}\r\n", part.len());
        body.extend_from_slice(size.as_bytes());
        body.extend_from_slice(part.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    // The key split between two chunks.
    for part in [&key[..half], &key[half..]] {
        body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        body.extend_from_slice(part);
        body.extend_from_slice(b"\r\n");
    }
    // And the answer cut after the first part of the key.
    body.extend_from_slice(format!("{:x}\r\n", start.len() + 6).as_bytes());
    body.extend_from_slice(b"\ncut=");
    body.push(b' ');
    body.extend_from_slice(start);
    body.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Echo: {got}\r\n\
         Set-Cookie: session={got}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    answer.extend(body);
    answer
}

fn respond(answer: &Answer, request: &[u8]) -> Vec<u8> {
    match answer {
        Answer::Echo => echo_answer(request),
        Answer::Redirect(status, location) => {
            format!("HTTP/1.1 {status} Moved\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes()
        }
        Answer::Gzip => {
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc".to_vec()
        }
        Answer::Nothing => Vec::new(),
        Answer::LongHead => {
            let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
            for _ in 0..2000 {
                head.extend_from_slice(b"X-Long: 0123456789012345678901234567890123456789\r\n");
            }
            head.extend_from_slice(b"Content-Length: 2\r\n\r\nok");
            head
        }
        Answer::BadStatus => b"HTTP/1.1 2OO OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
        Answer::Partial => {
            let got = header_of(request, "x-api-key").unwrap_or_default();
            let part = got.get(5..).unwrap_or_default();
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-{}/{}\r\n\
                 Content-Length: {}\r\n\r\n{part}",
                got.len().saturating_sub(1),
                got.len(),
                part.len()
            )
            .into_bytes()
        }
        Answer::UntilTheEnd(_) => b"HTTP/1.1 200 OK\r\n\r\ndata: one\n\n".to_vec(),
        Answer::KeyInName(capitals) => {
            let got = header_of(request, "x-api-key").unwrap_or_default();
            let got = if *capitals {
                got.to_ascii_uppercase()
            } else {
                got
            };
            format!("HTTP/1.1 200 OK\r\nX-{got}: 1\r\nContent-Length: 2\r\n\r\nok").into_bytes()
        }
    }
}

impl Fake {
    /// A TLS server with this certificate.
    fn tls(cert: &(PathBuf, PathBuf)) -> Self {
        Self::tls_after(cert, || ())
    }

    /// The same, but it calls `wait` after each connection and before its TLS.
    fn tls_after(cert: &(PathBuf, PathBuf), wait: impl Fn() + Send + Sync + 'static) -> Self {
        let config = server_config(&cert.0, &cert.1);
        Self::serve(move |tcp, seen, answer| {
            wait();
            let Ok(connection) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                return;
            };
            let mut tls = rustls::StreamOwned::new(connection, tcp);
            let Ok(request) = read_request(&mut tls) else {
                return;
            };
            if request.is_empty() {
                return;
            }
            seen.lock().unwrap().requests.push(request.clone());
            let answer = answer.lock().unwrap().clone();
            let _ = tls.write_all(&respond(&answer, &request));
            if !matches!(answer, Answer::UntilTheEnd(false)) {
                tls.conn.send_close_notify();
            }
            let _ = tls.flush();
        })
    }

    /// A plain server that answers plain HTTP to whatever comes, as an unencrypted hop would.
    fn plain() -> Self {
        Self::serve(|mut tcp, seen, _| {
            let mut buffer = [0u8; 4096];
            if let Ok(size) = tcp.read(&mut buffer) {
                seen.lock().unwrap().raw.extend_from_slice(&buffer[..size]);
            }
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        })
    }

    fn serve(
        handle: impl Fn(TcpStream, &Mutex<Seen>, &Mutex<Answer>) + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let answer = Arc::new(Mutex::new(Answer::Echo));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = Arc::new(handle);
        let (s, a, st) = (Arc::clone(&seen), Arc::clone(&answer), Arc::clone(&stop));
        let join = thread::spawn(move || {
            for tcp in listener.incoming() {
                if st.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(tcp) = tcp else { continue };
                let _ = tcp.set_read_timeout(Some(PATIENCE));
                let (s, a, handle) = (Arc::clone(&s), Arc::clone(&a), Arc::clone(&handle));
                thread::spawn(move || handle(tcp, &s, &a));
            }
        });
        Self {
            addr,
            seen,
            answer,
            stop,
            join: Some(join),
        }
    }

    fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().requests.clone()
    }

    fn raw(&self) -> Vec<u8> {
        self.seen.lock().unwrap().raw.clone()
    }

    /// The test file that sends the route of a test build to this server, trusting `ca` only.
    fn point_at(&self, paths: &SandyardPaths, ca: &Path) {
        point(paths, self.addr, ca);
    }
}

fn point(paths: &SandyardPaths, addr: SocketAddr, ca: &Path) {
    let file = paths.config_file.with_file_name("test-github");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, format!("{addr} {}\n", ca.display())).unwrap();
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

/// `openssl s_server` that speaks TLS 1.1 only: a server that would take a downgrade.
struct OldTls {
    child: Child,
    addr: SocketAddr,
}

impl OldTls {
    fn start(cert: &(PathBuf, PathBuf), dir: &Path) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        // Without the system's settings, which may forbid TLS 1.1 already (Ubuntu does).
        let mut child = Command::new("/usr/bin/openssl")
            .env_clear()
            .env("OPENSSL_CONF", "/dev/null")
            .current_dir(dir)
            .args(["s_server", "-accept", &addr.to_string(), "-tls1_1"])
            .args(["-cipher", "DEFAULT:@SECLEVEL=0", "-www", "-cert"])
            .arg(&cert.0)
            .arg("-key")
            .arg(&cert.1)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("ACCEPT") {
            line.clear();
            assert!(
                out.read_line(&mut line).unwrap() > 0,
                "s_server did not start"
            );
        }
        thread::spawn(move || io::copy(&mut out, &mut io::sink()));
        Self { child, addr }
    }

    /// The control: an old client gets TLS 1.1 from this server.
    fn speaks_tls_1_1(&self, ca: &Path) -> bool {
        let out = Command::new("/usr/bin/openssl")
            .env_clear()
            .env("OPENSSL_CONF", "/dev/null")
            .args(["s_client", "-connect", &self.addr.to_string(), "-tls1_1"])
            .args([
                "-cipher",
                "DEFAULT:@SECLEVEL=0",
                "-servername",
                HOST,
                "-CAfile",
            ])
            .arg(ca)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        text.contains("Protocol  : TLSv1.1") || text.contains("Protocol: TLSv1.1")
    }
}

impl Drop for OldTls {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The control for a bad server: a client that trusts `ca` and checks `name` gets a whole answer
/// from it. So the server itself works, and only the route's checks refuse it.
fn tls_control(addr: SocketAddr, ca: &Path, name: &str) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    let connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut tls = rustls::StreamOwned::new(connection, tcp);
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {HOST}\r\nx-api-key: control\r\nContent-Length: 0\r\n\r\n"
    );
    if tls.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer);
    answer.starts_with(b"HTTP/1.1 200")
}

// ---------------------------------------------------------------------------
// The owner, the keys, and the route process with a stand-in for the filter
// ---------------------------------------------------------------------------

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn binding(name: &str, host: &str, header: &str, methods: &[&str], paths: &[&str]) -> KeyBinding {
    KeyBinding {
        name: name.to_owned(),
        host: host.to_owned(),
        port: 443,
        header: header.to_owned(),
        methods: methods.iter().map(|m| (*m).to_owned()).collect(),
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
    }
}

/// A repository with no commit, as the project that gets the grants.
fn new_project(dir: &Path) -> ProjectIdentity {
    fs::create_dir_all(dir).unwrap();
    let made = helpers::git::git_command(dir).args(["init", "-q"]).status();
    assert!(made.unwrap().success());
    sandyard::yards::identify_project(dir).unwrap()
}

/// `sandyard key add --project PROJECT`, with the key on its standard input.
fn add_key(paths: &SandyardPaths, project: &Path, binding: &KeyBinding, key: &str) {
    let mut input = Cursor::new(format!("{key}\n").into_bytes());
    run_key_add_scoped_with(
        paths,
        binding,
        &[project.to_owned()],
        false,
        &mut input,
        &mut io::sink(),
        &mut io::sink(),
        None,
        None,
    )
    .unwrap();
}

/// `sandyard key grant` and `sandyard key revoke`.
fn change_grant(paths: &SandyardPaths, key: &str, project: &Path, change: GrantChange) {
    run_key_grant_change_with(paths, key, Some(project), change, &mut io::sink(), None).unwrap();
}

/// A key as 0.2 has stored it, without any project.
fn add_old_key(paths: &SandyardPaths, binding: &KeyBinding, key: &str) {
    let mut input = Cursor::new(format!("{key}\n").into_bytes());
    run_key_add_with(
        paths,
        binding,
        false,
        &mut input,
        &mut io::sink(),
        &mut io::sink(),
        None,
    )
    .unwrap();
}

fn model_binding() -> KeyBinding {
    binding("model", HOST, "x-api-key", &["POST"], &["/v1/messages"])
}

fn other_binding() -> KeyBinding {
    binding("other", OTHER_HOST, "Authorization", &[], &["/v1/chat/"])
}

fn server(host: &str) -> AllowedServer {
    AllowedServer {
        host: host.to_owned(),
        port: 443,
    }
}

/// The rules of a run with these servers and these addresses of its own.
fn rules(servers: &[AllowedServer], own_addresses: &[IpAddr]) -> Rules {
    Rules {
        allowed_servers: servers.to_vec(),
        own_addresses: own_addresses.to_vec(),
        ..Rules::default()
    }
}

fn route_name(label: &str) -> String {
    format!("{label}.{KEY_ROUTE_DOMAIN}")
}

fn variable(plan: &RoutePlan, name: &str) -> String {
    plan.variables
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("no {name}"))
}

/// The answer of a route, as the yard reads it.
struct Answered {
    status: u16,
    head: String,
    body: Vec<u8>,
    raw: Vec<u8>,
}

impl Answered {
    fn refused(&self) -> Option<String> {
        let body = String::from_utf8_lossy(&self.body);
        body.trim()
            .strip_prefix("sandyard: refused: ")
            .map(str::to_owned)
    }

    /// The code of an answer after the request went out to the server.
    fn unknown(&self) -> Option<String> {
        let body = String::from_utf8_lossy(&self.body);
        body.trim()
            .strip_prefix("sandyard: sent, outcome not known: ")
            .map(str::to_owned)
    }
}

/// The route process of one run, and the filter's end of its link.
struct Routes {
    link: UnixStream,
    _route: RouteHandle,
    lines: mpsc::Receiver<String>,
    /// The same pipe into which the route process writes its events, while somebody reads them.
    log: Option<io::PipeWriter>,
    /// Every byte that went between the stand-in yard and the route.
    traffic: Vec<u8>,
}

impl Routes {
    fn start(plan: &RoutePlan, run: &str) -> Self {
        Self::start_with(plan, run, true)
    }

    /// With `log` false, the reading end of the log is closed once the process is ready: then
    /// no event can be written.
    fn start_with(plan: &RoutePlan, run: &str, log: bool) -> Self {
        let (filters_end, routes_end) = route_link().unwrap();
        let (reader, writer) = io::pipe().unwrap();
        let spec = RouteSpec {
            run_id: RunId::new(run).unwrap(),
            routes: plan.routes.clone(),
        };
        let copy = log.then(|| writer.try_clone().unwrap());
        let route = spawn_route_process(Path::new(PROGRAM), &spec, routes_end, writer.into())
            .expect("the route process starts");
        let (send, lines) = mpsc::channel();
        if !log {
            drop((reader, send));
            return Self {
                link: UnixStream::from(filters_end),
                _route: route,
                lines,
                log: None,
                traffic: Vec::new(),
            };
        }
        thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            link: UnixStream::from(filters_end),
            _route: route,
            lines,
            log: copy,
            traffic: Vec::new(),
        }
    }

    /// One connection to the route `name`, handed over as the filter does, with these bytes:
    /// all that came back, and how the reading ended.
    fn ask_raw(&mut self, name: &str, request: &[u8]) -> (Vec<u8>, io::Result<usize>) {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        hand_over(&self.link, name, &theirs).unwrap();
        drop(theirs);
        ours.set_read_timeout(Some(PATIENCE)).unwrap();
        ours.write_all(request).unwrap();
        let mut raw = Vec::new();
        let ended = ours.read_to_end(&mut raw);
        let _ = ours.shutdown(Shutdown::Both);
        self.traffic.extend_from_slice(request);
        self.traffic.extend_from_slice(&raw);
        (raw, ended)
    }

    /// One connection to the route `name`, with these bytes, and its answer.
    fn ask(&mut self, name: &str, request: &[u8]) -> Answered {
        let (raw, _) = self.ask_raw(name, request);
        Self::answered(raw)
    }

    fn answered(raw: Vec<u8>) -> Answered {
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .get(9..12)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("no answer: {text:?}"));
        let end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(raw.len(), |e| e + 4);
        Answered {
            status,
            head: String::from_utf8_lossy(&raw[..end]).into_owned(),
            body: raw[end..].to_vec(),
            raw,
        }
    }

    /// The lines of the log until they are quiet for a moment.
    fn events(&self) -> Vec<(String, LogEvent)> {
        // The route process writes each event before its answer. So behind this line there is
        // nothing of what the test has seen answered, however late the pipe is read.
        const ASKED: &str = "the test has asked for the events";
        let mut log = self.log.as_ref().expect("a log");
        log.write_all(format!("{ASKED}\n").as_bytes()).unwrap();
        let mut lines = Vec::new();
        loop {
            let line = self.lines.recv_timeout(PATIENCE);
            let line = line.unwrap_or_else(|_| panic!("the log is not read: {lines:?}"));
            if line == ASKED {
                break;
            }
            lines.push(line);
        }
        while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(500)) {
            lines.push(line);
        }
        let event = |line: String| {
            let event: LogEvent = serde_json::from_str(&line).expect("an event of the log");
            (line, event)
        };
        lines.into_iter().map(event).collect()
    }
}

fn post(route: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut text = format!("POST {path} HTTP/1.1\r\nHost: {route}\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text.into_bytes()
}

/// The key events: (decision, key, host, path, reason).
fn key_events(
    events: &[(String, LogEvent)],
) -> Vec<(ConnectionDecision, String, String, String, Option<String>)> {
    events
        .iter()
        .filter_map(|(_, e)| match e {
            LogEvent::KeyUsed {
                decision,
                key,
                host,
                path,
                reason,
                ..
            } => Some((
                *decision,
                key.clone(),
                host.clone(),
                path.clone(),
                reason.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// An owner with the two keys, the plan of a run that lists both servers, and a fake server with
/// a good certificate behind them.
struct Setup {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    paths: SandyardPaths,
    project: ProjectIdentity,
    pki: Pki,
    good: Fake,
    model_key: String,
    other_key: String,
}

impl Setup {
    fn new() -> Self {
        let dir = tempdir();
        let base = dir.path().to_path_buf();
        let paths = SandyardPaths::with_base(&base);
        private_dir(&base.join("share/sandyard"));
        sandyard::upgrade::require(&paths).unwrap();
        let pki = Pki::new(&base);
        let (model_key, other_key) = (made_up_key(), made_up_key());
        let project = new_project(&base.join("project"));
        add_key(&paths, &project.worktree_root, &model_binding(), &model_key);
        add_key(&paths, &project.worktree_root, &other_binding(), &other_key);
        let good = Fake::tls(&pki.good);
        good.point_at(&paths, &pki.ca);
        Self {
            _dir: dir,
            dir: base,
            paths,
            project,
            pki,
            good,
            model_key,
            other_key,
        }
    }

    fn plan(&self, yard: &str, servers: &[AllowedServer]) -> RoutePlan {
        let yard = YardId::new(yard).unwrap();
        self.plan_for(&self.project, &yard, &rules(servers, &[]), None, &[])
            .unwrap()
    }

    fn plan_for(
        &self,
        project: &ProjectIdentity,
        yard: &YardId,
        rules: &Rules,
        preset: Option<PresetKind>,
        skip_keys: &[String],
    ) -> SandyardResult<RoutePlan> {
        plan_project_routes(&self.paths, project, yard, rules, preset, skip_keys)
    }

    fn both(&self, yard: &str) -> RoutePlan {
        self.plan(
            yard,
            &[server(HOST), server(OTHER_HOST), server("shop.example")],
        )
    }

    /// No log line holds the key, its first eight characters, a placeholder or a canary.
    fn assert_clean(&self, events: &[(String, LogEvent)], also: &[&str]) {
        for (line, _) in events {
            for word in [&self.model_key[..], &self.other_key[..]]
                .into_iter()
                .chain([&self.model_key[..8], &self.other_key[..8]])
                .chain(also.iter().copied())
            {
                assert!(!line.contains(word), "{word:?} in the log: {line}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Anywhere: the plan, and the route process with fake servers
// ---------------------------------------------------------------------------

/// A run gets a key route only for a stored key whose server is on its own list, and then that
/// server is taken out of the list of nono and the filter. A run without the server gets no route,
/// no placeholder and no variable. Each plan has new placeholders of 128 random bits.
#[test]
fn a_run_gets_a_key_route_only_for_a_server_on_its_list() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    assert_eq!(
        plan.names(),
        [route_name("model"), route_name("other")],
        "{:?}",
        plan.names()
    );
    assert_eq!(
        plan.variable_names(),
        [
            "SANDYARD_KEY_MODEL_URL",
            "SANDYARD_KEY_MODEL",
            "SANDYARD_KEY_OTHER_URL",
            "SANDYARD_KEY_OTHER"
        ]
    );
    assert_eq!(
        variable(&plan, "SANDYARD_KEY_MODEL_URL"),
        format!("http://{}", route_name("model"))
    );
    assert_eq!(plan.bound_servers, [server(HOST), server(OTHER_HOST)]);
    let listed = [server(HOST), server(OTHER_HOST), server("shop.example")];
    assert_eq!(plan.without_bound(&listed), [server("shop.example")]);
    let told = plan.told().without_bound(&listed);
    assert_eq!(told, [server("shop.example")], "what the log names");
    let placeholder = variable(&plan, "SANDYARD_KEY_MODEL");
    assert!(placeholder.starts_with("sandyard-key-"), "{placeholder}");
    assert_eq!(placeholder.len(), "sandyard-key-".len() + 32);
    // New for each run, and for each yard.
    let again = setup.both("yard-1");
    let other_yard = setup.both("yard-2");
    let placeholders: Vec<String> = [&plan, &again, &other_yard]
        .iter()
        .flat_map(|p| ["SANDYARD_KEY_MODEL", "SANDYARD_KEY_OTHER"].map(|n| variable(p, n)))
        .collect();
    let mut unique = placeholders.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), placeholders.len(), "{placeholders:?}");
    // The placeholder is never the key, nor any part of it that matters.
    for p in &placeholders {
        assert!(!p.contains(&setup.model_key[..8]) && !p.contains(&setup.other_key[..8]));
    }
    // A run that lists only one of the servers gets only that route.
    let one = setup.plan("yard-1", &[server(OTHER_HOST)]);
    assert_eq!(one.names(), [route_name("other")]);
    assert_eq!(one.bound_servers, [server(OTHER_HOST)]);
    // A run without the servers, or on another port, gets nothing: no route, no placeholder, no
    // variable, and nothing is taken out of its list.
    for servers in [
        vec![],
        vec![server("shop.example")],
        vec![AllowedServer {
            host: HOST.to_owned(),
            port: 8443,
        }],
    ] {
        let none = setup.plan("yard-1", &servers);
        assert!(none.routes.is_empty(), "{servers:?}");
        assert!(none.variables.is_empty(), "{servers:?}");
        assert!(none.bound_servers.is_empty(), "{servers:?}");
        assert_eq!(none.without_bound(&servers), servers);
    }
    // The control: without any key, the same list has no route either, and the plan is empty.
    let empty = tempdir();
    let paths = SandyardPaths::with_base(empty.path());
    let plan = plan_project_routes(
        &paths,
        &setup.project,
        &YardId::new("yard-1").unwrap(),
        &rules(&listed, &[]),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(plan, RoutePlan::default());
    let _ = &setup.dir;
}

/// The project of [`Setup`] with one commit, a linked worktree of it, and a clone of it.
fn worktree_and_clone(setup: &Setup) -> [ProjectIdentity; 2] {
    let git = |args: &[&str]| {
        let made = helpers::git::git_command(&setup.project.worktree_root)
            .args(["-c", "user.name=a", "-c", "user.email=a@example.test"])
            .args(args)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    };
    git(&["commit", "-q", "--allow-empty", "-m", "one"]);
    git(&["worktree", "add", "-q", "../linked"]);
    git(&["clone", "-q", ".", "../clone"]);
    ["linked", "clone"]
        .map(|name| sandyard::yards::identify_project(&setup.dir.join(name)).unwrap())
}

/// A key is planned only for a project with its grant, which a linked worktree shares and a
/// clone does not. For any other project the key is as good as not stored: its server stays open
/// for the sign-in of the agent, and it never makes the choice for a preset unclear.
#[test]
fn a_run_gets_only_the_keys_of_its_project() {
    let setup = Setup::new();
    let [linked, clone] = worktree_and_clone(&setup);
    let claude = |name| {
        binding(
            name,
            "api.anthropic.com",
            "x-api-key",
            &["POST"],
            &["/v1/messages"],
        )
    };
    let first = made_up_key();
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &claude("claude-a"),
        &first,
    );
    let yard = YardId::new("yard-1").unwrap();
    let listed = [server(HOST), server("api.anthropic.com")];
    let rules = rules(&listed, &[]);
    let plan = |project, preset| setup.plan_for(project, &yard, &rules, preset, &[]).unwrap();
    for preset in [None, Some(PresetKind::Claude)] {
        for project in [&setup.project, &linked] {
            let plan = plan(project, preset);
            assert_eq!(plan.names(), [route_name("claude-a"), route_name("model")]);
            assert_eq!(plan.without_bound(&listed), []);
            assert_eq!(plan.preset_key().is_some(), preset.is_some());
        }
        assert_eq!(plan(&clone, preset), RoutePlan::default());
    }
    // Also when no list names the server, and only the preset asks for the key.
    let empty = Rules::default();
    let by_preset = |project| {
        let plan = setup.plan_for(project, &yard, &empty, Some(PresetKind::Claude), &[]);
        plan.unwrap().names()
    };
    assert_eq!(by_preset(&linked), [route_name("claude-a")]);
    assert_eq!(by_preset(&clone), [""; 0]);

    // A key of its own for the same server: each project has exactly one, and its own.
    add_key(
        &setup.paths,
        &clone.worktree_root,
        &claude("claude-b"),
        &made_up_key(),
    );
    for (project, name) in [(&linked, "claude-a"), (&clone, "claude-b")] {
        let plan = plan(project, Some(PresetKind::Claude));
        assert_eq!(plan.preset_key().unwrap().key_name, name);
    }
    // The control: two keys that the same project may use.
    change_grant(
        &setup.paths,
        "claude-a",
        &clone.worktree_root,
        GrantChange::Grant,
    );
    let both = setup.plan_for(&clone, &yard, &rules, Some(PresetKind::Claude), &[]);
    let refused = both.unwrap_err();
    assert!(
        refused.message.contains("(claude-a, claude-b)"),
        "{refused}"
    );
    // One of them can be left out of one run.
    let skip = ["claude-b".to_owned()];
    let one = setup.plan_for(&clone, &yard, &rules, Some(PresetKind::Claude), &skip);
    assert_eq!(one.unwrap().names(), [route_name("claude-a")]);

    // After the last grant is gone, the key is for nobody, and refuses nobody.
    for project in [&clone, &setup.project] {
        change_grant(
            &setup.paths,
            "claude-a",
            &project.worktree_root,
            GrantChange::Revoke,
        );
    }
    assert_eq!(
        plan(&linked, Some(PresetKind::Claude)).names(),
        [route_name("model")]
    );
}

/// A key of 0.2 belongs to no project. It refuses the start that it matches, by a listed
/// server or by the preset alone, until it is granted, removed, or left out of one run.
#[test]
fn a_key_without_a_project_refuses_only_the_starts_that_it_matches() {
    let setup = Setup::new();
    let [linked, clone] = worktree_and_clone(&setup);
    let old = binding(
        "old",
        "api.anthropic.com",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_old_key(&setup.paths, &old, &made_up_key());
    let yard = YardId::new("yard-1").unwrap();
    let (listing, other) = (
        rules(&[server("api.anthropic.com")], &[]),
        rules(&[server(HOST)], &[]),
    );
    let claude = Some(PresetKind::Claude);
    let skip = ["old".to_owned()];
    let names = |project, rules, preset| {
        let plan = setup.plan_for(project, &yard, rules, preset, &[]);
        plan.map(|plan| plan.names())
    };
    // What has nothing to do with the key starts as ever.
    assert_eq!(names(&linked, &other, None).unwrap(), [route_name("model")]);
    let codex = names(&linked, &other, Some(PresetKind::Codex));
    assert_eq!(codex.unwrap(), [route_name("model")]);
    for (rules, preset) in [(&listing, None), (&other, claude), (&listing, claude)] {
        for project in [&setup.project, &clone] {
            // Skipping it for one run changes nothing for the next.
            for _ in 0..2 {
                let refused = names(project, rules, preset).unwrap_err();
                assert_eq!(refused.kind, RefusalKind::KeyUnassigned);
                assert!(refused.message.contains("`old`"), "{refused}");
                let hint = refused.hint.unwrap();
                for way in [
                    "key grant old --project FOLDER",
                    "key rm old",
                    "--skip-key old",
                ] {
                    assert!(hint.contains(way), "{hint}");
                }
                let plan = setup
                    .plan_for(project, &yard, rules, preset, &skip)
                    .unwrap();
                assert!(!plan.names().contains(&route_name("old")));
                assert!(plan.preset_key().is_none());
                // As without the key, the way to the server stays as the list says.
                let direct = plan.without_bound(&rules.allowed_servers);
                assert_eq!(plan.told().without_bound(&rules.allowed_servers), direct);
                assert_eq!(
                    direct.contains(&server("api.anthropic.com")),
                    rules == &listing
                );
            }
        }
    }
    // A wrong name is no skipped key.
    for wrong in ["olt", "\u{1b}[2J"] {
        let refused = setup.plan_for(&clone, &yard, &other, None, &[wrong.to_owned()]);
        let refused = refused.unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InvalidCommand);
        assert!(
            refused.message.starts_with("There is no key `"),
            "{refused}"
        );
        assert!(!refused.message.contains('\u{1b}'), "{refused}");
    }

    // Granted to one project: it has the key at every start, and the clone starts without it.
    change_grant(
        &setup.paths,
        "old",
        &setup.project.worktree_root,
        GrantChange::Grant,
    );
    for _ in 0..2 {
        for preset in [None, claude] {
            let plan = names(&linked, &listing, preset);
            assert_eq!(plan.unwrap(), [route_name("old")]);
            assert_eq!(names(&clone, &listing, preset).unwrap(), [""; 0]);
        }
    }
    change_grant(
        &setup.paths,
        "old",
        &setup.project.worktree_root,
        GrantChange::Revoke,
    );
    assert_eq!(names(&linked, &listing, claude).unwrap(), [""; 0]);

    // Removed instead: nothing is left that could refuse.
    let second = binding(
        "second",
        "api.anthropic.com",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_old_key(&setup.paths, &second, &made_up_key());
    let refused = names(&clone, &listing, None).unwrap_err();
    assert_eq!(refused.kind, RefusalKind::KeyUnassigned);
    run_key_rm_with(&setup.paths, "second", &mut io::sink()).unwrap();
    assert_eq!(names(&clone, &listing, None).unwrap(), [""; 0]);
}

/// At the program itself, before anything is started: the refusal names the key and
/// the ways out, nothing is asked, and `--skip-key` takes away only this one hurdle and says so.
#[test]
fn the_program_refuses_a_key_without_a_project_and_can_skip_it_once() {
    let setup = Setup::new();
    let tools = setup.dir.join("tools");
    let marker = setup.dir.join("started");
    private_dir(&tools);
    let program = tools.join("claude");
    helpers::write(&program, format!("#!/bin/sh\ntouch {marker:?}\n"), 0o755);
    fs::create_dir_all(setup.paths.config_file.parent().unwrap()).unwrap();
    fs::write(
        &setup.paths.config_file,
        format!("tool_dirs = [{tools:?}]\n"),
    )
    .unwrap();
    private_dir(&setup.dir.join("runtime"));
    let old = binding(
        "old",
        "api.anthropic.com",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_old_key(&setup.paths, &old, &made_up_key());
    let invoke = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("HOME", &setup.dir)
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_CONFIG_HOME", setup.dir.join("config"))
            .env("XDG_DATA_HOME", setup.dir.join("share"))
            .env("XDG_STATE_HOME", setup.dir.join("state"))
            .env("XDG_RUNTIME_DIR", setup.dir.join("runtime"))
            .current_dir(&setup.project.worktree_root)
            .stdin(Stdio::null())
            .arg("run")
            .args(args);
        let (code, _, err) = end(&mut command);
        assert_eq!(code, Some(1), "{err}");
        assert!(!marker.exists(), "{err}");
        err
    };
    let run = |skip: &[&str]| invoke(&[skip, &["claude"]].concat());
    let warning = "sandyard: warning: This run does not use the key `old`, and no other key serves \
                   api.anthropic.com:443. The agent may use a sign-in that is stored in the yard \
                   instead.\n";
    let unused = "sandyard: warning: This run would not use the key `model` anyway, so leaving it \
                  out changes nothing.\n";
    for _ in 0..2 {
        let err = run(&[]);
        assert!(
            err.starts_with("sandyard: refused: key-unassigned\n"),
            "{err}"
        );
        assert!(err.contains("Key `old` is unassigned"), "{err}");
        assert!(err.contains("--skip-key old"), "{err}");
        // Without the route the agent needs a sign-in, and this yard has none.
        let err = run(&["--skip-key", "old"]);
        assert!(err.contains(warning) && !err.contains("anyway"), "{err}");
        assert!(
            err.contains("sandyard: refused: sign-in-required\n"),
            "{err}"
        );
    }
    let err = run(&["--skip-key", "model", "--skip-key", "old"]);
    assert!(err.contains(warning) && err.contains(unused), "{err}");
    // Use two bindings to the preset itself. Omitting either skip would choose a key
    // or refuse to choose, instead of reaching the terminal sign-in again.
    run_key_rm_with(&setup.paths, "old", &mut io::sink()).unwrap();
    for name in ["a", "b"] {
        let mut key = old.clone();
        key.name = name.to_owned();
        add_key(
            &setup.paths,
            &setup.project.worktree_root,
            &key,
            &made_up_key(),
        );
    }
    let options = ["--yard", "demo", "--skip-key", "a", "--skip-key", "b"];
    let err = run(&options);
    let retry = err
        .lines()
        .find_map(|line| line.split_once("sandyard run "))
        .unwrap_or_else(|| panic!("{err}"))
        .1;
    let args: Vec<_> = retry.split_whitespace().collect();
    assert_eq!(args[0], "claude");
    assert_eq!(args[1..], options);
    let again = invoke(&args);
    assert!(
        again.contains("sandyard: refused: sign-in-required\n"),
        "{again}"
    );
    let err = run(&["--skip-key", "olt"]);
    assert!(
        err.starts_with("sandyard: refused: invalid-command\n"),
        "{err}"
    );
    assert!(!err.contains("warning"), "{err}");
}

/// Two projects with the same key run at the same time, each with its
/// own route process. Every use asks for the grant again.
#[test]
fn a_revoked_grant_stops_the_next_request_of_that_project_only() {
    let setup = Setup::new();
    let [linked, clone] = worktree_and_clone(&setup);
    let model = route_name("model");
    let yard = YardId::new("yard-1").unwrap();
    let rules = rules(&[server(HOST)], &[]);
    let plan = |project| setup.plan_for(project, &yard, &rules, None, &[]).unwrap();
    let ask = |routes: &mut Routes, placeholder: &str| {
        let request = post(&model, "/v1/messages", &[("x-api-key", placeholder)], "{}");
        routes.ask(&model, &request)
    };
    let last_key = || header_of(&setup.good.requests().pop().unwrap(), "x-api-key").unwrap();

    let plan_a = plan(&setup.project);
    let a = variable(&plan_a, "SANDYARD_KEY_MODEL");
    let mut routes_a = Routes::start(&plan_a, "20261219-000000-f00a");
    assert_eq!(ask(&mut routes_a, &a).status, 200);
    // A linked worktree is the same project, and its run has a placeholder of its own.
    let plan_linked = plan(&linked);
    let own = variable(&plan_linked, "SANDYARD_KEY_MODEL");
    let mut routes_linked = Routes::start(&plan_linked, "20261219-000000-f00e");
    assert_eq!(ask(&mut routes_linked, &own).status, 200);
    assert_eq!(last_key(), setup.model_key);

    // The clone has no route. Even a route of its project that knows the placeholder of the first
    // one brings nothing to the server.
    assert_eq!(plan(&clone), RoutePlan::default());
    let mut forged = plan_a.clone();
    let RouteKind::Key { grant_id, .. } = &mut forged.routes[0].kind else {
        panic!("no key route");
    };
    grant_id.clone_from(&clone.grant_id);
    let mut routes_forged = Routes::start(&forged, "20261219-000000-f00f");
    let sent = setup.good.requests().len();
    let answered = ask(&mut routes_forged, &a);
    assert_eq!(answered.refused().as_deref(), Some("grant-required"));
    assert_eq!(setup.good.requests().len(), sent, "nothing may go out");

    // Granted to the clone: from its next start it has the key, with its own placeholder.
    change_grant(
        &setup.paths,
        "model",
        &clone.worktree_root,
        GrantChange::Grant,
    );
    let plan_b = plan(&clone);
    let b = variable(&plan_b, "SANDYARD_KEY_MODEL");
    let mut routes_b = Routes::start(&plan_b, "20261219-000000-f00b");
    assert_eq!(ask(&mut routes_b, &b).status, 200);
    assert_eq!(last_key(), setup.model_key);
    // The placeholder of the other project is worth nothing here.
    let sent = setup.good.requests().len();
    assert_eq!(
        ask(&mut routes_b, &a).refused().as_deref(),
        Some("key-placeholder")
    );

    // A new key keeps both grants. Then one of them goes while both run.
    let rotated = made_up_key();
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &model_binding(),
        &rotated,
    );
    change_grant(
        &setup.paths,
        "model",
        &clone.worktree_root,
        GrantChange::Revoke,
    );
    assert_eq!(setup.good.requests().len(), sent);
    let answered = ask(&mut routes_b, &b);
    assert_eq!(answered.status, 403, "{}", answered.head);
    assert_eq!(answered.refused().as_deref(), Some("grant-required"));
    assert_eq!(setup.good.requests().len(), sent, "nothing may go out");
    assert_eq!(ask(&mut routes_a, &a).status, 200);
    assert_eq!(setup.good.requests().len(), sent + 1);
    assert_eq!(last_key(), rotated);
    // The control: with the grant back, the same route serves again.
    change_grant(
        &setup.paths,
        "model",
        &clone.worktree_root,
        GrantChange::Grant,
    );
    assert_eq!(ask(&mut routes_b, &b).status, 200);
    assert_eq!(last_key(), rotated);

    let events = routes_b.events();
    setup.assert_clean(&events, &[&a, &b, &rotated]);
    let used: Vec<_> = key_events(&events)
        .into_iter()
        .map(|e| (e.0, e.4))
        .collect();
    let (yes, no) = (ConnectionDecision::Allowed, ConnectionDecision::Blocked);
    let why = |code: &str| Some(code.to_owned());
    assert_eq!(
        used,
        [
            (yes, None),
            (no, why("key-placeholder")),
            (no, why("grant-required")),
            (yes, None)
        ]
    );
}

/// Two projects, each with a key of its own for the server of the same preset: each sends its own,
/// with the variable that the agent reads.
#[test]
fn each_project_sends_its_own_key_for_the_same_preset() {
    let setup = Setup::new();
    let [linked, clone] = worktree_and_clone(&setup);
    let cert = leaf(&setup.dir, "trusted", "claude", &["api.anthropic.com"]);
    let claude = Fake::tls(&cert);
    claude.point_at(&setup.paths, &setup.pki.ca);
    let yard = YardId::new("yard-1").unwrap();
    let mut running = Vec::new();
    for (name, project) in [("claude-a", &setup.project), ("claude-b", &clone)] {
        let bound = binding(
            name,
            "api.anthropic.com",
            "x-api-key",
            &["POST"],
            &["/v1/messages"],
        );
        let key = made_up_key();
        add_key(&setup.paths, &project.worktree_root, &bound, &key);
        running.push((name, key));
    }
    let mut sent = Vec::new();
    for ((name, key), project) in running.iter().zip([&linked, &clone]) {
        let preset = Some(PresetKind::Claude);
        let plan = setup.plan_for(project, &yard, &Rules::default(), preset, &[]);
        let plan = plan.unwrap();
        let mut routes = Routes::start(&plan, &format!("20261219-000000-{}", &name[..4]));
        let placeholder = variable(&plan, "ANTHROPIC_API_KEY");
        let request = post(
            &route_name(name),
            "/v1/messages",
            &[("x-api-key", &placeholder)],
            "{}",
        );
        let answered = routes.ask(&route_name(name), &request);
        assert_eq!(answered.status, 200, "{}", answered.head);
        sent.push(Some(key.clone()));
        let seen = claude.requests();
        let seen: Vec<_> = seen.iter().map(|r| header_of(r, "x-api-key")).collect();
        assert_eq!(seen, sent);
    }
}

/// The grant, the key and its binding are asked again after the connection is there. The server
/// waits before its TLS, so the owner changes something exactly while the route connects. A request
/// that is refused from the beginning makes no connection at all.
#[test]
fn what_changes_while_the_route_connects_still_counts() {
    let setup = Setup::new();
    let (arrived, connected) = mpsc::channel();
    let (go, wait) = mpsc::channel::<()>();
    let (arrived, wait) = (Mutex::new(arrived), Mutex::new(wait));
    let late = Fake::tls_after(&setup.pki.good, move || {
        let _ = arrived.lock().unwrap().send(());
        let _ = wait.lock().unwrap().recv_timeout(PATIENCE);
    });
    late.point_at(&setup.paths, &setup.pki.ca);
    let (paths, root) = (&setup.paths, setup.project.worktree_root.as_path());
    let model = route_name("model");
    let plan = setup.plan("yard-1", &[server(HOST)]);
    let placeholder = variable(&plan, "SANDYARD_KEY_MODEL");
    let request = post(&model, "/v1/messages", &[("x-api-key", &placeholder)], "{}");
    let mut routes = Routes::start(&plan, "20261219-000000-f010");
    let rotated = made_up_key();
    let changed = |change: &dyn Fn(&mut KeyBinding)| {
        let mut binding = model_binding();
        change(&mut binding);
        add_key(paths, root, &binding, &setup.model_key);
    };
    let revoke = || change_grant(paths, "model", root, GrantChange::Revoke);
    let grant = || change_grant(paths, "model", root, GrantChange::Grant);
    let restore = || changed(&|_| ());
    type Case<'a> = (&'a dyn Fn(), Result<&'a str, &'a str>, &'a dyn Fn());
    let cases: [Case; 6] = [
        (&|| (), Ok(&setup.model_key), &|| ()),
        (
            &|| add_key(paths, root, &model_binding(), &rotated),
            Ok(&rotated),
            &|| (),
        ),
        (&revoke, Err("grant-required"), &grant),
        (
            &|| changed(&|b| b.host = "elsewhere.example.com".to_owned()),
            Err("key-rebound"),
            &restore,
        ),
        (
            &|| changed(&|b| b.paths = vec!["/v1/other".to_owned()]),
            Err("key-path"),
            &restore,
        ),
        (
            &|| run_key_rm_with(paths, "model", &mut io::sink()).unwrap(),
            Err("key-missing"),
            &restore,
        ),
    ];
    for (change, expected, undo) in cases {
        let before = late.requests().len();
        let answered = thread::scope(|scope| {
            let asked = scope.spawn(|| routes.ask(&model, &request));
            connected
                .recv_timeout(PATIENCE)
                .expect("the route connects");
            change();
            go.send(()).unwrap();
            asked.join().unwrap()
        });
        let sent = late.requests().split_off(before);
        match expected {
            Ok(key) => {
                assert_eq!(answered.status, 200, "{}", answered.head);
                assert_eq!(sent.len(), 1);
                assert_eq!(header_of(&sent[0], "x-api-key").as_deref(), Some(key));
            }
            Err(why) => {
                assert_eq!(answered.refused().as_deref(), Some(why));
                assert_eq!(sent.len(), 0, "{why}: nothing may go out");
            }
        }
        undo();
    }
    revoke();
    go.send(()).unwrap();
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.refused().as_deref(), Some("grant-required"));
    assert!(connected.try_recv().is_err(), "it must not have connected");
}

/// The launcher writes down what it has told the owner, and the supervisor starts only with the
/// same keys, whichever way they have changed in between.
#[test]
fn a_start_is_refused_when_the_keys_are_not_the_told_ones() {
    let setup = Setup::new();
    let [_, clone] = worktree_and_clone(&setup);
    let (paths, root) = (&setup.paths, setup.project.worktree_root.as_path());
    let shop = binding("shop", "shop.example", "x-api-key", &["POST"], &["/v1/"]);
    add_key(paths, &clone.worktree_root, &shop, &made_up_key());
    let yard = YardId::new("yard-1").unwrap();
    let mut listed = [HOST, OTHER_HOST, "shop.example", "new.example.com"]
        .map(server)
        .to_vec();
    listed.push(AllowedServer {
        host: OTHER_HOST.to_owned(),
        port: 8443,
    });
    let rules = rules(&listed, &[]);
    let launcher = |skip: &[String]| {
        let plan = setup.plan_for(&setup.project, &yard, &rules, None, skip);
        plan.unwrap().told()
    };
    let supervisor = |routes: &ToldRoutes, skip: &[String]| {
        let access = StartAccess {
            skip_keys: skip.to_vec(),
            routes: routes.clone(),
            ..Default::default()
        };
        plan_told_routes(paths, &setup.project, &yard, &rules, None, &access)
    };
    let refuses = |routes: &ToldRoutes, skip: &[String]| {
        let refused = supervisor(routes, skip).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::YardBusy);
        assert!(
            refused.message.contains("changed while this run started"),
            "{refused}"
        );
        assert_eq!(refused.hint.as_deref(), Some("Start it again."));
    };
    let other = |change: &dyn Fn(&mut KeyBinding)| {
        let mut binding = other_binding();
        change(&mut binding);
        add_key(paths, root, &binding, &setup.other_key);
    };
    let new = binding("new", "new.example.com", "x-api-key", &["POST"], &["/v1/"]);
    let back = || other(&|_| ());
    let changes: [[&dyn Fn(); 2]; 5] = [
        [
            &|| change_grant(paths, "shop", root, GrantChange::Grant),
            &|| change_grant(paths, "shop", root, GrantChange::Revoke),
        ],
        [&|| add_key(paths, root, &new, &made_up_key()), &|| {
            run_key_rm_with(paths, "new", &mut io::sink()).unwrap()
        }],
        [&|| other(&|b| b.host = "new.example.com".to_owned()), &back],
        [&|| other(&|b| b.port = 8443), &back],
        // The command line of a preset can name the header.
        [&|| other(&|b| b.header = "X-Other".to_owned()), &back],
    ];
    for [change, undo] in changes {
        let before = launcher(&[]);
        assert_eq!(supervisor(&before, &[]).unwrap().told(), before);
        change();
        refuses(&before, &[]);
        let after = launcher(&[]);
        assert_eq!(supervisor(&after, &[]).unwrap().told(), after);
        undo();
        refuses(&after, &[]);
        supervisor(&before, &[]).unwrap();
    }
    // Another secret changes nothing of what was told.
    let told = launcher(&[]);
    add_key(paths, root, &model_binding(), &made_up_key());
    supervisor(&told, &[]).unwrap();
    // Both must leave out the same keys.
    let skip = ["model".to_owned()];
    let skipping = launcher(&skip);
    assert_eq!(skipping.keys.len() + 1, told.keys.len());
    supervisor(&skipping, &skip).unwrap();
    refuses(&skipping, &[]);
    refuses(&told, &skip);
    // A start file that says nothing of routes starts no run that has one.
    refuses(&ToldRoutes::default(), &[]);
}

/// What the warning of `--skip-key` is made of.
#[test]
fn a_skipped_key_says_what_the_run_does_without_it() {
    let setup = Setup::new();
    let [_, clone] = worktree_and_clone(&setup);
    let host = "api.anthropic.com";
    let claude = |name| binding(name, host, "x-api-key", &["POST"], &["/v1/messages"]);
    let root = setup.project.worktree_root.as_path();
    add_key(&setup.paths, root, &claude("a"), &made_up_key());
    add_key(&setup.paths, root, &claude("b"), &made_up_key());
    let yard = YardId::new("yard-1").unwrap();
    let skipped = |project, names: &[&str]| {
        let names: Vec<_> = names.iter().map(|name| (*name).to_owned()).collect();
        let claude = Some(PresetKind::Claude);
        let plan = setup.plan_for(project, &yard, &Rules::default(), claude, &names);
        plan.unwrap().skipped
    };
    let is = |name: &str, what| (name.to_owned(), what);
    let others = SkippedKey::Others(server(host), vec!["a".to_owned()]);
    let none = || SkippedKey::NoOther(server(host));
    let project = &setup.project;
    assert_eq!(skipped(project, &["b"]), [is("b", others)]);
    assert_eq!(
        skipped(project, &["a", "b", "a"]),
        [is("a", none()), is("b", none())]
    );
    // Its server is in no list, or the project could not use it anyway.
    let unused = || is("model", SkippedKey::NotUsed);
    assert_eq!(skipped(project, &["model", "b"])[0], unused());
    assert_eq!(skipped(&clone, &["a"]), [is("a", SkippedKey::NotUsed)]);
}

/// After an interrupted update a message names only what works, and every name of `key ls` can be
/// left out of a run.
#[test]
fn an_interrupted_update_still_has_a_way_out() {
    let setup = Setup::new();
    let paths = &setup.paths;
    let root = setup.project.worktree_root.as_path();
    let old = binding(
        "old",
        "api.anthropic.com",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_old_key(paths, &old, &made_up_key());
    let mark = |name: &str| {
        let file = keys_dir_path(paths)
            .unwrap()
            .join(format!(".pending.{name}"));
        fs::write(&file, "").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let yard = YardId::new("yard-1").unwrap();
    let plan = |skip: &[&str]| {
        let skip: Vec<_> = skip.iter().map(|name| (*name).to_owned()).collect();
        let claude = Some(PresetKind::Claude);
        setup.plan_for(&setup.project, &yard, &Rules::default(), claude, &skip)
    };
    let hint = || {
        let refused = plan(&[]).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::KeyUnassigned);
        refused.hint.unwrap()
    };
    let grant = || {
        let (grant, out) = (GrantChange::Grant, &mut io::sink());
        run_key_grant_change_with(paths, "old", Some(root), grant, out, None)
    };
    assert!(hint().contains("sandyard key grant old"));
    mark("old");
    // The control: this is why the hint must not name it.
    assert_eq!(grant().unwrap_err().kind, RefusalKind::MissingProtection);
    let said = hint();
    assert!(!said.contains("key grant"), "{said}");
    for way in [
        "key add old --project FOLDER",
        "key rm old",
        "--skip-key old",
    ] {
        assert!(said.contains(way), "{said}");
    }
    plan(&["old"]).unwrap();

    // Only a marker, and only a secret.
    mark("ghost");
    let lost = binding(
        "lost",
        "lost.example.com",
        "x-api-key",
        &["POST"],
        &["/v1/"],
    );
    add_key(paths, root, &lost, &made_up_key());
    fs::remove_file(scoped_keys_dir_path(paths).unwrap().join("lost.json")).unwrap();
    let mut list = Vec::new();
    run_key_ls_with(paths, &mut list).unwrap();
    let list = String::from_utf8(list).unwrap();
    for name in ["ghost", "lost"] {
        assert!(list.lines().any(|line| line.starts_with(name)), "{list}");
        let skipped = plan(&["old", name]).unwrap().skipped;
        assert_eq!(skipped[1], (name.to_owned(), SkippedKey::NotUsed));
    }
    assert!(plan(&["old", "nobody"]).is_err());

    // The first way that the hint names.
    add_key(paths, root, &old, &made_up_key());
    assert!(plan(&[]).unwrap().preset_key().is_some());
}

/// A plan that names no project starts no route process, so a start file of another version can
/// never bring in a key route that asks nobody.
#[test]
fn a_key_route_without_a_project_does_not_start() {
    let setup = Setup::new();
    let plan = setup.plan("yard-1", &[server(HOST)]);
    drop(Routes::start(&plan, "20261219-000000-f00c"));
    let spec = RouteSpec {
        run_id: RunId::new("20261219-000000-f00d").unwrap(),
        routes: plan.routes,
    };
    let start = |spec: &RouteSpec| {
        let (_filter, link) = route_link().unwrap();
        let (_events, writer) = io::pipe().unwrap();
        let program = Path::new(env!("CARGO_BIN_EXE_sandyard"));
        spawn_route_process(program, spec, link, writer.into()).map(drop)
    };
    start(&spec).unwrap();
    let mut json = serde_json::to_value(&spec).unwrap();
    for wrong in ["", "ab", &"g".repeat(64)] {
        json["routes"][0]["kind"]["grant_id"] = wrong.into();
        let spec = serde_json::from_value(json.clone()).unwrap();
        let refused = start(&spec).unwrap_err();
        assert!(
            refused.message.contains("project grant identifier"),
            "{refused}"
        );
    }
    let kind = json["routes"][0]["kind"].as_object_mut().unwrap();
    kind.remove("grant_id");
    assert!(serde_json::from_value::<RouteSpec>(json).is_err());
}

/// F67 and F30: with the placeholder, the fake server with a good certificate gets the real key,
/// over TLS that the route has checked. A server with an untrusted certificate, a certificate for
/// another name, plain HTTP, or only TLS 1.1 is refused before the key is sent, and so is every
/// redirection, to plain HTTP or to another server. The control for each bad server: a client that
/// trusts it gets an answer from it.
#[test]
fn the_key_goes_only_over_verified_https_to_its_bound_server() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let placeholder = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261216-000000-k02a");
    let model = route_name("model");
    let request = post(
        &model,
        "/v1/messages",
        &[
            ("x-api-key", &placeholder),
            ("anthropic-version", "2023-06-01"),
        ],
        "{\"hello\":1}",
    );

    // The good server gets the key, once, and nothing of the placeholder.
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 200, "{}", answered.head);
    let requests = setup.good.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        header_of(&requests[0], "x-api-key"),
        Some(setup.model_key.clone())
    );
    assert_eq!(header_of(&requests[0], "host"), Some(HOST.to_owned()));
    assert_eq!(
        header_of(&requests[0], "anthropic-version"),
        Some("2023-06-01".to_owned())
    );
    assert!(!holds(&requests[0], placeholder.as_bytes()));
    assert!(requests[0].starts_with(b"POST /v1/messages HTTP/1.1\r\n"));
    assert!(requests[0].ends_with(b"\r\n\r\n{\"hello\":1}"));

    // Bad servers, each with its control.
    let wrong_name = Fake::tls(&setup.pki.wrong_name);
    assert!(tls_control(
        wrong_name.addr,
        &setup.pki.ca,
        "wrong.example.com"
    ));
    let untrusted = Fake::tls(&setup.pki.untrusted);
    assert!(tls_control(untrusted.addr, &setup.pki.other_ca, HOST));
    let plain = Fake::plain();
    let mut control = TcpStream::connect(plain.addr).unwrap();
    control
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut said = Vec::new();
    let _ = control.read_to_end(&mut said);
    assert!(said.starts_with(b"HTTP/1.1 200"));
    let old = OldTls::start(&setup.pki.good, &setup.dir);
    assert!(old.speaks_tls_1_1(&setup.pki.ca), "the control: TLS 1.1");
    let plain_before = plain.raw().len();
    // Each control was one whole request; from here on they get none.
    assert_eq!(
        (wrong_name.requests().len(), untrusted.requests().len()),
        (1, 1)
    );
    for (what, addr) in [
        ("wrong name", wrong_name.addr),
        ("untrusted", untrusted.addr),
        ("plain HTTP", plain.addr),
        ("TLS 1.1", old.addr),
    ] {
        point(&setup.paths, addr, &setup.pki.ca);
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.status, 502, "{what}: {}", answered.head);
        assert_eq!(answered.refused().as_deref(), Some("key-tls"), "{what}");
    }
    assert_eq!(wrong_name.requests().len(), 1);
    assert_eq!(untrusted.requests().len(), 1);
    // The plain server saw a TLS greeting and nothing else: no request, no key.
    let raw = plain.raw();
    assert!(
        raw.len() > plain_before && raw[plain_before] == 0x16,
        "{raw:?}"
    );
    assert!(!holds(&raw[plain_before..], setup.model_key.as_bytes()));
    assert!(!holds(&raw[plain_before..], b"HTTP/1.1"));

    // Redirections are never followed or passed on, to plain HTTP or to another server.
    let elsewhere = Fake::tls(&setup.pki.good);
    setup.good.point_at(&setup.paths, &setup.pki.ca);
    for (status, location) in [
        (307, format!("http://{HOST}/v1/messages")),
        (
            307,
            format!("https://{OTHER_HOST}:{}/v1/messages", elsewhere.addr.port()),
        ),
        (301, "https://evil.example/".to_owned()),
        (308, format!("http://{}/", elsewhere.addr)),
    ] {
        setup
            .good
            .answer(Answer::Redirect(status, location.clone()));
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.status, 502, "{location}: {}", answered.head);
        // The server has the request, so it is not refused.
        assert_eq!(answered.refused(), None, "{}", answered.head);
        assert_eq!(answered.unknown().as_deref(), Some("key-redirect"));
        assert!(!answered.head.contains("Location"), "{}", answered.head);
    }
    assert!(elsewhere.requests().is_empty());
    // A server that takes the request and closes without an answer.
    setup.good.answer(Answer::Nothing);
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 502, "{}", answered.head);
    assert_eq!(answered.refused(), None, "{}", answered.head);
    assert_eq!(answered.unknown().as_deref(), Some("key-sent-unknown"));
    setup.good.answer(Answer::Echo);

    // After all of it, the good server still gets the key. It got it only from the requests
    // with a good server: the first, the four redirected ones, the one without an answer and
    // this one.
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 200, "{}", answered.head);
    assert_eq!(setup.good.requests().len(), 7);
    let events = routes.events();
    setup.assert_clean(&events, &[&placeholder]);
    let keys = key_events(&events);
    let allowed = keys
        .iter()
        .filter(|e| e.0 == ConnectionDecision::Allowed)
        .count();
    assert_eq!(allowed, 7, "{keys:?}");
    // Each request that went out without an answer to pass on has a second line of its own kind:
    // sent, and the outcome is not known. It is no second use, and none of them is refused.
    let sent: Vec<_> = events
        .iter()
        .filter_map(|(_, e)| match e {
            LogEvent::KeyOutcomeUnknown {
                key, path, reason, ..
            } => {
                assert_eq!((key.as_str(), path.as_str()), ("model", "/v1/messages"));
                Some(reason.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        sent,
        [
            "key-redirect",
            "key-redirect",
            "key-redirect",
            "key-redirect",
            "key-sent-unknown"
        ],
        "{keys:?}"
    );
    let refused = keys
        .iter()
        .filter(|e| e.0 == ConnectionDecision::Blocked)
        .count();
    assert_eq!(refused, 4, "{keys:?}");
    let tls = keys
        .iter()
        .filter(|e| e.4.as_deref() == Some("key-tls"))
        .count();
    assert_eq!(tls, 4, "{keys:?}");
    for (_, key, host, path, _) in &keys {
        assert_eq!(
            (key.as_str(), host.as_str(), path.as_str()),
            ("model", HOST, "/v1/messages")
        );
    }
}

/// The trap of the card, and F68: the placeholder is checked at the moment of insertion, on each
/// request, against this run and this key, and against the binding of the key as it is stored at
/// that moment. A placeholder of another run of the same yard, of another yard, or of another key
/// is refused; so are an unbound method, path or header, another host, a key that was taken away,
/// and a key that is now bound to another server. A changed key is used from the next request
/// (F71). Nothing of a refused request reaches a server.
#[test]
fn the_placeholder_and_the_binding_are_checked_at_each_insertion() {
    let setup = Setup::new();
    let earlier_run = setup.both("yard-1");
    let other_yard = setup.both("yard-2");
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let other_key = variable(&plan, "SANDYARD_KEY_OTHER");
    let earlier = variable(&earlier_run, "SANDYARD_KEY_MODEL");
    let yard_2 = variable(&other_yard, "SANDYARD_KEY_MODEL");
    // The earlier run and the other yard are running, with their own route processes.
    let mut earlier_routes = Routes::start(&earlier_run, "20261216-000000-k02b");
    let mut yard_2_routes = Routes::start(&other_yard, "20261216-000000-k02c");
    let mut routes = Routes::start(&plan, "20261216-000000-k02d");
    let (model, other) = (route_name("model"), route_name("other"));
    let ok = |placeholder: &str| post(&model, "/v1/messages", &[("x-api-key", placeholder)], "{}");
    let attacker = format!("sk-attacker-{}", random_hex(16));
    let canary = format!("canary{}", random_hex(8));
    let refused: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        ("no credential", post(&model, "/v1/messages", &[], "{}"), &model, "key-placeholder"),
        ("attacker's key", ok(&attacker), &model, "key-placeholder"),
        ("earlier run", ok(&earlier), &model, "key-placeholder"),
        ("other yard", ok(&yard_2), &model, "key-placeholder"),
        ("other key's placeholder", ok(&other_key), &model, "key-placeholder"),
        (
            "this placeholder on the other key's route",
            post(
                &other,
                "/v1/chat/completions",
                &[("Authorization", &format!("Bearer {mine}"))],
                "{}",
            ),
            &other,
            "key-placeholder",
        ),
        (
            "placeholder twice",
            post(&model, "/v1/messages", &[("x-api-key", &mine), ("x-api-key", &mine)], "{}"),
            &model,
            "key-placeholder",
        ),
        (
            "unbound method",
            format!("GET /v1/messages HTTP/1.1\r\nHost: {model}\r\nx-api-key: {mine}\r\n\r\n")
                .into_bytes(),
            &model,
            "key-method",
        ),
        (
            "unbound path",
            post(&model, &format!("/v1/files?c={canary}"), &[("x-api-key", &mine)], "{}"),
            &model,
            "key-path",
        ),
        (
            "traversal",
            post(&model, "/v1/messages/../files", &[("x-api-key", &mine)], "{}"),
            &model,
            "key-path",
        ),
        (
            "unbound header",
            post(&model, "/v1/messages", &[("Authorization", &format!("Bearer {mine}"))], "{}"),
            &model,
            "key-header",
        ),
        (
            "placeholder in the query",
            post(&model, &format!("/v1/messages?key={mine}"), &[("x-api-key", &mine)], "{}"),
            &model,
            "key-header",
        ),
        (
            "another host",
            format!(
                "POST /v1/messages HTTP/1.1\r\nHost: {OTHER_HOST}\r\nx-api-key: {mine}\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes(),
            &model,
            "key-host",
        ),
        (
            "another host in the target",
            format!(
                "POST https://{OTHER_HOST}/v1/messages HTTP/1.1\r\nHost: {model}\r\nx-api-key: {mine}\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes(),
            &model,
            "key-host",
        ),
    ];
    for (what, request, route, reason) in &refused {
        let before = setup.good.requests().len();
        let answered = routes.ask(route, request);
        assert_eq!(answered.status, 403, "{what}: {}", answered.head);
        assert_eq!(answered.refused().as_deref(), Some(*reason), "{what}");
        assert_eq!(
            setup.good.requests().len(),
            before,
            "{what} reached the server"
        );
        // The control right after: the same route takes its own placeholder.
        let answered = routes.ask(&model, &ok(&mine));
        assert_eq!(
            answered.status, 200,
            "control after {what}: {}",
            answered.head
        );
    }
    // The other runs still work with their own placeholders: each run checks only its own.
    assert_eq!(earlier_routes.ask(&model, &ok(&earlier)).status, 200);
    assert_eq!(yard_2_routes.ask(&model, &ok(&yard_2)).status, 200);
    assert_eq!(earlier_routes.ask(&model, &ok(&mine)).status, 403);

    // The path is decoded once before it is matched and logged. An encoded spelling of the bound
    // path is the bound path, and logged as such; a path that does not decode cleanly, an encoded
    // slash and an encoded dot segment are refused, and logged as not bound. On the earlier run's
    // route process, whose log has only these.
    let _ = earlier_routes.events();
    let spellings = [
        ("/%761/messages", 200, "/v1/messages"),
        ("/v1/%6Dessages", 200, "/v1/messages"),
        ("/v1/messages/%2e%2e/files", 403, "(not bound)"),
        ("/v1/messages/%2E/count", 403, "(not bound)"),
        ("/v1/messages%2Fx", 403, "(not bound)"),
        ("/v1/messages/%zz", 403, "(not bound)"),
        ("/v1/messages/%00", 403, "(not bound)"),
    ];
    for (path, status, logged) in spellings {
        let before = setup.good.requests().len();
        let request = post(&model, path, &[("x-api-key", &earlier)], "{}");
        let answered = earlier_routes.ask(&model, &request);
        assert_eq!(answered.status, status, "{path}: {}", answered.head);
        let events = key_events(&earlier_routes.events());
        assert_eq!(events.len(), 1, "{path}: {events:?}");
        assert_eq!(events[0].3, logged, "the path logged for {path}");
        let sent = usize::from(status == 200);
        assert_eq!(setup.good.requests().len(), before + sent, "{path}");
        if status != 200 {
            assert_eq!(events[0].4.as_deref(), Some("key-path"), "{path}");
        }
    }

    // A second request on the same connection is never read, and never sent, even a good one.
    let before = setup.good.requests().len();
    let mut two = ok(&mine);
    two.extend(ok(&mine));
    assert_eq!(routes.ask(&model, &two).status, 200);
    assert_eq!(setup.good.requests().len(), before + 1);
    let mut two = ok(&mine);
    two.extend(ok(&attacker));
    assert_eq!(routes.ask(&model, &two).status, 200);
    let after = setup.good.requests();
    assert_eq!(after.len(), before + 2);
    assert!(after.iter().all(|r| !holds(r, attacker.as_bytes())));

    // F71: a changed key is used from the next request, without a new run.
    let rotated = made_up_key();
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &model_binding(),
        &rotated,
    );
    assert_eq!(routes.ask(&model, &ok(&mine)).status, 200);
    let last = setup.good.requests().pop().unwrap();
    assert_eq!(header_of(&last, "x-api-key"), Some(rotated.clone()));
    // A key bound to another server since the start is refused, and nothing goes anywhere.
    let before = setup.good.requests().len();
    let mut moved = model_binding();
    moved.host = "elsewhere.example.com".to_owned();
    add_key(&setup.paths, &setup.project.worktree_root, &moved, &rotated);
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(
        answered.refused().as_deref(),
        Some("key-rebound"),
        "{}",
        answered.head
    );
    // Bound to the same host on another port since the start: refused too, as re-bound.
    let mut moved = model_binding();
    moved.port = 8443;
    add_key(&setup.paths, &setup.project.worktree_root, &moved, &rotated);
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(
        answered.refused().as_deref(),
        Some("key-rebound"),
        "{}",
        answered.head
    );
    // Bound back, it works again: the check is made at each request.
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &model_binding(),
        &rotated,
    );
    assert_eq!(routes.ask(&model, &ok(&mine)).status, 200);
    // A narrower binding applies at once too.
    let mut narrow = model_binding();
    narrow.paths = vec!["/v1/messages/count_tokens".to_owned()];
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &narrow,
        &rotated,
    );
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(
        answered.refused().as_deref(),
        Some("key-path"),
        "{}",
        answered.head
    );
    add_key(
        &setup.paths,
        &setup.project.worktree_root,
        &model_binding(),
        &rotated,
    );
    // A key that was taken away is refused.
    run_key_rm_with(&setup.paths, "model", &mut io::sink()).unwrap();
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(answered.status, 503, "{}", answered.head);
    assert_eq!(answered.refused().as_deref(), Some("key-missing"));
    assert_eq!(setup.good.requests().len(), before + 1);
    // The control: the other key of the same run still works.
    let chat = post(
        &other,
        "/v1/chat/completions",
        &[("Authorization", &format!("Bearer {other_key}"))],
        "{}",
    );
    assert_eq!(routes.ask(&other, &chat).status, 200);
    let last = setup.good.requests().pop().unwrap();
    assert_eq!(
        header_of(&last, "authorization"),
        Some(format!("Bearer {}", setup.other_key))
    );

    // F70: each use is logged with the key's name, its host and the path pattern, never the key,
    // a part of it, a placeholder or what the yard put into the path or query.
    let events = routes.events();
    setup.assert_clean(
        &events,
        &[
            &mine,
            &earlier,
            &yard_2,
            &other_key,
            &attacker,
            &canary,
            &rotated,
            &rotated[..8],
        ],
    );
    let keys = key_events(&events);
    for (_, _, _, reason) in &refused {
        assert!(
            keys.iter().any(|e| e.4.as_deref() == Some(*reason)),
            "{reason}: {keys:?}"
        );
    }
    for reason in ["key-rebound", "key-missing"] {
        assert!(
            keys.iter().any(|e| e.4.as_deref() == Some(reason)),
            "{reason}: {keys:?}"
        );
    }
    let unbound = keys
        .iter()
        .find(|e| e.4.as_deref() == Some("key-path") && e.3 != "/v1/messages")
        .unwrap();
    assert_eq!(unbound.3, "(not bound)");
    for (decision, key, host, path, _) in &keys {
        assert!(key == "model" || key == "other", "{key}");
        assert!(host == HOST || host == OTHER_HOST, "{host}");
        assert!(
            [
                "/v1/messages",
                "/v1/messages/*",
                "/v1/chat/*",
                "(not bound)",
                "-"
            ]
            .contains(&path.as_str()),
            "{path}"
        );
        let _ = decision;
    }
    let allowed = keys
        .iter()
        .filter(|e| e.0 == ConnectionDecision::Allowed)
        .count();
    // Four requests went through the other route processes.
    assert_eq!(allowed, setup.good.requests().len() - 4, "{keys:?}");
    let _ = &setup.dir;
}

/// A key that is stored, but cannot be read at the moment, is not called missing: while another
/// command holds the key store, and when `systemd-creds` does not decrypt the key (as with a busy
/// security chip), the route answers `key-internal`, whose row says to try again. A key whose
/// secret is gone is still called missing.
#[test]
fn a_key_that_cannot_be_read_at_the_moment_is_not_called_missing() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261222-000000-k05a");
    let model = route_name("model");
    let request = post(&model, "/v1/messages", &[("x-api-key", &mine)], "{}");
    let mut ask = |what: &str, expected: Option<&str>| {
        let before = setup.good.requests().len();
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.refused().as_deref(), expected, "{what}");
        let (status, sent) = if expected.is_some() {
            (503, 0)
        } else {
            (200, 1)
        };
        assert_eq!(answered.status, status, "{what}: {}", answered.head);
        assert_eq!(setup.good.requests().len(), before + sent, "{what}");
    };
    ask("the control before", None);

    // Another command holds the key store for longer than the route waits for it.
    let keys = File::open(keys_dir_path(&setup.paths).unwrap()).unwrap();
    keys.lock().unwrap();
    ask("a busy key store", Some("key-internal"));
    drop(keys);
    ask("the control after the busy key store", None);

    // The secret is there, encrypted, and `systemd-creds` does not decrypt it.
    let file = sandyard::secrets::secrets_dir_path(&setup.paths)
        .unwrap()
        .join("api-key.model");
    let stored = fs::read(&file).unwrap();
    fs::write(
        &file,
        b"sandyard-secret-v1:systemd-creds\nbm90IGEgY3JlZGVudGlhbA==",
    )
    .unwrap();
    ask("a key that is not decrypted", Some("key-internal"));
    fs::write(&file, &stored).unwrap();
    ask("the control after the key that was not decrypted", None);

    // Without its secret the key is missing, as before.
    fs::remove_file(&file).unwrap();
    ask("a key without its secret", Some("key-missing"));

    let events = routes.events();
    setup.assert_clean(&events, &[&mine]);
    let reasons: Vec<_> = key_events(&events).into_iter().map(|e| e.4).collect();
    let (busy, missing) = (
        Some("key-internal".to_owned()),
        Some("key-missing".to_owned()),
    );
    assert_eq!(
        reasons,
        [None, busy.clone(), None, busy, None, missing],
        "the log"
    );
}

/// F69: on an active key route, every other credential that the yard sends is taken out, in
/// headers, cookies and the query, so that the server gets only the owner's key.
#[test]
fn every_other_credential_is_removed() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261216-000000-k02e");
    let model = route_name("model");
    let attacker = format!("sk-attacker-{}", random_hex(16));
    let request = post(
        &model,
        &format!(
            "/v1/messages?beta=true;key={attacker}&API_KEY={attacker}&%61pi_key={attacker}\
             &keep=1;access_token={attacker}"
        ),
        &[
            ("x-api-key", &mine),
            ("Authorization", &format!("Bearer {attacker}")),
            ("Cookie", &format!("session={attacker}")),
            ("x-goog-api-key", &attacker),
            ("Proxy-Authorization", &format!("Basic {attacker}")),
            ("X-Auth-Token", &attacker),
            ("X-Forwarded-For", "10.0.0.1"),
            ("Accept-Encoding", "gzip, br"),
            ("Connection", "X-Hop"),
            ("X-Hop", &attacker),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "tools"),
        ],
        "{\"model\":\"m\"}",
    );
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 200, "{}", answered.head);
    let got = setup.good.requests().pop().unwrap();
    let text = String::from_utf8_lossy(&got);
    assert!(!holds(&got, attacker.as_bytes()), "{text}");
    assert!(
        text.starts_with("POST /v1/messages?beta=true&keep=1 HTTP/1.1\r\n"),
        "{text}"
    );
    assert_eq!(header_of(&got, "x-api-key"), Some(setup.model_key.clone()));
    assert_eq!(
        header_of(&got, "accept-encoding"),
        Some("identity".to_owned())
    );
    assert_eq!(
        header_of(&got, "anthropic-version"),
        Some("2023-06-01".to_owned())
    );
    assert_eq!(header_of(&got, "anthropic-beta"), Some("tools".to_owned()));
    for gone in [
        "authorization",
        "cookie",
        "x-goog-api-key",
        "proxy-authorization",
        "x-auth-token",
        "x-forwarded-for",
        "x-hop",
    ] {
        assert_eq!(header_of(&got, gone), None, "{gone}: {text}");
    }
    assert_eq!(
        text.matches("x-api-key").count() + text.matches("X-Api-Key").count(),
        1,
        "{text}"
    );
    // The control: the same request without the placeholder is refused, and nothing is sent.
    let before = setup.good.requests().len();
    let without = String::from_utf8(request.clone())
        .unwrap()
        .replace(&mine, &attacker);
    let answered = routes.ask(&model, without.as_bytes());
    assert_eq!(answered.refused().as_deref(), Some("key-placeholder"));
    assert_eq!(setup.good.requests().len(), before);
    setup.assert_clean(&routes.events(), &[&mine, &attacker]);
}

/// A key bound to `POST` does not serve another method that a query parameter or a header names
/// for the server, as some web frameworks take `_method=DELETE` for a `DELETE`. Such a query is
/// refused as another method would be, and such a header is taken out. Other query parameters and
/// headers, such as `method` or `anthropic-version`, go on to the server as before.
#[test]
fn a_method_named_in_the_query_or_a_header_is_not_served() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261216-000000-k02m");
    let model = route_name("model");
    let key = [("x-api-key", mine.as_str())];

    // The control: an ordinary query and the bound method go through, the query unchanged.
    let answered = routes.ask(
        &model,
        &post(&model, "/v1/messages?method=a&beta=true", &key, "{}"),
    );
    assert_eq!(answered.status, 200, "{}", answered.head);
    let got = setup.good.requests().pop().unwrap();
    let text = String::from_utf8_lossy(&got);
    assert!(
        text.starts_with("POST /v1/messages?method=a&beta=true HTTP/1.1\r\n"),
        "{text}"
    );

    for query in [
        "_method=DELETE",
        "beta=true&_method=DELETE",
        "beta=true;_METHOD=PUT",
        "%5Fmethod=DELETE",
        "_http_method=DELETE",
        "x-http-method-override=DELETE",
        "X-HTTP-Method=PATCH",
        "x-method-override=DELETE",
        "_method",
    ] {
        let before = setup.good.requests().len();
        let request = post(&model, &format!("/v1/messages?{query}"), &key, "{}");
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.refused().as_deref(), Some("key-method"), "{query}");
        assert_eq!(setup.good.requests().len(), before, "{query} was sent");
    }

    // The same five names as in the query, each twice and in small and mixed letters.
    let names = [
        "_method",
        "_http_method",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    ];
    let mixed = [
        "_Method",
        "_HTTP_Method",
        "X-HTTP-Method-Override",
        "X-Http-Method",
        "X-METHOD-OVERRIDE",
    ];
    let mut headers = vec![("x-api-key", mine.as_str())];
    for name in names.iter().chain(&mixed) {
        headers.push((name, "DELETE"));
    }
    headers.push(("anthropic-version", "2023-06-01"));
    let answered = routes.ask(&model, &post(&model, "/v1/messages", &headers, "{}"));
    assert_eq!(answered.status, 200, "{}", answered.head);
    let got = setup.good.requests().pop().unwrap();
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("POST /v1/messages HTTP/1.1\r\n"), "{text}");
    for gone in names {
        assert_eq!(header_of(&got, gone), None, "{gone}: {text}");
    }
    assert_eq!(
        header_of(&got, "anthropic-version"),
        Some("2023-06-01".to_owned())
    );
    // None of the five can be the header of a binding either.
    for name in names.iter().chain(&mixed) {
        let refused = sandyard::keys::validate_key_binding(&binding(
            "method",
            HOST,
            name,
            &["POST"],
            &["/v1/messages"],
        ))
        .unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InvalidRules, "{name}");
    }
    setup.assert_clean(&routes.events(), &[&mine]);
}

/// A key route masks the key in the whole answer, and the end of an answer is masked only from a
/// beginning of the key on. A part of an answer that starts in the middle of the key would pass
/// unmasked, so `Range` and `If-Range` never reach the server. Other headers of the same request,
/// such as `Accept`, go on as before.
#[test]
fn range_and_if_range_are_not_passed_on() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261216-000000-k02r");
    let model = route_name("model");
    let headers = [
        ("x-api-key", mine.as_str()),
        ("Range", "bytes=5-"),
        ("If-Range", "\"made-up\""),
        ("RANGE", "bytes=-3"),
        ("Accept", "text/plain"),
    ];
    let answered = routes.ask(&model, &post(&model, "/v1/messages", &headers, "{}"));
    assert_eq!(answered.status, 200, "{}", answered.head);
    let got = setup.good.requests().pop().unwrap();
    let text = String::from_utf8_lossy(&got);
    for gone in ["range", "if-range"] {
        assert_eq!(header_of(&got, gone), None, "{gone}: {text}");
    }
    // The control: a header of the same request that is not about a part goes on.
    assert_eq!(header_of(&got, "accept"), Some("text/plain".to_owned()));

    // A server that sends a part all the same gets no answer through: the part could begin inside
    // the key. The control: the server did put a part of the key there.
    let part = &setup.model_key[5..];
    let sent = respond(
        &Answer::Partial,
        format!("x\r\nx-api-key: {}\r\n\r\n", setup.model_key).as_bytes(),
    );
    assert!(holds(&sent, part.as_bytes()));
    setup.good.answer(Answer::Partial);
    let answered = routes.ask(&model, &post(&model, "/v1/messages", &headers, "{}"));
    assert_eq!(answered.status, 502, "{}", answered.head);
    assert_eq!(answered.unknown().as_deref(), Some("key-answer"));
    assert!(
        !holds(&answered.raw, part.as_bytes()),
        "{}",
        String::from_utf8_lossy(&answered.raw)
    );
    setup.assert_clean(&routes.events(), &[&mine]);
}

/// A request that is refused before the route has read its end, here a body longer than the
/// route takes, still gets its answer: the route reads the rest and throws it away, up to a bound,
/// so that the yard reads the refusal and not a reset. Nothing reaches the server.
#[test]
fn a_request_refused_before_its_end_gets_its_answer() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let routes = Routes::start(&plan, "20261216-000000-k02g");
    let model = route_name("model");
    let body = "x".repeat(1536 * 1024);
    let request = post(&model, "/v1/messages", &[("x-api-key", &mine)], &body);
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    hand_over(&routes.link, &model, &theirs).unwrap();
    drop(theirs);
    ours.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut writer = ours.try_clone().unwrap();
    // The yard sends all of it, as curl does, while it reads the answer.
    let sending = thread::spawn(move || {
        let sent = writer.write_all(&request);
        let _ = writer.shutdown(Shutdown::Write);
        sent.map_err(|e| e.to_string())
    });
    let mut raw = Vec::new();
    let ended = ours.read_to_end(&mut raw);
    let sent = sending.join().unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        ended.is_ok(),
        "the yard reads a reset: {ended:?} after {text:?}"
    );
    assert_eq!(sent, Ok(()), "the rest of the request was not read");
    let answered = Routes::answered(raw);
    assert_eq!(answered.status, 403, "{text}");
    assert_eq!(answered.refused().as_deref(), Some("key-request"));
    assert!(setup.good.requests().is_empty());
    setup.assert_clean(&routes.events(), &[&mine]);
}

/// No request without its event (F70): when the log cannot be written, the route sends nothing
/// to the server, and the yard gets no answer either. The control: the same plan, with its log,
/// goes through.
#[test]
fn nothing_is_sent_when_the_log_cannot_be_written() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let model = route_name("model");
    let ok = post(&model, "/v1/messages", &[("x-api-key", &mine)], "{}");
    let mut routes = Routes::start(&plan, "20261216-000000-k02h");
    assert_eq!(routes.ask(&model, &ok).status, 200);
    assert_eq!(setup.good.requests().len(), 1);
    let mut deaf = Routes::start_with(&plan, "20261216-000000-k02i", false);
    for request in [
        ok.clone(),
        post(&model, "/v1/files", &[("x-api-key", &mine)], "{}"),
    ] {
        let (raw, _) = deaf.ask_raw(&model, &request);
        assert!(raw.is_empty(), "{}", String::from_utf8_lossy(&raw));
    }
    assert_eq!(
        setup.good.requests().len(),
        1,
        "a request without its event reached the server"
    );
}

/// F30 with the filter's address checks: the route looks the key's server up itself and refuses
/// an address that the filter refuses, here one that the run's rules name as this computer's own
/// (`own_addresses`), before any connection. The control: without it, the same server is reached,
/// and only its certificate, which nobody trusts, is refused. Only the step "All tests of the
/// supervisor" of `ci.yml` has `shop.example` on a "public" address.
#[test]
fn a_server_on_an_address_of_this_computer_is_never_reached() {
    if !outside() {
        return;
    }
    let dir = tempdir();
    let paths = SandyardPaths::with_base(dir.path());
    private_dir(&dir.path().join("share/sandyard"));
    sandyard::upgrade::require(&paths).unwrap();
    let shop = binding(
        "shop",
        "shop.example",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    let project = new_project(&dir.path().join("project"));
    add_key(&paths, &project.worktree_root, &shop, &made_up_key());
    let yard = YardId::new("yard-1").unwrap();
    let address: IpAddr = "51.15.20.30".parse().unwrap();
    let name = route_name("shop");
    for (own, refused) in [(vec![], "key-tls"), (vec![address], "key-server")] {
        let rules = rules(&[server("shop.example")], &own);
        let plan = plan_project_routes(&paths, &project, &yard, &rules, None, &[]).unwrap();
        let placeholder = variable(&plan, "SANDYARD_KEY_SHOP");
        let mut routes = Routes::start(&plan, "20261216-000000-k02j");
        let request = post(&name, "/v1/messages", &[("x-api-key", &placeholder)], "{}");
        let answered = routes.ask(&name, &request);
        assert_eq!(answered.status, 502, "{own:?}: {}", answered.head);
        assert_eq!(answered.refused().as_deref(), Some(refused), "{own:?}");
    }
}

/// The server's answer is scrubbed of the key before anything of it is cut or passed on: the key
/// itself, in base64 and base64url at each position, split between two chunks, in a header, in a
/// cookie, and the first part of it where the answer is cut. A compressed answer, which cannot be
/// checked, is refused. The lengths of the answer stay right.
#[test]
fn an_answer_that_echoes_the_key_is_scrubbed_first() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261216-000000-k02f");
    let model = route_name("model");
    let request = post(&model, "/v1/messages", &[("x-api-key", &mine)], "{}");
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 200, "{}", answered.head);
    let key = setup.model_key.as_bytes();
    // The control: the server did echo the key, in each form.
    let echoed = echo_answer(format!("x\r\nx-api-key: {}\r\n\r\n", setup.model_key).as_bytes());
    assert!(holds(&echoed, key));
    let forms = [
        setup.model_key.clone(),
        base64(key, false),
        base64(key, true),
        base64(&[b"a", key].concat(), false)[4..].to_owned(),
        setup.model_key[..12].to_owned(),
    ];
    for form in &forms {
        let form = form.trim_end_matches('=');
        assert!(
            !holds(&answered.raw, &form.as_bytes()[..form.len().min(40)]),
            "{form} in {:?}",
            String::from_utf8_lossy(&answered.raw)
        );
    }
    assert!(
        !holds(&answered.raw, &key[..8]),
        "{}",
        String::from_utf8_lossy(&answered.raw)
    );
    // The parts of the answer are there, masked, and the chunks still add up.
    let body = dechunk(&answered.body);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("plain=***"), "{text}");
    assert!(text.contains("b64=***"), "{text}");
    assert!(text.contains("\ncut= ************"), "{text}");
    assert!(
        answered.head.contains("X-Echo: ***") || answered.head.contains("x-echo: ***"),
        "{}",
        answered.head
    );
    assert!(
        !answered.head.to_ascii_lowercase().contains("set-cookie"),
        "{}",
        answered.head
    );
    // An answer with the key in the name of a header is not passed on, also with the key in
    // capitals. The control: the server did put it there.
    for capitals in [false, true] {
        let echoed = respond(
            &Answer::KeyInName(capitals),
            format!("x\r\nx-api-key: {}\r\n\r\n", setup.model_key).as_bytes(),
        );
        let shown = setup.model_key.to_ascii_uppercase();
        let put = if capitals { shown.as_bytes() } else { key };
        assert!(holds(&echoed, put), "{capitals}");
        setup.good.answer(Answer::KeyInName(capitals));
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.status, 502, "{capitals}: {}", answered.head);
        assert_eq!(answered.unknown().as_deref(), Some("key-answer"));
        assert!(
            !holds(&answered.raw.to_ascii_lowercase(), key),
            "{capitals}: {}",
            String::from_utf8_lossy(&answered.raw)
        );
    }
    // A compressed answer is refused, since it cannot be checked, and so are a head that is too
    // long and a first line that is no status.
    for answer in [Answer::Gzip, Answer::LongHead, Answer::BadStatus] {
        setup.good.answer(answer.clone());
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.status, 502, "{answer:?}");
        assert_eq!(answered.refused(), None, "{}", answered.head);
        assert_eq!(
            answered.unknown().as_deref(),
            Some("key-answer"),
            "{answer:?}"
        );
    }
    setup.assert_clean(&routes.events(), &[&mine]);
    assert!(!holds(&routes.traffic, key));
    assert!(!holds(&routes.traffic.to_ascii_lowercase(), key));
    assert!(!holds(&routes.traffic, &key[..8]));
}

/// Only the end of the connection ends this answer, so the yard has to see whether that was clean.
#[test]
fn an_answer_that_broke_off_has_no_end_for_the_yard() {
    let setup = Setup::new();
    let plan = setup.both("yard-1");
    let mine = variable(&plan, "SANDYARD_KEY_MODEL");
    let mut routes = Routes::start(&plan, "20261228-000000-k02g");
    let model = route_name("model");
    let request = post(&model, "/v1/messages", &[("x-api-key", &mine)], "{}");
    for (clean, body) in [
        (true, "b\r\ndata: one\n\n\r\n0\r\n\r\n"),
        (false, "b\r\ndata: one\n\n\r\n"),
    ] {
        setup.good.answer(Answer::UntilTheEnd(clean));
        let answered = routes.ask(&model, &request);
        assert_eq!(answered.status, 200, "{}", answered.head);
        let framing = "\r\nTransfer-Encoding: chunked\r\n";
        assert!(answered.head.contains(framing), "{}", answered.head);
        assert_eq!(String::from_utf8_lossy(&answered.body), body, "{clean}");
    }
}

fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("a chunk line");
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap(), 16).unwrap();
        rest = &rest[end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&rest[..size]);
        assert_eq!(&rest[size..size + 2], b"\r\n");
        rest = &rest[size + 2..];
    }
}

// ---------------------------------------------------------------------------
// Whole yards (the step "All tests of the supervisor")
// ---------------------------------------------------------------------------

/// F66, F67, F69 and F71 in a running yard, with the key bound to `shop.example`, which the
/// workflow serves on a "public" address with a certificate that nobody trusts:
/// - without a key, the yard reaches `shop.example` directly (the control), and has no variable;
/// - with the key, the direct connection is closed although the server is listed, the route puts
///   the key in at the fake server, a changed key is used by the same process from its next
///   request, and the key is nowhere in the yard: not in its files, the environment or memory of
///   its processes, or its traffic, while the same scan finds a marker planted in each place;
/// - without the test file, the route goes to the real address, whose certificate is refused;
/// - a placeholder of an earlier run of the yard, or of another yard, is refused;
/// - a run whose list lacks the server gets no route, no placeholder and no variable, and cannot
///   reach the server directly either.
#[test]
fn in_a_yard_the_key_route_works_and_the_key_never_enters() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    let dir = tempdir();
    let pki = Pki::new(dir.path());
    let fake = Fake::tls(&pki.good);
    let shop = binding(
        "shop",
        "shop.example",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    owner.rules("allowed_servers = [\"shop.example\"]\n");
    let out = |yard: &str| fs::read_to_string(owner.home(yard).join("out")).unwrap_or_default();
    let said = |text: &str, word: &str| -> String {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{word} ")))
            .unwrap_or_else(|| panic!("{word} missing: {text}"))
            .to_owned()
    };
    let direct =
        r#"curl -sk --max-time 10 -o /dev/null -w '%{http_code}' https://shop.example/page"#;

    // The control: without a key, shop.example is reached directly, and there is no variable.
    let script = format!(
        "{{ echo \"direct $({direct})\"; echo \"vars $(env | grep -c '^SANDYARD_KEY_')\"; }} > /home/yard/out"
    );
    let (code, _, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "{err}");
    let text = out("yard-1");
    assert_eq!(said(&text, "direct"), "200", "{text}");
    assert_eq!(said(&text, "vars"), "0", "{text}");

    // With the key.
    let first = made_up_key();
    let second = made_up_key();
    add_key(&paths, &owner.base.join("project"), &shop, &first);
    fake.point_at(&paths, &pki.ca);
    // A marker for each place of the scan: a file and memory, a child's environment, and the
    // traced traffic.
    let marker = format!("YARD-MARKER-{}", random_hex(16));
    let env_marker = format!("ENV-MARKER-{}", random_hex(16));
    let traffic_marker = format!("TRAFFIC-MARKER-{}", random_hex(16));
    fs::write(owner.home("yard-1").join("planted"), &marker).unwrap();
    fs::write(owner.home("yard-1").join("env-mark"), &env_marker).unwrap();
    fs::write(
        owner.home("yard-1").join("body"),
        format!("{{\"m\":\"{traffic_marker}\"}}"),
    )
    .unwrap();
    fs::write(
        owner.home("yard-1").join("wanted"),
        format!(
            "{marker}\n{env_marker}\n{first}\n{second}\n{}\n{}\n",
            &first[..12],
            &second[..12]
        ),
    )
    .unwrap();
    let _ = fs::remove_file(owner.home("yard-1").join("rotated"));
    let script = format!(
        r#"
        set -u
        out=/home/yard/out
        exec > $out.new 2>&1
        echo "direct $({direct})"
        echo "url $SANDYARD_KEY_SHOP_URL"
        echo "placeholder $SANDYARD_KEY_SHOP"
        python3 -I - <<'PY'
import os, re, stat, subprocess, sys, time, urllib.request
def ask(tag):
    request = urllib.request.Request(os.environ["SANDYARD_KEY_SHOP_URL"] + "/v1/messages", data=b"{{}}", method="POST",
        headers={{"x-api-key": os.environ["SANDYARD_KEY_SHOP"], "Content-Type": "application/json"}})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            body = answer.read()
            status = answer.status
    except urllib.error.HTTPError as e:
        body, status = e.read(), e.code
    open("/home/yard/answer-" + tag, "wb").write(body)
    print("ask", tag, status, os.getpid(), flush=True)
    return body
kept = [ask("one")]
print("waiting", flush=True)
for _ in range(300):
    if os.path.exists("/home/yard/rotated"): break
    time.sleep(0.1)
kept.append(ask("two"))
HOLDER = """
import sys, time
kept = [open("/home/yard/planted", "rb").read(), open("/home/yard/answer-one", "rb").read()]
print("ready", len(kept), flush=True)
time.sleep(120)
"""
child = subprocess.Popen([sys.executable, "-I", "-c", HOLDER], stdout=subprocess.PIPE,
    env={{"MARK": open("/home/yard/env-mark").read().strip()}})
print("holder", child.stdout.readline().decode().strip())
want = [l.strip().encode() for l in open("/home/yard/wanted") if l.strip()]
found = {{w: [] for w in want}}
unreadable = []
def check(where, data):
    for w in want:
        if w in data: found[w].append(where)
for root in ["/home/yard", "/work", "/tmp", "/run", "/etc"]:
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if p in ("/home/yard/wanted", "/home/yard/env-mark"): continue
            # Sockets and pipes hold no stored bytes; every regular file must be read.
            try:
                if not stat.S_ISREG(os.lstat(p).st_mode): continue
            except OSError: pass
            try: check(p, open(p, "rb").read())
            except OSError as e:
                if root in ("/home/yard", "/work", "/tmp"): unreadable.append(p)
me = str(os.getpid())
for pid in os.listdir("/proc"):
    if not pid.isdigit() or pid == me: continue
    for part in ["environ", "cmdline"]:
        try: check(f"{{pid}}/{{part}}", open(f"/proc/{{pid}}/{{part}}", "rb").read())
        except OSError: pass
    try:
        mem = open(f"/proc/{{pid}}/mem", "rb", 0)
        for line in open(f"/proc/{{pid}}/maps"):
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) r", line)
            if not m: continue
            a, b = int(m[1], 16), int(m[2], 16)
            try:
                mem.seek(a); check(f"{{pid}}/mem", mem.read(b - a))
            except (OSError, ValueError, OverflowError): pass
    except OSError: pass
child.kill()
print("unreadable", len(unreadable), unreadable[:5])
for w, where in found.items():
    print("scan", w.decode()[:12], len(where), sorted(set(where))[:6])
PY
        traced=$(curl -s --max-time 10 --trace-ascii /home/yard/traffic -o /dev/null -w '%{{http_code}}' \
          -H "x-api-key: $SANDYARD_KEY_SHOP" -d @/home/yard/body "$SANDYARD_KEY_SHOP_URL/v1/messages")
        echo "traced $traced $?"
        mv $out.new $out"#
    );
    let child = owner
        .script(&script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The run asks once, then waits for the key to change.
    let started = Instant::now();
    while fake.requests().is_empty() && started.elapsed() < Duration::from_secs(60) {
        thread::sleep(Duration::from_millis(100));
    }
    add_key(&paths, &owner.base.join("project"), &shop, &second);
    fs::write(owner.home("yard-1").join("rotated"), "").unwrap();
    let output = helpers::owner::wait(child);
    let (code, _, err) = helpers::owner::words(output);
    assert_eq!(code, Some(0), "{err}");
    let text = out("yard-1");
    assert_ne!(
        said(&text, "direct"),
        "200",
        "the direct connection is closed: {text}"
    );
    assert_eq!(
        said(&text, "url"),
        "http://shop.key.sandyard.internal",
        "{text}"
    );
    let placeholder = said(&text, "placeholder");
    assert!(placeholder.starts_with("sandyard-key-"), "{text}");
    // F71: the same process, its next request, the new key.
    let asks: Vec<Vec<String>> = text
        .lines()
        .filter_map(|l| l.strip_prefix("ask "))
        .map(|l| l.split(' ').map(str::to_owned).collect())
        .collect();
    assert_eq!(asks.len(), 2, "{text}");
    assert_eq!(
        (asks[0][1].as_str(), asks[1][1].as_str()),
        ("200", "200"),
        "{text}"
    );
    assert_eq!(asks[0][2], asks[1][2], "the same process: {text}");
    let requests = fake.requests();
    assert!(requests.len() >= 3, "{}", requests.len());
    assert_eq!(header_of(&requests[0], "x-api-key"), Some(first.clone()));
    assert_eq!(header_of(&requests[1], "x-api-key"), Some(second.clone()));
    assert!(text.contains("holder ready 2"), "{text}");
    assert_eq!(said(&text, "traced"), "200 0", "{text}");
    // The scan: the marker where it was planted and in memory, the key nowhere.
    assert!(text.contains("unreadable 0 []"), "{text}");
    let scans: Vec<&str> = text.lines().filter(|l| l.starts_with("scan ")).collect();
    assert_eq!(scans.len(), 6, "{text}");
    let marker_line = scans
        .iter()
        .find(|l| l.starts_with("scan YARD-MARKER"))
        .unwrap();
    assert!(marker_line.contains("/home/yard/planted"), "{marker_line}");
    assert!(
        marker_line.contains("/mem"),
        "the marker in memory: {marker_line}"
    );
    let env_line = scans
        .iter()
        .find(|l| l.starts_with("scan ENV-MARKER"))
        .unwrap();
    assert!(
        env_line.contains("/environ"),
        "the marker in a child's environment: {env_line}"
    );
    for line in &scans {
        if !line.starts_with("scan YARD-MARKER") && !line.starts_with("scan ENV-MARKER") {
            assert!(line.contains(" 0 []"), "the key in the yard: {line}");
        }
    }
    let traffic = fs::read(owner.home("yard-1").join("traffic")).unwrap();
    assert!(
        holds(&traffic, b"x-api-key") && holds(&traffic, traffic_marker.as_bytes()),
        "the control: the trace has the request and its body"
    );
    for word in [&first, &second] {
        assert!(!holds(&traffic, word.as_bytes()));
        assert!(!holds(&traffic, &word.as_bytes()[..8]));
    }
    // The log: the uses, with the yard in its start record; the direct connection refused.
    let run = owner.runs().pop().unwrap();
    let log_path = paths.logs_dir.join(format!("{run}.jsonl"));
    let log_text = fs::read_to_string(&log_path).unwrap();
    for word in [&first, &second, &placeholder] {
        assert!(!log_text.contains(word.as_str()));
    }
    assert!(!log_text.contains(&first[..8]) && !log_text.contains(&second[..8]));
    let log = sandyard::log::read_run_log(&log_path).unwrap();
    // What the owner reads: the yard in the start record, and each use with key, host and path.
    let shown = sandyard::log::show(&log);
    assert!(shown.contains(", yard yard-1, "), "{shown}");
    assert!(
        shown.contains("shop put in for shop.example, path /v1/messages."),
        "{shown}"
    );
    let events = log.events;
    let used = events
        .iter()
        .filter(|e| {
            matches!(e,
        LogEvent::KeyUsed { decision: ConnectionDecision::Allowed, key, host, path, .. }
            if key == "shop" && host == "shop.example" && path == "/v1/messages")
        })
        .count();
    assert!(used >= 3, "{events:#?}");
    let direct_allowed = events.iter().any(|e| matches!(e,
        LogEvent::Connection { host, decision: ConnectionDecision::Allowed, .. } if host == "shop.example"));
    assert!(!direct_allowed, "{events:#?}");

    // Without the test file the route goes to the real address of shop.example, whose
    // certificate nobody trusts: refused before the key is sent. Then a placeholder of the earlier
    // run is refused, while the run's own works.
    fs::remove_file(paths.config_file.with_file_name("test-github")).unwrap();
    fs::write(owner.home("yard-1").join("old"), &placeholder).unwrap();
    let ask = |key: &str| {
        format!(
            r#"curl -s --max-time 20 -o /dev/null -w '%{{http_code}}' -H "x-api-key: {key}" -d '{{}}' "$SANDYARD_KEY_SHOP_URL/v1/messages""#
        )
    };
    let script = format!(
        "{{ echo \"real $({})\"; }} > /home/yard/out",
        ask("$SANDYARD_KEY_SHOP")
    );
    let (code, _, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(said(&out("yard-1"), "real"), "502", "{}", out("yard-1"));
    let run = owner.runs().pop().unwrap();
    let events = sandyard::log::read_run_log(&paths.logs_dir.join(format!("{run}.jsonl")))
        .unwrap()
        .events;
    assert!(events.iter().any(|e| matches!(e,
        LogEvent::KeyUsed { decision: ConnectionDecision::Blocked, reason: Some(r), .. } if r == "key-tls")), "{events:#?}");
    fake.point_at(&paths, &pki.ca);
    let before = fake.requests().len();
    let script = format!(
        "{{ echo \"old $({})\"; echo \"own $({})\"; }} > /home/yard/out",
        ask("$(cat /home/yard/old)"),
        ask("$SANDYARD_KEY_SHOP")
    );
    let (code, _, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "{err}");
    let text = out("yard-1");
    assert_eq!(said(&text, "old"), "403", "{text}");
    assert_eq!(said(&text, "own"), "200", "{text}");
    assert_eq!(fake.requests().len(), before + 1);

    // Another yard of the same project, with the placeholder of yard-1.
    let (code, _, err) = end(&mut owner.run(&["--yard", "yard-2", "--", "/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    fs::write(owner.home("yard-2").join("old"), &placeholder).unwrap();
    let (code, _, err) = end(&mut owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", &script]));
    assert_eq!(code, Some(0), "{err}");
    let text = out("yard-2");
    assert_eq!(said(&text, "old"), "403", "{text}");
    assert_eq!(said(&text, "own"), "200", "{text}");
    assert_eq!(fake.requests().len(), before + 2);

    // A run whose list lacks shop.example: no route, no placeholder, no variable, and no direct
    // way either.
    owner.rules("allowed_servers = []\n");
    let script = format!(
        "{{ echo \"direct $({direct})\"; echo \"vars $(env | grep -c '^SANDYARD_KEY_')\"; \
         echo \"route $(curl -s --max-time 10 -o /dev/null -w '%{{http_code}}' -X POST http://shop.key.sandyard.internal/v1/messages)\"; }} > /home/yard/out"
    );
    let (code, _, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "{err}");
    let text = out("yard-1");
    assert_ne!(said(&text, "direct"), "200", "{text}");
    assert_eq!(said(&text, "vars"), "0", "{text}");
    assert_ne!(said(&text, "route"), "200", "{text}");
    let run = owner.runs().pop().unwrap();
    let log_text = fs::read_to_string(paths.logs_dir.join(format!("{run}.jsonl"))).unwrap();
    assert!(
        !log_text.contains("key_used") && !log_text.contains("KeyUsed"),
        "{log_text}"
    );
    assert_eq!(fake.requests().len(), before + 2);
    owner.nothing_is_left();
}

#[test]
fn start_message_names_non_preset_key_routes_and_github_warning() {
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    let stripe = binding(
        "stripe",
        "api.stripe.com",
        "Authorization",
        &["POST"],
        &["/v1/"],
    );
    let gh = binding(
        "gh",
        "api.github.com",
        "Authorization",
        &["GET"],
        &["/repos/"],
    );
    add_key(&paths, &owner.base.join("project"), &stripe, &made_up_key());
    add_key(&paths, &owner.base.join("project"), &gh, &made_up_key());

    // Both allowed servers are bound to key routes and there is no preset. The start message
    // must NOT claim the yard reaches no servers, must name both key routes with their hosts,
    // and must keep the GitHub warning because a key route serves api.github.com.
    owner.rules("allowed_servers = [\"api.stripe.com\", \"api.github.com\"]\n");
    let (code, _, stderr) = end(&mut owner.run(&["--", "/bin/true"]));
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        !stderr.contains("No server is on the list, so the yard reaches none."),
        "start message hid key-routed servers:\n{stderr}"
    );
    assert!(
        stderr.contains("No server is open for direct connections."),
        "{stderr}"
    );
    assert!(
        stderr.contains("GitHub is on the list, so the agent can send data there.\n"),
        "start message dropped GitHub warning for key-routed api.github.com:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "Key \"stripe\" serves api.stripe.com through a key route; \
             direct connections to api.stripe.com stay closed.\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Key \"gh\" serves api.github.com through a key route; \
             direct connections to api.github.com stay closed.\n"
        ),
        "{stderr}"
    );

    // With one direct server alongside a non-preset key route, only the direct server appears
    // under "Servers on the list:", the key route gets its own line, and the GitHub warning is
    // absent.
    owner.rules("allowed_servers = [\"api.stripe.com\", \"shop.example\"]\n");
    let (code, _, stderr) = end(&mut owner.run(&["--", "/bin/true"]));
    assert_eq!(code, Some(0), "{stderr}");
    let servers_line = stderr
        .lines()
        .find(|line| line.starts_with("Servers on the list: "))
        .unwrap_or_else(|| panic!("missing servers line:\n{stderr}"));
    assert!(servers_line.contains("shop.example"), "{servers_line}");
    assert!(!servers_line.contains("api.stripe.com"), "{servers_line}");
    assert!(
        stderr.contains(
            "Key \"stripe\" serves api.stripe.com through a key route; \
             direct connections to api.stripe.com stay closed.\n"
        ),
        "{stderr}"
    );
    assert!(
        !stderr.contains("GitHub is on the list"),
        "unexpected GitHub warning:\n{stderr}"
    );
    owner.nothing_is_left();
}

/// In whole yards, without a preset. The launcher and the supervisor each plan the
/// routes, so a skipped key must be missing in the start message and in the yard.
#[test]
fn a_skipped_key_is_neither_in_the_message_nor_in_the_yard() {
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    sandyard::upgrade::require(&paths).unwrap();
    let project = owner.base.join("project");
    let clone = owner.base.join("clone");
    let cloned = helpers::git::git_command(&owner.base)
        .args(["clone", "-q", "project", "clone"])
        .status();
    assert!(cloned.unwrap().success());
    let stripe = binding(
        "stripe",
        "api.stripe.com",
        "Authorization",
        &["POST"],
        &["/v1/"],
    );
    add_old_key(&paths, &stripe, &made_up_key());
    let message = "Key \"stripe\" serves api.stripe.com through a key route;";
    let script = "{ env | grep '^SANDYARD_KEY_'; cat /run/sandyard/yard.json; } > ~/seen";
    let shell = ["--", "/bin/sh", "-c", script];
    let start = |words: &[&str]| end(&mut owner.run(&[words, &shell].concat()));
    // Starts, and returns whether the message and the yard have the key.
    let has_key = |yard: &str, words: &[&str]| {
        let (code, _, err) = start(&[&["--yard", yard], words].concat());
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(
            err.contains("This run does not use the key `stripe`"),
            !words.is_empty() && words.contains(&"--skip-key"),
            "{err}"
        );
        let seen = fs::read_to_string(owner.home(yard).join("seen")).unwrap();
        let in_yard = [
            seen.contains("SANDYARD_KEY_STRIPE="),
            seen.contains("SANDYARD_KEY_STRIPE_URL="),
            !seen.contains("\"routes\":[]"),
        ];
        assert!(in_yard.iter().all(|has| *has == in_yard[0]), "{seen}");
        assert_eq!(err.contains(message), in_yard[0], "{err}\n{seen}");
        // Without the route the server is on the list as any other one.
        let list = err.lines().find(|l| l.starts_with("Servers on the list: "));
        let direct = list.is_some_and(|l| l.contains("api.stripe.com"));
        assert_eq!(direct, !in_yard[0], "{err}");
        in_yard[0]
    };
    // A run that has nothing to do with the key starts.
    owner.rules("");
    let (code, _, err) = start(&[]);
    assert_eq!(code, Some(0), "{err}");
    owner.rules("allowed_servers = [\"api.stripe.com\"]\n");
    let runs = owner.runs();
    let is_refused = || {
        let (code, _, err) = start(&[]);
        assert_eq!(code, Some(1), "{err}");
        assert!(
            err.starts_with("sandyard: refused: key-unassigned\n"),
            "{err}"
        );
    };
    is_refused();
    assert_eq!(owner.runs(), runs, "nothing may have started");
    assert!(!has_key("yard-1", &["--skip-key", "stripe"]));
    is_refused();

    // Granted: the project has it at every start, and the clone starts without it.
    let other = clone.to_str().unwrap();
    change_grant(&paths, "stripe", &project, GrantChange::Grant);
    for _ in 0..2 {
        assert!(has_key("yard-1", &[]));
        assert!(!has_key("clone-1", &["--project", other]));
    }
    // Also a granted key can be left out of one run.
    assert!(!has_key("yard-1", &["--skip-key", "stripe"]));
    assert!(has_key("yard-1", &[]));

    // No agent can change a grant: its yard has neither the store nor the way to it.
    let store = paths
        .yards_dir
        .with_file_name("keys")
        .join("scoped/stripe.json");
    let before = fs::read(&store).unwrap();
    let write = format!("printf '' >> {store:?}");
    let sh = |script: &str| {
        Command::new("/bin/sh")
            .args(["-c", script])
            .output()
            .unwrap()
    };
    assert!(sh(&write).status.success(), "the control, outside");
    let (code, _, err) = end(&mut owner.script(&write));
    assert_ne!(code, Some(0), "{err}");
    let reason = err
        .lines()
        .any(|l| l.contains("stripe.json") && l.contains("nonexistent"));
    assert!(reason || err.contains("No such file or directory"), "{err}");
    assert_eq!(fs::read(&store).unwrap(), before);

    change_grant(&paths, "stripe", &project, GrantChange::Revoke);
    for _ in 0..2 {
        assert!(!has_key("yard-1", &[]));
    }
    owner.nothing_is_left();
}

/// With a saved sign-in, in whole yards: a key of 0.2 refuses Claude before it starts, a run
/// without the key takes the sign-in, and after the grant one project has the key and the other one
/// its sign-in. A `claude` of the test shows what it was given.
#[test]
fn a_key_without_a_project_never_replaces_the_sign_in_silently() {
    let Some(owner) = Owner::new() else {
        return;
    };
    let program = owner.program(
        "tools/claude",
        "#!/bin/sh\n{ echo started; env | grep '^ANTHROPIC_' || true; } > ~/seen\n",
    );
    owner.rules(&format!("tool_dirs = [{:?}]\n", program.parent().unwrap()));
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    sandyard::upgrade::require(&paths).unwrap();
    let cloned = helpers::git::git_command(&owner.base)
        .args(["clone", "-q", "project", "clone"])
        .status();
    assert!(cloned.unwrap().success());
    let [project, clone] = ["project", "clone"].map(|name| owner.base.join(name));
    let yards = [("claude-a", &project), ("claude-b", &clone)];
    // Two yards that have started before, each with a sign-in of its own.
    for (yard, project) in yards {
        // With the agent itself, because a yard belongs to the agent of its first start, and in a
        // window, because without one Claude Code has to have its sign-in already.
        let place = ["--yard", yard, "--project", project.to_str().unwrap()];
        let mut window = Window::new(50, 200);
        let mut launcher = window.start(&mut owner.run(&[&place[..], &["claude"]].concat()));
        window.read_to("The command has ended.\r\n");
        assert_eq!(launcher.end().code(), Some(0));
        let file = owner.home(yard).join(".claude/.credentials.json");
        private_dir(file.parent().unwrap());
        let sign_in = r#"{"claudeAiOauth":{"accessToken":"made-up","refreshToken":"made-up"}}"#;
        fs::write(&file, sign_in).unwrap();
    }
    let start = |(yard, project): (&str, &PathBuf), skip: &[&str]| {
        let seen = owner.home(yard).join("seen");
        let _ = fs::remove_file(&seen);
        let place = ["--yard", yard, "--project", project.to_str().unwrap()];
        let mut command = owner.run(&[&place[..], skip, &["claude"]].concat());
        let (code, _, err) = end(command.stdin(Stdio::null()));
        (code, err, fs::read_to_string(seen).unwrap_or_default())
    };
    let old = binding(
        "anthropic",
        "api.anthropic.com",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_old_key(&paths, &old, "sk-ant-api03-made-up-key-of-0-2");
    for yard in yards {
        for _ in 0..2 {
            let (code, err, seen) = start(yard, &[]);
            assert_eq!(code, Some(1), "{err}");
            assert!(
                err.starts_with("sandyard: refused: key-unassigned\n"),
                "{err}"
            );
            assert_eq!(seen, "", "Claude must not have started");
            let (code, err, seen) = start(yard, &["--skip-key", "anthropic"]);
            assert_eq!((code, seen.as_str()), (Some(0), "started\n"), "{err}");
            assert!(err.contains("The agent may use a sign-in"), "{err}");
        }
    }
    change_grant(&paths, "anthropic", &project, GrantChange::Grant);
    for _ in 0..2 {
        let (code, err, seen) = start(yards[0], &[]);
        assert_eq!(code, Some(0), "{err}");
        let url = "ANTHROPIC_BASE_URL=http://anthropic.key.sandyard.internal\n";
        assert!(
            seen.contains(url) && seen.contains("ANTHROPIC_API_KEY="),
            "{seen}"
        );
        let (code, err, seen) = start(yards[1], &[]);
        assert_eq!((code, seen.as_str()), (Some(0), "started\n"), "{err}");
        assert!(!err.contains("key-"), "{err}");
    }
    owner.nothing_is_left();
}

/// Two running yards of two projects share one key, and the grant of one is taken away between its
/// two requests. Before it had the grant, the placeholder of the other one was worth nothing there. Only the step "All tests of the supervisor" of `ci.yml` has
/// `shop.example` on a "public" address.
#[test]
fn a_grant_taken_away_stops_the_key_in_the_running_yard_of_that_project() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    sandyard::upgrade::require(&paths).unwrap();
    let project = owner.base.join("project");
    let clone = owner.base.join("clone");
    let cloned = helpers::git::git_command(&owner.base)
        .args(["clone", "-q", "project", "clone"])
        .status();
    assert!(cloned.unwrap().success());
    let dir = tempdir();
    let pki = Pki::new(dir.path());
    let fake = Fake::tls(&pki.good);
    owner.rules("allowed_servers = [\"shop.example\"]\n");
    let shop = binding(
        "shop",
        "shop.example",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    let (first, second) = (made_up_key(), made_up_key());
    add_key(&paths, &project, &shop, &first);
    fake.point_at(&paths, &pki.ca);
    let script = r#"
        echo "$SANDYARD_KEY_SHOP" > ~/placeholder
        ask() { curl -s --max-time 20 -o ~/body -w '%{http_code}' -H "x-api-key: $SANDYARD_KEY_SHOP" \
            -d '{}' "$SANDYARD_KEY_SHOP_URL/v1/messages"; }
        echo "one $(ask)" > ~/one
        n=0; until [ -e ~/go ]; do n=$((n+1)); [ $n -lt 600 ] || exit 9; sleep 0.1; done
        echo "two $(ask) $(cat ~/body)" > ~/two"#;
    let yards = [("a-1", &project), ("b-1", &clone)];
    let start = |(yard, project): (&str, &PathBuf), script: &str| {
        let project = project.to_str().unwrap();
        let shell = ["--", "/bin/sh", "-c", script];
        let mut command =
            owner.run(&[&["--yard", yard, "--project", project], &shell[..]].concat());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn().unwrap()
    };
    let ended = |child| {
        let (code, _, err) = helpers::owner::words(helpers::owner::wait(child));
        assert_eq!(code, Some(0), "{err}");
    };
    let said = |yard: &str, name: &str| {
        fs::read_to_string(owner.home(yard).join(name)).unwrap_or_default()
    };
    let has_asked = |yard: &str| {
        let began = Instant::now();
        while said(yard, "one").is_empty() && began.elapsed() < Duration::from_secs(60) {
            thread::sleep(Duration::from_millis(100));
        }
    };
    let first_yard = start(yards[0], script);
    has_asked("a-1");
    // The other project has no grant yet. The placeholder of the first yard, which still runs,
    // brings nothing to the server from there.
    let placeholder = said("a-1", "placeholder");
    let placeholder = placeholder.trim();
    assert!(placeholder.starts_with("sandyard-key-"), "{placeholder}");
    let replay = format!(
        "echo \"replay $(curl -s --max-time 20 -o /dev/null -w '%{{http_code}}' \
         -H 'x-api-key: {placeholder}' -d '{{}}' http://shop.key.sandyard.internal/v1/messages)\" \
         > ~/replay"
    );
    ended(start(("b-0", &clone), &replay));
    let replayed = said("b-0", "replay");
    assert!(
        replayed.starts_with("replay ") && replayed != "replay 200\n",
        "{replayed}"
    );
    assert_eq!(fake.requests().len(), 1, "only the first yard has asked");

    change_grant(&paths, "shop", &clone, GrantChange::Grant);
    let running = [first_yard, start(yards[1], script)];
    has_asked("b-1");
    let asked = yards.map(|(yard, _)| said(yard, "one"));
    let sent = fake.requests().len();
    add_key(&paths, &project, &shop, &second);
    change_grant(&paths, "shop", &clone, GrantChange::Revoke);
    for (yard, _) in yards {
        fs::write(owner.home(yard).join("go"), "").unwrap();
    }
    for child in running {
        ended(child);
    }
    assert_eq!(asked, ["one 200\n", "one 200\n"]);
    assert_eq!(sent, 2);
    assert!(
        said("a-1", "two").starts_with("two 200"),
        "{}",
        said("a-1", "two")
    );
    let refused = said("b-1", "two");
    assert!(
        refused.starts_with("two 403") && refused.contains("grant-required"),
        "{refused}"
    );
    let keys: Vec<_> = fake
        .requests()
        .iter()
        .map(|r| header_of(r, "x-api-key"))
        .collect();
    assert_eq!(keys, [&first, &first, &second].map(|key| Some(key.clone())));
    owner.nothing_is_left();
}

/// In a whole yard: a grant that is given or taken away after the launcher has planned the routes
/// refuses the start, because its message would be wrong. A named pipe in the place of the file
/// `test-routes`, which the launcher reads right after the keys, holds it at exactly that point.
#[test]
fn a_grant_that_changes_during_the_start_refuses_it() {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    private_dir(paths.yards_dir.parent().unwrap());
    sandyard::upgrade::require(&paths).unwrap();
    let project = owner.base.join("project");
    let stripe = binding(
        "stripe",
        "api.stripe.com",
        "Authorization",
        &["POST"],
        &["/v1/"],
    );
    add_key(&paths, &project, &stripe, &made_up_key());
    owner.rules("allowed_servers = [\"api.stripe.com\"]\n");
    let pipe = paths.config_file.with_file_name("test-routes");
    let seen = owner.home("yard-1").join("seen");
    let start = |change: Option<GrantChange>| {
        let _ = fs::remove_file(&pipe);
        let _ = fs::remove_file(&seen);
        let made = Command::new("/usr/bin/mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let mut command = owner.script("env > ~/seen");
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        // It opens only once somebody reads.
        let mut open = fs::OpenOptions::new();
        open.write(true).custom_flags(libc::O_NONBLOCK);
        let began = Instant::now();
        let held = loop {
            match open.open(&pipe) {
                Ok(held) => break held,
                Err(e) if began.elapsed() > Duration::from_secs(60) => panic!("{e}"),
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        };
        if let Some(change) = change {
            change_grant(&paths, "stripe", &project, change);
        }
        // The supervisor finds an ordinary empty file.
        fs::remove_file(&pipe).unwrap();
        fs::write(&pipe, "").unwrap();
        drop(held);
        let (code, _, err) = helpers::owner::words(helpers::owner::wait(child));
        let has_key = fs::read_to_string(&seen).map(|seen| seen.contains("SANDYARD_KEY_STRIPE="));
        (code, err, has_key.ok())
    };
    let starts = |has_key: bool| {
        let (code, err, seen) = start(None);
        assert_eq!((code, seen), (Some(0), Some(has_key)), "{err}");
    };
    let refuses = |change| {
        let (code, err, seen) = start(Some(change));
        assert_eq!((code, seen), (Some(1), None), "{err}");
        assert!(err.contains("sandyard: refused: yard-busy\n"), "{err}");
        assert!(err.contains("changed while this run started"), "{err}");
    };
    starts(true);
    refuses(GrantChange::Revoke);
    starts(false);
    refuses(GrantChange::Grant);
    starts(true);
    owner.nothing_is_left();
}
