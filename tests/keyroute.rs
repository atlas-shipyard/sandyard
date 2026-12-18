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
use sandyard::keys::{run_key_add_with, run_key_rm_with};
use sandyard::routes::{
    KEY_ROUTE_DOMAIN, RouteHandle, RoutePlan, RouteSpec, hand_over, plan_routes, route_link,
    spawn_route_process,
};
use sandyard::types::{
    AllowedServer, ConnectionDecision, KeyBinding, LogEvent, Rules, RunId, SandyardPaths, YardId,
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
#[derive(Clone)]
enum Answer {
    /// 200, and echoes the credential it got: in a header, plain, in base64 at three positions, in
    /// base64url, split between two chunks, and cut after its first part at the end.
    Echo,
    /// A redirection to this address.
    Redirect(u16, String),
    /// A compressed answer.
    Gzip,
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
    }
}

impl Fake {
    /// A TLS server with this certificate.
    fn tls(cert: &(PathBuf, PathBuf)) -> Self {
        let config = server_config(&cert.0, &cert.1);
        Self::serve(move |tcp, seen, answer| {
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
            tls.conn.send_close_notify();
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

/// `sandyard key add`, with the key on its standard input.
fn add_key(paths: &SandyardPaths, binding: &KeyBinding, key: &str) {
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
}

/// The route process of one run, and the filter's end of its link.
struct Routes {
    link: UnixStream,
    _route: RouteHandle,
    lines: mpsc::Receiver<String>,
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
        let route = spawn_route_process(Path::new(PROGRAM), &spec, routes_end, writer.into())
            .expect("the route process starts");
        let (send, lines) = mpsc::channel();
        if !log {
            drop((reader, send));
            return Self {
                link: UnixStream::from(filters_end),
                _route: route,
                lines,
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
        let mut all = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(500)) {
            let event: LogEvent = serde_json::from_str(&line).expect("an event of the log");
            all.push((line, event));
        }
        all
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
        let pki = Pki::new(&base);
        let (model_key, other_key) = (made_up_key(), made_up_key());
        add_key(&paths, &model_binding(), &model_key);
        add_key(&paths, &other_binding(), &other_key);
        let good = Fake::tls(&pki.good);
        good.point_at(&paths, &pki.ca);
        Self {
            _dir: dir,
            dir: base,
            paths,
            pki,
            good,
            model_key,
            other_key,
        }
    }

    fn plan(&self, yard: &str, servers: &[AllowedServer]) -> RoutePlan {
        let yard = YardId::new(yard).unwrap();
        plan_routes(&self.paths, &"ab".repeat(32), &yard, &rules(servers, &[])).unwrap()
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
    let plan = plan_routes(
        &paths,
        &"ab".repeat(32),
        &YardId::new("yard-1").unwrap(),
        &rules(&listed, &[]),
    )
    .unwrap();
    assert_eq!(plan, RoutePlan::default());
    let _ = &setup.dir;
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
        assert_eq!(answered.refused().as_deref(), Some("key-redirect"));
        assert!(!answered.head.contains("Location"), "{}", answered.head);
    }
    assert!(elsewhere.requests().is_empty());
    setup.good.answer(Answer::Echo);

    // After all of it, the good server still gets the key. It got it only from the requests
    // with a good server: the first, the four redirected ones and this one.
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 200, "{}", answered.head);
    assert_eq!(setup.good.requests().len(), 6);
    let events = routes.events();
    setup.assert_clean(&events, &[&placeholder]);
    let keys = key_events(&events);
    let allowed = keys
        .iter()
        .filter(|e| e.0 == ConnectionDecision::Allowed)
        .count();
    assert_eq!(allowed, 6, "{keys:?}");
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
    add_key(&setup.paths, &model_binding(), &rotated);
    assert_eq!(routes.ask(&model, &ok(&mine)).status, 200);
    let last = setup.good.requests().pop().unwrap();
    assert_eq!(header_of(&last, "x-api-key"), Some(rotated.clone()));
    // A key bound to another server since the start is refused, and nothing goes anywhere.
    let before = setup.good.requests().len();
    let mut moved = model_binding();
    moved.host = "elsewhere.example.com".to_owned();
    add_key(&setup.paths, &moved, &rotated);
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
    add_key(&setup.paths, &moved, &rotated);
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(
        answered.refused().as_deref(),
        Some("key-rebound"),
        "{}",
        answered.head
    );
    // Bound back, it works again: the check is made at each request.
    add_key(&setup.paths, &model_binding(), &rotated);
    assert_eq!(routes.ask(&model, &ok(&mine)).status, 200);
    // A narrower binding applies at once too.
    let mut narrow = model_binding();
    narrow.paths = vec!["/v1/messages/count_tokens".to_owned()];
    add_key(&setup.paths, &narrow, &rotated);
    let answered = routes.ask(&model, &ok(&mine));
    assert_eq!(
        answered.refused().as_deref(),
        Some("key-path"),
        "{}",
        answered.head
    );
    add_key(&setup.paths, &model_binding(), &rotated);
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
    let shop = binding(
        "shop",
        "shop.example",
        "x-api-key",
        &["POST"],
        &["/v1/messages"],
    );
    add_key(&paths, &shop, &made_up_key());
    let yard = YardId::new("yard-1").unwrap();
    let address: IpAddr = "51.15.20.30".parse().unwrap();
    let name = route_name("shop");
    for (own, refused) in [(vec![], "key-tls"), (vec![address], "key-server")] {
        let rules = rules(&[server("shop.example")], &own);
        let plan = plan_routes(&paths, &"ab".repeat(32), &yard, &rules).unwrap();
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
    // A compressed answer is refused, since it cannot be checked.
    setup.good.answer(Answer::Gzip);
    let answered = routes.ask(&model, &request);
    assert_eq!(answered.status, 502);
    assert_eq!(answered.refused().as_deref(), Some("key-answer"));
    setup.assert_clean(&routes.events(), &[&mine]);
    assert!(!holds(&routes.traffic, key));
    assert!(!holds(&routes.traffic, &key[..8]));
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
    add_key(&paths, &shop, &first);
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
    add_key(&paths, &shop, &second);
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
    add_key(&paths, &stripe, &made_up_key());
    add_key(&paths, &gh, &made_up_key());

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
