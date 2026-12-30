//! The model route: one process between a yard and a model server of the owner.
//!
//! The first part starts the real process alone. The test is the filter and the agent, and a
//! recording server with a certificate of its own is the model server. It counts each connection
//! and keeps each byte. The second part starts whole yards.

mod helpers;
#[path = "model_request/made.rs"]
mod made;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use helpers::failpoints::{git, kill, outside, processes, until};
use helpers::owner::{Owner, end, property, unit, wait, words};
use made::{claude, codex, full, in_pieces, with_head, with_length};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sandyard::log::read_run_log;
use sandyard::model::load_model_server;
use sandyard::model::request::Limits;
use sandyard::model::serve::{CONNECTIONS, FIXED_BYTES, ModelRoute, REQUEST_BYTES, Times, store};
use sandyard::model::tables::{PAIRS, lines};
use sandyard::routes::{
    MODEL_ROUTE, MODEL_URL_ENV, Route, RouteHandle, RouteKind, RoutePlan, RouteSpec, hand_over,
    plan_told_routes, route_link, spawn_route_process,
};
use sandyard::types::{
    EndReason, LogEvent, ModelOutcome, Refusal, RefusalKind, Rules, RunId, SandyardPaths,
    StartAccess, ToldModel, ToldRoutes, YardId,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const MIB: usize = 1024 * 1024;
const WAIT: Duration = Duration::from_secs(120);
const KEY: &str = "planted-key-of-the-model-server-7f3a";
const GOOD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

// ---------------------------------------------------------------------------
// The recording server
// ---------------------------------------------------------------------------

type Tls = StreamOwned<ServerConnection, TcpStream>;
/// What the server does with one connection.
type Play = Arc<dyn Fn(&mut Tls, &Heard) + Send + Sync>;

/// What the server has heard on all connections.
#[derive(Default)]
struct Heard {
    connections: AtomicUsize,
    /// Those that the route has closed before the server did.
    left: AtomicUsize,
    requests: Mutex<Vec<Vec<u8>>>,
}

impl Heard {
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.requests.lock().unwrap())
    }

    /// Reads one whole request. Only its head and the length of a very long body are kept.
    fn request(&self, tls: &mut Tls) -> bool {
        let mut all = Vec::new();
        let mut piece = vec![0; 64 * 1024];
        let end = loop {
            if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            match tls.read(&mut piece) {
                Ok(size) if size > 0 => all.extend_from_slice(&piece[..size]),
                _ => return false,
            }
        };
        let head = String::from_utf8(all[..end].to_vec()).unwrap();
        let length = head.split("Content-Length: ").nth(1).unwrap();
        let length: usize = length.split("\r\n").next().unwrap().parse().unwrap();
        let keep = length < MIB;
        let mut read = all.len() - end;
        while read < length {
            match tls.read(&mut piece) {
                Ok(size) if size > 0 => {
                    read += size;
                    if keep {
                        all.extend_from_slice(&piece[..size]);
                    }
                }
                _ => return false,
            }
        }
        assert_eq!(read, length);
        self.requests.lock().unwrap().push(all);
        true
    }

    /// Reads one whole request and pauses after each `every` bytes.
    fn request_slowly(&self, tls: &mut Tls, every: usize, pause: Duration) {
        let mut piece = [0; 16 * 1024];
        let (mut read, mut length) = (0, usize::MAX);
        let mut next = every;
        while read < length {
            match tls.read(&mut piece) {
                Ok(size) if size > 0 => {
                    if read == 0 {
                        let head = String::from_utf8_lossy(&piece[..size]);
                        let (head, _) = head.split_once("\r\n\r\n").unwrap();
                        let (_, body) = head.split_once("Content-Length: ").unwrap();
                        let body = body.lines().next().unwrap().parse::<usize>().unwrap();
                        length = head.len() + 4 + body;
                    }
                    read += size;
                }
                other => panic!("{read} bytes of {length}, and then {other:?}"),
            }
            if read >= next {
                next = read + every;
                thread::sleep(pause);
            }
        }
        self.requests.lock().unwrap().push(Vec::new());
    }

    /// Waits until the route closes the connection.
    fn until_left(&self, tls: &mut Tls) {
        tls.sock.set_read_timeout(Some(WAIT)).unwrap();
        let mut byte = [0; 1];
        let read = tls.read(&mut byte);
        let gone = !matches!(&read, Err(e) if e.kind() == ErrorKind::WouldBlock);
        assert!(gone && read.unwrap_or(0) == 0);
        self.left.fetch_add(1, Ordering::SeqCst);
    }
}

fn says(answer: &'static [u8]) -> Play {
    Arc::new(move |tls, heard| {
        if heard.request(tls) {
            tls.write_all(answer).unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    })
}

struct Server {
    address: SocketAddr,
    certificate: PathBuf,
    heard: Arc<Heard>,
    play: Arc<Mutex<Play>>,
    ended: Arc<AtomicBool>,
}

impl Server {
    fn start(dir: &Path) -> Self {
        let made = Command::new("/usr/bin/openssl")
            .env_clear()
            .current_dir(dir)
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
        let certificate = CertificateDer::from_pem_file(dir.join("certificate")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("key")).unwrap();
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
        let server = Self {
            address: listener.local_addr().unwrap(),
            certificate: dir.join("certificate"),
            heard: Arc::default(),
            play: Arc::new(Mutex::new(says(GOOD))),
            ended: Arc::default(),
        };
        let (heard, play) = (Arc::clone(&server.heard), Arc::clone(&server.play));
        let ended = Arc::clone(&server.ended);
        thread::spawn(move || {
            for tcp in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    break;
                }
                heard.connections.fetch_add(1, Ordering::SeqCst);
                let (config, heard) = (Arc::clone(&config), Arc::clone(&heard));
                let play = Arc::clone(&play.lock().unwrap());
                thread::spawn(move || {
                    let connection = ServerConnection::new(config).unwrap();
                    play(&mut StreamOwned::new(connection, tcp.unwrap()), &heard);
                });
            }
        });
        server
    }

    fn plays(&self, play: impl Fn(&mut Tls, &Heard) + Send + Sync + 'static) {
        *self.play.lock().unwrap() = Arc::new(play);
    }

    fn says(&self, answer: &'static [u8]) {
        *self.play.lock().unwrap() = says(answer);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
    }
}

// ---------------------------------------------------------------------------
// The process alone
// ---------------------------------------------------------------------------

/// The owner's folder with one model server in the list, and the process of the route.
struct Alone {
    server: Server,
    link: UnixStream,
    process: RouteHandle,
    events: mpsc::Receiver<LogEvent>,
    route: ModelRoute,
    /// The scope with the process, if it has one.
    scope: Option<PathBuf>,
    dir: tempfile::TempDir,
}

/// Short, because the test waits for them.
fn times() -> Times {
    Times {
        first_byte: Duration::from_secs(3),
        next_byte: Duration::from_secs(2),
        ..slow()
    }
}

/// The program of the test is not optimized, so a very large request takes it a while.
fn slow() -> Times {
    Times {
        check: Duration::from_secs(300),
        place: Duration::from_secs(300),
        ..Times::default()
    }
}

/// With the guaranteed part of a computer with 8 GB.
const PART: u64 = 394 * MIB as u64;

impl Alone {
    fn start(key: bool) -> Self {
        Self::start_with(key, times(), false)
    }

    /// With `scope`, the process has exactly the memory that the route may take, and no swap. The
    /// kernel would end it for one page more.
    fn start_with(key: bool, times: Times, scope: bool) -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let server = Server::start(&base);
        add_server(&base, &server, key);
        let paths = SandyardPaths::with_base(&base);
        let listed = load_model_server(&paths, "home").unwrap();
        let route = ModelRoute {
            paths,
            server: "home".into(),
            program: listed.program(),
            address: listed.address(),
            certificate_sha256: listed.certificate_sha256().into(),
            models: vec!["qwen3-coder".into(), "small".into()],
            max_tokens: 4096,
            lines: lines(),
            store: store(PART),
            times,
        };
        let (link, theirs) = route_link().unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let mut program = PathBuf::from(PROGRAM);
        let name = format!("sandyard-test-{}", base.file_name().unwrap().display());
        let name = name.replace('.', "");
        if scope {
            program = base.join("in-a-scope");
            let script = format!(
                "#!/bin/sh\nexec /usr/bin/systemd-run --user --scope --quiet --collect \
                 --unit {name} -p MemoryMax={} -p MemorySwapMax=0 -- {PROGRAM} \"$@\"\n",
                route.store
            );
            helpers::write(&program, script, 0o755);
        }
        let spec = spec(vec![model(&route)]);
        let process = spawn_route_process(&program, &spec, theirs, writer.into()).unwrap();
        let scope = scope.then(|| {
            let of = fs::read_to_string(format!("/proc/{}/cgroup", process.pid())).unwrap();
            let of = of.trim().strip_prefix("0::/").unwrap();
            assert!(of.ends_with(&format!("{name}.scope")), "{of}");
            Path::new("/sys/fs/cgroup").join(of)
        });
        let (send, events) = mpsc::channel();
        thread::spawn(move || {
            let lines = std::io::BufRead::lines(std::io::BufReader::new(reader));
            for line in lines.map_while(Result::ok) {
                let _ = send.send(serde_json::from_str(&line).unwrap());
            }
        });
        Self {
            server,
            link: link.into(),
            process,
            events,
            route,
            scope,
            dir,
        }
    }

    fn connect(&self) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().unwrap();
        hand_over(&self.link, MODEL_ROUTE, &theirs).unwrap();
        ours.set_read_timeout(Some(WAIT)).unwrap();
        ours
    }

    /// Sends the request and reads the whole answer.
    fn ask(&self, request: &[u8]) -> String {
        let mut yard = self.connect();
        // A refusal can come before all of it is sent.
        let _ = yard.write_all(request);
        rest(&mut yard)
    }

    fn event(&self) -> LogEvent {
        self.events.recv_timeout(WAIT).unwrap()
    }

    /// The next line in short: what became of the request, its bytes, why, and where.
    fn used(&self) -> (ModelOutcome, u64, String, String) {
        match self.event() {
            LogEvent::ModelUsed {
                server,
                outcome,
                body_bytes,
                reason,
                place,
                ..
            } => {
                assert_eq!(server, "home");
                let (reason, place) = (reason.unwrap_or_default(), place.unwrap_or_default());
                (outcome, body_bytes, reason, place)
            }
            other => panic!("{other:?}"),
        }
    }

    fn nothing_more_in_the_log(&self) {
        let more = self.events.recv_timeout(Duration::from_millis(100));
        assert!(more.is_err(), "{more:?}");
    }

    /// A connection counts until its thread has ended.
    fn until_alone(&self) {
        until("its threads have ended", WAIT, || {
            let status = format!("/proc/{}/status", self.process.pid());
            let status = fs::read_to_string(status).unwrap();
            let line = status.lines().find(|line| line.starts_with("Threads:"));
            line.unwrap().ends_with("\t1")
        });
    }

    fn memory(&self, file: &str) -> usize {
        let file = self.scope.as_ref().unwrap().join(file);
        let text = fs::read_to_string(&file).unwrap();
        text.trim().parse().unwrap()
    }

    fn stat(&self) -> PathBuf {
        self.scope.as_ref().unwrap().join("memory.stat")
    }

    fn held(&self) -> usize {
        held(&self.stat())
    }

    /// The most that it holds while `f` runs.
    fn most_held(&self, f: impl FnOnce()) -> usize {
        most_held(&self.stat(), f)
    }
}

/// Ends the look at the memory, also when an assertion fails before its end.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn most_held(stat: &Path, f: impl FnOnce()) -> usize {
    let ended = &AtomicBool::new(false);
    thread::scope(|scope| {
        let look = scope.spawn(move || {
            let mut most = 0;
            while !ended.load(Ordering::Relaxed) {
                most = most.max(held(stat));
                thread::sleep(Duration::from_millis(1));
            }
            most
        });
        let stop = Stop(ended);
        f();
        drop(stop);
        look.join().unwrap()
    })
}

/// What a scope holds that the kernel cannot drop, so without the pages of its program.
fn held(stat: &Path) -> usize {
    let text = fs::read_to_string(stat).unwrap();
    let number = |name: &str| -> usize {
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim().parse().unwrap()
    };
    ["anon ", "shmem ", "kernel ", "sock "]
        .map(number)
        .iter()
        .sum()
}

fn spec(routes: Vec<Route>) -> RouteSpec {
    RouteSpec {
        run_id: RunId::new("test").unwrap(),
        routes,
    }
}

fn model(route: &ModelRoute) -> Route {
    Route {
        name: MODEL_ROUTE.into(),
        kind: RouteKind::Model(route.clone()),
    }
}

fn rest(yard: &mut UnixStream) -> String {
    let mut all = Vec::new();
    let ended = yard.read_to_end(&mut all);
    let all = String::from_utf8(all).unwrap();
    ended.unwrap_or_else(|e| panic!("{e} after {all}"));
    all
}

fn add_server(base: &Path, server: &Server, key: bool) {
    add_home(sandyard(base), server, key);
}

/// The program with all its folders below `base`.
fn sandyard(base: &Path) -> Command {
    let mut command = Command::new(PROGRAM);
    command
        .env_clear()
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"))
        .current_dir(base);
    command
}

/// `sandyard model add home`, as the owner does it.
fn add_home(add: Command, server: &Server, key: bool) {
    add_home_as(add, "llama-server", server.address, server, key);
}

/// The same with this program and this address, and the certificate of `server`.
fn add_home_as(mut add: Command, program: &str, at: SocketAddr, server: &Server, key: bool) {
    add.args([
        "model",
        "add",
        "home",
        "--server",
        program,
        "--model",
        "qwen3-coder",
    ])
    .args(["--model", "small", "--address", &at.to_string()])
    .arg("--certificate")
    .arg(&server.certificate)
    .args(key.then_some("--key"))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = add.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    // Without `--key` it does not read this, and may have ended already.
    let _ = writeln!(input, "{KEY}");
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// What the server hears of a request that passes.
fn sent(route: &Alone, line: &str, body: &str, key: Option<&str>) -> String {
    let key = key.map(|key| format!("Authorization: Bearer {key}\r\n"));
    format!(
        "{line}\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n{}\r\n{body}",
        route.server.address,
        body.len(),
        key.unwrap_or_default()
    )
}

/// A good request with this many bytes, of which nearly all are one text.
fn large(size: usize) -> Vec<u8> {
    let (start, end) = full(claude()).0.split_once(r#""path":"a.txt""#).unwrap();
    let filling = size - start.len() - end.len() - r#""path":"","#.len() + 1;
    [start, "\"path\":\"", &"a".repeat(filling), "\"", end]
        .concat()
        .into()
}

#[test]
fn a_good_request_goes_out_written_anew_and_its_answer_comes_back() {
    let route = Alone::start(true);
    for pair in [claude(), codex()] {
        let (body, new) = full(pair);
        let requests = [
            with_length(body.as_bytes(), pair),
            in_pieces(body.as_bytes(), 1000, pair),
        ];
        for request in requests {
            let answer = route.ask(&request);
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(answer.ends_with("\r\n\r\n{\"ok\":true}"), "{answer}");
            let heard = route.server.heard.requests();
            // Nothing of the agent's head, and the owner's key.
            let heard = String::from_utf8(heard.concat()).unwrap();
            assert_eq!(heard, sent(&route, pair.line, new, Some(KEY)));
            let line = (ModelOutcome::Sent, new.len() as u64, "".into(), "".into());
            assert_eq!(route.used(), line);
        }
    }
    // One new connection for each request.
    assert_eq!(route.server.heard.connections(), 4);

    // A program that waits before the body is told to go on.
    let body = full(claude()).0.as_bytes();
    let framing = format!("Expect: 100-continue\r\nContent-Length: {}", body.len());
    let mut yard = route.connect();
    yard.write_all(&with_head(&framing, claude())).unwrap();
    let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut told = vec![0; go_on.len()];
    yard.read_exact(&mut told).unwrap();
    assert_eq!(told, go_on);
    yard.write_all(body).unwrap();
    assert!(rest(&mut yard).starts_with("HTTP/1.1 200 OK\r\n"));
    route.used();

    // The server says the key: the agent never sees it.
    route.server.plays(|tls, heard| {
        heard.request(tls);
        let body = format!("{{\"your key\":\"{KEY}\"}}");
        let head = format!("X-Key: {KEY}\r\nContent-Length: {}", body.len());
        write!(tls, "HTTP/1.1 401 No\r\n{head}\r\n\r\n{body}").unwrap();
    });
    let answer = route.ask(&with_length(body, claude()));
    assert!(answer.starts_with("HTTP/1.1 401 No\r\n"), "{answer}");
    assert!(!answer.contains(&KEY[..8]), "{answer}");
    assert!(answer.contains(&"*".repeat(KEY.len())), "{answer}");
    route.used();

    // We know the names of the models ourselves.
    let before = route.server.heard.connections();
    let answer = route.ask(b"GET /v1/models HTTP/1.1\r\nHost: model\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains(r#""id":"qwen3-coder""#) && answer.contains(r#""id":"small""#));
    assert_eq!(route.server.heard.connections(), before);
    route.nothing_more_in_the_log();
}

#[test]
fn nothing_of_a_refused_request_goes_out_not_even_a_connection() {
    let route = Alone::start(true);
    let (good, _) = full(claude());
    let planted = |from: &str, to: &str| {
        assert!(good.contains(from));
        with_length(good.replacen(from, to, 1).as_bytes(), claude())
    };
    let head = |line: &str| format!("{line}\r\nHost: model\r\nContent-Length: 2\r\n\r\n{{}}");
    let model = r#""model":"qwen3-coder""#;
    let input = r#""path":"a.txt""#;
    let numbers = vec!["1e3"; 30_000].join(",");
    // A tool call that the server ended at a limit, as Codex sends it again.
    let call = r#""call_id":"c1","status":"#;
    let (whole, _) = full(codex());
    let cut = whole.replacen(
        &format!("{call}\"completed\""),
        &format!("{call}\"incomplete\""),
        1,
    );
    assert_ne!(cut, whole);
    let cases: [(Vec<u8>, &str, &str); 13] = [
        (
            planted("{", r#"{"planted_name":1,"#),
            "400",
            "unknown-field",
        ),
        (
            planted(model, r#""model":"planted-model""#),
            "400",
            "other-model",
        ),
        (
            planted(r#""model""#, r#""planted""#),
            "400",
            "unknown-field",
        ),
        (
            planted(model, &format!("{model},{model}")),
            "400",
            "field-twice",
        ),
        (good.as_bytes()[..100].to_vec(), "400", "broken-head"),
        (
            head("POST /v1/chat/completions HTTP/1.1").into(),
            "400",
            "other-method-or-path",
        ),
        (
            head("POST /v1/messages HTTP/1.1").into(),
            "400",
            "other-method-or-path",
        ),
        (with_length(b"[]", claude()), "400", "wrong-type"),
        (
            with_length(cut.as_bytes(), codex()),
            "400",
            "answer-cut-off",
        ),
        // Each of them becomes `1000.0`.
        (
            planted(input, &format!("\"more\":[{numbers}],{input}")),
            "400",
            "too-much-longer",
        ),
        (
            head("DELETE /v1/planted HTTP/1.1").into(),
            "400",
            "other-method-or-path",
        ),
        (
            with_length(&large(REQUEST_BYTES + 1), claude()),
            "413",
            "too-large",
        ),
        (
            in_pieces(&large(REQUEST_BYTES + 1), MIB, claude()),
            "413",
            "too-large",
        ),
    ];
    for (request, status, code) in cases {
        let mut yard = route.connect();
        let _ = yard.write_all(&request);
        let _ = yard.shutdown(std::net::Shutdown::Write);
        let answer = rest(&mut yard);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(answer.contains(&format!("sandyard: {code}: ")), "{answer}");
        assert!(!answer.contains("planted"), "{answer}");
        assert!(code != "too-large" || answer.contains("at most 15728640 bytes."));
        if code == "answer-cut-off" {
            assert!(
                answer.contains("incomplete tool call")
                    && answer.contains("start a new session.")
                    && !answer.contains("An earlier answer in this session was cut off"),
                "{answer}"
            );
        }
        assert!(
            code != "too-much-longer"
                || answer.contains("over 65536 bytes longer than what was parsed so far")
        );
        if code == "other-method-or-path" {
            assert!(answer.contains("/v1/chat/completions is"), "{answer}");
            for pair in &PAIRS {
                let target = pair.line.strip_suffix("HTTP/1.1").unwrap();
                assert!(answer.contains(target), "{answer}");
            }
        }
        let event = route.event();
        let line = serde_json::to_string(&event).unwrap();
        assert!(line.contains(&format!("\"reason\":\"{code}\"")), "{line}");
        assert!(line.contains(r#""outcome":"refused""#), "{line}");
        if code == "wrong-type" {
            // It is outside of any object, so there is no place to name.
            assert!(line.contains(r#""place":null"#), "{line}");
            assert!(!answer.contains(" Place: "), "{answer}");
        }
        assert!(!line.contains("planted"), "{line}");
    }
    assert_eq!(route.server.heard.connections(), 0);

    // As long as the last byte is missing, there is no connection either.
    let request = with_length(good.as_bytes(), claude());
    let (most, last) = request.split_at(request.len() - 1);
    let mut yard = route.connect();
    yard.write_all(most).unwrap();
    thread::sleep(Duration::from_millis(500));
    assert_eq!(route.server.heard.connections(), 0);
    route.nothing_more_in_the_log();
    // An agent that goes away now.
    drop(yard);
    assert_eq!(route.used().2, "wrong-length");
    // The control: with the last byte it goes out.
    let mut yard = route.connect();
    yard.write_all(most).unwrap();
    yard.write_all(last).unwrap();
    assert!(rest(&mut yard).starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(route.server.heard.connections(), 1);
}

/// Nobody reads the lines any more, as when the supervisor is gone: then nothing is sent.
#[test]
fn without_its_line_in_the_log_no_request_is_sent() {
    let route = Alone::start(false);
    let (link, theirs) = route_link().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    let spec = spec(vec![model(&route.route)]);
    let _process = spawn_route_process(Path::new(PROGRAM), &spec, theirs, writer.into()).unwrap();
    drop(reader);
    let ask = |link: &UnixStream| {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        hand_over(link, MODEL_ROUTE, &theirs).unwrap();
        drop(theirs);
        ours.set_read_timeout(Some(WAIT)).unwrap();
        let request = with_length(full(claude()).0.as_bytes(), claude());
        ours.write_all(&request).unwrap();
        rest(&mut ours)
    };
    assert_eq!(ask(&link.into()), "");
    assert_eq!(route.server.heard.requests().len(), 0);
    // The control: with a reader the same request goes out.
    assert!(ask(&route.link).starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(route.server.heard.requests().len(), 1);
}

#[test]
fn a_server_that_is_changed_or_gone_gets_nothing() {
    let route = Alone::start(false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    assert!(route.ask(&request).starts_with("HTTP/1.1 200 OK\r\n"));
    let heard = String::from_utf8(route.server.heard.requests().concat()).unwrap();
    assert!(!heard.contains("Authorization"), "{heard}");
    route.used();

    // The owner takes it from the list: a run that is on its way does not reach it any more.
    let base = route.dir.path();
    let listed = sandyard::model::models_dir_path(&route.route.paths).unwrap();
    let aside = base.join("aside");
    fs::rename(&listed, &aside).unwrap();
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    assert_eq!(route.used().0, ModelOutcome::Refused);
    fs::rename(&aside, &listed).unwrap();
    assert!(route.ask(&request).starts_with("HTTP/1.1 200 OK\r\n"));
    route.used();
    assert_eq!(route.server.heard.connections(), 2);

    // Nobody listens there any more.
    route.server.ended.store(true, Ordering::SeqCst);
    drop(TcpStream::connect(route.server.address));
    until("the server is gone", WAIT, || {
        TcpStream::connect(route.server.address).is_err()
    });
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
    assert!(
        !answer.contains(&route.server.address.to_string()),
        "{answer}"
    );
    assert_eq!(route.used().0, ModelOutcome::Refused);
}

/// The first message of a run names the address and the program. The owner saves another one with the
/// same name after the second look at the list, and before the process of the route reads it.
#[test]
fn a_run_takes_no_other_server_than_the_one_that_it_has_named() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let server = Server::start(&base);
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let save = |program, at| add_home_as(sandyard(&base), program, at, &server, false);
    save("llama-server", server.address);
    let paths = SandyardPaths::with_base(&base);
    let listed = load_model_server(&paths, "home").unwrap();

    let project = base.join("project");
    fs::create_dir(&project).unwrap();
    git(&project, &["init", "-q"]);
    let project = sandyard::yards::identify_project(&project).unwrap();
    let yard = YardId::new("yard-1").unwrap();
    let mut rules = Rules::default();
    rules.limits.guaranteed_memory_bytes = Some(PART);
    let access = StartAccess {
        model_server: Some("home".into()),
        routes: ToldRoutes {
            variables: vec![MODEL_URL_ENV.into()],
            model: Some(ToldModel {
                server: "home".into(),
                program: listed.program(),
                address: server.address.to_string(),
                certificate_sha256: listed.certificate_sha256().into(),
                models: listed.models().to_vec(),
                closed_servers: Vec::new(),
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let look = || plan_told_routes(&paths, &project, &yard, &rules, None, &access);
    let start = |plan: &RoutePlan| {
        let (_link, theirs) = route_link().unwrap();
        let (_reader, writer) = std::io::pipe().unwrap();
        let spec = spec(plan.routes.clone());
        spawn_route_process(Path::new(PROGRAM), &spec, theirs, writer.into()).map(drop)
    };
    let changed = |refused: Refusal| {
        assert_eq!(refused.kind, RefusalKind::YardBusy, "{refused}");
        let said = "The model server `home` was changed while this run started.";
        assert_eq!(refused.message, said);
        assert_eq!(refused.hint.as_deref(), Some("Start it again."));
    };

    // The control: nothing has changed.
    let plan = look().unwrap();
    start(&plan).unwrap();
    let changes = [
        ("llama-server", other.local_addr().unwrap()),
        ("vllm", server.address),
    ];
    for (program, at) in changes {
        save(program, at);
        changed(start(&plan).expect_err(program));
        // The second look itself says the same, and not that a key or a permission has changed.
        changed(look().expect_err(program));
        save("llama-server", server.address);
        start(&look().unwrap()).unwrap();
    }
    assert_eq!(other.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(server.heard.connections(), 0);
}

/// The server is there and proves itself, but the owner's key for it is not usable.
#[test]
fn a_request_without_its_key_does_not_blame_the_connection() {
    let route = Alone::start(true);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    let works = || {
        assert!(route.ask(&request).starts_with("HTTP/1.1 200 OK\r\n"));
        let heard = String::from_utf8(route.server.heard.requests().concat()).unwrap();
        assert!(heard.contains(KEY), "{heard}");
        assert_eq!(route.used().0, ModelOutcome::Sent);
    };
    works();
    let mut stored = Vec::new();
    files(
        &route.dir.path().join("share/sandyard/secrets"),
        &mut stored,
    );
    stored.retain(|file| file.to_string_lossy().contains("model-server.home."));
    let [file] = &stored[..] else {
        panic!("{stored:?}")
    };
    let kept = fs::read(file).unwrap();
    let refused = |code: &str| {
        let connections = route.server.heard.connections();
        let answer = route.ask(&request);
        assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
        let said = format!(
            "sandyard: {code}: Sandyard could not use the saved settings or the saved key of the \
             model server, so it has not sent this request."
        );
        assert!(answer.contains(&said), "{answer}");
        let (outcome, _, why, _) = route.used();
        assert_eq!((outcome, &*why), (ModelOutcome::Refused, code));
        // The connection was there, and nothing of the request went over it.
        assert_eq!(route.server.heard.connections(), connections + 1);
        assert_eq!(route.server.heard.requests().len(), 0);
    };
    // Written in place, so its owner and its mode stay.
    fs::write(file, "").unwrap();
    refused("unsafe-folder");
    fs::write(file, &kept).unwrap();
    works();
    let aside = route.dir.path().join("aside");
    fs::rename(file, &aside).unwrap();
    refused("missing-protection");
    fs::rename(&aside, file).unwrap();
    works();
    route.nothing_more_in_the_log();
}

const UNTIL_THE_END: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";

/// The server names no length and sends no pieces: only the end of the connection ends its answer. The
/// agent sees the end of a whole one, and that a broken one has none.
#[test]
fn an_answer_until_the_end_of_the_connection_is_whole_only_after_a_clean_end() {
    let route = Alone::start(false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    for clean in [true, false] {
        let (go_on, wait) = mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        route.server.plays(move |tls, heard| {
            heard.request(tls);
            tls.write_all(UNTIL_THE_END).unwrap();
            tls.write_all(b"data: one\n\n").unwrap();
            wait.lock().unwrap().recv_timeout(WAIT).unwrap();
            tls.write_all(b"data: two\n\n").unwrap();
            if clean {
                tls.conn.send_close_notify();
                tls.flush().unwrap();
            }
        });
        let mut yard = route.connect();
        yard.write_all(&request).unwrap();
        // Each part comes at once: the server says the second one only after the first one is here.
        let mut answer = Vec::new();
        while !answer.ends_with(b"data: one\n\n") {
            let mut byte = [0; 1];
            yard.read_exact(&mut byte).unwrap();
            answer.extend(byte);
        }
        go_on.send(()).unwrap();
        let answer = String::from_utf8(answer).unwrap() + &rest(&mut yard);
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(head.contains("\r\nTransfer-Encoding: chunked"), "{answer}");
        let end = if clean { "0\r\n\r\n" } else { "" };
        let pieces = format!("b\r\ndata: one\n\n\r\nb\r\ndata: two\n\n\r\n{end}");
        assert_eq!(body, pieces);
        assert_eq!(route.used().0, ModelOutcome::Sent);
        if !clean {
            let (outcome, _, why, _) = route.used();
            assert_eq!((outcome, &*why), (ModelOutcome::BrokenOff, "server-ended"));
        }
        route.nothing_more_in_the_log();
    }
}

#[test]
fn when_the_agent_hangs_up_the_server_need_not_go_on() {
    let route = Alone::start_with(false, Times::default(), false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    let left = || route.server.heard.left.load(Ordering::SeqCst);

    // Before the first byte of the answer.
    route.server.plays(|tls, heard| {
        heard.request(tls);
        heard.until_left(tls);
    });
    let mut yard = route.connect();
    yard.write_all(&request).unwrap();
    assert_eq!(route.used().0, ModelOutcome::Sent);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(left(), 0);
    drop(yard);
    until("the connection to the server ends", WAIT, || left() == 1);
    let (outcome, _, why, _) = route.used();
    assert_eq!((outcome, &*why), (ModelOutcome::BrokenOff, "agent-gone"));

    // In the middle of an answer, between two pieces.
    route.server.plays(|tls, heard| {
        heard.request(tls);
        let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none \r\n";
        tls.write_all(answer).unwrap();
        heard.until_left(tls);
    });
    let mut yard = route.connect();
    yard.write_all(&request).unwrap();
    let mut some = Vec::new();
    while !some.ends_with(b"one \r\n") {
        let mut byte = [0; 1];
        yard.read_exact(&mut byte).unwrap();
        some.extend(byte);
    }
    drop(yard);
    until("the connection to the server ends", WAIT, || left() == 2);
    assert_eq!(route.used().0, ModelOutcome::Sent);
    assert_eq!(route.used().2, "agent-gone");
}

#[test]
fn a_server_that_does_not_do_as_it_should_is_not_followed() {
    let route = Alone::start(false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    let ask = |status: &str, code: &str| {
        let started = Instant::now();
        let answer = route.ask(&request);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert_eq!(route.used().0, ModelOutcome::Sent);
        let (outcome, _, why, _) = route.used();
        assert_eq!((outcome, &*why), (ModelOutcome::BrokenOff, code));
        (answer, started.elapsed())
    };

    route.server.plays(|tls, heard| {
        heard.request(tls);
        heard.until_left(tls);
    });
    let (_, time) = ask("504", "server-silent");
    assert!((times().first_byte..WAIT).contains(&time), "{time:?}");

    // It says where to go instead. A second server waits there and hears nothing.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let to = other.local_addr().unwrap();
    route.server.plays(move |tls, heard| {
        heard.request(tls);
        let head = "HTTP/1.1 307 Go\r\nContent-Length: 0";
        write!(tls, "{head}\r\nLocation: http://{to}/v1/messages\r\n\r\n").unwrap();
    });
    let (answer, _) = ask("502", "answer-redirect");
    assert!(!answer.contains(&to.to_string()), "{answer}");
    let said = "asked Sandyard to send the request to another address. Sandyard did not follow";
    assert!(answer.contains(said), "{answer}");
    assert_eq!(other.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

    route
        .server
        .says(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc");
    ask("502", "answer-not-understood");
    route.server.says(b"no HTTP at all\r\n\r\n");
    ask("502", "answer-not-understood");
    route.server.says(b"HTTP/1.1 200 OK\r\nContent-Le");
    ask("502", "server-ended");

    // It breaks off, or falls silent, in the middle: the agent sees no end of the answer.
    route
        .server
        .says(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none \r\n");
    let (answer, _) = ask("200", "server-ended");
    assert!(answer.ends_with("4\r\none \r\n"), "{answer}");
    route.server.plays(|tls, heard| {
        heard.request(tls);
        let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none \r\n";
        tls.write_all(answer).unwrap();
        heard.until_left(tls);
    });
    let (answer, _) = ask("200", "server-silent");
    assert!(answer.ends_with("4\r\none \r\n"), "{answer}");

    // The control: a slow one may take longer in all than any of the limits.
    route.server.plays(|tls, heard| {
        heard.request(tls);
        tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        for _ in 0..8 {
            tls.write_all(b"4\r\none \r\n").unwrap();
            thread::sleep(Duration::from_secs(1));
        }
        tls.write_all(b"0\r\n\r\n").unwrap();
    });
    let answer = route.ask(&request);
    assert!(answer.ends_with("4\r\none \r\n0\r\n\r\n"), "{answer}");
    assert_eq!(answer.matches("one ").count(), 8);
    assert_eq!(route.used().0, ModelOutcome::Sent);
    route.nothing_more_in_the_log();
}

/// The server answers after the head and reads nothing more. That answer has to arrive, and not
/// only that the request could not be sent.
#[test]
fn an_answer_before_the_end_of_the_request_is_passed_on() {
    let route = Alone::start(false);
    let request = with_length(&large(8 * MIB), claude());
    for closes in [false, true] {
        route.server.plays(move |tls, heard| {
            let mut some = [0; 100];
            tls.read_exact(&mut some).unwrap();
            tls.write_all(b"HTTP/1.1 413 Too long for me\r\nContent-Length: 8\r\n\r\ntoo long")
                .unwrap();
            if !closes {
                // It keeps the connection. The route leaves it all the same.
                while tls.sock.peek(&mut some).is_ok_and(|size| size > 0) {
                    thread::sleep(Duration::from_millis(50));
                    if heard.left.load(Ordering::SeqCst) > 0 {
                        break;
                    }
                }
            }
        });
        let answer = route.ask(&request);
        if !closes {
            assert!(answer.starts_with("HTTP/1.1 413 Too long"), "{answer}");
            assert!(answer.ends_with("too long"), "{answer}");
            route.server.heard.left.store(1, Ordering::SeqCst);
        }
        // A server that closes with unread bytes resets the connection, and its answer can be
        // lost with that. The agent hears at least that there is none.
        assert!(answer.starts_with("HTTP/1.1 413 ") || answer.starts_with("HTTP/1.1 502 "));
        assert_eq!(route.used().0, ModelOutcome::Sent);
        while route.events.try_recv().is_ok() {}
    }
}

/// Nobody asks for `100 Continue` here. A server that says it all the same, in two pieces, waits for
/// the rest of the request and not for its end.
#[test]
fn a_server_that_says_go_on_unasked_gets_the_whole_request() {
    let route = Alone::start(false);
    let request = with_length(&large(8 * MIB), claude());
    // Long enough that the route has filled all buffers and reads what is here.
    let say = |tls: &mut Tls, text: &[u8]| {
        tls.write_all(text).unwrap();
        tls.flush().unwrap();
        thread::sleep(Duration::from_millis(500));
    };
    route.server.plays(move |tls, heard| {
        say(tls, b"HTTP/1.1 100 Cont");
        say(tls, b"inue\r\n\r\n");
        // This looks at the length.
        assert!(heard.request(tls));
        tls.write_all(GOOD).unwrap();
    });
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert_eq!(route.server.heard.requests().len(), 1);
    assert_eq!(route.used().0, ModelOutcome::Sent);

    // The control: a real answer behind it still ends the sending. This server reads nothing more.
    route.server.plays(move |tls, heard| {
        say(tls, b"HTTP/1.1 100 Continue\r\n\r\n");
        say(tls, b"HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno");
        until("the route has the answer", WAIT, || {
            heard.left.load(Ordering::SeqCst) > 0
        });
    });
    let answer = route.ask(&request);
    route.server.heard.left.store(1, Ordering::SeqCst);
    assert!(answer.starts_with("HTTP/1.1 413 No\r\n"), "{answer}");
    assert_eq!(route.used().0, ModelOutcome::Sent);
    route.nothing_more_in_the_log();
}

/// The last bytes wait here too when the server is slow. They have to go out before the wait for the
/// answer begins.
#[test]
fn a_server_that_reads_slowly_gets_the_whole_request() {
    let route = Alone::start(false);
    let body = large(2 * MIB);
    route.server.plays(|tls, heard| {
        heard.request_slowly(tls, 1, Duration::from_millis(5));
        tls.write_all(GOOD).unwrap();
    });
    let answer = route.ask(&with_length(&body, claude()));
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert_eq!(route.server.heard.requests().len(), 1);
}

/// Only what the server takes is progress. One that takes nothing keeps the place no longer when it
/// says something now and then.
#[test]
fn a_server_that_reads_nothing_is_given_up_whatever_it_says() {
    let send = Duration::from_secs(3);
    let route = Alone::start_with(false, Times { send, ..slow() }, false);
    let request = with_length(&large(4 * MIB), claude());
    for says in [true, false] {
        route.server.plays(move |tls, heard| {
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            // Longer than any wait here. A write of the whole stream would read too.
            for _ in 0..40 {
                if says {
                    let mut writer = tls.conn.writer();
                    writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
                    if tls.conn.write_tls(&mut tls.sock).is_err() {
                        return;
                    }
                    heard.left.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_secs(1));
            }
        });
        let answer = route.ask(&request);
        assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
        assert_eq!(route.used().0, ModelOutcome::Sent);
        assert_eq!(route.used().2, "server-silent");
    }
    let said = route.server.heard.left.load(Ordering::SeqCst);
    assert!((3..15).contains(&said), "{said}");

    // The control: one that takes a part each second may need longer in all.
    route.server.plays(|tls, heard| {
        heard.request_slowly(tls, MIB / 2, Duration::from_secs(1));
        tls.write_all(GOOD).unwrap();
    });
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
}

/// The answer has as long to begin as without `100 Continue`, neither less nor more.
#[test]
fn an_informational_answer_does_not_begin_the_answer() {
    let times = Times {
        first_byte: Duration::from_secs(8),
        next_byte: Duration::from_secs(2),
        ..slow()
    };
    let route = Alone::start_with(false, times, false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
    route.server.plays(move |tls, heard| {
        heard.request(tls);
        tls.write_all(go_on).unwrap();
        thread::sleep(Duration::from_secs(4));
        tls.write_all(GOOD).unwrap();
    });
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert_eq!(route.used().0, ModelOutcome::Sent);

    // Six of them come in this time, and up to eight are passed over.
    route.server.plays(move |tls, heard| {
        heard.request(tls);
        while tls.write_all(go_on).is_ok() {
            thread::sleep(Duration::from_millis(1500));
        }
    });
    let answer = route.ask(&request);
    assert!(answer.starts_with("HTTP/1.1 504 "), "{answer}");
    assert_eq!(route.used().0, ModelOutcome::Sent);
    assert_eq!(route.used().2, "server-silent");
}

/// Holds a number of answers back until all are asked for.
#[derive(Default)]
struct Gate(Mutex<bool>, Condvar);

impl Gate {
    fn open(&self) {
        *self.0.lock().unwrap() = true;
        self.1.notify_all();
    }

    fn wait(&self) {
        let open = self.0.lock().unwrap();
        let (_open, time) = self
            .1
            .wait_timeout_while(open, Duration::from_secs(900), |open| !*open)
            .unwrap();
        assert!(!time.timed_out());
    }
}

/// Asks this many times at once, and checks that all answers are open at the same time, so that a
/// request whose answer takes minutes keeps none of the working places.
fn all_at_once(route: &Alone, requests: &[Vec<u8>]) {
    let gate = Arc::new(Gate::default());
    let held = Arc::clone(&gate);
    route.server.plays(move |tls, heard| {
        if heard.request(tls) {
            held.wait();
            tls.write_all(GOOD).unwrap();
        }
    });
    let start = Barrier::new(requests.len());
    thread::scope(|scope| {
        for request in requests {
            let start = &start;
            let mut yard = route.connect();
            scope.spawn(move || {
                start.wait();
                yard.set_read_timeout(Some(Duration::from_secs(900)))
                    .unwrap();
                yard.write_all(request).unwrap();
                let answer = rest(&mut yard);
                assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            });
        }
        let asked = || route.server.heard.requests.lock().unwrap().len();
        until("all are asked", Duration::from_secs(900), || {
            asked() == requests.len()
        });
        if let Some(scope) = &route.scope {
            let open = route.held() / 1024;
            println!("{} answers open: {open} KiB held", requests.len());
            assert!(scope.exists());
        }
        gate.open();
    });
    for _ in requests {
        assert_eq!(route.used().0, ModelOutcome::Sent);
    }
    route.server.heard.requests();
    route.until_alone();
}

#[test]
fn twenty_at_once_are_served_and_the_next_one_hears_that_there_is_no_room() {
    let route = Alone::start_with(false, Times::default(), false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    all_at_once(&route, &vec![request.clone(); CONNECTIONS]);

    // All places are taken by agents that send nothing.
    let mut idle: Vec<_> = (0..CONNECTIONS).map(|_| route.connect()).collect();
    let started = Instant::now();
    let answer = route.ask(&request);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    assert!(answer.contains("\r\nRetry-After: 1\r\n"), "{answer}");
    match route.event() {
        LogEvent::Connection { host, rule, .. } => {
            assert_eq!((&*host, &*rule), (MODEL_ROUTE, "route-busy"));
        }
        other => panic!("{other:?}"),
    }
    // The control: with one less there is room.
    drop(idle.pop());
    assert_eq!(route.used().2, "broken-head");
    route.server.says(GOOD);
    // Its place is free a moment after its line.
    until("there is room", WAIT, || {
        route.ask(&request).starts_with("HTTP/1.1 200 OK\r\n")
    });
}

/// Twenty requests at once, the largest among them with their length and without. The process has the
/// memory that the route may take in the smallest usual yard, and nothing more.
#[test]
fn the_largest_at_once_stay_within_the_memory_of_the_route() {
    if !outside() {
        return;
    }
    let route = Alone::start_with(true, slow(), true);
    println!("nothing asked: {} KiB held", route.held() / 1024);
    let small = with_length(full(claude()).0.as_bytes(), claude());
    let most = route.route.limits().unwrap().bytes;
    println!("a request may have {} KiB", most / 1024);
    all_at_once(&route, &vec![small.clone(); CONNECTIONS]);
    println!("after small ones: {} KiB held", route.held() / 1024);
    assert!(route.held() < FIXED_BYTES);
    let body = large(most);
    assert_eq!(body.len(), most);
    let largest = [
        with_length(&body, claude()),
        in_pieces(&body, 100_000, claude()),
    ];
    // Without optimization each of them takes many seconds, and only a few fit at a time.
    let count = if with_the_largest() { CONNECTIONS } else { 8 };
    let small = vec![small; CONNECTIONS - count];
    let requests: Vec<_> = largest
        .into_iter()
        .cycle()
        .take(count)
        .chain(small)
        .collect();
    all_at_once(&route, &requests);
    println!(
        "after {count} of the largest: {} KiB held, at most {} KiB of {} KiB with the pages of files",
        route.held() / 1024,
        route.memory("memory.peak") / 1024,
        route.route.store / 1024
    );
    let events = route.scope.as_ref().unwrap().join("memory.events");
    let events = fs::read_to_string(events).unwrap();
    assert!(events.contains("oom_kill 0"), "{events}");
    // All of it is free again.
    assert!(route.held() < FIXED_BYTES);
}

/// What the fixed part has to hold at worst: servers that send without an end to agents that read
/// nothing, so that all buffers are full, and beside them checks as deep as they may be.
#[test]
fn agents_that_read_nothing_stay_within_the_fixed_part() {
    if !outside() {
        return;
    }
    let times = Times {
        send: Duration::from_secs(300),
        ..slow()
    };
    let route = Alone::start_with(true, times, true);
    let small = with_length(full(claude()).0.as_bytes(), claude());
    route.server.plays(|tls, heard| {
        if heard.request(tls) {
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let piece = [b"4000\r\n".as_slice(), &[b'a'; 0x4000], b"\r\n"].concat();
            let _ = tls.write_all(head);
            while tls.write_all(&piece).is_ok() {}
        }
    });
    let stuck: Vec<_> = (0..CONNECTIONS - 4)
        .map(|_| {
            let mut yard = route.connect();
            yard.write_all(&small).unwrap();
            yard
        })
        .collect();
    let (mut last, mut same) = (0, 0);
    until("all buffers are full", WAIT, || {
        let held = route.held();
        same = if held == last { same + 1 } else { 0 };
        last = held;
        route.server.heard.requests.lock().unwrap().len() == stuck.len() && same > 20
    });
    println!(
        "{} agents read nothing: {} KiB held",
        stuck.len(),
        last / 1024
    );

    route.server.says(GOOD);
    let deep = format!(
        r#""more":{}0{},"path":"a.txt""#,
        r#"{"a":"#.repeat(55),
        "}".repeat(55)
    );
    let deep = full(claude()).0.replacen(r#""path":"a.txt""#, &deep, 1);
    let deep = with_length(deep.as_bytes(), claude());
    let most = route.most_held(|| {
        for _ in 0..20 {
            let mut yards: Vec<_> = (0..4).map(|_| route.connect()).collect();
            thread::scope(|scope| {
                for yard in &mut yards {
                    let deep = &deep;
                    scope.spawn(move || {
                        yard.write_all(deep).unwrap();
                        let answer = rest(yard);
                        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
                    });
                }
            });
            // Their places are free a moment later.
            thread::sleep(Duration::from_millis(100));
        }
    });
    println!(
        "and four deep checks at a time: at most {} KiB of {} KiB",
        most / 1024,
        FIXED_BYTES / 1024
    );
    assert!(most < FIXED_BYTES);
    drop(stuck);
    route.until_alone();
    assert!(route.held() < FIXED_BYTES / 2);
}

/// Requests with nearly this many bytes that take the check the most time or memory: one text, one
/// with a sign of its own for each letter, very many parts, and a picture that is looked at again at
/// each of three levels, because each says only at its end what it is.
fn hard(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let good = full(claude()).0;
    let system = r#"{"role":"system","content":"Be short."}"#;
    assert!(good.contains(system));
    let with = |messages: &str| good.replacen(system, messages, 1).into_bytes();
    let size = size - 8192;
    let signs = "\\u00e9".repeat(size / 6);
    let message = r#"{"content":"","role":"user"}"#;
    let filled = message.replace("\"\"", &format!("\"{}\"", "a".repeat(size / 24_000 - 30)));
    let picture = format!(
        r#"{{"content":[{{"content":[{{"source":{{"data":"iVBORw0KGgoAAAAN{}","media_type":"image/png","type":"base64"}},"type":"image"}}],"tool_use_id":"t","type":"tool_result"}}],"role":"user"}}"#,
        "AAAA".repeat(size / 4)
    );
    vec![
        ("one text", large(size)),
        (
            "a text of signs",
            with(&message.replace("\"\"", &format!("\"{signs}\""))),
        ),
        ("24,000 messages", with(&vec![filled; 24_000].join(","))),
        ("a picture before its types", with(&picture)),
    ]
}

/// What the route sets aside for this request.
fn room(route: &Alone, request: &[u8]) -> usize {
    let mut allowed = made::allowed();
    allowed.limits = route.route.limits().unwrap();
    let mut from = made::Given {
        rest: request,
        first: usize::MAX,
        then: usize::MAX,
    };
    made::head(&mut from, claude(), &allowed).unwrap().room()
}

/// The program of the usual test build is not optimized, so there the requests are smaller. With
/// `SANDYARD_LARGEST_REQUESTS=1 CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test --test model_route hard_`
/// they are the largest ones that are allowed.
fn with_the_largest() -> bool {
    std::env::var_os("SANDYARD_LARGEST_REQUESTS").is_some()
}

fn hard_size(route: &Alone, unoptimized: usize) -> usize {
    match with_the_largest() {
        false => unoptimized,
        true => route.route.limits().unwrap().bytes,
    }
}

/// One process checks many hard requests one after the other. Memory that it has freed but not given
/// back would add up, until the kernel ends it in the middle of a run.
#[test]
fn hard_requests_one_after_another_do_not_add_up_in_memory() {
    if !outside() {
        return;
    }
    let route = Alone::start_with(false, slow(), true);
    let size = hard_size(&route, 6 * MIB);
    let requests: Vec<_> = [size, size / 3]
        .into_iter()
        .flat_map(hard)
        .flat_map(|(_, body)| {
            [
                with_length(&body, claude()),
                in_pieces(&body, 100_000, claude()),
            ]
        })
        .collect();
    // Without a length, the whole limit is set aside.
    let room = requests
        .iter()
        .map(|request| room(&route, request))
        .max()
        .unwrap();
    let mut rounds = Vec::new();
    for round in 0..10 {
        let most = route.most_held(|| {
            for request in &requests {
                let answer = route.ask(request);
                assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
                route.used();
            }
        });
        route.until_alone();
        println!(
            "round {round}, {} requests of at most {} KiB: at most {} KiB of {} KiB held, {} KiB after",
            requests.len(),
            size / 1024,
            most / 1024,
            (FIXED_BYTES + room) / 1024,
            route.held() / 1024
        );
        assert!(most < FIXED_BYTES + room);
        rounds.push((most, route.held()));
    }
    // The control: the look at the memory has seen the requests.
    assert!(rounds[0].0 > size, "{rounds:?}");
    let first = rounds[..3].iter().map(|round| round.0).max().unwrap();
    let last = rounds[7..].iter().map(|round| round.0).max().unwrap();
    assert!(last < first + 4 * MIB, "{rounds:?}");
    assert!(rounds[9].1 < rounds[1].1 + MIB, "{rounds:?}");
}

/// With the times of each run, a hard request is through, also when all places are taken by such
/// ones and as many wait behind them.
#[test]
fn hard_requests_are_checked_in_the_usual_time() {
    let route = Alone::start_with(false, Times::default(), false);
    for (what, body) in hard(hard_size(&route, 2 * MIB)) {
        let request = with_length(&body, claude());
        for count in [1, 4, 8] {
            let begin = Instant::now();
            thread::scope(|scope| {
                for _ in 0..count {
                    let mut yard = route.connect();
                    let request = &request;
                    scope.spawn(move || {
                        let _ = yard.write_all(request);
                        let answer = rest(&mut yard);
                        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
                    });
                }
            });
            println!(
                "{what}, {} KiB, {count} at once: all answered after {:?}",
                body.len() / 1024,
                begin.elapsed()
            );
            for _ in 0..count {
                assert_eq!(route.used().0, ModelOutcome::Sent);
            }
        }
    }
}

#[test]
fn a_thousand_requests_leave_nothing_behind() {
    if !outside() {
        return;
    }
    let route = Alone::start_with(false, Times::default(), true);
    let good = with_length(full(claude()).0.as_bytes(), claude());
    let bad = with_length(b"{\"planted\":1}", claude());
    let mut held = Vec::new();
    for round in 0..10 {
        for i in 0..100 {
            let (request, status) = match i % 5 {
                0 => (&bad, "400"),
                _ => (&good, "200"),
            };
            let answer = route.ask(request);
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status} ")),
                "{answer}"
            );
            route.used();
        }
        route.until_alone();
        println!(
            "{} requests: {} KiB held",
            round * 100 + 100,
            route.held() / 1024
        );
        held.push(route.held());
    }
    assert!(held[9] < held[1] + MIB, "{held:?}");
}

#[test]
fn when_the_process_is_killed_the_connections_end() {
    let route = Alone::start_with(false, Times::default(), false);
    let request = with_length(full(claude()).0.as_bytes(), claude());
    route.server.plays(|tls, heard| {
        heard.request(tls);
        heard.until_left(tls);
    });
    let mut yard = route.connect();
    yard.write_all(&request).unwrap();
    assert_eq!(route.used().0, ModelOutcome::Sent);
    kill(route.process.pid() as i32);
    let mut some = Vec::new();
    let _ = yard.read_to_end(&mut some);
    assert_eq!(some, b"");
    let left = || route.server.heard.left.load(Ordering::SeqCst);
    until("the connection to the server ends", WAIT, || left() == 1);
    // The filter hears it too, and says so to the agent.
    let (_ours, theirs) = UnixStream::pair().unwrap();
    until("the link has ended", WAIT, || {
        hand_over(&route.link, MODEL_ROUTE, &theirs).is_err()
    });
}

/// The process that reads what a yard wrote to a model never has another route, so never a key for
/// another service.
#[test]
fn the_model_route_has_a_process_of_its_own() {
    let route = Alone::start(false);
    let text = Route {
        name: "echo.sandyard.internal".into(),
        kind: RouteKind::Text { text: "x".into() },
    };
    let start = |routes: Vec<Route>| {
        let (_link, theirs) = route_link().unwrap();
        let (_reader, writer) = std::io::pipe().unwrap();
        let events: OwnedFd = writer.into();
        spawn_route_process(Path::new(PROGRAM), &spec(routes), theirs, events)
    };
    for routes in [
        vec![model(&route.route), text.clone()],
        vec![text.clone(), model(&route.route)],
        vec![model(&route.route), model(&route.route)],
    ] {
        let refused = start(routes).unwrap_err();
        assert!(refused.message.contains("process of its own"), "{refused}");
    }
    start(vec![model(&route.route)]).unwrap();
    start(vec![text]).unwrap();

    // Nor does it start for a server that is not the one that the run was planned with.
    let changed = |change: fn(&mut ModelRoute)| {
        let mut route = route.route.clone();
        change(&mut route);
        start(vec![model(&route)]).unwrap_err()
    };
    let other = "the model server `home` was changed";
    for refused in [
        changed(|route| route.certificate_sha256 = "0".repeat(64)),
        changed(|route| route.models.push("not-in-the-list".into())),
        changed(|route| route.models.clear()),
    ] {
        assert!(refused.message.to_lowercase().contains(other), "{refused}");
    }
    let line = changed(|route| {
        route
            .lines
            .push("POST /v1/chat/completions HTTP/1.1".into())
    });
    assert!(line.message.contains("no table"), "{line}");
    let little = changed(|route| route.store = FIXED_BYTES as u64);
    assert!(
        little.message.contains("too little guaranteed memory"),
        "{little}"
    );
}

#[test]
fn the_first_values_are_these() {
    let times = Times::default();
    let Times {
        check,
        place,
        send,
        first_byte,
        next_byte,
    } = times;
    let secs = [check, place, send, first_byte, next_byte];
    assert_eq!(secs.map(|time| time.as_secs()), [20, 30, 30, 1800, 600]);
    // nono gives up a connection from which nobody has read for this long.
    assert!(place < Duration::from_secs(60));
    assert_eq!(lines().len(), 2);
    assert!(PAIRS.iter().all(|pair| lines().contains(&pair.line.into())));
    // A quarter of the guaranteed part, and at most 128 MiB.
    assert_eq!(store(PART), PART / 4);
    assert_eq!(store(8 << 30), 128 << 20);
    // The largest request is a little less than what nono takes, and there is memory for it.
    assert_eq!(REQUEST_BYTES, 15 * MIB);
    let limits = Limits::for_store(PART as usize / 4 - FIXED_BYTES).unwrap();
    assert!(limits.bytes >= REQUEST_BYTES);
}

// ---------------------------------------------------------------------------
// Whole yards
// ---------------------------------------------------------------------------

/// One test with yards at a time: they set different limits for all yards together.
static YARDS: Mutex<()> = Mutex::new(());

/// An owner whose yards may use the model server. Only a test build reads this file.
fn owner_with(server: &Server) -> Option<Owner> {
    let owner = Owner::new()?;
    add_home(owner.sandyard(), server, true);
    let file = owner.paths().config_file.with_file_name("test-model");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, "home qwen3-coder small\n").unwrap();
    let project = owner.base.join("project");
    let good = full(claude()).0;
    fs::write(project.join("good.json"), good).unwrap();
    let bad = good.replacen('{', r#"{"planted_name":"planted_value","#, 1);
    fs::write(project.join("bad.json"), bad).unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "requests"]);
    Some(owner)
}

fn server_beside() -> (tempfile::TempDir, Server) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let server = Server::start(dir.path());
    (dir, server)
}

/// Each file below `dir`, also those that a yard has written.
fn files(dir: &Path, all: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files(&entry.path(), all),
            Ok(kind) if kind.is_file() => all.push(entry.path()),
            _ => {}
        }
    }
}

fn route_processes(owner: &Owner) -> Vec<i32> {
    let run = owner.runs().pop().unwrap();
    let all = processes(&unit(&run)).into_iter();
    all.filter(|(_, line)| line.contains(" internal-route "))
        .map(|(pid, _)| pid)
        .collect()
}

#[test]
fn a_yard_reaches_its_model_server_and_never_sees_the_key() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with(&server) else {
        return;
    };
    // Written like this, the search does not find itself.
    let script = r#"
        ask() { curl -sS --max-time 60 -w ' %{http_code}\n' -H 'X-Planted: planted_header' \
            --data-binary "@$1" "$SANDYARD_TEST_MODEL_URL/v1/messages?beta=true"; }
        {
          ask good.json; ask bad.json
          curl -sS --max-time 60 "$SANDYARD_TEST_MODEL_URL/v1/models"; echo
          key="[p]lanted-key-of-the-model-server-7f3a"
          env | grep -c "$key"
          cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null | grep -ac "$key"
          grep -rasl "$key" /home /work /tmp /run /etc . 2>/dev/null | wc -l
          echo end
        } > /home/yard/out 2>&1"#;
    let (code, _, err) = end(&mut owner.script(script));
    let out = fs::read_to_string(owner.home("yard-1").join("out")).unwrap();
    assert_eq!(code, Some(0), "{err} {out}");
    assert!(out.starts_with("{\"ok\":true} 200\n"), "{out}");
    assert!(
        out.contains("sandyard: unknown-field: ") && out.contains(" 400\n"),
        "{out}"
    );
    assert!(out.contains(r#""id":"qwen3-coder""#), "{out}");
    assert!(out.ends_with("\n0\n0\n0\nend\n"), "{out}");

    // The server got the key from the owner's store, and beside that it stands in no file of the owner.
    let heard = String::from_utf8(server.heard.requests().concat()).unwrap();
    let new = full(claude()).1;
    assert!(heard.ends_with(new) && heard.contains(KEY), "{heard}");
    assert!(!heard.contains("planted_"), "{heard}");
    assert_eq!(server.heard.connections(), 1);
    let mut all = Vec::new();
    files(&owner.base, &mut all);
    let store = owner.base.join("share/sandyard/secrets");
    all.retain(|path| !path.starts_with(&store));
    let holds = |path: &&PathBuf, what: &str| {
        let bytes = fs::read(path).unwrap_or_default();
        bytes
            .windows(what.len())
            .any(|part| part == what.as_bytes())
    };
    assert_eq!(all.iter().find(|path| holds(path, KEY)), None);
    // The control: this search finds what is there.
    assert!(all.iter().any(|path| holds(&path, "planted_value")));

    let run = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
    let text = fs::read_to_string(&log).unwrap();
    assert!(!text.contains("planted"), "{text}");
    let events = read_run_log(&log).unwrap().events;
    let used = events.iter().filter_map(|event| match event {
        LogEvent::ModelUsed {
            outcome, reason, ..
        } => Some((*outcome, reason.as_deref())),
        _ => None,
    });
    let wanted = [
        (ModelOutcome::Sent, None),
        (ModelOutcome::Refused, Some("unknown-field")),
    ];
    assert_eq!(used.collect::<Vec<_>>(), wanted);
    let access =
        |event: &LogEvent| matches!(event, LogEvent::Access { routes, .. } if *routes == ["model"]);
    assert!(events.iter().any(access), "{text}");
    owner.nothing_is_left();
}

/// A plain command looks at its exit code only.
#[test]
fn a_command_in_a_yard_hears_that_its_answer_broke_off() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with(&server) else {
        return;
    };
    let count = AtomicUsize::new(0);
    server.plays(move |tls, heard| {
        heard.request(tls);
        let nth = count.fetch_add(1, Ordering::SeqCst);
        if nth < 2 {
            tls.write_all(UNTIL_THE_END).unwrap();
            tls.write_all(b"data: one\n\n").unwrap();
        } else {
            tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
            tls.write_all(b"b\r\ndata: one\n\n\r\n").unwrap();
        }
        if nth == 0 {
            tls.conn.send_close_notify();
        }
        tls.flush().unwrap();
    });
    let script = r#"
        for n in whole broken pieces; do
          curl -sS --fail --max-time 60 -o "/home/yard/$n" -w "$n %{http_code}" \
            --data-binary @good.json "$SANDYARD_TEST_MODEL_URL/v1/messages?beta=true"
          echo " exit $?"
        done > /home/yard/out 2>/home/yard/err"#;
    let (code, _, err) = end(&mut owner.script(script));
    let home = owner.home("yard-1");
    let read = |name: &str| fs::read_to_string(home.join(name)).unwrap();
    assert_eq!(code, Some(0), "{err} {}", read("err"));
    assert_eq!(
        read("out"),
        "whole 200 exit 0\nbroken 200 exit 18\npieces 200 exit 18\n",
        "{}",
        read("err")
    );
    // What had come is there each time.
    for name in ["whole", "broken", "pieces"] {
        assert_eq!(read(name), "data: one\n\n", "{name}");
    }
    owner.nothing_is_left();
}

/// A yard without a model server has no process for it, and one with it has two that know nothing of
/// each other. When the one of the model is killed, the agent hears that the route is gone, and the
/// run goes on with everything else.
#[test]
fn the_model_process_is_there_only_with_a_server_and_the_run_outlives_it() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with(&server) else {
        return;
    };
    let config = owner.paths().config_file;
    let other = config.with_file_name("test-routes");
    fs::write(&other, "echo SANDYARD_TEST_ROUTE hello\n").unwrap();
    let script = r#"
        cd /home/yard; rm -f there go
        touch there
        while [ ! -e go ]; do sleep 0.1; done
        curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "$SANDYARD_TEST_MODEL_URL/v1/models" > model
        curl -sS --max-time 20 "$SANDYARD_TEST_ROUTE" > other
        exit 7"#;
    let home = owner.home("yard-1");
    let run = |look: &dyn Fn()| {
        let _ = fs::remove_file(home.join("there"));
        let running = owner.script(script).stderr(Stdio::piped()).spawn().unwrap();
        until("the command runs", WAIT, || home.join("there").exists());
        look();
        fs::write(home.join("go"), "").unwrap();
        let (code, _, err) = words(wait(running));
        assert_eq!(code, Some(7), "{err}");
        let read = |name: &str| fs::read_to_string(home.join(name)).unwrap();
        (read("model"), read("other"))
    };

    let (model, echo) = run(&|| assert_eq!(route_processes(&owner).len(), 2));
    assert_eq!(model, "200");
    assert!(echo.starts_with("hello"), "{echo}");

    // The one that was started last is the one of the model.
    let (model, echo) = run(&|| {
        let last = route_processes(&owner).into_iter().max().unwrap();
        kill(last);
        until("it has ended", WAIT, || route_processes(&owner).len() == 1);
    });
    assert_ne!(model, "200");
    assert!(echo.starts_with("hello"), "{echo}");
    let run_id = owner.runs().pop().unwrap();
    let log = owner.paths().logs_dir.join(format!("{run_id}.jsonl"));
    let events = read_run_log(&log).unwrap().events;
    let gone = |event: &LogEvent| {
        matches!(event, LogEvent::Connection { host, rule, .. }
            if host == MODEL_ROUTE && rule == "route-unavailable")
    };
    assert!(events.iter().any(gone), "{events:#?}");
    assert_eq!(
        owner.end_in_log(&run_id),
        (EndReason::CommandExited, Some(7))
    );

    fs::remove_file(config.with_file_name("test-model")).unwrap();
    run(&|| assert_eq!(route_processes(&owner).len(), 1));
    fs::remove_file(&other).unwrap();
    run(&|| assert_eq!(route_processes(&owner).len(), 0));
    owner.nothing_is_left();
}

/// A yard with the smallest guaranteed part, and in it a program that asks when the test says so.
struct Asking<'a> {
    owner: &'a Owner,
    running: Child,
    orders: usize,
    group: PathBuf,
}

impl<'a> Asking<'a> {
    fn start(owner: &'a Owner) -> Self {
        owner.rules("[shared]\nmemory = \"3940MiB\"\n");
        let script = r#"
import base64, http.client, itertools, os, threading, time, urllib.parse
proxy = urllib.parse.urlparse(os.environ["http_proxy"])
word = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
url = os.environ["SANDYARD_TEST_MODEL_URL"] + "/v1/messages?beta=true"
good = open("good.json", "rb").read()
start, end = good.split(b'"path":"a.txt"', 1)
sizes = {"largest": 15 << 20, "more": (15 << 20) + 1, "over": 17 << 20, "small": 1 << 14, "hang": 1 << 14}
for name, size in sizes.items():
    with open("/home/yard/" + name, "wb") as file:
        file.write(start + b'"path":"' + b"a" * (size - len(good) + 5) + b'"' + end)
def ask(name):
    link = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=2 if name == "hang" else 900)
    head = {"Content-Type": "application/json", "Content-Length": str(sizes[name]),
            "Proxy-Authorization": "Basic " + word}
    try:
        with open("/home/yard/" + name, "rb") as body:
            link.request("POST", url, body, head)
        answer = link.getresponse()
        said = f"{answer.status} {answer.read().decode()}"
    except OSError as error:
        said = type(error).__name__
    link.close()
    with open("/home/yard/out", "a") as out:
        out.write(f"{name} {said}\n")
for number in itertools.count():
    order = f"/home/yard/order-{number}"
    while not os.path.exists(order):
        time.sleep(0.02)
    name, count = open(order).read().split()
    if name == "end":
        break
    for _ in range(int(count)):
        threading.Thread(target=ask, args=(name,)).start()
"#;
        let project = owner.base.join("project");
        fs::write(project.join("ask.py"), script).unwrap();
        git(&project, &["add", "."]);
        git(&project, &["commit", "-qm", "ask"]);
        let mut command = owner.sandyard();
        command
            .args(["run", "--memory", "1536M", "--max-processes", "128"])
            .args(["--cpus", "4", "--time-limit", "900s"])
            .args(["--", "/usr/bin/python3", "ask.py"])
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        let running = command.spawn().unwrap();
        until("the yard asks", WAIT, || {
            owner.home("yard-1").join("hang").exists()
        });
        let group = property(&unit(&owner.runs().pop().unwrap()), "ControlGroup");
        Self {
            owner,
            running,
            orders: 0,
            group: Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/')),
        }
    }

    fn order(&mut self, name: &str, count: usize) {
        let home = self.owner.home("yard-1");
        fs::write(home.join("order"), format!("{name} {count}")).unwrap();
        let next = home.join(format!("order-{}", self.orders));
        fs::rename(home.join("order"), next).unwrap();
        self.orders += 1;
    }

    /// The answers so far that begin like this.
    fn answers(&self, start: &str) -> Vec<String> {
        let out = fs::read_to_string(self.owner.home("yard-1").join("out")).unwrap_or_default();
        let lines = out.lines().filter(|line| line.starts_with(start));
        lines.map(str::to_owned).collect()
    }

    /// Orders this and waits for the answers.
    fn ask(&mut self, name: &str, count: usize) -> Vec<String> {
        let before = self.answers(name).len();
        self.order(name, count);
        until("all have an answer", WAIT, || {
            self.answers(name).len() == before + count
        });
        self.answers(name).split_off(before)
    }

    fn held(&self) -> usize {
        held(&self.group.join("memory.stat"))
    }

    /// The memory of nono alone.
    fn nono(&self) -> usize {
        let run = self.owner.runs().pop().unwrap();
        let all = processes(&unit(&run)).into_iter();
        let of = |pid: i32| {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix("RssAnon:"));
            let number = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
            number.unwrap_or(0) * 1024
        };
        all.filter(|(_, line)| line.split(' ').next().unwrap().ends_with("nono"))
            .map(|(pid, _)| of(pid))
            .max()
            .unwrap()
    }

    /// The most that the yard holds while `f` runs.
    fn most_held(&mut self, f: impl FnOnce(&mut Self)) -> usize {
        most_held(&self.group.join("memory.stat"), || f(self))
    }

    /// The lines of the log about the model server.
    fn log(&self) -> Vec<LogEvent> {
        let run = self.owner.runs().pop().unwrap();
        let log = self.owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let events = read_run_log(&log).unwrap().events.into_iter();
        events
            .filter(|event| matches!(event, LogEvent::ModelUsed { .. }))
            .collect()
    }
}

/// An agent sends its requests in the plain form to nono, and nono holds each one until its answer
/// has ended. So what the requests of a yard take is more than what the route holds.
#[test]
fn the_largest_requests_in_a_whole_yard_and_what_nono_holds_of_them() {
    if !outside() {
        return;
    }
    let _alone = YARDS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, server) = server_beside();
    let Some(owner) = owner_with(&server) else {
        return;
    };
    let mut yard = Asking::start(&owner);

    // The largest passes. One byte more gets our words and a line, and too much for nono neither.
    let said = yard.ask("largest", 1);
    assert_eq!(said, ["largest 200 {\"ok\":true}"]);
    let said = yard.ask("more", 1);
    assert!(
        said[0].contains("may have at most 15728640 bytes"),
        "{said:?}"
    );
    assert!(said[0].starts_with("more 413 "), "{said:?}");
    let said = yard.ask("over", 1);
    assert!(
        !said[0].contains("sandyard") && !said[0].contains("200"),
        "{said:?}"
    );
    let log = yard.log();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!(server.heard.requests().len(), 1);

    // Twenty with answers that wait, a few at a time, since a check takes long without optimization.
    let gate = Arc::new(Gate::default());
    let held = Arc::clone(&gate);
    server.plays(move |tls, heard| {
        if heard.request(tls) {
            held.wait();
            let _ = tls.write_all(GOOD);
        }
    });
    let before = yard.held();
    let most = yard.most_held(|yard| {
        for asked in (4..=CONNECTIONS).step_by(4) {
            yard.order("largest", 4);
            until("they are asked", WAIT, || {
                server.heard.requests.lock().unwrap().len() == asked
            });
            println!(
                "{asked} of the largest wait for an answer: the yard holds {} MiB more, nono {} MiB",
                yard.held().saturating_sub(before) / MIB,
                yard.nono() / MIB
            );
        }
    });
    println!("at most {} MiB more", most.saturating_sub(before) / MIB);
    // docs/limits.md names what was measured. Far more than that would make the page wrong.
    assert!(most.saturating_sub(before) < CONNECTIONS * 2 * REQUEST_BYTES);
    let more = yard.most_held(|yard| {
        let said = yard.ask("largest", 10);
        let busy = said.iter().filter(|said| said.contains("sandyard: busy"));
        assert_eq!(busy.count(), 10, "{said:?}");
    });
    println!(
        "and ten more, which find no place: at most {} MiB more, nono now {} MiB",
        more.saturating_sub(before) / MIB,
        yard.nono() / MIB
    );
    gate.open();
    until("all have their answer", WAIT, || {
        yard.answers("largest 200").len() == 1 + CONNECTIONS
    });
    thread::sleep(Duration::from_secs(1));
    println!(
        "after all answers: the yard holds {} MiB more, nono {} MiB",
        yard.held().saturating_sub(before) / MIB,
        yard.nono() / MIB
    );

    // An agent that hangs up. nono notices it only with the next piece of the answer, so the places
    // stay taken until then.
    server.heard.requests();
    let gate = Arc::new(Gate::default());
    let held = Arc::clone(&gate);
    server.plays(move |tls, heard| {
        if heard.request(tls) {
            held.wait();
            let _ = tls.write_all(GOOD);
        }
    });
    let said = yard.ask("hang", CONNECTIONS);
    assert!(
        said.iter().all(|said| said == "hang TimeoutError"),
        "{said:?}"
    );
    let begin = Instant::now();
    for _ in 0..5 {
        let said = yard.ask("small", 1);
        assert!(said[0].starts_with("small 503 "), "{said:?}");
        thread::sleep(Duration::from_secs(1));
    }
    println!(
        "{CONNECTIONS} hung up, and {:?} later no place is free",
        begin.elapsed()
    );
    gate.open();
    until("a place is free", WAIT, || {
        yard.ask("small", 1)[0].starts_with("small 200 ")
    });

    yard.order("end", 0);
    let events = fs::read_to_string(yard.group.join("memory.events")).unwrap();
    let (code, _, err) = words(wait(yard.running));
    assert_eq!(code, Some(0), "{err}");
    assert!(events.contains("oom_kill 0"), "{events}");
    owner.nothing_is_left();
}
