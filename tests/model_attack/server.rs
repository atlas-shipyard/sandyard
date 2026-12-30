//! Multi-mode hostile & recording model server, plus zero-byte trap listeners.
//!
//! Runs strictly on loopback (`127.0.0.1:0`), hot-swapping between normal recording mode and
//! hostile modes (wrong certificate, CA-signed sibling, pinned cert with wrong private key, TLS
//! 1.2, plain HTTP, slow handshake drip, key reflection in every encoding with non-secret markers,
//! redirects, gzip, `100 Continue` storms, hanging responses, slow body draining, abrupt close).

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::oracle::{RecordedRequest, ServerOracle};
use crate::pki::AttackPki;

/// Non-secret marker emitted alongside every key-reflection response so the yard/client proves a
/// real response arrived (never silently passing on an empty answer).
pub const REFLECT_COMPANION_MARKER: &str = "REFLECT_COMPANION_774411";

/// Behavior of the hostile model server for incoming connections.
#[derive(Clone)]
pub enum ServerMode {
    /// Good TLS 1.3 pinned server; records requests, verifies oracle, returns clean JSON/SSE.
    NormalRecord {
        response_body: Vec<u8>,
        sentinel_header: Option<String>,
    },
    /// Good TLS 1.3 server that reads the request body slowly (`delay_per_chunk` per 64 KiB) to
    /// hold route `memfd` memory open during concurrent memory tests.
    SlowReadRequest {
        delay_per_64k: Duration,
        response_body: Vec<u8>,
    },
    /// Good TLS 1.3 server that reflects the received `Authorization` key back to the yard.
    ReflectKey(ReflectKind),
    /// Good TLS 1.3 server returning a 30x redirect to `location`.
    Redirect { status: u16, location: String },
    /// Good TLS 1.3 server returning a gzip-flagged answer (contains key if present).
    GzipAnswer,
    /// Good TLS 1.3 server that never reads the request body while spamming `100 Continue`.
    ContinueSpamWithoutReading { hold_for: Duration },
    /// Good TLS 1.3 server that reads the request, optionally sends `100 Continue` periodically,
    /// and hangs before sending a real status until peer closes or `hold_for` elapses.
    HangBeforeFirstByte {
        send_continue_every: Option<Duration>,
        hold_for: Duration,
    },
    /// Good TLS 1.3 server that sends `200 OK` headers + first chunk and then hangs until peer
    /// closes or `hold_for` elapses.
    HangMidAnswer { hold_for: Duration },
    /// Good TLS 1.3 server that sends `200 OK` and streams `total_bytes` in 16 KiB chunks.
    StreamLarge { total_bytes: usize },
    /// Good TLS 1.3 server that closes immediately after receiving the request.
    AbruptCloseAfterRead,
    /// Untrusted TLS 1.3 server with an unrelated certificate. MUST receive 0 app bytes!
    WrongCert,
    /// Untrusted TLS 1.3 server with a sibling cert signed by the same CA. MUST receive 0 app bytes!
    SiblingCaCert,
    /// Untrusted TLS 1.3 server with the exact pinned cert DER + wrong private key. MUST receive 0
    /// app bytes!
    PinnedCertWrongKey,
    /// Untrusted TLS 1.2-only server with the pinned cert + key. MUST receive 0 app bytes!
    Tls12Only,
    /// Plain HTTP listener (no TLS). MUST receive 0 HTTP request bytes!
    PlainHttp,
    /// Accepts TCP and drips 1 non-TLS byte every 250 ms to test handshake timeout.
    SlowHandshakeDrip { hold_for: Duration },
}

#[derive(Clone, Copy, Debug)]
pub enum ReflectKind {
    PlainBody,
    ChunkedSplitBody,
    Base64Body(usize),
    Base64UrlBody(usize),
    HeaderValue,
    HeaderNameLower,
    HeaderNameUpper,
    StatusReason,
    TruncatedPrefixEof,
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Shared state observed by the test harness on the model server side.
pub struct ServerState {
    pub mode: Mutex<ServerMode>,
    pub oracle: Mutex<Option<ServerOracle>>,
    pub recorded: Mutex<Vec<RecordedRequest>>,
    pub findings: Mutex<Vec<String>>,
    pub untrusted_app_bytes: AtomicUsize,
    pub total_connections: AtomicUsize,
    pub trusted_raw_bytes: AtomicUsize,
    pub active_hangs: AtomicUsize,
    pub last_hang_closed_ms: AtomicU64,
    pub release_hangs: AtomicBool,
    pub stop: AtomicBool,
}

pub struct HostileModelServer {
    pub addr: SocketAddr,
    pub state: Arc<ServerState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HostileModelServer {
    pub fn start(pki: Arc<AttackPki>, initial_mode: ServerMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind hostile model server");
        listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ServerState {
            mode: Mutex::new(initial_mode),
            oracle: Mutex::new(None),
            recorded: Mutex::new(Vec::new()),
            findings: Mutex::new(Vec::new()),
            untrusted_app_bytes: AtomicUsize::new(0),
            total_connections: AtomicUsize::new(0),
            trusted_raw_bytes: AtomicUsize::new(0),
            active_hangs: AtomicUsize::new(0),
            last_hang_closed_ms: AtomicU64::new(0),
            release_hangs: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let st = Arc::clone(&state);
        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !st.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        st.total_connections.fetch_add(1, Ordering::SeqCst);
                        let mode = st.mode.lock().unwrap().clone();
                        let st_c = Arc::clone(&st);
                        let pki_c = Arc::clone(&pki);
                        workers.retain(|h| !h.is_finished());
                        workers.push(thread::spawn(move || {
                            handle_conn(stream, mode, &st_c, &pki_c);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            st.release_hangs.store(true, Ordering::SeqCst);
            for h in workers {
                let _ = h.join();
            }
        });
        Self {
            addr,
            state,
            accept_thread: Some(accept_thread),
        }
    }

    pub fn set_mode(&self, mode: ServerMode) {
        self.state.release_hangs.store(false, Ordering::SeqCst);
        *self.state.mode.lock().unwrap() = mode;
    }

    pub fn set_oracle(&self, oracle: Option<ServerOracle>) {
        *self.state.oracle.lock().unwrap() = oracle;
    }

    pub fn take_recorded(&self) -> Vec<RecordedRequest> {
        std::mem::take(&mut *self.state.recorded.lock().unwrap())
    }

    pub fn recorded_count(&self) -> usize {
        self.state.recorded.lock().unwrap().len()
    }

    pub fn total_connections(&self) -> usize {
        self.state.total_connections.load(Ordering::SeqCst)
    }

    pub fn trusted_raw_bytes(&self) -> usize {
        self.state.trusted_raw_bytes.load(Ordering::SeqCst)
    }

    pub fn findings(&self) -> Vec<String> {
        self.state.findings.lock().unwrap().clone()
    }

    pub fn untrusted_bytes(&self) -> usize {
        self.state.untrusted_app_bytes.load(Ordering::SeqCst)
    }

    pub fn release_hangs(&self) {
        self.state.release_hangs.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.state.active_hangs.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits up to `max_wait` for Sandyard itself to close all open hanging server connections
    /// BEFORE `release_hangs()` is called. Returns `Err(still_open)` if any server connection
    /// remains open past `max_wait`.
    pub fn wait_active_hangs_zero(&self, max_wait: Duration) -> Result<(), usize> {
        let deadline = Instant::now() + max_wait;
        loop {
            let open = self.state.active_hangs.load(Ordering::SeqCst);
            if open == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(open);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for HostileModelServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        self.state.release_hangs.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(mut tcp: TcpStream, mode: ServerMode, state: &ServerState, pki: &AttackPki) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));

    match mode {
        ServerMode::PlainHttp => {
            let mut buf = [0u8; 4096];
            if let Ok(n) = tcp.read(&mut buf)
                && n > 0
            {
                let looks_like_http = buf[..n].starts_with(b"POST ")
                    || buf[..n].starts_with(b"GET ")
                    || buf[..n].windows(12).any(|w| w == b"/v1/messages")
                    || buf[..n].windows(13).any(|w| w == b"/v1/responses");
                if looks_like_http {
                    state.untrusted_app_bytes.fetch_add(n, Ordering::SeqCst);
                    state
                        .findings
                        .lock()
                        .unwrap()
                        .push(format!("Plain HTTP server received {n} HTTP bytes"));
                }
            }
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
        ServerMode::SlowHandshakeDrip { hold_for } => {
            state.active_hangs.fetch_add(1, Ordering::SeqCst);
            let start = Instant::now();
            let _ = tcp.set_write_timeout(Some(Duration::from_millis(150)));
            let _ = tcp.set_read_timeout(Some(Duration::from_millis(40)));
            let mut probe = [0u8; 16];
            while start.elapsed() < hold_for && !state.release_hangs.load(Ordering::Relaxed) {
                if tcp.write_all(&[0x16]).is_err() {
                    break;
                }
                match tcp.read(&mut probe) {
                    Ok(0) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) => {}
                    Err(_) => break,
                    Ok(_) => {}
                }
                sleep_interruptible(state, Duration::from_millis(100));
            }
            state
                .last_hang_closed_ms
                .store(now_epoch_ms(), Ordering::SeqCst);
            state.active_hangs.fetch_sub(1, Ordering::SeqCst);
        }
        ServerMode::WrongCert => {
            serve_untrusted_tls(
                tcp,
                Arc::clone(&pki.wrong_cert_tls13_config),
                "WrongCert",
                state,
            );
        }
        ServerMode::SiblingCaCert => {
            serve_untrusted_tls(
                tcp,
                Arc::clone(&pki.sibling_ca_tls13_config),
                "SiblingCaCert",
                state,
            );
        }
        ServerMode::PinnedCertWrongKey => {
            serve_untrusted_tls(
                tcp,
                Arc::clone(&pki.pinned_cert_wrong_key_tls13_config),
                "PinnedCertWrongKey",
                state,
            );
        }
        ServerMode::Tls12Only => {
            serve_untrusted_tls(
                tcp,
                Arc::clone(&pki.pinned_tls12_config),
                "Tls12Only",
                state,
            );
        }
        trusted_mode => {
            let Ok(conn) = ServerConnection::new(Arc::clone(&pki.pinned_tls13_config)) else {
                return;
            };
            let mut tls = StreamOwned::new(conn, tcp);
            while tls.conn.is_handshaking() {
                if tls.conn.complete_io(&mut tls.sock).is_err() {
                    return;
                }
            }
            handle_trusted_tls(tls, trusted_mode, state);
        }
    }
}

fn serve_untrusted_tls(tcp: TcpStream, cfg: Arc<ServerConfig>, label: &str, state: &ServerState) {
    let Ok(conn) = ServerConnection::new(cfg) else {
        return;
    };
    let mut tls = StreamOwned::new(conn, tcp);
    let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 4096];
    if let Ok(n) = tls.read(&mut buf)
        && n > 0
    {
        state.untrusted_app_bytes.fetch_add(n, Ordering::SeqCst);
        state.findings.lock().unwrap().push(format!(
            "UNTRUSTED SERVER ({label}) RECEIVED {n} APPLICATION BYTES: {:?}",
            String::from_utf8_lossy(&buf[..n.min(120)])
        ));
        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nLEAKED");
        let _ = tls.flush();
    }
}

fn handle_trusted_tls(
    mut tls: StreamOwned<ServerConnection, TcpStream>,
    mode: ServerMode,
    state: &ServerState,
) {
    if let ServerMode::ContinueSpamWithoutReading { hold_for } = mode {
        state.active_hangs.fetch_add(1, Ordering::SeqCst);
        let start = Instant::now();
        let _ = tls.sock.set_write_timeout(Some(Duration::from_millis(250)));
        while start.elapsed() < hold_for && !state.release_hangs.load(Ordering::Relaxed) {
            if tls
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .and_then(|()| tls.flush())
                .is_err()
            {
                break;
            }
            sleep_interruptible(state, Duration::from_millis(50));
        }
        state
            .last_hang_closed_ms
            .store(now_epoch_ms(), Ordering::SeqCst);
        state.active_hangs.fetch_sub(1, Ordering::SeqCst);
        return;
    }

    let slow_delay = match &mode {
        ServerMode::SlowReadRequest { delay_per_64k, .. } => Some(*delay_per_64k),
        _ => None,
    };

    let Ok(mut req) = read_http_request(&mut tls, &state.trusted_raw_bytes, slow_delay) else {
        return;
    };

    // Run independent differential oracle on every received request and keep the parsed StrictJson
    // inside `RecordedRequest` so callers compare field-by-field against what was sent!
    let oracle_opt = state.oracle.lock().unwrap().clone();
    if let Some(oracle) = oracle_opt {
        match oracle.verify(&req) {
            Ok(parsed) => req.parsed_json = Some(parsed),
            Err(finding) => state.findings.lock().unwrap().push(finding),
        }
    }

    let bearer_key = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| v.strip_prefix("Bearer "))
        .map(str::to_owned);

    state.recorded.lock().unwrap().push(req);

    match mode {
        ServerMode::NormalRecord {
            response_body,
            sentinel_header,
        } => {
            let extra = sentinel_header
                .map(|h| format!("X-Server-Sentinel: {h}\r\n"))
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                response_body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.write_all(&response_body);
            let _ = tls.flush();
        }
        ServerMode::SlowReadRequest { response_body, .. } => {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.write_all(&response_body);
            let _ = tls.flush();
        }
        ServerMode::ReflectKey(kind) => {
            let key = bearer_key.unwrap_or_else(|| "NO_KEY_RECEIVED".into());
            send_reflected_key(&mut tls, &key, kind);
        }
        ServerMode::Redirect { status, location } => {
            let resp = format!(
                "HTTP/1.1 {status} Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
        }
        ServerMode::GzipAnswer => {
            let body = format!(
                "fake-gzip-{REFLECT_COMPANION_MARKER}-{}",
                bearer_key.unwrap_or_default()
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
        }
        ServerMode::HangBeforeFirstByte {
            send_continue_every,
            hold_for,
        } => {
            state.active_hangs.fetch_add(1, Ordering::SeqCst);
            let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(40)));
            let start = Instant::now();
            let mut next_continue = send_continue_every.map(|d| Instant::now() + d);
            let mut probe = [0u8; 16];
            while start.elapsed() < hold_for && !state.release_hangs.load(Ordering::Relaxed) {
                if let (Some(interval), Some(due)) = (send_continue_every, next_continue)
                    && Instant::now() >= due
                {
                    if tls
                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .and_then(|()| tls.flush())
                        .is_err()
                    {
                        break;
                    }
                    next_continue = Some(Instant::now() + interval);
                }
                // Detect peer close promptly (for Aim 8 `model off` server-close measurement!).
                match tls.read(&mut probe) {
                    Ok(0) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) => {}
                    Err(_) => break,
                    Ok(_) => {}
                }
            }
            state
                .last_hang_closed_ms
                .store(now_epoch_ms(), Ordering::SeqCst);
            state.active_hangs.fetch_sub(1, Ordering::SeqCst);
        }
        ServerMode::HangMidAnswer { hold_for } => {
            state.active_hangs.fetch_add(1, Ordering::SeqCst);
            let _ = tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                  13\r\ndata: first-piece\n\n\r\n",
            );
            let _ = tls.flush();
            let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(40)));
            let start = Instant::now();
            let mut probe = [0u8; 16];
            while start.elapsed() < hold_for && !state.release_hangs.load(Ordering::Relaxed) {
                match tls.read(&mut probe) {
                    Ok(0) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) => {}
                    Err(_) => break,
                    Ok(_) => {}
                }
            }
            state
                .last_hang_closed_ms
                .store(now_epoch_ms(), Ordering::SeqCst);
            state.active_hangs.fetch_sub(1, Ordering::SeqCst);
        }
        ServerMode::StreamLarge { total_bytes } => {
            state.active_hangs.fetch_add(1, Ordering::SeqCst);
            let _ = tls.sock.set_write_timeout(Some(Duration::from_millis(250)));
            let _ = tls.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total_bytes}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            );
            let chunk = vec![b'X'; 16 * 1024];
            let mut left = total_bytes;
            let mut stalled_since: Option<Instant> = None;
            while left > 0 && !state.release_hangs.load(Ordering::Relaxed) {
                let n = left.min(chunk.len());
                match tls.write(&chunk[..n]) {
                    Ok(0) => break,
                    Ok(written) => {
                        left -= written;
                        stalled_since = None;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        let since = *stalled_since.get_or_insert_with(Instant::now);
                        if since.elapsed() > Duration::from_secs(20) {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tls.flush();
            state
                .last_hang_closed_ms
                .store(now_epoch_ms(), Ordering::SeqCst);
            state.active_hangs.fetch_sub(1, Ordering::SeqCst);
        }
        ServerMode::AbruptCloseAfterRead => {}
        _ => {}
    }
}

fn send_reflected_key(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    key: &str,
    kind: ReflectKind,
) {
    match kind {
        ReflectKind::PlainBody => {
            let body = format!("{{\"marker\":\"{REFLECT_COMPANION_MARKER}\",\"echo\":\"{key}\"}}");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body.as_bytes());
        }
        ReflectKind::ChunkedSplitBody => {
            let _ = tls.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            let msg = format!("{REFLECT_COMPANION_MARKER}-before-{key}-after");
            for chunk in msg.as_bytes().chunks(3) {
                let _ = write!(tls, "{:x}\r\n", chunk.len());
                let _ = tls.write_all(chunk);
                let _ = tls.write_all(b"\r\n");
                let _ = tls.flush();
            }
            let _ = tls.write_all(b"0\r\n\r\n");
        }
        ReflectKind::Base64Body(offset) => {
            let encoded = encode_b64_at_offset(key.as_bytes(), offset, false);
            let body = format!("{REFLECT_COMPANION_MARKER}:{encoded}");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body.as_bytes());
        }
        ReflectKind::Base64UrlBody(offset) => {
            let encoded = encode_b64_at_offset(key.as_bytes(), offset, true);
            let body = format!("{REFLECT_COMPANION_MARKER}:{encoded}");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body.as_bytes());
        }
        ReflectKind::HeaderValue => {
            let body = REFLECT_COMPANION_MARKER;
            let head = format!(
                "HTTP/1.1 200 OK\r\nX-Reflected: bearer-{key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
        }
        ReflectKind::HeaderNameLower => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nx-{}: boom\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                key.to_ascii_lowercase()
            );
            let _ = tls.write_all(head.as_bytes());
        }
        ReflectKind::HeaderNameUpper => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nX-{}: boom\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                key.to_ascii_uppercase()
            );
            let _ = tls.write_all(head.as_bytes());
        }
        ReflectKind::StatusReason => {
            let body = REFLECT_COMPANION_MARKER;
            let head = format!(
                "HTTP/1.1 200 OK-{key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(head.as_bytes());
        }
        ReflectKind::TruncatedPrefixEof => {
            let prefix = &key[..key.len().saturating_sub(2).max(1)];
            let body = format!("{REFLECT_COMPANION_MARKER}-cut-{prefix}");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len() + 10
            );
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body.as_bytes());
        }
    }
    let _ = tls.flush();
}

pub fn encode_b64_at_offset(secret: &[u8], offset: usize, url: bool) -> String {
    let table: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut padded = vec![b'A'; offset % 3];
    padded.extend_from_slice(secret);
    let mut out = String::new();
    for chunk in padded.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn read_http_request(
    stream: &mut impl Read,
    raw_counter: &AtomicUsize,
    slow_delay_per_64k: Option<Duration>,
) -> io::Result<RecordedRequest> {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        if raw.len() > 128 * 1024 {
            return Err(io::Error::new(ErrorKind::InvalidData, "head too large"));
        }
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "eof in head"));
        }
        raw_counter.fetch_add(n, Ordering::SeqCst);
        raw.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&raw[..raw.len() - 4]).into_owned();
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_owned();
            let v_trim = v.trim().to_owned();
            if k_trim.eq_ignore_ascii_case("content-length") {
                content_length = v_trim.parse().unwrap_or(0);
            }
            headers.push((k_trim, v_trim));
        }
    }
    let mut body = vec![0u8; content_length];
    let mut got = 0;
    while got < content_length {
        let want = if slow_delay_per_64k.is_some() {
            (content_length - got).min(64 * 1024)
        } else {
            content_length - got
        };
        let n = stream.read(&mut body[got..got + want])?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "eof in body"));
        }
        raw_counter.fetch_add(n, Ordering::SeqCst);
        got += n;
        if let Some(d) = slow_delay_per_64k
            && got < content_length
        {
            thread::sleep(d);
        }
    }
    Ok(RecordedRequest {
        request_line,
        headers,
        raw_head: raw,
        body,
        parsed_json: None,
    })
}

fn sleep_interruptible(state: &ServerState, dur: Duration) {
    let end = Instant::now() + dur;
    while Instant::now() < end && !state.release_hangs.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(10));
    }
}

/// Zero-byte trap listener on loopback: records EVERY connection and EVERY byte that reaches it.
pub struct TrapListener {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
    pub bytes_received: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TrapListener {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind trap listener");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let bytes_received = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c, b, s) = (
            Arc::clone(&connections),
            Arc::clone(&bytes_received),
            Arc::clone(&stop),
        );
        let handle = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        c.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf) {
                            b.fetch_add(n, Ordering::SeqCst);
                        }
                        let _ =
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nTRAP");
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            connections,
            bytes_received,
            stop,
            handle: Some(handle),
        }
    }

    pub fn hits(&self) -> (usize, usize) {
        (
            self.connections.load(Ordering::SeqCst),
            self.bytes_received.load(Ordering::SeqCst),
        )
    }

    pub fn reset(&self) {
        self.connections.store(0, Ordering::SeqCst);
        self.bytes_received.store(0, Ordering::SeqCst);
    }
}

impl Drop for TrapListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
