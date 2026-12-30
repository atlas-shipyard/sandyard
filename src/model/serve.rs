//! The model route: `http://model.sandyard.internal`, which leads to one model server of the owner.
//!
//! It has a process of its own, beside the one that reads keys for other services. That process
//! reads what a yard wrote, up to 15 MiB at a time, so it must not hold anything that it does not need,
//! and when it ends, only this route ends with it.
//!
//! One request goes through these steps, in this order. Nothing goes to the server, not even a
//! connection, before all of the request was read, checked and written anew by [`request`].
//!
//! 1. The head is read. It says how much memory the rest can take.
//! 2. The request waits for one of [`WORKING`] places and for this memory, first come first served.
//! 3. The body is read and checked, and only the new text is kept.
//! 4. The connection to the server is opened, and its certificate is checked.
//! 5. The owner's key for this server is read. The request gets its line in the log.
//! 6. A head of ours and the new text are sent. Then the place and the memory are free again.
//! 7. The answer is passed on as it comes, without the key if the server should repeat it.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::connect::{DEFAULT_CONNECT_TIMEOUT, ModelConnector, ModelTlsStream};
use super::request::{
    self, Allowed, Asked, Checked, Code, GROWTH, Limits, Refused, Request, Source,
};
use super::tables::{PAIRS, Pair};
use super::{ModelProgram, changed_while_starting, load_model_server};
use crate::routes::{
    KeyBytes, KeyRefusal, Masks, Passed, answered, drain, pass_answer, set_buffers,
};
use crate::types::{
    LogEvent, ModelOutcome, Refusal, RefusalKind, SandyardPaths, SandyardResult, Timestamp,
};

/// Requests that are read, checked or sent at the same moment.
const WORKING: usize = 4;
/// Connections at the same moment: those that work, those that wait for a place, and those whose
/// answer is on its way.
pub const CONNECTIONS: usize = 20;
/// Connections beyond that hear that there is no room. One more than those is closed without a word,
/// and nono then tells the agent 502.
const TURNED_AWAY: usize = 20;
/// What the process takes beside the memory of the requests, with all its connections open. It is
/// measured in `tests/model_route.rs`.
pub const FIXED_BYTES: usize = 20 * 1024 * 1024;
/// The largest request. nono reads each plain request of an agent itself before it connects to the
/// filter, and answers 413 to one with more than 16 MiB. The number here is a little less, so that
/// a request that is only a little too large still gets our sentence and its line in the log.
pub const REQUEST_BYTES: usize = 15 * 1024 * 1024;
/// The most memory for this route, with [`FIXED_BYTES`].
const MOST_BYTES: u64 = 128 * 1024 * 1024;

/// How long the steps may take. A plan always has [`Times::default`], and only a test has others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Times {
    /// For the head, and once more for the body with its check.
    pub check: Duration,
    /// For a place and memory. The others only read and send, so one is free soon. nono gives up a
    /// connection from which nobody has read for 60 s, so this has to stay well below that.
    pub place: Duration,
    /// Without any progress while the request is sent, and while the agent takes the answer.
    pub send: Duration,
    /// Until the first byte of an answer. A server at home may first have to read a long session.
    pub first_byte: Duration,
    /// Between two pieces of an answer.
    pub next_byte: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            check: Limits::default().time,
            place: Duration::from_secs(30),
            send: Duration::from_secs(30),
            first_byte: Duration::from_secs(30 * 60),
            next_byte: Duration::from_secs(600),
        }
    }
}

/// The check follows a request into its depth.
const CHECK_STACK: usize = 2 * 1024 * 1024;
const STACK: usize = 256 * 1024;
/// What is sent at a time.
const PIECE: usize = 16 * 1024;
/// What the kernel keeps at most for each direction of a connection to the server. It doubles this
/// number for its own needs.
const SOCKET_BYTES: usize = 64 * 1024;
/// What is still read of a request that was refused, so that the agent reads the refusal.
const DRAINED: usize = 64 * 1024 * 1024;
const REFUSED_TIME: Duration = Duration::from_secs(5);

/// How much memory the route may take in a yard with this guaranteed part.
pub fn store(guaranteed: u64) -> u64 {
    (guaranteed / 4).min(MOST_BYTES)
}

/// Minimum guaranteed yard memory (bytes) for [`ModelRoute::limits`] to succeed.
pub(crate) const fn min_guaranteed_bytes() -> u64 {
    4 * (FIXED_BYTES + request::min_store_bytes()) as u64
}

/// What the process of the route has to know. No key, and nothing that is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    pub paths: SandyardPaths,
    /// The name of the server in the owner's list, and what stood there when this run was planned.
    /// The owner was told of it, so the route takes nothing else.
    pub server: String,
    pub program: ModelProgram,
    pub address: SocketAddr,
    pub certificate_sha256: String,
    /// The models of this server that the run may use.
    pub models: Vec<String>,
    pub max_tokens: u64,
    /// The first lines that pass, each with its table in [`PAIRS`].
    pub lines: Vec<String>,
    /// All memory that the route may take, see [`store`].
    pub store: u64,
    pub times: Times,
}

impl ModelRoute {
    /// How much a request may have.
    pub fn limits(&self) -> SandyardResult<Limits> {
        let store = usize::try_from(self.store).unwrap_or(usize::MAX);
        let limits = store.checked_sub(FIXED_BYTES).and_then(Limits::for_store);
        let limits = limits.map(|limits| Limits {
            bytes: limits.bytes.min(REQUEST_BYTES),
            ..limits
        });
        limits.ok_or_else(|| {
            Refusal::new(
                RefusalKind::LimitsNotEnforced,
                format!(
                    "This yard has too little guaranteed memory for a model server: {} MiB of it \
                     would be for requests, and an agent needs more.",
                    self.store >> 20
                ),
            )
            .with_hint("Give all yards together more memory.")
        })
    }
}

/// The route, ready to serve.
pub struct Service {
    connector: ModelConnector,
    paths: SandyardPaths,
    allowed: Allowed,
    pairs: Vec<&'static Pair>,
    store: Store,
    times: Times,
    connections: AtomicUsize,
}

impl Service {
    /// Prepares the process of the route: it calls this once, before anything else.
    pub fn new(route: &ModelRoute) -> SandyardResult<Self> {
        request::steady_memory().map_err(|e| internal(&format!("The memory of it: {e}.")))?;
        let limits = route.limits()?;
        let server = load_model_server(&route.paths, &route.server)?;
        let named = |model| server.models().contains(model);
        if server.program() != route.program
            || server.address() != route.address
            || server.certificate_sha256() != route.certificate_sha256
            || route.models.is_empty()
            || !route.models.iter().all(named)
        {
            return Err(changed_while_starting(&route.server));
        }
        let pairs = route.lines.iter().map(|line| {
            let mut pairs = PAIRS.iter();
            pairs.find(|pair| pair.line == line)
        });
        let pairs = pairs.collect::<Option<Vec<_>>>();
        let pairs = pairs.ok_or_else(|| internal("One of its lines has no table."))?;
        Ok(Self {
            connector: ModelConnector::new(server)?,
            paths: route.paths.clone(),
            allowed: Allowed {
                models: route.models.clone(),
                max_tokens: route.max_tokens,
                limits: Limits {
                    time: route.times.check,
                    ..limits
                },
            },
            pairs,
            store: Store::new(route.store as usize - FIXED_BYTES),
            times: route.times,
            connections: AtomicUsize::new(0),
        })
    }

    /// Serves one connection in a thread of its own. `log` writes a line and says whether it is
    /// written, and `busy` notes a connection for which there is no room. `false` if this one was
    /// closed without a word.
    pub fn take(
        self: &Arc<Self>,
        yard: UnixStream,
        log: impl Fn(&LogEvent) -> bool + Send + 'static,
        busy: impl Fn() + Send + 'static,
    ) -> bool {
        let place = Connection::new(self);
        let before = place.before;
        if before >= CONNECTIONS + TURNED_AWAY {
            return false;
        }
        let thread = thread::Builder::new().stack_size(STACK).spawn(move || {
            let service = &place.service;
            let _ = yard.set_write_timeout(Some(place.service.times.send));
            if before >= CONNECTIONS {
                busy();
                // Not before the agent has said something: nono drops what comes together with the
                // answer to its CONNECT.
                let _ = Yard(&yard).read(&mut [0], Instant::now() + REFUSED_TIME);
                say_busy(&yard);
                drain(&yard, DRAINED, REFUSED_TIME);
                return;
            }
            let end = service.serve(&yard, &log);
            if let Err(end) = end {
                end.tell(service, &yard, &log, &busy);
            }
            let _ = yard.shutdown(Shutdown::Both);
        });
        // Without a thread the connection was closed with the closure. An agent tries that again.
        thread.is_ok()
    }

    /// The steps for one request.
    fn serve(&self, yard: &UnixStream, log: &dyn Fn(&LogEvent) -> bool) -> Result<(), End> {
        let mut from = Yard(yard);
        let request = match request::head(&mut from, &self.pairs, &self.allowed)? {
            Asked::Request(request) => request,
            Asked::Models => {
                answer(yard, "200 OK", "", &models(&self.allowed.models));
                return Ok(());
            }
        };
        let path = path_of(request.pair);
        let place = self.store.take(request.room(), self.times.place);
        let mut place = place.ok_or(End::Busy)?;
        if request.waits {
            let go_on = (&*yard).write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            go_on.map_err(|_| End::Refused(path, Code::Connection.into()))?;
        }
        let checked = in_depth(request).map_err(|refused| End::Refused(path, refused))?;
        place.shrink(checked.length);

        let failed = |refusal: Refusal| End::Server(path, refusal);
        let connector = &self.connector;
        let mut server = connector
            .connect_checked(&self.paths, DEFAULT_CONNECT_TIMEOUT)
            .map_err(failed)?;
        let key = server.read_key(&self.paths);
        let key = key.map_err(|refusal| End::Key(path, refusal))?;
        let head = KeyBytes(self.head(&checked, key.as_ref().map(|key| key.as_bytes())));
        let masks = Masks::of(key.as_ref().map_or(&[][..], |key| key.as_bytes()));
        drop(key);
        let socket = server.socket();
        let set = set_buffers(socket, SOCKET_BYTES).and_then(|()| socket.set_nonblocking(true));
        set.map_err(|e| failed(internal(&format!("Its socket: {e}."))))?;

        // No request without its line.
        let sent = |outcome, reason: Option<&str>| {
            log(&LogEvent::ModelUsed {
                time: Timestamp::now(),
                server: self.connector.server().name().to_owned(),
                path: path.to_owned(),
                outcome,
                body_bytes: checked.length as u64,
                reason: reason.map(str::to_owned),
                place: None,
            })
        };
        if !sent(ModelOutcome::Sent, None) {
            return Ok(());
        }
        let early = send(&mut server, yard, &head.0, &checked.body, self.times.send);
        drop(head);
        drop(checked.body);
        drop(place);
        let passed = early.map_err(Broken::before).and_then(|early| {
            let mut from = Answer {
                server: &mut server,
                yard,
                early,
                first: Instant::now() + self.times.first_byte,
                next: self.times.next_byte,
                before: Some(Vec::new()),
                broken: None,
            };
            let passed = pass_answer(&mut from, &mut &*yard, &masks, "POST");
            let begun = passed.is_ok();
            let why = match (from.broken, passed) {
                (_, Ok(Passed::YardGone)) => Some(Why::AgentGone),
                (Some(why), _) => Some(why),
                (None, Ok(Passed::Whole)) => None,
                (None, Ok(Passed::Cut) | Err(KeyRefusal::Sent)) => Some(Why::ServerEnded),
                (None, Err(KeyRefusal::Redirect)) => Some(Why::Redirect),
                (None, Err(_)) => Some(Why::Answer),
            };
            why.map_or(Ok(()), |why| Err(Broken { why, begun }))
        });
        if let Err(Broken { why, begun }) = passed {
            let logged = sent(ModelOutcome::BrokenOff, Some(why.as_str()));
            if logged && !begun {
                say(yard, why.status(), why.as_str(), why.sentence());
            }
        }
        Ok(())
    }

    /// All that the server hears beside the new text. Nothing in it is from the agent.
    fn head(&self, checked: &Checked, key: Option<&[u8]>) -> Vec<u8> {
        let mut head = format!(
            "{}\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n",
            checked.pair.line,
            self.connector.server().address(),
            checked.length
        )
        .into_bytes();
        // Enough for the key too, so that no copy of it stays behind when the text grows.
        head.reserve_exact(key.map_or(0, <[u8]>::len) + 64);
        if let Some(key) = key {
            head.extend_from_slice(b"Authorization: Bearer ");
            head.extend_from_slice(key);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"\r\n");
        head
    }
}

/// Checks the body in a thread with a stack for it. Its memory is given back with the thread.
fn in_depth(request: Request) -> Result<Checked, Refused> {
    let none = || Refused::from(Code::NoMemory);
    thread::scope(|scope| {
        let check = thread::Builder::new()
            .stack_size(CHECK_STACK)
            .spawn_scoped(scope, || request.check())
            .map_err(|_| none())?;
        check.join().unwrap_or_else(|_| Err(none()))
    })
}

fn path_of(pair: &Pair) -> &'static str {
    pair.line.split(' ').nth(1).unwrap_or_default()
}

/// The owner's names as both kinds of server list them.
fn models(names: &[String]) -> serde_json::Value {
    let one = |name: &String| {
        serde_json::json!({
            "id": name, "object": "model", "created": 0, "owned_by": "owner",
            "type": "model", "display_name": name, "created_at": "1970-01-01T00:00:00Z",
        })
    };
    serde_json::json!({
        "object": "list",
        "data": names.iter().map(one).collect::<Vec<_>>(),
        "has_more": false,
        "first_id": names.first(),
        "last_id": names.last(),
    })
}

// ---------------------------------------------------------------------------
// Places
// ---------------------------------------------------------------------------

/// One of the open connections, until it is dropped.
struct Connection {
    service: Arc<Service>,
    /// How many there were before.
    before: usize,
}

impl Connection {
    fn new(service: &Arc<Service>) -> Self {
        Self {
            service: Arc::clone(service),
            before: service.connections.fetch_add(1, Ordering::SeqCst),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.service.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The places and the memory for requests that are read, checked or sent.
struct Store {
    size: usize,
    taken: Mutex<Taken>,
    changed: Condvar,
}

#[derive(Default)]
struct Taken {
    places: usize,
    bytes: usize,
    /// Those that wait. Only the first one may take something, so that small requests do not pass a
    /// large one again and again.
    queue: VecDeque<u64>,
    next: u64,
}

struct Place<'a> {
    store: &'a Store,
    bytes: usize,
}

impl Store {
    fn new(size: usize) -> Self {
        Self {
            size,
            taken: Mutex::default(),
            changed: Condvar::new(),
        }
    }

    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits for a place with this memory, but not for ever.
    fn take(&self, bytes: usize, time: Duration) -> Option<Place<'_>> {
        let mut taken = self.taken();
        let ticket = taken.next;
        taken.next += 1;
        taken.queue.push_back(ticket);
        let must_wait = |taken: &mut Taken| {
            taken.queue.front() != Some(&ticket)
                || taken.places == WORKING
                || taken.bytes + bytes > self.size
        };
        let waited = self.changed.wait_timeout_while(taken, time, must_wait);
        let (mut taken, waited) = waited.unwrap_or_else(|e| e.into_inner());
        taken.queue.retain(|waiting| *waiting != ticket);
        // The next one may fit too, or it is the first one now.
        self.changed.notify_all();
        if waited.timed_out() {
            return None;
        }
        taken.places += 1;
        taken.bytes += bytes;
        Some(Place { store: self, bytes })
    }
}

impl Place<'_> {
    /// Gives back all but `bytes`.
    fn shrink(&mut self, bytes: usize) {
        let rest = self.bytes.saturating_sub(bytes);
        self.bytes -= rest;
        self.store.taken().bytes -= rest;
        self.store.changed.notify_all();
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut taken = self.store.taken();
        taken.places -= 1;
        taken.bytes -= self.bytes;
        self.store.changed.notify_all();
    }
}

// ---------------------------------------------------------------------------
// The two connections
// ---------------------------------------------------------------------------

/// Waits until one of `files` is ready, at most until `until`. `false` if none was, and always once
/// that moment is over: a server that sends something without end must not hold us longer.
fn ready(files: &mut [libc::pollfd], until: Instant) -> io::Result<bool> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        // Rounded up, so that it does not turn round and round in the last millisecond.
        let left = left.as_micros().div_ceil(1000) as libc::c_int;
        // SAFETY: `files` are valid entries, and their number is given.
        let ready = unsafe { libc::poll(files.as_mut_ptr(), files.len() as libc::nfds_t, left) };
        match ready {
            0 => return Ok(false),
            1.. => return Ok(true),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

fn waiting(file: &impl AsFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: file.as_fd().as_raw_fd(),
        events,
        revents: 0,
    }
}

/// The agent's side, from which the request comes.
struct Yard<'a>(&'a UnixStream);

impl Source for Yard<'_> {
    fn read(&mut self, into: &mut [u8], until: Instant) -> io::Result<usize> {
        loop {
            if !ready(&mut [waiting(self.0, libc::POLLIN)], until)? {
                return Err(ErrorKind::TimedOut.into());
            }
            match self.0.read(into) {
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
                read => return read,
            }
        }
    }

    fn more(&mut self) -> io::Result<bool> {
        let (mut byte, how) = ([0u8; 1], libc::MSG_PEEK | libc::MSG_DONTWAIT);
        loop {
            // SAFETY: the socket is open, and `byte` has room for the one byte that is asked for.
            let size = unsafe { libc::recv(self.0.as_raw_fd(), byte.as_mut_ptr().cast(), 1, how) };
            if size >= 0 {
                return Ok(size > 0);
            }
            match io::Error::last_os_error() {
                e if e.kind() == ErrorKind::Interrupted => {}
                e if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                e => return Err(e),
            }
        }
    }
}

/// Waits for the server, and notices when the agent is gone: then nobody wants the answer, and the
/// server must not go on with it.
fn wait(
    server: &TcpStream,
    events: libc::c_short,
    yard: &UnixStream,
    until: Instant,
) -> Result<libc::c_short, Why> {
    let mut files = [waiting(server, events), waiting(yard, libc::POLLRDHUP)];
    match ready(&mut files, until) {
        Ok(true) if files[1].revents != 0 => Err(Why::AgentGone),
        Ok(true) => Ok(files[0].revents),
        Ok(false) => Err(Why::ServerSilent),
        Err(_) => Err(Why::ServerEnded),
    }
}

/// Sends the head and the body. A server may answer before it has read everything: then this stops
/// and gives the beginning of that answer. `100 Continue` and the like are no answer yet, also when
/// nobody asked for them, and no progress either: only what the server takes is that. What came of
/// them is given back too, for [`pass_answer`] to judge.
fn send(
    server: &mut ModelTlsStream,
    yard: &UnixStream,
    head: &[u8],
    body: &File,
    time: Duration,
) -> Result<Vec<u8>, Why> {
    let mut from = head.chain(body);
    let mut piece = KeyBytes(vec![0; PIECE]);
    let (mut at, mut end, mut last) = (0, 0, false);
    let (mut early, mut more) = (Vec::new(), vec![0; PIECE]);
    let mut until = Instant::now() + time;
    loop {
        if at == end && !last {
            (at, end) = (0, from.read(&mut piece.0).map_err(|_| Why::NoMemory)?);
            last = end == 0;
        }
        let sent = server.write_now(&piece.0[at..end]);
        // It may have answered before it has closed the connection.
        let ended = sent.is_err();
        if let Ok((taken, gone)) = sent {
            at += taken;
            if gone > 0 {
                until = Instant::now() + time;
            }
            if !server.unsent() {
                match last {
                    true => return Ok(early),
                    false => continue,
                }
            }
        }
        match server.read_now(&mut more) {
            Ok(size) if size > 0 => {
                early.extend_from_slice(&more[..size]);
                if answered(&early) {
                    return Ok(early);
                }
                // More of it can be here already, and not in the socket.
                continue;
            }
            Err(e)
                if !ended && matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
            }
            _ => return Err(Why::ServerEnded),
        }
        let events = libc::POLLIN | libc::POLLOUT;
        wait(server.socket(), events, yard, until)?;
    }
}

/// The answer as it comes.
struct Answer<'a> {
    server: &'a mut ModelTlsStream,
    yard: &'a UnixStream,
    early: Vec<u8>,
    /// Until when the answer has to begin.
    first: Instant,
    /// How long each part after that may take.
    next: Duration,
    /// What came before the answer has begun. `100 Continue` and the like do not begin it.
    before: Option<Vec<u8>>,
    broken: Option<Why>,
}

impl Read for Answer<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let size = self.part(into)?;
        if let Some(before) = &mut self.before {
            before.extend_from_slice(&into[..size]);
            if answered(before) {
                self.before = None;
            }
        }
        Ok(size)
    }
}

impl Answer<'_> {
    fn part(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let until = match self.before {
            Some(_) => self.first,
            None => Instant::now() + self.next,
        };
        if !self.early.is_empty() {
            let size = into.len().min(self.early.len());
            into[..size].copy_from_slice(&self.early[..size]);
            self.early.drain(..size);
            return Ok(size);
        }
        let why = loop {
            match self.server.read_now(into) {
                Ok(size) => return Ok(size),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break Why::ServerEnded,
            }
            if let Err(why) = wait(self.server.socket(), libc::POLLIN, self.yard, until) {
                break why;
            }
        };
        self.broken = Some(why);
        Err(ErrorKind::ConnectionAborted.into())
    }
}

// ---------------------------------------------------------------------------
// What the agent and the log hear
// ---------------------------------------------------------------------------

/// The reason stands in the owner's log. The agent hears no more than this.
const KEY_NOT_USED: &str = "Sandyard could not use the saved settings or the saved key of the \
                            model server, so it has not sent this request.";

/// Why nothing was sent.
enum End {
    /// With the path of its line, or `-` if it is none of ours.
    Refused(&'static str, Refused),
    Busy,
    /// There is no connection to the server, for the request with this path.
    Server(&'static str, Refusal),
    /// The connection is there, but not the owner's key for it.
    Key(&'static str, Refusal),
}

impl From<Refused> for End {
    fn from(refused: Refused) -> Self {
        Self::Refused("-", refused)
    }
}

/// Why there is no whole answer to a request that was sent, or partly sent.
struct Broken {
    why: Why,
    /// The agent has a part of the answer already.
    begun: bool,
}

impl Broken {
    fn before(why: Why) -> Self {
        Self { why, begun: false }
    }
}

#[derive(Clone, Copy, Debug)]
enum Why {
    AgentGone,
    ServerSilent,
    ServerEnded,
    Redirect,
    Answer,
    NoMemory,
}

impl Why {
    fn as_str(self) -> &'static str {
        match self {
            Self::AgentGone => "agent-gone",
            Self::ServerSilent => "server-silent",
            Self::ServerEnded => "server-ended",
            Self::Redirect => "answer-redirect",
            Self::Answer => "answer-not-understood",
            Self::NoMemory => "no-memory",
        }
    }

    fn status(self) -> &'static str {
        match self {
            Self::ServerSilent => "504 Gateway Timeout",
            _ => "502 Bad Gateway",
        }
    }

    fn sentence(self) -> &'static str {
        match self {
            Self::AgentGone => "The agent has closed the connection.",
            Self::ServerSilent => "The model server has not answered in time.",
            Self::ServerEnded => "The model server has closed the connection before its answer.",
            Self::Redirect => {
                "The model server asked Sandyard to send the request to another address. Sandyard \
                 did not follow the redirect."
            }
            Self::Answer => "Sandyard does not understand the answer of the model server.",
            Self::NoMemory => "There was no memory for this request.",
        }
    }
}

impl End {
    /// Writes the line and then the answer. Without its line the agent gets no answer.
    fn tell(
        self,
        service: &Service,
        yard: &UnixStream,
        log: &dyn Fn(&LogEvent) -> bool,
        busy: &dyn Fn(),
    ) {
        let refused = |path: &str, reason: &str, place: Option<String>| {
            log(&LogEvent::ModelUsed {
                time: Timestamp::now(),
                server: service.connector.server().name().to_owned(),
                path: path.to_owned(),
                outcome: ModelOutcome::Refused,
                body_bytes: 0,
                reason: Some(reason.to_owned()),
                place,
            })
        };
        let not_sent = |path: &str, refusal: Refusal, sentence: &str| {
            let logged = refused(path, &refusal.code, None);
            if logged {
                say(yard, "502 Bad Gateway", &refusal.code, sentence);
            }
            logged
        };
        let logged = match self {
            Self::Busy => {
                busy();
                say_busy(yard);
                true
            }
            Self::Server(path, refusal) => {
                not_sent(path, refusal, "There is no connection to the model server.")
            }
            Self::Key(path, refusal) => not_sent(path, refusal, KEY_NOT_USED),
            Self::Refused(path, why) => {
                let place = place_of(&why);
                let logged = refused(path, why.code.as_str(), place.clone());
                if logged {
                    let sentence = sentence(&why, &service.allowed.limits, place.as_deref());
                    say(yard, status(why.code), why.code.as_str(), &sentence);
                }
                logged
            }
        };
        if logged {
            drain(yard, DRAINED, REFUSED_TIME);
        }
    }
}

/// The place in our table, never a word of the agent.
fn place_of(refused: &Refused) -> Option<String> {
    let place = refused.place;
    match (place.shape, place.field) {
        ("", _) => None,
        (shape, "") => Some(shape.to_owned()),
        (shape, field) => Some(format!("{shape}: {field}")),
    }
}

/// The two agents try a request again after 503, and not after 400 or 413.
fn status(code: Code) -> &'static str {
    match code {
        Code::TooLarge => "413 Content Too Large",
        Code::NoMemory => "503 Service Unavailable",
        _ => "400 Bad Request",
    }
}

fn sentence(refused: &Refused, limits: &Limits, place: Option<&str>) -> String {
    let what = match refused.code {
        Code::Line => {
            return "Only POST /v1/messages?beta=true and POST /v1/responses lead to the model \
                    server, as far as this yard may use them, and GET /v1/models names its models. \
                    /v1/chat/completions is closed."
                .into();
        }
        Code::TooLarge => {
            let hint = match refused.pictures {
                true => {
                    "Most of the part that Sandyard checked are pictures and PDFs, so a session \
                     without them may help."
                }
                false => "A shorter or a new session helps.",
            };
            return format!(
                "The request is too large. In this yard it may have at most {} bytes. {hint}",
                limits.bytes
            );
        }
        Code::Longer => format!(
            "While Sandyard wrote it anew, the new text got over {GROWTH} bytes longer than what \
             was parsed so far. Numbers like 1e15 do that."
        ),
        Code::TooManyParts => format!("It has more than {} parts.", limits.parts),
        Code::TooDeep => format!("It is more than {} levels deep.", limits.levels),
        Code::TooManyNames => format!("An object in it has over {} fields.", limits.names),
        Code::TooSlow => format!("It took more than {} s.", limits.time.as_secs()),
        Code::OtherModel => "This yard may not use this model. GET /v1/models names those that it \
                             may use."
            .into(),
        Code::CutOff => "The request holds an incomplete tool call, for example after an earlier \
                         answer was cut off by a limit of the model server. If the agent keeps \
                         sending that call, this session cannot go on; start a new session."
            .into(),
        Code::UnknownField => "It has a field that Sandyard does not know.".into(),
        _ => "It is not as Sandyard expects it.".into(),
    };
    let place = place.map(|place| format!(" Place: {place}."));
    format!(
        "Sandyard has not sent this request to the model server. {what}{}",
        place.unwrap_or_default()
    )
}

/// An answer of ours, in the form in which both kinds of server tell an error.
fn say(yard: &UnixStream, status: &str, code: &str, sentence: &str) {
    let kind = match status.as_bytes()[..3] {
        [b'4', b'1', b'3'] => "request_too_large",
        [b'4', ..] => "invalid_request_error",
        _ => "api_error",
    };
    let message = format!("sandyard: {code}: {sentence}");
    let error = serde_json::json!({"type": kind, "message": message});
    let body = serde_json::json!({"type": "error", "error": error});
    answer(yard, status, "", &body);
}

/// Both agents try again by themselves after this answer.
fn say_busy(yard: &UnixStream) {
    let code = "busy";
    let message = format!("sandyard: {code}: Too many requests at the same time. Try it again.");
    let error = serde_json::json!({"type": "api_error", "message": message});
    let body = serde_json::json!({"type": "error", "error": error});
    answer(yard, "503 Service Unavailable", "Retry-After: 1\r\n", &body);
}

fn answer(mut yard: &UnixStream, status: &str, more: &str, body: &serde_json::Value) {
    let body = body.to_string();
    let _ = write!(
        yard,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{more}\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

fn internal(message: &str) -> Refusal {
    Refusal::new(
        RefusalKind::InternalError,
        format!("The model route cannot start. {message}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_its_time_nothing_is_ready_any_more() {
        let (yard, mut other) = UnixStream::pair().unwrap();
        other.write_all(b"x").unwrap();
        let now = Instant::now();
        assert!(!ready(&mut [waiting(&yard, libc::POLLIN)], now).unwrap());
        // The control: before that the same byte is noticed.
        let later = now + Duration::from_secs(60);
        assert!(ready(&mut [waiting(&yard, libc::POLLIN)], later).unwrap());
    }

    #[test]
    fn a_request_that_is_too_large_hears_the_exact_limit() {
        // Rounded, this limit would look like 2 MiB, and a request of 2 MiB is refused.
        let store = store(128 * 1024 * 1024) as usize - FIXED_BYTES;
        let limits = Limits::for_store(store).unwrap();
        for pictures in [false, true] {
            let refused = Refused {
                pictures,
                ..Code::TooLarge.into()
            };
            let said = sentence(&refused, &limits, None);
            assert!(said.contains(" at most 2094848 bytes. "), "{said}");
            assert_eq!(
                said.contains("Most of the part that Sandyard checked"),
                pictures
            );
        }
    }

    /// The memory test cannot show each mistake here, because a request seldom takes all that is set
    /// aside for it.
    #[test]
    fn places_and_memory_are_given_out_in_order_and_never_twice() {
        let (long, short) = (Duration::from_secs(60), Duration::from_millis(50));
        let store = &Store::new(10);
        let mut first = store.take(6, long).unwrap();
        assert!(store.take(5, short).is_none());
        // The control: this much is left.
        drop(store.take(4, short).unwrap());

        // A small one does not pass a large one that came before it.
        let order = &Mutex::new(Vec::new());
        thread::scope(|scope| {
            let ask = |bytes| {
                let waiting = store.taken().queue.len();
                scope.spawn(move || {
                    let place = store.take(bytes, long).unwrap();
                    order.lock().unwrap().push(bytes);
                    thread::sleep(short);
                    drop(place);
                });
                while store.taken().queue.len() == waiting {
                    thread::yield_now();
                }
            };
            ask(8);
            ask(3);
            thread::sleep(short);
            assert!(order.lock().unwrap().is_empty());
            first.shrink(2);
        });
        assert_eq!(*order.lock().unwrap(), [8, 3]);
        drop(first);

        // The places have a limit too, and at the end all is free.
        let places: Vec<_> = (0..WORKING)
            .map(|_| store.take(1, short).unwrap())
            .collect();
        assert!(store.take(1, short).is_none());
        drop(places);
        let taken = store.taken();
        assert_eq!((taken.places, taken.bytes, taken.queue.len()), (0, 0, 0));
    }
}
