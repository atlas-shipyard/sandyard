//! The filter: the only way out of a yard.
//!
//! It runs outside the yard as a process of its own and has no secrets. Every connection
//! goes through the same steps, and their order is part of the protection
//! ([`Filter::steps`]):
//!
//! 1. read one `CONNECT name:port` request,
//! 2. check the name,
//! 3. check the list, so that only a listed name is ever looked up,
//! 4. look the name up once and check every address,
//! 5. answer 200 and, on port 443, read the first bytes, which must begin TLS,
//! 6. check the chosen address again and connect to it.
//!
//! On other ports the server may speak first, so the filter connects before it has read
//! from the yard, and holds the first bytes back until they cannot be plain HTTP any more.
//!
//! **Memory.** One connection needs two buffers of [`BUFFER`] bytes, at most [`MAX_HELD`]
//! bytes that are held back, and what the kernel queues. All of it counts as the yard's.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, sink};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream, unix::pipe};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::address::{
    LOOKUP_LIMIT, check_looked_up, host_own_addresses, lookup_host_blocking, recheck_before_connect,
};
use crate::doorway::{accept_doorway, receive_and_verify_doorway};
use crate::rules::{is_listed, validate_server_target};
use crate::types::{
    ConnectionDecision, EventSource, FilterRoleArgs, FilterSpec, FirstBytesVerdict, LogEvent,
    Refusal, RefusalKind, SandyardResult, Timestamp,
};

/// Connections at the same moment. The next one gets 503 at once.
pub const MAX_CONNECTIONS: usize = 256;
/// Longest request. It must be complete within `request_timeout_ms`, at most [`REQUEST_TIME`].
pub const MAX_REQUEST: usize = 8 * 1024;
pub const REQUEST_TIME: Duration = Duration::from_secs(5);
/// Lookups at the same moment. Each needs one thread, and the yard's limit counts threads.
const MAX_LOOKUPS: usize = 16;
/// Most bytes held back until it is clear what they are.
pub const MAX_HELD: usize = 16 * 1024;
/// On port 443, counted from the 200. On other ports, from the first byte that is held back.
pub const FIRST_BYTES_TIME: Duration = Duration::from_secs(10);
/// For one address, and for all addresses of a name together.
const CONNECT_TIME: Duration = Duration::from_secs(5);
const CONNECT_TIME_ALL: Duration = Duration::from_secs(15);
/// After a minute without traffic the kernel asks the server every 30 seconds whether it is
/// still there. A home router then keeps a connection that waits for hours.
const KEEPALIVE: [(libc::c_int, libc::c_int); 2] =
    [(libc::TCP_KEEPIDLE, 60), (libc::TCP_KEEPINTVL, 30)];
/// One buffer for each direction of a connection.
pub const BUFFER: usize = 16 * 1024;
/// Events that wait for a slow reader. See [`Report`].
const EVENT_QUEUE: usize = 1024;
/// How long an ordered stop waits for the reader of the events.
const FLUSH_TIME: Duration = Duration::from_secs(1);
const STOP_TIME: Duration = Duration::from_secs(3);
const READY_TIME: Duration = Duration::from_secs(10);
const MAX_SPEC: u64 = 1024 * 1024;

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const READY: &str = "ready\n";
const STOP: u8 = b's';

// ---------------------------------------------------------------------------
// The supervisor's side
// ---------------------------------------------------------------------------

/// Handle to a running filter child process managed by `src/supervisor.rs`.
///
/// The filter ends when this handle is dropped.
#[derive(Debug)]
pub struct FilterHandle {
    child: Child,
    pidfd: OwnedFd,
    /// The filter's standard output. The filter ends at once when this side is closed.
    control: StdUnixStream,
}

impl FilterHandle {
    /// OS process ID of the filter process.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// `pidfd_open` descriptor the supervisor watches with `poll(2)` alongside bubblewrap.
    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    /// Waits for the filter to verify the doorway socket and signal "ready". Call it once.
    pub fn wait_ready(&mut self) -> SandyardResult<()> {
        let mut line = String::new();
        self.control
            .set_read_timeout(Some(READY_TIME))
            .and_then(|()| {
                BufReader::new((&self.control).take(MAX_REQUEST as u64)).read_line(&mut line)
            })
            .map_err(|e| internal("The filter did not become ready", e))?;
        if line == READY {
            return Ok(());
        }
        Err(serde_json::from_str(&line)
            .unwrap_or_else(|_| internal("The filter ended before it was ready", line)))
    }

    /// Non-blocking status check.
    pub fn try_wait(&mut self) -> SandyardResult<Option<ExitStatus>> {
        let status = self.child.try_wait();
        status.map_err(|e| internal("Cannot read the state of the filter", e))
    }

    /// Waits for the filter process to exit.
    pub fn wait(&mut self) -> SandyardResult<ExitStatus> {
        let status = self.child.wait();
        status.map_err(|e| internal("Cannot wait for the filter", e))
    }

    /// Stops the filter process cleanly, escalating to `SIGKILL` if required.
    ///
    /// A clean stop closes all connections and still writes an event for the end of each.
    /// The filter waits only [`FLUSH_TIME`] for their reader, and this call blocks meanwhile.
    /// So read the events at the same time, on another thread, until their pipe ends. Or the
    /// last ones are lost.
    pub fn stop(&mut self) -> SandyardResult<()> {
        let _ = self.control.write_all(&[STOP]);
        let deadline = std::time::Instant::now() + STOP_TIME;
        while self.try_wait()?.is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = self.child.kill();
                self.wait()?;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
}

impl Drop for FilterHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawns the `internal-filter` process for one yard.
///
/// `handoff_fd` is the filter's end of the private pair to the wall helper, and `event_fd` the
/// writing end of a pipe that receives one [`LogEvent`] as JSON on each line. The kernel kills
/// the filter when the calling **thread** ends, so call this from a thread that lives as long
/// as the run.
pub fn spawn_filter(
    spec: &FilterSpec,
    handoff_fd: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<FilterHandle> {
    spawn_filter_program(Path::new("/proc/self/exe"), spec, handoff_fd, event_fd)
}

/// [`spawn_filter`] with another program file. A test is not the Sandyard program itself.
#[doc(hidden)]
pub fn spawn_filter_program(
    program: &Path,
    spec: &FilterSpec,
    handoff_fd: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<FilterHandle> {
    let failed = |e: io::Error| internal("The filter could not be started", e);
    let json = serde_json::to_vec(spec).map_err(|e| failed(e.into()))?;
    let (spec_end, mut spec_writer) = io::pipe().map_err(failed)?;
    let (control, filter_end) = StdUnixStream::pair().map_err(failed)?;
    let given = [handoff_fd.as_raw_fd(), event_fd.as_raw_fd()];
    let mut command = Command::new(program);
    command
        .args(["internal-filter", "--spec", "/dev/stdin"])
        .args(["--handoff-fd", &given[0].to_string()])
        .args(["--event-fd", &given[1].to_string()])
        .env_clear()
        // The command line wants this variable from every start. The filter has no home.
        .env("HOME", "/nonexistent")
        // Nothing but the listed name is looked up, also when it is not found.
        .env("LOCALDOMAIN", "")
        // A silent name server must not hold the few places for lookups for long.
        .env("RES_OPTIONS", "timeout:2 attempts:2")
        .current_dir("/")
        .stdin(spec_end)
        .stdout(OwnedFd::from(filter_end))
        .stderr(Stdio::null());
    // SAFETY: between fork and exec the closure only makes two kinds of system call, both
    // async-signal-safe, on numbers copied before the fork. `handoff_fd` and `event_fd` are
    // open until `spawn` has returned.
    unsafe {
        command.pre_exec(move || {
            let all = libc::CLOSE_RANGE_CLOEXEC as libc::c_int;
            check(libc::close_range(3, libc::c_uint::MAX, all))?;
            for fd in given {
                check(libc::fcntl(fd, libc::F_SETFD, 0))?;
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(failed)?;
    // Closes this process's copies of everything that the filter now owns.
    drop((command, handoff_fd, event_fd));
    // SAFETY: the child is not waited for yet, so its number cannot belong to another process.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as RawFd;
    let opened = check(pidfd).and_then(|()| spec_writer.write_all(&json));
    if let Err(e) = opened {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed(e));
    }
    Ok(FilterHandle {
        child,
        // SAFETY: the call above returned this new descriptor, and nothing else owns it.
        pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) },
        control,
    })
}

// ---------------------------------------------------------------------------
// The filter process
// ---------------------------------------------------------------------------

/// Entry point for the hidden `internal-filter` role.
///
/// Standard output is the private connection to the supervisor: the filter writes `ready`
/// or a refusal, and ends when the other side is closed.
pub fn run_filter_role(args: &FilterRoleArgs) -> SandyardResult<()> {
    let failed = |e: io::Error| internal("The filter could not start", e);
    // SAFETY: both options take plain numbers and no pointer.
    unsafe {
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)).map_err(failed)?;
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL)).map_err(failed)?;
    }
    // A parent that died before this point has closed its side, and the first read says so.
    let mut control: StdUnixStream = (io::stdout().as_fd().try_clone_to_owned())
        .map_err(failed)?
        .into();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    runtime.block_on(async {
        let ready = prepare(args);
        let line = match &ready {
            Ok(_) => READY.to_owned(),
            Err(refusal) => serde_json::to_string(refusal).unwrap_or_default() + "\n",
        };
        let told = control.write_all(line.as_bytes());
        let (filter, listener, events, handoff) = ready?;
        // The supervisor hears it first, and the helper starts the yard only after that.
        told.and_then(|()| accept_doorway(handoff))
            .and_then(|()| control.set_nonblocking(true))
            .and_then(|()| UnixStream::from_std(control))
            .map(|control| filter.run(listener, events, control))
            .map_err(failed)?
            .await
    })
}

fn prepare(
    args: &FilterRoleArgs,
) -> SandyardResult<(Filter, TcpListener, pipe::Sender, StdUnixStream)> {
    let failed = |e: io::Error| internal("The filter could not start", e);
    let mut json = Vec::new();
    std::fs::File::open(&args.spec_path)
        .and_then(|file| file.take(MAX_SPEC).read_to_end(&mut json))
        .map_err(failed)?;
    let spec: FilterSpec = serde_json::from_slice(&json).map_err(|e| failed(e.into()))?;
    let handoff = StdUnixStream::from(take_fd(args.handoff_fd)?);
    let listener = receive_and_verify_doorway(&handoff, spec.helper_pid)?;
    let listener = (listener.set_nonblocking(true))
        .and_then(|()| TcpListener::from_std(listener))
        .map_err(failed)?;
    let events = pipe::Sender::from_owned_fd(take_fd(args.event_fd)?).map_err(failed)?;
    // Without this computer's own addresses the yard must not start.
    host_own_addresses(&spec.extra_own_addresses)?;
    let filter = Filter {
        request_time: Duration::from_millis(spec.request_timeout_ms).min(REQUEST_TIME),
        lookup_time: Duration::from_millis(spec.dns_timeout_ms).min(LOOKUP_LIMIT),
        lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        in_flight: Arc::new(Mutex::new(HashMap::new())),
        spec,
    };
    Ok((filter, listener, events, handoff))
}

fn take_fd(fd: RawFd) -> SandyardResult<OwnedFd> {
    // SAFETY: `F_GETFD` only asks whether the number is open.
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(internal("The filter was not given this open file", fd));
    }
    // SAFETY: the number is open. It was passed to this process for this one use, and each
    // of the two numbers is taken once, before anything else could own it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

type LookupKey = (String, u16);
type LookupWaiters = Vec<oneshot::Sender<SandyardResult<Vec<IpAddr>>>>;

struct Filter {
    spec: FilterSpec,
    request_time: Duration,
    lookup_time: Duration,
    lookups: Arc<Semaphore>,
    in_flight: Arc<Mutex<HashMap<LookupKey, LookupWaiters>>>,
}

/// Removes an in-flight lookup entry if its thread ends unexpectedly.
struct ClearInFlight {
    in_flight: Arc<Mutex<HashMap<LookupKey, LookupWaiters>>>,
    key: Option<LookupKey>,
}

impl Drop for ClearInFlight {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }
}

/// Why one of the parts of the filter ended. The first end is the end of the filter.
enum End {
    StopOrdered,
    EventsWritten,
    Broken,
}

/// Why a connection is refused: the status line, if the 200 is not sent yet, and the reason.
struct Stop(&'static str, String);

impl Stop {
    fn closed(rule: impl Into<String>) -> Self {
        Self("", rule.into())
    }
}

impl Filter {
    async fn run(
        self,
        listener: TcpListener,
        events: pipe::Sender,
        mut control: UnixStream,
    ) -> SandyardResult<()> {
        let (queue, waiting) = mpsc::channel(EVENT_QUEUE);
        let mut parts = JoinSet::new();
        parts.spawn(async move {
            match control.read_u8().await {
                Ok(STOP) => End::StopOrdered,
                _ => End::Broken, // The supervisor is gone.
            }
        });
        parts.spawn(write_events(events, waiting));
        let accepting = parts.spawn(Arc::new(self).accept(listener, queue));
        if !matches!(parts.join_next().await, Some(Ok(End::StopOrdered))) {
            // Returning ends the process, and with it every connection.
            return Err(internal("The filter ended", "the supervisor is gone"));
        }
        accepting.abort();
        let _ = timeout(FLUSH_TIME, async {
            while !matches!(
                parts.join_next().await,
                None | Some(Ok(End::EventsWritten | End::Broken))
            ) {}
        })
        .await;
        Ok(())
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, events: mpsc::Sender<LogEvent>) -> End {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut running = JoinSet::new();
        loop {
            while running.try_join_next().is_some() {}
            // Nothing is accepted before there is room for its events.
            let decision = events.clone().reserve_owned().await;
            let (Ok(decision), Ok(end)) = (decision, events.clone().reserve_owned().await) else {
                return End::Broken;
            };
            let Ok((yard, _)) = listener.accept().await else {
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            let mut report = Report::new(decision, end);
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                report.refused("too-many-connections");
                if let Ok(mut yard) = yard.into_std() {
                    let _ = yard.write(b"HTTP/1.1 503 Service Unavailable\r\n\r\n");
                }
                continue;
            };
            running.spawn(self.clone().connection(yard, report, slot));
        }
    }

    async fn connection(
        self: Arc<Self>,
        mut yard: TcpStream,
        mut report: Report,
        _slot: OwnedSemaphorePermit,
    ) {
        let (server, held) = match self.steps(&mut yard, &mut report).await {
            Ok(passed) => passed,
            Err(Stop(status, rule)) => {
                report.refused(&rule);
                if !status.is_empty() {
                    let body = format!("sandyard: refused: {rule}\n");
                    let size = body.len();
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}"
                    );
                    let _ = yard.write_all(answer.as_bytes()).await;
                }
                // Closing with unread bytes would throw the answer away.
                let _ = yard.shutdown().await;
                let mut rest = yard.take(MAX_HELD as u64);
                let _ = timeout(Duration::from_secs(1), copy(&mut rest, &mut sink())).await;
                return;
            }
        };
        report.allowed();
        match tunnel(yard, server, held, &report).await {
            Ok(()) => report.ended("closed"),
            Err(Stop(_, rule)) if rule == LOST => report.ended(LOST),
            Err(Stop(_, rule)) => report.refused(&rule),
        }
    }

    /// The six steps. Returns the server and, on port 443, the first bytes for it.
    async fn steps(
        &self,
        yard: &mut TcpStream,
        report: &mut Report,
    ) -> Result<(TcpStream, Option<Vec<u8>>), Stop> {
        let refused = |r: Refusal| Stop("403 Forbidden", r.code);

        // 1. Read the request.
        let raw = timeout(self.request_time, read_request(yard))
            .await
            .map_err(|_| Stop("408 Request Timeout", "request-timeout".to_owned()))?
            .map_err(|_| Stop::closed(LOST))?;
        let (name, port) =
            parse_request(&raw).map_err(|r| Stop("400 Bad Request", r.code.clone()))?;
        report.target(&name, port);

        // 2. Check the name.
        let host = check_name(&name).map_err(refused)?;
        report.target(&host, port);

        // 3. Check the list.
        if port == 80 {
            return Err(Stop("403 Forbidden", PLAIN_HTTP.to_owned()));
        }
        if !is_listed(&self.spec.allowed_servers, &host, port) {
            return Err(Stop("403 Forbidden", "not-on-list".to_owned()));
        }

        // 4. Look up once, and check every address.
        let addresses = self.look_up(&host, port).await.map_err(refused)?;

        // 5. Answer, and on port 443 read the first bytes.
        let answered = yard.write_all(ESTABLISHED).await;
        answered.map_err(|_| Stop::closed(LOST))?;
        let held = match port {
            443 => Some(first_bytes(yard, port).await?),
            _ => None,
        };

        // 6. Connect to a checked address.
        let reached = timeout(CONNECT_TIME_ALL, self.connect(&addresses, report)).await;
        let server = reached.unwrap_or_else(|_| Err(Stop::closed("connect-timeout")))?;
        let _ = (yard.set_nodelay(true), server.set_nodelay(true));
        Ok((server, held))
    }

    async fn look_up(&self, host: &str, port: u16) -> SandyardResult<Vec<SocketAddr>> {
        let failed = |code: &str| Refusal::with_code(RefusalKind::NetworkBlocked, code, "");
        let key = (host.to_owned(), port);
        let limit = self.lookup_time;
        let deadline = Instant::now() + limit;

        // If a lookup for this name and port is already running, wait for its
        // answer without taking one of the sixteen lookup places or a thread.
        let mut answered = {
            let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(waiters) = map.get_mut(&key) {
                waiters.retain(|tx| !tx.is_closed());
                let (tx, rx) = oneshot::channel();
                waiters.push(tx);
                Some(rx)
            } else {
                None
            }
        };

        if answered.is_none() {
            let place = timeout_at(deadline, self.lookups.clone().acquire_owned()).await;
            let Ok(Ok(place)) = place else {
                return Err(failed("lookup-timeout"));
            };
            let (tx, rx) = oneshot::channel();
            let start = {
                let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(waiters) = map.get_mut(&key) {
                    waiters.retain(|w| !w.is_closed());
                    waiters.push(tx);
                    false
                } else {
                    map.insert(key.clone(), vec![tx]);
                    true
                }
            };
            if start {
                let in_flight = Arc::clone(&self.in_flight);
                let looked_up = host.to_owned();
                let key_for_thread = key.clone();
                let spawned = thread::Builder::new()
                    .name("filter-lookup".to_owned())
                    .spawn(move || {
                        let mut guard = ClearInFlight {
                            in_flight: Arc::clone(&in_flight),
                            key: Some(key_for_thread.clone()),
                        };
                        let result = lookup_host_blocking(&looked_up, port, limit);
                        let waiters = {
                            let mut map = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                            guard.key = None;
                            map.remove(&key_for_thread).unwrap_or_default()
                        };
                        for waiter in waiters {
                            let _ = waiter.send(result.clone());
                        }
                        // Hold the place until the lookup thread has really ended.
                        drop(place);
                    });
                if spawned.is_err() {
                    self.in_flight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&key);
                    return Err(failed("lookup-failed"));
                }
            } else {
                drop(place);
            }
            answered = Some(rx);
        }

        let ips = match timeout_at(deadline, answered.expect("receiver")).await {
            Ok(Ok(result)) => result?,
            Ok(Err(_)) => return Err(failed("lookup-failed")),
            Err(_) => return Err(failed("lookup-timeout")),
        };
        check_looked_up(host, port, &ips, &self.spec.extra_own_addresses)
    }

    async fn connect(
        &self,
        addresses: &[SocketAddr],
        report: &mut Report,
    ) -> Result<TcpStream, Stop> {
        for address in addresses {
            report.address = Some(address.ip());
            let socket = match address {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            };
            let Ok(socket) = socket.and_then(keep_alive) else {
                continue;
            };
            // Directly before the connection: the first bytes may have taken seconds, and this
            // computer may have this address by now, or be connected to its network.
            recheck_before_connect(*address, &self.spec.extra_own_addresses)
                .map_err(|r| Stop::closed(r.code))?;
            if let Ok(Ok(server)) = timeout(CONNECT_TIME, socket.connect(*address)).await {
                return Ok(server);
            }
        }
        Err(Stop::closed("connect-failed"))
    }
}

fn keep_alive(socket: TcpSocket) -> io::Result<TcpSocket> {
    socket.set_keepalive(true)?;
    for (option, value) in KEEPALIVE {
        let size = size_of_val(&value) as libc::socklen_t;
        // SAFETY: the kernel reads `size` bytes from `value`, which lives here.
        check(unsafe {
            let value = (&raw const value).cast();
            libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, option, value, size)
        })?;
    }
    Ok(socket)
}

/// Passes bytes in both directions until both have ended. The end of one direction is passed
/// on, and the other one goes on. There is no time limit: an agent may wait for hours.
async fn tunnel(
    yard: TcpStream,
    server: TcpStream,
    held: Option<Vec<u8>>,
    report: &Report,
) -> Result<(), Stop> {
    let port = report.port;
    let (mut from_yard, to_yard) = yard.into_split();
    let (from_server, to_server) = server.into_split();
    let (sent, received) = (report.sent.clone(), report.received.clone());
    let mut ways = JoinSet::new();
    ways.spawn(async move {
        let held = match held {
            Some(checked) => checked,
            None => first_bytes(&mut from_yard, port).await?,
        };
        pass(held, from_yard, to_server, &sent).await
    });
    ways.spawn(async move { pass(Vec::new(), from_server, to_yard, &received).await });
    while let Some(way) = ways.join_next().await {
        way.unwrap_or_else(|_| Err(Stop::closed(LOST)))?;
    }
    Ok(())
}

async fn pass(
    first: Vec<u8>,
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    count: &AtomicU64,
) -> Result<(), Stop> {
    let lost = |_| Stop::closed(LOST);
    to.write_all(&first).await.map_err(lost)?;
    count.fetch_add(first.len() as u64, Ordering::Relaxed);
    drop(first);
    let mut buffer = vec![0; BUFFER];
    loop {
        let size = from.read(&mut buffer).await.map_err(lost)?;
        if size == 0 {
            return Ok(()); // Dropping `to` passes the end on.
        }
        to.write_all(&buffer[..size]).await.map_err(lost)?;
        count.fetch_add(size as u64, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// A reserved place in the queue of events.
type Room = mpsc::OwnedPermit<LogEvent>;

/// The events of one connection: one for the decision, and one for the end of a connection
/// that was open, with the reason and the bytes.
///
/// Room for both is reserved before the connection is accepted. So neither can be lost, and
/// neither ever waits. When the reader is slow and [`EVENT_QUEUE`] is full, new connections
/// wait in the kernel's queue, and open ones go on.
struct Report {
    host: String,
    port: u16,
    address: Option<IpAddr>,
    sent: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
    decision: Option<Room>,
    end: Option<Room>,
}

impl Report {
    fn new(decision: Room, end: Room) -> Self {
        Self {
            host: String::new(),
            port: 0,
            address: None,
            sent: Arc::default(),
            received: Arc::default(),
            decision: Some(decision),
            end: Some(end),
        }
    }

    fn target(&mut self, host: &str, port: u16) {
        self.host = host.chars().take(253).collect();
        self.port = port;
    }

    fn allowed(&mut self) {
        let event = self.event(ConnectionDecision::Allowed, "on-list", 1);
        self.decision.take().map(|room| room.send(event));
    }

    /// The connection is refused, also when it was already open.
    fn refused(&mut self, rule: &str) {
        let event = self.event(ConnectionDecision::Blocked, rule, 1);
        self.end.take().map(|room| room.send(event));
        self.decision = None;
    }

    /// An allowed connection ended. The count is 0, because this is no further decision.
    fn ended(&mut self, rule: &str) {
        let event = self.event(ConnectionDecision::Allowed, rule, 0);
        self.end.take().map(|room| room.send(event));
    }

    fn event(&self, decision: ConnectionDecision, rule: &str, count: u64) -> LogEvent {
        LogEvent::Connection {
            time: Timestamp::now(),
            source: EventSource::Filter,
            host: self.host.clone(),
            port: self.port,
            decision,
            rule: rule.to_owned(),
            address: self.address,
            bytes_sent: self.sent.load(Ordering::Relaxed),
            bytes_received: self.received.load(Ordering::Relaxed),
            count,
        }
    }
}

impl Drop for Report {
    /// Reached with room left only when the filter stops during the connection.
    fn drop(&mut self) {
        match (&self.end, &self.decision) {
            (None, _) => (),
            (Some(_), None) => self.ended(STOPPED),
            (Some(_), Some(_)) => self.refused(STOPPED),
        }
    }
}

async fn write_events(mut pipe: pipe::Sender, mut events: mpsc::Receiver<LogEvent>) -> End {
    while let Some(event) = events.recv().await {
        let Ok(mut line) = serde_json::to_vec(&event) else {
            return End::Broken;
        };
        line.push(b'\n');
        if pipe.write_all(&line).await.is_err() {
            return End::Broken; // Nobody reads the events any more.
        }
    }
    End::EventsWritten
}

// ---------------------------------------------------------------------------
// What the filter reads
// ---------------------------------------------------------------------------

const LOST: &str = "connection-lost";
const STOPPED: &str = "filter-stopped";
const PLAIN_HTTP: &str = "plain-http";
const NOT_TLS: &str = "not-tls";

async fn read_request(yard: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(1024);
    // Everything that has arrived is read and checked, also bytes after the empty line.
    while raw.len() <= MAX_REQUEST && !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        if yard.read_buf(&mut raw).await? == 0 {
            break;
        }
    }
    Ok(raw)
}

/// Parses and validates a raw `CONNECT name:port` request (<= 8 KiB, no body, no duplicate Host,
/// no IP literal, normalized hostname).
pub fn inspect_connect_request(raw: &[u8]) -> SandyardResult<(String, u16)> {
    let (name, port) = parse_request(raw)?;
    Ok((check_name(&name)?, port))
}

/// Accepts exactly one spelling of a request, byte for byte, the one that nono sends:
///
/// ```text
/// CONNECT name:port HTTP/1.1
/// Host: name:port
/// ```
///
/// The filter takes the name from the request, writes the only request it knows for that name,
/// and compares. So there is nothing that another program could read differently.
fn parse_request(raw: &[u8]) -> SandyardResult<(String, u16)> {
    let parsed = || {
        if raw.len() > MAX_REQUEST {
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        let target = text.strip_prefix("CONNECT ")?.split(' ').next()?;
        let (name, port) = target.split_once(':')?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
        let number = port.parse::<u16>().ok().filter(|n| *n != 0)?;
        let only = format!("CONNECT {name}:{number} HTTP/1.1\r\nHost: {name}:{number}\r\n\r\n");
        (!name.is_empty() && name.bytes().all(plain) && raw == only.as_bytes())
            .then(|| (name.to_owned(), number))
    };
    parsed().ok_or_else(|| {
        Refusal::with_code(
            RefusalKind::NetworkBlocked,
            "unclear-request",
            "The request is not the one form of CONNECT that the filter accepts.",
        )
    })
}

/// The same check as for a name in the rules, so a name cannot mean two things.
fn check_name(name: &str) -> SandyardResult<String> {
    match validate_server_target(name) {
        Ok(server) => Ok(server.host),
        Err(refusal) => Err(Refusal::with_code(
            RefusalKind::NetworkBlocked,
            "bad-name",
            refusal.message,
        )),
    }
}

/// Reads from the yard until the first bytes are allowed, and returns them.
async fn first_bytes(yard: &mut (impl AsyncRead + Unpin), port: u16) -> Result<Vec<u8>, Stop> {
    let mut held = Vec::with_capacity(2048);
    let mut deadline = (port == 443).then(|| Instant::now() + FIRST_BYTES_TIME);
    loop {
        let mut room = (&mut *yard).take((MAX_HELD - held.len()) as u64);
        let read = room.read_buf(&mut held);
        let size = match deadline {
            Some(at) => timeout_at(at, read)
                .await
                .map_err(|_| Stop::closed("first-bytes-timeout"))?,
            None => read.await,
        }
        .map_err(|_| Stop::closed(LOST))?;
        deadline.get_or_insert_with(|| Instant::now() + FIRST_BYTES_TIME);
        if size == 0 && held.is_empty() && port != 443 {
            return Ok(held); // The yard only listens.
        }
        match check_first_bytes(port, &held).map_err(|r| Stop::closed(r.code))? {
            FirstBytesVerdict::Allow => return Ok(held),
            FirstBytesVerdict::Refuse { reason } => return Err(Stop::closed(reason)),
            FirstBytesVerdict::NeedMoreBytes if size == 0 || held.len() >= MAX_HELD => {
                return Err(Stop::closed("first-bytes-incomplete"));
            }
            FirstBytesVerdict::NeedMoreBytes => (),
        }
    }
}

/// Inspects the opening bytes sent by the yard after `200 Connection Established`:
/// requires a TLS ClientHello on port 443 and refuses plain HTTP methods/HTTP2 preface on other ports.
pub fn check_first_bytes(port: u16, bytes: &[u8]) -> SandyardResult<FirstBytesVerdict> {
    Ok(match port {
        80 => refuse(PLAIN_HTTP),
        443 => client_hello(bytes),
        _ => http_words(bytes),
    })
}

fn refuse(reason: &str) -> FirstBytesVerdict {
    FirstBytesVerdict::Refuse {
        reason: reason.to_owned(),
    }
}

/// Allows one complete ClientHello, in one or several TLS records. What follows it is not
/// checked: it may be encrypted already.
///
/// **A limit:** the server name inside is not compared with the requested name. So a yard can
/// reach another site on the same server as a listed name.
fn client_hello(bytes: &[u8]) -> FirstBytesVerdict {
    let mut message = Vec::new();
    let mut rest = bytes;
    loop {
        // A record: type 22, version 3.1 to 3.3, length, content.
        let right = |(i, b): (usize, &u8)| match i {
            0 => *b == 22,
            1 => *b == 3,
            2 => (1..=3).contains(b),
            _ => true,
        };
        if !rest.iter().take(5).enumerate().all(right) {
            return refuse(NOT_TLS);
        }
        let [_, _, _, high, low, content @ ..] = rest else {
            return FirstBytesVerdict::NeedMoreBytes;
        };
        let size = usize::from(u16::from_be_bytes([*high, *low]));
        if size == 0 || size > MAX_HELD {
            return refuse(NOT_TLS);
        }
        message.extend(&content[..size.min(content.len())]);
        // A handshake message: type 1, length, content.
        if message.first().is_some_and(|kind| *kind != 1) {
            return refuse(NOT_TLS);
        }
        if let [_, a, b, c, hello @ ..] = &message[..] {
            let want = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if want > MAX_HELD || hello.len() > want {
                return refuse(NOT_TLS);
            }
            if hello.len() == want {
                let whole = content.len() >= size && is_client_hello(hello).is_some();
                return if whole {
                    FirstBytesVerdict::Allow
                } else {
                    refuse(NOT_TLS)
                };
            }
        }
        let Some(next) = content.get(size..) else {
            return FirstBytesVerdict::NeedMoreBytes;
        };
        rest = next;
    }
}

/// `Some` when every length in the message fits and nothing is left over.
fn is_client_hello(mut rest: &[u8]) -> Option<()> {
    fn take<'a>(rest: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
        let (taken, left) = rest.split_at_checked(size)?;
        *rest = left;
        Some(taken)
    }
    /// A field behind its own length of `width` bytes.
    fn field<'a>(rest: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
        let size = take(rest, width)?
            .iter()
            .fold(0, |n, b| n << 8 | usize::from(*b));
        take(rest, size)
    }
    let version = take(&mut rest, 2)?;
    let _random = take(&mut rest, 32)?;
    let session = field(&mut rest, 1)?;
    let ciphers = field(&mut rest, 2)?;
    let compression = field(&mut rest, 1)?;
    let fits = version[0] == 3
        && (1..=3).contains(&version[1])
        && session.len() <= 32
        && !ciphers.is_empty()
        && ciphers.len() % 2 == 0
        && compression.contains(&0);
    if !rest.is_empty() {
        let mut extensions = field(&mut rest, 2)?;
        while !extensions.is_empty() {
            take(&mut extensions, 2)?;
            field(&mut extensions, 2)?;
        }
    }
    (fits && rest.is_empty()).then_some(())
}

/// How plain HTTP begins, also in small letters. `PRI` begins HTTP/2.
const HTTP_WORDS: [&[u8]; 20] = [
    b"GET",
    b"POST",
    b"HEAD",
    b"PUT",
    b"DELETE",
    b"OPTIONS",
    b"PATCH",
    b"TRACE",
    b"CONNECT",
    b"PRI",
    b"COPY",
    b"LOCK",
    b"MKCOL",
    b"MOVE",
    b"PROPFIND",
    b"PROPPATCH",
    b"QUERY",
    b"REPORT",
    b"SEARCH",
    b"UNLOCK",
];
/// More blanks than this before the first word are refused.
const MAX_BLANKS: usize = 64;

/// Holds bytes back only while they could still become one of [`HTTP_WORDS`]: at most
/// [`MAX_BLANKS`] blanks and the letters of a word.
///
/// Blanks are exactly the bytes that a known server skips before the word; Python's skips the
/// most. Every other byte there decides at once, so a binary protocol is not held back. A word
/// ends at every byte that HTTP does not allow in a method, because servers differ in this too.
fn http_words(bytes: &[u8]) -> FirstBytesVerdict {
    let blank = |b: &&u8| matches!(b, 0x09..=0x0d | 0x1c..=0x20 | 0x85 | 0xa0);
    let of_a_word = |b: &&u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    let blanks = bytes.iter().take_while(blank).count();
    let rest = &bytes[blanks..];
    let size = rest.iter().take_while(of_a_word).count();
    let (word, ended) = (&rest[..size], size < rest.len());
    let begins = |http: &&[u8]| {
        let same = |part: &[u8]| part.eq_ignore_ascii_case(word);
        http.get(..size).is_some_and(same) && (!ended || size == http.len())
    };
    let http = HTTP_WORDS.iter().any(begins);
    if blanks > MAX_BLANKS || (http && ended) {
        refuse(PLAIN_HTTP)
    } else if http {
        FirstBytesVerdict::NeedMoreBytes
    } else {
        FirstBytesVerdict::Allow
    }
}

fn internal(what: &str, why: impl std::fmt::Display) -> Refusal {
    Refusal::new(RefusalKind::InternalError, format!("{what}: {why}."))
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
