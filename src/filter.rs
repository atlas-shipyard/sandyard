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
//! **Routes.** A name below `sandyard.internal` is recognised after step 2, before the port-80
//! and list checks. It is accepted only on port 80 and only when it is a route of this run, and
//! it is never looked up. The filter answers 200 and hands the connection to the route process
//! ([`crate::routes`]); everything else on port 80 stays refused.
//!
//! **Memory.** One connection needs two buffers of [`BUFFER`] bytes, at most [`MAX_HELD`]
//! bytes that are held back, and what the kernel queues. All of it counts as the yard's.

use std::collections::{HashMap, HashSet};
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, sink};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream, unix::pipe};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use crate::address::{
    LOOKUP_LIMIT, check_looked_up, host_own_addresses, lookup_host_blocking, recheck_before_connect,
};
use crate::doorway::{accept_doorway, receive_and_verify_doorway};
use crate::presets::get_preset;
use crate::routes::{ROUTE_PORT, hand_over, is_route_name};
use crate::rules::{load_effective_rules, validate_server_target};
use crate::types::{
    AllowedServer, ConnectionDecision, EventSource, FilterRoleArgs, FilterSpec, FirstBytesVerdict,
    LogEvent, PresetKind, PresetSpec, Refusal, RefusalKind, RunOverrides, SandyardPaths,
    SandyardResult, Timestamp,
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
const CONTROL_TIME: Duration = Duration::from_secs(5);
const CUT_TIME: Duration = Duration::from_secs(1);
const RULES_WATCH_TIME: Duration = Duration::from_millis(100);
const MAX_CONTROL_FRAME: usize = 8 * 1024;
const MAX_SPEC: u64 = 1024 * 1024;

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const READY: &str = "ready\n";

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FilterCommand {
    Allow {
        server: AllowedServer,
    },
    Deny {
        server: AllowedServer,
    },
    WatchRules {
        paths: SandyardPaths,
        staging_dir: Option<PathBuf>,
        yard_dir: PathBuf,
        preset: Option<PresetKind>,
        overrides: RunOverrides,
    },
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum FilterReply {
    Ok { cut: u64 },
    Refused { refusal: Refusal },
}

fn encode_control_frame(value: &impl Serialize) -> SandyardResult<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| internal("Could not encode filter control frame", e))?;
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME {
        return Err(internal(
            "Filter control frame length is out of bounds",
            payload.len(),
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn read_control_reply(stream: &mut StdUnixStream) -> SandyardResult<FilterReply> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| internal("The filter did not acknowledge the change", e))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME {
        return Err(internal(
            "The filter sent an invalid control acknowledgement length",
            len,
        ));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| internal("The filter acknowledgement ended early", e))?;
    serde_json::from_slice(&payload)
        .map_err(|e| internal("The filter sent an unreadable acknowledgement", e))
}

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
        self.control
            .set_read_timeout(Some(READY_TIME))
            .map_err(|e| internal("The filter did not become ready", e))?;
        let mut line = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        while line.len() < MAX_REQUEST {
            match self.control.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    line.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(internal("The filter did not become ready", e)),
            }
        }
        let line = String::from_utf8_lossy(&line);
        if line == READY {
            return Ok(());
        }
        Err(serde_json::from_str(&line)
            .unwrap_or_else(|_| internal("The filter ended before it was ready", line)))
    }

    /// Adds `server` to the running filter's in-memory list and waits until it is in force.
    pub fn allow_server(&mut self, server: &AllowedServer) -> SandyardResult<()> {
        let validated = listed_server(server)?;
        let _ = self.exchange(&FilterCommand::Allow { server: validated })?;
        Ok(())
    }

    /// Removes `server` from the running filter's in-memory list, cuts every open connection to
    /// it, and returns how many open connections were ended.
    pub fn deny_server(&mut self, server: &AllowedServer) -> SandyardResult<u64> {
        let validated = validate_server_target(&server.to_string())?;
        self.exchange(&FilterCommand::Deny { server: validated })
    }

    /// Arms the filter to check the rules files on disk before each new connection decision and
    /// periodically, so a slow, starting, or `SIGSTOP`ped yard still applies a `deny` and cuts open
    /// connections even if `RUN.ctl` timed out.
    pub fn watch_rules(
        &mut self,
        paths: &SandyardPaths,
        staging_dir: Option<PathBuf>,
        yard_dir: PathBuf,
        preset: Option<PresetKind>,
        overrides: RunOverrides,
    ) -> SandyardResult<()> {
        let _ = self.exchange(&FilterCommand::WatchRules {
            paths: paths.clone(),
            staging_dir,
            yard_dir,
            preset,
            overrides,
        })?;
        Ok(())
    }

    fn exchange(&mut self, command: &FilterCommand) -> SandyardResult<u64> {
        let frame = encode_control_frame(command)?;
        self.control
            .set_write_timeout(Some(CONTROL_TIME))
            .and_then(|()| self.control.set_read_timeout(Some(CONTROL_TIME)))
            .and_then(|()| self.control.write_all(&frame))
            .map_err(|e| internal("Could not send the change to the filter", e))?;
        match read_control_reply(&mut self.control)? {
            FilterReply::Ok { cut } => Ok(cut),
            FilterReply::Refused { refusal } => Err(refusal),
        }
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
        if let Ok(frame) = encode_control_frame(&FilterCommand::Stop) {
            let _ = self.control.set_write_timeout(Some(STOP_TIME));
            let _ = self.control.set_read_timeout(Some(STOP_TIME));
            if self.control.write_all(&frame).is_ok() {
                let _ = read_control_reply(&mut self.control);
            }
        }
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

/// The routes of a run, as the filter knows them. The route process itself is behind `link`.
#[derive(Debug, Default)]
pub struct FilterRoutes {
    /// The full route names of this run, for example `git.sandyard.internal`.
    pub names: Vec<String>,
    /// Servers that this run reaches only through a key route. The filter refuses them, also
    /// when the rules or a live `allow` list them.
    pub bound_servers: Vec<AllowedServer>,
    /// The filter's end of [`crate::routes::route_link`]. Without it, every route name is
    /// refused as unknown.
    pub link: Option<OwnedFd>,
}

/// What the filter reads at its start: the spec, and its routes. The link to the route process
/// is an open file, so only its number is here.
#[derive(Debug, Serialize, Deserialize)]
struct FilterPlan {
    #[serde(flatten)]
    spec: FilterSpec,
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    bound_servers: Vec<AllowedServer>,
    #[serde(default)]
    route_fd: Option<RawFd>,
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

/// [`spawn_filter`] for a run with routes.
pub fn spawn_filter_with_routes(
    spec: &FilterSpec,
    routes: FilterRoutes,
    handoff_fd: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<FilterHandle> {
    let program = Path::new("/proc/self/exe");
    spawn_filter_routed(program, spec, routes, handoff_fd, event_fd)
}

/// [`spawn_filter`] with another program file. A test is not the Sandyard program itself.
#[doc(hidden)]
pub fn spawn_filter_program(
    program: &Path,
    spec: &FilterSpec,
    handoff_fd: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<FilterHandle> {
    spawn_filter_routed(program, spec, FilterRoutes::default(), handoff_fd, event_fd)
}

/// [`spawn_filter_program`] for a run with routes.
#[doc(hidden)]
pub fn spawn_filter_routed(
    program: &Path,
    spec: &FilterSpec,
    routes: FilterRoutes,
    handoff_fd: OwnedFd,
    event_fd: OwnedFd,
) -> SandyardResult<FilterHandle> {
    let failed = |e: io::Error| internal("The filter could not be started", e);
    for name in &routes.names {
        if !is_route_name(name) {
            return Err(internal("A route of the filter has no route name", name));
        }
    }
    let route_link = routes.link;
    let plan = FilterPlan {
        spec: spec.clone(),
        routes: routes.names,
        bound_servers: routes.bound_servers,
        route_fd: route_link.as_ref().map(AsRawFd::as_raw_fd),
    };
    let json = serde_json::to_vec(&plan).map_err(|e| failed(e.into()))?;
    let (spec_end, mut spec_writer) = io::pipe().map_err(failed)?;
    let (control, filter_end) = StdUnixStream::pair().map_err(failed)?;
    let given = [handoff_fd.as_raw_fd(), event_fd.as_raw_fd()];
    let link_fd = route_link.as_ref().map(AsRawFd::as_raw_fd);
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
            for fd in given.into_iter().chain(link_fd) {
                check(libc::fcntl(fd, libc::F_SETFD, 0))?;
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(failed)?;
    // Closes this process's copies of everything that the filter now owns.
    drop((command, handoff_fd, event_fd, route_link));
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
    let plan: FilterPlan = serde_json::from_slice(&json).map_err(|e| failed(e.into()))?;
    let spec = plan.spec;
    let handoff = StdUnixStream::from(take_fd(args.handoff_fd)?);
    let route_link = match plan.route_fd {
        Some(fd) => {
            let link = StdUnixStream::from(take_fd(fd)?);
            link.set_nonblocking(true).map_err(failed)?;
            // SAFETY: `link` owns its descriptor, and the `AsyncFd` owns `link` until the filter
            // ends, so the number stays open and names the same socket all that time.
            let registered = unsafe { AsyncFd::register_with_interest(link, Interest::WRITABLE) };
            Some(registered.map_err(|e| failed(io::Error::other(e.to_string())))?)
        }
        None => None,
    };
    if plan.routes.iter().any(|name| !is_route_name(name)) {
        return Err(internal(
            "The filter was given a route without a route name",
            "",
        ));
    }
    let listener = receive_and_verify_doorway(&handoff, spec.helper_pid)?;
    let listener = (listener.set_nonblocking(true))
        .and_then(|()| TcpListener::from_std(listener))
        .map_err(failed)?;
    let events = pipe::Sender::from_owned_fd(take_fd(args.event_fd)?).map_err(failed)?;
    // Without this computer's own addresses the yard must not start.
    host_own_addresses(&spec.extra_own_addresses)?;
    let allowed: HashSet<AllowedServer> = spec.allowed_servers.iter().cloned().collect();
    let filter = Filter {
        request_time: Duration::from_millis(spec.request_timeout_ms).min(REQUEST_TIME),
        lookup_time: Duration::from_millis(spec.dns_timeout_ms).min(LOOKUP_LIMIT),
        lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        in_flight: Arc::new(Mutex::new(HashMap::new())),
        state: Arc::new(Mutex::new(ServerState::new(allowed))),
        rules_watch: AsyncMutex::new(None),
        spec,
        routes: plan.routes.into_iter().collect(),
        bound_servers: plan.bound_servers.into_iter().collect(),
        route_link,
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

type FileStamp = Option<(u64, u64, i64, i64, u64)>;

fn file_stamp(path: &Path) -> FileStamp {
    let m = std::fs::symlink_metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
}

struct RulesWatch {
    paths: SandyardPaths,
    staging_dir: Option<PathBuf>,
    yard_dir: PathBuf,
    preset: Option<PresetSpec>,
    overrides: RunOverrides,
    stamps: [FileStamp; 3],
}

impl RulesWatch {
    fn current_stamps(&self) -> [FileStamp; 3] {
        let stage_rules = self
            .staging_dir
            .as_ref()
            .and_then(|d| file_stamp(&d.join("rules.toml")));
        [
            file_stamp(&self.paths.config_file),
            stage_rules,
            file_stamp(&self.yard_dir.join("rules.toml")),
        ]
    }

    fn active_rules_file(&self) -> PathBuf {
        if let Some(stage) = &self.staging_dir
            && stage.symlink_metadata().is_ok()
        {
            return stage.join("rules.toml");
        }
        self.yard_dir.join("rules.toml")
    }

    fn load_allowed(&self) -> SandyardResult<HashSet<AllowedServer>> {
        let rules_file = self.active_rules_file();
        let effective = load_effective_rules(
            &self.paths,
            Some(&rules_file),
            self.preset.as_ref(),
            &self.overrides,
        )?;
        Ok(effective.rules.allowed_servers.into_iter().collect())
    }
}

struct CutEntry {
    cancel: watch::Sender<bool>,
    opened: Arc<AtomicBool>,
    done: oneshot::Receiver<()>,
}

struct ServerState {
    allowed: HashSet<AllowedServer>,
    next_id: u64,
    active: HashMap<AllowedServer, HashMap<u64, CutEntry>>,
    unreported_disk_cuts: HashMap<AllowedServer, u64>,
}

impl ServerState {
    fn new(allowed: HashSet<AllowedServer>) -> Self {
        Self {
            allowed,
            next_id: 0,
            active: HashMap::new(),
            unreported_disk_cuts: HashMap::new(),
        }
    }
}

/// Tracks one connection that has passed the server-list check, removing it from the open
/// connections table and signalling completion when dropped.
struct ActiveConnection {
    state: Arc<Mutex<ServerState>>,
    server: AllowedServer,
    id: u64,
    opened: Arc<AtomicBool>,
    cancel: watch::Receiver<bool>,
    _done: oneshot::Sender<()>,
}

impl ActiveConnection {
    fn mark_open(&self) {
        self.opened.store(true, Ordering::Release);
    }

    fn cancel(&self) -> watch::Receiver<bool> {
        self.cancel.clone()
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let empty = if let Some(entries) = state.active.get_mut(&self.server) {
            entries.remove(&self.id);
            entries.is_empty()
        } else {
            false
        };
        if empty {
            state.active.remove(&self.server);
        }
    }
}

struct Filter {
    spec: FilterSpec,
    /// The route names of this run. Only these pass on port 80, and only to the route process.
    routes: HashSet<String>,
    /// Reached only through a key route, never directly.
    bound_servers: HashSet<AllowedServer>,
    route_link: Option<AsyncFd<StdUnixStream>>,
    request_time: Duration,
    lookup_time: Duration,
    lookups: Arc<Semaphore>,
    in_flight: Arc<Mutex<HashMap<LookupKey, LookupWaiters>>>,
    state: Arc<Mutex<ServerState>>,
    rules_watch: AsyncMutex<Option<RulesWatch>>,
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
        control: UnixStream,
    ) -> SandyardResult<()> {
        let filter = Arc::new(self);
        let (queue, waiting) = mpsc::channel(EVENT_QUEUE);
        let mut parts = JoinSet::new();
        parts.spawn(Arc::clone(&filter).handle_control(control));
        parts.spawn(write_events(events, waiting));
        let watching = tokio::spawn(Arc::clone(&filter).watch_rules_loop());
        let accepting = parts.spawn(filter.accept(listener, queue));
        if !matches!(parts.join_next().await, Some(Ok(End::StopOrdered))) {
            // Returning ends the process, and with it every connection.
            watching.abort();
            return Err(internal("The filter ended", "the supervisor is gone"));
        }
        watching.abort();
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

    async fn handle_control(self: Arc<Self>, mut control: UnixStream) -> End {
        loop {
            let mut len_buf = [0u8; 4];
            if control.read_exact(&mut len_buf).await.is_err() {
                return End::Broken; // The supervisor is gone.
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_CONTROL_FRAME {
                return End::Broken;
            }
            let mut payload = vec![0u8; len];
            if control.read_exact(&mut payload).await.is_err() {
                return End::Broken;
            }
            let Ok(command) = serde_json::from_slice::<FilterCommand>(&payload) else {
                return End::Broken;
            };
            match command {
                FilterCommand::Allow { server } => {
                    let reply = match listed_server(&server) {
                        Ok(validated) => {
                            self.allow_live(validated);
                            FilterReply::Ok { cut: 0 }
                        }
                        Err(refusal) => FilterReply::Refused { refusal },
                    };
                    let Ok(frame) = encode_control_frame(&reply) else {
                        return End::Broken;
                    };
                    if control.write_all(&frame).await.is_err() {
                        return End::Broken;
                    }
                }
                FilterCommand::Deny { server } => {
                    let reply = match validate_server_target(&server.to_string()) {
                        Ok(validated) => {
                            let live_cut = self.deny_live(&validated).await;
                            let disk_cut = self
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .unreported_disk_cuts
                                .remove(&validated)
                                .unwrap_or(0);
                            FilterReply::Ok {
                                cut: live_cut + disk_cut,
                            }
                        }
                        Err(refusal) => FilterReply::Refused { refusal },
                    };
                    let Ok(frame) = encode_control_frame(&reply) else {
                        return End::Broken;
                    };
                    if control.write_all(&frame).await.is_err() {
                        return End::Broken;
                    }
                }
                FilterCommand::WatchRules {
                    paths,
                    staging_dir,
                    yard_dir,
                    preset,
                    overrides,
                } => {
                    let reply = match preset.map(get_preset).transpose() {
                        Ok(preset) => {
                            *self.rules_watch.lock().await = Some(RulesWatch {
                                paths,
                                staging_dir,
                                yard_dir,
                                preset,
                                overrides,
                                stamps: [None, None, None],
                            });
                            self.sync_rules_watch_inner(true).await;
                            FilterReply::Ok { cut: 0 }
                        }
                        Err(refusal) => FilterReply::Refused { refusal },
                    };
                    let Ok(frame) = encode_control_frame(&reply) else {
                        return End::Broken;
                    };
                    if control.write_all(&frame).await.is_err() {
                        return End::Broken;
                    }
                }
                FilterCommand::Stop => {
                    if let Ok(frame) = encode_control_frame(&FilterReply::Ok { cut: 0 }) {
                        let _ = control.write_all(&frame).await;
                    }
                    return End::StopOrdered;
                }
            }
        }
    }

    fn allow_live(&self, server: AllowedServer) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.unreported_disk_cuts.remove(&server);
        state.allowed.insert(server);
    }

    async fn watch_rules_loop(self: Arc<Self>) {
        loop {
            sleep(RULES_WATCH_TIME).await;
            self.sync_rules_watch().await;
        }
    }

    async fn sync_rules_watch(&self) {
        self.sync_rules_watch_inner(false).await;
    }

    async fn sync_rules_watch_inner(&self, force: bool) {
        let mut guard = self.rules_watch.lock().await;
        let Some(watch) = guard.as_mut() else {
            return;
        };
        let stamps = watch.current_stamps();
        if !force && stamps == watch.stamps {
            return;
        }
        let Ok(disk_allowed) = watch.load_allowed() else {
            watch.stamps = stamps;
            return;
        };
        watch.stamps = stamps;

        let dones = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let removed: Vec<AllowedServer> = state
                .allowed
                .iter()
                .filter(|s| !disk_allowed.contains(*s))
                .cloned()
                .collect();
            if removed.is_empty() {
                return;
            }
            let mut dones = Vec::new();
            for server in removed {
                state.allowed.remove(&server);
                let victims = state.active.remove(&server).unwrap_or_default();
                let mut cut = 0u64;
                for (_, entry) in victims {
                    if entry.opened.load(Ordering::Acquire) {
                        cut += 1;
                    }
                    let _ = entry.cancel.send(true);
                    dones.push(entry.done);
                }
                if cut > 0 {
                    *state.unreported_disk_cuts.entry(server).or_insert(0) += cut;
                }
            }
            dones
        };

        if !dones.is_empty() {
            let _ = timeout(CUT_TIME, async {
                for done in dones {
                    let _ = done.await;
                }
            })
            .await;
        }
    }

    async fn deny_live(&self, server: &AllowedServer) -> u64 {
        let victims = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.allowed.remove(server);
            state.active.remove(server).unwrap_or_default()
        };
        let mut cut = 0u64;
        let mut dones = Vec::with_capacity(victims.len());
        for (_, entry) in victims {
            if entry.opened.load(Ordering::Acquire) {
                cut += 1;
            }
            let _ = entry.cancel.send(true);
            dones.push(entry.done);
        }
        let _ = timeout(CUT_TIME, async {
            for done in dones {
                let _ = done.await;
            }
        })
        .await;
        cut
    }

    fn admit_listed(&self, host: &str, port: u16) -> Option<ActiveConnection> {
        let server = AllowedServer {
            host: host.to_owned(),
            port,
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.allowed.contains(&server) {
            return None;
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (done_tx, done_rx) = oneshot::channel();
        let opened = Arc::new(AtomicBool::new(false));
        state.active.entry(server.clone()).or_default().insert(
            id,
            CutEntry {
                cancel: cancel_tx,
                opened: Arc::clone(&opened),
                done: done_rx,
            },
        );
        Some(ActiveConnection {
            state: Arc::clone(&self.state),
            server,
            id,
            opened,
            cancel: cancel_rx,
            _done: done_tx,
        })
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
        let passed = match self.ask(&mut yard, &mut report).await {
            // A route name never reaches the port-80 and list checks, and is never looked up.
            Ok((host, port)) if is_route_name(&host) => {
                match self.route(&mut yard, &host, port).await {
                    Ok(route) => {
                        report.allowed_by(ROUTE);
                        match route_tunnel(yard, route, &report).await {
                            Ok(()) => report.ended("closed"),
                            Err(Stop(_, rule)) => report.ended(&rule),
                        }
                        return;
                    }
                    Err(stop) => Err(stop),
                }
            }
            Ok((host, port)) => self.steps(&mut yard, &host, port, &mut report).await,
            Err(stop) => Err(stop),
        };
        let (server, held, active) = match passed {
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
        active.mark_open();
        let cancel = active.cancel();
        let result = tunnel(yard, server, held, &report, cancel).await;
        drop(active);
        match result {
            Ok(()) => report.ended("closed"),
            Err(Stop(_, rule)) if rule == LOST || rule == DENIED => report.ended(&rule),
            Err(Stop(_, rule)) => report.refused(&rule),
        }
    }

    /// Steps 1 and 2: the request, and the name in it.
    async fn ask(&self, yard: &mut TcpStream, report: &mut Report) -> Result<(String, u16), Stop> {
        // 1. Read the request.
        let raw = timeout(self.request_time, read_request(yard))
            .await
            .map_err(|_| Stop("408 Request Timeout", "request-timeout".to_owned()))?
            .map_err(|_| Stop::closed(LOST))?;
        let (name, port) =
            parse_request(&raw).map_err(|r| Stop("400 Bad Request", r.code.clone()))?;
        report.target(&name, port);

        // 2. Check the name.
        let host = check_name(&name).map_err(|r| Stop("403 Forbidden", r.code))?;
        report.target(&host, port);
        Ok((host, port))
    }

    /// A route name after step 2: only port 80, and only a route of this run. The connection is
    /// handed to the route process before the yard hears 200, so a yard never gets 200 for a
    /// route that nobody serves.
    async fn route(&self, yard: &mut TcpStream, host: &str, port: u16) -> Result<UnixStream, Stop> {
        if port != ROUTE_PORT || !self.routes.contains(host) {
            return Err(Stop("403 Forbidden", ROUTE_UNKNOWN.to_owned()));
        }
        let gone = |_: io::Error| Stop("503 Service Unavailable", ROUTE_GONE.to_owned());
        let link =
            (self.route_link.as_ref()).ok_or_else(|| gone(io::ErrorKind::NotConnected.into()))?;
        let (ours, theirs) = StdUnixStream::pair().map_err(gone)?;
        loop {
            let mut ready = link.writable().await.map_err(gone)?;
            if let Ok(handed) = ready.try_io(|link| hand_over(link.get_ref(), host, &theirs)) {
                handed.map_err(gone)?;
                break;
            }
        }
        drop(theirs);
        let ours = (ours.set_nonblocking(true))
            .and_then(|()| UnixStream::from_std(ours))
            .map_err(gone)?;
        yard.write_all(ESTABLISHED)
            .await
            .map_err(|_| Stop::closed(LOST))?;
        Ok(ours)
    }

    /// Steps 3 to 6. Returns the server, on port 443 the first bytes for it, and the active
    /// table registration watching for live `deny`.
    async fn steps(
        &self,
        yard: &mut TcpStream,
        host: &str,
        port: u16,
        report: &mut Report,
    ) -> Result<(TcpStream, Option<Vec<u8>>, ActiveConnection), Stop> {
        let refused = |r: Refusal| Stop("403 Forbidden", r.code);

        // 3. Re-check disk rules if changed, then check the list and register in the active table
        // under the same lock.
        if port == 80 {
            return Err(Stop("403 Forbidden", PLAIN_HTTP.to_owned()));
        }
        let server = AllowedServer {
            host: host.to_owned(),
            port,
        };
        if self.bound_servers.contains(&server) {
            return Err(Stop("403 Forbidden", KEY_ROUTE_ONLY.to_owned()));
        }
        self.sync_rules_watch().await;
        let Some(active) = self.admit_listed(host, port) else {
            return Err(Stop("403 Forbidden", NOT_ON_LIST.to_owned()));
        };
        let mut cancel = active.cancel();

        // 4. Look up once, and check every address.
        let addresses = race_cancel(self.look_up(host, port), &mut cancel)
            .await
            .ok_or_else(|| Stop("403 Forbidden", NOT_ON_LIST.to_owned()))?
            .map_err(refused)?;

        // 5. Answer, and on port 443 read the first bytes.
        let answered = race_cancel(yard.write_all(ESTABLISHED), &mut cancel)
            .await
            .ok_or_else(|| Stop("403 Forbidden", NOT_ON_LIST.to_owned()))?;
        answered.map_err(|_| Stop::closed(LOST))?;
        let held = match port {
            443 => Some(
                race_cancel(first_bytes(yard, port), &mut cancel)
                    .await
                    .ok_or_else(|| Stop::closed(NOT_ON_LIST))??,
            ),
            _ => None,
        };

        // 6. Connect to a checked address.
        let reached = race_cancel(
            timeout(CONNECT_TIME_ALL, self.connect(&addresses, report)),
            &mut cancel,
        )
        .await
        .ok_or_else(|| Stop::closed(NOT_ON_LIST))?;
        let server = reached.unwrap_or_else(|_| Err(Stop::closed("connect-timeout")))?;
        let _ = (yard.set_nodelay(true), server.set_nodelay(true));
        Ok((server, held, active))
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

/// Passes bytes in both directions until both have ended, or until a live `deny` cuts the
/// connection by shutting down both sockets. The end of one direction is passed on, and the
/// other one goes on. There is no time limit: an agent may wait for hours.
async fn tunnel(
    mut yard: TcpStream,
    mut server: TcpStream,
    held: Option<Vec<u8>>,
    report: &Report,
    mut cancel: watch::Receiver<bool>,
) -> Result<(), Stop> {
    let port = report.port;
    let (sent, received) = (report.sent.clone(), report.received.clone());
    let (mut cancel_a, cancel_b) = (cancel.clone(), cancel.clone());
    let outcome = {
        let (mut from_yard, to_yard) = yard.split();
        let (from_server, to_server) = server.split();
        let yard_to_server = async {
            let held = match held {
                Some(checked) => checked,
                None => race_cancel(first_bytes(&mut from_yard, port), &mut cancel_a)
                    .await
                    .ok_or_else(|| Stop::closed(DENIED))??,
            };
            pass(held, from_yard, to_server, &sent, cancel_a).await
        };
        let server_to_yard = pass(Vec::new(), from_server, to_yard, &received, cancel_b);
        race_cancel(try_both(yard_to_server, server_to_yard), &mut cancel).await
    };
    match outcome {
        Some(Ok(())) => Ok(()),
        Some(Err(stop)) if stop.1 != DENIED => Err(stop),
        _ => {
            if let Ok(yard_std) = yard.into_std() {
                let _ = yard_std.shutdown(Shutdown::Both);
            }
            if let Ok(server_std) = server.into_std() {
                let _ = server_std.shutdown(Shutdown::Both);
            }
            Err(Stop::closed(DENIED))
        }
    }
}

/// Passes bytes between the yard and the route process until both directions have ended. The
/// route process holds its end only for this connection.
async fn route_tunnel(
    mut yard: TcpStream,
    mut route: UnixStream,
    report: &Report,
) -> Result<(), Stop> {
    // Nothing cuts a route connection but its end, or the end of the filter.
    let (_keep, never) = watch::channel(false);
    let (from_yard, to_yard) = yard.split();
    let (from_route, to_route) = route.split();
    let up = pass(Vec::new(), from_yard, to_route, &report.sent, never.clone());
    let down = pass(Vec::new(), from_route, to_yard, &report.received, never);
    try_both(up, down).await
}

async fn pass(
    first: Vec<u8>,
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    count: &AtomicU64,
    mut cancel: watch::Receiver<bool>,
) -> Result<(), Stop> {
    let lost = |_| Stop::closed(LOST);
    if !first.is_empty() {
        race_cancel(to.write_all(&first), &mut cancel)
            .await
            .ok_or_else(|| Stop::closed(DENIED))?
            .map_err(lost)?;
        count.fetch_add(first.len() as u64, Ordering::Relaxed);
    }
    drop(first);
    let mut buffer = vec![0; BUFFER];
    loop {
        let size = race_cancel(from.read(&mut buffer), &mut cancel)
            .await
            .ok_or_else(|| Stop::closed(DENIED))?
            .map_err(lost)?;
        if size == 0 {
            let _ = to.shutdown().await;
            return Ok(());
        }
        race_cancel(to.write_all(&buffer[..size]), &mut cancel)
            .await
            .ok_or_else(|| Stop::closed(DENIED))?
            .map_err(lost)?;
        count.fetch_add(size as u64, Ordering::Relaxed);
    }
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow_and_update() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow_and_update() {
            return;
        }
    }
    std::future::pending::<()>().await
}

async fn race_cancel<T>(
    work: impl Future<Output = T>,
    cancel: &mut watch::Receiver<bool>,
) -> Option<T> {
    let mut work = pin!(work);
    let mut cancelled = pin!(wait_cancelled(cancel));
    poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            Poll::Ready(None)
        } else if let Poll::Ready(out) = work.as_mut().poll(cx) {
            Poll::Ready(Some(out))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn try_both<E>(
    a: impl Future<Output = Result<(), E>>,
    b: impl Future<Output = Result<(), E>>,
) -> Result<(), E> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut a_done, mut b_done) = (false, false);
    poll_fn(|cx| {
        if !a_done && let Poll::Ready(res) = a.as_mut().poll(cx) {
            res?;
            a_done = true;
        }
        if !b_done && let Poll::Ready(res) = b.as_mut().poll(cx) {
            res?;
            b_done = true;
        }
        if a_done && b_done {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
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
        self.allowed_by("on-list");
    }

    fn allowed_by(&mut self, rule: &str) {
        let event = self.event(ConnectionDecision::Allowed, rule, 1);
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
const DENIED: &str = "denied";
const NOT_ON_LIST: &str = "not-on-list";
const STOPPED: &str = "filter-stopped";
const PLAIN_HTTP: &str = "plain-http";
const NOT_TLS: &str = "not-tls";
/// A connection that the filter has handed to the route process.
const ROUTE: &str = "route";
/// A name below `sandyard.internal` that is no route of this run, or a route on another port.
const ROUTE_UNKNOWN: &str = RefusalKind::RouteUnknown.default_code();
/// The run has routes, but its route process cannot take the connection.
const ROUTE_GONE: &str = "route-unavailable";
/// A server that this run reaches only through its key route.
const KEY_ROUTE_ONLY: &str = "key-route-only";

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

/// A server that a live `allow` may add: the same check as for the rules, so a route name is
/// never on the list.
fn listed_server(server: &AllowedServer) -> SandyardResult<AllowedServer> {
    crate::rules::validate_listed_server(&server.to_string())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;
    use crate::rules::run_allow_command;
    use crate::types::RunId;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rules_watch_cuts_open_connections_and_reports_disk_cuts_once() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        run_allow_command(&paths, "cut.example", None, None, true).unwrap();
        run_allow_command(&paths, "keep.example:2222", None, None, true).unwrap();
        let yard_dir = paths.yards_dir.join("watch-yard");
        ensure_private_dir(&yard_dir).unwrap();

        let cut_server = AllowedServer {
            host: "cut.example".to_owned(),
            port: 443,
        };
        let keep_server = AllowedServer {
            host: "keep.example".to_owned(),
            port: 2222,
        };
        let allowed: HashSet<AllowedServer> = [cut_server.clone(), keep_server.clone()]
            .into_iter()
            .collect();
        let filter = Filter {
            spec: FilterSpec {
                run_id: RunId::new("run-filter-watch-test").unwrap(),
                helper_pid: 1,
                allowed_servers: vec![cut_server.clone(), keep_server.clone()],
                extra_own_addresses: Vec::new(),
                request_timeout_ms: 5_000,
                dns_timeout_ms: 5_000,
            },
            routes: HashSet::new(),
            bound_servers: HashSet::new(),
            route_link: None,
            request_time: REQUEST_TIME,
            lookup_time: LOOKUP_LIMIT,
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            state: Arc::new(Mutex::new(ServerState::new(allowed))),
            rules_watch: AsyncMutex::new(Some(RulesWatch {
                paths,
                staging_dir: None,
                yard_dir: yard_dir.clone(),
                preset: None,
                overrides: RunOverrides::default(),
                stamps: [None, None, None],
            })),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            filter.sync_rules_watch_inner(true).await;

            // Open one active connection to `cut.example:443` and one to `keep.example:2222`.
            let open_cut = filter.admit_listed("cut.example", 443).unwrap();
            open_cut.mark_open();
            let cut_cancel = open_cut.cancel();
            assert!(!*cut_cancel.borrow());

            let open_keep = filter.admit_listed("keep.example", 2222).unwrap();
            open_keep.mark_open();
            let keep_cancel = open_keep.cancel();

            // Drop `open_cut` promptly once cancelled so `sync_rules_watch` sees it exit cleanly.
            let drop_handle = tokio::spawn(async move {
                let mut rx = open_cut.cancel();
                let _ = rx.changed().await;
                drop(open_cut);
            });

            // Atomically write a narrower per-yard `rules.toml` removing `cut.example:443`.
            let tmp_rules = yard_dir.join(".rules.toml.tmp");
            let final_rules = yard_dir.join("rules.toml");
            std::fs::write(&tmp_rules, "allowed_servers = [\"keep.example:2222\"]\n").unwrap();
            std::fs::set_permissions(&tmp_rules, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::rename(&tmp_rules, &final_rules).unwrap();

            filter.sync_rules_watch().await;
            drop_handle.await.unwrap();

            // `cut.example` was cancelled and is now refused, while `keep.example` is untouched.
            assert!(*cut_cancel.borrow());
            assert!(filter.admit_listed("cut.example", 443).is_none());
            assert!(!*keep_cancel.borrow());
            assert!(filter.admit_listed("keep.example", 2222).is_some());

            // The 1 disk-triggered cut is preserved so `Supervisor`'s `ServerDenied` logs `cut: 1`.
            let live_cut = filter.deny_live(&cut_server).await;
            let disk_cut = filter
                .state
                .lock()
                .unwrap()
                .unreported_disk_cuts
                .remove(&cut_server)
                .unwrap_or(0);
            assert_eq!(live_cut + disk_cut, 1);
            drop(open_keep);
        });
    }
}
