//! The control channel of a running yard (`RUN.ctl`) and `sandyard deny`.
//!
//! Each running supervisor holds one private listening Unix socket, `$XDG_RUNTIME_DIR/sandyard/RUN.ctl`
//! (mode `0600` inside a `0700` runtime folder), and forwards validated network list changes to its
//! filter process over the filter's private control stream. Yards never mount the host runtime
//! folder, nono mediates `AF_UNIX` paths, every control socket is `CLOEXEC` and closed across
//! `close_range`, and every connection checks both `SO_PEERCRED` (owner UID) and `SO_PEERPIDFD`
//! (same user namespace as the supervisor).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Permissions};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, euid, optional_anchor, pinned, private};
use crate::presets::get_preset;
use crate::printed;
use crate::rules::{
    AllowTargets, DENY_EDIT_WAIT, DenialScope, GlobalDenialStart, HOLDS_FOR_EVERY_YARD,
    HOLDS_FOR_PROJECT, RulesEdit, UnreadableExclusions, allow_cmd_for_scope, exclusion_stored,
    lock_rules_edit, persist_global_denial_and_edit_initial,
    persist_project_denial_and_edit_initial, persist_yard_denial_and_edit_initial,
    sync_global_denial_pass, sync_project_denial_pass, validate_listed_server,
    write_allowed_server_full,
};
use crate::run::texts::{self, AllowedNow, Written};
use crate::supervisor::{
    CLOSED_FOR_MODEL, KEY_WITHOUT_PROJECT, NOT_LIVE, NOT_ON_THIS_LIST, ONLY_A_ROUTE, OPENS_A_KEY,
    running,
};
use crate::terminal::{wait, watch};
use crate::types::{
    AllowedServer, CheckedDir, DEFAULT_LOG_NAME_MAX_CHARS, Refusal, RefusalKind, RunId,
    SandyardPaths, SandyardResult, YardId, YardLayout,
};
use crate::yards::{
    MatchedYard, edit_matching_yards, held_without_these_runs, identify_project, is_in_use, names,
    optional,
};

/// Largest control frame accepted on `RUN.ctl`.
pub const MAX_CONTROL_FRAME: usize = 8 * 1024;
/// How long the supervisor keeps an accepted client that has not yet finished sending its frame.
const ACCEPT_IO_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum concurrent silent or partial connections held on `RUN.ctl` before the oldest is dropped.
const MAX_PENDING_CLIENTS: usize = 16;
/// Short write bound when sending an acknowledgement back over `RUN.ctl`.
const REPLY_WRITE_TIMEOUT: Duration = Duration::from_millis(200);
/// Default bound for single-yard `send_control_request` callers.
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-yard bound for `sandyard deny` so one unresponsive yard cannot delay cutting the others
/// beyond F50's two-second requirement.
const DENY_NOTIFY_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Per-yard bound for `sandyard allow`, so that a `--live` yard opens the name within F49's two
/// seconds or the owner hears that it did not.
const ALLOW_NOTIFY_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Bound for `sandyard model off` so an open answer is cut within F182's two-second limit.
const MODEL_OFF_NOTIFY_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Passes over matching yards to catch any yard created concurrently while notifying runs.
const MAX_SYNC_PASSES: usize = 4;
/// Maximum concurrent `running_in_matched` (`systemctl`) lookups per batch so many stale lock
/// files cannot exhaust the process file-descriptor limit.
const MAX_RUNNING_LOOKUP_WORKERS: usize = 8;

/// Framed request sent over `RUN.ctl` from a host Sandyard command to a running supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    Allow { server: AllowedServer },
    Deny { server: AllowedServer },
    AllowUntilStop { run: RunId, server: AllowedServer },
    ModelOff,
}

/// Framed acknowledgement returned over `RUN.ctl` once the filter's list is updated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { cut: u64 },
    Refused { refusal: Refusal },
}

/// Deterministic path of a run's control socket (`$XDG_RUNTIME_DIR/sandyard/RUN.ctl`).
pub fn control_socket_path(paths: &SandyardPaths, run_id: &RunId) -> PathBuf {
    paths.runtime_dir.join(format!("{}.ctl", run_id.as_str()))
}

fn internal(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn escape_name(raw: &str) -> String {
    escape_untrusted(raw.as_bytes(), DEFAULT_LOG_NAME_MAX_CHARS)
}

fn encode_frame(value: &impl Serialize) -> SandyardResult<Vec<u8>> {
    let payload =
        serde_json::to_vec(value).map_err(|e| internal(format!("Invalid control frame: {e}.")))?;
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME {
        return Err(internal(format!(
            "Control frame length {} is out of bounds.",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_frame<T: serde::de::DeserializeOwned>(stream: &mut UnixStream) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "control frame length is out of bounds",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// Verifies that the other end of `socket` belongs to the owner's UID and runs in the same user
/// namespace as this process.
///
/// Note on what `SO_PEERCRED` proves: a process inside a yard runs under the owner's user ID
/// outside its user namespace, so `peer.uid == euid()` alone stops other local users on the
/// computer, not a process inside a yard. Yards are kept off `RUN.ctl` primarily because the host
/// runtime folder is never mounted into any yard, nono enforces `af_unix_mediation: "pathname"`,
/// and every control socket is `CLOEXEC` and closed across `close_range`. As defence in depth,
/// this check also obtains the peer's process descriptor via `SO_PEERPIDFD` and requires
/// `/proc/PID/ns/user` (while that `pidfd` is still alive) to match `/proc/self/ns/user`.
pub fn check_peer_owner(socket: &UnixStream) -> SandyardResult<()> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = size_of_val(&peer) as libc::socklen_t;
    // SAFETY: `peer` and `size` are live stack values with `size == size_of::<ucred>()`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &raw mut size,
        )
    };
    if rc < 0 {
        return Err(internal(format!(
            "Could not inspect control peer credentials: {}.",
            io::Error::last_os_error()
        )));
    }
    if size != size_of_val(&peer) as libc::socklen_t || peer.uid != euid() {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "A process of another user tried to use the control channel.",
        ));
    }
    if peer.pid <= 0 {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "The control channel peer has no valid process ID.",
        ));
    }

    let mut raw_pidfd: libc::c_int = -1;
    let mut pidfd_size = size_of_val(&raw_pidfd) as libc::socklen_t;
    // SAFETY: `raw_pidfd` and `pidfd_size` are live stack values with `pidfd_size == size_of::<c_int>()`.
    let pidfd_rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut raw_pidfd).cast(),
            &raw mut pidfd_size,
        )
    };
    if pidfd_rc < 0 || pidfd_size != size_of_val(&raw_pidfd) as libc::socklen_t || raw_pidfd < 0 {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            format!(
                "Could not verify the user namespace of the control peer: {}.",
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `getsockopt(SO_PEERPIDFD)` returned a fresh open file descriptor owned solely here.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };

    let self_ns = fs::metadata("/proc/self/ns/user").map_err(|e| {
        internal(format!(
            "Could not inspect own user namespace for control check: {e}."
        ))
    })?;
    let peer_ns = fs::metadata(format!("/proc/{}/ns/user", peer.pid)).map_err(|_| {
        Refusal::new(
            RefusalKind::UnsafeFolder,
            "Could not inspect the user namespace of the control peer.",
        )
    })?;
    let mut poll_pid = [watch(Some(&pidfd), libc::POLLIN)];
    wait(&mut poll_pid, Some(Duration::ZERO), None)?;
    if poll_pid[0].revents != 0 {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "The control channel peer exited before verification completed.",
        ));
    }
    if (peer_ns.dev(), peer_ns.ino()) != (self_ns.dev(), self_ns.ino()) {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "A process in another user namespace tried to use the control channel.",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct PendingClient {
    stream: UnixStream,
    buf: Vec<u8>,
    accepted_at: Instant,
}

enum ClientPoll {
    Waiting,
    Ready(ControlRequest),
    DropClient,
}

fn poll_pending_client(client: &mut PendingClient) -> ClientPoll {
    let mut scratch = [0u8; 2048];
    loop {
        let needed = if client.buf.len() >= 4 {
            let len =
                u32::from_be_bytes([client.buf[0], client.buf[1], client.buf[2], client.buf[3]])
                    as usize;
            if len == 0 || len > MAX_CONTROL_FRAME {
                return ClientPoll::DropClient;
            }
            let total = 4 + len;
            if client.buf.len() >= total {
                return match serde_json::from_slice::<ControlRequest>(&client.buf[4..total]) {
                    Ok(req) => ClientPoll::Ready(req),
                    Err(_) => ClientPoll::DropClient,
                };
            }
            total
        } else {
            4 + MAX_CONTROL_FRAME
        };

        let max_read = (needed - client.buf.len()).min(scratch.len());
        match client.stream.read(&mut scratch[..max_read]) {
            Ok(0) => return ClientPoll::DropClient,
            Ok(n) => client.buf.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                return if client.accepted_at.elapsed() >= ACCEPT_IO_TIMEOUT {
                    ClientPoll::DropClient
                } else {
                    ClientPoll::Waiting
                };
            }
            Err(_) => return ClientPoll::DropClient,
        }
    }
}

/// Supervisor-owned `RUN.ctl` listener. Unlinks its socket on drop.
#[derive(Debug)]
pub struct ControlListener {
    listener: UnixListener,
    socket_name: String,
    dir: CheckedDir,
    pending: Vec<PendingClient>,
}

impl ControlListener {
    /// Binds `$XDG_RUNTIME_DIR/sandyard/RUN.ctl` inside the verified `0700` runtime folder.
    pub fn bind(paths: &SandyardPaths, run_id: &RunId) -> SandyardResult<Self> {
        let dir = ensure_private_dir(&paths.runtime_dir)?;
        let socket_name = format!("{}.ctl", run_id.as_str());
        // Bind through `/proc/self/fd/N/...` to pin the verified directory and stay well below
        // Linux's 108-byte `sun_path` limit even inside deep workspace paths.
        let fd_socket = dir.fd_path().join(&socket_name);
        let listener = UnixListener::bind(&fd_socket)
            .map_err(|e| internal(format!("Could not open the control socket: {e}.")))?;
        fs::set_permissions(&fd_socket, Permissions::from_mode(0o600))
            .map_err(|e| internal(format!("Could not lock control socket permissions: {e}.")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| internal(format!("Could not configure the control socket: {e}.")))?;
        Ok(Self {
            listener,
            socket_name,
            dir,
            pending: Vec::new(),
        })
    }

    pub fn poll_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn pending_fds(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.pending.iter().map(|c| c.stream.as_fd())
    }

    pub(crate) fn next_timeout(&self) -> Option<Duration> {
        self.pending
            .iter()
            .map(|c| ACCEPT_IO_TIMEOUT.saturating_sub(c.accepted_at.elapsed()))
            .min()
    }

    /// Accepts newly queued connections without blocking and returns the next client that has sent
    /// a complete valid [`ControlRequest`]. Silent, malformed, or unauthorized connections never
    /// stall the supervisor loop.
    pub fn try_accept(&mut self) -> SandyardResult<Option<(ControlClient, ControlRequest)>> {
        loop {
            let (stream, _) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    break;
                }
                Err(e) => {
                    return Err(internal(format!(
                        "Could not accept on the control socket: {e}."
                    )));
                }
            };
            if check_peer_owner(&stream).is_err() {
                continue;
            }
            if stream.set_nonblocking(true).is_err() {
                continue;
            }
            if self.pending.len() >= MAX_PENDING_CLIENTS {
                self.pending.remove(0);
            }
            self.pending.push(PendingClient {
                stream,
                buf: Vec::new(),
                accepted_at: Instant::now(),
            });
        }

        let mut i = 0;
        while i < self.pending.len() {
            match poll_pending_client(&mut self.pending[i]) {
                ClientPoll::Waiting => i += 1,
                ClientPoll::DropClient => {
                    self.pending.remove(i);
                }
                ClientPoll::Ready(req) => {
                    let ready = self.pending.remove(i);
                    return Ok(Some((
                        ControlClient {
                            stream: ready.stream,
                        },
                        req,
                    )));
                }
            }
        }
        Ok(None)
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.dir.fd_path().join(&self.socket_name));
    }
}

/// One accepted, owner-verified control connection waiting for its acknowledgement.
pub struct ControlClient {
    stream: UnixStream,
}

impl ControlClient {
    pub fn reply(mut self, response: &ControlResponse) {
        if let Ok(frame) = encode_frame(response) {
            let _ = self
                .stream
                .set_nonblocking(false)
                .and_then(|()| self.stream.set_write_timeout(Some(REPLY_WRITE_TIMEOUT)))
                .and_then(|()| self.stream.write_all(&frame))
                .and_then(|()| self.stream.flush());
        }
    }
}

#[derive(Debug)]
enum SendFailure {
    /// The run's control socket is absent or refused a new connection.
    SocketGone,
    /// The peer accepted the connection and closed it before replying (EOF / reset).
    Disconnected,
    /// The run did not confirm within the caller's deadline.
    TimedOut(Duration),
    /// A hard security or protocol failure.
    Refusal(Refusal),
}

fn remaining_timeout(deadline: Instant, total: Duration) -> Result<Duration, SendFailure> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(SendFailure::TimedOut(total))
    } else {
        Ok(left)
    }
}

fn connect_unix_with_timeout(
    path: &Path,
    run_id: &RunId,
    deadline: Instant,
    total: Duration,
) -> Result<UnixStream, SendFailure> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `AF_UNIX` socket creation takes plain integer constants and no pointers.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(SendFailure::Refusal(internal(format!(
            "Could not create control client socket: {}.",
            io::Error::last_os_error()
        ))));
    }
    // SAFETY: `libc::socket` returned a new open file descriptor owned solely here.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(raw) });
    // SAFETY: `sockaddr_un` holds plain integer/byte fields for which all-zeros is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(SendFailure::Refusal(internal(
            "Control socket path does not fit an AF_UNIX address.",
        )));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    loop {
        let budget = remaining_timeout(deadline, total)?;
        stream.set_write_timeout(Some(budget)).map_err(|e| {
            SendFailure::Refusal(internal(format!(
                "Could not set control connect timeout: {e}."
            )))
        })?;
        // SAFETY: `stream` is a live `AF_UNIX` socket and `addr` holds a NUL-terminated
        // `sun_path` within `addr_len <= size_of::<sockaddr_un>()`.
        let rc = unsafe { libc::connect(stream.as_raw_fd(), (&raw const addr).cast(), addr_len) };
        if rc == 0 {
            return Ok(stream);
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            ErrorKind::Interrupted => continue,
            ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
                return Err(SendFailure::SocketGone);
            }
            ErrorKind::WouldBlock | ErrorKind::TimedOut => {
                return Err(SendFailure::TimedOut(total));
            }
            _ => {
                return Err(SendFailure::Refusal(internal(format!(
                    "Could not connect to the control channel of run {}: {err}.",
                    escape_name(run_id.as_str())
                ))));
            }
        }
    }
}

fn send_request_with_timeout(
    paths: &SandyardPaths,
    run_id: &RunId,
    request: &ControlRequest,
    timeout: Duration,
) -> Result<ControlResponse, SendFailure> {
    let deadline = Instant::now() + timeout;
    let dir = optional_anchor(&paths.runtime_dir)
        .map_err(SendFailure::Refusal)?
        .ok_or(SendFailure::SocketGone)?;
    private(&dir).map_err(SendFailure::Refusal)?;
    let sock_path = pinned(&dir).join(format!("{}.ctl", run_id.as_str()));
    let mut stream = connect_unix_with_timeout(&sock_path, run_id, deadline, timeout)?;
    check_peer_owner(&stream).map_err(SendFailure::Refusal)?;
    let frame = encode_frame(request).map_err(SendFailure::Refusal)?;
    let write_budget = remaining_timeout(deadline, timeout)?;
    stream
        .set_write_timeout(Some(write_budget))
        .and_then(|()| stream.write_all(&frame))
        .map_err(|e| match e.kind() {
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset => SendFailure::Disconnected,
            ErrorKind::WouldBlock | ErrorKind::TimedOut => SendFailure::TimedOut(timeout),
            _ => SendFailure::Refusal(internal(format!(
                "Could not send change to run {}: {e}.",
                escape_name(run_id.as_str())
            ))),
        })?;
    let read_budget = remaining_timeout(deadline, timeout)?;
    stream
        .set_read_timeout(Some(read_budget))
        .and_then(|()| decode_frame::<ControlResponse>(&mut stream))
        .map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => SendFailure::Disconnected,
            ErrorKind::WouldBlock | ErrorKind::TimedOut => SendFailure::TimedOut(timeout),
            _ => SendFailure::Refusal(internal(format!(
                "Run {} sent an invalid control acknowledgement: {e}.",
                escape_name(run_id.as_str())
            ))),
        })
}

/// Sends one framed [`ControlRequest`] to `run_id`'s `RUN.ctl` socket and returns its reply.
pub fn send_control_request(
    paths: &SandyardPaths,
    run_id: &RunId,
    request: &ControlRequest,
) -> SandyardResult<ControlResponse> {
    match send_request_with_timeout(paths, run_id, request, CLIENT_IO_TIMEOUT) {
        Ok(resp) => Ok(resp),
        Err(SendFailure::Refusal(r)) => Err(r),
        Err(SendFailure::TimedOut(limit)) => Err(internal(format!(
            "Run {} did not answer on its control channel within {:.1}s.",
            escape_name(run_id.as_str()),
            limit.as_secs_f64()
        ))),
        Err(SendFailure::SocketGone | SendFailure::Disconnected) => Err(Refusal::new(
            RefusalKind::YardStopped,
            format!(
                "Run {} is not accepting control commands.",
                escape_name(run_id.as_str())
            ),
        )),
    }
}

/// Sends one `allow --until-stop` request to exactly `run`'s control socket, and only there.
/// A refusal keeps the run's code, and `Ok` means that the run opened the
/// server and wrote it to its log and its guide. No socket, or nobody listening, means no
/// run with this ID is running. A late or lost answer leaves the outcome unknown: the owner
/// is told to look at the run's log or stop it, and the request is never sent again.
fn send_allow_until_stop(
    paths: &SandyardPaths,
    run: &RunId,
    server: &AllowedServer,
) -> SandyardResult<()> {
    let request = ControlRequest::AllowUntilStop {
        run: run.clone(),
        server: server.clone(),
    };
    match send_request_with_timeout(paths, run, &request, ALLOW_NOTIFY_TIMEOUT) {
        // A successful opening consumes the refusal. Even an open server can give this answer.
        Ok(ControlResponse::Refused { mut refusal })
            if refusal.code == crate::supervisor::NO_BLOCK_SEEN =>
        {
            refusal.message = format!(
                "The filter of this run has no unused refusal for {server} among the last 64 servers it refused. This request changed nothing. If the agent still cannot reach it, let it try once more before allowing it again."
            );
            Err(refusal)
        }
        Ok(ControlResponse::Refused { refusal }) => Err(refusal),
        Ok(ControlResponse::Ok { .. }) => Ok(()),
        Err(SendFailure::SocketGone | SendFailure::Disconnected) => Err(no_such_run(run, server)),
        Err(SendFailure::TimedOut(_)) => Err(until_stop_unknown(run)),
        Err(SendFailure::Refusal(refusal)) => Err(refusal),
    }
}

fn until_stop_unknown(run: &RunId) -> Refusal {
    Refusal::new(
        RefusalKind::InternalError,
        format!(
            "The outcome of `allow --until-stop` for run {} is unknown, because the run did not \
             answer in time. Look at its log with `sandyard log --run {}`, or stop it with \
             `sandyard stop --run {}`. It was not tried again.",
            escape_name(run.as_str()),
            escape_name(run.as_str()),
            escape_name(run.as_str())
        ),
    )
}

fn no_such_run(run: &RunId, server: &AllowedServer) -> Refusal {
    Refusal::new(
        RefusalKind::YardStopped,
        format!(
            "No run with ID {} is running, so `allow --until-stop` cannot open {server} for it.",
            escape_name(run.as_str()),
        ),
    )
}

/// The longest answer that `allow --until-stop` reads. A longer one is not `yes`.
const MAX_ANSWER: u64 = 64;

/// `allow --until-stop --run NAME SERVER`: ask one running yard to open a server until
/// that run stops. The port must be written out, also for 443, and the name and port are
/// checked exactly as for an ordinary `allow`. Before anything is sent, `warning` tells the
/// owner that the whole server on that port is open, also for uploads, and only the line
/// `yes` read from `answer` sends the request; an empty line, another word or the end of the
/// input sends nothing. Nothing is written to the rules. Returns the server that the run
/// opened.
pub fn run_allow_until_stop_command(
    paths: &SandyardPaths,
    target: &str,
    run: &RunId,
    answer: &mut dyn BufRead,
    warning: &mut dyn Write,
) -> SandyardResult<AllowedServer> {
    if !target.contains(':') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "With `--until-stop` the port must be written out, also for 443: {target:?} has none. Write it as NAME:PORT."
            ),
        ));
    }
    let server = validate_listed_server(target)?;
    // Only so that the owner is not asked about a run that has ended: the request itself
    // finds out again.
    if control_socket_path(paths, run).symlink_metadata().is_err() {
        return Err(no_such_run(run, &server));
    }
    let run_name = escape_name(run.as_str());
    write!(
        warning,
        "sandyard: warning: this opens all of {server} to run {run_name} until that run stops: \
         every path on that server and port, for downloads and for uploads. Anything in the yard \
         can then send data there. Nothing is saved for a later start.\n\
         Type yes to send the request, anything else sends nothing: "
    )
    .and_then(|()| warning.flush())
    .map_err(|e| {
        internal(format!(
            "Could not show the warning, so nothing was sent to run {run_name}: {e}."
        ))
    })?;
    let mut line = Vec::new();
    // An answer that cannot be read is no answer.
    let _ = answer.take(MAX_ANSWER).read_until(b'\n', &mut line);
    let line = line.strip_suffix(b"\n").unwrap_or(&line);
    if line.strip_suffix(b"\r").unwrap_or(line) != b"yes" {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            format!("The answer was not yes, so nothing was sent to run {run_name}."),
        ));
    }
    send_allow_until_stop(paths, run, &server)?;
    Ok(server)
}

/// Switches the model server off in one running yard over `RUN.ctl`, ending its model-route
/// process within two seconds. There is no `on` for the same run.
pub fn run_model_off_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run: Option<&RunId>,
) -> SandyardResult<()> {
    let (run_id, label, yard_check) = match run {
        Some(run_id) => {
            if project.is_some() || yard.is_some() {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    "Do not combine `--run` with `--project` or `--yard`.",
                )
                .with_hint("Use `--run NAME` alone, or `--project` / `--yard` without `--run`."));
            }
            (
                run_id.clone(),
                format!("run {}", escape_name(run_id.as_str())),
                None,
            )
        }
        None => {
            let project_dir = match project {
                Some(path) => path.to_path_buf(),
                None => std::env::current_dir()
                    .map_err(|e| internal(format!("Could not read the current directory: {e}.")))?,
            };
            let identity = identify_project(&project_dir)?;
            let (layout, folder) = crate::yards::find_open_yard(paths, &identity, None, yard)?;
            let Some(run_id) = running(&layout.yard_dir)? else {
                crate::yards::check_same_yard(paths, &layout.yard_id, &folder)?;
                return Err(Refusal::new(
                    RefusalKind::YardStopped,
                    format!("Yard {} is not running.", layout.yard_id),
                )
                .with_hint(
                    "Only a running yard can have its model server switched off. A new start \
                     without `--model-server` already starts closed.",
                ));
            };
            // A new yard can have the same name. From here on the socket belongs to this run alone.
            crate::yards::check_same_yard(paths, &layout.yard_id, &folder)?;
            (
                run_id,
                format!("yard {}", layout.yard_id),
                Some((layout.yard_dir, layout.yard_id, folder)),
            )
        }
    };
    send_model_off(
        paths,
        &run_id,
        &label,
        yard_check.as_ref().map(|(dir, _, _)| dir.as_path()),
        |dir| {
            if let Some((_, id, folder)) = &yard_check {
                crate::yards::check_same_yard(paths, id, folder)?;
            }
            running(dir)
        },
        crate::service::run_service_running,
    )
}

fn send_model_off(
    paths: &SandyardPaths,
    run_id: &RunId,
    label: &str,
    yard_dir: Option<&Path>,
    check_yard: impl FnOnce(&Path) -> SandyardResult<Option<RunId>>,
    check_run: impl FnOnce(&RunId) -> SandyardResult<bool>,
) -> SandyardResult<()> {
    let escaped_run = escape_name(run_id.as_str());
    match send_request_with_timeout(
        paths,
        run_id,
        &ControlRequest::ModelOff,
        MODEL_OFF_NOTIFY_TIMEOUT,
    ) {
        Ok(ControlResponse::Ok { .. }) => {
            let _ = writeln!(
                io::stdout(),
                "Model server switched off for {label} (run {escaped_run}). Open answers were cut \
                 and new requests will be refused for the rest of this run."
            );
            Ok(())
        }
        Ok(ControlResponse::Refused { refusal }) => Err(refusal),
        Err(SendFailure::Disconnected) => Err(Refusal::with_code(
            RefusalKind::YardBusy,
            "yard-not-confirmed",
            format!("Run {escaped_run} closed its control channel before confirming `model off`."),
        )
        .with_hint(format!(
            "The model server may still be open. Stop the yard with `sandyard stop --run \
             {escaped_run}`."
        ))),
        Err(SendFailure::SocketGone) => match yard_dir {
            Some(dir) => match check_yard(dir) {
                Ok(Some(active)) if active == *run_id => Err(Refusal::with_code(
                    RefusalKind::YardBusy,
                    "yard-not-confirmed",
                    format!(
                        "Could not confirm `model off` for {label}: control channel did not \
                         answer while run {escaped_run} still holds the yard."
                    ),
                )
                .with_hint(format!("Stop it with `sandyard stop --run {escaped_run}`."))),
                Ok(Some(_other)) => Err(Refusal::new(
                    RefusalKind::YardStopped,
                    format!(
                        "Run {escaped_run} is no longer running; {label} is now held by a \
                         different run."
                    ),
                )),
                Ok(None) => Err(Refusal::new(
                    RefusalKind::YardStopped,
                    format!("{label} is no longer running."),
                )),
                Err(_) => Err(Refusal::with_code(
                    RefusalKind::YardBusy,
                    "yard-not-confirmed",
                    format!(
                        "Could not confirm `model off` for {label}: control channel did not \
                         answer and the state of run {escaped_run} could not be read."
                    ),
                )
                .with_hint(format!("Stop it with `sandyard stop --run {escaped_run}`."))),
            },
            None => {
                if control_socket_path(paths, run_id).exists() {
                    return Err(Refusal::with_code(
                        RefusalKind::YardBusy,
                        "yard-not-confirmed",
                        format!(
                            "Could not confirm `model off` for {label}: control channel did not \
                             answer while run {escaped_run} may still be running."
                        ),
                    )
                    .with_hint(format!("Stop it with `sandyard stop --run {escaped_run}`.")));
                }
                match check_run(run_id) {
                    Ok(false) => Err(Refusal::new(
                        RefusalKind::YardStopped,
                        format!("{label} is no longer running."),
                    )),
                    Ok(true) | Err(_) => Err(Refusal::with_code(
                        RefusalKind::YardBusy,
                        "yard-not-confirmed",
                        format!(
                            "Could not confirm `model off` for {label}: control channel did not \
                             answer and the state of run {escaped_run} could not be confirmed \
                             stopped."
                        ),
                    )
                    .with_hint(format!("Stop it with `sandyard stop --run {escaped_run}`."))),
                }
            }
        },
        Err(SendFailure::TimedOut(_)) => Err(Refusal::with_code(
            RefusalKind::YardBusy,
            "yard-not-confirmed",
            format!(
                "Run {escaped_run} did not confirm `model off` within {:.1}s.",
                MODEL_OFF_NOTIFY_TIMEOUT.as_secs_f64(),
            ),
        )
        .with_hint(format!("Stop it with `sandyard stop --run {escaped_run}`."))),
        Err(SendFailure::Refusal(refusal)) => Err(refusal),
    }
}

fn running_in_matched(matched: &MatchedYard) -> SandyardResult<Option<RunId>> {
    for dir in [&matched.active_dir, &matched.yard_dir] {
        let Some(opened) = optional_anchor(dir)? else {
            continue;
        };
        if optional(&opened, ".lock")?.is_none() {
            continue;
        }
        return running(dir);
    }
    Ok(None)
}

/// Whether somebody holds this yard, for [`running_in_matched`] that has found no run in it. An
/// inspection failure says nothing about a start.
fn is_held(matched: &MatchedYard) -> bool {
    [&matched.active_dir, &matched.yard_dir]
        .into_iter()
        .any(|dir| is_in_use(dir).unwrap_or(false))
}

fn running_in_batch(batch: &[MatchedYard]) -> Vec<SandyardResult<Option<RunId>>> {
    if batch.len() <= 1 {
        return batch.iter().map(running_in_matched).collect();
    }
    let workers = batch.len().min(MAX_RUNNING_LOOKUP_WORKERS);
    let next = AtomicUsize::new(0);
    let mut results: Vec<Option<SandyardResult<Option<RunId>>>> =
        (0..batch.len()).map(|_| None).collect();
    let out = Mutex::new(&mut results);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(matched) = batch.get(idx) else {
                            break;
                        };
                        let res = running_in_matched(matched);
                        out.lock().unwrap_or_else(|e| e.into_inner())[idx] = Some(res);
                    }
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    });
    results
        .into_iter()
        .map(|entry| {
            entry.unwrap_or_else(|| Err(internal("Could not check whether a yard is running.")))
        })
        .collect()
}

fn run_still_holds_yard(matched: Option<&MatchedYard>, run_id: &RunId) -> bool {
    let Some(matched) = matched else {
        return false;
    };
    // An inspection failure cannot confirm that the run has ended.
    match running_in_matched(matched) {
        Ok(active) => active.as_ref() == Some(run_id),
        Err(_) => true,
    }
}

/// The same after its control has closed. The supervisor of a run that leaves a program behind
/// keeps the name of its run in the lock and holds it open until it has exited a moment later.
fn still_holds_after_its_control(matched: Option<&MatchedYard>, run_id: &RunId) -> bool {
    run_still_holds_yard(matched, run_id) && {
        std::thread::sleep(std::time::Duration::from_millis(300));
        run_still_holds_yard(matched, run_id)
    }
}

fn format_unconfirmed(yard: Option<&YardId>, run_id: Option<&RunId>, detail: &str) -> String {
    let detail = detail.trim_end_matches('.');
    match (yard, run_id) {
        (Some(y), Some(r)) => format!(
            "yard {} (run {}: {detail})",
            escape_name(y.as_str()),
            escape_name(r.as_str())
        ),
        (Some(y), None) => format!("yard {} ({detail})", escape_name(y.as_str())),
        (None, Some(r)) => format!("run {} ({detail})", escape_name(r.as_str())),
        (None, None) => detail.to_owned(),
    }
}

fn notify_deny_run(
    paths: &SandyardPaths,
    matched: Option<&MatchedYard>,
    run_id: &RunId,
    server: &AllowedServer,
) -> Result<Option<u64>, String> {
    let request = ControlRequest::Deny {
        server: server.clone(),
    };
    let yard = matched.map(|m| &m.yard_id);
    match send_request_with_timeout(paths, run_id, &request, DENY_NOTIFY_TIMEOUT) {
        Ok(ControlResponse::Ok { cut }) => Ok(Some(cut)),
        Ok(ControlResponse::Refused { refusal }) => {
            Err(format_unconfirmed(yard, Some(run_id), &refusal.message))
        }
        Err(SendFailure::SocketGone | SendFailure::Disconnected) => {
            if still_holds_after_its_control(matched, run_id) {
                return Err(format_unconfirmed(
                    yard,
                    Some(run_id),
                    "control channel did not answer",
                ));
            }
            Ok(None)
        }
        Err(SendFailure::TimedOut(limit)) => {
            if let Some(m) = matched {
                if !run_still_holds_yard(Some(m), run_id) {
                    return Ok(None);
                }
            } else if !control_socket_path(paths, run_id).exists() {
                return Ok(None);
            }
            Err(format_unconfirmed(
                yard,
                Some(run_id),
                &format!("did not confirm within {:.1}s", limit.as_secs_f64()),
            ))
        }
        Err(SendFailure::Refusal(refusal)) => {
            if let Some(m) = matched {
                if !run_still_holds_yard(Some(m), run_id) {
                    return Ok(None);
                }
            } else if !control_socket_path(paths, run_id).exists() {
                return Ok(None);
            }
            Err(format_unconfirmed(yard, Some(run_id), &refusal.message))
        }
    }
}

#[derive(Default)]
struct DenyProgress {
    seen_yards: HashSet<YardId>,
    notified_runs: HashSet<RunId>,
    runs: usize,
    total_cut: u64,
    denial_changed: bool,
    rules_changed: bool,
    preset_yards: BTreeMap<&'static str, Vec<String>>,
    rule_errors: Vec<(YardId, Refusal)>,
    unconfirmed: Vec<String>,
    /// Each run that confirmed, with its cut, or could not, with why.
    answers: Vec<(RunId, Result<u64, String>)>,
    /// What the locked edit established. A first start can still be using the draft folder.
    exclusion_stands: Option<bool>,
    /// No error means that the name was checked and the folder was gone or replaced.
    unverified_yard: Option<(YardId, Option<Refusal>)>,
}

/// A step of `deny` that comes after the exclusion is stored. Its failure keeps its kind, and
/// says that the exclusion stands.
fn after_stored<T>(
    server: &AllowedServer,
    holds_for: &str,
    result: SandyardResult<T>,
) -> SandyardResult<T> {
    result.map_err(|e| exclusion_stored(server, holds_for, e))
}

/// What a `--global` command says about each project whose exclusions could not be read. The
/// command worked, and only that project stops.
fn say_unreadable(out: &mut impl Write, unreadable: &[UnreadableExclusions]) {
    for UnreadableExclusions {
        project_id,
        file,
        reason,
    } in unreadable
    {
        let _ = writeln!(
            out,
            "Note: the exclusions of project {project_id} could not be read from {} ({}). Until that \
             file is repaired or moved, no yard of that project starts, and `allow` and `deny` \
             refuse there. Keep it as the list of what was denied: move it out of its folder, \
             for example to your home folder. From then on nothing is denied for that project, \
             so deny each server again there before you start a yard.",
            file.display(),
            reason.message
        );
    }
}

fn deny_reallow_command(server: &AllowedServer, global: bool, yard: Option<&YardId>) -> String {
    let scope = if global {
        DenialScope::Global
    } else if yard.is_some() {
        DenialScope::Yard
    } else {
        DenialScope::Project
    };
    allow_cmd_for_scope(scope, server, yard)
}

#[cfg(test)]
type BeforeDenyNotice = Box<dyn FnOnce(&mut DenyProgress)>;

#[cfg(test)]
thread_local! {
    static BEFORE_DENY_NOTICE: std::cell::RefCell<Option<BeforeDenyNotice>> =
        const { std::cell::RefCell::new(None) };
}

impl DenyProgress {
    /// A first start can move into its final name while we look for its run. Neither name
    /// is enough by itself to address a `deny --yard` to whatever run we found there.
    fn same_yard(&mut self, matched: &MatchedYard) -> bool {
        let Some(folder) = &matched.folder else {
            return true;
        };
        let published = (matched.active_dir != matched.yard_dir).then_some(&matched.yard_dir);
        let mut error = None;
        for path in std::iter::once(&matched.active_dir).chain(published) {
            match crate::yards::same_folder(path, folder) {
                Ok(true) => return true,
                Ok(false) => (),
                Err(e) => error = Some(e),
            }
        }
        self.unverified_yard = Some((matched.yard_id.clone(), error));
        false
    }

    fn collect_batch(
        &mut self,
        batch: &[MatchedYard],
        global: bool,
        server: &AllowedServer,
    ) -> Vec<(Option<MatchedYard>, RunId)> {
        let mut targets = Vec::new();
        let active_runs = running_in_batch(batch);
        for (matched, active) in batch.iter().zip(active_runs) {
            self.seen_yards.insert(matched.yard_id.clone());
            if let Some(kind) = matched.preset
                && let Ok(preset) = get_preset(kind)
                && preset.default_servers.contains(server)
            {
                self.preset_yards
                    .entry(kind.as_str())
                    .or_default()
                    .push(escape_name(matched.yard_id.as_str()));
            }
            match &matched.changed_rules {
                Ok(true) => {
                    self.rules_changed = true;
                    if global {
                        eprintln!(
                            "sandyard: note: also removed {server} from the own rules of yard {}.",
                            escape_name(matched.yard_id.as_str())
                        );
                    }
                }
                Ok(false) => (),
                Err(err) => self
                    .rule_errors
                    .push((matched.yard_id.clone(), err.clone())),
            }
            match active {
                Ok(Some(run_id)) => {
                    if self.notified_runs.insert(run_id.clone()) {
                        targets.push((Some(matched.clone()), run_id));
                    }
                }
                // A replacement without a run has no exclusion either.
                _ if !self.same_yard(matched) => (),
                Ok(None) => (),
                Err(err) => self.unconfirmed.push(format_unconfirmed(
                    Some(&matched.yard_id),
                    None,
                    &err.message,
                )),
            }
        }
        // The test hook models the notice after the edit. An early round while another
        // command holds the rules must not take it.
        #[cfg(test)]
        if let Some(hook) = BEFORE_DENY_NOTICE.take() {
            hook(self);
        }
        targets
    }

    fn notify_parallel(
        &mut self,
        paths: &SandyardPaths,
        targets: &[(Option<MatchedYard>, RunId)],
        server: &AllowedServer,
    ) {
        if targets.is_empty() {
            return;
        }
        // Both the early notice and the one after the edit take this path. A named
        // denial has exactly one target. The other kinds never pin a single folder.
        if let [(Some(matched), _)] = targets
            && !self.same_yard(matched)
        {
            return;
        }
        let outcomes: Vec<Result<Option<u64>, String>> = thread::scope(|scope| {
            let handles: Vec<_> = targets
                .iter()
                .map(|(matched, run_id)| {
                    scope.spawn(move || notify_deny_run(paths, matched.as_ref(), run_id, server))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("control notification worker failed".to_owned()))
                })
                .collect()
        });
        for ((_, run_id), outcome) in targets.iter().zip(outcomes) {
            match outcome {
                Ok(Some(cut)) => {
                    self.runs += 1;
                    self.total_cut += cut;
                    self.answers.push((run_id.clone(), Ok(cut)));
                }
                Ok(None) => (),
                Err(msg) => {
                    self.unconfirmed.push(msg.clone());
                    self.answers.push((run_id.clone(), Err(msg)));
                }
            }
        }
    }

    /// Adds what the runs answered before the wait of [`hold_for_deny`]. Its cuts count, and the
    /// answer of a run that has not answered since stands: that run has ended meanwhile.
    fn add_early(&mut self, early: DenyProgress) {
        self.total_cut += early.total_cut;
        for (run_id, answer) in early.answers {
            if self.answers.iter().any(|(later, _)| *later == run_id) {
                continue;
            }
            match answer {
                Ok(_) => self.runs += 1,
                Err(msg) => self.unconfirmed.push(msg),
            }
        }
    }

    fn warn_presets(&self, server: &AllowedServer, global: bool, yard: Option<&YardId>) {
        let reallow = deny_reallow_command(server, global, yard);
        for (preset_name, yards) in &self.preset_yards {
            let where_used = if yards.len() == 1 {
                format!("yard {}", yards[0])
            } else {
                format!("yards {}", yards.join(", "))
            };
            let model_note = if preset_supports_model_server(preset_name) {
                ", a supported `--model-server` run closes its cloud servers"
            } else {
                ""
            };
            eprintln!(
                "sandyard: warning: preset {preset_name} (used by {where_used}) requires {server}, so its next start will refuse until you run `{reallow}` (unless an active key route serves {server}{model_note}, or you run without preset {preset_name} via `sandyard run -- ...`)."
            );
        }
    }

    fn finish(
        self,
        server: &AllowedServer,
        global: bool,
        yard: Option<&YardId>,
    ) -> SandyardResult<bool> {
        if let Some((name, error)) = self.unverified_yard {
            let mut message =
                format!("Sandyard could not confirm the exclusion of {server} in yard {name}. ");
            let hint = match error {
                Some(e) => {
                    message += &format!("Could not check the yard folder ({}).", e.message);
                    e.hint
                        .unwrap_or_else(|| "Check the yard folder and try again.".into())
                }
                None => {
                    message += "The name no longer identifies the folder Sandyard checked. \
                                No request was sent to a replacement yard.";
                    "Look at `sandyard ls` and choose the yard again before repeating `deny`."
                        .into()
                }
            };
            for (_, err) in self.rule_errors {
                message.push(' ');
                message.push_str(&err.message);
            }
            return Err(
                Refusal::with_code(RefusalKind::YardBusy, "yard-not-confirmed", message)
                    .with_hint(hint),
            );
        }
        self.warn_presets(server, global, yard);
        let presets: Vec<&str> = self.preset_yards.keys().copied().collect();
        let changed_anything = self.denial_changed || self.rules_changed;
        if self.unconfirmed.is_empty() && self.rule_errors.is_empty() {
            say_denied(
                server,
                changed_anything,
                self.runs,
                self.total_cut,
                &presets,
            );
            return Ok(true);
        }
        if !self.unconfirmed.is_empty() {
            let other = match (self.runs, self.total_cut) {
                (0, _) => "no other running yard confirmed".to_owned(),
                (1, 1) => "1 other running yard confirmed and 1 open connection ended".to_owned(),
                (1, n) => format!("1 other running yard confirmed and {n} open connections ended"),
                (r, 1) => format!("{r} other running yards confirmed and 1 open connection ended"),
                (r, n) => {
                    format!("{r} other running yards confirmed and {n} open connections ended")
                }
            };
            let unconfirmed = self.unconfirmed.join("; ");
            let errs: Vec<String> = self
                .rule_errors
                .iter()
                .map(|(y, e)| format_unconfirmed(Some(y), None, &e.message))
                .collect();
            let errs = errs.join("; ");
            const UNRESPONSIVE: &str =
                "If a yard stays unresponsive, stop it with `sandyard stop`.";
            // Only what stands on the disk is said to stand there.
            let (message, hint) = match (errs.is_empty(), self.exclusion_stands) {
                (true, _) => (
                    format!(
                        "Updated rules for {server} ({other}), but could not confirm in: {unconfirmed}."
                    ),
                    format!(
                        "The rules on disk are updated, so a starting or paused yard removes the server and cuts its open connections as soon as its filter runs. {UNRESPONSIVE}"
                    ),
                ),
                (false, Some(true)) => (
                    format!(
                        "The exclusion of {server} is stored, but the own rules of these yards could not be changed: {errs}. Could not confirm in: {unconfirmed} ({other})."
                    ),
                    format!(
                        "The exclusion is stored, so a yard that starts removes the server. When the rule files can be written again, run the same `sandyard deny` once more. {UNRESPONSIVE}"
                    ),
                ),
                (false, stored) => {
                    let status = if stored == Some(false) {
                        format!(
                            "The exclusion of {server} is not on the disk: it could not be saved."
                        )
                    } else {
                        format!(
                            "Sandyard could not tell whether the exclusion of {server} is stored."
                        )
                    };
                    (
                        format!(
                            "{status} Rule file errors: {errs}. Could not confirm in: {unconfirmed} ({other})."
                        ),
                        format!(
                            "Repair what the rule file errors name, for example a full disk, and run the same `sandyard deny` again. {UNRESPONSIVE}"
                        ),
                    )
                }
            };
            return Err(
                Refusal::with_code(RefusalKind::YardBusy, "yard-not-confirmed", message)
                    .with_hint(hint),
            );
        }

        let mut iter = self.rule_errors.into_iter();
        let (first_yard, mut first_err) = iter.next().expect("checked non-empty");
        let rest: Vec<String> = std::iter::once(format_unconfirmed(
            Some(&first_yard),
            None,
            &first_err.message,
        ))
        .chain(iter.map(|(y, e)| format_unconfirmed(Some(&y), None, &e.message)))
        .collect();
        first_err.message = if self.exclusion_stands == Some(true) {
            let holds_for = if global {
                HOLDS_FOR_EVERY_YARD.to_owned()
            } else if let Some(y) = yard {
                format!("yard {y}")
            } else {
                HOLDS_FOR_PROJECT.to_owned()
            };
            format!(
                "The exclusion of {server} is stored, so it holds from the next start of {holds_for}, \
                 but the own rules of these yards could not be changed: {}.",
                rest.join("; ")
            )
        } else {
            format!(
                "Could not update rules for {server} in: {}.",
                rest.join("; ")
            )
        };
        Err(first_err)
    }
}

fn runtime_ctl_runs(paths: &SandyardPaths) -> SandyardResult<Vec<RunId>> {
    let Some(dir) = optional_anchor(&paths.runtime_dir)? else {
        return Ok(Vec::new());
    };
    private(&dir)?;
    let mut runs = Vec::new();
    for entry in names(&dir)? {
        if let Some(raw) = entry.strip_suffix(".ctl")
            && let Ok(id) = RunId::new(raw)
        {
            runs.push(id);
        }
    }
    Ok(runs)
}

fn preset_supports_model_server(preset_name: &str) -> bool {
    matches!(preset_name, "claude" | "codex")
}

fn say_denied(
    server: &AllowedServer,
    changed_anything: bool,
    runs: usize,
    cut: u64,
    presets: &[&str],
) {
    let any_model = presets.iter().any(|p| preset_supports_model_server(p));
    let all_model = presets.iter().all(|p| preset_supports_model_server(p));
    let exception = match (any_model, all_model) {
        (true, true) => "unless a key route or supported --model-server applies",
        (true, false) => {
            "unless a key route, or supported --model-server for claude/codex, applies"
        }
        (false, _) => "unless a key route applies",
    };
    let preset_note = match presets {
        [] => None,
        [one] => Some(format!(
            "required by preset {one}; next start refuses until allowed ({exception})"
        )),
        many => Some(format!(
            "required by presets {}; next start refuses until allowed ({exception})",
            many.join(", ")
        )),
    };
    let line = if !changed_anything && cut == 0 {
        format!("Already denied: {server} (nothing changed).\n")
    } else {
        match (runs, cut, preset_note) {
            (0, _, None) => format!("Denied: {server}\n"),
            (0, _, Some(note)) => format!("Denied: {server} ({note}).\n"),
            (_, 1, None) => format!("Denied: {server} (1 open connection ended).\n"),
            (_, 1, Some(note)) => {
                format!("Denied: {server} (1 open connection ended; {note}).\n")
            }
            (_, n, None) => format!("Denied: {server} ({n} open connections ended).\n"),
            (_, n, Some(note)) => {
                format!("Denied: {server} ({n} open connections ended; {note}).\n")
            }
        }
    };
    let _ = io::stdout().write_all(line.as_bytes());
}

/// Key grants and push settings that a server denial does not revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenServerRoutes {
    /// Sorted escaped key names still bound to this server, or `Err(())` when stored keys could
    /// not be checked.
    pub key_names: Result<Vec<String>, ()>,
    /// Whether the GitHub push route remains open for the denied scope.
    pub push_open: bool,
}

/// Writes the two remaining-route notes (stored keys and GitHub pushing) for `server`.
pub(crate) fn write_open_route_notes(
    server: &AllowedServer,
    yard: Option<&YardId>,
    global: bool,
    routes: &OpenServerRoutes,
    out: &mut impl Write,
) {
    match &routes.key_names {
        Ok(names) => {
            for name in names {
                let advice = if global {
                    "A yard with a grant may still use its route. See the grants with `sandyard key ls`.".to_owned()
                } else {
                    let revoke = printed::in_project("sandyard key revoke");
                    format!(
                        "A yard of this project may still use its route. To end access through this key for the project, run `{revoke} -- {name}`."
                    )
                };
                let _ = writeln!(
                    out,
                    "Note: stored key {name} is bound to {server}. {advice}"
                );
            }
        }
        Err(()) => {
            let _ = writeln!(
                out,
                "Note: the stored keys could not be checked, so a yard may still reach {server} with a key. See `sandyard key ls`."
            );
        }
    }
    if routes.push_open {
        let line = if global {
            format!(
                "Note: pushing is on for at least one project; those yards keep pushing through {} until you run `sandyard push off` in each of those projects.",
                server.host
            )
        } else if let Some(y) = yard {
            // Only this yard, and in the project that the owner named.
            format!(
                "Note: pushing is on for yard {y}; it keeps pushing through {} until you run `{}`.",
                server.host,
                printed::here_for("sandyard push off", y)
            )
        } else {
            format!(
                "Note: pushing is on for this project; yards keep pushing through {} until you run `{}`.",
                server.host,
                printed::in_project("sandyard push off")
            )
        };
        let _ = writeln!(out, "{line}");
    }
}

/// Finds grants that may still reach `server` after `sandyard deny` (never reading secrets) and
/// formats their notes with [`write_open_route_notes`]. Does not affect `deny`'s own success or
/// failure.
fn say_still_reachable_routes(
    paths: &SandyardPaths,
    server: &AllowedServer,
    project: Option<(&str, &str)>,
    yard: Option<&YardId>,
    out: &mut impl Write,
) {
    // Pushing is indexed by project ID. Key grants use the separate repository grant ID.
    let global = project.is_none();
    let key_names = crate::keys::list_stored_keys(paths)
        .map(|keys| {
            keys.into_iter()
                .filter(|key| match project {
                    Some((_, grant)) => crate::keys::key_allows_project(key, grant),
                    None => key.projects.as_ref().is_some_and(|p| !p.is_empty()),
                })
                .map(|key| key.binding)
                .filter(|b| b.host.eq_ignore_ascii_case(&server.host) && b.port == server.port)
                .map(|b| b.name)
                .collect()
        })
        .map_err(|_| ());
    let push_open =
        if server.port == 443 && matches!(server.host.as_str(), "github.com" | "api.github.com") {
            if global {
                crate::push::github::is_pushing_enabled_anywhere(paths)
            } else {
                project.is_some_and(|(pid, _)| {
                    crate::push::github::is_pushing_enabled_for_project(paths, pid, yard)
                })
            }
        } else {
            false
        };
    let routes = OpenServerRoutes {
        key_names,
        push_open,
    };
    write_open_route_notes(server, yard, global, &routes, out);
}

/// The rest of a global `deny`: each running yard closes `server`, and the lists of the yards that
/// came in the meantime lose it. Returns whether `Denied` was said.
fn deny_in_every_yard(
    paths: &SandyardPaths,
    server: &AllowedServer,
    mut progress: DenyProgress,
    first_batch: &[MatchedYard],
    early: DenyProgress,
) -> SandyardResult<bool> {
    let mut first_targets = progress.collect_batch(first_batch, true, server);
    for run_id in after_stored(server, HOLDS_FOR_EVERY_YARD, runtime_ctl_runs(paths))? {
        if progress.notified_runs.insert(run_id.clone()) {
            first_targets.push((None, run_id));
        }
    }
    progress.notify_parallel(paths, &first_targets, server);

    for _ in 1..MAX_SYNC_PASSES {
        let Some(batch) = after_stored(
            server,
            HOLDS_FOR_EVERY_YARD,
            sync_global_denial_pass(paths, server, &progress.seen_yards),
        )?
        else {
            break;
        };
        let mut targets = progress.collect_batch(&batch, true, server);
        for run_id in after_stored(server, HOLDS_FOR_EVERY_YARD, runtime_ctl_runs(paths))? {
            if progress.notified_runs.insert(run_id.clone()) {
                targets.push((None, run_id));
            }
        }
        if batch.is_empty() && targets.is_empty() {
            break;
        }
        progress.notify_parallel(paths, &targets, server);
    }
    progress.add_early(early);
    progress.finish(server, true, None)
}

/// Takes `target` (`NAME` or `NAME:PORT`) away from the rules, persists the exclusion for the
/// selected scope, and cuts open connections in every matching running yard, `--live` or not.
///
/// Always writes the persistent exclusion and rules file(s) first and notifies running yards
/// second (in parallel, with a short per-yard timeout), so one unresponsive yard cannot delay
/// cutting the others and a yard starting in between reads the updated exclusions. When another
/// command holds the rules, the running yards are also told once before, see [`hold_for_deny`].
pub fn run_deny_command(
    paths: &SandyardPaths,
    target: &str,
    global: bool,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let mut progress = DenyProgress::default();

    if global {
        if yard.is_some() || project.is_some() {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "--global cannot be combined with --yard or --project.",
            ));
        }
        let server = validate_listed_server(target)?;
        let (edit, early) = hold_for_deny(paths, true, &server, || {
            let runs = runtime_ctl_runs(paths).unwrap_or_default();
            runs.into_iter().map(|run| (None, run)).collect()
        })?;
        let GlobalDenialStart {
            server,
            denial_added,
            config_changed,
            batch: first_batch,
            unreadable,
        } = persist_global_denial_and_edit_initial(paths, target, &progress.seen_yards)?;
        progress.denial_changed = denial_added;
        progress.rules_changed = config_changed;
        progress.exclusion_stands = Some(true);

        // The exclusion is stored from here on. So what a project's damaged file means for it is
        // said also when a later step fails.
        let done = deny_in_every_yard(paths, &server, progress, &first_batch, early);
        drop(edit);
        say_unreadable(&mut io::stdout(), &unreadable);
        if done? {
            say_still_reachable_routes(paths, &server, None, None, &mut io::stdout());
        }
        return Ok(());
    }

    let server = validate_listed_server(target)?;
    let project_dir = match project {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().map_err(|e| {
            internal(format!(
                "Could not determine current working directory: {e}."
            ))
        })?,
    };
    let project = identify_project(&project_dir)?;

    // `deny --yard` needs a yard, so without the folder of Sandyard's data it refuses anyway.
    let (edit, early) = hold_for_deny(paths, yard.is_none(), &server, || {
        // Only to find the yards: nothing is changed.
        let unchanged = |_: &YardId, _: &fs::File, _: &Path| -> SandyardResult<bool> { Ok(false) };
        let none = HashSet::new();
        let matched = edit_matching_yards(paths, &project, yard, &none, false, unchanged);
        let matched = matched.unwrap_or_default();
        let runs = running_in_batch(&matched);
        let runs = matched.into_iter().zip(runs);
        runs.filter_map(|(matched, run)| Some((Some(matched), run.ok()??)))
            .collect()
    })?;
    let (inherited, first_batch) = if let Some(explicit_yard) = yard {
        let (stored, inherited, batch) = persist_yard_denial_and_edit_initial(
            paths,
            &project,
            explicit_yard,
            &server,
            &progress.seen_yards,
        )?;
        progress.exclusion_stands = stored;
        (inherited, batch)
    } else {
        let (denial_added, inherited, batch) = persist_project_denial_and_edit_initial(
            paths,
            &project,
            &server,
            &progress.seen_yards,
        )?;
        progress.denial_changed = denial_added;
        progress.exclusion_stands = Some(true);
        (inherited, batch)
    };

    // A later allow must not reopen the server before this deny reaches the live filter.
    // The separate lock of the exclusions was released when the disk edits finished.
    if !first_batch.is_empty() {
        let first_targets = progress.collect_batch(&first_batch, false, &server);
        progress.notify_parallel(paths, &first_targets, &server);

        if yard.is_none() {
            for _ in 1..MAX_SYNC_PASSES {
                let Some(batch) = after_stored(
                    &server,
                    HOLDS_FOR_PROJECT,
                    sync_project_denial_pass(paths, &project, &server, &progress.seen_yards),
                )?
                else {
                    break;
                };
                if batch.is_empty() {
                    break;
                }
                let targets = progress.collect_batch(&batch, false, &server);
                progress.notify_parallel(paths, &targets, &server);
            }
        }
    }

    drop(edit);
    if yard.is_none() && inherited.contains(&server) {
        eprintln!(
            "sandyard: note: {server} is excluded for every yard of this project (including new ones), and remains in the global list for other projects; use `sandyard deny --global {server}` to exclude it everywhere."
        );
    }

    progress.add_early(early);
    if progress.finish(&server, false, yard)? {
        say_still_reachable_routes(
            paths,
            &server,
            Some((&project.project_id, &project.grant_id)),
            yard,
            &mut io::stdout(),
        );
    }
    Ok(())
}

/// `deny` waits only [`DENY_EDIT_WAIT`] for an `allow` or another `deny` that still changes the
/// lists and the exclusions: the owner may need the server closed now. So before that wait, the
/// runs that `running` names close it, and what they answered comes back, for
/// [`DenyProgress::add_early`]. They hear it again after the exclusion is stored, because the other
/// command can open it again meanwhile. After the wait `deny` goes on, and says what it cannot
/// make sure.
fn hold_for_deny(
    paths: &SandyardPaths,
    create: bool,
    server: &AllowedServer,
    running: impl FnOnce() -> Vec<(Option<MatchedYard>, RunId)>,
) -> SandyardResult<(RulesEdit, DenyProgress)> {
    let mut edit = lock_rules_edit(paths, create, Duration::ZERO)?;
    let mut first = DenyProgress::default();
    if matches!(edit, RulesEdit::Busy) {
        first.notify_parallel(paths, &running(), server);
        edit = lock_rules_edit(paths, create, DENY_EDIT_WAIT)?;
    }
    if matches!(edit, RulesEdit::Busy) {
        eprintln!(
            "sandyard: warning: another `sandyard allow` or `sandyard deny` still changes the rules, so this `deny` goes on without waiting for it. Sandyard cannot make sure that the other command does not open {server} again: when it has ended, run this `deny` once more."
        );
    }
    Ok((edit, first))
}

/// What one running yard has done with an `allow`.
#[derive(Debug, PartialEq, Eq)]
enum AllowAnswer {
    /// A `--live` yard: the name is open now.
    Open,
    /// A yard without `--live`: nono's list holds until its next start.
    NextStart,
    /// The list of this `--live` run does not include the name.
    OwnList,
    /// A key, a key route or pushing closes the direct way for this whole run.
    OnlyRoute,
    /// A model server run keeps this preset's cloud or sign-in server closed.
    ModelClosed,
    /// The run has ended meanwhile, so its next start reads the rules.
    Gone,
}

fn notify_allow_run(
    paths: &SandyardPaths,
    matched: Option<&MatchedYard>,
    run_id: &RunId,
    server: &AllowedServer,
) -> Result<AllowAnswer, String> {
    let request = ControlRequest::Allow {
        server: server.clone(),
    };
    let yard = matched.map(|m| &m.yard_id);
    let has_ended = || match matched {
        Some(m) => !run_still_holds_yard(Some(m), run_id),
        None => !control_socket_path(paths, run_id).exists(),
    };
    match send_request_with_timeout(paths, run_id, &request, ALLOW_NOTIFY_TIMEOUT) {
        Ok(ControlResponse::Ok { .. }) => Ok(AllowAnswer::Open),
        Ok(ControlResponse::Refused { refusal }) if refusal.code == NOT_LIVE => {
            Ok(AllowAnswer::NextStart)
        }
        Ok(ControlResponse::Refused { refusal }) if refusal.code == NOT_ON_THIS_LIST => {
            Ok(AllowAnswer::OwnList)
        }
        // A stored key keeps the direct way closed for this run, as its route would.
        Ok(ControlResponse::Refused { refusal })
            if [ONLY_A_ROUTE, OPENS_A_KEY, KEY_WITHOUT_PROJECT].contains(&&*refusal.code) =>
        {
            Ok(AllowAnswer::OnlyRoute)
        }
        Ok(ControlResponse::Refused { refusal }) if refusal.code == CLOSED_FOR_MODEL => {
            Ok(AllowAnswer::ModelClosed)
        }
        Ok(ControlResponse::Refused { refusal }) => {
            Err(format_unconfirmed(yard, Some(run_id), &refusal.message))
        }
        Err(SendFailure::SocketGone | SendFailure::Disconnected)
            if match matched {
                Some(m) => !still_holds_after_its_control(Some(m), run_id),
                None => has_ended(),
            } =>
        {
            Ok(AllowAnswer::Gone)
        }
        Err(SendFailure::SocketGone | SendFailure::Disconnected) => Err(format_unconfirmed(
            yard,
            Some(run_id),
            "control channel did not answer",
        )),
        Err(SendFailure::TimedOut(_) | SendFailure::Refusal(_)) if has_ended() => {
            Ok(AllowAnswer::Gone)
        }
        Err(SendFailure::TimedOut(limit)) => Err(format_unconfirmed(
            yard,
            Some(run_id),
            &format!("did not confirm within {:.1}s", limit.as_secs_f64()),
        )),
        Err(SendFailure::Refusal(refusal)) => {
            Err(format_unconfirmed(yard, Some(run_id), &refusal.message))
        }
    }
}

/// Adds `target` (`NAME` or `NAME:PORT`) to the rules of one yard, or to `config.toml` with
/// `global`, clears the matching exclusion scope, and opens it at once in running `--live` yards.
pub fn run_allow_command(
    paths: &SandyardPaths,
    target: &str,
    global: bool,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let outcome = write_allowed_server_full(paths, target, project, yard, global)?;
    let server = outcome.server;
    if let Some(note) = crate::hints::never_reached_note(&server) {
        eprintln!("{note}");
    }
    let mut now = AllowedNow::default();
    let mut remaining_projects = 0usize;
    let mut unreadable = Vec::new();
    let mut unlisted = None;
    // The yards that a taken-back project exclusion opens from their next start.
    let mut opened = Vec::new();

    // The answer says "Allowed" only for the yards where the name is open. Every other yard of
    // the project is named with the one command that opens the name there.
    let targets: Vec<(Option<MatchedYard>, RunId)> = match outcome.targets {
        AllowTargets::SingleYard(layout) => {
            now.yard = Some(layout.yard_id.clone());
            let matched = matched_layout(&layout);
            match running_in_matched(&matched) {
                Ok(Some(run_id)) => vec![(Some(matched), run_id)],
                Ok(None) => {
                    now.held = usize::from(is_held(&matched));
                    Vec::new()
                }
                Err(err) => {
                    let detail = format_unconfirmed(Some(&layout.yard_id), None, &err.message);
                    return Err(not_confirmed(&server, &now, &[detail]));
                }
            }
        }
        AllowTargets::Global {
            remaining_projects: count,
            still_closed,
            unreadable: could_not_read,
        } => {
            remaining_projects = count;
            let still_closed = still_closed.unwrap_or_else(|e| {
                unlisted = Some(e.message);
                Vec::new()
            });
            let here = identify_project(Path::new(".")).ok();
            now.stays_closed = still_closed
                .iter()
                .map(|yard| {
                    let command = || allow_cmd_for_scope(DenialScope::Yard, &server, Some(yard));
                    let root = crate::yards::recorded_root(paths, yard);
                    let line = match root {
                        Some(root)
                            if here
                                .as_ref()
                                .and_then(|project| project.git_common_dir.parent())
                                != Some(root.as_path()) =>
                        {
                            printed::in_project_path(&root, command)
                        }
                        _ => command(),
                    };
                    (yard.clone(), line)
                })
                .collect();
            // The name stays closed in a yard of its own accord, or in a project whose exclusion
            // stands or cannot be read, so the first line says what was written and not "Allowed".
            if !still_closed.is_empty()
                || count > 0
                || !could_not_read.is_empty()
                || unlisted.is_some()
            {
                now.written = Some(Written::GlobalList);
            }
            unreadable = could_not_read;
            // First the runs that can be asked, so that a start in between counts as one of the two.
            let runs = runtime_ctl_runs(paths)?;
            now.held = held_without_these_runs(paths, &runs);
            runs.into_iter().map(|run_id| (None, run_id)).collect()
        }
        AllowTargets::ProjectClearedNoYard { named } => {
            if !named {
                now.written = Some(Written::Project {
                    now: Vec::new(),
                    later: Vec::new(),
                });
            }
            Vec::new()
        }
        AllowTargets::ProjectClearedManyYards {
            yards: matched_yards,
            still_closed,
        } => {
            now.stays_closed = with_yard_commands(&server, &still_closed);
            opened = matched_yards
                .iter()
                .map(|matched| matched.yard_id.clone())
                .filter(|yard_id| !still_closed.contains(yard_id))
                .collect();
            if !still_closed.is_empty() {
                now.written = Some(Written::Project {
                    now: Vec::new(),
                    later: opened.clone(),
                });
            }
            let active = running_in_batch(&matched_yards);
            let mut out = Vec::new();
            let mut lookup_unconfirmed = Vec::new();
            for (m, res) in matched_yards.into_iter().zip(active) {
                match res {
                    Ok(Some(run_id)) => out.push((Some(m), run_id)),
                    Ok(None) => now.held += usize::from(is_held(&m)),
                    Err(err) => lookup_unconfirmed.push(format_unconfirmed(
                        Some(&m.yard_id),
                        None,
                        &err.message,
                    )),
                }
            }
            if !lookup_unconfirmed.is_empty() {
                // No running yard was asked, so a route there could still close the direct way.
                now.written = Some(Written::Project {
                    now: Vec::new(),
                    later: Vec::new(),
                });
                return Err(not_confirmed(&server, &now, &lookup_unconfirmed));
            }
            out
        }
    };

    let answers: Vec<(Option<YardId>, Result<AllowAnswer, String>)> = thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|(matched, run_id)| {
                let server = &server;
                let yard_id = matched.as_ref().map(|matched| matched.yard_id.clone());
                let handle =
                    scope.spawn(move || notify_allow_run(paths, matched.as_ref(), run_id, server));
                (yard_id, handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(yard_id, handle)| {
                let answer = handle
                    .join()
                    .unwrap_or_else(|_| Err("control notification worker failed".to_owned()));
                (yard_id, answer)
            })
            .collect()
    });
    // The lists are written even when a running yard does not confirm the change.
    let note = (remaining_projects > 0).then(|| {
        let arg = crate::rules::server_cli_arg(&server);
        if remaining_projects == 1 {
            format!(
                "Note: 1 project still excludes {server}; run `sandyard allow {arg}` in that project to open it there."
            )
        } else {
            format!(
                "Note: {remaining_projects} projects still exclude {server}; run `sandyard allow {arg}` in each of those projects to open it there."
            )
        }
    });
    if let Err(mut err) = apply_allow_answers(&server, &mut now, global, opened, answers) {
        if let Some(note) = note {
            err.message.push('\n');
            err.message.push_str(&note);
        }
        return Err(err);
    }
    let mut stdout = io::stdout();
    let _ = stdout.write_all(texts::allowed_now(&server, &now).as_bytes());
    if let Some(note) = note {
        let _ = writeln!(stdout, "{note}");
    }
    if let Some(why) = unlisted {
        let _ = writeln!(
            stdout,
            "Note: the yards could not be listed ({why}), so whether {server} stays closed in one \
             of them is not known. Each start names what it took off its list."
        );
    }
    say_unreadable(&mut stdout, &unreadable);
    Ok(())
}

fn apply_allow_answers(
    server: &AllowedServer,
    now: &mut AllowedNow,
    global: bool,
    opened: Vec<YardId>,
    answers: Vec<(Option<YardId>, Result<AllowAnswer, String>)>,
) -> SandyardResult<()> {
    // A silent yard may also have a route that keeps the direct way closed. A live run
    // can lack a server that the selected worktree adds at the next start.
    if now.yard.is_none()
        && now.written.is_none()
        && answers.iter().any(|(_, answer)| {
            matches!(
                answer,
                Ok(AllowAnswer::OnlyRoute | AllowAnswer::ModelClosed) | Err(_)
            ) || (!global && matches!(answer, Ok(AllowAnswer::OwnList)))
        })
    {
        now.written = Some(if global {
            Written::GlobalList
        } else {
            Written::Project {
                now: Vec::new(),
                later: opened,
            }
        });
    }
    let mut unconfirmed = Vec::new();
    for (yard_id, answer) in answers {
        if matches!(
            answer,
            Ok(AllowAnswer::OnlyRoute | AllowAnswer::ModelClosed) | Err(_)
        ) && let Some(Written::Project { later, .. }) = &mut now.written
        {
            later.retain(|other| yard_id.as_ref() != Some(other));
        }
        match answer {
            Ok(AllowAnswer::Open) => {
                now.open += 1;
                // Keep the selected worktree's answer for the next start as well.
                if let Some(Written::Project { now: open_now, .. }) = &mut now.written
                    && let Some(yard_id) = yard_id
                {
                    // The live run can have started in another worktree. Its reply tells
                    // us more about this run than the selected worktree's settings do.
                    now.stays_closed.retain(|(other, _)| other != &yard_id);
                    open_now.push(yard_id);
                }
            }
            Ok(AllowAnswer::NextStart) => now.next_start += 1,
            Ok(AllowAnswer::OwnList) => now.own_list += 1,
            Ok(AllowAnswer::OnlyRoute) => now.only_route += 1,
            Ok(AllowAnswer::ModelClosed) => now.model_closed += 1,
            Ok(AllowAnswer::Gone) => (),
            Err(detail) => unconfirmed.push(detail),
        }
    }
    if !unconfirmed.is_empty() {
        return Err(not_confirmed(server, now, &unconfirmed));
    }
    Ok(())
}

/// Each yard with the command that opens `server` there, as the answer of `allow` names them.
fn with_yard_commands(server: &AllowedServer, yards: &[YardId]) -> Vec<(YardId, String)> {
    yards
        .iter()
        .map(|yard| {
            let command = allow_cmd_for_scope(DenialScope::Yard, server, Some(yard));
            (yard.clone(), command)
        })
        .collect()
}

/// The yard whose rules `allow` has written, as [`running_in_matched`] looks for its run.
fn matched_layout(layout: &YardLayout) -> MatchedYard {
    MatchedYard {
        yard_id: layout.yard_id.clone(),
        folder: None,
        active_dir: layout.yard_dir.clone(),
        yard_dir: layout.yard_dir.clone(),
        preset: None,
        changed_rules: Ok(true),
    }
}

fn not_confirmed(server: &AllowedServer, now: &AllowedNow, unconfirmed: &[String]) -> Refusal {
    Refusal::with_code(
        RefusalKind::YardBusy,
        "yard-not-confirmed",
        texts::allow_not_confirmed(server, now, &unconfirmed.join("; ")),
    )
    .with_hint(texts::allow_not_confirmed_hint(server, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::validate_server_target;

    /// A run ID with a comma or a full stop right behind it names no run when it is copied along.
    #[test]
    fn an_unknown_until_stop_names_its_commands_whole() {
        let run = RunId::new("20261228T142731-188-120d7164").unwrap();
        let said = until_stop_unknown(&run).message;
        for command in ["log", "stop"] {
            let whole = format!("`sandyard {command} --run 20261228T142731-188-120d7164`");
            assert!(said.contains(&whole), "{said}");
        }
    }

    /// What a run answered before the wait of `deny` counts once, also when the run has ended
    /// before the second time. The control: a run that answers both times counts once, and its
    /// later answer stands.
    #[test]
    fn early_deny_answers_stand_for_runs_that_have_ended_since() {
        let [a, b] = ["run-a", "run-b"].map(|name| RunId::new(name).unwrap());
        let early = || DenyProgress {
            runs: 2,
            total_cut: 3,
            unconfirmed: vec!["run run-b (The log is full)".to_owned()],
            answers: vec![
                (a.clone(), Ok(3)),
                (b.clone(), Err("run run-b (The log is full)".to_owned())),
            ],
            ..DenyProgress::default()
        };
        let mut ended = DenyProgress::default();
        ended.add_early(early());
        assert_eq!((ended.runs, ended.total_cut), (1, 3));
        assert_eq!(ended.unconfirmed, ["run run-b (The log is full)"]);

        let mut answered = DenyProgress {
            runs: 2,
            total_cut: 1,
            answers: vec![(a.clone(), Ok(1)), (b.clone(), Ok(0))],
            ..DenyProgress::default()
        };
        answered.add_early(early());
        assert_eq!((answered.runs, answered.total_cut), (2, 4));
        assert!(
            answered.unconfirmed.is_empty(),
            "{:?}",
            answered.unconfirmed
        );
    }

    /// A run refused `deny` because its log is full, and the file of the yard could not be written
    /// either. The answer says what stands on the disk: not the exclusion when it is not there, and
    /// the exclusion alone when only the list failed. The control: without an error of a rule file
    /// the rules on disk are updated.
    #[test]
    fn an_unconfirmed_deny_says_only_what_stands_on_the_disk() {
        let server = validate_server_target("held.example").unwrap();
        let yard = YardId::new("one").unwrap();
        let said = |stands: bool, failed: bool| {
            let full = Refusal::new(
                RefusalKind::InternalError,
                "Could not write the rules (No space left on device).",
            );
            let progress = DenyProgress {
                unconfirmed: vec!["run run-1 (The log is full)".to_owned()],
                rule_errors: failed.then(|| (yard.clone(), full)).into_iter().collect(),
                exclusion_stands: Some(stands),
                ..DenyProgress::default()
            };
            let e = progress.finish(&server, false, Some(&yard)).unwrap_err();
            assert_eq!(e.code, "yard-not-confirmed", "{e:?}");
            assert!(e.message.contains("run run-1 (The log is full)"), "{e:?}");
            (e.message, e.hint.unwrap())
        };
        let (message, hint) = said(false, true);
        assert!(
            message.starts_with("The exclusion of held.example:443 is not on the disk:"),
            "{message}"
        );
        assert!(message.contains("No space left on device"), "{message}");
        assert!(
            !message.contains("Updated") && !hint.contains("updated"),
            "{hint}"
        );
        assert!(
            hint.contains("run the same `sandyard deny` again"),
            "{hint}"
        );
        let (message, hint) = said(true, true);
        assert!(
            message.starts_with("The exclusion of held.example:443 is stored"),
            "{message}"
        );
        assert!(message.contains("No space left on device"), "{message}");
        assert!(hint.starts_with("The exclusion is stored"), "{hint}");
        let (message, hint) = said(true, false);
        assert!(
            message.starts_with("Updated rules for held.example:443"),
            "{message}"
        );
        assert!(hint.starts_with("The rules on disk are updated"), "{hint}");
    }

    #[test]
    fn a_live_opening_in_another_worktree_only_speaks_for_this_run() {
        let server = validate_server_target("shop.example").unwrap();
        let one = YardId::new("one").unwrap();
        let mut now = AllowedNow {
            stays_closed: with_yard_commands(&server, std::slice::from_ref(&one)),
            written: Some(Written::Project {
                now: vec![],
                later: vec![],
            }),
            ..AllowedNow::default()
        };
        let answers = vec![(Some(one), Ok(AllowAnswer::Open))];
        apply_allow_answers(&server, &mut now, false, vec![], answers).unwrap();
        let said = texts::allowed_now(&server, &now);
        assert!(
            said.contains("now in yard one until this run ends"),
            "{said}"
        );
        assert!(!said.contains("stays closed"), "{said}");
    }

    #[test]
    fn global_allow_distinguishes_a_live_opening_from_the_list_for_later_starts() {
        let server = validate_server_target("shop.example").unwrap();
        let one = YardId::new("one").unwrap();
        let mut now = AllowedNow {
            stays_closed: with_yard_commands(&server, &[one]),
            written: Some(Written::GlobalList),
            ..AllowedNow::default()
        };
        let answers = vec![(None, Ok(AllowAnswer::Open))];
        apply_allow_answers(&server, &mut now, true, vec![], answers).unwrap();
        for said in [
            texts::allowed_now(&server, &now),
            texts::allow_not_confirmed(&server, &now, "another run"),
        ] {
            assert!(said.contains("open now in 1 running yard"), "{said}");
            assert!(!said.contains("stays closed in yard one"), "{said}");
            assert!(
                said.contains("the global list alone does not open it in yard one"),
                "{said}"
            );
            assert!(
                said.contains("`sandyard allow --yard one shop.example`"),
                "{said}"
            );
        }
    }

    #[test]
    fn dash_commands_in_allow_and_deny() {
        let server = validate_server_target("shop.example").unwrap();
        let yard = YardId::new("-demo").unwrap();
        let command = deny_reallow_command(&server, false, Some(&yard));
        printed::check_dash_commands(&command, 1);
        let now = AllowedNow {
            stays_closed: with_yard_commands(&server, std::slice::from_ref(&yard)),
            written: Some(Written::GlobalList),
            ..AllowedNow::default()
        };
        printed::check_dash_commands(&texts::allowed_now(&server, &now), 1);
        let routes = OpenServerRoutes {
            key_names: Ok(vec!["-demo".into()]),
            push_open: true,
        };
        let mut out = Vec::new();
        write_open_route_notes(&server, Some(&yard), false, &routes, &mut out);
        // The key and the yard named `-demo`.
        printed::check_dash_commands(&String::from_utf8(out).unwrap(), 2);
    }

    #[test]
    fn unconfirmed_global_allow_reports_routes_with_and_without_a_live_opening() {
        let server = validate_server_target("shop.example").unwrap();
        for live in [false, true] {
            let mut answers = vec![
                (None, Ok(AllowAnswer::OnlyRoute)),
                (None, Err("run c (timeout)".to_owned())),
            ];
            if live {
                answers.push((None, Ok(AllowAnswer::Open)));
            }
            let err =
                apply_allow_answers(&server, &mut AllowedNow::default(), true, vec![], answers)
                    .unwrap_err();
            assert_eq!(err.code, "yard-not-confirmed");
            let first = if live {
                "Allowed: shop.example:443. It is open now in 1 running yard with --live, and stays on the list for later starts."
            } else {
                "shop.example:443 is on the global list from the next start."
            };
            assert_eq!(
                err.message,
                format!(
                    "{first}\nWhether it is open now could not be confirmed in: run c (timeout).\n\
                    In 1 running yard shop.example:443 stays closed for direct connections while it runs, because of a key, a key route or pushing."
                )
            );
            let hint = err.hint.unwrap();
            assert!(
                hint.contains("allow --global") && !hint.contains("every next start"),
                "{hint}"
            );
        }
    }

    /// A live run can have started with another version of the approved settings.
    #[test]
    fn allow_does_not_call_a_confirmed_open_yard_closed() {
        let server = validate_server_target("shop.example").unwrap();
        let [one, two] = ["one", "two"].map(|name| YardId::new(name).unwrap());
        let mut now = AllowedNow {
            stays_closed: with_yard_commands(&server, &[one.clone(), two]),
            written: Some(Written::Project {
                now: vec![],
                later: vec![],
            }),
            ..AllowedNow::default()
        };
        let answers = vec![(Some(one), Ok(AllowAnswer::Open))];
        apply_allow_answers(&server, &mut now, false, vec![], answers).unwrap();
        let said = texts::allowed_now(&server, &now);
        assert!(
            said.contains("Allowed now in yard one until this run ends."),
            "{said}"
        );
        assert!(said.contains("It stays closed in yard two:"), "{said}");
        assert!(!said.contains("allow --yard one"), "{said}");

        // In the other direction only the next start has the server in its settings.
        let one = YardId::new("one").unwrap();
        let answers = vec![(Some(one.clone()), Ok(AllowAnswer::OwnList))];
        let mut now = AllowedNow::default();
        apply_allow_answers(&server, &mut now, false, vec![one], answers).unwrap();
        let said = texts::allowed_now(&server, &now);
        assert!(
            said.contains("Allowed from the next start in yard one."),
            "{said}"
        );
        assert!(said.contains("current list"), "{said}");
        assert!(!said.contains("list of its own"), "{said}");
    }

    #[test]
    fn unconfirmed_project_allow_promises_neither_the_route_nor_the_silent_yard() {
        let server = validate_server_target("shop.example").unwrap();
        let yard = |name| YardId::new(name).unwrap();
        let answers = vec![
            (Some(yard("a")), Ok(AllowAnswer::OnlyRoute)),
            (Some(yard("b")), Err("yard b (timeout)".to_owned())),
        ];
        let err = apply_allow_answers(
            &server,
            &mut AllowedNow::default(),
            false,
            vec![yard("a"), yard("b")],
            answers,
        )
        .unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed");
        assert_eq!(
            err.message,
            "The exclusion of shop.example:443 is taken back.\n\
             Whether it is open now could not be confirmed in: yard b (timeout).\n\
             In 1 running yard shop.example:443 stays closed for direct connections while it runs, because of a key, a key route or pushing."
        );
        let hint = err.hint.unwrap();
        assert!(
            hint.contains("allow --yard") && !hint.contains("every next start"),
            "{hint}"
        );
    }

    #[test]
    fn unconfirmed_allow_says_which_list_changed_without_guessing_about_the_yard() {
        let server = validate_server_target("shop.example").unwrap();
        let yard = YardId::new("a").unwrap();
        let mut now = AllowedNow {
            yard: Some(yard.clone()),
            ..AllowedNow::default()
        };
        let err = not_confirmed(&server, &now, &["yard a (timeout)".to_owned()]);
        assert_eq!(
            err.message,
            "shop.example:443 is on the list of yard a.\n\
            Whether it is open now could not be confirmed in: yard a (timeout)."
        );
        assert!(
            err.hint
                .unwrap()
                .contains("repeat the same `sandyard allow` command")
        );

        now.yard = None;
        let answers = vec![(Some(yard.clone()), Err("yard a (timeout)".to_owned()))];
        let err = apply_allow_answers(&server, &mut now, false, vec![yard], answers).unwrap_err();
        assert_eq!(
            err.message,
            "The exclusion of shop.example:443 is taken back.\n\
            Whether it is open now could not be confirmed in: yard a (timeout)."
        );
    }

    #[test]
    fn unconfirmed_allow_keeps_the_other_yards_and_their_commands_separate() {
        let server = validate_server_target("shop.example").unwrap();
        let yard = |name| YardId::new(name).unwrap();
        let mut now = AllowedNow {
            stays_closed: with_yard_commands(&server, &[yard("d")]),
            written: Some(Written::Project {
                now: vec![],
                later: vec![yard("a"), yard("b"), yard("c")],
            }),
            ..AllowedNow::default()
        };
        let answers = vec![
            (Some(yard("a")), Ok(AllowAnswer::Open)),
            (Some(yard("b")), Err("yard b (timeout)".to_owned())),
            (Some(yard("c")), Ok(AllowAnswer::NextStart)),
        ];
        let err = apply_allow_answers(&server, &mut now, false, vec![], answers).unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed");
        assert!(err.message.starts_with(
            "The exclusion of shop.example:443 is taken back. Allowed now in yard a and from the next start in yard c.\n\
             Whether it is open now could not be confirmed in: yard b (timeout).\n\
             For later starts, the saved lists alone do not open it in yard d. To add it there, run `sandyard allow --yard d shop.example`.\n"
        ), "{}", err.message);
        assert!(
            err.message.contains("1 running yard without --live"),
            "{}",
            err.message
        );
        assert!(!err.hint.unwrap().contains("every next start"));
    }

    #[test]
    fn control_listener_round_trips_requests_and_cleans_up_socket() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-ctl-test").unwrap();
        let sock_path = control_socket_path(&paths, &run_id);

        let mut listener = ControlListener::bind(&paths, &run_id).unwrap();
        let meta = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(listener.try_accept().unwrap().is_none());

        let server = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        let paths_client = paths.clone();
        let run_client = run_id.clone();
        let server_client = server.clone();
        let client_thread = std::thread::spawn(move || {
            send_control_request(
                &paths_client,
                &run_client,
                &ControlRequest::Deny {
                    server: server_client,
                },
            )
            .unwrap()
        });

        let accepted = loop {
            if let Some(pair) = listener.try_accept().unwrap() {
                break pair;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(accepted.1, ControlRequest::Deny { server });
        accepted.0.reply(&ControlResponse::Ok { cut: 3 });

        assert_eq!(
            client_thread.join().unwrap(),
            ControlResponse::Ok { cut: 3 }
        );
        drop(listener);
        assert!(!sock_path.exists());
    }

    #[test]
    fn silent_and_broken_connections_never_stall_control_listener() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-ctl-silent").unwrap();

        let mut listener = ControlListener::bind(&paths, &run_id).unwrap();
        let runtime_dir = fs::File::open(&paths.runtime_dir).unwrap();
        let fd_sock = pinned(&runtime_dir).join(format!("{}.ctl", run_id.as_str()));

        let request = ControlRequest::Deny {
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            },
        };
        // A computer that stalls can slow one look, but not three. A wait for a silent
        // connection would slow each of them.
        let mut silent = Vec::new();
        let mut quickest = Duration::MAX;
        for _ in 0..3 {
            // Queue more silent connections than MAX_PENDING_CLIENTS, plus malformed frames.
            for _ in 0..(MAX_PENDING_CLIENTS + 6) {
                silent.push(UnixStream::connect(&fd_sock).unwrap());
            }
            let mut zero_len = UnixStream::connect(&fd_sock).unwrap();
            zero_len.write_all(&0u32.to_be_bytes()).unwrap();
            let mut huge_len = UnixStream::connect(&fd_sock).unwrap();
            huge_len.write_all(&u32::MAX.to_be_bytes()).unwrap();
            // The whole request is queued behind them before the listener looks.
            let mut client = UnixStream::connect(&fd_sock).unwrap();
            client.write_all(&encode_frame(&request).unwrap()).unwrap();

            // That one look gets past every silent and broken connection to the request.
            let began = Instant::now();
            let accepted = listener.try_accept().unwrap();
            quickest = quickest.min(began.elapsed());
            let accepted = accepted.expect("silent connections held the request back");
            assert_eq!(accepted.1, request);
            assert!(listener.pending_len() <= MAX_PENDING_CLIENTS);
            accepted.0.reply(&ControlResponse::Ok { cut: 1 });
            // Only ends a hang.
            client
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            assert_eq!(
                decode_frame::<ControlResponse>(&mut client).unwrap(),
                ControlResponse::Ok { cut: 1 }
            );
            if quickest < Duration::from_millis(500) {
                break;
            }
        }
        // It waits for none of them, so it is over long before any of them could time out.
        assert!(
            quickest < Duration::from_millis(500),
            "expected fast non-blocking accept, took {quickest:?}"
        );
        drop(silent);
    }

    /// Without a running yard, `allow` writes the rules and works from the next start; the yard
    /// it has written is the one that a running `--live` run would be asked about.
    #[test]
    fn allow_without_a_running_yard_writes_the_rules_only() {
        use crate::rules::load_effective_rules;
        use crate::types::RunOverrides;
        use crate::yards::{acquire_yard, finalize_staging_yard};

        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project = dir.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let id = identify_project(&project).unwrap();
        let (stage, lock) = acquire_yard(&paths, &id, None, None).unwrap();
        let yard = finalize_staging_yard(&stage).unwrap();
        crate::yards::tests::release(lock);

        run_allow_command(&paths, "shop.example", false, Some(&project), None).unwrap();
        run_allow_command(&paths, "keep.example", true, None, None).unwrap();
        let (_, written) =
            crate::rules::write_allowed_server(&paths, "SHOP.example.", None, None, true).unwrap();
        assert!(written.is_none());
        let rules = Some(&*yard.yard_rules_file);
        let eff = load_effective_rules(&paths, rules, None, &RunOverrides::default()).unwrap();
        let hosts: Vec<_> = eff.rules.allowed_servers.iter().map(|s| &*s.host).collect();
        assert_eq!(hosts, ["shop.example"]);
        assert_eq!(
            run_allow_command(&paths, "shop.example:80", true, None, None)
                .unwrap_err()
                .kind,
            RefusalKind::InvalidRules
        );
        let matched = matched_layout(&yard);
        assert_eq!(running_in_matched(&matched).unwrap(), None);
    }

    #[test]
    fn an_allow_cannot_pass_a_deny_waiting_to_notify_the_yard() {
        use crate::yards::{acquire_yard, finalize_staging_yard};

        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project = dir.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let id = identify_project(&project).unwrap();
        let (stage, lock) = acquire_yard(&paths, &id, None, None).unwrap();
        let layout = finalize_staging_yard(&stage).unwrap();
        crate::yards::tests::release(lock);
        let server = "docs.example";
        let yard = &layout.yard_id;
        for (global, root, target) in [
            (false, Some(project.as_path()), Some(yard)),
            (false, Some(project.as_path()), None),
            (true, None, None),
        ] {
            run_allow_command(&paths, server, global, root, target).unwrap();
            // `allow` has closed the lock, but a program that another test starts at this moment has a
            // copy until it runs. `deny` would find the lock taken, and rightly tell the runs first.
            let wait = Duration::from_secs(5);
            let RulesEdit::Held(free) = lock_rules_edit(&paths, false, wait).unwrap() else {
                panic!("the rules are not free");
            };
            free.unlock().unwrap();
            let other = paths.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            BEFORE_DENY_NOTICE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |_| {
                    // Probe the lock used by allow after the disk change, before notification.
                    let edit = lock_rules_edit(&other, false, Duration::ZERO).unwrap();
                    tx.send(matches!(edit, RulesEdit::Busy)).unwrap();
                }));
            });
            run_deny_command(&paths, server, global, root, target).unwrap();
            assert!(rx.try_recv().unwrap(), "allow could overtake deny");
            run_allow_command(&paths, server, global, root, target).unwrap();
        }
    }

    #[test]
    fn named_deny_follows_publication_but_never_a_reused_name() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project = dir.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let id = identify_project(&project).unwrap();
        let (stage, lock) = crate::yards::acquire_yard(&paths, &id, None, None).unwrap();
        let yard = &stage.yard_id;
        let server = validate_server_target("shop.example").unwrap();
        let edit = || {
            let (_, _, batch) =
                persist_yard_denial_and_edit_initial(&paths, &id, yard, &server, &HashSet::new())
                    .unwrap();
            batch
        };
        let run = RunId::new("test-deny").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();
        // Supply the result of a live run lookup. The listener answers any request, including
        // one sent by mistake, so a timeout cannot make the test pass.
        let notify = |batch: &[MatchedYard], listener: &mut ControlListener| {
            let targets = [(Some(batch[0].clone()), run.clone())];
            let paths = paths.clone();
            let server = server.clone();
            let sender = thread::spawn(move || {
                let mut progress = DenyProgress::default();
                progress.notify_parallel(&paths, &targets, &server);
                progress
            });
            let request = accept_one(listener, &sender).map(|(client, request)| {
                client.reply(&ControlResponse::Ok { cut: 1 });
                request
            });
            (request, sender.join().unwrap())
        };

        let batch = edit();
        let layout = crate::yards::finalize_staging_yard(&stage).unwrap();
        let (request, progress) = notify(&batch, &mut listener);
        assert_eq!(
            request,
            Some(ControlRequest::Deny {
                server: server.clone()
            })
        );
        assert_eq!(progress.total_cut, 1);
        let final_batch = edit();
        crate::yards::tests::release(lock);
        fs::rename(&layout.yard_dir, dir.path().join("old")).unwrap();
        // The folder is still the original one, but a link prevents checking it.
        // A missing draft name must not hide the error at the published name.
        std::os::unix::fs::symlink(dir.path().join("old"), &layout.yard_dir).unwrap();
        let unreadable = |progress: DenyProgress| {
            let err = progress.finish(&server, false, Some(yard)).unwrap_err();
            assert_eq!(err.code, "yard-not-confirmed");
            let reason = std::io::Error::from_raw_os_error(libc::ELOOP).to_string();
            assert!(err.message.contains(&reason), "{err}");
            assert!(!err.message.contains("no longer identifies"), "{err}");
            assert!(!err.message.contains("Denied"), "{err}");
            assert!(err.hint.unwrap().contains("Check the path"));
        };
        for matched in [&batch, &final_batch] {
            let (request, progress) = notify(matched, &mut listener);
            assert_eq!(request, None, "a request went to an unchecked folder");
            unreadable(progress);
            let mut progress = DenyProgress::default();
            assert!(progress.collect_batch(matched, false, &server).is_empty());
            unreadable(progress);
        }
        fs::remove_file(&layout.yard_dir).unwrap();
        let (next, _lock) = crate::yards::acquire_yard(&paths, &id, None, Some(yard)).unwrap();
        crate::yards::finalize_staging_yard(&next).unwrap();
        let check = |progress: DenyProgress| {
            let err = progress.finish(&server, false, Some(yard)).unwrap_err();
            assert_eq!(err.code, "yard-not-confirmed");
            assert!(err.message.contains("could not confirm"), "{err}");
            assert!(!err.message.contains("Denied"), "{err}");
            assert!(err.hint.unwrap().contains("choose the yard again"));
        };
        for batch in [batch, final_batch] {
            let (request, progress) = notify(&batch, &mut listener);
            assert_eq!(request, None, "the replacement received a denial");
            check(progress);
            // With no live run the new yard must not be reported as denied either.
            let mut progress = DenyProgress::default();
            assert!(progress.collect_batch(&batch, false, &server).is_empty());
            check(progress);
        }
        assert!(!layout.yard_dir.join("denials.json").exists());
    }

    #[test]
    fn deny_during_first_start_reports_the_locked_edit_when_the_run_times_out() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project = dir.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let id = identify_project(&project).unwrap();
        let (stage, _lock) = crate::yards::acquire_yard(&paths, &id, None, None).unwrap();
        let draft = stage.staging_dir.as_ref().unwrap();
        let file = draft.join("denials.json");
        let deny = || {
            BEFORE_DENY_NOTICE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|progress| {
                    progress.unconfirmed.push("run timed out".to_owned());
                }));
            });
            let yard = Some(&stage.yard_id);
            let e =
                run_deny_command(&paths, "held.example", false, Some(&project), yard).unwrap_err();
            assert_eq!(e.code, "yard-not-confirmed", "{e:?}");
            assert!(e.message.contains("run timed out"), "{e:?}");
            assert!(!stage.yard_dir.exists());
            assert!(!draft.join(".denials.json.tmp").exists());
            e.message
        };

        // Force the early round as well. Only the notice after the edit times out.
        let held = lock_rules_edit(&paths, true, Duration::ZERO).unwrap();
        assert!(matches!(held, RulesEdit::Held(_)));
        crate::rules::FAIL_DENIAL_WRITE.set(true);
        let failed = deny();
        drop(held);
        assert!(failed.contains("No space left on device"), "{failed}");
        assert!(failed.contains("is not on the disk"), "{failed}");
        assert!(!file.exists());

        fs::create_dir(&file).unwrap();
        let unknown = deny();
        assert!(unknown.contains("expected regular file"), "{unknown}");
        assert!(file.is_dir());
        fs::remove_dir(&file).unwrap();

        // Now only the list fails. A second attempt finds the exclusion already there.
        fs::create_dir(&stage.yard_rules_file).unwrap();
        for _ in 0..2 {
            let saved = deny();
            let bytes = fs::read(&file).unwrap();
            let set: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                set["denied_servers"],
                serde_json::json!(["held.example:443"])
            );
            assert!(saved.contains("expected regular file"), "{saved}");
            assert!(saved.contains("held.example:443 is stored"), "{saved}");
        }
        assert!(unknown.contains("could not tell whether"), "{unknown}");
        assert!(!unknown.contains("is not on the disk"), "{unknown}");
    }

    #[test]
    fn deny_command_updates_project_yards_named_yard_and_global_rules() {
        use crate::rules::{load_effective_rules, run_allow_command};
        use crate::types::RunOverrides;
        use crate::yards::{acquire_yard, finalize_staging_yard};

        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project = dir.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        // Named `--yard` refuses when that yard does not exist yet.
        let missing_yard = YardId::new("missing-yard").unwrap();
        let err = run_deny_command(
            &paths,
            "shop.example",
            false,
            Some(&project),
            Some(&missing_yard),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidCommand);

        // Project-wide `deny` succeeds even before any yard exists and excludes the server from
        // yards made later; `allow` without `--yard` clears that project exclusion even with 0 yards.
        run_deny_command(&paths, "pre-yard.example", false, Some(&project), None).unwrap();
        run_allow_command(&paths, "pre-yard.example", Some(&project), None, false).unwrap();

        // Refuses --global combined with --yard or --project, and invalid targets.
        assert_eq!(
            run_deny_command(&paths, "shop.example", true, Some(&project), None)
                .unwrap_err()
                .kind,
            RefusalKind::InvalidRules
        );
        assert_eq!(
            run_deny_command(&paths, "shop.example:80", true, None, None)
                .unwrap_err()
                .kind,
            RefusalKind::InvalidRules
        );

        // Global allow, then two yards for the project.
        run_allow_command(&paths, "shop.example", None, None, true).unwrap();
        run_allow_command(&paths, "keep.example", None, None, true).unwrap();

        let id = identify_project(&project).unwrap();
        let (s1, lock1) = acquire_yard(&paths, &id, None, None).unwrap();
        let y1 = finalize_staging_yard(&s1).unwrap();
        let (s2, lock2) = acquire_yard(&paths, &id, None, None).unwrap();
        let y2 = finalize_staging_yard(&s2).unwrap();
        drop((lock1, lock2));

        // Project-wide deny narrows BOTH existing yards AND any newly created third yard, while
        // keeping `keep.example` and leaving global intact for other projects.
        run_deny_command(&paths, "SHOP.EXAMPLE.", false, Some(&project), None).unwrap();
        let (s3, lock3) = acquire_yard(&paths, &id, None, None).unwrap();
        let y3 = finalize_staging_yard(&s3).unwrap();
        drop(lock3);
        for layout in [&y1, &y2, &y3] {
            let eff = load_effective_rules(
                &paths,
                Some(&layout.yard_rules_file),
                None,
                &RunOverrides::default(),
            )
            .unwrap();
            assert_eq!(
                eff.rules.allowed_servers,
                vec![AllowedServer {
                    host: "keep.example".to_owned(),
                    port: 443,
                }]
            );
        }

        // `--yard` denies only the named yard.
        run_deny_command(
            &paths,
            "keep.example",
            false,
            Some(&project),
            Some(&y1.yard_id),
        )
        .unwrap();
        let eff1 = load_effective_rules(
            &paths,
            Some(&y1.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap();
        let eff2 = load_effective_rules(
            &paths,
            Some(&y2.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap();
        assert!(eff1.rules.allowed_servers.is_empty());
        assert_eq!(eff2.rules.allowed_servers.len(), 1);

        // `--global` removes from config.toml AND from every yard's own `rules.toml` (y2 had
        // `keep.example` in its own `rules.toml`!).
        run_deny_command(&paths, "keep.example", true, None, None).unwrap();
        let global_eff =
            load_effective_rules(&paths, None, None, &RunOverrides::default()).unwrap();
        assert_eq!(
            global_eff.rules.allowed_servers,
            vec![AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            }]
        );
        let eff2_after_global = load_effective_rules(
            &paths,
            Some(&y2.yard_rules_file),
            None,
            &RunOverrides::default(),
        )
        .unwrap();
        assert!(
            eff2_after_global.rules.allowed_servers.is_empty(),
            "deny --global must also remove the server from per-yard rules.toml"
        );
    }

    #[test]
    fn connect_with_timeout_bounds_full_listen_queue() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-ctl-full-queue").unwrap();
        let runtime_dir = ensure_private_dir(&paths.runtime_dir).unwrap();
        let fd_sock = runtime_dir
            .fd_path()
            .join(format!("{}.ctl", run_id.as_str()));

        // SAFETY: `AF_UNIX` socket creation takes plain integer constants.
        let srv_raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        assert!(srv_raw >= 0);
        // SAFETY: `srv_raw` is a fresh owned descriptor.
        let srv = unsafe { OwnedFd::from_raw_fd(srv_raw) };
        let sock_bytes = fd_sock.as_os_str().as_bytes();
        // SAFETY: all-zeros is valid for `sockaddr_un`.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (dst, &src) in addr.sun_path.iter_mut().zip(sock_bytes.iter()) {
            *dst = src as libc::c_char;
        }
        let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + sock_bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: `srv` is live and `addr` holds a valid NUL-terminated path.
        assert_eq!(
            unsafe { libc::bind(srv.as_raw_fd(), (&raw const addr).cast(), addr_len) },
            0
        );
        // SAFETY: `srv` is bound.
        assert_eq!(unsafe { libc::listen(srv.as_raw_fd(), 1) }, 0);
        fs::set_permissions(&fd_sock, Permissions::from_mode(0o600)).unwrap();

        let mut fillers = Vec::new();
        for _ in 0..64 {
            // SAFETY: plain integer constants.
            let c_raw = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            assert!(c_raw >= 0);
            // SAFETY: fresh owned descriptor.
            let c = unsafe { OwnedFd::from_raw_fd(c_raw) };
            // SAFETY: `c` is live and `addr` is valid.
            let rc = unsafe { libc::connect(c.as_raw_fd(), (&raw const addr).cast(), addr_len) };
            if rc == 0 {
                fillers.push(c);
            } else {
                assert_eq!(io::Error::last_os_error().kind(), ErrorKind::WouldBlock);
                break;
            }
        }
        assert!(!fillers.is_empty(), "expected listen queue to fill");

        // Run the attempt on its own thread and wait with a deadline: without `SO_SNDTIMEO` on
        // the connect, a full listen queue makes `connect()` block forever, and this test would
        // hang the whole run instead of failing.
        let paths_client = paths.clone();
        let run_client = run_id.clone();
        let request_client = ControlRequest::Deny {
            server: AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            },
        };
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // The clock starts here: how long a thread takes to start is no part of the connect.
            let began = Instant::now();
            let res = send_request_with_timeout(
                &paths_client,
                &run_client,
                &request_client,
                Duration::from_millis(200),
            );
            let _ = sender.send((res, began.elapsed()));
        });
        let (res, took) = receiver
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|e| {
                panic!(
                    "the control connect was not refused in time ({e}): the attempt blocked past \
                     the 10 s limit against the full listen queue"
                )
            });
        assert!(
            matches!(res, Err(SendFailure::TimedOut(_))),
            "expected TimedOut against full listen queue, got {res:?}"
        );
        assert!(
            took < Duration::from_secs(2),
            "connect blocked past timeout: {took:?}"
        );
        drop((fillers, srv));
    }

    fn write_test_key_binding(paths: &SandyardPaths, name: &str, host: &str, port: u16) {
        use std::os::unix::fs::OpenOptionsExt;
        let data_dir = paths.yards_dir.parent().unwrap();
        let keys_dir = data_dir.join("keys");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::set_permissions(data_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&keys_dir, Permissions::from_mode(0o700)).unwrap();
        let binding = crate::types::KeyBinding {
            name: name.to_owned(),
            host: host.to_owned(),
            port,
            header: "x-api-key".to_owned(),
            methods: vec!["POST".to_owned()],
            paths: vec!["/v1/".to_owned()],
        };
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(keys_dir.join(format!("{name}.json")))
            .unwrap();
        f.write_all(&serde_json::to_vec(&binding).unwrap()).unwrap();
    }

    fn write_test_push_project(paths: &SandyardPaths, project_id: &str, all_yards: bool) {
        use std::os::unix::fs::OpenOptionsExt;
        let data_dir = paths.yards_dir.parent().unwrap();
        let push_dir = data_dir.join("push");
        let proj_dir = push_dir.join("projects");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::set_permissions(data_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&push_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&proj_dir, Permissions::from_mode(0o700)).unwrap();
        let cfg = crate::push::github::ProjectPushConfig {
            project_id: project_id.to_owned(),
            repository: "Owner/Repo".to_owned(),
            repository_id: 1,
            installation_id: 2,
            app_id: 3,
            all_yards,
            enabled_yards: Default::default(),
            disabled_yards: Default::default(),
        };
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(proj_dir.join(format!("{project_id}.json")))
            .unwrap();
        f.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
    }

    #[test]
    fn deny_note_skips_unassigned_keys_without_reading_secrets() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        write_test_key_binding(&paths, "model-key", "api.example.com", 443);
        // No `secrets/` directory exists at all; checking bindings must not touch it.
        let server = AllowedServer {
            host: "api.example.com".to_owned(),
            port: 443,
        };
        let mut out = Vec::new();
        say_still_reachable_routes(&paths, &server, None, None, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn deny_note_warns_when_pushing_is_on_for_github() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project_id = "ab".repeat(32);
        write_test_push_project(&paths, &project_id, true);
        let yard = YardId::new("yard-1").unwrap();
        for host in ["github.com", "api.github.com"] {
            let server = AllowedServer {
                host: host.to_owned(),
                port: 443,
            };
            let mut out = Vec::new();
            let project = Some((project_id.as_str(), ""));
            say_still_reachable_routes(&paths, &server, project, None, &mut out);
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("sandyard push off"), "{host}: {text:?}");
            assert!(text.contains("this project"), "{host}: {text:?}");

            let mut out_yard = Vec::new();
            say_still_reachable_routes(&paths, &server, project, Some(&yard), &mut out_yard);
            let text_yard = String::from_utf8(out_yard).unwrap();
            assert!(text_yard.contains("yard yard-1"), "{host}: {text_yard:?}");
            assert!(
                text_yard.contains("sandyard push off"),
                "{host}: {text_yard:?}"
            );

            let mut out_global = Vec::new();
            say_still_reachable_routes(&paths, &server, None, None, &mut out_global);
            let text_global = String::from_utf8(out_global).unwrap();
            assert!(
                text_global.contains("at least one project"),
                "{host}: {text_global:?}"
            );
            assert!(
                text_global.contains("sandyard push off"),
                "{host}: {text_global:?}"
            );
        }
    }

    /// `deny --project FOLDER` and `deny --yard NAME` name the same project and yard in the command that
    /// switches pushing off. Without them, the command would switch it off in the project of the folder
    /// where the owner stands, or for every yard of the project. The control: the key command beside it.
    #[test]
    fn the_push_note_of_deny_names_the_project_and_the_yard() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project_id = "ab".repeat(32);
        write_test_push_project(&paths, &project_id, true);
        let server = AllowedServer {
            host: "github.com".to_owned(),
            port: 443,
        };
        let note = |yard: Option<&YardId>| {
            let routes = OpenServerRoutes {
                key_names: Ok(vec!["gh".into()]),
                push_open: true,
            };
            let mut out = Vec::new();
            write_open_route_notes(&server, yard, false, &routes, &mut out);
            String::from_utf8(out).unwrap()
        };
        printed::set(printed::Place::default());
        printed::set_project(Some(Path::new("/work/proj-b")));
        let (project, yard) = (note(None), note(Some(&YardId::new("-demo").unwrap())));
        printed::set(printed::Place::default());
        assert!(
            project.contains("`sandyard key revoke --project /work/proj-b -- gh`"),
            "{project}"
        );
        assert!(
            project.contains("until you run `sandyard push off --project /work/proj-b`."),
            "{project}"
        );
        let off = "until you run `sandyard push off --project /work/proj-b --yard=-demo`.";
        assert!(yard.contains(off), "{yard}");
        printed::check_dash_commands(&yard, 1);
    }

    #[test]
    fn deny_note_prints_nothing_when_no_route_reaches_server() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let project_id = "cd".repeat(32);
        write_test_key_binding(&paths, "other-key", "api.other.com", 443);
        write_test_push_project(&paths, &project_id, false);
        for (host, port) in [
            ("registry.npmjs.org", 443),
            ("api.other.com", 8443),
            ("github.com", 443),
            ("api.github.com", 443),
        ] {
            let server = AllowedServer {
                host: host.to_owned(),
                port,
            };
            let mut out = Vec::new();
            let project = Some((project_id.as_str(), ""));
            say_still_reachable_routes(&paths, &server, project, None, &mut out);
            assert!(
                out.is_empty(),
                "expected no note for {host}:{port}, got {:?}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    #[test]
    fn deny_note_warns_when_keys_folder_is_unreadable_and_keeps_push_note() {
        use std::os::unix::fs::OpenOptionsExt;
        let server = AllowedServer {
            host: "api.example.com".to_owned(),
            port: 443,
        };
        let github = AllowedServer {
            host: "github.com".to_owned(),
            port: 443,
        };
        let project_id = "ef".repeat(32);

        // No keys folder at all is not an error and prints nothing.
        let empty_dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let empty_paths = SandyardPaths::with_base(empty_dir.path());
        let mut out = Vec::new();
        say_still_reachable_routes(&empty_paths, &server, None, None, &mut out);
        assert!(
            out.is_empty(),
            "expected no note, got {:?}",
            String::from_utf8_lossy(&out)
        );

        let cases: &[(&str, &str, &[u8], u32)] = &[
            ("damaged-json", "broken-marker.json", b"{not json", 0o600),
            ("stray-file", "model.json~", b"{}", 0o600),
            (
                "wide-mode",
                "wide-marker.json",
                br#"{"name":"wide-marker","host":"api.other.com","port":443,"header":"x-api-key","methods":["GET"],"paths":["/v1/"]}"#,
                0o644,
            ),
        ];
        for &(label, file_name, contents, mode) in cases {
            let dir =
                tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
            let paths = SandyardPaths::with_base(dir.path());
            write_test_key_binding(&paths, "model-key", "api.example.com", 443);
            write_test_push_project(&paths, &project_id, true);
            let bad_path = paths
                .yards_dir
                .parent()
                .unwrap()
                .join("keys")
                .join(file_name);
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&bad_path)
                .unwrap();
            f.write_all(contents).unwrap();
            fs::set_permissions(&bad_path, Permissions::from_mode(mode)).unwrap();

            let mut out = Vec::new();
            say_still_reachable_routes(&paths, &server, None, None, &mut out);
            let text = String::from_utf8(out).unwrap();
            assert_eq!(
                text,
                "Note: the stored keys could not be checked, so a yard may still reach api.example.com:443 with a key. See `sandyard key ls`.\n",
                "{label}: {text:?}"
            );
            assert!(
                !text.contains("broken-marker")
                    && !text.contains("model.json~")
                    && !text.contains("wide-marker")
                    && !text.contains("not json"),
                "{label}: leaked bad file detail: {text:?}"
            );
            assert!(
                !paths.yards_dir.parent().unwrap().join("secrets").exists(),
                "{label}: must not touch secrets/"
            );

            // The push note below still appears when denying github.com.
            let mut gh_out = Vec::new();
            say_still_reachable_routes(&paths, &github, Some((&project_id, "")), None, &mut gh_out);
            let gh_text = String::from_utf8(gh_out).unwrap();
            let lines: Vec<&str> = gh_text.lines().collect();
            assert_eq!(lines.len(), 2, "{label}: {gh_text:?}");
            assert_eq!(
                lines[0],
                "Note: the stored keys could not be checked, so a yard may still reach github.com:443 with a key. See `sandyard key ls`.",
                "{label}: {gh_text:?}"
            );
            assert!(
                lines[1].contains("sandyard push off"),
                "{label}: missing push note: {gh_text:?}"
            );
        }
    }

    fn snapshot_files(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if let Ok(bytes) = fs::read(&path) {
                    out.insert(path.strip_prefix(root).unwrap_or(&path).to_owned(), bytes);
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn old_control_requests_keep_their_bytes() {
        let server = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        assert_eq!(
            serde_json::to_vec(&ControlRequest::Allow {
                server: server.clone()
            })
            .unwrap(),
            br#"{"op":"allow","server":{"host":"shop.example","port":443}}"#
        );
        assert_eq!(
            serde_json::to_vec(&ControlRequest::Deny {
                server: server.clone()
            })
            .unwrap(),
            br#"{"op":"deny","server":{"host":"shop.example","port":443}}"#
        );
        assert_eq!(
            serde_json::from_slice::<ControlRequest>(
                br#"{"op":"allow","server":{"host":"shop.example","port":443}}"#
            )
            .unwrap(),
            ControlRequest::Allow { server }
        );
    }

    #[test]
    fn allow_until_stop_without_a_socket_names_the_run_and_writes_nothing() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let before = snapshot_files(dir.path());
        let err = until_stop_saying_yes(&paths, "shop.example:443", &run).unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardStopped);
        assert!(
            err.message.contains("No run with ID run-1 is running"),
            "{}",
            err.message
        );
        assert_eq!(snapshot_files(dir.path()), before);
    }

    #[test]
    fn allow_until_stop_needs_a_written_port_and_the_ordinary_checks() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let before = snapshot_files(dir.path());
        let no_port = until_stop_saying_yes(&paths, "shop.example", &run).unwrap_err();
        assert_eq!(no_port.kind, RefusalKind::InvalidRules);
        assert!(
            no_port.message.contains("port must be written out"),
            "{}",
            no_port.message
        );
        for bad in [
            "shop.example:80",
            "*.shop.example:443",
            "127.0.0.1:443",
            ":443",
        ] {
            let err = until_stop_saying_yes(&paths, bad, &run).unwrap_err();
            assert_eq!(
                err.kind,
                RefusalKind::InvalidRules,
                "{bad}: {}",
                err.message
            );
        }
        assert_eq!(snapshot_files(dir.path()), before);
    }

    #[test]
    fn allow_until_stop_with_a_listener_that_never_answers_says_unknown() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();
        let before = snapshot_files(dir.path());
        // The command waits once, for 1.5 s. A computer that stalls can add to one measured
        // time, but not to three, and a longer wait adds to each of them.
        let mut quickest = Duration::MAX;
        let mut heard = false;
        for _ in 0..3 {
            let began = Instant::now();
            let err = until_stop_saying_yes(&paths, "shop.example:443", &run).unwrap_err();
            quickest = quickest.min(began.elapsed());
            assert!(
                err.message.contains("outcome") && err.message.contains("unknown"),
                "{}",
                err.message
            );
            assert!(
                err.message.contains("sandyard log --run run-1"),
                "{}",
                err.message
            );
            assert!(
                err.message.contains("sandyard stop --run run-1"),
                "{}",
                err.message
            );
            assert!(err.message.contains("not tried again"), "{}", err.message);
            // Not tried again: the run got one request at most. A connect that takes all of the
            // 1.5 s leaves nothing to send, so another attempt has to show that one arrives.
            let requests = std::iter::from_fn(|| listener.try_accept().unwrap()).count();
            assert!(requests <= 1, "tried again: {requests} requests");
            heard |= requests == 1;
            if heard && quickest < Duration::from_millis(2_500) {
                break;
            }
        }
        assert!(
            quickest < Duration::from_millis(2_500),
            "the answer took {quickest:?}"
        );
        assert!(heard, "no request reached the run");
        assert_eq!(snapshot_files(dir.path()), before);
    }

    /// `allow --until-stop` as the owner who reads the warning and types `yes`.
    fn until_stop_saying_yes(
        paths: &SandyardPaths,
        target: &str,
        run: &RunId,
    ) -> SandyardResult<AllowedServer> {
        run_allow_until_stop_command(paths, target, run, &mut &b"yes\n"[..], &mut io::sink())
    }

    /// Accepts one request on `listener`, while `sender` may still be sending it.
    fn accept_one<T>(
        listener: &mut ControlListener,
        sender: &thread::JoinHandle<T>,
    ) -> Option<(ControlClient, ControlRequest)> {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(pair) = listener.try_accept().unwrap() {
                return Some(pair);
            }
            if sender.is_finished() || Instant::now() >= end {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn allow_until_stop_sends_to_the_named_run_and_returns_its_answer() {
        use crate::supervisor::NO_BLOCK_SEEN;
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();
        let before = snapshot_files(dir.path());
        let shop = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        for refused in [true, false] {
            let (client_paths, client_run) = (paths.clone(), run.clone());
            let sender = thread::spawn(move || {
                until_stop_saying_yes(&client_paths, "Shop.Example.:443", &client_run)
            });
            let (client, request) =
                accept_one(&mut listener, &sender).expect("no request reached the named run");
            assert_eq!(
                request,
                ControlRequest::AllowUntilStop {
                    run: run.clone(),
                    server: shop.clone(),
                }
            );
            if refused {
                client.reply(&ControlResponse::Refused {
                    refusal: Refusal::with_code(
                        RefusalKind::InvalidCommand,
                        NO_BLOCK_SEEN,
                        "The filter of this run has not refused shop.example:443 earlier in this run, so it stays closed.",
                    ),
                });
                let err = sender.join().unwrap().unwrap_err();
                assert_eq!(err.code, NO_BLOCK_SEEN);
                assert!(
                    err.message
                        .contains("no unused refusal for shop.example:443"),
                    "{err:?}"
                );
                assert!(err.message.contains("changed nothing"), "{err:?}");
                assert!(!err.message.contains("stays closed"), "{err:?}");
            } else {
                client.reply(&ControlResponse::Ok { cut: 0 });
                assert_eq!(sender.join().unwrap().unwrap(), shop);
            }
        }
        assert_eq!(snapshot_files(dir.path()), before);
    }

    /// The warning comes before anything is sent, and only the line `yes` sends: Enter
    /// alone, another word, a longer line or no answer at all send nothing.
    #[test]
    fn allow_until_stop_warns_and_sends_only_after_yes() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-1").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();
        let before = snapshot_files(dir.path());
        let long = format!("yes{}\n", " ".repeat(100));
        for answer in ["\n", "", "y\n", "YES\n", "yes please\n", " yes\n", &long] {
            let (client_paths, client_run) = (paths.clone(), run.clone());
            let answer = answer.to_owned();
            let sender = thread::spawn(move || {
                let mut warning = Vec::new();
                let result = run_allow_until_stop_command(
                    &client_paths,
                    "shop.example:443",
                    &client_run,
                    &mut answer.as_bytes(),
                    &mut warning,
                );
                (result, String::from_utf8(warning).unwrap())
            });
            assert!(accept_one(&mut listener, &sender).is_none());
            let (result, warning) = sender.join().unwrap();
            let err = result.unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidCommand);
            // The server may be open already, so nothing here says that it is closed.
            assert_eq!(
                err.message,
                "The answer was not yes, so nothing was sent to run run-1."
            );
            assert!(!warning.contains("closed"), "{warning}");
            let ask = "Type yes to send the request, anything else sends nothing: ";
            assert!(warning.ends_with(ask), "{warning}");
            for words in [
                "shop.example:443",
                "run-1",
                "uploads",
                "until that run stops",
            ] {
                assert!(warning.contains(words), "{words}: {warning}");
            }
        }
        // The same line with a terminal's ending is `yes`.
        let (client_paths, client_run) = (paths.clone(), run.clone());
        let sender = thread::spawn(move || {
            run_allow_until_stop_command(
                &client_paths,
                "shop.example:443",
                &client_run,
                &mut &b"yes\r\n"[..],
                &mut io::sink(),
            )
        });
        let (client, _) = accept_one(&mut listener, &sender).expect("yes sends the request");
        client.reply(&ControlResponse::Ok { cut: 0 });
        sender.join().unwrap().unwrap();
        assert_eq!(snapshot_files(dir.path()), before);
    }

    #[test]
    fn model_off_eof_before_reply_reports_unconfirmed_not_stopped() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run = RunId::new("run-eof-1").unwrap();
        let mut listener = ControlListener::bind(&paths, &run).unwrap();

        let (client_paths, client_run) = (paths.clone(), run.clone());
        let sender = thread::spawn(move || {
            run_model_off_command(&client_paths, None, None, Some(&client_run))
        });
        let (client, req) = accept_one(&mut listener, &sender).expect("model off sent request");
        assert!(matches!(req, ControlRequest::ModelOff));
        // Close the peer connection without replying while the run listener remains alive.
        drop(client);

        let err = sender.join().unwrap().unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed", "{err}");
        assert!(
            !err.message.contains("no longer running") && err.message.contains("before confirming"),
            "{err}"
        );

        // Control: once the listener is dropped and liveness confirms stopped, `model off` reports
        // stopped.
        drop(listener);
        let err = send_model_off(
            &paths,
            &run,
            "run run-eof-1",
            None,
            |_| unreachable!(),
            |_| Ok(false),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardStopped, "{err}");
    }

    #[test]
    fn model_off_lost_socket_never_reports_stopped_when_unknown_and_never_hits_new_holder() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let old_run = RunId::new("run-old-1").unwrap();
        let new_run = RunId::new("run-new-2").unwrap();
        let yard_dir = dir.path().join("yard-a");
        fs::create_dir_all(&yard_dir).unwrap();

        // 1. Yard inspection error (e.g. systemd did not answer) -> unconfirmed, never stopped.
        let err = send_model_off(
            &paths,
            &old_run,
            "yard yard-a",
            Some(&yard_dir),
            |_| Err(internal("systemd did not say whether the yard runs.")),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed", "{err}");
        assert_ne!(err.kind, RefusalKind::YardStopped, "{err}");
        assert!(!err.message.contains("is no longer running"), "{err}");

        // 2. `--run` with gone socket and unreadable systemd state -> unconfirmed, never stopped.
        let err = send_model_off(
            &paths,
            &old_run,
            "run run-old-1",
            None,
            |_| unreachable!(),
            |_| Err(internal("User systemd did not answer.")),
        )
        .unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed", "{err}");
        assert_ne!(err.kind, RefusalKind::YardStopped, "{err}");

        // 3. `--run` with gone socket while service is still live -> unconfirmed.
        let err = send_model_off(
            &paths,
            &old_run,
            "run run-old-1",
            None,
            |_| unreachable!(),
            |_| Ok(true),
        )
        .unwrap_err();
        assert_eq!(err.code, "yard-not-confirmed", "{err}");
        assert_ne!(err.kind, RefusalKind::YardStopped, "{err}");

        // 4. Another run (`new_run`) now holds the yard: old run is named, yard is NOT called
        // stopped, and `new_run`'s live control listener receives zero requests.
        let mut new_listener = ControlListener::bind(&paths, &new_run).unwrap();
        let err = send_model_off(
            &paths,
            &old_run,
            "yard yard-a",
            Some(&yard_dir),
            |_| Ok(Some(new_run.clone())),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardStopped, "{err}");
        assert!(err.message.contains("run-old-1"), "{err}");
        assert!(
            !err.message.contains("yard yard-a is no longer running"),
            "must not claim the yard is no longer running when another run holds it: {err}"
        );
        assert!(
            new_listener.try_accept().unwrap().is_none(),
            "model off for old run must never send a request to the new run"
        );

        // 5. Confirmed stopped yard -> `YardStopped` for the yard.
        let err = send_model_off(
            &paths,
            &old_run,
            "yard yard-a",
            Some(&yard_dir),
            |_| Ok(None),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::YardStopped, "{err}");
        assert!(
            err.message.contains("yard yard-a is no longer running"),
            "{err}"
        );
    }
}
