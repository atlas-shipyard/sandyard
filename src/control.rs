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
    AllowTargets, DenialScope, GlobalDenialStart, HOLDS_FOR_EVERY_YARD, HOLDS_FOR_PROJECT,
    UnreadableExclusions, allow_cmd_for_scope, exclusion_stored,
    persist_global_denial_and_edit_initial, persist_project_denial_and_edit_initial,
    persist_yard_denial_and_edit_initial, sync_global_denial_pass, sync_project_denial_pass,
    validate_listed_server, write_allowed_server_full, yard_exclusion_stands,
};
use crate::run::texts::{self, AllowedNow, Written};
use crate::supervisor::{NOT_LIVE, NOT_ON_THIS_LIST, ONLY_A_ROUTE, running};
use crate::terminal::{wait, watch};
use crate::types::{
    AllowedServer, CheckedDir, DEFAULT_LOG_NAME_MAX_CHARS, Refusal, RefusalKind, RunId,
    SandyardPaths, SandyardResult, YardId, YardLayout,
};
use crate::yards::{MatchedYard, identify_project, names, optional};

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
    /// The run's control socket is absent or closed (for example because the run just ended).
    SocketGone,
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
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset => SendFailure::SocketGone,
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
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => SendFailure::SocketGone,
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
        Err(SendFailure::SocketGone) => Err(Refusal::new(
            RefusalKind::YardStopped,
            format!(
                "Run {} is not accepting control commands.",
                escape_name(run_id.as_str())
            ),
        )),
    }
}

/// Sends one `allow --until-stop` request to exactly `run`'s control socket, and only there.
/// A refusal from the run is returned as written, and `Ok` means that the run opened the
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
        Ok(ControlResponse::Refused { refusal }) => Err(refusal),
        Ok(ControlResponse::Ok { .. }) => Ok(()),
        Err(SendFailure::SocketGone) => Err(no_such_run(run, server)),
        Err(SendFailure::TimedOut(_)) => Err(Refusal::new(
            RefusalKind::InternalError,
            format!(
                "The outcome of `allow --until-stop` for run {} is unknown, because the run did \
                 not answer in time. Look at its log: sandyard log --run {}, or stop it with \
                 `sandyard stop --run {}`. It was not tried again.",
                escape_name(run.as_str()),
                escape_name(run.as_str()),
                escape_name(run.as_str())
            ),
        )),
        Err(SendFailure::Refusal(refusal)) => Err(refusal),
    }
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
         Type yes to open it, anything else keeps it closed: "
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
            format!(
                "The answer was not yes, so nothing was sent to run {run_name} and {server} stays closed."
            ),
        ));
    }
    send_allow_until_stop(paths, run, &server)?;
    Ok(server)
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
        Err(SendFailure::SocketGone) => {
            if run_still_holds_yard(matched, run_id) {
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
    /// The exclusion stands where `deny` puts it, although a step after that failed.
    exclusion_stands: bool,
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
    let arg = if server.port == 443 {
        server.host.clone()
    } else {
        server.to_string()
    };
    if global {
        format!("sandyard allow --global {arg}")
    } else if let Some(y) = yard {
        printed::in_project(&format!("sandyard allow --yard {y} {arg}"))
    } else {
        printed::in_project(&format!("sandyard allow {arg}"))
    }
}

impl DenyProgress {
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
                Ok(None) => (),
                Err(err) => self.unconfirmed.push(format_unconfirmed(
                    Some(&matched.yard_id),
                    None,
                    &err.message,
                )),
            }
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
        for outcome in outcomes {
            match outcome {
                Ok(Some(cut)) => {
                    self.runs += 1;
                    self.total_cut += cut;
                }
                Ok(None) => (),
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
            eprintln!(
                "sandyard: warning: preset {preset_name} (used by {where_used}) requires {server}, so its next start will refuse until you run `{reallow}` (unless an active key route serves {server}, or you run without preset {preset_name} via `sandyard run -- ...`)."
            );
        }
    }

    fn finish(
        self,
        server: &AllowedServer,
        global: bool,
        yard: Option<&YardId>,
    ) -> SandyardResult<bool> {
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
            let mut message = format!(
                "Updated rules for {server} ({other}), but could not confirm in: {}.",
                self.unconfirmed.join("; ")
            );
            if !self.rule_errors.is_empty() {
                let errs: Vec<String> = self
                    .rule_errors
                    .iter()
                    .map(|(y, e)| format_unconfirmed(Some(y), None, &e.message))
                    .collect();
                message.push_str(&format!(" Rule file errors: {}.", errs.join("; ")));
            }
            return Err(
                Refusal::with_code(RefusalKind::YardBusy, "yard-not-confirmed", message).with_hint(
                    "The rules on disk are updated, so a starting or paused yard removes the server and cuts its open connections as soon as its filter runs. If a yard stays unresponsive, stop it with `sandyard stop`.",
                ),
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
        first_err.message = if self.exclusion_stands {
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

fn say_denied(
    server: &AllowedServer,
    changed_anything: bool,
    runs: usize,
    cut: u64,
    presets: &[&str],
) {
    let preset_note = match presets {
        [] => None,
        [one] => Some(format!(
            "required by preset {one}; next start refuses until allowed"
        )),
        many => Some(format!(
            "required by presets {}; next start refuses until allowed",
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

/// Active key and push routes that still reach a denied server.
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
                let _ = writeln!(
                    out,
                    "Note: stored key {name} is bound to {server}; yards keep reaching it through the key route until you run `sandyard key rm {name}`."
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
            format!(
                "Note: pushing is on for yard {y}; it keeps pushing through {} until you run `sandyard push off`.",
                server.host
            )
        } else {
            format!(
                "Note: pushing is on for this project; yards keep pushing through {} until you run `sandyard push off`.",
                server.host
            )
        };
        let _ = writeln!(out, "{line}");
    }
}

/// Discovers routes that still reach `server` after `sandyard deny` (never reading secrets) and
/// formats their notes with [`write_open_route_notes`]. Does not affect `deny`'s own success or
/// failure.
fn say_still_reachable_routes(
    paths: &SandyardPaths,
    server: &AllowedServer,
    project_id: Option<&str>,
    yard: Option<&YardId>,
    global: bool,
    out: &mut impl Write,
) {
    let key_names = match crate::keys::list_key_bindings(paths) {
        Ok(mut bindings) => {
            bindings.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(bindings
                .into_iter()
                .filter(|b| b.host.eq_ignore_ascii_case(&server.host) && b.port == server.port)
                .map(|b| escape_name(&b.name))
                .collect())
        }
        Err(_) => Err(()),
    };
    let push_open =
        if server.port == 443 && matches!(server.host.as_str(), "github.com" | "api.github.com") {
            if global {
                crate::push::github::is_pushing_enabled_anywhere(paths)
            } else {
                project_id.is_some_and(|pid| {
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
    progress.finish(server, true, None)
}

/// Takes `target` (`NAME` or `NAME:PORT`) away from the rules, persists the exclusion for the
/// selected scope, and cuts open connections in every matching running yard, `--live` or not.
///
/// Always writes the persistent exclusion and rules file(s) first and notifies running yards
/// second (in parallel, with a short per-yard timeout), so one unresponsive yard cannot delay
/// cutting the others and a yard starting in between reads the updated exclusions.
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
        let GlobalDenialStart {
            server,
            denial_added,
            config_changed,
            batch: first_batch,
            unreadable,
        } = persist_global_denial_and_edit_initial(paths, target, &progress.seen_yards)?;
        progress.denial_changed = denial_added;
        progress.rules_changed = config_changed;
        progress.exclusion_stands = true;

        // The exclusion is stored from here on. So what a project's damaged file means for it is
        // said also when a later step fails.
        let done = deny_in_every_yard(paths, &server, progress, &first_batch);
        say_unreadable(&mut io::stdout(), &unreadable);
        if done? {
            say_still_reachable_routes(paths, &server, None, None, true, &mut io::stdout());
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

    let (inherited, first_batch) = if let Some(explicit_yard) = yard {
        let (inherited, batch) = persist_yard_denial_and_edit_initial(
            paths,
            &project,
            explicit_yard,
            &server,
            &progress.seen_yards,
        )?;
        (inherited, batch)
    } else {
        let (denial_added, inherited, batch) = persist_project_denial_and_edit_initial(
            paths,
            &project,
            &server,
            &progress.seen_yards,
        )?;
        progress.denial_changed = denial_added;
        progress.exclusion_stands = true;
        (inherited, batch)
    };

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

    if yard.is_none() && inherited.contains(&server) {
        eprintln!(
            "sandyard: note: {server} is excluded for every yard of this project (including new ones), and remains in the global list for other projects; use `sandyard deny --global {server}` to exclude it everywhere."
        );
    }

    if let Some(explicit_yard) = yard {
        // For `--yard` the exclusion is in the file of that yard. It is there only when that file
        // could be written, so the answer reads the file instead of guessing.
        progress.exclusion_stands = yard_exclusion_stands(paths, explicit_yard, &server);
    }
    if progress.finish(&server, false, yard)? {
        say_still_reachable_routes(
            paths,
            &server,
            Some(&project.project_id),
            yard,
            false,
            &mut io::stdout(),
        );
    }
    Ok(())
}

/// What one running yard has done with an `allow`.
#[derive(Debug, PartialEq, Eq)]
enum AllowAnswer {
    /// A `--live` yard: the name is open now.
    Open,
    /// A yard without `--live`: nono's list holds until its next start.
    NextStart,
    /// A `--live` yard with a list of its own, which a global `allow` does not change.
    OwnList,
    /// A key route or pushing closes the direct way for this whole run.
    OnlyRoute,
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
        Ok(ControlResponse::Refused { refusal }) if refusal.code == ONLY_A_ROUTE => {
            Ok(AllowAnswer::OnlyRoute)
        }
        Ok(ControlResponse::Refused { refusal }) => {
            Err(format_unconfirmed(yard, Some(run_id), &refusal.message))
        }
        Err(SendFailure::SocketGone) if has_ended() => Ok(AllowAnswer::Gone),
        Err(SendFailure::SocketGone) => Err(format_unconfirmed(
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
                Ok(None) => Vec::new(),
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
            now.stays_closed = with_yard_commands(&server, &still_closed);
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
            runtime_ctl_runs(paths)?
                .into_iter()
                .map(|run_id| (None, run_id))
                .collect()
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
                    Ok(None) => (),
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
    apply_allow_answers(&server, &mut now, global, opened, answers)?;
    let mut stdout = io::stdout();
    let _ = stdout.write_all(texts::allowed_now(&server, &now).as_bytes());
    if remaining_projects > 0 {
        let arg = if server.port == 443 {
            server.host.clone()
        } else {
            server.to_string()
        };
        if remaining_projects == 1 {
            let _ = writeln!(
                stdout,
                "Note: 1 project still excludes {server}; run `sandyard allow {arg}` in that project to open it there."
            );
        } else {
            let _ = writeln!(
                stdout,
                "Note: {remaining_projects} projects still exclude {server}; run `sandyard allow {arg}` in each of those projects to open it there."
            );
        }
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
    // A silent yard may also have a route that keeps the direct way closed.
    if now.yard.is_none()
        && now.written.is_none()
        && answers
            .iter()
            .any(|(_, answer)| matches!(answer, Ok(AllowAnswer::OnlyRoute) | Err(_)))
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
        if matches!(answer, Ok(AllowAnswer::OnlyRoute) | Err(_))
            && let Some(Written::Project { later, .. }) = &mut now.written
        {
            later.retain(|other| yard_id.as_ref() != Some(other));
        }
        match answer {
            Ok(AllowAnswer::Open) => {
                now.open += 1;
                // With `--live` the name is open now, and no longer only from the next start.
                if let Some(Written::Project {
                    now: open_now,
                    later,
                }) = &mut now.written
                    && let Some(yard_id) = yard_id
                {
                    later.retain(|other| other != &yard_id);
                    open_now.push(yard_id);
                }
            }
            Ok(AllowAnswer::NextStart) => now.next_start += 1,
            Ok(AllowAnswer::OwnList) => now.own_list += 1,
            Ok(AllowAnswer::OnlyRoute) => now.only_route += 1,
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
                    In 1 running yard shop.example:443 stays closed for direct connections while it runs, because of a key route or pushing."
                )
            );
            let hint = err.hint.unwrap();
            assert!(
                hint.contains("allow --global") && !hint.contains("every next start"),
                "{hint}"
            );
        }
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
             In 1 running yard shop.example:443 stays closed for direct connections while it runs, because of a key route or pushing."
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
             It stays closed in yard d: to open it there, run `sandyard allow --yard d shop.example`.\n"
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
        drop(lock);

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
    fn deny_note_names_bound_key_without_reading_secrets() {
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
        say_still_reachable_routes(&paths, &server, None, None, false, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("model-key"), "{text:?}");
        assert!(text.contains("sandyard key rm model-key"), "{text:?}");
        assert_eq!(text.lines().count(), 1, "{text:?}");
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
            say_still_reachable_routes(&paths, &server, Some(&project_id), None, false, &mut out);
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("sandyard push off"), "{host}: {text:?}");
            assert!(text.contains("this project"), "{host}: {text:?}");

            let mut out_yard = Vec::new();
            say_still_reachable_routes(
                &paths,
                &server,
                Some(&project_id),
                Some(&yard),
                false,
                &mut out_yard,
            );
            let text_yard = String::from_utf8(out_yard).unwrap();
            assert!(text_yard.contains("yard yard-1"), "{host}: {text_yard:?}");
            assert!(
                text_yard.contains("sandyard push off"),
                "{host}: {text_yard:?}"
            );

            let mut out_global = Vec::new();
            say_still_reachable_routes(&paths, &server, None, None, true, &mut out_global);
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
            say_still_reachable_routes(&paths, &server, Some(&project_id), None, false, &mut out);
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
        say_still_reachable_routes(&empty_paths, &server, None, None, false, &mut out);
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
            say_still_reachable_routes(&paths, &server, None, None, false, &mut out);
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
            say_still_reachable_routes(
                &paths,
                &github,
                Some(&project_id),
                None,
                false,
                &mut gh_out,
            );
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
                        "The filter of this run has not refused shop.example:443 earlier in this run.",
                    ),
                });
                let err = sender.join().unwrap().unwrap_err();
                assert_eq!(err.code, NO_BLOCK_SEEN);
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
            assert!(err.message.contains("nothing was sent"), "{}", err.message);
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
}
