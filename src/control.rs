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
use std::io::{self, ErrorKind, Read, Write};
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
use crate::rules::{
    deny_global_server, load_global_allowed_servers, validate_server_target, write_allowed_server,
    write_denied_yard,
};
use crate::run::texts::{self, AllowedNow};
use crate::supervisor::{NOT_LIVE, NOT_ON_THIS_LIST, running};
use crate::terminal::{wait, watch};
use crate::types::{
    AllowedServer, CheckedDir, DEFAULT_LOG_NAME_MAX_CHARS, Refusal, RefusalKind, RunId,
    SandyardPaths, SandyardResult, YardId, YardLayout,
};
use crate::yards::{
    MatchedYard, edit_all_yards, edit_matching_yards, identify_project, names, optional,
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
    rules_changed: bool,
    preset_yards: BTreeMap<&'static str, Vec<String>>,
    rule_errors: Vec<(YardId, Refusal)>,
    unconfirmed: Vec<String>,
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

    fn warn_presets(&self, server: &AllowedServer) {
        for (preset_name, yards) in &self.preset_yards {
            let where_used = if yards.len() == 1 {
                format!("yard {}", yards[0])
            } else {
                format!("yards {}", yards.join(", "))
            };
            eprintln!(
                "sandyard: warning: preset {preset_name} (used by {where_used}) adds {server} back at its next start. To keep {server} away on future starts, run without preset {preset_name} (`sandyard run -- ...`) or delete that yard with `sandyard delete`."
            );
        }
    }

    fn finish(self, server: &AllowedServer) -> SandyardResult<bool> {
        self.warn_presets(server);
        let presets: Vec<&str> = self.preset_yards.keys().copied().collect();
        let changed_anything = self.rules_changed || !presets.is_empty();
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
        first_err.message = format!(
            "Could not update rules for {server} in: {}.",
            rest.join("; ")
        );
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
        [one] => Some(format!("returns at next start of preset {one}")),
        many => Some(format!(
            "returns at next start of presets {}",
            many.join(", ")
        )),
    };
    let line = if !changed_anything && cut == 0 {
        format!("Not on the list: {server} (nothing changed).\n")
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

/// Writes one note line per route that still reaches `server` after `sandyard deny`: stored key
/// bindings (by name only, never reading secrets) and the GitHub push route when pushing is on.
/// Does not affect `deny`'s own success or failure.
fn say_still_reachable_routes(
    paths: &SandyardPaths,
    server: &AllowedServer,
    project_id: Option<&str>,
    yard: Option<&YardId>,
    global: bool,
    out: &mut impl Write,
) {
    match crate::keys::list_key_bindings(paths) {
        Ok(mut bindings) => {
            bindings.sort_by(|a, b| a.name.cmp(&b.name));
            for binding in bindings {
                if binding.host.eq_ignore_ascii_case(&server.host) && binding.port == server.port {
                    let name = escape_name(&binding.name);
                    let _ = writeln!(
                        out,
                        "Note: stored key {name} is bound to {server}; yards keep reaching it through the key route until you run `sandyard key rm {name}`."
                    );
                }
            }
        }
        Err(_) => {
            let _ = writeln!(
                out,
                "Note: the stored keys could not be checked, so a yard may still reach {server} with a key. See `sandyard key ls`."
            );
        }
    }
    if server.port == 443 && matches!(server.host.as_str(), "github.com" | "api.github.com") {
        let pushing = if global {
            crate::push::github::is_pushing_enabled_anywhere(paths)
        } else {
            project_id.is_some_and(|pid| {
                crate::push::github::is_pushing_enabled_for_project(paths, pid, yard)
            })
        };
        if pushing {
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
}

/// Takes `target` (`NAME` or `NAME:PORT`) away from the rules, and from every running yard that
/// the place names, `--live` or not.
///
/// Always writes the rules file(s) first and notifies running yards second (in parallel, with a
/// short per-yard timeout), so one unresponsive yard cannot delay cutting the others and a yard
/// starting in between reads the updated rules file.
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
        let (server, global_changed) = deny_global_server(&paths.config_file, target)?;
        progress.rules_changed = global_changed;
        for _ in 0..MAX_SYNC_PASSES {
            let batch = edit_all_yards(paths, &progress.seen_yards, |yard_id, dir, rules_file| {
                write_denied_yard(yard_id, dir, rules_file, &server, &[])
            })?;
            let mut targets = progress.collect_batch(&batch, true, &server);
            for run_id in runtime_ctl_runs(paths)? {
                if progress.notified_runs.insert(run_id.clone()) {
                    targets.push((None, run_id));
                }
            }
            if batch.is_empty() && targets.is_empty() {
                break;
            }
            progress.notify_parallel(paths, &targets, &server);
        }
        if progress.finish(&server)? {
            say_still_reachable_routes(paths, &server, None, None, true, &mut io::stdout());
        }
        return Ok(());
    }

    let server = validate_server_target(target)?;
    let project_dir = match project {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().map_err(|e| {
            internal(format!(
                "Could not determine current working directory: {e}."
            ))
        })?,
    };
    let project = identify_project(&project_dir)?;
    let inherited = load_global_allowed_servers(paths)?;

    for pass in 0..MAX_SYNC_PASSES {
        let batch = edit_matching_yards(
            paths,
            &project,
            yard,
            &progress.seen_yards,
            pass == 0,
            |yard_id, dir, rules_file| {
                write_denied_yard(yard_id, dir, rules_file, &server, &inherited)
            },
        )?;
        if batch.is_empty() {
            break;
        }
        let targets = progress.collect_batch(&batch, false, &server);
        progress.notify_parallel(paths, &targets, &server);
    }

    if yard.is_none() && inherited.contains(&server) {
        eprintln!(
            "sandyard: note: {server} is still in the global list, so new yards made later will inherit it; use `sandyard deny --global {server}` to remove it everywhere."
        );
    }

    if progress.finish(&server)? {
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
/// `global`, and opens it at once in the running yards that were started with `--live`.
///
/// The rules file is written first, so the name is on the list from every next start. Then each
/// running yard that the rules concern is told: a `--live` one opens the name in its filter and
/// confirms, and every other one answers that the name works from its next start, because nono
/// checks its own list there. With `--global`, every running yard is told, and each one opens the
/// name only when the rules on its disk hold it, not when it has a list of its own.
pub fn run_allow_command(
    paths: &SandyardPaths,
    target: &str,
    global: bool,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (server, layout) = write_allowed_server(paths, target, project, yard, global)?;
    let targets: Vec<(Option<MatchedYard>, RunId)> = match &layout {
        Some(layout) => {
            let matched = matched_layout(layout);
            match running_in_matched(&matched) {
                Ok(Some(run_id)) => vec![(Some(matched), run_id)],
                Ok(None) => Vec::new(),
                Err(err) => {
                    let detail = format_unconfirmed(Some(&layout.yard_id), None, &err.message);
                    return Err(not_confirmed(&server, &AllowedNow::default(), &[detail]));
                }
            }
        }
        None => runtime_ctl_runs(paths)?
            .into_iter()
            .map(|run_id| (None, run_id))
            .collect(),
    };
    let answers: Vec<Result<AllowAnswer, String>> = thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|(matched, run_id)| {
                let server = &server;
                scope.spawn(move || notify_allow_run(paths, matched.as_ref(), run_id, server))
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
    let mut now = AllowedNow {
        yard: layout.as_ref().map(|l| l.yard_id.clone()),
        ..AllowedNow::default()
    };
    let mut unconfirmed = Vec::new();
    for answer in answers {
        match answer {
            Ok(AllowAnswer::Open) => now.open += 1,
            Ok(AllowAnswer::NextStart) => now.next_start += 1,
            Ok(AllowAnswer::OwnList) => now.own_list += 1,
            Ok(AllowAnswer::Gone) => (),
            Err(detail) => unconfirmed.push(detail),
        }
    }
    if !unconfirmed.is_empty() {
        return Err(not_confirmed(&server, &now, &unconfirmed));
    }
    let _ = io::stdout().write_all(texts::allowed_now(&server, &now).as_bytes());
    Ok(())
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
    .with_hint(texts::ALLOW_NOT_CONFIRMED_HINT)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Queue more silent connections than MAX_PENDING_CLIENTS, plus malformed frames.
        let mut silent = Vec::new();
        for _ in 0..(MAX_PENDING_CLIENTS + 6) {
            silent.push(UnixStream::connect(&fd_sock).unwrap());
        }
        let mut zero_len = UnixStream::connect(&fd_sock).unwrap();
        zero_len.write_all(&0u32.to_be_bytes()).unwrap();
        let mut huge_len = UnixStream::connect(&fd_sock).unwrap();
        huge_len.write_all(&u32::MAX.to_be_bytes()).unwrap();

        let began = Instant::now();
        assert!(listener.try_accept().unwrap().is_none());
        assert!(listener.pending_len() <= MAX_PENDING_CLIENTS);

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
            assert!(
                began.elapsed() < Duration::from_secs(1),
                "silent connections stalled try_accept"
            );
            std::thread::sleep(Duration::from_millis(2));
        };
        assert_eq!(accepted.1, ControlRequest::Deny { server });
        accepted.0.reply(&ControlResponse::Ok { cut: 1 });
        assert_eq!(
            client_thread.join().unwrap(),
            ControlResponse::Ok { cut: 1 }
        );
        assert!(
            began.elapsed() < Duration::from_millis(500),
            "expected fast non-blocking accept, took {:?}",
            began.elapsed()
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
        let (_, written) = write_allowed_server(&paths, "SHOP.example.", None, None, true).unwrap();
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

        // Refuses when the project has no yard yet (without --global).
        let err =
            run_deny_command(&paths, "shop.example", false, Some(&project), None).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);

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

        // Project-wide deny narrows BOTH yards while keeping `keep.example` and leaving global intact.
        run_deny_command(&paths, "SHOP.EXAMPLE.", false, Some(&project), None).unwrap();
        for layout in [&y1, &y2] {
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

        let began = Instant::now();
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
            let res = send_request_with_timeout(
                &paths_client,
                &run_client,
                &request_client,
                Duration::from_millis(200),
            );
            let _ = sender.send(res);
        });
        let res = receiver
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
            began.elapsed() < Duration::from_secs(2),
            "connect blocked past timeout: {:?}",
            began.elapsed()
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
}
