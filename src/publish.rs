//! `sandyard publish` and `unpublish`: expose a running yard's loopback server on this computer's
//! loopback addresses (`127.0.0.1`, plus `[::1]` when IPv6 loopback is available) only, bridged
//! through the supervisor and the starter's framed link.
//!
//! Security invariants:
//! - Host listeners bind strictly to IPv4 loopback (`127.0.0.1`) and, when available, IPv6
//!   loopback (`[::1]`) on the same port — never `0.0.0.0`, `[::]`, or any LAN or public
//!   interface (F85). If another process already holds `[::1]:PORT`, an explicit `HOST_PORT`
//!   refuses fail-closed rather than leaving `localhost:PORT` split across two processes, and
//!   automatic port selection picks another port.
//! - Only the owner in the host user namespace can publish or unpublish, over `RUN.sock` checked
//!   at both ends with [`crate::control::check_peer_owner`] and `openat2`-pinned runtime handles.
//!   Nothing inside any yard can reach `RUN.sock`, name a host port, or publish/unpublish.
//! - The starter dials only `127.0.0.1:yard_port` inside the yard for ports the supervisor names,
//!   never an address or port supplied by the yard (F86).
//! - Per-listener and yard-wide connection caps, one-tick disarming on `accept` errors, and
//!   round-robin per-tick accept budgets ensure a connection flood or slow client on a published
//!   port cannot exhaust descriptors, spin `poll(2)`, starve another published port, or stall the
//!   agent's terminal.

use std::io::{self, ErrorKind, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::folders::{at, child, optional_anchor, owned, pinned, private, refuse};
use crate::printed::here;
use crate::starter::StarterLink;
use crate::supervisor::running;
use crate::terminal::{RunSocketRequest, call_run_socket, watch, write_run_reply};
use crate::types::{
    LogEvent, PublishSpec, Refusal, RefusalKind, RunId, SandyardPaths, SandyardResult, Timestamp,
    YardId,
};
use crate::yards::{find_existing_yard, identify_project};

/// Maximum concurrent published listeners in one running yard.
pub(crate) const MAX_PUBLISHED_LISTENERS: usize = 32;
/// Maximum concurrent active or pending bridged connections on a single published listener.
pub(crate) const MAX_CONNECTIONS_PER_LISTENER: usize = 32;
/// Maximum concurrent active or pending bridged connections across all published listeners of a yard.
pub(crate) const MAX_PUBLISHED_CONNECTIONS: usize = 128;
/// Maximum TCP connections accepted across published listeners in one supervisor `poll` iteration,
/// keeping the event loop fair to terminal I/O, starter frames, and control commands under a flood.
const MAX_ACCEPTS_PER_TICK: usize = 8;
/// Maximum ephemeral loopback candidates tried when `[::1]` on an OS-picked IPv4 port is busy.
const MAX_AUTO_PORT_ATTEMPTS: usize = 64;
/// Timeout for a `publish` request over `RUN.sock`.
const PUBLISH_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for an `unpublish` request over `RUN.sock` (kept below F85's two-second cut budget).
const UNPUBLISH_RPC_TIMEOUT: Duration = Duration::from_millis(1800);

/// One port pair active after `publish`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPort {
    pub host_port: u16,
    pub yard_port: u16,
}

/// One port pair closed by `unpublish`, with the count of open or pending channels cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpublishedPort {
    pub host_port: u16,
    pub yard_port: u16,
    pub cut: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case", deny_unknown_fields)]
enum PublishReply {
    Published { port: PublishedPort },
    Unpublished { ports: Vec<UnpublishedPort> },
}

struct BoundLoopbackSocket {
    listener: TcpListener,
    disarm_next_poll: bool,
}

struct PublishedListener {
    host_port: u16,
    yard_port: u16,
    sockets: Vec<BoundLoopbackSocket>,
    sock_cursor: usize,
    channels: Vec<u32>,
}

enum V6BindError {
    InUse(io::Error),
    Fatal(Refusal),
}

fn is_ipv6_loopback_unavailable(err: &io::Error) -> bool {
    err.kind() == ErrorKind::AddrNotAvailable
        || matches!(
            err.raw_os_error(),
            Some(
                libc::EAFNOSUPPORT
                    | libc::EPROTONOSUPPORT
                    | libc::ENOPROTOOPT
                    | libc::EADDRNOTAVAIL
                    | libc::ENETDOWN
                    | libc::ENODEV
            )
        )
}

fn bind_v4_loopback_with(
    bind_port: u16,
    bind_v4: &mut impl FnMut(u16) -> io::Result<TcpListener>,
) -> SandyardResult<(TcpListener, u16)> {
    let listener = bind_v4(bind_port).map_err(|e| match e.kind() {
        ErrorKind::AddrInUse | ErrorKind::PermissionDenied | ErrorKind::AddrNotAvailable => {
            Refusal::new(
                RefusalKind::InvalidCommand,
                format!("Could not listen on 127.0.0.1:{bind_port}: {e}."),
            )
            .with_hint(
                "Choose another free host port with `HOST_PORT:PORT`, or omit `HOST_PORT:` to pick a free port automatically.",
            )
        }
        _ => Refusal::new(
            RefusalKind::InternalError,
            format!("Could not bind loopback listener on 127.0.0.1:{bind_port}: {e}."),
        ),
    })?;
    listener.set_nonblocking(true).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not configure loopback listener: {e}."),
        )
    })?;
    let bound = listener.local_addr().map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not inspect bound loopback listener: {e}."),
        )
    })?;
    if bound.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || bound.port() == 0 {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Published listener did not bind strictly to 127.0.0.1.",
        ));
    }
    if bind_port != 0 && bound.port() != bind_port {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Published listener bound an unexpected host port.",
        ));
    }
    Ok((listener, bound.port()))
}

fn bind_v6_loopback(port: u16) -> Result<Option<TcpListener>, V6BindError> {
    bind_v6_loopback_with(port, &mut |port| {
        TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
    })
}

fn bind_v6_loopback_with(
    port: u16,
    bind_v6: &mut impl FnMut(u16) -> io::Result<TcpListener>,
) -> Result<Option<TcpListener>, V6BindError> {
    let listener = match bind_v6(port) {
        Ok(l) => l,
        Err(e) if is_ipv6_loopback_unavailable(&e) => return Ok(None),
        Err(e) if matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => {
            return Err(V6BindError::InUse(e));
        }
        Err(e) => {
            return Err(V6BindError::Fatal(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not bind loopback listener on [::1]:{port}: {e}."),
            )));
        }
    };
    listener.set_nonblocking(true).map_err(|e| {
        V6BindError::Fatal(Refusal::new(
            RefusalKind::InternalError,
            format!("Could not configure IPv6 loopback listener: {e}."),
        ))
    })?;
    let bound = listener.local_addr().map_err(|e| {
        V6BindError::Fatal(Refusal::new(
            RefusalKind::InternalError,
            format!("Could not inspect bound IPv6 loopback listener: {e}."),
        ))
    })?;
    if bound.ip() != IpAddr::V6(Ipv6Addr::LOCALHOST) || bound.port() != port {
        return Err(V6BindError::Fatal(Refusal::new(
            RefusalKind::InternalError,
            "Published IPv6 listener did not bind strictly to [::1].",
        )));
    }
    Ok(Some(listener))
}

fn wrap_bound_sockets(v4: TcpListener, v6: Option<TcpListener>) -> Vec<BoundLoopbackSocket> {
    let mut sockets = Vec::with_capacity(1 + usize::from(v6.is_some()));
    sockets.push(BoundLoopbackSocket {
        listener: v4,
        disarm_next_poll: false,
    });
    if let Some(v6_listener) = v6 {
        sockets.push(BoundLoopbackSocket {
            listener: v6_listener,
            disarm_next_poll: false,
        });
    }
    sockets
}

/// Supervisor-side table of loopback (`127.0.0.1` and `[::1]`) listeners bridged to `open port`
/// channels on the starter.
#[derive(Default)]
pub(crate) struct PublishedListeners {
    entries: Vec<PublishedListener>,
    cursor: usize,
}

impl PublishedListeners {
    fn prune_finished(&mut self, starter: &StarterLink) -> usize {
        let mut total = 0;
        for entry in &mut self.entries {
            entry.channels.retain(|&ch| starter.has_live_channel(ch));
            total += entry.channels.len();
        }
        total
    }

    /// Appends one `pollfd` per bound loopback socket, disarming `POLLIN` on any listener that has
    /// reached its per-listener or per-yard channel cap, or experienced an `accept` error on the
    /// preceding tick, so `poll(2)` never busy-spins.
    pub(crate) fn push_poll_fds(
        &mut self,
        files: &mut Vec<libc::pollfd>,
        starter: &StarterLink,
    ) -> (usize, usize) {
        let total = self.prune_finished(starter);
        let yard_has_room = total < MAX_PUBLISHED_CONNECTIONS && starter.is_usable();
        let start = files.len();
        for entry in &mut self.entries {
            let entry_has_room =
                yard_has_room && entry.channels.len() < MAX_CONNECTIONS_PER_LISTENER;
            for sock in &mut entry.sockets {
                let skip_tick = std::mem::replace(&mut sock.disarm_next_poll, false);
                let can_accept = entry_has_room && !skip_tick;
                files.push(watch(can_accept.then_some(&sock.listener), libc::POLLIN));
            }
        }
        (start, files.len())
    }

    /// Accepts incoming loopback connections in round-robin order across ready listeners up to
    /// [`MAX_ACCEPTS_PER_TICK`] and opens matching `127.0.0.1:yard_port` channels on `starter`.
    pub(crate) fn drive(&mut self, polled: &[libc::pollfd], starter: &mut StarterLink) {
        self.drive_with(polled, starter, TcpListener::accept);
    }

    fn drive_with(
        &mut self,
        polled: &[libc::pollfd],
        starter: &mut StarterLink,
        mut accept_fn: impl FnMut(&TcpListener) -> io::Result<(TcpStream, SocketAddr)>,
    ) {
        let mut total = self.prune_finished(starter);
        let count = self.entries.len();
        if count == 0 || !starter.is_usable() || total >= MAX_PUBLISHED_CONNECTIONS {
            return;
        }
        let mut bases = Vec::with_capacity(count);
        let mut running_base = 0usize;
        for entry in &self.entries {
            bases.push(running_base);
            running_base += entry.sockets.len();
        }
        if polled.len() < running_base {
            return;
        }

        let start = self.cursor % count;
        let mut accepted = 0;
        let mut made_progress = true;
        while accepted < MAX_ACCEPTS_PER_TICK
            && total < MAX_PUBLISHED_CONNECTIONS
            && made_progress
            && starter.is_usable()
        {
            made_progress = false;
            for offset in 0..count {
                if accepted >= MAX_ACCEPTS_PER_TICK
                    || total >= MAX_PUBLISHED_CONNECTIONS
                    || !starter.is_usable()
                {
                    break;
                }
                let idx = (start + offset) % count;
                let base = bases[idx];
                let entry = &mut self.entries[idx];
                if entry.channels.len() >= MAX_CONNECTIONS_PER_LISTENER || entry.sockets.is_empty()
                {
                    continue;
                }
                let sock_count = entry.sockets.len();
                let sock_start = entry.sock_cursor % sock_count;
                for s_off in 0..sock_count {
                    let s_idx = (sock_start + s_off) % sock_count;
                    if polled[base + s_idx].revents & libc::POLLIN == 0
                        || entry.sockets[s_idx].disarm_next_poll
                    {
                        continue;
                    }
                    let mut accepted_on_entry = false;
                    loop {
                        match accept_fn(&entry.sockets[s_idx].listener) {
                            Ok((stream, peer)) => {
                                let valid_loopback = match peer.ip() {
                                    IpAddr::V4(v4) => v4.is_loopback(),
                                    IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
                                };
                                if !valid_loopback {
                                    // Fail closed if a non-loopback peer ever arrived on a loopback socket.
                                    drop(stream);
                                    break;
                                }
                                let _ = stream.set_nodelay(true);
                                if let Ok(ch) = starter.open_port(entry.yard_port, stream.into()) {
                                    entry.channels.push(ch);
                                    total += 1;
                                }
                                accepted += 1;
                                made_progress = true;
                                accepted_on_entry = true;
                                entry.sock_cursor = (s_idx + 1) % sock_count;
                                self.cursor = (idx + 1) % count;
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                // Disarm this listener socket for the next `poll` tick so
                                // persistent errors such as `EMFILE` cannot spin the supervisor.
                                entry.sockets[s_idx].disarm_next_poll = true;
                                break;
                            }
                        }
                    }
                    if accepted_on_entry {
                        break;
                    }
                }
            }
        }
    }

    /// Binds `127.0.0.1` (and `[::1]` when IPv6 loopback is available) on `spec.host_port` (or an
    /// OS-assigned free loopback port when `None`) and registers forwarding to
    /// `127.0.0.1:(spec.yard_port)` inside the yard.
    pub(crate) fn publish(
        &mut self,
        spec: PublishSpec,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        self.publish_with(spec, |port| {
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        })
    }

    fn publish_with(
        &mut self,
        spec: PublishSpec,
        mut bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        if spec.yard_port == 0 || spec.host_port == Some(0) {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "Published ports must be between 1 and 65535.",
            ));
        }
        if let Some(host_port) = spec.host_port
            && let Some(existing) = self.entries.iter().find(|e| e.host_port == host_port)
        {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                format!(
                    "Host port 127.0.0.1:{host_port} is already published by this yard (for yard port {}).",
                    existing.yard_port
                ),
            ));
        }
        if self.entries.len() >= MAX_PUBLISHED_LISTENERS {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                format!(
                    "At most {MAX_PUBLISHED_LISTENERS} ports may be published at once in one yard."
                ),
            )
            .with_hint("Close a published port first with `sandyard unpublish`."));
        }

        let (sockets, actual_host) = if let Some(bind_port) = spec.host_port {
            let (v4, port) = bind_v4_loopback_with(bind_port, &mut bind_v4)?;
            match bind_v6_loopback(port) {
                Ok(v6) => (wrap_bound_sockets(v4, v6), port),
                Err(V6BindError::InUse(e)) => {
                    drop(v4);
                    return Err(Refusal::new(
                        RefusalKind::InvalidCommand,
                        format!("Could not listen on [::1]:{port}: {e}."),
                    )
                    .with_hint(
                        "Another program is already listening on `[::1]` for that port. Choose another free host port with `HOST_PORT:PORT`, or omit `HOST_PORT:` to pick a free port automatically.",
                    ));
                }
                Err(V6BindError::Fatal(refusal)) => {
                    drop(v4);
                    return Err(refusal);
                }
            }
        } else {
            let mut skipped_v4 = Vec::new();
            let mut chosen = None;
            for _ in 0..MAX_AUTO_PORT_ATTEMPTS {
                let (v4, port) = bind_v4_loopback_with(0, &mut bind_v4)?;
                if self.entries.iter().any(|e| e.host_port == port) {
                    skipped_v4.push(v4);
                    continue;
                }
                match bind_v6_loopback(port) {
                    Ok(v6) => {
                        chosen = Some((wrap_bound_sockets(v4, v6), port));
                        break;
                    }
                    Err(V6BindError::InUse(_)) => {
                        skipped_v4.push(v4);
                    }
                    Err(V6BindError::Fatal(refusal)) => return Err(refusal),
                }
            }
            drop(skipped_v4);
            chosen.ok_or_else(|| {
                Refusal::new(
                    RefusalKind::InvalidCommand,
                    "Could not find a free loopback port available on both 127.0.0.1 and [::1].",
                )
            })?
        };

        self.entries.push(PublishedListener {
            host_port: actual_host,
            yard_port: spec.yard_port,
            sockets,
            sock_cursor: 0,
            channels: Vec::new(),
        });
        let published = PublishedPort {
            host_port: actual_host,
            yard_port: spec.yard_port,
        };
        let event = LogEvent::Published {
            time: Timestamp::now(),
            host_port: actual_host,
            yard_port: spec.yard_port,
        };
        Ok((published, event))
    }

    /// Closes every listener matching `spec` and immediately tears down all of its active and
    /// pending channels on `starter`.
    pub(crate) fn unpublish(
        &mut self,
        spec: PublishSpec,
        starter: &mut StarterLink,
    ) -> SandyardResult<(Vec<UnpublishedPort>, Vec<LogEvent>)> {
        if spec.yard_port == 0 || spec.host_port == Some(0) {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "Published ports must be between 1 and 65535.",
            ));
        }
        let matches_spec = |entry: &PublishedListener| match spec.host_port {
            Some(hp) => entry.host_port == hp && entry.yard_port == spec.yard_port,
            None => entry.yard_port == spec.yard_port,
        };
        if !self.entries.iter().any(matches_spec) {
            if let Some(hp) = spec.host_port {
                if let Some(other) = self.entries.iter().find(|e| e.host_port == hp) {
                    return Err(Refusal::new(
                        RefusalKind::InvalidCommand,
                        format!(
                            "Host port 127.0.0.1:{hp} is published for yard port {}, not {}.",
                            other.yard_port, spec.yard_port
                        ),
                    ));
                }
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!(
                        "127.0.0.1:{hp}:{} is not published by this yard.",
                        spec.yard_port
                    ),
                ));
            }
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                format!("Port {} is not published by this yard.", spec.yard_port),
            ));
        }

        let mut removed_ports = Vec::new();
        let mut events = Vec::new();
        let mut idx = 0;
        while idx < self.entries.len() {
            if matches_spec(&self.entries[idx]) {
                let removed = self.entries.remove(idx);
                // Dropping `removed.sockets` at the end of this block stops new accepts at once on
                // both 127.0.0.1 and [::1]; close every live or pending channel now so open
                // transfers break immediately.
                let mut cut = 0u64;
                for ch in removed.channels {
                    let was_live = starter.has_live_channel(ch);
                    starter.close_channel(ch);
                    if was_live {
                        cut += 1;
                    }
                }
                removed_ports.push(UnpublishedPort {
                    host_port: removed.host_port,
                    yard_port: removed.yard_port,
                    cut,
                });
                events.push(LogEvent::Unpublished {
                    time: Timestamp::now(),
                    host_port: removed.host_port,
                    yard_port: removed.yard_port,
                });
            } else {
                idx += 1;
            }
        }
        if self.entries.is_empty() {
            self.cursor = 0;
        } else {
            self.cursor %= self.entries.len();
        }
        Ok((removed_ports, events))
    }

    /// Immediately closes every published listener, cuts all active or pending channels on
    /// `starter`, and returns one [`LogEvent::Unpublished`] per closed port for run shutdown.
    pub(crate) fn close_all(&mut self, starter: &mut StarterLink) -> Vec<LogEvent> {
        let mut events = Vec::with_capacity(self.entries.len());
        for removed in self.entries.drain(..) {
            for ch in removed.channels {
                starter.close_channel(ch);
            }
            events.push(LogEvent::Unpublished {
                time: Timestamp::now(),
                host_port: removed.host_port,
                yard_port: removed.yard_port,
            });
        }
        self.cursor = 0;
        events
    }
}

pub(crate) fn reply_published(stream: &OwnedFd, port: PublishedPort) {
    if let Ok(payload) = serde_json::to_vec(&PublishReply::Published { port }) {
        write_run_reply(stream, &payload);
    }
}

pub(crate) fn reply_unpublished(stream: &OwnedFd, ports: &[UnpublishedPort]) {
    if let Ok(payload) = serde_json::to_vec(&PublishReply::Unpublished {
        ports: ports.to_vec(),
    }) {
        write_run_reply(stream, &payload);
    }
}

fn stopped_refusal(yard_id: &YardId) -> Refusal {
    Refusal::new(
        RefusalKind::YardStopped,
        format!("The yard {yard_id} is not running."),
    )
    .with_hint(format!(
        "Start it with `{}`, or choose a running yard with `--yard NAME`.",
        here("sandyard run")
    ))
}

fn resolve_running_yard(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<(YardId, RunId)> {
    let project_dir = match project {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {e}."),
            )
        })?,
    };
    let project = identify_project(&project_dir)?;
    let layout = match find_existing_yard(paths, &project, None, yard) {
        Ok(layout) => layout,
        Err(err)
            if err.kind == RefusalKind::UnsafeFolder && err.message.starts_with("There is no ") =>
        {
            let mut stopped = Refusal::new(RefusalKind::YardStopped, err.message);
            stopped.hint = err.hint;
            return Err(stopped);
        }
        Err(err) => return Err(err),
    };
    let Some(run_id) = running(&layout.yard_dir)? else {
        return Err(stopped_refusal(&layout.yard_id));
    };
    Ok((layout.yard_id, run_id))
}

fn connect_verified_run_socket(
    paths: &SandyardPaths,
    yard_id: &YardId,
    run_id: &RunId,
) -> SandyardResult<UnixStream> {
    let Some(runtime_dir) = optional_anchor(&paths.runtime_dir)? else {
        return Err(stopped_refusal(yard_id));
    };
    private(&runtime_dir).map_err(at(&paths.runtime_dir))?;
    let sock_name = format!("{}.sock", run_id.as_str());
    let sock_full = paths.runtime_dir.join(&sock_name);
    let sock_handle = match child(&runtime_dir, Path::new(&sock_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(stopped_refusal(yard_id)),
        Err(e) => {
            return Err(at(&sock_full)(refuse(format!(
                "unsafe run socket {sock_name:?}: {e}"
            ))));
        }
    };
    let meta = sock_handle.metadata().map_err(|e| {
        at(&sock_full)(refuse(format!(
            "could not inspect run socket {sock_name:?}: {e}"
        )))
    })?;
    owned(&meta).map_err(at(&sock_full))?;
    if !meta.file_type().is_socket() {
        return Err(at(&sock_full)(refuse(format!(
            "{sock_name:?} is not a Unix domain socket"
        ))));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(at(&sock_full)(refuse(format!(
            "run socket {sock_name:?} has mode {mode:04o} (expected 0600)"
        ))));
    }
    let socket = match UnixStream::connect(pinned(&runtime_dir).join(&sock_name)) {
        Ok(socket) => socket,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            return Err(stopped_refusal(yard_id));
        }
        Err(e) => {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not reach the supervisor of the yard: {e}."),
            ));
        }
    };
    crate::control::check_peer_owner(&socket)?;
    Ok(socket)
}

/// Publishes `spec` on host loopback for the running yard of `(project, yard)` and returns the
/// resolved `(YardId, PublishedPort)`.
pub fn publish_port(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<(YardId, PublishedPort)> {
    if spec.yard_port == 0 || spec.host_port == Some(0) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Published ports must be between 1 and 65535.",
        ));
    }
    let (yard_id, run_id) = resolve_running_yard(paths, project, yard)?;
    let socket = connect_verified_run_socket(paths, &yard_id, &run_id)?;
    let raw = call_run_socket(
        socket,
        &RunSocketRequest::Publish { spec },
        PUBLISH_RPC_TIMEOUT,
    )?;
    match serde_json::from_slice::<PublishReply>(&raw) {
        Ok(PublishReply::Published { port }) => Ok((yard_id, port)),
        _ => Err(Refusal::new(
            RefusalKind::InternalError,
            "The supervisor returned an invalid publish acknowledgement.",
        )),
    }
}

/// Closes `spec` for the running yard of `(project, yard)` and returns the resolved
/// `(YardId, Vec<UnpublishedPort>)`.
pub fn unpublish_port(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<(YardId, Vec<UnpublishedPort>)> {
    if spec.yard_port == 0 || spec.host_port == Some(0) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Published ports must be between 1 and 65535.",
        ));
    }
    let (yard_id, run_id) = resolve_running_yard(paths, project, yard)?;
    let socket = connect_verified_run_socket(paths, &yard_id, &run_id)?;
    let raw = call_run_socket(
        socket,
        &RunSocketRequest::Unpublish { spec },
        UNPUBLISH_RPC_TIMEOUT,
    )?;
    match serde_json::from_slice::<PublishReply>(&raw) {
        Ok(PublishReply::Unpublished { ports }) if !ports.is_empty() => Ok((yard_id, ports)),
        _ => Err(Refusal::new(
            RefusalKind::InternalError,
            "The supervisor returned an invalid unpublish acknowledgement.",
        )),
    }
}

fn say(text: &str) {
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

/// Opens the port of the spec for the running yard of the place.
pub fn run_publish_command(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (yard_id, published) = publish_port(paths, spec, project, yard)?;
    say(&format!(
        "Published: 127.0.0.1:{} -> port {} of yard {yard_id}.\n",
        published.host_port, published.yard_port
    ));
    Ok(())
}

/// Closes it again, and cuts the open connections.
pub fn run_unpublish_command(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (yard_id, removed) = unpublish_port(paths, spec, project, yard)?;
    for entry in removed {
        let noun = if entry.cut == 1 {
            "connection"
        } else {
            "connections"
        };
        say(&format!(
            "Unpublished: 127.0.0.1:{} (port {} of yard {yard_id}; {} open {noun} ended).\n",
            entry.host_port, entry.yard_port, entry.cut
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::{Frame, FrameLink};
    use crate::terminal::wait;
    use std::os::unix::net::UnixStream;

    fn pair_links() -> (StarterLink, FrameLink) {
        let (sup, st) = UnixStream::pair().unwrap();
        (StarterLink::new(sup).unwrap(), FrameLink::new(st).unwrap())
    }

    fn assert_port_closed_soon(addr: SocketAddr) {
        // In the multi-threaded `--lib` test runner, a sibling test calling `Command::spawn` can
        // hold `CLOEXEC` descriptors between `fork` and `exec` for a few milliseconds.
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        loop {
            match TcpStream::connect(addr) {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => break,
                _ if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("listener {addr} was not closed: {other:?}"),
            }
        }
    }

    #[test]
    fn publish_supports_auto_and_explicit_ports_and_rejects_invalid_or_duplicate_specs() {
        let (mut starter, _starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();

        for bad in [
            PublishSpec {
                host_port: None,
                yard_port: 0,
            },
            PublishSpec {
                host_port: Some(0),
                yard_port: 3000,
            },
        ] {
            assert_eq!(
                listeners.publish(bad).unwrap_err().kind,
                RefusalKind::InvalidCommand
            );
            assert_eq!(
                listeners.unpublish(bad, &mut starter).unwrap_err().kind,
                RefusalKind::InvalidCommand
            );
        }

        // Automatic host port (`host_port: None`) picks a free port on loopback.
        let (auto_pub, auto_ev) = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3000,
            })
            .unwrap();
        assert_ne!(auto_pub.host_port, 0);
        assert_eq!(auto_pub.yard_port, 3000);
        assert!(matches!(
            auto_ev,
            LogEvent::Published {
                host_port,
                yard_port: 3000,
                ..
            } if host_port == auto_pub.host_port
        ));

        // Duplicate host port in the same yard is refused.
        let dup = listeners
            .publish(PublishSpec {
                host_port: Some(auto_pub.host_port),
                yard_port: 4000,
            })
            .unwrap_err();
        assert_eq!(dup.kind, RefusalKind::InvalidCommand);
        assert!(dup.message.contains("already published"));

        // Host port already bound on 127.0.0.1 by another process is refused with InvalidCommand.
        let external = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = external.local_addr().unwrap().port();
        let busy = listeners
            .publish(PublishSpec {
                host_port: Some(busy_port),
                yard_port: 3000,
            })
            .unwrap_err();
        assert_eq!(busy.kind, RefusalKind::InvalidCommand);

        // Mismatched `HOST_PORT:YARD_PORT` on unpublish refuses without closing the active listener.
        let mismatch = listeners
            .unpublish(
                PublishSpec {
                    host_port: Some(auto_pub.host_port),
                    yard_port: 9999,
                },
                &mut starter,
            )
            .unwrap_err();
        assert_eq!(mismatch.kind, RefusalKind::InvalidCommand);
        assert!(TcpStream::connect(("127.0.0.1", auto_pub.host_port)).is_ok());

        // `unpublish 3000` (`host_port: None`) finds and closes the auto-assigned listener.
        let (removed, events) = listeners
            .unpublish(
                PublishSpec {
                    host_port: None,
                    yard_port: 3000,
                },
                &mut starter,
            )
            .unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].host_port, auto_pub.host_port);
        assert_eq!(removed[0].yard_port, 3000);
        assert_eq!(events.len(), 1);
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            auto_pub.host_port,
        )));

        // Unpublishing again refuses cleanly.
        assert_eq!(
            listeners
                .unpublish(
                    PublishSpec {
                        host_port: None,
                        yard_port: 3000
                    },
                    &mut starter,
                )
                .unwrap_err()
                .kind,
            RefusalKind::InvalidCommand
        );
    }

    #[test]
    fn ipv6_loopback_binds_with_ipv4_refuses_explicit_v6_clash_and_auto_picks_around_it() {
        let external_v6 = match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)) {
            Ok(listener) => listener,
            Err(error) => {
                if std::env::var_os("GITHUB_ACTIONS").is_some() {
                    panic!(
                        "[::1] could not be bound, but this machine must have IPv6 loopback: {error}"
                    );
                }
                eprintln!(
                    "SKIPPED publish::tests::ipv6_loopback_binds_with_ipv4_refuses_explicit_v6_clash_and_auto_picks_around_it: [::1] is not available here ({error})."
                );
                return;
            }
        };
        let busy_v6_port = external_v6.local_addr().unwrap().port();

        let (mut starter, mut starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();

        // 1. Someone else holds `[::1]:busy_v6_port` while `127.0.0.1:busy_v6_port` is free:
        //    an explicit port named by the owner must refuse with a clear message and must not
        //    leave `127.0.0.1:busy_v6_port` listening.
        let err = listeners
            .publish(PublishSpec {
                host_port: Some(busy_v6_port),
                yard_port: 3000,
            })
            .expect_err("explicit host port must refuse when [::1] is held by another listener");
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert!(
            err.message.contains(&format!("[::1]:{busy_v6_port}")),
            "expected [::1]:{busy_v6_port} in refusal message, got: {err}"
        );
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            busy_v6_port,
        )));

        // 2. When Sandyard picks the host port (`host_port: None`) and its first IPv4 candidate
        //    hits a port whose `[::1]` is held by someone else, it picks another port that binds
        //    both `127.0.0.1` and `[::1]`.
        let mut calls = 0usize;
        let (picked, _) = listeners
            .publish_with(
                PublishSpec {
                    host_port: None,
                    yard_port: 3000,
                },
                |port| {
                    assert_eq!(port, 0);
                    calls += 1;
                    if calls == 1 {
                        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, busy_v6_port))
                    } else {
                        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                    }
                },
            )
            .expect("auto port picker must skip clashing [::1] port and pick another");
        assert!(calls >= 2);
        assert_ne!(picked.host_port, busy_v6_port);
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            busy_v6_port,
        )));

        // 3. Connections to BOTH `127.0.0.1:picked` and `[::1]:picked` are accepted and bridged.
        let _v4_client = TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            picked.host_port,
        )))
        .unwrap();
        let _v6_client = TcpStream::connect(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            picked.host_port,
            0,
            0,
        )))
        .unwrap();

        let mut opened = 0usize;
        while opened < 2 {
            let mut pfds = Vec::new();
            let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
            wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();
            listeners.drive(&pfds[s..e], &mut starter);
            starter_end.read_available().unwrap();
            while let Some(frame) = starter_end.next_frame().unwrap() {
                if matches!(frame, Frame::OpenPort { port: 3000, .. }) {
                    opened += 1;
                }
            }
        }
        assert_eq!(opened, 2);

        // `close_all` closes both `127.0.0.1` and `[::1]` and emits `LogEvent::Unpublished`.
        let close_events = listeners.close_all(&mut starter);
        assert_eq!(close_events.len(), 1);
        assert!(matches!(
            close_events[0],
            LogEvent::Unpublished {
                host_port,
                yard_port: 3000,
                ..
            } if host_port == picked.host_port
        ));
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            picked.host_port,
        )));
        assert_port_closed_soon(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            picked.host_port,
            0,
            0,
        )));
        drop(external_v6);
    }

    #[test]
    fn v6_post_bind_check_refuses_a_listener_bound_to_wildcard_instead_of_v6_loopback() {
        // The check after the `[::1]` bind is the only guard on a computer with
        // `net.ipv6.bindv6only=1`, where a `[::]` bind would not clash with the IPv4 listener
        // (PR #125 review). Inject a bind that hands back a `[::]` listener on a port that is
        // free on `[::1]`: the check must refuse it, and removing the check alone must turn
        // this test red.
        let probe = match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)) {
            Ok(listener) => listener,
            Err(error) => {
                if std::env::var_os("GITHUB_ACTIONS").is_some() {
                    panic!(
                        "[::1] could not be bound, but this machine must have IPv6 loopback: {error}"
                    );
                }
                eprintln!(
                    "SKIPPED publish::tests::v6_post_bind_check_refuses_a_listener_bound_to_wildcard_instead_of_v6_loopback: [::1] is not available here ({error})."
                );
                return;
            }
        };
        let free_port = probe.local_addr().unwrap().port();
        drop(probe);

        let result = bind_v6_loopback_with(free_port, &mut |port| {
            // Stands in for a bind that hands back the wildcard address instead of `[::1]`.
            TcpListener::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
        });
        match result {
            Err(V6BindError::Fatal(refusal)) => {
                assert_eq!(
                    refusal.kind,
                    RefusalKind::InternalError,
                    "the strict-[::1] check must refuse with InternalError, got: {refusal}"
                );
                assert!(
                    refusal.message.contains("did not bind strictly to [::1]"),
                    "expected the strict-[::1] refusal, got: {refusal}"
                );
            }
            Ok(listener) => panic!(
                "the check after the [::1] bind must refuse a listener bound to [::]:{free_port} \
                 instead of [::1], got: {listener:?}"
            ),
            Err(V6BindError::InUse(e)) => {
                panic!("expected the strict-[::1] Fatal refusal, got InUse: {e}")
            }
        }
    }

    #[test]
    fn auto_port_picker_gives_up_after_its_attempt_limit() {
        let mut listeners = PublishedListeners::default();

        // The first automatic publish binds a real free loopback port picked by the OS.
        let (first, _) = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3000,
            })
            .expect("auto port picker must pick a free loopback port");
        assert_ne!(first.host_port, 0);

        // Hold a clone of the first IPv4 listener: every later auto-bind candidate then
        // re-binds `first.host_port`, which this yard already publishes, so the picker
        // skips it on every attempt and never finds a free port.
        let held = listeners.entries[0].sockets[0]
            .listener
            .try_clone()
            .unwrap();
        assert_eq!(held.local_addr().unwrap().port(), first.host_port);

        let mut calls = 0usize;
        let err = listeners
            .publish_with(
                PublishSpec {
                    host_port: None,
                    yard_port: 3001,
                },
                |port| {
                    assert_eq!(port, 0);
                    calls += 1;
                    held.try_clone()
                },
            )
            .expect_err("picker must give up once every candidate port is already published");

        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert!(
            err.message.contains("Could not find a free loopback port"),
            "expected the free-loopback-port refusal, got: {err}"
        );
        assert_eq!(
            calls, MAX_AUTO_PORT_ATTEMPTS,
            "picker must try exactly {MAX_AUTO_PORT_ATTEMPTS} candidates before giving up"
        );
        assert_eq!(
            listeners.entries.len(),
            1,
            "a refused publish must not add a new entry"
        );
    }

    #[test]
    fn saturating_one_published_port_disarms_its_pollin_without_starving_second_port() {
        let (mut starter, mut starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();

        let (p1, _) = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3000,
            })
            .unwrap();
        let (p2, _) = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 4000,
            })
            .unwrap();

        // Fill `p1` up to `MAX_CONNECTIONS_PER_LISTENER`.
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_LISTENER {
            held.push(TcpStream::connect(("127.0.0.1", p1.host_port)).unwrap());
        }
        while listeners.entries[0].channels.len() < MAX_CONNECTIONS_PER_LISTENER {
            let mut pfds = Vec::new();
            let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
            wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();
            listeners.drive(&pfds[s..e], &mut starter);
            starter_end.read_available().unwrap();
            while starter_end.next_frame().unwrap().is_some() {}
        }

        // Now all sockets of `p1` must be disarmed (`fd < 0`) so an extra queued connection on
        // `p1` cannot spin `poll(2)`, while all sockets of `p2` stay armed and accept immediately.
        let _extra_on_p1 = TcpStream::connect(("127.0.0.1", p1.host_port)).unwrap();
        let p1_socks = listeners.entries[0].sockets.len();
        let mut pfds = Vec::new();
        let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
        assert!(
            pfds[s..s + p1_socks].iter().all(|pfd| pfd.fd < 0),
            "saturated listener must disarm POLLIN"
        );
        assert!(
            pfds[s + p1_socks..e].iter().all(|pfd| pfd.fd >= 0),
            "second listener must remain armed"
        );

        let _on_p2 = TcpStream::connect(("127.0.0.1", p2.host_port)).unwrap();
        wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();
        listeners.drive(&pfds[s..e], &mut starter);

        starter_end.read_available().unwrap();
        let frame = starter_end.next_frame().unwrap().unwrap();
        assert!(
            matches!(frame, Frame::OpenPort { port: 4000, .. }),
            "expected OpenPort for 4000, got {frame:?}"
        );
    }

    #[test]
    fn yard_wide_cap_of_128_disarms_all_listeners_rejects_129th_and_resumes_after_close() {
        let (mut starter, mut starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();

        // Publish 5 listeners and open 26 + 26 + 26 + 25 + 25 = 128 connections so every single
        // listener stays strictly below its per-listener cap of 32 while the yard reaches 128.
        const YARD_CAP: usize = 128;
        let per_listener_counts = [26usize, 26, 26, 25, 25];
        assert_eq!(per_listener_counts.iter().sum::<usize>(), YARD_CAP);
        assert!(
            per_listener_counts
                .iter()
                .all(|&n| n < MAX_CONNECTIONS_PER_LISTENER)
        );

        let mut ports = Vec::new();
        for i in 0..per_listener_counts.len() {
            let (published, _) = listeners
                .publish(PublishSpec {
                    host_port: None,
                    yard_port: 3001 + i as u16,
                })
                .unwrap();
            ports.push(published);
        }

        let mut held = Vec::new();
        for (port, &count) in ports.iter().zip(&per_listener_counts) {
            for _ in 0..count {
                held.push(TcpStream::connect(("127.0.0.1", port.host_port)).unwrap());
            }
        }

        let mut opened_frames = 0usize;
        while listeners
            .entries
            .iter()
            .map(|e| e.channels.len())
            .sum::<usize>()
            < YARD_CAP
        {
            let mut pfds = Vec::new();
            let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
            wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();
            listeners.drive(&pfds[s..e], &mut starter);
            starter_end.read_available().unwrap();
            while let Some(frame) = starter_end.next_frame().unwrap() {
                if matches!(frame, Frame::OpenPort { .. }) {
                    opened_frames += 1;
                }
            }
        }
        assert_eq!(opened_frames, YARD_CAP);
        for (entry, &expected) in listeners.entries.iter().zip(&per_listener_counts) {
            assert_eq!(entry.channels.len(), expected);
            assert!(entry.channels.len() < MAX_CONNECTIONS_PER_LISTENER);
        }

        // Queue a 129th connection on the 5th listener (which has only 25 < 32 active channels).
        let _extra_129th = TcpStream::connect(("127.0.0.1", ports[4].host_port)).unwrap();

        // 1. Every pollfd across all 5 listeners must be disarmed (`fd < 0`) once the yard hits 128.
        let mut pfds = Vec::new();
        let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
        assert!(!pfds[s..e].is_empty());
        assert!(
            pfds[s..e].iter().all(|pfd| pfd.fd < 0),
            "yard-wide cap must disarm every pollfd once 128 connections are active: {:?}",
            &pfds[s..e]
        );

        // 2. Even if `drive` is called with synthetic `POLLIN` readiness on every socket, it must
        //    accept nothing more while the yard is at 128.
        let mut synthetic_ready = pfds[s..e].to_vec();
        for pfd in &mut synthetic_ready {
            pfd.revents = libc::POLLIN;
        }
        listeners.drive(&synthetic_ready, &mut starter);
        assert_eq!(
            listeners
                .entries
                .iter()
                .map(|e| e.channels.len())
                .sum::<usize>(),
            YARD_CAP,
            "drive must not accept a 129th connection while yard-wide cap is reached"
        );
        starter_end.read_available().unwrap();
        assert!(
            starter_end.next_frame().unwrap().is_none(),
            "no OpenPort frame may be emitted above yard-wide cap"
        );

        // 3. Once one channel closes, `push_poll_fds` re-arms all 5 listeners and `drive` accepts
        //    the queued 129th connection on `yard_port: 3005`.
        let freed_channel = listeners.entries[0].channels[0];
        starter.close_channel(freed_channel);

        let mut pfds = Vec::new();
        let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
        assert!(
            pfds[s..e].iter().all(|pfd| pfd.fd >= 0),
            "closing one channel must re-arm all non-saturated listeners"
        );
        wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();
        listeners.drive(&pfds[s..e], &mut starter);

        starter_end.read_available().unwrap();
        let mut saw_resumed_open = false;
        while let Some(frame) = starter_end.next_frame().unwrap() {
            if let Frame::OpenPort { port, .. } = frame {
                assert_eq!(port, 3005);
                saw_resumed_open = true;
            }
        }
        assert!(
            saw_resumed_open,
            "queued 129th connection must be accepted once a channel slot opens"
        );
        assert_eq!(
            listeners
                .entries
                .iter()
                .map(|e| e.channels.len())
                .sum::<usize>(),
            YARD_CAP
        );
    }

    #[test]
    fn accept_error_disarms_listener_for_one_poll_tick_then_rearms() {
        let (mut starter, mut starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();
        let (published, _) = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3000,
            })
            .unwrap();

        let _pending = TcpStream::connect(("127.0.0.1", published.host_port)).unwrap();
        let mut pfds = Vec::new();
        let (s, e) = listeners.push_poll_fds(&mut pfds, &starter);
        wait(&mut pfds, Some(Duration::from_secs(1)), None).unwrap();

        // Simulate a transient `EMFILE` accept failure on the ready IPv4 listener socket.
        listeners.drive_with(&pfds[s..e], &mut starter, |_| {
            Err(io::Error::from_raw_os_error(libc::EMFILE))
        });

        // Next tick: the socket that failed `accept` is disarmed (`fd < 0`) so `poll` cannot spin.
        let mut next_pfds = Vec::new();
        let (ns, _ne) = listeners.push_poll_fds(&mut next_pfds, &starter);
        assert!(
            next_pfds[ns].fd < 0,
            "listener socket must disarm for one tick after EMFILE"
        );

        // Following tick: the socket automatically re-arms (`fd >= 0`) and accepts the connection.
        let mut rearmed_pfds = Vec::new();
        let (rs, re) = listeners.push_poll_fds(&mut rearmed_pfds, &starter);
        assert!(
            rearmed_pfds[rs].fd >= 0,
            "listener socket must re-arm on the subsequent tick"
        );
        wait(&mut rearmed_pfds, Some(Duration::from_secs(1)), None).unwrap();
        listeners.drive(&rearmed_pfds[rs..re], &mut starter);

        starter_end.read_available().unwrap();
        let frame = starter_end.next_frame().unwrap().unwrap();
        assert!(matches!(frame, Frame::OpenPort { port: 3000, .. }));
    }
}
