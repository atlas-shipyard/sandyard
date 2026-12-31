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

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::folders::{
    at, child, open_checked_file, optional_anchor, owned, pinned, private, refuse,
};
use crate::printed::start_again;
use crate::starter::StarterLink;
use crate::supervisor::running;
use crate::terminal::{RunSocketRequest, call_run_socket, watch, write_run_reply};
use crate::types::{
    LogEvent, PublishSpec, Refusal, RefusalKind, RunId, SandyardPaths, SandyardResult, Timestamp,
    YardId, YardLayout,
};
use crate::yards::{check_same_yard, find_open_yard, identify_project, stopped_or_in_use};

/// Maximum concurrent published listeners in one running yard.
pub(crate) const MAX_PUBLISHED_LISTENERS: usize = 32;
/// File in a run folder holding the JSON array of [`PublishedPort`] for `sandyard ls`.
pub(crate) const PORTS_FILE: &str = "ports.json";
/// Maximum bytes read from a run's [`PORTS_FILE`].
const MAX_PORTS_FILE_BYTES: u64 = 4096;
/// Maximum concurrent active or pending bridged connections on a single published listener.
pub(crate) const MAX_CONNECTIONS_PER_LISTENER: usize = 32;
/// Maximum concurrent active or pending bridged connections across all published listeners of a yard.
pub(crate) const MAX_PUBLISHED_CONNECTIONS: usize = 128;
/// Maximum TCP connections accepted across published listeners in one supervisor `poll` iteration,
/// keeping the event loop fair to terminal I/O, starter frames, and control commands under a flood.
const MAX_ACCEPTS_PER_TICK: usize = 8;
/// Maximum ephemeral loopback candidates tried when `[::1]` on an OS-picked IPv4 port is busy
/// or when an OS-picked port is reserved for a named model server on this computer.
const MAX_AUTO_PORT_ATTEMPTS: usize = 256;
/// Timeout for a `publish` request over `RUN.sock`.
const PUBLISH_RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for an `unpublish` request over `RUN.sock` (kept below F85's two-second cut budget).
const UNPUBLISH_RPC_TIMEOUT: Duration = Duration::from_millis(1800);

/// One port pair active after `publish`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
pub struct PublishedListeners {
    entries: Vec<PublishedListener>,
    cursor: usize,
}

/// Listeners are kept alive until the supervisor takes ownership of the whole set.
pub struct StartupPorts {
    pub listeners: PublishedListeners,
    pub mappings: Vec<PublishedPort>,
    pub events: Vec<LogEvent>,
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn ephemeral_port_range() -> (u16, u16) {
    if let Ok(text) = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
        let mut parts = text.split_whitespace();
        if let (Some(lo), Some(hi)) = (parts.next(), parts.next())
            && let (Ok(lo), Ok(hi)) = (lo.parse::<u16>(), hi.parse::<u16>())
            && lo >= 1024
            && lo < hi
        {
            return (lo, hi);
        }
    }
    (32768, 60999)
}

fn auto_port_candidates(limit: usize) -> Vec<u16> {
    let (lo, hi) = ephemeral_port_range();
    let span = usize::from(hi - lo) + 1;
    let count = limit.min(span);
    let mut seed_bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut seed_bytes).is_err() {
        seed_bytes = (std::process::id() as u64).to_le_bytes();
    }
    let seed = u64::from_le_bytes(seed_bytes);
    let start = (seed as usize) % span;
    let mut stride = ((seed.rotate_right(17) as usize) % span).max(1);
    while gcd(stride, span) != 1 {
        stride = (stride % span) + 1;
    }
    (0..count)
        .map(|i| lo + ((start + i.wrapping_mul(stride)) % span) as u16)
        .collect()
}

fn reserved_from_servers(servers: &[crate::model::ModelServer]) -> BTreeMap<u16, String> {
    let mut reserved = BTreeMap::new();
    for server in servers {
        if server.place() == crate::model::ModelPlace::ThisComputer {
            reserved
                .entry(server.address().port())
                .or_insert_with(|| server.name().to_owned());
        }
    }
    reserved
}

/// Runs `f` with every port reserved by a named model server on this computer while holding the
/// shared read lock on `models/`. Fails closed if the owner's model store cannot be read.
fn with_reserved_model_ports<T>(
    paths: &SandyardPaths,
    create_dir: bool,
    f: impl FnOnce(&BTreeMap<u16, String>) -> SandyardResult<T>,
) -> SandyardResult<T> {
    crate::model::with_model_servers_read_locked(paths, create_dir, |servers| {
        let reserved = reserved_from_servers(servers);
        f(&reserved)
    })
}

/// Returns every port reserved by a named model server on this computer (`127.0.0.0/8` or `::1`),
/// even when that server is not running. Fails closed if the owner's model store cannot be read.
pub(crate) fn reserved_model_ports(paths: &SandyardPaths) -> SandyardResult<BTreeMap<u16, String>> {
    with_reserved_model_ports(paths, false, |reserved| Ok(reserved.clone()))
}

pub(crate) const RESERVED_MODEL_PORT_HINT: &str = "Choose another free host port with \
    `HOST_PORT:PORT`, or omit `HOST_PORT:` to pick a free port automatically (reserved model \
    server ports are never published).";

fn reserved_port_refusal(host_port: u16, server_name: &str) -> Refusal {
    Refusal::new(
        RefusalKind::InvalidCommand,
        format!(
            "Host port 127.0.0.1:{host_port} is reserved for model server `{server_name}` on this \
             computer and cannot be published by any yard."
        ),
    )
    .with_hint(RESERVED_MODEL_PORT_HINT)
}

pub fn bind_startup(ports: &[PublishSpec]) -> SandyardResult<StartupPorts> {
    bind_startup_with_reserved(ports, &BTreeMap::new(), |port| {
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    })
}

/// Binds startup ports for a real yard, holding the model-list read lock across the check and
/// binds so a concurrently added local model server cannot race with binding. Returns early
/// without reading the model store when `ports` is empty.
pub fn bind_startup_for(
    paths: &SandyardPaths,
    ports: &[PublishSpec],
) -> SandyardResult<StartupPorts> {
    if ports.is_empty() {
        return Ok(StartupPorts {
            listeners: PublishedListeners::default(),
            mappings: Vec::new(),
            events: Vec::new(),
        });
    }
    with_reserved_model_ports(paths, true, |reserved| {
        bind_startup_with_reserved(ports, reserved, |port| {
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        })
    })
}

/// What a start refuses about its port list before it binds anything: too many listeners, one
/// fixed host port twice, or a host port reserved for a named model server on this computer. A
/// preview and a real start ask the same. Skips reading the model store when `ports` is empty.
pub(crate) fn check_startup_ports(
    paths: &SandyardPaths,
    ports: &[PublishSpec],
) -> SandyardResult<()> {
    if ports.is_empty() {
        return Ok(());
    }
    with_reserved_model_ports(paths, false, |reserved| {
        check_startup_ports_with_reserved(ports, reserved)
    })
}

fn check_startup_ports_with_reserved(
    ports: &[PublishSpec],
    reserved: &BTreeMap<u16, String>,
) -> SandyardResult<()> {
    if ports.len() > MAX_PUBLISHED_LISTENERS {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            format!(
                "At most {MAX_PUBLISHED_LISTENERS} ports may be published at once in one yard, and this start asks for {}.",
                ports.len()
            ),
        )
        .with_hint(
            "Leave out some of the ports. `sandyard publish` can open another one later, after you close one.",
        ));
    }
    for (idx, spec) in ports.iter().enumerate() {
        if spec.yard_port == 0 || spec.host_port == Some(0) {
            let message = "Published ports must be between 1 and 65535.";
            return Err(Refusal::new(RefusalKind::InvalidCommand, message));
        }
        if let Some(host_port) = spec.host_port {
            if let Some(server_name) = reserved.get(&host_port) {
                return Err(reserved_port_refusal(host_port, server_name));
            }
            if let Some(first) = ports[..idx].iter().find(|p| p.host_port == Some(host_port)) {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!(
                        "This start asks twice for the host port 127.0.0.1:{host_port} (for the yard ports {} and {}).",
                        first.yard_port, spec.yard_port
                    ),
                )
                .with_hint(
                    "Choose another free host port with `HOST_PORT:PORT`, or omit `HOST_PORT:` to pick a free port automatically.",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn bind_startup_with(
    ports: &[PublishSpec],
    bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
) -> SandyardResult<StartupPorts> {
    bind_startup_with_reserved(ports, &BTreeMap::new(), bind_v4)
}

fn bind_startup_with_reserved(
    ports: &[PublishSpec],
    reserved: &BTreeMap<u16, String>,
    mut bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
) -> SandyardResult<StartupPorts> {
    check_startup_ports_with_reserved(ports, reserved)?;

    // Bind fixed host ports first, then automatic ones, preserving the owner's order within
    // each group. An automatic bind must not take a number that a later entry names.
    let mut bind_order: Vec<usize> = (0..ports.len()).collect();
    bind_order.sort_by_key(|&idx| ports[idx].host_port.is_none());

    let mut listeners = PublishedListeners::default();
    let mut results: Vec<Option<(PublishedPort, LogEvent)>> =
        (0..ports.len()).map(|_| None).collect();
    for &idx in &bind_order {
        // On error, returning here drops `listeners`, closing every port opened so far on
        // both loopback addresses. No partial set is ever handed back.
        let outcome = listeners.publish_with_reserved(ports[idx], reserved, &mut bind_v4)?;
        results[idx] = Some(outcome);
    }

    // Restore the owner's order in the returned mappings and events, which were collected
    // in binding order above.
    let mut mappings = Vec::with_capacity(ports.len());
    let mut events = Vec::with_capacity(ports.len());
    for outcome in results {
        let (published, event) = outcome.expect("every entry was bound");
        mappings.push(published);
        events.push(event);
    }

    // Keep `listeners.entries` in the owner's order too, to match `mappings` and `events`.
    // `entries[i]` currently corresponds to `bind_order[i]`.
    let taken = std::mem::take(&mut listeners.entries);
    let mut paired: Vec<(usize, PublishedListener)> = bind_order.into_iter().zip(taken).collect();
    paired.sort_by_key(|(idx, _)| *idx);
    listeners.entries = paired.into_iter().map(|(_, entry)| entry).collect();

    Ok(StartupPorts {
        listeners,
        mappings,
        events,
    })
}

impl PublishedListeners {
    /// The current list of published ports, in the order they were opened.
    pub(crate) fn published_ports(&self) -> Vec<PublishedPort> {
        self.entries
            .iter()
            .map(|entry| PublishedPort {
                host_port: entry.host_port,
                yard_port: entry.yard_port,
            })
            .collect()
    }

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
    #[cfg(test)]
    pub(crate) fn publish(
        &mut self,
        spec: PublishSpec,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        self.publish_with_reserved(spec, &BTreeMap::new(), |port| {
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        })
    }

    /// Same as [`Self::publish`], also holding the model-list read lock across the check and bind
    /// so a concurrently added local model server cannot race with binding. Waiting for that lock can
    /// take longer than the command of the owner waits. It has said by then that nothing is
    /// confirmed, and may ask again, so a request without its caller opens nothing.
    pub(crate) fn publish_for(
        &mut self,
        paths: &SandyardPaths,
        spec: PublishSpec,
        caller: &UnixStream,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        with_reserved_model_ports(paths, true, |reserved| {
            if !crate::terminal::still_waits(caller) {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    "The command that asked for the port has ended, so no port was opened.",
                ));
            }
            self.publish_with_reserved(spec, reserved, |port| {
                TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            })
        })
    }

    #[cfg(test)]
    fn publish_with(
        &mut self,
        spec: PublishSpec,
        bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        self.publish_with_candidates(spec, &BTreeMap::new(), None, bind_v4)
    }

    fn publish_with_reserved(
        &mut self,
        spec: PublishSpec,
        reserved: &BTreeMap<u16, String>,
        bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        self.publish_with_candidates(spec, reserved, None, bind_v4)
    }

    fn publish_with_candidates(
        &mut self,
        spec: PublishSpec,
        reserved: &BTreeMap<u16, String>,
        candidates: Option<&[u16]>,
        mut bind_v4: impl FnMut(u16) -> io::Result<TcpListener>,
    ) -> SandyardResult<(PublishedPort, LogEvent)> {
        if spec.yard_port == 0 || spec.host_port == Some(0) {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "Published ports must be between 1 and 65535.",
            ));
        }
        if let Some(host_port) = spec.host_port {
            if let Some(server_name) = reserved.get(&host_port) {
                return Err(reserved_port_refusal(host_port, server_name));
            }
            if let Some(existing) = self.entries.iter().find(|e| e.host_port == host_port) {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!(
                        "Host port 127.0.0.1:{host_port} is already published by this yard (for yard port {}).",
                        existing.yard_port
                    ),
                ));
            }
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
        } else if !reserved.is_empty() || candidates.is_some() {
            // Choose and exclude reserved ports BEFORE binding any socket so a stopped model
            // server's port is never temporarily occupied during automatic selection.
            let generated;
            let pool: &[u16] = match candidates {
                Some(pool) => pool,
                None => {
                    generated = auto_port_candidates(
                        MAX_AUTO_PORT_ATTEMPTS + reserved.len() + self.entries.len(),
                    );
                    &generated
                }
            };
            let mut chosen = None;
            let mut attempts = 0usize;
            for &candidate in pool {
                if attempts >= MAX_AUTO_PORT_ATTEMPTS {
                    break;
                }
                if candidate == 0
                    || reserved.contains_key(&candidate)
                    || self.entries.iter().any(|e| e.host_port == candidate)
                {
                    continue;
                }
                attempts += 1;
                let v4 = match bind_v4(candidate) {
                    Ok(listener) => listener,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::AddrInUse
                                | ErrorKind::PermissionDenied
                                | ErrorKind::AddrNotAvailable
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        return Err(Refusal::new(
                            RefusalKind::InternalError,
                            format!(
                                "Could not bind loopback listener on 127.0.0.1:{candidate}: {e}."
                            ),
                        ));
                    }
                };
                v4.set_nonblocking(true).map_err(|e| {
                    Refusal::new(
                        RefusalKind::InternalError,
                        format!("Could not configure loopback listener: {e}."),
                    )
                })?;
                let bound = v4.local_addr().map_err(|e| {
                    Refusal::new(
                        RefusalKind::InternalError,
                        format!("Could not inspect bound loopback listener: {e}."),
                    )
                })?;
                if bound.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || bound.port() != candidate {
                    return Err(Refusal::new(
                        RefusalKind::InternalError,
                        "Published listener did not bind strictly to the chosen 127.0.0.1 port.",
                    ));
                }
                match bind_v6_loopback(candidate) {
                    Ok(v6) => {
                        chosen = Some((wrap_bound_sockets(v4, v6), candidate));
                        break;
                    }
                    Err(V6BindError::InUse(_)) => {
                        drop(v4);
                    }
                    Err(V6BindError::Fatal(refusal)) => {
                        drop(v4);
                        return Err(refusal);
                    }
                }
            }
            chosen.ok_or_else(|| {
                Refusal::new(
                    RefusalKind::InvalidCommand,
                    "Could not find a free loopback port available on both 127.0.0.1 and [::1].",
                )
            })?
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
            events.push(unpublished_event(removed.host_port, removed.yard_port));
        }
        self.cursor = 0;
        events
    }

    /// Closes every listener still held before the command started, with no starter behind them
    /// and no connection accepted yet, and returns one [`LogEvent::Unpublished`] per closed
    /// port in opening order.
    pub(crate) fn close_unused(&mut self) -> Vec<LogEvent> {
        let mut events = Vec::with_capacity(self.entries.len());
        for removed in self.entries.drain(..) {
            events.push(unpublished_event(removed.host_port, removed.yard_port));
        }
        self.cursor = 0;
        events
    }

    /// Anyone who has seen Unpublished in the log must also see the new list in `ls`.
    /// If the write fails, remove the stale list so `ls` reports the ports as unknown. When the
    /// folder lets neither happen, the list is emptied in place, which `ls` cannot read either.
    pub(crate) fn record_closed(
        &self,
        run_dir: &Path,
        events: Vec<LogEvent>,
        log: impl FnMut(LogEvent) -> SandyardResult<()>,
    ) -> SandyardResult<()> {
        if write_published_ports(run_dir, &self.published_ports()).is_err() {
            let list = run_dir.join(PORTS_FILE);
            match fs::remove_file(&list) {
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    let _ = OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&list);
                }
                _ => (),
            }
        }
        events.into_iter().try_for_each(log)
    }
}

fn unpublished_event(host_port: u16, yard_port: u16) -> LogEvent {
    LogEvent::Unpublished {
        time: Timestamp::now(),
        host_port,
        yard_port,
    }
}

/// The line that says one port is open on the loopback address, without its line end.
pub(crate) fn published_line(published: &PublishedPort, yard_id: &YardId) -> String {
    format!(
        "Published: 127.0.0.1:{} -> port {} of yard {yard_id}.",
        published.host_port, published.yard_port
    )
}

/// Atomically replaces `ports.json` in `run_dir` with the JSON array of `ports`.
///
/// Writes a new file beside it (mode 0600, `create_new`, after removing a left one) and
/// renames it over the old name, so a reader sees the old or the new list and never a half.
/// No `fsync`: the folder is gone with the run.
pub(crate) fn write_published_ports(run_dir: &Path, ports: &[PublishedPort]) -> SandyardResult<()> {
    let body = serde_json::to_vec(ports).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not encode the published ports: {e}."),
        )
    })?;
    let tmp = run_dir.join(format!(".{PORTS_FILE}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not write {PORTS_FILE}: {e}."),
            )
        })?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not set permissions on {PORTS_FILE}: {e}."),
            )
        })?;
    file.write_all(&body).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not write {PORTS_FILE}: {e}."),
        )
    })?;
    drop(file);
    fs::rename(&tmp, run_dir.join(PORTS_FILE)).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Could not replace {PORTS_FILE}: {e}."),
        )
    })
}

/// Reads the published ports recorded for `run_id`, or `None` when the run folder or file is
/// not there, cannot be read safely, or does not hold a valid list.
///
/// The folder must be private (0700) and owned by the owner; the file is opened only as a
/// regular file with one link, never following a link, and at most
/// [`MAX_PORTS_FILE_BYTES`] bytes are read. Unknown fields, more than
/// [`MAX_PUBLISHED_LISTENERS`] entries, port 0, and a repeated host port all give `None`.
pub(crate) fn read_published_ports(
    paths: &SandyardPaths,
    run_id: &RunId,
) -> Option<Vec<PublishedPort>> {
    let run_dir = paths.runtime_dir.join(run_id.as_str());
    let dir = optional_anchor(&run_dir).ok()??;
    private(&dir).ok()?;
    let checked = open_checked_file(&run_dir, Path::new(PORTS_FILE), true).ok()?;
    let mut bytes = Vec::new();
    File::open(checked.fd_path())
        .ok()?
        .take(MAX_PORTS_FILE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let ports: Vec<PublishedPort> = serde_json::from_slice(&bytes).ok()?;
    if ports.len() > MAX_PUBLISHED_LISTENERS {
        return None;
    }
    if ports
        .iter()
        .any(|port| port.host_port == 0 || port.yard_port == 0)
    {
        return None;
    }
    let mut seen_host_ports = std::collections::HashSet::new();
    if !ports
        .iter()
        .all(|port| seen_host_ports.insert(port.host_port))
    {
        return None;
    }
    Some(ports)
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

fn stopped_refusal(layout: &YardLayout) -> Refusal {
    let stopped = Refusal::new(
        RefusalKind::YardStopped,
        format!("The yard {} is not running.", layout.yard_id),
    )
    .with_hint(format!(
        "{} Or choose a running yard with `--yard NAME`.",
        start_again()
    ));
    stopped_or_in_use(layout, stopped)
}

fn resolve_running_yard(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    running: impl Fn(&Path) -> SandyardResult<Option<RunId>>,
) -> SandyardResult<(YardLayout, RunId)> {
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
    let (layout, folder) = match find_open_yard(paths, &project, None, yard) {
        Ok(found) => found,
        Err(err)
            if err.kind == RefusalKind::InvalidCommand
                && err.message.starts_with("There is no ") =>
        {
            let mut stopped = Refusal::new(RefusalKind::YardStopped, err.message);
            stopped.hint = err.hint;
            return Err(stopped);
        }
        Err(err) => return Err(err),
    };
    let Some(run_id) = running(&layout.yard_dir)? else {
        return Err(stopped_refusal(&layout));
    };
    // A new yard can have the same name. From here on the socket belongs to this run alone.
    check_same_yard(paths, &layout.yard_id, &folder)?;
    drop(folder);
    Ok((layout, run_id))
}

fn connect_verified_run_socket(
    paths: &SandyardPaths,
    layout: &YardLayout,
    run_id: &RunId,
) -> SandyardResult<UnixStream> {
    let Some(runtime_dir) = optional_anchor(&paths.runtime_dir)? else {
        return Err(stopped_refusal(layout));
    };
    private(&runtime_dir).map_err(at(&paths.runtime_dir))?;
    let sock_name = format!("{}.sock", run_id.as_str());
    let sock_full = paths.runtime_dir.join(&sock_name);
    let sock_handle = match child(&runtime_dir, Path::new(&sock_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(stopped_refusal(layout)),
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
            return Err(stopped_refusal(layout));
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

/// The answer of the run to this request. A run that has closed its door gives no next step, and it
/// can still hold the yard.
fn ask_run(
    paths: &SandyardPaths,
    layout: &YardLayout,
    run_id: &RunId,
    request: &RunSocketRequest,
    timeout: Duration,
) -> SandyardResult<Vec<u8>> {
    let socket = connect_verified_run_socket(paths, layout, run_id)?;
    call_run_socket(socket, request, timeout).map_err(|refusal| {
        match refusal.kind == RefusalKind::YardStopped && refusal.hint.is_none() {
            true => stopped_refusal(layout),
            false => refusal,
        }
    })
}

/// Publishes `spec` on host loopback for the running yard of `(project, yard)` and returns the
/// resolved `(YardId, PublishedPort)`.
pub fn publish_port(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<(YardId, PublishedPort)> {
    publish_port_with(paths, spec, project, yard, running)
}

fn publish_port_with(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
    running: impl Fn(&Path) -> SandyardResult<Option<RunId>>,
) -> SandyardResult<(YardId, PublishedPort)> {
    if spec.yard_port == 0 || spec.host_port == Some(0) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Published ports must be between 1 and 65535.",
        ));
    }
    if let Some(host_port) = spec.host_port {
        let reserved = reserved_model_ports(paths)?;
        if let Some(server_name) = reserved.get(&host_port) {
            return Err(reserved_port_refusal(host_port, server_name));
        }
    }
    let (layout, run_id) = resolve_running_yard(paths, project, yard, running)?;
    let request = RunSocketRequest::Publish { spec };
    let raw = ask_run(paths, &layout, &run_id, &request, PUBLISH_RPC_TIMEOUT)?;
    match serde_json::from_slice::<PublishReply>(&raw) {
        Ok(PublishReply::Published { port }) => Ok((layout.yard_id, port)),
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
    unpublish_port_with(paths, spec, project, yard, running)
}

fn unpublish_port_with(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
    running: impl Fn(&Path) -> SandyardResult<Option<RunId>>,
) -> SandyardResult<(YardId, Vec<UnpublishedPort>)> {
    if spec.yard_port == 0 || spec.host_port == Some(0) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Published ports must be between 1 and 65535.",
        ));
    }
    let (layout, run_id) = resolve_running_yard(paths, project, yard, running)?;
    let request = RunSocketRequest::Unpublish { spec };
    let raw = ask_run(paths, &layout, &run_id, &request, UNPUBLISH_RPC_TIMEOUT)?;
    match serde_json::from_slice::<PublishReply>(&raw) {
        Ok(PublishReply::Unpublished { ports }) if !ports.is_empty() => Ok((layout.yard_id, ports)),
        _ => Err(Refusal::new(
            RefusalKind::InternalError,
            "The supervisor returned an invalid unpublish acknowledgement.",
        )),
    }
}

fn say(text: &str) -> SandyardResult<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!(
                    "The ports changed, but the confirmation could not be written: {e}.\n{text}"
                ),
            )
        })
}

/// Opens the port of the spec for the running yard of the place.
pub fn run_publish_command(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (yard_id, published) = publish_port(paths, spec, project, yard)?;
    say(&format!("{}\n", published_line(&published, &yard_id)))
}

/// Closes it again, and cuts the open connections.
pub fn run_unpublish_command(
    paths: &SandyardPaths,
    spec: PublishSpec,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (yard_id, removed) = unpublish_port(paths, spec, project, yard)?;
    let mut confirmation = String::new();
    for entry in removed {
        let noun = if entry.cut == 1 {
            "connection"
        } else {
            "connections"
        };
        confirmation.push_str(&format!(
            "Unpublished: 127.0.0.1:{} (port {} of yard {yard_id}; {} open {noun} ended).\n",
            entry.host_port, entry.yard_port, entry.cut
        ));
    }
    say(&confirmation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::{Frame, FrameLink};
    use crate::terminal::{wait, wait_in_time};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn publish_and_unpublish_cannot_follow_a_reused_yard_name() {
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        let spec = PublishSpec {
            host_port: None,
            yard_port: 3000,
        };
        for unpublish in [false, true] {
            for named in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let paths = SandyardPaths::with_base(root.path());
                let project_a = root.path().join("project-a");
                let project_b = root.path().join("project-b");
                for project in [&project_a, &project_b] {
                    fs::create_dir_all(project.join(".git/objects")).unwrap();
                    fs::create_dir_all(project.join(".git/refs")).unwrap();
                    fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
                }
                let id_a = identify_project(&project_a).unwrap();
                let id_b = identify_project(&project_b).unwrap();
                let demo = YardId::new("demo").unwrap();
                let (stage_a, lock_a) =
                    crate::yards::acquire_yard(&paths, &id_a, None, Some(&demo)).unwrap();
                let layout = crate::yards::finalize_staging_yard(&stage_a).unwrap();
                crate::yards::tests::release(lock_a);
                crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();

                let run_a = RunId::new("run-a").unwrap();
                let run_b = RunId::new("run-b").unwrap();
                let yard = named.then_some(&layout.yard_id);

                let call = |lookup: &dyn Fn(&Path) -> SandyardResult<Option<RunId>>| {
                    if unpublish {
                        unpublish_port_with(&paths, spec, Some(&project_a), yard, lookup)
                            .unwrap_err()
                    } else {
                        publish_port_with(&paths, spec, Some(&project_a), yard, lookup).unwrap_err()
                    }
                };

                // Positive control: unchanged folder reaches run_a's socket.
                let socket_a = paths.run_socket_path(&run_a);
                let original = crate::yards::tests::with_closing_door(&socket_a, || {
                    call(&|dir| {
                        assert_eq!(dir, layout.yard_dir);
                        Ok(Some(run_a.clone()))
                    })
                });
                assert_eq!(original.kind, RefusalKind::YardStopped);

                // Replacement case: swap project A's yard out for project B's yard of the same
                // name during lookup and verify the command refuses without touching B's socket.
                let socket_b = paths.run_socket_path(&run_b);
                let door_b = UnixListener::bind(&socket_b).unwrap();
                fs::set_permissions(&socket_b, fs::Permissions::from_mode(0o600)).unwrap();
                door_b.set_nonblocking(true).unwrap();
                let stop_b = Arc::new(AtomicBool::new(false));
                let touched_b = Arc::new(AtomicBool::new(false));
                let stop_flag = Arc::clone(&stop_b);
                let touched_flag = Arc::clone(&touched_b);
                let watch_b = std::thread::spawn(move || {
                    while !stop_flag.load(Ordering::Relaxed) {
                        match door_b.accept() {
                            Ok((mut stream, _)) => {
                                touched_flag.store(true, Ordering::SeqCst);
                                let mut buf = [0u8; 1024];
                                let _ = stream.read(&mut buf);
                                crate::terminal::write_refusal_best_effort(
                                    &stream.into(),
                                    Refusal::new(
                                        RefusalKind::YardStopped,
                                        "The yard is no longer running.",
                                    ),
                                );
                                break;
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                });

                let refusal = call(&|dir| {
                    assert_eq!(dir, layout.yard_dir);
                    fs::rename(dir, root.path().join("old-a")).unwrap();
                    let (stage_b, lock_b) =
                        crate::yards::acquire_yard(&paths, &id_b, None, Some(&demo)).unwrap();
                    let _ = crate::yards::finalize_staging_yard(&stage_b).unwrap();
                    crate::yards::tests::release(lock_b);
                    Ok(Some(run_b.clone()))
                });
                stop_b.store(true, Ordering::Relaxed);
                watch_b.join().unwrap();
                let _ = fs::remove_file(&socket_b);

                assert!(!touched_b.load(Ordering::SeqCst), "project B was touched");
                assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
                assert!(
                    refusal
                        .message
                        .contains("was deleted while this command ran"),
                    "{refusal}"
                );
            }
        }
    }

    #[test]
    fn a_run_that_has_closed_its_door_gives_a_next_step() {
        use crate::yards::tests::{held_yard, release, with_closing_door};
        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let (paths, layout, lock) = held_yard(folder.path());
        let run = RunId::new("run-1").unwrap();
        let socket = paths.run_socket_path(&run);
        let spec = PublishSpec {
            host_port: None,
            yard_port: 3000,
        };
        let ask = || {
            let request = RunSocketRequest::Publish { spec };
            ask_run(&paths, &layout, &run, &request, PUBLISH_RPC_TIMEOUT).unwrap_err()
        };
        let both = |said: &str, never: &str| {
            for refusal in [ask(), with_closing_door(&socket, ask)] {
                assert_eq!(refusal.kind, RefusalKind::YardStopped);
                let all = format!("{} {}", refusal.message, refusal.hint.unwrap());
                assert!(all.contains(said) && !all.contains(never), "{all}");
            }
        };
        both("in a moment", "sandyard run");
        release(lock);
        both("sandyard run", "in a moment");
    }

    fn pair_links() -> (StarterLink, FrameLink) {
        let (sup, st) = UnixStream::pair().unwrap();
        (StarterLink::new(sup).unwrap(), FrameLink::new(st).unwrap())
    }

    // `StartupPorts` is not `Debug`, so `expect_err` cannot be used on its results.
    fn startup_refusal(result: SandyardResult<StartupPorts>) -> Refusal {
        match result {
            Err(err) => err,
            Ok(_) => panic!("bind_startup_with unexpectedly succeeded"),
        }
    }

    /// Frees the address of `listener` at once. Closing is not enough: a child that another test
    /// starts at this moment holds a copy until it runs its program. A listener that was shut down
    /// takes the address from nobody, whoever still has a copy.
    fn let_go(listener: TcpListener) {
        // SAFETY: `listener` is open, and the call takes plain numbers.
        let done = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
        assert_eq!(done, 0, "{}", io::Error::last_os_error());
    }

    /// Releases every bound loopback listener in `listeners` via [`let_go`] so a sibling test's
    /// concurrent `fork` cannot keep the port occupied until `exec`.
    fn let_go_listeners(listeners: PublishedListeners) {
        for entry in listeners.entries {
            for socket in entry.sockets {
                let_go(socket.listener);
            }
        }
    }

    fn assert_both_addresses_closed(port: u16) {
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
        assert_port_closed_soon(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            port,
            0,
            0,
        )));
    }

    fn assert_both_addresses_answer(port: u16) {
        let _v4 = TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
            .unwrap_or_else(|e| panic!("127.0.0.1:{port} did not answer: {e}"));
        let _v6 = TcpStream::connect(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            port,
            0,
            0,
        )))
        .unwrap_or_else(|e| panic!("[::1]:{port} did not answer: {e}"));
    }

    #[test]
    fn bind_startup_with_no_ports_returns_empty() {
        let mut calls = 0usize;
        let startup = bind_startup_with(&[], |_port| {
            calls += 1;
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        })
        .unwrap();
        assert_eq!(calls, 0);
        assert!(startup.listeners.entries.is_empty());
        assert!(startup.mappings.is_empty());
        assert!(startup.events.is_empty());

        let startup = bind_startup(&[]).unwrap();
        assert!(startup.listeners.entries.is_empty());
        assert!(startup.mappings.is_empty());
        assert!(startup.events.is_empty());
    }

    #[test]
    fn close_unused_closes_every_port_and_reports_in_owner_order() {
        let Some(KeptPort {
            port: first_port,
            v4: mut held_first,
            v6: first_v6,
        }) = keep_port()
        else {
            return;
        };
        let Some(KeptPort {
            port: second_port,
            v4: mut held_second,
            v6: second_v6,
        }) = keep_port()
        else {
            return;
        };
        let_go(first_v6);
        let_go(second_v6);
        let mut startup = bind_startup_with(
            &[
                PublishSpec {
                    host_port: Some(first_port),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(second_port),
                    yard_port: 4000,
                },
            ],
            |port| {
                if port == first_port {
                    Ok(held_first.take().expect("a kept port is handed over once"))
                } else if port == second_port {
                    Ok(held_second.take().expect("a kept port is handed over once"))
                } else {
                    panic!("unexpected bind port {port}");
                }
            },
        )
        .unwrap();
        let events = startup.listeners.close_unused();
        assert_eq!(events.len(), 2);
        assert!(matches!(
            &events[0],
            LogEvent::Unpublished {
                host_port,
                yard_port: 3000,
                ..
            } if *host_port == first_port
        ));
        assert!(matches!(
            &events[1],
            LogEvent::Unpublished {
                host_port,
                yard_port: 4000,
                ..
            } if *host_port == second_port
        ));
        // A sibling test forking a child holds a copy of every open socket until exec,
        // so a just-closed port can stay taken for a few milliseconds; retry till 5 s.
        let bind_again = |addr: SocketAddr| -> io::Result<TcpListener> {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match TcpListener::bind(addr) {
                    Ok(listener) => return Ok(listener),
                    Err(_e) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        for port in [first_port, second_port] {
            let _v4 = bind_again(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
                .unwrap_or_else(|e| panic!("127.0.0.1:{port} not bindable again: {e}"));
            let _v6 = bind_again(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                port,
                0,
                0,
            )))
            .unwrap_or_else(|e| panic!("[::1]:{port} not bindable again: {e}"));
        }
    }

    #[test]
    fn bind_startup_binds_fixed_first_and_reports_in_owner_order() {
        let Some(KeptPort {
            port: fixed_port,
            v4: mut held_v4,
            v6,
        }) = keep_port()
        else {
            return;
        };
        // Release `[::1]` so `publish_with` can bind it itself; the kept `127.0.0.1`
        // listener is handed over below, so no other test can take the number meanwhile.
        let_go(v6);
        let mut seen: Vec<u16> = Vec::new();
        // Automatic entry first in the owner's list, fixed entry second.
        let startup = bind_startup_with(
            &[
                PublishSpec {
                    host_port: None,
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(fixed_port),
                    yard_port: 4000,
                },
            ],
            |port| {
                seen.push(port);
                if port == fixed_port {
                    Ok(held_v4.take().expect("a kept port is handed over once"))
                } else {
                    assert_eq!(port, 0);
                    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                }
            },
        )
        .unwrap();
        assert_eq!(
            seen.first(),
            Some(&fixed_port),
            "the fixed port must be bound before the automatic one"
        );
        assert_eq!(seen.get(1), Some(&0));
        assert_eq!(startup.mappings.len(), 2);
        // Owner order, not binding order: automatic (3000) first, fixed (4000) second.
        assert_eq!(startup.mappings[0].yard_port, 3000);
        assert_ne!(startup.mappings[0].host_port, fixed_port);
        // `sandyard ls` shows them in this order as well.
        assert_eq!(startup.listeners.published_ports(), startup.mappings);
        assert_eq!(
            startup.mappings[1],
            PublishedPort {
                host_port: fixed_port,
                yard_port: 4000
            }
        );
        assert_eq!(startup.events.len(), 2);
        assert!(matches!(
            &startup.events[0],
            LogEvent::Published {
                host_port,
                yard_port: 3000,
                ..
            } if *host_port == startup.mappings[0].host_port
        ));
        assert!(matches!(
            &startup.events[1],
            LogEvent::Published {
                host_port,
                yard_port: 4000,
                ..
            } if *host_port == fixed_port
        ));
        for mapping in &startup.mappings {
            assert_both_addresses_answer(mapping.host_port);
        }
    }

    #[test]
    fn bind_startup_refuses_ipv4_clash_and_closes_the_first_port_on_both() {
        let Some(KeptPort {
            port: first_port,
            v4: mut held_v4,
            v6,
        }) = keep_port()
        else {
            return;
        };
        let_go(v6);
        // Someone else holds the second entry's number on `127.0.0.1` only.
        let blocker = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let busy_port = blocker.local_addr().unwrap().port();
        assert_ne!(busy_port, first_port);
        let err = startup_refusal(bind_startup_with(
            &[
                PublishSpec {
                    host_port: Some(first_port),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(busy_port),
                    yard_port: 4000,
                },
            ],
            |port| {
                if port == first_port {
                    Ok(held_v4.take().expect("a kept port is handed over once"))
                } else {
                    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                }
            },
        ));
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert!(
            err.message.contains(&format!("127.0.0.1:{busy_port}")),
            "expected 127.0.0.1:{busy_port} in refusal message, got: {err}"
        );
        drop(blocker);
        // All or none: the first port is closed on both addresses.
        assert_both_addresses_closed(first_port);
    }

    #[test]
    fn bind_startup_refuses_ipv6_clash_and_closes_both_ports() {
        let Some(KeptPort {
            port: first_port,
            v4: mut held_first_v4,
            v6: first_v6,
        }) = keep_port()
        else {
            return;
        };
        let_go(first_v6);
        // Someone else holds the second entry's number on `[::1]` only: its `127.0.0.1`
        // listener is handed over, so `publish_with` binds IPv4 and must then refuse on
        // IPv6 and close that IPv4 socket again.
        let KeptPort {
            port: clash_port,
            v4: mut held_clash_v4,
            v6: clash_v6,
        } = keep_port().expect("[::1] can be bound");
        assert_ne!(clash_port, first_port);
        let err = startup_refusal(bind_startup_with(
            &[
                PublishSpec {
                    host_port: Some(first_port),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(clash_port),
                    yard_port: 4000,
                },
            ],
            |port| {
                if port == first_port {
                    Ok(held_first_v4
                        .take()
                        .expect("a kept port is handed over once"))
                } else {
                    assert_eq!(port, clash_port);
                    Ok(held_clash_v4
                        .take()
                        .expect("a kept port is handed over once"))
                }
            },
        ));
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert!(
            err.message.contains(&format!("[::1]:{clash_port}")),
            "expected [::1]:{clash_port} in refusal message, got: {err}"
        );
        let_go(clash_v6);
        // All or none: the first port and the second port's `127.0.0.1` socket are closed.
        assert_both_addresses_closed(first_port);
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            clash_port,
        )));
    }

    #[test]
    fn bind_startup_refuses_too_many_and_duplicate_host_ports_before_binding() {
        let mut calls = 0usize;
        let too_many: Vec<PublishSpec> = (3000..=3032u16)
            .map(|yard_port| PublishSpec {
                host_port: None,
                yard_port,
            })
            .collect();
        assert_eq!(too_many.len(), MAX_PUBLISHED_LISTENERS + 1);
        let err = startup_refusal(bind_startup_with(&too_many, |port| {
            calls += 1;
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        }));
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert_eq!(
            err.message,
            "At most 32 ports may be published at once in one yard, and this start asks for 33."
        );
        assert_eq!(
            err.hint.as_deref(),
            Some(
                "Leave out some of the ports. `sandyard publish` can open another one later, after you close one."
            )
        );
        assert_eq!(calls, 0, "no bind may happen when the count check fails");

        let err = startup_refusal(bind_startup_with(
            &[
                PublishSpec {
                    host_port: Some(8080),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(8080),
                    yard_port: 4000,
                },
            ],
            |port| {
                calls += 1;
                TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            },
        ));
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        assert_eq!(
            err.message,
            "This start asks twice for the host port 127.0.0.1:8080 (for the yard ports 3000 and 4000)."
        );
        assert_eq!(
            err.hint.as_deref(),
            Some(
                "Choose another free host port with `HOST_PORT:PORT`, or omit `HOST_PORT:` to pick a free port automatically."
            )
        );
        assert_eq!(
            calls, 0,
            "no bind may happen when the duplicate check fails"
        );
    }

    #[test]
    fn bind_startup_binds_32_automatic_entries_with_distinct_ports() {
        let specs: Vec<PublishSpec> = (3000..3032u16)
            .map(|yard_port| PublishSpec {
                host_port: None,
                yard_port,
            })
            .collect();
        let startup = bind_startup_with(&specs, |port| {
            assert_eq!(port, 0);
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        })
        .unwrap();
        assert_eq!(startup.mappings.len(), MAX_PUBLISHED_LISTENERS);
        for (mapping, spec) in startup.mappings.iter().zip(&specs) {
            assert_eq!(mapping.yard_port, spec.yard_port);
            assert_ne!(mapping.host_port, 0);
        }
        let mut host_ports: Vec<u16> = startup.mappings.iter().map(|m| m.host_port).collect();
        host_ports.sort_unstable();
        host_ports.dedup();
        assert_eq!(
            host_ports.len(),
            MAX_PUBLISHED_LISTENERS,
            "all 32 automatic host ports must be different"
        );
        assert_eq!(startup.events.len(), MAX_PUBLISHED_LISTENERS);
        // The tests of a refusal show that dropping the listeners closes them. Asking 64 freed numbers
        // here would meet a listener of a sibling test now and then.
    }

    #[test]
    fn bind_startup_first_number_is_bindable_again_after_an_ipv4_refusal() {
        let Some(KeptPort {
            port: first_port,
            v4: mut held_v4,
            v6,
        }) = keep_port()
        else {
            return;
        };
        let_go(v6);
        let blocker = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let busy_port = blocker.local_addr().unwrap().port();
        assert_ne!(busy_port, first_port);
        let err = startup_refusal(bind_startup_with(
            &[
                PublishSpec {
                    host_port: Some(first_port),
                    yard_port: 3000,
                },
                PublishSpec {
                    host_port: Some(busy_port),
                    yard_port: 4000,
                },
            ],
            |port| {
                if port == first_port {
                    Ok(held_v4.take().expect("a kept port is handed over once"))
                } else {
                    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                }
            },
        ));
        assert_eq!(err.kind, RefusalKind::InvalidCommand);
        drop(blocker);
        // The refusal dropped the first listener; allow the brief window a sibling test
        // may hold a copied descriptor, then the number must bind again at once.
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            first_port,
        )));
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, first_port))
            .unwrap_or_else(|e| panic!("127.0.0.1:{first_port} is not bindable again: {e}"));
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

    /// A port number kept to this test on both loopback addresses: `v4`, bound on `127.0.0.1`, is
    /// handed to a publish in place of the bind it would make itself; `v6`, bound on `[::1]`, plays
    /// a listener of someone else.
    struct KeptPort {
        port: u16,
        v4: Option<TcpListener>,
        v6: TcpListener,
    }

    impl KeptPort {
        fn hand_over(&mut self) -> TcpListener {
            self.v4.take().expect("a kept port is handed over once")
        }
    }

    /// Ports a publish test may keep. Empty when fewer than `LEAST_TEST_PORTS` remain, so the
    /// caller falls back to a port the kernel picks.
    fn ports_outside_ephemeral(low: u16, high: u16) -> Vec<u16> {
        // `prove` binds 16384..32768 in its own test program. A number in that range can be
        // taken between the moment this test lets it go and the bind that needs it.
        let ports: Vec<u16> = (10_000..=u16::MAX)
            .filter(|port| !(low..=high).contains(port) && !(16_384..32_768).contains(port))
            .collect();
        if ports.len() < LEAST_TEST_PORTS {
            Vec::new()
        } else {
            ports
        }
    }

    /// Enough numbers that tests running side by side do not share one port.
    const LEAST_TEST_PORTS: usize = 32;

    fn non_ephemeral_ports() -> &'static [u16] {
        use std::sync::OnceLock;
        static PORTS: OnceLock<Vec<u16>> = OnceLock::new();
        PORTS.get_or_init(|| {
            let (low, high) = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
                .ok()
                .and_then(|text| {
                    let mut parts = text.split_whitespace();
                    let low = parts.next()?.parse::<u16>().ok()?;
                    let high = parts.next()?.parse::<u16>().ok()?;
                    (low <= high).then_some((low, high))
                })
                .unwrap_or((32_768, 60_999));
            ports_outside_ephemeral(low, high)
        })
    }

    fn skip_without_ipv6(error: &io::Error) {
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            panic!("[::1] could not be bound, but this machine must have IPv6 loopback: {error}");
        }
        eprintln!(
            "SKIPPED publish::tests::ipv6_loopback_binds_with_ipv4_refuses_explicit_v6_clash_and_auto_picks_around_it: [::1] is not available here ({error})."
        );
    }

    /// Returns `None` on a computer without IPv6 loopback, after printing `SKIPPED`.
    /// Picks a port outside Linux's ephemeral `ip_local_port_range` when available so tests that
    /// release and rebind the port cannot collide with a sibling test's `bind(0)` or outbound TCP
    /// connection.
    fn keep_port() -> Option<KeptPort> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT_PORT: AtomicUsize = AtomicUsize::new(0);

        let busy =
            |e: &io::Error| matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied);
        let candidates = non_ephemeral_ports();
        let start_bias = (std::process::id() as usize).wrapping_mul(997);
        for _ in 0..candidates.len() {
            let next = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
            let port = candidates[start_bias.wrapping_add(next) % candidates.len()];
            let v4 = match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)) {
                Ok(listener) => listener,
                Err(e) if busy(&e) => continue,
                Err(e) => panic!("127.0.0.1:{port} could not be bound: {e}"),
            };
            match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)) {
                Ok(v6) => {
                    return Some(KeptPort {
                        port,
                        v4: Some(v4),
                        v6,
                    });
                }
                Err(error) if is_ipv6_loopback_unavailable(&error) => {
                    let_go(v4);
                    skip_without_ipv6(&error);
                    return None;
                }
                Err(e) if busy(&e) => {
                    let_go(v4);
                    continue;
                }
                Err(error) => {
                    let_go(v4);
                    panic!(
                        "[::1]:{port} could not be bound although this test keeps the number: {error}"
                    );
                }
            }
        }

        // Fallback if no port outside `ip_local_port_range` was free.
        let v4 = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)) {
            Ok(listener) => listener,
            Err(error) if is_ipv6_loopback_unavailable(&error) => {
                let_go(v4);
                skip_without_ipv6(&error);
                return None;
            }
            Err(error) => {
                let_go(v4);
                panic!(
                    "[::1]:{port} could not be bound although this test keeps the number: {error}"
                );
            }
        };
        Some(KeptPort {
            port,
            v4: Some(v4),
            v6,
        })
    }

    #[test]
    fn ipv6_loopback_binds_with_ipv4_refuses_explicit_v6_clash_and_auto_picks_around_it() {
        let Some(mut clash) = keep_port() else {
            return;
        };
        let mut candidate = keep_port().expect("[::1] can be bound");

        let (mut starter, mut starter_end) = pair_links();
        let mut listeners = PublishedListeners::default();
        let busy_v6_port = clash.port;

        // 1. Someone else holds `[::1]:busy_v6_port` while `127.0.0.1:busy_v6_port` belongs to this
        //    test: an explicit port named by the owner must refuse with a clear message and must not
        //    leave `127.0.0.1:busy_v6_port` listening.
        let err = listeners
            .publish_with(
                PublishSpec {
                    host_port: Some(busy_v6_port),
                    yard_port: 3000,
                },
                |port| {
                    assert_eq!(port, busy_v6_port);
                    Ok(clash.hand_over())
                },
            )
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
        let_go(clash.v6);

        // 2. When Sandyard picks the host port (`host_port: None`) and its first IPv4 candidate
        //    hits a port whose `[::1]` is held by someone else, it picks another port that binds
        //    both `127.0.0.1` and `[::1]`. The first candidate is a second kept number: the first
        //    one has no listener on `127.0.0.1` any more, and binding it again would need it to be
        //    free, which another test may make false at any time.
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
                        Ok(candidate.hand_over())
                    } else {
                        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                    }
                },
            )
            .expect("auto port picker must skip clashing [::1] port and pick another");
        assert!(calls >= 2);
        assert_ne!(picked.host_port, candidate.port);
        assert_port_closed_soon(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            candidate.port,
        )));
        let_go(candidate.v6);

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
    }

    #[test]
    fn v6_post_bind_check_refuses_a_listener_bound_to_wildcard_instead_of_v6_loopback() {
        // The check after the `[::1]` bind is the only guard on a computer with
        // `net.ipv6.bindv6only=1`, where a `[::]` bind would not clash with the IPv4
        // listener. Inject a bind that hands back a `[::]` listener: the check must refuse
        // it, and removing the check alone must turn this test red.
        //
        // The wildcard listener is bound once on a number the system picks and kept to the end.
        // With `net.ipv6.bindv6only=0` it holds that number on `127.0.0.1` and on `[::1]` together,
        // so no test running at the same time can take it. A number only asked from `[::1]:0` and
        // released says nothing about `127.0.0.1`, and the wildcard bind failed with `InUse`
        // whenever a listener of another test had it there.
        let wildcard = match TcpListener::bind(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)) {
            Ok(listener) => listener,
            Err(error) => {
                if std::env::var_os("GITHUB_ACTIONS").is_some() {
                    panic!("[::] could not be bound, but this machine must have IPv6: {error}");
                }
                eprintln!(
                    "SKIPPED publish::tests::v6_post_bind_check_refuses_a_listener_bound_to_wildcard_instead_of_v6_loopback: IPv6 is not available here ({error})."
                );
                return;
            }
        };
        let free_port = wildcard.local_addr().unwrap().port();

        let result = bind_v6_loopback_with(free_port, &mut |port| {
            // Stands in for a bind that hands back the wildcard address instead of `[::1]`.
            assert_eq!(port, free_port);
            wildcard.try_clone()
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
        wait_in_time(&mut pfds, Duration::from_secs(1)).unwrap();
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
        wait_in_time(&mut pfds, Duration::from_secs(1)).unwrap();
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
        wait_in_time(&mut pfds, Duration::from_secs(1)).unwrap();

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
        wait_in_time(&mut rearmed_pfds, Duration::from_secs(1)).unwrap();
        listeners.drive(&rearmed_pfds[rs..re], &mut starter);

        starter_end.read_available().unwrap();
        let frame = starter_end.next_frame().unwrap().unwrap();
        assert!(matches!(frame, Frame::OpenPort { port: 3000, .. }));
    }

    fn ports_run_dir() -> (tempfile::TempDir, SandyardPaths, RunId) {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = tempfile::tempdir_in(target).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-1").unwrap();
        crate::folders::ensure_private_dir(&paths.runtime_dir.join(run_id.as_str())).unwrap();
        (dir, paths, run_id)
    }

    fn write_raw_ports(run_dir: &Path, body: &str) {
        let path = run_dir.join(PORTS_FILE);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn ls_stops_listing_a_port_before_unpublished_is_logged() {
        let (_dir, paths, run_id) = ports_run_dir();
        let run_dir = paths.runtime_dir.join(run_id.as_str());
        let mut startup = bind_startup(&[PublishSpec {
            host_port: None,
            yard_port: 3000,
        }])
        .unwrap();
        write_published_ports(&run_dir, &startup.mappings).unwrap();
        assert_eq!(
            read_published_ports(&paths, &run_id),
            Some(startup.mappings)
        );

        let closed = startup.listeners.close_unused();
        let mut logged = 0;
        startup
            .listeners
            .record_closed(&run_dir, closed, |event| {
                assert!(matches!(
                    event,
                    LogEvent::Unpublished {
                        yard_port: 3000,
                        ..
                    }
                ));
                assert_eq!(read_published_ports(&paths, &run_id), Some(vec![]));
                logged += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(logged, 1);
    }

    /// The new list can be neither written nor put in place of the old one, and the old one
    /// cannot be removed either: `ls` must still not name the closed port as open.
    #[test]
    fn a_closed_port_is_not_listed_when_its_folder_cannot_change() {
        // SAFETY: takes no argument and only reads the process's effective user ID.
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0, "root ignores the rights of the folder");
        let (_dir, paths, run_id) = ports_run_dir();
        let run_dir = paths.runtime_dir.join(run_id.as_str());
        let mut startup = bind_startup(&[PublishSpec {
            host_port: None,
            yard_port: 3000,
        }])
        .unwrap();
        let port = startup.mappings[0].host_port;
        write_published_ports(&run_dir, &startup.mappings).unwrap();
        // The control: in this folder a write is refused, and an unlink with it.
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let refused = fs::remove_file(run_dir.join(PORTS_FILE)).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EACCES));
        assert!(write_published_ports(&run_dir, &[]).is_err());

        let closed = startup.listeners.close_unused();
        let mut logged = 0;
        startup
            .listeners
            .record_closed(&run_dir, closed, |_| {
                // `read_published_ports` wants the folder private, as it is in a run.
                fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
                let listed = read_published_ports(&paths, &run_id);
                assert!(
                    listed
                        .as_ref()
                        .is_none_or(|l| l.iter().all(|p| p.host_port != port)),
                    "{listed:?}"
                );
                logged += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(logged, 1);
        let refused = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    }

    #[test]
    fn published_ports_write_and_read_back_and_second_write_replaces_first() {
        let (_dir, paths, run_id) = ports_run_dir();
        let run_dir = paths.runtime_dir.join(run_id.as_str());

        write_published_ports(&run_dir, &[]).unwrap();
        assert_eq!(read_published_ports(&paths, &run_id), Some(Vec::new()));
        assert_eq!(
            fs::metadata(run_dir.join(PORTS_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let first = vec![
            PublishedPort {
                host_port: 8080,
                yard_port: 3000,
            },
            PublishedPort {
                host_port: 8081,
                yard_port: 3001,
            },
        ];
        write_published_ports(&run_dir, &first).unwrap();
        assert_eq!(read_published_ports(&paths, &run_id), Some(first.clone()));

        let second = vec![PublishedPort {
            host_port: 9000,
            yard_port: 4000,
        }];
        write_published_ports(&run_dir, &second).unwrap();
        assert_eq!(read_published_ports(&paths, &run_id), Some(second));
    }

    #[test]
    fn published_ports_reports_current_listeners_in_open_order() {
        let mut listeners = PublishedListeners::default();
        assert_eq!(listeners.published_ports(), Vec::<PublishedPort>::new());
        let first = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3000,
            })
            .unwrap()
            .0;
        let second = listeners
            .publish(PublishSpec {
                host_port: None,
                yard_port: 3001,
            })
            .unwrap()
            .0;
        assert_eq!(listeners.published_ports(), vec![first, second]);
    }

    #[test]
    fn read_published_ports_refuses_bad_lists_and_missing_files() {
        let (_dir, paths, run_id) = ports_run_dir();
        let run_dir = paths.runtime_dir.join(run_id.as_str());

        // Nothing there gives nothing: no file, and no folder at all.
        assert_eq!(read_published_ports(&paths, &run_id), None);
        assert_eq!(
            read_published_ports(&paths, &RunId::new("run-never-created").unwrap()),
            None
        );

        let cases: &[(&str, &str)] = &[
            (
                "unknown field",
                r#"[{"host_port":8080,"yard_port":3000,"extra":1}]"#,
            ),
            ("host port 0", r#"[{"host_port":0,"yard_port":3000}]"#),
            ("yard port 0", r#"[{"host_port":8080,"yard_port":0}]"#),
            (
                "duplicate host port",
                r#"[{"host_port":8080,"yard_port":3000},{"host_port":8080,"yard_port":3001}]"#,
            ),
        ];
        for (label, body) in cases {
            write_raw_ports(&run_dir, body);
            assert_eq!(
                read_published_ports(&paths, &run_id),
                None,
                "{label} must be refused"
            );
        }

        // More than MAX_PUBLISHED_LISTENERS entries is refused; exactly that many reads back.
        let too_many: Vec<String> = (0..=MAX_PUBLISHED_LISTENERS)
            .map(|i| format!(r#"{{"host_port":{},"yard_port":{}}}"#, 8000 + i, 3000 + i))
            .collect();
        write_raw_ports(&run_dir, &format!("[{}]", too_many.join(",")));
        assert_eq!(read_published_ports(&paths, &run_id), None);
        let at_limit: Vec<String> = (0..MAX_PUBLISHED_LISTENERS)
            .map(|i| format!(r#"{{"host_port":{},"yard_port":{}}}"#, 8000 + i, 3000 + i))
            .collect();
        write_raw_ports(&run_dir, &format!("[{}]", at_limit.join(",")));
        assert_eq!(
            read_published_ports(&paths, &run_id).map(|ports| ports.len()),
            Some(MAX_PUBLISHED_LISTENERS)
        );

        // A link in the place of the file is never followed.
        let target = run_dir.join("elsewhere.json");
        write_raw_ports(&run_dir, r#"[{"host_port":8080,"yard_port":3000}]"#);
        fs::rename(run_dir.join(PORTS_FILE), &target).unwrap();
        std::os::unix::fs::symlink(&target, run_dir.join(PORTS_FILE)).unwrap();
        assert_eq!(read_published_ports(&paths, &run_id), None);

        // A file with two links is refused.
        fs::remove_file(run_dir.join(PORTS_FILE)).unwrap();
        write_raw_ports(&run_dir, r#"[{"host_port":8080,"yard_port":3000}]"#);
        fs::hard_link(run_dir.join(PORTS_FILE), run_dir.join("ports-copy.json")).unwrap();
        assert_eq!(read_published_ports(&paths, &run_id), None);
    }

    #[test]
    fn automatic_publish_skips_reserved_model_port_200_times_and_takes_neighbour() {
        // Reserve three concrete free ports on both 127.0.0.1 and [::1], then release them so they
        // act as a tiny pool where one belongs to a down model server and two are free neighbours.
        let mut pool = Vec::new();
        for _ in 0..3 {
            let Some(kept) = keep_port() else {
                return;
            };
            pool.push(kept);
        }
        let ports: Vec<u16> = pool.iter().map(|k| k.port).collect();
        for kept in pool {
            let_go(kept.v6);
            if let Some(v4) = kept.v4 {
                let_go(v4);
            }
        }
        let reserved_port = ports[0];
        let neighbour_a = ports[1];
        let neighbour_b = ports[2];
        let mut reserved = BTreeMap::new();
        reserved.insert(reserved_port, "local-model".to_owned());

        // Explicit host port is refused at check, startup, and live publish.
        let explicit = PublishSpec {
            host_port: Some(reserved_port),
            yard_port: 3000,
        };
        let err = check_startup_ports_with_reserved(&[explicit], &reserved).unwrap_err();
        assert!(err.message.contains("reserved for model server"), "{err}");
        let err = startup_refusal(bind_startup_with_reserved(&[explicit], &reserved, |port| {
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
        }));
        assert!(err.message.contains("reserved for model server"), "{err}");
        let mut live = PublishedListeners::default();
        let err = live
            .publish_with_reserved(explicit, &reserved, |port| {
                TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            })
            .unwrap_err();
        assert!(err.message.contains("reserved for model server"), "{err}");

        // Control: the neighbouring port succeeds explicitly.
        let (pub_neighbour, _) = live
            .publish_with_reserved(
                PublishSpec {
                    host_port: Some(neighbour_a),
                    yard_port: 3000,
                },
                &reserved,
                |port| TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            )
            .unwrap();
        assert_eq!(pub_neighbour.host_port, neighbour_a);
        let_go_listeners(live);

        // 200 automatic picks from a tiny 3-port pool where `reserved_port` is offered first:
        // must never even attempt to bind `reserved_port`, must leave `reserved_port` free
        // throughout selection so a stopped model server can bind it at any instant, and must
        // always land on a neighbour.
        for round in 0..200 {
            let rotated = [
                ports[round % 3],
                ports[(round + 1) % 3],
                ports[(round + 2) % 3],
            ];
            let mut listeners = PublishedListeners::default();
            let (published, _) = listeners
                .publish_with_candidates(
                    PublishSpec {
                        host_port: None,
                        yard_port: 3000,
                    },
                    &reserved,
                    Some(&rotated),
                    |port| {
                        assert_ne!(
                            port, reserved_port,
                            "automatic publish must exclude reserved model port before binding"
                        );
                        // Prove the reserved model port stays free throughout selection (never
                        // temporarily occupied on 127.0.0.1).
                        let probe = TcpListener::bind(SocketAddrV4::new(
                            Ipv4Addr::LOCALHOST,
                            reserved_port,
                        ))
                        .expect(
                            "reserved model port must stay free throughout automatic \
                                     selection",
                        );
                        let_go(probe);
                        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                    },
                )
                .unwrap();
            assert_ne!(published.host_port, reserved_port);
            assert!(
                published.host_port == neighbour_a || published.host_port == neighbour_b,
                "unexpected port {}",
                published.host_port
            );
            let_go_listeners(listeners);
        }
    }

    #[test]
    fn empty_publish_list_ignores_damaged_model_store_while_requested_port_fails_closed() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let data_dir = paths.yards_dir.parent().unwrap();
        let models = data_dir.join("models");
        fs::create_dir_all(&models).unwrap();
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&models, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(models.join("broken.json"), b"{not json").unwrap();

        // Empty publish list never reads `models/`: preview and startup stay unchanged.
        check_startup_ports(&paths, &[]).unwrap();
        let startup = bind_startup_for(&paths, &[]).unwrap();
        assert!(startup.mappings.is_empty());

        // Requesting a published port still fails closed on the damaged model store.
        let spec = PublishSpec {
            host_port: Some(45_001),
            yard_port: 3000,
        };
        assert!(check_startup_ports(&paths, &[spec]).is_err());
        assert!(bind_startup_for(&paths, &[spec]).is_err());
    }

    #[test]
    fn publish_test_ports_stay_clear_of_prove_and_need_enough_numbers() {
        let check = |low: u16, high: u16| {
            let ports = ports_outside_ephemeral(low, high);
            assert!(
                ports.len() >= LEAST_TEST_PORTS,
                "{low}..{high}: {}",
                ports.len()
            );
            assert!(
                ports.iter().all(|port| !(low..=high).contains(port)),
                "a publish test port lies in the ephemeral range {low}..{high}"
            );
            assert!(
                ports.iter().all(|port| !(16_384..32_768).contains(port)),
                "a publish test port lies where prove binds"
            );
        };
        check(32_768, 60_999);
        // A low ephemeral range still leaves numbers above it, and none of them may sit where prove binds.
        check(1_024, 20_000);
        // An ephemeral range that reaches the last number still leaves 10000..16384.
        check(32_768, 65_535);
        // One number above the range, and nothing below it: too few to share.
        assert!(ports_outside_ephemeral(1_024, 65_534).is_empty());
    }

    #[test]
    fn bind_startup_for_holds_model_lock_across_bind_including_first_record() {
        let Some(kept) = keep_port() else {
            return;
        };
        let port = kept.port;
        let mut kept_v4 = kept.v4;
        let mut kept_v6 = Some(kept.v6);

        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let data_dir = paths.yards_dir.parent().unwrap();
        fs::create_dir_all(data_dir).unwrap();
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // `models/` does not exist yet: `bind_startup_for` (via `with_reserved_model_ports(true)`)
        // creates it and holds the shared lock across the bind so a concurrent first `model add`
        // (which needs the exclusive lock) cannot race between check and bind.
        let models = data_dir.join("models");
        assert!(!models.exists());

        let mut saw_locked_during_bind = false;
        let startup = with_reserved_model_ports(&paths, true, |reserved| {
            bind_startup_with_reserved(
                &[PublishSpec {
                    host_port: Some(port),
                    yard_port: 3000,
                }],
                reserved,
                |p| {
                    let dir_file = File::open(&models).unwrap();
                    assert!(
                        matches!(dir_file.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
                        "models/ shared lock must be held across bind so concurrent model add \
                         cannot commit a conflicting reservation mid-bind"
                    );
                    saw_locked_during_bind = true;
                    assert_eq!(p, port);
                    // The product binds `[::1]` itself. The IPv4 listener stays held until here.
                    let_go(
                        kept_v6
                            .take()
                            .expect("the reserved IPv6 listener is handed on once"),
                    );
                    Ok(kept_v4
                        .take()
                        .expect("the reserved IPv4 listener is handed on once"))
                },
            )
        })
        .unwrap();
        assert!(saw_locked_during_bind);
        assert_eq!(startup.mappings[0].host_port, port);

        // Once binding returns, the shared lock is released so `model add` can acquire it; while
        // the exclusive lock is held, both `bind_startup_for` and `publish_for` block until the
        // concurrent model-list update finishes.
        let_go_listeners(startup.listeners);
        let dir_file = File::open(&models).unwrap();
        dir_file
            .try_lock()
            .expect("models/ lock must be released after bind completes");
        let paths_startup = paths.clone();
        let startup_waiter = std::thread::spawn(move || {
            bind_startup_for(
                &paths_startup,
                &[PublishSpec {
                    host_port: Some(port),
                    yard_port: 3000,
                }],
            )
        });
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            !startup_waiter.is_finished(),
            "bind_startup_for must block while models/ exclusive lock is held"
        );
        drop(dir_file);
        let bound = startup_waiter.join().unwrap().unwrap();
        assert_eq!(bound.mappings[0].host_port, port);
        let_go_listeners(bound.listeners);

        let dir_file = File::open(&models).unwrap();
        dir_file.try_lock().unwrap();
        let paths_live = paths.clone();
        let live_waiter = std::thread::spawn(move || {
            let mut live = PublishedListeners::default();
            let (stream, _caller) = waiting_caller();
            let res = live.publish_for(
                &paths_live,
                PublishSpec {
                    host_port: Some(port),
                    yard_port: 3000,
                },
                &stream,
            );
            let_go_listeners(live);
            res
        });
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            !live_waiter.is_finished(),
            "publish_for must block while models/ exclusive lock is held"
        );
        drop(dir_file);
        let (published, _) = live_waiter.join().unwrap().unwrap();
        assert_eq!(published.host_port, port);
    }

    /// The end of the yard and the end of the command, as for a request that the yard has taken.
    fn waiting_caller() -> (UnixStream, UnixStream) {
        let (stream, caller) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        (stream, caller)
    }

    /// Another command holds the list of model servers for longer than `publish` waits. By the time
    /// the yard gets on, the owner has read that nothing is confirmed and may have asked again. The
    /// control is a command that still waits.
    #[test]
    fn a_port_does_not_open_after_its_caller_has_gone_during_the_wait_for_the_model_list() {
        let _guard = crate::yards::FORK_GUARD.write().unwrap();
        for waits in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let paths = SandyardPaths::with_base(root.path());
            let spec = PublishSpec {
                host_port: None,
                yard_port: 3000,
            };
            let mut live = PublishedListeners::default();
            // This makes the folder that is locked below.
            crate::model::with_model_servers_read_locked(&paths, true, |_| Ok(())).unwrap();
            let models = paths.yards_dir.with_file_name("models");
            let held = File::open(models).unwrap();
            held.try_lock().unwrap();
            let (stream, caller) = waiting_caller();
            let mut caller = Some(caller);
            let answer = std::thread::scope(|scope| {
                let taken = scope.spawn(|| live.publish_for(&paths, spec, &stream));
                std::thread::sleep(Duration::from_millis(60));
                assert!(!taken.is_finished(), "it must wait for the list");
                if !waits {
                    drop(caller.take());
                }
                held.unlock().unwrap();
                taken.join().unwrap()
            });
            assert_eq!(answer.is_ok(), waits, "{answer:?}");
            assert_eq!(live.published_ports().len(), usize::from(waits));
            if let Err(e) = answer {
                assert!(e.message.contains("no port was opened"), "{e}");
            }
        }
    }
}
