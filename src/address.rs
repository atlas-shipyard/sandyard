//! Which addresses a looked-up name may use.
//!
//! A lookup asks the system resolver once, in a thread of its own, and
//! returns the addresses it checked. The caller connects to those addresses
//! and does not look the name up again. One refused address refuses the whole
//! answer. The caller gives up after at most five seconds. The thread keeps
//! its place until the system resolver returns, and a late answer is thrown
//! away.
//!
//! The rules pass only extra addresses. This module reads the computer's
//! interfaces after the answer arrives, including each directly connected
//! network and the mask the kernel reported. If that read fails, or it finds
//! no address, the result is an error. No connection is opened.
//!
//! The real lookup runs only when `LOCALDOMAIN` is set to an empty value.
//! Otherwise the system resolver can add a search domain.

use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::types::{ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind, SandyardResult};

/// A lookup is stopped after this long, even if the caller asks for longer.
pub const LOOKUP_LIMIT: Duration = Duration::from_secs(5);

/// How many lookups may ask the system resolver at the same time.
///
/// Sixteen is a normal burst for a package install, and it is also the most
/// lookups that can sit stuck: a lookup cannot be cancelled, so each running
/// one keeps its place until the system resolver returns. The connection
/// filter limits how many connections it opens. This limit is only the name
/// lookup those connections start.
pub const MAX_LOOKUPS_RUNNING: usize = 16;

/// How many more lookups may wait for a running one.
///
/// Forty-eight is three times the number that may run, so a burst of
/// sixty-four names is queued instead of refused. A refused lookup would
/// break a package install. Each waiter still gives up at its own deadline,
/// which is five seconds at most. The next lookup is refused at once.
pub const MAX_LOOKUPS_WAITING: usize = 48;

const YARD_CANNOT: &str = "A yard cannot use this server.";
const ADDRESS_HINT: &str = "A yard can use only a name that points at ordinary internet addresses.";
const OWN_HINT: &str = "Check that this computer's network interfaces can be read, then try again.";
const NO_OWN_ADDRESSES: &str = "A yard cannot open a connection. Sandyard read this computer's network interfaces and found no addresses. No connection is opened.";
const LO_HINT: &str = "Switch on the computer's own network with `sudo ip link set lo up`.";
const LOOKUP_HINT: &str = "Check that this computer can look the name up, then try again.";
const BUSY_HINT: &str = "Try again when a lookup has finished.";

const CODE_BUSY: &str = "lookup-busy";
const CODE_TIMEOUT: &str = "lookup-timeout";
const CODE_FAILED: &str = "lookup-failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Cloud,
    Loopback,
    Unspecified,
    ThisNetwork,
    Private,
    Shared,
    LinkLocal,
    Embedded,
    Multicast,
    Broadcast,
    Documentation,
    Benchmarking,
    Reserved,
    Own,
    NotOrdinary,
}

impl Kind {
    fn phrase(self) -> &'static str {
        match self {
            Self::Loopback | Self::Unspecified | Self::Own => "points to this computer",
            Self::ThisNetwork | Self::Private | Self::Shared | Self::LinkLocal => {
                "points to your local network"
            }
            Self::Cloud
            | Self::Embedded
            | Self::Multicast
            | Self::Broadcast
            | Self::Documentation
            | Self::Benchmarking
            | Self::Reserved
            | Self::NotOrdinary => "is not an ordinary internet address",
        }
    }
}

/// One network this computer is directly connected to.
///
/// `mask` is the mask `getifaddrs` reported, unchanged. It belongs to the
/// local address, which is always stored. A second address gets the same
/// mask unless it is the directed broadcast or the local address itself.
/// A `/32` or `/128` contains only that one address. A very wide mask is
/// kept. A null mask records no network. `interface` is the name from
/// `ifa_name`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectNetwork {
    pub address: IpAddr,
    pub mask: IpAddr,
    pub interface: String,
}

#[derive(Debug)]
struct InterfaceFacts {
    exact: Vec<IpAddr>,
    networks: Vec<DirectNetwork>,
}

/// Reads this computer's addresses and adds any extra address from the rules.
///
/// An error from the read is returned as an error. The extra list is not used
/// in place of a failed or empty read.
pub fn host_own_addresses(extra: &[IpAddr]) -> SandyardResult<Vec<IpAddr>> {
    Ok(read_facts(extra)?.exact)
}

/// Refuses one address, or accepts it when it is an ordinary public address
/// and not one of this computer's addresses or directly connected networks.
///
/// `check_answer` calls this for every address from a lookup. Returning
/// `Ok(())` here makes `refused_addresses_are_refused` and
/// `one_refused_address_refuses_the_whole_lookup` fail.
pub fn check_address(
    addr: IpAddr,
    exact_own: &[IpAddr],
    networks: &[DirectNetwork],
) -> SandyardResult<()> {
    if let Some(kind) = classify(addr, exact_own) {
        return Err(address_refusal(addr, kind));
    }
    if let Some(network) = widest_network(addr, networks) {
        return Err(network_refusal(addr, network));
    }
    // A connected network is named before this, so a wide mask is visible
    // even when the address is also outside the public IPv6 range.
    if let IpAddr::V6(v6) = addr
        && (v6.to_bits() >> 125) != 0b001
    {
        return Err(address_refusal(addr, Kind::NotOrdinary));
    }
    Ok(())
}

fn address_refusal(addr: IpAddr, kind: Kind) -> Refusal {
    Refusal::new(
        RefusalKind::AddressRefused,
        format!("{YARD_CANNOT} {addr} {}.", kind.phrase()),
    )
    .with_hint(ADDRESS_HINT)
}

fn network_refusal(addr: IpAddr, network: &DirectNetwork) -> Refusal {
    Refusal::new(
        RefusalKind::AddressRefused,
        format!(
            "{YARD_CANNOT} {addr} is in the network {} of the interface {}.",
            network_label(network),
            network.interface
        ),
    )
    .with_hint(format!(
        "Check the network size of the interface {}, then try again.",
        network.interface
    ))
}

/// Checks every address from one lookup. One refusal refuses the whole answer.
pub fn check_answer(
    host: &str,
    port: u16,
    addresses: &[IpAddr],
    exact_own: &[IpAddr],
    networks: &[DirectNetwork],
) -> SandyardResult<Vec<SocketAddr>> {
    let host = normalize_host(host, port)?;
    if addresses.is_empty() {
        return Err(no_address(&host, port));
    }
    let unique = unique_addrs(addresses);
    let mut refused = Vec::new();
    let mut network_hint = None;
    for addr in &unique {
        if let Err(err) = check_address(*addr, exact_own, networks) {
            if network_hint.is_none()
                && err
                    .hint
                    .as_deref()
                    .is_some_and(|text| text.contains("network size"))
            {
                network_hint = err.hint.clone();
            }
            refused.push(err.message);
        }
    }
    if !refused.is_empty() {
        return Err(answer_refusal(
            &host,
            port,
            &refused,
            network_hint.as_deref().unwrap_or(ADDRESS_HINT),
        ));
    }
    Ok(unique
        .into_iter()
        .map(|addr| SocketAddr::new(addr, port))
        .collect())
}

/// Looks up a name with the system resolver on the calling thread, holding a
/// [`LookupGate`] place until the resolver actually returns. Used by the filter
/// so one in-flight lookup can be shared across concurrent requests for the
/// same name and port without spawning a second thread per lookup.
pub(crate) fn lookup_host_blocking(
    host: &str,
    port: u16,
    timeout: Duration,
) -> SandyardResult<Vec<IpAddr>> {
    let host = normalize_host(host, port)?;
    require_localdomain()?;
    let timeout = cap_timeout(timeout);
    let deadline = Instant::now() + timeout;
    let _permit = acquire(&host, port, &process_gate(), deadline, timeout)?;
    system_lookup(&host, port).map_err(|err| {
        lookup_failed(
            &host,
            port,
            &format!("the name could not be resolved ({err})"),
            LOOKUP_HINT,
        )
    })
}

/// Checks addresses returned by [`lookup_host_blocking`] against a fresh read
/// of this computer's interfaces and `extra_own`.
pub(crate) fn check_looked_up(
    host: &str,
    port: u16,
    addresses: &[IpAddr],
    extra_own: &[IpAddr],
) -> SandyardResult<Vec<SocketAddr>> {
    decide(host, port, addresses, extra_own, read_assigned)
}

/// Looks the name up once with the system resolver and returns the sockets
/// the caller may connect to.
///
/// `extra_own` is only the extra addresses from the rules. This function reads
/// the interfaces itself after the answer has arrived.
///
/// A name that means an address is refused before `LOCALDOMAIN` is checked.
/// The lookup then runs only when that variable is set to an empty value.
pub fn resolve_and_check_host(
    host: &str,
    port: u16,
    extra_own: &[IpAddr],
    timeout: Duration,
) -> SandyardResult<Vec<SocketAddr>> {
    normalize_host(host, port)?;
    require_localdomain()?;
    resolve_and_check_host_for_tests(host, port, extra_own, timeout, system_lookup)
}

/// Looks the name up with `lookup` and reads this computer's real interfaces
/// after the answer arrives.
///
/// Tests pass an invented lookup. The running program calls
/// [`resolve_and_check_host`], which does not take a lookup.
#[doc(hidden)]
pub fn resolve_and_check_host_for_tests<F>(
    host: &str,
    port: u16,
    extra_own: &[IpAddr],
    timeout: Duration,
    lookup: F,
) -> SandyardResult<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<IpAddr>> + Send + 'static,
{
    resolve_with_interfaces_for_tests(host, port, extra_own, timeout, lookup, read_assigned)
}

/// Same as [`resolve_and_check_host_for_tests`], but `read` supplies the
/// interface snapshot. The closure runs on the caller after the answer
/// arrives, so it does not have to be `Send`.
#[doc(hidden)]
pub fn resolve_with_interfaces_for_tests<F, R>(
    host: &str,
    port: u16,
    extra_own: &[IpAddr],
    timeout: Duration,
    lookup: F,
    read: R,
) -> SandyardResult<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<IpAddr>> + Send + 'static,
    R: FnOnce() -> io::Result<(Vec<IpAddr>, Vec<DirectNetwork>)>,
{
    let addresses = resolve_on_gate(host, port, timeout, lookup, process_gate())?;
    decide(host, port, &addresses, extra_own, read)
}

/// Checks one address again, immediately before a connection.
///
/// The filter calls this on the address it is about to use. The read is a new
/// one, so an address that appeared after the lookup is still refused.
pub fn recheck_before_connect(addr: SocketAddr, extra_own: &[IpAddr]) -> SandyardResult<()> {
    let facts = read_facts(extra_own)?;
    check_address(addr.ip(), &facts.exact, &facts.networks)
}

/// How many lookups are running and waiting in this process.
#[doc(hidden)]
pub fn lookup_places_for_tests() -> (usize, usize) {
    let gate = process_gate();
    let guard = gate.lock();
    (guard.running, guard.waiting)
}

/// Reads this computer's addresses and checks that each of them is refused.
pub fn probe(extra_own_addresses: &[IpAddr]) -> ProbeReport {
    probe_report(host_own_addresses(extra_own_addresses))
}

fn probe_report(own: SandyardResult<Vec<IpAddr>>) -> ProbeReport {
    probe_report_with(own, |addr, list| check_address(addr, list, &[]))
}

fn probe_report_with(
    own: SandyardResult<Vec<IpAddr>>,
    check: impl Fn(IpAddr, &[IpAddr]) -> SandyardResult<()>,
) -> ProbeReport {
    match own {
        Err(refusal) => {
            let hint = if refusal.message == NO_OWN_ADDRESSES {
                Some(LO_HINT.to_owned())
            } else {
                refusal.hint
            };
            ProbeReport {
                kind: ProbeKind::OwnAddresses,
                status: ProbeStatus::Fail {
                    reason: refusal.message,
                    hint,
                },
            }
        }
        Ok(list) if list.is_empty() => probe_report_with(Err(no_own_addresses()), check),
        Ok(mut list) => {
            let read = list.len();
            // The fixed ranges already refuse most addresses of a computer. This public one is
            // refused only because it is on the list.
            list.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
            let refused = |addr: &IpAddr| check(*addr, &list).is_err();
            let status = if list.iter().all(refused) {
                ProbeStatus::Pass {
                    detail: format!(
                        "Read {read} addresses. Refused every one that points to this computer."
                    ),
                }
            } else {
                ProbeStatus::Fail {
                    reason: "An address of this computer was accepted.".to_owned(),
                    hint: None,
                }
            };
            ProbeReport {
                kind: ProbeKind::OwnAddresses,
                status,
            }
        }
    }
}

fn read_facts(extra: &[IpAddr]) -> SandyardResult<InterfaceFacts> {
    facts_from_read(read_interface_facts(), extra)
}

fn read_assigned() -> io::Result<(Vec<IpAddr>, Vec<DirectNetwork>)> {
    let facts = read_interface_facts()?;
    Ok((facts.exact, facts.networks))
}

fn facts_from_read(
    read: io::Result<InterfaceFacts>,
    extra: &[IpAddr],
) -> SandyardResult<InterfaceFacts> {
    let mut facts = match read {
        Ok(facts) if !facts.exact.is_empty() => facts,
        Ok(_) => return Err(no_own_addresses()),
        Err(err) => return Err(own_read_failed(&err)),
    };
    facts.exact.extend(extra.iter().copied());
    for addr in &mut facts.exact {
        *addr = canonical_own(*addr);
    }
    facts.exact.sort_unstable();
    facts.exact.dedup();
    facts.networks.sort_unstable();
    facts.networks.dedup();
    Ok(facts)
}

fn no_own_addresses() -> Refusal {
    Refusal::new(RefusalKind::OwnAddressesUnavailable, NO_OWN_ADDRESSES).with_hint(OWN_HINT)
}

fn own_read_failed(err: &io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::OwnAddressesUnavailable,
        format!(
            "A yard cannot open a connection. Sandyard could not read this computer's own addresses ({err}). No connection is opened."
        ),
    )
    .with_hint(OWN_HINT)
}

/// Addresses and directly connected networks in this network namespace.
///
/// Each interface can contribute more than one address: every assigned
/// address, including a second address and an IPv6 address that is being
/// replaced, the broadcast address, and the peer on a point-to-point link.
/// A link-local address is kept without its zone. The mask is stored as
/// `getifaddrs` wrote it, including `/32`, `/128`, and a very wide mask.
/// It belongs to the local address, and also to the other address when that
/// address is not the directed broadcast or the local address itself. The
/// peer and the broadcast stay exact addresses. A known limit: `getifaddrs`
/// hides an IPv4 peer when a broadcast is set, so with a wide mask and an
/// unusual broadcast the peer's neighbours are not refused.
///
/// This does not see an address that is only a route, an address in another
/// network namespace, or a multicast group. It also does not see a public
/// address a provider routes here without assigning it. Pass that address in
/// `extra` (the rules call it `own_addresses`).
fn read_interface_facts() -> io::Result<InterfaceFacts> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a fresh list or leaves the pointer null.
    // On failure the pointer is not freed. On success IfaddrList frees it.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let _list = IfaddrList(head);
    let mut facts = InterfaceFacts {
        exact: Vec::new(),
        networks: Vec::new(),
    };
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor is a node in the list getifaddrs just returned, and
        // IfaddrList frees that list only after this walk ends.
        let node = unsafe { &*cursor };
        let local = ip_from_sockaddr(node.ifa_addr);
        // The union holds the broadcast address or the point-to-point peer.
        let other = ip_from_sockaddr(node.ifa_ifu);
        if let Some(local) = local {
            facts.exact.push(local);
        }
        if let Some(other) = other {
            facts.exact.push(other);
        }
        if let (Some(local), Some(mask)) = (local, ip_from_sockaddr(node.ifa_netmask)) {
            let interface = interface_name(node.ifa_name);
            for address in covered_addresses(local, mask, other) {
                facts.networks.push(DirectNetwork {
                    address,
                    mask,
                    interface: interface.clone(),
                });
            }
        }
        cursor = node.ifa_next;
    }
    Ok(facts)
}

struct IfaddrList(*mut libc::ifaddrs);

impl Drop for IfaddrList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by getifaddrs and has not been freed.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

fn ip_from_sockaddr(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: a non-null sockaddr from getifaddrs is readable, and the family
    // selects the matching sockaddr_in or sockaddr_in6 written by the kernel.
    let family = unsafe { (*sa).sa_family };
    if i32::from(family) == libc::AF_INET {
        let v4 = unsafe { &*sa.cast::<libc::sockaddr_in>() };
        Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes())))
    } else if i32::from(family) == libc::AF_INET6 {
        let v6 = unsafe { &*sa.cast::<libc::sockaddr_in6>() };
        Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)))
    } else {
        None
    }
}

fn same_family(left: IpAddr, right: IpAddr) -> bool {
    left.is_ipv4() == right.is_ipv4()
}

/// An IPv4 address written as `::ffff:0:0/96` is stored as IPv4.
/// A looked-up address is not rewritten, so a mapped answer stays embedded.
fn canonical_own(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => addr,
        },
        other => other,
    }
}

fn decide<R>(
    host: &str,
    port: u16,
    addresses: &[IpAddr],
    extra_own: &[IpAddr],
    read: R,
) -> SandyardResult<Vec<SocketAddr>>
where
    R: FnOnce() -> io::Result<(Vec<IpAddr>, Vec<DirectNetwork>)>,
{
    if addresses.is_empty() {
        return check_answer(host, port, addresses, &[], &[]);
    }
    let read = read().map(|(exact, networks)| InterfaceFacts { exact, networks });
    let facts = facts_from_read(read, extra_own)?;
    check_answer(host, port, addresses, &facts.exact, &facts.networks)
}

fn classify(addr: IpAddr, exact: &[IpAddr]) -> Option<Kind> {
    let kind = match addr {
        IpAddr::V4(v4) => first_match(u128::from(u32::from(v4)), 32, V4),
        IpAddr::V6(v6) => first_match(v6.to_bits(), 128, V6),
    };
    if kind.is_some() {
        return kind;
    }
    let needle = canonical_own(addr);
    if exact.iter().any(|own| canonical_own(*own) == needle) {
        return Some(Kind::Own);
    }
    None
}

/// IPv4 ranges, first match wins. A cloud address inside a wider block is
/// listed first, so it keeps its own words.
const V4: &[(u128, u32, Kind)] = &[
    (v4_prefix([169, 254, 169, 254]), 32, Kind::Cloud),
    (v4_prefix([169, 254, 170, 2]), 32, Kind::Cloud),
    (v4_prefix([168, 63, 129, 16]), 32, Kind::Cloud),
    (v4_prefix([192, 0, 0, 192]), 32, Kind::Cloud),
    (v4_prefix([100, 100, 100, 200]), 32, Kind::Cloud),
    // IBM Cloud internal services. https://ibm.biz/vpc-endpoints
    (v4_prefix([161, 26, 0, 0]), 16, Kind::Cloud),
    (v4_prefix([166, 8, 0, 0]), 14, Kind::Cloud),
    (v4_prefix([0, 0, 0, 0]), 32, Kind::Unspecified),
    (v4_prefix([127, 0, 0, 0]), 8, Kind::Loopback),
    (v4_prefix([0, 0, 0, 0]), 8, Kind::ThisNetwork),
    (v4_prefix([10, 0, 0, 0]), 8, Kind::Private),
    (v4_prefix([172, 16, 0, 0]), 12, Kind::Private),
    (v4_prefix([192, 168, 0, 0]), 16, Kind::Private),
    (v4_prefix([169, 254, 0, 0]), 16, Kind::LinkLocal),
    (v4_prefix([100, 64, 0, 0]), 10, Kind::Shared),
    (v4_prefix([255, 255, 255, 255]), 32, Kind::Broadcast),
    (v4_prefix([224, 0, 0, 0]), 4, Kind::Multicast),
    (v4_prefix([240, 0, 0, 0]), 4, Kind::Reserved),
    (v4_prefix([192, 0, 2, 0]), 24, Kind::Documentation),
    (v4_prefix([198, 51, 100, 0]), 24, Kind::Documentation),
    (v4_prefix([203, 0, 113, 0]), 24, Kind::Documentation),
    (v4_prefix([198, 18, 0, 0]), 15, Kind::Benchmarking),
    (v4_prefix([192, 0, 0, 0]), 24, Kind::Reserved),
    (v4_prefix([192, 31, 196, 0]), 24, Kind::NotOrdinary),
    (v4_prefix([192, 52, 193, 0]), 24, Kind::NotOrdinary),
    (v4_prefix([192, 88, 99, 0]), 24, Kind::NotOrdinary),
    (v4_prefix([192, 175, 48, 0]), 24, Kind::NotOrdinary),
];

const fn v4_prefix(octets: [u8; 4]) -> u128 {
    u32::from_be_bytes(octets) as u128
}

/// IPv6 ranges, first match wins. Blocks inside `2001::/23` are listed only
/// when their words differ, or when the narrower block is the one IANA names
/// (Teredo, benchmarking). Exact `2001::1`, `2001::2`, and `2001::3` are
/// inside Teredo. `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28`,
/// `2001:30::/28`, and `5f00::/16` use the same words as a wider block.
const V6: &[(u128, u32, Kind)] = &[
    (
        u128::from_be_bytes([
            0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
        ]),
        128,
        Kind::Cloud,
    ),
    (0, 128, Kind::Unspecified),
    (1, 128, Kind::Loopback),
    (0xffff_u128 << 32, 96, Kind::Embedded),
    (0, 96, Kind::Embedded),
    (0x0064_ff9b_u128 << 96, 96, Kind::Embedded),
    (0x0064_ff9b_0001_u128 << 80, 48, Kind::Embedded),
    (0x2002_u128 << 112, 16, Kind::Embedded),
    (0x2001_u128 << 112, 32, Kind::Embedded),
    (0x0100_0000_0000_0001_u128 << 64, 64, Kind::Reserved),
    (0x0100_u128 << 112, 64, Kind::Reserved),
    (0x2001_0002_0000_u128 << 80, 48, Kind::Benchmarking),
    (0x2001_0db8_u128 << 96, 32, Kind::Documentation),
    (0x3fff_u128 << 112, 20, Kind::Documentation),
    (0x2001_u128 << 112, 23, Kind::NotOrdinary),
    (0x2620_004f_8000_u128 << 80, 48, Kind::NotOrdinary),
    (0xfc00_u128 << 112, 7, Kind::Private),
    (0xfe80_u128 << 112, 10, Kind::LinkLocal),
    (0xff00_u128 << 112, 8, Kind::Multicast),
];

fn first_match(addr: u128, width: u32, table: &[(u128, u32, Kind)]) -> Option<Kind> {
    table.iter().find_map(|(prefix, bits, kind)| {
        let shift = width - bits;
        (addr >> shift == prefix >> shift).then_some(*kind)
    })
}

fn in_network(addr: IpAddr, network: &DirectNetwork) -> bool {
    match (addr, network.address, network.mask) {
        (IpAddr::V4(addr), IpAddr::V4(net), IpAddr::V4(mask)) => {
            let addr = u32::from(addr);
            let net = u32::from(net);
            let mask = u32::from(mask);
            addr & mask == net & mask
        }
        (IpAddr::V6(addr), IpAddr::V6(net), IpAddr::V6(mask)) => {
            let addr = addr.to_bits();
            let net = net.to_bits();
            let mask = mask.to_bits();
            addr & mask == net & mask
        }
        _ => false,
    }
}

/// The widest match wins, so a `/0` is not hidden by a narrower prefix.
/// A mask that is not a contiguous prefix counts as the widest.
fn widest_network(addr: IpAddr, networks: &[DirectNetwork]) -> Option<&DirectNetwork> {
    networks
        .iter()
        .filter(|network| in_network(addr, network))
        .min_by(|left, right| {
            mask_width(left.mask)
                .cmp(&mask_width(right.mask))
                .then_with(|| left.cmp(right))
        })
}

fn mask_width(mask: IpAddr) -> u32 {
    prefix_len(mask).unwrap_or(0)
}

/// Prefix length when the mask is a contiguous run of ones. `None` when it has holes.
fn prefix_len(mask: IpAddr) -> Option<u32> {
    let (bits, width) = match mask {
        IpAddr::V4(mask) => (u128::from(u32::from(mask)), 32),
        IpAddr::V6(mask) => (mask.to_bits(), 128),
    };
    let aligned = bits << (128 - width);
    let ones = aligned.leading_ones();
    // A shift by the full width panics, so the full-ones mask returns first.
    if ones == width || aligned << ones == 0 {
        Some(ones)
    } else {
        None
    }
}

fn network_base(address: IpAddr, mask: IpAddr) -> Option<IpAddr> {
    match (address, mask) {
        (IpAddr::V4(address), IpAddr::V4(mask)) => Some(IpAddr::V4(Ipv4Addr::from(
            u32::from(address) & u32::from(mask),
        ))),
        (IpAddr::V6(address), IpAddr::V6(mask)) => Some(IpAddr::V6(Ipv6Addr::from(
            address.to_bits() & mask.to_bits(),
        ))),
        _ => None,
    }
}

/// `51.15.20.0/24`, `0.0.0.0/0`, or `51.0.20.0 mask 255.0.255.0` when the mask has holes.
fn network_label(network: &DirectNetwork) -> String {
    let Some(base) = network_base(network.address, network.mask) else {
        return format!("{} mask {}", network.address, network.mask);
    };
    match prefix_len(network.mask) {
        Some(bits) => format!("{base}/{bits}"),
        None => format!("{base} mask {}", network.mask),
    }
}

/// Addresses the mask belongs to. No I/O.
///
/// The local address is always included. The other address is included too,
/// unless it is the directed broadcast or the local address itself.
fn covered_addresses(local: IpAddr, mask: IpAddr, other: Option<IpAddr>) -> Vec<IpAddr> {
    if !same_family(local, mask) {
        return Vec::new();
    }
    let mut covered = vec![local];
    if let Some(peer) = other.filter(|peer| same_family(*peer, mask))
        && peer != local
        && !is_directed_broadcast(local, mask, peer)
    {
        covered.push(peer);
    }
    covered
}

/// The directed broadcast is `(local & mask) | !mask`. A `/32` broadcast is the local address.
fn is_directed_broadcast(local: IpAddr, mask: IpAddr, other: IpAddr) -> bool {
    match (local, mask, other) {
        (IpAddr::V4(local), IpAddr::V4(mask), IpAddr::V4(other)) => {
            let local = u32::from(local);
            let mask = u32::from(mask);
            let other = u32::from(other);
            other == (local & mask) | !mask
        }
        (IpAddr::V6(local), IpAddr::V6(mask), IpAddr::V6(other)) => {
            let local = local.to_bits();
            let mask = mask.to_bits();
            let other = other.to_bits();
            other == (local & mask) | !mask
        }
        _ => false,
    }
}

fn interface_name(name: *const libc::c_char) -> String {
    if name.is_null() {
        return "unnamed".to_owned();
    }
    // SAFETY: ifa_name is a NUL-terminated string owned by the getifaddrs list
    // until this walk ends.
    let text = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    if text.is_empty() {
        "unnamed".to_owned()
    } else {
        text.into_owned()
    }
}

fn answer_refusal(host: &str, port: u16, messages: &[String], hint: &str) -> Refusal {
    let shown = messages.len().min(8);
    let mut details = messages
        .iter()
        .take(shown)
        .map(|message| message.strip_prefix(YARD_CANNOT).unwrap_or(message).trim())
        .collect::<Vec<_>>()
        .join(" ");
    if messages.len() > shown {
        details.push_str(&format!(" and {} more", messages.len() - shown));
    }
    Refusal::new(
        RefusalKind::AddressRefused,
        format!("A yard cannot use the server {host} on port {port}. {details}"),
    )
    .with_hint(hint)
}

fn normalize_host(raw: &str, port: u16) -> SandyardResult<String> {
    if raw.is_empty() || raw.len() > 512 {
        return Err(bad_name(raw, port, "is not a hostname"));
    }
    let mut name = raw.to_ascii_lowercase();
    if let Some(stripped) = name.strip_suffix('.') {
        name = stripped.to_owned();
    }
    let bare = name
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&name);
    if bare.parse::<IpAddr>().is_ok() {
        return Err(bad_name(raw, port, "is a numeric address, not a hostname"));
    }
    if !labels_ok(&name) {
        return Err(bad_name(raw, port, "is not a hostname"));
    }
    // The same numeric check as `rules::validate_server_target`. The rules
    // also require a dot; this function still accepts single-label names such
    // as `localhost` so lookups refuse them by address.
    if last_label_is_numeric(&name) {
        return Err(bad_name(raw, port, "is a numeric address, not a hostname"));
    }
    if !name.bytes().any(|byte| byte.is_ascii_alphabetic()) {
        return Err(bad_name(raw, port, "is not a hostname"));
    }
    Ok(name)
}

fn labels_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn last_label_is_numeric(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    last.starts_with(|c: char| c.is_ascii_digit())
}

fn bad_name(raw: &str, port: u16, why: &str) -> Refusal {
    let preview: String = raw.chars().take(100).collect();
    let hint = if why.contains("numeric") {
        "Use a hostname, not a numeric address."
    } else {
        "Use a hostname made of letters, digits, hyphens, and dots."
    };
    Refusal::with_code(
        RefusalKind::NetworkBlocked,
        CODE_FAILED,
        format!("{YARD_CANNOT} The name \"{preview}\" on port {port} {why}."),
    )
    .with_hint(hint)
}

fn require_localdomain() -> SandyardResult<()> {
    let reason = match std::env::var("LOCALDOMAIN") {
        Ok(value) if value.is_empty() => return Ok(()),
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            "LOCALDOMAIN is set to a non-empty value."
        }
        Err(std::env::VarError::NotPresent) => "LOCALDOMAIN is not set.",
    };
    Err(Refusal::new(
        RefusalKind::InternalError,
        format!("{YARD_CANNOT} {reason} The system resolver would add a search domain."),
    ))
}

fn lookup_failed(host: &str, port: u16, reason: &str, hint: &str) -> Refusal {
    Refusal::with_code(
        RefusalKind::NetworkBlocked,
        CODE_FAILED,
        format!("{YARD_CANNOT} The lookup of {host} on port {port} failed because {reason}."),
    )
    .with_hint(hint)
}

fn no_address(host: &str, port: u16) -> Refusal {
    Refusal::with_code(
        RefusalKind::NetworkBlocked,
        CODE_FAILED,
        format!("{YARD_CANNOT} The lookup of {host} on port {port} returned no address."),
    )
    .with_hint(LOOKUP_HINT)
}

fn timeout_refusal(host: &str, port: u16, waited: Duration) -> Refusal {
    Refusal::with_code(
        RefusalKind::NetworkBlocked,
        CODE_TIMEOUT,
        format!(
            "{YARD_CANNOT} The lookup of {host} on port {port} did not finish within {}.",
            duration_words(waited)
        ),
    )
    .with_hint(LOOKUP_HINT)
}

fn busy_refusal(host: &str, port: u16) -> Refusal {
    Refusal::with_code(
        RefusalKind::NetworkBlocked,
        CODE_BUSY,
        format!(
            "{YARD_CANNOT} The lookup of {host} on port {port} was refused because {MAX_LOOKUPS_RUNNING} lookups are already running and {MAX_LOOKUPS_WAITING} are waiting."
        ),
    )
    .with_hint(BUSY_HINT)
}

fn duration_words(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        let seconds = duration.as_secs();
        if seconds == 1 {
            "1 second".to_owned()
        } else {
            format!("{seconds} seconds")
        }
    } else {
        format!("{} milliseconds", duration.as_millis())
    }
}

fn unique_addrs(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(addresses.len());
    for addr in addresses {
        if !out.contains(addr) {
            out.push(*addr);
        }
    }
    out
}

fn cap_timeout(asked: Duration) -> Duration {
    if asked > LOOKUP_LIMIT {
        LOOKUP_LIMIT
    } else {
        asked
    }
}

struct LookupGate {
    mu: Mutex<GateState>,
    cv: Condvar,
}

struct GateState {
    running: usize,
    waiting: usize,
}

struct Permit {
    gate: Arc<LookupGate>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut guard = self.gate.lock();
        guard.running = guard.running.saturating_sub(1);
        self.gate.cv.notify_one();
    }
}

#[derive(Debug)]
enum GateError {
    Busy,
    TimedOut,
}

impl LookupGate {
    const fn new() -> Self {
        Self {
            mu: Mutex::new(GateState {
                running: 0,
                waiting: 0,
            }),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.mu.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn enter(self: &Arc<Self>, deadline: Instant) -> Result<Permit, GateError> {
        let mut guard = self.lock();
        if guard.running >= MAX_LOOKUPS_RUNNING {
            if guard.waiting >= MAX_LOOKUPS_WAITING {
                return Err(GateError::Busy);
            }
            guard.waiting += 1;
            loop {
                if guard.running < MAX_LOOKUPS_RUNNING {
                    guard.waiting = guard.waiting.saturating_sub(1);
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    guard.waiting = guard.waiting.saturating_sub(1);
                    self.cv.notify_one();
                    return Err(GateError::TimedOut);
                }
                let (next, status) = self
                    .cv
                    .wait_timeout(guard, deadline - now)
                    .unwrap_or_else(|err| err.into_inner());
                guard = next;
                if status.timed_out() && guard.running >= MAX_LOOKUPS_RUNNING {
                    guard.waiting = guard.waiting.saturating_sub(1);
                    self.cv.notify_one();
                    return Err(GateError::TimedOut);
                }
            }
        }
        guard.running += 1;
        Ok(Permit {
            gate: Arc::clone(self),
        })
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize) {
        let guard = self.lock();
        (guard.running, guard.waiting)
    }
}

fn process_gate() -> Arc<LookupGate> {
    static GATE: OnceLock<Arc<LookupGate>> = OnceLock::new();
    Arc::clone(GATE.get_or_init(|| Arc::new(LookupGate::new())))
}

fn acquire(
    host: &str,
    port: u16,
    gate: &Arc<LookupGate>,
    deadline: Instant,
    timeout: Duration,
) -> SandyardResult<Permit> {
    match gate.enter(deadline) {
        Ok(permit) => Ok(permit),
        Err(GateError::Busy) => Err(busy_refusal(host, port)),
        Err(GateError::TimedOut) => Err(timeout_refusal(host, port, timeout)),
    }
}

/// Asks the system resolver for the name, and does not add a trailing dot.
///
/// A trailing dot would stop glibc from adding a search domain, but
/// `/etc/hosts` misses a name that ends with a dot. The real lookup therefore
/// runs only when `LOCALDOMAIN` is set to an empty value.
///
/// On Ubuntu the suffix is added while systemd-resolved is running.
/// `nsswitch.conf` says `hosts: files dns`, and glibc still suffixes a dotted
/// name after a miss, a server error, or some timeouts.
///
/// `RES_OPTIONS` is not required here. The filter runs with
/// `RES_OPTIONS=timeout:2 attempts:2`. With glibc and one nameserver, a silent
/// nameserver holds a place for about four seconds; with several nameservers or
/// `systemd-resolved` (which ignores `RES_OPTIONS`), it can hold a place much
/// longer. The filter therefore runs at most one lookup at a time for each name
/// and port until its thread returns.
fn system_lookup(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    Ok((host, port)
        .to_socket_addrs()?
        .map(|socket| socket.ip())
        .collect())
}

fn resolve_on_gate<F>(
    host: &str,
    port: u16,
    timeout: Duration,
    lookup: F,
    gate: Arc<LookupGate>,
) -> SandyardResult<Vec<IpAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<IpAddr>> + Send + 'static,
{
    let host = normalize_host(host, port)?;
    let timeout = cap_timeout(timeout);
    let deadline = Instant::now() + timeout;
    let permit = acquire(&host, port, &gate, deadline, timeout)?;
    let (tx, rx) = mpsc::channel();
    let looked_up = host.clone();
    let started = thread::Builder::new()
        .name("sandyard-lookup".to_owned())
        .spawn(move || {
            let result = lookup(&looked_up, port);
            let _ = tx.send(result);
            // The place stays taken until the lookup returns, even when the
            // caller has already given up and thrown this result away.
            drop(permit);
        });
    if let Err(err) = started {
        return Err(lookup_failed(
            &host,
            port,
            &format!("the lookup could not be started ({err})"),
            LOOKUP_HINT,
        ));
    }
    let wait = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(err)) => Err(lookup_failed(
            &host,
            port,
            &format!("the name could not be resolved ({err})"),
            LOOKUP_HINT,
        )),
        Err(RecvTimeoutError::Timeout) => Err(timeout_refusal(&host, port, timeout)),
        Err(RecvTimeoutError::Disconnected) => Err(lookup_failed(
            &host,
            port,
            "the lookup stopped before it returned an address",
            LOOKUP_HINT,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use super::*;
    use crate::types::{ProbeStatus, RefusalKind};

    fn at(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn generated_host_names_agree_with_the_server_list() {
        use crate::generated::{Inputs, refused};
        use crate::rules::{is_listed, validate_listed_server, validate_server_target};
        use crate::types::RefusalKind::{InvalidRules, NetworkBlocked};

        let mut inputs = Inputs::new();
        for _ in 0..256 {
            let label = format!("box-{}", inputs.number());
            let host = format!("{label}.example");
            let raw = format!("{}.", host.to_ascii_uppercase());
            let port = inputs.pick(&[1, 79, 81, 443, 8443, 65535]);
            inputs.case((&raw, port));
            assert_eq!(normalize_host(&raw, port).unwrap(), host);
            assert_eq!(validate_server_target(&raw).unwrap().port, 443);
            let server = validate_listed_server(&format!("{raw}:{port}")).unwrap();
            assert_eq!(server.host, host);
            assert_eq!(server.port, port);
            let list = std::slice::from_ref(&server);
            assert!(is_listed(list, &host, port));
            assert!(!is_listed(list, &host, port - 1));
            assert!(!is_listed(list, &format!("x.{host}"), port));

            inputs.case(&label);
            assert_eq!(normalize_host(&label, 443).unwrap(), label);
            refused(
                validate_server_target(&label).unwrap_err(),
                InvalidRules,
                "full name with a dot",
            );
            let route = format!("{label}.SANDYARD.INTERNAL.");
            inputs.case(&route);
            assert!(crate::routes::is_route_name(&route));
            validate_server_target(&route).unwrap();
            refused(
                validate_listed_server(&route).unwrap_err(),
                InvalidRules,
                "own routes",
            );

            for (suffix, why) in [
                (":80", "plain HTTP"),
                (
                    inputs.pick(&[":0", ":65536", ":+443", ":0443", ":"]),
                    "port from 1 to 65535",
                ),
            ] {
                let bad = format!("{host}{suffix}");
                inputs.case(&bad);
                refused(validate_listed_server(&bad).unwrap_err(), InvalidRules, why);
            }
            let wildcard = format!("*.{host}");
            inputs.case(&wildcard);
            refused(
                validate_listed_server(&wildcard).unwrap_err(),
                InvalidRules,
                "Wildcards",
            );
            let bad = format!("{label}{}example", inputs.pick(&["..", "-.", ".-", "_."]));
            inputs.case(&bad);
            refused(
                validate_server_target(&bad).unwrap_err(),
                InvalidRules,
                "Not a valid server name",
            );
            refused(
                normalize_host(&bad, port).unwrap_err(),
                NetworkBlocked,
                "is not a hostname",
            );
            let number = format!("{label}.{}", inputs.number());
            inputs.case(&number);
            refused(
                validate_server_target(&number).unwrap_err(),
                InvalidRules,
                "not an address",
            );
            refused(
                normalize_host(&number, port).unwrap_err(),
                NetworkBlocked,
                "numeric address",
            );

            let octet = inputs.number() as u8;
            let ip = std::net::Ipv4Addr::new(10, 1, 2, octet);
            let public = IpAddr::from([8, 8, 8, octet]);
            inputs.case(public);
            check_address(public, &[], &[]).unwrap();
            for (address, why) in [
                (IpAddr::V4(ip), "local network"),
                (IpAddr::from([127, 1, 2, octet]), "this computer"),
                (IpAddr::from([169, 254, 1, octet]), "local network"),
                (
                    IpAddr::V6(ip.to_ipv6_mapped()),
                    "not an ordinary internet address",
                ),
            ] {
                inputs.case((address, port));
                refused(
                    normalize_host(&address.to_string(), port).unwrap_err(),
                    NetworkBlocked,
                    "numeric address",
                );
                refused(
                    check_address(address, &[], &[]).unwrap_err(),
                    RefusalKind::AddressRefused,
                    why,
                );
            }
        }

        let full = "a".repeat(63);
        for name in [
            format!("{full}.example"),
            format!("{full}.{full}.{full}.{}", "b".repeat(61)),
        ] {
            inputs.case(&name);
            assert_eq!(normalize_host(&name, 443).unwrap(), name);
            assert_eq!(validate_listed_server(&name).unwrap().host, name);
            let bad = if name.ends_with(".example") {
                format!("x{name}")
            } else {
                format!("{name}x")
            };
            inputs.case(&bad);
            refused(
                validate_server_target(&bad).unwrap_err(),
                InvalidRules,
                "Not a valid server name",
            );
            refused(
                normalize_host(&bad, 443).unwrap_err(),
                NetworkBlocked,
                "is not a hostname",
            );
        }
    }

    fn networks_of(addresses: &[IpAddr], mask: IpAddr) -> Vec<DirectNetwork> {
        addresses
            .iter()
            .copied()
            .map(|address| DirectNetwork {
                address,
                mask,
                interface: "eth0".to_owned(),
            })
            .collect()
    }

    #[test]
    fn the_local_network_is_stored_beside_the_other_address() {
        let local = at("51.40.0.5");
        let peer = at("51.41.0.1");
        let mask = at("255.255.255.0");
        let both = covered_addresses(local, mask, Some(peer));
        assert_eq!(both, vec![local, peer]);
        let networks = networks_of(&both, mask);
        let local_neighbour = check_address(at("51.40.0.6"), &[], &networks).unwrap_err();
        assert!(
            local_neighbour
                .message
                .contains("51.40.0.6 is in the network 51.40.0.0/24 of the interface eth0"),
            "{}",
            local_neighbour.message
        );
        let peer_neighbour = check_address(at("51.41.0.20"), &[], &networks).unwrap_err();
        assert!(
            peer_neighbour
                .message
                .contains("51.41.0.20 is in the network 51.41.0.0/24 of the interface eth0"),
            "{}",
            peer_neighbour.message
        );

        let directed = covered_addresses(at("51.15.20.10"), mask, Some(at("51.15.20.255")));
        assert_eq!(directed, vec![at("51.15.20.10")]);
        let old_zero = covered_addresses(at("51.70.0.10"), mask, Some(at("51.70.0.0")));
        assert_eq!(old_zero, vec![at("51.70.0.10"), at("51.70.0.0")]);
    }

    #[test]
    fn an_ipv6_peer_keeps_the_local_network() {
        let local = at("2a01:e0a:1:9::1");
        let peer = at("2a01:e0a:2:9::2");
        let mask = at("ffff:ffff:ffff:ffff::");
        let covered = covered_addresses(local, mask, Some(peer));
        assert_eq!(covered, vec![local, peer]);
        let neighbour =
            check_address(at("2a01:e0a:1:9::20"), &[], &networks_of(&covered, mask)).unwrap_err();
        assert!(
            neighbour.message.contains(
                "2a01:e0a:1:9::20 is in the network 2a01:e0a:1:9::/64 of the interface eth0"
            ),
            "{}",
            neighbour.message
        );
    }

    #[test]
    fn a_limited_broadcast_keeps_the_local_network() {
        let local = at("51.15.20.10");
        let broadcast = at("255.255.255.255");
        let mask = at("255.255.255.0");
        let covered = covered_addresses(local, mask, Some(broadcast));
        assert_eq!(covered, vec![local, broadcast]);
        let neighbour =
            check_address(at("51.15.20.20"), &[], &networks_of(&covered, mask)).unwrap_err();
        assert!(
            neighbour
                .message
                .contains("51.15.20.20 is in the network 51.15.20.0/24 of the interface eth0"),
            "{}",
            neighbour.message
        );
    }

    fn refusal_of(result: SandyardResult<Vec<SocketAddr>>) -> Refusal {
        result.expect_err("expected a refusal")
    }

    fn invented(
        host: &str,
        timeout: Duration,
        lookup: impl FnOnce(&str, u16) -> io::Result<Vec<IpAddr>> + Send + 'static,
    ) -> SandyardResult<Vec<SocketAddr>> {
        let addresses = resolve_on_gate(host, 443, timeout, lookup, Arc::new(LookupGate::new()))?;
        decide(host, 443, &addresses, &[], || {
            Ok((vec![at("127.0.0.1")], Vec::new()))
        })
    }

    #[test]
    fn unreadable_or_empty_own_addresses_are_an_error() {
        let extra = [at("1.2.3.4")];
        let empty = facts_from_read(
            Ok(InterfaceFacts {
                exact: Vec::new(),
                networks: Vec::new(),
            }),
            &extra,
        )
        .unwrap_err();
        assert_eq!(empty.kind, RefusalKind::OwnAddressesUnavailable);
        assert_eq!(empty.code, "own-addresses-unavailable");
        assert!(empty.message.contains("found no addresses"));
        assert!(empty.message.contains("A yard cannot open a connection"));
        assert!(!empty.message.contains("1.2.3.4"));
        assert!(empty.message.contains("No connection is opened"));
        let empty_hint = empty.hint.unwrap();
        assert!(empty_hint.contains("network interfaces can be read"));
        assert!(!empty_hint.contains("empty list"));

        let failed = facts_from_read(Err(io::Error::other("failed")), &extra).unwrap_err();
        assert_eq!(failed.kind, RefusalKind::OwnAddressesUnavailable);
        assert!(failed.message.contains("could not read"));
        assert!(failed.message.contains("failed"));
        assert!(!failed.message.contains("1.2.3.4"));
        assert!(
            failed
                .hint
                .unwrap()
                .contains("network interfaces can be read")
        );
    }

    #[test]
    fn own_list_keeps_the_read_the_extra_and_the_network() {
        let network = DirectNetwork {
            address: at("51.15.20.10"),
            mask: at("255.255.255.0"),
            interface: "eth0".to_owned(),
        };
        let read = InterfaceFacts {
            exact: vec![at("127.0.0.1"), at("127.0.0.1")],
            networks: vec![network.clone()],
        };
        let extra = [at("1.2.3.4"), at("127.0.0.1"), at("::ffff:51.15.20.10")];
        let facts = facts_from_read(Ok(read), &extra).unwrap();
        assert_eq!(
            facts.exact,
            vec![at("1.2.3.4"), at("51.15.20.10"), at("127.0.0.1")]
        );
        assert_eq!(facts.networks, vec![network]);
    }

    #[test]
    fn probe_hides_addresses_and_fails_closed_when_the_read_fails() {
        let failed = probe_report(Err(Refusal::new(
            RefusalKind::OwnAddressesUnavailable,
            "Sandyard could not read this computer's own addresses (failed). No connection is opened.",
        )));
        assert!(matches!(failed.status, ProbeStatus::Fail { .. }));
        assert_eq!(failed.kind, crate::types::ProbeKind::OwnAddresses);

        let list = vec![at("127.0.0.1"), at("1.2.3.4")];
        let passed = probe_report(Ok(list));
        match passed.status {
            ProbeStatus::Pass { detail } => {
                assert!(detail.contains("points to this computer"));
                assert!(!detail.contains("1.2.3.4"));
                assert!(!detail.contains(':'));
            }
            ProbeStatus::Fail { reason, .. } => panic!("probe failed: {reason}"),
        }
    }

    #[test]
    fn probe_keeps_read_failure_advice_and_advises_lo_only_when_empty() {
        let empty = probe_report(
            facts_from_read(
                Ok(InterfaceFacts {
                    exact: Vec::new(),
                    networks: Vec::new(),
                }),
                &[],
            )
            .map(|facts| facts.exact),
        );
        match empty.status {
            ProbeStatus::Fail { reason, hint } => {
                assert!(reason.contains("found no addresses"), "{reason}");
                assert_eq!(hint.as_deref(), Some(LO_HINT));
            }
            other => panic!("expected empty-list failure, got {other:?}"),
        }

        let failed = probe_report(
            facts_from_read(Err(io::Error::other("failed")), &[]).map(|facts| facts.exact),
        );
        match failed.status {
            ProbeStatus::Fail { reason, hint } => {
                assert!(reason.contains("could not read"), "{reason}");
                assert!(reason.contains("failed"), "{reason}");
                assert_eq!(hint.as_deref(), Some(OWN_HINT));
            }
            other => panic!("expected read failure, got {other:?}"),
        }
    }

    #[test]
    fn probe_uses_a_public_marker_so_ignoring_the_own_list_fails() {
        let own = vec![at("127.0.0.1"), at("192.168.1.10"), at("::1")];
        // Control: with the own-address list active, the probe passes and counts only read addresses.
        let passed =
            probe_report_with(Ok(own.clone()), |addr, list| check_address(addr, list, &[]));
        match passed.status {
            ProbeStatus::Pass { detail } => {
                assert!(detail.starts_with("Read 3 addresses."), "{detail}");
            }
            other => panic!("expected probe pass, got {other:?}"),
        }
        // Without the own-address list, fixed ranges still refuse every address above; only the
        // added public marker catches the broken check.
        let broken = probe_report_with(Ok(own), |addr, _list| check_address(addr, &[], &[]));
        match broken.status {
            ProbeStatus::Fail { reason, hint } => {
                assert_eq!(reason, "An address of this computer was accepted.");
                assert_eq!(hint, None);
            }
            other => panic!("expected probe failure when own list is ignored, got {other:?}"),
        }
    }

    #[test]
    fn a_numeric_name_is_refused_before_a_lookup() {
        let started = Instant::now();
        let err = resolve_and_check_host("10.0.0.1", 443, &[], Duration::from_secs(5)).unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(err.code, "lookup-failed");
        assert!(err.message.contains("numeric address"));
        assert!(err.message.contains("10.0.0.1"));
        assert!(err.message.contains("443"));
        assert!(err.message.contains("A yard cannot use this server"));
        let hint = err.hint.unwrap();
        assert!(hint.contains("hostname"));
        assert!(!hint.contains("intended"));
    }

    #[test]
    fn a_name_without_a_dot_is_still_a_hostname() {
        let calls = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&calls);
        let err = refusal_of(invented(
            "not a name",
            Duration::from_millis(200),
            move |_, _| {
                seen.store(true, Ordering::SeqCst);
                Ok(vec![at("1.1.1.1")])
            },
        ));
        assert!(!calls.load(Ordering::SeqCst));
        assert!(err.message.contains("not a name"));
        assert!(err.message.contains("not a hostname"));

        let got = invented("LocalHost", Duration::from_millis(200), |host, port| {
            assert_eq!(host, "localhost");
            assert_eq!(port, 443);
            Ok(vec![at("1.1.1.1")])
        })
        .unwrap();
        assert_eq!(got, vec![SocketAddr::new(at("1.1.1.1"), 443)]);

        let got = invented(
            "XN--bcher-kva.Example.",
            Duration::from_millis(200),
            |host, _| {
                assert_eq!(host, "xn--bcher-kva.example");
                Ok(vec![at("1.1.1.1")])
            },
        )
        .unwrap();
        assert_eq!(got, vec![SocketAddr::new(at("1.1.1.1"), 443)]);
    }

    #[test]
    fn timeout_is_capped_at_five_seconds() {
        assert_eq!(cap_timeout(Duration::from_secs(30)), LOOKUP_LIMIT);
        assert_eq!(
            cap_timeout(Duration::from_millis(200)),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn a_lookup_that_does_not_finish_keeps_its_place_until_it_returns() {
        let gate = Arc::new(LookupGate::new());
        let release = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&release);
        let gate_for_call = Arc::clone(&gate);
        let handle = thread::spawn(move || {
            resolve_on_gate(
                "stuck.example",
                443,
                Duration::from_millis(80),
                move |_, _| {
                    while !flag.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(vec![at("1.1.1.1")])
                },
                gate_for_call,
            )
        });
        let ready = Instant::now() + Duration::from_secs(2);
        while gate.counts().0 < 1 {
            assert!(Instant::now() < ready, "the lookup did not take its place");
            thread::sleep(Duration::from_millis(5));
        }
        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.code, "lookup-timeout");
        assert!(err.message.contains("stuck.example"));
        assert!(!err.message.contains("1.1.1.1"));
        assert_eq!(gate.counts().0, 1);
        release.store(true, Ordering::SeqCst);
        let ready = Instant::now() + Duration::from_secs(2);
        while gate.counts().0 > 0 {
            assert!(Instant::now() < ready, "the lookup kept its place");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_caller_gives_up_at_five_seconds() {
        let release = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&release);
        let started = Instant::now();
        let err = refusal_of(invented(
            "capped.example",
            Duration::from_secs(30),
            move |_, _| {
                while !flag.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(20));
                }
                Ok(vec![at("1.1.1.1")])
            },
        ));
        let elapsed = started.elapsed();
        release.store(true, Ordering::SeqCst);
        assert_eq!(err.code, "lookup-timeout");
        assert!(err.message.contains("capped.example"), "{}", err.message);
        assert!(err.message.contains("5 seconds"), "{}", err.message);
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(7),
            "{elapsed:?}"
        );
        assert!(err.hint.unwrap().contains("look the name up"));
    }

    #[test]
    fn busy_message_names_the_server_and_the_limits() {
        let err = busy_refusal("example.com", 443);
        assert_eq!(err.code, "lookup-busy");
        assert!(err.message.contains("example.com"));
        assert!(err.message.contains("443"));
        assert!(err.message.contains("A yard cannot use this server"));
        assert!(err.message.contains(&MAX_LOOKUPS_RUNNING.to_string()));
        assert!(err.message.contains(&MAX_LOOKUPS_WAITING.to_string()));
        assert!(err.hint.unwrap().contains("when a lookup has finished"));
    }

    #[test]
    fn the_next_lookup_is_refused_when_the_queue_is_full() {
        let gate = Arc::new(LookupGate::new());
        let mut joins: Vec<JoinHandle<()>> = Vec::new();
        let mut permits = Vec::new();
        for _ in 0..MAX_LOOKUPS_RUNNING {
            permits.push(gate.enter(Instant::now() + Duration::from_secs(2)).unwrap());
        }
        for _ in 0..MAX_LOOKUPS_WAITING {
            let gate = Arc::clone(&gate);
            joins.push(thread::spawn(move || {
                let _ = gate.enter(Instant::now() + Duration::from_secs(3));
            }));
        }
        let ready = Instant::now() + Duration::from_secs(2);
        while gate.counts().1 < MAX_LOOKUPS_WAITING {
            assert!(Instant::now() < ready, "waiters did not fill the queue");
            thread::sleep(Duration::from_millis(5));
        }
        let started = Instant::now();
        let busy = gate.enter(Instant::now() + Duration::from_secs(2));
        assert!(started.elapsed() < Duration::from_millis(200));
        assert!(matches!(busy, Err(GateError::Busy)));
        drop(permits);
        for join in joins {
            join.join().unwrap();
        }
    }

    #[test]
    fn a_waiter_that_runs_out_of_time_leaves_the_queue() {
        let gate = Arc::new(LookupGate::new());
        let mut permits = Vec::new();
        for _ in 0..MAX_LOOKUPS_RUNNING {
            permits.push(gate.enter(Instant::now() + Duration::from_secs(2)).unwrap());
        }
        let err = gate.enter(Instant::now() + Duration::from_millis(40));
        assert!(matches!(err, Err(GateError::TimedOut)));
        assert_eq!(gate.counts(), (MAX_LOOKUPS_RUNNING, 0));
        drop(permits);
    }

    #[test]
    fn the_benchmark_range_is_found_in_its_own_line() {
        let address: std::net::Ipv6Addr = "2001:2::1".parse().unwrap();
        let found = first_match(address.to_bits(), 128, V6);
        assert_eq!(found, Some(Kind::Benchmarking));
    }
}
