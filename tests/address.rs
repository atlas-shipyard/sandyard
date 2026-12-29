//! Which addresses a looked-up name may use.
//!
//! `check_address` is what refuses an address. `check_answer` calls it.
//! Returning `Ok(())` from `check_address` makes `refused_addresses_are_refused`
//! and `one_refused_address_refuses_the_whole_lookup` fail.
//!
//! Lookup tests pass an invented answer to `resolve_and_check_host_for_tests`.
//! One test calls `resolve_and_check_host` for `localhost` and expects the refusal.
//! The test that adds an address runs only on GitHub, where `sudo -n` is available.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use sandyard::address::{
    DirectNetwork, MAX_LOOKUPS_RUNNING, MAX_LOOKUPS_WAITING, check_address, check_answer,
    host_own_addresses, lookup_places_for_tests, probe, recheck_before_connect,
    resolve_and_check_host, resolve_and_check_host_for_tests, resolve_with_interfaces_for_tests,
};
use sandyard::types::{ProbeKind, ProbeStatus, RefusalKind};

#[path = "rules/address_like_names.rs"]
mod address_like_names;

static LOOKUPS: Mutex<()> = Mutex::new(());
static INTERFACES: Mutex<()> = Mutex::new(());

fn lookups() -> MutexGuard<'static, ()> {
    LOOKUPS.lock().unwrap_or_else(|err| err.into_inner())
}

fn interfaces() -> MutexGuard<'static, ()> {
    INTERFACES.lock().unwrap_or_else(|err| err.into_inner())
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect(text)
}

fn network(address: &str, mask: &str) -> DirectNetwork {
    network_on(address, mask, "eth0")
}

fn network_on(address: &str, mask: &str, interface: &str) -> DirectNetwork {
    DirectNetwork {
        address: ip(address),
        mask: ip(mask),
        interface: interface.to_owned(),
    }
}

fn assert_connected(err: &sandyard::types::Refusal, sentence: &str, interface: &str) {
    assert!(err.message.contains(sentence), "{}", err.message);
    assert!(
        err.message.starts_with("A yard cannot use this server"),
        "{}",
        err.message
    );
    let hint = err.hint.as_deref().expect("hint");
    assert!(
        hint.contains(&format!("network size of the interface {interface}")),
        "{hint}"
    );
}

fn refused(text: &str, phrase: &str) {
    let addr = ip(text);
    let err = match check_address(addr, &[], &[]) {
        Err(err) => err,
        Ok(()) => panic!("{text} was accepted"),
    };
    assert_eq!(err.kind, RefusalKind::AddressRefused, "{text}");
    assert_eq!(err.code, "address-refused", "{text}");
    assert!(
        err.message.starts_with("A yard cannot use this server"),
        "{text}: {}",
        err.message
    );
    assert!(
        err.message.contains(&addr.to_string()) && err.message.contains(phrase),
        "{text}: {}",
        err.message
    );
    let hint = err.hint.expect("hint");
    assert!(
        hint.contains("ordinary internet addresses"),
        "{text}: {hint}"
    );
    assert!(!hint.contains("intended"), "{text}");

    let err = check_answer(
        "example.com",
        443,
        &[ip("1.1.1.1"), addr, ip("2606:4700:4700::1111")],
        &[],
        &[],
    )
    .expect_err(text);
    assert_eq!(err.kind, RefusalKind::AddressRefused, "{text}");
    assert!(
        err.message
            .contains("A yard cannot use the server example.com"),
        "{text}: {}",
        err.message
    );
    assert!(err.message.contains("443"), "{text}");
    assert!(err.message.contains(&addr.to_string()), "{text}");
    assert!(err.message.contains(phrase), "{text}: {}", err.message);
    assert!(
        err.hint
            .expect("hint")
            .contains("ordinary internet addresses"),
        "{text}"
    );
}

fn allowed(text: &str) {
    let addr = ip(text);
    check_address(addr, &[], &[])
        .unwrap_or_else(|err| panic!("{text} was refused: {}", err.message));
    let got = check_answer("example.com", 443, &[addr], &[], &[]).unwrap();
    assert_eq!(got, vec![SocketAddr::new(addr, 443)]);
}

#[test]
fn refused_addresses_are_refused() {
    let computer = "points to this computer";
    let local = "points to your local network";
    let ordinary = "is not an ordinary internet address";
    let cases = [
        ("127.0.0.1", computer),
        ("127.255.255.255", computer),
        ("::1", computer),
        ("0.0.0.0", computer),
        ("::", computer),
        ("0.0.0.1", local),
        ("10.0.0.1", local),
        ("10.255.255.255", local),
        ("172.16.0.0", local),
        ("172.31.255.255", local),
        ("192.168.1.1", local),
        ("169.254.1.1", local),
        ("100.64.0.1", local),
        ("100.127.255.255", local),
        ("fc00::1", local),
        ("fd12:3456::1", local),
        ("fe80::1", local),
        ("169.254.169.254", ordinary),
        ("169.254.170.2", ordinary),
        ("168.63.129.16", ordinary),
        ("192.0.0.192", ordinary),
        ("100.100.100.200", ordinary),
        ("fd00:ec2::254", ordinary),
        ("161.26.0.1", ordinary),
        ("161.26.255.255", ordinary),
        ("166.8.0.0", ordinary),
        ("166.11.255.255", ordinary),
        ("::ffff:1.1.1.1", ordinary),
        ("::ffff:10.0.0.1", ordinary),
        ("64:ff9b::1.1.1.1", ordinary),
        ("64:ff9b:1::8.8.8.8", ordinary),
        ("::8.8.8.8", ordinary),
        ("2002:101:101::", ordinary),
        ("2001:0:1234:5678::", ordinary),
        ("224.0.0.1", ordinary),
        ("239.255.255.255", ordinary),
        ("ff02::1", ordinary),
        ("255.255.255.255", ordinary),
        ("240.0.0.1", ordinary),
        ("255.255.255.254", ordinary),
        ("192.0.2.1", ordinary),
        ("198.51.100.1", ordinary),
        ("203.0.113.1", ordinary),
        ("2001:db8::1", ordinary),
        ("3fff::1", ordinary),
        ("192.0.0.1", ordinary),
        ("192.0.0.9", ordinary),
        ("198.18.0.1", ordinary),
        ("198.19.255.255", ordinary),
        ("192.31.196.1", ordinary),
        ("192.52.193.1", ordinary),
        ("192.88.99.1", ordinary),
        ("192.175.48.1", ordinary),
        ("100::1", ordinary),
        ("100:0:0:1::1", ordinary),
        ("2001:1::1", ordinary),
        ("2001:1::2", ordinary),
        ("2001:1::3", ordinary),
        ("2001:2::1", ordinary),
        ("2001:3::1", ordinary),
        ("2001:4:112::1", ordinary),
        ("2001:10::1", ordinary),
        ("2001:20::1", ordinary),
        ("2001:30::1", ordinary),
        ("2001:1ff::1", ordinary),
        ("2620:4f:8000::1", ordinary),
        ("5f00::1", ordinary),
        ("4000::1", ordinary),
        ("fec0::1", ordinary),
    ];
    for (text, phrase) in cases {
        refused(text, phrase);
    }
}

#[test]
fn ordinary_public_addresses_are_allowed() {
    for text in [
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "9.9.9.9",
        "11.0.0.1",
        "11.1.1.1",
        "149.112.112.112",
        "1.2.3.4",
        "172.15.255.255",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "192.0.1.1",
        "198.17.255.255",
        "198.20.0.1",
        "223.255.255.255",
        "161.25.255.255",
        "161.27.0.1",
        "166.7.255.255",
        "166.12.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2620:fe::fe",
        "2001:db9::1",
        "2000::1",
        "2003::1",
        "2001:200::1",
        "3fff:1000::1",
    ] {
        allowed(text);
    }
}

#[test]
fn an_address_of_this_computer_is_refused_when_it_is_listed_later() {
    let addr = ip("1.2.3.4");
    check_address(addr, &[], &[]).unwrap();
    let err = check_address(addr, &[addr], &[]).unwrap_err();
    assert!(err.message.contains("points to this computer"));
    assert!(err.message.contains("A yard cannot use this server"));
    assert!(err.message.contains("1.2.3.4"));
    let own = host_own_addresses(&[addr]).unwrap();
    assert!(own.contains(&addr));
    assert!(own.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let mapped = ip("::ffff:51.15.20.10");
    let v4 = ip("51.15.20.10");
    let listed = host_own_addresses(&[mapped]).unwrap();
    assert!(listed.contains(&v4));
    assert!(!listed.contains(&mapped));
    let err = check_address(v4, &[mapped], &[]).unwrap_err();
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );
}

#[test]
fn a_directly_connected_network_is_refused() {
    let slash24 = network("51.15.20.10", "255.255.255.0");
    let neighbour =
        check_address(ip("51.15.20.20"), &[], std::slice::from_ref(&slash24)).unwrap_err();
    assert_connected(
        &neighbour,
        "51.15.20.20 is in the network 51.15.20.0/24 of the interface eth0",
        "eth0",
    );
    check_address(ip("51.15.21.1"), &[], &[slash24]).unwrap();

    let slash32 = network("51.15.20.10", "255.255.255.255");
    let only = check_address(ip("51.15.20.10"), &[], std::slice::from_ref(&slash32)).unwrap_err();
    assert_connected(
        &only,
        "51.15.20.10 is in the network 51.15.20.10/32 of the interface eth0",
        "eth0",
    );
    check_address(ip("51.15.20.11"), &[], std::slice::from_ref(&slash32)).unwrap();

    let wide = network("51.15.20.10", "0.0.0.0");
    let far = check_address(ip("1.1.1.1"), &[], &[wide]).unwrap_err();
    assert_connected(
        &far,
        "1.1.1.1 is in the network 0.0.0.0/0 of the interface eth0",
        "eth0",
    );

    let holes = network("51.15.20.10", "255.0.255.0");
    let same_holes =
        check_address(ip("51.99.20.99"), &[], std::slice::from_ref(&holes)).unwrap_err();
    assert_connected(
        &same_holes,
        "51.99.20.99 is in the network 51.0.20.0 mask 255.0.255.0 of the interface eth0",
        "eth0",
    );
    check_address(ip("51.15.21.10"), &[], &[holes]).unwrap();

    // The peer is an exact address, so it says "points to this computer".
    // A /32 covers only the address the mask was stored on.
    let peer = check_address(
        ip("51.15.20.11"),
        &[ip("51.15.20.11")],
        std::slice::from_ref(&slash32),
    )
    .unwrap_err();
    assert!(
        peer.message.contains("points to this computer"),
        "{}",
        peer.message
    );
    assert!(
        !peer.message.contains("is in the network"),
        "{}",
        peer.message
    );
    check_address(ip("51.15.20.12"), &[ip("51.15.20.11")], &[slash32]).unwrap();

    // This list holds only the peer's network. A neighbour of the local
    // address is then allowed.
    let peer_prefix = network_on("51.41.0.1", "255.255.255.0", "v0");
    let exact = [ip("51.40.0.5"), ip("51.41.0.1")];
    let peer_neighbour =
        check_address(ip("51.41.0.20"), &exact, std::slice::from_ref(&peer_prefix)).unwrap_err();
    assert_connected(
        &peer_neighbour,
        "51.41.0.20 is in the network 51.41.0.0/24 of the interface v0",
        "v0",
    );
    for exact_addr in exact {
        let err =
            check_address(exact_addr, &exact, std::slice::from_ref(&peer_prefix)).unwrap_err();
        assert!(
            err.message.contains("points to this computer"),
            "{exact_addr}: {}",
            err.message
        );
    }
    check_address(ip("51.40.0.6"), &exact, &[peer_prefix]).unwrap();

    let narrow = network("1.2.0.1", "255.255.0.0");
    let wider = network_on("10.8.0.2", "0.0.0.0", "tun0");
    let hidden = check_address(ip("1.2.3.4"), &[], &[narrow, wider]).unwrap_err();
    assert_connected(
        &hidden,
        "1.2.3.4 is in the network 0.0.0.0/0 of the interface tun0",
        "tun0",
    );

    let loopback =
        check_address(ip("127.0.0.1"), &[], &[network("127.0.0.1", "255.0.0.0")]).unwrap_err();
    assert!(loopback.message.contains("points to this computer"));
    assert!(!loopback.message.contains("is in the network"));

    let slash128 = network(
        "2001:4860:4860::8888",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    );
    let one = check_address(
        ip("2001:4860:4860::8888"),
        &[],
        std::slice::from_ref(&slash128),
    )
    .unwrap_err();
    assert_connected(
        &one,
        "2001:4860:4860::8888 is in the network 2001:4860:4860::8888/128 of the interface eth0",
        "eth0",
    );
    check_address(ip("2001:4860:4860::8889"), &[], &[slash128]).unwrap();
    let all_v6 = check_address(
        ip("2606:4700:4700::1111"),
        &[],
        &[network("2001:db8::1", "::")],
    )
    .unwrap_err();
    assert_connected(
        &all_v6,
        "2606:4700:4700::1111 is in the network ::/0 of the interface eth0",
        "eth0",
    );
}

#[test]
fn probe_reads_addresses_and_does_not_print_them() {
    let report = probe(&[ip("1.2.3.4")]);
    assert_eq!(report.kind, ProbeKind::OwnAddresses);
    match report.status {
        ProbeStatus::Pass { detail } => {
            assert!(detail.contains("points to this computer"));
            assert!(!detail.contains("1.2.3.4"));
            assert!(!detail.contains(':'));
        }
        ProbeStatus::Fail { reason, .. } => panic!("probe failed: {reason}"),
    }
}

fn ip_token(token: &str) -> Option<IpAddr> {
    let token = token.split('%').next()?;
    let token = token.split('/').next()?;
    token.parse().ok()
}

fn addresses_from_ip(dev: Option<&str>) -> Vec<IpAddr> {
    let bin = ["/usr/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .expect("ip");
    let mut command = Command::new(bin);
    command.args(["-o", "addr", "show"]);
    if let Some(dev) = dev {
        command.args(["dev", dev]);
    }
    let output = command.output().expect("run ip");
    assert!(output.status.success(), "ip -o addr show failed");
    let text = String::from_utf8(output.stdout).expect("ip output is utf-8");
    let mut found = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (index, token) in tokens.iter().enumerate() {
            if !matches!(*token, "inet" | "inet6" | "peer" | "brd") {
                continue;
            }
            if let Some(addr) = tokens.get(index + 1).and_then(|next| ip_token(next))
                && !found.contains(&addr)
            {
                found.push(addr);
            }
        }
    }
    if dev.is_none() {
        assert!(!found.is_empty(), "ip reported no addresses");
    }
    found
}

#[test]
fn the_reader_sees_every_address_ip_reports() {
    let _guard = interfaces();
    let reported = addresses_from_ip(None);
    let ours = host_own_addresses(&[]).unwrap();
    let missed = reported.iter().filter(|addr| !ours.contains(addr)).count();
    assert_eq!(
        missed,
        0,
        "the reader missed {missed} of {} addresses reported by ip",
        reported.len()
    );
}

fn sudo_ip(args: &[&str]) -> Result<(), String> {
    let output = Command::new("sudo")
        .arg("-n")
        .arg("ip")
        .args(args)
        .output()
        .map_err(|err| format!("could not run ip: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&output.stderr);
    Err(format!("ip {} failed: {}", args.join(" "), err.trim()))
}

struct Dummy(String);

impl Dummy {
    fn create() -> Self {
        let name = format!("sy{:x}", std::process::id());
        let dummy = Self(name);
        // The name is new, so the first delete fails. Its error stays in
        // the captured output and is not a test failure.
        let _ = sudo_ip(&["link", "delete", &dummy.0]);
        sudo_ip(&["link", "add", &dummy.0, "type", "dummy"])
            .expect("could not add a dummy interface");
        sudo_ip(&["link", "set", &dummy.0, "up"]).expect("could not bring the dummy interface up");
        dummy
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = sudo_ip(&["link", "delete", &self.0]);
    }
}

#[test]
fn github_sees_second_addresses_peers_and_deprecated_addresses() {
    let _guard = interfaces();
    if std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true") {
        eprintln!(
            "SKIPPED github_sees_second_addresses_peers_and_deprecated_addresses: GITHUB_ACTIONS is not set"
        );
        return;
    }
    let second_a = ip("192.0.2.194");
    let second_b = ip("192.0.2.195");
    let local = ip("192.0.2.196");
    let broadcast = ip("192.0.2.255");
    let point = ip("192.0.2.197");
    let peer = ip("192.0.2.198");
    let deprecated = ip("2001:db8:b04::10");
    let link_local = ip("fe80::b04:10");
    let planted_public = ip("51.15.20.10");
    let p2p_local = ip("51.40.0.5");
    let p2p_peer = ip("51.41.0.1");
    let limited = ip("51.60.0.10");
    let planted = [
        second_a,
        second_b,
        local,
        broadcast,
        point,
        peer,
        deprecated,
        link_local,
        planted_public,
        p2p_local,
        p2p_peer,
        limited,
    ];
    let before = host_own_addresses(&[]).unwrap();
    for addr in planted {
        assert!(
            !before.contains(&addr),
            "a planted address was already present"
        );
    }
    let dummy = Dummy::create();
    let dev = dummy.0.as_str();
    sudo_ip(&["addr", "add", "192.0.2.194/32", "dev", dev]).expect("second address");
    sudo_ip(&["addr", "add", "192.0.2.195/32", "dev", dev]).expect("second address");
    // Without `brd +` the kernel stores no broadcast for this prefix.
    sudo_ip(&["addr", "add", "192.0.2.196/24", "brd", "+", "dev", dev])
        .expect("prefix and broadcast");
    sudo_ip(&[
        "addr",
        "add",
        "192.0.2.197",
        "peer",
        "192.0.2.198/32",
        "dev",
        dev,
    ])
    .expect("point-to-point peer");
    sudo_ip(&[
        "addr",
        "add",
        "2001:db8:b04::10/128",
        "dev",
        dev,
        "valid_lft",
        "forever",
        "preferred_lft",
        "0",
        "nodad",
    ])
    .expect("deprecated address");
    sudo_ip(&["addr", "add", "fe80::b04:10/64", "dev", dev, "nodad"]).expect("link-local address");
    sudo_ip(&["addr", "add", "51.15.20.10/24", "dev", dev]).expect("public prefix");
    // Both the local prefix and the peer prefix are refused.
    sudo_ip(&[
        "addr",
        "add",
        "51.40.0.5",
        "peer",
        "51.41.0.1/24",
        "dev",
        dev,
    ])
    .expect("point-to-point prefix");
    // The broadcast is not the directed one. The local prefix must still be refused.
    sudo_ip(&[
        "addr",
        "add",
        "51.60.0.10/24",
        "brd",
        "255.255.255.255",
        "dev",
        dev,
    ])
    .expect("unusual broadcast");
    let reported = addresses_from_ip(Some(dev));
    let during = host_own_addresses(&[]).unwrap();
    let mut missed = Vec::new();
    for addr in planted {
        if during.contains(&addr) {
            continue;
        }
        let listed = if reported.contains(&addr) {
            "ip lists it on the dummy interface"
        } else {
            "ip does not list it on the dummy interface"
        };
        missed.push(format!("{addr} ({listed})"));
    }
    assert!(missed.is_empty(), "the reader missed {}", missed.join(", "));
    let neighbour =
        recheck_before_connect(SocketAddr::new(ip("51.15.20.20"), 443), &[]).unwrap_err();
    assert_connected(
        &neighbour,
        &format!("51.15.20.20 is in the network 51.15.20.0/24 of the interface {dev}"),
        dev,
    );
    let itself = recheck_before_connect(SocketAddr::new(planted_public, 443), &[]).unwrap_err();
    assert!(
        itself.message.contains("points to this computer"),
        "{}",
        itself.message
    );
    recheck_before_connect(SocketAddr::new(ip("51.15.21.1"), 443), &[]).unwrap();
    let peer_neighbour =
        recheck_before_connect(SocketAddr::new(ip("51.41.0.20"), 443), &[]).unwrap_err();
    assert_connected(
        &peer_neighbour,
        &format!("51.41.0.20 is in the network 51.41.0.0/24 of the interface {dev}"),
        dev,
    );
    for exact in [p2p_local, p2p_peer] {
        let err = recheck_before_connect(SocketAddr::new(exact, 443), &[]).unwrap_err();
        assert!(
            err.message.contains("points to this computer"),
            "{exact}: {}",
            err.message
        );
    }
    let local_neighbour =
        recheck_before_connect(SocketAddr::new(ip("51.40.0.6"), 443), &[]).unwrap_err();
    assert_connected(
        &local_neighbour,
        &format!("51.40.0.6 is in the network 51.40.0.0/24 of the interface {dev}"),
        dev,
    );
    let limited_neighbour =
        recheck_before_connect(SocketAddr::new(ip("51.60.0.20"), 443), &[]).unwrap_err();
    assert_connected(
        &limited_neighbour,
        &format!("51.60.0.20 is in the network 51.60.0.0/24 of the interface {dev}"),
        dev,
    );
    drop(dummy);
    let after = host_own_addresses(&[]).unwrap();
    for addr in planted {
        assert!(
            !after.contains(&addr),
            "a planted address was still present"
        );
    }
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for a lookup");
        thread::sleep(Duration::from_millis(5));
    }
}

fn wait_until_idle() {
    wait_until(|| lookup_places_for_tests().0 == 0);
}

struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn loopback_snapshot() -> io::Result<(Vec<IpAddr>, Vec<DirectNetwork>)> {
    Ok((vec![ip("127.0.0.1")], Vec::new()))
}

#[test]
fn a_lookup_returns_every_address_it_was_given_on_the_requested_port() {
    let _guard = lookups();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let got = resolve_with_interfaces_for_tests(
        "Shop-Ok.Example.",
        8443,
        &[],
        Duration::from_secs(2),
        move |host, port| {
            seen.fetch_add(1, Ordering::SeqCst);
            assert_eq!(host, "shop-ok.example");
            assert_eq!(port, 8443);
            Ok(vec![
                ip("1.1.1.1"),
                ip("2606:4700:4700::1111"),
                ip("1.1.1.1"),
            ])
        },
        loopback_snapshot,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        got,
        vec![
            SocketAddr::new(ip("1.1.1.1"), 8443),
            SocketAddr::new(ip("2606:4700:4700::1111"), 8443),
        ]
    );
}

#[test]
fn one_refused_address_refuses_the_whole_lookup() {
    let _guard = lookups();
    let err = resolve_with_interfaces_for_tests(
        "b04-mixed.example",
        8443,
        &[],
        Duration::from_secs(2),
        |_, _| {
            Ok(vec![
                ip("8.8.8.8"),
                ip("10.2.3.4"),
                ip("2606:4700:4700::1111"),
            ])
        },
        loopback_snapshot,
    )
    .unwrap_err();
    assert_eq!(err.code, "address-refused");
    assert!(err.message.contains("A yard cannot use the server"));
    assert!(err.message.contains("b04-mixed.example"));
    assert!(err.message.contains("10.2.3.4"));
    assert!(err.message.contains("points to your local network"));
    assert!(err.hint.unwrap().contains("ordinary internet addresses"));
}

#[test]
fn an_empty_answer_names_the_host() {
    let _guard = lookups();
    let err = resolve_and_check_host_for_tests(
        "b04-empty.example",
        443,
        &[],
        Duration::from_secs(2),
        |_, _| Ok(Vec::new()),
    )
    .unwrap_err();
    assert_eq!(err.code, "lookup-failed");
    assert!(err.message.contains("no address"));
    assert!(err.message.contains("b04-empty.example"));
    assert!(err.message.contains("A yard cannot use this server"));
    assert!(err.hint.unwrap().contains("look the name up"));
}

#[test]
fn a_resolver_error_names_the_host_and_the_cause() {
    let _guard = lookups();
    let err = resolve_and_check_host_for_tests(
        "b04-broken.example",
        443,
        &[],
        Duration::from_secs(2),
        |_, _| Err(io::Error::other("name not found")),
    )
    .unwrap_err();
    assert_eq!(err.code, "lookup-failed");
    assert!(err.message.contains("b04-broken.example"));
    assert!(err.message.contains("name not found"));
    assert!(err.message.contains("A yard cannot use this server"));
    let hint = err.hint.unwrap();
    assert!(hint.contains("look the name up"));
    assert!(!hint.contains("intended"));
}

#[test]
fn a_lookup_that_never_ends_is_given_up_at_the_deadline() {
    let _guard = lookups();
    wait_until_idle();
    let release = Arc::new(AtomicBool::new(false));
    let _release = Release(Arc::clone(&release));
    let flag = Arc::clone(&release);
    let started = Instant::now();
    let err = resolve_and_check_host_for_tests(
        "b04-stuck.example",
        443,
        &[],
        Duration::from_millis(80),
        move |_, _| {
            while !flag.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            Ok(vec![ip("1.1.1.1")])
        },
    )
    .unwrap_err();
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(err.code, "lookup-timeout");
    assert!(err.message.contains("b04-stuck.example"));
    assert!(!err.message.contains("1.1.1.1"));
    assert!(err.hint.unwrap().contains("look the name up"));
    drop(_release);
    wait_until_idle();
}

#[test]
fn a_result_after_the_deadline_is_not_used() {
    let _guard = lookups();
    let release = Arc::new(AtomicBool::new(false));
    let _release = Release(Arc::clone(&release));
    let released = Arc::clone(&release);
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    let err = resolve_and_check_host_for_tests(
        "b04-late.example",
        443,
        &[],
        Duration::from_millis(40),
        move |_, _| {
            // Until the answer is there, and for a program that waits for this one, not for ever.
            let end = Instant::now() + Duration::from_secs(5);
            while !released.load(Ordering::SeqCst) && Instant::now() < end {
                thread::sleep(Duration::from_millis(5));
            }
            flag.store(true, Ordering::SeqCst);
            Ok(vec![ip("1.1.1.1")])
        },
    )
    .unwrap_err();
    assert!(!done.load(Ordering::SeqCst), "it waited for the lookup");
    assert_eq!(err.code, "lookup-timeout");
    assert!(err.message.contains("40 milliseconds"), "{}", err.message);
    assert!(err.message.contains("b04-late.example"));
    assert!(!err.message.contains("1.1.1.1"));
    release.store(true, Ordering::SeqCst);
    wait_until(|| done.load(Ordering::SeqCst));
    wait_until_idle();
}

#[test]
fn more_lookups_than_may_run_wait_and_the_next_is_refused() {
    let _guard = lookups();
    wait_until_idle();
    let release = Arc::new(AtomicBool::new(false));
    let _release = Release(Arc::clone(&release));
    let results = Arc::new(Mutex::new(Vec::new()));
    let places = MAX_LOOKUPS_RUNNING + MAX_LOOKUPS_WAITING + 1;
    let mut joins = Vec::new();
    for n in 0..places {
        let release = Arc::clone(&release);
        let results = Arc::clone(&results);
        let host = if n + 1 == places {
            "b04-busy.example"
        } else {
            "b04-burst.example"
        };
        joins.push(thread::spawn(move || {
            let result = resolve_and_check_host_for_tests(
                host,
                443,
                &[],
                Duration::from_secs(5),
                move |_, _| {
                    while !release.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(vec![ip("1.1.1.1")])
                },
            );
            results
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(result);
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let busy = loop {
        let found = results
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .find_map(|result| {
                result
                    .as_ref()
                    .err()
                    .filter(|err| err.code == "lookup-busy")
                    .cloned()
            });
        if let Some(err) = found {
            break err;
        }
        assert!(
            Instant::now() < deadline,
            "no lookup was refused while {} were running and {} were waiting",
            MAX_LOOKUPS_RUNNING,
            MAX_LOOKUPS_WAITING
        );
        thread::sleep(Duration::from_millis(5));
    };
    assert!(busy.message.contains("443"), "{}", busy.message);
    assert!(
        busy.message.contains("b04-busy.example") || busy.message.contains("b04-burst.example"),
        "{}",
        busy.message
    );
    assert!(busy.message.contains(&MAX_LOOKUPS_RUNNING.to_string()));
    assert!(busy.message.contains(&MAX_LOOKUPS_WAITING.to_string()));
    assert!(busy.hint.unwrap().contains("when a lookup has finished"));
    release.store(true, Ordering::SeqCst);
    for join in joins {
        join.join().unwrap();
    }
    let finished = results.lock().unwrap_or_else(|err| err.into_inner());
    let refused = finished
        .iter()
        .filter(|result| result.as_ref().is_err_and(|err| err.code == "lookup-busy"))
        .count();
    let allowed = finished.iter().filter(|result| result.is_ok()).count();
    assert_eq!(refused, 1);
    assert_eq!(allowed, places - 1);
    drop(finished);
    drop(_release);
    wait_until_idle();
}

fn refuse_owned(host: &str, extra: &[IpAddr], answer: Vec<IpAddr>, exact: &[&str], phrase: &str) {
    let owned: Vec<IpAddr> = exact.iter().copied().map(ip).collect();
    let err = resolve_with_interfaces_for_tests(
        host,
        443,
        extra,
        Duration::from_secs(2),
        move |_, _| Ok(answer),
        move || Ok((owned, Vec::new())),
    )
    .unwrap_err();
    assert_eq!(err.code, "address-refused", "{host}: {}", err.message);
    assert!(
        err.message.contains("A yard cannot use the server"),
        "{host}: {}",
        err.message
    );
    assert!(err.message.contains(host), "{host}: {}", err.message);
    assert!(err.message.contains(phrase), "{host}: {}", err.message);
}

#[test]
fn the_lookup_refuses_an_address_of_this_computer() {
    let _guard = lookups();
    let own = ip("1.2.3.4");
    let good = ip("1.1.1.1");
    refuse_owned(
        "own.example",
        &[],
        vec![own],
        &["127.0.0.1", "1.2.3.4"],
        "points to this computer",
    );
    refuse_owned(
        "own-beside.example",
        &[],
        vec![good, own],
        &["127.0.0.1", "1.2.3.4"],
        "points to this computer",
    );
}

#[test]
fn the_lookup_refuses_an_extra_address_from_the_rules() {
    let _guard = lookups();
    let extra = ip("1.2.3.4");
    let good = ip("1.1.1.1");
    refuse_owned(
        "extra.example",
        &[extra],
        vec![extra],
        &["127.0.0.1"],
        "points to this computer",
    );
    refuse_owned(
        "extra-beside.example",
        &[extra],
        vec![good, extra],
        &["127.0.0.1"],
        "points to this computer",
    );
}

fn appeared(host: &str, answer: Vec<IpAddr>) {
    let finished = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&finished);
    let err = resolve_with_interfaces_for_tests(
        host,
        443,
        &[],
        Duration::from_secs(2),
        move |_, _| {
            let result = Ok(answer);
            flag.store(true, Ordering::SeqCst);
            result
        },
        || {
            let mut exact = vec![ip("127.0.0.1")];
            if finished.load(Ordering::SeqCst) {
                exact.push(ip("51.15.20.10"));
            }
            Ok((exact, Vec::new()))
        },
    )
    .unwrap_err();
    assert!(
        err.message.contains("51.15.20.10"),
        "{host}: {}",
        err.message
    );
    assert!(
        err.message.contains("points to this computer"),
        "{host}: {}",
        err.message
    );
    assert_eq!(err.code, "address-refused", "{host}");
}

#[test]
fn the_lookup_refuses_an_address_that_appeared_after_it_started() {
    let _guard = lookups();
    appeared("appeared.example", vec![ip("51.15.20.10")]);
    appeared(
        "appeared-beside.example",
        vec![ip("1.1.1.1"), ip("51.15.20.10")],
    );
}

fn refuse_connected(host: &str, answer: Vec<IpAddr>) {
    let err = resolve_with_interfaces_for_tests(
        host,
        443,
        &[],
        Duration::from_secs(2),
        move |_, _| Ok(answer),
        || {
            Ok((
                vec![ip("127.0.0.1"), ip("51.15.20.10")],
                vec![network("51.15.20.10", "255.255.255.0")],
            ))
        },
    )
    .unwrap_err();
    assert_eq!(err.code, "address-refused", "{host}: {}", err.message);
    assert!(
        err.message.contains("A yard cannot use the server"),
        "{host}: {}",
        err.message
    );
    assert!(
        err.message
            .contains("51.15.20.20 is in the network 51.15.20.0/24 of the interface eth0"),
        "{host}: {}",
        err.message
    );
    let hint = err.hint.as_deref().expect("hint");
    assert!(
        hint.contains("network size of the interface eth0"),
        "{host}: {hint}"
    );
}

#[test]
fn the_lookup_refuses_a_neighbour_on_a_connected_network() {
    let _guard = lookups();
    refuse_connected("neighbour.example", vec![ip("51.15.20.20")]);
    refuse_connected(
        "neighbour-beside.example",
        vec![ip("1.1.1.1"), ip("51.15.20.20")],
    );
}

#[test]
fn a_mapped_extra_refuses_the_ipv4_address_and_a_mapped_answer_stays_embedded() {
    let _guard = lookups();
    let err = resolve_with_interfaces_for_tests(
        "mapped.example",
        443,
        &[ip("::ffff:1.2.3.4")],
        Duration::from_secs(2),
        |_, _| Ok(vec![ip("1.2.3.4")]),
        loopback_snapshot,
    )
    .unwrap_err();
    assert!(err.message.contains("1.2.3.4"), "{}", err.message);
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );

    let err = resolve_with_interfaces_for_tests(
        "embedded.example",
        443,
        &[],
        Duration::from_secs(2),
        |_, _| Ok(vec![ip("::ffff:1.2.3.4")]),
        loopback_snapshot,
    )
    .unwrap_err();
    assert!(
        err.message.contains("is not an ordinary internet address"),
        "{}",
        err.message
    );
    assert!(err.message.contains("::ffff:1.2.3.4"), "{}", err.message);
}

#[test]
fn a_failed_read_after_the_answer_is_an_error() {
    let _guard = lookups();
    let err = resolve_with_interfaces_for_tests(
        "read-failed.example",
        443,
        &[ip("1.2.3.4")],
        Duration::from_secs(2),
        |_, _| Ok(vec![ip("1.1.1.1")]),
        || Err(io::Error::other("failed")),
    )
    .unwrap_err();
    assert_eq!(err.code, "own-addresses-unavailable");
    assert!(err.message.contains("A yard cannot open a connection"));
    assert!(err.message.contains("could not read"));
    assert!(err.message.contains("failed"));
    assert!(!err.message.contains("1.1.1.1"));
}

#[test]
fn address_like_names_are_refused_before_a_lookup() {
    let _guard = lookups();
    let mut names: Vec<&str> = address_like_names::ADDRESS_LIKE_NAMES.to_vec();
    names.extend(["::1", "[::1]", "2001:db8::1", "::ffff:127.0.0.1"]);
    for name in names {
        let err = resolve_and_check_host_for_tests(
            name,
            443,
            &[],
            Duration::from_secs(2),
            move |_, _| panic!("looked up {name}"),
        )
        .unwrap_err();
        assert!(err.message.contains("address"), "{name}: {}", err.message);
        assert_eq!(err.code, "lookup-failed", "{name}");
    }
}

#[test]
fn a_public_address_on_this_computer_is_refused_as_its_own() {
    let _lookups = lookups();
    let _interfaces = interfaces();
    let own = host_own_addresses(&[]).unwrap();
    let Some(public) = own
        .iter()
        .copied()
        .find(|addr| check_address(*addr, &[], &[]).is_ok())
    else {
        eprintln!(
            "SKIPPED a_public_address_on_this_computer_is_refused_as_its_own: this computer has no ordinary public address"
        );
        return;
    };
    let err = resolve_and_check_host_for_tests(
        "own-public.example",
        443,
        &[],
        Duration::from_secs(2),
        move |_, _| Ok(vec![public]),
    )
    .unwrap_err();
    assert!(err.message.contains(&public.to_string()), "{}", err.message);
    // Each address of an interface is also in a network of its own, which another check refuses with
    // other words. Those would hide that the check of own addresses is gone.
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );
}

struct LocaldomainGuard {
    previous: Option<String>,
}

impl LocaldomainGuard {
    fn set(value: Option<&str>) -> Self {
        let previous = std::env::var("LOCALDOMAIN").ok();
        write_localdomain(value);
        Self { previous }
    }
}

impl Drop for LocaldomainGuard {
    fn drop(&mut self) {
        write_localdomain(self.previous.as_deref());
    }
}

fn write_localdomain(value: Option<&str>) {
    match value {
        Some(value) => {
            // SAFETY: the caller holds LOOKUPS, so no other lookup test reads
            // LOCALDOMAIN while it is written. set_var is unsafe because C
            // code may call getenv at the same time.
            unsafe { std::env::set_var("LOCALDOMAIN", value) }
        }
        None => {
            // SAFETY: same as set_var above. remove_var is unsafe for the same reason.
            unsafe { std::env::remove_var("LOCALDOMAIN") }
        }
    }
}

#[test]
fn a_real_lookup_needs_localdomain_set_to_nothing() {
    let _guard = lookups();
    let _domain = LocaldomainGuard::set(None);
    let err = resolve_and_check_host("example.com", 443, &[], Duration::from_secs(2)).unwrap_err();
    assert_eq!(err.kind, RefusalKind::InternalError);
    assert_eq!(err.code, "internal-error");
    assert!(
        err.message.contains("LOCALDOMAIN is not set"),
        "{}",
        err.message
    );
    assert!(err.message.contains("search domain"), "{}", err.message);
    drop(_domain);

    let _domain = LocaldomainGuard::set(Some("example.com"));
    let err = resolve_and_check_host("example.com", 443, &[], Duration::from_secs(2)).unwrap_err();
    assert_eq!(err.code, "internal-error");
    assert!(
        err.message
            .contains("LOCALDOMAIN is set to a non-empty value"),
        "{}",
        err.message
    );
    assert!(err.message.contains("search domain"), "{}", err.message);
}

#[test]
fn localhost_is_refused_by_the_system_resolver() {
    let _guard = lookups();
    let _domain = LocaldomainGuard::set(Some(""));
    let started = Instant::now();
    let err = resolve_and_check_host("localhost", 443, &[], Duration::from_secs(2)).unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(err.code, "address-refused");
    assert!(err.message.contains("localhost"), "{}", err.message);
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("127.0.0.1") || err.message.contains("::1"),
        "{}",
        err.message
    );
    assert!(err.hint.unwrap().contains("ordinary internet addresses"));
}

#[test]
fn recheck_before_connect_reads_the_interfaces_again() {
    let err = recheck_before_connect(SocketAddr::new(ip("127.0.0.1"), 443), &[]).unwrap_err();
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );
    recheck_before_connect(SocketAddr::new(ip("1.1.1.1"), 443), &[]).unwrap();
    let err =
        recheck_before_connect(SocketAddr::new(ip("1.2.3.4"), 443), &[ip("1.2.3.4")]).unwrap_err();
    assert!(
        err.message.contains("points to this computer"),
        "{}",
        err.message
    );
}
