//! The running filter: the order of its steps, its limits, its events and its end.
//!
//! Most tests run in a private network (`helpers/servers.rs`) with the real program, the real
//! lookup and the real address check. Nothing is replaced for the test.

mod helpers;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use helpers::needs::{self, Need};
use helpers::servers::*;
use sandyard::filter::WatchedRules;
use sandyard::filter::{
    FIRST_BYTES_TIME, MAX_CONNECTIONS, MAX_REQUEST, REQUEST_TIME, spawn_filter_program,
};
use sandyard::types::{AllowedServer, ClosedReason, LogEvent, RefusalKind, SandyardPaths};

fn shop(net: &Network) -> Server {
    net.name("shop.example", &[PUBLIC]);
    net.server(PUBLIC, 443, "")
}

/// `tests/release/run.py` looks for the mark of a test program in the place of Sandyard. Nobody sees
/// the output of the private network, so the mark must come out of it.
#[test]
fn a_mark_in_the_private_network_is_seen_outside() {
    const MARKED: &str = "SANDYARD_TEST_MARKED";
    let name = "a_mark_in_the_private_network_is_seen_outside";
    if let Some(marked) = std::env::var_os(MARKED) {
        return private_network(|_| {
            if marked == "yes" {
                helpers::test_build();
            }
        });
    }
    if needs::skip(&[Need::PrivateNetwork]) {
        return;
    }
    for marked in ["yes", "no"] {
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", name, "--nocapture"]);
        let out = checked(again.env(MARKED, marked));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("1 passed"), "{text}");
        let mark = format!("{} {name}\n", helpers::TEST_BUILD);
        assert_eq!(text.contains(&mark), marked == "yes", "{text}");
    }
}

#[test]
fn a_listed_name_works_with_real_tls_and_has_two_events() {
    private_network(|net| {
        net.name("shop.example", &[PUBLIC]);
        let (ca, key) = certificate(net.files.path(), "shop.example");
        let mut tls = Command::new("openssl");
        tls.args(["s_server", "-www", "-accept", "51.15.20.30:443", "-cert"]);
        tls.arg(key);
        let _tls = net.program_outside(tls, PUBLIC, 443);
        let filter = net.filter(&[("shop.example", 443)]);
        let page = filter.yard.output(
            Command::new("curl")
                .args(["-sS", "--max-time", "10", "https://SHOP.example./", "-x"])
                .arg(format!("http://{}", filter.door))
                // Only nono talks to the filter, and it sends no other line than `Host`.
                .args(["--proxy-header", "User-Agent:"])
                .args(["--proxy-header", "Proxy-Connection:", "--cacert"])
                .arg(ca),
        );
        assert!(page.status.success(), "{page:?}");
        let page = page.stdout;
        assert!(String::from_utf8_lossy(&page).contains("Cipher"));

        let (open, end) = (filter.event(), filter.event());
        let expected = Event {
            host: "shop.example".to_owned(),
            port: 443,
            allowed: true,
            rule: "on-list".to_owned(),
            address: Some(PUBLIC.to_owned()),
            bytes: (0, 0),
            count: 1,
        };
        assert_eq!(open, expected);
        assert!(end.bytes.0 > 200 && end.bytes.1 > page.len() as u64);
        let ended = Event {
            rule: "closed".to_owned(),
            bytes: end.bytes,
            count: 0,
            ..expected
        };
        assert_eq!(end, ended);
    });
}

#[test]
fn a_name_that_is_not_on_the_list_is_never_looked_up() {
    private_network(|net| {
        let server = shop(net);
        let others = [22, 80].map(|port| (port, net.server(PUBLIC, port, "")));
        net.name("secret-data.example", &[PUBLIC]);
        let filter = net.filter(&[("shop.example", 443), ("shop.example", 80)]);
        let mut capture = net.capture();

        filter.refuses("secret-data.example:443", "not-on-list");
        filter.refuses("shop.example:22", "not-on-list");
        filter.refuses("shop.example:80", "plain-http");
        filter.refuses("127.0.0.1:443", "bad-name");
        assert_eq!(capture.seen(b"example"), 0, "a name left the computer");
        assert_eq!(server.seen().len(), 0);
        for (port, other) in others {
            assert_eq!(other.seen().len(), 0, "{port}");
            // Without the filter, it answers.
            TcpStream::connect((PUBLIC, port)).unwrap();
            until("the server is reached", || other.seen().len() == 1);
        }

        // The same lookup by another program is seen, and so is the one of a listed name.
        checked(Command::new("getent").args(["hosts", "secret-data.example"]));
        assert!(capture.seen(b"secret-data") > 0);
        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        assert!(capture.seen(b"shop") > 0);
        yard.write_all(&client_hello(8, 999)).unwrap();
        assert!(filter.event().allowed);
        until("the server is reached", || server.seen().len() == 1);
    });
}

#[test]
fn a_name_is_looked_up_once_and_never_with_the_search_domain() {
    private_network(|net| {
        let _server = shop(net);
        net.name("gone.example.planted.example", &[PUBLIC]);
        let filter = net.filter(&[("shop.example", 443), ("gone.example", 443)]);
        let mut capture = net.capture();

        filter.refuses("gone.example:443", "lookup-failed");
        assert_eq!(capture.seen(b"planted"), 0);
        // The same lookup without the filter's own environment adds the search domain.
        let out = checked(Command::new("getent").args(["hosts", "gone.example"]));
        assert!(String::from_utf8_lossy(&out).contains(PUBLIC));
        assert!(capture.seen(b"planted") > 0);

        let (_, mut yard) = filter.ask("shop.example:443");
        // One question for IPv4 and one for IPv6, and one answer to each.
        assert_eq!(capture.seen(b"\x04shop\x07example"), 4);
        net.name("shop.example", &[PUBLIC_2]);
        yard.write_all(&client_hello(8, 999)).unwrap();
        assert_eq!(filter.event().address.as_deref(), Some(PUBLIC));
        assert_eq!(capture.seen(b"\x04shop\x07example"), 0);
    });
}

#[test]
fn a_listed_name_that_points_inside_is_refused() {
    private_network(|net| {
        let inside = net.servers_inside();
        let far = net.server(PUBLIC, 443, "");
        let filter = net.filter(&[("shop.example", 443)]);
        for address in inside.iter().map(|(a, _)| *a).chain(SILENT_INSIDE) {
            for answer in [
                vec![address],
                vec![PUBLIC, address],
                vec![PUBLIC_V6, address],
            ] {
                net.name("shop.example", &answer);
                filter.refuses("shop.example:443", "address-refused");
            }
        }
        for server in inside.iter().map(|(_, s)| s).chain([&far]) {
            assert_eq!(server.seen().len(), 0);
        }
        // Without the filter, the same addresses answer.
        for (address, server) in inside {
            let before = server.seen().len();
            let target = std::net::SocketAddr::new(address.parse().unwrap(), 443);
            drop(TcpStream::connect(target).unwrap());
            until("the server is reached", || server.seen().len() > before);
        }
        // And an ordinary address works, over IPv4 and IPv6.
        let far_v6 = net.server(PUBLIC_V6, 443, "");
        for (address, server) in [(PUBLIC, &far), (PUBLIC_V6, &far_v6)] {
            net.name("shop.example", &[address]);
            let (_, mut yard) = filter.ask("shop.example:443");
            yard.write_all(&client_hello(8, 999)).unwrap();
            until("the server is reached", || !server.seen().is_empty());
        }
    });
}

#[test]
fn a_redirect_to_the_inside_is_refused() {
    private_network(|net| {
        let inside = net.servers_inside();
        net.name("shop.example", &[PUBLIC]);
        let (ca, key) = certificate(net.files.path(), "shop.example");
        let answer = "HTTP/1.1 302 Found\r\nLocation: https://inside.example/\r\n\r\n";
        fs::write(net.files.path().join("go"), answer).unwrap();
        let mut tls = Command::new("openssl");
        tls.args(["s_server", "-HTTP", "-accept", "51.15.20.30:443", "-cert"]);
        tls.arg(key).current_dir(net.files.path());
        let _tls = net.program_outside(tls, PUBLIC, 443);
        let filter = net.filter(&[("shop.example", 443), ("inside.example", 443)]);
        for (address, server) in inside {
            net.name("inside.example", &[address]);
            let out = filter.yard.output(
                Command::new("curl")
                    .args(["-sS", "-L", "--max-time", "10", "https://shop.example/go"])
                    .args(["-x", &format!("http://{}", filter.door)])
                    .args(["--proxy-header", "User-Agent:"])
                    .args(["--proxy-header", "Proxy-Connection:", "--cacert"])
                    .arg(&ca),
            );
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("403"), "{address}: {error}");
            let events: Vec<_> = (0..3).map(|_| filter.event()).collect();
            let refused = events.iter().find(|e| e.host == "inside.example").unwrap();
            assert_eq!(refused.rule, "address-refused", "{address}");
            assert_eq!(server.seen().len(), 0, "{address}");
        }
    });
}

#[test]
fn the_address_is_checked_again_directly_before_the_connection() {
    private_network(|net| {
        let server = shop(net);
        let filter = net.filter(&[("shop.example", 443)]);
        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        // The address passed the check, and now becomes one of this computer.
        let here = Server::on(TcpListener::bind("0.0.0.0:443").unwrap(), "");
        let own = format!("{PUBLIC}/32");
        checked(Command::new("ip").args(["addr", "add", &own, "dev", "lo"]));
        yard.write_all(&client_hello(8, 999)).unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        let event = filter.event();
        assert_eq!((event.allowed, &*event.rule), (false, "address-refused"));
        assert_eq!((here.seen().len(), server.seen().len()), (0, 0));
        TcpStream::connect((PUBLIC, 443)).unwrap();
        until("the server here is reached", || here.seen().len() == 1);
    });
}

#[test]
fn an_address_that_becomes_a_neighbour_is_refused_directly_before_the_connection() {
    private_network(|net| {
        let server = shop(net);
        let filter = net.filter(&[("shop.example", 443)]);
        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        // The address passed the check, and now this computer joins its network.
        checked(Command::new("ip").args(["addr", "add", "51.15.20.9/24", "dev", "v0"]));
        net.outside(|| {
            let server = format!("{PUBLIC}/24");
            checked(Command::new("ip").args(["addr", "add", &server, "dev", "v1"]));
        });
        yard.write_all(&client_hello(8, 999)).unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        let event = filter.event();
        assert_eq!((event.allowed, &*event.rule), (false, "address-refused"));
        assert_eq!(server.seen().len(), 0);
        // Without the filter, the neighbour answers.
        TcpStream::connect((PUBLIC, 443)).unwrap();
        until("the neighbour is reached", || server.seen().len() == 1);
    });
}

#[test]
fn an_address_from_the_rules_is_refused_like_an_own_one() {
    private_network(|net| {
        let server = shop(net);
        let mut spec = spec(&[("shop.example", 443)]);
        spec.extra_own_addresses = vec![PUBLIC.parse().unwrap()];
        let filter = Filter::start(spec);
        let (status, mut yard) = filter.ask("shop.example:443");
        if status == 200 {
            yard.write_all(&client_hello(8, 999)).unwrap();
        }
        let event = filter.event();
        assert_eq!((event.allowed, &*event.rule), (false, "address-refused"));
        assert_eq!(server.seen().len(), 0);
    });
}

#[test]
fn on_port_443_the_server_sees_nothing_before_a_whole_client_hello() {
    private_network(|net| {
        let server = shop(net);
        let filter = net.filter(&[("shop.example", 443)]);
        for wrong in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"SSH-2.0-x\r\n", b"\0"] {
            let (status, mut yard) = filter.ask("shop.example:443");
            assert_eq!(status, 200);
            yard.write_all(wrong).unwrap();
            assert_eq!(read_rest(&mut yard), b"");
            let event = filter.event();
            assert_eq!((event.allowed, &*event.rule), (false, "not-tls"));
        }
        // Half a ClientHello and the end of the yard's side.
        let hello = client_hello(1200, 700);
        let (_, mut yard) = filter.ask("shop.example:443");
        yard.write_all(&hello[..hello.len() - 1]).unwrap();
        yard.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        assert_eq!(filter.event().rule, "first-bytes-incomplete");
        assert_eq!(server.seen().len(), 0);

        // The same ClientHello in small pieces: nobody is connected until its last byte.
        let (_, mut yard) = filter.ask("shop.example:443");
        yard.set_nodelay(true).unwrap();
        for piece in hello[..hello.len() - 1].chunks(100) {
            yard.write_all(piece).unwrap();
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(200));
        assert_eq!(server.seen().len(), 0);
        yard.write_all(&hello[hello.len() - 1..]).unwrap();
        yard.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut yard), [&hello[..], b"<end>"].concat());
        assert_eq!(server.seen(), [hello]);
    });
}

#[test]
fn on_another_port_the_server_may_speak_first_and_never_gets_plain_http() {
    private_network(|net| {
        net.name("git.example", &[PUBLIC]);
        let server = net.server(PUBLIC, 2222, "SSH-2.0-test\r\n");
        let filter = net.filter(&[("git.example", 2222)]);
        let greeted = || {
            let (status, mut yard) = filter.ask("git.example:2222");
            assert_eq!(status, 200);
            let mut greeting = [0; 14];
            yard.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, b"SSH-2.0-test\r\n");
            assert!(filter.event().allowed);
            yard
        };
        let refused = [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"\r\npost / HTTP/1.1\r\n\r\n",
            b"PRI * HTTP/2.0\r\n\r\n",
            b"\x0cGET\t/ HTTP/1.1\r\n\r\n",
            b"PROPFIND / HTTP/1.1\r\n\r\n",
            b"query / HTTP/1.1\r\n\r\n",
            // Methods that no list knew.
            b"PURGE / HTTP/1.1\r\n\r\n",
            b"M-SEARCH * HTTP/1.1\r\n\r\n",
            // A space and a control byte in the path, as old servers take them.
            b"GET /a b HTTP/1.1\r\n\r\n",
            b"POST /a\x01 HTTP/1.1\r\n\r\n",
        ];
        for words in refused {
            // All at once, and one byte at a time.
            for step in [words.len(), 1] {
                let mut yard = greeted();
                yard.set_nodelay(true).unwrap();
                for piece in words.chunks(step) {
                    // The filter may have closed the connection by now.
                    let _ = yard.write_all(piece);
                    thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(read_rest(&mut yard), b"");
                let event = filter.event();
                assert_eq!((event.allowed, &*event.rule), (false, "plain-http"));
                assert_eq!((event.bytes, event.count), ((0, 14), 1));
            }
        }
        assert!(server.seen().iter().all(Vec::is_empty));

        // `GE` is held back, and passed on when the next byte decides.
        let mut yard = greeted();
        yard.write_all(b"GE").unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(server.seen().last().unwrap(), b"");
        yard.write_all(b"N").unwrap();
        // The yard ends its side, and still gets everything that the server has to say.
        yard.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut yard), b"GEN<end>");
        let event = filter.event();
        assert_eq!((event.rule.as_str(), event.bytes), ("closed", (3, 22)));

        // A command of Redis or Memcached begins with a word of HTTP, and is no request of HTTP.
        let mut yard = greeted();
        yard.write_all(b"GET key\r\n").unwrap();
        yard.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut yard), b"GET key\r\n<end>");
        let event = filter.event();
        assert_eq!((event.rule.as_str(), event.bytes), ("closed", (9, 28)));

        // The greeting of a SOCKS5 proxy has only control bytes, and its client waits then.
        let mut yard = greeted();
        yard.write_all(b"\x05\x01\x00").unwrap();
        let mut back = [0; 3];
        yard.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"\x05\x01\x00");
        drop(yard);
        assert_eq!(filter.event().rule, "closed");

        // A yard that only listens.
        let mut yard = greeted();
        yard.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut yard), b"<end>");
        assert_eq!(filter.event().rule, "closed");
    });
}

#[test]
fn a_slow_or_unclear_request_is_refused_and_hides_nothing_in_the_log() {
    private_network(|net| {
        let server = shop(net);
        let filter = net.filter(&[("shop.example", 443)]);
        for (request, answer, rule) in [
            (
                &b"GET / secret HTTP/1.1\r\n\r\n"[..],
                400,
                "unclear-request",
            ),
            // Too long, and the end is still missing.
            (&[b'a'; MAX_REQUEST + 1], 400, "unclear-request"),
            (b"", 408, "request-timeout"),
            (
                b"CONNECT shop.example:443 HTTP/1.1\r\n",
                408,
                "request-timeout",
            ),
        ] {
            let start = Instant::now();
            let mut yard = filter.send(request);
            assert_eq!(status(&mut yard), answer);
            assert!(start.elapsed() < REQUEST_TIME);
            let event = filter.event();
            assert_eq!((event.rule.as_str(), event.host.as_str()), (rule, ""));
        }
        // One byte after the other does not win more time.
        let start = Instant::now();
        let mut yard = filter.send(b"");
        for byte in request("shop.example:443").bytes() {
            if yard.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(filter.event().rule, "request-timeout");
        assert!(start.elapsed() > Duration::from_secs(1));
        assert_eq!(server.seen().len(), 0);
        // The filter's own limit holds whatever time it is given.
        let mut spec = spec(&[]);
        spec.request_timeout_ms = 60_000;
        let filter = Filter::start(spec);
        assert_eq!(status(&mut filter.send(b"")), 408);
    });
}

#[test]
fn only_sixteen_lookups_run_at_the_same_moment() {
    private_network(|net| {
        let names: Vec<String> = (0..20).map(|i| format!("silent-{i}.example")).collect();
        for name in &names {
            net.name(name, &[]);
        }
        let list: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 443)).collect();
        let filter = net.filter(&list);
        let _asking: Vec<_> = names
            .iter()
            .map(|name| filter.send(request(&format!("{name}:443")).as_bytes()))
            .collect();
        let lookups = || {
            let threads = fs::read_dir(format!("/proc/{}/task", filter.handle.pid())).unwrap();
            let names = threads.map(|t| fs::read_to_string(t.unwrap().path().join("comm")));
            names
                .filter(|name| matches!(name, Ok(name) if name == "filter-lookup\n"))
                .count()
        };
        until("the lookups run", || lookups() >= 16);
        thread::sleep(Duration::from_millis(300));
        assert_eq!(lookups(), 16);
    });
}

#[test]
fn when_one_address_of_a_name_is_dead_the_other_one_is_used() {
    private_network(|net| {
        // Each port is open on only one of the two, so the order of the answer does not matter.
        net.name("shop.example", &[PUBLIC, PUBLIC_2]);
        let _one = net.server(PUBLIC, 2222, "hi");
        let _other = net.server(PUBLIC_2, 2223, "hi");
        let filter = net.filter(&[("shop.example", 2222), ("shop.example", 2223)]);
        for (port, address) in [(2222, PUBLIC), (2223, PUBLIC_2)] {
            let (_, mut yard) = filter.ask(&format!("shop.example:{port}"));
            yard.read_exact(&mut [0; 2]).unwrap();
            assert_eq!(filter.event().address.as_deref(), Some(address));
            drop(yard);
            assert_eq!(filter.event().rule, "closed");
        }
    });
}

#[test]
fn a_silent_name_server_and_a_dead_server_end_with_their_reason() {
    private_network(|net| {
        net.name("silent.example", &[]);
        net.name("dead.example", &[PUBLIC]);
        let mut short = spec(&[("silent.example", 443)]);
        short.dns_timeout_ms = 300;
        Filter::start(short).refuses("silent.example:443", "lookup-timeout");
        // This name has an answer, so it gets the usual time: a busy computer can need over 300 ms.
        let filter = Filter::start(spec(&[("dead.example", 443)]));
        let (status, mut yard) = filter.ask("dead.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        let event = filter.event();
        assert_eq!((event.allowed, &*event.rule), (false, "connect-failed"));
        assert_eq!(event.address.as_deref(), Some(PUBLIC));
    });
}

#[test]
fn a_slow_name_asked_sixteen_times_does_not_stop_a_fast_name() {
    private_network(|net| {
        net.name("silent.example", &[]);
        net.name("fast.example", &[PUBLIC]);
        let _fast = net.server(PUBLIC, 2222, "ok");
        let mut spec = spec(&[("silent.example", 443), ("fast.example", 2222)]);
        // Long enough for the fast name on a busy computer, because both names share this limit.
        spec.dns_timeout_ms = 1_000;
        let filter = Filter::start(spec);
        // Sixteen concurrent requests for one silent name share one lookup place.
        let mut yards: Vec<_> = (0..16)
            .map(|_| filter.send(request("silent.example:443").as_bytes()))
            .collect();
        for yard in &mut yards {
            assert_eq!(status(yard), 403);
        }
        for _ in 0..16 {
            let event = filter.event();
            assert_eq!((event.allowed, &*event.rule), (false, "lookup-timeout"));
        }
        // Even after the timeout has passed, the stuck lookup thread still owns
        // the name, so another request for it does not take a second place.
        filter.refuses("silent.example:443", "lookup-timeout");
        let lookup_threads = fs::read_dir(format!("/proc/{}/task", filter.handle.pid()))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                fs::read_to_string(entry.path().join("comm"))
                    .is_ok_and(|comm| comm.trim() == "filter-lookup")
            })
            .count();
        assert_eq!(
            lookup_threads, 1,
            "expected exactly one stuck lookup thread, found {lookup_threads}"
        );
        // A fast name still answers at once.
        let started = Instant::now();
        let (code, mut yard) = filter.ask("fast.example:2222");
        assert_eq!(code, 200);
        let mut got = [0; 2];
        yard.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ok");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(filter.event().rule, "on-list");
        drop(yard);
        assert_eq!(filter.event().rule, "closed");
    });
}

#[test]
fn fifty_requests_for_one_good_name_all_succeed() {
    private_network(|net| {
        net.name("shop.example", &[PUBLIC]);
        let _server = net.server(PUBLIC, 2222, "ok");
        let filter = net.filter(&[("shop.example", 2222)]);
        let mut yards: Vec<_> = (0..50)
            .map(|_| filter.send(request("shop.example:2222").as_bytes()))
            .collect();
        for yard in &mut yards {
            assert_eq!(status(yard), 200);
            let mut got = [0; 2];
            yard.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"ok");
        }
        drop(yards);
        let mut rules: Vec<_> = (0..100).map(|_| filter.event().rule).collect();
        rules.sort();
        assert_eq!(rules.iter().filter(|r| r.as_str() == "on-list").count(), 50);
        assert_eq!(rules.iter().filter(|r| r.as_str() == "closed").count(), 50);
    });
}

#[test]
fn a_lookup_answer_is_not_reused_for_a_later_request() {
    private_network(|net| {
        net.name("shop.example", &[PUBLIC]);
        let _first = net.server(PUBLIC, 2222, "11");
        let _second = net.server(PUBLIC_2, 2222, "22");
        let filter = net.filter(&[("shop.example", 2222)]);

        let (code, mut yard) = filter.ask("shop.example:2222");
        assert_eq!(code, 200);
        let mut got = [0; 2];
        yard.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"11");
        assert_eq!(filter.event().address.as_deref(), Some(PUBLIC));
        drop(yard);
        assert_eq!(filter.event().rule, "closed");

        // The next request must ask the resolver again, not reuse the first answer.
        net.name("shop.example", &[PUBLIC_2]);
        let (code, mut yard) = filter.ask("shop.example:2222");
        assert_eq!(code, 200);
        yard.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"22");
        assert_eq!(filter.event().address.as_deref(), Some(PUBLIC_2));
        drop(yard);
        assert_eq!(filter.event().rule, "closed");

        net.name("shop.example", &["127.0.0.1"]);
        filter.refuses("shop.example:2222", "address-refused");
    });
}

#[test]
fn an_address_that_swallows_packets_times_out_at_connect() {
    private_network(|net| {
        const BLACKHOLE: &str = "51.15.20.32";
        // Blackhole route lives strictly inside the test's isolated `outside` namespace.
        net.outside(|| {
            let status = Command::new("ip")
                .args(["route", "add", "blackhole", &format!("{BLACKHOLE}/32")])
                .status()
                .unwrap();
            assert!(status.success());
        });
        net.name("blackhole.example", &[BLACKHOLE]);
        let filter = net.filter(&[("blackhole.example", 2222)]);
        let started = Instant::now();
        let (code, mut yard) = filter.ask("blackhole.example:2222");
        assert_eq!(code, 200);
        assert_eq!(read_rest(&mut yard), b"");
        let elapsed = started.elapsed();
        let event = filter.event();
        assert_eq!((event.allowed, &*event.rule), (false, "connect-failed"));
        assert_eq!(event.address.as_deref(), Some(BLACKHOLE));
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
            "{elapsed:?}"
        );
    });
}

#[test]
fn a_refused_client_that_stays_open_does_not_hold_its_place() {
    private_network(|net| {
        let filter = net.filter(&[]);
        let open_fds = || {
            fs::read_dir(format!("/proc/{}/fd", filter.handle.pid()))
                .unwrap()
                .count()
        };
        let base_fds = open_fds();
        let mut kept: Vec<_> = (0..4)
            .map(|_| {
                let mut yard = filter.send(request("blocked.example:443").as_bytes());
                assert_eq!(status(&mut yard), 403);
                assert_eq!(filter.event().rule, "not-on-list");
                yard
            })
            .collect();
        // Clients keep their write halves open; the filter must drop them after the 1 s drain.
        let deadline = Instant::now() + Duration::from_secs(3);
        while open_fds() > base_fds && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            open_fds() <= base_fds,
            "filter kept {} FDs open (baseline {base_fds}) while refused clients stayed open",
            open_fds()
        );
        // Keep the clients alive until after the check.
        kept.clear();
    });
}

#[test]
fn silence_ends_a_connection_only_while_its_first_bytes_are_open() {
    private_network(|net| {
        let server = shop(net);
        net.name("git.example", &[PUBLIC]);
        let git = net.server(PUBLIC, 2222, "");
        let filter = net.filter(&[("shop.example", 443), ("git.example", 2222)]);
        let (_, mut silent_tls) = filter.ask("shop.example:443");
        // The 200 comes before the filter has connected, and the event after it.
        let (_, mut half_a_word) = filter.ask("git.example:2222");
        assert_eq!(filter.event().rule, "on-list");
        half_a_word.write_all(b"G").unwrap();
        let (_, mut waiting) = filter.ask("git.example:2222");
        assert_eq!(filter.event().rule, "on-list");
        // The kernel asks the server after a minute of silence whether it is still there.
        // Field 5 is the timer: kind 2 is this question, with hundredths of a second left.
        // While an answer is still out, another timer stands there.
        let mut timers = Vec::new();
        until("both connections wait for the question", || {
            let open = fs::read_to_string("/proc/net/tcp").unwrap();
            timers = (open.lines().skip(1))
                .map(|line| line.split_whitespace().collect::<Vec<_>>())
                .filter(|field| field[2].ends_with(":08AE") && field[3] == "01")
                .map(|field| field[5].split_once(':').unwrap())
                .map(|(kind, left)| (kind.to_owned(), u32::from_str_radix(left, 16).unwrap()))
                .collect();
            timers.len() == 2 && timers.iter().all(|(kind, _)| kind == "02")
        });
        // Only the first look counts. A longer time would come below a minute by itself.
        assert!(timers.iter().all(|(_, left)| *left <= 6000), "{timers:?}");

        let start = Instant::now();
        assert_eq!(read_rest(&mut half_a_word), b"");
        assert_eq!(read_rest(&mut silent_tls), b"");
        assert!(start.elapsed() > FIRST_BYTES_TIME - Duration::from_secs(1));
        assert_eq!(server.seen().len(), 0);
        thread::sleep(Duration::from_secs(1));
        waiting.write_all(b"hello").unwrap();
        waiting.read_exact(&mut [0; 5]).unwrap();
        assert_eq!(git.seen(), [&b""[..], b"hello"]);
        drop(waiting);
        let mut rules: Vec<_> = (0..3).map(|_| filter.event().rule).collect();
        rules.sort();
        let timeout = "first-bytes-timeout";
        assert_eq!(rules, ["closed", timeout, timeout]);
    });
}

#[test]
fn a_yard_that_does_not_read_stops_only_its_own_connection() {
    private_network(|net| {
        net.name("git.example", &[PUBLIC]);
        let _git = net.server(PUBLIC, 2222, "");
        let filter = net.filter(&[("git.example", 2222)]);
        let (_, mut full) = filter.ask("git.example:2222");
        full.set_write_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        // The server sends everything back, and nobody reads it, until nothing moves.
        let block = vec![b'x'; 1 << 20];
        let blocked = (0..64).any(|_| full.write_all(&block).is_err());
        assert!(blocked);
        let (status, mut other) = filter.ask("git.example:2222");
        assert_eq!(status, 200);
        other.write_all(b"hello").unwrap();
        other.read_exact(&mut [0; 5]).unwrap();
        assert!(memory_of(&filter) < FILTER_MEMORY);
    });
}

#[test]
fn many_connections_at_the_same_moment_work() {
    private_network(|net| {
        let server = shop(net);
        let filter = net.filter(&[("shop.example", 443)]);
        let hello = client_hello(1200, 9999);
        let (yard, door) = (&filter.yard, filter.door);
        thread::scope(|scope| {
            for _ in 0..64 {
                scope.spawn(|| {
                    let (status, mut yard) = filter_ask(yard, door);
                    assert_eq!(status, 200);
                    yard.write_all(&hello).unwrap();
                    yard.shutdown(Shutdown::Write).unwrap();
                    assert_eq!(read_rest(&mut yard).len(), hello.len() + 5);
                });
            }
        });
        assert_eq!(server.seen().len(), 64);
    });
}

fn filter_ask(yard: &Yard, door: std::net::SocketAddr) -> (u16, TcpStream) {
    let mut yard = yard.connect(door).unwrap();
    yard.set_read_timeout(Some(WAIT)).unwrap();
    yard.write_all(request("shop.example:443").as_bytes())
        .unwrap();
    (status(&mut yard), yard)
}

#[test]
fn when_all_places_are_taken_the_next_connection_is_refused_with_a_reason() {
    if skip_unless_github() {
        return;
    }
    private_network(|net| {
        let _server = shop(net);
        net.name("git.example", &[PUBLIC]);
        let _git = net.server(PUBLIC, 2222, "");
        let filter = net.filter(&[("git.example", 2222)]);
        let mut open: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let (status, yard) = filter.ask("git.example:2222");
                assert_eq!((status, filter.event().allowed), (200, true));
                yard
            })
            .collect();
        // More than the buffers of a connection hold, in both directions, so that all are in use.
        for yard in &mut open {
            yard.write_all(&[b'x'; 60_000]).unwrap();
        }
        for yard in &mut open {
            yard.read_exact(&mut [0; 60_000]).unwrap();
        }
        // The limit leaves out every page of a file, such as the program and its libraries, and what
        // Linux keeps for the sockets outside the process. Growth there does not make this test red.
        assert!(memory_of(&filter) < FILTER_MEMORY, "{}", memory_of(&filter));
        for _ in 0..3 {
            assert_eq!(status(&mut filter.send(b"")), 503);
            assert_eq!(filter.event().rule, "too-many-connections");
        }
        // The open ones still work, and a place that becomes free is used again.
        let mut first = open.remove(0);
        first.write_all(b"hello").unwrap();
        first.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_rest(&mut first), b"hello<end>");
        assert_eq!(filter.event().rule, "closed");
        until("a place is free", || {
            filter.ask("git.example:2222").0 == 200
        });
    });
}

#[test]
fn a_supervisor_that_does_not_read_stops_new_connections_and_loses_no_event() {
    if skip_unless_github() {
        return;
    }
    private_network(|net| {
        net.name("git.example", &[PUBLIC]);
        let _git = net.server(PUBLIC, 2222, "");
        let (reader, writer) = std::io::pipe().unwrap();
        let mut yard = Yard::new();
        let port = yard.port();
        let door = port.local_addr().unwrap();
        let list = spec(&[("git.example", 2222)]);
        let mut handle = yard.filter(&list, port.into(), writer.into());
        handle.wait_ready().unwrap();
        let ask = |target: &str| {
            let mut yard = yard.connect(door).unwrap();
            yard.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            yard.write_all(request(target).as_bytes()).unwrap();
            let answered = yard.peek(&mut [0]).is_ok();
            (answered, yard)
        };
        let (_, mut open) = ask("git.example:2222");
        assert_eq!(status(&mut open), 200);
        let mut refused = 0;
        while ask("other.example:443").0 {
            refused += 1;
            assert!(refused < 5000, "the filter never waits for its reader");
        }
        // Full. The open connection goes on.
        open.write_all(b"still here").unwrap();
        let mut back = [0; 10];
        open.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"still here");
        drop(open);
        // Then everything is there, also the reason for the end of that connection.
        let events = read_events(reader);
        let mut all = Vec::new();
        while let Ok(event) = events.recv_timeout(Duration::from_secs(2)) {
            all.push(Event::from(event));
        }
        let count = |rule: &str| all.iter().filter(|e| e.rule == rule).count();
        assert!(count("not-on-list") >= refused);
        assert_eq!((count("on-list"), count("closed")), (1, 1));
    });
}

#[test]
fn an_ordered_stop_writes_the_end_of_every_connection() {
    private_network(|net| {
        net.name("git.example", &[PUBLIC]);
        let _git = net.server(PUBLIC, 2222, "hi");
        let mut filter = net.filter(&[("git.example", 2222)]);
        let (_, mut open) = filter.ask("git.example:2222");
        open.read_exact(&mut [0; 2]).unwrap();
        let waiting = filter.send(b"CONNECT ");
        assert!(filter.event().allowed);
        // A connection that nobody has accepted has no inode yet.
        let from = format!(":{:04X}", waiting.local_addr().unwrap().port());
        until("the filter has accepted the second one", || {
            let table = format!("/proc/{}/net/tcp", filter.yard.helper_pid());
            fs::read_to_string(table).unwrap().lines().any(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                words[2].ends_with(&from) && words[9] != "0"
            })
        });
        // Nothing shows that the filter also looks after it by now.
        thread::sleep(Duration::from_millis(500));
        filter.handle.stop().unwrap();
        assert_eq!(filter.handle.wait().unwrap().code(), Some(0));
        let mut rest = filter.rest();
        rest.sort_by_key(|e| e.port);
        let short: Vec<_> = (rest.iter())
            .map(|e| (e.port, e.allowed, e.rule.as_str(), e.bytes))
            .collect();
        assert_eq!(
            short,
            [
                (0, false, "filter-stopped", (0, 0)),
                (2222, true, "filter-stopped", (0, 2))
            ]
        );
        assert_eq!(read_rest(&mut open), b"");
    });
}

/// Not a test: the supervisor that the next tests kill. It prints the process numbers of the
/// filter (and of one in the network of the yard, and the port of its door), and waits.
#[test]
#[ignore = "not in ci.yml: the_filter_ends_when_the_supervisor_is_killed starts it"]
fn supervisor_to_be_killed() {
    let Some(mode) = std::env::var_os("SANDYARD_TEST_SUPERVISOR") else {
        return;
    };
    if mode == "waiting" {
        let handoff = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let (_reader, writer) = std::io::pipe().unwrap();
        let program = env!("CARGO_BIN_EXE_sandyard").as_ref();
        let filter = spawn_filter_program(program, &spec(&[]), handoff, writer.into()).unwrap();
        let pid = filter.pid();
        // Wait until the filter has exec'd and set PR_SET_DUMPABLE (right before PR_SET_PDEATHSIG).
        until("the filter has started", || {
            File::open(format!("/proc/{pid}/environ")).is_err()
        });
        thread::sleep(Duration::from_millis(50));
        println!("\nwaiting {pid}");
        let _ = std::io::stdout().flush();
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let filter = Filter::start(spec(&[("git.example", 2222)]));
    let (pid, port) = (filter.handle.pid(), filter.door.port());
    println!("\nfilter {pid} {} {port}", filter.yard.helper_pid());
    thread::sleep(Duration::from_secs(60));
}

#[test]
fn the_filter_ends_when_the_supervisor_is_killed_before_ready() {
    // Keep the peer end of `handoff` open in this test so killing the supervisor does not
    // close `handoff`; only PR_SET_PDEATHSIG can end the filter while it waits in `prepare()`.
    let (_helper_end, filter_end) = UnixStream::pair().unwrap();
    let mut supervisor = Killed(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("supervisor_to_be_killed")
            .env("SANDYARD_TEST_SUPERVISOR", "waiting")
            .stdin(OwnedFd::from(filter_end))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let out = std::io::BufReader::new(supervisor.0.stdout.take().unwrap());
    let line = std::io::BufRead::lines(out)
        .map(Result::unwrap)
        .find(|line| line.starts_with("waiting "))
        .unwrap();
    let pid: u32 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let ended =
        || fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| s.contains(") Z "));
    assert!(!ended(), "filter exited before supervisor was killed");

    let start = Instant::now();
    supervisor.0.kill().unwrap();
    let _ = supervisor.0.wait();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !ended() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let died = ended();
    if !died {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    }
    assert!(
        died,
        "filter {pid} stayed alive after its supervisor died while waiting for handoff"
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn the_filter_ends_when_the_supervisor_is_killed() {
    private_network(|net| {
        net.name("git.example", &[PUBLIC]);
        let _git = net.server(PUBLIC, 2222, "hi");
        let mut supervisor = Killed(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "--nocapture"])
                .arg("supervisor_to_be_killed")
                .env("SANDYARD_TEST_SUPERVISOR", "1")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let out = std::io::BufReader::new(supervisor.0.stdout.take().unwrap());
        let line = std::io::BufRead::lines(out)
            .map(Result::unwrap)
            .find(|line| line.starts_with("filter "))
            .unwrap();
        let mut words = line.split(' ').skip(1);
        let pid = words.next().unwrap().to_owned();
        let network = format!("/proc/{}/ns/net", words.next().unwrap());
        let network = File::open(network).unwrap();
        let door = words.next().unwrap().parse::<u16>().unwrap();
        let door = ([127, 0, 0, 1], door).into();
        let mut open = connect_in(&network, door).unwrap();
        open.set_read_timeout(Some(WAIT)).unwrap();
        open.write_all(request("git.example:2222").as_bytes())
            .unwrap();
        assert_eq!(status(&mut open), 200);
        open.read_exact(&mut [0; 2]).unwrap();

        let start = Instant::now();
        supervisor.0.kill().unwrap();
        assert_eq!(read_rest(&mut open), b"");
        until("the filter has ended", || {
            // This test is process 1 here, so an ended child may still have its number.
            fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| s.contains(") Z "))
        });
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(connect_in(&network, door).is_err());
    });
}

#[test]
fn the_filter_gets_only_what_it_needs() {
    private_network(|net| {
        // A variable and an open file of the supervisor that must not arrive.
        let planted = File::open(net.files.path().join("hosts")).unwrap();
        // SAFETY: clears a flag of a file that this test owns.
        unsafe {
            let fd = std::os::fd::AsRawFd::as_raw_fd(&planted);
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, 0), 0);
        }
        let sleeper = Killed(Command::new("sleep").arg("60").spawn().unwrap());
        let filter = net.filter(&[]);
        let files = |pid: u32| -> BTreeSet<String> {
            fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .map(|entry| {
                    let file = fs::read_link(entry.unwrap().path()).unwrap();
                    file.to_string_lossy().split('[').next().unwrap().to_owned()
                })
                .collect()
        };
        let secret = |pid| files(pid).iter().any(|file| file.ends_with("/hosts"));
        assert!(secret(sleeper.0.id()), "the planted file is not inherited");
        let allowed = ["/dev/null", "pipe:", "socket:", "anon_inode:"];
        for file in files(filter.handle.pid()) {
            assert!(allowed.contains(&file.as_str()), "{file}");
        }
        // Standard input, output, error, the door, the events, and five of tokio: two for
        // waiting, two for signals to itself, and its copy of the standard output.
        // The private pair to the wall helper is closed directly after "ready".
        until("only these are open", || {
            let count = fs::read_dir(format!("/proc/{}/fd", filter.handle.pid()));
            count.unwrap().count() <= 10
        });

        let variables = fs::read(format!("/proc/{}/environ", filter.handle.pid())).unwrap();
        // Only names are printed: a failing test must not show what the variables contain.
        let names: Vec<_> = (variables.split(|b| *b == 0))
            .map(|v| String::from_utf8_lossy(v.split(|b| *b == b'=').next().unwrap()))
            .collect();
        assert_eq!(names, ["HOME", "LOCALDOMAIN", "RES_OPTIONS", ""]);
        let wanted = b"HOME=/nonexistent\0LOCALDOMAIN=\0RES_OPTIONS=timeout:2 attempts:2\0";
        assert!(variables == wanted, "a value is different");
    });
}

#[test]
fn another_program_of_the_owner_cannot_look_into_the_filter() {
    // Outside of the private network, where this test has no special rights. There is no yard
    // either, but the filter closes itself before it waits for the port.
    let (_helper, end) = UnixStream::pair().unwrap();
    let (_reader, writer) = std::io::pipe().unwrap();
    let program = env!("CARGO_BIN_EXE_sandyard").as_ref();
    let filter = spawn_filter_program(program, &spec(&[]), end.into(), writer.into()).unwrap();
    let sleeper = Killed(Command::new("sleep").arg("60").spawn().unwrap());
    let look = |pid: u32| File::open(format!("/proc/{pid}/environ")).map(drop);
    look(sleeper.0.id()).unwrap();
    until("the filter is closed", || look(filter.pid()).is_err());
    let error = look(filter.pid()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn everything_but_a_listening_socket_is_refused() {
    private_network(|net| {
        let start = |fd: OwnedFd| {
            let (_reader, writer) = std::io::pipe().unwrap();
            let mut yard = Yard::new();
            let mut handle = yard.filter(&spec(&[]), fd, writer.into());
            let ready = handle.wait_ready();
            assert!(ready.is_ok() || !handle.wait().unwrap().success());
            ready.map_err(|refusal| (refusal.kind, refusal.message))
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connected = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let local = UnixListener::bind(net.files.path().join("s")).unwrap();
        let wrong: [(&str, OwnedFd); 4] = [
            ("a file", File::open("/dev/null").unwrap().into()),
            ("a connection", connected.into()),
            ("UDP", UdpSocket::bind("127.0.0.1:0").unwrap().into()),
            ("a local socket", local.into()),
        ];
        for (what, fd) in wrong {
            let reason = "The filter was not given a listening TCP socket".to_owned();
            assert_eq!(
                start(fd),
                Err((RefusalKind::DoorwayInvalid, reason)),
                "{what}"
            );
        }
        // The control: the port of a yard is accepted.
        net.filter(&[]);
    });
}

#[test]
fn without_own_addresses_the_filter_does_not_become_ready() {
    private_network(|_| {
        // The same port is accepted when the filter sees the addresses of this computer.
        let start = |empty: bool| {
            thread::spawn(move || {
                // SAFETY: gives only this thread, and the filter it starts, an empty network.
                assert!(!empty || unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0);
                let (_reader, writer) = std::io::pipe().unwrap();
                let mut yard = Yard::new();
                let port = yard.port();
                yard.filter(&spec(&[]), port.into(), writer.into())
                    .wait_ready()
                    .map_err(|refusal| refusal.kind)
            })
            .join()
            .unwrap()
        };
        assert_eq!(start(true), Err(RefusalKind::OwnAddressesUnavailable));
        assert_eq!(start(false), Ok(()));
    });
}

/// A filter that watches the rules of a yard of its own below `base`, with all its events.
struct Watched {
    handle: sandyard::filter::FilterHandle,
    door: std::net::SocketAddr,
    yard: Yard,
    events: std::sync::mpsc::Receiver<LogEvent>,
    paths: SandyardPaths,
}

impl Watched {
    fn start(base: &std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let paths = SandyardPaths::with_base(base);
        let yard_dir = paths.yards_dir.join("watched");
        sandyard::folders::ensure_private_dir(&yard_dir).unwrap();
        let project_id = "a".repeat(64);
        let identity = format!(r#"{{"project_id":"{project_id}","preset":null,"project":"/p"}}"#);
        let file = yard_dir.join("identity");
        fs::write(&file, identity).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let mut yard = Yard::new();
        let port = yard.port();
        let door = port.local_addr().unwrap();
        let mut handle = yard.filter(&spec(&[]), port.into(), writer.into());
        handle.wait_ready().unwrap();
        handle
            .watch_rules(WatchedRules {
                paths: paths.clone(),
                project_id,
                staging_dir: None,
                yard_dir,
                preset: None,
                settings: Default::default(),
                overrides: Default::default(),
            })
            .unwrap();
        Self {
            handle,
            door,
            yard,
            events: read_events(reader),
            paths,
        }
    }

    fn ask(&self, target: &str) -> (u16, TcpStream) {
        let mut yard = self.yard.connect(self.door).unwrap();
        yard.set_read_timeout(Some(WAIT)).unwrap();
        yard.write_all(request(target).as_bytes()).unwrap();
        (status(&mut yard), yard)
    }

    fn event(&self) -> LogEvent {
        self.events.recv_timeout(WAIT).expect("an event")
    }

    fn connection(&self) -> Event {
        Event::from(self.event())
    }

    fn refuses(&self, target: &str, rule: &str) {
        let (status, _) = self.ask(target);
        assert_eq!(status, 403, "{target}");
        let event = self.connection();
        assert_eq!((event.allowed, event.rule.as_str()), (false, rule));
        assert_eq!(format!("{}:{}", event.host, event.port), target);
    }

    /// The report that `host:port`, open until the run stops, has closed by a `deny` of the
    /// owner, and the end of the connections that it cut, in either order.
    fn closed(&self, host: &str, port: u16, cut: u64) {
        self.closed_for(host, port, cut, None);
    }

    /// The same with the reason that the report must have: none for a `deny` of the owner.
    fn closed_for(&self, host: &str, port: u16, cut: u64, reason: Option<ClosedReason>) {
        let mut ended = 0;
        let mut reported = false;
        while !reported || ended < cut {
            match self.event() {
                LogEvent::ServerDenied {
                    host: h,
                    port: p,
                    cut: c,
                    reason: r,
                    ..
                } => {
                    assert!(!reported, "reported twice");
                    assert_eq!((h.as_str(), p, c, r), (host, port, cut, reason));
                    reported = true;
                }
                other => {
                    let event = Event::from(other);
                    assert_eq!((event.host.as_str(), event.port), (host, port));
                    assert_eq!(event.rule, "denied");
                    ended += 1;
                }
            }
        }
    }
}

fn server_at(host: &str, port: u16) -> AllowedServer {
    AllowedServer {
        host: host.to_owned(),
        port,
    }
}

/// A folder for the rules of a watched yard, which only the test's user can change, also when it
/// runs as root. It is in the private network's own mounts and ends with it.
fn watched_base() -> std::path::PathBuf {
    let base = std::path::PathBuf::from("/mnt");
    checked(Command::new("mount").args([
        "-t",
        "tmpfs",
        "-o",
        "mode=0700,size=8m",
        "tmpfs",
        "/mnt",
    ]));
    base
}

/// A server that is open until the run stops passes every other check of the filter, as a
/// listed one does: the address, port 80, plain HTTP and TLS on port 443.
#[test]
fn a_server_open_until_stop_still_passes_every_check() {
    private_network(|net| {
        let mut filter = Watched::start(&watched_base());
        net.name("shop.example", &[PUBLIC]);
        let tls = net.server(PUBLIC, 443, "");
        let other = net.server(PUBLIC, 2222, "SSH-2.0-test\r\n");
        // The control: before the opening, the name is not on the list.
        filter.refuses("shop.example:443", "not-on-list");
        filter_open(&mut filter.handle, 443);
        filter_open(&mut filter.handle, 2222);
        let refusal = filter
            .handle
            .allow_until_stop(&server_at("shop.example", 80), Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{refusal}");
        filter.refuses("shop.example:80", "plain-http");

        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        yard.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        assert_eq!(filter.connection().rule, "not-tls");
        let (status, mut yard) = filter.ask("shop.example:2222");
        assert_eq!(status, 200);
        let mut greeting = [0; 14];
        yard.read_exact(&mut greeting).unwrap();
        assert!(filter.connection().allowed);
        yard.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(read_rest(&mut yard), b"");
        assert_eq!(filter.connection().rule, "plain-http");
        assert!(tls.seen().is_empty() && other.seen().iter().all(Vec::is_empty));

        let inside = net.servers_inside();
        for address in inside.iter().map(|(a, _)| *a).chain(SILENT_INSIDE) {
            net.name("shop.example", &[PUBLIC, address]);
            filter.refuses("shop.example:443", "address-refused");
        }
        assert!(inside.iter().all(|(_, server)| server.seen().is_empty()));
        // Without the filter, the same addresses answer.
        for (address, server) in &inside {
            let target = std::net::SocketAddr::new(address.parse().unwrap(), 443);
            drop(TcpStream::connect(target).unwrap());
            until("the server is reached", || !server.seen().is_empty());
        }
        // And a public address works.
        net.name("shop.example", &[PUBLIC]);
        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        until("the server is reached", || !tls.seen().is_empty());
        assert!(filter.connection().allowed);
    });
}

fn filter_open(handle: &mut sandyard::filter::FilterHandle, port: u16) {
    handle
        .allow_until_stop(&server_at("shop.example", port), Duration::from_secs(1))
        .unwrap();
}

/// The owner's `deny` cuts an open connection to a server open until the run stops, and so does
/// an exclusion on disk that nobody told the filter, within two seconds. Each cut is reported
/// once, and the answer to a later `deny` counts it once.
#[test]
fn a_denial_cuts_a_server_open_until_stop_and_counts_it_once() {
    private_network(|net| {
        let mut filter = Watched::start(&watched_base());
        net.name("shop.example", &[PUBLIC]);
        let tls = net.server(PUBLIC, 443, "");
        let _other = net.server(PUBLIC, 2222, "SSH-2.0-test\r\n");
        filter_open(&mut filter.handle, 2222);
        filter_open(&mut filter.handle, 443);

        let (status, mut yard) = filter.ask("shop.example:2222");
        assert_eq!(status, 200);
        let mut greeting = [0; 14];
        yard.read_exact(&mut greeting).unwrap();
        assert!(filter.connection().allowed);
        let began = Instant::now();
        let cut = filter.handle.deny_server(&server_at("shop.example", 2222));
        assert_eq!(cut.unwrap(), 1);
        assert_eq!(read_rest(&mut yard), b"");
        assert!(began.elapsed() < Duration::from_secs(2));
        filter.closed("shop.example", 2222, 1);
        filter.refuses("shop.example:2222", "not-on-list");

        // When Sandyard closes it by itself, the report says why, and is no `deny`.
        filter_open(&mut filter.handle, 2222);
        let unread = Some(ClosedReason::ExclusionsUnread);
        let cut = filter
            .handle
            .close_server(&server_at("shop.example", 2222), unread);
        assert_eq!(cut.unwrap(), 0);
        filter.closed_for("shop.example", 2222, 0, unread);
        filter.refuses("shop.example:2222", "not-on-list");

        let (status, mut yard) = filter.ask("shop.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        until("the server is reached", || !tls.seen().is_empty());
        assert!(filter.connection().allowed);
        let began = Instant::now();
        sandyard::control::run_deny_command(&filter.paths, "shop.example", true, None, None)
            .unwrap();
        let _ = read_rest(&mut yard);
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        filter.closed("shop.example", 443, 1);
        filter.refuses("shop.example:443", "not-on-list");
        // The supervisor hears of it late, twice: the cut counts once.
        let late = filter.handle.deny_server(&server_at("shop.example", 443));
        assert_eq!(late.unwrap(), 1);
        let again = filter.handle.deny_server(&server_at("shop.example", 443));
        assert_eq!(again.unwrap(), 0);
        let refusal = filter
            .handle
            .allow_until_stop(&server_at("shop.example", 443), Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(refusal.code, "denied", "{refusal}");
        filter.handle.stop().unwrap();
        for event in filter.events.iter() {
            assert!(
                !matches!(event, LogEvent::ServerDenied { .. }),
                "reported twice: {event:?}"
            );
        }
    });
}
