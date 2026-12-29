//! What the filter reads: the request, and the first bytes of a connection. The last tests
//! put the real nono in front.

#[path = "rules/address_like_names.rs"]
mod address_like_names;
mod helpers;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use address_like_names::ADDRESS_LIKE_NAMES;
use helpers::servers::*;
use sandyard::filter::{MAX_HELD, MAX_REQUEST, check_first_bytes, inspect_connect_request};
use sandyard::nono::NONO_BINARY_SHA256;
use sandyard::types::FirstBytesVerdict::{self, Allow, NeedMoreBytes, Refuse};

fn code(raw: &[u8]) -> String {
    match inspect_connect_request(raw) {
        Ok((host, port)) => format!("{host}:{port}"),
        Err(refusal) => refusal.code,
    }
}

#[test]
fn the_one_form_of_a_request_is_accepted() {
    for (target, read) in [
        ("shop.example:443", "shop.example:443"),
        ("Shop.EXAMPLE.:2222", "shop.example:2222"),
        ("xn--bcher-kva.example:65535", "xn--bcher-kva.example:65535"),
        ("a.example:1", "a.example:1"),
        // The list refuses this port, so that the log can show the name.
        ("shop.example:80", "shop.example:80"),
    ] {
        assert_eq!(code(request(target).as_bytes()), read);
    }
}

#[test]
fn every_request_that_two_programs_could_read_differently_is_refused() {
    let good = request("a.example:443");
    assert_eq!(code(good.as_bytes()), "a.example:443");
    let unclear: &[&str] = &[
        "",
        "\r\n\r\n",
        // Other methods, versions and spellings.
        "GET http://a.example:443/ HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "connect a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.0\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 http/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nhost: a.example:443\r\n\r\n",
        // Spaces, tabs and lines before, between and after.
        "\r\nCONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        " CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT  a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT\ta.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443\tHTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1 \r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 b.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost : a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost:a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443 \r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n b.example:443\r\n\r\n",
        // Bare line breaks.
        "CONNECT a.example:443 HTTP/1.1\nHost: a.example:443\n\n",
        "CONNECT a.example:443 HTTP/1.1\rHost: a.example:443\r\r",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\n\r\n",
        "CONNECT a.example:443\nX: HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        // Zero bytes and characters that do not belong in a name.
        "CONNECT a.example\0:443 HTTP/1.1\r\nHost: a.example\0:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n\0",
        "CONNECT b@a.example:443 HTTP/1.1\r\nHost: b@a.example:443\r\n\r\n",
        "CONNECT a.example/x:443 HTTP/1.1\r\nHost: a.example/x:443\r\n\r\n",
        "CONNECT http://a.example:443 HTTP/1.1\r\nHost: http://a.example:443\r\n\r\n",
        "CONNECT a%2eexample:443 HTTP/1.1\r\nHost: a%2eexample:443\r\n\r\n",
        "CONNECT a_b.example:443 HTTP/1.1\r\nHost: a_b.example:443\r\n\r\n",
        "CONNECT *.example:443 HTTP/1.1\r\nHost: *.example:443\r\n\r\n",
        "CONNECT \u{430}.example:443 HTTP/1.1\r\nHost: \u{430}.example:443\r\n\r\n",
        "CONNECT a\u{3002}example:443 HTTP/1.1\r\nHost: a\u{3002}example:443\r\n\r\n",
        "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
        "CONNECT ::1:443 HTTP/1.1\r\nHost: ::1:443\r\n\r\n",
        "CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n",
        // `Host` is missing, double, or differs from the first line.
        "CONNECT a.example:443 HTTP/1.1\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nHost: a.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nHost: b.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: b.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: A.example:443\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:22\r\n\r\n",
        // Another line, a body, and a second request.
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nX: y\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nContent-Length: 1\r\n\r\nx",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nTransfer-Encoding: chunked\r\n\r\n",
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\nx",
        // Not complete.
        "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n",
    ];
    for raw in unclear {
        assert_eq!(code(raw.as_bytes()), "unclear-request", "{raw:?}");
    }
    for port in [
        "", "0", "+443", "0443", "65536", "443a", "-1", "443:443", "0x1bb",
    ] {
        let raw = request(&format!("a.example:{port}"));
        assert_eq!(code(raw.as_bytes()), "unclear-request", "{raw:?}");
    }
    // A second request, bytes that are no text, and one that is too long.
    assert_eq!(code(good.repeat(2).as_bytes()), "unclear-request");
    assert_eq!(
        code(b"CONNECT \xff.example:443 HTTP/1.1\r\n\r\n"),
        "unclear-request"
    );
    // Each of its two lines alone would fit.
    let long = request(&format!("{}:443", "a".repeat(MAX_REQUEST / 2)));
    assert_eq!(code(long.as_bytes()), "unclear-request");
}

#[test]
fn a_name_that_is_no_name_or_means_an_address_is_refused() {
    let long = format!("{}.example", "a.".repeat(130));
    let broken = [
        "a..example",
        ".a.example",
        "-a.example",
        "a-.example",
        ".",
        "dev",
        "localhost",
        &long,
    ];
    for name in ADDRESS_LIKE_NAMES.iter().copied().chain(broken) {
        let raw = request(&format!("{name}:443"));
        assert_eq!(code(raw.as_bytes()), "bad-name", "{name}");
    }
}

fn verdict(port: u16, bytes: &[u8]) -> FirstBytesVerdict {
    check_first_bytes(port, bytes).unwrap()
}

fn refused(reason: &str) -> FirstBytesVerdict {
    Refuse {
        reason: reason.to_owned(),
    }
}

#[test]
fn a_client_hello_is_accepted_whole_and_not_one_byte_earlier() {
    // Small, with the large keys of a modern browser, and cut into records of every size.
    for (size, record) in [
        (0, 999),
        (8, 999),
        (1216, 9999),
        (1216, 500),
        (40, 1),
        (9000, 4096),
    ] {
        let hello = client_hello(size, record);
        for end in 0..hello.len() {
            assert_eq!(
                verdict(443, &hello[..end]),
                NeedMoreBytes,
                "{size} {record} {end}"
            );
        }
        assert_eq!(verdict(443, &hello), Allow, "{size} {record}");
        // The next record belongs to the connection already.
        assert_eq!(verdict(443, &[&hello[..], b"\x14\x03\x03"].concat()), Allow);
    }
}

#[test]
fn everything_else_on_port_443_is_refused_at_its_first_wrong_byte() {
    for wrong in [
        &b"G"[..],
        b"GET / HTTP/1.1\r\n\r\n",
        b"\x80\x2e\x01\x03\x01", // the old form of SSL 2
        b"\x17\x03\x03",         // data, not a handshake
        b"\x16\x02",
        b"\x16\x03\x00",
        b"\x16\x03\x04",
        b"\x16\x03\x01\x00\x00",
        b"\x16\x03\x01\x40\x01",
        b"\x16\x03\x01\x00\x10\x02",             // the server's hello
        b"\x16\x03\x01\x00\x10\x01\x01\x00\x00", // longer than anything held back
    ] {
        assert_eq!(verdict(443, wrong), refused("not-tls"), "{wrong:?}");
    }
    // A ClientHello with one wrong length or value inside.
    let good = client_hello(8, 999);
    for (at, what) in [
        (4, "length of the record"),
        (8, "length of the message"),
        (9, "version"),
        (43, "length of the session"),
        (49, "length of the ciphers"),
        (55, "compression"),
        (57, "length of all extensions"),
        (61, "length of one extension"),
    ] {
        for change in [1, u8::MAX] {
            let mut bad = good.clone();
            bad[at] = bad[at].wrapping_add(change);
            assert_ne!(verdict(443, &bad), Allow, "{what}");
        }
    }
    // One byte too many inside, with lengths that include it.
    let mut longer = good.clone();
    longer[4] += 1;
    longer[8] += 1;
    longer.push(0);
    assert_eq!(verdict(443, &longer), refused("not-tls"));
    // Plain HTTP behind the beginning of TLS.
    let mut mixed = b"\x16\x03\x01\x00\x20\x01\x00\x00\x1c".to_vec();
    mixed.extend(b"GET / HTTP/1.1\r\nHost: a.example");
    assert_eq!(verdict(443, &mixed[..37]), refused("not-tls"));
}

#[test]
fn plain_http_on_another_port_is_held_back_and_refused() {
    for word in [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ",
        "PRI ",
    ] {
        for before in ["", "\r\n", " \t\n"] {
            for word in [word.to_owned(), word.to_lowercase()] {
                let bytes = format!("{before}{word}");
                for end in 0..bytes.len() {
                    let held = verdict(8080, &bytes.as_bytes()[..end]);
                    assert_eq!(held, NeedMoreBytes, "{bytes:?} {end}");
                }
                assert_eq!(verdict(8080, bytes.as_bytes()), refused("plain-http"));
            }
        }
    }
    assert_eq!(verdict(8080, &[b'\n'; 64]), NeedMoreBytes);
    assert_eq!(verdict(8080, &[b'\n'; 65]), refused("plain-http"));
    // Everything else goes on at the first byte that decides.
    for other in [
        &b"SSH-2.0-x"[..],
        b"GE\0",
        b"PING",
        b"GETX",
        b"\0",
        b"\x05\x01\x00", // the greeting of a SOCKS5 proxy
        b"\x16\x03\x01",
        b"PRIVMSG x",
    ] {
        assert_eq!(verdict(2222, other), Allow, "{other:?}");
    }
    // Port 80 is refused whatever comes.
    assert_eq!(verdict(80, &client_hello(8, 999)), refused("plain-http"));
    const { assert!(MAX_HELD >= 16 * 1024) };
}

#[test]
fn every_byte_before_and_after_a_word_of_http_is_decided() {
    let of_a_word = |b: u8| b.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(b as char);
    let skipped = |b: u8| b"\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0".contains(&b);
    for word in [
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT", "PRI",
        "get",
    ] {
        for byte in 0..=u8::MAX {
            let after = [word.as_bytes(), &[byte]].concat();
            let before = [&[byte], word.as_bytes(), b" "].concat();
            let refused = refused("plain-http");
            let wanted = if of_a_word(byte) { &Allow } else { &refused };
            assert_eq!(verdict(8080, &after), *wanted, "{word} {byte:#x}");
            let wanted = if skipped(byte) { &refused } else { &Allow };
            assert_eq!(verdict(8080, &before), *wanted, "{byte:#x} {word}");
        }
    }
}

// ---------------------------------------------------------------------------
// With nono in front
// ---------------------------------------------------------------------------

/// The nono that the product pins, in `target/nono/nono`. The test does not download it.
/// The filter accepts only the request that this nono sends, so a newer one must pass here.
fn nono() -> PathBuf {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("../nono/nono");
    let sum = checked(Command::new("sha256sum").arg(&file));
    assert!(
        sum.starts_with(NONO_BINARY_SHA256.as_bytes()),
        "another nono"
    );
    file
}

/// Runs a command inside nono, which allows `names` itself and hands them to the filter.
fn in_nono(net: &Network, filter: &Filter, names: &[&str], command: &[&str]) -> Output {
    let base = net.files.path();
    for folder in ["home", "state", "work"] {
        std::fs::create_dir_all(base.join(folder)).unwrap();
    }
    let profile = serde_json::json!({
        "meta": {"name": "b05", "version": "1.0.0"},
        "workdir": {"access": "readwrite"},
        "filesystem": {"read": ["/usr", base.join("ca.pem")]},
        "network": {"allow_domain": names},
        // No mounts, as in a real yard. With them, nono ends the command when the host removes a folder
        // that it covers, and systemd removes /run/user/UID 10 seconds after the last logout.
        "linux": {"isolate": {
            "network": true, "ipc": true, "uts": true, "mounts": false, "loopback": true
        }}
    });
    let file = base.join("profile.json");
    std::fs::write(&file, profile.to_string()).unwrap();
    let mut run = Command::new(nono());
    if let Ok(user) = std::env::var("SUDO_UID") {
        // On GitHub this test has administrator rights, and nono must not have them.
        checked(Command::new("chown").args(["-R", &user]).arg(base));
        run = Command::new("setpriv");
        run.args(["--reuid", &user, "--regid", &user, "--clear-groups", "--"]);
        run.arg(nono());
    }
    run.args(["run", "--profile"])
        .arg(file)
        .args([
            "--allow-cwd",
            "--no-rollback-prompt",
            "--suppress-save-prompt",
            "/",
        ])
        .args(["--upstream-proxy", &filter.door.to_string(), "--"])
        .args(command)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base.join("home"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("USER", "yard")
        .env("TMPDIR", "/tmp")
        .current_dir(base.join("work"));
    // nono has no way out but the filter, as in a real yard.
    net.in_yard(move || run.output().unwrap())
}

#[test]
#[ignore = "needs nono 0.83.0 in target/nono, see \"Run the filter behind nono\" in ci.yml"]
fn behind_nono_only_a_listed_name_with_tls_gets_out() {
    private_network(|net| {
        for name in ["shop.example", "other.example"] {
            net.name(name, &[PUBLIC]);
        }
        let inside = net.servers_inside();
        let plain = net.server(PUBLIC, 80, "");
        let git = net.server(PUBLIC, 2222, "");
        let (ca, key) = certificate(net.files.path(), "shop.example");
        let mut tls = Command::new("openssl");
        tls.args(["s_server", "-www", "-accept", "51.15.20.30:443", "-cert"]);
        tls.arg(key);
        let _tls = net.program_outside(tls, PUBLIC, 443);
        let list = [
            ("shop.example", 443),
            ("shop.example", 80),
            ("shop.example", 2222),
            ("inside.example", 443),
        ];
        let filter = Filter::of(net.yard(), spec(&list));
        let names = ["shop.example", "other.example", "inside.example"];
        let curl = |url: &str| {
            let ca = ca.to_str().unwrap();
            let command = ["curl", "-sS", "--max-time", "10", "--cacert", ca, url];
            in_nono(net, &filter, &names, &command)
        };
        let show = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();

        let page = curl("https://shop.example/");
        assert!(page.status.success(), "{}", show(&page));
        assert!(String::from_utf8_lossy(&page.stdout).contains("Cipher"));
        assert_eq!(filter.event().rule, "on-list");
        assert_eq!(filter.event().rule, "closed");

        let mut capture = net.capture();
        for (url, rule) in [
            ("https://other.example/", "not-on-list"),
            ("http://shop.example/secret", "plain-http"),
            ("http://shop.example:443/secret", "not-tls"),
        ] {
            let out = curl(url);
            let event = filter.event();
            assert_eq!((event.allowed, &*event.rule), (false, rule), "{url}");
            assert!(!out.status.success() || out.stdout.is_empty(), "{url}");
            if rule == "not-on-list" {
                assert_eq!(capture.seen(b"other"), 0);
            }
        }
        for address in inside.iter().map(|(a, _)| *a).chain(SILENT_INSIDE) {
            net.name("inside.example", &[address]);
            let out = curl("https://inside.example/");
            assert_eq!(filter.event().rule, "address-refused", "{address}");
            assert!(!out.status.success(), "{address}");
        }
        assert!(inside.iter().all(|(_, server)| server.seen().is_empty()));
        // A direct lookup in the yard finds nothing, and nobody hears of it.
        let mut lookup = net.capture();
        let out = in_nono(net, &filter, &names, &["getent", "hosts", "shop.example"]);
        assert_eq!(out.status.code(), Some(2), "{}", show(&out));
        assert_eq!(lookup.seen(b"shop"), 0);
        // The same lookup outside the yard is answered and seen.
        checked(Command::new("getent").args(["hosts", "shop.example"]));
        assert!(lookup.seen(b"shop") > 0);
        // On another port the filter connects first, and the server gets no byte.
        curl("http://shop.example:2222/secret");
        assert_eq!(filter.event().rule, "on-list");
        assert_eq!(filter.event().rule, "plain-http");
        until("the server is reached", || git.seen().len() == 1);
        assert_eq!(git.seen(), [b""]);
        assert_eq!(plain.seen().len(), 0);
        assert_eq!(capture.seen(b"secret"), 0);
    });
}
