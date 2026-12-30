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
    // Methods of the old list, and methods that it did not know.
    for method in [
        "GET",
        "POST",
        "HEAD",
        "PUT",
        "DELETE",
        "OPTIONS",
        "PATCH",
        "TRACE",
        "CONNECT",
        "PRI",
        "PROPFIND",
        "PURGE",
        "NOTIFY",
        "M-SEARCH",
        "SUBSCRIBE",
        "LINK",
        "BIND",
        "MKCALENDAR",
        "SOURCE",
        "ACL",
    ] {
        for before in ["", "\r\n", " \t\n"] {
            for (between, target) in [(" ", "/"), (" ", "*"), ("\t", "/x"), ("  ", "/a?b=c")] {
                for method in [method.to_owned(), method.to_lowercase()] {
                    let bytes = format!("{before}{method}{between}{target}{between}HTTP/");
                    for end in 0..bytes.len() {
                        let held = verdict(8080, &bytes.as_bytes()[..end]);
                        assert_eq!(held, NeedMoreBytes, "{bytes:?} {end}");
                    }
                    assert_eq!(verdict(8080, bytes.as_bytes()), refused("plain-http"));
                    let whole = format!("{bytes}1.1\r\nHost: x\r\n\r\n");
                    assert_eq!(verdict(8080, whole.as_bytes()), refused("plain-http"));
                }
            }
        }
    }
    // A method that nobody knows is refused when its request line is there.
    for line in [
        "MADE-UP / HTTP/1.1\r\n",
        "x\t/\tHTTP/1.0\r\n",
        "FOO * HTTP/2.0\r\n",
    ] {
        assert_eq!(
            verdict(8080, line.as_bytes()),
            refused("plain-http"),
            "{line:?}"
        );
    }
    // HTTP/0.9: `GET` and a path alone on the line.
    for line in ["GET /\n", "GET /x\r\n", "get\t/x \r\n"] {
        assert_eq!(
            verdict(8080, line.as_bytes()),
            refused("plain-http"),
            "{line:?}"
        );
        let held = &line.as_bytes()[..line.len() - 1];
        assert_eq!(verdict(8080, held), NeedMoreBytes, "{line:?}");
    }
    // Servers that take spaces and control bytes in a path or a URL, as nginx before 1.21.1.
    for line in [
        "GET /a b HTTP/1.1",
        "GET /a b c d HTTP/1.1",
        "GET /a  b\t HTTP/1.1",
        "get /a HTTP b http/1.1",
        "DELETE /x y HTTP/1.1",
        "PURGE\t/x\ty\tz\tHTTP/1.0",
        "GET /a\u{1}b HTTP/1.1",
        "POST /\0 HTTP/1.1",
        "GET http://x.example/a b HTTP/1.1",
        "PROPFIND HTTPS://x.example/a b HTTP/1.1",
    ] {
        let until = line.to_uppercase().rfind("HTTP/").unwrap() + 5;
        for end in 0..until {
            let held = verdict(8080, &line.as_bytes()[..end]);
            assert_eq!(held, NeedMoreBytes, "{line:?} {end}");
        }
        assert_eq!(
            verdict(8080, &line.as_bytes()[..until]),
            refused("plain-http")
        );
        let whole = format!("\r\n{line}\r\nHost: x\r\n\r\n");
        assert_eq!(verdict(8080, whole.as_bytes()), refused("plain-http"));
    }
    // The same servers take these for HTTP/0.9.
    for line in [
        "GET /a b\n",
        "GET / HTTP 1.1\r\n",
        "GET http://x.example/a\r\n",
    ] {
        assert_eq!(
            verdict(8080, line.as_bytes()),
            refused("plain-http"),
            "{line:?}"
        );
        let held = &line.as_bytes()[..line.len() - 1];
        assert_eq!(verdict(8080, held), NeedMoreBytes, "{line:?}");
    }
    assert_eq!(verdict(8080, &[b'\n'; 64]), NeedMoreBytes);
    assert_eq!(verdict(8080, &[b'\n'; 65]), refused("plain-http"));
    // Everything else goes on at the first byte that decides: other protocols, also those that
    // begin with a word of HTTP.
    for other in [
        &b"SSH-2.0-x\r\n"[..],
        b"GE\0",
        b"PING\r\n",
        b"GET\0",
        b"GET\n",
        b"GET key\r\n",       // Redis and Memcached
        b"get some-key\r\n",  // Memcached
        b"SET key value\r\n", // Redis
        b"POST office\r\n",
        b"GET key other",
        b"MOVE /key 1\r\n",      // Redis, whose keys can begin so
        b"COPY /key /other\r\n", // Redis
        b"GET key:/a b HTTP/1.1\r\n",
        b"INFO /a \"GET / HTTP/1.1\"\r\n",     // a line of a log
        b"0032git-upload-pack /project.git\0", // Git's own protocol, which then waits
        b"AMQP\0\0\x09\x01",
        b"\0",
        b"\x05\x01\x00", // the greeting of a SOCKS5 proxy
        b"\x16\x03\x01",
        b"PRIVMSG #x :hi\r\n",
        // Words that are no method of HTTP, and their program waits for the server.
        b"hello",
        b"still here",
        b"MADE-UP /",
        &[b'x'; 4096],
    ] {
        assert_eq!(verdict(2222, other), Allow, "{other:?}");
    }
    // Port 80 is refused whatever comes.
    assert_eq!(verdict(80, &client_hello(8, 999)), refused("plain-http"));
    const { assert!(MAX_HELD >= 16 * 1024) };
}

#[test]
fn every_byte_before_in_and_after_a_request_line_is_decided() {
    let of_a_method = |b: u8| b.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(b as char);
    let skipped = |b: u8| b"\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0".contains(&b);
    let between = |b: u8| b != b'\n' && skipped(b);
    let refused = refused("plain-http");
    for method in ["GET", "PURGE", "get"] {
        for byte in 0..=u8::MAX {
            let before = [&[byte], method.as_bytes(), b" / HTTP/1.1\r\n"].concat();
            let wanted = if skipped(byte) || of_a_method(byte) {
                &refused
            } else {
                &Allow
            };
            assert_eq!(verdict(8080, &before), *wanted, "{byte:#x} {method}");

            let after = [method.as_bytes(), &[byte], b"/ HTTP/1.1\r\n"].concat();
            let wanted = if between(byte) { &refused } else { &Allow };
            assert_eq!(verdict(8080, &after), *wanted, "{method} {byte:#x}");

            // In the target: a line feed ends the line (HTTP/0.9 for `GET`), and with every other
            // byte some server takes it.
            let inside = [method.as_bytes(), b" /", &[byte], b" HTTP/1.1\r\n"].concat();
            let request = byte != b'\n' || method.eq_ignore_ascii_case("GET");
            let wanted = if request { &refused } else { &Allow };
            assert_eq!(verdict(8080, &inside), *wanted, "{method} /{byte:#x}");
        }
    }
}

/// Whether 0.5 refused these first bytes on a port other than 443 and 80: its check, word for word.
/// It looked only at the first word.
fn refused_by_0_5(bytes: &[u8]) -> bool {
    const HTTP_WORDS: [&str; 20] = [
        "GET",
        "POST",
        "HEAD",
        "PUT",
        "DELETE",
        "OPTIONS",
        "PATCH",
        "TRACE",
        "CONNECT",
        "PRI",
        "COPY",
        "LOCK",
        "MKCOL",
        "MOVE",
        "PROPFIND",
        "PROPPATCH",
        "QUERY",
        "REPORT",
        "SEARCH",
        "UNLOCK",
    ];
    let blank = |b: &&u8| matches!(b, 0x09..=0x0d | 0x1c..=0x20 | 0x85 | 0xa0);
    let of_a_word = |b: &&u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    let blanks = bytes.iter().take_while(blank).count();
    let rest = &bytes[blanks..];
    let size = rest.iter().take_while(of_a_word).count();
    let (word, ended) = (&rest[..size], size < rest.len());
    let http = HTTP_WORDS
        .iter()
        .any(|http| http.as_bytes().eq_ignore_ascii_case(word));
    blanks > 64 || (http && ended)
}

/// Why a line that 0.5 refused may go on now. Nothing else may.
fn left_since_0_5(line: &[u8]) -> Option<&'static str> {
    let line = line.trim_ascii_start();
    let end = line.iter().position(|b| *b == b'\n').unwrap_or(line.len());
    let line = &line[..end];
    let method = line.iter().take_while(|b| b.is_ascii_alphabetic()).count();
    let is_blank = |b: &u8| matches!(b, 9 | 11..=13 | 28..=32 | 0x85 | 0xa0);
    let target = &line[method..];
    if !target.first().is_some_and(is_blank) {
        return Some("no blank after the word");
    }
    let start = target.iter().take_while(|b| is_blank(b)).count();
    let target = &target[start..];
    // RFC 3986, 3.1: a letter, and then letters, digits, `+`, `-` and `.`.
    let scheme = target
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
        .count();
    let url =
        target.first().is_some_and(u8::is_ascii_alphabetic) && target[scheme..].starts_with(b"://");
    // The ordinary form is a request with every target.
    let mut words = target.split(is_blank).filter(|word| !word.is_empty());
    let whole = words
        .next()
        .is_some_and(|word| !word.iter().any(u8::is_ascii_control));
    let version = |word: &[u8]| word.len() >= 5 && word[..5].eq_ignore_ascii_case(b"HTTP/");
    if whole && words.next().is_some_and(version) {
        return None;
    }
    if !target.starts_with(b"/") && !url {
        return Some("neither a path nor a URL behind the word");
    }
    let version = target
        .windows(6)
        .any(|w| is_blank(&w[0]) && w[1..].eq_ignore_ascii_case(b"HTTP/"));
    let get = line[..method].eq_ignore_ascii_case(b"GET");
    (!version && !get).then_some("a path, no `HTTP/`, and another word than `GET`")
}

/// No line of plain HTTP that 0.5 refused may go on. 0.5 refused each line with one of its words,
/// also `GET key` of Redis, so some lines go on on purpose: [`left_since_0_5`] names them all.
#[test]
fn no_line_that_0_5_refused_goes_on_but_those_that_are_no_request() {
    let words = [
        "GET", "get", "POST", "Delete", "COPY", "PRI", "CONNECT", "SEARCH",
    ];
    let blanks = [" ", "  ", "\t", "\r", "\x1c", "\n", "", "\0", ":"];
    let targets: [&[u8]; 16] = [
        b"/",
        b"/a",
        b"*",
        b"key",
        b"a:1",
        b"http://h/a",
        b"HTTPS://h",
        b"a1+-.b://h",
        b"1a://h",
        b"http:/a",
        b"://a",
        b"/\x01",
        b"/\0b",
        b"/\xc3\xa0",
        b"HTTP/",
        b"",
    ];
    let ends = [
        "HTTP/1.1",
        "http/1.0",
        "HTTP/",
        "HTTP 1.1",
        "b",
        "b HTTP/1.1",
        "b c  HTTP/1.1",
        "b\tHTTP/1.1",
        "\u{1} HTTP/1.1",
        "/b",
        "HTTP",
        "xHTTP/1.1",
        "",
    ];
    let mut left = std::collections::BTreeMap::new();
    let (mut lines, mut refused_before) = (0, 0);
    for before in ["", "\r\n", " \t"] {
        for word in words {
            for first in blanks {
                for target in targets {
                    for second in blanks {
                        for end in ends {
                            let line = [before, word, first].concat();
                            let end = [second, end, "\r\n"].concat();
                            let line = [line.as_bytes(), target, end.as_bytes()].concat();
                            lines += 1;
                            // Whatever the pieces are in which it comes.
                            let now = (1..=line.len())
                                .map(|end| verdict(8080, &line[..end]))
                                .find(|verdict| *verdict != NeedMoreBytes);
                            if !refused_by_0_5(&line) {
                                continue;
                            }
                            refused_before += 1;
                            if now == Some(refused("plain-http")) {
                                continue;
                            }
                            let why = left_since_0_5(&line);
                            let shown = String::from_utf8_lossy(&line);
                            let why = why.unwrap_or_else(|| panic!("{shown:?} goes on: {now:?}"));
                            *left.entry(why).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }
    println!("{lines} lines, {refused_before} refused by 0.5, of these go on: {left:#?}");
    assert!(refused_before > 100_000);
    // Each of the reasons is met, so none is there for nothing.
    assert_eq!(left.len(), 3, "{left:?}");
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
