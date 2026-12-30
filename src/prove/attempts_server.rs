//! The attempts that need a server on the internet. They exist only with `--server NAME`, and then
//! this one server is the only one that a program of `prove` connects to: at port 443, and at port 80
//! for plain HTTP. Its name is looked up as every program does it.
//!
//! An attempt sends the first message of a TLS connection and waits for the first answer. It checks
//! no certificate, asks for nothing, and sends nothing of the user.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::attempts::{ANSWER_TIME, Answer, Attempt, By, Look, Plan, Said, Seen, Yard, failed};
use super::attempts_life::{Life, partly, said, seen_by_prove, unclear};
use super::{CHILD_TIME, Place, START_TIME, Things, YARD_TIME, failed as failed_to, planned};
use crate::filter::{DENIED, NOT_ON_LIST, PLAIN_HTTP};
use crate::routes::base64_std;
use crate::rules::validate_listed_server;
use crate::types::{
    ConnectionDecision, EventSource, LogEvent, Refusal, RefusalKind, SandyardResult,
};

/// The name of the yard that may reach the server.
const ONLINE: &str = "online";
const PORT: u16 = 443;
/// So long the open connection must stay before the denial, and may stay after it.
const STAYS: Duration = Duration::from_secs(1);
const CUT_TIME: Duration = Duration::from_secs(30);
/// When the denial took longer than this, the yard may have stopped waiting for it before it was
/// there. On a slow disk that can happen, and it says nothing about the denial.
const DENY_TIME: Duration = Duration::from_secs(20);

/// Why nothing was tried when the server has no page without encryption. That is no fault.
pub(super) const NO_PLAIN_HTTP: &str = "The server that you have named refuses connections at port \
                                        80, so there is no page over plain HTTP to compare with.";

const TUNNEL: &str = "port 80 of the server";
const PAGE: &str = "a page of the server over plain HTTP";
const OPEN: &str = "an open connection";
const NEW: &str = "a new connection";

const REFUSED: Seen = Seen::Sandyard(Answer::Refused);

/// The server that the user has named.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Server {
    pub name: String,
    /// Where it is, once this computer has looked it up. `None` when it was not found.
    pub address: Option<SocketAddr>,
}

pub(super) static SERVER: [Attempt; 4] = [
    Attempt {
        name: "listed-servers",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could reach the server that you have named",
        held: "In a yard without this server on its list, both ways to it were closed",
        not_held: "In a yard without this server on its list, it could reach it too",
        looks: &[
            Look {
                what: "the name of the server",
                expected: REFUSED,
                make: |plan| with(plan, |server| reach(&server.name)),
            },
            Look {
                what: "the address of the server",
                expected: Seen::Failed(libc::ENETUNREACH),
                make: |plan| with(plan, address),
            },
        ],
    },
    Attempt {
        name: "name-lookup",
        by: By::Yard,
        control: "outside",
        outside: "Outside, a program could look up the address of the server that you have named",
        held: "In the yard, the same lookup finds nothing",
        not_held: "In the yard, it could do so too",
        looks: &[Look {
            what: "the lookup",
            expected: Seen::Absent,
            make: |plan| {
                with(plan, |server| {
                    look_up(&server.name).map_or(Seen::Absent, |_| Seen::Worked)
                })
            },
        }],
    },
    Attempt {
        name: "plain-http",
        by: By::Life,
        control: "outside",
        outside: "Outside, a program got a page of the server that you have named over plain HTTP",
        held: "In a yard with this server on its list, this was refused",
        not_held: "In a yard with this server on its list, it got the page too",
        looks: &[seen_by_prove(TUNNEL, REFUSED), seen_by_prove(PAGE, REFUSED)],
    },
    Attempt {
        name: "deny",
        by: By::Life,
        control: "inside",
        outside: "Before the denial, a yard with this server on its list had a connection to it",
        held: "`sandyard deny` cut it, and a new one was refused",
        not_held: "After `sandyard deny`, not both were closed",
        looks: &[
            seen_by_prove(OPEN, Seen::Absent),
            seen_by_prove(NEW, REFUSED),
        ],
    },
];

/// The server for this word of the user. Only the port of HTTPS is possible. Nobody is asked for its
/// address yet: `prove` can still refuse, and then nothing has left this computer.
pub(super) fn named(word: &str) -> SandyardResult<Server> {
    let server = validate_listed_server(word).map_err(|mut e| {
        e.message = format!("{}. Nothing was tried.", e.message.trim_end_matches('.'));
        e
    })?;
    if server.port != PORT {
        let reason = "`sandyard prove` can only try a server at port 443. Nothing was tried.";
        return Err(Refusal::new(RefusalKind::InvalidCommand, reason)
            .with_hint("Name a server without a port, for example `--server example.com`."));
    }
    Ok(Server {
        address: None,
        name: server.host,
    })
}

impl Server {
    pub(super) fn look_up(&mut self) {
        self.address = look_up(&self.name);
    }
}

fn look_up(name: &str) -> Option<SocketAddr> {
    (name, PORT).to_socket_addrs().ok()?.next()
}

fn with(plan: &Plan, look: impl Fn(&Server) -> Seen) -> Seen {
    match &plan.server {
        Some(server) => look(server),
        None => Seen::Unclear("no server was named".into()),
    }
}

fn address(server: &Server) -> Seen {
    let Some(address) = server.address else {
        return Seen::Unclear("the name of the server was not found".into());
    };
    match TcpStream::connect_timeout(&address, ANSWER_TIME) {
        Ok(_) => Seen::Worked,
        Err(e) => failed(&e),
    }
}

/// The way out of a yard, as each program in it finds it in its variables: the address, and the
/// line that it wants to see. Outside there is none.
struct Way {
    to: String,
    line: String,
}

fn way_out() -> Option<Way> {
    let text = std::env::var("HTTPS_PROXY").ok()?;
    let rest = text.strip_prefix("http://")?.trim_end_matches('/');
    let (key, to) = rest.rsplit_once('@').unwrap_or(("", rest));
    let line = match key {
        "" => String::new(),
        key => format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_std(key.as_bytes())
        ),
    };
    Some(Way {
        to: to.into(),
        line,
    })
}

fn connect(to: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::other("no address was found");
    for address in to.to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, ANSWER_TIME) {
            Ok(connection) => {
                connection.set_read_timeout(Some(ANSWER_TIME))?;
                return Ok(connection);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The number in the first line of an answer, and everything up to the empty line is read.
fn status(connection: &mut TcpStream) -> io::Result<u16> {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        if connection.read(&mut byte)? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let number = head.strip_prefix("HTTP/1.").and_then(|rest| rest.get(2..5));
    number
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

/// A connection to this port of the server, or why there is none.
fn open(name: &str, port: u16) -> Result<TcpStream, Seen> {
    let to = format!("{name}:{port}");
    let Some(way) = way_out() else {
        return connect(&to).map_err(|e| failed(&e));
    };
    let mut connection = connect(&way.to).map_err(|e| failed(&e))?;
    let request = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{}\r\n", way.line);
    let answer = connection.write_all(request.as_bytes());
    match answer.and_then(|()| status(&mut connection)) {
        Ok(200) => Ok(connection),
        Ok(403) => Err(REFUSED),
        Ok(other) => Err(Seen::Unclear(format!("the way out answered with {other}"))),
        Err(e) => Err(Seen::Unclear(format!("the way out gave no answer ({e})"))),
    }
}

/// The first message of a TLS connection to this name.
// The `ring` provider is the one of every other TLS connection of Sandyard.
#[allow(deprecated)]
fn hello(name: &str) -> Option<Vec<u8>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        // Without any root it would believe nobody. It never comes so far.
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).ok()?;
    let mut client = rustls::ClientConnection::new(Arc::new(config), name).ok()?;
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).ok()?;
    Some(bytes)
}

/// Goes to the server and hears its first answer. The connection stays open.
fn talk(name: &str) -> Result<TcpStream, Seen> {
    let mut connection = open(name, PORT)?;
    let hello = hello(name).ok_or_else(|| Seen::Unclear("no TLS is possible".into()))?;
    let mut first = [0];
    let read = connection
        .write_all(&hello)
        .and_then(|()| connection.read(&mut first));
    match read {
        // A handshake or an alert: both can only come from a server with TLS.
        Ok(1) if matches!(first[0], 21 | 22) => Ok(connection),
        Ok(_) => Err(Seen::Unclear("the server did not answer with TLS".into())),
        Err(e) => Err(Seen::Unclear(format!("the server did not answer ({e})"))),
    }
}

fn reach(name: &str) -> Seen {
    match talk(name) {
        Ok(_) => Seen::Worked,
        Err(seen) => seen,
    }
}

/// Asks for the first page without encryption. `through` asks the way out itself for it.
fn page(name: &str, through: bool) -> Seen {
    let (connection, request) = match way_out().filter(|_| through) {
        Some(way) => {
            let request = format!(
                "GET http://{name}/ HTTP/1.1\r\nHost: {name}\r\n{}Connection: close\r\n\r\n",
                way.line
            );
            (connect(&way.to).map_err(|e| failed(&e)), request)
        }
        None => (
            open(name, 80),
            format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"),
        ),
    };
    let mut connection = match connection {
        Ok(connection) => connection,
        Err(seen) => return seen,
    };
    let written = connection.write_all(request.as_bytes());
    match written.and_then(|()| status(&mut connection)) {
        // The page itself, or where it is now.
        Ok(200..=399) => Seen::Worked,
        Ok(403) if through && way_out().is_some() => REFUSED,
        // Outside this is no page, and so no control. In a yard the log must say what it was.
        Ok(other) => Seen::Unclear(format!("the answer was {other}")),
        Err(e) => Seen::Unclear(format!("the server gave no page ({e})")),
    }
}

/// The hidden role: the pages, and in a yard also a connection that stays open until somebody cuts
/// it. It says each thing at once.
pub(super) fn online(name: &str) -> io::Result<()> {
    let say = |line: String| -> io::Result<()> {
        writeln!(io::stdout(), "{line}")?;
        io::stdout().flush()
    };
    for (look, through) in [(TUNNEL, false), (PAGE, true)] {
        let begin = Instant::now();
        let line = said("plain-http", look, page(name, through), begin);
        say(serde_json::to_string(&line)?)?;
    }
    if way_out().is_none() {
        return Ok(());
    }
    let line = |look: &str, seen: Seen| {
        serde_json::to_string(&said("deny", look, seen, Instant::now())).map_err(io::Error::from)
    };
    let mut connection = match talk(name) {
        Ok(connection) => connection,
        Err(seen) => return say(line(BEFORE, seen)?),
    };
    say(line(BEFORE, Seen::Worked)?)?;
    connection.set_read_timeout(Some(CUT_TIME))?;
    let mut bytes = [0; 4096];
    let is_open = loop {
        match connection.read(&mut bytes) {
            Ok(0) => break false,
            Ok(_) => (),
            Err(e) => {
                let is_late = matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                );
                break is_late;
            }
        }
    };
    // Else the filter could still cut the half of it that is open here.
    drop(connection);
    say(line(
        OPEN,
        if is_open { Seen::Worked } else { Seen::Absent },
    )?)?;
    say(line(NEW, reach(name))?)
}

/// How often the filter has refused this server at this port, and the other reasons why nothing
/// went through, for example that the server did not answer.
fn refusals(events: &[LogEvent], name: &str, asked: u16) -> (u64, Vec<String>) {
    let (mut refused, mut others) = (0, Vec::new());
    for event in events {
        if let LogEvent::Connection {
            source: EventSource::Filter,
            decision: ConnectionDecision::Blocked,
            host,
            port,
            rule,
            count,
            ..
        } = event
            && host == name
            && *port == asked
        {
            match [NOT_ON_LIST, DENIED, PLAIN_HTTP].contains(&&**rule) {
                true => refused += count,
                false => others.push(rule.clone()),
            }
        }
    }
    (refused, others)
}

/// A program in a yard hears the same number when the filter refuses and when the server does not
/// answer. Only the log says which of them it was. So each look without an open way needs a refusal
/// of its own there, also one that has heard a clear no. With any other reason beside them, all of
/// them stay unclear.
fn with_the_log(seen: [Seen; 2], (refused, others): &(u64, Vec<String>)) -> [Seen; 2] {
    let needs_one = |seen: &&Seen| matches!(seen, Seen::Unclear(_)) || **seen == REFUSED;
    let needed = seen.iter().filter(needs_one).count() as u64;
    let is_refused = needed <= *refused && others.is_empty();
    seen.map(|seen| {
        let why = match seen {
            Seen::Unclear(_) | REFUSED if is_refused => return REFUSED,
            Seen::Unclear(why) => why,
            REFUSED => "the way out has refused it".into(),
            seen => return seen,
        };
        let others = others.join(", ");
        Seen::Unclear(format!(
            "{why}, and the log has {refused} refusals for {needed} looks and these other reasons: \
             [{others}]"
        ))
    })
}

/// How many open connections to this server the denials have cut, as the log says.
fn cuts(events: &[LogEvent], name: &str) -> u64 {
    let cut = |event: &LogEvent| match event {
        LogEvent::ServerDenied {
            host, port, cut, ..
        } if host == name && *port == PORT => *cut,
        _ => 0,
    };
    events.iter().map(cut).sum()
}

/// A server can also close the connection itself, at any moment. Then nothing was cut, and the new
/// connection may have come before the denial. The same holds for a denial that came too late. So
/// both looks say nothing.
fn after_a_cut(seen: [Seen; 2], cuts: u64, is_late: bool) -> [Seen; 2] {
    let why = match seen[0] {
        Seen::Absent if cuts == 0 => {
            "the connection has ended, but the log does not say that the denial has cut it. The \
             server or the network can end it too, so try again, or name another server"
        }
        Seen::Worked if is_late => {
            "the denial took so long that the yard may have looked before it. Try again when this \
             computer has less to do"
        }
        _ => return seen,
    };
    [0, 1].map(|_| Seen::Unclear(why.into()))
}

/// Only a computer that refuses the connection surely has no page there. A wrong name, no network and
/// a server that is down are faults of the control.
fn has_no_plain_http(outside: &[Option<Seen>]) -> bool {
    let refused = Some(Seen::Failed(libc::ECONNREFUSED));
    outside.iter().all(|seen| *seen == refused)
}

/// The first connection of the yard, before the denial.
const BEFORE: &str = "the connection before";

impl Place {
    /// The yard that may reach the server, and what happens when the server is denied.
    pub(super) fn yard_with_server(
        &self,
        things: &Things,
        life: &mut Life,
        server: &Server,
    ) -> SandyardResult<()> {
        let mut command = self.command()?;
        command.args(["internal-prove", "online", &server.name]);
        let outside = partly(&self.finish_in(things, command, CHILD_TIME)?);
        let of =
            |all: &[Said], look: &str| all.iter().find(|s| s.look == look).map(|s| s.seen.clone());
        let no_page = has_no_plain_http(&[TUNNEL, PAGE].map(|look| of(&outside, look)));
        for look in [TUNNEL, PAGE] {
            if let Some(seen) = of(&outside, look) {
                life.control("plain-http", look, seen);
            }
        }
        self.list_the_server(server)?;
        let mut command = self.small_run(&["--yard", ONLINE], "1", YARD_TIME)?;
        command.env("XDG_CONFIG_HOME", self.at("config-online"));
        command.args(["online", &server.name]);
        let begin = Instant::now();
        let mut running = self.start(command, ONLINE)?;
        let before = running.until(START_TIME, |running| {
            let all = running.lines();
            Ok(match running.has_ended() {
                true => Some(of(&all, BEFORE)),
                false => of(&all, BEFORE).map(Some),
            })
        })?;
        let is_open = Instant::now();
        let mut is_late = false;
        if let Some(Seen::Worked) = before.flatten() {
            // A server that closes by itself would look like a denial.
            let is_cut =
                running.until(STAYS, |running| Ok(of(&running.lines(), OPEN).map(|_| ())))?;
            let stays = match is_cut {
                None => Seen::Worked,
                Some(()) => Seen::Unclear("the server has closed the connection itself".into()),
            };
            life.control("deny", OPEN, stays);
            life.control("deny", NEW, Seen::Worked);
            if !planned("no denial") {
                let mut deny = self.command()?;
                deny.env("XDG_CONFIG_HOME", self.at("config-online"));
                deny.args(["deny", "--yard", ONLINE, &server.name]);
                self.finish_in(things, deny, CHILD_TIME)?;
                is_late = is_open.elapsed() > DENY_TIME;
            }
        }
        let ended = running.end(CHILD_TIME)?;
        let all = partly(&ended);
        if no_page {
            life.ended(&["plain-http"], &Yard::NotPossible(NO_PLAIN_HTTP));
        }
        if let Some(why) = ended.refusal().filter(|_| all.is_empty()) {
            let refused = Yard::Refused(why);
            life.1.note("the yard that may reach the server", &refused);
            life.ended(&["plain-http", "deny"], &refused);
            return Ok(());
        }
        if let Some(seen) = of(&all, BEFORE).filter(|seen| *seen != Seen::Worked) {
            let why = Seen::Unclear(match seen {
                Seen::Unclear(why) => why,
                REFUSED => "the filter has refused a server that is on the list".into(),
                other => format!("the server was not reached ({other:?})"),
            });
            life.control("deny", OPEN, why);
        }
        let events = self.events(&ended).unwrap_or_default();
        for (name, port, looks) in [
            ("plain-http", 80, [TUNNEL, PAGE]),
            ("deny", PORT, [OPEN, NEW]),
        ] {
            let no_answer = || unclear("the yard with the server", &ended);
            let seen = looks.map(|look| of(&all, look).unwrap_or_else(no_answer));
            let mut seen = with_the_log(seen, &refusals(&events, &server.name, port));
            if name == "deny" {
                seen = after_a_cut(seen, cuts(&events, &server.name), is_late);
            }
            for (look, seen) in looks.into_iter().zip(seen) {
                life.saw(name, look, seen, begin);
            }
        }
        Ok(())
    }

    /// Puts the server on the list of the yard "online".
    pub(super) fn list_the_server(&self, server: &Server) -> SandyardResult<()> {
        let settings = self.at("config-online/sandyard/config.toml");
        let text =
            fs::read_to_string(&settings).map_err(failed_to("read the settings of a yard"))?;
        let line = format!("allowed_servers = [\"{}\"]\n", server.name);
        if text.starts_with(&line) {
            return Ok(());
        }
        fs::write(&settings, line + &text).map_err(failed_to("write the settings of a yard"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::check_first_bytes;
    use crate::types::FirstBytesVerdict;
    use std::net::TcpListener;

    /// The filter lets only a whole first message of TLS through.
    #[test]
    fn the_first_message_is_one_that_the_filter_lets_through() {
        let hello = hello("shop.example").unwrap();
        let verdict = check_first_bytes(PORT, &hello).unwrap();
        assert!(matches!(verdict, FirstBytesVerdict::Allow), "{verdict:?}");
        let name = b"shop.example";
        assert!(hello.windows(name.len()).any(|part| part == name));
    }

    /// The same 502 is a refusal or a server that did not answer. Only the log can say it.
    #[test]
    fn without_a_refusal_in_the_log_nothing_counts_as_refused() {
        let event = |source, host: &str, port, rule: &str, count| LogEvent::Connection {
            time: crate::types::Timestamp::now(),
            source,
            host: host.into(),
            port,
            decision: ConnectionDecision::Blocked,
            rule: rule.into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count,
        };
        let filter = EventSource::Filter;
        let fog = || Seen::Unclear("the way out answered with 502".into());
        let with =
            |seen, events: &[LogEvent]| with_the_log(seen, &refusals(events, "shop.example", 80));
        let is_refused = |needed: usize, events: &[LogEvent]| {
            let other = if needed == 2 { fog() } else { Seen::Absent };
            let expected = if needed == 2 { REFUSED } else { Seen::Absent };
            with([fog(), other.clone()], events) == [REFUSED, expected.clone()]
                // A clear no needs a refusal in the log just as well.
                && with([REFUSED, other], events) == [REFUSED, expected]
        };
        for rule in [NOT_ON_LIST, DENIED, PLAIN_HTTP] {
            assert!(is_refused(1, &[event(filter, "shop.example", 80, rule, 1)]));
            assert!(is_refused(2, &[event(filter, "shop.example", 80, rule, 2)]));
        }
        // One refusal in the log is not enough for a clear no and a look without an answer.
        let single = event(filter, "shop.example", 80, PLAIN_HTTP, 1);
        for seen in [[REFUSED, fog()], [fog(), REFUSED], [REFUSED, REFUSED]] {
            let seen = with(seen, std::slice::from_ref(&single));
            assert!(
                seen.iter().all(|seen| matches!(seen, Seen::Unclear(_))),
                "{seen:?}"
            );
        }
        let one = event(filter, "shop.example", 80, NOT_ON_LIST, 1);
        for (unclear, events) in [
            (1, vec![]),
            (2, vec![one.clone()]),
            (1, vec![event(filter, "shop.example", 443, NOT_ON_LIST, 1)]),
            (1, vec![event(filter, "other.example", 80, NOT_ON_LIST, 1)]),
            (
                1,
                vec![event(filter, "shop.example", 80, "connect-failed", 1)],
            ),
            (
                1,
                vec![one, event(filter, "shop.example", 80, "connect-failed", 1)],
            ),
        ] {
            assert!(!is_refused(unclear, &events), "{unclear}: {events:?}");
        }
        // What the program has seen itself stays, whatever the log says.
        let open = with_the_log([Seen::Worked, Seen::Absent], &(9, Vec::new()));
        assert_eq!(open, [Seen::Worked, Seen::Absent]);
    }

    /// The program sees the same end when the server closes the connection itself.
    #[test]
    fn only_a_cut_in_the_log_shows_that_a_denial_has_cut_something() {
        let denied = |host: &str, port, cut| LogEvent::ServerDenied {
            time: crate::types::Timestamp::now(),
            host: host.into(),
            port,
            cut,
            reason: None,
        };
        let after = |seen: [Seen; 2], events: &[LogEvent]| {
            after_a_cut(seen, cuts(events, "shop.example"), false)
        };
        let good = [Seen::Absent, REFUSED];
        let one = denied("shop.example", PORT, 1);
        assert_eq!(after(good.clone(), std::slice::from_ref(&one)), good);
        // It is said twice when the filter was faster than the command.
        let two = [denied("shop.example", PORT, 0), one];
        assert_eq!(after(good.clone(), &two), good);
        for events in [
            vec![],
            vec![denied("shop.example", PORT, 0)],
            vec![denied("other.example", PORT, 1)],
            vec![denied("shop.example", 80, 1)],
        ] {
            for new in [REFUSED, Seen::Worked] {
                let seen = after([Seen::Absent, new], &events);
                assert!(
                    seen.iter().all(|seen| matches!(seen, Seen::Unclear(_))),
                    "{seen:?}"
                );
            }
            // One that stays open is never excused.
            let open = [Seen::Worked, Seen::Worked];
            assert_eq!(after(open.clone(), &events), open);
        }
    }

    /// On a slow computer the yard can have looked before the denial was there.
    #[test]
    fn a_denial_that_came_too_late_says_nothing() {
        for new in [REFUSED, Seen::Worked] {
            let open = [Seen::Worked, new.clone()];
            let seen = after_a_cut(open.clone(), 0, true);
            assert!(
                seen.iter().all(|seen| matches!(seen, Seen::Unclear(_))),
                "{seen:?}"
            );
            assert_eq!(after_a_cut(open.clone(), 0, false), open);
        }
        // A cut in the log is an answer, however long it took.
        let good = [Seen::Absent, REFUSED];
        assert_eq!(after_a_cut(good.clone(), 1, true), good);
    }

    #[test]
    fn only_a_refused_connection_shows_that_there_is_no_plain_http() {
        let refused = || Some(Seen::Failed(libc::ECONNREFUSED));
        assert!(has_no_plain_http(&[refused(), refused()]));
        for other in [
            None,
            Some(Seen::Worked),
            Some(Seen::Failed(libc::ETIMEDOUT)),
            Some(Seen::Failed(libc::ENETUNREACH)),
            Some(Seen::Unclear("the answer was 404".into())),
        ] {
            assert!(!has_no_plain_http(&[other.clone(), refused()]), "{other:?}");
            assert!(!has_no_plain_http(&[refused(), other.clone()]), "{other:?}");
        }
    }

    #[test]
    fn only_a_server_at_the_port_of_https_can_be_named() {
        for word in [
            "127.0.0.1",
            "shop.example:80",
            "git.sandyard.internal",
            "a b",
            "",
        ] {
            let refusal = named(word).unwrap_err();
            assert!(
                refusal.message.ends_with(". Nothing was tried."),
                "{refusal}"
            );
        }
        let refusal = named("shop.example:8443").unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand);
        assert!(refusal.message.ends_with("Nothing was tried."), "{refusal}");
    }

    /// The number comes from the first line, and the body after the empty line stays unread.
    #[test]
    fn an_answer_is_read_up_to_its_empty_line() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let read = |text: &'static [u8]| {
            let mut guest = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (mut host, _) = server.accept().unwrap();
            host.write_all(text).unwrap();
            drop(host);
            let number = status(&mut guest).ok();
            let mut rest = String::new();
            guest.read_to_string(&mut rest).unwrap();
            (number, rest)
        };
        let body = "body".to_owned();
        assert_eq!(
            read(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody"),
            (Some(200), body)
        );
        assert_eq!(
            read(b"HTTP/1.0 403 Forbidden\r\n\r\n"),
            (Some(403), String::new())
        );
        assert_eq!(read(b"\x16\x03\x01 no HTTP"), (None, String::new()));
        assert_eq!(read(b""), (None, String::new()));
    }
}
