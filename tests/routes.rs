//! Routes through the one doorway (card G01, the changed F30, its local route half).
//!
//! A route is a name below `sandyard.internal`. nono sends plain HTTP to it as
//! `CONNECT name:80` and then the plain request, the filter hands such a connection to the
//! route process of the run, and every other plain request stays refused as in 0.1.
//!
//! Where each group runs:
//! - lists, hints and the starter's plan: anywhere;
//! - the real filter and the real route process in a private network with a packet capture:
//!   where a test can make namespaces (the step "Run tests" of `ci.yml`, or an owner's computer);
//! - the same behind the real nono 0.83.0: ignored here, run by the step "Run the filter behind
//!   nono";
//! - whole yards through the real program: the step "All tests of the supervisor".

mod helpers;

use std::fs::{self, File};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use helpers::failpoints::{outside, until as wait_until};
use helpers::owner::{Owner, end};
use helpers::servers::{
    Capture, Killed, Network, PUBLIC, WAIT, checked, client_hello, private_network, read_rest,
    request, spec, status,
};
use sandyard::filter::{FilterHandle, FilterRoutes, spawn_filter_routed};
use sandyard::hints::blocked_hint;
use sandyard::log::read_run_log;
use sandyard::nono::NONO_BINARY_SHA256;
use sandyard::push::github::{ProjectPushConfig, store_app_for_test};
use sandyard::push::pr::PullRequestRoute;
use sandyard::routes::{
    GIT_ROUTE, PULLS_ROUTE, Route, RouteHandle, RouteKind, RouteSpec, is_route_name, route_link,
    spawn_route_process,
};
use sandyard::rules::{allow_server, parse_rules_toml, validate_listed_server};
use sandyard::starter::{StartLink, plan_env_names};
use sandyard::types::{
    AllowedServer, ConnectionDecision, EndReason, EventSource, LogEvent, RefusalKind, RunId,
    SandyardPaths, Timestamp, YardId,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const ECHO: &str = "echo.sandyard.internal";
const TEXT: &str = "the fixed text of the test route";

fn server(host: &str, port: u16) -> AllowedServer {
    AllowedServer {
        host: host.to_owned(),
        port,
    }
}

fn echo() -> Route {
    Route {
        name: ECHO.to_owned(),
        kind: RouteKind::Text {
            text: TEXT.to_owned(),
        },
    }
}

/// A store without anything in it, in the form of this version.
fn empty_store() -> (tempfile::TempDir, SandyardPaths) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let paths = SandyardPaths::with_base(&dir.path().canonicalize().unwrap());
    // By hand, because in a private network the folders above seem to belong to nobody.
    let upgrade = paths.yards_dir.with_file_name("upgrade");
    let mut folder = fs::DirBuilder::new();
    folder.recursive(true).mode(0o700).create(&upgrade).unwrap();
    fs::write(upgrade.join("state"), "0.3\n").unwrap();
    fs::set_permissions(upgrade.join("state"), fs::Permissions::from_mode(0o600)).unwrap();
    (dir, paths)
}

fn push_routes(paths: &SandyardPaths) -> [Route; 2] {
    let repository = "owner/repo".to_owned();
    [
        Route {
            name: GIT_ROUTE.to_owned(),
            kind: RouteKind::Git {
                generation: None,
                repository: repository.clone(),
                yard: sandyard::types::YardId::new("yard-1").unwrap(),
                project_id: "0".repeat(64),
                grant_id: "0".repeat(64),
                paths: paths.clone(),
                app_id: None,
            },
        },
        Route {
            name: PULLS_ROUTE.to_owned(),
            kind: RouteKind::Pulls(PullRequestRoute {
                generation: None,
                repository,
                project_id: "0".repeat(64),
                grant_id: "0".repeat(64),
                yard_id: YardId::new("yard-1").unwrap(),
                paths: paths.clone(),
                app_id: None,
            }),
        },
    ]
}

// ---------------------------------------------------------------------------
// Anywhere: lists, hints and the plan of the starter
// ---------------------------------------------------------------------------

/// A route is never on a list of servers: not in the rules of the owner or of a yard, not with
/// `allow`, in no spelling and on no port. Real names next to it still work.
#[test]
fn a_route_name_is_never_on_a_list() {
    let names = [
        "git.sandyard.internal",
        "pulls.sandyard.internal:443",
        "sandyard.internal",
        "anthropic.key.sandyard.internal:8443",
        "GIT.Sandyard.Internal.",
        "echo.sandyard.internal:80",
    ];
    for name in names {
        let refused = validate_listed_server(name).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InvalidRules, "{name}");
        let rules = parse_rules_toml(&format!("allowed_servers = [{name:?}]\n")).unwrap_err();
        assert_eq!(rules.kind, RefusalKind::InvalidRules, "{name}");
    }
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let file = dir.path().join("rules.toml");
    fs::write(&file, "allowed_servers = [\"shop.example\"]\n").unwrap();
    for name in names {
        assert!(allow_server(&file, name).is_err(), "{name}");
    }
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "allowed_servers = [\"shop.example\"]\n"
    );
    // The control: names that only look alike are ordinary names.
    for name in [
        "sandyard.internal.example",
        "xsandyard.internal",
        "shop.example",
    ] {
        assert!(validate_listed_server(name).is_ok(), "{name}");
        assert!(!is_route_name(name), "{name}");
    }
    allow_server(&file, "sandyard.internal.example").unwrap();
    assert!(parse_rules_toml("allowed_servers = [\"xsandyard.internal\"]\n").is_ok());
}

fn blocked(host: &str, port: u16, rule: &str, source: EventSource) -> LogEvent {
    LogEvent::Connection {
        time: Timestamp::now(),
        source,
        host: host.to_owned(),
        port,
        decision: ConnectionDecision::Blocked,
        rule: rule.to_owned(),
        address: None,
        bytes_sent: 0,
        bytes_received: 0,
        count: 1,
    }
}

/// The owner and the agent are told that a route is unknown, and never to `allow` it, whoever
/// refused it. Port 80 of a real name keeps its 0.1 hint.
#[test]
fn the_hint_for_a_route_never_suggests_allow() {
    let list = [server("shop.example", 443)];
    let cases = [
        (
            "other.sandyard.internal",
            80,
            "route-unknown",
            EventSource::Filter,
        ),
        (
            "echo.sandyard.internal",
            443,
            "route-unknown",
            EventSource::Filter,
        ),
        ("other.sandyard.internal", 80, "nono", EventSource::Nono),
        ("other.sandyard.internal", 443, "nono", EventSource::Nono),
    ];
    for (host, port, rule, source) in cases {
        let hint = blocked_hint(&blocked(host, port, rule, source), &list).unwrap();
        assert_eq!(hint.allow_command, "", "{host}:{port} {rule}");
        assert!(hint.reason.starts_with("No route of this run"), "{hint:?}");
    }
    let gone = blocked(ECHO, 80, "route-unavailable", EventSource::Filter);
    let hint = blocked_hint(&gone, &list).unwrap();
    assert_eq!(hint.allow_command, "");
    assert_eq!(hint.reason, "This route of the run does not answer now.");
    let busy = blocked(ECHO, 80, "route-busy", EventSource::Filter);
    let hint = blocked_hint(&busy, &list).unwrap();
    assert_eq!(hint.allow_command, "");
    assert!(
        hint.reason
            .starts_with("This route of the run serves as many")
    );
    let bound = blocked("api.example", 443, "key-route-only", EventSource::Filter);
    let hint = blocked_hint(&bound, &list).unwrap();
    assert_eq!(hint.allow_command, "");
    assert!(
        hint.reason.contains("only through its key route"),
        "{hint:?}"
    );
    // The control: as in 0.1.
    let plain = blocked("shop.example", 80, "plain-http", EventSource::Filter);
    let hint = blocked_hint(&plain, &list).unwrap();
    assert_eq!(
        hint.reason,
        "Port 80 is not encrypted and is never allowed."
    );
    let other = blocked("other.example", 443, "not-on-list", EventSource::Filter);
    let hint = blocked_hint(&other, &list).unwrap();
    assert_eq!(hint.allow_command, "sandyard allow other.example");
}

/// The starter takes the list of the run's plan, with the variables of its routes. A variable
/// outside the plan still stops it before the command runs, and so does a missing one.
#[test]
fn a_variable_outside_the_plan_still_stops_the_starter() {
    let route = vec![("SANDYARD_TEST_ROUTE".to_owned(), format!("http://{ECHO}/"))];
    let plan = plan_env_names(None, false, &route).unwrap();
    assert!(plan.contains(&"SANDYARD_TEST_ROUTE".to_owned()));
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let witness = dir.path().join("witness");
    let start = |extra: Option<(&str, &str)>, without: Option<&str>| {
        let mut link = StartLink::new().unwrap();
        let mut command = Command::new(PROGRAM);
        command.arg("internal-starter");
        for name in &plan {
            command.args(["--expected-env", name]);
        }
        command.args(["--", "/usr/bin/touch"]).arg(&witness);
        command.env_clear();
        for name in &plan {
            if Some(name.as_str()) != without {
                command.env(name, "x");
            }
        }
        if let Some((name, value)) = extra {
            command.env(name, value);
        }
        // Whatever the test program got from its caller stays out: the starter refuses any open
        // file it was not given, and would never reach the variables. The link is on 1 and 2.
        let close = || {
            // SAFETY: takes plain numbers.
            unsafe { libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) };
            Ok(())
        };
        // SAFETY: the function makes only one system call.
        unsafe { command.pre_exec(close) };
        let output = link.take_yard_output().unwrap();
        command.stdin(Stdio::null());
        command.stdout(output.try_clone().unwrap()).stderr(output);
        let child = Ended(command.spawn().unwrap());
        drop(command);
        (link, child)
    };
    for (extra, without, reason) in [
        (
            Some(("SANDYARD_OUTSIDE", "planted")),
            None,
            "Not expected: [SANDYARD_OUTSIDE]. Missing: []",
        ),
        (
            None,
            Some("SANDYARD_TEST_ROUTE"),
            "Missing: [SANDYARD_TEST_ROUTE]",
        ),
    ] {
        let (mut link, mut child) = start(extra, without);
        let refusal = link.wait_until_checked(WAIT).unwrap_err();
        assert!(refusal.message.contains(reason), "{refusal}");
        assert!(!refusal.message.contains("planted"), "{refusal}");
        assert!(!child.0.wait().unwrap().success());
        assert!(!witness.exists(), "the command ran");
    }
    // The control: exactly the plan passes the check.
    let (mut link, _child) = start(None, None);
    link.wait_until_checked(WAIT).unwrap();
}

/// A child that is ended when the test ends.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------
// The real filter and the real route process, in a private network
// ---------------------------------------------------------------------------

/// The filter of a yard in `net`, with routes, and the route process behind it.
struct Routed {
    filter: FilterHandle,
    route: Option<RouteHandle>,
    door: SocketAddr,
    events: mpsc::Receiver<LogEvent>,
    _helper: Killed,
    _channel: UnixStream,
}

/// What a run has: its servers, its routes, the servers that only a key route reaches, and
/// whether the route process runs behind the filter.
struct Plan<'a> {
    servers: &'a [(&'a str, u16)],
    routes: Vec<Route>,
    bound: Vec<AllowedServer>,
    process: bool,
}

impl Routed {
    fn start(net: &Network, plan: Plan) -> Self {
        Self::start_with(net, plan, None)
    }

    /// The same, but nobody reads the events until `gate` gets a message, so their pipe fills.
    fn start_held(net: &Network, plan: Plan) -> (Self, mpsc::Sender<()>) {
        let (open, gate) = mpsc::channel();
        (Self::start_with(net, plan, Some(gate)), open)
    }

    fn start_with(net: &Network, plan: Plan, gate: Option<mpsc::Receiver<()>>) -> Self {
        // The part of the wall helper that the filter sees: a process in the network of the
        // yard, and the yard's port, handed over on a private pair.
        let helper = net.in_yard(|| Killed(Command::new("sleep").arg("600").spawn().unwrap()));
        let port = net.in_yard(|| TcpListener::bind("127.0.0.1:0").unwrap());
        let door = port.local_addr().unwrap();
        let (channel, filters_end) = UnixStream::pair().unwrap();
        helpers::pass(&channel, &[port.as_raw_fd()]);
        drop(port);
        let (reader, writer) = std::io::pipe().unwrap();
        let program = Path::new(PROGRAM);
        let mut link = None;
        let mut route = None;
        if plan.process {
            let (filters, routes_end) = route_link().unwrap();
            let spec = RouteSpec {
                run_id: RunId::new("test").unwrap(),
                routes: plan.routes.clone(),
            };
            let events: OwnedFd = writer.try_clone().unwrap().into();
            route = Some(spawn_route_process(program, &spec, routes_end, events).unwrap());
            link = Some(filters);
        }
        let mut filter_spec = spec(plan.servers);
        filter_spec.helper_pid = helper.0.id();
        let routes = FilterRoutes {
            names: plan.routes.iter().map(|r| r.name.clone()).collect(),
            bound_servers: plan.bound,
            link,
            model_link: None,
        };
        let end: OwnedFd = filters_end.into();
        let mut filter =
            spawn_filter_routed(program, &filter_spec, routes, end, writer.into()).unwrap();
        filter.wait_ready().unwrap();
        let (send, events) = mpsc::channel();
        std::thread::spawn(move || {
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
            for line in std::io::BufRead::lines(std::io::BufReader::new(reader)) {
                let event = serde_json::from_str(&line.unwrap()).expect("an event");
                let _ = send.send(event);
            }
        });
        Self {
            filter,
            route,
            door,
            events,
            _helper: helper,
            _channel: channel,
        }
    }

    fn connect(&self, net: &Network) -> TcpStream {
        let door = self.door;
        let yard = net.in_yard(move || TcpStream::connect(door).unwrap());
        yard.set_read_timeout(Some(WAIT)).unwrap();
        yard
    }

    /// Asks for `target` like nono, and returns the status and the open connection.
    fn ask(&self, net: &Network, target: &str) -> (u16, TcpStream) {
        let mut yard = self.connect(net);
        yard.write_all(request(target).as_bytes()).unwrap();
        (status(&mut yard), yard)
    }

    /// The next connection event of the filter. Events of the route process are kept apart.
    fn decision(&self, others: &mut Vec<LogEvent>) -> (String, u16, bool, String) {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left).expect("an event") {
                LogEvent::Connection {
                    host,
                    port,
                    decision,
                    rule,
                    source: EventSource::Filter,
                    ..
                } => return (host, port, decision == ConnectionDecision::Allowed, rule),
                other => others.push(other),
            }
        }
    }

    /// Asks for `target` and expects a refusal before the 200 with `rule`.
    fn refuses(&self, net: &Network, target: &str, status_code: u16, rule: &str) {
        let (status, _) = self.ask(net, target);
        assert_eq!(status, status_code, "{target}");
        let (host, port, allowed, said) = self.decision(&mut Vec::new());
        assert_eq!((allowed, said.as_str()), (false, rule), "{target}");
        assert_eq!(format!("{host}:{port}"), target);
    }
}

fn get(path: &str, host: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

/// The lookup of a name in the packets of the name server: its labels with their lengths.
fn wire(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend(label.as_bytes());
    }
    bytes
}

/// Frames that must never leave, each kind on its own capture of the outside link. Every capture
/// socket gets its own copy of every frame, and reading one empties it. So each kind is read
/// exactly once, at its own check, and an earlier check never hides a frame from a later one.
struct Forbidden(Vec<(&'static str, Vec<u8>, Capture)>);

impl Forbidden {
    fn watch(net: &Network, kinds: &[(&'static str, &[u8])]) -> Self {
        Self(
            (kinds.iter())
                .map(|(name, bytes)| (*name, bytes.to_vec(), net.capture()))
                .collect(),
        )
    }

    /// Asserts in one assertion, which shows every count, that none of `names` was seen since
    /// the start. Each name can be checked once.
    fn none_seen(&mut self, names: &[&str]) {
        let counts: Vec<(&str, usize)> = (names.iter())
            .map(|name| {
                let at = (self.0.iter().position(|(kind, _, _)| kind == name))
                    .unwrap_or_else(|| panic!("{name} is not watched, or was checked already"));
                let (kind, bytes, mut capture) = self.0.remove(at);
                (kind, capture.seen(&bytes))
            })
            .collect();
        assert!(
            counts.iter().all(|(_, seen)| *seen == 0),
            "seen outside: {counts:?}"
        );
    }
}

/// A route of the run is handed to the route process, on port 80 only. Every other name below
/// `sandyard.internal` is refused with `route-unknown` and is never looked up, and plain HTTP and
/// port 80 to every real name stay refused as in 0.1, also when the list has port 80.
#[test]
fn a_route_of_the_run_is_handed_over_and_every_other_plain_request_is_refused() {
    let (_dir, paths) = empty_store();
    private_network(|net| {
        net.name("shop.example", &[PUBLIC]);
        net.name("unlisted.example", &[PUBLIC]);
        net.name("other.sandyard.internal", &[PUBLIC]);
        let plain = net.server(PUBLIC, 80, "");
        let mut tls = net.server(PUBLIC, 443, "");
        let mut routes = vec![echo()];
        routes.extend(push_routes(&paths));
        let servers = [("shop.example", 443), ("shop.example", 80)];
        let routed = Routed::start(
            net,
            Plan {
                servers: &servers,
                routes,
                bound: Vec::new(),
                process: true,
            },
        );
        let mut forbidden = Forbidden::watch(
            net,
            &[
                ("lookup of a route name", &wire("sandyard.internal")[..]),
                ("label sandyard", b"\x08sandyard"),
                ("lookup of shop.example", b"\x04shop\x07example"),
                ("lookup of unlisted.example", b"\x08unlisted"),
                ("the plain request", b"secret"),
            ],
        );

        // The test route answers with its text and the request it read, which arrived whole.
        let (status, mut yard) = routed.ask(net, &format!("{ECHO}:80"));
        assert_eq!(status, 200);
        yard.write_all(get("/some/path?q=1", ECHO).as_bytes())
            .unwrap();
        let answer = String::from_utf8(read_rest(&mut yard)).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        let body = format!("{TEXT}\nGET /some/path?q=1 HTTP/1.1\n");
        assert!(answer.ends_with(&body), "{answer}");
        let (host, port, allowed, rule) = routed.decision(&mut Vec::new());
        assert_eq!(
            (host.as_str(), port, allowed, rule.as_str()),
            (ECHO, 80, true, "route")
        );
        // The filter passes bytes until both sides have ended, as for every connection.
        drop(yard);
        let (_, _, _, ended) = routed.decision(&mut Vec::new());
        assert_eq!(ended, "closed");

        // The routes of Part 4 reach their parts: the Git route refuses a path that is not
        // Git's, and the pull-request route refuses `GET /` (only `POST /` is allowed). Both are
        // refused and logged as a push and a pull request, with nothing sent anywhere.
        let mut others = Vec::new();
        for (route, path, said) in [
            (
                GIT_ROUTE,
                "/user",
                ("HTTP/1.1 403 ", "sandyard: refused: not-git: "),
            ),
            (
                PULLS_ROUTE,
                "/",
                ("HTTP/1.1 405 ", "sandyard: refused: method-not-allowed:"),
            ),
        ] {
            let (status, mut yard) = routed.ask(net, &format!("{route}:80"));
            assert_eq!(status, 200, "{route}");
            yard.write_all(get(path, route).as_bytes()).unwrap();
            let answer = String::from_utf8(read_rest(&mut yard)).unwrap();
            assert!(answer.starts_with(said.0), "{answer}");
            assert!(answer.contains(said.1), "{answer}");
            drop(yard);
            let (host, _, allowed, rule) = routed.decision(&mut others);
            assert_eq!(
                (host.as_str(), allowed, rule.as_str()),
                (route, true, "route")
            );
            routed.decision(&mut others);
        }
        // The route process and the filter write on their own, so these can be the last ones.
        let end = Instant::now() + WAIT;
        loop {
            let push = others.iter().any(|e| {
                matches!(e, LogEvent::Push { decision: ConnectionDecision::Blocked, reason, .. }
                    if reason.as_deref() == Some("not-git"))
            });
            let pull = others.iter().any(|e| {
                matches!(e, LogEvent::PullRequest { decision: ConnectionDecision::Blocked, reason, .. }
                    if reason.as_deref() == Some("method-not-allowed"))
            });
            if push && pull {
                break;
            }
            let left = end.saturating_duration_since(Instant::now());
            let next = routed.events.recv_timeout(left);
            others.push(next.unwrap_or_else(|_| panic!("{others:?}")));
        }

        // A name below `sandyard.internal` that is no route of this run, and a route on another
        // port: refused before 200, and no lookup, although the name server would answer.
        for target in [
            "other.sandyard.internal:80",
            "sandyard.internal:80",
            "echo.sandyard.internal:443",
            "echo.sandyard.internal:8080",
            "git.sandyard.internal:443",
        ] {
            routed.refuses(net, target, 403, "route-unknown");
        }

        // Plain HTTP and port 80 to every real name stay refused as in 0.1, also when the list
        // has port 80, and nothing is looked up for it.
        routed.refuses(net, "shop.example:80", 403, "plain-http");
        routed.refuses(net, "unlisted.example:80", 403, "plain-http");
        forbidden.none_seen(&[
            "lookup of a route name",
            "label sandyard",
            "lookup of shop.example",
            "lookup of unlisted.example",
        ]);
        // Plain HTTP on port 443 is refused after the lookup, and the request never leaves.
        let (status, mut yard) = routed.ask(net, "shop.example:443");
        assert_eq!(status, 200);
        yard.write_all(get("/secret", "shop.example").as_bytes())
            .unwrap();
        // Once the filter has decided, the capture shows whether anything of the request left.
        let (_, _, allowed, rule) = routed.decision(&mut Vec::new());
        forbidden.none_seen(&["the plain request"]);
        assert_eq!((allowed, rule.as_str()), (false, "not-tls"));
        assert_eq!(read_rest(&mut yard), b"");
        assert!(plain.seen().is_empty());

        // The control: the same filter lets TLS to the listed name through, after one lookup.
        let mut capture = net.capture();
        let before = tls.seen().len();
        let (status, mut yard) = routed.ask(net, "shop.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        helpers::servers::until("the server is reached", || tls.seen().len() > before);
        assert!(capture.seen(b"\x04shop\x07example") > 0);
        drop(yard);

        // A route is never added live.
        let mut filter = routed.filter;
        let refused = filter.allow_server(&server(ECHO, 443)).unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InvalidRules);
        let _ = &mut tls;
    });
}

/// Without its route process a run's route is refused, and a run without routes knows none.
/// A server that only a key route may reach is refused directly, also when it is listed.
#[test]
fn a_route_fails_closed_and_a_bound_server_is_never_reached_directly() {
    private_network(|net| {
        net.name("bound.example", &[PUBLIC]);
        let tls = net.server(PUBLIC, 443, "");
        let mut capture = net.capture();

        // The route process ends: the next connection gets 503 and never 200.
        let mut routed = Routed::start(
            net,
            Plan {
                servers: &[("bound.example", 443)],
                routes: vec![echo()],
                bound: vec![server("bound.example", 443)],
                process: true,
            },
        );
        let (status, mut yard) = routed.ask(net, &format!("{ECHO}:80"));
        assert_eq!(status, 200);
        yard.write_all(get("/", ECHO).as_bytes()).unwrap();
        assert!(
            String::from_utf8(read_rest(&mut yard))
                .unwrap()
                .contains(TEXT)
        );
        drop(yard);
        drop(routed.route.take());
        routed.decision(&mut Vec::new());
        routed.decision(&mut Vec::new());
        routed.refuses(net, &format!("{ECHO}:80"), 503, "route-unavailable");

        // F69: the bound server is on the list, and still refused, without a lookup.
        routed.refuses(net, "bound.example:443", 403, "key-route-only");
        assert_eq!(capture.seen(b"\x05bound\x07example"), 0);
        assert!(tls.seen().is_empty());

        // A run without routes: every route name is unknown.
        let bare = Routed::start(
            net,
            Plan {
                servers: &[("bound.example", 443)],
                routes: Vec::new(),
                bound: Vec::new(),
                process: false,
            },
        );
        bare.refuses(net, &format!("{ECHO}:80"), 403, "route-unknown");
        // The control: without the binding, the same server is reached.
        let (status, mut yard) = bare.ask(net, "bound.example:443");
        assert_eq!(status, 200);
        yard.write_all(&client_hello(8, 999)).unwrap();
        helpers::servers::until("the server is reached", || !tls.seen().is_empty());
        assert!(capture.seen(b"\x05bound\x07example") > 0);
    });
}

/// No event of the route process is lost when the pipe of the events is full. The filter's end of
/// that pipe is the same open file, and Tokio makes it non-blocking for both: the route process
/// then waits for room, and the yard for its answer, instead of dropping the event. The filter
/// keeps its own events in its queue meanwhile.
#[test]
fn no_event_of_the_route_process_is_lost_when_the_pipe_is_full() {
    let (_dir, paths) = empty_store();
    // Enough for many times the 64 KiB of the pipe, and few enough for the filter's queue.
    const ASKED: usize = 250;
    private_network(|net| {
        let plan = Plan {
            servers: &[],
            routes: push_routes(&paths).to_vec(),
            bound: Vec::new(),
            process: true,
        };
        let (mut routed, gate) = Routed::start_held(net, plan);
        let answered = std::sync::atomic::AtomicUsize::new(0);
        let target = format!("{GIT_ROUTE}:80");
        // A path that the Git route refuses on its own, with an event for each.
        let path = "/user";
        let door = routed.door;
        let before_reading = std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                for _ in 0..ASKED {
                    let mut yard = net.in_yard(move || TcpStream::connect(door).unwrap());
                    yard.set_read_timeout(Some(WAIT)).unwrap();
                    yard.write_all(request(&target).as_bytes()).unwrap();
                    assert_eq!(status(&mut yard), 200);
                    yard.write_all(get(path, GIT_ROUTE).as_bytes()).unwrap();
                    let answer = String::from_utf8(read_rest(&mut yard)).unwrap();
                    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
                    answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
            // Until the answers stand still for a while, or all have come.
            let (mut last, mut since) = (usize::MAX, Instant::now());
            loop {
                std::thread::sleep(Duration::from_millis(100));
                let now = answered.load(std::sync::atomic::Ordering::SeqCst);
                if now == ASKED || asking.is_finished() {
                    break;
                }
                if now != last {
                    (last, since) = (now, Instant::now());
                } else if since.elapsed() > Duration::from_secs(2) {
                    break;
                }
            }
            let before = answered.load(std::sync::atomic::Ordering::SeqCst);
            gate.send(()).unwrap();
            asking.join().unwrap();
            before
        });
        routed.filter.stop().unwrap();
        drop(routed.route.take());
        let events: Vec<LogEvent> =
            std::iter::from_fn(|| routed.events.recv_timeout(WAIT).ok()).collect();
        let pushes = events
            .iter()
            .filter(|e| {
                matches!(e, LogEvent::Push { decision: ConnectionDecision::Blocked, reason, .. }
                    if reason.as_deref() == Some("not-git"))
            })
            .count();
        let routed_connections = events
            .iter()
            .filter(|e| {
                matches!(e, LogEvent::Connection { decision: ConnectionDecision::Allowed, rule, .. }
                    if rule == "route")
            })
            .count();
        assert_eq!((pushes, routed_connections), (ASKED, ASKED));
        // The pipe was full: the answers stood still until somebody read the events.
        assert!(before_reading < ASKED, "{before_reading}");
    });
}

/// What another process has in its environment and in every readable part of its memory.
/// A part that cannot be read fails the test, except the ones of the kernel itself.
fn scan(pid: u32) -> (Vec<u8>, Vec<u8>) {
    let environ = fs::read(format!("/proc/{pid}/environ")).unwrap();
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let mem = File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut memory = Vec::new();
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let kernel = ["[vvar]", "[vvar_vclock]", "[vsyscall]"];
        if !fields[1].starts_with('r') || fields.get(5).is_some_and(|f| kernel.contains(f)) {
            continue;
        }
        let (from, to) = fields[0].split_once('-').unwrap();
        let from = u64::from_str_radix(from, 16).unwrap();
        let to = u64::from_str_radix(to, 16).unwrap();
        // A thread's stack begins with a guard that cannot be read (glibc marks it with
        // `MADV_GUARD_INSTALL` inside the readable mapping). Only such pages at the start of a
        // mapping are left out; any other page that cannot be read fails the test.
        let mut page = vec![0; 4096];
        let mut guard = true;
        for at in (from..to).step_by(page.len()) {
            match std::os::unix::fs::FileExt::read_exact_at(&mem, &mut page, at) {
                Ok(()) => {
                    guard = false;
                    memory.extend(&page);
                }
                Err(e) if e.raw_os_error() == Some(libc::EIO) && guard => {}
                Err(e) => {
                    // A thread that has ended meanwhile takes its stack away.
                    let now = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
                    assert!(
                        !now.lines().any(|l| l == line),
                        "{pid}: {line}: {at:x}: {e}"
                    );
                    break;
                }
            }
        }
    }
    (environ, memory)
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The filter's and the route process's environments and memory hold no secret of the process
/// that started them, while both are at work. The same scan finds the secret in a process that
/// has it, and finds the route names in both.
#[test]
fn the_filter_and_the_route_process_hold_no_secret() {
    private_network(|net| {
        let secret = format!("planted-secret-{}", std::process::id());
        let name = "SANDYARD_TEST_FAKE_SECRET";
        // SAFETY: inside the private network this test runs alone, and no other thread of it
        // reads or changes the environment at this moment.
        unsafe { std::env::set_var(name, &secret) };
        let held = secret.clone().into_bytes();
        let routed = Routed::start(
            net,
            Plan {
                servers: &[("shop.example", 443)],
                routes: vec![echo()],
                bound: Vec::new(),
                process: true,
            },
        );
        let (status, mut yard) = routed.ask(net, &format!("{ECHO}:80"));
        assert_eq!(status, 200);
        yard.write_all(get("/", ECHO).as_bytes()).unwrap();
        assert!(
            String::from_utf8(read_rest(&mut yard))
                .unwrap()
                .contains(TEXT)
        );

        // The control: a process that has the secret, scanned the same way.
        let mut holder = Command::new("sleep");
        holder.arg("60").env(name, &secret);
        let holder = Killed(holder.spawn().unwrap());
        let pid = holder.0.id();
        helpers::servers::until("the control has started", || {
            fs::read(format!("/proc/{pid}/environ")).is_ok_and(|e| e.len() > 1)
        });
        let (environ, memory) = scan(pid);
        assert!(
            holds(&environ, secret.as_bytes()),
            "the control's environment"
        );
        assert!(holds(&memory, secret.as_bytes()), "the control's memory");

        let route_pid = routed.route.as_ref().unwrap().pid();
        for (pid, what) in [
            (routed.filter.pid(), "filter"),
            (route_pid, "route process"),
        ] {
            let (environ, memory) = scan(pid);
            assert!(
                !holds(&environ, secret.as_bytes()),
                "the {what}'s environment"
            );
            assert!(!holds(&memory, secret.as_bytes()), "the {what}'s memory");
            assert!(
                !holds(&environ, name.as_bytes()),
                "the {what}'s environment"
            );
            // The control in the same process: the scan reads the memory that it searches.
            assert!(
                holds(&memory, ECHO.as_bytes()),
                "the {what}'s memory was not read"
            );
        }
        // The route process has nothing of the owner's environment either.
        let environ = fs::read(format!("/proc/{route_pid}/environ")).unwrap();
        assert_eq!(environ, b"HOME=/nonexistent\0");
        assert!(holds(&held, secret.as_bytes()));
    });
}

// ---------------------------------------------------------------------------
// Behind the real nono
// ---------------------------------------------------------------------------

/// The nono that the product pins, in `target/nono/nono`. The test does not download it.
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
fn in_nono(net: &Network, door: SocketAddr, names: &[&str], command: &[&str]) -> Output {
    let base = net.files.path();
    for folder in ["home", "state", "work"] {
        fs::create_dir_all(base.join(folder)).unwrap();
    }
    let profile = serde_json::json!({
        "meta": {"name": "g01", "version": "1.0.0"},
        "workdir": {"access": "readwrite"},
        "filesystem": {"read": ["/usr"]},
        "network": {"allow_domain": names},
        // No mounts, as in a real yard. With them, nono ends the command when the host removes a folder
        // that it covers, and systemd removes /run/user/UID 10 seconds after the last logout.
        "linux": {"isolate": {
            "network": true, "ipc": true, "uts": true, "mounts": false, "loopback": true
        }}
    });
    let file = base.join("profile.json");
    fs::write(&file, profile.to_string()).unwrap();
    let mut run = Command::new(nono());
    if let Ok(user) = std::env::var("SUDO_UID") {
        // On the Ubuntu machine this test has administrator rights, and nono must not have them.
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
        .args(["--upstream-proxy", &door.to_string(), "--"])
        .args(command)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base.join("home"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("USER", "yard")
        .env("TMPDIR", "/tmp")
        .current_dir(base.join("work"));
    net.in_yard(move || run.output().unwrap())
}

/// The trap of the card, with the real nono 0.83.0: plain HTTP to a route on nono's list goes out
/// as `CONNECT name:80` and then the plain request, which reaches the route process whole. Every
/// other plain request is refused, and a route name of no route is never looked up.
#[test]
#[ignore = "needs nono 0.83.0 in target/nono, see \"Run the filter behind nono\" in ci.yml"]
fn behind_nono_a_route_answers_and_plain_http_stays_refused() {
    private_network(|net| {
        net.name("shop.example", &[PUBLIC]);
        net.name("other.sandyard.internal", &[PUBLIC]);
        let plain = net.server(PUBLIC, 80, "");
        let routed = Routed::start(
            net,
            Plan {
                servers: &[("shop.example", 443), ("shop.example", 80)],
                routes: vec![echo()],
                bound: Vec::new(),
                process: true,
            },
        );
        let names = [ECHO, "other.sandyard.internal", "shop.example"];
        let curl = |url: &str| {
            let command = ["curl", "-sS", "--max-time", "10", url];
            in_nono(net, routed.door, &names, &command)
        };
        let show = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
        let mut forbidden = Forbidden::watch(
            net,
            &[
                ("lookup of a route name", &wire("sandyard.internal")[..]),
                ("lookup of shop.example", b"\x04shop\x07example"),
                ("the plain request", b"secret"),
                ("lookup of echo", b"\x04echo"),
            ],
        );

        let page = curl(&format!("http://{ECHO}/some/path?q=1"));
        assert!(page.status.success(), "{}", show(&page));
        let text = String::from_utf8_lossy(&page.stdout);
        assert!(text.contains(TEXT), "{text}");
        assert!(text.contains("GET /some/path?q=1 HTTP/1.1"), "{text}");
        let (host, port, allowed, rule) = routed.decision(&mut Vec::new());
        assert_eq!(
            (host.as_str(), port, allowed, rule.as_str()),
            (ECHO, 80, true, "route")
        );
        routed.decision(&mut Vec::new());

        let mut decisions = Vec::new();
        let other_port = format!("http://{ECHO}:8080/x");
        for (url, target, rule) in [
            (
                "http://other.sandyard.internal/x",
                "other.sandyard.internal:80",
                "route-unknown",
            ),
            (
                other_port.as_str(),
                "echo.sandyard.internal:8080",
                "route-unknown",
            ),
            (
                "http://shop.example/secret",
                "shop.example:80",
                "plain-http",
            ),
        ] {
            let out = curl(url);
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains(TEXT),
                "{url}"
            );
            let (host, port, allowed, said) = routed.decision(&mut Vec::new());
            decisions.push((url, target, rule, format!("{host}:{port}"), allowed, said));
        }
        // What left the private network first, so that a lookup shows also when a decision is
        // wrong as well.
        forbidden.none_seen(&[
            "lookup of a route name",
            "lookup of shop.example",
            "the plain request",
        ]);
        assert!(plain.seen().is_empty());
        for (url, target, rule, asked, allowed, said) in decisions {
            assert_eq!((allowed, said.as_str()), (false, rule), "{url}");
            assert_eq!(asked, target);
        }
        // A lookup in the yard itself finds nothing, and nobody hears of it.
        let out = in_nono(net, routed.door, &names, &["getent", "hosts", ECHO]);
        assert_eq!(out.status.code(), Some(2), "{}", show(&out));
        forbidden.none_seen(&["lookup of echo"]);
    });
}

// ---------------------------------------------------------------------------
// Whole yards through the real program
// ---------------------------------------------------------------------------

/// Writes the test routes of this owner. Only a test build reads this file.
fn test_routes(owner: &Owner, text: &str) {
    let file = owner.paths().config_file.with_file_name("test-routes");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, text).unwrap();
}

/// What `tcpdump` sees of the name server on all interfaces, until it is stopped.
struct Lookups(Child, PathBuf);

impl Lookups {
    fn start(dir: &Path) -> Self {
        let file = dir.join("lookups");
        let mut child = Command::new("sudo")
            .args([
                "-n",
                "tcpdump",
                "-i",
                "any",
                "-n",
                "-l",
                "--immediate-mode",
                "port",
                "53",
            ])
            .stdout(File::create(&file).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = std::io::BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("listening on") {
            let read = std::io::BufRead::read_line(&mut err, &mut line).unwrap();
            assert!(read > 0, "{line}");
        }
        Self(child, file)
    }

    fn of(&self, name: &str) -> usize {
        std::thread::sleep(Duration::from_millis(500));
        let seen = fs::read_to_string(&self.1).unwrap();
        seen.lines().filter(|line| line.contains(name)).count()
    }
}

impl Drop for Lookups {
    fn drop(&mut self) {
        let pid = self.0.id().to_string();
        let _ = Command::new("sudo").args(["-n", "kill", &pid]).status();
        let _ = self.0.wait();
    }
}

/// A test route that answers a fixed text works from the yard, and its variable is part of the
/// run's plan. A name below `sandyard.internal` that the run does not have is refused, in a
/// `--live` yard by the filter with `route-unknown`, and never looked up. Plain HTTP to a real
/// name stays refused as in 0.1.
#[test]
fn a_test_route_works_from_the_yard_and_an_unknown_one_is_refused() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    test_routes(&owner, &format!("echo SANDYARD_TEST_ROUTE {TEXT}\n"));
    owner.rules("allowed_servers = [\"shop.example\"]\n");
    let lookups = Lookups::start(&owner.base);
    let script = "
        out=/home/yard/out
        {
          curl -sS --max-time 10 \"${SANDYARD_TEST_ROUTE}some/path?q=1\"; echo \"route $?\"
          curl -sS --max-time 10 -o /dev/null -w '%{http_code}' http://other.sandyard.internal/x
          echo \" other $?\"
          curl -sS --max-time 10 -o /dev/null -w '%{http_code}' http://shop.example/secret
          echo \" plain $?\"
          env | cut -d= -f1 | sort | tr '\\n' ' '
        } > $out.new 2>&1
        mv $out.new $out";
    for live in [false, true] {
        let mut words = vec![];
        if live {
            words.push("--live");
        }
        words.extend(["--", "/bin/sh", "-c", script]);
        let (code, _, err) = end(&mut owner.run(&words));
        assert_eq!(code, Some(0), "{err}");
        // The launcher shows the plan's variables, with the one of the route.
        let shown = err
            .lines()
            .find(|l| l.starts_with("Variables inside: "))
            .unwrap();
        assert!(shown.contains("SANDYARD_TEST_ROUTE"), "{shown}");
        let out = fs::read_to_string(owner.home("yard-1").join("out")).unwrap();
        assert!(
            out.contains(&format!("{TEXT}\nGET /some/path?q=1 HTTP/1.1\n")),
            "{out}"
        );
        assert!(out.contains("route 0"), "{out}");
        assert!(
            !out.contains("other 0") || !out.contains("200 other"),
            "{out}"
        );
        assert!(!out.contains("200 plain"), "{out}");
        assert!(out.contains("SANDYARD_TEST_ROUTE "), "{out}");

        let run = owner.runs().pop().unwrap();
        let log = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let events = read_run_log(&log).unwrap().events;
        let connection = |want_host: &str| {
            events
                .iter()
                .filter_map(|e| match e {
                    LogEvent::Connection {
                        host,
                        port,
                        decision,
                        rule,
                        source,
                        ..
                    } if host == want_host => Some((*port, *decision, rule.clone(), *source)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let route = connection(ECHO);
        let allowed = (
            80,
            ConnectionDecision::Allowed,
            "route".to_owned(),
            EventSource::Filter,
        );
        assert!(route.contains(&allowed), "{route:?}");
        let other = connection("other.sandyard.internal");
        let blocked =
            |rule: &str, source| (80, ConnectionDecision::Blocked, rule.to_owned(), source);
        if live {
            // nono's list is open, and the filter refuses the name itself.
            assert!(
                other.contains(&blocked("route-unknown", EventSource::Filter)),
                "{other:?}"
            );
        } else {
            // nono refuses a name that is not on its list before the filter sees it.
            assert!(
                other
                    .iter()
                    .all(|(_, d, _, _)| *d == ConnectionDecision::Blocked)
            );
            assert!(
                other.iter().any(|(_, _, _, s)| *s == EventSource::Nono),
                "{other:?}"
            );
        }
        let plain = connection("shop.example");
        assert!(
            plain.contains(&blocked("plain-http", EventSource::Filter)),
            "{plain:?}"
        );
        let (reason, _) = owner.end_in_log(&run);
        assert_eq!(reason, EndReason::CommandExited);
    }
    // No lookup of a route name left this computer. The control: one outside the yard is seen.
    assert_eq!(lookups.of("sandyard.internal"), 0);
    let _ = Command::new("getent")
        .args(["hosts", "control-lookup.sandyard.internal"])
        .status();
    wait_until("the control lookup is seen", WAIT, || {
        lookups.of("control-lookup.sandyard.internal") > 0
    });
    owner.nothing_is_left();
}

/// A run with a route starts and stops as fast as the same run without: the start does not wait
/// for the end of the route process, and the stop counts it among the parts that stay until the
/// filter has stopped.
#[test]
fn a_route_costs_no_seconds_at_start_and_stop() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let timed = || {
        let started = Instant::now();
        let (code, _, err) = end(&mut owner.run(&["--", "/bin/true"]));
        assert_eq!(code, Some(0), "{err}");
        (started.elapsed(), err)
    };
    // The first run makes the copy of the project.
    timed();
    let (without, _) = timed();
    test_routes(&owner, &format!("echo SANDYARD_TEST_ROUTE {TEXT}\n"));
    let (with, err) = timed();
    assert!(
        err.contains("SANDYARD_TEST_ROUTE"),
        "the run had no route: {err}"
    );
    println!("{without:?} without a route, {with:?} with one");
    assert!(
        with < without + Duration::from_secs(3),
        "{with:?} with a route, {without:?} without"
    );
    owner.nothing_is_left();
}

/// Step 4 of a start calls the rule check of a yard with pushing: when it cannot pass, the yard
/// does not start and the command never runs. The same yard without pushing starts.
#[test]
fn a_yard_with_pushing_starts_only_after_the_rule_check() {
    if !outside() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let project = sandyard::yards::identify_project(&owner.base.join("project")).unwrap();
    let paths = owner.paths();
    let share = paths.yards_dir.parent().unwrap();
    let dir = share.join("push/projects");
    let mut private = fs::DirBuilder::new();
    private.recursive(true).mode(0o700);
    private.create(share).unwrap();
    sandyard::upgrade::require(&paths).unwrap();
    private.create(&dir).unwrap();
    // First the App knows no project.
    store_app_for_test(&paths, 9, Some(b"no key"), None, &[]).unwrap();
    let config = ProjectPushConfig {
        project_id: project.project_id.clone(),
        repository: "owner/repo".to_owned(),
        repository_id: 7,
        installation_id: 8,
        app_id: 9,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    let file = dir.join(format!("{}.json", project.project_id));
    let mut written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .unwrap();
    written
        .write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
    drop(written);

    // The plan names pushing without asking GitHub, and leaves the rule check to the start.
    let plan = || {
        let request = sandyard::types::RunRequest {
            options: Default::default(),
            project_dir: owner.base.join("project"),
            preset: None,
            command: vec!["true".to_owned()],
            yard: None,
            unattended_flag: false,
            overrides: Default::default(),
            resolve: false,
            resolve_command: String::new(),
            live: false,
            read_only: Vec::new(),
            env: Vec::new(),
            detach_keys: None,
        };
        sandyard::run::plan_launch(&paths, request).unwrap()
    };
    let planned = plan();
    let without = planned.push_without_grant.map(|g| (g.app_id, g.has_record));
    assert_eq!(
        (planned.push, without),
        (false, Some((9, true))),
        "{planned:?}"
    );
    let grant = [(&*project.project_id, &*project.grant_id)];
    store_app_for_test(&paths, 9, Some(b"no key"), None, &grant).unwrap();
    let planned = plan();
    assert!(
        planned.push && planned.push_without_grant.is_none(),
        "{planned:?}"
    );

    // The stored key cannot sign, so the rule check refuses before it sends anything.
    let started = owner.home("yard-1").join("started");
    let (code, _, err) = end(&mut owner.script("touch /home/yard/started"));
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("sandyard: refused:"), "{err}");
    assert!(err.contains("not contain a PEM private key"), "{err}");
    assert!(!started.exists(), "the command ran");
    let run = owner.runs().pop().unwrap();
    assert_eq!(owner.end_in_log(&run).0, EndReason::StartRefused);

    // The control: without pushing the same yard starts.
    fs::remove_file(&file).unwrap();
    assert!(!plan().push);
    let (code, _, err) = end(&mut owner.script("touch /home/yard/started"));
    assert_eq!(code, Some(0), "{err}");
    assert!(started.exists());
    owner.nothing_is_left();
}
