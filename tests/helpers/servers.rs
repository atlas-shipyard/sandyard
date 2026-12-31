//! A private network with servers and name answers for the tests of the filter.
//!
//! [`private_network`] runs a test again inside namespaces of its own. There the test plays
//! "this computer", with the real program, the real lookup and the real address check:
//!
//! ```text
//! this computer: lo, v0 10.77.0.1 ── v1 10.77.0.2 ── outside: the name server and the
//!   (filter, capture)                                servers on "public" addresses
//! ```
//!
//! Each filter belongs to a [`Yard`], a network with loopback and nothing else. The filter gets
//! the port of the yard as from the wall helper, and the yard side connects there. No packet can
//! leave these networks. On GitHub `sudo` makes them, and here no administrator rights are
//! needed.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::needs::{self, Need};
use sandyard::filter::{FilterHandle, spawn_filter_program};
use sandyard::types::{AllowedServer, ConnectionDecision, FilterSpec, LogEvent, RunId};

const INSIDE: &str = "SANDYARD_TEST_PRIVATE_NETWORK";
/// "Public" addresses of the servers outside. The test network routes them to itself.
pub const PUBLIC: &str = "51.15.20.30";
pub const PUBLIC_2: &str = "51.15.20.31";
pub const PUBLIC_V6: &str = "2a01:e0a:1:2::30";
/// Inside addresses that answer after [`Network::servers_inside`]: private and "public" ones
/// of this computer, and then those of a neighbour in a connected network.
const OWN: [&str; 7] = [
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "10.77.0.1",
    "fd77::1",
    "51.15.21.40",
    "2a01:e0a:1:3::40",
];
const NEIGHBOURS: [&str; 3] = ["10.77.0.2", "51.15.22.2", "2a01:e0a:1:4::2"];
/// Inside addresses without a server: the ones of cloud machines, and 127.0.0.1 in IPv6.
pub const SILENT_INSIDE: [&str; 3] = ["169.254.169.254", "fd00:ec2::254", "64:ff9b::7f00:1"];
pub const WAIT: Duration = Duration::from_secs(10);

pub fn on_github() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true")
}

/// For tests that open very many connections.
pub fn skip_unless_github() -> bool {
    if !on_github() && std::env::var_os(INSIDE).is_none() {
        let name = thread::current().name().unwrap_or_default().to_owned();
        let line = format!("SKIPPED {name}: it opens very many connections and runs on GitHub\n");
        // Written past the test runner, which hides what a passing test prints.
        std::io::stderr().write_all(line.as_bytes()).unwrap();
    }
    !on_github()
}

/// Most memory that a filter with all its connections may need for itself, in KiB. Each of the 256
/// has two buffers and what is held back, 48 KiB together, and 2 MiB are for everything else. It is
/// a plain number, so that larger buffers do not raise it.
pub const FILTER_MEMORY: usize = 14 * 1024;

/// What the filter process needs for itself, in KiB. The pages of the program file do not count:
/// Linux decides how many of them it shows in the process, and it can drop them at any time. Of a
/// debug build they are two thirds of the whole, and differ by megabytes between computers.
pub fn memory_of(filter: &Filter) -> usize {
    let status = fs::read_to_string(format!("/proc/{}/status", filter.handle.pid())).unwrap();
    let part = |name: &str| -> usize {
        let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.split_whitespace().next().unwrap().parse().unwrap()
    };
    part("RssAnon:") + part("RssShmem:")
}

pub fn checked(command: &mut Command) -> Vec<u8> {
    let out = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{command:?} failed: {err}");
    out.stdout
}

fn ip(args: &str) {
    checked(Command::new("ip").args(args.split(' ')));
}

/// Runs `test` in a private network of its own. Everything in it ends with the test.
pub fn private_network(test: impl FnOnce(&Network)) {
    if std::env::var_os(INSIDE).is_some() {
        return test(&Network::new());
    }
    if needs::skip(&[Need::PrivateNetwork]) {
        return;
    }
    let name = thread::current().name().expect("test name").to_owned();
    let mut command = if on_github() {
        let mut sudo = Command::new("sudo");
        sudo.args(["-n", "unshare"]);
        sudo
    } else {
        let mut own = Command::new("unshare");
        own.args(["--user", "--map-root-user"]);
        own
    };
    command
        .args(["--net", "--mount", "--pid", "--fork", "--kill-child"])
        .arg("--mount-proc");
    // `sudo --preserve-env` without a list is ignored by some sudo programs, and the
    // inner test would then start again without this mark. Put the environment on
    // the command that `unshare` itself starts.
    if on_github() {
        command.arg("/usr/bin/env");
        for (key, value) in std::env::vars_os() {
            let mut pair = key;
            pair.push("=");
            pair.push(value);
            command.arg(pair);
        }
        command.arg(format!("{INSIDE}=1"));
    }
    command
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--include-ignored", "--nocapture"])
        .env(INSIDE, "1");
    let out = command.output().expect("unshare");
    let (text, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    // A skip in there would count as a pass, and nobody would see its line.
    let skipped = text.contains("SKIPPED") || err.contains("SKIPPED");
    assert!(
        out.status.success() && text.contains("1 passed") && !skipped,
        "in the private network:\n{text}\n{err}"
    );
    // Nobody sees the output of the inner test, so its mark is made again.
    if text.contains(super::TEST_BUILD) {
        super::test_build();
    }
}

/// Frames on v0, the only way from this computer to the outside.
pub struct Capture(File);

impl Capture {
    fn start() -> Self {
        let all = (libc::ETH_P_ALL as u16).to_be();
        // SAFETY: `link` is a complete address of its stated size, and the new descriptor
        // has no other owner.
        let fd = unsafe {
            let fd = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                i32::from(all),
            );
            let mut link: libc::sockaddr_ll = std::mem::zeroed();
            link.sll_family = libc::AF_PACKET as u16;
            link.sll_protocol = all;
            link.sll_ifindex = libc::if_nametoindex(c"v0".as_ptr()) as i32;
            let size = size_of_val(&link) as u32;
            let bound = libc::bind(fd, (&raw const link).cast(), size);
            assert!(
                fd >= 0 && link.sll_ifindex > 0 && bound == 0,
                "capture: {}",
                std::io::Error::last_os_error()
            );
            OwnedFd::from_raw_fd(fd)
        };
        Self(fd.into())
    }

    /// How many frames contained `bytes` since the last call.
    pub fn seen(&mut self, bytes: &[u8]) -> usize {
        thread::sleep(Duration::from_millis(100));
        let (mut frame, mut count) = (vec![0; 65536], 0);
        while let Ok(size) = self.0.read(&mut frame) {
            count += usize::from(frame[..size].windows(bytes.len()).any(|w| w == bytes));
        }
        count
    }
}

pub struct Network {
    outside: File,
    yard: File,
    names: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    pub files: tempfile::TempDir,
}

/// Gives this thread a new network with only loopback.
fn new_network() -> File {
    // SAFETY: changes only the network of the calling thread.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    ip("link set lo up");
    File::open("/proc/thread-self/ns/net").unwrap()
}

/// Moves this thread, and what it starts, into another network.
fn enter(network: &File) {
    // SAFETY: changes only the network of the calling thread.
    let moved = unsafe { libc::setns(network.as_raw_fd(), libc::CLONE_NEWNET) };
    assert_eq!(moved, 0, "setns: {}", std::io::Error::last_os_error());
}

impl Network {
    fn new() -> Self {
        let files = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        // The search domain is the trap of a usual Ubuntu: without an empty LOCALDOMAIN, a
        // name that is not found is looked up again with `.planted.example` behind it.
        for (name, text) in [
            ("hosts", "127.0.0.1 localhost\n"),
            ("nsswitch.conf", "hosts: files dns\n"),
            (
                "resolv.conf",
                "nameserver 10.77.0.2\nsearch planted.example\n",
            ),
        ] {
            let file = files.path().join(name);
            fs::write(&file, text).unwrap();
            let target = fs::canonicalize(format!("/etc/{name}")).unwrap();
            checked(Command::new("mount").arg("--bind").args([file, target]));
        }
        ip("link set lo up");
        let yard = thread::spawn(new_network).join().unwrap();
        let outside = thread::spawn(|| {
            let outside = new_network();
            ip(&format!(
                "link add v1 type veth peer name v0 netns {}",
                std::process::id()
            ));
            ip("addr add 10.77.0.2/24 dev v1");
            ip("addr add fd77::2/64 dev v1 nodad");
            ip("link set v1 up");
            for address in [PUBLIC, PUBLIC_2, PUBLIC_V6] {
                ip(&format!("addr add {address} dev lo"));
            }
            outside
        })
        .join()
        .unwrap();
        ip("addr add 10.77.0.1/24 dev v0");
        ip("addr add fd77::1/64 dev v0 nodad");
        ip("link set v0 up");
        ip("route add default via 10.77.0.2");
        ip("-6 route add default via fd77::2");
        let network = Self {
            outside,
            yard,
            names: Arc::default(),
            files,
        };
        network.serve_names();
        network
    }

    pub fn capture(&self) -> Capture {
        Capture::start()
    }

    /// Runs `work` outside, on a thread of its own.
    pub fn outside<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        Self::inside_of(&self.outside, work)
    }

    /// Runs `work` in the network of the yard, on a thread of its own.
    pub fn in_yard<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        Self::inside_of(&self.yard, work)
    }

    fn inside_of<T: Send + 'static>(
        network: &File,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let network = network.try_clone().unwrap();
        thread::spawn(move || {
            enter(&network);
            work()
        })
        .join()
        .unwrap()
    }

    /// The name server answers with exactly these addresses, and with "no such name" for
    /// every other name. A name without any address gets no answer at all.
    pub fn name(&self, name: &str, addresses: &[&str]) {
        let addresses = addresses.iter().map(|a| a.parse().unwrap()).collect();
        self.names
            .lock()
            .unwrap()
            .insert(name.to_owned(), addresses);
    }

    fn serve_names(&self) {
        let socket = self.outside(|| UdpSocket::bind("10.77.0.2:53").unwrap());
        let names = self.names.clone();
        thread::spawn(move || {
            let mut buffer = [0; 1500];
            while let Ok((size, from)) = socket.recv_from(&mut buffer) {
                if let Some(answer) = answer(&buffer[..size], &names.lock().unwrap()) {
                    let _ = socket.send_to(&answer, from);
                }
            }
        });
    }

    /// A server outside, on a "public" address.
    pub fn server(&self, address: &str, port: u16, greeting: &'static str) -> Server {
        let address = SocketAddr::new(address.parse().unwrap(), port);
        Server::on(
            self.outside(move || TcpListener::bind(address).unwrap()),
            greeting,
        )
    }

    /// Gives this computer and its neighbour "public" addresses as well, and puts a server on
    /// port 443 of every inside address.
    pub fn servers_inside(&self) -> Vec<(&'static str, Server)> {
        ip("addr add 51.15.21.40/32 dev lo");
        ip("addr add 2a01:e0a:1:3::40/128 dev lo");
        ip("addr add 51.15.22.1/24 dev v0");
        ip("addr add 2a01:e0a:1:4::1/64 dev v0 nodad");
        self.outside(|| {
            ip("addr add 51.15.22.2/24 dev v1");
            ip("addr add 2a01:e0a:1:4::2/64 dev v1 nodad");
        });
        let here = Server::on(TcpListener::bind("[::]:443").unwrap(), "");
        (OWN.into_iter().map(|address| (address, here.clone())))
            .chain(NEIGHBOURS.map(|address| (address, self.server(address, 443, ""))))
            .collect()
    }

    /// Starts a program outside and waits until it listens.
    pub fn program_outside(&self, mut command: Command, address: &str, port: u16) -> Killed {
        let child = self.outside(move || {
            command.stdin(Stdio::null()).stdout(Stdio::null());
            Killed(command.stderr(Stdio::null()).spawn().unwrap())
        });
        let address = SocketAddr::new(address.parse().unwrap(), port);
        until("the program listens", || {
            TcpStream::connect(address).is_ok()
        });
        child
    }

    /// Runs the real filter of this computer with this list.
    pub fn filter(&self, list: &[(&str, u16)]) -> Filter {
        Filter::start(spec(list))
    }

    /// The network of [`Network::in_yard`], to be given to a filter.
    pub fn yard(&self) -> Yard {
        Yard::inside(self.yard.try_clone().unwrap())
    }
}

/// The network of a yard, with the part of the wall helper that the filter sees: a process in
/// this network, and a private pair of sockets over which the port goes.
pub struct Yard {
    network: File,
    helper: Killed,
    channel: UnixStream,
    filters_end: Option<OwnedFd>,
}

impl Yard {
    pub fn new() -> Self {
        Self::inside(thread::spawn(new_network).join().unwrap())
    }

    fn inside(network: File) -> Self {
        let (channel, end) = UnixStream::pair().unwrap();
        Self {
            helper: Network::inside_of(&network, || {
                Killed(Command::new("sleep").arg("600").spawn().unwrap())
            }),
            network,
            channel,
            filters_end: Some(end.into()),
        }
    }

    pub fn helper_pid(&self) -> u32 {
        self.helper.0.id()
    }

    pub fn port(&self) -> TcpListener {
        self.listen("127.0.0.1")
    }

    pub fn listen(&self, address: &'static str) -> TcpListener {
        Network::inside_of(&self.network, move || {
            TcpListener::bind((address, 0)).unwrap()
        })
    }

    pub fn connect(&self, door: SocketAddr) -> std::io::Result<TcpStream> {
        connect_in(&self.network, door)
    }

    /// Runs a command in the network of the yard.
    pub fn output(&self, command: &mut Command) -> Output {
        let network = &self.network;
        thread::scope(|scope| {
            let work = scope.spawn(move || {
                enter(network);
                command.output().unwrap()
            });
            work.join().unwrap()
        })
    }

    /// Starts the filter of this yard, once, and hands `port` over to it.
    pub fn filter(&mut self, spec: &FilterSpec, port: OwnedFd, events: OwnedFd) -> FilterHandle {
        let spec = FilterSpec {
            helper_pid: self.helper_pid(),
            ..spec.clone()
        };
        super::pass(&self.channel, &[port.as_raw_fd()]);
        let end = self.filters_end.take().expect("one filter for each yard");
        let program = PathBuf::from(env!("CARGO_BIN_EXE_sandyard"));
        spawn_filter_program(&program, &spec, end, events).unwrap()
    }
}

pub fn connect_in(network: &File, door: SocketAddr) -> std::io::Result<TcpStream> {
    Network::inside_of(network, move || TcpStream::connect(door))
}

pub struct Killed(pub Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < WAIT, "waited too long until {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn answer(query: &[u8], names: &HashMap<String, Vec<IpAddr>>) -> Option<Vec<u8>> {
    let (mut name, mut at) = (String::new(), 12);
    while *query.get(at)? != 0 {
        let end = at + 1 + usize::from(query[at]);
        name += &String::from_utf8_lossy(query.get(at + 1..end)?);
        name.push('.');
        at = end;
    }
    let kind = *query.get(at + 2)?;
    let found = names.get(name.trim_end_matches('.'));
    if found.is_some_and(Vec::is_empty) {
        return None;
    }
    let data: Vec<Vec<u8>> = (found.into_iter().flatten())
        .filter_map(|address| match (address, kind) {
            (IpAddr::V4(a), 1) => Some(a.octets().to_vec()),
            (IpAddr::V6(a), 28) => Some(a.octets().to_vec()),
            _ => None,
        })
        .collect();
    let mut out = query[..2].to_vec();
    let code = if found.is_some() { 0x80 } else { 0x83 };
    out.extend([0x81, code, 0, 1, 0, data.len() as u8, 0, 0, 0, 0]);
    out.extend(&query[12..at + 5]);
    for address in data {
        out.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 0, 0, address.len() as u8]);
        out.extend(address);
    }
    Some(out)
}

/// Records what each connection sent, and sends it back behind the greeting.
#[derive(Clone)]
pub struct Server(Arc<Mutex<Vec<Vec<u8>>>>);

impl Server {
    pub fn on(listener: TcpListener, greeting: &'static str) -> Self {
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let server = Self(seen.clone());
        thread::spawn(move || {
            for mut connection in listener.incoming().map_while(Result::ok) {
                let seen = seen.clone();
                let number = seen.lock().unwrap().len();
                seen.lock().unwrap().push(Vec::new());
                thread::spawn(move || {
                    let _ = connection.write_all(greeting.as_bytes());
                    let mut buffer = [0; 4096];
                    while let Ok(size @ 1..) = connection.read(&mut buffer) {
                        seen.lock().unwrap()[number].extend(&buffer[..size]);
                        let _ = connection.write_all(&buffer[..size]);
                    }
                    let _ = connection.write_all(b"<end>");
                });
            }
        });
        server
    }

    /// What each connection sent so far. No entry means that nobody connected.
    pub fn seen(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
}

pub fn spec(list: &[(&str, u16)]) -> FilterSpec {
    FilterSpec {
        run_id: RunId::new("test").unwrap(),
        helper_pid: 0, // `Yard::filter` fills it in.
        allowed_servers: (list.iter())
            .map(|(host, port)| AllowedServer {
                host: (*host).to_owned(),
                port: *port,
            })
            .collect(),
        extra_own_addresses: Vec::new(),
        request_timeout_ms: 1000,
        dns_timeout_ms: 5000,
    }
}

/// A running filter, seen from the yard and from the supervisor.
pub struct Filter {
    pub handle: FilterHandle,
    pub door: SocketAddr,
    pub yard: Yard,
    events: mpsc::Receiver<LogEvent>,
}

pub fn read_events(pipe: std::io::PipeReader) -> mpsc::Receiver<LogEvent> {
    let (send, events) = mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(pipe)) {
            let event = serde_json::from_str(&line.unwrap()).expect("an event");
            let _ = send.send(event);
        }
    });
    events
}

impl Filter {
    pub fn start(spec: FilterSpec) -> Self {
        Self::of(Yard::new(), spec)
    }

    pub fn of(mut yard: Yard, spec: FilterSpec) -> Self {
        let (reader, writer) = std::io::pipe().unwrap();
        let port = yard.port();
        let door = port.local_addr().unwrap();
        let mut handle = yard.filter(&spec, port.into(), writer.into());
        handle.wait_ready().unwrap();
        Self {
            handle,
            door,
            yard,
            events: read_events(reader),
        }
    }

    pub fn send(&self, request: &[u8]) -> TcpStream {
        let mut yard = self.yard.connect(self.door).unwrap();
        yard.set_read_timeout(Some(WAIT)).unwrap();
        yard.write_all(request).unwrap();
        yard
    }

    /// Asks for `name:port` like nono, and returns the status and the open connection.
    pub fn ask(&self, target: &str) -> (u16, TcpStream) {
        let mut yard = self.send(request(target).as_bytes());
        (status(&mut yard), yard)
    }

    pub fn event(&self) -> Event {
        let event = self.events.recv_timeout(WAIT).expect("an event");
        Event::from(event)
    }

    /// The last events, after the filter has ended.
    pub fn rest(&self) -> Vec<Event> {
        self.events.iter().map(Event::from).collect()
    }

    /// Asks for `target`, expects a refusal before the 200, and compares its event.
    pub fn refuses(&self, target: &str, rule: &str) {
        let (status, _) = self.ask(target);
        assert_eq!(status, 403, "{target}");
        let event = self.event();
        assert_eq!((event.allowed, event.rule.as_str()), (false, rule));
        assert_eq!(format!("{}:{}", event.host, event.port), target);
    }
}

pub fn request(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
}

/// Reads the first answer up to its empty line.
pub fn status(yard: &mut TcpStream) -> u16 {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if yard.read(&mut byte).expect("an answer") == 0 {
            return 0;
        }
        head.extend(byte);
    }
    String::from_utf8_lossy(&head[9..12]).parse().unwrap()
}

/// Everything until the connection ends. A reset counts as an end.
pub fn read_rest(yard: &mut TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        match yard.read(&mut buffer) {
            Ok(0) => return all,
            Ok(size) => all.extend(&buffer[..size]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return all,
            Err(e) => panic!("the connection did not end: {e}"),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Event {
    pub host: String,
    pub port: u16,
    pub allowed: bool,
    pub rule: String,
    pub address: Option<String>,
    pub bytes: (u64, u64),
    pub count: u64,
}

impl From<LogEvent> for Event {
    fn from(event: LogEvent) -> Self {
        match event {
            LogEvent::Connection {
                host,
                port,
                decision,
                rule,
                address,
                bytes_sent,
                bytes_received,
                count,
                ..
            } => Self {
                host,
                port,
                allowed: decision == ConnectionDecision::Allowed,
                rule,
                address: address.map(|a| a.to_string()),
                bytes: (bytes_sent, bytes_received),
                count,
            },
            other => panic!("not an event of a filter: {other:?}"),
        }
    }
}

/// A ClientHello with one extension of `size` bytes, in records of at most `record` bytes.
pub fn client_hello(size: usize, record: usize) -> Vec<u8> {
    let mut hello = vec![3, 3];
    hello.extend([7; 32]); // random
    hello.extend([4, 1, 2, 3, 4]); // session
    hello.extend([0, 4, 0x13, 1, 0x13, 2]); // ciphers
    hello.extend([1, 0]); // compression
    hello.extend((size as u16 + 4).to_be_bytes());
    hello.extend([0, 51]); // key share
    hello.extend((size as u16).to_be_bytes());
    hello.extend(vec![9; size]);
    let mut message = vec![1, 0];
    message.extend((hello.len() as u16).to_be_bytes());
    message.extend(hello);
    let mut out = Vec::new();
    for part in message.chunks(record) {
        out.extend([22, 3, 1]);
        out.extend((part.len() as u16).to_be_bytes());
        out.extend(part);
    }
    out
}

/// Certificates that the test makes for this one server name. Returns the authority's file
/// and the file with the server's key and certificate.
pub fn certificate(files: &std::path::Path, name: &str) -> (PathBuf, PathBuf) {
    let (ca, key, server) = (
        files.join("ca.pem"),
        files.join("key.pem"),
        files.join("server.pem"),
    );
    checked(
        Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            ])
            .args(["-subj", "/CN=Sandyard test", "-addext"])
            .arg(format!("subjectAltName=DNS:{name}"))
            .args(["-keyout".as_ref(), key.as_os_str()])
            .args(["-out".as_ref(), ca.as_os_str()]),
    );
    let both = [fs::read(&key).unwrap(), fs::read(&ca).unwrap()].concat();
    fs::write(&server, both).unwrap();
    (ca, server)
}

/// A reserved non-ephemeral loopback port held on `127.0.0.1` and (when available) `[::1]`.
/// Dropping shuts both listeners down first so a sibling test's concurrent `fork` cannot keep
/// the address occupied until it runs its program.
pub struct BoundLoopbackPort {
    v4: TcpListener,
    v6: Option<TcpListener>,
}

impl BoundLoopbackPort {
    pub fn port(&self) -> u16 {
        self.v4.local_addr().unwrap().port()
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.v4.local_addr()
    }

    pub fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        self.v4.accept()
    }

    pub fn incoming(&self) -> std::net::Incoming<'_> {
        self.v4.incoming()
    }
}

impl Drop for BoundLoopbackPort {
    fn drop(&mut self) {
        shutdown_listener(&self.v4);
        if let Some(v6) = &self.v6 {
            shutdown_listener(v6);
        }
    }
}

/// Shuts a listening socket down so any `fork`-inherited copy cannot hold the address open.
pub fn shutdown_listener(listener: &TcpListener) {
    // SAFETY: `listener` owns an open socket fd, and `shutdown` takes plain integers.
    let _ = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
}

/// Binds a free loopback port outside Linux's ephemeral port range (`ip_local_port_range`) so
/// concurrent `bind(0)` or `connect()` calls in other processes cannot steal the port after the
/// returned reservation is dropped. Holds `[::1]:port` alongside `127.0.0.1:port` when IPv6
/// loopback is available, and prefers ports outside `src/prove.rs`'s `16_384..32_768` range.
/// Do not give the same number to two tests in this process between probing and publishing.
pub fn bind_non_ephemeral_loopback_excluding(exclude: &[u16]) -> BoundLoopbackPort {
    use std::collections::BTreeSet;
    use std::hash::{BuildHasher, RandomState};
    use std::net::{Ipv6Addr, SocketAddrV6};

    static CLAIMED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    let check_v6 = TcpListener::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)).is_ok();
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
    let mut limits = range.split_whitespace().map(|s| s.parse::<u16>().unwrap());
    let ephemeral = limits.next().unwrap()..=limits.next().unwrap();
    let prove_range = 16_384..32_768;

    let low: u16 = 10_000;
    let mut ports: Vec<u16> = (low..=u16::MAX)
        .filter(|p| !ephemeral.contains(p) && !prove_range.contains(p))
        .collect();
    let mut fallback: Vec<u16> = (low..=u16::MAX)
        .filter(|p| !ephemeral.contains(p) && prove_range.contains(p))
        .collect();
    let seed = RandomState::new().hash_one(std::process::id());
    if !ports.is_empty() {
        let by = (seed % ports.len() as u64) as usize;
        ports.rotate_left(by);
    }
    if !fallback.is_empty() {
        let by = (seed % fallback.len() as u64) as usize;
        fallback.rotate_left(by);
    }
    ports.extend(fallback);

    let mut claimed = CLAIMED.lock().unwrap();
    for port in ports {
        if exclude.contains(&port) || claimed.contains(&port) {
            continue;
        }
        if let Ok(v4) = TcpListener::bind(("127.0.0.1", port)) {
            let v6 = if check_v6 {
                let addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
                match TcpListener::bind(addr) {
                    Ok(listener) => Some(listener),
                    Err(_) => {
                        shutdown_listener(&v4);
                        continue;
                    }
                }
            } else {
                None
            };
            claimed.insert(port);
            return BoundLoopbackPort { v4, v6 };
        }
    }
    panic!("no free loopback port outside {ephemeral:?}");
}
