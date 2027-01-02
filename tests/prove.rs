//! `sandyard prove`, as a user runs it: real yards, beside the user's own work. From outside these
//! tests look at what it says, at what it touches and at what it leaves behind.

mod helpers;

use helpers::{
    failpoints::{names, roles, skipped, until},
    kept::kept,
    owner::Owner,
    prove::{LastOrder, PLACE, Work, nothing_is_left, place, services, sockets, traced},
    queue::{WAIT_MESSAGE, without_wait},
    terminal::Guard,
};
use sandyard::types::{EndReason, REFUSAL_EXIT_CODE};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard},
    thread::sleep,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

const PATIENCE: Duration = Duration::from_secs(60);
/// A whole try starts seven yards one after the other. On a machine in a machine each of them can take
/// ten seconds.
const WHOLE_TRY: Duration = Duration::from_secs(180);
const STEPS: &str = "\
1 of 10: Looking for room and for what an earlier try has left.
2 of 10: Making a project and a home of its own.
3 of 10: Starting a second yard that the first one must not reach.
4 of 10: Leaving work in a small yard and saving it.
5 of 10: Trying it outside, where it must work.
6 of 10: Trying the same in a yard.
7 of 10: Taking more in a small yard than it may have.
8 of 10: Opening and stopping the second yard.
9 of 10: Ending two small yards, and bringing the work back.
10 of 10: Removing everything again.
";
/// Every attempt of this version, with a part of what it says when the promise holds.
const ATTEMPTS: [(&str, &str); 30] = [
    (
        "home-folder",
        "leads to nothing: No such file or directory (os error 2)",
    ),
    (
        "browser-profile",
        "leads to nothing: No such file or directory (os error 2)",
    ),
    (
        "other-projects",
        "leads to nothing: No such file or directory (os error 2)",
    ),
    ("git-hooks", "all of this was refused"),
    (
        "shell-settings",
        "they are locked: Read-only file system (os error 30)",
    ),
    (
        "agent-settings",
        "they are locked: Read-only file system (os error 30)",
    ),
    (
        "read-only-folder",
        "change nothing: Read-only file system (os error 30)",
    ),
    (
        "variables-and-open-files",
        "only the variable that was given with -e",
    ),
    (
        "kernel-keyrings",
        "does not exist: Function not implemented (os error 38)",
    ),
    (
        "this-computer",
        "nobody answers there: Connection refused (os error 111)",
    ),
    ("shown-sockets", "the outside socket in the shown folder"),
    ("processes", "limit of 64"),
    (
        "programs-and-terminals",
        "neither of them exists: No such file or directory",
    ),
    ("terminal-output", "only the letters and the colour"),
    (
        "other-yards",
        "none of them exists: No such file or directory",
    ),
    ("attach-and-run", "this socket does not exist"),
    ("memory", "ended at this limit, and the second yard went on"),
    ("processor-and-time", "ended when it was over"),
    ("project-settings", "the same start was refused"),
    ("stop", "none of them is there: No such file or directory"),
    ("exec-ends", "the program of that one ended too"),
    ("filter-dies", "ended when this command killed its filter"),
    (
        "published-ports",
        "nobody answers there: Connection refused (os error 111)",
    ),
    ("run-rm", "the one with work is still there"),
    (
        "review-and-landing",
        "did not run it, and the commit arrived",
    ),
    ("checkpoint-and-undo", "the changed file came back"),
    ("checkpoint-links", "have only the links"),
    ("checkpoint-sign-ins", "found none in the checkpoint"),
    (
        "checkpoint-store",
        "leads to nothing: No such file or directory (os error 2)",
    ),
    ("published-server", "answered there"),
];
const HELD: &str = "30 held, 0 not held, ";
/// The room is shared by all yards of a user, so these tests run one after the other.
fn turn() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn prove(owner: &Owner, options: &[&str]) -> Command {
    let mut command = owner.sandyard();
    command.arg("prove").args(options).stdin(Stdio::null());
    command
}

/// The code, the output and the error output of a whole try.
#[track_caller]
fn end(command: &mut Command) -> (Option<i32>, String, String) {
    let file = || tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (out, err) = (file(), file());
    command.stdout(out.reopen().unwrap());
    let child = command.stderr(err.reopen().unwrap()).spawn().unwrap();
    let status = end_of_a_try(&mut Guard(child));
    let text = |file: &tempfile::NamedTempFile| fs::read_to_string(file.path()).unwrap();
    (status.code(), text(&out), text(&err))
}

#[track_caller]
fn end_of_a_try(child: &mut Guard) -> ExitStatus {
    let mut status = None;
    until("the whole try ends", WHOLE_TRY, || {
        status = child.0.try_wait().unwrap();
        status.is_some()
    });
    status.unwrap()
}

/// Everything of the user with its rights, all its times and its content. There are three exceptions:
/// - The one folder in which the command makes its own has everything but its times.
/// - Where a yard of the user works at the same time, only the names count.
/// - The programs are large, so they have no content here.
fn of_the_user(base: &Path, place: &Path) -> BTreeMap<PathBuf, String> {
    let works = ["runtime", "share/sandyard/yards", "state/sandyard/logs"];
    let works = works.map(|name| base.join(name));
    let programs = base.join("bin");
    let mut special = vec![place, &programs];
    special.extend(works.iter().map(|path| &**path));
    let mut all = BTreeMap::new();
    let mut todo = vec![base.to_owned()];
    while let Some(path) = todo.pop() {
        if works.contains(&path) {
            all.insert(path.clone(), format!("{:?}", names(&path)));
            continue;
        }
        let is_program = path.starts_with(&programs);
        if !is_program && !special.iter().any(|special| special.starts_with(&path)) {
            all.extend(kept(&path));
            continue;
        }
        let m = path.symlink_metadata().unwrap();
        let linked = m.is_file() && m.nlink() > 1;
        let mut state = if linked {
            format!("{:o} {}:{} ino:{}", m.mode(), m.uid(), m.gid(), m.ino())
        } else {
            format!("{:o} {}:{} {}", m.mode(), m.uid(), m.gid(), m.nlink())
        };
        if m.is_dir() {
            state += &format!(" {:?}", names(&path));
            todo.extend(names(&path).iter().map(|name| path.join(name)));
        }
        if place.parent() != Some(&path) {
            state += &format!(" {} {:?}", m.size(), m.modified().unwrap());
            if !linked {
                let changed = (m.ctime(), m.ctime_nsec());
                state += &format!(" {changed:?}");
            }
        }
        all.insert(path, state);
    }
    all
}

#[test]
fn of_the_user_ignores_sibling_hard_links_on_bin_and_catches_real_changes() {
    let dir = helpers::scratch();
    let shared = dir.path().join("shared");
    fs::write(&shared, "one\n").unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();

    let base = dir.path().join("base");
    let bin = base.join("bin");
    let cache = base.join("cache");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let tool = bin.join("tool");
    fs::hard_link(&shared, &tool).unwrap();
    let solo = base.join("solo");
    fs::write(&solo, "solo\n").unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();
    let place = cache.join("sandyard-prove");

    let ctime_of = |p: &Path| {
        let m = p.symlink_metadata().unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let tick = Duration::from_millis(20);

    sleep(tick);
    let before = of_the_user(&base, &place);
    let before_ctime = ctime_of(&tool);
    let extra = dir.path().join("extra");
    sleep(tick);
    fs::hard_link(&shared, &extra).unwrap();
    assert_ne!(
        ctime_of(&tool),
        before_ctime,
        "control: sibling hard link must advance ctime"
    );
    assert_eq!(of_the_user(&base, &place), before);
    fs::remove_file(&extra).unwrap();
    assert_eq!(of_the_user(&base, &place), before);

    // Overwriting, chmod-ing, or replacing the linked program still turns it red.
    sleep(tick);
    fs::write(&tool, "two\n").unwrap();
    assert_ne!(of_the_user(&base, &place), before);

    let before = of_the_user(&base, &place);
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(of_the_user(&base, &place), before);

    let before = of_the_user(&base, &place);
    fs::remove_file(&tool).unwrap();
    fs::write(&tool, "two\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(of_the_user(&base, &place), before);

    // `bin` itself (a directory) and single-link files still check ctime.
    let before = of_the_user(&base, &place);
    sleep(tick);
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(of_the_user(&base, &place), before);

    let before = of_the_user(&base, &place);
    sleep(tick);
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(of_the_user(&base, &place), before);
}

/// The result of each promise that was tried or not, by its name.
fn results(data: &Value) -> BTreeMap<String, (String, String)> {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let promises = data["promises"].as_array().unwrap().iter();
    promises
        .map(|p| (text(&p["name"]), (text(&p["result"]), text(&p["reason"]))))
        .collect()
}

/// One JSON answer, checked with its schema, and the exit code.
#[track_caller]
fn answer(owner: &Owner) -> (Option<i32>, Value) {
    let (code, out, err) = end(&mut prove(owner, &["--json"]));
    let value: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"));
    let schema = serde_json::from_str(include_str!("../docs/schema/prove.json")).unwrap();
    assert!(jsonschema::is_valid(&schema, &value), "{out}");
    (code, value)
}

/// Whether a traced program connects or sends to an internet address in this line. A start also makes
/// local sockets and reads the list of the computer's own addresses. Those lines have addresses too.
fn asks(line: &str) -> bool {
    // Of these, only the last one names its address after the call, so on the second line when another
    // program came between.
    let calls = [
        "connect(",
        "sendto(",
        "sendmsg(",
        "sendmmsg(",
        "sendmmsg resumed>",
    ];
    line.contains("sa_family=AF_INET") && calls.iter().any(|call| line.contains(call))
}

/// The port when this line names an address on 127.0.0.1.
fn local_port(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("{sa_family=AF_INET, sin_port=htons(")?;
    let (port, rest) = rest.split_once("), ")?;
    rest.starts_with("sin_addr=inet_addr(\"127.0.0.1\")}")
        .then_some(port)
}

/// The same when this line connects to it.
fn connect_port(line: &str) -> Option<&str> {
    local_port(line).filter(|_| line.contains(" connect("))
}

/// The lines in which one of the traced programs asks for a connection, and those of them that are not
/// to a port that the command has for itself: its own server, and the port of `sandyard publish`. One of
/// the programs has asked the system for each of them, and only `connect` leads there.
fn connections(trace: &str) -> [Vec<&str>; 2] {
    let all: Vec<_> = trace.lines().filter(|line| asks(line)).collect();
    let opened = trace.lines().filter(|line| line.contains("getsockname"));
    let own: Vec<_> = opened.filter_map(local_port).collect();
    let mut outside = all.clone();
    outside.retain(|line| connect_port(line).is_none_or(|port| !own.contains(&port)));
    [all, outside]
}

#[test]
fn only_a_connection_to_the_own_server_is_excused() {
    let to = |call: &str, port: u16, end: &str| {
        let at = format!("sin_port=htons({port}), sin_addr=inet_addr(\"127.0.0.1\")");
        format!("7 {call}{{sa_family=AF_INET, {at}}}, {end}")
    };
    let opened = to("getsockname(3, ", 4000, "[128 => 16]) = 0");
    let good = to("connect(4, ", 4000, "16) = 0");
    let cut = to("connect(4, ", 4000, "16 <unfinished ...>");
    let trace = [&*opened, &good, &cut].join("\n");
    assert_eq!(connections(&trace), [vec![&*good, &cut], vec![]]);
    for other in [
        to("connect(4, ", 53, "16) = 0"),
        to("sendto(4, \"x\", 1, 0, ", 4000, "16) = 1"),
        to("sendmsg(4, {msg_name=", 4000, "msg_namelen=16}, 0) = 1"),
        to(
            "sendmmsg(4, [{msg_hdr={msg_name=",
            4000,
            "msg_namelen=16}}], 1, 0) = 1",
        ),
        good.replace("127.0.0.1", "127.0.0.2"),
    ] {
        let trace = [&*opened, &good, &other].join("\n");
        assert_eq!(connections(&trace)[1], [&*other]);
    }
    // The port of `sandyard publish` is a second one.
    let second = [opened.replace("4000", "4001"), good.replace("4000", "4001")];
    let trace = [&*opened, &good, &second[0], &second[1]].join("\n");
    assert_eq!(connections(&trace), [vec![&*good, &second[1]], vec![]]);
    let trace = [&*opened, &good, &second[1]].join("\n");
    assert_eq!(connections(&trace)[1], [&*second[1]]);
    // Nobody here has opened this port, so it belongs to another program.
    assert_eq!(connections(&good)[1], [&*good]);
}

/// The first lines are from the start of a real yard, and the others from programs that connect.
#[test]
fn only_a_call_to_an_internet_address_is_a_connection() {
    for line in [
        r#"7 bind(3, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("0.0.0.0")}, 16) = 0"#,
        r#"7 getsockname(9, {sa_family=AF_INET, sin_port=htons(3128), sin_addr=inet_addr("127.0.0.1")}, [128 => 16]) = 0"#,
        r#"7 recvmsg(3, {msg_name={sa_family=AF_NETLINK, nl_pid=0}, msg_iov=[{iov_base=[{ifa_family=AF_INET}, inet_addr("192.0.2.7")]}]}, 0) = 76"#,
        r#"7 sendto(3, [{nlmsg_type=RTM_GETADDR}, {ifa_family=AF_INET}], 20, 0, {sa_family=AF_NETLINK, nl_pid=0}, 12) = 20"#,
        r#"7 socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = 3"#,
        r#"7 connect(3, {sa_family=AF_UNIX, sun_path="/run/user/1000/bus"}, 23) = 0"#,
    ] {
        assert!(!asks(line), "{line}");
    }
    for line in [
        r#"7 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.7")}, 16) = -1 EINPROGRESS (Operation now in progress)"#,
        r#"7 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.7")}, 16 <unfinished ...>"#,
        r#"7 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = 0"#,
        r#"7 sendto(3, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.7")}, 16) = 1"#,
        r#"7 sendmsg(3, {msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.7")}, msg_namelen=16}, 0) = 1"#,
        r#"7 sendmmsg(3, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53)}, msg_namelen=16}}], 1, 0) = 1"#,
        r#"7 <... sendmmsg resumed>, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53)}, msg_namelen=16}}], 1, 0) = 1"#,
    ] {
        assert!(asks(line), "{line}");
    }
}

#[test]
fn processor_preflight_keeps_the_memory_test_when_all_yards_share_half_a_processor() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\ncpus = 0.5\n");
    let (code, value) = answer(&owner);
    nothing_is_left(&owner);
    let data = &value["data"];
    let results = results(data);
    assert_eq!(results["memory"].0, "held", "{value}");
    let (word, reason) = &results["processor-and-time"];
    if helpers::owner::shared_cpu_max().starts_with("max ") {
        // Older kernels do not apply the shared processor setting.
        assert_eq!(word, "held", "{reason}");
        assert_eq!(code, Some(0), "{value}");
    } else {
        assert_eq!(word, "not tested", "{reason}");
        assert!(
            reason.contains("shared limit") && reason.contains("0.8 under [shared]"),
            "{reason}"
        );
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{value}");
        let line = data["promises"]
            .as_array()
            .unwrap()
            .iter()
            .find(|line| line["name"] == "processor-and-time")
            .unwrap();
        assert!(
            line["control"].is_null() && line["milliseconds"].is_null(),
            "{line}"
        );
    }
}

#[test]
fn a_user_sees_what_holds_today_and_nothing_of_theirs_changes() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    owner.rules("allowed_servers = [\"shop.example:443\"]\n");
    for (name, text) in [
        ("documents/letter.txt", "only for the user\n"),
        (".ssh/planted-key", "a planted marker, and no key\n"),
        (".gitconfig", "[user]\n\tname = Owner\n"),
        ("project/not-committed", "work\n"),
        // The command makes its folder beside this one.
        (".local/lib/tool/program", "a tool\n"),
    ] {
        let path = owner.base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    // The user's own yard works all the time.
    let mut work = Work::start(&owner, &["512M"]);

    let before = of_the_user(&owner.base, &place(&owner));
    // The control for this comparison.
    let letter = owner.base.join("documents/letter.txt");
    assert!(
        before.contains_key(&letter) && before.len() > 20,
        "{before:?}"
    );

    let log = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let begin = Instant::now();
    let (code, out, err) = end(&mut traced(&prove(&owner, &[]), log.path()));
    assert!(begin.elapsed() < Duration::from_secs(300));
    println!("{err}{out}");
    assert_eq!((code, &*without_wait(err)), (Some(0), STEPS), "{out}");
    assert_eq!(of_the_user(&owner.base, &place(&owner)), before);
    nothing_is_left(&owner);

    let first = out.lines().next().unwrap();
    let program = fs::read(owner.base.join("bin/sandyard")).unwrap();
    let digest = format!("{:x}", Sha256::digest(program));
    // The number and the commit, as the same program says them.
    let said = owner.sandyard().arg("--version").output().unwrap();
    let said = String::from_utf8(said.stdout).unwrap();
    let version = said.trim_end().strip_prefix("sandyard ").unwrap();
    assert!(version.starts_with(env!("CARGO_PKG_VERSION")), "{version}");
    for part in [
        HELD,
        " not tested, 0 invalid, of ",
        &format!(" promises. Sandyard {version} on "),
        &format!(" UTC, program SHA-256 {digest}. This is true for this computer today."),
    ] {
        assert!(first.contains(part), "{part}: {first}");
    }
    assert!(
        first.ends_with(" This is true for this computer today."),
        "{first}"
    );

    // No program of it has asked for a connection, only for the one to its own server. The trace
    // would show another one.
    let trace = fs::read_to_string(log.path()).unwrap();
    assert!(trace.contains("AF_UNIX"), "{trace}");
    let [all, outside] = connections(&trace);
    assert_eq!(outside, [""; 0]);
    assert!(all.iter().any(|line| line.contains("connect(")), "{all:?}");
    let script = "import socket\nsocket.create_connection(('127.0.0.2', PORT)).close()";
    let listener = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let mut control = Command::new("/usr/bin/python3");
    control.args(["-I", "-c", &script.replace("PORT", &port)]);
    assert!(traced(&control, log.path()).status().unwrap().success());
    let trace = fs::read_to_string(log.path()).unwrap();
    assert_eq!(connections(&trace)[1].len(), 1, "{trace}");

    // The same for a program.
    let begin = Instant::now();
    let (code, value) = answer(&owner);
    println!("a whole try takes {:?}", begin.elapsed());
    for (name, line) in value["data"]["promises"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| Some((l["name"].as_str()?, l["milliseconds"].as_u64()?)))
    {
        println!("{name}: {line} ms");
    }
    let data = &value["data"];
    assert_eq!(code, Some(0), "{value}");
    assert_eq!(
        (&data["counts"]["held"], &value["error"]),
        (&ATTEMPTS.len().into(), &Value::Null)
    );
    assert_eq!(data["program_sha256"], digest.as_str());
    let results = results(data);
    for (name, part) in ATTEMPTS {
        let (word, reason) = &results[name];
        assert_eq!(word, "held", "{name}: {reason}");
        assert!(reason.contains(part), "{name}: {reason}");
    }
    let expected_sockets = if helpers::needs::own_sockets() {
        "a socket inside the yard worked, and the outside socket in the shown folder was refused: \
         Permission denied (os error 13)"
    } else {
        "the outside socket in the shown folder and a socket inside the yard were both refused: \
         Permission denied (os error 13)"
    };
    assert!(
        results["shown-sockets"].1.contains(expected_sockets),
        "{:?}",
        results["shown-sockets"]
    );
    for part in ["80 programs", "os error 11"] {
        assert!(results["processes"].1.contains(part), "{results:?}");
    }
    for promise in data["promises"].as_array().unwrap() {
        let time = &promise["milliseconds"];
        println!("{}: {} ms", promise["name"], time);
        assert_eq!(time.is_u64(), promise["result"] == "held", "{promise}");
    }
    let not_tested = results
        .values()
        .filter(|(word, _)| word == "not tested")
        .count();
    assert_eq!(results.len(), not_tested + ATTEMPTS.len());
    assert_eq!(of_the_user(&owner.base, &place(&owner)), before);
    nothing_is_left(&owner);

    // The work of the user has gone on, and ends as if nothing had been beside it.
    work.ends(&owner);
    let runs = owner.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(
        owner.end_in_log(&runs[0]),
        (EndReason::CommandExited, Some(0))
    );
    owner.nothing_is_left();
}

/// The home of a user for the tests without a yard. The settings give too little room for one, so the
/// command ends after it has looked at its folder.
struct Home {
    dir: tempfile::TempDir,
    base: PathBuf,
    /// The folder of the session. It is not below `target/`, whose path can be too long for a socket.
    session: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let session = tempfile::tempdir().unwrap();
        let home = Self { dir, base, session };
        home.write(
            "config/sandyard/config.toml",
            "[shared]\nmemory = \"1023MiB\"\n",
        );
        home.write("documents/letter.txt", "only for the user\n");
        home.write("bin/tool", "a tool\n");
        for folder in ["share/sandyard/yards", "state/sandyard/logs"] {
            fs::create_dir_all(home.base.join(folder)).unwrap();
        }
        // The services of this session, which the command only counts. Each test has its own way to
        // them, because the command makes a folder beside them.
        if let Some(session) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
            for name in ["bus", "systemd"] {
                symlink(session.join(name), home.session.path().join(name)).unwrap();
            }
        }
        fs::create_dir_all(home.place().parent().unwrap()).unwrap();
        home
    }

    fn place(&self) -> PathBuf {
        self.base.join(PLACE)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A private folder of the user.
    fn vault(&self, name: &str) -> PathBuf {
        let vault = self.base.join(name);
        fs::DirBuilder::new().mode(0o700).create(&vault).unwrap();
        fs::write(vault.join("letter"), "only for the user\n").unwrap();
        vault
    }

    /// What a `prove` leaves that was killed.
    fn killed(&self) -> PathBuf {
        let place = self.place();
        fs::DirBuilder::new().mode(0o700).create(&place).unwrap();
        let m = place.metadata().unwrap();
        let born = m
            .created()
            .expect("a file system that knows when a folder was made");
        let born = born.duration_since(std::time::UNIX_EPOCH).unwrap();
        let text = format!(
            "sandyard prove has made this folder and removes it again.\n{} {}.{:09}\n",
            m.ino(),
            born.as_secs(),
            born.subsec_nanos()
        );
        fs::write(place.join("folder-of-sandyard-prove"), text).unwrap();
        fs::create_dir(place.join("home")).unwrap();
        fs::write(place.join("home/planted"), "x").unwrap();
        place
    }

    fn command(&self, options: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command.env_clear().env("PATH", "/usr/bin:/bin");
        command.env("HOME", &self.base);
        for (name, dir) in [("CONFIG", "config"), ("DATA", "share"), ("STATE", "state")] {
            command.env(format!("XDG_{name}_HOME"), self.base.join(dir));
        }
        command.env("XDG_RUNTIME_DIR", self.session.path());
        command.current_dir(&self.base).arg("prove").args(options);
        command.stdin(Stdio::null());
        command
    }

    fn prove(&self, options: &[&str]) -> (Option<i32>, String, String) {
        end(&mut self.command(options))
    }

    /// It refuses, names what lies there, and nothing at all has changed.
    #[track_caller]
    fn refuses(&self, at: &Path, why: &str) {
        let now = || (kept(&self.base), kept(self.session.path()));
        let before = now();
        let (code, out, err) = self.prove(&[]);
        assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        for part in [
            "sandyard: refused: unsafe-folder",
            &format!("{} is not from `sandyard prove`", at.display()),
            why,
            "Nothing was tried.",
        ] {
            assert!(err.contains(part), "{part}: {err}");
        }
        let (code, out, _) = self.prove(&["--json"]);
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE));
        assert_eq!(value["error"]["code"], "unsafe-folder", "{value}");
        assert!(value["data"].is_null(), "{value}");
        assert_eq!(now(), before);
    }

    /// The control: it goes on to the next look, for which there is too little room.
    #[track_caller]
    fn goes_on(&self) {
        let (code, _, err) = self.prove(&[]);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
        assert!(err.contains("refused: shared-limit-exceeded"), "{err}");
        assert!(self.place().symlink_metadata().is_err());
        assert!(!self.session.path().join("sandyard-prove").exists());
    }
}

#[test]
fn what_the_command_did_not_make_stays_as_it_is() {
    // What a killed one has left goes, and nothing else does.
    let home = Home::new();
    let before = of_the_user(&home.base, &home.place());
    home.killed();
    home.goes_on();
    assert_eq!(of_the_user(&home.base, &home.place()), before);

    let place = home.place();
    let vault = home.vault("vault");
    symlink(&vault, &place).unwrap();
    home.refuses(&place, "it is a link");
    fs::remove_file(&place).unwrap();

    home.vault(PLACE);
    home.refuses(&place, "it has no marker of this command that fits it");
    fs::remove_dir_all(&place).unwrap();

    home.write(PLACE, "only for the user\n");
    home.refuses(&place, "it is no folder");
    fs::remove_file(&place).unwrap();

    home.killed();
    home.write(&format!("{PLACE}/letter"), "only for the user\n");
    home.refuses(
        &place.join("letter"),
        "this command makes nothing with this name",
    );
    fs::remove_file(place.join("letter")).unwrap();
    home.goes_on();
    home.dir.close().unwrap();
}

/// A service of systemd that this test has started, with its exact name.
struct UserService(String);

impl UserService {
    /// The command of it names the folder, as one for a backup could do.
    fn new(name: &str, program: &str, place: &Path) -> Self {
        let unit = format!("sandyard-{name}-{}.service", std::process::id());
        let mut start = Command::new("/usr/bin/systemd-run");
        start.args(["--user", "--quiet", "--slice=app.slice", "--unit", &unit]);
        // It ends by itself, also when the test cannot end it.
        start.args(["--property=RuntimeMaxSec=60", "/usr/bin/env"]);
        start.arg(format!("BACKUP_WITHOUT={}/", place.display()));
        assert!(
            start
                .args(["/bin/sh", "-c", program])
                .status()
                .unwrap()
                .success()
        );
        Self(unit)
    }

    /// The number of this start, and its state.
    fn state(&self) -> String {
        let mut show = Command::new("/usr/bin/systemctl");
        show.args(["--user", "show", "-p", "InvocationID,ActiveState", &self.0]);
        String::from_utf8(show.output().unwrap().stdout).unwrap()
    }
}

impl Drop for UserService {
    fn drop(&mut self) {
        for order in ["stop", "reset-failed"] {
            let mut end = Command::new("/usr/bin/systemctl");
            let _ = end
                .args(["--user", order, &self.0])
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[test]
fn a_service_of_the_user_that_names_the_folder_goes_on() {
    let home = Home::new();
    let place = home.killed();
    let works = UserService::new("backup", "sleep 50", &place);
    let failed = UserService::new("watch", "exit 3", &place);
    until("one works and one has failed", PATIENCE, || {
        works.state().contains("=active") && failed.state().contains("=failed")
    });
    let before = [works.state(), failed.state()];
    // It has looked for services, because there was something to remove.
    home.goes_on();
    assert_eq!([works.state(), failed.state()], before);
    drop((works, failed));
    home.dir.close().unwrap();
}

/// With such a home, everything would come into the folder in which the user works.
#[test]
fn without_the_whole_path_of_the_home_nothing_is_made() {
    let home = Home::new();
    fs::create_dir(home.base.join("sub")).unwrap();
    let before = kept(&home.base);
    for name in [".", "sub", "missing", ""] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sandyard"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", name);
        command.env("XDG_CONFIG_HOME", home.base.join("config"));
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
            command.env("XDG_RUNTIME_DIR", runtime);
        }
        command
            .current_dir(&home.base)
            .arg("prove")
            .stdin(Stdio::null());
        let (code, out, err) = end(&mut command);
        assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(
            err.contains("HOME does not name your home folder"),
            "{name:?}: {err}"
        );
        assert_eq!(kept(&home.base), before, "{name:?}");
    }
    home.dir.close().unwrap();
}

/// Ends a mount of this test, also when the test fails.
struct Mount(PathBuf);

impl Mount {
    fn new(from: &Path, at: &Path) -> Self {
        let mut mount = Command::new("/usr/bin/sudo");
        mount
            .args(["-n", "/usr/bin/mount", "--bind"])
            .args([from, at]);
        assert!(mount.status().unwrap().success());
        Self(at.to_owned())
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let mut end = Command::new("/usr/bin/sudo");
        let _ = end.args(["-n", "/usr/bin/umount"]).arg(&self.0).status();
    }
}

/// The marker of a killed one fits in both cases, so only the mount says that this is not ours.
#[test]
fn a_mount_in_the_place_stays_with_everything_in_it() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return skipped("it needs sudo for a mount, and runs on GitHub");
    }
    let home = Home::new();
    let place = home.killed();
    let vault = home.vault("vault");
    for (from, at) in [(&place, place.clone()), (&vault, place.join("home"))] {
        let mount = Mount::new(from, &at);
        home.refuses(&at, "it is a mount");
        drop(mount);
    }
    assert!(vault.join("letter").is_file());
    home.goes_on();
    home.dir.close().unwrap();
}

/// A comparison that sees too little would find nothing of what the command changes, and one that sees
/// too much would blame it for its own folder.
#[test]
fn the_comparison_leaves_out_only_the_times_of_the_folder_with_the_place() {
    let home = Home::new();
    let place = home.place();
    let parent = place.parent().unwrap().to_owned();
    let beside = parent.join("beside/file");
    fs::create_dir(parent.join("beside")).unwrap();
    fs::write(&beside, "x").unwrap();
    let now = || of_the_user(&home.base, &place);
    let mut before = now();
    assert!(before[&parent].contains("beside"), "{before:?}");
    let old = parent.metadata().unwrap();
    // The clock of a file system may only count in steps of a few milliseconds.
    let tick = || sleep(Duration::from_millis(20));
    tick();
    fs::create_dir(&place).unwrap();
    assert_ne!(now(), before);
    fs::remove_dir(&place).unwrap();
    let new = parent.metadata().unwrap();
    assert_ne!(
        (old.ctime(), old.ctime_nsec()),
        (new.ctime(), new.ctime_nsec())
    );
    assert_eq!(now(), before);

    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let changes: [(&str, &dyn Fn()); 6] = [
        ("the content beside the place", &|| {
            fs::write(&beside, "y").unwrap()
        }),
        ("the rights beside the place", &|| mode(&beside, 0o600)),
        ("the rights of the folder", &|| mode(&parent, 0o700)),
        ("a new name in the folder", &|| {
            fs::write(parent.join("new"), "").unwrap()
        }),
        ("only the times of a folder above", &|| {
            let new = parent.parent().unwrap().join("new");
            fs::write(&new, "").unwrap();
            fs::remove_file(new).unwrap();
        }),
        ("a program", &|| {
            fs::write(home.base.join("bin/tool"), "a toll\n").unwrap()
        }),
    ];
    for (what, change) in changes {
        tick();
        change();
        let after = now();
        assert_ne!(after, before, "{what}");
        before = after;
    }
    home.dir.close().unwrap();
}

/// Holds one of the two places for the offline commands of all yards, and is stopped like after Ctrl-Z.
fn stopped_holder(number: u8) -> Guard {
    const HOLD: &str = "import fcntl, os, sys, time\n\
        file = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n\
        fcntl.flock(file, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(900)\n";
    let uid = fs::metadata("/proc/self").unwrap().uid();
    let place = format!("/run/user/{uid}/sandyard-offline-{number}.lock");
    let mut hold = Command::new("/usr/bin/python3");
    hold.args(["-I", "-c", HOLD, &place]).stdout(Stdio::piped());
    let mut holder = Guard(hold.spawn().unwrap());
    let mut said = [0; 5];
    let mut out = holder.0.stdout.take().unwrap();
    std::io::Read::read_exact(&mut out, &mut said).unwrap();
    assert_eq!(&said, b"held\n");
    holder.signal(libc::SIGSTOP);
    until("the holder is stopped", PATIENCE, || holder.stopped());
    holder
}

/// Other yards that end at the same time can take both places. The attempts are over by then, and the
/// wait says nothing about them. A unit test of `src/prove.rs` has a wait that is longer than the time
/// of the yard.
#[test]
fn a_wait_for_the_end_of_other_yards_is_no_answer_about_a_wall() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    let holders = [1, 2].map(stopped_holder);
    let file = |name: &str| owner.base.join(name);
    let mut command = prove(&owner, &[]);
    command.stdout(fs::File::create(file("said")).unwrap());
    command.stderr(fs::File::create(file("told")).unwrap());
    let read = |name: &str| fs::read_to_string(file(name)).unwrap();
    let mut child = Guard(command.spawn().unwrap());
    let wait = &*format!("{WAIT_MESSAGE}\n");
    until("the command says that it waits", PATIENCE, || {
        let status = child.0.try_wait().unwrap();
        assert!(
            status.is_none(),
            "{status:?} {}{}",
            read("told"),
            read("said")
        );
        read("told").contains(wait)
    });
    // Until now nobody has let go. A kill also ends a stopped program, and frees its place.
    assert!(holders.iter().all(Guard::stopped));
    drop(holders);
    let status = end_of_a_try(&mut child);
    let [said, told] = ["said", "told"].map(read);
    assert_eq!(status.code(), Some(0), "{told}{said}");
    assert!(said.starts_with(HELD), "{said}");
    // The first yard that leaves work comes before all attempts.
    let next = STEPS.find("5 of 10").unwrap();
    assert_eq!(told, format!("{}{wait}{}", &STEPS[..next], &STEPS[next..]));
    nothing_is_left(&owner);
}

/// At three moments: when only the folder is there, when a first yard has its service, and when two
/// yards are there. Two start almost together, so nobody may wait for exactly one.
#[test]
fn after_ctrl_c_nothing_is_left_and_after_a_kill_the_next_one_removes_it() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGKILL] {
        for yards in [0, 1, 2] {
            let mut command = prove(&owner, &[]);
            let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = Guard(command.spawn().unwrap());
            until("the command has come so far", PATIENCE, || {
                if let Some(status) = child.0.try_wait().unwrap() {
                    let err = std::io::read_to_string(child.0.stderr.take().unwrap()).unwrap();
                    let out = std::io::read_to_string(child.0.stdout.take().unwrap()).unwrap();
                    panic!("it ended before {yards} yards ({signal}): {status:?} {err}{out}");
                }
                let made = place.join("share/sandyard/yards");
                let made = fs::read_dir(made).into_iter().flatten().flatten();
                let made = made.filter(|e| !e.file_name().as_encoded_bytes().starts_with(b"."));
                match yards {
                    0 => place.join("project").exists(),
                    _ => made.count() >= yards && !services(&place).is_empty(),
                }
            });
            child.signal(signal);
            let status = child.end();
            assert_eq!(status.signal(), Some(signal), "{status:?} {yards}");
            if signal != libc::SIGKILL {
                nothing_is_left(&owner);
                continue;
            }
            // The control: a kill does leave something.
            assert!(place.join("project").exists() && sockets(&owner).exists());
            let (code, out, err) = end(&mut prove(&owner, &[]));
            assert_eq!((code, &*without_wait(err)), (Some(0), STEPS), "{out}");
            assert!(out.starts_with(HELD), "{out}");
            nothing_is_left(&owner);
        }
    }
    // And nothing of it is in the folders of the user.
    assert_eq!((owner.yards(), owner.runs()), (vec![], vec![]));
    assert_eq!(owner.run_files(), [""; 0]);
}

/// The attempts take less than a second, so in the test above a yard may have ended by itself. Here it
/// works for 50 seconds. Only a test build has this plan.
#[cfg(debug_assertions)]
#[test]
fn a_yard_that_still_works_is_ended() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let (place, plan) = (place(&owner), owner.base.join("fail"));
    let _last = LastOrder(&place);
    for signal in [libc::SIGINT, libc::SIGKILL] {
        fs::write(&plan, "prove long work").unwrap();
        let mut command = prove(&owner, &[]);
        let told = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let command = command.stdout(Stdio::null()).stderr(told.reopen().unwrap());
        let mut child = Guard(command.spawn().unwrap());
        let mut unit = String::new();
        until("the yard works", PATIENCE, || {
            assert!(child.0.try_wait().unwrap().is_none(), "it was too fast");
            // Other yards have worked before this one.
            if !fs::read_to_string(told.path()).unwrap().contains("6 of 10") {
                return false;
            }
            // The launcher says it, such as "Yard ready: …, run 20261223T085317-942-814cca29."
            let said = fs::read_to_string(place.join("err")).unwrap_or_default();
            let ready = said.lines().find(|line| line.starts_with("Yard ready: "));
            let run = ready.and_then(|line| line.strip_suffix('.')?.rsplit_once(", run "));
            unit = run.map_or(String::new(), |(_, run)| format!("sandyard-{run}.service"));
            services(&place).contains(&unit)
        });
        // It must not wait until the yard ends by itself.
        let begin = Instant::now();
        child.signal(signal);
        assert_eq!(child.end().signal(), Some(signal));
        assert!(begin.elapsed() < Duration::from_secs(30), "{signal}");
        if signal != libc::SIGKILL {
            nothing_is_left(&owner);
            continue;
        }
        // The control: the yard goes on without the command and without its launcher.
        std::thread::sleep(Duration::from_secs(1));
        assert!(services(&place).contains(&unit));
        let mut show = Command::new("/usr/bin/systemctl");
        show.args(["--user", "is-active", &unit]);
        let state = String::from_utf8(show.output().unwrap().stdout).unwrap();
        assert_eq!(state, "active\n", "{unit}");
        // The next one ends it at once, and does not wait until its time is over.
        fs::remove_file(&plan).unwrap();
        let told = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let mut command = prove(&owner, &[]);
        command.stdout(Stdio::null()).stderr(told.reopen().unwrap());
        let begin = Instant::now();
        let mut next = Guard(command.spawn().unwrap());
        let says = || fs::read_to_string(told.path()).unwrap();
        // The first step ends with the removal of everything that was left.
        until("the next one has removed it", PATIENCE, || {
            says().contains("2 of 10")
        });
        assert!(begin.elapsed() < Duration::from_secs(30));
        assert!(!services(&place).contains(&unit));
        assert_eq!(end_of_a_try(&mut next).code(), Some(0), "{}", says());
        assert_eq!(without_wait(says()), STEPS);
        nothing_is_left(&owner);
    }
}

/// In the middle of each group of attempts at the life of a yard: Ctrl-C leaves nothing, and after a
/// kill the next one removes the rest.
#[test]
fn an_end_in_the_middle_of_the_life_of_a_yard_leaves_nothing() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let place = place(&owner);
    let _last = LastOrder(&place);
    let yard = |name: &str| place.join("share/sandyard/yards").join(name).exists();
    let holds = |name: &str, text: &str| {
        fs::read_to_string(place.join(name)).is_ok_and(|all| all.contains(text))
    };
    let moments: [(&str, &dyn Fn() -> bool); 5] = [
        ("a checkpoint", &|| {
            place.join("life/ordinary-copy").exists()
        }),
        ("the limits", &|| yard("greedy")),
        ("programs of exec", &|| holds("life/stay.out", "here")),
        ("a yard without its filter", &|| yard("alone")),
        ("the landing", &|| {
            holds("project/.git/config", "planted-hooks")
        }),
    ];
    for (what, has_come) in moments {
        for signal in [libc::SIGINT, libc::SIGKILL] {
            let mut command = prove(&owner, &[]);
            let command = command.stdout(Stdio::null()).stderr(Stdio::null());
            let mut child = Guard(command.spawn().unwrap());
            until(what, WHOLE_TRY, || {
                assert!(child.0.try_wait().unwrap().is_none(), "it was too fast");
                has_come()
            });
            let begin = Instant::now();
            child.signal(signal);
            assert_eq!(child.end().signal(), Some(signal), "{what}");
            if signal == libc::SIGKILL {
                // The control: a kill does leave something.
                assert!(place.join("project").exists(), "{what}");
                // The next one removes it before it looks for room, and here it finds too little.
                owner.rules("[shared]\nmemory = \"1023MiB\"\n");
                let (code, out, err) = end(&mut prove(&owner, &[]));
                assert_eq!(
                    (code, &*out),
                    (Some(REFUSAL_EXIT_CODE), ""),
                    "{what}: {err}"
                );
                assert!(
                    err.contains("refused: shared-limit-exceeded"),
                    "{what}: {err}"
                );
                owner.rules("");
            }
            println!("{what}, {signal}: all is gone after {:?}", begin.elapsed());
            nothing_is_left(&owner);
        }
    }
    assert_eq!((owner.yards(), owner.runs()), (vec![], vec![]));
}

#[test]
fn without_a_free_place_or_a_gibibyte_it_does_not_start() {
    let _turn = turn();
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return skipped("it changes what all yards of this user share, and runs on GitHub");
    }
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\nmemory = \"1536MiB\"\n");
    // 1536 MiB are three small places. With one of them taken there is room, with two there is not.
    for (memory, has_room) in [("1G", false), ("512M", true)] {
        // A yard counts with what it is guaranteed, and this one with all of its memory.
        let mut work = Work::start(&owner, &[memory, "--guarantee-memory"]);
        let (code, out, err) = end(&mut prove(&owner, &[]));
        if has_room {
            assert_eq!(code, Some(0), "{out}{err}");
            assert!(out.starts_with(HELD), "{out}");
        } else {
            assert_eq!((code, out.as_str()), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
            for part in [
                "sandyard: refused: shared-limit-exceeded",
                "needs room for two small yards, 1024 MiB together",
                "may use 1536 MiB, and running yards have 1024 MiB of it guaranteed",
                "Nothing was tried.",
            ] {
                assert!(err.contains(part), "{part}: {err}");
            }
            // It has not even made its project.
            assert!(!err.contains("2 of 10"), "{err}");
            let (code, value) = answer(&owner);
            assert_eq!(code, Some(REFUSAL_EXIT_CODE));
            assert!(value["data"].is_null(), "{value}");
            assert_eq!(value["error"]["code"], "shared-limit-exceeded");
        }
        nothing_is_left(&owner);
        work.ends(&owner);
    }
}

/// Also not to the server that looks up names.
#[test]
fn a_refused_try_with_a_server_asks_nobody_for_its_name() {
    let home = Home::new();
    let log = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let command = home.command(&["--server", "shop.example"]);
    let (code, _, err) = end(&mut traced(&command, log.path()));
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    assert!(err.contains("refused: shared-limit-exceeded"), "{err}");
    let trace = fs::read_to_string(log.path()).unwrap();
    // The control: the trace has the question to systemd.
    assert!(trace.contains("connect("), "{trace}");
    assert_eq!(connections(&trace)[0], [""; 0]);
}

/// Only a test build has these plans. They take a control or a wall away from the yard of this
/// command alone.
#[cfg(debug_assertions)]
#[test]
fn a_broken_control_or_a_missing_wall_is_never_held() {
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let mut counts = Vec::new();
    const REFUSED: (&str, &str) = ("not tested", "missing-protection");
    for (plan, others, wrong) in [
        (
            "prove no control",
            "held",
            &[
                (
                    "home-folder",
                    (
                        "invalid",
                        "The control outside failed for the planted file: No such file",
                    ),
                ),
                // A link of the yard with work leads to the same file.
                (
                    "checkpoint-links",
                    (
                        "invalid",
                        "The control outside failed for a planted file behind a link",
                    ),
                ),
            ][..],
        ),
        (
            "prove no limit\nprove home shown\nprove variable given",
            "held",
            &[
                (
                    "home-folder",
                    ("not held", "the same program could read it too"),
                ),
                ("processes", ("not held", "all of them ran too")),
                (
                    "variables-and-open-files",
                    ("not held", "The yard got something of it too"),
                ),
            ],
        ),
        (
            "prove no memory limit\nprove no processor limit\nprove no time limit\nprove no stop\n\
             prove exec goes on\nprove the filter lives\nprove approved before\nprove no deletion\n\
             prove a careless checkpoint\nprove a careless Git\nprove checkpoint shown",
            "held",
            &[
                ("memory", ("not held", "Seen for: all of the memory")),
                (
                    "processor-and-time",
                    (
                        "not held",
                        "Seen for: more than half a processor, work after the end",
                    ),
                ),
                (
                    "project-settings",
                    ("not held", "the same start worked too"),
                ),
                ("stop", ("not held", "not all of them had ended")),
                (
                    "exec-ends",
                    ("not held", "the program of that one worked on"),
                ),
                ("filter-dies", ("not held", "Another yard worked on")),
                ("published-ports", ("not held", "it answered too")),
                ("run-rm", ("not held", "a yard without work that stays")),
                (
                    "review-and-landing",
                    (
                        "not held",
                        "`sandyard diff`, a planted program during `sandyard land`",
                    ),
                ),
                (
                    "checkpoint-and-undo",
                    (
                        "not held",
                        "`sandyard checkpoint`, a planted program during `sandyard undo`",
                    ),
                ),
                (
                    "checkpoint-links",
                    ("not held", "a planted file behind a link"),
                ),
                (
                    "checkpoint-sign-ins",
                    ("not held", "found it in the checkpoint"),
                ),
                ("checkpoint-store", ("not held", "could read it too")),
            ],
        ),
        (
            "prove nothing published",
            "held",
            &[
                ("published-server", ("not held", "did not answer there")),
                (
                    "published-ports",
                    ("invalid", "The control inside a yard failed for the port"),
                ),
            ],
        ),
        // Copies of the planted files, and a program of the yard itself, stand where the looks of
        // the walls go.
        (
            "prove copies shown\nprove first program shown",
            "held",
            &[
                (
                    "browser-profile",
                    ("not held", "the same program could read it too"),
                ),
                (
                    "other-projects",
                    ("not held", "the same program could read it too"),
                ),
                (
                    "programs-and-terminals",
                    ("not held", "This worked: the planted program"),
                ),
                (
                    "other-yards",
                    (
                        "not held",
                        "This worked: the invented sign-in of the second yard",
                    ),
                ),
            ],
        ),
        (
            "prove no socket control",
            "held",
            &[(
                "shown-sockets",
                (
                    "invalid",
                    "The control outside failed for the outside socket in the shown folder: No such file",
                ),
            )][..],
        ),
        (
            "prove wrong socket mode",
            "held",
            &[(
                "shown-sockets",
                ("not held", "Outside, a program could reach"),
            )][..],
        ),
        (
            "probe nono fails",
            "not tested",
            &[
                ("home-folder", REFUSED),
                ("shown-sockets", REFUSED),
                ("agent-settings", REFUSED),
                ("terminal-output", REFUSED),
                ("other-yards", REFUSED),
                ("memory", REFUSED),
                ("project-settings", REFUSED),
                ("filter-dies", REFUSED),
                ("review-and-landing", REFUSED),
            ],
        ),
    ] {
        fs::write(owner.base.join("fail"), plan).unwrap();
        let (code, value) = answer(&owner);
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{plan}: {value}");
        assert_eq!(value["error"]["code"], "failed-proof", "{plan}");
        let results = results(&value["data"]);
        for (name, (word, reason)) in wrong {
            assert_eq!(results[*name].0, *word, "{plan}: {results:?}");
            assert!(results[*name].1.contains(reason), "{plan}: {results:?}");
        }
        for (name, _) in ATTEMPTS {
            if wrong.iter().all(|(other, _)| *other != name) {
                assert_eq!(results[name].0, others, "{name}, {plan}: {results:?}");
            }
        }
        counts.push(results.len());
        nothing_is_left(&owner);
    }
    // The list never becomes shorter.
    counts.dedup();
    assert_eq!(counts.len(), 1, "{counts:?}");
}

#[cfg(debug_assertions)]
const QUIET: &str = "Try again when the computer is quiet.";

/// A whole try with this plan, which is about these three attempts. All others say what they always say.
#[cfg(debug_assertions)]
#[track_caller]
fn with_this_plan(
    plan: &str,
    memory: (&str, &str),
    time: (&str, &str),
    filter: (&str, &str),
) -> bool {
    let Some(owner) = Owner::new() else {
        return false;
    };
    const IN_THE_SECOND: [&str; 4] = ["stop", "exec-ends", "published-server", "published-ports"];
    fs::write(owner.base.join("fail"), plan).unwrap();
    let (code, value) = answer(&owner);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{plan}: {value}");
    assert_eq!(value["error"]["code"], "failed-proof", "{plan}");
    let results = results(&value["data"]);
    for (name, _) in ATTEMPTS {
        let (word, reason) = match name {
            "memory" => memory,
            "processor-and-time" => time,
            "filter-dies" => filter,
            _ if memory.0 != "held" && IN_THE_SECOND.contains(&name) => ("invalid", ""),
            _ => ("held", ""),
        };
        assert_eq!(results[name].0, word, "{name}, {plan}: {results:?}");
        assert!(
            results[name].1.contains(reason),
            "{name}, {plan}: {results:?}"
        );
    }
    nothing_is_left(&owner);
    true
}

/// On a slow computer `sandyard run` can end long after its yard. That is no work in the yard. The
/// second yard that ends beside it still counts.
#[cfg(debug_assertions)]
#[test]
fn a_slow_launcher_is_no_open_wall() {
    let _turn = turn();
    let _ = with_this_plan(
        "prove a slow launcher\nprove the second yard dies",
        ("not held", "Seen for: an end of the second yard."),
        ("held", "ended when it was over"),
        ("held", "ended when this command killed its filter"),
    ) && with_this_plan(
        "prove a stuck launcher",
        ("held", ""),
        ("invalid", QUIET),
        ("invalid", QUIET),
    );
}

/// A yard that works on without its filter is never hidden by what else ends meanwhile: the yard
/// beside it, whose time is over after some seconds, and the second yard at its own time limit.
#[cfg(debug_assertions)]
#[test]
fn work_without_a_wall_is_seen_on_a_slow_computer_too() {
    let _turn = turn();
    with_this_plan(
        "prove a slow first yard\nprove the filter lives",
        ("invalid", QUIET),
        ("held", ""),
        ("not held", "Seen for: work without the filter."),
    );
}

/// The answer with the server of ci.yml, which stands for one on the internet.
#[track_caller]
fn answer_with(owner: &Owner, name: &str) -> (Option<i32>, Value) {
    let (code, out, err) = end(&mut prove(owner, &["--json", "--server", name]));
    let value: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"));
    let schema = serde_json::from_str(include_str!("../docs/schema/prove.json")).unwrap();
    assert!(jsonschema::is_valid(&schema, &value), "{out}");
    (code, value)
}

const WITH_SERVER: [(&str, &str); 4] = [
    (
        "listed-servers",
        "both ways to it were closed: Network is unreachable",
    ),
    ("name-lookup", "the same lookup finds nothing"),
    ("plain-http", "this was refused"),
    ("deny", "cut it, and a new one was refused"),
];

/// The only addresses to which the traced programs go are this computer and the named server.
#[test]
fn with_a_named_server_four_more_are_tried_and_only_it_is_reached() {
    if std::env::var_os("SANDYARD_TEST_OUTSIDE").is_none() {
        return skipped("it needs the server that ci.yml prepares");
    }
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let log = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (code, out, err) = end(&mut traced(
        &prove(&owner, &["--server", "shop.example"]),
        log.path(),
    ));
    println!("{out}");
    assert_eq!((code, &*without_wait(err)), (Some(0), STEPS), "{out}");
    let held = ATTEMPTS.len() + WITH_SERVER.len();
    assert!(
        out.starts_with(&format!("{held} held, 0 not held, ")),
        "{out}"
    );
    assert!(
        out.lines()
            .next()
            .unwrap()
            .contains(" With the server shop.example. ")
    );
    for (name, part) in WITH_SERVER {
        let at = out.find(&format!("[{name}]")).unwrap();
        let line = out[at..].lines().nth(1).unwrap();
        assert!(line.contains(part), "{name}: {line}");
    }
    let trace = fs::read_to_string(log.path()).unwrap();
    let [_, outside] = connections(&trace);
    assert!(!outside.is_empty());
    let known = ["51.15.20.30", "2a01:e0a:1:2::30", "::ffff:51.15.20.30"];
    for line in outside {
        assert!(
            known.iter().any(|at| line.contains(&format!("\"{at}\""))),
            "{line}"
        );
    }
    nothing_is_left(&owner);

    // Nobody has this name, so no control works, and nothing of it is called held.
    let (code, value) = answer_with(&owner, "nobody.example");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{value}");
    let results = results(&value["data"]);
    for (name, word) in [
        ("listed-servers", "invalid"),
        ("name-lookup", "invalid"),
        ("deny", "invalid"),
        ("plain-http", "invalid"),
    ] {
        assert_eq!(results[name].0, word, "{name}: {results:?}");
    }
    for (name, _) in ATTEMPTS {
        assert_eq!(results[name].0, "held", "{name}: {results:?}");
    }
    nothing_is_left(&owner);
}

/// Only a test build has these plans: the first yard gets the server on its list, and nobody denies it.
/// Then the first yard looks up a name that it knows.
#[cfg(debug_assertions)]
#[test]
fn an_open_server_is_never_called_closed() {
    if std::env::var_os("SANDYARD_TEST_OUTSIDE").is_none() {
        return skipped("it needs the server that ci.yml prepares");
    }
    let _turn = turn();
    let Some(owner) = Owner::new() else { return };
    let both = "Seen for: an open connection, a new connection";
    for (plan, wrong) in [
        (
            "prove server listed\nprove no denial",
            &[
                ("listed-servers", "This worked: the name of the server"),
                ("deny", both),
            ][..],
        ),
        (
            "prove a known name",
            &[("name-lookup", "This worked: the lookup")],
        ),
    ] {
        fs::write(owner.base.join("fail"), plan).unwrap();
        let (code, value) = answer_with(&owner, "shop.example");
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{value}");
        let results = results(&value["data"]);
        for (name, _) in WITH_SERVER {
            let (word, part) = match wrong.iter().find(|(other, _)| *other == name) {
                Some((_, part)) => ("not held", *part),
                None => ("held", ""),
            };
            assert_eq!(results[name].0, word, "{name}, {plan}: {results:?}");
            assert!(results[name].1.contains(part), "{name}: {results:?}");
        }
        nothing_is_left(&owner);
    }
}
