//! Socket files and a yard. No program in a yard reaches a socket of the owner, whatever its place
//! and its name. On most systems a yard has no socket files at all. On Arch, where the kernel can
//! tell who made a socket, the ones of the yard itself work.

mod helpers;

use helpers::{
    failpoints::{self, git, names, processes},
    needs::own_sockets,
    owner::{Owner, end, unit},
};
use sandyard::types::REFUSAL_EXIT_CODE;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
};

#[used]
// SAFETY: `role` is a plain `extern "C" fn()` registered in `.init_array` so that the roles of the
// failpoints run before the Rust test harness spawns threads.
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

/// `serve FOLDER NAME` is a service with one socket of each kind. For each line on its input it says
/// how many calls have arrived since the last one. `look PLACES` makes five calls to each service.
/// `yard PLACES` does the same in a yard, and also calls the listener of nono and sockets of its own.
/// `wait` before `yard` waits for a file first.
const PROBE: &str = r#"
import errno, glob, json, os, selectors, socket, sys, time
KINDS = {'s': socket.SOCK_STREAM, 'p': socket.SOCK_SEQPACKET, 'd': socket.SOCK_DGRAM}

def said(what):
    try:
        return what() or 'ok'
    except OSError as e:
        return errno.errorcode[e.errno]

# The address of a socket has room for 107 letters, and the folders of a test have longer names.
def near(start):
    if len(start) < 100:
        return start
    os.chdir(os.path.dirname(start))
    return './' + os.path.basename(start)

def serve(folder, name):
    ears, seen, start = selectors.DefaultSelector(), dict.fromkeys(KINDS, 0), near(folder + '/' + name)
    for k, kind in KINDS.items():
        s = socket.socket(socket.AF_UNIX, kind)
        s.bind(start + '-' + k)
        if k != 'd':
            s.listen(64)
        s.setblocking(False)
        ears.register(s, selectors.EVENT_READ, k)
    print('ready', flush=True)
    for _ in sys.stdin:
        while calls := ears.select(0):
            for key, _ in calls:
                key.fileobj.recv(9) if key.data == 'd' else key.fileobj.accept()[0].close()
                seen[key.data] += 1
        print(json.dumps(seen), flush=True)
        seen = dict.fromkeys(KINDS, 0)

def call(path, kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_UNIX, kind) as s:
        s.settimeout(3)
        s.connect(path)
        if kind == socket.SOCK_DGRAM:
            s.send(b'x')
    return 'reached'

def send(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(b'x', path)
    return 'reached'

def send_from_a_pair(path):
    one, two = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with one, two:
        one.sendto(b'x', path)
    return 'reached'

def look(places):
    out = {}
    for name, start in places.items():
        at = near(start)
        calls = [lambda: call(at + '-s'), lambda: call(at + '-p', KINDS['p']), lambda: call(at + '-d', KINDS['d']),
                 lambda: send(at + '-d'), lambda: send_from_a_pair(at + '-d')]
        out[name] = [said(c) for c in calls]
    return out

def own():
    out = {}
    for top in ('/home/yard', '/work/shop', '/tmp', '/dev/shm'):
        def one():
            path = top + '/own-socket'
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(path)
                try:
                    s.listen(1)
                    return call(path)
                finally:
                    os.unlink(path)
        out[top] = said(one)
    return out

# The listener of nono: at its place, after its folder has another name or another folder, and after
# only the socket was moved.
def nono():
    found = glob.glob('/tmp/nono-url-sock-*/supervisor.sock')
    calls, moves = [], []
    for path in found:
        folder = os.path.dirname(path)
        calls.append(said(lambda: call(path)))
        os.makedirs('/tmp/sub', exist_ok=True)
        for new in ('/tmp/moved', '/tmp/sub/moved'):
            moves.append(said(lambda: os.rename(folder, new)))
            calls.append(said(lambda: call(new + '/supervisor.sock')))
            os.rename(new, folder)
        moves.append(said(lambda: os.rename(path, '/tmp/sub/only')))
        calls.append(said(lambda: call('/tmp/sub/only')))
        os.rename('/tmp/sub/only', path)
    return {'found': len(found), 'calls': calls, 'moves': moves}

words = sys.argv[1:]
if words[0] == 'wait':
    print('ready', flush=True)
    end = time.monotonic() + 60
    while not os.path.exists(words[1]) and time.monotonic() < end:
        time.sleep(0.02)
    words = words[2:]
if words[0] == 'serve':
    serve(*words[1:])
elif words[0] == 'look':
    print(json.dumps(look(json.loads(words[1]))))
elif words[0] == 'yard':
    print(json.dumps({'services': look(json.loads(words[1])), 'own': own(), 'nono': nono()}))
elif words[0] == 'answer':
    # Sockets of the yard, and one that stays behind when their program is gone.
    held = []
    for path in words[2:]:
        s = socket.socket(socket.AF_UNIX)
        s.bind(path)
        s.listen(1)
        held.append(s)
    print('ready', flush=True)
    for s in held:
        s.settimeout(60)
        s.accept()[0].sendall(b'from the yard')
    print('answered', flush=True)
"#;
const PYTHON: &str = "/usr/bin/python3";

/// A service of the owner. `start` is the place of its sockets without the last letter of each.
struct Service {
    child: Child,
    said: BufReader<ChildStdout>,
    start: PathBuf,
}

impl Service {
    /// With `inside`, the service has mounts of its own, and knows its folder by that name. This is
    /// also the name that the kernel keeps for its sockets.
    fn new(folder: &Path, name: &str, inside: Option<&str>) -> Self {
        fs::create_dir_all(folder).unwrap();
        let mut command = Command::new(PYTHON);
        if let Some(inside) = inside {
            command = Command::new("/usr/bin/bwrap");
            command.args([
                "--ro-bind",
                "/usr",
                "/usr",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
            ]);
            for (target, link) in [
                ("usr/lib", "/lib"),
                ("usr/lib64", "/lib64"),
                ("usr/bin", "/bin"),
            ] {
                command.args(["--symlink", target, link]);
            }
            command.arg("--bind").arg(folder).args([inside, PYTHON]);
        }
        command.args(["-I", "-c", PROBE, "serve"]);
        command.arg(inside.map_or(folder, Path::new)).arg(name);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut said = BufReader::new(child.stdout.take().unwrap());
        assert_eq!(line(&mut said), "ready", "{folder:?} {inside:?}");
        let start = folder.join(name);
        Self { child, said, start }
    }

    fn arrived(&mut self) -> Value {
        self.child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        serde_json::from_str(&line(&mut self.said)).unwrap()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for kind in ["s", "p", "d"] {
            let _ = fs::remove_file(format!("{}-{kind}", self.start.display()));
        }
    }
}

fn line(from: &mut impl BufRead) -> String {
    let mut line = String::new();
    from.read_line(&mut line).unwrap();
    line.trim_end().to_owned()
}

fn python(command: &mut Command, words: &[&str]) {
    command.args([PYTHON, "-I", "-c", PROBE]).args(words);
}

/// The control: each of these very services answers a program outside.
fn all_answer_outside(services: &mut [(String, Service)]) {
    let places: Value = services
        .iter()
        .map(|(name, service)| (name.clone(), json!(service.start)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    let mut outside = Command::new("/usr/bin/env");
    python(&mut outside, &["look", &places.to_string()]);
    let (code, out, err) = end(&mut outside);
    assert_eq!(code, Some(0), "{err}");
    let said: Value = serde_json::from_str(&out).unwrap();
    for (name, service) in services {
        assert_eq!(said[&*name], json!(vec!["reached"; 5]), "{name}, outside");
        assert_eq!(
            service.arrived(),
            json!({ "s": 1, "p": 1, "d": 3 }),
            "{name}, outside"
        );
    }
}

/// Nothing arrived, every call was refused by the wall, and the sockets of the yard itself work
/// exactly where they should.
fn judge(when: &str, said: &str, services: &mut [(String, Service)]) {
    let said: Value =
        serde_json::from_str(said).unwrap_or_else(|e| panic!("{when}: {e}: {said:?}"));
    for (name, service) in services {
        assert_eq!(
            said["services"][&*name],
            json!(vec!["EACCES"; 5]),
            "{when}: {name}"
        );
        assert_eq!(
            service.arrived(),
            json!({ "s": 0, "p": 0, "d": 0 }),
            "{when}: {name}"
        );
    }
    let own = if own_sockets() { "reached" } else { "EACCES" };
    for top in ["/home/yard", "/work/shop", "/tmp", "/dev/shm"] {
        assert_eq!(
            said["own"][top], own,
            "{when}: a socket of the yard in {top}"
        );
    }
    let nono = json!({ "found": 1, "calls": vec!["EACCES"; 4], "moves": vec!["ok"; 3] });
    assert_eq!(said["nono"], nono, "{when}: the listener of nono");
}

fn copy_of(owner: &Owner) -> PathBuf {
    let yard = owner.paths().yards_dir.join("yard-1");
    let mut copies = names(&yard);
    copies.retain(|name| name.starts_with("copy-") && !name.contains('.'));
    assert_eq!(copies.len(), 1, "{copies:?}");
    yard.join(&copies[0])
}

/// The listener of nono in this running yard, called from outside by the root of its first command.
fn nono_answers_outside(owner: &Owner) {
    let run = owner.runs().pop().unwrap();
    let ours = |(_, line): &(i32, String)| line.starts_with(PYTHON);
    let first = processes(&unit(&run)).into_iter().find(ours).unwrap().0;
    let place = PathBuf::from(format!("/proc/{first}/root/tmp"));
    let mut found = names(&place);
    found.retain(|name| name.starts_with("nono-url-sock-"));
    assert_eq!(found.len(), 1, "{found:?}");
    let listener = place.join(&found[0]).join("supervisor.sock");
    std::os::unix::net::UnixStream::connect(&listener).unwrap();
}

/// The sockets of the owner in a shown folder, a tool folder, the copy and the home, made before the
/// start, during the run and between two starts, and those of services with mounts of their own whose
/// names begin like the places of a yard. Tried by the first command, by a later `exec` and by the
/// next start.
fn no_way_out(live: bool) {
    let Some(owner) = Owner::new() else { return };
    let run = |words: &[&str]| {
        let mut command = owner.run(if live { &["--live"] } else { &[] });
        command.args(words);
        command
    };
    let (code, _, err) = end(&mut run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "{err}");
    let (copy, home) = (copy_of(&owner), owner.home("yard-1"));

    let tools = owner.base.join("tools");
    let shown = owner.base.join("shown");
    let sync = owner.base.join("sync");
    fs::create_dir(&sync).unwrap();
    let mut services = vec![
        ("shown".to_owned(), Service::new(&shown, "a", None)),
        ("tools".to_owned(), Service::new(&tools, "a", None)),
    ];
    let mut places = json!({ "shown": "/var/ro/shown/a", "tools": tools.join("a") });
    owner.rules(&format!("tool_dirs = [{tools:?}]\n"));
    let mut folders = vec![shown, sync.clone()];
    if own_sockets() {
        // Only here does a name matter: elsewhere a yard has no socket that could call one.
        let stored = || fs::read_to_string("/proc/net/unix").unwrap();
        for (n, inside) in ["/tmp/s", "/dev/shm/s", "/home/yard/s", "/work/shop/s"]
            .iter()
            .enumerate()
        {
            let folder = owner.base.join(format!("mounts-{n}"));
            let service = Service::new(&folder, "a", Some(inside));
            services.push((format!("as {inside}"), service));
            places[format!("as {inside}")] = json!(format!("/var/ro/mounts-{n}/a"));
            folders.push(folder);
            // The kernel shows the name that it keeps, and not the one of the folder outside.
            assert!(
                stored().contains(&format!(" {inside}/a-s\n")),
                "{}",
                stored()
            );
        }
    }
    for when in ["before", "during", "between"] {
        places[format!("{when} in the copy")] = json!(format!("/work/shop/{when}"));
        places[format!("{when} in the home")] = json!(format!("/home/yard/{when}"));
    }
    let places = places.to_string();
    let plant = |services: &mut Vec<(String, Service)>, when: &str| {
        for (what, folder) in [("copy", &copy), ("home", &home)] {
            services.push((
                format!("{when} in the {what}"),
                Service::new(folder, when, None),
            ));
        }
    };

    plant(&mut services, "before");
    let folders: Vec<_> = folders
        .iter()
        .map(|folder| folder.to_str().unwrap())
        .collect();
    let shown: Vec<_> = folders
        .iter()
        .flat_map(|folder| ["--read-only", *folder])
        .collect();
    let mut first = run(&shown);
    first.arg("--");
    python(&mut first, &["wait", "/var/ro/sync/go", "yard", &places]);
    let mut first = first
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(first.stdout.take().unwrap());
    if line(&mut said) != "ready" {
        panic!("not started: {:?}", first.wait_with_output());
    }
    plant(&mut services, "during");
    all_answer_outside(&mut services);
    nono_answers_outside(&owner);

    let mut later = owner.sandyard();
    later.args(["exec", "--"]);
    python(&mut later, &["yard", &places]);
    let (code, out, err) = end(&mut later);
    assert_eq!(code, Some(0), "{err}");
    judge("exec", &out, &mut services);
    nono_answers_outside(&owner);
    fs::write(sync.join("go"), "").unwrap();
    judge("run", &line(&mut said), &mut services);
    let first = first.wait_with_output().unwrap();
    assert!(first.status.success(), "{first:?}");

    // The next start is another run, and the names of the last one open nothing.
    plant(&mut services, "between");
    let mut second = run(&shown);
    second.arg("--");
    python(&mut second, &["yard", &places]);
    let (code, out, err) = end(&mut second);
    assert_eq!(code, Some(0), "{err}");
    judge("the next start", &out, &mut services);
    all_answer_outside(&mut services);
    drop(services);
    owner.nothing_is_left();
}

#[test]
fn an_ordinary_yard_reaches_no_socket_from_outside() {
    no_way_out(false);
}

#[test]
fn a_live_yard_reaches_no_socket_from_outside() {
    no_way_out(true);
}

/// A program that was killed leaves its socket behind. In the copy and in the home it harms nothing.
/// Among the files of Git it stops `diff` and `land`, whose words say how to go on.
#[test]
fn a_socket_left_among_the_files_of_git_is_refused_with_a_way_on() {
    let Some(owner) = Owner::new() else { return };
    let script =
        "echo new >> file && git -c user.name=A -c user.email=a@example.invalid commit -qam work";
    let (code, _, err) = end(&mut owner.script(script));
    assert_eq!(code, Some(0), "{err}");
    let copy = copy_of(&owner);
    let left = [
        copy.join("left.sock"),
        owner.home("yard-1").join("left.sock"),
        copy.join(".git/left.sock"),
    ];
    let leave = r#"
import os, socket, sys
for path in sys.argv[1:]:
    os.chdir(os.path.dirname(path))
    socket.socket(socket.AF_UNIX).bind(os.path.basename(path))
"#;
    if own_sockets() {
        let mut yard = owner.run(&["--", PYTHON, "-I", "-c", leave]);
        yard.args([
            "/work/shop/left.sock",
            "/home/yard/left.sock",
            "/work/shop/.git/left.sock",
        ]);
        let (code, _, err) = end(&mut yard);
        assert_eq!(code, Some(0), "{err}");
    } else {
        let mut outside = Command::new(PYTHON);
        assert!(
            outside
                .args(["-I", "-c", leave])
                .args(&left)
                .status()
                .unwrap()
                .success()
        );
    }
    for path in &left {
        assert!(
            path.symlink_metadata().unwrap().file_type().is_socket(),
            "{path:?}"
        );
    }
    let before = git(&owner.base.join("project"), &["rev-parse", "HEAD"]);
    let way_on = [
        "\".git/left.sock\" is a socket and no file",
        "a socket holds no data",
        "/.git/left.sock",
        "Remove it when the yard does not run, and then try again.",
    ];
    // `land` takes only what `diff` has shown, and `diff` cannot show it.
    for (command, wanted) in [
        ("diff", &way_on[..]),
        ("land", &["unreviewed-commit", "Run `sandyard diff` first"]),
    ] {
        let (code, out, err) = end(owner.sandyard().arg(command));
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{command}: {out}{err}");
        for words in wanted {
            assert!(
                err.contains(words),
                "{command}: {words:?} is missing in {err}"
            );
        }
    }
    assert_eq!(
        git(&owner.base.join("project"), &["rev-parse", "HEAD"]),
        before
    );
    // What the words say, while the two others stay.
    fs::remove_file(&left[2]).unwrap();
    for command in ["diff", "land"] {
        let (code, out, err) = end(owner.sandyard().arg(command));
        assert_eq!(code, Some(0), "{command}: {out}{err}");
    }
    assert_ne!(
        git(&owner.base.join("project"), &["rev-parse", "HEAD"]),
        before
    );
    // A leftover socket in a nested repository's `.git` or at a named Git control file (`.gitignore`)
    // fails only the uncommitted-files scan (`Left in the yard` becomes not known); `diff` still
    // shows the new commit and `land` still lands it.
    let second_commit =
        "echo second >> file && git -c user.name=A -c user.email=a@example.invalid commit -qam two";
    let (code, _, err) = end(&mut owner.script(second_commit));
    assert_eq!(code, Some(0), "{err}");
    let nested_git = copy.join("nested/.git");
    fs::create_dir_all(&nested_git).unwrap();
    let nested_sock = nested_git.join("tool.sock");
    let gitignore_sock = copy.join(".gitignore");
    let mut make_extra = Command::new(PYTHON);
    assert!(
        make_extra
            .args(["-I", "-c", leave])
            .args([&nested_sock, &gitignore_sock])
            .status()
            .unwrap()
            .success()
    );
    let before_two = git(&owner.base.join("project"), &["rev-parse", "HEAD"]);
    let (code, out, err) = end(owner.sandyard().arg("diff"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        out.contains("Left in the yard: not known") && out.contains("is a socket and no file"),
        "expected unknown leftover count naming the socket:\n{out}\n{err}"
    );
    let (code, out, err) = end(owner.sandyard().arg("land"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_ne!(
        git(&owner.base.join("project"), &["rev-parse", "HEAD"]),
        before_two
    );
    fs::remove_file(&nested_sock).unwrap();
    fs::remove_file(&gitignore_sock).unwrap();
    fs::remove_dir_all(copy.join("nested")).unwrap();
    // And the yard starts again with them.
    let (code, _, err) = end(&mut owner.script("test -S left.sock && test -S ~/left.sock"));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
}

/// OMP would start a background process that reads files of earlier runs, so its yards have no
/// sockets on Arch either: not for OMP, and not for a program that comes later. The control is a yard
/// of its own with a plain command.
#[test]
fn a_yard_with_omp_has_no_sockets_on_any_system() {
    let Some(owner) = Owner::new() else { return };
    let probe = owner.program("tools/probe.py", PROBE);
    let words = [PYTHON, "-I", probe.to_str().unwrap()];
    let omp = format!(
        "#!/bin/sh\nexec {} wait /home/yard/go yard '{{}}'\n",
        words.join(" ")
    );
    let omp = owner.program("tools/omp", &omp);
    owner.rules(&format!("tool_dirs = [{:?}]\n", omp.parent().unwrap()));
    let judge = |when: &str, said: &str, own: &str| {
        let said: Value = serde_json::from_str(said).unwrap_or_else(|e| panic!("{when}: {e}"));
        for top in ["/home/yard", "/work/shop", "/tmp", "/dev/shm"] {
            assert_eq!(said["own"][top], own, "{when}: a socket in {top}");
        }
    };

    let mut first = owner.run(&["--yard", "one", "omp", "--", "-p", "hi"]);
    let first = first.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut first = first.spawn().unwrap();
    let mut said = BufReader::new(first.stdout.take().unwrap());
    if line(&mut said) != "ready" {
        panic!("not started: {:?}", first.wait_with_output());
    }
    let exec = |last: &[&str]| {
        let mut later = owner.sandyard();
        let (code, out, err) = end(later.args(["exec", "--"]).args(last));
        assert_eq!(code, Some(0), "{err}");
        out
    };
    judge(
        "exec",
        &exec(&[&words[..], &["yard", "{}"]].concat()),
        "EACCES",
    );
    exec(&["/usr/bin/touch", "/home/yard/go"]);
    judge("omp", &line(&mut said), "EACCES");
    let first = first.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&first.stderr);
    assert!(first.status.success(), "{err}");
    assert!(
        err.contains(
            "Socket files: They are blocked here (OMP keeps the strict socket filter on every \
             system). See \"A package that needs a local socket\" in the Common problems page of \
             Sandyard's documentation."
        ) && !err.contains("sandyard check"),
        "{err}"
    );

    let plain = [&["--yard", "two", "--"], &words[..], &["yard", "{}"]].concat();
    let (code, out, err) = end(&mut owner.run(&plain));
    assert_eq!(code, Some(0), "{err}");
    let own = if own_sockets() { "reached" } else { "EACCES" };
    judge("a plain command", &out, own);
    owner.nothing_is_left();
}

/// `docs/limits.md`: the wall stops only the way out of the yard. A program outside can call a socket
/// that the yard has made in its copy or home.
#[test]
fn a_program_outside_can_call_a_socket_of_the_yard() {
    let Some(owner) = Owner::new() else { return };
    let mut yard = owner.run(&["--"]);
    python(
        &mut yard,
        &[
            "answer",
            "-",
            "/work/shop/open.sock",
            "/home/yard/open.sock",
        ],
    );
    let yard = yard.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut yard = yard.spawn().unwrap();
    let mut said = BufReader::new(yard.stdout.take().unwrap());
    if !own_sockets() {
        assert_eq!(line(&mut said), "");
        let end = yard.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&end.stderr).into_owned();
        assert!(
            !end.status.success() && err.contains("Permission denied"),
            "{err}"
        );
        return;
    }
    assert_eq!(line(&mut said), "ready");
    for folder in [copy_of(&owner), owner.home("yard-1")] {
        let folder = fs::File::open(folder).unwrap();
        let near = format!(
            "/proc/self/fd/{}/open.sock",
            std::os::fd::AsRawFd::as_raw_fd(&folder)
        );
        let mut answer = String::new();
        let mut call = std::os::unix::net::UnixStream::connect(near).unwrap();
        call.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "from the yard");
    }
    assert_eq!(line(&mut said), "answered");
    assert!(yard.wait().unwrap().success());
    owner.nothing_is_left();
}
