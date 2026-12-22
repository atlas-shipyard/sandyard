//! `sandyard exec` and `sandyard shell` as the owner types them: the real program, the real
//! service and whole yards. A script in the place of an agent waits, and a second program comes.

mod helpers;

use helpers::{
    failpoints::{self, git},
    owner::{Owner, end, property, unit, wait, words},
    terminal::Window,
};
use sandyard::{log::read_run_log, types::*};
use std::{
    env,
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, RawFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const PYTHON: &str = "/usr/bin/python3";
/// The agent of these tests: it says that it runs, and waits for the file `done` in its folder.
const WAIT: &str = "echo ready; while [ ! -e done ]; do sleep 0.05; done";
const STOPPED: &str = "sandyard: refused: yard-stopped\n";

/// A run of the owner that goes on while the test sends second programs into its yard.
struct Running {
    child: Option<Child>,
    /// The names in the message of the start.
    variables: Vec<String>,
}

impl Running {
    fn start(owner: &Owner) -> Self {
        Self::of(&mut owner.script(WAIT))
    }

    fn of(command: &mut Command) -> Self {
        let pipes = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = pipes.spawn().unwrap();
        let mut said = BufReader::new(child.stderr.take().unwrap());
        let (mut message, mut line) = (String::new(), String::new());
        let names = loop {
            line.clear();
            assert!(said.read_line(&mut line).unwrap() > 0, "{message}");
            message += &line;
            if let Some(names) = line.strip_prefix("Variables inside: ") {
                break names.trim_end().trim_end_matches('.').to_owned();
            }
        };
        // Nobody else may wait for a full pipe.
        std::thread::spawn(move || std::io::copy(&mut said, &mut std::io::sink()));
        let mut ready = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut ready).unwrap();
        assert_eq!(ready, "ready\n", "{message}");
        let mut variables: Vec<_> = names.split(", ").map(str::to_owned).collect();
        variables.sort();
        Self {
            child: Some(child),
            variables,
        }
    }

    /// Lets the agent end by itself, and looks at the record of its run.
    #[track_caller]
    fn ends(mut self, owner: &Owner) {
        let (code, _, err) = ran(owner, &["/usr/bin/touch", "done"]);
        assert_eq!(code, Some(0), "{err}");
        let out = wait(self.child.take().unwrap());
        assert_eq!(out.status.code(), Some(0));
        intact(owner);
        owner.nothing_is_left();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // `Owner` stops the run.
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The one run has ended for this reason, and nono's one record passed its check.
#[track_caller]
fn intact(owner: &Owner) {
    let runs = owner.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let log = read_run_log(&owner.paths().run_log_path(&RunId::new(&runs[0]).unwrap())).unwrap();
    let ends: Vec<_> = log
        .events
        .iter()
        .filter_map(|event| match event {
            LogEvent::End {
                reason, nono_audit, ..
            } => Some((*reason, nono_audit.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(ends, [(EndReason::CommandExited, NonoAuditStatus::Intact)]);
}

fn exec(owner: &Owner, command: &[&str]) -> Command {
    let mut all = owner.sandyard();
    all.args(["exec", "--"]).args(command).stdin(Stdio::null());
    all
}

/// The code, the output and the error output of a command in the running yard.
fn ran(owner: &Owner, command: &[&str]) -> (Option<i32>, String, String) {
    end(&mut exec(owner, command))
}

/// The same for `sandyard shell`, which gets these lines on its input.
fn typed(owner: &Owner, lines: &str) -> (Option<i32>, String, String) {
    let mut shell = owner.sandyard();
    shell.arg("shell").stdin(Stdio::piped());
    shell.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = shell.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(lines.as_bytes()).unwrap();
    drop(input);
    words(wait(child))
}

/// Commits a file, so that the copy of the yard has it.
fn commit(owner: &Owner, name: &str, text: &str) {
    let project = owner.base.join("project");
    fs::write(project.join(name), text).unwrap();
    git(&project, &["add", name]);
    git(&project, &["commit", "-qm", name]);
}

/// The processes of the computer that have this word in their command.
fn processes(word: &str) -> Vec<u32> {
    let all = fs::read_dir("/proc").unwrap().filter_map(|entry| {
        let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
        let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        String::from_utf8_lossy(&line).contains(word).then_some(pid)
    });
    all.collect()
}

fn outside_network() -> bool {
    env::var_os("SANDYARD_TEST_OUTSIDE").is_some()
}

// ---------------------------------------------------------------------------
// The words, the variables, the files and the code
// ---------------------------------------------------------------------------

#[test]
fn exec_starts_the_words_as_they_are_with_only_the_listed_variables() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let planted = |command: &mut Command| {
        command.env("SANDYARD_TEST_SECRET", "secret");
        command.env("TERM", "vt100").env("LANG", "de_DE.UTF-8");
    };

    // The control: outside, `env` shows what the owner's terminal has.
    let mut outside = Command::new("/usr/bin/env");
    outside.env_clear();
    planted(&mut outside);
    let (_, out, _) = end(&mut outside);
    assert!(out.contains("SANDYARD_TEST_SECRET=secret\n"), "{out}");

    let mut inside = exec(&owner, &["/usr/bin/env"]);
    planted(&mut inside);
    let (code, out, err) = end(&mut inside);
    assert_eq!((code, &*err), (Some(0), ""), "{out}");
    let mut names: Vec<_> = out.lines().map(|l| l.split_once('=').unwrap().0).collect();
    names.sort();
    // A shell in between would add `PWD`, `SHLVL` and `_`, or take some away.
    assert_eq!(names, run.variables, "{out}");
    for line in ["TERM=xterm-256color", "LANG=C.UTF-8", "HOME=/home/yard"] {
        assert!(out.lines().any(|l| l == line), "{line}: {out}");
    }

    // No shell reads the words.
    let literal = [
        "/usr/bin/printf",
        "%s|",
        "$HOME",
        "*",
        "a  b",
        ";id",
        "-n",
        "--yard",
    ];
    let (code, out, err) = ran(&owner, &literal);
    assert_eq!((code, &*err), (Some(0), ""));
    assert_eq!(out, "$HOME|*|a  b|;id|-n|--yard|");

    // The input and the two outputs stay apart.
    let mut cat = exec(&owner, &["/bin/sh", "-c", "cat; echo problem >&2"]);
    cat.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cat.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"hello\n").unwrap();
    let (code, out, err) = words(wait(child));
    assert_eq!((code, &*out, &*err), (Some(0), "hello\n", "problem\n"));

    // The code of the command comes back.
    for (script, code) in [
        ("exit 0", 0),
        ("exit 1", 1),
        ("exit 42", 42),
        ("kill -KILL $$", 137),
    ] {
        let (found, out, err) = ran(&owner, &["/bin/sh", "-c", script]);
        assert_eq!((found, &*out, &*err), (Some(code), "", ""), "{script}");
    }
    for (program, code, said) in [
        ("/no-such-binary", 127, "No such file"),
        ("/etc/hosts", 126, "Permission denied"),
    ] {
        let (found, out, err) = ran(&owner, &[program]);
        assert_eq!((found, &*out), (Some(code), ""), "{err}");
        let start = format!("sandyard: could not start {program:?}: ");
        assert!(err.starts_with(&start) && err.contains(said), "{err}");
    }
    run.ends(&owner);
}

/// These files stay open in the program that is started.
fn keep_open(command: &mut Command, files: Vec<RawFd>) {
    let keep = move || {
        for file in &files {
            // SAFETY: takes plain numbers.
            if unsafe { libc::fcntl(*file, libc::F_SETFD, 0) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: the function makes only system calls.
    unsafe { command.pre_exec(keep) };
}

/// What each open file leads to.
const OPEN_FILES: &str = "
import os
for number in sorted(map(int, os.listdir('/proc/self/fd'))):
    try: print(number, os.readlink(f'/proc/self/fd/{number}'))
    except OSError: pass";

#[test]
fn exec_takes_no_open_file_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let marker = owner.base.join("open-marker");
    fs::write(&marker, "planted").unwrap();
    let marker = File::open(marker).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let kept = vec![marker.as_raw_fd(), connection.as_raw_fd()];
    let opened = |out: &str| {
        (
            out.contains("open-marker"),
            out.contains(&format!("{} socket:", connection.as_raw_fd())),
        )
    };

    let mut outside = Command::new(PYTHON);
    outside.args(["-c", OPEN_FILES]).stdin(Stdio::null());
    keep_open(&mut outside, kept.clone());
    let (_, out, _) = end(&mut outside);
    assert_eq!(opened(&out), (true, true), "the control: {out}");

    let mut inside = exec(&owner, &[PYTHON, "-c", OPEN_FILES]);
    keep_open(&mut inside, kept);
    let (code, out, err) = end(&mut inside);
    assert_eq!(code, Some(0), "{err}");
    let numbers: Vec<_> = out.lines().map(|l| l.split_once(' ').unwrap().0).collect();
    assert_eq!(numbers, ["0", "1", "2"], "{out}");
    assert_eq!(opened(&out), (false, false), "{out}");
    run.ends(&owner);
}

// ---------------------------------------------------------------------------
// The same walls
// ---------------------------------------------------------------------------

/// One line for each attempt: `ok`, or the name of the error.
const ATTEMPTS: &str = r#"
import ctypes, errno, glob, os, socket, sys
planted, marker, terminal, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
def attempt(name, what):
    try:
        print(name, what() or 'ok')
    except OSError as e:
        print(name, errno.errorcode[e.errno])

def add(path):
    with open(path, 'a') as f:
        f.write('# planted\n')

def seen():
    # This program has the word too.
    others = set(glob.glob('/proc/[0-9]*/cmdline')) - {f'/proc/{os.getpid()}/cmdline'}
    for path in others:
        try:
            if marker.encode() in open(path, 'rb').read().split(b'\0'):
                return 'seen'
        except OSError:
            pass
    return 'unseen'

def keyring():
    libc = ctypes.CDLL(None, use_errno=True)
    # keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, 1)
    if libc.syscall(250, 0, -2, 1) < 0:
        raise OSError(ctypes.get_errno(), 'keyctl')

attempt('home', lambda: open(planted).read() and None)
attempt('hook', lambda: add('.git/hooks/pre-commit'))
attempt('git-settings', lambda: add('.git/config'))
attempt('git-folder', lambda: os.rename('.git', '.git-moved'))
attempt('shell-start', lambda: add(os.environ['HOME'] + '/.bashrc'))
attempt('git-of-home', lambda: add(os.environ['HOME'] + '/.gitconfig'))
attempt('processes', seen)
attempt('terminal', lambda: os.close(os.open(terminal, os.O_RDWR | os.O_NOCTTY)))
attempt('server', lambda: socket.create_connection(('127.0.0.1', port), 5).close())
attempt('keyring', keyring)
attempt('work', lambda: add('work-of-the-second-program'))
"#;

/// Asks nono's proxy. The first name is on the list of the yard, the second one is not.
const NAMES: &str = "
for name in ('shop.example', 'unlisted.example'):
    print(name, ask(name).split()[1])";

#[test]
fn exec_and_shell_have_the_walls_of_the_yard() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, "attempts.py", ATTEMPTS);
    commit(&owner, "names.py", &format!("{}{NAMES}", failpoints::ASK));
    owner.rules("allowed_servers = [\"shop.example\"]\n");

    // What a search of the yard must not find, each of the owner outside.
    let planted = owner.base.join(".ssh/id_planted");
    fs::create_dir(owner.base.join(".ssh")).unwrap();
    fs::write(&planted, "planted").unwrap();
    let marker = format!("planted-program-{}", std::process::id());
    let mut program = Command::new(PYTHON);
    program.args(["-c", "import time; time.sleep(100)", &marker]);
    let _program = helpers::terminal::Guard(program.spawn().unwrap());
    let window = Window::new(24, 80);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let terminal = window.path();
    let words = [
        planted.to_str().unwrap(),
        &marker,
        terminal.to_str().unwrap(),
        &port,
    ];

    // The control: each attempt works outside.
    let elsewhere = owner.base.join("elsewhere");
    fs::create_dir_all(elsewhere.join("home")).unwrap();
    git(&elsewhere, &["init", "-q", "--template=", "-b", "main"]);
    fs::create_dir(elsewhere.join(".git/hooks")).unwrap();
    let mut outside = Command::new(PYTHON);
    outside
        .arg(owner.base.join("project/attempts.py"))
        .args(words);
    outside
        .current_dir(&elsewhere)
        .env("HOME", elsewhere.join("home"));
    let (code, out, err) = end(&mut outside);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "home ok\nhook ok\ngit-settings ok\ngit-folder ok\nshell-start ok\ngit-of-home ok\n\
         processes seen\nterminal ok\nserver ok\nkeyring ok\nwork ok\n"
    );
    listener.accept().unwrap();

    // The agent makes the same attempts first, and keeps what it has found.
    let script = format!(
        "{PYTHON} attempts.py {} > agent-attempts; {PYTHON} names.py > agent-names; {WAIT}",
        words.join(" ")
    );
    let run = Running::of(&mut owner.script(&script));
    let walls = "home ENOENT\nhook EROFS\ngit-settings EROFS\ngit-folder EBUSY\n\
                 shell-start EROFS\ngit-of-home EROFS\nprocesses unseen\nterminal ENOENT\n\
                 server ECONNREFUSED\nkeyring ENOSYS\nwork ok\n";
    let (_, out, err) = ran(&owner, &["/usr/bin/cat", "agent-attempts"]);
    assert_eq!(out, walls, "the agent: {err}");

    let mut all = vec![PYTHON, "attempts.py"];
    all.extend(words);
    let (code, out, err) = ran(&owner, &all);
    assert_eq!((code, &*err), (Some(0), ""), "{out}");
    assert_eq!(out, walls, "exec");

    let (code, out, err) = typed(
        &owner,
        &format!("{PYTHON} attempts.py {}\n", words.join(" ")),
    );
    assert_eq!((code, &*err), (Some(0), ""), "{out}");
    assert_eq!(out, walls, "shell");

    // The list of servers is the list of the agent. A listed name needs a server outside.
    let listed = if outside_network() { "200" } else { "502" };
    let wanted = format!("shop.example {listed}\nunlisted.example 403\n");
    let (_, out, err) = ran(&owner, &["/usr/bin/cat", "agent-names"]);
    assert_eq!(out, wanted, "the agent: {err}");
    let (code, out, err) = ran(&owner, &[PYTHON, "names.py"]);
    assert_eq!((code, &*out), (Some(0), &*wanted), "{err}");
    let (code, out, err) = typed(&owner, &format!("{PYTHON} names.py\n"));
    assert_eq!((code, &*out), (Some(0), &*wanted), "{err}");
    run.ends(&owner);
}

/// Waits with a child beside it, until something ends both. Neither minds being asked.
const HOLD: &str = "
import os, signal, sys, time
for name in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(name, signal.SIG_IGN)
os.fork()
block = bytearray(int(sys.argv[2]))
for at in range(0, len(block), 4096):
    block[at] = 1
print('holding', flush=True)
time.sleep(100)";

/// Forks until the kernel says no, but not more than 96 times.
const FORKS: &str = "
import errno, os, signal, time
children, why = [], 'none'
for _ in range(96):
    try:
        child = os.fork()
    except OSError as e:
        why = errno.errorcode[e.errno]
        break
    if child == 0:
        time.sleep(30)
        os._exit(0)
    children.append(child)
print(len(children), why)
for child in children:
    os.kill(child, signal.SIGKILL)
    os.waitpid(child, 0)";

fn holding(owner: &Owner, marker: &str, bytes: usize) -> helpers::terminal::Guard {
    let mut command = exec(owner, &[PYTHON, "-c", HOLD, marker, &bytes.to_string()]);
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    let said: Vec<_> = out.lines().take(2).map(Result::unwrap).collect();
    assert_eq!(said, ["holding", "holding"]);
    helpers::terminal::Guard(child)
}

fn cgroup_of(pid: u32) -> String {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    text.trim().strip_prefix("0::").unwrap().to_owned()
}

#[test]
fn what_exec_starts_counts_in_the_limits_of_the_yard() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.sandyard();
    command.args(["run", "--memory", "512M", "--max-processes", "64"]);
    command.args(["--cpus", "1.5", "--time-limit", "120s", "--"]);
    command.args(["/bin/sh", "-c", WAIT]).stdin(Stdio::null());
    let run = Running::of(&mut command);
    let name = unit(&owner.runs()[0]);
    let yard = property(&name, "ControlGroup");
    let limit = |file: &str| {
        let path = format!("/sys/fs/cgroup{yard}/{file}");
        fs::read_to_string(path).unwrap().trim().to_owned()
    };
    assert_eq!(limit("memory.max"), (512u64 << 20).to_string());
    assert_eq!(limit("pids.max"), "64");
    let used = |file| limit(file).parse::<u64>().unwrap();
    let before = (used("memory.current"), used("pids.current"));

    let marker = format!("held-{}", std::process::id());
    let held = holding(&owner, &marker, 64 << 20);
    // The launcher outside has the word too, and it is not in the yard.
    let launcher = held.0.id();
    let inside: Vec<_> = processes(&marker)
        .into_iter()
        .filter(|p| *p != launcher)
        .collect();
    assert_eq!(inside.len(), 2, "{inside:?}");
    for pid in &inside {
        assert!(cgroup_of(*pid).starts_with(&yard), "{}", cgroup_of(*pid));
    }
    // The control: what runs outside the yard does not count there.
    assert!(!cgroup_of(launcher).starts_with(&yard));
    assert!(used("memory.current") >= before.0 + (60 << 20));
    assert!(used("pids.current") >= before.1 + 2);

    // The control: outside, nothing stops the same forks.
    let mut outside = Command::new(PYTHON);
    let (_, out, err) = end(outside.args(["-c", FORKS]));
    assert_eq!(out, "96 none\n", "{err}");
    let (code, out, err) = ran(&owner, &[PYTHON, "-c", FORKS]);
    assert_eq!(code, Some(0), "{err}");
    let (count, why) = out.trim().split_once(' ').unwrap();
    assert!(
        count.parse::<u32>().unwrap() < 64 && why == "EAGAIN",
        "{out}"
    );
    drop(held);
    run.ends(&owner);
}

#[test]
fn a_stopped_yard_ends_its_second_programs_and_takes_no_new_one() {
    let Some(owner) = Owner::new() else { return };
    let mut run = Running::start(&owner);
    let marker = format!("stopped-{}", std::process::id());
    let mut held = holding(&owner, &marker, 0);
    let mut shell = owner.sandyard();
    shell
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut shell = shell.spawn().unwrap();
    let mut input = shell.stdin.take().unwrap();
    let inner = format!(
        "{PYTHON} -c 'import time; print(\"here\", flush=True); time.sleep(100)' {marker}\n"
    );
    input.write_all(inner.as_bytes()).unwrap();
    let mut said = String::new();
    BufReader::new(shell.stdout.as_mut().unwrap())
        .read_line(&mut said)
        .unwrap();
    assert_eq!(said, "here\n");
    assert_eq!(
        processes(&marker).len(),
        4,
        "the launcher, two of exec and one of the shell"
    );

    let begin = Instant::now();
    let (code, _, err) = end(owner.sandyard().arg("stop"));
    assert_eq!(code, Some(0), "{err}");
    assert!(!held.end().success());
    let (code, _, err) = words(wait(shell));
    assert_ne!(code, Some(0), "{err}");
    failpoints::until("everything of the yard is gone", failpoints::GONE, || {
        processes(&marker).is_empty()
    });
    assert!(
        begin.elapsed() < Duration::from_secs(30),
        "{:?}",
        begin.elapsed()
    );
    wait(run.child.take().unwrap());
    // A stop ends nono before it has finished its record, also without any second program. The
    // record of a run that ends by itself is checked in the other tests.
    assert_eq!(
        owner.end_in_log(&owner.runs()[0]).0,
        EndReason::StoppedByOwner
    );

    let refused = |(code, out, err): (Option<i32>, String, String)| {
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.starts_with(STOPPED), "{err}");
        assert!(err.contains("`sandyard run`"), "{err}");
    };
    refused(ran(&owner, &["/usr/bin/touch", "came"]));
    refused(typed(&owner, "touch came\n"));
    assert_eq!(owner.runs().len(), 1);
    owner.nothing_is_left_soon();
}

#[test]
fn what_the_command_leaves_behind_does_not_take_its_exit_code() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let begin = Instant::now();
    let (code, out, err) = ran(
        &owner,
        &["/bin/sh", "-c", "sleep 60 & echo started; exit 5"],
    );
    assert_eq!((code, &*out, &*err), (Some(5), "started\n", ""));
    let (code, out, err) = typed(&owner, "sleep 60 &\necho started\nexit 6\n");
    assert_eq!((code, &*out, &*err), (Some(6), "started\n", ""));
    // Neither waited for the program that stays.
    assert!(
        begin.elapsed() < Duration::from_secs(40),
        "{:?}",
        begin.elapsed()
    );
    run.ends(&owner);
}

/// The command ends the agent, and a program that it left behind holds its output, so only the
/// end of the yard can pass its code on: the relay alone would wait 10 seconds for that output.
#[test]
fn a_command_that_exits_as_the_yard_ends_keeps_its_code() {
    let Some(owner) = Owner::new() else { return };
    let after = "echo ready; while [ ! -e done ]; do sleep 0.05; done; sleep 0.5";
    let mut run = Running::of(&mut owner.script(after));
    let begin = Instant::now();
    let (code, out, err) = ran(
        &owner,
        &["/bin/sh", "-c", "sleep 30 & echo said; touch done; exit 4"],
    );
    assert_eq!((code, &*out, &*err), (Some(4), "said\n", ""));
    assert!(
        begin.elapsed() < Duration::from_secs(8),
        "{:?}",
        begin.elapsed()
    );
    let out = wait(run.child.take().unwrap());
    assert_eq!(out.status.code(), Some(0));
    intact(&owner);
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// The terminal
// ---------------------------------------------------------------------------

/// The terminal of the program, as a number that does not depend on the folders.
const WHICH: &str = "import os; print('terminal', os.fstat(0).st_rdev)";

const RESIZE: &str = r#"
trap 'hit=1; echo interrupted' INT
stty size
echo ready
read -r line
echo "got $line"
echo wait-for-the-key
while [ -z "$hit" ]; do sleep 0.05; done
until [ "$(stty size)" = "40 120" ]; do sleep 0.05; done
echo resized
exit 3
"#;

/// `sandyard` with these words as a program of this window.
fn in_window(window: &Window, owner: &Owner, words: &[&str]) -> helpers::terminal::Guard {
    let mut command = owner.sandyard();
    command.args(words);
    window.start(&mut command)
}

#[test]
fn exec_and_shell_carry_the_terminal_its_size_and_the_code() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let mut window = Window::new(30, 100);
    let before = window.modes();

    // The command has a terminal of its own, and not the one of the owner.
    let mut outside = Command::new(PYTHON);
    let mut control = window.start(outside.args(["-c", WHICH]));
    let owners = window.read_to("\r\n");
    assert!(owners.starts_with("terminal "), "{owners}");
    assert_eq!(control.end().code(), Some(0));
    let mut launcher = in_window(&window, &owner, &["exec", "--", PYTHON, "-c", WHICH]);
    let inside = window.read_to("\r\n");
    assert!(
        inside.starts_with("terminal ") && inside != owners,
        "{inside} {owners}"
    );
    assert_eq!(launcher.end().code(), Some(0));

    let mut launcher = in_window(&window, &owner, &["exec", "--", "/bin/bash", "-c", RESIZE]);
    window.read_to("30 100\r\n");
    window.read_to("ready\r\n");
    assert!(window.is_raw());
    window.type_in("hello\r");
    window.read_to("got hello\r\n");
    window.read_to("wait-for-the-key\r\n");
    // Ctrl-C is for the command and not for the launcher.
    window.type_in("\x03");
    window.read_to("interrupted\r\n");
    window.resize(40, 120);
    window.read_to("resized\r\n");
    assert_eq!(launcher.end().code(), Some(3), "{}", window.shown());
    assert_eq!(window.modes(), before);

    let mut launcher = in_window(&window, &owner, &["shell"]);
    window.type_in("stty -echo\r");
    window.type_in("printf 'CMD:%s PARENT:%s\\n' \"$(tr '\\0' ' ' </proc/$$/cmdline)\" \"$(cat /proc/$PPID/comm)\"\r");
    // The shell is the command itself, a child of the starter.
    window.read_to("CMD:/bin/bash  PARENT:");
    let parent = window.read_to("\r\n");
    assert_eq!(parent, "sandyard");
    window.resize(31, 77);
    window.type_in(
        "until [ \"$(stty size)\" = '31 77' ]; do sleep 0.05; done; printf 'size-%s\\n' ok\r",
    );
    window.read_to("size-ok\r\n");
    window.type_in("exit 7\r");
    assert_eq!(launcher.end().code(), Some(7), "{}", window.shown());
    assert_eq!(window.modes(), before);
    run.ends(&owner);
}

/// A clipboard write, a title, a question to the terminal, and red.
const STEER: &str =
    "printf 'a\\033]52;c;cGxhbnRlZA==\\007b\\033]0;planted\\007c\\033[6nd\\033[31me\\033[0m\\n'";
const CLEAN: &str = "abcd\x1b[31me\x1b[0m";

#[test]
fn what_exec_prints_cannot_steer_the_terminal() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    // The control: outside, every byte reaches the terminal.
    let (_, raw, _) = end(Command::new("/bin/sh").args(["-c", STEER]));
    assert!(
        raw.contains("\x1b]52;c;") && raw.contains("\x1b]0;planted") && raw.contains("\x1b[6n")
    );

    let both = format!("{STEER}; {STEER} >&2");
    let (code, out, err) = ran(&owner, &["/bin/sh", "-c", &both]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!((out, err), (format!("{CLEAN}\n"), format!("{CLEAN}\n")));
    let (code, out, _) = typed(&owner, &format!("{STEER}\n"));
    assert_eq!((code, out), (Some(0), format!("{CLEAN}\n")));

    let mut window = Window::new(30, 100);
    let mut launcher = in_window(&window, &owner, &["exec", "--", "/bin/sh", "-c", STEER]);
    let shown = window.read_to("\x1b[0m\r\n");
    assert_eq!(format!("{shown}\x1b[0m"), CLEAN);
    assert_eq!(launcher.end().code(), Some(0));
    run.ends(&owner);
}

#[test]
fn without_a_yard_that_runs_exec_and_shell_start_nothing() {
    let Some(owner) = Owner::new() else { return };
    let (code, _, err) = ran(&owner, &["/usr/bin/true"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert!(err.contains("There is no yard for the project"), "{err}");
    let (code, _, err) = end(&mut owner.script("true"));
    assert_eq!(code, Some(0), "{err}");
    for (code, out, err) in [ran(&owner, &["/usr/bin/true"]), typed(&owner, "true\n")] {
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(err.starts_with(STOPPED), "{err}");
        assert!(err.contains("The yard yard-1 does not run."), "{err}");
    }
    assert_eq!(owner.runs().len(), 1);
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// F82 split byte-by-byte writes through exec and shell
// ---------------------------------------------------------------------------

const SPLIT_STEER_PY: &str = r#"
import os, sys, time
fd = int(sys.argv[1])
payload = b"A\x1b]52;c;cGxhbnRlZA==\x07B\x1b]0;planted\x07C\x1b[6nD\x1b[31mE\x1b[0m\n"
for b in payload:
    os.write(fd, bytes([b]))
    time.sleep(0.015)
"#;

const SPLIT_CLEAN: &str = "ABCD\x1b[31mE\x1b[0m";

#[test]
fn exec_split_writes_cannot_steer_the_terminal() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, "split_steer.py", SPLIT_STEER_PY);
    let run = Running::start(&owner);

    // Positive control outside the yard: every dangerous sequence arrives intact byte by byte.
    let (ctrl_code, ctrl_out, ctrl_err) =
        end(Command::new(PYTHON).args(["-c", SPLIT_STEER_PY, "1"]));
    assert_eq!(ctrl_code, Some(0), "{ctrl_err}");
    assert!(
        ctrl_out.contains("\x1b]52;c;cGxhbnRlZA==\x07")
            && ctrl_out.contains("\x1b]0;planted\x07")
            && ctrl_out.contains("\x1b[6n"),
        "positive control outside yard did not emit dangerous sequences: {ctrl_out:?}"
    );

    // Inside the yard via piped `exec` on stdout, then on stderr.
    let (code_out, out, err) = ran(&owner, &[PYTHON, "split_steer.py", "1"]);
    assert_eq!((code_out, &*err), (Some(0), ""), "{out:?}");
    assert_eq!(
        out,
        format!("{SPLIT_CLEAN}\n"),
        "split stdout leaked: {out:?}"
    );
    assert!(
        !out.contains("]52")
            && !out.contains("cGxhbnRlZA==")
            && !out.contains("planted")
            && !out.contains("[6n"),
        "forbidden sequence fragments leaked on split stdout: {out:?}"
    );

    let (code_err, out_e, err_e) = ran(&owner, &[PYTHON, "split_steer.py", "2"]);
    assert_eq!((code_err, &*out_e), (Some(0), ""), "{err_e:?}");
    assert_eq!(
        err_e,
        format!("{SPLIT_CLEAN}\n"),
        "split stderr leaked: {err_e:?}"
    );

    // Inside the yard via PTY `exec`.
    let mut window = Window::new(30, 100);
    let mut launcher = in_window(
        &window,
        &owner,
        &["exec", "--", PYTHON, "split_steer.py", "1"],
    );
    let shown = window.read_to("\x1b[0m\r\n");
    assert_eq!(format!("{shown}\x1b[0m"), SPLIT_CLEAN);
    assert_eq!(launcher.end().code(), Some(0));

    // Inside the yard via `shell`.
    let (code_sh, out_sh, err_sh) = typed(&owner, &format!("{PYTHON} split_steer.py 1\n"));
    assert_eq!((code_sh, &*err_sh), (Some(0), ""), "{out_sh:?}");
    assert_eq!(out_sh, format!("{SPLIT_CLEAN}\n"));

    run.ends(&owner);
}

// ---------------------------------------------------------------------------
// Direct probe of RUN.sock from inside a yard (own yard & another yard)
// ---------------------------------------------------------------------------

const RUN_SOCK_PROBE_PY: &str = r#"
import errno, json, os, socket, stat, struct, sys

def send_open_exec(sock):
    req = json.dumps({
        "op": "open_exec",
        "command": ["/bin/true"],
        "has_tty": False,
        "size": [],
        "shell": False,
    }).encode()
    sock.sendall(struct.pack(">BI", 9, len(req)) + req)
    sock.settimeout(1.5)
    try:
        data = sock.recv(64)
        return f"CONNECTED:RECV={len(data)}:{data[:6].hex()}"
    except socket.timeout:
        return "CONNECTED:TIMEOUT"

def probe_path(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cwd = os.getcwd()
    try:
        if path.startswith("\0"):
            s.connect(path[:100])
        elif len(path.encode()) >= 100:
            parent, name = os.path.split(path)
            os.chdir(parent)
            s.connect(name)
        else:
            s.connect(path)
        return send_open_exec(s)
    except OSError as e:
        return f"ERR:{errno.errorcode.get(e.errno, str(e.errno))}"
    finally:
        try:
            os.chdir(cwd)
        except OSError:
            pass
        s.close()

mode = sys.argv[1]
if mode == "single":
    print(probe_path(sys.argv[2]))
elif mode == "inside":
    own_sock, other_sock = sys.argv[2], sys.argv[3]
    print("own_path", probe_path(own_sock))
    print("other_path", probe_path(other_sock))

    # Relative path via symlink in /tmp.
    for label, target in [("own_symlink", own_sock), ("other_symlink", other_sock)]:
        link = f"/tmp/.probe_{label}"
        try:
            os.unlink(link)
        except FileNotFoundError:
            pass
        os.symlink(target, link)
        print(label, probe_path(link))
        os.unlink(link)

    # Via /proc/1/root.
    print("own_proc1root", probe_path("/proc/1/root" + own_sock))
    print("other_proc1root", probe_path("/proc/1/root" + other_sock))

    # Opening runtime parent directory.
    try:
        os.listdir(os.path.dirname(own_sock))
        print("parent_dir", "OK")
    except OSError as e:
        print("parent_dir", f"ERR:{errno.errorcode.get(e.errno, str(e.errno))}")

    # Abstract Unix socket namespace probe.
    print("own_abstract", probe_path("\0" + own_sock))

    # Environment and /run walk must not expose RUN.sock.
    print("xdg_runtime_dir", os.environ.get("XDG_RUNTIME_DIR", "UNSET"))
    found_run = []
    for root, _, files in os.walk("/run"):
        for f in files:
            if f == "RUN.sock":
                found_run.append(os.path.join(root, f))
    print("walk_run", "NONE" if not found_run else ",".join(found_run))

    # /proc/net/unix must not expose any host RUN.sock path.
    unix_hits = []
    try:
        with open("/proc/net/unix", "r", errors="replace") as f:
            for line in f:
                if "RUN.sock" in line:
                    unix_hits.append(line.strip())
    except OSError as e:
        unix_hits.append(f"ERR:{errno.errorcode.get(e.errno, str(e.errno))}")
    print("proc_net_unix", "NONE" if not unix_hits else "|".join(unix_hits))

    # Open file descriptors must not include any Unix socket (and run command has only 0, 1, 2).
    raw_fds = sorted(int(name) for name in os.listdir("/proc/self/fd") if name.isdigit())
    fds = [fd for fd in raw_fds if os.path.exists(f"/proc/self/fd/{fd}")]
    open_socks = []
    for fd in fds:
        try:
            if stat.S_ISSOCK(os.fstat(fd).st_mode):
                open_socks.append(str(fd))
        except OSError:
            pass
    print("open_fds", ",".join(str(fd) for fd in fds))
    print("open_socks", "NONE" if not open_socks else ",".join(open_socks))
"#;

#[test]
fn yard_cannot_reach_own_or_other_run_socket_while_owner_outside_can() {
    let Some(owner) = Owner::new() else { return };
    commit(&owner, "run_sock_probe.py", RUN_SOCK_PROBE_PY);

    // Start two concurrent running yards under the same owner (`yard-1` and `yard-2`).
    // `yard-1`'s own run command waits for `~/probe_targets`, runs the same `inside` probe from
    // the primary agent position (not just `exec` / `shell`), writes `~/run_probe.out`, and then
    // waits for `done`.
    let run1_cmd = format!(
        "echo ready; while [ ! -e \"$HOME/probe_targets\" ]; do sleep 0.02; done; \
         {PYTHON} run_sock_probe.py inside $(cat \"$HOME/probe_targets\") > \"$HOME/run_probe.tmp\" && \
         mv \"$HOME/run_probe.tmp\" \"$HOME/run_probe.out\"; \
         while [ ! -e done ]; do sleep 0.05; done"
    );
    let run1 = Running::of(&mut owner.run(&["--yard", "yard-1", "--", "/bin/sh", "-c", &run1_cmd]));
    let run2 = Running::of(&mut owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", WAIT]));

    let runs = owner.runs();
    assert_eq!(runs.len(), 2, "expected two running yards: {runs:?}");
    let sock1 = owner
        .paths()
        .run_socket_path(&RunId::new(&runs[0]).unwrap());
    let sock2 = owner
        .paths()
        .run_socket_path(&RunId::new(&runs[1]).unwrap());
    assert!(sock1.exists() && sock2.exists());

    // Positive control outside the yard as the owner: raw OpenExec over RUN.sock succeeds on both
    // yards and receives SupervisorMessage::Ready (`Kind::Message` 0x07, len 16, `{"kind":"ready"}`).
    for (label, sock) in [("sock1", &sock1), ("sock2", &sock2)] {
        let (code, out, err) = end(Command::new(PYTHON)
            .args(["-I", "-c", RUN_SOCK_PROBE_PY, "single"])
            .arg(sock));
        assert_eq!(code, Some(0), "{label} positive control failed: {err}");
        assert!(
            out.trim().starts_with("CONNECTED:RECV=") && out.contains(":07000000107b"),
            "{label} positive control outside yard must succeed: {out:?}"
        );
    }

    // Cross-user-namespace probe from outside: even when RUN.sock is reachable by path,
    // check_peer_owner (SO_PEERCRED + peer userns) drops the connection with 0 bytes.
    let userns_probe = format!("import os\nos.unshare(os.CLONE_NEWUSER)\n{RUN_SOCK_PROBE_PY}");
    let (code_ns, out_ns, err_ns) = end(Command::new(PYTHON)
        .args(["-I", "-c", &userns_probe, "single"])
        .arg(&sock1));
    assert_eq!(code_ns, Some(0), "cross-userns probe failed: {err_ns}");
    assert!(
        matches!(
            out_ns.trim(),
            "CONNECTED:RECV=0:" | "ERR:ECONNRESET" | "ERR:EPIPE"
        ),
        "cross-userns OpenExec probe must be dropped with 0 bytes: {out_ns:?}"
    );

    let assert_inside_refused = |label: &str, out: &str, require_only_stdio: bool| {
        let lines: std::collections::BTreeMap<&str, &str> = out
            .lines()
            .map(|line| line.split_once(' ').expect("key value line"))
            .collect();
        assert_eq!(lines.get("own_path"), Some(&"ERR:ENOENT"), "{label}: {out}");
        assert_eq!(
            lines.get("other_path"),
            Some(&"ERR:ENOENT"),
            "{label}: {out}"
        );
        assert_eq!(
            lines.get("parent_dir"),
            Some(&"ERR:ENOENT"),
            "{label}: {out}"
        );
        for key in [
            "own_symlink",
            "other_symlink",
            "own_proc1root",
            "other_proc1root",
        ] {
            assert!(
                matches!(lines.get(key), Some(&"ERR:ENOENT" | &"ERR:EACCES")),
                "{label}: {key} must fail with ENOENT or EACCES: {out}"
            );
        }
        assert!(
            matches!(
                lines.get("own_abstract"),
                Some(&"ERR:ECONNREFUSED" | &"ERR:EACCES")
            ),
            "{label}: own_abstract must fail with ECONNREFUSED or EACCES: {out}"
        );
        assert_eq!(
            lines.get("xdg_runtime_dir"),
            Some(&"UNSET"),
            "{label}: {out}"
        );
        assert_eq!(lines.get("walk_run"), Some(&"NONE"), "{label}: {out}");
        assert_eq!(lines.get("proc_net_unix"), Some(&"NONE"), "{label}: {out}");
        assert_eq!(lines.get("open_socks"), Some(&"NONE"), "{label}: {out}");
        if require_only_stdio {
            assert_eq!(lines.get("open_fds"), Some(&"0,1,2"), "{label}: {out}");
        }
    };

    // From inside yard-1's own `sandyard run` command (where the agent sits), every probe against
    // own RUN.sock and yard-2's RUN.sock must be refused and only FDs 0, 1, 2 may be open.
    fs::write(
        owner.home("yard-1").join("probe_targets.new"),
        format!("{} {}", sock1.to_str().unwrap(), sock2.to_str().unwrap()),
    )
    .unwrap();
    fs::rename(
        owner.home("yard-1").join("probe_targets.new"),
        owner.home("yard-1").join("probe_targets"),
    )
    .unwrap();
    let run_probe_out_path = owner.home("yard-1").join("run_probe.out");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !run_probe_out_path.exists() {
        assert!(
            Instant::now() < deadline,
            "yard-1 own run command did not write run_probe.out"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let out_run_cmd = fs::read_to_string(&run_probe_out_path).unwrap();
    assert_inside_refused("run command", &out_run_cmd, true);

    // From inside yard-1 via `sandyard exec`, every path / symlink / /proc / abstract / scan
    // attempt against own RUN.sock and yard-2's RUN.sock must be refused.
    let mut inside_exec = owner.sandyard();
    inside_exec
        .args([
            "exec",
            "--yard",
            "yard-1",
            "--",
            PYTHON,
            "run_sock_probe.py",
            "inside",
        ])
        .arg(&sock1)
        .arg(&sock2)
        .stdin(Stdio::null());
    let (code_in, out_in, err_in) = end(&mut inside_exec);
    assert_eq!(code_in, Some(0), "in-yard probe failed: {err_in}");
    assert_inside_refused("exec", &out_in, false);

    // Also verify from inside `sandyard shell` on yard-1.
    let mut inside_shell = owner.sandyard();
    inside_shell
        .args(["shell", "--yard", "yard-1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut sh_child = inside_shell.spawn().unwrap();
    {
        let mut stdin = sh_child.stdin.take().unwrap();
        let cmd = format!(
            "{PYTHON} run_sock_probe.py single '{}'; {PYTHON} run_sock_probe.py single '{}'\n",
            sock1.to_str().unwrap(),
            sock2.to_str().unwrap()
        );
        stdin.write_all(cmd.as_bytes()).unwrap();
    }
    let (sh_code, sh_out, sh_err) = words(wait(sh_child));
    assert_eq!(sh_code, Some(0), "shell probe failed: {sh_err}");
    assert_eq!(sh_out, "ERR:ENOENT\nERR:ENOENT\n");

    // Cleanly end both yards.
    for yard in ["yard-1", "yard-2"] {
        let mut touch = owner.sandyard();
        touch
            .args(["exec", "--yard", yard, "--", "/usr/bin/touch", "done"])
            .stdin(Stdio::null());
        let (code, _, err) = end(&mut touch);
        assert_eq!(code, Some(0), "finish {yard}: {err}");
    }
    for mut r in [run1, run2] {
        let out = wait(r.child.take().unwrap());
        assert_eq!(out.status.code(), Some(0));
    }
    owner.nothing_is_left();
}
