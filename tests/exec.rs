//! `sandyard exec` and `sandyard shell` as the owner types them: the real program, the real
//! service and whole yards. A script in the place of an agent waits, and a second program comes.

mod helpers;

use helpers::{
    failpoints::{self, git},
    owner::{LET_END, Owner, WAIT, end, property, unit, wait, words},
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
        let (code, _, err) = ran(owner, &LET_END);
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

/// The names of what nono has left in `/tmp`, and the files of the agent that have the name of nono's
/// copy of itself.
const NONO_COPIES: &str = "for file in /home/yard/nono-browser-*/* /work/shop/nono-browser-*/* \
     /tmp/nono-browser-*/*; do case $file in \
     */nono-browser-agent1/*) echo \"$file $(cat \"$file\")\";; \
     *) echo \"nono: ${file##*/}\";; esac; done";

/// Each start deletes the one copy that nono has just made of itself. A file of the agent with the same
/// name stays: beside the running agent, and in the next start of the yard.
#[test]
fn only_the_copy_that_nono_has_made_goes_and_files_of_the_agent_with_its_name_stay() {
    let Some(owner) = Owner::new() else { return };
    let plant = "for place in /home/yard /work/shop /tmp; do mkdir $place/nono-browser-agent1; \
         echo mine > $place/nono-browser-agent1/nono-open-url-helper; done";
    let lines = |out: &str| {
        let mut lines: Vec<_> = out.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    };
    let kept = |place: &str| format!("{place}/nono-browser-agent1/nono-open-url-helper mine");
    let nono = "nono: nono-browser".to_owned();

    let run = Running::of(&mut owner.script(&format!("{plant}; {WAIT}")));
    let (code, out, err) = ran(&owner, &["/bin/sh", "-c", NONO_COPIES]);
    assert_eq!((code, &*err), (Some(0), ""), "{out}");
    let places = ["/home/yard", "/tmp", "/work/shop"];
    let mut wanted: Vec<_> = places.map(kept).into();
    wanted.push(nono.clone());
    assert_eq!(lines(&out), wanted);
    run.ends(&owner);

    // `/tmp` is new in each start, and the two other places are the same as before.
    let (code, out, err) = end(&mut owner.script(NONO_COPIES));
    assert_eq!(code, Some(0), "{err}");
    let mut wanted: Vec<_> = ["/home/yard", "/work/shop"].map(kept).into();
    wanted.push(nono);
    assert_eq!(lines(&out), wanted, "{err}");
    owner.nothing_is_left();
}

/// An input that cannot be read is no end of input. The command that waits for the end of its
/// input to replace a file is stopped, and the file stays. The control is an empty file, whose end
/// is a real one.
#[test]
fn a_broken_input_does_not_end_the_input_of_exec() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let (code, out, err) = ran(&owner, &["/bin/sh", "-c", "printf planted > draft"]);
    assert_eq!((code, &*out, &*err), (Some(0), "", ""));
    let replace = ["/bin/sh", "-c", "cat > draft.new && mv draft.new draft"];
    let folder = owner.base.join("input-folder");
    fs::create_dir(&folder).unwrap();
    // The control outside: a read of a folder fails.
    let refused = std::io::Read::read(&mut File::open(&folder).unwrap(), &mut [0; 8]);
    assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EISDIR));
    let mut broken = exec(&owner, &replace);
    broken.stdin(File::open(&folder).unwrap());
    let (code, out, err) = end(&mut broken);
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        err.contains("Could not read the input of the command"),
        "{err}"
    );
    assert!(err.contains("Is a directory"), "{err}");
    let (code, out, err) = ran(&owner, &["/bin/cat", "draft"]);
    assert_eq!((code, &*out, &*err), (Some(0), "planted", ""));

    // GNU `nohup` gives an input that is open only for writing. A read gives `EBADF`, so there is
    // nothing to read, and the command runs to its end with its own code.
    let write_only = || File::options().write(true).open("/dev/null").unwrap();
    let refused = std::io::Read::read(&mut write_only(), &mut [0; 8]);
    assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EBADF));
    let mut nohup = exec(&owner, &["/bin/sh", "-c", "cat; exit 3"]);
    nohup.stdin(write_only());
    let (code, out, err) = end(&mut nohup);
    assert_eq!((code, &*out, &*err), (Some(3), "", ""));

    let empty = owner.base.join("empty");
    fs::write(&empty, "").unwrap();
    let mut ended = exec(&owner, &replace);
    ended.stdin(File::open(&empty).unwrap());
    let (code, out, err) = end(&mut ended);
    assert_eq!((code, &*out, &*err), (Some(0), "", ""));
    let (code, out, err) = ran(&owner, &["/bin/cat", "draft"]);
    assert_eq!((code, &*out, &*err), (Some(0), "", ""));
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

/// Starts this command, which shows [`OPEN_FILES`] in a yard, with a file and a connection of the owner
/// that stay open. The agent may see only its own three.
///
/// The launcher is all that gets these two. The systemd of the user starts the supervisor and passes
/// no open file of the launcher on, so their absence shows that the launcher does not hand them over
/// itself. The three numbers show that the supervisor, the walls and nono leave nothing open either.
/// `doorway::exactly_the_files_of_the_plan_stay_open` tries that without a launcher and systemd.
fn sees_only_its_own_files(owner: &Owner, inside: &mut Command) {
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

    keep_open(inside, kept);
    let (code, out, err) = end(inside);
    assert_eq!(code, Some(0), "{err}");
    let numbers: Vec<_> = out.lines().map(|l| l.split_once(' ').unwrap().0).collect();
    assert_eq!(numbers, ["0", "1", "2"], "{out}");
    assert_eq!(opened(&out), (false, false), "{out}");
}

#[test]
fn the_agent_takes_no_open_file_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    sees_only_its_own_files(&owner, &mut owner.run(&["--", PYTHON, "-c", OPEN_FILES]));
    owner.nothing_is_left();
}

#[test]
fn exec_takes_no_open_file_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    sees_only_its_own_files(&owner, &mut exec(&owner, &[PYTHON, "-c", OPEN_FILES]));
    run.ends(&owner);
}

/// The variables of this program, and then its open files.
const VARIABLES_AND_FILES: &str = "
import os
for name, value in os.environ.items(): print(name, value)";

#[test]
fn run_passes_on_no_variable_and_no_open_file() {
    let Some(owner) = Owner::new() else { return };
    let marker = owner.base.join("open-marker");
    fs::write(&marker, "planted").unwrap();
    let marker = File::open(marker).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let kept = vec![marker.as_raw_fd(), connection.as_raw_fd()];
    // The number of the connection in the kernel, which no other one has.
    let number = fs::read_link(format!("/proc/self/fd/{}", connection.as_raw_fd())).unwrap();
    let found = |out: &str| {
        ["planted-value", "open-marker", number.to_str().unwrap()].map(|word| out.contains(word))
    };
    let script = format!("{VARIABLES_AND_FILES}{OPEN_FILES}");
    let planted = |command: &mut Command| {
        command.env("SANDYARD_TEST_SECRET", "planted-value");
        command.stdin(Stdio::null());
        keep_open(command, kept.clone());
        end(command)
    };

    let (_, out, _) = planted(Command::new(PYTHON).args(["-c", &script]));
    assert_eq!(found(&out), [true; 3], "the control: {out}");

    // The neighbour: a variable that the owner gives on purpose.
    let given = ["-e", "GIVEN=on-purpose", "--", PYTHON, "-c", &script];
    let (code, out, err) = planted(&mut owner.run(&given));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("GIVEN on-purpose\n"), "{out}");
    assert!(!out.contains("SANDYARD_TEST_SECRET"), "{out}");
    assert_eq!(found(&out), [false; 3], "{out}");
    owner.nothing_is_left();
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
    if libc.syscall(SYS_KEYCTL, 0, -2, 1) < 0:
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
    let attempts = ATTEMPTS.replace(
        "SYS_KEYCTL",
        &sandyard::calls::CURRENT.native.keyctl.to_string(),
    );
    commit(&owner, "attempts.py", &attempts);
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
    // Not a number that nono's proxy can get in the yard: it would answer there in its place.
    let listener = helpers::servers::bind_non_ephemeral_loopback_excluding(&[]);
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

/// Keeps the yard open without forking, so another program using up `pids.max` cannot abort it
/// with `EAGAIN` (unlike `WAIT`, whose `/bin/sh` forks `/usr/bin/sleep` every 50 ms).
const WAIT_IN_PLACE: &str = "
import os, time
print('ready', flush=True)
while not os.path.exists('done'):
    time.sleep(0.05)
writer = open('done').read().strip()
assert writer
while os.path.exists(f'/proc/{writer}'):
    time.sleep(0.05)";

#[test]
fn what_exec_starts_counts_in_the_limits_of_the_yard() {
    let Some(owner) = Owner::new() else { return };
    let mut command = owner.sandyard();
    command.args(["run", "--memory", "512M", "--max-processes", "64"]);
    command.args(["--cpus", "1.5", "--time-limit", "120s", "--"]);
    command
        .args([PYTHON, "-c", WAIT_IN_PLACE])
        .stdin(Stdio::null());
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
        let again = "Start the yard again with the same `sandyard run` command as before.";
        assert!(err.contains(again), "{err}");
    };
    refused(ran(&owner, &["/usr/bin/touch", "came"]));
    refused(typed(&owner, "touch came\n"));
    assert_eq!(owner.runs().len(), 1);
    owner.nothing_is_left_soon();
}

/// A command that hears no hangup says that it runs, and waits.
const DEAF: &str = "import signal, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
print('here', flush=True)
time.sleep(100)";

/// The launcher of an `exec` is killed while its command runs, as by a closed window or an SSH
/// connection that breaks. The command, which does not hear the hangup, ends in the yard, with
/// and without a terminal. A second `exec` and the agent are the control: they go on.
#[test]
fn a_command_ends_with_its_exec_and_no_other_does() {
    use std::os::unix::process::ExitStatusExt;
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let id = std::process::id();
    let started = |words: &[&str]| {
        let mut command = exec(&owner, words);
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut launcher = helpers::terminal::Guard(command.spawn().unwrap());
        let mut said = String::new();
        BufReader::new(launcher.0.stdout.as_mut().unwrap())
            .read_line(&mut said)
            .unwrap();
        assert_eq!(said, "here\n");
        launcher
    };
    let kept = format!("kept-{id}");
    let mut control = started(&[PYTHON, "-c", DEAF, &kept]);
    let piped = format!("piped-{id}");
    let mut launcher = started(&[PYTHON, "-c", DEAF, &piped]);
    let mut window = Window::new(30, 100);
    let windowed = format!("windowed-{id}");
    let mut in_tty = in_window(
        &window,
        &owner,
        &["exec", "--", PYTHON, "-c", DEAF, &windowed],
    );
    window.read_to("here\r\n");
    for marker in [&kept, &piped, &windowed] {
        assert_eq!(processes(marker).len(), 2, "the launcher and the command");
    }

    for gone in [&mut launcher, &mut in_tty] {
        gone.signal(libc::SIGKILL);
        assert_eq!(gone.end().signal(), Some(libc::SIGKILL));
    }
    failpoints::until("the commands of both are gone", failpoints::GONE, || {
        processes(&piped).is_empty() && processes(&windowed).is_empty()
    });
    assert_eq!(processes(&kept).len(), 2, "the control goes on");
    let (code, out, err) = ran(&owner, &["/bin/echo", "still"]);
    assert_eq!((code, &*out, &*err), (Some(0), "still\n", ""));

    control.signal(libc::SIGKILL);
    control.end();
    failpoints::until("the control is gone", failpoints::GONE, || {
        processes(&kept).is_empty()
    });
    run.ends(&owner);
    let runs = owner.runs();
    let log = read_run_log(&owner.paths().run_log_path(&RunId::new(&runs[0]).unwrap())).unwrap();
    let mut ends: Vec<_> = (log.events.iter())
        .filter_map(|event| match event {
            LogEvent::Exec { exit_code, .. } => Some(*exit_code),
            _ => None,
        })
        .collect();
    ends.sort();
    assert_eq!(ends, [None, None, None, Some(0), Some(0)]);
}

/// Reads its first line, says so, waits for the end of its input and only then replaces the draft.
const REPLACES: &str = "import os, sys
first = sys.stdin.readline()
print('here', flush=True)
rest = sys.stdin.read()
with open('draft.new', 'w') as file:
    file.write(first + rest)
os.rename('draft.new', 'draft')";

/// Ctrl-C ends an `exec` whose command has got a part of its input. The starter in the yard stands
/// still, so the order to end the command comes late. Until then the command waits and does not
/// take the part for the whole. The control is an input that really ends.
#[test]
fn a_cancelled_exec_does_not_end_the_input_of_its_command() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let (code, _, err) = ran(&owner, &["/bin/sh", "-c", "printf planted > draft"]);
    assert_eq!(code, Some(0), "{err}");
    let marker = format!("replaces-{}", std::process::id());
    let started = || {
        let mut command = exec(&owner, &[PYTHON, "-c", REPLACES, &marker]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut launcher = helpers::terminal::Guard(command.spawn().unwrap());
        let mut input = launcher.0.stdin.take().unwrap();
        input.write_all(b"first\n").unwrap();
        let mut said = String::new();
        BufReader::new(launcher.0.stdout.as_mut().unwrap())
            .read_line(&mut said)
            .unwrap();
        assert_eq!(said, "here\n");
        (launcher, input)
    };
    let draft = || ran(&owner, &["/bin/cat", "draft"]).1;

    let (mut launcher, _input) = started();
    let service = unit(&owner.runs()[0]);
    let all = failpoints::processes(&service);
    let is_starter = |line: &str| line.split(' ').nth(1) == Some("internal-starter");
    let starters: Vec<_> = (all.iter().filter(|(_, line)| is_starter(line))).collect();
    let [(starter, _)] = starters[..] else {
        panic!("{all:?}");
    };
    failpoints::signal(*starter, libc::SIGSTOP);
    launcher.signal(libc::SIGINT);
    assert!(!launcher.end().success());
    std::thread::sleep(Duration::from_secs(2));
    let waits = processes(&marker).len() == 1;
    failpoints::signal(*starter, libc::SIGCONT);
    failpoints::until("the command is gone", failpoints::GONE, || {
        processes(&marker).is_empty()
    });
    assert_eq!((waits, draft().as_str()), (true, "planted"));

    let (mut launcher, mut input) = started();
    input.write_all(b"second\n").unwrap();
    drop(input);
    assert!(launcher.end().success());
    assert_eq!(draft(), "first\nsecond\n");
    run.ends(&owner);
}

/// More `exec` wait for the starter than it can take in one look, as when a script starts many of
/// them on a busy computer. Then more wait for the supervisor than it lets in at once. Each one
/// runs and has its own code, and the yard goes on.
#[test]
fn many_waiting_execs_all_run_and_the_yard_goes_on() {
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    let service = unit(&owner.runs()[0]);
    let all = failpoints::processes(&service);
    let is_starter = |line: &str| line.split(' ').nth(1) == Some("internal-starter");
    let starters: Vec<_> = (all.iter().filter(|(_, line)| is_starter(line))).collect();
    let [(starter, _)] = starters[..] else {
        panic!("{all:?}");
    };
    let supervisor = property(&service, "MainPID");
    let pipes = || {
        let files = fs::read_dir(format!("/proc/{supervisor}/fd")).unwrap();
        files
            .filter_map(|file| fs::read_link(file.ok()?.path()).ok())
            .filter(|name| name.to_string_lossy().starts_with("pipe:"))
            .count()
    };
    let before = pipes();
    failpoints::signal(*starter, libc::SIGSTOP);
    let begin = Instant::now();
    let started = |code: i32| {
        let mut command = exec(
            &owner,
            &["/bin/sh", "-c", &format!("echo {code}; exit {code}")],
        );
        // With an input that stays open, the supervisor keeps its end of all three pipes.
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        (code, command.stderr(Stdio::piped()).spawn().unwrap())
    };
    let mut waiting: Vec<_> = (1..=14).map(started).collect();
    // The supervisor hands them on at once. More than 10 are too many for one look. An `exec` that
    // is not open after 6 seconds is given up.
    failpoints::until("all are handed on", Duration::from_secs(4), || {
        pipes() >= before + 3 * waiting.len()
    });
    for (code, launcher) in &mut waiting {
        assert_eq!(launcher.try_wait().unwrap(), None, "the control: {code}");
    }
    failpoints::signal(*starter, libc::SIGCONT);
    assert!(begin.elapsed() < Duration::from_secs(5), "too slow to tell");
    let all_run = |waiting: Vec<(i32, Child)>| {
        for (code, launcher) in waiting {
            let (found, out, err) = words(wait(launcher));
            assert_eq!(
                (found, &*out, &*err),
                (Some(code), &*format!("{code}\n"), "")
            );
        }
    };
    all_run(waiting);

    // Now the supervisor stands still while more come than it lets in at once.
    let supervisor: i32 = supervisor.parse().unwrap();
    let door = format!("/{}.sock", owner.runs()[0]);
    let at_the_door = || {
        let all = fs::read_to_string("/proc/net/unix").unwrap();
        all.lines().filter(|line| line.ends_with(&door)).count()
    };
    let before = at_the_door();
    failpoints::signal(supervisor, libc::SIGSTOP);
    let mut waiting: Vec<_> = (21..=40).map(started).collect();
    failpoints::until("all have come", Duration::from_secs(20), || {
        at_the_door() >= before + waiting.len()
    });
    // Each sends its request right after it has come.
    std::thread::sleep(Duration::from_millis(500));
    for (code, launcher) in &mut waiting {
        assert_eq!(launcher.try_wait().unwrap(), None, "the control: {code}");
    }
    failpoints::signal(supervisor, libc::SIGCONT);
    all_run(waiting);

    // The supervisor waits 5 seconds before it ends a yard whose starter has let go of the link.
    std::thread::sleep(Duration::from_secs(7));
    let (code, out, err) = ran(&owner, &["/bin/echo", "still"]);
    assert_eq!((code, &*out, &*err), (Some(0), "still\n", ""));
    run.ends(&owner);
}

/// Writes as many lines of 8 bytes as its argument says, and exits with 4. Its output is a pipe
/// of 1 MiB (`F_SETPIPE_SZ`), so much of a long output still lies in it when the command ends.
/// With a second argument, a silent child stays behind holding stdout open.
const LINES: &str = "import fcntl, os, sys, time
fcntl.fcntl(1, 1031, 1 << 20)
sys.stdout.write(''.join('%07d\\n' % i for i in range(int(sys.argv[1]))))
sys.stdout.flush()
if len(sys.argv) > 2 and os.fork() == 0:
    time.sleep(60)
    os._exit(0)
sys.exit(4)";

/// How many commands of `exec` the log of the one run says have ended.
fn exec_ends(owner: &Owner) -> usize {
    let runs = owner.runs();
    let log = read_run_log(&owner.paths().run_log_path(&RunId::new(&runs[0]).unwrap())).unwrap();
    (log.events.iter())
        .filter(|event| matches!(event, LogEvent::Exec { .. }))
        .count()
}

/// How a reader takes the output once the log says that the command has ended.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reader {
    /// 4 KiB in every 50 milliseconds.
    Slow,
    /// Not at all for so many seconds, and then at once.
    Stands(u64),
}

/// A command writes 2 MiB and ends while a part of that is still in its pipe. A reader that goes
/// on slowly, for more than ten seconds after the end, gets all and then the code. A reader that
/// stands still for 25 seconds after the end also gets all of it once the command's pipe has
/// ended, with no cut warning; when a silent program stays behind holding the pipe open, every
/// byte still arrives and standard error says that any further output was dropped.
///
/// The third command writes less than what fits between it and its reader, who takes nothing until
/// 25 seconds after the end: nothing is left in its pipe, so nothing is cut.
#[test]
fn a_slow_reader_of_exec_loses_nothing_and_one_that_stands_still_hears_why() {
    use std::io::Read;
    let Some(owner) = Owner::new() else { return };
    let run = Running::start(&owner);
    for (lines, reader, reads_before, hold) in [
        (262144, Reader::Slow, true, false),
        (262144, Reader::Stands(25), true, false),
        (46000, Reader::Stands(25), false, false),
        (262144, Reader::Stands(25), true, true),
    ] {
        let whole: String = (0..lines).map(|i| format!("{i:07}\n")).collect();
        let earlier = exec_ends(&owner);
        let lines_arg = lines.to_string();
        let mut args = vec![PYTHON, "-c", LINES, &lines_arg];
        if hold {
            args.push("hold");
        }
        let mut command = exec(&owner, &args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut launcher = command.spawn().unwrap();
        let mut out = launcher.stdout.take().unwrap();
        let mut got = Vec::new();
        let mut piece = [0; 4096];
        let limit = Instant::now() + Duration::from_secs(60);
        while exec_ends(&owner) == earlier {
            assert!(Instant::now() < limit, "the command did not end");
            if reads_before {
                let n = out.read(&mut piece).unwrap();
                got.extend(&piece[..n]);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(got.len() < whole.len(), "all had come before the end");
        let ended = Instant::now();
        if let Reader::Stands(seconds) = reader {
            std::thread::sleep(Duration::from_secs(seconds));
        }
        while let n @ 1.. = out.read(&mut piece).unwrap() {
            got.extend(&piece[..n]);
            if reader == Reader::Slow {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let after = ended.elapsed();
        assert!(after > Duration::from_secs(11), "too fast: {after:?}");
        let (code, _, err) = words(launcher.wait_with_output().unwrap());
        let got = String::from_utf8(got).unwrap();
        assert_eq!(code, Some(4), "{reader:?}, {lines} lines: {err}");
        assert!(
            got == whole,
            "{reader:?}, {lines} lines, hold={hold}: {}",
            got.len()
        );
        if hold {
            let said = "\nsandyard: nothing took the output of this command for 10 seconds after \
                it had ended, so any further output was dropped.\n";
            assert_eq!(err, said);
        } else {
            assert_eq!(err, "");
        }
    }
    run.ends(&owner);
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

/// The command lets the agent end and runs on, so the end of the yard ends it and no code exists. Its
/// owner hears that, although the run still holds the yard at that moment.
#[test]
fn a_command_that_the_end_of_the_yard_ends_says_so() {
    let Some(owner) = Owner::new() else { return };
    let at_sight = "echo ready; while [ ! -e done ]; do sleep 0.05; done";
    let mut run = Running::of(&mut owner.script(at_sight));
    let (code, out, err) = ran(&owner, &["/bin/sh", "-c", "touch done; exec sleep 60"]);
    assert_eq!((code, &*out), (Some(1), ""), "{err}");
    assert!(
        err.contains("the yard has ended, and this command with it"),
        "{err}"
    );
    assert!(!err.contains("let go"), "{err}");
    let out = wait(run.child.take().unwrap());
    assert_eq!(out.status.code(), Some(0));
    intact(&owner);
    owner.nothing_is_left();
}

/// Answers four connections with more than the link to the supervisor takes, once the supervisor
/// stands still. Then it kills the other command, and ends itself.
const FLOOD: &str = r"
import os, pathlib, socket, threading, time
home = pathlib.Path('/home/yard')
server = socket.create_server(('127.0.0.1', 3000))
print('ready', flush=True)
streams = [server.accept()[0] for _ in range(4)]
(home / 'connected').touch()
while not (home / 'go').exists():
    time.sleep(0.02)
def fill(stream):
    stream.settimeout(1)
    try:
        while True:
            stream.sendall(bytes(65536))
    except TimeoutError:
        pass
threads = [threading.Thread(target=fill, args=(s,)) for s in streams]
for t in threads: t.start()
for t in threads: t.join()
helper = int((home / 'helper').read_text())
os.kill(helper, 9)
# Its parent has collected it then.
while os.path.exists(f'/proc/{helper}'):
    time.sleep(0.02)
os._exit(7)
";

/// The yard ends while the supervisor stands still and the link to it is full. Afterwards both
/// commands must have their code, and the yard of `--rm` must go.
#[test]
fn exit_codes_outlive_a_supervisor_that_stood_still_behind_a_full_link() {
    let Some(owner) = Owner::new() else { return };
    let mut run = Running::of(&mut owner.run(&["--rm", "--", PYTHON, "-I", "-c", FLOOD]));
    let yard = owner
        .yards()
        .into_iter()
        .find(|name| !name.starts_with('.'));
    let home = owner.home(&yard.unwrap());
    let (code, out, err) = end(owner.sandyard().args(["publish", "3000"]));
    assert_eq!(code, Some(0), "{err}");
    let port = out.split("127.0.0.1:").nth(1).unwrap();
    let port = port.split(|c: char| !c.is_ascii_digit()).next().unwrap();
    let port: u16 = port.parse().unwrap();
    // Nobody reads from them.
    let connect = |_| TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _clients: Vec<_> = (0..4).map(connect).collect();
    let script = "echo $$ > ~/helper.new; mv ~/helper.new ~/helper; exec sleep 600";
    let mut helper = exec(&owner, &["/bin/sh", "-c", script]);
    helper.stdout(Stdio::piped()).stderr(Stdio::piped());
    let helper = helper.spawn().unwrap();
    failpoints::until("both sides are ready", failpoints::GONE, || {
        home.join("connected").exists() && home.join("helper").exists()
    });

    let unit = unit(&owner.runs()[0]);
    let supervisor: i32 = property(&unit, "MainPID").parse().unwrap();
    let children = fs::read_to_string(format!("/proc/{supervisor}/task/{supervisor}/children"));
    let children = children.unwrap();
    let line = |pid: &str| fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let is_wall = |pid: &&str| {
        line(pid)
            .split(|b| *b == 0)
            .next()
            .unwrap()
            .ends_with(b"bwrap")
    };
    let wall = children.split_whitespace().find(is_wall).unwrap();
    failpoints::signal(supervisor, libc::SIGSTOP);
    fs::write(home.join("go"), "").unwrap();
    // Only an ended process has no command line, and its number stays until the supervisor asks.
    failpoints::until("the wall has ended", failpoints::GONE, || {
        line(wall).is_empty()
    });
    failpoints::signal(supervisor, libc::SIGCONT);

    let out = wait(run.child.take().unwrap());
    let (helper, _, err) = words(wait(helper));
    assert_eq!(
        owner.end_in_log(&owner.runs()[0]),
        (EndReason::CommandExited, Some(7))
    );
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(helper, Some(137), "{err}");
    assert_eq!(owner.yards(), [""; 0]);
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// The terminal
// ---------------------------------------------------------------------------

/// The terminal of the program, as a number that does not depend on the folders.
const WHICH: &str = "import os; print('terminal', os.fstat(0).st_rdev)";

/// In Python, because the bash of Ubuntu 24.04 (5.2.21) can hang for ever, also in a plain terminal,
/// when Ctrl-C comes while it starts a program.
const RESIZE: &str = r#"
import os, signal, sys, time
hit = []
signal.signal(signal.SIGINT, lambda *_: hit.append(1))
def size():
    return '%d %d' % os.get_terminal_size(0)[::-1]
print(size())
print('ready', flush=True)
print('got', sys.stdin.readline().strip())
print('wait-for-the-key', flush=True)
while not hit: time.sleep(0.05)
print('interrupted', flush=True)
while size() != '40 120': time.sleep(0.05)
print('resized', flush=True)
sys.exit(3)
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

    let mut launcher = in_window(&window, &owner, &["exec", "--", PYTHON, "-c", RESIZE]);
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

/// The first window of a yard, where most of its output arrives.
#[test]
fn what_run_prints_cannot_steer_the_terminal() {
    let Some(owner) = Owner::new() else { return };
    // The start message can name the command, so the word is written in two parts there.
    let script = format!("echo be''gin; {STEER}");
    let words = ["/bin/sh", "-c", &script];
    let mut window = Window::new(30, 200);
    // The control: outside, every byte reaches the same terminal.
    let mut control = window.start(Command::new(words[0]).args(&words[1..]));
    window.read_to("begin\r\n");
    let raw = window.read_to("\x1b[0m\r\n");
    assert_eq!(control.end().code(), Some(0));
    for code in ["\x1b]52;c;", "\x1b]0;planted", "\x1b[6n"] {
        assert!(raw.contains(code), "{raw:?}");
    }

    let mut launcher = window.start(owner.run(&["--"]).args(words));
    window.read_to("begin\r\n");
    // The neighbour: the letters and the colour arrive.
    let shown = window.read_to("\x1b[0m\r\n");
    assert_eq!(format!("{shown}\x1b[0m"), CLEAN);
    assert_eq!(launcher.end().code(), Some(0), "{}", window.shown());
    owner.nothing_is_left();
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
    s = None
    cwd = os.getcwd()
    try:
        # A yard makes no such socket at all, so this says whether it sees the file.
        if not path.startswith("\0"):
            os.stat(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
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
        if s:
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
    // waits as `WAIT` does.
    let run1_cmd = format!(
        "echo ready; while [ ! -e \"$HOME/probe_targets\" ]; do sleep 0.02; done; \
         {PYTHON} run_sock_probe.py inside $(cat \"$HOME/probe_targets\") > \"$HOME/run_probe.tmp\" && \
         mv \"$HOME/run_probe.tmp\" \"$HOME/run_probe.out\"; {{ {WAIT}; }} > /dev/null"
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
        let mut finish = owner.sandyard();
        finish
            .args(["exec", "--yard", yard, "--"])
            .args(LET_END)
            .stdin(Stdio::null());
        let (code, _, err) = end(&mut finish);
        assert_eq!(code, Some(0), "finish {yard}: {err}");
    }
    for mut r in [run1, run2] {
        let out = wait(r.child.take().unwrap());
        assert_eq!(out.status.code(), Some(0));
    }
    owner.nothing_is_left();
}

// ---------------------------------------------------------------------------
// The terminal of the owner, and what a command leaves behind
// ---------------------------------------------------------------------------

/// The session of a process and the number of its terminal, 0 without one. `None` when it is gone.
fn session_and_terminal(pid: i32) -> Option<(i32, i32)> {
    let line = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name of the program can hold spaces and brackets.
    let mut rest = line.rsplit_once(") ")?.1.split(' ').skip(3);
    Some((rest.next()?.parse().ok()?, rest.next()?.parse().ok()?))
}

/// nono asks on its terminal whether a command may open one more file. So nothing of a yard has a
/// terminal of the owner, however the yard and its commands were started: each process has none, or
/// the one that the starter made for its command.
#[test]
fn no_part_of_a_yard_has_the_terminal_of_the_owner() {
    let Some(owner) = Owner::new() else { return };
    let id = std::process::id();
    let waits = |name: &str| format!("echo ready-{name}; sleep 60 # {name}-{id}");
    let window = || Window::new(30, 100);

    // Three yards: with pipes, in a window, and without anybody.
    let _piped = Running::start(&owner);
    let mut windows = [window(), window(), window(), window()];
    let script = waits("windowed");
    let mut windowed = owner.run(&["--yard", "yard-2", "--", "/bin/sh", "-c", &script]);
    let mut launchers = vec![windows[0].start(&mut windowed)];
    windows[0].read_to("ready-windowed\r\n");
    let script = waits("unattended");
    let words = [
        "--unattended",
        "--yard",
        "yard-3",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ];
    let mut unattended = owner.run(&words);
    launchers.push(windows[1].start(&mut unattended));
    windows[1].read_to("ready-unattended");

    // More commands in the first one, with a window and without.
    let first = ["--yard", "yard-1"];
    let script = waits("exec");
    let words = [&["exec"], &first[..], &["--", "/bin/sh", "-c", &script]].concat();
    launchers.push(in_window(&windows[2], &owner, &words));
    windows[2].read_to("ready-exec\r\n");
    launchers.push(in_window(
        &windows[3],
        &owner,
        &[&["shell"], &first[..]].concat(),
    ));
    windows[3].type_in(&format!("sh -c 'echo ready-$0; sleep 60' shell-{id}\r"));
    windows[3].read_to(&format!("ready-shell-{id}\r\n"));
    let script = waits("quiet");
    let mut quiet = owner.sandyard();
    quiet
        .args(["exec"])
        .args(first)
        .args(["--", "/bin/sh", "-c", &script]);
    quiet.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut quiet = helpers::terminal::Guard(quiet.spawn().unwrap());
    let mut line = String::new();
    let output = quiet.0.stdout.as_mut().unwrap();
    BufReader::new(output).read_line(&mut line).unwrap();
    assert_eq!(line, "ready-quiet\n");

    // The control: the launchers do have the windows, each in a session of its own.
    let outside: Vec<_> = (launchers.iter())
        .map(|launcher| session_and_terminal(launcher.0.id() as i32).unwrap())
        .collect();
    assert!(
        outside.iter().all(|(_, terminal)| *terminal != 0),
        "{outside:?}"
    );

    // How many sessions of each yard have a terminal: the `exec` in a window and the shell of the
    // first one, and the command of each other one. Its window gives the unattended one a terminal
    // too, which waits for whoever attaches.
    let look = || {
        let runs = owner.runs();
        assert_eq!(runs.len(), 3, "{runs:?}");
        let mut found = Vec::new();
        for run in &runs {
            let mut private = Vec::new();
            let all = failpoints::processes(&unit(run));
            for name in ["sandyard-wall", "bwrap", "nono", "internal-starter"] {
                let is_it = |line: &str| line.split(' ').take(2).any(|w| w.ends_with(name));
                let found = all.iter().filter(|(_, line)| is_it(line));
                let terminals: Vec<_> = found
                    .filter_map(|(pid, _)| Some(session_and_terminal(*pid)?.1))
                    .collect();
                // The helper becomes bubblewrap.
                assert!(
                    !terminals.is_empty() || name == "sandyard-wall",
                    "{name}: {all:?}"
                );
                assert!(
                    terminals.iter().all(|t| *t == 0),
                    "{name}: {terminals:?} {all:?}"
                );
            }
            let members: Vec<_> = all.iter().map(|(pid, _)| *pid).collect();
            for (pid, line) in &all {
                let Some((session, terminal)) = session_and_terminal(*pid) else {
                    continue;
                };
                assert!(!outside.iter().any(|(s, _)| *s == session), "{line}");
                if terminal != 0 {
                    // A terminal belongs to one session, and this one is of the yard.
                    assert!(members.contains(&session), "{line}: {all:?}");
                    private.push(session);
                }
            }
            private.sort();
            private.dedup();
            found.push(private.len());
        }
        assert_eq!(found, [2, 1, 1]);
    };
    look();

    // The window of the unattended yard goes away, and another one takes its place. An ordinary run
    // would end with its window.
    launchers.remove(1).signal(libc::SIGKILL);
    let mut late = window();
    let mut attached = in_window(&late, &owner, &["attach", "--yard", "yard-3"]);
    late.read_to("ready-unattended");
    assert_ne!(session_and_terminal(attached.0.id() as i32).unwrap().1, 0);
    look();
    attached.signal(libc::SIGKILL);
    attached.end();
}

/// Starts a program that has a session of its own and ignores every signal that can be ignored, and
/// ends without it. The arguments are its name in two parts, so only the program itself is called so.
const LEAVE: &str = r#"
import subprocess, sys
DEAF = """
import signal, sys, time
for number in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
    signal.signal(number, signal.SIG_IGN)
print('deaf', flush=True)
time.sleep(600)
"""
words = [sys.executable, '-I', '-c', DEAF, '-'.join(sys.argv[1:3])]
child = subprocess.Popen(words, stdout=subprocess.PIPE, start_new_session=True)
assert child.stdout.readline() == b'deaf\n'
print('left', flush=True)
"#;

/// What a command leaves behind goes on in the yard, also when an `exec` has started it, and it ends
/// with the yard, whatever it does against it.
#[test]
fn what_a_run_or_an_exec_leaves_behind_ends_with_the_yard() {
    let Some(owner) = Owner::new() else { return };
    let id = std::process::id().to_string();
    let run_script = format!("\"$@\" >&2 && {WAIT}");
    let words = ["--", "/bin/sh", "-c", &run_script, "sh"];
    let leave = |name| [PYTHON, "-I", "-c", LEAVE, name, &id].map(str::to_owned);
    let mut command = owner.run(&words);
    command.args(leave("of-the-run"));
    let mut run = Running::of(&mut command);
    let of_the_exec = leave("of-the-exec");
    let of_the_exec: Vec<_> = of_the_exec.iter().map(String::as_str).collect();
    let (code, out, err) = ran(&owner, &of_the_exec);
    assert_eq!((code, &*out), (Some(0), "left\n"), "{err}");

    // The control: both are there, and no signal but the one of the kernel ends them.
    let names = ["of-the-run", "of-the-exec"].map(|name| format!("{name}-{id}"));
    for name in &names {
        let left = processes(name);
        assert_eq!(left.len(), 1, "{name}");
        for number in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            failpoints::signal(left[0] as i32, number);
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(processes(name), left);
        let (session, _) = session_and_terminal(left[0] as i32).unwrap();
        assert_eq!(session, left[0] as i32, "a session of its own");
    }

    let (code, _, err) = ran(&owner, &LET_END);
    assert_eq!(code, Some(0), "{err}");
    let out = wait(run.child.take().unwrap());
    assert_eq!(out.status.code(), Some(0));
    // The launcher has the result, so nothing of the yard is there any more.
    for name in &names {
        assert_eq!(processes(name), [0; 0], "{name}");
    }
    intact(&owner);
    owner.nothing_is_left();
}
