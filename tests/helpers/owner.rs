//! The real program, the real service and whole yards, as one owner uses them.

use super::failpoints::{self, Lab, names};
#[cfg(debug_assertions)]
use sandyard::project_settings::{Approval, run_approve_with};
use sandyard::{folders::ensure_private_dir, log::read_run_log, types::*, yards};
use std::{
    collections::BTreeSet,
    fs,
    net::{TcpListener, TcpStream},
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

/// An agent that says that it runs, and ends once the command `LET_END` has ended.
///
/// The end of an agent ends every command in its yard, and one that has not exited by then has no
/// exit code. So the sight of the file `done` is not enough: the agent could end before the command
/// that wrote it. The number of that command goes away only when the yard has taken its code.
pub const WAIT: &str = "echo ready; while [ ! -e done ]; do sleep 0.05; done; \
     read -r writer < done; while [ -e \"/proc/${writer:?}\" ]; do sleep 0.05; done";
/// The second program that lets the agent of `WAIT` end. The file has its number from the start.
pub const LET_END: [&str; 3] = ["/bin/sh", "-c", "echo $$ > done.new && mv done.new done"];

/// The computer of one owner. Dropping it ends every run of it that is left.
pub struct Owner(Lab);

impl std::ops::Deref for Owner {
    type Target = Lab;
    fn deref(&self) -> &Lab {
        &self.0
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // A run that has only begun has no log yet, but a file that is named after it.
        let files = self.run_files().into_iter();
        let begun = files.filter_map(|name| Some(name.split('.').next()?.to_owned()));
        let runs: BTreeSet<String> = self.runs().into_iter().chain(begun).collect();
        for run in runs {
            for order in ["stop", "reset-failed"] {
                let mut systemctl = Command::new("/usr/bin/systemctl");
                systemctl.args(["--user", order, &unit(&run)]);
                let _ = systemctl.stderr(Stdio::null()).status();
            }
        }
    }
}

/// The branch of this worktree, or nothing.
pub fn branch(project: &std::path::Path) -> String {
    let name = failpoints::git(project, &["branch", "--show-current"]);
    name.trim_end().to_owned()
}

pub fn unit(run: &str) -> String {
    format!("sandyard-{run}.service")
}

impl Owner {
    /// With the real program in the place of the test program.
    pub fn new() -> Option<Self> {
        Lab::with(|| env!("CARGO_BIN_EXE_sandyard").into()).map(Self)
    }

    /// The test program plays Sandyard here, and lets go of a launcher that takes nothing after so
    /// many seconds.
    pub fn with_patience(secs: u64) -> Option<Self> {
        let lab = Lab::new()?;
        fs::write(lab.base.join(failpoints::LET_GO), secs.to_string()).unwrap();
        Some(Self(lab))
    }

    /// `sandyard run` with small limits, and without a terminal.
    pub fn run(&self, words: &[&str]) -> Command {
        let mut command = self.sandyard();
        command.args(["run", "--memory", "512M", "--max-processes", "128"]);
        command.args(["--cpus", "1.5", "--time-limit", "120s"]);
        // Only scripts mentioning `git` get the export prologue: `sandyard run` echoes its
        // `-- <command>` argument verbatim in `--resolve` refusal hints (checked for non-Git
        // probes such as `owner.script("echo started")` in `tests/update.rs`).
        if let Some(pos) = words.iter().position(|w| *w == "--")
            && let [
                shell @ ("/bin/sh" | "sh"),
                flag @ ("-c" | "-ec" | "-euc"),
                script,
                rest @ ..,
            ] = &words[pos + 1..]
            && script.contains("git")
        {
            command.args(&words[..=pos]);
            command.args([
                *shell,
                *flag,
                &super::git::with_no_auto_maintenance_sh(script),
            ]);
            command.args(rest);
        } else {
            command.args(words);
        }
        command.stdin(Stdio::null());
        command
    }

    /// A second project, which has to be quoted for the shell. The owner names it and stands in the first
    /// one, which is on the branch `working` from here on.
    pub fn second_project(&self) -> PathBuf {
        let (here, there) = (self.base.join("project"), self.base.join("the owner's"));
        failpoints::git(&here, &["clone", "-q", ".", there.to_str().unwrap()]);
        failpoints::git(&here, &["switch", "-qc", "working"]);
        there
    }

    /// Types the Git command that follows these words in a message about the [`Self::second_project`],
    /// with `NAME` filled in. It changes nothing in the project where the owner stands.
    pub fn types(&self, message: &str, words: &str, name: &str) {
        let (_, line) = message.split_once(&format!("{words}`")).unwrap();
        let line = line.split_once('`').unwrap().0.replace("NAME", name);
        assert!(line.starts_with("git "), "{line}");
        let here = self.base.join("project");
        let state = || failpoints::git(&here, &["for-each-ref"]) + &branch(&here);
        let before = state();
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", &line]).current_dir(&here).env_clear();
        shell.env("PATH", "/usr/bin:/bin").env("HOME", &self.base);
        shell.env("GIT_CONFIG_NOSYSTEM", "1");
        shell.envs(super::git::NO_AUTO_MAINTENANCE_ENV);
        let (code, out, err) = end(&mut shell);
        assert_eq!(code, Some(0), "{line}: {out}{err}");
        assert_eq!(state(), before, "{line}");
    }

    pub fn script(&self, script: &str) -> Command {
        self.run(&["--", "/bin/sh", "-c", script])
    }

    /// Writes the rules of the owner.
    pub fn rules(&self, text: &str) {
        let config = self.paths().config_file;
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(config, text).unwrap();
    }

    /// Writes a program into the folder of the owner.
    pub fn program(&self, name: &str, text: &str) -> PathBuf {
        let path = self.base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        super::write(&path, text, 0o755);
        path
    }

    /// A stand-in for Claude Code, whose program is this script, in the yard that `sandyard run claude` and
    /// `sandyard task claude` take. Its sign-in is made up. Returns the name of the yard.
    pub fn default_claude(&self, script: &str) -> String {
        let agent = self.program("tools/claude", &format!("#!/bin/sh\n{script}\n"));
        self.rules(&format!("tool_dirs = [{:?}]\n", agent.parent().unwrap()));
        let project = yards::identify_project(&self.base.join("project")).unwrap();
        let claude = Some(PresetKind::Claude);
        let (yard, lock) = yards::acquire_yard(&self.paths(), &project, claude, None).unwrap();
        let yard = yards::finalize_staging_yard(&yard).unwrap();
        drop(lock);
        ensure_private_dir(&yard.yard_home.join(".claude")).unwrap();
        let sign_in = yard.yard_home.join(".claude/.credentials.json");
        super::write(&sign_in, "{\"made-up\":true}", 0o600);
        yard.yard_id.to_string()
    }

    /// The names of all runs that have a log, the oldest first.
    pub fn runs(&self) -> Vec<String> {
        let logs = names(&self.paths().logs_dir).into_iter();
        logs.filter_map(|name| name.strip_suffix(".jsonl").map(str::to_owned))
            .collect()
    }

    #[track_caller]
    pub fn end_in_log(&self, run: &str) -> (EndReason, Option<i32>) {
        let (end, stays) = self.end_and_why_it_stays(run);
        assert_eq!(stays, None, "{run}");
        end
    }

    /// The same for a throwaway yard. When it stays, one more line after the end says why.
    #[track_caller]
    pub fn end_and_why_it_stays(&self, run: &str) -> ((EndReason, Option<i32>), Option<String>) {
        let path = self.paths().logs_dir.join(format!("{run}.jsonl"));
        let log = read_run_log(&path).unwrap();
        assert_eq!(log.problems, [""; 0]);
        let (last, stays) = match log.events.split_last() {
            Some((LogEvent::Retained { detail, .. }, before)) => {
                (before.last(), Some(detail.clone()))
            }
            Some((last, _)) => (Some(last), None),
            None => (None, None),
        };
        match last {
            Some(LogEvent::End {
                reason, exit_code, ..
            }) => ((*reason, *exit_code), stays),
            other => panic!("{run}: {other:?}"),
        }
    }

    pub fn home(&self, yard: &str) -> PathBuf {
        self.paths().yards_dir.join(yard).join("home")
    }

    /// The same after a run whose launcher is gone, so that nobody has waited for its end.
    pub fn nothing_is_left_soon(&self) {
        failpoints::until("the run has ended", failpoints::GONE, || {
            self.run_files().is_empty()
        });
        self.nothing_is_left();
    }

    /// No service, no file of a run and no unfinished yard.
    pub fn nothing_is_left(&self) {
        assert_eq!(self.run_files(), [""; 0]);
        let unfinished = |name: &String| name.starts_with('.') && name != ".lock";
        assert!(!self.yards().iter().any(unfinished), "{:?}", self.yards());
        for run in self.runs() {
            // systemd forgets an ended service only a moment later.
            let mut state = String::new();
            failpoints::until("the service is forgotten", failpoints::GONE, || {
                state = property(&unit(&run), "LoadState");
                state == "not-found"
            });
        }
    }
}

/// The owner approves the settings of this project, and answers the question with yes. Returns what
/// `sandyard approve` printed. A release build has no such way to answer.
#[cfg(debug_assertions)]
#[track_caller]
pub fn approve(lab: &Lab, project: &std::path::Path, action: Approval) -> String {
    let (mut yes, mut out) = (std::io::Cursor::new(b"yes\n"), Vec::new());
    let code = run_approve_with(
        &lab.paths(),
        Some(project),
        action,
        true,
        &mut yes,
        &mut out,
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(code.unwrap(), 0, "{out}");
    out
}

/// Lets this program stand still, so that what happens meanwhile waits for it.
pub fn pause(pid: i32) {
    failpoints::signal(pid, libc::SIGSTOP);
    failpoints::until("the program stands still", failpoints::GONE, || {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit_once(") ").unwrap().1.starts_with('T')
    });
}

pub fn go_on(pid: i32) {
    failpoints::signal(pid, libc::SIGCONT);
}

/// The service has said everything that it will ever say.
pub fn service_has_ended(run: &str) -> bool {
    ["inactive", "failed"].contains(&&*property(&unit(run), "ActiveState"))
}

/// Gives this program a connection as its input. Whoever holds the other end can [`reset`] it.
pub fn connected_input(command: &mut Command) -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let giver = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    command.stdin(OwnedFd::from(listener.accept().unwrap().0));
    giver
}

/// Closes this connection so that the other side reads an error and no end.
pub fn reset(connection: TcpStream) {
    let how = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the structure lives for the whole call, and its size is the right one.
    let set = unsafe {
        libc::setsockopt(
            connection.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const how).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(set, 0);
}

/// What `sandyard run` and `sandyard attach` say then.
pub const INPUT_RESET: &str = "\nThis program could not read its input and sent no end of it to the command: \
     Connection reset by peer (os error 104).\n";

pub fn property(unit: &str, name: &str) -> String {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["--user", "show", "-p", name, "--value", unit]);
    String::from_utf8(show.output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
}

/// Kills this `land` with its Git, once `now` says so for the note of the copy. Returns whether `land` had
/// ended by itself before that.
pub fn kill_landing(mut land: Command, note: &Path, now: impl Fn(&CopyMetadata) -> bool) -> bool {
    // A real wait for the disk makes the time between the merge and the note longer.
    land.env("SANDYARD_TEST_DISK", "real");
    let mut land = land
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    // `land` puts a new note in the place of the old one, and this reads without its lock. An old one that goes
    // away meanwhile is refused, so that is no answer yet. The caller reads the note again when `land` has ended.
    let is_so_far = || yards::read_copy_metadata(note).is_ok_and(|note| now(&note));
    loop {
        // From here on its number can belong to another program, so nobody may get a signal.
        if let Some(status) = land.try_wait().unwrap() {
            return status.code().is_some();
        }
        if is_so_far() {
            break;
        }
        assert!(Instant::now() < end, "`land` neither ends nor comes so far");
        std::thread::yield_now();
    }
    // Each Git has a group of its own, with the number of the only child of `land`. Without `land`, nobody
    // starts another one.
    failpoints::signal(land.id().cast_signed(), libc::SIGSTOP);
    let children = format!("/proc/{0}/task/{0}/children", land.id());
    let children = fs::read_to_string(children).unwrap_or_default();
    let children: Vec<i32> = children
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    let _ = land.kill();
    for child in &children {
        assert!(*child > 1);
        // SAFETY: the call takes two numbers. The group was started a moment ago by `land`, which this
        // function started. An error means that it has ended.
        unsafe { libc::kill(-child, libc::SIGKILL) };
    }
    let has_ended = land.wait().unwrap().code().is_some();
    failpoints::until("its Git has ended", Duration::from_secs(60), || {
        children.iter().all(|child| failpoints::has_ended(*child))
    });
    has_ended
}

/// The exit code, the output and the error output. A run that waits for an answer fails here.
pub fn end(command: &mut Command) -> (Option<i32>, String, String) {
    let child = command.stdout(Stdio::piped()).stderr(Stdio::piped());
    words(wait(child.spawn().unwrap()))
}

pub fn words(out: Output) -> (Option<i32>, String, String) {
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

pub fn wait(mut child: Child) -> Output {
    let end = Instant::now() + Duration::from_secs(90);
    // The texts are short, so the pipes never fill up.
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            panic!("it waits: {:?}", child.wait_with_output());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

/// What the kernel must show as `cpu.max` of `sandyard.slice` under the usual rules. It is half of the
/// processors, but only from Linux 6.18 on. `sort` compares the versions here, and not Sandyard.
#[allow(dead_code)]
pub fn shared_cpu_max() -> String {
    let compare = "[ \"$(printf '6.18\\n%s\\n' \"$(uname -r)\" | sort -V | head -n 1)\" = 6.18 ]";
    let new = Command::new("/bin/sh").args(["-c", compare]).status();
    if !new.unwrap().success() {
        return "max 100000".into();
    }
    // SAFETY: takes a plain number.
    let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    format!("{} 100000", cores * 50_000)
}
