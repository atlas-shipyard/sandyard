//! The real program, the real service and whole yards, as one owner uses them.

use super::failpoints::{self, Lab, names};
#[cfg(debug_assertions)]
use sandyard::project_settings::{Approval, run_approve_with};
use sandyard::{log::read_run_log, types::*};
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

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

    /// The names of all runs that have a log, the oldest first.
    pub fn runs(&self) -> Vec<String> {
        let logs = names(&self.paths().logs_dir).into_iter();
        logs.map(|name| name.strip_suffix(".jsonl").unwrap().to_owned())
            .collect()
    }

    pub fn end_in_log(&self, run: &str) -> (EndReason, Option<i32>) {
        let path = self.paths().logs_dir.join(format!("{run}.jsonl"));
        let log = read_run_log(&path).unwrap();
        assert_eq!(log.problems, [""; 0]);
        match log.events.last() {
            Some(LogEvent::End {
                reason, exit_code, ..
            }) => (*reason, *exit_code),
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

pub fn property(unit: &str, name: &str) -> String {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["--user", "show", "-p", name, "--value", unit]);
    String::from_utf8(show.output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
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
