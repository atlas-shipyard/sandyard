//! What the tests of `prove` look at from outside: its folders, its services and its programs, and a yard
//! of the user beside it.

use super::{
    failpoints::{names, until},
    owner::Owner,
    terminal::Guard,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

/// The folder of the command, below the home of a test.
pub const PLACE: &str = ".local/lib/sandyard-prove";
const PATIENCE: Duration = Duration::from_secs(60);
/// Works until the test lets it go.
pub const WAITS: &str =
    "echo ready; while [ ! -e ~/done ]; do sleep 0.02; done; rm ~/done; echo finished";

/// The user's own yard, which works until the test lets it go.
pub struct Work {
    launcher: Guard,
    out: tempfile::NamedTempFile,
}

impl Work {
    pub fn start(owner: &Owner, memory: &[&str]) -> Self {
        // Outside of the folders that are compared.
        let out = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let mut command = owner.sandyard();
        command.args(["run", "--max-processes", "128", "--memory"]);
        command.args(memory);
        command.args(["--cpus", "1", "--time-limit", "280s", "--"]);
        command.args(["/bin/sh", "-c", WAITS]).stdin(Stdio::null());
        let err = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        command.stdout(out.reopen().unwrap());
        command.stderr(err.reopen().unwrap());
        let launcher = Guard(command.spawn().unwrap());
        let mut work = Self { launcher, out };
        until("the user's yard works", PATIENCE, || {
            let has_ended = work.launcher.0.try_wait().unwrap();
            let why = || fs::read_to_string(err.path()).unwrap();
            assert!(has_ended.is_none(), "{has_ended:?}: {}", why());
            work.says("ready")
        });
        work
    }

    pub fn says(&self, word: &str) -> bool {
        fs::read_to_string(self.out.path()).unwrap().contains(word)
    }

    /// It still works, and now it may end.
    #[track_caller]
    pub fn ends(&mut self, owner: &Owner) {
        assert!(self.launcher.0.try_wait().unwrap().is_none());
        assert!(!self.says("finished"));
        let [yard] = &owner
            .yards()
            .into_iter()
            .filter(|name| !name.starts_with('.'))
            .collect::<Vec<_>>()[..]
        else {
            panic!("{:?}", owner.yards());
        };
        fs::write(owner.home(yard).join("done"), "").unwrap();
        assert_eq!(self.launcher.end().code(), Some(0));
        assert!(self.says("finished"));
    }
}

/// The one folder of the command.
pub fn place(owner: &Owner) -> PathBuf {
    owner.base.join(PLACE)
}

/// The one for its sockets, below the folder of the session.
pub fn sockets(owner: &Owner) -> PathBuf {
    owner.base.join("runtime/sandyard-prove")
}

/// The services that work for this folder. The user's own ones are not among them.
pub fn services(place: &Path) -> Vec<String> {
    services_if_known(place).unwrap()
}

pub fn services_if_known(place: &Path) -> std::io::Result<Vec<String>> {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["--user", "show", "--all", "-p", "Id,ExecStart", "*.service"]);
    let out = show.output()?.stdout;
    let inside = format!("{}/", place.display());
    let all = String::from_utf8_lossy(&out);
    let ours = all.split("\n\n").filter(|record| record.contains(&inside));
    let id = |record: &str| {
        let id = record.lines().find_map(|line| line.strip_prefix("Id="));
        id.unwrap_or("a service without a name").to_owned()
    };
    Ok(ours.map(id).collect())
}

/// Ends the yards of the command when a test fails, so that the next test has their room. After a
/// green test there are none.
pub struct LastOrder<'a>(pub &'a Path);

impl Drop for LastOrder<'_> {
    fn drop(&mut self) {
        // A second panic in here would abort all tests.
        for unit in services_if_known(self.0).unwrap_or_default() {
            for order in ["stop", "reset-failed"] {
                let mut systemctl = Command::new("/usr/bin/systemctl");
                systemctl.args(["--user", order, &unit]);
                let _ = systemctl.stderr(Stdio::null()).status();
            }
        }
    }
}

/// The programs that name this folder in their command line or work in it.
pub fn programs(place: &Path) -> Vec<String> {
    let text = place.to_str().unwrap();
    let is_ours = |pid: &str| {
        let proc = Path::new("/proc").join(pid);
        let line = fs::read(proc.join("cmdline")).unwrap_or_default();
        String::from_utf8_lossy(&line).contains(text)
            || fs::read_link(proc.join("cwd")).is_ok_and(|cwd| cwd.starts_with(place))
    };
    let all = fs::read_dir("/proc").unwrap().flatten();
    let all = all.filter_map(|entry| entry.file_name().into_string().ok());
    all.filter(|name| name.parse::<i32>().is_ok() && is_ours(name))
        .collect()
}

#[track_caller]
pub fn nothing_is_left(owner: &Owner) {
    for place in [place(owner), sockets(owner)] {
        assert!(!place.exists(), "{:?}", names(&place));
        assert_eq!(services(&place), [""; 0]);
        assert_eq!(programs(&place), [""; 0]);
    }
}

pub fn traced(command: &Command, log: &Path) -> Command {
    let mut trace = Command::new("/usr/bin/strace");
    let envs = command.get_envs();
    trace
        .env_clear()
        .envs(envs.filter_map(|(name, value)| Some((name, value?))))
        .args(["-f", "-qq", "-e", "signal=none", "-e", "trace=%network"])
        .arg("-o")
        .arg(log)
        .arg(command.get_program())
        .args(command.get_args())
        .stdin(Stdio::null());
    if let Some(folder) = command.get_current_dir() {
        trace.current_dir(folder);
    }
    trace
}
