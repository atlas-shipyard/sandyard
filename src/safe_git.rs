//! The only place in Sandyard that starts Git outside a yard.
//!
//! Git runs programs that its settings name: hooks, filters, a file monitor. A project can point
//! them at files that an agent wrote. [`SafeGit`] switches all of them off for the owner's folder.
//! A test searches the source for any other start of Git.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::check::{planted, with_git_probe_dir};
use crate::escape::escape_untrusted;
use crate::folders::{ensure_private_dir, may_start, owned};
use crate::terminal::asked_to_end;
use crate::types::{
    ProbeKind, ProbeReport, ProbeStatus, ProjectIdentity, RecordedPlace, Refusal, RefusalKind,
    SafeGitOutput, SandyardResult,
};
use crate::yards::identify_project;

const GIT: &str = "/usr/bin/git";
const OLDEST_VERSION: (u32, u32) = (2, 43);
const TIME_LIMIT: Duration = Duration::from_secs(5 * 60);
const MAX_OUTPUT: u64 = 256 << 20;
/// An owner can leave a pager open for days.
const STREAM_TIME_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// One Git command. The constructor says where it runs, and this decides which settings count.
///
/// **Before each run** in the owner's folder, two things happen by themselves: Sandyard asks Git
/// for the three recorded folders again and refuses a difference, and it searches the settings for
/// the names of all filters and hooks. Nothing is remembered between two runs. Both use only
/// `git config` and `git rev-parse`, which start no other program.
///
/// **After a landing** the commits may have changed a settings file that the project includes. So
/// from then on only `SafeGit::owner(place)` with `rev-parse` may run in the owner's folder. No
/// other kind and no other command may. [`SafeGit::own`] may run, because it reads other settings.
///
/// **Ctrl-C** reaches Sandyard, but not Git, which has a process group of its own. If Sandyard
/// ends, a command that has begun goes on to its end or to its time limit, also a merge. Its output
/// goes to memory and not into a pipe, so the end of Sandyard cannot stop it there either. At the
/// time limit `timeout` sends SIGTERM to Git. After five seconds it kills its direct child. While
/// Sandyard lives it also kills the whole group.
#[derive(Debug)]
pub struct SafeGit<'a> {
    kind: Kind<'a>,
    args: Vec<OsString>,
    settings: Settings,
    overlooks: bool,
    /// The only hooks that may run, which [`SafeGit::only_from`] has written.
    hooks: Option<PathBuf>,
    /// The commit whose `.gitattributes` count, see [`SafeGit::attributes_of`].
    attr_source: Option<String>,
    input: Input,
    time_limit: Duration,
    max_output: u64,
    max_file: Option<u64>,
    check: Option<Check<'a>>,
}

#[derive(Clone, Copy)]
struct Check<'a>(&'a dyn Fn() -> SandyardResult<()>);

impl fmt::Debug for Check<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Check(..)")
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind<'a> {
    Owner(&'a RecordedPlace),
    OwnerFetch(&'a RecordedPlace),
    Clone(&'a RecordedPlace),
    Own(&'a Path),
}

/// What Git can read from its input.
#[derive(Debug)]
pub enum Input {
    Nothing,
    Bytes(Vec<u8>),
    /// Git reads from where the file stands, so a second run gets only the rest.
    File(File),
}

type Settings = Vec<(OsString, OsString)>;

/// What [`SafeGit::owner`] accepts: the subcommands that Sandyard uses, each with the exact options
/// that it uses. Only `--path=` takes a variable suffix, and `--contains=` a commit number. Every other word with a `-` at its
/// beginning is refused, also a shortened or a joined spelling. No option here takes its value
/// from the next word, so none can swallow one.
///
/// Together with [`search_settings`] this means: none of these commands runs a program that the
/// project names, whatever its caller passes or forgets. This holds only for **these** lines. Many
/// other options run a text conversion, a diff program, an editor or a merge strategy. Add one only
/// together with a line in the test that runs all of them against the trap project.
const OWNER_COMMANDS: &[(&str, &[&str])] = &[
    ("bundle", &["-q", "--version=2", "--max-count=1"]),
    ("cat-file", &["-z", "--filters", "--batch=%(objectname)"]),
    ("check-attr", &["-z", "--stdin", "--cached"]),
    ("config", &["--includes", "-z", "--get", "--bool"]),
    ("diff-index", &["--cached", "--raw", "-z"]),
    (
        "for-each-ref",
        &[
            "--count=1",
            "--format=%(objectname):%(refname)",
            "--contains=",
        ],
    ),
    (
        "diff-tree",
        &[
            "-r",
            "-z",
            "-m",
            "--stdin",
            "--root",
            "--name-only",
            "--no-commit-id",
            "--no-renames",
            "--diff-filter=A",
            "--diff-filter=D",
            "--diff-filter=d",
        ],
    ),
    ("grep", &["-q", "-G", "--no-textconv"]),
    ("hash-object", &["--stdin", "--path="]),
    ("index-pack", &["--stdin"]),
    ("ls-files", &["-v", "-z"]),
    ("ls-tree", &["-r", "-z", "--full-tree"]),
    (
        "merge",
        &[
            "--ff-only",
            "--no-autostash",
            "--no-overwrite-ignore",
            "--no-squash",
            "--no-stat",
            "--no-verify-signatures",
        ],
    ),
    ("pack-objects", &["-q", "--revs", "--stdout"]),
    (
        "rev-list",
        &[
            "--ancestry-path",
            "--branches",
            "--count",
            "--format=%T",
            "--ignore-missing",
            "--max-count=1",
            "--not",
            "--objects",
            "--quiet",
            "--reverse",
            "--tags",
            "--topo-order",
        ],
    ),
    ("rev-parse", &["-q", "--verify", "--symbolic-full-name"]),
    (
        "status",
        &[
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--ignored",
            "--ignore-submodules=all",
            "--untracked-files=all",
            "--untracked-files=normal",
        ],
    ),
    ("symbolic-ref", &["-q"]),
];

pub(crate) const READ_FILE_MODE: [&str; 4] = ["config", "--bool", "--get", "core.fileMode"];

/// With other values Git overlooks an edit of the owner, and a merge overwrites it.
const COMPARES_ALL: &[(&str, &str)] = &[
    ("core.checkStat", "default"),
    ("core.trustctime", "true"),
    ("core.fileMode", "true"),
];

/// The same for [`SafeGit::owner_fetch`].
const FETCH_OPTIONS: &[&str] = &[
    "-q",
    "--no-tags",
    "--no-write-fetch-head",
    "--no-recurse-submodules",
];

/// The second Git, which reads the source of a clone or a fetch. Git starts it without the
/// `GIT_GRAFT_FILE` of [`command`], so it is set again here. The settings can name another program.
const UPLOAD_PACK: &str =
    "--upload-pack=/usr/bin/env GIT_GRAFT_FILE=/dev/null/grafts git-upload-pack";

impl<'a> SafeGit<'a> {
    /// One of [`OWNER_COMMANDS`] in the owner's folder. `bundle` needs `create` and an
    /// absolute path, and writes only there. `pack-objects` and `index-pack` take no path, so one writes only to its output and the other adds objects from its input. `config` needs `--get`, because it also writes. `diff-index` needs `--cached`, because it can run a filter on files. `merge` needs `--ff-only`, because a real merge can run a merge driver.
    pub fn owner(place: &'a RecordedPlace) -> Self {
        Self::new(Kind::Owner(place))
    }

    /// The `fetch` of a landing from one of Sandyard's repositories into the owner's. It starts a
    /// second Git there, which would otherwise follow the settings of the owner's home folder.
    /// The source must be an absolute path, because a name leads to a program in the settings.
    pub fn owner_fetch(place: &'a RecordedPlace) -> Self {
        Self::new(Kind::OwnerFetch(place))
    }

    /// `clone` from the owner's project. The new copy gets no settings from the owner's home.
    pub fn clone_of(place: &'a RecordedPlace) -> Self {
        Self::new(Kind::Clone(place))
    }

    /// Any command in a repository that Sandyard made and that no agent has ever written to.
    /// `git_dir` is its Git folder. **Never** use this for the owner's `.git`, or for a copy that
    /// an agent had: of what their settings name, only hooks and the file monitor are off here.
    pub fn own(git_dir: &'a Path) -> Self {
        Self::new(Kind::Own(git_dir))
    }

    fn new(kind: Kind<'a>) -> Self {
        Self {
            kind,
            args: vec![],
            settings: vec![],
            overlooks: false,
            hooks: None,
            attr_source: None,
            input: Input::Nothing,
            time_limit: TIME_LIMIT,
            max_output: MAX_OUTPUT,
            max_file: None,
            check: None,
        }
    }

    pub fn args(mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Self {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    /// Adds a setting that wins over every file, but never over a protection of this module.
    /// Unlike `-c`, it can have an `=` in its name.
    pub fn setting(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.settings.push((key.into(), value.into()));
        self
    }

    /// Lets `status` overlook what the owner's settings tell Git to overlook. Only to find out what
    /// the owner's own Git says, and never to decide whether something is in the way.
    pub fn as_the_owner_compares(mut self) -> Self {
        self.overlooks = true;
        self
    }

    /// Lets `merge` begin only when the folder stands on exactly this commit. Nobody can ask that before:
    /// the owner can move the branch until Git itself has read it. So Git asks a hook of Sandyard, and
    /// ends before it writes any file. [`moved_before`] knows that answer. The hook goes into `folder`,
    /// which must be out of reach of every agent. No other hook runs.
    pub fn only_from(mut self, commit: &str, folder: &Path) -> SandyardResult<Self> {
        let hook = folder.join("reference-transaction");
        let failed = |e: io::Error| {
            let shown = escape_untrusted(hook.as_os_str().as_bytes(), 300);
            Refusal::new(RefusalKind::GitFailed, format!("\"{shown}\": {e}"))
                .with_hint("Make room on the disk if it is full, and look at the rights there.")
        };
        if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(failed(io::ErrorKind::InvalidInput.into()));
        }
        ensure_private_dir(folder)?;
        // `merge` notes in ORIG_HEAD where it begins, before its first file. The second line is for a Git
        // that would no longer do that.
        let text = format!(
            "#!/bin/sh\n[ \"$1\" = prepared ] || exit 0\nwhile read -r old new name; do\n\
             case $name in\n\
             ORIG_HEAD) [ \"$new\" = {commit} ] || {{ echo '{MOVED_BEFORE}' >&2; exit 1; }} ;;\n\
             refs/heads/*) [ \"$old\" = {commit} ] || exit 1 ;;\n\
             esac\ndone\nexit 0\n"
        );
        let write = || {
            match fs::remove_file(&hook) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = File::options().write(true).create_new(true).open(&hook)?;
            file.set_permissions(Permissions::from_mode(0o700))?;
            file.write_all(text.as_bytes())
        };
        write().map_err(failed)?;
        // Git passes over a hook that it cannot start, for example on a disk without programs.
        if !may_start(&hook).map_err(failed)? {
            return Err(failed(io::ErrorKind::PermissionDenied.into()).with_hint(
                "Git has to start this file. Look at the rights there, and whether the disk is \
                 mounted with `noexec`.",
            ));
        }
        self.hooks = Some(folder.to_owned());
        Ok(self)
    }

    /// Lets `cat-file --filters` take the attributes of this commit, and not those of the folder. Only
    /// for the owner's project, and only a commit number. No filter runs all the same.
    pub fn attributes_of(mut self, commit: &str) -> Self {
        self.attr_source = Some(commit.into());
        self
    }

    pub fn input(mut self, input: Input) -> Self {
        self.input = input;
        self
    }

    /// Whole seconds, and at least one.
    pub fn time_limit(mut self, limit: Duration) -> Self {
        self.time_limit = limit;
        self
    }

    /// Upper limit for the output, in bytes. The errors have the same limit.
    pub fn max_output(mut self, limit: u64) -> Self {
        self.max_output = limit;
        self
    }

    /// Upper limit for each file that Git writes, in bytes. Git then fails with "File too large".
    pub fn max_file(mut self, limit: u64) -> Self {
        self.max_file = Some(limit);
        self
    }

    /// Runs `check` before starting Git, and while waiting for it to finish in [`Self::run`] and
    /// [`Self::read`], stopping the Git process group at once if it refuses.
    pub fn check(mut self, check: &'a dyn Fn() -> SandyardResult<()>) -> Self {
        self.check = Some(Check(check));
        self
    }

    /// Runs the command. An exit status of Git is an answer. A forced end is a refusal.
    pub fn run(&self) -> SandyardResult<SafeGitOutput> {
        execute(
            self.prepare()?,
            &self.input,
            self.time_limit,
            self.max_output,
            &self.name(),
            self.check,
        )
    }

    fn prepare(&self) -> SandyardResult<Command> {
        self.prepare_for(self.time_limit)
    }

    fn prepare_for(&self, time_limit: Duration) -> SandyardResult<Command> {
        if let Some(check) = self.check {
            (check.0)()?;
        }
        let Some(mut args) = self.safe_args() else {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!(
                    "Sandyard does not run `git {}` with these arguments in the owner's project.",
                    self.name()
                ),
            ));
        };
        if let Kind::Own(git_dir) = self.kind {
            args.splice(..0, ["--git-dir".into(), git_dir.into()]);
        }
        if let Some(commit) = &self.attr_source {
            args.insert(0, format!("--attr-source={commit}").into());
        }
        let mut git = command(time_limit, self.max_file, &args);
        let mut protections = match self.kind {
            Kind::Own(_) => {
                // A relative path in the arguments must not work by accident.
                git.current_dir("/");
                pairs(&[
                    ("core.hooksPath", "/dev/null"),
                    ("core.fsmonitor", "false"),
                    ("maintenance.auto", "false"),
                    ("gc.auto", "0"),
                ])
            }
            Kind::Owner(place) | Kind::OwnerFetch(place) | Kind::Clone(place) => {
                let limit = time_limit.min(TIME_LIMIT);
                let settings = check(place, &self.settings, limit, self.check)?;
                git.current_dir(&place.worktree);
                settings
            }
        };
        if self.overlooks {
            protections.retain(|(key, _)| !COMPARES_ALL.iter().any(|(all, _)| key == all));
        } else if self.args == READ_FILE_MODE {
            // Report the owner's setting without relaxing any status or merge.
            protections.retain(|(key, _)| key != "core.fileMode");
        }
        if let Some(hooks) = &self.hooks {
            protections.push(("core.hooksPath".into(), hooks.into()));
        }
        match self.kind {
            Kind::Owner(_) => owner_home(&mut git),
            Kind::OwnerFetch(_) | Kind::Clone(_) | Kind::Own(_) => {
                git.env("HOME", "/nonexistent")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1");
            }
        }
        if let Kind::Owner(place) | Kind::OwnerFetch(place) = self.kind {
            // So that a setting cannot move them after the comparison. `clone` would write there.
            git.env("GIT_DIR", &place.git_dir)
                .env("GIT_WORK_TREE", &place.worktree)
                .env("GIT_COMMON_DIR", &place.common_dir);
        }
        // The last one wins.
        pass_settings(&mut git, &[&self.settings[..], &protections].concat());
        Ok(git)
    }

    /// Streams stdout of a command in a private repository, or of `pack-objects` in the owner's. The reader bounds its
    /// own records. A watchdog bounds stderr, and closes the pipe when Git has let Sandyard wait for
    /// the time limit. The time in which `read` does something else, such as waiting for the owner's
    /// pager, does not count.
    pub fn stream<T>(
        &self,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<T>,
    ) -> SandyardResult<T> {
        let is_pack = self.args.first().is_some_and(|a| a == "pack-objects");
        if !matches!(self.kind, Kind::Own(_)) && !is_pack {
            return Err(Refusal::new(
                RefusalKind::GitFailed,
                "Streaming requires a private repository.",
            ));
        }
        let name = self.name();
        let failure =
            |e: io::Error| Refusal::new(RefusalKind::GitFailed, format!("git {name}: {e}"));
        let mut err = memory(b"").map_err(failure)?;
        // `timeout` counts all time. Here it only ends Git some day after a killed Sandyard.
        let mut git = self.prepare_for(STREAM_TIME_LIMIT)?;
        let input = match &self.input {
            Input::Nothing => Stdio::null(),
            Input::Bytes(bytes) => memory(bytes).map_err(failure)?.into(),
            Input::File(file) => file.try_clone().map_err(failure)?.into(),
        };
        let limit = Duration::from_secs(whole_seconds(self.time_limit));
        git.stdin(input)
            .stdout(Stdio::piped())
            .stderr(err.try_clone().map_err(failure)?)
            .process_group(0);
        let mut child = spawn(&mut git, failure)?;
        let clock = Clock::default();
        let max_output = self.max_output;
        let mut pipe = Waiting(child.stdout.take().expect("piped stdout"), &clock);
        let (answer, watched) = std::thread::scope(|scope| {
            let monitor = scope.spawn(|| {
                let result = watch(&child, || {
                    let stop = clock.waited() >= limit || err.metadata()?.len() > max_output;
                    if stop {
                        signal_group(&child, libc::SIGKILL);
                    }
                    Ok(stop)
                });
                // Also close writers left behind after the direct child exits.
                signal_group(&child, libc::SIGKILL);
                result
            });
            let answer = read(&mut pipe).and_then(|value| {
                io::copy(&mut pipe, &mut io::sink()).map_err(failure)?;
                Ok(value)
            });
            if answer.is_err() {
                signal_group(&child, libc::SIGKILL);
            }
            (answer, monitor.join().expect("Git watchdog"))
        });
        let status = child.wait().map_err(failure)?;
        let value = answer?;
        let stopped = watched.map_err(failure)?;
        if clock.waited() >= limit {
            return Err(Refusal::new(
                RefusalKind::GitFailed,
                format!("git {name} passed its time limit."),
            )
            .with_hint("Try again when the computer and its disk are less busy."));
        }
        if stopped {
            return Err(Refusal::new(
                RefusalKind::GitFailed,
                format!("git {name} exceeded its error output limit."),
            ));
        }
        if !status.success() {
            if forced_end(status) {
                return Err(did_not_end(&name, status));
            }
            let mut stderr = vec![];
            err.rewind()
                .and_then(|()| err.take(self.max_output).read_to_end(&mut stderr))
                .map_err(failure)?;
            return Err(failed(
                &name,
                &SafeGitOutput {
                    status_code: status.code().unwrap_or(-1),
                    stdout: vec![],
                    stderr,
                },
            ));
        }
        Ok(value)
    }

    /// The arguments together with the options that the command must have, or nothing when the
    /// command or one of its options is not allowed.
    fn safe_args(&self) -> Option<Vec<OsString>> {
        let first = self.args.first().and_then(|a| a.to_str()).unwrap_or("");
        // What stands after `--` is never an option.
        let end = self.args.iter().position(|a| a == "--");
        let end = end.unwrap_or(self.args.len());
        let words = self.args.get(1..end).unwrap_or_default();
        let is_option = |word: &OsString| word.as_bytes().starts_with(b"-");
        let only = |known: &[&str]| {
            // Read only standard input. The path selects attributes, never a file to open.
            if first == "hash-object" {
                return matches!(&self.args[1..], [input, path]
                    if input == known[0] && path.as_bytes().starts_with(known[1].as_bytes()));
            }
            let mut options = words.iter().filter(|w| is_option(w));
            // The only other option with a suffix takes a commit number and nothing else.
            let is_commit = |o: &OsString| {
                let number = o.as_bytes().strip_prefix(b"--contains=");
                number.is_some_and(|n| n.len() == 40 && n.iter().all(u8::is_ascii_hexdigit))
            };
            let fits = |o: &OsString, k: &&str| match *k {
                "--contains=" => first == "for-each-ref" && is_commit(o),
                k => o == k,
            };
            options.all(|o| known.iter().any(|k| fits(o, k)))
        };
        let has = |option: &str| words.iter().any(|w| w == option);
        // A short name would be a file in the owner's folder.
        let makes_bundle = || {
            let mut plain = words.iter().filter(|w| !is_option(w));
            let (command, file) = (plain.next(), plain.next());
            command.is_some_and(|c| c == "create")
                && file.is_some_and(|f| Path::new(f).is_absolute())
        };
        let allowed = match self.kind {
            Kind::Owner(_) => {
                let needs = [
                    ("config", "--get"),
                    ("diff-index", "--cached"),
                    ("index-pack", "--stdin"),
                    ("merge", "--ff-only"),
                    ("pack-objects", "--stdout"),
                ];
                let names_a_file = || self.args[1..].iter().any(|w| !is_option(w));
                OWNER_COMMANDS
                    .iter()
                    .any(|(name, options)| *name == first && only(options))
                    && needs.iter().all(|(n, option)| first != *n || has(option))
                    && (!self.overlooks || first == "status")
                    && (first != "bundle" || makes_bundle())
                    && (!["index-pack", "pack-objects"].contains(&first) || !names_a_file())
            }
            Kind::OwnerFetch(_) => {
                let source = words.iter().find(|w| !is_option(w));
                let source = source.or_else(|| self.args.get(end + 1));
                first == "fetch"
                    && only(FETCH_OPTIONS)
                    && source.is_some_and(|s| Path::new(s).is_absolute())
            }
            Kind::Clone(_) => first == "clone",
            Kind::Own(_) => true,
        };
        let merges = matches!(self.kind, Kind::Owner(_)) && first == "merge";
        let allowed = allowed && (merges || self.hooks.is_none());
        let is_number = |c: &str| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit());
        let allowed = allowed
            && self.attr_source.as_deref().is_none_or(|commit| {
                matches!(self.kind, Kind::Owner(_)) && first == "cat-file" && is_number(commit)
            });
        let added: &[&str] = match (&self.kind, first) {
            (Kind::Own(_), _) => &[],
            // A submodule has settings of its own, which nobody has switched off. A `.gitmodules`
            // file wins over a setting here.
            (_, "status") => &["--ignore-submodules=all"],
            // A `.gitmodules` file could hide a staged submodule. This option shows it, and does not
            // look into it.
            (_, "diff-index") => &["--ignore-submodules=dirty"],
            // Putting the owner's edits back after the merge would be a real merge.
            (_, "merge") => &["--no-autostash"],
            (_, "clone" | "fetch") => &[UPLOAD_PACK],
            _ => &[],
        };
        let mut args = self.args.clone();
        args.splice(end..end, added.iter().map(Into::into));
        allowed.then_some(args)
    }

    /// Runs the command and returns its output. Any exit status other than 0 is a refusal.
    pub fn read(&self) -> SandyardResult<Vec<u8>> {
        let output = self.run()?;
        match output.status_code {
            0 => Ok(output.stdout),
            _ => Err(failed(&self.name(), &output)),
        }
    }

    /// The subcommand, for messages. Options of Git itself can stand before it.
    fn name(&self) -> String {
        let mut words = self.args.iter().map(|a| a.as_bytes());
        let first = words.find(|word| !word.starts_with(b"-"));
        escape_untrusted(first.unwrap_or_default(), 40)
    }
}

const MOVED_BEFORE: &str = "sandyard: the branch does not stand where it was reviewed";

/// Whether `merge` has ended because of [`SafeGit::only_from`]. It has written nothing then.
pub(crate) fn moved_before(output: &SafeGitOutput) -> bool {
    let mut lines = output.stderr.split(|b| *b == b'\n');
    output.status_code != 0 && lines.any(|line| line == MOVED_BEFORE.as_bytes())
}

/// Adds up the time in which somebody waits for Git: the finished part, and the start of this one.
#[derive(Default)]
struct Clock(Mutex<(Duration, Option<Instant>)>);

impl Clock {
    fn start(&self) {
        self.0.lock().expect("clock").1 = Some(Instant::now());
    }

    fn stop(&self) {
        let waited = self.waited();
        *self.0.lock().expect("clock") = (waited, None);
    }

    fn waited(&self) -> Duration {
        let (before, now) = *self.0.lock().expect("clock");
        before + now.map_or(Duration::ZERO, |start| start.elapsed())
    }
}

/// The output of Git, with a clock that runs only while a read waits.
struct Waiting<'a, R>(R, &'a Clock);

impl<R: Read> Read for Waiting<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.1.start();
        let result = self.0.read(buffer);
        self.1.stop();
        result
    }
}

/// The advice of [`failed`] when nothing better is known.
pub(crate) const REPAIR: &str =
    "Repair what Git reports, for example with `git status` in the project. Then start again.";
/// The same for the trial of `check`.
const PROBE_REPAIR: &str = "This check runs Git in a folder of its own. Repair what Git names, for \
                            example in your Git settings or on a full disk.";

/// The refusal for a Git command that ended with an error. It repeats Git's own words.
pub fn failed(name: &str, output: &SafeGitOutput) -> Refusal {
    let said = crate::report::said_by_git(&output.stderr, 600);
    // Git's words when `GIT_ALLOW_PROTOCOL` stops it: "transport 'ssh' not allowed".
    let hint = if said.contains("transport '") && said.contains("' not allowed") {
        "Sandyard uses local paths only, and one of your Git settings turns the path of the project \
         into another address. Look for it with `git config --show-origin --get-regexp insteadof`."
    } else {
        REPAIR
    };
    Refusal::new(
        RefusalKind::GitFailed,
        format!(
            "`git {name}` ended with status {}. Git says: \"{said}\"",
            output.status_code
        ),
    )
    .with_hint(hint)
}

fn unsupported(message: impl Into<String>, hint: &str) -> Refusal {
    Refusal::new(RefusalKind::UnsupportedProject, message).with_hint(hint)
}

fn pairs(settings: &[(&str, &str)]) -> Settings {
    settings.iter().map(|(k, v)| (k.into(), v.into())).collect()
}

/// Only these variables reach a file: `-c` would break at an `=` in the name of a filter.
fn pass_settings(git: &mut Command, settings: &[(OsString, OsString)]) {
    git.env("GIT_CONFIG_COUNT", settings.len().to_string());
    for (number, (key, value)) in settings.iter().enumerate() {
        git.env(format!("GIT_CONFIG_KEY_{number}"), key);
        git.env(format!("GIT_CONFIG_VALUE_{number}"), value);
    }
}

/// Lets Git find the owner's own settings.
fn owner_home(git: &mut Command) {
    for name in ["HOME", "XDG_CONFIG_HOME"] {
        if let Some(value) = std::env::var_os(name).filter(|v| !v.is_empty()) {
            git.env(name, value);
        }
    }
}

// ------------------------------------------------------------------ before each command

/// Finds the three folders of a project when a run begins.
///
/// [`identify_project`] has read the project and the common folder from the disk, without Git.
/// Here Git must name the same ones, so a setting like `core.worktree` is refused at once.
pub fn record_place(project: &ProjectIdentity) -> SandyardResult<RecordedPlace> {
    for folder in [&project.worktree_root, &project.git_common_dir] {
        let shown = escape_untrusted(folder.as_os_str().as_bytes(), 300);
        if folder.to_str().is_none() {
            return Err(unsupported(
                format!("The path \"{shown}\" is not UTF-8, and Sandyard cannot write it down."),
                "Rename the folder.",
            ));
        }
        let info = fs::metadata(folder)
            .map_err(|e| Refusal::new(RefusalKind::UnsafeFolder, format!("\"{shown}\": {e}")))?;
        if owned(&info).is_err() {
            return Err(unsupported(
                format!("The folder \"{shown}\" belongs to another user."),
                "Clone the project into a folder of your own, and start there.",
            ));
        }
    }
    let settings = search_settings(&project.worktree_root, &Settings::new(), TIME_LIMIT, None)?;
    let place = ask_place(&project.worktree_root, &settings, TIME_LIMIT, None)?;
    let expected = RecordedPlace {
        worktree: project.worktree_root.clone(),
        common_dir: project.git_common_dir.clone(),
        // The folder of a linked worktree has a name that only Git's answer tells.
        git_dir: place.git_dir.clone(),
    };
    same_place(&expected, &place)?;
    let main = &expected.common_dir;
    if place.git_dir != *main && place.git_dir.parent() != Some(&main.join("worktrees")) {
        return Err(other_place(main, &place.git_dir));
    }
    Ok(place)
}

/// Refuses when Git would now use other folders than the recorded ones. Returns the settings that
/// switch off everything that could run a program, also if only the caller has set it.
fn check(
    place: &RecordedPlace,
    caller: &Settings,
    limit: Duration,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<Settings> {
    let settings = search_settings(&place.worktree, caller, limit, watch_check)?;
    if is_there(place, &settings, limit, watch_check)? {
        return Ok(settings);
    }
    let now = ask_place(&place.worktree, &settings, limit, watch_check)?;
    same_place(place, &now)?;
    Ok(settings)
}

/// Asks for all three folders at once. A path can contain a line break, so only three lines that are
/// exactly the recorded folders say yes. [`ask_place`] finds out what any other answer means.
fn is_there(
    place: &RecordedPlace,
    settings: &Settings,
    limit: Duration,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<bool> {
    let folders = [&place.worktree, &place.git_dir, &place.common_dir];
    let mut expected = Vec::new();
    for folder in folders {
        expected.extend(folder.as_os_str().as_bytes());
        expected.push(b'\n');
    }
    if expected.iter().filter(|b| **b == b'\n').count() != folders.len() {
        return Ok(false);
    }
    let args = [
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--absolute-git-dir",
        "--git-common-dir",
    ];
    let output = ask(&place.worktree, settings, &args, limit, watch_check)?;
    Ok(output.status_code == 0 && output.stdout == expected)
}

fn same_place(recorded: &RecordedPlace, now: &RecordedPlace) -> SandyardResult<()> {
    for (recorded, now) in [
        (&recorded.worktree, &now.worktree),
        (&recorded.git_dir, &now.git_dir),
        (&recorded.common_dir, &now.common_dir),
    ] {
        if recorded != now {
            return Err(other_place(recorded, now));
        }
    }
    Ok(())
}

fn other_place(recorded: &Path, now: &Path) -> Refusal {
    let [recorded, now] = [recorded, now].map(|p| escape_untrusted(p.as_os_str().as_bytes(), 300));
    Refusal::new(
        RefusalKind::UnsafeFolder,
        format!("Git would work in another folder. Expected: \"{recorded}\". Git uses: \"{now}\"."),
    )
    .with_hint("Look for `core.worktree` in the project's Git settings, and for a changed `.git`.")
}

/// Asks Git in the owner's folder without telling it any folder. Only for `config` and `rev-parse`.
fn ask(
    worktree: &Path,
    settings: &Settings,
    args: &[&str],
    limit: Duration,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<SafeGitOutput> {
    let mut git = command(limit, None, &[]);
    git.current_dir(worktree).args(args);
    owner_home(&mut git);
    pass_settings(&mut git, settings);
    execute(
        git,
        &Input::Nothing,
        limit,
        MAX_OUTPUT,
        args[0],
        watch_check,
    )
}

fn ask_place(
    worktree: &Path,
    settings: &Settings,
    limit: Duration,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<RecordedPlace> {
    // One question at a time, because a path can contain a line break.
    let folder = |question| {
        let args = ["rev-parse", "--path-format=absolute", question];
        let output = ask(worktree, settings, &args, limit, watch_check)?;
        match output.stdout.strip_suffix(b"\n") {
            Some(path) if output.status_code == 0 => Ok(PathBuf::from(OsStr::from_bytes(path))),
            _ => Err(failed("rev-parse", &output)),
        }
    };
    Ok(RecordedPlace {
        worktree: folder("--show-toplevel")?,
        git_dir: folder("--absolute-git-dir")?,
        common_dir: folder("--git-common-dir")?,
    })
}

#[cfg(test)]
std::thread_local! {
    /// A program in the place of Git for the commands of this thread, for example one that waits.
    pub(crate) static STAND_IN: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    /// Only for the probe trap test: leaves `core.fsmonitor` on for the current thread.
    static ALLOW_FSMONITOR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Reads the names of all filters and hooks and of all branches with merge options, and returns the
/// settings that switch off everything that could run a program, contact an address or turn a
/// fast-forward into a real merge. Refuses a project that Sandyard cannot work with.
fn search_settings(
    worktree: &Path,
    caller: &Settings,
    limit: Duration,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<Settings> {
    // Ordinary files of the project can look like a bare repository with settings of its own.
    let strict = pairs(&[("safe.bareRepository", "explicit")]);
    let wanted = concat!(
        r"^(filter|hook|remote)\.|^branch\..*\.mergeoptions$",
        r"|^extensions\.(partialclone|objectformat)$"
    );
    let args = ["config", "--includes", "-z", "--get-regexp", wanted];
    let output = ask(
        worktree,
        &[&caller[..], &strict].concat(),
        &args,
        limit,
        watch_check,
    )?;
    // Status 1 means that there are none.
    if !matches!(output.status_code, 0 | 1) {
        return Err(failed("config", &output));
    }
    let mut settings = strict;
    settings.extend(switch_off(&output.stdout)?);
    settings.extend(pairs(&[
        ("core.hooksPath", "/dev/null"),
        ("core.fsmonitor", "false"),
        ("maintenance.auto", "false"),
        ("gc.auto", "0"),
        // Git keeps one value for both, and the last one wins.
        ("submodule.recurse", "false"),
        ("fetch.recurseSubmodules", "false"),
        // It deletes branches or tags of the owner that the source does not have.
        ("fetch.prune", "false"),
        // A fetch would first load something from this address, also from the network, and then ask
        // the next two programs for a password. `GIT_ALLOW_PROTOCOL` does not stop it.
        ("fetch.bundleURI", ""),
        ("credential.helper", ""),
        ("core.askPass", ""),
        // Git runs this for a second object store. An empty value gives an error.
        ("core.alternateRefsCommand", "true"),
        // Some strategies make a real merge in spite of `--ff-only`. These two do not.
        ("pull.twohead", "ort"),
        ("pull.octopus", "octopus"),
        ("commit.gpgSign", "false"),
        // These check a signature.
        ("gpg.program", "/bin/false"),
        ("gpg.openpgp.program", "/bin/false"),
        ("gpg.x509.program", "/bin/false"),
        ("gpg.ssh.program", "/bin/false"),
        ("merge.verifySignatures", "false"),
        // This file repeats what is in the commits, and Git believes it.
        ("core.commitGraph", "false"),
    ]));
    settings.extend(pairs(COMPARES_ALL));
    #[cfg(test)]
    if ALLOW_FSMONITOR.with(std::cell::Cell::get) {
        settings.retain(|(key, _)| key != "core.fsmonitor");
    }
    Ok(settings)
}

/// Reads the output of `git config -z --get-regexp`: key, line break, value, zero byte.
fn switch_off(found: &[u8]) -> SandyardResult<Settings> {
    let (mut sections, mut merges) = (BTreeSet::new(), Settings::new());
    for entry in found.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        // A key without a value has no line break.
        let mut parts = entry.splitn(2, |b| *b == b'\n');
        let key = parts.next().unwrap_or_default();
        let value = parts.next();
        // The name in the middle can contain dots. `hook.jobs` has none.
        let dot = key.iter().rposition(|b| *b == b'.').unwrap_or(0);
        let (section, word) = (&key[..dot], &key[dot..]);
        if section.starts_with(b"filter.") || section.starts_with(b"hook.") {
            sections.insert(section);
        } else if word == b".mergeoptions" {
            if value.is_none() {
                let shown = escape_untrusted(key, 300);
                return Err(unsupported(
                    format!(
                        "The Git setting `{shown}` has no value, and some versions of Git crash on it."
                    ),
                    "Delete the setting, or give it a value. `git config --show-origin --get-regexp \
                     mergeoptions` tells in which file it is.",
                ));
            }
            merges.push((OsStr::from_bytes(key).to_owned(), OsString::new()));
        } else if word == b".partialclone" || word == b".promisor" && !value.is_some_and(is_false) {
            return Err(unsupported(
                "This is a partial clone, and parts of its history are missing here.",
                "Make a complete clone of the project, and start there.",
            ));
        } else if word == b".objectformat"
            && !value.unwrap_or_default().eq_ignore_ascii_case(b"sha1")
        {
            return Err(unsupported(
                "This project numbers its commits with SHA-256, which Sandyard does not support yet.",
                "Use a project with Git's usual object format.",
            ));
        }
    }
    let mut settings = merges;
    for section in sections {
        let words: &[(&str, &str)] = if section.starts_with(b"hook.") {
            &[(".enabled", "false")]
        } else {
            &[
                (".clean", ""),
                (".smudge", ""),
                (".process", ""),
                (".required", "false"),
            ]
        };
        for (word, value) in words {
            let key = [section, word.as_bytes()].concat();
            settings.push((OsString::from_vec(key), value.into()));
        }
    }
    Ok(settings)
}

/// What Git reads as "no". A key without a value means "yes".
fn is_false(value: &[u8]) -> bool {
    ["", "0", "no", "off", "false"]
        .iter()
        .any(|no| value.eq_ignore_ascii_case(no.as_bytes()))
}

// ------------------------------------------------------------------ running a process

/// Git with an almost empty environment. `timeout` ends it, also when Sandyard was killed.
fn command(time_limit: Duration, max_file: Option<u64>, args: &[OsString]) -> Command {
    let mut git = Command::new("/usr/bin/timeout");
    git.args(["--kill-after=5", &whole_seconds(time_limit).to_string()]);
    if let Some(limit) = max_file {
        // The kernel would end Git with a signal and a core dump. Without it, the write fails.
        git.args(["/usr/bin/env", "--ignore-signal=XFSZ", "/usr/bin/prlimit"])
            .args(["--core=0", &format!("--fsize={limit}")]);
    }
    git.env_clear().envs([
        ("PATH", "/usr/bin:/bin"),
        ("LC_ALL", "C"),
        ("GIT_TERMINAL_PROMPT", "0"),
        // Nothing but a local path, whatever a setting turns an address into.
        ("GIT_ALLOW_PROTOCOL", "file"),
        // Never fetch a missing object, and never show a stand-in for an object.
        ("GIT_NO_LAZY_FETCH", "1"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        // Nor other parents for a commit. No file can ever lie below /dev/null.
        ("GIT_GRAFT_FILE", "/dev/null/grafts"),
    ]);
    #[cfg(test)]
    let stand_in = STAND_IN.with_borrow(Clone::clone);
    #[cfg(test)]
    let git_program = stand_in.as_deref().unwrap_or(Path::new(GIT)).as_os_str();
    #[cfg(not(test))]
    let git_program = OsStr::new(GIT);
    let mut words = vec![
        git_program,
        OsStr::new("--no-pager"),
        OsStr::new("--no-optional-locks"),
    ];
    words.extend(args.iter().map(OsString::as_os_str));
    crate::timeout::program(&mut git, &words);
    git
}

fn whole_seconds(limit: Duration) -> u64 {
    limit.as_secs().max(1)
}

/// A missing working directory gives the same error as a missing program.
fn spawn(git: &mut Command, otherwise: impl FnOnce(io::Error) -> Refusal) -> SandyardResult<Child> {
    git.spawn().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound
            && let Some(folder) = git.get_current_dir()
            && matches!(folder.try_exists(), Ok(false))
        {
            let shown = escape_untrusted(folder.as_os_str().as_bytes(), 300);
            return Refusal::new(
                RefusalKind::GitFailed,
                format!("The project folder \"{shown}\" is gone."),
            )
            .with_hint("If you moved it, move it back. Otherwise restore it from a backup.");
        }
        otherwise(e)
    })
}

/// Runs a command to its end, and ends whatever it has started and left behind.
fn execute(
    mut git: Command,
    input: &Input,
    time_limit: Duration,
    max_output: u64,
    name: &str,
    watch_check: Option<Check<'_>>,
) -> SandyardResult<SafeGitOutput> {
    if let Some(check) = watch_check {
        (check.0)()?;
    }
    let broken = |e: io::Error| {
        Refusal::new(
            RefusalKind::GitFailed,
            format!("`git {name}` could not run: {e}."),
        )
        .with_hint("Install Git and coreutils, and check that memory is left.")
    };
    let stdin = match input {
        Input::Nothing => Stdio::null(),
        Input::Bytes(bytes) => memory(bytes).map_err(broken)?.into(),
        Input::File(file) => file.try_clone().map_err(broken)?.into(),
    };
    let (mut out, mut err) = (memory(b"").map_err(broken)?, memory(b"").map_err(broken)?);
    let start = Instant::now();
    git.stdin(stdin)
        .stdout(out.try_clone().map_err(broken)?)
        .stderr(err.try_clone().map_err(broken)?)
        .process_group(0);
    let mut child = spawn(&mut git, broken)?;
    let mut cancelled = None;
    let watched = watch(&child, || {
        if let Err(reason) = crate::supervisor::check_start() {
            cancelled = Some(reason);
            // Return to the group kill and wait below without a grace period.
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(check) = watch_check
            && let Err(reason) = (check.0)()
        {
            cancelled = Some(reason);
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(out.metadata()?.len().max(err.metadata()?.len()) > max_output)
    });
    // The child is not collected yet, so its number still belongs to this group and no other.
    signal_group(&child, libc::SIGKILL);
    let status = child.wait().map_err(broken)?;

    if let Some(reason) = cancelled {
        return Err(reason);
    }
    if watched.map_err(broken)? {
        return Err(Refusal::new(
            RefusalKind::GitFailed,
            format!(
                "`git {name}` was stopped, because its output passed the limit of {max_output} bytes."
            ),
        )
        .with_hint("The project is too large for this step, or something in it is damaged."));
    }
    // After the grace period, GNU timeout can die by signal and uutils can exit 137.
    // Before the time limit, uutils `timeout` that gets SIGTERM, SIGINT or SIGHUP exits 124.
    let limit = whole_seconds(time_limit);
    if start.elapsed() >= Duration::from_secs(limit)
        && (matches!(status.code(), Some(124 | 137)) || status.signal().is_some())
    {
        return Err(Refusal::new(
            RefusalKind::GitFailed,
            format!(
                "`git {name}` was stopped, because it passed the time limit of {limit} seconds."
            ),
        )
        .with_hint("Try again when the computer and its disk are less busy."));
    }
    if forced_end(status) {
        return Err(did_not_end(name, status));
    }
    let read = |file: &mut File| {
        let mut bytes = Vec::new();
        file.rewind()
            .and_then(|()| file.take(max_output).read_to_end(&mut bytes))
            .map_err(broken)?;
        Ok(bytes)
    };
    Ok(SafeGitOutput {
        status_code: status.code().ok_or_else(|| did_not_end(name, status))?,
        stdout: read(&mut out)?,
        stderr: read(&mut err)?,
    })
}

/// 124 to 127 and 137 come from `timeout`, `env` or `prlimit`. A signal is no answer of Git either.
fn forced_end(status: ExitStatus) -> bool {
    matches!(status.code(), Some(124..=127 | 137)) || status.signal().is_some()
}

fn did_not_end(name: &str, status: ExitStatus) -> Refusal {
    Refusal::new(
        RefusalKind::GitFailed,
        format!("`git {name}` did not end by itself: {status}."),
    )
    .with_hint("Something else has stopped it, for example a lack of memory.")
}

/// A file in memory. Unlike a pipe, it holds nobody up and does not care who is still alive.
pub(crate) fn memory(content: &[u8]) -> io::Result<File> {
    // SAFETY: the name is a C string, and the call has no other memory argument.
    let fd = unsafe { libc::memfd_create(c"sandyard-git".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new, valid and owned only here.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(content)?;
    file.rewind()?;
    Ok(file)
}

/// Can be read once the child has ended, also before it is collected.
pub(crate) fn end_of(child: &Child) -> io::Result<OwnedFd> {
    // SAFETY: the call takes two numbers. The child is not collected, so the number is its own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new, valid and owned only here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Waits until the child has ended, and does not collect it. Asks every 10 ms whether it is
/// `too_much`, and then ends it.
fn watch(child: &Child, mut too_much: impl FnMut() -> io::Result<bool>) -> io::Result<bool> {
    let ended = end_of(child)?;
    let mut stopped = false;
    loop {
        let mut wait = libc::pollfd {
            fd: ended.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the pointer leads to one live pollfd, and the count says one.
        let ready = unsafe { libc::poll(&mut wait, 1, 10) };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        if ready > 0 {
            return Ok(stopped || too_much()?);
        }
        if !stopped && too_much()? {
            stopped = true;
            // `timeout` gets this too. After five seconds it kills its direct child.
            // Sandyard kills the whole group itself, as long as it lives.
            signal_group(child, libc::SIGTERM);
        }
    }
}

/// Sends a signal to the child and everything that it started. The child must not be collected yet.
pub(crate) fn signal_group(child: &Child, signal: i32) {
    // SAFETY: the call takes two numbers. The group has the number of the uncollected child.
    // An error only means that nobody is left.
    unsafe { libc::kill(-(child.id() as i32), signal) };
}

// ------------------------------------------------------------------ the probe

/// Checks that Git is new enough, and that the safe command keeps a trap in a throwaway project
/// below `runtime_dir` from running.
pub fn probe(runtime_dir: &Path) -> ProbeReport {
    let trap = || with_git_probe_dir(runtime_dir, probe_trap);
    let status = match probe_version().and_then(|version| trap().map(|()| version)) {
        Ok(version) => ProbeStatus::Pass { detail: version },
        Err(refusal) => ProbeStatus::Fail {
            reason: refusal.message,
            hint: refusal.hint,
        },
    };
    ProbeReport {
        kind: ProbeKind::Git,
        status,
    }
}

fn probe_version() -> SandyardResult<String> {
    let (major, minor) = OLDEST_VERSION;
    let hint =
        format!("Install Git {major}.{minor} or newer with the package manager of your system.");
    if !Path::new(GIT).exists() {
        let reason = format!("{GIT} is missing.");
        return Err(Refusal::new(RefusalKind::MissingProtection, reason).with_hint(hint));
    }
    if planted(ProbeKind::Git, "fails") {
        let reason = "Planted by a test.";
        return Err(Refusal::new(RefusalKind::MissingProtection, reason));
    }
    // This Git gets no Ctrl-C of the terminal, because it has a group of its own.
    let git = SafeGit::own(Path::new("/nonexistent")).check(&asked_to_end);
    let git = match planted(ProbeKind::Git, "hangs") {
        // A Git that stands still. The real limit is minutes, too long for a test.
        true => git
            .setting("alias.wait", "!sleep 60")
            .args(["wait"])
            .time_limit(Duration::from_secs(4)),
        false => git.args(["version"]),
    };
    let said = git.run();
    let line = version_said(said, &hint)?;
    let line = escape_untrusted(line.trim_ascii(), 100);
    match parse_version(&line) {
        Some(version) if version >= OLDEST_VERSION => Ok(line),
        _ => Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!("Sandyard needs Git {major}.{minor} or newer, and {GIT} says \"{line}\"."),
        )
        .with_hint(hint)),
    }
}

/// A Git that was stopped, or could not be started, keeps the advice of that. One that ran and
/// failed is not the right Git.
fn version_said(said: SandyardResult<SafeGitOutput>, hint: &str) -> SandyardResult<Vec<u8>> {
    let output = said?;
    match output.status_code {
        0 => Ok(output.stdout),
        _ => Err(failed("version", &output).with_hint(hint)),
    }
}

/// Reads `git version 2.43.0`.
fn parse_version(line: &str) -> Option<(u32, u32)> {
    let mut numbers = line.strip_prefix("git version ")?.split(['.', ' ']);
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

fn probe_trap(folder: &Path) -> SandyardResult<()> {
    let wrong =
        |e: io::Error| Refusal::new(RefusalKind::MissingProtection, format!("Git probe: {e}"));
    let git_dir = folder.join(".git");
    // The folder is Sandyard's own, so a project is not what Git complains about.
    let here = |e: Refusal| match e.hint.as_deref() {
        Some(REPAIR) => e.with_hint(PROBE_REPAIR),
        _ => e,
    };
    let own = |args: &[&OsStr]| {
        let git = SafeGit::own(&git_dir).check(&asked_to_end).args(args);
        git.read().map_err(here)
    };
    own(&[
        "init".as_ref(),
        "-q".as_ref(),
        "--template=".as_ref(),
        folder.as_ref(),
    ])?;
    own(&["config", "core.fsmonitor", ": > .git/trap-ran #"].map(OsStr::new))?;
    let place = record_place(&identify_project(folder)?)?;
    let status = SafeGit::owner(&place).check(&asked_to_end).args(["status"]);
    status.read().map_err(here)?;
    if git_dir.join("trap-ran").try_exists().map_err(wrong)? {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "The safe Git command ran a program that a project names in its settings.",
        )
        .with_hint(format!(
            "Do not use Sandyard with this {GIT}, and report the problem with what \
             `{GIT} --version` says."
        )));
    }
    Ok(())
}

pub(crate) const BUNDLE_V2: &[u8] = b"# v2 git bundle";

/// Only for the offline yard. Git here reads the agent's own settings.
pub(crate) fn offline_command(args: &[&str]) -> Vec<OsString> {
    [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "LC_ALL=C",
        "HOME=/nonexistent",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_NO_REPLACE_OBJECTS=1",
        "GIT_GRAFT_FILE=/dev/null/grafts",
        "GIT_ALLOW_PROTOCOL=file",
        "GIT_NO_LAZY_FETCH=1",
        "GIT_TERMINAL_PROMPT=0",
        // Unit tests run these words on the host, including inside the merge script.
        // The `env -i` above would discard a ceiling set by the test runner.
        #[cfg(test)]
        "GIT_DIR=.git",
        GIT,
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.bigFileThreshold=16m",
        "-c",
        "pack.threads=2",
        "-c",
        "index.threads=2",
    ]
    .into_iter()
    .chain(args.iter().copied())
    .map(Into::into)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_git_stops_when_the_inner_repository_disappears() {
        use crate::handover::fixtures::{TrapProject, limited_git, test_git::git_command};
        use crate::update::tests::git;
        use crate::yards;
        let folder = tempfile::tempdir_in("target").unwrap();
        let project = {
            let _guard = yards::FORK_GUARD.read().unwrap();
            TrapProject::harmless(folder.path())
        };
        let outer = &project.owner;
        let inner = outer.join("inner");
        fs::create_dir(&inner).unwrap();
        let init = ["init", "-q", "--template=", "-b", "main"];
        let ask = ["rev-parse", "--show-toplevel"];
        git(&inner, &init);
        assert_eq!(git(&inner, &ask), inner.to_str().unwrap());
        fs::remove_dir_all(inner.join(".git")).unwrap();

        // Raising the ceiling one level lets Git find the enclosing project.
        let _guard = yards::FORK_GUARD.read().unwrap();
        let mut control = git_command(&inner);
        let out = control
            .env("GIT_CEILING_DIRECTORIES", "/proc/self/cwd/../..")
            .args(ask)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            out.stdout.trim_ascii(),
            outer.as_os_str().as_encoded_bytes()
        );
        for mut command in [git_command(&inner), limited_git(), project.plain(&inner)] {
            let out = command.current_dir(&inner).args(ask).output().unwrap();
            assert_eq!(out.status.code(), Some(128), "{out:?}");
            assert!(
                out.stderr.starts_with(b"fatal: not a git repository"),
                "{out:?}"
            );
        }
        drop(_guard);
        let out = crate::work::tests::without_walls(&inner, &ask, |_| Ok(vec![])).unwrap();
        assert_eq!(out.status_code, 128, "{out:?}");
        assert!(
            out.stderr.starts_with(b"fatal: not a git repository"),
            "{out:?}"
        );
    }

    #[test]
    fn a_git_that_was_stopped_is_not_told_to_install_another() {
        let answer = |status_code| SafeGitOutput {
            status_code,
            stdout: b"git version 2.43.0".to_vec(),
            stderr: b"fatal: no".to_vec(),
        };
        let version = "Install Git 2.43 or newer.";
        let passed = version_said(Ok(answer(0)), version).unwrap();
        assert_eq!(passed, b"git version 2.43.0");
        let failed = version_said(Ok(answer(128)), version).unwrap_err();
        assert_eq!(failed.hint.as_deref(), Some(version));
        let slow = Refusal::new(RefusalKind::GitFailed, "too slow").with_hint("Try later.");
        let slow = version_said(Err(slow), version).unwrap_err();
        assert_eq!(slow.hint.as_deref(), Some("Try later."));
    }

    #[test]
    fn a_failed_trial_of_git_does_not_point_at_a_project() {
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let file = dir.path().canonicalize().unwrap().join("file");
        std::fs::write(&file, "").unwrap();
        // Git cannot make its folder below a file.
        let refused = probe_trap(&file).unwrap_err();
        assert!(refused.message.contains("git init"), "{refused}");
        assert_eq!(refused.hint.as_deref(), Some(PROBE_REPAIR));
    }

    /// Ctrl-C during the check of the system stops the trial of Git too. The mark for it belongs to
    /// the whole process, so this test runs once more in a process of its own.
    #[test]
    fn ctrl_c_stops_the_trial_of_git() {
        const INSIDE: &str = "SANDYARD_TEST_TRIAL_CTRL_C";
        if std::env::var_os(INSIDE).is_none() {
            let name = "safe_git::tests::ctrl_c_stops_the_trial_of_git";
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(INSIDE, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{out:?}");
            assert!(said.contains("the trial has stopped"), "{said}");
            return;
        }
        std::fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let folder = dir.path().canonicalize().unwrap();
        // A shell starts its background jobs with Ctrl-C ignored, and `hold` leaves that as it is.
        // SAFETY: takes plain numbers, and nothing else in this process cares about the signal.
        unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        let late = crate::terminal::LateEnd::hold();
        // SAFETY: takes a plain number. `late` handles the signal.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        let refused = probe_trap(&folder).unwrap_err();
        drop(late);
        assert_eq!(refused.message, "Interrupted.");
        println!("the trial has stopped");
    }

    #[test]
    fn versions() {
        for (line, expected) in [
            ("git version 2.43.0", Some((2, 43))),
            ("git version 2.56", Some((2, 56))),
            ("git version 3.0.1 (Something 1)", Some((3, 0))),
            ("git version 2.x", None),
            ("", None),
        ] {
            assert_eq!(parse_version(line), expected, "{line}");
        }
        assert!((2, 9) < OLDEST_VERSION && (2, 43) >= OLDEST_VERSION);
    }

    #[test]
    fn names_with_every_odd_character_are_switched_off() {
        let found = b"filter.a=b.c \\\"d\\\".clean\nx\0filter.a=b.c \\\"d\\\".smudge\0hook.jobs\n2\0\
                      hook.\xff.command\nrun\0remote.origin.url\n/x\0extensions.objectformat\nsha1\0";
        let keys: Vec<_> = switch_off(found).unwrap();
        let filter = |word: &str, value: &str| {
            (
                format!("filter.a=b.c \\\"d\\\".{word}").into(),
                value.into(),
            )
        };
        assert_eq!(
            keys,
            [
                filter("clean", ""),
                filter("smudge", ""),
                filter("process", ""),
                filter("required", "false"),
                (
                    OsStr::from_bytes(b"hook.\xff.enabled").into(),
                    "false".into()
                ),
            ]
        );
    }

    #[test]
    fn only_a_real_partial_clone_is_refused() {
        for (found, refused) in [
            ("remote.far.promisor\ntrue", true),
            ("remote.far.promisor\n1", true),
            ("remote.far.promisor", true),
            ("extensions.partialclone\nfar", true),
            ("remote.far.promisor\nFalse", false),
            ("remote.far.promisor\n", false),
            ("remote.far.url\n/x.promisor", false),
        ] {
            assert_eq!(switch_off(found.as_bytes()).is_err(), refused, "{found:?}");
        }
    }

    /// With an absolute path as its source, a fetch does not need this option today.
    #[test]
    fn a_fetch_always_names_its_program() {
        let place = RecordedPlace {
            worktree: "/x".into(),
            git_dir: "/x".into(),
            common_dir: "/x".into(),
        };
        let git = SafeGit::owner_fetch(&place).args(["fetch", "-q", "--", "/y", "main"]);
        let expected = format!("fetch -q {UPLOAD_PACK} -- /y main");
        assert_eq!(
            git.safe_args().unwrap().join(OsStr::new(" ")),
            expected.as_str()
        );
    }

    #[test]
    fn the_probe_fails_when_the_file_monitor_is_left_on() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ALLOW_FSMONITOR.with(|allow| allow.set(false));
            }
        }
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = tempfile::tempdir_in(target).unwrap();
        let runtime = dir.path().join("sandyard");
        // Control: with core.fsmonitor switched off, the probe passes.
        let passed = probe(&runtime);
        assert!(passed.is_passed(), "{passed:?}");
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
        // Without core.fsmonitor=false, the trap in probe_trap must run and fail the probe.
        let _reset = Reset;
        ALLOW_FSMONITOR.with(|allow| allow.set(true));
        let failed = probe(&runtime);
        drop(_reset);
        match failed.status {
            ProbeStatus::Fail { reason, .. } => {
                assert!(
                    reason.contains("ran a program that a project names"),
                    "{reason}"
                );
            }
            other => {
                panic!("expected git probe to fail when fsmonitor is left on, got {other:?}")
            }
        }
        assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
        dir.close().unwrap();
    }

    #[test]
    fn a_start_that_fails_is_not_an_answer_of_git() {
        let cases = [
            // `timeout` itself fails.
            (
                {
                    let mut git = Command::new("/usr/bin/timeout");
                    git.args(["--kill-after=5", "nope", GIT, "version"]);
                    git
                },
                125,
            ),
            // The command is there and cannot be started.
            (
                {
                    let mut git = Command::new("/usr/bin/timeout");
                    git.args(["--kill-after=5", "5", "/usr/bin"]);
                    git
                },
                126,
            ),
            // The command cannot be found.
            (
                {
                    let mut git = Command::new("/usr/bin/timeout");
                    git.args(["--kill-after=5", "5", "/no/such/sandyard-missing-git"]);
                    git
                },
                127,
            ),
        ];
        for (git, code) in cases {
            let refusal = execute(
                git,
                &Input::Nothing,
                Duration::from_secs(5),
                MAX_OUTPUT,
                "version",
                None,
            )
            .unwrap_err();
            assert!(
                refusal.message.contains("did not end by itself"),
                "{code}: {refusal}"
            );
            assert!(
                refusal.message.contains(&code.to_string()),
                "{code}: {refusal}"
            );
        }
    }
}
