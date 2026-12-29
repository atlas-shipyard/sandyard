//! A throwaway yard that is started with the finished plan of mounts.
use crate::helpers::needs::{self, Need};
use crate::helpers::*;
use sandyard::{folders::*, types::*, wall::*};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    os::{
        fd::{AsRawFd, BorrowedFd, RawFd},
        unix::{fs::symlink, net::UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

/// The test helper that Ubuntu's rule knows. It makes the private network, sends the
/// doorway to us and becomes bubblewrap. On Arch the tests start bubblewrap themselves.
fn door() -> Option<PathBuf> {
    std::env::var_os("SANDYARD_TEST_DOOR").map(PathBuf::from)
}

/// Ubuntu starts no yard without its rule, and only the workflow installs one.
/// That workflow fails when it finds the word SKIPPED. Elsewhere, see [`needs`].
pub fn can_start() -> bool {
    can_start_with(&[Need::Bubblewrap])
}

/// The same for a test that needs something else than bubblewrap.
pub fn can_start_with(needs: &[Need]) -> bool {
    let can = door().is_some() || std::env::var_os("GITHUB_ACTIONS").is_none();
    if !can {
        skipped("this step has no rule for yards, see \"The wall tests\" in ci.yml");
    }
    can && !needs::skip(needs)
}

/// Writes past `cargo test`, which hides what a passing test prints.
pub fn skipped(reason: &str) {
    let test = std::thread::current();
    let test = test.name().unwrap_or_default();
    writeln!(std::io::stdout(), "SKIPPED {test}: {reason}").unwrap();
}

pub struct Yard {
    _dir: tempfile::TempDir,
    pub base: PathBuf,
    pub copy: PathBuf,
    pub home: PathBuf,
    pub root: PathBuf,
    pub tools: Vec<PathBuf>,
    pub preset: Option<PresetSpec>,
    pub tmp: u64,
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = crate::helpers::git::git_command(dir)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "git {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

impl Yard {
    pub fn new() -> Self {
        Self::in_dir(Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    pub fn in_dir(parent: &Path) -> Self {
        let dir = tempfile::tempdir_in(parent).unwrap();
        let base = dir.path().canonicalize().unwrap();
        let yard = base.join("share/sandyard/yards/one");
        let (copy, home) = (yard.join("copy"), yard.join("home"));
        for path in [&copy, &home] {
            ensure_private_dir(path).unwrap();
        }
        git(&copy, &["init", "-q", "--template=", "-b", "main"]);
        git(&copy, &["config", "user.name", "Test"]);
        git(&copy, &["config", "user.email", "test@example.invalid"]);
        fs::create_dir(copy.join(".claude")).unwrap();
        fs::write(copy.join(".claude/settings.json"), "{}\n").unwrap();
        fs::write(copy.join("file"), "one\n").unwrap();
        git(&copy, &["add", "."]);
        git(&copy, &["commit", "-q", "-m", "first"]);

        let root = door().map_or_else(|| empty_root(&base), |d| d.with_file_name("root"));
        let tools = Vec::new();
        let (preset, tmp) = (None, 16 << 20);
        Self {
            _dir: dir,
            base,
            copy,
            home,
            root,
            tools,
            preset,
            tmp,
        }
    }

    pub fn prepare(&self) -> SandyardResult<Vec<VerifiedMount>> {
        let list = protected_paths_for_run(self.preset.as_ref())?;
        prepare_placeholders(&open(&self.copy)?, &open(&self.home)?, &list)
    }

    pub fn inputs(&self, command: &[&str]) -> SandyardResult<WallInputs> {
        let env = [("PATH", "/usr/bin:/bin"), ("HOME", INSIDE_YARD_HOME)];
        let env = env.into_iter().chain([("LC_ALL", "C")]);
        Ok(WallInputs {
            root: open_root_dir(&self.root)?,
            yard_home: open(&self.home)?,
            copy_dir: open(&self.copy)?,
            ca_bundle: detect_ca_bundle()?,
            run_files: Vec::new(),
            tool_dirs: self
                .tools
                .iter()
                .map(|p| open(p))
                .collect::<Result<_, _>>()?,
            protected_mounts: self.prepare()?,
            protected: protected_paths_for_run(self.preset.as_ref())?,
            paths: SandyardPaths::with_base(&self.base),
            tmpfs_size_bytes: self.tmp,
            env: env.map(|(k, v)| (k.into(), v.into())).collect(),
            inner_command: command.iter().map(Into::into).collect(),
        })
    }

    pub fn plan(&self, command: &[&str]) -> MountPlan {
        build_mount_plan(self.inputs(command).unwrap()).unwrap()
    }

    pub fn start(&self, command: &[&str]) -> Outcome {
        start(&self.plan(command))
    }

    /// Runs a shell script in the yard that must succeed.
    pub fn sh(&self, script: &str) -> String {
        let full = crate::helpers::git::with_no_auto_maintenance_sh(script);
        text(self.start(&["/bin/sh", "-euc", &full]))
    }
}

pub fn open(path: &Path) -> SandyardResult<CheckedDir> {
    let name = path.file_name().unwrap().as_ref();
    open_checked_dir(path.parent().unwrap(), name)
}

pub fn empty_root(base: &Path) -> PathBuf {
    let root = base.join("root");
    fs::create_dir(&root).unwrap();
    for name in "dev etc home proc root run tmp usr var work".split(' ') {
        fs::create_dir(root.join(name)).unwrap();
    }
    for name in ["bin", "lib", "lib64", "sbin"] {
        symlink(Path::new("usr").join(name), root.join(name)).unwrap();
    }
    root
}

pub fn limits() -> Limits {
    Limits {
        bytes: 1 << 30,
        timeout: Duration::from_secs(60),
        ..Limits::default()
    }
}

pub fn start(plan: &MountPlan) -> Outcome {
    start_with(plan, &[])
}

/// Starts the plan with only these variables around bubblewrap.
pub fn start_with(plan: &MountPlan, env: &[&str]) -> Outcome {
    command(Some(plan), plan.bwrap_args(), env, |argv, files| {
        limits().start(argv, files).wait()
    })
}

/// Gives `run` the command that starts bubblewrap with these words, and the handles of the plan
/// whose numbers they name. The words are those of the plan, changed ones for a control, or
/// ones that need no handle.
pub fn command<T>(
    plan: Option<&MountPlan>,
    words: &[OsString],
    env: &[&str],
    run: impl FnOnce(&[OsString], &[BorrowedFd<'_>]) -> T,
) -> T {
    let fds = plan.map_or_else(Vec::new, MountPlan::inherited_fds);
    // SAFETY: the plan owns these descriptors and outlives this function.
    let borrow = |&fd: &RawFd| unsafe { BorrowedFd::borrow_raw(fd) };
    let mut files: Vec<_> = fds.iter().map(borrow).collect();
    let mut argv: Vec<OsString> = ["/usr/bin/env", "-i"].map(Into::into).into();
    argv.extend(env.iter().map(Into::into));
    // The helper waits for one letter, which is already there when it asks.
    let (ours, theirs) = UnixStream::pair().unwrap();
    if let Some(door) = door() {
        (&ours).write_all(b"Y").unwrap();
        let channel = theirs.as_raw_fd().to_string();
        argv.extend([door.into(), channel.into(), "5".into()]);
        argv.extend(["--setenv", "DOOR", "PORT"].map(Into::into));
        files.push(std::os::fd::AsFd::as_fd(&theirs));
    } else {
        argv.push("/usr/bin/bwrap".into());
    }
    argv.extend_from_slice(words);
    run(&argv, &files)
}

pub fn text(out: Outcome) -> String {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.code, 0, "the yard failed: {err}");
    String::from_utf8(out.stdout).unwrap()
}
