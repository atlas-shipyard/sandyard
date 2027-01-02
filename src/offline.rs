//! One offline command inside an already limited service.
use crate::{
    delete::retention::{
        AfterRun, Confirmed, Inspection, Rechecked, Retention, ReviewToken, inspect_held,
        recheck_held, remove_after_its_run, remove_reviewed,
    },
    doorway, folders, nono,
    nono_words::{CLOSE, DUPLICATE, DUPLICATED},
    printed, service, terminal,
    types::*,
    wall,
    work::{Part, Wait},
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    env,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, BufRead, Read, Write},
    ops::RangeInclusive,
    os::{
        fd::AsFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

/// The code of the error of a look or removal whose service has reached its time limit.
pub(crate) const OUT_OF_TIME: &str = "out-of-time";
/// The code of the error of a removal whose service was never started, for example after Ctrl-C
/// in the wait for a place: this command has removed nothing.
pub(crate) const NOT_STARTED: &str = "not-started";

pub(crate) fn invalid(reason: impl ToString) -> Refusal {
    Refusal::new(RefusalKind::HandoverInvalid, reason.to_string())
}

pub(crate) fn bounded(reader: impl Read, limit: u64) -> SandyardResult<Vec<u8>> {
    let mut bytes = vec![];
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(invalid)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(
            "The offline command produced more output than Sandyard can safely read.",
        )
        .with_hint("Ask the agent to reduce the output in its copy and try again."));
    }
    Ok(bytes)
}

/// Reads the output of a yard, and looks every 10 milliseconds whether it must end: because of its
/// time, or because the start that needs it was stopped or the disk is nearly full.
struct Watched<'a, R> {
    pipe: R,
    until: &'a dyn Fn() -> SandyardResult<()>,
    /// Why the yard must end. An I/O error cannot carry a refusal.
    stopped: &'a mut Option<Refusal>,
}

impl<R: Read + AsFd> Read for Watched<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut files = [terminal::watch(Some(&self.pipe), libc::POLLIN)];
            let waited = terminal::wait(&mut files, Some(LOOK), None);
            if let Err(reason) = waited.and_then(|()| (self.until)()) {
                *self.stopped = Some(reason);
                return Err(io::Error::other("stopped"));
            }
            if files[0].revents != 0 {
                return self.pipe.read(buffer);
            }
        }
    }
}

const LOOK: Duration = Duration::from_millis(10);

fn limit(end: Instant, limit: Duration) -> impl Fn() -> SandyardResult<()> {
    move || {
        crate::supervisor::check_start()?;
        if Instant::now() < end {
            return Ok(());
        }
        Err(invalid(format!(
            "The offline command was stopped after its time limit of {} seconds.",
            limit.as_secs()
        )))
    }
}

/// Ends what a question to the copy needs, at its time limit and when a start must stop.
pub(crate) fn until(time_limit: Duration) -> impl Fn() -> SandyardResult<()> {
    limit(Instant::now() + time_limit, time_limit)
}

/// Asks at the first call, and then once in a while, because to ask costs more than an entry of a folder.
pub(crate) fn seldom(
    until: &dyn Fn() -> SandyardResult<()>,
) -> impl Fn() -> SandyardResult<()> + '_ {
    let seen = Cell::new(0_u32);
    move || match seen.replace(seen.get().wrapping_add(1)) % 256 {
        0 => until(),
        _ => Ok(()),
    }
}

/// Caller holds the yard lock. /work/shop is the folder of work, and the plan says what the yard can
/// do there. Nothing else of the owner can be written.
pub fn run_in_offline_yard(spec: OfflineYardSpec) -> SandyardResult<SafeGitOutput> {
    let paths = SandyardPaths::from_env()?;
    run(
        spec,
        &nono::locate_and_verify_nono()?,
        &paths.runtime_dir,
        |r| bounded(r, 4 << 20),
    )
}

pub(crate) fn run(
    spec: OfflineYardSpec,
    binary: &CheckedFile,
    scratch: &Path,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    run_watched_with_input(spec, binary, scratch, None, || Ok(()), read)
}

pub(crate) fn run_with_input(
    spec: OfflineYardSpec,
    binary: &CheckedFile,
    scratch: &Path,
    input: File,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    run_watched_with_input(spec, binary, scratch, Some(input), || Ok(()), read)
}

pub(crate) fn run_watched(
    spec: OfflineYardSpec,
    binary: &CheckedFile,
    scratch: &Path,
    check: impl Fn() -> SandyardResult<()>,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    run_watched_with_input(spec, binary, scratch, None, check, read)
}

pub(crate) fn run_watched_with_input(
    spec: OfflineYardSpec,
    binary: &CheckedFile,
    scratch: &Path,
    input: Option<File>,
    check: impl Fn() -> SandyardResult<()>,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    service::verify_active_cgroup_limits(&spec.limits)?;
    if !matches!(spec.plan, OfflinePlan::Duplicate(_)) {
        // Who asks about the files of the agent has looked at these before.
        nothing_keeps_git_waiting(&spec.work_dir, Part::Records, &until(spec.time_limit))?;
    }
    let programs = doorway::programs_dir()?;
    let root = wall::open_root_dir(&programs.join("root"))?;
    folders::ensure_private_dir(scratch)?;
    let name = format!("offline-{}.json", std::process::id());
    let path = scratch.join(&name);
    nono::write_profile(
        &path,
        &EffectiveRules {
            rules: Rules::default(),
            preset: None,
            checksum_sha256: String::new(),
        },
        &[],
        true,
    )?;
    let profile = folders::open_checked_file(scratch, Path::new(&name), true);
    struct Profile(PathBuf);
    impl Drop for Profile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _profile = Profile(path);
    let profile = profile?;
    let (kind, access) = match &spec.plan {
        OfflinePlan::Read => ("offline", MountAccess::ReadOnly),
        OfflinePlan::Duplicate(_) => ("duplicate", MountAccess::ReadWrite),
        OfflinePlan::Merge(_) => ("merge", MountAccess::ReadWrite),
    };
    // A debug build can put a helper in the place of the wall that leaves a child holding the
    // pipes and ignoring the order to stop, so a test can force the race that bubblewrap has
    // between its clone and the moment the child is ready.
    #[cfg(debug_assertions)]
    if matches!(spec.plan, OfflinePlan::Duplicate(_)) && hang_copy() {
        return hang_instead_of_the_copy(spec, check, read);
    }
    let mut cmd = Command::new(programs.join("sandyard-wall"));
    let mut fds = vec![];
    let mut bind = |cmd: &mut Command, fd: i32, access: MountAccess, place: &str| {
        fds.push(fd);
        cmd.arg(if access == MountAccess::ReadOnly {
            "--ro-bind-fd"
        } else {
            "--bind-fd"
        })
        .arg(fd.to_string())
        .arg(place);
    };
    cmd.env_clear()
        .current_dir("/")
        .stdin(match (&spec.plan, input) {
            (OfflinePlan::Merge(file), _) => file.try_clone().map_err(invalid)?.into(),
            (_, Some(file)) => Stdio::from(file),
            _ => Stdio::null(),
        })
        .arg(kind);
    bind(&mut cmd, root.raw_fd(), MountAccess::ReadOnly, "/");
    cmd.args("--die-with-parent --unshare-pid --unshare-ipc --unshare-uts --hostname yard --chdir /work/shop --clearenv".split_whitespace());
    for (k, v) in nono::nono_environment() {
        cmd.args(["--setenv", k, v]);
    }
    cmd.args([
        "--proc",
        "/proc",
        "--ro-bind",
        "/dev/null",
        "/proc/keys",
        "--ro-bind",
        "/dev/null",
        "/proc/key-users",
        "--dev",
        "/dev",
    ]);
    let size = spec.limits.tmpfs_size_bytes.to_string();
    let tmp = |cmd: &mut Command, path: &str| {
        cmd.args(["--size", &size, "--tmpfs", path]);
    };
    tmp(&mut cmd, "/dev/shm");
    cmd.args(["--remount-ro", "/dev", "--ro-bind", "/usr", "/usr"]);
    for dir in ["/etc", "/home", "/root", "/run", "/tmp", "/var", "/work"] {
        tmp(&mut cmd, dir)
    }
    for name in [
        "passwd",
        "group",
        "nsswitch.conf",
        "ld.so.cache",
        "alternatives",
    ] {
        let file = format!("/etc/{name}");
        cmd.args(["--ro-bind-try", &file, &file]);
    }
    cmd.args(["--remount-ro", "/etc", "--dir", "/run/sandyard"]);
    tmp(&mut cmd, "/run/nono-home");
    tmp(&mut cmd, "/run/nono-state");
    bind(
        &mut cmd,
        profile.raw_fd(),
        MountAccess::ReadOnly,
        "/run/profile.json",
    );
    let program = nono::place_in_yard(binary);
    if program == "/run/nono" {
        bind(&mut cmd, binary.raw_fd(), MountAccess::ReadOnly, program)
    }
    cmd.args(["--remount-ro", "/run", "--dir", "/work/shop"]);
    if let OfflinePlan::Duplicate(_) = spec.plan {
        cmd.args(["--dir", DUPLICATED]);
    }
    cmd.args(["--remount-ro", "/work"]);
    bind(&mut cmd, spec.work_dir.raw_fd(), access, "/work/shop");
    let mut command = spec.command;
    if let OfflinePlan::Duplicate(from) = &spec.plan {
        bind(&mut cmd, from.raw_fd(), MountAccess::ReadOnly, DUPLICATED);
        command = DUPLICATE.map(Into::into).into();
    }
    command.splice(..0, CLOSE.map(Into::into));
    cmd.args(["--", program]).args(nono::build_nono_args(
        Path::new("/run/profile.json"),
        true,
        &command,
    ));
    // SAFETY: only async-signal-safe setsid and fcntl run after fork. All handles stay live through
    // spawn.
    unsafe {
        cmd.pre_exec(move || {
            // A session of its own has no terminal, so nono can ask nobody for more files.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    run_child(cmd, spec.time_limit, check, read)
}

/// So many looks are kept. A command goes from one copy to the next, and a start needs two copies with two
/// parts each.
const KEPT_LOOKS: usize = 8;

thread_local! {
    /// The last places where this thread has found nothing that Git waits for. A process answers one command
    /// in one thread, so each part of a copy is looked at once for each command. An open folder keeps its
    /// number, so no later one can have it. What is no longer here is looked at again.
    static FINE: RefCell<VecDeque<(File, Part)>> = const { RefCell::new(VecDeque::new()) };
}

fn is_fine(copy: &CheckedDir, part: Part) -> bool {
    FINE.with_borrow(|fine| {
        fine.iter().any(|(folder, seen)| {
            let same = |info: fs::Metadata| (info.dev(), info.ino()) == (copy.dev(), copy.ino());
            *seen == part && folder.metadata().is_ok_and(same)
        })
    })
}

/// Notes that nothing in this part of the copy holds Git up.
pub(crate) fn nothing_waits(copy: &CheckedDir, part: Part) -> SandyardResult<()> {
    if is_fine(copy, part) {
        return Ok(());
    }
    let copy = File::from(copy.as_fd().try_clone_to_owned().map_err(invalid)?);
    FINE.with_borrow_mut(|fine| {
        fine.truncate(KEPT_LOOKS - 1);
        fine.push_front((copy, part));
    });
    Ok(())
}

/// Refuses a copy with a pipe or the like at a place in this part that Git opens, because Git would wait
/// there until the time limit. What becomes a pipe later, or lies behind a link, can still hold Git up
/// until then.
pub(crate) fn nothing_keeps_git_waiting(
    copy: &CheckedDir,
    part: Part,
    until: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<()> {
    if is_fine(copy, part) {
        return Ok(());
    }
    let opened = File::from(copy.as_fd().try_clone_to_owned().map_err(invalid)?);
    match crate::work::keeps_git_waiting(&opened, part, &seldom(until))? {
        Some(wait) => Err(waits(copy.path(), &wait)),
        None => nothing_waits(copy, part),
    }
}

/// The refusal of a copy with such a place.
pub(crate) fn waits(copy: &Path, (path, what): &Wait) -> Refusal {
    let place = crate::escape::shell_name(copy.join(path).as_os_str().as_bytes());
    let path = crate::report::quoted_name(path.as_os_str().as_bytes(), 300);
    invalid(format!(
        "In the agent's copy, {path} is {what} and no file, and Git could not go on there."
    ))
    .with_hint(if *what == crate::work::A_SOCKET {
        // Where a yard can use sockets, this happens without any bad will.
        format!(
            "A program that was killed can leave its socket behind, and a socket holds no data. \
             Look at {place} in the agent's copy and check that it is still {what}. Remove it when \
             the yard does not run, and then try again."
        )
    } else {
        format!(
            "No Git makes such an entry. Look at {place} in the agent's copy and check that it is \
             still {what} before removing it."
        )
    })
}

/// True when a debug test asked the duplicate to hang in the way a leftover bubblewrap child can.
#[cfg(debug_assertions)]
fn hang_copy() -> bool {
    env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|home| fs::read_to_string(home.join("fail")).ok())
        .is_some_and(|fail| fail.trim() == "hang copy")
}

/// Starts a helper whose child ignores `SIGTERM` and keeps the pipes of its output. A stop that
/// ends only the helper itself then waits until systemd kills the yard.
#[cfg(debug_assertions)]
fn hang_instead_of_the_copy(
    spec: OfflineYardSpec,
    check: impl Fn() -> SandyardResult<()>,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args([
        "-c",
        "trap '' TERM; /bin/sh -c 'trap \"\" TERM; while :; do /bin/sleep 60; done' & wait",
    ])
    .env_clear()
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .process_group(0);
    if let Some(home) = env::var_os("HOME") {
        let _ = fs::write(PathBuf::from(home).join("hanging"), "");
    }
    run_child(cmd, spec.time_limit, check, read)
}

/// Reads the output of `child` until it ends, or until the start that needs it must stop.
fn run_child(
    mut cmd: Command,
    time_limit: Duration,
    check: impl Fn() -> SandyardResult<()>,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    let mut child = cmd.spawn().map_err(invalid)?;
    let time_until = limit(Instant::now() + time_limit, time_limit);
    let until = || {
        time_until()?;
        check()
    };
    let stderr = child.stderr.take().unwrap();
    // Without it, the wait below only takes up to 10 milliseconds longer.
    let ended = crate::safe_git::end_of(&child).ok();
    let mut stopped = None;
    let mut stdout = Watched {
        pipe: child.stdout.take().unwrap(),
        until: &until,
        stopped: &mut stopped,
    };
    let (out, err) = std::thread::scope(|scope| {
        let errors = scope.spawn(|| bounded(stderr, 65536));
        let mut result = read(&mut stdout);
        drop(stdout);
        // Something in the yard can close its output and go on.
        while result.is_ok() && child.try_wait().is_ok_and(|status| status.is_none()) {
            let mut end = [terminal::watch(ended.as_ref(), libc::POLLIN)];
            if let Err(reason) = terminal::wait(&mut end, Some(LOOK), None).and_then(|()| until()) {
                result = Err(reason);
            }
        }
        if result.is_err() {
            // The helper and everything it started, including a child that still holds the pipes.
            let _ = crate::supervisor::end_group(&mut child);
        }
        (result, errors.join().expect("stderr reader"))
    });
    let status = match child.try_wait().map_err(invalid)? {
        Some(status) => status,
        None => child.wait().map_err(invalid)?,
    };
    if let Some(reason) = stopped {
        return Err(reason);
    }
    // First, because a command that was stopped for too much output also fails.
    let stdout = out?;
    Ok(SafeGitOutput {
        status_code: status
            .code()
            .ok_or_else(|| invalid("Offline yard terminated by signal."))?,
        stdout,
        stderr: err?,
    })
}

const MESSAGE: u64 = 65536;
/// A task request can carry up to [`MAX_TASK_TIPS`] commit hashes.
const REQUEST: u64 = 1 << 20;
/// The text of a report can name many files with long paths.
const REPLY: u64 = 4 << 20;
/// The hidden word for [`role`]. It is also how a start recognizes the process.
pub(crate) const ROLE: &str = "internal-offline";
const LIMITS: YardLimits = YardLimits {
    memory_bytes: 2 << 30,
    guaranteed_memory_bytes: None,
    max_processes: 64,
    cpu_quota_percent: 100,
    runtime_limit_secs: 900,
    tmpfs_size_bytes: 8 << 20,
};

/// What the service does with the yard. The caller chooses it by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
enum Job {
    /// Hands over the commits of one copy for a review.
    #[default]
    Handover,
    /// The same for the short report after a run. It records nothing.
    Report,
    /// Only the facts about it for `sandyard result`. It records nothing either.
    Result,
    /// The same once more in one command, because something has changed meanwhile. It has the rest of the time,
    /// and does not wait for a yard that somebody holds.
    ResultAgain { seconds: u64 },
    /// Read a stopped copy once, without finishing an exchange or preparing a review.
    Waiting {
        caller: u32,
        serial: u64,
        seconds: u64,
    },
    /// Only the facts about one task run for `sandyard task`, counted from its start commit.
    TaskFacts,
    /// Only counts what every copy of the yard holds, for `sandyard delete`.
    Look { seconds: u64 },
    /// Duplicates one copy of the yard into a new checkpoint folder.
    Checkpoint,
    /// Duplicates a checkpoint of one copy into a fresh folder and swaps it in: the one with this
    /// number, or the newest.
    Undo { asked: Option<u64> },
    /// Makes the duplicate and the package folders for a test, see [`crate::test::copy`].
    TestCopy,
    /// Removes the yard of a run that has ended, unless something in it speaks against it.
    AfterRun,
    /// Finds every reason to keep a stopped yard, and repairs, writes and removes nothing in it.
    Inspect,
    /// The same, and compares the result with a review token from an earlier list.
    Recheck,
    /// The same, and removes the yard if it is still as the review token says.
    Confirm,
}

impl Job {
    fn limits(self) -> YardLimits {
        match self {
            Self::Handover
            | Self::Result
            | Self::TaskFacts
            | Self::Checkpoint
            | Self::Undo { .. }
            | Self::TestCopy => LIMITS,
            Self::Report => Self::Look { seconds: 120 }.limits(),
            Self::Waiting { seconds, .. } => Self::Look {
                seconds: seconds.clamp(1, 4),
            }
            .limits(),
            // The owner waits for the end of the command. Without an answer the yard stays.
            Self::AfterRun | Self::Inspect | Self::Recheck | Self::Confirm => {
                Self::Look { seconds: 300 }.limits()
            }
            Self::Look { seconds } | Self::ResultAgain { seconds } => YardLimits {
                runtime_limit_secs: seconds,
                ..LIMITS
            },
        }
    }

    /// The numbers of the places that it may take, in the order in which it tries them. The deletion
    /// after a run and the looks of `prune` can take minutes in a big yard and never take the first
    /// place. So they do not hold up the report at the end of every other run.
    fn places(self, slots: usize) -> RangeInclusive<usize> {
        match self {
            Self::AfterRun | Self::Inspect | Self::Recheck | Self::Confirm => {
                slots.clamp(1, 2)..=slots
            }
            Self::Handover
            | Self::Report
            | Self::Result
            | Self::ResultAgain { .. }
            | Self::Waiting { .. }
            | Self::TaskFacts
            | Self::Look { .. }
            | Self::Checkpoint
            | Self::Undo { .. }
            | Self::TestCopy => 1..=slots,
        }
    }

    /// Takes the yard in the way that this job needs.
    fn lock(
        self,
        paths: &SandyardPaths,
        project: &ProjectIdentity,
        yard: &YardId,
    ) -> SandyardResult<(YardLayout, crate::yards::YardLock)> {
        match self {
            Self::Waiting { .. } => crate::yards::try_lock_yard_as_it_is(paths, project, yard),
            // Repairs nothing, and finishes nothing that another command has begun.
            Self::Inspect | Self::Recheck | Self::Confirm => {
                crate::yards::lock_yard_as_it_is(paths, project, yard)
            }
            Self::ResultAgain { .. } => crate::yards::try_lock_existing_yard(paths, project, yard),
            _ => crate::yards::lock_existing_yard(paths, project, None, Some(yard)),
        }
    }

    /// The look for `sandyard result`, which has `spent` this time on earlier ones. All of them together have
    /// the time of one.
    fn result(spent: Option<Duration>) -> SandyardResult<Self> {
        let Some(spent) = spent else {
            return Ok(Self::Result);
        };
        match LIMITS.runtime_limit_secs.saturating_sub(spent.as_secs()) {
            0 => Err(Refusal::with_code(
                RefusalKind::HandoverInvalid,
                OUT_OF_TIME,
                "There is no time left for another look at the yard.",
            )),
            seconds => Ok(Self::ResultAgain { seconds }),
        }
    }
}

/// Maximum number of distinct commit tips recorded in [`TaskStartTips`] and inspected at task end.
pub(crate) const MAX_TASK_TIPS: usize = 8192;

/// Maximum bytes read from `for-each-ref` or `log -g` when collecting copy tips.
pub(crate) const MAX_TASK_REFS_BYTES: u64 = 2 << 20;

/// Format passed to `git for-each-ref` to collect every commit-bearing ref in the copy and detect
/// whether `refs/stash` exists (marked with a trailing ` S`) without emitting long ref names.
pub(crate) const ALL_REFS_FORMAT: &str = "%(objecttype) %(objectname) %(*objecttype) %(*objectname)%(if:equals=refs/stash)%(refname)%(then) S%(end)";

/// Parses output of `git for-each-ref --format=ALL_REFS_FORMAT`, peeling tag objects to commits
/// and skipping refs that point to blobs or trees. Returns `(commit_oids, has_stash)` or `None`
/// if any line is malformed.
pub(crate) fn parse_all_ref_tips(output: &[u8]) -> Option<(Vec<String>, bool)> {
    let text = std::str::from_utf8(output).ok()?;
    let mut oids = Vec::new();
    let mut has_stash = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line = match trimmed.strip_suffix(" S") {
            Some(rest) => {
                has_stash = true;
                rest
            }
            None => trimmed,
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["commit", oid] => {
                let oid = oid.to_ascii_lowercase();
                if !TaskStartTips::is_hex_commit(&oid) {
                    return None;
                }
                oids.push(oid);
            }
            ["tag", _, "commit", peeled] => {
                let peeled = peeled.to_ascii_lowercase();
                if !TaskStartTips::is_hex_commit(&peeled) {
                    return None;
                }
                oids.push(peeled);
            }
            ["blob", _] | ["tree", _] | ["tag", _, "blob", _] | ["tag", _, "tree", _] => {}
            _ => return None,
        }
    }
    Some((oids, has_stash))
}

/// Parses output of `git worktree list --porcelain -z`, collecting every non-unborn worktree
/// `HEAD` commit OID. Returns `None` if any `HEAD ` record carries a malformed commit ID.
pub(crate) fn parse_worktree_heads(output: &[u8]) -> Option<Vec<String>> {
    let mut oids = Vec::new();
    for record in output.split(|&b| b == 0) {
        let Some(rest) = record.strip_prefix(b"HEAD ") else {
            continue;
        };
        let oid = std::str::from_utf8(rest).ok()?.trim().to_ascii_lowercase();
        if !TaskStartTips::is_hex_commit(&oid) {
            return None;
        }
        // Unborn worktrees (`git worktree add --orphan`) report an all-zero HEAD.
        if oid.bytes().all(|b| b == b'0') {
            continue;
        }
        oids.push(oid);
    }
    Some(oids)
}

/// Copy tips recorded by the supervisor under lock before a task's command begins:
/// `head` is `HEAD^{commit}`, and `tips` holds `head` together with every commit-bearing ref of
/// the copy (branches, tags, stashes and their reflog, remote refs, `refs/sandyard`, etc.) and
/// the `HEAD` of every worktree of the copy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct TaskStartTips {
    pub(crate) head: String,
    pub(crate) tips: Vec<String>,
}

impl TaskStartTips {
    pub(crate) fn is_hex_commit(id: &str) -> bool {
        matches!(id.len(), 40 | 64) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    pub(crate) fn encode(&self) -> String {
        let mut out = String::from(self.head.as_str());
        for tip in &self.tips {
            if tip != &self.head {
                out.push('\n');
                out.push_str(tip);
            }
        }
        out
    }

    pub(crate) fn parse(payload: &str) -> Option<Self> {
        let mut lines = payload.lines();
        let head = lines.next()?.trim().to_ascii_lowercase();
        if !Self::is_hex_commit(&head) {
            return None;
        }
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(head.clone());
        let mut tips = vec![head.clone()];
        for raw in lines {
            let tip = raw.trim().to_ascii_lowercase();
            if !Self::is_hex_commit(&tip) {
                return None;
            }
            if seen.insert(tip.clone()) {
                if tips.len() >= MAX_TASK_TIPS {
                    return None;
                }
                tips.push(tip);
            }
        }
        Some(Self { head, tips })
    }
}

/// Parameters for [`Job::TaskFacts`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct TaskQuery {
    pub(crate) run_id: RunId,
    pub(crate) start_tips: Option<TaskStartTips>,
    pub(crate) start_facts: Option<crate::siblings::Facts>,
    pub(crate) stop_facts: Option<crate::siblings::Facts>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Request {
    #[serde(default)]
    job: Job,
    paths: SandyardPaths,
    yard: YardId,
    project: PathBuf,
    nono: PathBuf,
    /// For the commands in a refusal.
    #[serde(default)]
    place: printed::Place,
    /// Only for [`Job::AfterRun`].
    after: Option<AfterRun>,
    /// Only for [`Job::Recheck`] and [`Job::Confirm`], and read again here.
    #[serde(default)]
    token: Option<String>,
    /// Only for [`Job::TaskFacts`].
    #[serde(default)]
    task: Option<TaskQuery>,
    /// Only for [`Job::TestCopy`]: the empty folder for it.
    #[serde(default)]
    folder: Option<PathBuf>,
    /// Only for [`Job::TestCopy`]: what comes from the owner's commit, see [`crate::test::from_base`].
    #[serde(default)]
    from_base: Vec<Vec<u8>>,
}

/// What only some jobs need to know, see [`Request`].
#[derive(Default)]
struct More {
    after: Option<AfterRun>,
    token: Option<String>,
    task: Option<TaskQuery>,
    folder: Option<PathBuf>,
    from_base: Vec<Vec<u8>>,
}

/// Whether this value, as the answer of a job, fits into a reply, with room for the words around it.
pub(crate) fn fits_a_reply(value: &impl serde::Serialize) -> bool {
    encode(value, REPLY - 1024).is_ok()
}

fn encode(value: &impl serde::Serialize, limit: u64) -> SandyardResult<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(invalid)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(format!("Offline message exceeds {limit} bytes.")));
    }
    Ok(bytes)
}

/// What the service writes back: the value of its job, or its refusal. [`read_reply`] reads it.
/// The caller gives systemd its own executable path. An update can replace the file
/// before the service starts, so allow missing and extra fields in replies.
fn reply(answer: &SandyardResult<serde_json::Value>) -> SandyardResult<Vec<u8>> {
    encode(answer, REPLY)
}

/// The value or the refusal that [`reply`] has written. The outer error means that no whole answer is
/// there, see [`whole_answer`].
fn read_reply<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> SandyardResult<SandyardResult<T>> {
    serde_json::from_slice(bytes).map_err(invalid)
}

/// Called only by the hidden role. Reconstruct the layout and reread metadata under the lock.
///
/// The caller keeps the input open after the one line of the request. Its end means that the caller
/// is gone, however it ended. Then this process ends at once, which frees the yard, and systemd ends
/// Git and everything else in the service. The next handover or deletion removes an unfinished one.
pub fn role() -> SandyardResult<()> {
    let work = || {
        let mut line = vec![];
        (io::stdin()
            .lock()
            .take(REQUEST + 1)
            .read_until(b'\n', &mut line))
        .map_err(invalid)?;
        std::thread::spawn(|| {
            let _ = io::copy(&mut io::stdin(), &mut io::sink());
            std::process::exit(1);
        });
        let request: Request = serde_json::from_slice(&line).map_err(invalid)?;
        printed::set(request.place);
        let limits = request.job.limits();
        service::verify_active_cgroup_limits(&limits)?;
        verify_offline_cpu_weight()?;
        // It lives as long as this service, and a wrong file ends the service here.
        let nono = nono::KeptNono::at(&request.nono);
        nono.for_a_wall()?;
        let project = match request.job {
            Job::Handover
            | Job::Report
            | Job::Result
            | Job::ResultAgain { .. }
            | Job::Waiting { .. }
            | Job::TaskFacts
            | Job::TestCopy => {
                crate::yards::identify_project_to_use(&request.paths, &request.project)?
            }
            Job::Checkpoint | Job::Undo { .. } => crate::yards::identify_project(&request.project)?,
            Job::Look { .. } | Job::AfterRun | Job::Inspect | Job::Recheck | Job::Confirm => {
                crate::yards::identify_project_of(
                    &request.paths,
                    &request.project,
                    Some(&request.yard),
                )?
            }
        };
        let (layout, lock) = (request.job).lock(&request.paths, &project, &request.yard)?;
        match request.job {
            Job::Inspect => serde_json::to_value(inspect_held(
                &request.paths,
                &project,
                &layout,
                &lock,
                &limits,
                &nono,
            )),
            Job::Recheck => {
                let token = request.token.as_deref();
                let token: ReviewToken = token.ok_or_else(|| invalid("No token."))?.parse()?;
                serde_json::to_value(recheck_held(
                    &request.paths,
                    &project,
                    &layout,
                    &lock,
                    &limits,
                    &nono,
                    &token,
                ))
            }
            Job::Confirm => {
                let token = request.token.as_deref();
                let token: ReviewToken = token.ok_or_else(|| invalid("No token."))?.parse()?;
                serde_json::to_value(remove_reviewed(
                    &request.paths,
                    &project,
                    &layout,
                    lock,
                    &limits,
                    &nono,
                    &token,
                ))
            }
            Job::Handover => serde_json::to_value(crate::handover::handover_outcome_locked(
                &layout, &lock, &limits, &nono,
            )?),
            Job::Report => serde_json::to_value(crate::report::after_a_run_locked(
                &layout, &lock, &limits, &nono,
            )?),
            Job::Result | Job::ResultAgain { .. } => {
                serde_json::to_value(crate::result::facts_locked(
                    &request.paths,
                    &project,
                    &layout,
                    &lock,
                    &limits,
                    &nono,
                )?)
            }
            Job::Waiting { caller, serial, .. } => {
                let stage = waiting_stage(&request.paths, caller, serial);
                let _using_stage = hold_stage(&stage)?;
                #[cfg(debug_assertions)]
                if let Some(step) = crate::ls::WAITING_STEP.get() {
                    step("locked");
                }
                serde_json::to_value(crate::handover::waiting_locked(
                    &layout, &lock, &limits, &nono, &stage,
                )?)
            }
            Job::TaskFacts => {
                let query = request
                    .task
                    .as_ref()
                    .ok_or_else(|| invalid("A task look without a run."))?;
                serde_json::to_value(crate::task::report::facts_locked(
                    &layout, &lock, &limits, &nono, query,
                )?)
            }
            Job::Look { .. } => {
                serde_json::to_value(crate::delete::look_locked(&layout, &lock, &limits, &nono)?)
            }
            Job::AfterRun => {
                let after = request.after.as_ref();
                let after = after.ok_or_else(|| invalid("A question about no run."))?;
                serde_json::to_value(remove_after_its_run(
                    &request.paths,
                    &project,
                    &layout,
                    lock,
                    after,
                    &limits,
                    &nono,
                ))
            }
            Job::Checkpoint => serde_json::to_value(crate::checkpoint::checkpoint_locked(
                &request.paths,
                &project,
                &layout,
                &lock,
                &limits,
                &nono,
            )?),
            Job::Undo { asked } => serde_json::to_value(crate::checkpoint::undo_locked(
                &request.paths,
                &project,
                &layout,
                &lock,
                &limits,
                &nono,
                asked,
            )?),
            Job::TestCopy => {
                let folder = request.folder.as_ref();
                let folder = folder.ok_or_else(|| invalid("No folder for the test."))?;
                let yard = (&request.paths, &project, &layout, &lock);
                serde_json::to_value(crate::test::copy::make_locked(
                    yard,
                    &limits,
                    &nono,
                    folder,
                    &request.from_base,
                )?)
            }
        }
        .map_err(invalid)
    };
    io::stdout().write_all(&reply(&work())?).map_err(invalid)
}

/// The commits for `diff`. The first Ctrl-C waits for the service to end and for the cleanup
/// attempt. A second one ends the command at once. Afterwards Ctrl-C is as before.
pub(crate) fn start(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<HandoverSummary> {
    match start_outcome(paths, yard, project)? {
        crate::handover::HandoverOutcome::Ready(summary) => Ok(summary),
        crate::handover::HandoverOutcome::BranchMoved { refusal, .. } => Err(refusal),
    }
}

/// Like [`start`], returning [`crate::handover::HandoverOutcome`] so `diff` receives the exact
/// copy identity and facts seen under the service lock on a `branch-moved` refusal.
pub(crate) fn start_outcome(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<crate::handover::HandoverOutcome> {
    let late = terminal::LateEnd::hold();
    let answer = in_a_thread(Job::Handover, paths, yard, project);
    let (answer, _) = stop_when(&answer, || terminal::asked_to_end().is_err());
    drop(late);
    terminal::end_if_asked();
    answer.unwrap_or_else(no_answer)
}

/// Makes the duplicate and the package folders for a test in this folder, which is private and empty.
/// After an error the folder is empty again. Ctrl-C waits for that as for the cleanup of `diff`.
///
/// The yard is free again afterwards. So whoever starts the test takes the lock back, and compares the
/// commit and [`crate::test::copy::TestCopy::facts`].
pub fn test_copy(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    folder: &Path,
) -> SandyardResult<crate::test::copy::TestCopy> {
    test_copy_from_base(paths, yard, project, folder, &[])
}

/// The same, with these files and folders from the owner's base commit. The names are those of
/// [`crate::test::from_base::names`].
pub fn test_copy_from_base(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    folder: &Path,
    from_base: &[Vec<u8>],
) -> SandyardResult<crate::test::copy::TestCopy> {
    // What is in it already is not from this call, and stays.
    crate::test::copy::check_new(folder)?;
    let late = terminal::LateEnd::hold();
    let more = More {
        folder: Some(folder.into()),
        from_base: from_base.into(),
        ..More::default()
    };
    let answer = in_a_thread_with::<crate::test::copy::CopyWithWorth>(
        Job::TestCopy,
        paths,
        yard,
        project,
        more,
    );
    let (answer, _) = stop_when(&answer, || terminal::asked_to_end().is_err());
    let mut answer = answer.unwrap_or_else(no_answer);
    if let Err(asked) = terminal::asked_to_end() {
        // Also when the service was faster: nobody will use what it has made.
        answer = Err(asked);
    }
    if let Err(refusal) = &mut answer {
        // A service that was stopped could not do it, and one that has done it has left nothing.
        crate::test::copy::remove_unfinished(folder, refusal);
    }
    drop(late);
    terminal::end_if_asked();
    answer.map(|both| both.copy)
}

/// Like [`test_copy`], for `sandyard test`: runs under an active [`terminal::StopLine`] (never
/// re-raising signals) and returns both [`crate::test::copy::TestCopy`] and its bounded
/// [`crate::test::worth::Worth`].
pub(crate) fn test_copy_with_worth(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    folder: &Path,
    from_base: &[Vec<u8>],
) -> SandyardResult<(crate::test::copy::TestCopy, crate::test::worth::Worth)> {
    crate::test::copy::check_new(folder)?;
    let more = More {
        folder: Some(folder.into()),
        from_base: from_base.into(),
        ..More::default()
    };
    let answer = in_a_thread_with::<crate::test::copy::CopyWithWorth>(
        Job::TestCopy,
        paths,
        yard,
        project,
        more,
    );
    let (answer, _) = stop_when(&answer, || {
        terminal::StopLine::was_asked() || terminal::asked_to_end().is_err()
    });
    let mut answer = answer.unwrap_or_else(no_answer);
    if terminal::StopLine::was_asked() || terminal::asked_to_end().is_err() {
        answer = Err(Refusal::with_code(
            RefusalKind::InternalError,
            "stopped",
            "The test was stopped before it started.",
        ));
    }
    if let Err(refusal) = &mut answer {
        crate::test::copy::remove_unfinished(folder, refusal);
    }
    answer.map(|both| (both.copy, crate::test::worth::Worth::from_wire(both.worth)))
}

/// Asks while the caller looks for a Ctrl-C.
fn in_a_thread<T: serde::de::DeserializeOwned + Send + 'static>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> Receiver<SandyardResult<T>> {
    in_a_thread_with(job, paths, yard, project, More::default())
}

fn in_a_thread_with<T: serde::de::DeserializeOwned + Send + 'static>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    more: More,
) -> Receiver<SandyardResult<T>> {
    let (send, answer) = std::sync::mpsc::channel();
    let (paths, yard, project) = (paths.clone(), yard.clone(), project.to_owned());
    let place = printed::place();
    std::thread::spawn(move || {
        printed::set(place);
        let _ = send.send(call_about(job, &paths, &yard, &project, more));
    });
    answer
}

fn no_answer<T>() -> SandyardResult<T> {
    Err(invalid("The offline yard gave no result."))
}

/// The text for [`crate::report::after_a_run`].
pub(crate) fn report(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<String> {
    call(Job::Report, paths, yard, project)
}

/// The facts for [`crate::result`]. Ctrl-C waits for cleanup as for `diff`. `spent` is the time of the command
/// up to here, when this is not its first look.
pub(crate) fn result(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    spent: Option<Duration>,
) -> SandyardResult<crate::result::LookedResult> {
    let job = Job::result(spent)?;
    // Like diff, restore the caller's signal handling before comparing yards.
    let late = terminal::LateEnd::hold();
    let answer = in_a_thread(job, paths, yard, project);
    let (answer, _) = stop_when(&answer, || terminal::asked_to_end().is_err());
    drop(late);
    terminal::end_if_asked();
    answer.unwrap_or_else(no_answer)
}

fn waiting_stage(paths: &SandyardPaths, caller: u32, serial: u64) -> PathBuf {
    paths
        .reviews_dir
        .join(format!(".waiting-{caller}-{serial}"))
}

// Each process holds its own shared lock. A process number alone cannot
// identify the caller after a kill, let alone after the next boot.
fn hold_stage(path: &Path) -> SandyardResult<File> {
    let dir = folders::anchor(path)?;
    folders::private(&dir)?;
    let lock = File::open(folders::pinned(&dir)).map_err(folders::error)?;
    lock.try_lock_shared()
        .map_err(|e| folders::error(e.into()))?;
    if folders::inode(&lock)? != folders::inode(&folders::anchor(path)?)? {
        return Err(invalid("The folder for the look changed."));
    }
    Ok(lock)
}

/// A killed list cannot remove its scratch folder. Only reap exact private
/// stage names, and only after the service and all its children are gone.
/// If systemd cannot answer, leave them for another command.
pub(crate) fn cleanup_waiting(paths: &SandyardPaths) -> SandyardResult<()> {
    let Some(root) = folders::optional_anchor(&paths.reviews_dir)? else {
        return Ok(());
    };
    folders::private(&root)?;
    let mut abandoned = Vec::new();
    for name in crate::yards::names(&root)? {
        let Some(pair) = name.strip_prefix(".waiting-") else {
            continue;
        };
        let Some((pid, serial)) = pair.split_once('-') else {
            continue;
        };
        let (Ok(pid), Ok(serial)) = (pid.parse::<u32>(), serial.parse::<u64>()) else {
            continue;
        };
        if pid == 0 || pair != format!("{pid}-{serial}") {
            continue;
        }
        if let Ok(dir) = folders::child(&root, Path::new(&name))
            && folders::private(&dir).is_ok()
            && let Ok(lock) = File::open(folders::pinned(&dir))
            && lock.try_lock().is_ok()
        {
            abandoned.push((format!("sandyard-offline-{pair}.service"), name, lock));
        }
    }
    if abandoned.is_empty() {
        return Ok(());
    }
    // A dying service can still have Git children after it releases its lock.
    let units = service::manager(
        "/usr/bin/systemctl",
        &[
            "show",
            "--all",
            "--property=Id",
            "--value",
            "sandyard-offline-*.service",
        ],
    )?;
    for (unit, name, lock) in abandoned {
        let name = Path::new(&name);
        if !units.lines().any(|line| line == unit)
            && let Ok(dir) = folders::child(&root, name)
            && folders::inode(&dir)? == folders::inode(&lock)?
        {
            folders::remove_child(&root, name)?;
        }
    }
    Ok(())
}

/// Only the service holds the lock. A start recognises its internal-offline role throughout.
/// The caller waits for the whole unit, including its Git children, before removing its own
/// scratch folder. Even a hard service timeout needs no second yard lock for cleanup.
pub(crate) fn waiting(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    deadline: Instant,
) -> SandyardResult<crate::siblings::Note> {
    use std::os::unix::fs::DirBuilderExt;
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let caller = std::process::id();
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
    let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
    if seconds == 0 {
        return Err(Refusal::with_code(
            RefusalKind::GitFailed,
            OUT_OF_TIME,
            "Time is up.",
        ));
    }
    let stage = waiting_stage(paths, caller, serial);
    folders::ensure_private_dir(&paths.reviews_dir)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage)
        .map_err(folders::error)?;
    let _using_stage = hold_stage(&stage)?;
    let job = Job::Waiting {
        caller,
        serial,
        seconds,
    };
    let answer = call(job, paths, yard, project);
    folders::remove_dir_no_follow(&stage)?;
    answer
}

/// The work facts for [`crate::task::report`], counted from `query.start_commit` for `query.run_id`.
/// It says on stderr only the fixed sentences of a wait. The task holds its [`terminal::StopLine`]
/// until its report is out. `asked_by_the_end` is how many requests to stop had come when the run
/// gave back control; a later one ends this look, see [`task_answer`].
pub(crate) fn task_facts(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    query: TaskQuery,
    asked_by_the_end: u64,
) -> SandyardResult<crate::task::report::TaskWorkFacts> {
    let more = More {
        task: Some(query),
        ..More::default()
    };
    // Before the look begins, so that none of its moments goes unheard.
    ASKED_BY_THE_END.store(asked_by_the_end, Ordering::SeqCst);
    let answer = in_a_thread_with(Job::TaskFacts, paths, yard, project, more);
    task_answer(&answer, asked_by_the_end)
}

/// How many requests to stop had come when the run of a task gave back control.
static ASKED_BY_THE_END: AtomicU64 = AtomicU64::new(0);

/// The answer of the look after a task. A request to stop that came before `asked_by_the_end`, as
/// the Ctrl-C that stopped the run, ends nothing more. Every later one ends the look at once, also
/// one that came before this wait began, and then there is no answer.
fn task_answer<T>(
    answer: &Receiver<SandyardResult<T>>,
    asked_by_the_end: u64,
) -> SandyardResult<T> {
    ASKED_BY_THE_END.store(asked_by_the_end, Ordering::SeqCst);
    let asked_again = || {
        terminal::StopLine::times_asked() > ASKED_BY_THE_END.load(Ordering::SeqCst)
            || terminal::asked_to_end().is_err()
    };
    let (answer, stopped) = stop_when(answer, asked_again);
    match stopped {
        true => Err(invalid("The look at the work was stopped.")),
        false => answer.unwrap_or_else(no_answer),
    }
}

/// Looks into every copy of the yard, and ends after this time. Nothing is changed.
pub(crate) fn look(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    seconds: u64,
) -> SandyardResult<Vec<crate::delete::Seen>> {
    call(Job::Look { seconds }, paths, yard, project)
}

/// Duplicates one copy of the yard into a new checkpoint folder inside the offline service. The first
/// Ctrl-C waits for the service to end and for the cleanup, as for `diff`, and a second one ends the
/// command at once. After a whole answer the caller says what is done, and only then ends the command
/// with [`terminal::end_if_asked`].
pub(crate) fn checkpoint(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<String> {
    to_the_end(
        crate::checkpoint::Action::Checkpoint,
        yard,
        &mut io::stderr(),
        || in_a_thread(Job::Checkpoint, paths, yard, project),
    )
}

/// Duplicates a checkpoint of one copy into a fresh folder and swaps it in: the one with this number, or
/// the newest. Ctrl-C as for [`checkpoint`].
pub(crate) fn undo(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    asked: Option<u64>,
) -> SandyardResult<crate::checkpoint::Undone> {
    to_the_end(
        crate::checkpoint::Action::Undo,
        yard,
        &mut io::stderr(),
        || in_a_thread(Job::Undo { asked }, paths, yard, project),
    )
}

/// Waits for the answer while Ctrl-C, `SIGTERM` and `SIGHUP` only ask the service to end. When it was asked
/// to end and the answer is not whole, the owner reads that nobody can confirm what it has done, and the
/// command ends.
fn to_the_end<T>(
    action: crate::checkpoint::Action,
    yard: &YardId,
    err_out: &mut impl Write,
    ask: impl FnOnce() -> Receiver<SandyardResult<T>>,
) -> SandyardResult<T> {
    let late = terminal::LateEnd::hold();
    let answer = ask();
    let (answer, _) = stop_when(&answer, || terminal::asked_to_end().is_err());
    drop(late);
    match answer {
        Some(Ok(done)) => Ok(done),
        answer => {
            if terminal::asked_to_end().is_err() {
                // `None`: the wait has ended before the service and its cleanup.
                let said = crate::checkpoint::stopped(action, yard, answer.is_some());
                let _ = writeln!(err_out, "{said}");
                terminal::end_if_asked();
            }
            answer.unwrap_or_else(no_answer)
        }
    }
}

/// Removes the yard of a run that has ended, unless something in it speaks against it. After an error
/// nobody knows whether it is gone.
pub(crate) fn remove_after_run(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    after: AfterRun,
) -> SandyardResult<Retention> {
    let more = More {
        after: Some(after),
        ..More::default()
    };
    call_about(Job::AfterRun, paths, yard, project, more)
}

/// Finds every reason to keep a stopped yard in its own offline service, under the lock of the yard.
/// Nothing in the yard is repaired, written or removed. An error means that nobody knows, and the
/// yard stays.
pub fn inspect(paths: &SandyardPaths, yard: &YardId, project: &Path) -> SandyardResult<Inspection> {
    call(Job::Inspect, paths, yard, project)
}

/// Inspects the yard again in the same way, under its lock, and compares what it finds with a
/// review token from an earlier list. An error means that nobody knows, and the yard stays.
pub(crate) fn recheck(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    token: &ReviewToken,
) -> SandyardResult<Rechecked> {
    let more = More {
        token: Some(token.to_string()),
        ..More::default()
    };
    call_about(Job::Recheck, paths, yard, project, more)
}

/// Removes the yard if it is still exactly what the review token stands for, see
/// [`remove_reviewed`]. After an error nobody knows whether it is gone.
pub(crate) fn confirm(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    token: &ReviewToken,
) -> SandyardResult<Confirmed> {
    let more = More {
        token: Some(token.to_string()),
        ..More::default()
    };
    call_about(Job::Confirm, paths, yard, project, more)
}

/// Set by [`stop_when`] when Ctrl-C arrives while a worker thread is waiting for an offline
/// place, so the worker stops waiting at once instead of starting a service later.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Waits for a thread that asks an offline service something. The caller holds Ctrl-C back, so here it
/// stops the service. This still waits for the end of it: only then is it certain what it has done, and
/// only then are its name and the yard free. Also returns whether there was a Ctrl-C.
pub(crate) fn wait_or_stop<T>(answer: &Receiver<T>) -> (Option<T>, bool) {
    stop_when(answer, terminal::was_interrupted)
}

/// The same for a caller that hears of a Ctrl-C in its own way.
fn stop_when<T>(answer: &Receiver<T>, was_interrupted: fn() -> bool) -> (Option<T>, bool) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            STOPPING.store(false, Ordering::SeqCst);
        }
    }
    let _reset = Reset;
    let mut since: Option<Instant> = None;
    loop {
        let answer = answer.recv_timeout(Duration::from_millis(20));
        // Also when the answer is there: the Ctrl-C can have come first.
        if was_interrupted() {
            since.get_or_insert_with(Instant::now);
            STOPPING.store(true, Ordering::SeqCst);
        }
        match answer {
            Ok(answer) => return (Some(answer), since.is_some()),
            Err(RecvTimeoutError::Disconnected) => return (None, since.is_some()),
            Err(RecvTimeoutError::Timeout) => (),
        }
        if let Some(since) = since {
            if since.elapsed() > STOP_TIME {
                return (None, true);
            }
            // Again and again, because the service may just be starting.
            let _ = service::manager("/usr/bin/systemctl", &["stop", &unit()]);
        }
    }
}

fn handover_stage(paths: &SandyardPaths, yard: &YardId) -> PathBuf {
    paths.reviews_dir.join(format!(".handover-{yard}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct StageStamp {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
}

fn stage_stamp(path: &Path) -> Option<StageStamp> {
    let info = fs::symlink_metadata(path).ok()?;
    Some(StageStamp {
        dev: info.dev(),
        ino: info.ino(),
        ctime: info.ctime(),
        ctime_nsec: info.ctime_nsec(),
    })
}

/// True when `.handover-<yard>` still exists and was not already that same pre-existing entry
/// before this call started (or when `reviews_dir` cannot be inspected).
fn stage_of_this_call_remains(
    paths: &SandyardPaths,
    yard: &YardId,
    before: Option<StageStamp>,
) -> bool {
    match fs::symlink_metadata(handover_stage(paths, yard)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Ok(info) => {
            let now = StageStamp {
                dev: info.dev(),
                ino: info.ino(),
                ctime: info.ctime(),
                ctime_nsec: info.ctime_nsec(),
            };
            before != Some(now)
        }
        Err(_) => true,
    }
}

/// What the service has written back, or `None` after an error of `systemd-run`. For systemd it is a
/// success when somebody stops a service, for example after Ctrl-C, so only a whole answer shows that
/// the service has come to its end and has cleaned up. Otherwise this does it.
fn whole_answer<T: serde::de::DeserializeOwned>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    before: Option<StageStamp>,
    is_success: bool,
    received: SandyardResult<Vec<u8>>,
) -> Option<SandyardResult<T>> {
    whole_answer_to(
        job,
        paths,
        yard,
        project,
        before,
        is_success,
        received,
        &mut io::stderr(),
    )
}

#[allow(clippy::too_many_arguments)]
fn whole_answer_to<T: serde::de::DeserializeOwned>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    before: Option<StageStamp>,
    is_success: bool,
    received: SandyardResult<Vec<u8>>,
    err_out: &mut impl Write,
) -> Option<SandyardResult<T>> {
    let answer = is_success.then(|| received.and_then(|bytes| read_reply(&bytes)));
    if !matches!(answer, Some(Ok(_))) {
        // The service was stopped in the middle, and what it has written can be large. A look
        // writes next to nothing, and it removes nothing.
        if matches!(
            job,
            Job::Handover | Job::Report | Job::Result | Job::ResultAgain { .. } | Job::TaskFacts
        ) && let Err(e) = crate::yards::identify_project(project)
            .and_then(|project| job.lock(paths, &project, yard))
            .and_then(|(layout, lock)| crate::handover::cleanup_handover(&layout, &lock))
            && job != Job::TaskFacts
            && stage_of_this_call_remains(paths, yard, before)
        {
            let _ = writeln!(
                err_out,
                "Sandyard could not delete the unfinished review: {}",
                e.message
            );
        }
        if matches!(job, Job::Checkpoint | Job::Undo { .. })
            && let Ok(project) = crate::yards::identify_project(project)
            && let Ok((layout, lock)) =
                crate::yards::lock_existing_yard(paths, &project, None, Some(yard))
            && let Err(e) = crate::checkpoint::cleanup_interrupted(&layout, &lock)
        {
            let _ = writeln!(
                err_out,
                "Sandyard could not delete the unfinished checkpoint files: {}",
                e.message
            );
        }
    }
    answer.map(|answer| answer.and_then(|answer| answer))
}

/// What the owner hears when the service takes long.
fn still_at_work(job: Job) -> &'static str {
    match job {
        Job::Handover => {
            "Sandyard is still preparing the commits for review. Ctrl-C ends this \
             command, and nothing is lost."
        }
        Job::Report => {
            "Sandyard is still looking at the work in the yard. Ctrl-C ends only \
             this look, and nothing is lost."
        }
        Job::Result | Job::ResultAgain { .. } | Job::TaskFacts => {
            "Sandyard is still looking at the work in the yard. Ctrl-C ends this \
             command, and nothing is lost."
        }
        Job::Look { .. } | Job::Waiting { .. } => {
            "Sandyard is still looking for work in the yard. Ctrl-C ends this \
             command, and nothing is lost."
        }
        Job::AfterRun => {
            "Sandyard is still looking whether the yard holds work. Ctrl-C ends \
             this look. The yard then stays, unless its deletion has begun."
        }
        Job::Inspect | Job::Recheck => {
            "Sandyard is still looking for work in the yard. Ctrl-C ends this \
             look, and nothing is changed."
        }
        Job::Confirm => {
            "Sandyard is still checking the yard before it removes it. Ctrl-C \
             ends this command. The yard then stays, unless its removal has \
             begun."
        }
        Job::Checkpoint => {
            "Sandyard is still saving the checkpoint. Ctrl-C ends this command, \
             and the copy stays as it is."
        }
        Job::TestCopy => {
            "Sandyard is still making the copy for the test. Ctrl-C ends this command, \
             and the agent's copy stays as it is."
        }
        Job::Undo { .. } => {
            "Sandyard is still restoring the checkpoint. Ctrl-C ends this \
             command, and the copy is either still the old one or already the \
             restored one."
        }
    }
}

/// For the end of a service after Ctrl-C.
const STOP_TIME: Duration = Duration::from_secs(10);
/// At most this many offline services run at once, so ten ending yards do not flood the computer.
/// [`Job::places`] says which of them a job may take.
const SLOTS: usize = 2;
/// After this time waiting for a place, the owner hears one sentence on standard error.
const WAIT_QUIET: Duration = Duration::from_secs(1);
/// The line is a courtesy, not a wall: after two minutes a command proceeds without a place.
pub(crate) const WAIT_MAX: Duration = Duration::from_secs(120);
/// How often a waiting command tries the places again.
const WAIT_POLL: Duration = Duration::from_millis(20);
/// Shown at most once per command on standard error when all offline places are busy.
pub(crate) const WAIT_MESSAGE: &str =
    "Sandyard is waiting for another offline command to finish; Ctrl-C ends this wait.";

/// Total nanoseconds this process spent waiting for an offline place, so callers with their own
/// budgets (such as `prune`'s 10-minute list limit) do not count queue wait against work time.
static WAITED_NANOS: AtomicU64 = AtomicU64::new(0);
/// Ensures [`WAIT_MESSAGE`] is printed at most once per command across repeated offline calls
/// (`prune`, `prune --yes`, `run --rm`).
static TOLD_WAITING: AtomicBool = AtomicBool::new(false);

pub(crate) fn waited() -> Duration {
    waited_from(&WAITED_NANOS)
}

fn waited_from(counter: &AtomicU64) -> Duration {
    Duration::from_nanos(counter.load(Ordering::Relaxed))
}

#[cfg(test)]
pub(crate) fn record_wait_for_test(duration: Duration) {
    record_wait_to(&WAITED_NANOS, duration);
}

fn record_wait_to(counter: &AtomicU64, duration: Duration) {
    let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_add(nanos))
    });
}

fn tell_once_with(flag: &AtomicBool, mut tell: impl FnMut()) {
    if !flag.swap(true, Ordering::SeqCst) {
        tell();
    }
}

fn tell_waiting_once() {
    tell_once_with(&TOLD_WAITING, || {
        // Nobody may hear it any more, and `eprintln!` would panic.
        let _ = writeln!(io::stderr(), "{WAIT_MESSAGE}");
    });
}

/// One of the places for an offline service. The kernel releases its lock as soon as the process
/// drops this value or dies, leaving nothing that someone must delete.
#[derive(Debug)]
struct OfflinePlace {
    file: File,
}

impl Drop for OfflinePlace {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// All offline services of this user share the same places, whatever `XDG_RUNTIME_DIR` says.
fn slots_dir() -> SandyardResult<PathBuf> {
    let uid = fs::metadata("/proc/self").map_err(invalid)?.uid();
    Ok(PathBuf::from(format!("/run/user/{uid}")))
}

fn open_slot(dir: &File, name: &str) -> SandyardResult<File> {
    let path = folders::pinned(dir).join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)
        .map_err(folders::error)?;
    let meta = file.metadata().map_err(folders::error)?;
    folders::owned(&meta)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 {
        return Err(folders::refuse(
            "The offline queue lock file must be a private regular file (0600).",
        ));
    }
    Ok(file)
}

fn stop_waiting() -> SandyardResult<()> {
    terminal::asked_to_end()?;
    if STOPPING.load(Ordering::SeqCst) {
        return Err(invalid("Interrupted while waiting for an offline command."));
    }
    Ok(())
}

/// Takes the first free one of the kernel-locked `places` in `dir_path`. When all are held, waits at
/// most `max_wait` until one is free or `stop` returns an error, calling `tell` once after
/// `quiet`. Returns `Ok(None)` when `max_wait` elapses so a stopped or wedged holder never blocks
/// other commands indefinitely.
#[cfg(test)]
fn acquire_place_in(
    dir_path: &Path,
    slots: usize,
    quiet: Duration,
    max_wait: Duration,
    stop: impl Fn() -> SandyardResult<()>,
    tell: impl FnMut(),
) -> SandyardResult<Option<OfflinePlace>> {
    acquire_place_with(
        dir_path,
        1..=slots,
        quiet,
        max_wait,
        &WAITED_NANOS,
        stop,
        tell,
    )
}

fn acquire_place_with(
    dir_path: &Path,
    places: RangeInclusive<usize>,
    quiet: Duration,
    max_wait: Duration,
    waited_counter: &AtomicU64,
    stop: impl Fn() -> SandyardResult<()>,
    mut tell: impl FnMut(),
) -> SandyardResult<Option<OfflinePlace>> {
    stop()?;
    if places.is_empty() {
        return Ok(None);
    }
    let Some(dir) = folders::optional_anchor(dir_path)? else {
        return Err(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            format!("Cannot open {dir_path:?} for offline commands."),
        )
        .with_hint(
            "The systemd of your user does not run. Log in directly as this user, for example at \
             the desktop or with SSH, and not with `su` or `sudo`.",
        ));
    };
    folders::private(&dir).map_err(folders::at(dir_path))?;
    let names: Vec<String> = places
        .map(|n| format!("sandyard-offline-{n}.lock"))
        .collect();
    let mut files: Vec<File> = names
        .iter()
        .map(|name| open_slot(&dir, name))
        .collect::<SandyardResult<_>>()?;
    let begin = Instant::now();
    let mut waited = false;
    let mut told = false;
    loop {
        stop()?;
        for (index, name) in names.iter().enumerate() {
            match files[index].try_lock() {
                Ok(()) => {
                    // Confirm the locked descriptor is still the live directory entry.
                    let same = folders::child(&dir, Path::new(name))
                        .and_then(|current| Ok((current.metadata()?, files[index].metadata()?)))
                        .is_ok_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino());
                    if same {
                        let place = OfflinePlace {
                            file: files.swap_remove(index),
                        };
                        stop()?;
                        if waited {
                            record_wait_to(waited_counter, begin.elapsed());
                        }
                        return Ok(Some(place));
                    }
                    let _ = files[index].unlock();
                    files[index] = open_slot(&dir, name)?;
                }
                Err(TryLockError::WouldBlock) => (),
                Err(TryLockError::Error(e)) => return Err(folders::error(e)),
            }
        }
        let elapsed = begin.elapsed();
        if elapsed >= max_wait {
            stop()?;
            if waited {
                record_wait_to(waited_counter, elapsed);
            }
            return Ok(None);
        }
        if !told && elapsed >= quiet {
            told = true;
            tell();
        }
        waited = true;
        thread::sleep(WAIT_POLL);
    }
}

/// Queue parameters, overridable only in debug builds for measurements and control tests.
fn queue_settings(paths: &SandyardPaths) -> (usize, Duration, bool) {
    #[cfg(debug_assertions)]
    if let Ok(text) = fs::read_to_string(paths.config_file.with_file_name("test-offline-queue")) {
        let mut slots = SLOTS;
        let mut max_wait = WAIT_MAX;
        for token in text.split_whitespace() {
            if token == "off" {
                slots = 0;
            } else if let Some(ms) = token.strip_prefix("wait=")
                && let Ok(ms) = ms.parse::<u64>()
            {
                max_wait = Duration::from_millis(ms);
            } else if let Ok(n) = token.parse::<usize>()
                && (1..=16).contains(&n)
            {
                slots = n;
            }
        }
        return (
            slots,
            max_wait,
            text.split_whitespace().any(|word| word == "measure"),
        );
    }
    let _ = paths;
    (SLOTS, WAIT_MAX, false)
}

fn verify_offline_cpu_weight() -> SandyardResult<()> {
    let membership = fs::read_to_string("/proc/self/cgroup").map_err(|_| {
        Refusal::new(
            RefusalKind::LimitsNotEnforced,
            "Cannot read service membership.",
        )
    })?;
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| Refusal::new(RefusalKind::LimitsNotEnforced, "Missing unified cgroup."))?;
    check_cpu_weight(&Path::new("/sys/fs/cgroup").join(group))
}

fn check_cpu_weight(dir: &Path) -> SandyardResult<()> {
    let actual = fs::read_to_string(dir.join("cpu.weight")).map_err(|e| {
        let refusal = Refusal::new(
            RefusalKind::LimitsNotEnforced,
            format!("Cannot read cpu.weight in {dir:?}. {e}"),
        );
        if e.kind() == io::ErrorKind::NotFound {
            refusal.with_hint(service::controller_hint("cpu"))
        } else {
            refusal
        }
    })?;
    if actual.trim() != crate::budget::CPU_WEIGHT.to_string() {
        return Err(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            format!(
                "{dir:?} cpu.weight expected {}, found {:?}.",
                crate::budget::CPU_WEIGHT,
                actual.trim()
            ),
        ));
    }
    Ok(())
}

fn unit() -> String {
    // No `@`: for such a name systemd makes a slice of its own, which stays when the service ends.
    format!("sandyard-offline-{}.service", std::process::id())
}

fn systemd_run_command(
    unit_name: &str,
    limits: &YardLimits,
    runtime_dir: &std::ffi::OsStr,
    program: &str,
) -> Command {
    let mut command = Command::new("/usr/bin/systemd-run");
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .args([
            "--user",
            "--wait",
            "--pipe",
            "--collect",
            "--expand-environment=no",
            "--service-type=exec",
            "-p",
            "MemorySwapMax=0",
            "-p",
            "OOMPolicy=kill",
            "-p",
            "KillMode=control-group",
            "-p",
            "TimeoutStopSec=2",
        ])
        .arg(format!("--unit={unit_name}"))
        .arg(format!("--property=MemoryMax={}", limits.memory_bytes))
        .arg(format!("--property=TasksMax={}", limits.max_processes))
        .arg(format!("--property=CPUQuota={}%", limits.cpu_quota_percent))
        .arg(format!(
            "--property=CPUWeight={}",
            crate::budget::CPU_WEIGHT
        ))
        .arg(format!(
            "--property=RuntimeMaxSec={}",
            limits.runtime_limit_secs
        ))
        .args(["--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin"]);
    for key in ["HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"] {
        if let Some(value) = env::var_os(key) {
            let mut pair = std::ffi::OsString::from(format!("{key}="));
            pair.push(value);
            command.arg(pair);
        }
    }
    command.args([program, ROLE]);
    command
}

fn call<T: serde::de::DeserializeOwned>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<T> {
    call_about(job, paths, yard, project, More::default())
}

struct QueueConfig<'a> {
    dir_path: &'a Path,
    places: RangeInclusive<usize>,
    quiet: Duration,
    max_wait: Duration,
    waited: &'a AtomicU64,
}

/// Core lifecycle for an offline call: acquire a place before work starts, run the service, and
/// drop the place before cleanup/finalization can acquire any yard lock. `before` sees every error
/// that comes before `run_service` has an answer of its own.
fn call_about_in<R, T>(
    queue: QueueConfig<'_>,
    stop: impl Fn() -> SandyardResult<()>,
    tell: impl FnMut(),
    run_service: impl FnOnce() -> SandyardResult<R>,
    finish: impl FnOnce(R) -> SandyardResult<T>,
    before: impl Fn(Refusal) -> Refusal,
) -> SandyardResult<T> {
    let remaining = queue.max_wait.saturating_sub(waited_from(queue.waited));
    let place = acquire_place_with(
        queue.dir_path,
        queue.places,
        queue.quiet,
        remaining,
        queue.waited,
        stop,
        tell,
    )
    .map_err(&before)?;
    let ran = run_service().map_err(&before)?;
    // Free the place before `finish` (`whole_answer`) takes a yard lock to clean up an interrupted
    // run.
    drop(place);
    finish(ran)
}

/// How the service ended, its answer, and what it said besides.
type Asked = (
    io::Result<ExitStatus>,
    SandyardResult<Vec<u8>>,
    SandyardResult<Vec<u8>>,
);

/// Gives the service its request and waits for its end. `tell` hears at once when it waits for the disk.
fn ask_service(
    mut command: Command,
    request: &[u8],
    job: Job,
    tell: &mut (dyn FnMut(&str) + Send),
) -> SandyardResult<Asked> {
    if terminal::LateEnd::is_held() || terminal::StopLine::is_held() {
        // The Ctrl-C of the terminal goes to the whole group. It must not end `systemd-run` before the
        // service has ended, because nobody can clean up until then.
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(invalid)?;
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let errors = child.stderr.take().unwrap();
    let (ended, received, log) = std::thread::scope(|scope| {
        // The service ends with this input, so it stays open until `systemd-run` has ended.
        let ended = scope.spawn(|| {
            // A service without its whole request says so in its reply.
            let _ = input.write_all(request);
            let ended = child.wait();
            drop(input);
            ended
        });
        let errors = Heard {
            from: errors,
            line: vec![],
            tell,
        };
        let reader = scope.spawn(|| bounded(errors, MESSAGE));
        let (done, wait) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            if matches!(
                wait.recv_timeout(std::time::Duration::from_secs(10)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                // Nobody may hear it any more, and `eprintln!` would panic.
                let _ = writeln!(io::stderr(), "{}", still_at_work(job));
            }
        });
        let reply = bounded(output, REPLY);
        drop(done);
        (ended.join().unwrap(), reply, reader.join().unwrap())
    });
    Ok((ended, received, log))
}

/// Forward only the exact notices about a slow disk or an import lock that stayed.
/// Other output is only for the case where the service gives no answer.
struct Heard<'a, R> {
    from: R,
    line: Vec<u8>,
    tell: &'a mut (dyn FnMut(&str) + Send),
}

impl<R: Read> Read for Heard<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let got = self.from.read(buffer)?;
        for &byte in &buffer[..got] {
            if byte != b'\n' {
                self.line.push(byte);
                continue;
            }
            let kept_lock = self.line == crate::checkpoint::LOCK_KEPT.as_bytes();
            if kept_lock || crate::land::is_slow(&self.line) {
                (self.tell)(&String::from_utf8_lossy(&self.line));
            }
            self.line.clear();
        }
        Ok(got)
    }
}

fn call_about<T: serde::de::DeserializeOwned>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    more: More,
) -> SandyardResult<T> {
    // The same question as before a run, because an offline yard needs the same helper and rule.
    if let Some(problem) = crate::setup::installation_problem() {
        return Err(problem);
    }
    let runtime_dir = env::var_os("XDG_RUNTIME_DIR").ok_or_else(no_runtime_dir)?;
    let exe = env::current_exe().map_err(invalid)?;
    let program = crate::service::executable(&exe)?;
    let (slots, max_wait, _measure) = queue_settings(paths);
    let (unit, max_wait) = match job {
        Job::Waiting { caller, serial, .. } => (
            format!("sandyard-offline-{caller}-{serial}.service"),
            Duration::ZERO,
        ),
        _ => (unit(), max_wait),
    };
    let slots_folder = slots_dir()?;
    #[cfg(debug_assertions)]
    let queued_at = Instant::now();
    call_about_in(
        QueueConfig {
            dir_path: &slots_folder,
            places: job.places(slots),
            quiet: WAIT_QUIET,
            max_wait,
            waited: &WAITED_NANOS,
        },
        stop_waiting,
        tell_waiting_once,
        || {
            // Measure the actual wait independently of the counter that limits it.
            #[cfg(debug_assertions)]
            if _measure && job == Job::Inspect {
                let _ = writeln!(
                    io::stderr(),
                    "offline queue ns: {}",
                    queued_at.elapsed().as_nanos()
                );
            }
            let limits = job.limits();
            let mut request = encode(
                &Request {
                    job,
                    paths: paths.clone(),
                    yard: yard.clone(),
                    project: project.into(),
                    // The service checks it, before its first wall.
                    nono: nono::locate_nono()?,
                    place: printed::place(),
                    after: more.after,
                    token: more.token,
                    task: more.task,
                    folder: more.folder,
                    from_base: more.from_base,
                },
                REQUEST,
            )?;
            request.push(b'\n');
            stop_waiting()?;
            let has_stage = matches!(
                job,
                Job::Handover | Job::Report | Job::Result | Job::ResultAgain { .. }
            );
            let before = has_stage
                .then(|| stage_stamp(&handover_stage(paths, yard)))
                .flatten();
            let command = systemd_run_command(&unit, &limits, &runtime_dir, program);
            ask_service(command, &request, job, &mut |line| {
                // Nobody may hear it any more, and `eprintln!` would panic.
                let _ = writeln!(io::stderr(), "{line}");
            })
            .map(|res| (before, res))
        },
        |(before, (ended, received, log))| {
            let ended = ended.map_err(invalid)?;
            let answer = whole_answer(job, paths, yard, project, before, ended.success(), received);
            answer.unwrap_or_else(|| {
                let text = crate::escape::escape_untrusted(&log?, 2048);
                let end = how_it_ended(&ended, &text);
                let what = match job {
                    Job::Checkpoint => "The offline yard, which saves the checkpoint,",
                    Job::Undo { .. } => "The offline yard, which restores the checkpoint,",
                    Job::TestCopy => "The offline yard, which makes the copy for the test,",
                    _ => "The offline yard, in which Git reads the agent's copy,",
                };
                let runtime = Some(Path::new(&runtime_dir));
                let mut refusal =
                    invalid(format!("{what} {end}")).with_hint(what_helps(job, &text, runtime));
                // Only these answers tell a limit of time apart from an error.
                if matches!(
                    job,
                    Job::Recheck | Job::Confirm | Job::Waiting { .. } | Job::ResultAgain { .. }
                ) && ran_out_of_time(&text)
                {
                    refusal.code = OUT_OF_TIME.into();
                }
                Err(refusal)
            })
        },
        |e| not_started(job, e),
    )
}

/// The refusal when the folder for the sockets of the user is not set, as after `su` or `sudo`. Its
/// hint is the one that every other command gives for that cause.
fn no_runtime_dir() -> Refusal {
    invalid("No user runtime directory.").with_hint(service::NO_USER_SESSION)
}

/// What the owner can do after the service has failed and said `text`: first what helps for a cause
/// that the systemd of the user names, in the words of every other command, then what helps after
/// this `job`.
fn what_helps(job: Job, text: &str, runtime: Option<&Path>) -> String {
    match job {
        _ if let Some(hint) = service::what_helps(text, runtime) => hint,
        // `diff` has more time, and the run is over.
        Job::Report => format!(
            "To see the work in the yard: {}",
            printed::here("sandyard diff")
        ),
        _ => "Try again. `sandyard check` says whether the walls work on this computer.".into(),
    }
}

/// An error before the service has been started, or when `systemd-run` could not be started. Only
/// a removal says so, because only there the caller must tell it apart from a service that may
/// have removed the yard before its answer was lost.
fn not_started(job: Job, mut e: Refusal) -> Refusal {
    if job == Job::Confirm {
        e.code = NOT_STARTED.into();
    }
    e
}

/// Whether `systemd-run` says that the service has reached its time limit.
fn ran_out_of_time(text: &str) -> bool {
    !text.contains("oom-kill") && text.contains("timeout")
}

/// The end of the sentence about the offline yard. `text` is what `systemd-run` has said.
fn how_it_ended(ended: &std::process::ExitStatus, text: &str) -> String {
    use std::os::unix::process::ExitStatusExt;
    match () {
        () if text.contains("oom-kill") => "needed more memory than it may use.".into(),
        () if ran_out_of_time(text) => "needed more time than it may use.".into(),
        // Then the text has only the name of the service.
        () if ended.signal().is_some() => "was ended by another program.".into(),
        () => format!("ended with an error: {text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FINE, Job, LOOK, OUT_OF_TIME, ROLE, handover_stage, how_it_ended, invalid,
        nothing_keeps_git_waiting, reply, stage_stamp, still_at_work, until, wait_or_stop,
        whole_answer, whole_answer_to,
    };
    use crate::nono_words::CLOSE;
    use crate::{
        delete::retention::{Inspection, Retention},
        folders,
        result::tests::Case,
        terminal,
        types::{LandResult, RefusalKind, SafeGitOutput, SandyardResult},
        work::Part,
    };
    use std::{
        env,
        fs::{self, File},
        io::{self, Read},
        os::{
            fd::{AsRawFd, RawFd},
            unix::{fs::MetadataExt, net::UnixStream, process::CommandExt},
        },
        path::Path,
        process::{Command, Output, Stdio},
        thread,
        time::{Duration, Instant},
    };

    /// How a program ends in the place of a wall, and how long it took.
    fn end_of(script: &str, limit: Duration) -> (SandyardResult<SafeGitOutput>, Duration) {
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", script]).stdin(Stdio::null());
        shell.stdout(Stdio::piped()).stderr(Stdio::piped());
        shell.process_group(0);
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        let begin = Instant::now();
        let end = super::run_child(shell, limit, || Ok(()), |pipe| super::bounded(pipe, 1024));
        (end, begin.elapsed())
    }

    /// The disk gives the number of a folder that is gone to the next one.
    #[test]
    fn a_new_copy_is_looked_at_also_with_an_old_number() {
        let folder = tempfile::tempdir_in("target").unwrap();
        let base = folder.path().canonicalize().unwrap();
        let place = base.join("copy");
        let time = Duration::from_secs(60);
        let look = |part| {
            let copy = folders::open_checked_dir(&base, Path::new("copy")).unwrap();
            nothing_keeps_git_waiting(&copy, part, &until(time))
        };
        // The look holds the folder itself open: when it is gone, and nothing else has it open,
        // its number stays taken. On a disk that gives fresh numbers the rounds below cannot show
        // that.
        fs::create_dir_all(place.join(".git")).unwrap();
        let copy = folders::open_checked_dir(&base, Path::new("copy")).unwrap();
        let number = (copy.dev(), copy.ino());
        nothing_keeps_git_waiting(&copy, Part::Records, &until(time)).unwrap();
        drop(copy);
        fs::remove_dir_all(&place).unwrap();
        let held = FINE.with_borrow(|fine| {
            fine.iter().any(|(folder, part)| {
                let same = |info: fs::Metadata| (info.dev(), info.ino()) == number;
                *part == Part::Records && folder.metadata().is_ok_and(same)
            })
        });
        assert!(
            held,
            "the look keeps no open folder with the number {number:?}"
        );
        for _ in 0..20 {
            fs::create_dir_all(place.join(".git")).unwrap();
            look(Part::Records).unwrap();
            look(Part::Files).unwrap();
            fs::remove_dir_all(&place).unwrap();
            for (part, name) in [(Part::Records, ".git/HEAD"), (Part::Files, ".gitignore")] {
                crate::work::tests::pipe(&place.join(name));
                let e = look(part).unwrap_err();
                assert!(e.message.contains("is a pipe and no file"), "{e:?}");
                fs::remove_dir_all(&place).unwrap();
            }
        }
        // Each part has its own look, and one look is enough.
        fs::create_dir_all(place.join(".git")).unwrap();
        look(Part::Records).unwrap();
        crate::work::tests::pipe(&place.join(".gitignore"));
        crate::work::tests::pipe(&place.join(".git/HEAD"));
        look(Part::Files).unwrap_err();
        look(Part::Records).unwrap();
    }

    /// A socket is left behind by accident, a pipe is not, and each refusal says how to go on.
    #[test]
    fn the_refusal_of_a_socket_says_how_to_go_on() {
        let of = |what| super::waits(Path::new("/x/copy"), &(".git/a b".into(), what));
        let socket = of(crate::work::A_SOCKET);
        assert_eq!(
            socket.message,
            "In the agent's copy, \".git/a b\" is a socket and no file, and Git could not go on there."
        );
        let hint = socket.hint.unwrap();
        for words in [
            "was killed",
            "holds no data",
            "'/x/copy/.git/a b'",
            "then try again",
        ] {
            assert!(hint.contains(words), "{words}: {hint}");
        }
        let pipe = of("a pipe").hint.unwrap();
        assert!(pipe.starts_with("No Git makes such an entry."), "{pipe}");
    }

    /// Each kept look holds a folder open, and a process has only 1024 open files.
    #[test]
    fn many_copies_do_not_keep_many_files_open() {
        let folder = tempfile::tempdir_in("target").unwrap();
        let base = folder.path().canonicalize().unwrap();
        let look = |name: &str, part| {
            let copy = folders::open_checked_dir(&base, Path::new(name)).unwrap();
            nothing_keeps_git_waiting(&copy, part, &until(Duration::from_secs(60)))
        };
        let kept = || super::FINE.with_borrow(|fine| fine.len());
        for n in 0..20 {
            let name = n.to_string();
            fs::create_dir_all(base.join(&name).join(".git")).unwrap();
            for part in [Part::Records, Part::Files, Part::Files] {
                look(&name, part).unwrap();
            }
            assert_eq!(kept(), super::KEPT_LOOKS.min(2 * (n + 1)));
        }
        // The last ones are still known, and the first one is looked at again.
        for name in ["0", "19"] {
            crate::work::tests::pipe(&base.join(name).join(".gitignore"));
        }
        look("19", Part::Files).unwrap();
        look("0", Part::Files).unwrap_err();
        // No other thread holds them, and none is left when a thread has ended.
        std::thread::scope(|scope| scope.spawn(|| assert_eq!(kept(), 0)).join().unwrap());
    }

    #[test]
    fn the_look_has_the_time_of_the_question() {
        let folder = tempfile::tempdir_in("target").unwrap();
        let base = folder.path().canonicalize().unwrap();
        fs::create_dir_all(base.join("copy/.git")).unwrap();
        let copy = folders::open_checked_dir(&base, Path::new("copy")).unwrap();
        for part in [Part::Records, Part::Files] {
            let e = nothing_keeps_git_waiting(&copy, part, &until(Duration::ZERO)).unwrap_err();
            assert!(e.message.contains("after its time limit"), "{e:?}");
        }
    }

    #[test]
    fn a_wall_that_closes_its_output_and_goes_on_ends_at_its_time_limit() {
        let (long, short) = (Duration::from_secs(20), Duration::from_secs(1));
        let (end, took) = end_of("echo out; exec >&- 2>&-; sleep 0.3; exit 3", long);
        let end = end.unwrap();
        assert_eq!((end.status_code, &*end.stdout), (3, &b"out\n"[..]));
        assert!(took >= Duration::from_millis(300), "{took:?}");

        let dir = tempfile::tempdir().unwrap();
        let note = dir.path().join("process");
        let script = format!(
            "echo $$ > '{}'; exec >&- 2>&-; exec sleep 60",
            note.display()
        );
        let (end, took) = end_of(&script, short);
        let e = end.map(|end| end.status_code).unwrap_err();
        assert!(
            e.message.contains("time limit of 1 seconds"),
            "{}",
            e.message
        );
        assert!(took >= short && took < long, "{took:?}");
        let process = std::fs::read_to_string(note).unwrap();
        assert!(!Path::new("/proc").join(process.trim()).exists());
    }

    /// The service waits for the disk, and goes on here only when the owner has heard it. Its other words
    /// stay for the case of an error, also when they begin like that.
    #[test]
    fn the_owner_hears_at_once_that_a_service_waits_for_the_disk() {
        let folder = tempfile::tempdir().unwrap();
        let heard = folder.path().join("heard");
        let begin = "Sandyard waits until the disk of your project has everything. This takes longer while \
                     other programs write a lot. ";
        for then in [
            "Ctrl-C stops it, and nothing has been deleted.",
            "Ctrl-C stops it, and the agent's copy is as it was.",
            "After Ctrl-C, `sandyard land` goes on with it.",
        ] {
            let script = "read -r request; printf '%s\\n%sRun this.\\n%s' \"$request\" \"$1\" \"$1\" >&2
                          sleep 0.1; printf '%s\\n' \"$2\" >&2
                          n=0; while [ ! -e \"$3\" ]; do n=$((n + 1)); [ $n -lt 200 ] || exit 3; sleep 0.05; done
                          printf answer";
            let mut service = Command::new("/bin/sh");
            service.args(["-c", script, "sh", begin, then]).arg(&heard);
            let mut lines = vec![];
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let asked = super::ask_service(service, b"words\n", Job::Confirm, &mut |line| {
                lines.push(line.to_owned());
                File::create(&heard).unwrap();
            });
            let (ended, answer, log) = asked.unwrap();
            assert_eq!(ended.unwrap().code(), Some(0), "nobody has heard it");
            assert_eq!(answer.unwrap(), b"answer");
            let line = format!("{begin}{then}");
            assert_eq!(lines, [&line[..]]);
            let all = format!("words\n{begin}Run this.\n{line}\n");
            assert_eq!(String::from_utf8(log.unwrap()).unwrap(), all);
            std::fs::remove_file(&heard).unwrap();
        }
    }

    #[test]
    fn a_service_that_was_stopped_leaves_no_folder_whatever_systemd_says() {
        let case = Case::new();
        let folder = case
            .layout
            .review_repo_dir
            .with_file_name(".handover-yard-1");
        let (paths, project) = (&case.paths, &case.project.worktree_root);
        crate::yards::tests::release(case.lock);
        let answer = |job, is_success, reply: &str| {
            let reply = Ok(reply.as_bytes().to_vec());
            whole_answer::<u32>(
                job,
                paths,
                &case.layout.yard_id,
                project,
                None,
                is_success,
                reply,
            )
        };
        for job in [Job::Handover, Job::Report, Job::Result] {
            // Stopped, stopped while it wrote its answer, and killed.
            for (is_success, reply) in [(true, ""), (true, "{\"Ok\":"), (false, "{\"Ok\":7}")] {
                crate::folders::ensure_private_dir(&folder).unwrap();
                std::fs::write(folder.join("pack"), "half").unwrap();
                // A neighbour that starts a program holds the lock of the yard for a moment.
                let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let answer = answer(job, is_success, reply);
                    assert_eq!(answer.is_some(), is_success);
                    assert!(answer.is_none_or(|answer| answer.is_err()));
                    if !folder.exists() {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < end,
                        "{job:?} {is_success} {reply}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        // The control: after a whole answer the service has cleaned up, and nothing is touched here.
        crate::folders::ensure_private_dir(&folder).unwrap();
        assert_eq!(answer(Job::Result, true, "{\"Ok\":7}"), Some(Ok(7)));
        assert!(folder.exists());
    }

    #[test]
    fn whole_answer_reports_unfinished_review_only_when_this_calls_folder_remains() {
        let case = Case::new();
        let (paths, project, yard) = (
            &case.paths,
            &case.project.worktree_root,
            &case.layout.yard_id,
        );
        let folder = handover_stage(paths, yard);
        // Hold `case.lock` so cleanup fails with "yard is running" on every call below.

        // 1. No review folder exists: must stay silent.
        let mut err = Vec::new();
        let _ = whole_answer_to::<u32>(
            Job::Result,
            paths,
            yard,
            project,
            None,
            false,
            Ok(vec![]),
            &mut err,
        );
        assert!(
            err.is_empty(),
            "unexpected warning without folder: {}",
            String::from_utf8_lossy(&err)
        );

        // 2. A review folder existed BEFORE this call started and was untouched: must stay silent.
        crate::folders::ensure_private_dir(&folder).unwrap();
        let before = stage_stamp(&folder);
        let mut err = Vec::new();
        let _ = whole_answer_to::<u32>(
            Job::Result,
            paths,
            yard,
            project,
            before,
            false,
            Ok(vec![]),
            &mut err,
        );
        assert!(
            err.is_empty(),
            "unexpected warning for pre-existing folder: {}",
            String::from_utf8_lossy(&err)
        );

        // 3. A review folder created BY this call (`before = None`) is still there: must warn.
        let mut err = Vec::new();
        let _ = whole_answer_to::<u32>(
            Job::Result,
            paths,
            yard,
            project,
            None,
            false,
            Ok(vec![]),
            &mut err,
        );
        let text = String::from_utf8(err).unwrap();
        assert!(
            text.contains("Sandyard could not delete the unfinished review:"),
            "missing warning when this call's folder remains: {text:?}"
        );
    }

    /// The parent compares yards after the offline answer. The signal mask
    /// must have been restored by then, also when the answer was an error.
    #[test]
    fn result_leaves_ctrl_c_available_after_the_offline_answer() {
        const INNER: &str = "SANDYARD_TEST_RESULT_INTERRUPT";
        if std::env::var_os(INNER).is_none() {
            let name = "offline::tests::result_leaves_ctrl_c_available_after_the_offline_answer";
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env_remove("XDG_RUNTIME_DIR")
                .env(INNER, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("checked the mask"));
            return;
        }
        let blocked = || {
            let status = fs::read_to_string("/proc/thread-self/status").unwrap();
            let bits = status
                .lines()
                .find_map(|line| line.strip_prefix("SigBlk:"))
                .unwrap();
            u64::from_str_radix(bits.trim(), 16).unwrap() & (1 << (libc::SIGINT - 1)) != 0
        };
        assert!(!blocked());
        // No service can start without a runtime directory.
        let dir = private_tempdir();
        let paths = crate::types::SandyardPaths::with_base(dir.path());
        let yard = crate::types::YardId::new("test").unwrap();
        let problem = super::result(&paths, &yard, dir.path(), None).unwrap_err();
        let expected = crate::setup::installation_problem().unwrap_or_else(super::no_runtime_dir);
        assert_eq!(problem, expected);
        assert!(!blocked(), "SIGINT stayed blocked after result");
        println!("checked the mask");
    }

    /// Ctrl-C, or the end of the terminal, during `checkpoint` or `undo` waits for the service and says
    /// what is known of it. Each case runs in a process of its own, which the signal ends. The service is a
    /// thread here, which sees the Ctrl-C and then answers, fails in the queue, exchanges the folder of the
    /// copy, or never ends.
    #[test]
    fn a_ctrl_c_in_checkpoint_or_undo_waits_for_the_end_and_says_what_is_done() {
        use crate::checkpoint::Action;
        use std::os::unix::process::ExitStatusExt;
        const INNER: &str = "SANDYARD_TEST_UNDO_INTERRUPT";
        let name = "offline::tests::a_ctrl_c_in_checkpoint_or_undo_waits_for_the_end_and_says_what_is_done";
        let Some(case) = env::var_os(INNER) else {
            let dir = private_tempdir();
            let run = |case: &str| {
                let copy = dir.path().join(case);
                fs::create_dir(&copy).unwrap();
                let began = Instant::now();
                // Only for the start: the process can take the admission lock.
                let guard = crate::yards::FORK_GUARD.read().unwrap();
                let child = Command::new(env::current_exe().unwrap())
                    .args(["--exact", name, "--nocapture", "--test-threads=1"])
                    .env(INNER, case)
                    .env("SANDYARD_TEST_COPY", &copy)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                drop(guard);
                let out = child.wait_with_output().unwrap();
                let said = String::from_utf8_lossy(&out.stdout).into_owned()
                    + &String::from_utf8_lossy(&out.stderr);
                (out.status.signal(), said, began.elapsed())
            };
            // The control: without the wait, the Ctrl-C ends the process at once.
            let (signal, said, _) = run("control");
            assert_eq!(signal, Some(libc::SIGINT), "{said}");
            assert!(!said.contains("answer"), "{said}");

            for (case, signal) in [
                ("checkpoint", libc::SIGINT),
                ("undo", libc::SIGINT),
                ("hangup", libc::SIGHUP),
            ] {
                let (ended, said, _) = run(case);
                assert_eq!(ended, Some(signal), "{case}: {said}");
                assert!(said.contains("answer 7"), "{case}: {said}");
            }
            // Before the service has started, for example in the queue, while it works, and after the
            // exchange: without a whole answer nobody can confirm what it has done.
            let undone = "Stopped. Sandyard could not confirm whether it restored the copy of yard test. \
                          If the copy is available, run `sandyard diff`, and run `sandyard prune` to look \
                          for kept copies.";
            let saved = "Stopped. Sandyard could not confirm whether the checkpoint of yard test was saved.";
            for (case, sentence) in [
                ("queued", undone),
                ("exchanged", undone),
                ("failed checkpoint", saved),
            ] {
                let (signal, said, _) = run(case);
                assert_eq!(signal, Some(libc::SIGINT), "{case}: {said}");
                assert!(said.contains(sentence), "{case}: {said}");
                assert!(
                    !said.contains("Cleanup may be incomplete."),
                    "{case}: {said}"
                );
            }
            // A second Ctrl-C ends it at once, also when the service does not end.
            let (signal, said, took) = run("twice");
            assert_eq!(signal, Some(libc::SIGINT), "{said}");
            assert!(!said.contains("Stopped"), "{said}");
            assert!(took < super::STOP_TIME, "{took:?}");
            // A service that does not end is waited for only so long, and its cleanup may not be done.
            let late = "Cleanup may be incomplete. The next checkpoint or undo will retry cleanup \
                        when it can lock the yard.";
            for (case, sentence) in [("never", undone), ("never checkpoint", saved)] {
                let (signal, said, took) = run(case);
                assert_eq!(signal, Some(libc::SIGINT), "{case}: {said}");
                assert!(
                    said.contains(sentence) && said.contains(late),
                    "{case}: {said}"
                );
                assert!(took >= super::STOP_TIME, "{took:?}");
            }
            return;
        };
        // As in a terminal, whatever another test in the parent held back or ignored when it started this.
        // SAFETY: takes plain numbers and a live set that holds only numbers.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            for signal in [libc::SIGINT, libc::SIGHUP] {
                libc::signal(signal, libc::SIG_DFL);
                libc::sigaddset(&raw mut set, signal);
            }
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
        }
        let case = case.to_str().unwrap().to_owned();
        let copy = std::path::PathBuf::from(env::var_os("SANDYARD_TEST_COPY").unwrap());
        let yard = crate::types::YardId::new("test").unwrap();
        let signal = if case == "hangup" {
            libc::SIGHUP
        } else {
            libc::SIGINT
        };
        // To this thread, which lets the signal through.
        // SAFETY: only asks for the number of this thread.
        let test = unsafe { libc::pthread_self() };
        let end = move || {
            // SAFETY: takes plain numbers, and the thread of the test lives until the signal ends it.
            assert_eq!(unsafe { libc::pthread_kill(test, signal) }, 0);
        };
        if case == "control" {
            end();
            std::thread::sleep(Duration::from_secs(5));
            println!("answer");
            return;
        }
        // The service: it begins, the owner asks to end, and then it does what the case says.
        let service = move |case: String, copy: std::path::PathBuf| {
            let (send, answer) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                end();
                if case == "twice" {
                    std::thread::sleep(Duration::from_millis(300));
                    end();
                }
                let asked = Instant::now();
                while terminal::asked_to_end().is_ok() {
                    assert!(asked.elapsed() < Duration::from_secs(5));
                    std::thread::sleep(Duration::from_millis(10));
                }
                let answer: SandyardResult<u32> = match case.as_str() {
                    "never" | "never checkpoint" | "twice" => {
                        std::thread::sleep(Duration::from_secs(60));
                        return;
                    }
                    "exchanged" => {
                        // The restored copy takes the place of the old one.
                        let new = copy.with_extension("new");
                        fs::create_dir(&new).unwrap();
                        fs::rename(&copy, copy.with_extension("old")).unwrap();
                        fs::rename(&new, &copy).unwrap();
                        Err(invalid("The service was stopped."))
                    }
                    "queued" => Err(invalid("Interrupted while waiting for an offline command.")),
                    "failed checkpoint" => Err(invalid("The service was stopped.")),
                    _ => Ok(7),
                };
                let _ = send.send(answer);
            });
            answer
        };
        let action = match case.as_str() {
            "checkpoint" | "failed checkpoint" | "never checkpoint" => Action::Checkpoint,
            _ => Action::Undo,
        };
        let answer = super::to_the_end(action, &yard, &mut io::stderr(), || {
            service(case.clone(), copy.clone())
        });
        // As `checkpoint` and `undo` do with a whole answer.
        println!("answer {}", answer.unwrap());
        terminal::end_if_asked();
        unreachable!("the signal ends the process");
    }

    /// The signal goes only to the thread of this test, which holds it back.
    #[test]
    fn a_ctrl_c_just_before_the_answer_counts() {
        let ask = || {
            terminal::hold_interrupts();
            let (send, answer) = std::sync::mpsc::channel();
            send.send(7).unwrap();
            // The control: without a Ctrl-C there is none.
            assert_eq!(wait_or_stop(&answer), (Some(7), false));
            send.send(8).unwrap();
            // SAFETY: takes a plain number.
            assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
            assert_eq!(wait_or_stop(&answer), (Some(8), true));
            // SAFETY: as above.
            assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
            drop(send);
            assert_eq!(wait_or_stop(&answer), (None, true));
        };
        std::thread::spawn(ask).join().unwrap();
    }

    /// Another test can still need what is there. Only a folder that was empty is emptied after an error.
    #[test]
    fn a_folder_that_is_not_empty_keeps_its_copy() {
        let case = Case::new();
        let folder = case.paths.runtime_dir.join("test");
        crate::folders::ensure_private_dir(&folder).unwrap();
        let ask = || {
            let (yard, project) = (&case.layout.yard_id, &case.project.worktree_root);
            super::test_copy(&case.paths, yard, project, &folder).unwrap_err()
        };
        std::fs::create_dir(folder.join("copy")).unwrap();
        let e = ask();
        assert!(folder.join("copy").exists(), "{e}");
        assert!(e.message.contains("is not empty"), "{e}");
    }

    /// The first look waits for another reader like every command. A later one of the same command does not.
    #[test]
    fn a_later_look_does_not_wait_for_another_reader() {
        const READER: &str = "SANDYARD_TEST_READER";
        if let Some(yard) = env::var_os(READER) {
            let lock = crate::yards::try_lock_yard(Path::new(&yard)).unwrap();
            // Until the other process closes it.
            let _ = io::stdin().read(&mut [0]);
            crate::yards::tests::release(lock);
            return;
        }
        let case = Case::new();
        crate::yards::tests::release(case.lock);
        let yard = &case.layout.yard_dir;
        // The word in its command says that it only reads the yard for a command.
        let name = "offline::tests::a_later_look_does_not_wait_for_another_reader";
        let mut reader = Command::new(env::current_exe().unwrap())
            .args(["--exact", name, ROLE])
            .env(READER, yard)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(60);
        while !crate::yards::is_in_use(yard).unwrap() {
            assert!(Instant::now() < end, "nobody reads");
            thread::sleep(LOOK);
        }
        let wait = Duration::from_secs(5);
        let asks = |job: Job| {
            let begin = Instant::now();
            let refusal = job.lock(&case.paths, &case.project, &case.layout.yard_id);
            let kind = refusal.map(drop).unwrap_err().kind;
            assert_eq!(kind, RefusalKind::YardBusy);
            begin.elapsed()
        };
        let later = asks(Job::ResultAgain { seconds: 1 });
        let first = asks(Job::Result);
        drop(reader.stdin.take());
        assert!(reader.wait().unwrap().success());
        assert!(later < wait, "{later:?}");
        assert!(first >= wait, "the control: {first:?}");
    }

    #[test]
    fn all_looks_of_one_result_have_the_time_of_one() {
        let after = |seconds| Job::result(Some(Duration::from_secs(seconds)));
        assert_eq!(Job::result(None).unwrap(), Job::Result);
        assert_eq!(Job::Result.limits().runtime_limit_secs, 900);
        for (spent, left) in [(0, 900), (100, 800), (899, 1)] {
            let job = after(spent).unwrap();
            assert_eq!(job.limits().runtime_limit_secs, left);
            assert_eq!(job.limits().memory_bytes, Job::Result.limits().memory_bytes);
        }
        for spent in [900, 5_000] {
            assert_eq!(after(spent).unwrap_err().code, OUT_OF_TIME);
        }
    }

    #[test]
    fn a_slow_service_says_what_ctrl_c_ends() {
        let end = "Ctrl-C ends this command, and nothing is lost.";
        for job in [Job::Handover, Job::Result] {
            assert!(still_at_work(job).ends_with(end), "{job:?}");
        }
        // After a run, the command goes on without its report.
        assert!(still_at_work(Job::Report).contains("Ctrl-C ends only this look"));
        let test = still_at_work(Job::TestCopy);
        assert!(test.ends_with("Ctrl-C ends this command, and the agent's copy stays as it is."));
    }

    #[test]
    fn the_end_of_the_offline_yard_is_named_in_plain_words() {
        use std::{os::unix::process::ExitStatusExt, process::ExitStatus};
        let name = "Running as unit: sandyard-offline-1.service; invocation ID: 1";
        let (killed, failed) = (ExitStatus::from_raw(9), ExitStatus::from_raw(1 << 8));
        assert_eq!(how_it_ended(&killed, name), "was ended by another program.");
        assert_eq!(
            how_it_ended(&failed, "broken"),
            "ended with an error: broken"
        );
        assert!(how_it_ended(&failed, "result 'oom-kill'").contains("more memory"));
        assert!(how_it_ended(&failed, "result 'timeout'").contains("more time"));
    }

    /// An answer goes from the writer of the service to the reader of its caller, as between the
    /// two processes: a value for calls with answers of different forms, and a refusal.
    #[test]
    fn a_caller_reads_the_good_and_the_refused_answer_of_the_service() {
        /// As the caller gets it at the end.
        fn read_reply<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> SandyardResult<T> {
            super::read_reply(bytes)?
        }
        fn good(value: impl serde::Serialize) -> Vec<u8> {
            reply(&Ok(serde_json::to_value(value).unwrap())).unwrap()
        }
        // `checkpoint` and `report`.
        let sent = good("000001");
        assert_eq!(read_reply::<String>(&sent), Ok("000001".into()));
        // `undo`.
        let landed = LandResult {
            branch: "main".into(),
            previous_commit: "1".repeat(40),
            landed_commit: "2".repeat(40),
            commit_count: 1,
            filtered_files: vec![],
            places_left_behind: 0,
        };
        for finished in [None, Some(landed)] {
            let value = ("000001".to_owned(), finished);
            assert_eq!(read_reply(&good(&value)), Ok(value));
        }
        // `prune`.
        let inspection = Inspection {
            instance: None,
            stopped: None,
            reasons: vec![],
            token: Some("token".into()),
        };
        assert_eq!(read_reply(&good(&inspection)), Ok(inspection));
        // The look after a run.
        let sent = good(Retention::Removed);
        assert!(matches!(read_reply(&sent), Ok(Retention::Removed)));

        let refusal = invalid("The copy has no commit.").with_hint("Commit in the yard.");
        let sent = reply(&Err(refusal.clone())).unwrap();
        assert_eq!(read_reply::<String>(&sent), Err(refusal.clone()));
        assert_eq!(
            read_reply::<(String, Option<LandResult>)>(&sent),
            Err(refusal.clone())
        );
        assert_eq!(read_reply::<Inspection>(&sent), Err(refusal.clone()));

        // A whole refusal is a whole answer, and a cut one is none.
        assert_eq!(super::read_reply::<String>(&sent), Ok(Err(refusal)));
        for cut in [&sent[..0], &sent[..sent.len() - 1]] {
            assert!(super::read_reply::<String>(cut).is_err());
        }
    }

    /// Starts `ls /proc/self/fd` behind these words, with these files open.
    fn list(before: &[&str], open: Vec<RawFd>) -> Output {
        let words = [before, &["/usr/bin/ls", "/proc/self/fd"]].concat();
        let mut command = Command::new(words[0]);
        command.args(&words[1..]);
        // SAFETY: only async-signal-safe calls, on files that stay open until `output` returns.
        unsafe {
            command.pre_exec(move || {
                for (number, file) in open.iter().enumerate() {
                    // Low numbers, and one that has three digits.
                    if libc::fcntl(*file, libc::F_SETFD, 0) < 0
                        || libc::dup2(*file, 200 + number as RawFd) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        command.output().unwrap()
    }

    #[test]
    fn an_offline_command_gets_no_open_file_of_nono_or_does_not_start() {
        let (one, _two) = UnixStream::pair().unwrap();
        let file = File::open("/dev/null").unwrap();
        let open = [one.as_raw_fd(), file.as_raw_fd()];
        let started = |before: &[&str]| {
            let out = list(before, open.to_vec());
            let said = String::from_utf8(out.stdout).unwrap();
            let errors = String::from_utf8(out.stderr).unwrap();
            (out.status.code(), said, errors)
        };
        // `ls` itself has the folder open, as the first free number.
        let (code, control, _) = started(&["/usr/bin/env"]);
        assert_eq!(code, Some(0));
        for number in open.into_iter().chain([200, 201]) {
            assert!(
                control.lines().any(|line| line == number.to_string()),
                "{control}"
            );
        }
        assert_eq!(started(&CLOSE), (Some(0), "0\n1\n2\n3\n".into(), "".into()));

        // It looks again, so nothing starts when the files stay open or cannot be listed.
        let refused = "The open files of nono could not be closed.\n";
        for (what, instead) in [
            ("exec {n}>&-", "true"),
            ("/proc/self/fd/*", "/proc/self/none/*"),
        ] {
            let script = CLOSE[3].replace(what, instead);
            assert_ne!(script, CLOSE[3]);
            let mut changed = CLOSE;
            changed[3] = &script;
            let (code, said, errors) = started(&changed);
            assert_eq!((code, &*said), (Some(125), ""), "{errors}");
            assert!(errors.ends_with(refused), "{errors}");
        }
    }

    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        std::fs::create_dir_all(&root).unwrap();
        let dir = tempfile::tempdir_in(root).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn seed_slots(dir: &std::path::Path) {
        use std::os::unix::fs::OpenOptionsExt;
        for n in 1..=2 {
            let path = dir.join(format!("sandyard-offline-{n}.lock"));
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
        }
    }

    fn spawn_flock_holder(path: &std::path::Path) -> std::process::Child {
        use std::time::{Duration, Instant};
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let child = Command::new("/usr/bin/flock")
            .args(["--no-fork", path.to_str().unwrap(), "/usr/bin/sleep", "60"])
            .spawn()
            .unwrap();
        drop(guard);
        let deadline = Instant::now() + Duration::from_secs(15);
        let probe = File::open(path).unwrap();
        while probe.try_lock().is_ok() {
            probe.unlock().unwrap();
            assert!(Instant::now() < deadline, "holder never locked {path:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
        child
    }

    #[test]
    fn two_places_limit_concurrency_and_single_caller_does_not_wait() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        let told = AtomicUsize::new(0);
        // Zero max_wait proves the first two callers acquire immediately without sleeping even
        // under heavy host load.
        let first = super::acquire_place_in(
            dir.path(),
            super::SLOTS,
            Duration::ZERO,
            Duration::ZERO,
            || Ok(()),
            || {
                told.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap()
        .expect("first caller must acquire a place without waiting");
        assert_eq!(told.load(Ordering::SeqCst), 0);
        let second = super::acquire_place_in(
            dir.path(),
            super::SLOTS,
            Duration::ZERO,
            Duration::ZERO,
            || Ok(()),
            || {
                told.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap()
        .expect("second caller must acquire a place without waiting");
        assert_eq!(told.load(Ordering::SeqCst), 0);

        // A third caller waits, says so once after `quiet`, and proceeds as soon as one drops.
        let path = dir.path().to_owned();
        let third_told = Arc::new(AtomicUsize::new(0));
        let counter = third_told.clone();
        let entered = Arc::new(AtomicUsize::new(0));
        let entered_flag = entered.clone();
        let waiter = std::thread::spawn(move || {
            let place = super::acquire_place_in(
                &path,
                super::SLOTS,
                Duration::from_millis(120),
                Duration::from_secs(30),
                || Ok(()),
                || {
                    counter.fetch_add(1, Ordering::SeqCst);
                },
            )
            .unwrap();
            assert!(place.is_some());
            entered_flag.store(1, Ordering::SeqCst);
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        while third_told.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "waiter never reported waiting");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(entered.load(Ordering::SeqCst), 0);
        assert_eq!(third_told.load(Ordering::SeqCst), 1);
        drop(first);
        waiter.join().unwrap();
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        assert_eq!(third_told.load(Ordering::SeqCst), 1);
        drop(second);

        // Ten concurrent callers share two places: peak concurrency never exceeds two.
        // Control: with ten places, more than two run at once.
        let measure = |slots| {
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(std::sync::Barrier::new(10));
            let handles: Vec<_> = (0..10)
                .map(|_| {
                    let (path, active, peak, barrier) = (
                        dir.path().to_owned(),
                        active.clone(),
                        peak.clone(),
                        barrier.clone(),
                    );
                    std::thread::spawn(move || {
                        barrier.wait();
                        let _place = super::acquire_place_in(
                            &path,
                            slots,
                            Duration::from_secs(60),
                            Duration::from_secs(60),
                            || Ok(()),
                            || {},
                        )
                        .unwrap();
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(60));
                        active.fetch_sub(1, Ordering::SeqCst);
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            peak.load(Ordering::SeqCst)
        };
        assert_eq!(measure(2), 2);
        assert!(measure(10) > 2);
    }

    /// The deletion of one big yard and the look of `prune` through another took both places, and
    /// the end of every other run waited for them.
    #[test]
    fn a_long_command_waits_for_the_second_place_and_leaves_the_first_to_a_report() {
        use std::{
            cell::{Cell, RefCell},
            sync::atomic::AtomicU64,
            time::Duration,
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let hold = |number: usize| {
            let name = format!("sandyard-offline-{number}.lock");
            let file = File::open(dir.path().join(name)).unwrap();
            // Its end unlocks. A plain file stays locked while a child of another test has it too.
            let is_free = file.try_lock().is_ok();
            is_free.then(|| super::OfflinePlace { file })
        };
        let free = || [1, 2].map(|number| hold(number).is_some());
        // Which places are free while the service of this job runs, and how often it had to wait.
        let run = |job: Job, max_wait: Duration, tell: &dyn Fn()| {
            let told = Cell::new(0);
            let queue = super::QueueConfig {
                dir_path: dir.path(),
                places: job.places(super::SLOTS),
                quiet: Duration::ZERO,
                max_wait,
                waited: &AtomicU64::new(0),
            };
            let tell = || {
                told.set(told.get() + 1);
                tell();
            };
            let free = super::call_about_in(queue, || Ok(()), tell, || Ok(free()), Ok, |e| e);
            let free = free.unwrap();
            (free, told.get())
        };
        let long = [Job::AfterRun, Job::Inspect, Job::Recheck, Job::Confirm];
        let short = [
            Job::Report,
            Job::Handover,
            Job::Result,
            Job::Look { seconds: 1 },
            Job::Checkpoint,
            Job::Undo { asked: None },
            Job::TestCopy,
        ];
        let patient = Duration::from_secs(60);
        for job in long {
            assert_eq!(run(job, patient, &|| ()), ([true, false], 0), "{job:?}");
            // With the second place held it waits, although the first is free.
            let held = RefCell::new(hold(2));
            assert!(held.borrow().is_some());
            let let_go = || {
                assert_eq!(free(), [true, false], "{job:?}");
                held.take();
            };
            assert_eq!(run(job, patient, &let_go), ([true, false], 1), "{job:?}");
            // After the longest wait it runs without a place, and still leaves the first one.
            let _held = hold(2).unwrap();
            let without = run(job, Duration::ZERO, &|| ());
            assert_eq!(without, ([true, false], 0), "{job:?}");
        }
        for job in short {
            // The first one, so that no long one has to wait for it.
            assert_eq!(run(job, patient, &|| ()), ([false, true], 0), "{job:?}");
            let second = hold(2).unwrap();
            assert_eq!(run(job, patient, &|| ()), ([false, false], 0), "{job:?}");
            drop(second);
            let _first = hold(1).unwrap();
            assert_eq!(run(job, patient, &|| ()), ([false, false], 0), "{job:?}");
        }
        // The number of places in a test: none, only one, and more than two.
        assert!(Job::AfterRun.places(0).is_empty() && Job::Report.places(0).is_empty());
        for (slots, places) in [(1, 1..=1), (3, 2..=3)] {
            assert_eq!(Job::AfterRun.places(slots), places);
            assert_eq!(Job::Report.places(slots), 1..=slots);
        }
    }

    #[test]
    fn killed_holder_frees_its_place_at_once() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        let slot2 = dir.path().join("sandyard-offline-2.lock");
        let mut h1 = spawn_flock_holder(&slot1);
        let mut h2 = spawn_flock_holder(&slot2);

        let waiting = Arc::new(AtomicBool::new(false));
        let flag = waiting.clone();
        let path = dir.path().to_owned();
        let waiter = std::thread::spawn(move || {
            let place = super::acquire_place_in(
                &path,
                2,
                Duration::from_millis(80),
                Duration::from_secs(30),
                || Ok(()),
                || {
                    flag.store(true, Ordering::SeqCst);
                },
            )
            .unwrap();
            place.is_some()
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        while !waiting.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "waiter never blocked on holders");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!waiter.is_finished());

        let killed_at = Instant::now();
        h1.kill().unwrap();
        h1.wait().unwrap();
        let got_place = waiter.join().unwrap();
        let after_kill = killed_at.elapsed();
        h2.kill().unwrap();
        h2.wait().unwrap();

        assert!(got_place, "waiter should acquire the freed place");
        assert!(after_kill < Duration::from_secs(15), "{after_kill:?}");
    }

    #[test]
    fn stopped_holder_does_not_block_past_wait_limit() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        let slot2 = dir.path().join("sandyard-offline-2.lock");
        let mut h1 = spawn_flock_holder(&slot1);
        let mut h2 = spawn_flock_holder(&slot2);
        let state = |pid: u32| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            stat.rsplit(") ").next().unwrap().chars().next().unwrap()
        };
        for child in [&h1, &h2] {
            let pid = child.id() as i32;
            // SAFETY: `pid` is our live child process not yet reaped.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
            let deadline = Instant::now() + Duration::from_secs(10);
            while state(child.id()) != 'T' && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let both_stopped = state(h1.id()) == 'T' && state(h2.id()) == 'T';
        let told = Arc::new(AtomicUsize::new(0));
        let counter = Arc::new(AtomicU64::new(0));
        let abort = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_owned();
        let worker_told = told.clone();
        let worker_counter = counter.clone();
        let worker_abort = abort.clone();
        let worker = std::thread::spawn(move || {
            let began = Instant::now();
            let res = super::acquire_place_with(
                &path,
                1..=2,
                Duration::from_millis(100),
                Duration::from_millis(350),
                &worker_counter,
                || {
                    if worker_abort.load(Ordering::SeqCst) {
                        Err(super::invalid("watchdog aborted wait"))
                    } else {
                        Ok(())
                    }
                },
                || {
                    worker_told.fetch_add(1, Ordering::SeqCst);
                },
            )
            .map(|p| p.is_some());
            let _ = tx.send((res, began.elapsed()));
        });
        let outcome = rx.recv_timeout(Duration::from_secs(5));
        if outcome.is_err() {
            abort.store(true, Ordering::SeqCst);
        }
        // Always clean up stopped children before asserting so a failure leaves no T process.
        for child in [&mut h1, &mut h2] {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = worker.join();
        let (res, elapsed) =
            outcome.expect("acquire_place_with did not stop at max_wait within 5 s");
        let waited_delta = super::waited_from(&counter);
        assert!(both_stopped);
        assert!(!res.unwrap(), "expected to proceed without a place");
        assert_eq!(told.load(Ordering::SeqCst), 1);
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(
            waited_delta >= Duration::from_millis(300),
            "{waited_delta:?}"
        );
    }

    #[test]
    fn whole_command_wait_cap_applies_across_multiple_calls() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        let slot2 = dir.path().join("sandyard-offline-2.lock");
        let mut h1 = spawn_flock_holder(&slot1);
        let mut h2 = spawn_flock_holder(&slot2);
        let state = |pid: u32| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            stat.rsplit(") ").next().unwrap().chars().next().unwrap()
        };
        for child in [&h1, &h2] {
            let pid = child.id() as i32;
            // SAFETY: `pid` is our live child process not yet reaped.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
            let deadline = Instant::now() + Duration::from_secs(10);
            while state(child.id()) != 'T' && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let both_stopped = state(h1.id()) == 'T' && state(h2.id()) == 'T';
        let abort = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let path = dir.path().to_owned();
        let worker_abort = abort.clone();
        let worker = std::thread::spawn(move || {
            let waited = AtomicU64::new(0);
            let told_flag = AtomicBool::new(false);
            let told_count = AtomicUsize::new(0);
            let mut ran = 0usize;
            let mut first_elapsed = Duration::ZERO;
            let mut first_waited = Duration::ZERO;
            for i in 0..4 {
                let t0 = Instant::now();
                let res = super::call_about_in(
                    super::QueueConfig {
                        dir_path: &path,
                        places: 1..=2,
                        quiet: Duration::from_millis(80),
                        max_wait: Duration::from_millis(500),
                        waited: &waited,
                    },
                    || {
                        if worker_abort.load(Ordering::SeqCst) {
                            Err(super::invalid("watchdog aborted wait"))
                        } else {
                            Ok(())
                        }
                    },
                    || {
                        super::tell_once_with(&told_flag, || {
                            told_count.fetch_add(1, Ordering::SeqCst);
                        });
                    },
                    || {
                        ran += 1;
                        Ok(())
                    },
                    |()| Ok(()),
                    |e| e,
                );
                if i == 0 {
                    first_elapsed = t0.elapsed();
                    first_waited = super::waited_from(&waited);
                }
                res.unwrap();
            }
            let _ = tx.send((
                first_elapsed,
                super::waited_from(&waited) - first_waited,
                ran,
                told_count.load(Ordering::SeqCst),
            ));
        });
        let outcome = rx.recv_timeout(Duration::from_secs(6));
        if outcome.is_err() {
            abort.store(true, Ordering::SeqCst);
        }
        for child in [&mut h1, &mut h2] {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = worker.join();
        let (first_elapsed, waited_after_first, ran, told_count) =
            outcome.expect("multi-call offline wait exceeded 6 s watchdog");
        assert!(both_stopped);
        assert_eq!(ran, 4);
        assert_eq!(told_count, 1);
        assert!(
            first_elapsed >= Duration::from_millis(450),
            "first call should wait the command cap: {first_elapsed:?}"
        );
        // Without the whole-command cap, calls 2..=4 each wait 500 ms and add it to the count. The
        // time that they take says less: on a busy computer it is long also without a wait.
        assert_eq!(
            waited_after_first,
            Duration::ZERO,
            "subsequent calls waited again instead of sharing the command cap"
        );
    }

    /// A removal stopped in the wait for a place says that its service never ran, so `prune` does
    /// not take the deletion by another command for its own. An error of a service that ran does
    /// not say so.
    #[test]
    fn only_a_removal_that_never_started_says_so() {
        use std::{cell::Cell, sync::atomic::AtomicU64, time::Duration};
        let dir = private_tempdir();
        seed_slots(dir.path());
        let asked = |job: Job, stop: bool, fail: bool| {
            let ran = Cell::new(false);
            let queue = super::QueueConfig {
                dir_path: dir.path(),
                places: job.places(super::SLOTS),
                quiet: Duration::ZERO,
                max_wait: Duration::from_secs(60),
                waited: &AtomicU64::new(0),
            };
            let stop = || match stop {
                true => Err(invalid("Interrupted while waiting for an offline command.")),
                false => Ok(()),
            };
            let service = || {
                ran.set(true);
                match fail {
                    true => Err(invalid("cannot start systemd-run")),
                    false => Ok(()),
                }
            };
            let finish = |()| Err::<(), _>(invalid("The offline yard ended without an answer."));
            let e = super::call_about_in(
                queue,
                stop,
                || (),
                service,
                finish,
                |e| super::not_started(job, e),
            );
            (e.unwrap_err().code, ran.get())
        };
        let not = super::NOT_STARTED.to_owned();
        let other = "handover-invalid".to_owned();
        assert_eq!(asked(Job::Confirm, true, false), (not.clone(), false));
        assert_eq!(asked(Job::Confirm, false, true), (not, true));
        assert_eq!(asked(Job::Confirm, false, false), (other.clone(), true));
        // Other jobs keep the code that their callers know.
        assert_eq!(asked(Job::Recheck, true, false), (other.clone(), false));
        assert_eq!(asked(Job::Handover, false, true), (other, true));
    }

    #[test]
    fn ctrl_c_in_wait_or_stop_ends_the_queue_wait_immediately() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        let long = Duration::from_secs(30);
        let _first = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {})
            .unwrap()
            .unwrap();
        let _second = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {})
            .unwrap()
            .unwrap();
        let path = dir.path().to_owned();
        let test = std::thread::spawn(move || {
            terminal::hold_interrupts();
            let (send, answer) = std::sync::mpsc::channel();
            let waiting = Arc::new(AtomicBool::new(false));
            let flag = waiting.clone();
            let worker = std::thread::spawn(move || {
                // Bounded max_wait ensures a missing Ctrl-C check fails fast instead of hanging.
                let res = super::acquire_place_in(
                    &path,
                    2,
                    Duration::from_millis(50),
                    Duration::from_secs(4),
                    super::stop_waiting,
                    || {
                        flag.store(true, Ordering::SeqCst);
                    },
                )
                .map(|place| place.is_some());
                let _ = send.send(res);
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while !waiting.load(Ordering::SeqCst) {
                assert!(Instant::now() < deadline, "worker never entered wait");
                std::thread::sleep(Duration::from_millis(10));
            }
            let began = Instant::now();
            // SAFETY: takes a plain signal number.
            assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
            let (reply, interrupted) = wait_or_stop(&answer);
            worker.join().unwrap();
            assert!(interrupted);
            assert!(matches!(reply, Some(Err(_))), "{reply:?}");
            assert!(began.elapsed() < Duration::from_secs(10));
        });
        test.join().unwrap();
        assert!(!super::STOPPING.load(Ordering::SeqCst));
    }

    #[test]
    fn wait_notice_is_printed_at_most_once_per_command() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let flag = AtomicBool::new(false);
        let count = AtomicUsize::new(0);
        for _ in 0..5 {
            super::tell_once_with(&flag, || {
                count.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unlinked_and_replaced_slot_file_is_reopened_before_locking() {
        use std::{
            os::unix::fs::OpenOptionsExt,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        let slot2 = dir.path().join("sandyard-offline-2.lock");
        let old1 = File::options().read(true).write(true).open(&slot1).unwrap();
        old1.lock().unwrap();
        let hold2 = File::options().read(true).write(true).open(&slot2).unwrap();
        hold2.lock().unwrap();

        let waiting = Arc::new(AtomicBool::new(false));
        let flag = waiting.clone();
        let acquired = Arc::new(AtomicBool::new(false));
        let got = acquired.clone();
        let path = dir.path().to_owned();
        let waiter = std::thread::spawn(move || {
            let place = super::acquire_place_in(
                &path,
                2,
                Duration::from_millis(60),
                Duration::from_secs(15),
                || Ok(()),
                || {
                    flag.store(true, Ordering::SeqCst);
                },
            )
            .unwrap();
            got.store(place.is_some(), Ordering::SeqCst);
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !waiting.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "waiter never entered loop");
            std::thread::sleep(Duration::from_millis(10));
        }

        // Replace slot 1 with a new inode and lock the new inode before releasing the stale one.
        std::fs::remove_file(&slot1).unwrap();
        let new1 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&slot1)
            .unwrap();
        new1.try_lock().unwrap();
        old1.unlock().unwrap();
        drop(old1);

        // Waiter must detect the stale inode and stay blocked on `new1`.
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !acquired.load(Ordering::SeqCst),
            "waiter accepted a lock on an unlinked slot file"
        );
        new1.unlock().unwrap();
        drop(new1);
        waiter.join().unwrap();
        assert!(acquired.load(Ordering::SeqCst));
        hold2.unlock().unwrap();
        drop(hold2);
    }

    #[test]
    fn call_about_acquires_place_and_drops_it_before_cleanup() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::{Duration, Instant},
        };
        let dir = private_tempdir();
        seed_slots(dir.path());
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        let slot2 = dir.path().join("sandyard-offline-2.lock");
        let h1 = File::options().read(true).write(true).open(&slot1).unwrap();
        let h2 = File::options().read(true).write(true).open(&slot2).unwrap();
        h1.lock().unwrap();
        h2.lock().unwrap();

        let waiting = Arc::new(AtomicBool::new(false));
        let entered_service = Arc::new(AtomicBool::new(false));
        let flag = waiting.clone();
        let entered = entered_service.clone();
        let path = dir.path().to_owned();
        let s1 = slot1.clone();
        let s2 = slot2.clone();
        let worker = std::thread::spawn(move || {
            let waited = std::sync::atomic::AtomicU64::new(0);
            super::call_about_in(
                super::QueueConfig {
                    dir_path: &path,
                    places: 1..=2,
                    quiet: Duration::from_millis(60),
                    max_wait: Duration::from_secs(15),
                    waited: &waited,
                },
                || Ok(()),
                || {
                    flag.store(true, Ordering::SeqCst);
                },
                || {
                    entered.store(true, Ordering::SeqCst);
                    // While `run_service` executes, our place must be held (at least one slot busy).
                    let f1 = File::options().read(true).write(true).open(&s1).unwrap();
                    let f2 = File::options().read(true).write(true).open(&s2).unwrap();
                    assert!(
                        f1.try_lock().is_err() || f2.try_lock().is_err(),
                        "call_about ran service without holding an offline place"
                    );
                    Ok(())
                },
                |()| {
                    // During `finish` (`whole_answer`), our place must already be released so
                    // interrupted cleanup can never hold an offline place while locking a yard.
                    let f1 = File::options().read(true).write(true).open(&s1).unwrap();
                    assert!(
                        f1.try_lock().is_ok(),
                        "offline place was still held during cleanup"
                    );
                    f1.unlock().unwrap();
                    Ok(42u32)
                },
                |e| e,
            )
            .unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !waiting.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "call_about never waited");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !entered_service.load(Ordering::SeqCst),
            "call_about entered service while both places were held"
        );
        h1.unlock().unwrap();
        drop(h1);
        assert_eq!(worker.join().unwrap(), 42);
        h2.unlock().unwrap();
        drop(h2);
    }

    #[test]
    fn systemd_run_command_sets_cpu_weight_20_and_keeps_limits() {
        let cmd = super::systemd_run_command(
            "sandyard-offline-123.service",
            &super::LIMITS,
            std::ffi::OsStr::new("/run/user/1000"),
            "/usr/bin/sandyard",
        );
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for expected in [
            "--unit=sandyard-offline-123.service",
            "MemorySwapMax=0",
            "OOMPolicy=kill",
            "KillMode=control-group",
            "TimeoutStopSec=2",
            "--property=MemoryMax=2147483648",
            "--property=TasksMax=64",
            "--property=CPUQuota=100%",
            "--property=CPUWeight=20",
            "--property=RuntimeMaxSec=900",
        ] {
            assert!(
                args.iter().any(|a| a == expected),
                "missing {expected}: {args:?}"
            );
        }
    }

    #[test]
    fn unsafe_offline_slot_files_are_refused() {
        use std::{
            os::unix::fs::{PermissionsExt, symlink},
            time::Duration,
        };
        let dir = private_tempdir();
        let long = Duration::from_secs(1);
        let missing = dir.path().join("no-such-runtime");
        let err = super::acquire_place_in(&missing, 2, long, long, || Ok(()), || {}).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::LimitsNotEnforced);
        assert!(err.hint.unwrap().contains("systemd of your user"));

        // Non-0700 folder is refused.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {}).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::UnsafeFolder);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        // Symlink in place of a slot file is refused.
        let target = dir.path().join("target");
        std::fs::write(&target, "").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let slot1 = dir.path().join("sandyard-offline-1.lock");
        symlink(&target, &slot1).unwrap();
        let err = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {}).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::UnsafeFolder);
        std::fs::remove_file(&slot1).unwrap();

        // Hard link (nlink == 2) is refused.
        std::fs::hard_link(&target, &slot1).unwrap();
        let err = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {}).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::UnsafeFolder);
        std::fs::remove_file(&slot1).unwrap();
        std::fs::remove_file(&target).unwrap();

        // Group/world-readable slot file is refused.
        std::fs::write(&slot1, "").unwrap();
        std::fs::set_permissions(&slot1, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = super::acquire_place_in(dir.path(), 2, long, long, || Ok(()), || {}).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::UnsafeFolder);
    }

    #[test]
    fn offline_cpu_weight_readback_enforces_exact_weight() {
        let dir = private_tempdir();
        let weight = dir.path().join("cpu.weight");
        std::fs::write(&weight, "20\n").unwrap();
        super::check_cpu_weight(dir.path()).unwrap();
        for bad in ["100\n", "50\n", "1\n", "0\n", "max\n"] {
            std::fs::write(&weight, bad).unwrap();
            let err = super::check_cpu_weight(dir.path()).unwrap_err();
            assert_eq!(err.kind, crate::types::RefusalKind::LimitsNotEnforced);
            assert!(err.message.contains("cpu.weight expected 20"), "{err}");
        }
        std::fs::remove_file(&weight).unwrap();
        let err = super::check_cpu_weight(dir.path()).unwrap_err();
        assert_eq!(err.kind, crate::types::RefusalKind::LimitsNotEnforced);
        assert!(err.message.contains("Cannot read cpu.weight"), "{err}");
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .contains("the cpu controller")
        );
    }

    /// After a task, Sandyard looks at the work while it still holds Ctrl-C and the other signals
    /// that ended the run. A new one of them ends that look at once: Ctrl-C, `SIGTERM` and a closed
    /// terminal. The one that stopped the run ends nothing more. Its own process holds the signals,
    /// so the test runs itself again.
    #[test]
    fn a_new_stop_ends_the_look_after_a_task() {
        const INNER: &str = "SANDYARD_TEST_TASK_LOOK";
        if std::env::var_os(INNER).is_none() {
            let name = "offline::tests::a_new_stop_ends_the_look_after_a_task";
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(INNER, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("each stop counted"));
            return;
        }
        let _line = terminal::StopLine::open().unwrap();
        // The Ctrl-C that stopped the run came before.
        // SAFETY: takes a plain signal number, and the stop line has its handler.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        assert!(terminal::StopLine::was_asked());
        let slow = |answer: SandyardResult<u32>| {
            let (send, got) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let end = Instant::now() + Duration::from_millis(300);
                // A service that is stopped answers at once.
                while Instant::now() < end
                    && !super::STOPPING.load(std::sync::atomic::Ordering::SeqCst)
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = send.send(answer);
            });
            got
        };
        let by_the_end = terminal::StopLine::times_asked();
        let answer = slow(Ok(7));
        assert_eq!(super::task_answer(&answer, by_the_end).unwrap(), 7);
        // A second one between the start of the look and its first look at the answer.
        let answer = slow(Ok(7));
        // SAFETY: as above.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        let began = Instant::now();
        let got = super::task_answer(&answer, by_the_end);
        assert!(got.is_err(), "before the wait: {got:?}");
        assert!(began.elapsed() < Duration::from_millis(250));
        std::thread::sleep(Duration::from_millis(350));
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let answer = slow(Ok(7));
            let asks = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                // SAFETY: as above.
                assert_eq!(unsafe { libc::raise(signal) }, 0);
            });
            let by_the_end = terminal::StopLine::times_asked();
            let began = Instant::now();
            let got = super::task_answer(&answer, by_the_end);
            asks.join().unwrap();
            assert!(got.is_err(), "{signal}: {got:?}");
            assert!(began.elapsed() < Duration::from_millis(250), "{signal}");
        }
        println!("each stop counted");
    }

    /// When the systemd of the user cannot be reached, an offline command says what helps in the words
    /// of every other command for that cause, and no hint of another system. The controls: another
    /// failure keeps the hint of its command.
    #[test]
    fn an_offline_command_names_what_helps_when_systemd_cannot_be_reached() {
        let session = "Start a new login session as this user, not with `su` or `sudo`.";
        assert_eq!(super::no_runtime_dir().hint.as_deref(), Some(session));
        let dir = private_tempdir();
        let runtime = Some(dir.path());
        let failed =
            "Failed to connect to user scope bus via local transport: No such file or directory";
        for job in [Job::Result, Job::Report, Job::Checkpoint] {
            assert_eq!(super::what_helps(job, failed, runtime), session);
        }
        // Without the signs of Debian there, no word of its package.
        let debian =
            crate::check::system_id(Path::new("/etc/os-release")).as_deref() == Some("debian");
        if !debian {
            fs::create_dir(dir.path().join("systemd")).unwrap();
            fs::write(dir.path().join("systemd/private"), "").unwrap();
            assert_eq!(super::what_helps(Job::Result, failed, runtime), session);
        }
        let other = "Job for sandyard-offline-1.service failed.";
        assert!(super::what_helps(Job::Result, other, runtime).starts_with("Try again."));
        let report = super::what_helps(Job::Report, other, runtime);
        assert!(
            report.starts_with("To see the work in the yard: "),
            "{report}"
        );
    }
}
