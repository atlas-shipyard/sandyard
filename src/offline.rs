//! One offline command inside an already limited service.
use crate::{
    doorway, folders, nono,
    nono_words::{DUPLICATE, DUPLICATED},
    printed, service, terminal,
    types::*,
    wall,
};
use std::{
    env, fs,
    io::{self, BufRead, Read, Write},
    os::{fd::AsFd, unix::process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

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
    run_watched(spec, binary, scratch, || Ok(()), read)
}

pub(crate) fn run_watched(
    spec: OfflineYardSpec,
    binary: &CheckedFile,
    scratch: &Path,
    check: impl Fn() -> SandyardResult<()>,
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    service::verify_active_cgroup_limits(&spec.limits)?;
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
        .stdin(match &spec.plan {
            OfflinePlan::Merge(input) => input.try_clone().map_err(invalid)?.into(),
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
    cmd.args([
        "--remount-ro",
        "/etc",
        "--dir",
        "/run/nono-home",
        "--dir",
        "/run/sandyard",
    ]);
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
    cmd.args(["--dir", "/work/shop"]);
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
    cmd.args(["--", program]).args(nono::build_nono_args(
        Path::new("/run/profile.json"),
        true,
        &command,
    ));
    // SAFETY: only async-signal-safe fcntl runs after fork. All handles stay live through spawn.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(invalid)?;
    let time_until = limit(Instant::now() + spec.time_limit, spec.time_limit);
    let until = || {
        time_until()?;
        check()
    };
    let stderr = child.stderr.take().unwrap();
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
            std::thread::sleep(LOOK);
            if let Err(reason) = until() {
                result = Err(reason);
            }
        }
        if result.is_err() {
            // Bubblewrap takes everything in the yard along.
            let _ = child.kill();
        }
        (result, errors.join().expect("stderr reader"))
    });
    let status = child.wait().map_err(invalid)?;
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
/// The text of a report can name many files with long paths.
const REPLY: u64 = 4 << 20;
/// The hidden word for [`role`]. It is also how a start recognizes the process.
pub(crate) const ROLE: &str = "internal-offline";
const LIMITS: YardLimits = YardLimits {
    memory_bytes: 2 << 30,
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
    /// Only counts what every copy of the yard holds, for `sandyard delete`.
    Look { seconds: u64 },
    /// Duplicates one copy of the yard into a new checkpoint folder.
    Checkpoint,
    /// Duplicates the newest checkpoint of one copy into a fresh folder and swaps it in.
    Undo,
}

impl Job {
    fn limits(self) -> YardLimits {
        match self {
            Self::Handover | Self::Checkpoint | Self::Undo => LIMITS,
            Self::Report => Self::Look { seconds: 120 }.limits(),
            Self::Look { seconds } => YardLimits {
                runtime_limit_secs: seconds,
                ..LIMITS
            },
        }
    }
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
}

fn encode(value: &impl serde::Serialize, limit: u64) -> SandyardResult<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(invalid)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(format!("Offline message exceeds {limit} bytes.")));
    }
    Ok(bytes)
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
            .take(MESSAGE + 1)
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
        let project = match request.job {
            Job::Handover | Job::Report => {
                crate::yards::identify_project_to_use(&request.paths, &request.project)?
            }
            Job::Checkpoint | Job::Undo => crate::yards::identify_project(&request.project)?,
            Job::Look { .. } => crate::yards::identify_project_of(
                &request.paths,
                &request.project,
                Some(&request.yard),
            )?,
        };
        let (layout, lock) =
            crate::yards::lock_existing_yard(&request.paths, &project, None, Some(&request.yard))?;
        match request.job {
            Job::Handover => serde_json::to_value(crate::handover::handover_locked(
                &layout,
                &lock,
                &limits,
                &request.nono,
                true,
            )?),
            Job::Report => serde_json::to_value(crate::report::after_a_run_locked(
                &layout,
                &lock,
                &limits,
                &request.nono,
            )?),
            Job::Look { .. } => serde_json::to_value(crate::delete::look_locked(
                &layout,
                &lock,
                &limits,
                &request.nono,
            )?),
            Job::Checkpoint => serde_json::to_value(crate::checkpoint::checkpoint_locked(
                &request.paths,
                &project,
                &layout,
                &lock,
                &limits,
                &request.nono,
            )?),
            Job::Undo => serde_json::to_value(crate::checkpoint::undo_locked(
                &request.paths,
                &project,
                &layout,
                &lock,
                &limits,
                &request.nono,
            )?),
        }
        .map_err(invalid)
    };
    io::stdout()
        .write_all(&encode(&work(), REPLY)?)
        .map_err(invalid)
}

pub(crate) fn start(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<HandoverSummary> {
    call(Job::Handover, paths, yard, project)
}

/// The text for [`crate::report::after_a_run`].
pub(crate) fn report(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<String> {
    call(Job::Report, paths, yard, project)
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

/// Duplicates one copy of the yard into a new checkpoint folder inside the offline service.
pub(crate) fn checkpoint(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<String> {
    call(Job::Checkpoint, paths, yard, project)
}

/// Duplicates the newest checkpoint of one copy into a fresh folder and swaps it in.
pub(crate) fn undo(paths: &SandyardPaths, yard: &YardId, project: &Path) -> SandyardResult<String> {
    call(Job::Undo, paths, yard, project)
}

fn call<T: serde::de::DeserializeOwned>(
    job: Job,
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
) -> SandyardResult<T> {
    // The same question as before a run, because an offline yard needs the same helper and rule.
    if let Some(problem) = crate::setup::installation_problem() {
        return Err(problem);
    }
    let limits = job.limits();
    let mut request = encode(
        &Request {
            job,
            paths: paths.clone(),
            yard: yard.clone(),
            project: project.into(),
            nono: nono::locate_and_verify_nono()?.path().into(),
            place: printed::place(),
        },
        MESSAGE,
    )?;
    request.push(b'\n');
    let exe = env::current_exe().map_err(invalid)?;
    let program = crate::service::executable(&exe)?;
    let mut command = Command::new("/usr/bin/systemd-run");
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env(
            "XDG_RUNTIME_DIR",
            env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| invalid("No user runtime directory."))?,
        )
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
        .arg(format!("--unit=sandyard-offline@{}", std::process::id()))
        .arg(format!("--property=MemoryMax={}", limits.memory_bytes))
        .arg(format!("--property=TasksMax={}", limits.max_processes))
        .arg(format!("--property=CPUQuota={}%", limits.cpu_quota_percent))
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
    let mut child = command
        .args([program, ROLE])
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
            let _ = input.write_all(&request);
            let ended = child.wait();
            drop(input);
            ended
        });
        let reader = scope.spawn(|| bounded(errors, MESSAGE));
        let (done, wait) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            if matches!(
                wait.recv_timeout(std::time::Duration::from_secs(10)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                // Nobody may hear it any more, and `eprintln!` would panic.
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    match job {
                        Job::Handover =>
                            "Sandyard is still preparing the commits for review. Ctrl-C ends this \
                             command, and nothing is lost.",
                        Job::Report =>
                            "Sandyard is still looking at the work in the yard. Ctrl-C ends only \
                             this look, and nothing is lost.",
                        Job::Look { .. } =>
                            "Sandyard is still looking for work in the yard. Ctrl-C ends this \
                             command, and nothing is lost.",
                        Job::Checkpoint =>
                            "Sandyard is still saving the checkpoint. Ctrl-C ends this command, \
                             and the copy stays as it is.",
                        Job::Undo =>
                            "Sandyard is still restoring the checkpoint. Ctrl-C ends this \
                             command, and the old copy stays as it was.",
                    }
                );
            }
        });
        let reply = bounded(output, REPLY);
        drop(done);
        (ended.join().unwrap(), reply, reader.join().unwrap())
    });
    let ended = ended.map_err(invalid)?;
    if !ended.success() {
        // The service was stopped in the middle, and what it has written can be large. A look
        // writes next to nothing, and it removes nothing.
        if matches!(job, Job::Handover | Job::Report)
            && let Ok(project) = crate::yards::identify_project(project)
            && let Ok((layout, lock)) =
                crate::yards::lock_existing_yard(paths, &project, None, Some(yard))
            && let Err(e) = crate::handover::cleanup_handover(&layout, &lock)
        {
            let _ = writeln!(
                io::stderr(),
                "Sandyard could not delete the unfinished review: {}",
                e.message
            );
        }
        if matches!(job, Job::Checkpoint | Job::Undo)
            && let Ok(project) = crate::yards::identify_project(project)
            && let Ok((layout, lock)) =
                crate::yards::lock_existing_yard(paths, &project, None, Some(yard))
            && let Err(e) = crate::checkpoint::cleanup_interrupted(&layout, &lock)
        {
            let _ = writeln!(
                io::stderr(),
                "Sandyard could not delete the unfinished checkpoint files: {}",
                e.message
            );
        }
        let text = crate::escape::escape_untrusted(&log?, 2048);
        let end = how_it_ended(&ended, &text);
        let what = match job {
            Job::Checkpoint => "The offline yard, which saves the checkpoint,",
            Job::Undo => "The offline yard, which restores the checkpoint,",
            _ => "The offline yard, in which Git reads the agent's copy,",
        };
        return Err(invalid(format!("{what} {end}")).with_hint(match job {
            // `diff` has more time, and the run is over.
            Job::Report => format!(
                "To see the work in the yard: {}",
                printed::here("sandyard diff")
            ),
            _ => "Try again. `sandyard check` says whether the walls work on this computer.".into(),
        }));
    }
    serde_json::from_slice(&received?).map_err(invalid)?
}

/// The end of the sentence about the offline yard. `text` is what `systemd-run` has said.
fn how_it_ended(ended: &std::process::ExitStatus, text: &str) -> String {
    use std::os::unix::process::ExitStatusExt;
    match () {
        () if text.contains("oom-kill") => "needed more memory than it may use.".into(),
        () if text.contains("timeout") => "needed more time than it may use.".into(),
        // Then the text has only the name of the service.
        () if ended.signal().is_some() => "was ended by another program.".into(),
        () => format!("ended with an error: {text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::how_it_ended;

    #[test]
    fn the_end_of_the_offline_yard_is_named_in_plain_words() {
        use std::{os::unix::process::ExitStatusExt, process::ExitStatus};
        let name = "Running as unit: sandyard-offline@1.service; invocation ID: 1";
        let (killed, failed) = (ExitStatus::from_raw(9), ExitStatus::from_raw(1 << 8));
        assert_eq!(how_it_ended(&killed, name), "was ended by another program.");
        assert_eq!(
            how_it_ended(&failed, "broken"),
            "ended with an error: broken"
        );
        assert!(how_it_ended(&failed, "result 'oom-kill'").contains("more memory"));
        assert!(how_it_ended(&failed, "result 'timeout'").contains("more time"));
    }
}
