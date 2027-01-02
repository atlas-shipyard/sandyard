//! Transient systemd user service launch, start-spec persistence, cgroup limit readback,
//! and `ExecStopPost` cleanup.

use std::path::Path;

use crate::terminal::{LateEnd, StopLine, asked_to_end};
use crate::types::{
    ProbeKind, ProbeReport, ProbeStatus, Refusal, RunId, SandyardResult, ServiceSpec,
    SupervisorStartSpec, YardLimits,
};

/// Handle referencing an active transient systemd user service for one yard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceHandle {
    unit_name: String,
    run_id: RunId,
}

impl ServiceHandle {
    pub fn unit_name(&self) -> &str {
        &self.unit_name
    }

    pub fn run_id(&self) -> &RunId {
        &self.run_id
    }

    /// Stops this transient systemd user service.
    pub fn stop(&self) -> SandyardResult<()> {
        stop_yard_service(&self.run_id)
    }
}

/// Computes the transient systemd unit name for a run identifier.
pub fn unit_name_for_run(run_id: &RunId) -> String {
    format!("sandyard-{}.service", run_id.as_str())
}

/// The control group of a run, where systemd puts the services of Sandyard. Found without asking
/// systemd, so a look costs nothing.
pub(crate) fn group_of_run(run_id: &RunId) -> SandyardResult<PathBuf> {
    Ok(slice_dir()?.join(unit_name_for_run(run_id)))
}

/// The control group of the slice of all yards, found in the same way.
pub(crate) fn slice_dir() -> SandyardResult<PathBuf> {
    let uid = fs::metadata("/proc/self").map_err(error)?.uid();
    let user = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service");
    Ok(Path::new(&user).join(crate::budget::SLICE))
}

/// Whether a program is still in this group or below it. A group that is gone has none. The one
/// answer for a held yard: Linux can hold a program after its run, for example while it waits for
/// a disk that does not answer, and nothing can end it.
pub(crate) fn has_programs(group: &Path) -> bool {
    match fs::read_to_string(group.join("cgroup.events")) {
        Ok(events) => !events.lines().any(|line| line == "populated 0"),
        // systemd can remove the group between the open and the read.
        Err(e) => !(e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENODEV)),
    }
}

use crate::{
    folders::{
        anchor, at, error, optional_anchor, pinned, private, refuse, remove_child,
        remove_dir_no_follow,
    },
    memory::SliceLook,
    test::copy::{COPY, HOME},
    types::{EndReason, MemoryCause, RefusalKind, SandyardPaths, YardId, escape_control_chars},
    yards::{
        busy, collect, collect_test_folder, in_use, names, optional, regular, resolved, wait_lock,
    },
};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

/// systemd gives this time to the programs of a yard, and then again to the cleanup.
const STOP_SECS: u64 = 15;
/// The supervisor ends a run itself when its time limit is over. systemd ends the service only so
/// much later: the end of the run has this room, and a supervisor that hangs still ends.
pub const END_ROOM_SECS: u64 = 30;

/// The `RuntimeMaxUSec` of the service of a run with this time limit.
pub fn safety_net_usec(secs: u64) -> Option<u64> {
    secs.checked_add(END_ROOM_SECS)?.checked_mul(1_000_000)
}

/// Only these two errors leave open whether systemd has received a request.
const NO_ANSWER: &str = "User systemd did not answer within five seconds.";
const LOST: &str = "Connection reset by peer";
/// For a wait that ran out, which a busy computer explains and nothing else is known to.
const NOT_IN_TIME: &str = "Try again when the computer is less busy. If it fails the same way, \
                           report the problem with this message.";
/// Without version 2 of control groups there is no group to look at, however long one waits.
const NO_CGROUP2: &str = "This computer does not use version 2 of control groups, which Sandyard \
                          needs to limit memory and processors. Remove a boot option that \
                          switches it off, such as `systemd.unified_cgroup_hierarchy=0`, and \
                          restart the computer.";

fn limits(reason: &str) -> Refusal {
    Refusal::new(RefusalKind::LimitsNotEnforced, reason)
}

fn read_private<T: serde::de::DeserializeOwned>(path: &Path) -> SandyardResult<T> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(error)?;
    regular(&file)?;
    serde_json::from_reader(io::BufReader::new(file))
        .map_err(|_| refuse("Invalid private run file."))
}

fn publish(path: &Path, value: &impl serde::Serialize) -> io::Result<()> {
    write_record(path, value, libc::RENAME_NOREPLACE)
}

fn write_record(path: &Path, value: &impl serde::Serialize, flags: u32) -> io::Result<()> {
    let tmp = path.with_extension("writing");
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        regular(&f).map_err(|e| io::Error::other(e.message))?;
        serde_json::to_writer(&mut f, value)?;
        f.flush()?;
        let from = CString::new(tmp.as_os_str().as_bytes())?;
        let to = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: both paths are live C strings under the pinned directory.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn run_file(path: &Path) -> SandyardResult<(File, PathBuf)> {
    let dir = anchor(
        path.parent()
            .ok_or_else(|| refuse("Missing runtime directory."))?,
    )?;
    private(&dir)?;
    let file = pinned(&dir).join(
        path.file_name()
            .ok_or_else(|| refuse("Missing filename."))?,
    );
    Ok((dir, file))
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
struct Record {
    yards_dir: PathBuf,
    yard_id: YardId,
    staging: bool,
    /// The run is a test. It has a folder of its own, [`SandyardPaths::test_dir`], and only holds the
    /// yard. An older Sandyard passes over this field and leaves the folder there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    test: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oom: Option<GroupKill>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct GroupKill {
    run: RunId,
    invocation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cause: Option<MemoryCause>,
}

/// The yard of a running service, for a message. Nothing when its record cannot be read.
pub(crate) fn yard_of_unit(unit: &str) -> Option<YardId> {
    let id = unit.strip_prefix("sandyard-")?.strip_suffix(".service")?;
    let id = RunId::new(id).ok()?;
    let path = SandyardPaths::from_env().ok()?.run_spec_path(&id);
    let (_dir, file) = run_file(&path).ok()?;
    let record: Record = read_private(&file.with_extension("stage")).ok()?;
    Some(record.yard_id)
}

fn validate(
    spec: &SupervisorStartSpec,
    path: &Path,
    paths: &SandyardPaths,
) -> SandyardResult<Record> {
    let layout = &spec.layout;
    // Only the folder of this very run, and only its own parts of it.
    let own = paths.test_dir(&spec.run_id);
    let test = layout.yard_dir == own
        && layout.staging_dir.is_none()
        && layout.copy_dir == own.join(COPY)
        && layout.yard_home == own.join(HOME);
    if path != paths.run_spec_path(&spec.run_id)
        || spec.socket_path != paths.run_socket_path(&spec.run_id)
        || !(test || layout.yard_dir == paths.yard_dir(&layout.yard_id))
        || layout
            .staging_dir
            .as_ref()
            .is_some_and(|p| *p != paths.yards_dir.join(format!(".tmp-{}", layout.yard_id)))
    {
        return Err(refuse("Start message does not match the run or yard path."));
    }
    Ok(Record {
        yards_dir: paths.yards_dir.clone(),
        yard_id: layout.yard_id.clone(),
        staging: layout.staging_dir.is_some(),
        test,
        oom: None,
    })
}

/// Publish the recovery record first so even an unreadable message can be cleaned up.
pub fn write_start_spec(spec: &SupervisorStartSpec, path: &Path) -> SandyardResult<()> {
    let record = validate(spec, path, &resolved(&spec.paths)?)?;
    let (_dir, file) = run_file(path).map_err(at(path))?;
    let recovery = file.with_extension("stage");
    publish(&recovery, &record)
        .map_err(error)
        .map_err(at(path))?;
    if let Err(e) = publish(&file, spec) {
        unlink(&recovery)?;
        return Err(at(path)(error(e)));
    }
    Ok(())
}

fn checked_start(file: &Path, path: &Path) -> SandyardResult<(SupervisorStartSpec, SandyardPaths)> {
    let spec: SupervisorStartSpec = read_private(file)?;
    let paths = resolved(&spec.paths)?;
    if validate(&spec, path, &paths)? != read_private(&file.with_extension("stage"))? {
        return Err(refuse("Start message and recovery record disagree."));
    }
    Ok((spec, paths))
}

/// Consume the message once, keeping the recovery record until cleanup succeeds.
pub fn read_start_spec(path: &Path) -> SandyardResult<SupervisorStartSpec> {
    let (_dir, file) = run_file(path).map_err(at(path))?;
    let (spec, _) = checked_start(&file, path).map_err(at(path))?;
    fs::remove_file(file).map_err(error)?;
    Ok(spec)
}

fn unlink(file: &Path) -> SandyardResult<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r.map_err(error),
    }
}

pub fn run_cleanup_role(id: &RunId) -> SandyardResult<()> {
    let paths = SandyardPaths::from_env()?;
    // A debug build can hold the command after the end, so a test can look while the service
    // is still ending. A release build ignores the file.
    #[cfg(debug_assertions)]
    hold_cleanup_for_a_test(&paths);
    cleanup(&paths, id).map(|_| ())
}

/// Waits while `test-hold-cleanup` is beside the owner's settings. Gives up after 20 seconds.
#[cfg(debug_assertions)]
fn hold_cleanup_for_a_test(paths: &SandyardPaths) {
    let hold = paths.config_file.with_file_name("test-hold-cleanup");
    if !hold.exists() {
        return;
    }
    let _ = fs::write(paths.config_file.with_file_name("test-cleanup-held"), "");
    let end = Instant::now() + Duration::from_secs(20);
    while hold.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Returns the yard when there was a record, and the result from before anything was removed.
fn cleanup(paths: &SandyardPaths, id: &RunId) -> SandyardResult<Option<CleanedRun>> {
    cleanup_of(paths, id, &crate::memory::orders_file()?, || unit_state(id))
}

fn cleanup_of(
    paths: &SandyardPaths,
    id: &RunId,
    orders: &Path,
    state: impl FnOnce() -> SandyardResult<UnitState>,
) -> SandyardResult<Option<CleanedRun>> {
    let Some(dir) = optional_anchor(&paths.runtime_dir)? else {
        return Ok(None);
    };
    private(&dir)?;
    let root = pinned(&dir);
    let file = root.join(format!("{id}.spec.json"));
    let recovery = file.with_extension("stage");
    // Only contenders for this run wait. Never hold a catalog lock during removal.
    let record = optional(&dir, &format!("{id}.spec.stage"))?;
    let mut recovery_record = None;
    let mut stage = None;
    let mut test = None;
    let mut guard = None;
    if let Some(entry) = record {
        if !entry.metadata().map_err(error)?.is_file() {
            return Err(refuse("Expected a regular cleanup record."));
        }
        let f = File::open(pinned(&entry)).map_err(error)?;
        wait_lock(&f, &format!("the cleanup of the run {id}"))?;
        if f.metadata().map_err(error)?.nlink() == 0 {
            return Ok(None);
        }
        regular(&f)?;
        let r: Record = serde_json::from_reader(&f).map_err(refuse)?;
        guard = Some(f);
        let real = resolved(paths)?;
        let data = real.yards_dir.clone();
        if data != r.yards_dir {
            return Err(refuse(format!(
                "Run {id} expects {:?}, found {data:?}.",
                r.yards_dir
            )));
        }
        if r.test {
            // Another run can have the yard by now. The folder has a lock of its own.
            if let Some(all) = optional_anchor(&real.tests_dir())?
                && in_use(&all, id.as_str())?
            {
                return Err(busy());
            }
            test = Some(real);
        } else if let Some(yards) = optional_anchor(&data)? {
            private(&yards)?;
            let first = format!(".tmp-{}", r.yard_id);
            // In this order, because a first copy is renamed to its yard.
            if (r.staging && in_use(&yards, &first)?) || in_use(&yards, r.yard_id.as_str())? {
                return Err(busy());
            }
            if r.staging {
                stage = Some((yards, data.join(first)));
            }
        }
        recovery_record = Some(r);
    }
    let state = state()?;
    if state.running() && !state.post {
        let stopping = state.active == "deactivating";
        return Err(if stopping { busy() } else { running(id) });
    }
    let keep_record = state.post && state.result != "success";
    let look_path = root.join(format!("{id}.look"));
    let run = recovery_record.as_ref().map(|r| {
        let kill = state.kill(id, r.oom.clone(), &look_path, orders);
        CleanedRun {
            run_id: id.clone(),
            yard_id: r.yard_id.clone(),
            result: state.outcome(id, kill.as_ref()),
        }
    });
    let marker = file.with_extension("cleaning");
    let mark = || -> SandyardResult<()> {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)
        {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                eprintln!("Retrying interrupted cleanup of run {id}.")
            }
            Err(e) => return Err(error(e)),
            Ok(_) => (),
        }
        Ok(())
    };
    if let Some((parent, path)) = stage {
        if !collect(&parent, &path, |dir, name| {
            mark()?;
            remove_child(dir, name)
        })? {
            mark()?;
        }
    } else if let Some(real) = test {
        if !collect_test_folder(&real, id, mark)? {
            mark()?;
        }
    } else {
        mark()?;
    }
    // Read `RUN.look` before removing runtime files so cleanup can distinguish shared-limit from
    // computer OOM kills.
    let slice_look = crate::memory::read_look(&look_path);
    for p in [
        file.with_extension("writing"),
        file,
        root.join(format!("{id}.sock")),
        root.join(format!("{id}.ctl")),
        root.join(format!("{id}.alone")),
    ] {
        unlink(&p)?;
    }
    match root.join(id.as_str()).symlink_metadata() {
        Ok(m) if m.is_dir() || m.is_symlink() => {
            remove_dir_no_follow(&paths.runtime_dir.join(id.as_str()))?
        }
        Ok(_) => return Err(refuse("Expected a private run directory.")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(error(e)),
    }
    unlink(&marker)?;
    // A failed unit remains queryable until its launcher (or the next command) acknowledges it.
    // Do the cleanup even if the kernel counter cannot be read.
    if state.post
        && state.killed()
        && let Some(cause) = memory_kill_cause(id, &state, slice_look, &look_path)?
        && let Some(mut record) = recovery_record
    {
        let unwritten = unwritten_of_kill(cause, state.exit_ms(), &look_path);
        // Replace the locked record only after cleanup. A waiter on the old
        // inode sees nlink == 0. An interrupted write leaves the original intact.
        record.oom = Some(GroupKill {
            run: id.clone(),
            invocation: state.invocation,
            cause: Some(cause),
        });
        // A full runtime folder does not take the record. The log lies elsewhere, and the
        // launcher finds the cause there, so the error comes only after the log line.
        let recorded = write_record(&recovery, &record, 0).map_err(error);
        // A simultaneous stop or sweep can acknowledge the unit before its
        // launcher asks. Keep the answer in the log too, unless it already
        // has an end from the supervisor. Very early deaths have no log.
        if paths.run_log_path(id).try_exists().map_err(error)? {
            crate::log::finish_run_log_with_cause(
                paths,
                id,
                EndReason::MemoryLimitExceeded,
                Some(cause),
                unwritten,
                None,
            )?;
        }
        recorded?;
    }
    // Another command cleans up, for example `stop`, and lets the service go after that. Nobody could
    // ask for the reason then, so a log that has no last line yet gets it here. A launcher that asks
    // later finds this line. A supervisor that wrote its own is not touched.
    let result = run.as_ref().and_then(|run| run.result.as_ref());
    let reason = result.and_then(|r| r.reason);
    if !state.post
        && run.is_some()
        && paths.run_log_path(id).exists()
        && let Err(e) = crate::log::finish_run_log_with_cause(
            paths,
            id,
            reason.unwrap_or(EndReason::SupervisorError),
            result.and_then(|r| r.memory_cause),
            None,
            None,
        )
    {
        eprintln!(
            "The log of the run {id} did not get its last line. {}",
            e.message
        );
    }
    // Until the reason is written, this file still leads to it.
    unlink(&look_path)?;
    if !keep_record {
        unlink(&recovery)?;
    }
    drop(guard);
    Ok(run)
}

/// A dead run whose files are gone. The caller writes the result into the log of this run,
/// because its unit is forgotten too.
#[derive(Debug)]
pub struct CleanedRun {
    pub run_id: RunId,
    pub yard_id: YardId,
    pub result: Option<ServiceResult>,
}

/// The problems are for the owner. They never stop a command.
#[derive(Debug, Default)]
pub struct Sweep {
    pub cleaned: Vec<CleanedRun>,
    pub problems: Vec<String>,
}

/// Clean up after every dead run that has a record. Only an unsafe runtime folder is an error.
/// If the sweep itself is stopped half way, the results of the runs it has cleaned are lost.
pub fn clean_dead_runs(paths: &SandyardPaths) -> SandyardResult<Sweep> {
    let mut sweep = Sweep::default();
    let Some(dir) = optional_anchor(&paths.runtime_dir)? else {
        return Ok(sweep);
    };
    private(&dir)?;
    for name in names(&dir)? {
        let Some(raw) = name.strip_suffix(".spec.stage") else {
            continue;
        };
        let mut clean = || -> SandyardResult<()> {
            let id = RunId::new(raw)?;
            if let Some(run) = cleanup(paths, &id)? {
                sweep.cleaned.push(run);
                forget_yard_service(&id)?;
            }
            Ok(())
        };
        match clean() {
            Ok(()) => (),
            // A run that lives, also without its launcher, holds its yard.
            Err(e) if e.kind == RefusalKind::YardBusy => (),
            Err(e) if e.kind == RefusalKind::YardRunning => sweep.problems.push(format!(
                "The service of run {raw} is active, but no run holds its yard. To end it: sandyard stop --run {raw}"
            )),
            Err(e) => sweep.problems.push(format!(
                "Could not clean up {}. {}",
                escape_control_chars(&name, false),
                e.message
            )),
        }
    }
    Ok(sweep)
}

pub(crate) fn manager(tool: &str, args: &[&str]) -> SandyardResult<String> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR");
    manager_in(runtime.as_deref().map(Path::new), tool, args)
}

/// The same with another folder for the sockets than the one of this process.
pub(crate) fn manager_in(
    runtime: Option<&Path>,
    tool: &str,
    args: &[&str],
) -> SandyardResult<String> {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.env_clear()
        .args(["--foreground", "-s", "KILL", "5", tool, "--user"]);
    if let Some(runtime) = runtime {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    if tool == "/usr/bin/busctl" {
        cmd.arg("--");
    }
    if LateEnd::is_held() || StopLine::is_held() {
        // The Ctrl-C of the terminal must not end this in the middle: nobody would know whether
        // systemd has started or stopped the service.
        cmd.process_group(0);
    }
    // A test that has failed leaves it poisoned. The cleanup of another one asks here too, and a second panic there
    // would end the whole program before anybody reads the first one.
    #[cfg(test)]
    let _guard = (crate::yards::FORK_GUARD.read()).unwrap_or_else(|poisoned| poisoned.into_inner());
    let out = cmd
        .args(args)
        .output()
        .map_err(|_| limits("Cannot execute systemd client."))?;
    if out.status.signal() == Some(libc::SIGKILL) || matches!(out.status.code(), Some(124 | 137)) {
        return Err(limits(NO_ANSWER).with_hint("Try again when the computer is less busy."));
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = stderr.lines().next().unwrap_or("no diagnostic");
        let refusal = limits(&format!(
            "User systemd refused the operation or is unavailable. {}",
            escape_control_chars(line, false)
        ));
        return Err(refusal.with_hint(what_helps(line, runtime).unwrap_or_else(|| {
            "Run `systemctl --user status` to see whether the systemd of your user works. If it \
             does, report the problem with this message."
                .into()
        })));
    }
    String::from_utf8(out.stdout).map_err(|_| limits("Invalid systemd reply."))
}

/// The longest folder in which the programs of systemd find `systemd/private`: with that name and
/// the zero at its end, the path of a socket has at most 108 bytes. Up to systemd 255 they then try
/// `bus` in the same folder, so there a few bytes more can work.
const LONGEST_RUNTIME_DIR: usize = 107 - "/systemd/private".len();

/// What the owner can do when `line` of a program of systemd means that `runtime` is too long.
/// `below` is what the caller adds to it, in bytes.
pub(crate) fn too_long_for_a_socket(
    line: &str,
    runtime: Option<&Path>,
    below: usize,
) -> Option<String> {
    let most = LONGEST_RUNTIME_DIR - below;
    let runtime = runtime?.as_os_str().as_encoded_bytes();
    let is_it = line.contains("Failed to connect")
        && line.contains("Argument list too long")
        && runtime.len() > most;
    // The path comes last, because the check before a start shows only the first 300 bytes.
    is_it.then(|| {
        format!(
            "Set XDG_RUNTIME_DIR to a shorter folder, usually /run/user/{}. The path of the folder \
             for the sockets of systemd may have {most} bytes, and this one has {}: \
             {}",
            crate::folders::euid(),
            runtime.len(),
            crate::escape::escape_untrusted(runtime, 300)
        )
    })
}

/// What the owner can do when a program of systemd said `line` for a service of this user, if that
/// is known: the same words for the same cause, whichever command meets it.
pub(crate) fn what_helps(line: &str, runtime: Option<&Path>) -> Option<String> {
    too_long_for_a_socket(line, runtime, 0)
        .or_else(|| {
            lacks_the_bus_package_here(line, runtime).then(|| INSTALL_THE_BUS_PACKAGE.into())
        })
        .or_else(|| after_refusal(line).map(str::to_owned))
}

/// The words of [`what_helps`] when the folder for the sockets of the user is not set at all, as
/// after `su` or `sudo`: no program of systemd can connect to the services of the user then.
pub(crate) const NO_USER_SESSION: &str =
    "Start a new login session as this user, not with `su` or `sudo`.";

/// The same for a refusal of a caller that has asked `systemctl` in its own way, in the language C.
pub(crate) fn with_the_reason(refusal: Refusal, stderr: &[u8]) -> Refusal {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR");
    let line = String::from_utf8_lossy(stderr);
    match too_long_for_a_socket(&line, runtime.as_deref().map(Path::new), 0) {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    }
}

/// Debian's cloud images lack the package of the message bus of a user. `systemctl --user` works
/// there, so a new login session alone changes nothing.
const INSTALL_THE_BUS_PACKAGE: &str = "Install the Debian package dbus-user-session: \
     `sudo apt-get install dbus-user-session`. Then sign out everywhere and sign in again, or \
     restart the computer.";

fn lacks_the_bus_package_here(line: &str, runtime: Option<&Path>) -> bool {
    let (os, units) = ("/etc/os-release", "/usr/lib/systemd/user");
    line.contains("Failed to connect")
        && runtime.is_some_and(|dir| lacks_the_bus_package(Path::new(os), Path::new(units), dir))
}

/// Whether that package can be what is missing: the system is Debian, the systemd of the user runs
/// in `runtime`, no bus is beside it, and `units` has nothing that would make one.
fn lacks_the_bus_package(os_release: &Path, units: &Path, runtime: &Path) -> bool {
    crate::check::system_id(os_release).as_deref() == Some("debian")
        && runtime.join("systemd/private").exists()
        && !runtime.join("bus").exists()
        && !units.join("dbus.socket").exists()
}

/// What the owner can do when systemd refuses with this line.
fn after_refusal(line: &str) -> Option<&'static str> {
    if line.contains("Failed to connect") {
        return Some(NO_USER_SESSION);
    }
    // Something else has made the shared slice between our look at it and the start.
    line.contains("Unit sandyard.slice was already loaded").then_some(
        "Try again in a moment. If it fails again, something else uses sandyard.slice. To look: \
         `systemctl --user status sandyard.slice`.",
    )
}

fn text(path: &Path) -> SandyardResult<&str> {
    path.to_str()
        .ok_or_else(|| refuse("A service path is not valid UTF-8."))
}

// Exec*Ex accepts an argv vector. Disable manager expansion even for literal dollar signs.
// Both roles start with a clean environment and only the paths needed to find the run.
fn exec_property(args: &mut Vec<String>, key: &str, argv: &[&str]) -> SandyardResult<()> {
    let mut command = vec![
        "/usr/bin/env".to_owned(),
        "-i".into(),
        "PATH=/usr/bin:/bin".into(),
    ];
    let mut names = vec!["HOME", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_STATE_HOME"];
    // The rule for tool folders must know every place of the owner's settings.
    names.extend(["XDG_CONFIG_HOME", "XDG_CACHE_HOME"]);
    for name in names {
        if let Some(value) = std::env::var_os(name) {
            let value = value
                .to_str()
                .ok_or_else(|| refuse(format!("{name} is not valid UTF-8.")))?;
            command.push(format!("{name}={value}"));
        }
    }
    // The unit test executable enters through libtest instead of main.
    #[cfg(test)]
    if matches!(
        argv.get(1),
        Some(&"internal-cleanup" | &"internal-supervisor")
    ) {
        command.extend([argv[0], "--exact", "service::tests::role", "--"].map(str::to_string));
    }
    command.extend(argv.iter().map(|s| s.to_string()));
    args.extend(
        [
            key,
            "a(sasas)",
            "1",
            "/usr/bin/env",
            &command.len().to_string(),
        ]
        .map(String::from),
    );
    args.extend(command);
    args.extend(["1".into(), "no-env-expand".into()]);
    Ok(())
}

#[cfg(test)]
fn launch(spec: &ServiceSpec, argv: &[&str], post: &[&str]) -> SandyardResult<ServiceHandle> {
    launch_yard(
        spec,
        argv,
        post,
        &crate::types::Rules::default(),
        false,
        || (),
    )
}

fn launch_yard(
    spec: &ServiceSpec,
    argv: &[&str],
    post: &[&str],
    rules: &crate::types::Rules,
    keeps_lock: bool,
    before_request: impl FnOnce(),
) -> SandyardResult<ServiceHandle> {
    let unit_name = unit_name_for_run(&spec.run_id);
    launch_unit(
        &unit_name,
        &spec.limits,
        spec.limits.guaranteed(),
        argv,
        post,
        rules,
        keeps_lock,
        before_request,
    )?;
    Ok(ServiceHandle {
        unit_name,
        run_id: spec.run_id.clone(),
    })
}

/// `place` is the memory that this service needs below the shared limit. With `keeps_lock`, systemd
/// takes one open file from the main process and keeps it until the whole unit has ended, see
/// [`crate::supervisor::closed`]. `before_request` runs when every check has passed, right before
/// systemd is asked. After an error without it, nothing can have started.
#[allow(clippy::too_many_arguments)]
fn launch_unit(
    unit: &str,
    l: &YardLimits,
    place: u64,
    argv: &[&str],
    post: &[&str],
    rules: &crate::types::Rules,
    keeps_lock: bool,
    before_request: impl FnOnce(),
) -> SandyardResult<()> {
    if l.runtime_limit_secs == 0
        || l.memory_bytes == 0
        || l.max_processes == 0
        || l.cpu_quota_percent == 0
    {
        return Err(limits("Limits must be positive."));
    }
    let runtime =
        safety_net_usec(l.runtime_limit_secs).ok_or_else(|| limits("Invalid runtime."))?;
    let mut props = vec![
        ("Slice", "s", crate::budget::SLICE.into()),
        ("Type", "s", "exec".into()),
        ("CollectMode", "s", "inactive".into()),
        ("Restart", "s", "no".into()),
        ("KillMode", "s", "control-group".into()),
        ("TimeoutStopUSec", "t", (STOP_SECS * 1_000_000).to_string()),
        ("MemoryMax", "t", l.memory_bytes.to_string()),
        // The kernel takes file cache from the others first. The next start reads it as the
        // guaranteed part of this yard, so there is no second list that can be wrong.
        ("MemoryLow", "t", l.guaranteed().to_string()),
        ("MemorySwapMax", "t", "0".into()),
        // ExecStopPost must never enter a group the kernel is killing.
        ("OOMPolicy", "s", "continue".into()),
        ("DelegateControllers", "as", "memory".into()),
        ("DelegateSubgroup", "s", "main".into()),
        ("TasksMax", "t", l.max_processes.to_string()),
        (
            "CPUQuotaPerSecUSec",
            "t",
            (u64::from(l.cpu_quota_percent) * 10000).to_string(),
        ),
        ("RuntimeMaxUSec", "t", runtime.to_string()),
        ("StandardOutput", "s", "null".into()),
        ("StandardError", "s", "null".into()),
    ];
    if keeps_lock {
        // Only the supervisor itself is heard. An ordinary run has no such line to systemd at all.
        props.push(("NotifyAccess", "s", "main".into()));
        props.push(("FileDescriptorStoreMax", "u", "1".into()));
    }
    let mut args = [
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        unit,
        "fail",
        &(props.len() + 2).to_string(),
    ]
    .map(String::from)
    .to_vec();
    for (name, ty, value) in props {
        args.extend([name.into(), ty.into()]);
        if ty == "as" {
            args.push("1".into());
        }
        args.push(value);
    }
    exec_property(&mut args, "ExecStartEx", argv)?;
    exec_property(&mut args, "ExecStopPostEx", post)?;
    let limits = crate::budget::limits(rules)?;
    let admission = crate::budget::reserve_shared_slot(place, &limits)?;
    admission.append_slice(&mut args, &limits);
    before_request();
    manager(
        "/usr/bin/busctl",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    Ok(())
}

pub(crate) fn executable(path: &Path) -> SandyardResult<&str> {
    let name = text(path)?;
    if name.contains('=') || name.ends_with(" (deleted)") || !path.is_file() {
        return Err(refuse(format!(
            "Unavailable or ambiguous executable path {path:?}."
        )));
    }
    Ok(name)
}

/// Submit a new transient unit. The launcher waits for readiness on the run socket.
/// After a refusal nothing was started. Without an answer the service is stopped if it is there,
/// but systemd can still receive the request later, and the message says so. The launcher then
/// releases the yard lock and cleans up as after any end, so a late service finds no start file.
pub fn start_yard_service(spec: &ServiceSpec) -> SandyardResult<ServiceHandle> {
    start_yard_service_with(spec, || ())
}

/// The same for a caller that must know whether systemd was asked at all, see [`launch_unit`].
pub(crate) fn start_yard_service_with(
    spec: &ServiceSpec,
    before_request: impl FnOnce(),
) -> SandyardResult<ServiceHandle> {
    let paths = SandyardPaths::from_env()?;
    if paths.run_spec_path(&spec.run_id) != spec.supervisor_spec_path
        || paths.run_socket_path(&spec.run_id) != spec.socket_path
    {
        return Err(refuse("Service paths do not match the run."));
    }
    if spec.slice_name != crate::budget::SLICE {
        return Err(limits("A yard must run in sandyard.slice."));
    }
    let (rules, is_test) = {
        let (_dir, file) = run_file(&spec.supervisor_spec_path)?;
        let (start, frozen) = checked_start(&file, &spec.supervisor_spec_path)?;
        if frozen != resolved(&paths)? || start.effective_rules.rules.limits != spec.limits {
            return Err(limits(
                "Service request does not match the private start file.",
            ));
        }
        let is_test = start.mode == crate::types::RunMode::Test;
        (start.effective_rules.rules, is_test)
    };
    let exe = std::env::current_exe().map_err(error)?;
    let program = executable(&exe)?;
    let id = spec.run_id.as_str();
    launch_yard(
        spec,
        &[
            program,
            "internal-supervisor",
            &format!("--run-id={id}"),
            &format!("--spec={}", text(&spec.supervisor_spec_path)?),
        ],
        &[program, "internal-cleanup", "--", id],
        &rules,
        is_test,
        before_request,
    )
    .map_err(|mut e| {
        if e.message == NO_ANSWER || e.message.contains(LOST) {
            e.message += &format!(" Run {id} may still start.");
            // The launcher holds the yard, so busy only means that the files are left.
            if let Err(stop) = stop_yard_service(&spec.run_id)
                && stop.kind != RefusalKind::YardBusy
            {
                e.message += &format!(" {}", stop.message);
            }
        }
        e
    })
}

/// The manager's outcome after the whole unit, including ExecStopPost, has ended.
#[derive(Debug, PartialEq, Eq)]
pub struct ServiceResult {
    pub result: String,
    /// A group kill confirmed by cleanup, or the runtime limit.
    pub reason: Option<EndReason>,
    /// Why memory ran out, when `reason` is `Some(EndReason::MemoryLimitExceeded)`.
    pub memory_cause: Option<MemoryCause>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

/// Window within which a slice or own local `oom` increment recorded in `RUN.look` still explains
/// this unit's kernel group kill.
///
/// Linux counts first, then writes its report, and only then kills. Each line of the report waits
/// for the console: with a serial console, as on a rented server, Debian 13 needed 206 to 222 ms
/// for a yard with seven programs, and the watch goes on looking all that time.
const OOM_WINDOW_MS: u64 = 2_000;

// Only the stop command in this unit can witness the counter before it
// disappears. An individual oom_kill does not prove the whole yard died.
#[cfg(test)]
fn group_killed(id: &RunId) -> SandyardResult<bool> {
    let events = fs::read_to_string(stopped_unit(id)?.join("memory.events")).map_err(error)?;
    Ok(has_group_kill(&events))
}

fn memory_kill_cause(
    id: &RunId,
    state: &UnitState,
    look: Option<SliceLook>,
    look_path: &Path,
) -> SandyardResult<Option<MemoryCause>> {
    let unit = stopped_unit(id)?;
    let order = crate::memory::order_cause(&unit, look_path)?;
    let oomd_marked = state.managed_oom_kills > 0 || has_oomd_mark(&unit);
    let events = fs::read_to_string(unit.join("memory.events")).map_err(error)?;
    let unit_group_killed = has_group_kill(&events);
    let unit_local_oom = fs::read_to_string(unit.join("memory.events.local"))
        .ok()
        .and_then(|raw| event_count(&raw, "oom "));
    let slice_local_oom = unit
        .parent()
        .and_then(|slice| fs::read_to_string(slice.join("memory.events.local")).ok())
        .and_then(|raw| event_count(&raw, "oom "));
    Ok(classify_memory_kill(
        order,
        oomd_marked,
        unit_group_killed,
        unit_local_oom,
        slice_local_oom,
        look,
        state.exit_ms(),
        state.result == "oom-kill",
    ))
}

/// How much file data was not on the disk yet when Linux ended a yard at its own limit, if that was more
/// than half of the limit. No other end is explained by it.
fn unwritten_of_kill(cause: MemoryCause, exit_ms: u64, look_path: &Path) -> Option<u64> {
    (cause == MemoryCause::OwnLimit)
        .then(|| crate::memory::unwritten_at_the_end(look_path, exit_ms, OOM_WINDOW_MS))
        .flatten()
}

#[allow(clippy::too_many_arguments)]
fn classify_memory_kill(
    order: Option<(MemoryCause, bool)>,
    oomd_marked: bool,
    unit_group_killed: bool,
    unit_local_oom: Option<u64>,
    slice_local_oom: Option<u64>,
    look: Option<SliceLook>,
    exit_ms: u64,
    result_is_oom_kill: bool,
) -> Option<MemoryCause> {
    // 1. An order in `sandyard-orders` that another supervisor carried out is looked at first.
    if let Some((cause, true)) = order {
        return Some(cause);
    }
    // 2. systemd-oomd ends a group without kernel `oom_group_kill`.
    if oomd_marked && !unit_group_killed {
        return Some(MemoryCause::MemoryGuard);
    }
    // 3. Kernel OOM group kill (`oom_group_kill > 0`).
    if unit_group_killed {
        if oomd_marked {
            // Both kernel group-kill and oomd mark are present: say unknown, never guess.
            return Some(MemoryCause::Unknown);
        }
        // Without `RUN.look`, an earlier non-fatal own OOM or slice OOM cannot be told apart from
        // this kill, so say unknown rather than guessing.
        let Some(look) = look else {
            return Some(MemoryCause::Unknown);
        };
        let Some(now_own) = unit_local_oom else {
            return Some(MemoryCause::Unknown);
        };
        let own_moved = now_own > look.own_oom
            || look
                .own_changed_ms
                .is_some_and(|at| exit_ms.saturating_sub(at) <= OOM_WINDOW_MS);
        if own_moved {
            return Some(MemoryCause::OwnLimit);
        }
        return Some(match slice_local_oom {
            Some(now_slice) => {
                let moved_after = now_slice > look.slice_oom;
                let moved_recently = look
                    .slice_changed_ms
                    .is_some_and(|at| exit_ms.saturating_sub(at) <= OOM_WINDOW_MS);
                if moved_after || moved_recently {
                    MemoryCause::SharedLimit
                } else {
                    MemoryCause::Computer
                }
            }
            None => MemoryCause::Unknown,
        });
    }
    // 4. systemd reported `Result=oom-kill`, yet neither order, oomd mark, nor group kill matched.
    if result_is_oom_kill {
        return Some(MemoryCause::Unknown);
    }
    // 5. An order that was taken, and is not known to be carried out: its supervisor may have died
    //    before it ended the yard. A yard that outlives such an order makes it void.
    order.map(|(cause, _)| cause)
}

/// Checks whether `systemd-oomd` left `user.oomd_kill` or `user.oomd_ooms` on `unit` or its
/// `main` subgroup. Never checks `sandyard.slice`, whose marks belong to all yards.
fn has_oomd_mark(unit: &Path) -> bool {
    let main = unit.join("main");
    for dir in [unit, main.as_path()] {
        for attr in [c"user.oomd_kill", c"user.oomd_ooms"] {
            if positive_xattr(dir, attr) {
                return true;
            }
        }
    }
    false
}

fn positive_xattr(path: &Path, attr: &std::ffi::CStr) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = [0u8; 64];
    // SAFETY: `cpath` and `attr` are NUL-terminated C strings, and `buf` is a writable stack
    // buffer of length `buf.len()`.
    let len = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            attr.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len <= 0 {
        return false;
    }
    let raw = &buf[..len as usize];
    std::str::from_utf8(raw)
        .ok()
        .map(str::trim)
        .is_some_and(|val| !val.is_empty() && val != "0")
}

fn event_count(events: &str, prefix: &str) -> Option<u64> {
    events
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .and_then(|count| count.trim().parse::<u64>().ok())
}

/// The group of the service whose stop command this is.
fn stopped_unit(id: &RunId) -> SandyardResult<PathBuf> {
    let group = own_group()?;
    if !group.ends_with(
        Path::new(crate::budget::SLICE)
            .join(unit_name_for_run(id))
            .join(".control"),
    ) {
        return Err(limits("Cleanup outside the control group of its yard."));
    }
    Ok(group.parent().unwrap().to_owned())
}

/// The group of the service in which this supervisor is.
pub(crate) fn unit_of_supervisor() -> SandyardResult<PathBuf> {
    let group = own_group()?;
    let unit = group.parent().filter(|_| group.ends_with("main"));
    Ok(unit
        .ok_or_else(|| limits("Not in the group of a yard."))?
        .to_owned())
}

/// A group in which the memory guard of the system (`systemd-oomd`) ends something when its programs
/// wait for more than `line` percent of the time, for `acts_ms` without a break.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Guarding {
    pub(crate) group: PathBuf,
    pub(crate) line: f64,
    pub(crate) acts_ms: u64,
}

/// The groups around `slice` that the guard watches for waiting programs. The guard itself says what is
/// in force, with everything that the owner has set. When it does not run or only pretends, there are
/// none.
pub(crate) fn guarded_groups(slice: &Path) -> SandyardResult<Vec<Guarding>> {
    let ask = |words: &[&str]| {
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.env_clear().args(["-s", "KILL", "5"]).args(words);
        #[cfg(test)]
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        let out = cmd.stdin(std::process::Stdio::null()).output();
        let out = out.map_err(|_| limits("Cannot execute systemd client."))?;
        let reply = String::from_utf8(out.stdout).ok();
        reply
            .filter(|reply| out.status.success() && !reply.trim().is_empty())
            .ok_or_else(|| limits("The systemd of this computer gave no answer."))
    };
    // The question to the guard could start it.
    let unit = "systemd-oomd.service";
    let state = ask(&[
        "/usr/bin/systemctl",
        "show",
        "-p",
        "ActiveState",
        "--value",
        unit,
    ])?;
    if matches!(state.trim(), "inactive" | "failed") {
        return Ok(Vec::new());
    }
    guarded_in(&ask(&["/usr/bin/oomctl", "--no-pager"])?, slice)
        .ok_or_else(|| limits("Unknown settings of systemd-oomd."))
}

/// What Sandyard assumes when nobody can read what the guard does: the strictest settings that a
/// distribution is known to have.
pub(crate) fn assumed_guard(slice: &Path) -> Option<Guarding> {
    let is_user = |group: &&Path| {
        let name = group.file_name().and_then(std::ffi::OsStr::to_str);
        name.is_some_and(|name| name.starts_with("user@"))
    };
    Some(Guarding {
        group: slice.ancestors().find(is_user)?.to_owned(),
        line: 50.0,
        acts_ms: 20_000,
    })
}

/// Reads the answer of `oomctl`. `None`: something in it is unknown.
fn guarded_in(reply: &str, slice: &Path) -> Option<Vec<Guarding>> {
    let (general, groups) = reply.split_once("Memory Pressure Monitored CGroups:")?;
    fn get<'a>(text: &'a str, name: &str) -> Option<&'a str> {
        let mut lines = text.lines();
        lines.find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(": "))
    }
    if get(general, "Dry Run")? == "yes" {
        return Some(Vec::new());
    }
    let mut found = Vec::new();
    for group in groups.split("Path: ").skip(1) {
        let path = group.lines().next()?.trim_start_matches('/');
        let path = Path::new("/sys/fs/cgroup").join(path);
        if !slice.starts_with(&path) {
            continue;
        }
        let line = get(group, "Memory Pressure Limit")?.strip_suffix('%')?;
        // Before systemd 257 all groups have the same time.
        let acts = get(group, "Memory Pressure Duration")
            .or_else(|| get(general, "Default Memory Pressure Duration"))?;
        found.push(Guarding {
            group: path,
            line: line.parse().ok().filter(|n| (0.0..=100.0).contains(n))?,
            acts_ms: milliseconds(acts)?,
        });
    }
    Some(found)
}

/// A time as systemd writes it, as in `1min 30s`.
fn milliseconds(time: &str) -> Option<u64> {
    let mut all = 0.0;
    for part in time.split_whitespace() {
        let end = part.find(|c: char| c.is_ascii_alphabetic())?;
        let unit = match &part[end..] {
            "us" => 0.001,
            "ms" => 1.0,
            "s" => 1_000.0,
            "min" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            _ => return None,
        };
        all += part[..end].parse::<f64>().ok()? * unit;
    }
    (all >= 1.0).then_some(all as u64)
}

fn has_group_kill(events: &str) -> bool {
    event_count(events, "oom_group_kill ").is_some_and(|count| count > 0)
}

struct UnitState {
    invocation: String,
    active: String,
    post: bool,
    result: String,
    code: i32,
    status: i32,
    /// How long the service was active, in microseconds.
    ran: u64,
    /// `ActiveExitTimestampMonotonic` in milliseconds (0 if not set yet).
    exit_monotonic_ms: u64,
    /// `ManagedOOMKills` reported by systemd (0 if unsupported or none).
    managed_oom_kills: u64,
}
impl UnitState {
    fn running(&self) -> bool {
        !matches!(self.active.as_str(), "inactive" | "failed" | "gone")
    }

    /// When the yard ended, on the clock of [`crate::memory::monotonic_ms`].
    fn exit_ms(&self) -> u64 {
        match self.exit_monotonic_ms {
            0 => crate::memory::monotonic_ms(),
            at => at,
        }
    }

    fn killed(&self) -> bool {
        self.result == "oom-kill"
            || self.managed_oom_kills > 0
            || (self.result == "signal"
                && self.code == libc::CLD_KILLED
                && self.status == libc::SIGKILL)
    }

    /// What the cleanup has written about the kill. When it was cut off before that, for example because
    /// the disk hangs, the order for this yard still says why another supervisor ended it.
    fn kill(
        &self,
        id: &RunId,
        oom: Option<GroupKill>,
        look: &Path,
        orders: &Path,
    ) -> Option<GroupKill> {
        oom.or_else(|| {
            let (cause, carried_out) = crate::memory::order_cause_of_gone(look, orders)?;
            // As in `classify_memory_kill`: one that was only taken never wins over the kernel or
            // systemd-oomd.
            let others = self.managed_oom_kills > 0 || self.result == "oom-kill";
            if others && !carried_out {
                return None;
            }
            Some(GroupKill {
                run: id.clone(),
                invocation: self.invocation.clone(),
                cause: Some(cause),
            })
        })
    }

    fn outcome(&self, id: &RunId, oom: Option<&GroupKill>) -> Option<ServiceResult> {
        if self.active == "gone" {
            return None;
        }
        let matching_oom = self.killed().then_some(oom).flatten().filter(|kill| {
            kill.run == *id && !self.invocation.is_empty() && kill.invocation == self.invocation
        });
        let (reason, memory_cause) = match self.result.as_str() {
            _ if let Some(kill) = matching_oom => (
                Some(EndReason::MemoryLimitExceeded),
                Some(kill.cause.unwrap_or(MemoryCause::Unknown)),
            ),
            // systemd says the same when stopping or the cleanup takes too long.
            "timeout" => (
                runtime_limit(&unit_name_for_run(id))
                    .is_ok_and(|limit| self.ran >= limit)
                    .then_some(EndReason::TimeLimitExceeded),
                None,
            ),
            _ => (None, None),
        };
        Some(ServiceResult {
            reason,
            memory_cause,
            result: self.result.clone(),
            exit_code: (self.code == libc::CLD_EXITED).then_some(self.status),
            signal: matches!(self.code, libc::CLD_KILLED | libc::CLD_DUMPED).then_some(self.status),
        })
    }
}

fn running(id: &RunId) -> Refusal {
    Refusal::new(
        RefusalKind::YardRunning,
        format!("Run {id} is still active."),
    )
}

fn unit_state(id: &RunId) -> SandyardResult<UnitState> {
    let reply = manager(
        "/usr/bin/systemctl",
        &[
            "show",
            "--all",
            "-p",
            "LoadState,ActiveState,SubState,Result,InvocationID,ExecMainCode,ExecMainStatus,ControlPID,Job,\
             ActiveEnterTimestampMonotonic,ActiveExitTimestampMonotonic,ManagedOOMKills",
            &unit_name_for_run(id),
        ],
    )?;
    let get = |name: &str| {
        reply
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .ok_or_else(|| limits(&format!("Missing unit property {name}")))
    };
    let number = |name| {
        get(name)?
            .parse::<u64>()
            .map_err(|_| limits("Invalid systemd status."))
    };
    let active = match get("LoadState=")? {
        "not-found" => "gone",
        "loaded" => match (get("ActiveState=")?, get("Job=")?) {
            (state, "") => state,
            // The only job of an active service is its stop.
            ("active" | "deactivating", _) => "deactivating",
            _ => "pending",
        },
        _ => return Err(limits("Cannot determine the service state.")),
    };
    let exit_us = number("ActiveExitTimestampMonotonic=")?;
    let enter_us = number("ActiveEnterTimestampMonotonic=")?;
    let managed_oom_kills = reply
        .lines()
        .find_map(|l| l.strip_prefix("ManagedOOMKills="))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(UnitState {
        invocation: get("InvocationID=")?.into(),
        active: active.into(),
        post: get("SubState=")? == "stop-post"
            && get("ControlPID=")? == std::process::id().to_string(),
        result: get("Result=")?.into(),
        code: number("ExecMainCode=")? as i32,
        status: number("ExecMainStatus=")? as i32,
        ran: exit_us.saturating_sub(enter_us),
        exit_monotonic_ms: exit_us / 1_000,
        managed_oom_kills,
    })
}

/// True only while systemd still calls the service active. A service that is ending is not.
pub fn service_is_active(id: &RunId) -> bool {
    unit_state(id).is_ok_and(|state| state.active == "active")
}

/// Whether the transient systemd service for `id` (or any process in its cgroup) is still live.
/// Returns `Err` when systemd cannot be queried so callers treat unknown liveness as unconfirmed.
pub(crate) fn run_service_running(id: &RunId) -> SandyardResult<bool> {
    if unit_state(id)?.running() {
        return Ok(true);
    }
    Ok(group_of_run(id).map_or(true, |group| has_programs(&group)))
}

/// None means unknown, including a successful unit already unloaded by systemd.
/// The launcher asks until the answer is no longer `YardRunning`, and only then ends. Before
/// that, the service can still hold the yard, and the next start would find it busy.
pub fn service_result(id: &RunId) -> SandyardResult<Option<ServiceResult>> {
    let state = unit_state(id)?;
    if state.running() {
        return Err(running(id));
    }
    let paths = SandyardPaths::from_env()?;
    Ok(result_of(
        &paths,
        id,
        &crate::memory::orders_file()?,
        &state,
    ))
}

fn result_of(
    paths: &SandyardPaths,
    id: &RunId,
    orders: &Path,
    state: &UnitState,
) -> Option<ServiceResult> {
    let kill = || -> SandyardResult<Option<GroupKill>> {
        let (_dir, file) = run_file(&paths.run_spec_path(id))?;
        let record: Record = read_private(&file.with_extension("stage"))?;
        let look = file.with_file_name(format!("{id}.look"));
        Ok(state.kill(id, record.oom, &look, orders))
    };
    let oom = match state.killed() {
        true => kill().ok().flatten(),
        false => None,
    };
    state.outcome(id, oom.as_ref())
}

/// A concurrent stop or sweep can take the record and reset the unit while
/// a launcher is still catching up. Only consult this run's completed log.
pub(crate) fn logged_memory_death(
    paths: &SandyardPaths,
    id: &RunId,
) -> Option<(EndReason, Option<MemoryCause>)> {
    let log = crate::log::read_run_log(&paths.run_log_path(id)).ok()?;
    if !matches!(log.events.first(), Some(crate::types::LogEvent::Start { run_id, .. }) if run_id == id)
    {
        return None;
    }
    crate::log::end_with_cause_of(&log.events)
        .filter(|(end, _)| *end == EndReason::MemoryLimitExceeded)
}

/// Acknowledge a retained failure only after the launcher has recorded its reason.
/// It is no error when somebody else was faster.
pub fn forget_yard_service(id: &RunId) -> SandyardResult<()> {
    let state = unit_state(id)?;
    if state.running() {
        return Err(running(id));
    }
    if state.active == "failed"
        && let Err(e) = manager(
            "/usr/bin/systemctl",
            &["reset-failed", &unit_name_for_run(id)],
        )
        && unit_state(id)?.active == "failed"
    {
        return Err(e);
    }
    Ok(())
}

fn wait_ended(id: &RunId) -> SandyardResult<()> {
    let deadline = Instant::now() + Duration::from_secs(2 * STOP_SECS + 5);
    while unit_state(id)?.running() {
        if Instant::now() >= deadline {
            return Err(running(id));
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    Ok(())
}

pub fn stop_yard_service(id: &RunId) -> SandyardResult<()> {
    if unit_state(id)?.running() {
        let stop = manager(
            "/usr/bin/systemctl",
            &["--no-block", "stop", &unit_name_for_run(id)],
        );
        if let Err(e) = stop
            && unit_state(id)?.running()
        {
            return Err(e);
        }
        wait_ended(id)?;
    }
    run_cleanup_role(id)
}

pub(crate) fn controller_hint(controller: &str) -> String {
    let hint = format!(
        "Systemd does not give your user the {controller} controller. Find the setting with \
         `systemctl show -p Id,DisableControllers,DelegateControllers -- -.slice user.slice \
         user-$(id -u).slice user@$(id -u).service` and remove it. Save your work, then restart \
         the computer."
    );
    if controller == "memory" {
        format!("{hint} A boot option can also switch it off.")
    } else {
        hint
    }
}

// The unit charges both subgroups, but a group kill can only sweep main.
fn arm_group(dir: &Path) -> SandyardResult<()> {
    for (name, value) in [
        ("cgroup.subtree_control", "+memory"),
        ("main/memory.oom.group", "1"),
    ] {
        fs::write(dir.join(name), value)
            .map_err(|e| limits(&format!("Cannot set {name} in {dir:?}. {e}")))?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Layout {
    Yard,
    Offline,
}

fn check_files(dir: &Path, l: &YardLimits, layout: Layout) -> SandyardResult<()> {
    let read = |name: &str| {
        fs::read_to_string(dir.join(name)).map_err(|e| {
            let missing = e.kind() == io::ErrorKind::NotFound;
            let refusal = limits(&format!("Cannot read {name} in {dir:?}. {e}"));
            match name.strip_suffix(".max") {
                Some(controller @ ("cpu" | "pids" | "memory")) if missing => {
                    refusal.with_hint(controller_hint(controller))
                }
                _ => refusal,
            }
        })
    };
    // SAFETY: sysconf takes a constant selector and no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(limits("Cannot determine page size."));
    }
    let page = page as u64;
    for (name, value) in [
        ("memory.max", l.memory_bytes / page * page),
        ("memory.swap.max", 0),
        ("memory.oom.group", u64::from(layout == Layout::Offline)),
        ("pids.max", l.max_processes.into()),
    ] {
        let actual = read(name)?;
        if actual.trim() != value.to_string() {
            return Err(limits(&format!(
                "{dir:?} {name} expected {value}, found {:?}.",
                actual.trim()
            )));
        }
    }
    // Before Linux 6.18, a processor limit above groups that share the processors by weight can make a
    // program wait for tens of seconds. See `slice_may_have_a_cpu_limit` in src/budget.rs.
    let inside = read("cgroup.subtree_control")?;
    if inside.split_whitespace().any(|s| s == "cpu") {
        return Err(limits(&format!(
            "{dir:?} must not have cpu in cgroup.subtree_control."
        ))
        .with_hint("Remove your own settings for the services of Sandyard from systemd."));
    }
    if layout == Layout::Yard {
        let (low, part) = (read("memory.low")?, l.guaranteed() / page * page);
        if low.trim() != part.to_string() {
            return Err(limits(&format!(
                "{dir:?} memory.low expected {part}, found {:?}.",
                low.trim()
            )));
        }
        if !inside.split_whitespace().any(|s| s == "memory") {
            return Err(limits("Expected memory in cgroup.subtree_control."));
        }
        if read("main/memory.oom.group")?.trim() != "1" {
            return Err(limits("Expected main/memory.oom.group to be 1."));
        }
    }
    let cpu = read("cpu.max")?;
    let mut fields = cpu.split_whitespace().map(str::parse::<u64>);
    if !matches!((fields.next(),fields.next(),fields.next()),(Some(Ok(q)),Some(Ok(p)),None)
        if p>0 && q>0 && u128::from(q)*100==u128::from(p)*u128::from(l.cpu_quota_percent))
    {
        return Err(limits(&format!(
            "{dir:?} cpu.max expected {}%, found {:?}.",
            l.cpu_quota_percent,
            cpu.trim()
        )));
    }
    Ok(())
}

fn verify(dir: &Path, l: &YardLimits, layout: Layout) -> SandyardResult<()> {
    check_files(dir, l, layout)?;
    let unit = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| s.starts_with("sandyard-") && s.ends_with(".service"))
        .ok_or_else(|| limits(&format!("Expected a yard service, found {dir:?}.")))?;
    let limit = runtime_limit(unit)?;
    // An offline service has the time itself, and no supervisor that ends it earlier.
    let expected = match layout {
        Layout::Yard => safety_net_usec(l.runtime_limit_secs).map(u128::from),
        Layout::Offline => Some(u128::from(l.runtime_limit_secs) * 1_000_000),
    };
    if Some(u128::from(limit)) != expected {
        let expected = expected.map_or("a number".to_owned(), |usec| usec.to_string());
        return Err(limits(&format!(
            "{dir:?} RuntimeMaxUSec expected {expected}, found {limit}."
        )));
    }
    Ok(())
}

// The time limit belongs to the manager, not cgroupfs.
fn runtime_limit(unit: &str) -> SandyardResult<u64> {
    let mut obj = String::from("/org/freedesktop/systemd1/unit/");
    for b in unit.bytes() {
        if b.is_ascii_alphanumeric() {
            obj.push(b as char)
        } else {
            obj.push_str(&format!("_{b:02x}"))
        }
    }
    let reply = manager(
        "/usr/bin/busctl",
        &[
            "get-property",
            "org.freedesktop.systemd1",
            &obj,
            "org.freedesktop.systemd1.Service",
            "RuntimeMaxUSec",
        ],
    )?;
    reply
        .trim()
        .strip_prefix("t ")
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| limits("Invalid RuntimeMaxUSec."))
}

fn own_group() -> SandyardResult<PathBuf> {
    let membership = fs::read_to_string("/proc/self/cgroup")
        .map_err(|_| limits("Cannot read service membership."))?;
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| limits("Missing unified cgroup."))?;
    Ok(Path::new("/sys/fs/cgroup").join(group))
}

/// Offline services have no stop command and keep the group kill on the unit.
/// Work started by a running supervisor must find its subgroup already armed.
pub fn verify_active_cgroup_limits(expected: &YardLimits) -> SandyardResult<()> {
    let group = own_group()?;
    if group.ends_with("main") {
        verify(group.parent().unwrap(), expected, Layout::Yard)
    } else {
        verify(&group, expected, Layout::Offline)
    }
}

pub(crate) fn verify_membership(
    id: &RunId,
    expected: &YardLimits,
    shared: &crate::types::SharedLimits,
) -> SandyardResult<()> {
    let group = own_group()?;
    let slice = Path::new(crate::budget::SLICE);
    if !group.ends_with(slice.join(unit_name_for_run(id)).join("main")) {
        return Err(limits("Supervisor outside the main group of its yard."));
    }
    let unit = group.parent().unwrap();
    arm_group(unit)?;
    verify(unit, expected, Layout::Yard)?;
    crate::budget::verify(unit.parent().unwrap(), shared)
}

fn probe_limits() -> YardLimits {
    YardLimits {
        memory_bytes: 96 << 20,
        max_processes: 64,
        cpu_quota_percent: 150,
        runtime_limit_secs: 15,
        ..Default::default()
    }
}

/// One look at the folder of the group. `found` and `memory` keep what the group had, so that a
/// group that ends before its process reaches `main` keeps its reason.
fn group_present(dir: &Path, found: &mut bool, memory: &mut bool) -> bool {
    let present = dir.is_dir();
    *found |= present;
    if present {
        *memory = dir.join("memory.max").exists();
    }
    present
}

/// The refusal for a probe that had no process in `main` when its time was over. `unified` says
/// that the computer uses version 2 of control groups.
fn probe_timeout(found: bool, memory: bool, unified: bool) -> Refusal {
    if memory {
        return limits("No probe process in the main subgroup.").with_hint(NOT_IN_TIME);
    }
    if found {
        return limits("The control group of the probe has no memory.max.")
            .with_hint(controller_hint("memory"));
    }
    limits("The check did not see a running test service.").with_hint(match unified {
        true => NOT_IN_TIME,
        false => NO_CGROUP2,
    })
}

/// What one probe looks at in the control group of the test service.
pub(crate) type Look<'a> = &'a dyn Fn(&Path, &YardLimits) -> SandyardResult<()>;

/// [`probe_service_for`] with one probe, for tests that need such a service.
#[cfg(test)]
pub(crate) fn probe_service(
    kind: ProbeKind,
    rules: &crate::types::Rules,
    look: impl Fn(&Path, &YardLimits) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let look: Look<'_> = &look;
    let [answer] = probe_service_for(rules, [(kind, look)]);
    answer
}

/// Starts a small service in the shared slice, as a yard would start, and hands its control group
/// to each of `looks`. It asks for no place below the shared limit, so a full limit is no missing
/// protection. The kernel holds the service to that limit all the same.
///
/// Each probe has an answer of its own, in the order of `looks`. One that fails or has not looked
/// when the time is over changes nothing about the others. Only what they share is the answer of
/// all: a service that does not start, and an order to stop.
pub(crate) fn probe_service_for<const N: usize>(
    rules: &crate::types::Rules,
    looks: [(ProbeKind, Look<'_>); N],
) -> [SandyardResult<()>; N] {
    let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    let number = format!("{}-{}", std::process::id(), since.as_nanos());
    let unit = format!("{}{number}.service", crate::budget::PROBE);
    let l = probe_limits();
    if let Err(e) = launch_unit(
        &unit,
        &l,
        0,
        &["/usr/bin/sleep", "14"],
        &["/usr/bin/true"],
        rules,
        false,
        || (),
    ) {
        return std::array::from_fn(|_| Err(e.clone()));
    }
    let mut answers: [Option<SandyardResult<()>>; N] = std::array::from_fn(|_| None);
    let ended: SandyardResult<()> = (|| {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut found = false;
        let mut memory = false;
        let mut group = None;
        let hangs = looks.map(|(kind, _)| crate::check::planted(kind, "hangs"));
        loop {
            asked_to_end()?;
            // systemd can name the group before sleep reaches main. Poll the files directly
            // while the unit's directory exists.
            if group.is_none() {
                let path = manager(
                    "/usr/bin/systemctl",
                    &["show", "-p", "ControlGroup", "--value", &unit],
                )?;
                group = path
                    .trim()
                    .strip_prefix('/')
                    .map(|p| Path::new("/sys/fs/cgroup").join(p));
            }
            if let Some(dir) = &group {
                let present = group_present(dir, &mut found, &mut memory);
                if !present || !dir.ends_with(&unit) {
                    group = None;
                } else if memory
                    && fs::read_to_string(dir.join("main/cgroup.procs"))
                        .is_ok_and(|s| !s.trim().is_empty())
                {
                    for (((kind, look), hangs), answer) in looks.iter().zip(hangs).zip(&mut answers)
                    {
                        if hangs || answer.is_some() {
                            continue;
                        }
                        *answer = Some(match crate::check::planted(*kind, "fails") {
                            true => Err(limits("Planted by a test.")),
                            false => look(dir, &l),
                        });
                    }
                    if answers.iter().all(Option::is_some) {
                        return Ok(());
                    }
                }
            }
            if Instant::now() >= deadline {
                let unified = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
                return Err(probe_timeout(found, memory, unified));
            }
            // Each ask of systemd starts a process, so wait longer while there is no group.
            std::thread::sleep(Duration::from_millis(if group.is_none() { 5 } else { 1 }));
        }
    })();
    // The slice ends with its last service. Between the two steps of somebody else's start, that
    // would take the limits away from the new yard, which then refuses itself.
    let starts = crate::budget::hold_starts();
    // Without the lock, the service ends by itself after a few seconds.
    if starts.is_ok() {
        // After a long wait it can have ended by itself.
        let _ = manager("/usr/bin/systemctl", &["stop", &unit]);
    }
    answers.map(|answer| {
        let answer = answer.unwrap_or_else(|| match &ended {
            Err(e) => Err(e.clone()),
            Ok(()) => Err(limits("Nobody has looked at the test service.")),
        });
        match &starts {
            Ok(_) => answer,
            Err(e) => answer.and(Err(e.clone())),
        }
    })
}

/// The probe of the limits of a yard itself.
fn look_at_own_limits(dir: &Path, l: &YardLimits) -> SandyardResult<()> {
    // The probe runs sleep. Exercise delegation on its behalf.
    arm_group(dir)?;
    let mut expected = l.clone();
    // With this, a debug test shows that a start really makes this look.
    expected.max_processes += u32::from(crate::check::planted(ProbeKind::Limits, "differs"));
    verify(dir, &expected, Layout::Yard)
}

fn own_limits_report(looked: SandyardResult<()>) -> ProbeReport {
    ProbeReport {
        kind: ProbeKind::Limits,
        status: match looked {
            Ok(()) => ProbeStatus::Pass {
                detail: "Verified user service limits.".into(),
            },
            Err(e) => ProbeStatus::Fail {
                reason: e.message,
                hint: e.hint,
            },
        },
    }
}

/// The probes `limits` and `shared-limit`, on one test service: its own limits, and those of the
/// slice that it stands in. The slice comes first, because that look only reads files. The other
/// one changes the group of the service and asks systemd, which can take seconds.
pub fn probe_limits_of_both(rules: &crate::types::Rules) -> [ProbeReport; 2] {
    let shared = crate::budget::SliceProbe::new(rules);
    let look_at_slice = |group: &Path, _: &YardLimits| shared.look(group);
    let looks: [(ProbeKind, Look<'_>); 2] = [
        (ProbeKind::SharedLimit, &look_at_slice),
        (ProbeKind::Limits, &look_at_own_limits),
    ];
    let [slice, own] = probe_service_for(rules, looks);
    [own_limits_report(own), shared.report(slice)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::{
        os::unix::net::{UnixListener, UnixStream},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
    };

    fn probe_spec() -> ServiceSpec {
        let since = std::time::UNIX_EPOCH.elapsed().unwrap();
        let name = format!("probe-{}-{}", std::process::id(), since.as_nanos());
        ServiceSpec {
            run_id: RunId::new(name).unwrap(),
            slice_name: "sandyard.slice".into(),
            limits: probe_limits(),
            supervisor_spec_path: PathBuf::new(),
            socket_path: PathBuf::new(),
        }
    }

    #[test]
    fn the_groups_that_the_guard_of_the_system_watches_are_known_with_their_limits() {
        let user = "/user.slice/user-1000.slice/user@1000.service";
        let slice =
            Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/sandyard.slice");
        // As `oomctl` of systemd 255 and 259 write it.
        let general = |dry: &str, acts: &str| {
            format!(
                "Dry Run: {dry}\nSwap Used Limit: 90.00%\nDefault Memory Pressure Limit: 60.00%\n\
                 Default Memory Pressure Duration: {acts}\nSystem Context:\n\tMemory: Used: 2G, Total: 9G\n\
                 Swap Monitored CGroups:\n\tPath: /\n\t\tSwap Usage: 1G\n\
                 Memory Pressure Monitored CGroups:\n"
            )
        };
        let old = |path: &str, limit: &str| {
            format!(
                "\tPath: {path}\n\t\tMemory Pressure Limit: {limit}\n\t\tPressure: Avg10: 0.00 Total: 0\n\
                 \t\tCurrent Memory Usage: 4.8M\n\t\tPgscan: 0\n"
            )
        };
        let new = |path: &str, acts: &str| {
            let old = old(path, "50.00%");
            old.replace(
                "\t\tPressure",
                &format!("\t\tMemory Pressure Duration: {acts}\n\t\tPressure"),
            )
        };
        let guards = |group: &str, line, acts_ms| Guarding {
            group: Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/')),
            line,
            acts_ms,
        };
        let ask = |text: String| guarded_in(&text, slice);
        let seven = "/user.slice/user-7.slice/user@7.service";
        // Somebody else's group is not around the yards.
        let ubuntu = general("no", "20s") + &old(seven, "9.00%") + &old(user, "50.00%");
        assert_eq!(ask(ubuntu.clone()), Some(vec![guards(user, 50.0, 20_000)]));
        // The owner has set something else, for all groups or for this one.
        let owner = general("no", "1min 30s") + &old("/", "41.50%") + &new(user, "2s 500ms");
        let both = vec![guards("/", 41.5, 90_000), guards(user, 50.0, 2_500)];
        assert_eq!(ask(owner), Some(both));
        // It only says what it would do, or watches nobody here.
        assert_eq!(
            ask(general("yes", "20s") + &old(user, "50.00%")),
            Some(vec![])
        );
        assert_eq!(ask(general("no", "20s")), Some(vec![]));
        // What nobody understands is no answer.
        for (from, to) in [
            ("50.00%", "half"),
            ("Duration: 20s", "Duration: soon"),
            ("Duration: 20s", "Duration: 0s"),
            ("Dry Run", "Trial"),
            ("Memory Pressure Monitored", "Watched"),
        ] {
            assert_eq!(ask(ubuntu.replace(from, to)), None, "{to}");
        }
        // Then the strictest one is assumed.
        assert_eq!(assumed_guard(slice), Some(guards(user, 50.0, 20_000)));
        assert_eq!(
            assumed_guard(Path::new("/sys/fs/cgroup/sandyard.slice")),
            None
        );
    }

    #[test]
    fn the_package_of_debian_is_named_only_where_it_can_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        let (os, units) = (dir.path().join("os-release"), dir.path().join("units"));
        let runtime = dir.path().join("runtime");
        std::fs::create_dir_all(runtime.join("systemd")).unwrap();
        std::fs::create_dir(&units).unwrap();
        let named = || lacks_the_bus_package(&os, &units, &runtime);
        std::fs::write(&os, "ID=debian\nVERSION_ID=13\n").unwrap();
        // The systemd of the user does not run here.
        assert!(!named());
        std::fs::write(runtime.join("systemd/private"), "").unwrap();
        assert!(named());
        for present in [runtime.join("bus"), units.join("dbus.socket")] {
            std::fs::write(&present, "").unwrap();
            assert!(!named(), "{present:?}");
            std::fs::remove_file(&present).unwrap();
        }
        std::fs::write(&os, "ID=ubuntu\nVERSION_ID=24.04\n").unwrap();
        assert!(!named());
        // Whatever the computer is, another refusal or no folder names no package.
        assert!(!lacks_the_bus_package_here(
            "Unit is masked.",
            Some(&runtime)
        ));
        assert!(!lacks_the_bus_package_here(
            "Failed to connect to bus",
            None
        ));
        // `check` shows at most this much of a hint.
        assert!(INSTALL_THE_BUS_PACKAGE.len() <= 300);
    }

    #[test]
    fn a_refusal_of_systemd_has_a_next_step_when_there_is_one() {
        let taken = "Call failed: Unit sandyard.slice was already loaded or has a fragment file.";
        let hint = after_refusal(taken).unwrap();
        assert!(hint.starts_with("Try again in a moment."), "{hint}");
        assert!(hint.contains("systemctl --user status sandyard.slice"));
        let login = after_refusal("Failed to connect to bus: No medium found").unwrap();
        assert!(login.starts_with("Start a new login session"), "{login}");
        // The same words about the service of a run are no matter of the slice.
        let run =
            "Call failed: Unit sandyard-run-1.service was already loaded or has a fragment file.";
        assert_eq!(after_refusal(run), None);
    }

    #[test]
    fn what_systemd_refuses_comes_with_a_look_at_systemd() {
        // Stands for systemctl: it fails and says nothing about the session.
        let refused = manager("/usr/bin/false", &[]).unwrap_err();
        assert!(
            refused.message.starts_with("User systemd refused"),
            "{refused}"
        );
        assert_eq!(
            refused.hint.as_deref(),
            Some(
                "Run `systemctl --user status` to see whether the systemd of your user works. If it \
                 does, report the problem with this message."
            )
        );
    }

    /// The Ctrl-C of a terminal goes to every process of its group.
    #[test]
    fn a_client_of_systemd_is_out_of_reach_of_ctrl_c_while_probes_are_put_away() {
        fs::create_dir_all("target/tmp").unwrap();
        let dir = tempfile::tempdir_in("target/tmp").unwrap();
        let tool = dir.path().canonicalize().unwrap().join("group");
        fs::write(&tool, "#!/bin/sh\ncut -d' ' -f5 /proc/$$/stat\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let group = || manager(tool.to_str().unwrap(), &[]).unwrap();
        // SAFETY: takes no pointers.
        let own = format!("{}\n", unsafe { libc::getpgrp() });
        let late = LateEnd::hold();
        assert_ne!(group(), own);
        drop(late);
        assert_eq!(group(), own);
    }

    /// The sum of the shared limit leaves the probes out, so no yard may look like one.
    #[test]
    fn no_run_can_have_the_name_of_a_probe() {
        let probe = format!("{}1-2.service", crate::budget::PROBE);
        let run = probe.strip_prefix("sandyard-").unwrap();
        let run = run.strip_suffix(".service").unwrap();
        assert!(RunId::new(run).is_err(), "{run}");
        assert!(serde_json::from_value::<RunId>(run.into()).is_err());
        // The control: only the sign that no run may have makes the difference.
        let id = RunId::new(run.replace(':', "-")).unwrap();
        assert_eq!(unit_name_for_run(&id), probe.replace(':', "-"));
        assert!(!unit_name_for_run(&id).starts_with(crate::budget::PROBE));
    }

    #[test]
    fn a_group_kill_belongs_to_one_invocation_and_a_killed_supervisor() {
        assert!(has_group_kill("oom_kill 2\noom_group_kill 1\n"));
        for events in ["oom_kill 1\n", "oom_group_kill 0\n", "oom_group_kill "] {
            assert!(!has_group_kill(events));
        }
        let id = probe_spec().run_id;
        let mut state = UnitState {
            invocation: "current".into(),
            active: "failed".into(),
            post: false,
            result: "signal".into(),
            code: libc::CLD_KILLED,
            status: libc::SIGKILL,
            ran: 0,
            exit_monotonic_ms: 0,
            managed_oom_kills: 0,
        };
        let proof = GroupKill {
            run: id.clone(),
            invocation: state.invocation.clone(),
            cause: Some(MemoryCause::OwnLimit),
        };
        let reason = |state: &UnitState| state.outcome(&id, Some(&proof)).unwrap().reason;
        assert_eq!(reason(&state), Some(EndReason::MemoryLimitExceeded));
        assert_eq!(state.outcome(&id, None).unwrap().reason, None);
        assert_eq!(
            state
                .outcome(&probe_spec().run_id, Some(&proof))
                .unwrap()
                .reason,
            None
        );
        state.invocation = "other".into();
        assert_eq!(reason(&state), None);
        state.invocation = "current".into();
        state.status = libc::SIGTERM;
        assert_eq!(reason(&state), None);
        state.code = libc::CLD_EXITED;
        state.status = libc::SIGKILL;
        state.result = "exit-code".into();
        assert_eq!(reason(&state), None);
    }

    /// The start message of a test of `yard-1`, as whoever starts one writes it.
    fn start_of_a_test(paths: &SandyardPaths, id: &RunId) -> SupervisorStartSpec {
        use crate::types::{EffectiveRules, Rules, RunMode};
        let own = paths.test_dir(id);
        let yard_id = YardId::new("yard-1").unwrap();
        SupervisorStartSpec {
            access: Default::default(),
            read_only: Vec::new(),
            env: Vec::new(),
            run_id: id.clone(),
            paths: paths.clone(),
            project: crate::yards::tests::record_project(&paths.yards_dir),
            layout: crate::types::YardLayout {
                yard_dir: own.clone(),
                staging_dir: None,
                yard_home: own.join(HOME),
                yard_rules_file: own.join("rules.toml"),
                copy_dir: own.join(COPY),
                copy_meta_file: own.join("copy.json"),
                review_repo_dir: paths.review_repo_dir(&yard_id),
                is_first_start: false,
                yard_id,
            },
            effective_rules: EffectiveRules {
                rules: Rules::default(),
                preset: None,
                checksum_sha256: String::new(),
            },
            preset: None,
            command: vec!["true".into()],
            mode: RunMode::Unattended,
            has_tty: false,
            resolve: false,
            resolve_command: String::new(),
            place: Default::default(),
            live: false,
            socket_path: paths.run_socket_path(id),
        }
    }

    fn ended() -> UnitState {
        UnitState {
            invocation: "one".into(),
            active: "failed".into(),
            post: false,
            result: "signal".into(),
            code: libc::CLD_KILLED,
            status: libc::SIGKILL,
            ran: 0,
            exit_monotonic_ms: 0,
            managed_oom_kills: 0,
        }
    }

    #[test]
    fn a_start_message_names_the_yard_or_the_folder_of_its_own_test() {
        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(&folder.path().canonicalize().unwrap());
        crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();
        let id = RunId::new("one").unwrap();
        let message = paths.run_spec_path(&id);
        let start = start_of_a_test(&paths, &id);
        write_start_spec(&start, &message).unwrap();
        let record = fs::read_to_string(message.with_extension("stage")).unwrap();
        assert!(
            record.contains(r#""staging":false,"test":true"#),
            "{record}"
        );
        // What 0.5 and 0.6 read of it: an ordinary later start.
        #[derive(serde::Deserialize)]
        struct Older {
            yard_id: YardId,
            staging: bool,
        }
        let older: Older = serde_json::from_str(&record).unwrap();
        assert!(older.yard_id.as_str() == "yard-1" && !older.staging);
        assert_eq!(read_start_spec(&message).unwrap(), start);
        fs::remove_file(message.with_extension("stage")).unwrap();

        // An ordinary start says nothing about a test, so its record is the one of before.
        let mut ordinary = start.clone();
        ordinary.layout.yard_dir = paths.yard_dir(&start.layout.yard_id);
        write_start_spec(&ordinary, &message).unwrap();
        let record = fs::read_to_string(message.with_extension("stage")).unwrap();
        assert!(!record.contains("test"), "{record}");
        for end in ["json", "stage"] {
            fs::remove_file(message.with_extension(end)).unwrap();
        }

        let two = RunId::new("two").unwrap();
        let other = paths.test_dir(&two);
        type Change<'a> = &'a dyn Fn(&mut SupervisorStartSpec);
        let changes: [Change; 7] = [
            // The whole folder of another test.
            &|s| s.layout = start_of_a_test(&paths, &two).layout,
            &|s| s.layout.yard_dir = other.clone(),
            &|s| s.layout.copy_dir = other.join(COPY),
            &|s| s.layout.yard_home = other.join(HOME),
            // The agent's own ones.
            &|s| s.layout.copy_dir = paths.yard_dir(&s.layout.yard_id).join("copy-1"),
            &|s| s.layout.yard_home = paths.yard_dir(&s.layout.yard_id).join("home"),
            &|s| s.layout.staging_dir = Some(paths.yards_dir.join(".tmp-yard-1")),
        ];
        for (number, change) in changes.iter().enumerate() {
            let mut wrong = start.clone();
            change(&mut wrong);
            let refusal = write_start_spec(&wrong, &message).unwrap_err();
            assert!(refusal.message.contains("does not match"), "{number}");
            assert_eq!(fs::read_dir(&paths.runtime_dir).unwrap().count(), 0);
        }
    }

    /// This program runs itself again under strace, which kills the cleanup at one call after the other.
    #[test]
    fn the_cleanup_of_a_run_takes_the_folder_of_its_test_and_never_a_held_one() {
        const PLACE: &str = "SANDYARD_TEST_RUN_FOLDER";
        let clean = |paths: &SandyardPaths, id: &RunId| {
            cleanup_of(paths, id, &paths.runtime_dir.join("orders"), || Ok(ended()))
        };
        if let Some(place) = std::env::var_os(PLACE) {
            let (root, id) = (
                Path::new(&place),
                std::env::var("SANDYARD_TEST_ID").unwrap(),
            );
            let paths = SandyardPaths::with_base(root);
            assert!(clean(&paths, &RunId::new(id).unwrap()).unwrap().is_some());
            return;
        }
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        let paths = SandyardPaths::with_base(&root);
        let outside = crate::yards::tests::outside(&root);
        crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();
        // Somebody has the agent's yard all the time. It has nothing to do with the folder.
        let yard = paths.yard_dir(&YardId::new("yard-1").unwrap());
        crate::folders::ensure_private_dir(&yard).unwrap();
        let _yard = crate::yards::try_lock_yard(&yard).unwrap();
        let files = || fs::read_dir(&paths.runtime_dir).unwrap().count();
        let ready = |id: &RunId| {
            let lock = crate::yards::tests::full_test_folder(&paths, &outside, id);
            write_start_spec(&start_of_a_test(&paths, id), &paths.run_spec_path(id)).unwrap();
            fs::write(paths.run_socket_path(id), "").unwrap();
            lock
        };
        let soon = |id: &RunId| {
            let end = Instant::now() + Duration::from_secs(5);
            while let Err(e) = clean(&paths, id) {
                assert!(outside.join("marker").exists(), "{e:?}");
                assert!(
                    e.kind == RefusalKind::YardBusy && Instant::now() < end,
                    "{e:?}"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!paths.test_dir(id).exists() && files() == 0, "{id}");
            assert_eq!(fs::read(outside.join("marker")).unwrap(), b"the owner's");
        };

        let id = RunId::new("held").unwrap();
        let lock = ready(&id);
        assert_eq!(clean(&paths, &id).unwrap_err().kind, RefusalKind::YardBusy);
        // The job still makes the duplicate.
        let job = File::open(paths.test_dir(&id)).unwrap();
        job.try_lock().unwrap();
        crate::yards::tests::release(lock);
        assert_eq!(clean(&paths, &id).unwrap_err().kind, RefusalKind::YardBusy);
        assert!(
            paths
                .test_dir(&id)
                .join("home/go/pkg/mod/one/file")
                .exists()
        );
        assert_eq!(files(), 3);
        job.unlock().unwrap();
        // The service still runs. A neighbour that is being started can have the lock for a moment.
        let orders = paths.runtime_dir.join("orders");
        let end = Instant::now() + Duration::from_secs(5);
        let kind = loop {
            let mut state = ended();
            state.active = "active".into();
            let refusal = cleanup_of(&paths, &id, &orders, || Ok(state)).unwrap_err();
            if refusal.kind != RefusalKind::YardBusy || Instant::now() > end {
                break refusal.kind;
            }
        };
        assert_eq!(kind, RefusalKind::YardRunning);
        assert!(paths.test_dir(&id).join("copy/work").exists());
        soon(&id);

        let mut kills = Vec::new();
        for call in ["unlink", "rmdir", "chmod"] {
            for when in 1.. {
                assert!(when < 50, "{call} never ends");
                let id = RunId::new(format!("{call}-{when}")).unwrap();
                crate::yards::tests::release(ready(&id));
                let mut again = Command::new("/usr/bin/strace");
                again.args(["-f", "-qq", "-e", "signal=none", "-o", "/dev/null", "-e"]);
                again.arg(format!("inject={call}:signal=SIGKILL:when={when}"));
                again.arg(std::env::current_exe().unwrap());
                let name = "service::tests::\
                            the_cleanup_of_a_run_takes_the_folder_of_its_test_and_never_a_held_one";
                again.args([name, "--exact"]).env(PLACE, &root);
                again.env("SANDYARD_TEST_ID", id.as_str());
                let guard = crate::yards::FORK_GUARD.read().unwrap();
                let child = again.stdout(std::process::Stdio::piped()).spawn().unwrap();
                drop(guard);
                let output = child.wait_with_output().unwrap();
                if output.status.success() {
                    assert!(!paths.test_dir(&id).exists() && files() == 0, "{id}");
                    break;
                }
                assert!(
                    output.stdout.windows(6).all(|w| w != b"FAILED"),
                    "{output:?}"
                );
                kills.push(id.to_string());
                soon(&id);
            }
        }
        // The folder as in `yards`, the note that it has begun, the files of the run and its record.
        assert!(kills.len() >= 18, "{kills:?}");
    }

    /// The cleanup of systemd was cut off, so only `RUN.look` leads to the order.
    #[test]
    fn whoever_comes_first_the_launcher_hears_why_the_yard_was_killed() {
        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(folder.path());
        for dir in [&paths.runtime_dir, &paths.logs_dir] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (orders, id) = (folder.path().join("orders"), probe_spec().run_id);
        let look = paths.run_look_path(&id);
        crate::memory::taken_order_for_a_test(&look, &orders, false);
        let record = Record {
            yards_dir: resolved(&paths).unwrap().yards_dir,
            yard_id: YardId::new("yard-1").unwrap(),
            staging: false,
            test: false,
            oom: None,
        };
        let stage = paths.run_spec_path(&id).with_extension("stage");
        publish(&stage, &record).unwrap();
        let start = crate::types::LogEvent::Start {
            time: crate::types::Timestamp::now(),
            run_id: id.clone(),
            yard: record.yard_id,
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        };
        let mut log = crate::log::open_run_log(&paths, &id).unwrap();
        crate::log::record_event(&mut log, start).unwrap();
        drop(log);
        let state = |active: &str| UnitState {
            invocation: "one".into(),
            active: active.into(),
            post: active != "failed",
            result: "signal".into(),
            code: libc::CLD_KILLED,
            status: libc::SIGKILL,
            ran: 0,
            exit_monotonic_ms: 0,
            managed_oom_kills: 0,
        };
        let why = (
            EndReason::MemoryLimitExceeded,
            Some(MemoryCause::ForComputer),
        );
        let asks = || {
            let result = result_of(&paths, &id, &orders, &state("failed")).unwrap();
            result.reason.map(|reason| (reason, result.memory_cause))
        };
        let clean = |active| cleanup_of(&paths, &id, &orders, || Ok(state(active)));

        // The cleanup of systemd ends in its middle. The launcher comes first.
        let in_the_way = paths.runtime_dir.join(id.as_str());
        fs::write(&in_the_way, "").unwrap();
        clean("deactivating").unwrap_err();
        assert_eq!(asks(), Some(why));
        assert_eq!(logged_memory_death(&paths, &id), None);

        // Another command comes first.
        fs::remove_file(&in_the_way).unwrap();
        let run = clean("failed").unwrap().unwrap();
        assert_eq!(run.result.unwrap().memory_cause, why.1);
        assert!(!look.exists() && !stage.exists());
        assert_eq!(asks(), None);
        assert_eq!(logged_memory_death(&paths, &id), Some(why));
    }

    /// `limits` and `shared-limit` look at one service. What one finds changes nothing for the other.
    #[test]
    fn two_looks_at_one_service_have_answers_of_their_own() {
        let rules = crate::types::Rules::default();
        let seen = std::cell::RefCell::new(Vec::new());
        let right = |dir: &Path, _: &YardLimits| -> SandyardResult<()> {
            seen.borrow_mut().push(dir.to_owned());
            Ok(())
        };
        let wrong = |dir: &Path, l: &YardLimits| -> SandyardResult<()> {
            right(dir, l)?;
            Err(limits("wrong"))
        };
        for passes in [[true, true], [true, false], [false, true], [false, false]] {
            seen.borrow_mut().clear();
            let [slice, own] = passes.map(|passes| -> Look<'_> {
                match passes {
                    true => &right,
                    false => &wrong,
                }
            });
            let looks = [(ProbeKind::SharedLimit, slice), (ProbeKind::Limits, own)];
            let answers = probe_service_for(&rules, looks);
            assert_eq!(answers.each_ref().map(|a| a.is_ok()), passes);
            // Each has looked once, and at the same group.
            let seen = seen.borrow();
            assert!(seen.len() == 2 && seen[0] == seen[1], "{seen:?}");
        }
    }

    /// The same service for both probes. Each limit is expected wrong once, and only then the look
    /// that is for it says no.
    #[test]
    fn each_limit_on_the_one_service_is_missed_by_its_own_probe() {
        let rules = crate::types::Rules::default();
        type Change = (&'static str, fn(&mut YardLimits));
        let changes: [Change; 5] = [
            ("memory.max expected", |l| l.memory_bytes += 1 << 20),
            ("memory.low expected", |l| {
                l.guaranteed_memory_bytes = Some(10 << 20);
            }),
            ("pids.max expected", |l| l.max_processes += 1),
            ("cpu.max expected", |l| l.cpu_quota_percent += 10),
            ("RuntimeMaxUSec expected", |l| l.runtime_limit_secs += 1),
        ];
        let own = |dir: &Path, l: &YardLimits| -> SandyardResult<()> {
            // Before the group is prepared, its own kill as a group is missing.
            assert!(verify(dir, l, Layout::Yard).is_err());
            for (said, change) in changes {
                let mut other = l.clone();
                change(&mut other);
                let refused = look_at_own_limits(dir, &other).unwrap_err();
                assert!(refused.message.contains(said), "{said}: {refused}");
            }
            look_at_own_limits(dir, l)
        };
        let shared = |dir: &Path, _: &YardLimits| -> SandyardResult<()> {
            let slice = dir.parent().unwrap();
            let right = crate::budget::limits(&rules)?;
            let mut memory = right.clone();
            memory.max_memory_bytes += 1 << 20;
            let refused = crate::budget::verify(slice, &memory).unwrap_err();
            assert!(refused.message.contains("memory.max"), "{refused}");
            let mut cpu = right.clone();
            cpu.cpu_quota_percent = Some(right.cpu_quota_percent.map_or(50, |now| now + 1));
            let refused = crate::budget::verify(slice, &cpu).unwrap_err();
            assert!(refused.message.contains("cpu.max"), "{refused}");
            crate::budget::verify(slice, &right)
        };
        let looks: [(ProbeKind, Look<'_>); 2] =
            [(ProbeKind::SharedLimit, &shared), (ProbeKind::Limits, &own)];
        for answer in probe_service_for(&rules, looks) {
            answer.unwrap();
        }
    }

    #[test]
    fn readback_is_mandatory() {
        let d = tempfile::tempdir().unwrap();
        let l = probe_spec().limits;
        fs::create_dir(d.path().join("main")).unwrap();
        for (file, value) in [
            ("cpu.max", "150000 100000"),
            ("pids.max", "64"),
            ("memory.max", "100663296"),
            ("memory.low", "100663296"),
            ("memory.swap.max", "0"),
            ("memory.oom.group", "0"),
            ("cgroup.subtree_control", "memory"),
            ("main/memory.oom.group", "1"),
        ] {
            fs::write(d.path().join(file), value).unwrap();
        }
        check_files(d.path(), &l, Layout::Yard).unwrap();
        assert!(
            verify(d.path(), &l, Layout::Yard)
                .unwrap_err()
                .message
                .contains("Expected a yard service")
        );
        // A yard whose guaranteed part the kernel does not know, or knows as another one.
        let mut part = l.clone();
        part.guaranteed_memory_bytes = Some(10 << 20);
        for (low, right) in [("10485760", true), ("0", false), ("100663296", false)] {
            fs::write(d.path().join("memory.low"), low).unwrap();
            let read = check_files(d.path(), &part, Layout::Yard);
            assert_eq!(read.is_ok(), right, "{low}: {read:?}");
        }
        // systemd or Linux has left out the part of the probe of `check`.
        fs::write(d.path().join("memory.low"), "0").unwrap();
        let ignored = check_files(d.path(), &l, Layout::Yard).unwrap_err();
        assert!(ignored.message.contains("memory.low expected"), "{ignored}");
        fs::write(d.path().join("memory.low"), "100663296").unwrap();
        let mut unusual = l.clone();
        unusual.memory_bytes += 1;
        check_files(d.path(), &unusual, Layout::Yard).unwrap();
        unusual.memory_bytes += 65536;
        assert!(
            check_files(d.path(), &unusual, Layout::Yard)
                .unwrap_err()
                .message
                .contains("memory.max expected")
        );
        for name in [
            "memory.max",
            "memory.low",
            "memory.oom.group",
            "cgroup.subtree_control",
            "main/memory.oom.group",
            "memory.swap.max",
            "cpu.max",
            "pids.max",
        ] {
            let file = d.path().join(name);
            let original = fs::read(&file).unwrap();
            fs::write(&file, "max").unwrap();
            assert!(
                check_files(d.path(), &l, Layout::Yard)
                    .unwrap_err()
                    .message
                    .contains(name)
            );
            fs::remove_file(&file).unwrap();
            let err = check_files(d.path(), &l, Layout::Yard).unwrap_err();
            assert!(err.message.starts_with(&format!("Cannot read {name} in ")));
            if let Some(controller @ ("cpu" | "pids" | "memory")) = name.strip_suffix(".max") {
                let hint = err.hint.as_deref().unwrap_or("");
                assert!(
                    hint.contains(controller)
                        && hint.contains("DisableControllers")
                        && hint.contains("Save your work")
                        && hint.len() < 300,
                    "{name}: {hint}"
                );
                if controller == "memory" {
                    assert!(hint.contains("boot option"), "{name}: {hint}");
                } else {
                    assert!(!hint.contains("boot option"), "{name}: {hint}");
                }
            } else {
                assert_eq!(err.hint, None, "{name}");
            }
            fs::write(file, original).unwrap();
        }
        // Its limit must not stand above groups that share the processors.
        for inside in ["cpu memory", "memory cpu", "cpu"] {
            fs::write(d.path().join("cgroup.subtree_control"), inside).unwrap();
            let err = check_files(d.path(), &l, Layout::Yard).unwrap_err();
            assert!(err.message.contains("must not have cpu in"), "{err}");
            assert!(err.hint.unwrap().contains("your own settings"));
        }
        fs::write(d.path().join("cgroup.subtree_control"), "cpuset memory").unwrap();
        check_files(d.path(), &l, Layout::Yard).unwrap();
    }

    /// The service can end before its process reaches `main`. Its group keeps the reason.
    #[test]
    fn a_probe_group_that_ends_keeps_the_memory_it_had() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sandyard-probe:1-2.service");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("memory.max"), "max").unwrap();
        let (mut found, mut memory) = (false, false);
        assert!(group_present(&dir, &mut found, &mut memory));
        assert!(found && memory, "a live group with memory.max is seen");
        // systemd removes the folder of a service that ended.
        fs::remove_dir_all(&dir).unwrap();
        assert!(!group_present(&dir, &mut found, &mut memory));
        let ended = probe_timeout(found, memory, true);
        assert_eq!(ended.message, "No probe process in the main subgroup.");
        assert_eq!(ended.hint.as_deref(), Some(NOT_IN_TIME));

        // The two other ends say what fits them.
        let no_controller = probe_timeout(true, false, true);
        assert_eq!(
            no_controller.message,
            "The control group of the probe has no memory.max."
        );
        assert_eq!(
            no_controller.hint.as_deref(),
            Some(controller_hint("memory").as_str())
        );
        for (unified, hint) in [(true, NOT_IN_TIME), (false, NO_CGROUP2)] {
            let no_group = probe_timeout(false, false, unified);
            assert_eq!(
                no_group.message,
                "The check did not see a running test service."
            );
            assert_eq!(no_group.hint.as_deref(), Some(hint), "{unified}");
        }
    }

    const MEMORY: &str = "data=bytearray(112*1024*1024)";
    const TASKS: &str = r#"
import os, errno, time
children=[]
try:
    for _ in range(65):
        try: pid=os.fork()
        except OSError as e:
            assert e.errno==errno.EAGAIN and 55<=len(children)<64
            print('EAGAIN')
            break
        if not pid:
            time.sleep(5)
            os._exit(0)
        children.append(pid)
    else: print('outside')
finally:
    for pid in children: os.kill(pid,9)
    for pid in children: os.waitpid(pid,0)
"#;

    // Re-enter this test executable inside the real transient service. A libtest
    // filter carries the socket path, with no environment override in production.
    #[test]
    fn fixture() {
        let Some(path) = std::env::args().find_map(|v| {
            v.strip_prefix("--skip=/tmp/-b09-")
                .map(|s| format!("/tmp/-b09-{s}"))
        }) else {
            return;
        };
        if path.ends_with(".done") {
            let group = own_group().unwrap();
            let unit = group
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            let id = RunId::new(
                unit.strip_prefix("sandyard-")
                    .unwrap()
                    .strip_suffix(".service")
                    .unwrap(),
            )
            .unwrap();
            let state = unit_state(&id).unwrap();
            assert!(state.post);
            let oom = group_killed(&id).unwrap().then_some(GroupKill {
                run: id,
                invocation: state.invocation,
                cause: Some(MemoryCause::OwnLimit),
            });
            publish(Path::new(&path), &oom).unwrap();
            return;
        }
        let mut l = probe_spec().limits;
        l.runtime_limit_secs = if path.ends_with("timer") { TIMER } else { 90 };
        let group = own_group().unwrap();
        assert!(group.ends_with("main"));
        arm_group(group.parent().unwrap()).unwrap();
        verify_active_cgroup_limits(&l).unwrap();
        l.runtime_limit_secs += 1;
        assert!(
            verify_active_cgroup_limits(&l)
                .unwrap_err()
                .message
                .contains("RuntimeMaxUSec expected")
        );
        l.runtime_limit_secs -= 1;
        l.max_processes += 1;
        assert!(
            verify_active_cgroup_limits(&l)
                .unwrap_err()
                .message
                .contains("pids.max expected")
        );
        assert!(
            fs::read_to_string("/proc/self/status")
                .unwrap()
                .contains("NoNewPrivs:\t0")
        );
        assert!(std::env::var_os("INVOCATION_ID").is_none());
        assert!(std::env::var_os("SANDYARD_TEST_FAKE_SECRET").is_none());
        let mut stream = UnixStream::connect(path).unwrap();
        let mut child = Command::new("/usr/bin/sleep").arg("95").spawn().unwrap();
        stream.write_all(&child.id().to_ne_bytes()).unwrap();
        loop {
            let mut byte = [0];
            if stream.read_exact(&mut byte).is_err() {
                break;
            }
            match byte[0] {
                b'p' => stream.write_all(b"pong\x07").unwrap(),
                b'k' => {
                    Command::new("/usr/bin/kill")
                        .args(["-KILL", &std::process::id().to_string()])
                        .status()
                        .unwrap();
                }
                b'm' => {
                    let _ = Command::new("/usr/bin/python3")
                        .args(["-c", MEMORY])
                        .status();
                    break;
                }
                b't' => {
                    let out = Command::new("/usr/bin/python3")
                        .args(["-c", TASKS])
                        .output()
                        .unwrap();
                    assert!(out.status.success());
                    stream.write_all(&out.stdout).unwrap();
                }
                _ => break,
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// The time limit, in seconds, of the service that has to reach it.
    const TIMER: u64 = 10;

    fn until(seconds: u64, mut condition: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(seconds);
        while !condition() {
            assert!(Instant::now() < end, "service deadline elapsed");
            thread::sleep(Duration::from_millis(40));
        }
    }

    struct Live {
        handle: ServiceHandle,
        stream: UnixStream,
        child: u32,
        post: PathBuf,
    }
    impl Live {
        fn start(base: &Path, name: &str) -> Self {
            let mut spec = probe_spec();
            spec.limits.runtime_limit_secs = if name == "timer" { TIMER } else { 90 };
            let socket = base.join(name);
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let post = socket.with_extension("done");
            let exe = std::env::current_exe().unwrap();
            let filter = format!("--skip={}", socket.display());
            let argv = [
                text(&exe).unwrap(),
                "--exact",
                "service::tests::fixture",
                &filter,
            ];
            let done = format!("--skip={}", post.display());
            let cleanup = [argv[0], argv[1], argv[2], &done];
            let handle = launch(&spec, &argv, &cleanup).unwrap();
            let mut connection = None;
            until(6, || {
                connection = listener.accept().ok();
                connection.is_some()
            });
            let mut stream = connection.unwrap().0;
            stream
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let mut child = [0; 4];
            stream.read_exact(&mut child).unwrap();
            if name == "neighbor" {
                assert_eq!(
                    launch(&spec, &argv, &cleanup).unwrap_err().kind,
                    RefusalKind::LimitsNotEnforced
                );
            }
            fs::remove_file(socket).unwrap();
            Self {
                handle,
                stream,
                child: u32::from_ne_bytes(child),
                post,
            }
        }

        fn ping(&mut self) {
            self.stream.write_all(b"p").unwrap();
            let mut reply = [0; 5];
            self.stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"pong\x07");
        }

        fn end(mut self, request: &[u8], reason: &str) {
            self.stream.write_all(request).unwrap();
            let id = self.handle.run_id();
            if reason == "timeout" {
                // Nothing here ends it before the safety net of systemd.
                thread::sleep(Duration::from_secs(TIMER + END_ROOM_SECS - 2));
            }
            let before = Instant::now();
            wait_ended(id).unwrap();
            assert!(before.elapsed() < Duration::from_secs(30));
            let observed: Option<GroupKill> = read_private(&self.post).unwrap();
            assert_eq!(observed.is_some(), reason == "oom-kill");
            let result = unit_state(id).unwrap().outcome(id, observed.as_ref());
            if reason == "success" {
                assert!(result.is_none_or(|s| s.result == reason && s.reason.is_none()));
            } else {
                let result = result.unwrap();
                assert_eq!(
                    result.result,
                    if reason == "oom-kill" {
                        "signal"
                    } else {
                        reason
                    }
                );
                match reason {
                    "oom-kill" => {
                        assert_eq!(result.reason, Some(EndReason::MemoryLimitExceeded))
                    }
                    "timeout" => assert_eq!(result.reason, Some(EndReason::TimeLimitExceeded)),
                    "signal" => {
                        assert_eq!((result.reason, result.signal), (None, Some(libc::SIGKILL)))
                    }
                    _ => unreachable!(),
                }
            }
            assert!(!Path::new(&format!("/proc/{}", self.child)).exists());
            forget_yard_service(id).unwrap();
            until(3, || service_result(id).unwrap().is_none());
        }
    }
    impl Drop for Live {
        fn drop(&mut self) {
            let id = self.handle.run_id();
            if unit_state(id).is_ok_and(|state| state.running()) {
                let _ = manager("/usr/bin/systemctl", &["stop", self.handle.unit_name()]);
            }
            let _ = forget_yard_service(id);
        }
    }

    /// Passes everything on to the real bus, but keeps the answer to a start back, or hangs up.
    fn late_bus(path: &Path, real: PathBuf, hang_up: bool) -> Arc<AtomicBool> {
        let listener = UnixListener::bind(path).unwrap();
        let accepted = Arc::new(AtomicBool::new(false));
        let seen = accepted.clone();
        thread::spawn(move || {
            for client in listener.incoming() {
                let (mut client, mut bus) = (client.unwrap(), UnixStream::connect(&real).unwrap());
                let (mut answers, mut to_client) =
                    (bus.try_clone().unwrap(), client.try_clone().unwrap());
                let late = Arc::new(AtomicBool::new(false));
                let (hold, seen) = (late.clone(), seen.clone());
                thread::spawn(move || {
                    let mut bytes = [0; 65536];
                    while let Ok(n @ 1..) = client.read(&mut bytes) {
                        let start = b"StartTransientUnit";
                        if bytes[..n].windows(start.len()).any(|w| w == start) {
                            hold.store(true, Ordering::Relaxed);
                        }
                        bus.write_all(&bytes[..n]).unwrap();
                    }
                    let _ = bus.shutdown(std::net::Shutdown::Both);
                });
                thread::spawn(move || {
                    let mut bytes = [0; 65536];
                    while let Ok(n @ 1..) = answers.read(&mut bytes) {
                        if late.load(Ordering::Relaxed) {
                            seen.store(true, Ordering::Relaxed);
                            if hang_up {
                                break;
                            }
                        } else if to_client.write_all(&bytes[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = to_client.shutdown(std::net::Shutdown::Both);
                });
            }
        });
        accepted
    }

    /// Model the two observations of a blocked disk without hanging any I/O. Only this test
    /// service leaves a bounded child behind when its main process exits.
    #[test]
    fn service_result_can_be_final_while_the_group_is_still_populated() {
        let id = probe_spec().run_id;
        let unit = format!("--unit={}", unit_name_for_run(&id));
        let group = group_of_run(&id).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let yard = dir.path().join("yard");
        crate::folders::ensure_private_dir(&yard).unwrap();
        drop(crate::yards::try_lock_yard(&yard).unwrap());
        fs::write(yard.join(".lock"), id.as_str()).unwrap();
        let working = format!("--working-directory={}", dir.path().display());
        let slice = format!("--slice={}", crate::budget::SLICE);
        let child = "timeout 30 sh -c 'while test -e hold; do sleep 0.05; done' & \
                     while test -e main; do sleep 0.05; done; exit 17";
        for file in ["main", "hold"] {
            fs::write(dir.path().join(file), "").unwrap();
        }
        let words = [
            "--quiet",
            &unit,
            &slice,
            &working,
            "--property=KillMode=process",
            "--property=MemoryMax=16M",
            "--property=TasksMax=12",
            "--property=RuntimeMaxSec=30",
            "/bin/sh",
            "-c",
            child,
        ];
        let rules = crate::types::Rules::default();
        probe_service(ProbeKind::SharedLimit, &rules, |_, _| {
            manager("/usr/bin/systemd-run", &words).map(drop)
        })
        .unwrap();
        let active = service_result(&id);
        fs::remove_file(dir.path().join("main")).unwrap();
        until(5, || unit_state(&id).unwrap().active == "failed");
        let result = service_result(&id);
        let held = crate::yards::try_lock_yard(&yard);
        fs::remove_file(dir.path().join("hold")).unwrap();
        until(5, || !has_programs(&group));
        forget_yard_service(&id).unwrap();
        until(3, || service_result(&id).unwrap().is_none());
        assert_eq!(active.unwrap_err().kind, RefusalKind::YardRunning);
        let refusal = held.unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::YardBusy);
        assert_eq!(
            refusal.hint,
            crate::yards::held_yard(&id, crate::yards::UNCHANGED).hint
        );
        drop(crate::yards::try_lock_yard(&yard).unwrap());
        let result = result.unwrap().unwrap();
        assert_eq!(result.result, "exit-code");
        assert_eq!(result.exit_code, Some(17));
    }

    /// systemd also says "timeout" when the time limit was never reached.
    #[test]
    fn slow_stop_is_not_the_time_limit() {
        let id = probe_spec().run_id;
        let unit = format!("--unit={}", unit_name_for_run(&id));
        let post = "--property=ExecStopPost=/usr/bin/sleep 9";
        let limit = "--property=RuntimeMaxSec=30";
        let stop = "--property=TimeoutStopSec=1";
        manager(
            "/usr/bin/systemd-run",
            &["--quiet", &unit, limit, stop, post, "/usr/bin/true"],
        )
        .unwrap();
        wait_ended(&id).unwrap();
        let result = service_result(&id).unwrap().unwrap();
        assert_eq!((result.result.as_str(), result.reason), ("timeout", None));
        assert_eq!(result.exit_code, Some(0));
        forget_yard_service(&id).unwrap();
        forget_yard_service(&id).unwrap();
    }

    fn sudden_death() -> ! {
        Command::new("/usr/bin/kill")
            .args(["-KILL", &std::process::id().to_string()])
            .status()
            .unwrap();
        panic!("process survived SIGKILL");
    }

    // Only the supervisor is a stand-in. Dispatch the actual cleanup command through clap.
    #[test]
    fn role() {
        let args: Vec<_> = std::env::args().skip_while(|a| a != "--").skip(1).collect();
        if args.is_empty() {
            return;
        }
        let paths = SandyardPaths::from_env().unwrap();
        if let crate::cli::Command::InternalSupervisor { run_id, spec } =
            crate::cli::parse_args(&args).unwrap().command
        {
            let message = read_start_spec(&spec).unwrap();
            assert_eq!(run_id, message.run_id.as_str());
            let rules = &message.effective_rules.rules;
            verify_membership(
                &message.run_id,
                &rules.limits,
                &crate::budget::limits(rules).unwrap(),
            )
            .unwrap();
            assert!(std::env::var_os("SANDYARD_TEST_FAKE_SECRET").is_none());
            let dir = paths.runtime_dir.join(&run_id);
            crate::folders::ensure_private_dir(&dir).unwrap();
            fs::write(dir.join("profile"), "temporary").unwrap();
            if message.command[0] == "die" {
                fs::write(dir.join("interrupt-post"), "").unwrap();
                sudden_death()
            }
            fs::write(&message.socket_path, "ready").unwrap();
            until(6, || dir.join("finish").exists());
            std::process::exit(7);
        }
        if let crate::cli::Command::InternalCleanup { run_id } =
            crate::cli::parse_args(&args).unwrap().command
        {
            let dir = paths.runtime_dir.join(run_id);
            if dir.join("interrupt-post").exists() {
                sudden_death()
            }
            if dir.join("hold-post").exists() {
                fs::write(dir.join("held"), "").unwrap();
                until(6, || !dir.join("hold-post").exists());
            }
        }
        let code = crate::cli::run_with_args(args, &paths, &mut io::sink(), &mut io::stderr());
        std::process::exit(code);
    }

    #[test]
    fn real_service() {
        use crate::types::{EffectiveRules, ProjectIdentity, Rules, RunMode};
        use std::os::unix::fs::symlink;
        if let Ok(raw) = std::env::var("SANDYARD_TEST_ID") {
            let paths = SandyardPaths::from_env().unwrap();
            let project = ProjectIdentity {
                project_id: "test".into(),
                grant_id: String::new(),
                project_name: "test".into(),
                git_common_dir: "/fake/.git".into(),
                worktree_root: "/fake".into(),
                worktree_id: "test".into(),
                invoked_in_subdir: None,
            };
            let mut spec = probe_spec();
            spec.limits.memory_bytes += 1;
            for action in ["late", "lost", "exit", "alone", "stop", "die"] {
                spec.run_id = probe_spec().run_id;
                if action == "die" {
                    spec.run_id = RunId::new(&raw).unwrap();
                }
                let id = &spec.run_id;
                let (layout, lock) =
                    crate::yards::acquire_yard(&paths, &project, None, None).unwrap();
                let stage = layout.staging_dir.clone().unwrap();
                spec.supervisor_spec_path = paths.run_spec_path(id);
                spec.socket_path = paths.run_socket_path(id);
                let start = SupervisorStartSpec {
                    access: Default::default(),
                    read_only: Vec::new(),
                    env: Vec::new(),
                    run_id: id.clone(),
                    paths: paths.clone(),
                    project: project.clone(),
                    layout,
                    effective_rules: EffectiveRules {
                        rules: Rules {
                            limits: spec.limits.clone(),
                            ..Rules::default()
                        },
                        preset: None,
                        checksum_sha256: String::new(),
                    },
                    preset: None,
                    command: vec![action.into()],
                    mode: RunMode::Unattended,
                    has_tty: false,
                    resolve: false,
                    resolve_command: String::new(),
                    place: Default::default(),
                    live: false,
                    socket_path: spec.socket_path.clone(),
                };
                write_start_spec(&start, &spec.supervisor_spec_path).unwrap();
                let nothing = |sweep: Sweep| sweep.cleaned.is_empty() && sweep.problems.is_empty();
                assert!(nothing(clean_dead_runs(&paths).unwrap()));
                assert!(stage.exists() && spec.supervisor_spec_path.exists());
                assert!(
                    !spec
                        .supervisor_spec_path
                        .with_extension("cleaning")
                        .exists()
                );
                let mut mismatch = spec.clone();
                mismatch.limits.max_processes += 1;
                let asked = std::cell::Cell::new(false);
                let start_it = |spec: &ServiceSpec| {
                    asked.set(false);
                    start_yard_service_with(spec, || asked.set(true))
                };
                let error = start_it(&mismatch).unwrap_err().message;
                assert!(error.contains("does not match") && !asked.get());
                let refused = |change: fn(&mut ServiceSpec)| {
                    let mut other = spec.clone();
                    change(&mut other);
                    start_yard_service(&other).unwrap_err().message
                };
                for change in [
                    (|s| s.supervisor_spec_path.push("other")) as fn(&mut ServiceSpec),
                    |s| s.socket_path.push("other"),
                ] {
                    assert_eq!(refused(change), "Service paths do not match the run.");
                }
                assert_eq!(
                    refused(|s| s.slice_name = "other.slice".into()),
                    "A yard must run in sandyard.slice."
                );
                if matches!(action, "late" | "lost") {
                    let bus = paths.runtime_dir.with_file_name("bus");
                    let real = fs::read_link(&bus).unwrap();
                    fs::remove_file(&bus).unwrap();
                    let accepted = late_bus(&bus, real.clone(), action == "lost");
                    let error = start_it(&spec).unwrap_err().message;
                    let reason = if action == "late" { NO_ANSWER } else { LOST };
                    assert!(asked.get(), "{action}");
                    assert!(error.ends_with(&format!("{reason} Run {id} may still start.")));
                    assert!(accepted.load(Ordering::Relaxed));
                    assert!(!unit_state(id).unwrap().running());
                    // The supervisor has run: it alone consumes the start file.
                    assert!(action == "lost" || !spec.supervisor_spec_path.exists());
                    assert!(stage.exists());
                    fs::remove_file(&bus).unwrap();
                    symlink(real, &bus).unwrap();
                    crate::yards::tests::release(lock);
                    run_cleanup_role(id).unwrap();
                    assert!(!stage.exists());
                    forget_yard_service(id).unwrap();
                    continue;
                }
                if action == "exit" {
                    let unit = format!("--unit={}", unit_name_for_run(id));
                    let other = ["--quiet", &unit, "/usr/bin/sleep", "30"];
                    manager("/usr/bin/systemd-run", &other).unwrap();
                    let error = start_yard_service(&spec).unwrap_err().message;
                    assert!(error.contains("refused") && !error.contains("may still start"));
                    assert!(unit_state(id).unwrap().running());
                    manager("/usr/bin/systemctl", &["stop", &unit_name_for_run(id)]).unwrap();
                }
                let handle = start_yard_service(&spec).unwrap();
                if action == "die" {
                    sudden_death()
                }
                until(6, || spec.socket_path.exists());
                assert!(nothing(clean_dead_runs(&paths).unwrap()));
                crate::yards::tests::release(lock);
                let sweep = clean_dead_runs(&paths).unwrap();
                assert!(sweep.cleaned.is_empty() && sweep.problems.len() == 1);
                assert!(sweep.problems[0].ends_with(&format!("sandyard stop --run {id}")));
                assert_eq!(
                    run_cleanup_role(id).unwrap_err().kind,
                    RefusalKind::YardRunning
                );
                assert!(spec.socket_path.exists());
                let dir = paths.runtime_dir.join(id.as_str());
                if action == "stop" {
                    fs::write(dir.join("hold-post"), "").unwrap();
                    let stop = ["--no-block", "stop", handle.unit_name()];
                    manager("/usr/bin/systemctl", &stop).unwrap();
                    assert!(nothing(clean_dead_runs(&paths).unwrap()));
                    until(6, || dir.join("held").exists());
                    assert!(nothing(clean_dead_runs(&paths).unwrap()));
                    fs::remove_file(dir.join("hold-post")).unwrap();
                    handle.stop().unwrap();
                    assert!(!dir.exists() && !stage.exists() && !spec.socket_path.exists());
                    forget_yard_service(id).unwrap();
                    continue;
                }
                fs::write(dir.join("finish"), "").unwrap();
                wait_ended(id).unwrap();
                let result = service_result(id).unwrap().unwrap();
                assert_eq!(result.result, "exit-code");
                assert_eq!(result.exit_code, Some(7));
                assert!(
                    !dir.exists() && !stage.exists() && !spec.socket_path.exists(),
                    "ExecStopPost must perform cleanup"
                );
                if action == "alone" {
                    // No launcher asks for the result. The next command of the owner finds it.
                    let sweep = clean_dead_runs(&paths).unwrap();
                    assert!(sweep.problems.is_empty() && sweep.cleaned.len() == 1);
                    assert_eq!(&sweep.cleaned[0].run_id, id);
                    assert_eq!(sweep.cleaned[0].result, Some(result));
                    until(3, || service_result(id).unwrap().is_none());
                    assert!(nothing(clean_dead_runs(&paths).unwrap()));
                    continue;
                }
                handle.stop().unwrap();
                assert_eq!(service_result(id).unwrap().unwrap(), result);
                forget_yard_service(id).unwrap();
                until(3, || service_result(id).unwrap().is_none());
                fs::write(&spec.socket_path, "leftover").unwrap();
                stop_yard_service(id).unwrap();
                assert!(!spec.socket_path.exists());
            }
            unreachable!();
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let paths = SandyardPaths::with_base(base);
        crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();
        let runtime = base.join("runtime");
        fs::create_dir(runtime.join("systemd")).unwrap();
        let real = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        for name in ["bus", "systemd/private"] {
            symlink(real.join(name), runtime.join(name)).unwrap();
        }
        fs::create_dir(base.join("data")).unwrap();
        symlink(base.join("data"), base.join("share")).unwrap();
        let id = probe_spec().run_id;
        // Only for the fork. This process waits for the lock of all starts, whose holder may be
        // another test that asks for the same guard.
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("HOME", base)
            .env("XDG_CONFIG_HOME", base.join("config"))
            .env("XDG_STATE_HOME", base.join("state"))
            .env("XDG_CACHE_HOME", base.join("cache"))
            .env("XDG_DATA_HOME", base.join("share"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("SANDYARD_TEST_ID", id.as_str())
            .env("SANDYARD_TEST_FAKE_SECRET", "planted")
            .args(["--exact", "service::tests::real_service", "--nocapture"])
            .spawn()
            .unwrap();
        drop(guard);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        wait_ended(&id).unwrap();
        assert_eq!(
            service_result(&id).unwrap().unwrap().signal,
            Some(libc::SIGKILL)
        );
        assert!(paths.runtime_dir.join(id.as_str()).join("profile").exists());
        let sweep = clean_dead_runs(&paths).unwrap();
        assert!(sweep.problems.is_empty(), "{sweep:?}");
        let [run] = &sweep.cleaned[..] else {
            panic!("{sweep:?}")
        };
        assert_eq!((&run.run_id, run.yard_id.as_str()), (&id, "yard-1"));
        let result = run.result.as_ref().unwrap();
        assert_eq!((result.reason, result.signal), (None, Some(libc::SIGKILL)));
        assert!(clean_dead_runs(&paths).unwrap().cleaned.is_empty());
        assert_eq!(fs::read_dir(&paths.runtime_dir).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&paths.yards_dir).unwrap().count(), 0);
        until(3, || service_result(&id).unwrap().is_none());
    }

    /// The advice must not send the owner to a new session, which would change nothing.
    #[test]
    fn a_folder_too_long_for_a_socket_is_named_with_its_length() {
        use std::os::unix::fs::symlink;
        let real = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let version = |length: usize| {
            let start = tmp.path().as_os_str().len() + 1;
            let dir = tmp.path().join("x".repeat(length - start));
            fs::create_dir(&dir).unwrap();
            for name in ["bus", "systemd"] {
                symlink(real.join(name), dir.join(name)).unwrap();
            }
            let shown = manager_in(Some(&dir), "/usr/bin/systemctl", &["show", "-p", "Version"]);
            (dir, shown)
        };
        // The control: the same way with the longest path that works everywhere.
        let (_, shown) = version(LONGEST_RUNTIME_DIR);
        assert!(shown.unwrap().starts_with("Version="));
        // Too long for each of the two sockets, so for every systemd.
        let (dir, shown) = version(120);
        let refusal = shown.unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced, "{refusal}");
        let hint = refusal.hint.unwrap();
        let begin = "Set XDG_RUNTIME_DIR to a shorter folder, usually /run/user/";
        assert!(hint.starts_with(begin), "{hint}");
        let end = format!(
            " may have 91 bytes, and this one has 120: {}",
            dir.display()
        );
        assert!(hint.ends_with(&end), "{hint}");
        let shown = hint.find(": ").unwrap();
        assert!(shown < 250, "{hint}");
        // Another reason, or a short folder, has the old advice.
        let long = Some(&*dir);
        let line = "Failed to connect to bus: Argument list too long";
        assert!(too_long_for_a_socket(line, long, 0).is_some());
        assert_eq!(too_long_for_a_socket(line, Some(&real), 0), None);
        assert_eq!(too_long_for_a_socket(line, None, 0), None);
        let gone = "Failed to connect to bus: No such file or directory";
        assert_eq!(too_long_for_a_socket(gone, long, 0), None);
        tmp.close().unwrap();
    }

    #[test]
    fn a_limit_of_zero_starts_nothing() {
        for change in [
            (|l| l.memory_bytes = 0) as fn(&mut YardLimits),
            |l| l.max_processes = 0,
            |l| l.cpu_quota_percent = 0,
            |l| l.runtime_limit_secs = 0,
        ] {
            let mut spec = probe_spec();
            change(&mut spec.limits);
            let error = launch(&spec, &["/usr/bin/true"], &["/usr/bin/true"]).unwrap_err();
            assert_eq!(error.message, "Limits must be positive.");
            assert!(unit_state(&spec.run_id).unwrap().active == "gone");
        }
    }

    #[test]
    fn program_path() {
        let d = tempfile::tempdir().unwrap();
        let ordinary = d.path().join("tool");
        let ambiguous = d.path().join("tool=wrapper");
        fs::copy("/usr/bin/true", &ordinary).unwrap();
        assert!(executable(&ordinary).is_ok());
        fs::rename(&ordinary, &ambiguous).unwrap();
        assert!(
            executable(&ordinary)
                .unwrap_err()
                .message
                .contains("Unavailable")
        );
        assert!(
            executable(&ambiguous)
                .unwrap_err()
                .message
                .contains("ambiguous")
        );
    }

    #[test]
    fn independent_services() {
        let d = tempfile::Builder::new()
            .prefix("-b09- %n ${HOME}\n")
            .tempdir_in("/tmp")
            .unwrap();
        let mut neighbor = Live::start(d.path(), "neighbor");
        neighbor.ping();
        // What systemd has really taken over.
        let shown = ["show", neighbor.handle.unit_name()];
        let shown = manager("/usr/bin/systemctl", &shown).unwrap();
        for line in [
            "Slice=sandyard.slice",
            "OOMPolicy=continue",
            "Delegate=yes",
            "DelegateSubgroup=main",
            "Type=exec",
            "CollectMode=inactive",
            "Restart=no",
            "KillMode=control-group",
            "TimeoutStopUSec=15s",
            "StandardOutput=null",
            "StandardError=null",
        ] {
            assert!(shown.lines().any(|l| l == line), "{line}: {shown}");
        }
        Live::start(d.path(), "kill").end(b"k", "signal");
        neighbor.ping();
        let _guard = crate::yards::FORK_GUARD.read().unwrap();
        let outside = Command::new("/usr/bin/python3")
            .args(["-c", MEMORY])
            .status()
            .unwrap();
        drop(_guard);
        assert!(outside.success());
        Live::start(d.path(), "memory").end(b"m", "oom-kill");
        neighbor.ping();
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            let _guard = crate::yards::FORK_GUARD.read().unwrap();
            let out = Command::new("/usr/bin/python3")
                .args(["-c", TASKS])
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, b"outside\n");
            neighbor.stream.write_all(b"t").unwrap();
            let mut reply = [0; 7];
            neighbor.stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"EAGAIN\n");
            println!("TasksMax refused extra processes with EAGAIN");
        } else {
            println!("SKIPPED independent_services: process saturation outside GitHub Actions");
        }
        let start = Instant::now();
        Live::start(d.path(), "timer").end(b"", "timeout");
        let net = TIMER + END_ROOM_SECS;
        assert!((net - 1..net + 30).contains(&start.elapsed().as_secs()));
        neighbor.ping();
        neighbor.end(b"q", "success");
    }

    /// A yard can outlive an order that was taken and never carried out. A later end at its own limit
    /// or by the guard of the system has that reason, and not the order's.
    #[test]
    fn an_order_explains_only_the_end_that_it_caused() {
        let look = SliceLook {
            slice_oom: 5,
            slice_changed_ms: None,
            own_oom: 0,
            own_changed_ms: None,
        };
        let classify = |order, oomd, group_killed, own| {
            classify_memory_kill(
                order,
                oomd,
                group_killed,
                own,
                Some(5),
                Some(look),
                10_000,
                false,
            )
        };
        let taken = Some((MemoryCause::ForOtherYards, false));
        // Linux ended it at its own limit, and the guard ended it.
        assert_eq!(
            classify(taken, false, true, Some(1)),
            Some(MemoryCause::OwnLimit)
        );
        assert_eq!(
            classify(taken, true, false, Some(0)),
            Some(MemoryCause::MemoryGuard)
        );
        // The control: the same ends after an order that a supervisor carried out.
        let killed = Some((MemoryCause::ForOtherYards, true));
        assert_eq!(
            classify(killed, false, true, Some(1)),
            Some(MemoryCause::ForOtherYards)
        );
        assert_eq!(
            classify(killed, true, false, Some(0)),
            Some(MemoryCause::ForOtherYards)
        );
        // Nothing else explains the kill: its supervisor may have died before it ended the yard.
        assert_eq!(
            classify(taken, false, false, Some(0)),
            Some(MemoryCause::ForOtherYards)
        );
        // But Linux has ended a program for memory.
        let oom = classify_memory_kill(taken, false, false, Some(0), Some(5), None, 10_000, true);
        assert_eq!(oom, Some(MemoryCause::Unknown));
    }

    /// File data explains only an end at the yard's own limit, and only when the watch has just seen it.
    #[test]
    fn unwritten_file_data_belongs_to_an_end_at_the_own_limit_only() {
        use MemoryCause::*;
        let folder = tempfile::tempdir().unwrap();
        let look = folder.path().join("run.look");
        let of = |cause, exit_ms| unwritten_of_kill(cause, exit_ms, &look);
        assert_eq!(of(OwnLimit, 9_100), None);
        fs::write(&look, "0 0 1 9000\n7 0\n300 9000\n").unwrap();
        assert_eq!(of(OwnLimit, 9_100), Some(300));
        assert_eq!(of(OwnLimit, 9_000 + OOM_WINDOW_MS), Some(300));
        assert_eq!(of(OwnLimit, 9_001 + OOM_WINDOW_MS), None);
        for other in [
            ForOtherYards,
            ForComputer,
            BeforeMemoryGuard,
            SharedLimit,
            MemoryGuard,
            Computer,
            Unknown,
        ] {
            assert_eq!(of(other, 9_100), None, "{other:?}");
        }
    }

    /// The same after a cleanup that was cut off.
    #[test]
    fn a_taken_order_does_not_explain_an_end_by_the_kernel_after_a_cut_off_cleanup() {
        let folder = tempfile::tempdir().unwrap();
        let (orders, look) = (folder.path().join("orders"), folder.path().join("run.look"));
        let id = probe_spec().run_id;
        let state = |result: &str, managed_oom_kills| UnitState {
            invocation: "one".into(),
            active: "failed".into(),
            post: false,
            result: result.into(),
            code: libc::CLD_KILLED,
            status: libc::SIGKILL,
            ran: 0,
            exit_monotonic_ms: 0,
            managed_oom_kills,
        };
        let cause = |state: UnitState| {
            let kill = state.kill(&id, None, &look, &orders);
            kill.and_then(|kill| kill.cause)
        };
        for carried_out in [false, true] {
            crate::memory::taken_order_for_a_test(&look, &orders, carried_out);
            assert_eq!(cause(state("signal", 0)), Some(MemoryCause::ForComputer));
            let expected = carried_out.then_some(MemoryCause::ForComputer);
            assert_eq!(cause(state("oom-kill", 0)), expected);
            assert_eq!(cause(state("signal", 1)), expected);
            fs::remove_file(&look).unwrap();
        }
    }

    #[test]
    fn classify_memory_kill_covers_every_cause_and_edge_case() {
        let base_look = SliceLook {
            slice_oom: 5,
            slice_changed_ms: None,
            own_oom: 0,
            own_changed_ms: None,
        };
        // 1. Orders that a supervisor carried out always win first.
        assert_eq!(
            classify_memory_kill(
                Some((MemoryCause::ForOtherYards, true)),
                true,
                true,
                Some(1),
                Some(6),
                Some(base_look),
                10_000,
                true,
            ),
            Some(MemoryCause::ForOtherYards)
        );
        assert_eq!(
            classify_memory_kill(
                Some((MemoryCause::ForComputer, true)),
                false,
                false,
                Some(0),
                Some(5),
                Some(base_look),
                10_000,
                false,
            ),
            Some(MemoryCause::ForComputer)
        );
        // Also when the guard has left its mark at the same time.
        assert_eq!(
            classify_memory_kill(
                Some((MemoryCause::BeforeMemoryGuard, true)),
                true,
                false,
                Some(0),
                Some(5),
                Some(base_look),
                10_000,
                false,
            ),
            Some(MemoryCause::BeforeMemoryGuard)
        );

        // 2. systemd-oomd (memory-guard) kills without kernel oom_group_kill.
        assert_eq!(
            classify_memory_kill(
                None,
                true,
                false,
                Some(0),
                Some(5),
                Some(base_look),
                10_000,
                false
            ),
            Some(MemoryCause::MemoryGuard)
        );
        // Both oomd mark and kernel oom_group_kill -> never guess -> Unknown.
        assert_eq!(
            classify_memory_kill(
                None,
                true,
                true,
                Some(1),
                Some(5),
                Some(base_look),
                10_000,
                true
            ),
            Some(MemoryCause::Unknown)
        );

        // 3. Yard's own limit.
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(1),
                Some(5),
                Some(base_look),
                10_000,
                false
            ),
            Some(MemoryCause::OwnLimit)
        );

        // 4. Two ends in the same tenth of a second: Yard A hits own-limit while Yard B hits
        //    shared-limit (so slice_oom also moved from 5 to 6 at the same time).
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(1),
                Some(6),
                Some(base_look),
                10_050,
                false
            ),
            Some(MemoryCause::OwnLimit)
        );
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(0),
                Some(6),
                Some(base_look),
                10_050,
                false
            ),
            Some(MemoryCause::SharedLimit)
        );

        // 5. Shared limit moved before last look (within 2 s of exit_ms), even if cleanup runs
        //    later.
        let recent_slice_look = SliceLook {
            slice_oom: 6,
            slice_changed_ms: Some(9_900),
            own_oom: 0,
            own_changed_ms: None,
        };
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(0),
                Some(6),
                Some(recent_slice_look),
                10_050,
                false,
            ),
            Some(MemoryCause::SharedLimit)
        );

        // 6. Slice oom moved long ago (> 2 s before exit) -> Computer OOM.
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(0),
                Some(6),
                Some(recent_slice_look),
                12_000,
                false,
            ),
            Some(MemoryCause::Computer)
        );

        // 7. Missing RUN.look: never guess on a kernel group kill, even if own_oom > 0 or
        //    slice_oom == 0.
        assert_eq!(
            classify_memory_kill(None, false, true, Some(1), Some(0), None, 10_000, false),
            Some(MemoryCause::Unknown)
        );
        assert_eq!(
            classify_memory_kill(None, false, true, Some(0), Some(0), None, 10_000, false),
            Some(MemoryCause::Unknown)
        );
        assert_eq!(
            classify_memory_kill(None, false, true, Some(0), Some(2), None, 10_000, false),
            Some(MemoryCause::Unknown)
        );

        // 8. A kill by Linux inside the yard after which the yard went on:
        //    - If later SIGKILLed by owner (unit_group_killed == false): NOT a memory death.
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                false,
                Some(1),
                Some(5),
                Some(base_look),
                10_000,
                false
            ),
            None
        );
        //    - If later ended by shared-limit while own_oom stayed at 1 from 5 seconds earlier:
        //      classified as SharedLimit, NOT OwnLimit.
        let stale_own_look = SliceLook {
            slice_oom: 5,
            slice_changed_ms: None,
            own_oom: 1,
            own_changed_ms: Some(5_000),
        };
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(1),
                Some(6),
                Some(stale_own_look),
                10_000,
                false,
            ),
            Some(MemoryCause::SharedLimit)
        );

        // 9. Owner SIGKILL while memory is short (slice oom moved, no order, no group kill).
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                false,
                Some(0),
                Some(6),
                Some(base_look),
                10_000,
                false
            ),
            None
        );

        // 10. Result=oom-kill without any confirming counter -> Unknown (openly, never lost).
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                false,
                Some(0),
                Some(5),
                Some(base_look),
                10_000,
                true
            ),
            Some(MemoryCause::Unknown)
        );
    }

    #[test]
    fn has_oomd_mark_checks_unit_and_main_xattrs_only() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let slice = dir.path().join("sandyard.slice");
        let unit = slice.join("sandyard-run-1.service");
        let main = unit.join("main");
        fs::create_dir_all(&main).unwrap();

        let set_xattr = |path: &Path, name: &std::ffi::CStr, value: &[u8]| -> i32 {
            let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid C strings and buffer slice for test xattr write.
            unsafe {
                libc::setxattr(
                    cpath.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            }
        };
        if set_xattr(&slice, c"user.oomd_ooms", b"1") != 0 {
            // Filesystem in target/ does not support user.* xattrs.
            return;
        }
        // Mark on parent slice must NOT mark the unit.
        assert!(!has_oomd_mark(&unit));
        // Zero value is not a kill mark.
        assert_eq!(set_xattr(&unit, c"user.oomd_ooms", b"0"), 0);
        assert!(!has_oomd_mark(&unit));
        // Positive `user.oomd_ooms` on `main` is detected.
        assert_eq!(set_xattr(&main, c"user.oomd_ooms", b"1"), 0);
        assert!(has_oomd_mark(&unit));
        // Also `user.oomd_kill` on unit.
        fs::remove_dir_all(&main).unwrap();
        assert!(!has_oomd_mark(&unit));
        assert_eq!(set_xattr(&unit, c"user.oomd_kill", b"1"), 0);
        assert!(has_oomd_mark(&unit));
    }

    #[test]
    fn own_limit_recent_window_distinguishes_fresh_from_stale_oom() {
        let look = SliceLook {
            slice_oom: 5,
            slice_changed_ms: None,
            own_oom: 2,
            own_changed_ms: Some(10_000),
        };
        // Watch already saw `own_oom` bump to 2 within 2 s of exit -> OwnLimit.
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(2),
                Some(5),
                Some(look),
                10_150,
                false,
            ),
            Some(MemoryCause::OwnLimit)
        );
        // Same `own_oom == 2` recorded 2001 ms before exit -> stale earlier in-yard OOM, NOT
        // OwnLimit (slice unchanged -> Computer; slice moved -> SharedLimit).
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(2),
                Some(5),
                Some(look),
                12_001,
                false,
            ),
            Some(MemoryCause::Computer)
        );
        assert_eq!(
            classify_memory_kill(
                None,
                false,
                true,
                Some(2),
                Some(6),
                Some(look),
                12_001,
                false,
            ),
            Some(MemoryCause::SharedLimit)
        );
    }

    #[test]
    fn a_kernel_that_writes_a_long_report_before_the_kill_hides_no_cause() {
        // The times of Debian 13 with a serial console: the watch saw the counter, and the first
        // program died 206 to 222 ms later.
        let look = |slice: u64, own: u64| SliceLook {
            slice_oom: slice,
            slice_changed_ms: (slice > 0).then_some(10_000),
            own_oom: own,
            own_changed_ms: (own > 0).then_some(10_000),
        };
        for (own, slice, cause) in [
            (1, 0, MemoryCause::OwnLimit),
            (0, 1, MemoryCause::SharedLimit),
        ] {
            let (seen, own, slice) = (Some(look(slice, own)), Some(own), Some(slice));
            for exit in [10_222, 10_300] {
                let named = classify_memory_kill(None, false, true, own, slice, seen, exit, false);
                assert_eq!(named, Some(cause), "{exit}");
            }
        }
    }

    #[test]
    fn managed_oom_kills_marks_unit_killed_even_with_other_result() {
        let run = RunId::new("run-oomd").unwrap();
        let state = UnitState {
            invocation: "inv-1".into(),
            active: "failed".into(),
            post: false,
            result: "exit-code".into(),
            code: libc::CLD_EXITED,
            status: 1,
            ran: 1_000_000,
            exit_monotonic_ms: 10_000,
            managed_oom_kills: 1,
        };
        let kill = GroupKill {
            run: run.clone(),
            invocation: "inv-1".into(),
            cause: Some(MemoryCause::MemoryGuard),
        };
        assert!(state.killed());
        let outcome = state.outcome(&run, Some(&kill)).unwrap();
        assert_eq!(outcome.reason, Some(EndReason::MemoryLimitExceeded));
        assert_eq!(outcome.memory_cause, Some(MemoryCause::MemoryGuard));
        // Positive control: without ManagedOOMKills, an exit-code result is not killed.
        let plain = UnitState {
            managed_oom_kills: 0,
            ..state
        };
        assert!(!plain.killed());
        assert_eq!(plain.outcome(&run, Some(&kill)).unwrap().reason, None);
    }
}
