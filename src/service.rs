//! Transient systemd user service launch, start-spec persistence, cgroup limit readback,
//! and `ExecStopPost` cleanup.

use std::path::Path;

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

use crate::{
    folders::{
        anchor, at, error, optional_anchor, pinned, private, refuse, remove_child,
        remove_dir_no_follow,
    },
    types::{EndReason, RefusalKind, SandyardPaths, YardId, escape_control_chars},
    yards::{busy, collect, in_use, names, optional, regular, resolved, wait_lock},
};
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

/// systemd gives this time to the programs of a yard, and then again to the cleanup.
const STOP_SECS: u64 = 15;

/// Only these two errors leave open whether systemd has received a request.
const NO_ANSWER: &str = "User systemd did not answer within five seconds.";
const LOST: &str = "Connection reset by peer";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oom: Option<GroupKill>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
struct GroupKill {
    run: RunId,
    invocation: String,
}

fn validate(
    spec: &SupervisorStartSpec,
    path: &Path,
    paths: &SandyardPaths,
) -> SandyardResult<Record> {
    let layout = &spec.layout;
    if path != paths.run_spec_path(&spec.run_id)
        || spec.socket_path != paths.run_socket_path(&spec.run_id)
        || layout.yard_dir != paths.yard_dir(&layout.yard_id)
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
    cleanup(&SandyardPaths::from_env()?, id).map(|_| ())
}

/// Returns the yard when there was a record, and the result from before anything was removed.
fn cleanup(paths: &SandyardPaths, id: &RunId) -> SandyardResult<Option<CleanedRun>> {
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
        let data = resolved(paths)?.yards_dir;
        if data != r.yards_dir {
            return Err(refuse(format!(
                "Run {id} expects {:?}, found {data:?}.",
                r.yards_dir
            )));
        }
        if let Some(yards) = optional_anchor(&data)? {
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
    let state = unit_state(id)?;
    if state.running() && !state.post {
        let stopping = state.active == "deactivating";
        return Err(if stopping { busy() } else { running(id) });
    }
    let keep_record = state.post && state.result != "success";
    let run = recovery_record.as_ref().map(|r| CleanedRun {
        run_id: id.clone(),
        yard_id: r.yard_id.clone(),
        result: state.outcome(id, r.oom.as_ref()),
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
    } else {
        mark()?;
    }
    for p in [
        file.with_extension("writing"),
        file,
        root.join(format!("{id}.sock")),
        root.join(format!("{id}.ctl")),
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
        && group_killed(id)?
        && let Some(mut record) = recovery_record
    {
        // Replace the locked record only after cleanup. A waiter on the old
        // inode sees nlink == 0. An interrupted write leaves the original intact.
        record.oom = Some(GroupKill {
            run: id.clone(),
            invocation: state.invocation,
        });
        write_record(&recovery, &record, 0).map_err(error)?;
        // A simultaneous stop or sweep can acknowledge the unit before its
        // launcher asks. Keep the answer in the log too, unless it already
        // has an end from the supervisor. Very early deaths have no log.
        if paths.run_log_path(id).try_exists().map_err(error)? {
            crate::log::finish_run_log(paths, id, EndReason::MemoryLimitExceeded, None)?;
        }
    } else if !keep_record {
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
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.env_clear()
        .args(["--foreground", "-s", "KILL", "5", tool, "--user"]);
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    if tool == "/usr/bin/busctl" {
        cmd.arg("--");
    }
    #[cfg(test)]
    let _guard = crate::yards::FORK_GUARD.read().unwrap();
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
        return Err(match line.contains("Failed to connect") {
            true => refusal
                .with_hint("Start a new login session as this user, not with `su` or `sudo`."),
            false => refusal,
        });
    }
    String::from_utf8(out.stdout).map_err(|_| limits("Invalid systemd reply."))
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
    launch_yard(spec, argv, post, &crate::types::Rules::default())
}

fn launch_yard(
    spec: &ServiceSpec,
    argv: &[&str],
    post: &[&str],
    rules: &crate::types::Rules,
) -> SandyardResult<ServiceHandle> {
    let unit_name = unit_name_for_run(&spec.run_id);
    launch_unit(
        &unit_name,
        &spec.limits,
        spec.limits.memory_bytes,
        argv,
        post,
        rules,
    )?;
    Ok(ServiceHandle {
        unit_name,
        run_id: spec.run_id.clone(),
    })
}

/// `place` is the memory that this service needs below the shared limit.
fn launch_unit(
    unit: &str,
    l: &YardLimits,
    place: u64,
    argv: &[&str],
    post: &[&str],
    rules: &crate::types::Rules,
) -> SandyardResult<()> {
    let runtime = l
        .runtime_limit_secs
        .checked_mul(1_000_000)
        .ok_or_else(|| limits("Invalid runtime."))?;
    if runtime == 0 || l.memory_bytes == 0 || l.max_processes == 0 || l.cpu_quota_percent == 0 {
        return Err(limits("Limits must be positive."));
    }
    let props = [
        ("Slice", "s", crate::budget::SLICE.into()),
        ("Type", "s", "exec".into()),
        ("CollectMode", "s", "inactive".into()),
        ("Restart", "s", "no".into()),
        ("KillMode", "s", "control-group".into()),
        ("TimeoutStopUSec", "t", (STOP_SECS * 1_000_000).to_string()),
        ("MemoryMax", "t", l.memory_bytes.to_string()),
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
    let paths = SandyardPaths::from_env()?;
    if paths.run_spec_path(&spec.run_id) != spec.supervisor_spec_path
        || paths.run_socket_path(&spec.run_id) != spec.socket_path
    {
        return Err(refuse("Service paths do not match the run."));
    }
    if spec.slice_name != crate::budget::SLICE {
        return Err(limits("A yard must run in sandyard.slice."));
    }
    let rules = {
        let (_dir, file) = run_file(&spec.supervisor_spec_path)?;
        let (start, frozen) = checked_start(&file, &spec.supervisor_spec_path)?;
        if frozen != resolved(&paths)? || start.effective_rules.rules.limits != spec.limits {
            return Err(limits(
                "Service request does not match the private start file.",
            ));
        }
        start.effective_rules.rules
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
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

// Only the stop command in this unit can witness the counter before it
// disappears. An individual oom_kill does not prove the whole yard died.
fn group_killed(id: &RunId) -> SandyardResult<bool> {
    let group = own_group()?;
    if !group.ends_with(
        Path::new(crate::budget::SLICE)
            .join(unit_name_for_run(id))
            .join(".control"),
    ) {
        return Err(limits("Cleanup outside the control group of its yard."));
    }
    let events =
        fs::read_to_string(group.parent().unwrap().join("memory.events")).map_err(error)?;
    Ok(has_group_kill(&events))
}

fn has_group_kill(events: &str) -> bool {
    events
        .lines()
        .find_map(|line| line.strip_prefix("oom_group_kill "))
        .and_then(|count| count.parse::<u64>().ok())
        .is_some_and(|count| count > 0)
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
}
impl UnitState {
    fn running(&self) -> bool {
        !matches!(self.active.as_str(), "inactive" | "failed" | "gone")
    }

    fn killed(&self) -> bool {
        self.result == "signal" && self.code == libc::CLD_KILLED && self.status == libc::SIGKILL
    }

    fn outcome(&self, id: &RunId, oom: Option<&GroupKill>) -> Option<ServiceResult> {
        if self.active == "gone" {
            return None;
        }
        let reason = match self.result.as_str() {
            _ if self.killed()
                && oom.is_some_and(|kill| {
                    kill.run == *id
                        && !self.invocation.is_empty()
                        && kill.invocation == self.invocation
                }) =>
            {
                Some(EndReason::MemoryLimitExceeded)
            }
            // systemd says the same when stopping or the cleanup takes too long.
            "timeout" => runtime_limit(&unit_name_for_run(id))
                .is_ok_and(|limit| self.ran >= limit)
                .then_some(EndReason::TimeLimitExceeded),
            _ => None,
        };
        Some(ServiceResult {
            reason,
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
             ActiveEnterTimestampMonotonic,ActiveExitTimestampMonotonic",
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
    Ok(UnitState {
        invocation: get("InvocationID=")?.into(),
        active: active.into(),
        post: get("SubState=")? == "stop-post"
            && get("ControlPID=")? == std::process::id().to_string(),
        result: get("Result=")?.into(),
        code: number("ExecMainCode=")? as i32,
        status: number("ExecMainStatus=")? as i32,
        ran: number("ActiveExitTimestampMonotonic=")?
            .saturating_sub(number("ActiveEnterTimestampMonotonic=")?),
    })
}

/// None means unknown, including a successful unit already unloaded by systemd.
/// The launcher asks until the answer is no longer `YardRunning`, and only then ends. Before
/// that, the service can still hold the yard, and the next start would find it busy.
pub fn service_result(id: &RunId) -> SandyardResult<Option<ServiceResult>> {
    let s = unit_state(id)?;
    if s.running() {
        return Err(running(id));
    }
    let record = || -> SandyardResult<Record> {
        let paths = SandyardPaths::from_env()?;
        let (_dir, file) = run_file(&paths.run_spec_path(id))?;
        read_private(&file.with_extension("stage"))
    };
    let oom = if s.killed() {
        record().ok().and_then(|r| r.oom)
    } else {
        None
    };
    Ok(s.outcome(id, oom.as_ref()))
}

/// A concurrent stop or sweep can take the record and reset the unit while
/// a launcher is still catching up. Only consult this run's completed log.
pub(crate) fn logged_memory_death(paths: &SandyardPaths, id: &RunId) -> Option<EndReason> {
    let log = crate::log::read_run_log(&paths.run_log_path(id)).ok()?;
    if !matches!(log.events.first(), Some(crate::types::LogEvent::Start { run_id, .. }) if run_id == id)
    {
        return None;
    }
    match log.events.last()? {
        crate::types::LogEvent::End {
            reason: EndReason::MemoryLimitExceeded,
            ..
        } => Some(EndReason::MemoryLimitExceeded),
        _ => None,
    }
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
    if layout == Layout::Yard {
        if !read("cgroup.subtree_control")?
            .split_whitespace()
            .any(|s| s == "memory")
        {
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
    if u128::from(limit) != u128::from(l.runtime_limit_secs) * 1_000_000 {
        return Err(limits(&format!(
            "{dir:?} RuntimeMaxUSec expected {}000000, found {limit}.",
            l.runtime_limit_secs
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

/// The refusal for a probe that had no process in `main` when its time was over.
fn probe_timeout(found: bool, memory: bool) -> Refusal {
    if memory {
        return limits("No probe process in the main subgroup.");
    }
    if found {
        return limits("The control group of the probe has no memory.max.")
            .with_hint(controller_hint("memory"));
    }
    limits("No live probe cgroup.")
}

/// Starts a small service in the shared slice, as a yard would start, and hands its control group
/// to `look`. It asks for no place below the shared limit, so a full limit is no missing
/// protection. The kernel holds the service to that limit all the same.
pub(crate) fn probe_service(
    rules: &crate::types::Rules,
    look: impl Fn(&Path, &YardLimits) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    let number = format!("{}-{}", std::process::id(), since.as_nanos());
    let unit = format!("{}{number}.service", crate::budget::PROBE);
    let l = probe_limits();
    launch_unit(
        &unit,
        &l,
        0,
        &["/usr/bin/sleep", "14"],
        &["/usr/bin/true"],
        rules,
    )?;
    let result = (|| {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut found = false;
        let mut memory = false;
        let mut group = None;
        loop {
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
                    return look(dir, &l);
                }
            }
            if Instant::now() >= deadline {
                return Err(probe_timeout(found, memory));
            }
            // Each ask of systemd starts a process, so wait longer while there is no group.
            std::thread::sleep(Duration::from_millis(if group.is_none() { 5 } else { 1 }));
        }
    })();
    // The slice ends with its last service. Between the two steps of somebody else's start, that
    // would take the limits away from the new yard, which then refuses itself.
    let _starts = match crate::budget::hold_starts() {
        Ok(lock) => lock,
        // The service ends by itself after a few seconds.
        Err(e) => return result.and(Err(e)),
    };
    // After a long wait it can have ended by itself.
    let _ = manager("/usr/bin/systemctl", &["stop", &unit]);
    result
}

pub fn probe(rules: &crate::types::Rules) -> ProbeReport {
    ProbeReport {
        kind: ProbeKind::Limits,
        status: match probe_service(rules, |dir, l| {
            // The probe runs sleep. Exercise delegation on its behalf.
            arm_group(dir)?;
            verify(dir, l, Layout::Yard)
        }) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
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
        };
        let proof = GroupKill {
            run: id.clone(),
            invocation: state.invocation.clone(),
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

    #[test]
    fn readback_is_mandatory() {
        let d = tempfile::tempdir().unwrap();
        let l = probe_spec().limits;
        fs::create_dir(d.path().join("main")).unwrap();
        for (file, value) in [
            ("cpu.max", "150000 100000"),
            ("pids.max", "64"),
            ("memory.max", "100663296"),
            ("memory.swap.max", "0"),
            ("memory.oom.group", "0"),
            ("cgroup.subtree_control", "cpu memory"),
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
        let ended = probe_timeout(found, memory);
        assert_eq!(ended.message, "No probe process in the main subgroup.");
        assert_eq!(ended.hint, None);

        // The two other ends keep their words.
        let no_controller = probe_timeout(true, false);
        assert_eq!(
            no_controller.message,
            "The control group of the probe has no memory.max."
        );
        assert!(no_controller.hint.unwrap().contains("DisableControllers"));
        let no_group = probe_timeout(false, false);
        assert_eq!(no_group.message, "No live probe cgroup.");
        assert_eq!(no_group.hint, None);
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
                thread::sleep(Duration::from_secs(TIMER - 2));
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
                assert!(
                    start_yard_service(&mismatch)
                        .unwrap_err()
                        .message
                        .contains("does not match")
                );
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
                    let error = start_yard_service(&spec).unwrap_err().message;
                    let reason = if action == "late" { NO_ANSWER } else { LOST };
                    assert!(error.ends_with(&format!("{reason} Run {id} may still start.")));
                    assert!(accepted.load(Ordering::Relaxed));
                    assert!(!unit_state(id).unwrap().running());
                    // The supervisor has run: it alone consumes the start file.
                    assert!(action == "lost" || !spec.supervisor_spec_path.exists());
                    assert!(stage.exists());
                    fs::remove_file(&bus).unwrap();
                    symlink(real, &bus).unwrap();
                    drop(lock);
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
                drop(lock);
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
            println!("SKIP process saturation outside GitHub Actions");
        }
        let start = Instant::now();
        Live::start(d.path(), "timer").end(b"", "timeout");
        assert!((TIMER - 1..TIMER + 30).contains(&start.elapsed().as_secs()));
        neighbor.ping();
        neighbor.end(b"q", "success");
    }
}
