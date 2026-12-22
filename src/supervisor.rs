//! The supervisor: the main process of the service of one run. It starts all parts of a yard in
//! one order, watches them, and ends them together.
//!
//! [`Supervisor::start`] is the whole order of a start, [`Supervisor::watch`] the loop over a
//! running yard, and [`Supervisor::end`] the end of a run. Three rules hold everywhere:
//!
//! - **The agent runs only after the last check.** Every error before that is a refusal, and the
//!   parts that run already end with it.
//! - **Nothing depends on this process for the cleanup.** When it dies at any moment, the kernel
//!   ends its children and systemd the rest. Then the cleanup of `service.rs` deletes the files.
//! - **The first cause of an end counts,** and not what followed from it. See
//!   [`Supervisor::cause`].

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::control::{ControlListener, ControlRequest, ControlResponse};
use crate::copy::create_initial_copy;
use crate::doorway::{DoorwayProcess, create_handoff_socketpair, programs_dir, spawn_doorway_wall};
use crate::filter::{FilterHandle, FilterRoutes, spawn_filter_with_routes};
use crate::folders::{
    child, ensure_private_dir, error, mkdir, open_checked_dir, open_checked_file, pinned,
    remove_child, remove_dir_no_follow,
};
use crate::hints::{
    MAX_HINTS, Moment, blocked_hint, format_owner_hint_at, is_about, same_server,
    write_agent_blocked_file_at,
};
use crate::log::{LogWriter, note_first_reason, open_run_log, record_event};
use crate::logins::check_no_github_logins;
use crate::nono::{
    FOR_THE_COMMAND, NameCheck, NonoRecord, build_nono_args, locate_and_verify_nono, place_in_yard,
    write_profile_with_routes,
};
use crate::nono_words::{PROGRAM, STARTER};
use crate::printed::{self, here};
use crate::publish::PublishedListeners;
use crate::reserve::{ReserveMonitor, check_disk_above_reserve, start_disk_monitor};
use crate::routes::{
    RouteHandle, RoutePlan, RouteSpec, plan_routes_for_preset, route_link, spawn_route_process,
};
use crate::rules::{
    checksum_effective_rules, load_effective_rules, validate_listed_server, validate_server_target,
};
use crate::run::check_variables;
use crate::run::texts::{MORE_TIME, OUTPUT_DROPPED, REST_DROPPED};
use crate::service::{
    forget_yard_service, read_start_spec, service_result, stop_yard_service, unit_name_for_run,
    verify_membership,
};
use crate::starter::{
    CommandStart, StartLink, StarterEvent, StarterLink, build_plan_env_with, plan_env_names_with,
};
use crate::terminal::{
    AcceptedRunRequest, ExecRelay, RunSocketRequest, SessionEvent, TerminalSession,
    create_supervisor_io, wait, watch, write_port_opened, write_refusal_best_effort,
};
use crate::tools::{Owner, validate_tool_dirs};
use crate::types::{
    AllowedServer, BlockedHint, CheckedDir, CheckedFile, CheckedHandle, EndReason, EventSource,
    FilterSpec, INSIDE_BLOCKED_HINT_FILE, LogEvent, MountAccess, MountPlan, NonoAuditStatus,
    PublishSpec, Refusal, RefusalKind, RunEnd, RunId, RunMode, RunOutcome, RunOverrides,
    SandyardPaths, SandyardResult, SupervisorMessage, SupervisorRoleArgs, SupervisorStartSpec,
    Timestamp, VerifiedMount, WallInputs, YardId,
};
use crate::update::{NOT_NEEDED, update_copy};
use crate::wall::{
    INSIDE_CA_BUNDLE, build_mount_plan_showing, detect_ca_bundle, open_root_dir,
    prepare_placeholders_with_git_route, protected_paths_for_run, read_only_places,
};
use crate::yards::{YardLock, finalize_staging_yard, find_existing_yard, identify_project};

/// What a run answers over `RUN.ctl` to an `allow` that it does not take at once. `sandyard allow`
/// tells the owner the reason; nothing else reads these words.
pub const NOT_LIVE: &str = "not-live";
pub const NOT_ON_THIS_LIST: &str = "not-on-this-list";
/// The filter did not confirm a live `allow`, or the log did not take it. The run ends.
const ALLOW_FAILED: &str = "allow-failed";

/// Below `/run` and not below `/run/sandyard`, which the command can read.
const INSIDE_PROFILE: &str = "/run/profile.json";
const PROFILE: &str = "profile.json";
/// The folder that the yard sees as `/run/sandyard`, with the list of what was blocked.
const SHOWN: &str = "shown";
/// For each of the two waits for the starter.
const START_TIME: Duration = Duration::from_secs(30);
/// Test-build override for the second wait on the starter (`start_command_framed`), in
/// milliseconds; `0` keeps [`START_TIME`].
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub static START_COMMAND_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn start_command_time() -> Duration {
    #[cfg(any(test, debug_assertions))]
    {
        let ms = START_COMMAND_MS.load(std::sync::atomic::Ordering::Relaxed);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    START_TIME
}
/// How often nono's record is read. A flood fills it within a few seconds.
const RECORD_TIME: Duration = Duration::from_millis(100);
/// How long the killed processes of a yard may take to vanish. Usually it is a moment.
const VANISH_TIME: Duration = Duration::from_secs(5);
/// The thread at the door answers at once, and it never waits for a disk.
const DOOR_TIME: Duration = Duration::from_secs(1);
/// Short wait for `wall` to become waitable when the starter link closes, so a concurrent
/// `bwrap` or `nono` death reports its own cause before starter death fails closed.
const STARTER_WALL_GRACE: Duration = Duration::from_millis(200);
const REQUEST_MS: u64 = 5_000;
const LOOKUP_MS: u64 = 5_000;

/// What has just been done. The tests force a failure, or kill the supervisor, after each one.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The launcher is there and has given its lock away.
    Lock,
    /// An update has a second copy. These four come only when the owner has new commits.
    Duplicated,
    /// The owner's commits are in the second copy.
    Merged,
    /// The second copy has the final name.
    Exchanged,
    /// The metadata fits the copy again.
    Noted,
    /// There is a copy with all commits of the owner.
    Copy,
    Folders,
    /// The wall helper runs and waits for the filter.
    Helper,
    Filter,
    /// The starter has found nothing wrong.
    Checked,
    Record,
    /// The starter wrote `started` (without a pre-exec refusal). From here on there are no refusals.
    Started,
    /// The yard has its final name.
    Kept,
    /// While the yard runs, again and again: the supervisor asks next whether the wall has ended.
    AskWall,
    /// It has asked, and reads next what the starter has sent.
    WallAsked,
    /// The run name has been cleared in `.lock`, right before closing `RUN.ctl`.
    ClosingControl,
    /// Everything in the yard has ended, and the launcher knows it.
    Ended,
}

/// Is called after each step.
type After<'a> = &'a mut dyn FnMut(Step) -> SandyardResult<()>;
/// Shows one message to the owner.
type Tell<'a> = &'a mut dyn FnMut(&str);

const RULE_LIMIT: u64 = 64 * 1024;

pub(crate) fn rule_check_role() -> SandyardResult<i32> {
    let mut request = Vec::new();
    io::stdin()
        .take(RULE_LIMIT + 1)
        .read_to_end(&mut request)
        .map_err(error)?;
    if request.len() as u64 > RULE_LIMIT {
        return Err(internal("Oversized rule request."));
    }
    let (paths, repository): (SandyardPaths, String) =
        serde_json::from_slice(&request).map_err(|_| internal("Invalid rule request."))?;
    let answer = crate::push::github::check_rule(&paths, &repository);
    serde_json::to_writer(io::stdout(), &answer)
        .map_err(|_| internal("Cannot send rule check result."))?;
    Ok(0)
}

fn check_in_child(paths: &SandyardPaths, repository: &str) -> SandyardResult<()> {
    let request = serde_json::to_vec(&(paths, repository))
        .map_err(|_| internal("Invalid rule check paths."))?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("internal-rule-check");
    rule_reply(cmd, request, Duration::from_secs(90))
}

fn rule_reply(mut cmd: Command, request: Vec<u8>, limit: Duration) -> SandyardResult<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let parent = std::process::id();
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: only scalar syscall arguments after fork. Check for parent
    // death between fork and prctl before executing any secret-reading code.
    unsafe {
        cmd.pre_exec(move || {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as _) < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(failed("start the rule check"))?;
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let deadline = Instant::now() + limit;
    let mut reply = Vec::new();
    thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(&request));
        let reader = scope.spawn(|| output.take(RULE_LIMIT + 1).read_to_end(&mut reply));
        let status = (|| loop {
            check_start()?;
            if let Some(status) = child
                .try_wait()
                .map_err(failed("wait for the rule check"))?
            {
                break Ok(status);
            }
            if Instant::now() >= deadline {
                break Err(internal("The rule check timed out."));
            }
            thread::sleep(Duration::from_millis(20));
        })();
        if status.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if !status?.success() {
            return Err(internal("The rule check did not finish."));
        }
        writer
            .join()
            .unwrap()
            .map_err(failed("send the rule request"))?;
        reader
            .join()
            .unwrap()
            .map_err(failed("read the rule reply"))?;
        Ok(())
    })?;
    if reply.len() as u64 > RULE_LIMIT {
        return Err(internal("Oversized rule reply."));
    }
    serde_json::from_slice(&reply).map_err(|_| internal("Invalid rule reply."))?
}

fn internal(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| internal(format!("Could not {what}: {e}."))
}

/// Entry point for the hidden `internal-supervisor` role (main process of the systemd service).
pub fn run_supervisor_role(args: &SupervisorRoleArgs) -> SandyardResult<RunOutcome> {
    run_with_steps(args, &mut |_| Ok(()))
}

/// [`run_supervisor_role`] with something to do after each step, for the tests.
#[doc(hidden)]
pub fn run_with_steps(args: &SupervisorRoleArgs, after: After) -> SandyardResult<RunOutcome> {
    let began = Instant::now();
    let bell = Bell::new().map_err(failed("prepare for the order to stop"))?;
    let spec = read_start_spec(&args.spec_path)?;
    if spec.run_id != args.run_id {
        return Err(internal("The start file belongs to another run."));
    }
    printed::set(spec.place.clone());
    let mut session = create_supervisor_io(&spec.socket_path, spec.mode, spec.has_tty)?;
    let base = spec.layout.staging_dir.as_ref();
    let base = base.unwrap_or(&spec.layout.yard_dir);
    // Nothing is done in the yard without its lock. It is held until this process ends.
    let lock = session.receive_yard_lock(&base.join(".lock"))?;
    let run_dir = spec.paths.runtime_dir.join(spec.run_id.as_str());
    let disk_backed = !spec.effective_rules.checksum_sha256.is_empty();
    let supervisor = Supervisor {
        time: own_time_limit(spec.effective_rules.rules.limits.runtime_limit_secs),
        began,
        bell,
        session,
        control: None,
        disk_backed,
        disk_stamps: [None, None, None],
        recent_disk_denies: HashMap::new(),
        run_dir,
        journal: Journal::default(),
        after,
        spec,
        lock,
        routes: RoutePlan::default(),
    };
    supervisor.run()
}

/// systemd ends the service when the time is over, and then no reason reaches the launcher. So
/// the supervisor ends the yard a little earlier.
fn own_time_limit(secs: u64) -> Duration {
    let limit = Duration::from_secs(secs);
    limit - (limit / 20).min(Duration::from_secs(15))
}

type FileStamp = Option<(u64, u64, i64, i64, u64)>;

fn file_stamp(path: &Path) -> FileStamp {
    let m = fs::symlink_metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
}

struct Supervisor<'a> {
    spec: SupervisorStartSpec,
    began: Instant,
    time: Duration,
    bell: Bell,
    session: TerminalSession,
    control: Option<ControlListener>,
    disk_backed: bool,
    disk_stamps: [FileStamp; 3],
    recent_disk_denies: HashMap<AllowedServer, (Instant, u64)>,
    /// In memory and only for this run: the profile, the blocked names and a copy of nono's
    /// record for its check.
    run_dir: PathBuf,
    journal: Journal,
    after: After<'a>,
    lock: YardLock,
    /// The routes of this run, made at step 4.
    routes: RoutePlan,
}

struct ActiveExec {
    relay: ExecRelay,
    shell: bool,
}

/// A yard whose starter reached `started` without a pre-exec refusal. Dropping it ends everything
/// in it.
struct Yard {
    wall: DoorwayProcess,
    filter: FilterHandle,
    /// The route process, in a run with routes. It ends with the yard.
    routes: Option<RouteHandle>,
    events: Events,
    record: NonoRecord,
    /// The folder of `record` once more, see [`nono_has_finished`].
    state: File,
    nono: CheckedFile,
    start: CommandStart,
    starter: StarterLink,
    execs: HashMap<u32, ActiveExec>,
    listeners: PublishedListeners,
    _disk: ReserveMonitor,
}

impl Supervisor<'_> {
    fn run(mut self) -> SandyardResult<RunOutcome> {
        let started = self.start();
        let outcome = match started {
            Ok(mut yard) => {
                let ended = self.keep(&mut yard).and_then(|()| self.watch(&mut yard));
                let ((reason, exit_code), problem) = match ended {
                    Ok(end) => (end, None),
                    Err(e) => {
                        let (reason, problem) = self.explain(e);
                        ((reason, None), problem)
                    }
                };
                RunOutcome::Finished(self.end(yard, reason, exit_code, problem))
            }
            Err(refusal) => {
                // Whatever had been started was dropped with the error. An order to stop reaches
                // the parts as well, and then one of them may have failed before it was seen here.
                wait_until_alone(&[]);
                let refusal = self.first_reason(refusal);
                // Without a log there is no last line. The log gets only the short word for the
                // cause, because the message can name folders of the owner.
                let detail = refusal.code.clone();
                let _ = self.journal.add(LogEvent::End {
                    time: Timestamp::now(),
                    reason: EndReason::StartRefused,
                    exit_code: None,
                    nono_audit: NonoAuditStatus::Unavailable { detail },
                });
                RunOutcome::Refused(refusal)
            }
        };
        let deleted = remove_dir_no_follow(&self.run_dir);
        let message = match outcome.clone() {
            RunOutcome::Finished(end) => SupervisorMessage::Ended { end },
            RunOutcome::Refused(refusal) => SupervisorMessage::Refused { refusal },
        };
        // Clear the run name in `.lock` before closing `RUN.ctl` so a concurrent `deny` or `allow`
        // that receives `SocketGone` immediately sees the run has already ended.
        let emptied = self.name_run("");
        let _ = (self.after)(Step::ClosingControl);
        self.control = None;
        self.session.close_listener();
        // The launcher may be gone. The cleanup deletes the folder once more, and an old name in
        // the lock file is expected after a crash.
        let _ = (self.session.send_message(&message), deleted, emptied);
        (self.after)(Step::Ended)?;
        Ok(outcome)
    }

    fn done(&mut self, step: Step) -> SandyardResult<()> {
        (self.after)(step)
    }

    /// The same before the command runs, when an order to stop is a refusal. The monitor looks at
    /// the disk four times a second, so every step ends with a look of its own. Otherwise the
    /// command could start below the reserve.
    ///
    /// A refusal after [`Step::Copy`] leaves a finished copy in a yard that already existed, and
    /// the next start uses it. Only a new yard is removed as a whole; an unfinished copy is
    /// removed either way.
    fn prepared(&mut self, step: Step) -> SandyardResult<()> {
        self.done(step)?;
        self.interrupted()?.map_or(Ok(()), Err)?;
        let (disk, reserve) = self.disk();
        check_disk_above_reserve(&disk, reserve)
    }

    fn disk(&self) -> (PathBuf, u64) {
        let reserve = self.spec.effective_rules.rules.disk_reserve_bytes;
        (self.spec.paths.yards_dir.clone(), reserve)
    }

    fn interrupted(&mut self) -> SandyardResult<Option<Refusal>> {
        let (code, reason, hint) = match self.bell.heard() {
            Some(EndReason::DiskReserveLow) => (
                "disk-reserve-low",
                "The disk had too little free space left",
                crate::reserve::MAKE_ROOM,
            ),
            Some(EndReason::DiskReserveUnknown) => (
                "disk-reserve-unknown",
                "The free space of the disk could not be read",
                "Look at this disk. `sandyard check` tries to read the same.",
            ),
            Some(_) => (
                "stopped",
                "The run was stopped",
                "Start it again when you are ready.",
            ),
            None if self.terminal_closed()? => (
                "terminal-closed",
                "The terminal was closed",
                "Start it again. With `--unattended` a run does not need its terminal.",
            ),
            None if self.began.elapsed() >= self.time => {
                ("time-limit", "The time of the run was over", MORE_TIME)
            }
            None => return Ok(None),
        };
        let reason = format!("{reason} before the command started.");
        let refusal = Refusal::with_code(RefusalKind::InternalError, code, reason);
        Ok(Some(refusal.with_hint(hint)))
    }

    /// The order to stop, if there was one. When the work itself found the same, it says more.
    fn first_reason(&mut self, refusal: Refusal) -> Refusal {
        let first = self.interrupted().ok().flatten();
        let first = first.filter(|first| first.code != refusal.code);
        first.unwrap_or(refusal)
    }

    /// An unattended run goes on without its launcher.
    fn terminal_closed(&self) -> SandyardResult<bool> {
        Ok(self.spec.mode == RunMode::Interactive && self.session.client_disconnected()?)
    }

    // -----------------------------------------------------------------------
    // The start
    // -----------------------------------------------------------------------

    /// Steps 3 to 7. It returns an error only before `started` is read or when the starter reports
    /// `refused` before `execve`, so on `Err` the command cannot have run (and dropping the parts
    /// ends everything in the yard). Any failure after `started` without `refused` returns `Ok`
    /// with [`CommandStart::FailedAfterStarted`] so [`Self::keep`] and [`Self::end`] keep the yard,
    /// check `nono`'s record, and end as `SupervisorError`. In a yard that already exists, a
    /// finished copy stays on `Err` and the next start uses it; only a new yard is removed as a
    /// whole.
    fn start(&mut self) -> SandyardResult<Yard> {
        let rules = &self.spec.effective_rules.rules;
        verify_membership(
            &self.spec.run_id,
            &rules.limits,
            &crate::budget::limits(rules)?,
        )?;
        // Bind `RUN.ctl` and publish `run_id` into `.lock` before re-reading the rules on disk, so
        // any `sandyard deny` that writes the rules file first and then notifies running yards
        // either lands in the rules file read here or reaches `RUN.ctl`.
        self.control = Some(ControlListener::bind(&self.spec.paths, &self.spec.run_id)?);
        self.name_run(self.spec.run_id.as_str())?;
        self.refresh_network_rules()?;
        // There is no log yet that could say why the disk refuses the start.
        self.done(Step::Lock)?;
        self.interrupted()?.map_or(Ok(()), Err)?;

        self.journal.file = Some(open_run_log(&self.spec.paths, &self.spec.run_id)?);
        self.journal.servers = self.spec.effective_rules.rules.allowed_servers.clone();
        self.journal.add(start_event(&self.spec))?;
        let disk = self.watch_disk()?;
        let watch = self.start_watch()?;
        let files = self.session.child_stdio()?;
        // A line in the middle would break the screen of an interactive run. Its launcher shows
        // the same at the end.
        let errors = match self.spec.mode {
            RunMode::Unattended => Some(never_waiting(&files.2)?),
            RunMode::Interactive => None,
        };
        let shown = File::from(files.2.try_clone().map_err(error)?);
        // The owner reads this before anything of the command, and also when a later step fails. If
        // nobody listens, the run goes on all the same. The session takes all of it, so this does not
        // wait for the launcher.
        let mut tell = |news: &str| {
            let _ = (&shown).write_all(format!("sandyard: {news}\n").as_bytes());
        };
        let (copy_result, nono_result, pixi_result) = thread::scope(|scope| {
            let nono_check = scope.spawn(locate_and_verify_nono);
            let pixi_check = scope.spawn(crate::conda::locate_and_verify_pixi);
            let copy = during_start(Some(watch), || {
                prepare_copy(&self.spec, &self.run_dir, self.after, &mut tell)
            });
            let nono = nono_check
                .join()
                .unwrap_or_else(|_| Err(internal("nono check stopped unexpectedly.")));
            let pixi = pixi_check
                .join()
                .unwrap_or_else(|_| Err(internal("pixi check stopped unexpectedly.")));
            (copy, nono, pixi)
        });
        drop(shown);
        copy_result?;
        self.prepared(Step::Copy)?;

        let nono = nono_result?;
        let pixi = pixi_result?;
        self.handle_pending_control(None)?;
        self.sync_denied_from_disk(None, false)?;
        let plan = self.plan(&nono, &pixi)?;
        self.prepared(Step::Folders)?;

        let mut link = StartLink::for_plan(&plan)?;
        let (filters_end, helpers_end) = create_handoff_socketpair()?;
        // Both must start in this thread, which lives as long as the run: the kernel ends them
        // with the thread that has started them.
        let mut wall = spawn_doorway_wall(plan, helpers_end, link.take_yard_output()?)?;
        self.prepared(Step::Helper)?;
        self.handle_pending_control(None)?;
        self.sync_denied_from_disk(None, false)?;
        let (events, writer) = io::pipe().map_err(failed("make a pipe"))?;
        // The route process starts first, in this thread as well, so that the filter never has a
        // route without somebody behind it. Both write their events into the same pipe.
        let (routes, filter_routes) = self.start_routes(&writer)?;
        let spec = self.filter_spec(wall.pid());
        let mut filter =
            spawn_filter_with_routes(&spec, filter_routes, filters_end, writer.into())?;
        if let Err(refusal) = filter.wait_ready() {
            // The other one may know more, for example that Ubuntu's rule is missing.
            drop(filter);
            return Err(match link.wait_until_checked(START_TIME) {
                Err(other) => Refusal {
                    message: format!("{}\n{}", refusal.message, other.message),
                    ..refusal
                },
                Ok(()) => refusal,
            });
        }
        if self.has_disk_rules() {
            filter.watch_rules(
                &self.spec.paths,
                self.spec.layout.staging_dir.clone(),
                self.spec.layout.yard_dir.clone(),
                self.spec.preset.as_ref().map(|p| p.kind),
                self.limit_overrides(),
            )?;
        }
        self.prepared(Step::Filter)?;

        // `wall` holds every `CheckedDir` and `CheckedFile` descriptor of `plan` open until after
        // `wait_until_checked` returns, pinning each kernel inode so no `(dev, ino)` can be freed
        // and reused before `internal-starter` finishes comparing the mounted places. Do not move
        // `release_mount_plan` above `wait_until_checked`.
        link.wait_until_checked(START_TIME)?;
        wall.release_mount_plan();
        self.prepared(Step::Checked)?;
        let state = File::from(link.open_record_folder(wall.pid())?);
        let record = NonoRecord::new(state.try_clone().map_err(error)?.into());
        self.prepared(Step::Record)?;

        // Nothing else would notice this before the command runs. The starter outlives bubblewrap
        // only for a moment, but that is enough to start the command.
        if filter.try_wait()?.is_some() {
            return Err(internal("The filter ended before the command started."));
        }
        if !nono_runs(wall.pid()) {
            let reason = "Bubblewrap or nono ended before the command started.";
            return Err(internal(reason));
        }
        let mut events = Events::new(events);
        self.handle_pending_control(Some((&mut filter, &mut events)))?;
        self.sync_denied_from_disk(Some(&mut filter), false)?;
        let (start, starter) = link.start_command_framed(files, start_command_time())?;
        self.journal.errors = errors;
        Ok(Yard {
            wall,
            filter,
            routes,
            events,
            record,
            state,
            nono,
            start,
            starter,
            execs: HashMap::new(),
            listeners: PublishedListeners::default(),
            _disk: disk,
        })
    }

    /// Writes the name of this run into the lock file of the yard, where `sandyard stop` finds
    /// it, or nothing at the end.
    fn name_run(&self, name: &str) -> SandyardResult<()> {
        let mut file = File::options();
        file.write(true).truncate(true);
        file.open(pinned(&self.lock.as_fd()))
            .and_then(|mut file| file.write_all(name.as_bytes()))
            .map_err(failed("write down the run"))
    }

    fn watch_disk(&self) -> SandyardResult<ReserveMonitor> {
        let (disk, reserve) = self.disk();
        check_disk_above_reserve(&disk, reserve)?;
        let ring = self.bell.ring.try_clone().map_err(failed("copy a pipe"))?;
        let tell = Box::new(move |trouble: &Refusal| {
            let _ = (&ring).write(&[disk_letter(trouble)]);
        });
        start_disk_monitor(&disk, reserve, tell)
    }

    // Only the supervisor thread doing startup work observes these descriptors.
    // Leave the letter in the pipe so interrupted() reports the original reason.
    fn interruptible<T>(&self, work: impl FnOnce() -> SandyardResult<T>) -> SandyardResult<T> {
        during_start(Some(self.start_watch()?), work)
    }

    fn start_watch(&self) -> SandyardResult<StartWatch> {
        let bell = self.bell.hear.as_fd().try_clone_to_owned().map_err(error)?;
        let terminal = (self.spec.mode == RunMode::Interactive)
            .then(|| self.session.poll_fd().try_clone_to_owned())
            .transpose()
            .map_err(error)?;
        Ok(StartWatch {
            bell,
            terminal,
            deadline: self.began + self.time,
            disk: Some(self.disk()),
        })
    }

    /// Opens and checks every folder, and puts the outer wall, nono, the starter and the command
    /// together. From here on only the open folders count, whatever happens to the paths.
    fn plan(&mut self, nono: &CheckedFile, pixi: &CheckedFile) -> SandyardResult<MountPlan> {
        let SupervisorStartSpec {
            layout,
            effective_rules,
            preset,
            paths,
            project,
            read_only,
            env,
            ..
        } = &self.spec;
        // The launcher has checked these, and the start file could have been edited since.
        check_variables(env)?;
        let (rules, preset) = (&effective_rules.rules, preset.as_ref());
        let home = open_dir(&layout.yard_home)?;
        let copy = open_dir(&layout.copy_dir)?;
        check_no_github_logins(&home, &copy)?;
        // Step 4 also checks the rule of a yard with pushing, outside of the yard (F76),
        // and runs the preset start-check hook (for example F94).
        let routes = plan_routes_for_preset(
            paths,
            &self.spec.project.project_id,
            &layout.yard_id,
            rules,
            preset.map(|p| p.kind),
        )?;
        if let Some(preset) = preset {
            let signed_in = crate::presets::has_sign_in(preset, &layout.yard_home)?;
            crate::presets::check_preset_start(&crate::presets::PresetStartCheck {
                paths,
                preset,
                yard_id: &layout.yard_id,
                yard_home: &layout.yard_home,
                has_sign_in: signed_in,
                routes: &routes,
            })?;
        }
        self.interruptible(|| routes.check_pushing(paths, check_in_child))?;
        self.interruptible(|| empty_tmp(&home))?;
        let protected = protected_paths_for_run(preset)?;
        let git = routes.pushing.as_deref();
        let protected_mounts = prepare_placeholders_with_git_route(&copy, &home, &protected, git)?;
        if let (Some(preset), Some(key), Some(placeholder)) =
            (preset, routes.preset_key(), routes.preset_key_placeholder())
        {
            if preset.kind == crate::types::PresetKind::Omp {
                crate::presets::omp::route(&protected_mounts, key, placeholder)?;
            }
            crate::presets::prepare_key_route_home(preset.kind, &home, key, placeholder)?;
        }
        let (tool_dirs, shown_dirs) = if rules.tool_dirs.is_empty() && read_only.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let owner = Owner::from_env(paths)?;
            // Each folder of `--read-only` is opened here once, and the yard gets that handle.
            let open = |folder: &PathBuf| owner.open_read_only(folder, project);
            (
                validate_tool_dirs(&rules.tool_dirs, &owner)?,
                read_only.iter().map(open).collect::<SandyardResult<_>>()?,
            )
        };

        ensure_private_dir(&self.run_dir)?;
        // The run's plan: its variables, with those of its routes, are the only ones that nono
        // lets through and that the starter accepts.
        let names = plan_env_names_with(preset, false, &routes.variables, env)?;
        // nono's list is open only in a yard started with `--live`. The file is checked again
        // after it is written. It has the route names, and never a server that only a key route
        // may reach.
        let check = NameCheck::of_run(self.spec.live);
        let mut listed = effective_rules.clone();
        listed.rules.allowed_servers = routes.without_bound(&rules.allowed_servers);
        let profile = self.run_dir.join(PROFILE);
        let shown_places = read_only_places(read_only);
        let route_names = routes.names();
        write_profile_with_routes(
            &profile,
            &listed,
            &names,
            check,
            &route_names,
            &shown_places,
        )?;
        // The yard shows the folder and not the file, because the file is replaced again and
        // again. The starter has its place in the same folder, which needs a name for it.
        let shown = self.run_dir.join(SHOWN);
        ensure_private_dir(&shown)?;
        let inside = [STARTER[0], INSIDE_BLOCKED_HINT_FILE].map(Path::new);
        let [starter, blocked] = inside.map(|p| shown.join(p.file_name().unwrap_or_default()));
        File::create_new(starter).map_err(failed("prepare the folder of the starter"))?;
        self.journal.moment = Moment::of_run(self.spec.live);
        write_agent_blocked_file_at(&blocked, &[], self.journal.moment)?;
        self.journal.blocked = blocked;
        let run_file = |name: &str| open_checked_file(&self.run_dir, name.as_ref(), true);
        let mut run_files = vec![
            VerifiedMount {
                source: CheckedHandle::Dir(open_dir(&shown)?),
                target: FOR_THE_COMMAND.into(),
                access: MountAccess::ReadOnly,
            },
            at_place(run_file(PROFILE)?, INSIDE_PROFILE),
            at_place(own_program()?, STARTER[0]),
        ];
        let place = place_in_yard(nono);
        if place != PROGRAM[0] {
            let file = nono.as_fd().try_clone_to_owned().map_err(error)?;
            run_files.push(at_place(checked(file.into(), nono.path())?, place));
        }
        let pixi_file = pixi.as_fd().try_clone_to_owned().map_err(error)?;
        run_files.push(at_place(
            checked(pixi_file.into(), pixi.path())?,
            crate::conda::INSIDE_PIXI_PATH,
        ));

        let mut agent_command = self.spec.command.clone();
        if let (Some(preset), Some(key), Some(placeholder)) =
            (preset, routes.preset_key(), routes.preset_key_placeholder())
        {
            crate::presets::pin_key_route_command(
                preset.kind,
                &mut agent_command,
                key,
                placeholder,
            )?;
        }
        if preset.is_some_and(|p| p.kind == crate::types::PresetKind::Omp) {
            // Bun and OMP load dotenv files from the launch directory before
            // --cwd selects the project. The root of the wall is read-only.
            agent_command.splice(0..0, ["/usr/bin/env", "-C", "/"].map(str::to_owned));
        }
        let mut command: Vec<OsString> = STARTER.map(Into::into).into();
        for name in names {
            command.extend(["--expected-env".into(), name.into()]);
        }
        command.push("--".into());
        command.extend(agent_command.into_iter().map(Into::into));
        let mut inner_command = vec![place.into()];
        inner_command.extend(build_nono_args(INSIDE_PROFILE.as_ref(), false, &command));
        let inputs = WallInputs {
            root: open_root_dir(&programs_dir()?.join("root"))?,
            yard_home: home,
            copy_dir: copy,
            ca_bundle: detect_ca_bundle()?,
            run_files,
            tool_dirs,
            protected_mounts,
            protected,
            paths: paths.clone(),
            tmpfs_size_bytes: rules.limits.tmpfs_size_bytes,
            env: build_plan_env_with(
                INSIDE_CA_BUNDLE.as_ref(),
                preset,
                false,
                &routes.variables,
                env,
            )?,
            inner_command,
        };
        build_mount_plan_showing(inputs, shown_dirs).inspect(|_| {
            // A blocked server is hinted as listed only when the yard may reach it directly.
            self.journal.servers = routes.without_bound(&self.journal.servers);
            self.routes = routes;
        })
    }

    /// Starts the route process of a run with routes, and gives the filter its end of the link.
    /// A run without routes has neither, and the filter refuses every route name.
    fn start_routes(
        &self,
        events: &io::PipeWriter,
    ) -> SandyardResult<(Option<RouteHandle>, FilterRoutes)> {
        let mut filter_routes = FilterRoutes {
            names: self.routes.names(),
            bound_servers: self.routes.bound_servers.clone(),
            link: None,
        };
        if self.routes.routes.is_empty() {
            return Ok((None, filter_routes));
        }
        let (filters_end, routes_end) = route_link()?;
        let spec = RouteSpec {
            run_id: self.spec.run_id.clone(),
            routes: self.routes.routes.clone(),
        };
        let writer = events.try_clone().map_err(failed("copy a pipe"))?;
        let program = Path::new("/proc/self/exe");
        let handle = spawn_route_process(program, &spec, routes_end, writer.into())?;
        filter_routes.link = Some(filters_end);
        Ok((Some(handle), filter_routes))
    }

    fn filter_spec(&self, helper_pid: u32) -> FilterSpec {
        let rules = &self.spec.effective_rules.rules;
        FilterSpec {
            run_id: self.spec.run_id.clone(),
            helper_pid,
            allowed_servers: self.routes.without_bound(&rules.allowed_servers),
            extra_own_addresses: rules.own_addresses.clone(),
            request_timeout_ms: REQUEST_MS,
            dns_timeout_ms: LOOKUP_MS,
        }
    }

    /// Step 8. A new yard is kept whenever the command may have run ([`CommandStart::Running`] or
    /// [`CommandStart::FailedAfterStarted`]), before any control or rules sync can fail; only
    /// [`CommandStart::NotStarted`] leaves its temporary name for cleanup to delete. Only
    /// [`CommandStart::Running`] shows the yard as ready.
    fn keep(&mut self, yard: &mut Yard) -> SandyardResult<()> {
        self.done(Step::Started)?;
        match &yard.start {
            CommandStart::Running => {
                self.spec.layout = finalize_staging_yard(&self.spec.layout)?;
                self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                self.done(Step::Kept)?;
                self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                let _ = self.session.enable_requests();
                // If the launcher is gone, the loop finds out.
                let _ = self.session.send_message(&SupervisorMessage::Ready);
            }
            CommandStart::FailedAfterStarted(error) => {
                self.spec.layout = finalize_staging_yard(&self.spec.layout)?;
                self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                let mut wall_pfd = [watch(Some(&yard.wall.poll_fd()), libc::POLLIN)];
                let _ = wait(&mut wall_pfd, Some(STARTER_WALL_GRACE), None);
                return Err(error.clone());
            }
            CommandStart::NotStarted { .. } => {
                self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The running yard
    // -----------------------------------------------------------------------

    fn active_rules_file(&self) -> PathBuf {
        if let Some(stage) = &self.spec.layout.staging_dir
            && stage.symlink_metadata().is_ok()
        {
            return stage.join("rules.toml");
        }
        self.spec.layout.yard_dir.join("rules.toml")
    }

    fn current_disk_stamps(&self) -> [FileStamp; 3] {
        let stage_rules = self
            .spec
            .layout
            .staging_dir
            .as_ref()
            .and_then(|d| file_stamp(&d.join("rules.toml")));
        [
            file_stamp(&self.spec.paths.config_file),
            stage_rules,
            file_stamp(&self.spec.layout.yard_dir.join("rules.toml")),
        ]
    }

    fn has_disk_rules(&self) -> bool {
        let rules_file = self.active_rules_file();
        self.disk_backed
            || self.spec.paths.config_file.symlink_metadata().is_ok()
            || rules_file.symlink_metadata().is_ok()
    }

    fn limit_overrides(&self) -> RunOverrides {
        let limits = &self.spec.effective_rules.rules.limits;
        RunOverrides {
            memory_bytes: Some(limits.memory_bytes),
            max_processes: Some(limits.max_processes),
            cpu_quota_percent: Some(limits.cpu_quota_percent),
            runtime_limit_secs: Some(limits.runtime_limit_secs),
        }
    }

    fn load_disk_rules(&self) -> SandyardResult<Option<crate::types::EffectiveRules>> {
        self.load_disk_rules_with(self.spec.preset.as_ref())
    }

    /// The rules in the files alone, without the servers that a preset adds at each start.
    fn load_written_rules(&self) -> SandyardResult<Option<crate::types::EffectiveRules>> {
        self.load_disk_rules_with(None)
    }

    fn load_disk_rules_with(
        &self,
        preset: Option<&crate::types::PresetSpec>,
    ) -> SandyardResult<Option<crate::types::EffectiveRules>> {
        if !self.has_disk_rules() {
            return Ok(None);
        }
        let rules_file = self.active_rules_file();
        let overrides = self.limit_overrides();
        load_effective_rules(&self.spec.paths, Some(&rules_file), preset, &overrides).map(Some)
    }

    /// Reloads `allowed_servers` and `own_addresses` from disk after `RUN.ctl` is bound, keeping
    /// the cgroup limits already set on this service.
    fn refresh_network_rules(&mut self) -> SandyardResult<()> {
        let stamps = self.current_disk_stamps();
        let Some(refreshed) = self.load_disk_rules()? else {
            self.disk_stamps = stamps;
            return Ok(());
        };
        self.disk_stamps = stamps;
        self.spec.effective_rules.rules.allowed_servers = refreshed.rules.allowed_servers;
        self.spec.effective_rules.rules.own_addresses = refreshed.rules.own_addresses;
        self.spec.effective_rules.checksum_sha256 =
            checksum_effective_rules(&self.spec.effective_rules.rules)?;
        Ok(())
    }

    /// Re-reads the rules files on disk when their stamps changed and removes any server that was
    /// denied while a starting, slow, or paused supervisor missed `RUN.ctl`.
    fn sync_denied_from_disk(
        &mut self,
        mut filter: Option<&mut FilterHandle>,
        running: bool,
    ) -> SandyardResult<()> {
        let stamps = self.current_disk_stamps();
        if stamps == self.disk_stamps {
            return Ok(());
        }
        let refreshed = match self.load_disk_rules() {
            Ok(Some(r)) => r,
            Ok(None) => {
                self.disk_stamps = stamps;
                return Ok(());
            }
            Err(_) if running => {
                self.disk_stamps = stamps;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        self.disk_stamps = stamps;
        let removed: Vec<AllowedServer> = self
            .spec
            .effective_rules
            .rules
            .allowed_servers
            .iter()
            .filter(|s| !refreshed.rules.allowed_servers.contains(s))
            .cloned()
            .collect();
        if removed.is_empty() {
            return Ok(());
        }
        self.spec
            .effective_rules
            .rules
            .allowed_servers
            .retain(|s| refreshed.rules.allowed_servers.contains(s));
        self.spec.effective_rules.checksum_sha256 =
            checksum_effective_rules(&self.spec.effective_rules.rules)?;
        for server in removed {
            let cut = match filter.as_deref_mut() {
                Some(f) => f.deny_server(&server)?,
                None => 0,
            };
            self.recent_disk_denies
                .insert(server.clone(), (Instant::now(), cut));
            self.journal.servers.retain(|s| s != &server);
            if self.journal.file.is_some() {
                self.journal.add(LogEvent::ServerDenied {
                    time: Timestamp::now(),
                    host: server.host,
                    port: server.port,
                    cut,
                })?;
            }
        }
        Ok(())
    }

    fn handle_pending_control(
        &mut self,
        mut live: Option<(&mut FilterHandle, &mut Events)>,
    ) -> SandyardResult<()> {
        loop {
            let accepted = match &mut self.control {
                Some(control) => control.try_accept()?,
                None => None,
            };
            let Some((client, request)) = accepted else {
                return Ok(());
            };
            match request {
                ControlRequest::Allow { server } => {
                    let reply = match self.allow_live(&server, live.as_mut().map(|(f, _)| &mut **f))
                    {
                        Ok(()) => ControlResponse::Ok { cut: 0 },
                        Err(refusal) if refusal.code == ALLOW_FAILED => {
                            client.reply(&ControlResponse::Refused {
                                refusal: refusal.clone(),
                            });
                            return Err(refusal);
                        }
                        Err(refusal) => ControlResponse::Refused { refusal },
                    };
                    client.reply(&reply);
                }
                ControlRequest::Deny { server } => {
                    let server = match validate_server_target(&server.to_string()) {
                        Ok(s) => s,
                        Err(refusal) => {
                            client.reply(&ControlResponse::Refused { refusal });
                            continue;
                        }
                    };
                    let was_allowed = self
                        .spec
                        .effective_rules
                        .rules
                        .allowed_servers
                        .contains(&server);
                    let disk_cut = self
                        .recent_disk_denies
                        .remove(&server)
                        .filter(|(at, _)| at.elapsed() <= Duration::from_secs(3))
                        .map_or(0, |(_, cut)| cut);
                    let live_cut = if let Some((filter, _)) = live.as_mut() {
                        let cut = filter.deny_server(&server)?;
                        self.spec
                            .effective_rules
                            .rules
                            .allowed_servers
                            .retain(|s| s != &server);
                        cut
                    } else {
                        self.spec
                            .effective_rules
                            .rules
                            .allowed_servers
                            .retain(|s| s != &server);
                        self.spec.effective_rules.checksum_sha256 =
                            checksum_effective_rules(&self.spec.effective_rules.rules)?;
                        0
                    };
                    let cut = disk_cut + live_cut;
                    self.journal.servers.retain(|s| s != &server);
                    let logged = if was_allowed && self.journal.file.is_some() {
                        self.journal.add(LogEvent::ServerDenied {
                            time: Timestamp::now(),
                            host: server.host,
                            port: server.port,
                            cut,
                        })
                    } else {
                        Ok(())
                    };
                    client.reply(&ControlResponse::Ok { cut });
                    logged?;
                    if let Some((filter, events)) = live.as_mut() {
                        // Sync any other disk-denied servers before draining filter events so a
                        // post-deny `not-on-list` block is never written ahead of `ServerDenied`.
                        self.sync_denied_from_disk(Some(*filter), true)?;
                        events.read_if_ready(&mut self.journal)?;
                    }
                }
            }
        }
    }

    /// `allow` from the owner over `RUN.ctl`. Only a run started with `--live` opens a name while
    /// it runs, and only one that the rules on disk hold for this yard: `allow` writes them
    /// first. nono's list of this run is open, so the filter's list is the only one to change.
    /// An ordinary run answers that the name works from its next start, and changes nothing.
    fn allow_live(
        &mut self,
        server: &AllowedServer,
        filter: Option<&mut FilterHandle>,
    ) -> SandyardResult<()> {
        // A route name is never on a list, also not live.
        let server = validate_listed_server(&server.to_string())?;
        if !self.spec.live {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                NOT_LIVE,
                "This yard was not started with `--live`, so `allow` takes effect from the next start.",
            ));
        }
        // Only a name in the rules files opens. The servers of a preset do not count here: the
        // owner may have taken one away with `deny` while this yard runs, and it must stay away
        // until the next start, whatever else is allowed. A file that cannot be read leaves the
        // name closed and the yard running, and `allow` says why.
        let on_disk = match self.load_written_rules()? {
            Some(rules) => rules.rules.allowed_servers.contains(&server),
            None => false,
        };
        if !on_disk {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                NOT_ON_THIS_LIST,
                format!("{server} is not on the list of this yard, so it stays closed here."),
            ));
        }
        // From here on, an error leaves the filter, the list or the log in an unknown state, so
        // the run ends.
        let ends_the_run = |e: Refusal| Refusal {
            code: ALLOW_FAILED.to_owned(),
            ..e
        };
        if let Some(filter) = filter {
            filter.allow_server(&server).map_err(ends_the_run)?;
        }
        let rules = &mut self.spec.effective_rules;
        let is_new = !rules.rules.allowed_servers.contains(&server);
        if is_new {
            rules.rules.allowed_servers.push(server.clone());
            rules.checksum_sha256 = checksum_effective_rules(&rules.rules).map_err(ends_the_run)?;
        }
        self.journal.opened(&server).map_err(ends_the_run)?;
        if is_new && self.journal.file.is_some() {
            let event = LogEvent::ServerAllowed {
                time: Timestamp::now(),
                host: server.host,
                port: server.port,
            };
            self.journal.add(event).map_err(ends_the_run)?;
        }
        Ok(())
    }

    /// Waits for the first cause of an end. Nothing in here takes long: a flood of names fills
    /// nono's record within a few seconds, and every error in the record ends the yard.
    fn watch(&mut self, yard: &mut Yard) -> SandyardResult<(EndReason, Option<i32>)> {
        self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
        self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
        let mut next = Instant::now();
        loop {
            let interactive = self.spec.mode == RunMode::Interactive;
            let control_fd = self.control.as_ref().map(ControlListener::poll_fd);
            let extra = self
                .control
                .as_ref()
                .map_or(0, ControlListener::pending_len);
            let mut files = Vec::with_capacity(8 + extra + yard.execs.len() * 4);
            files.extend([
                watch(Some(&self.bell.hear), libc::POLLIN),
                watch(Some(&yard.wall.poll_fd()), libc::POLLIN),
                watch(Some(&yard.filter.poll_fd()), libc::POLLIN),
                // It stays readable, so an unattended run must not look at it.
                watch(
                    interactive.then(|| self.session.poll_fd()).as_ref(),
                    libc::POLLIN,
                ),
                watch(yard.events.pipe.as_ref(), libc::POLLIN),
                watch(control_fd.as_ref(), libc::POLLIN),
                watch(Some(&self.session.request_poll_fd()), libc::POLLIN),
            ]);
            let control_pending_start = files.len();
            if let Some(control) = &self.control {
                for fd in control.pending_fds() {
                    files.push(watch(Some(&fd), libc::POLLIN));
                }
            }
            let control_pending_end = files.len();
            let (listeners_start, listeners_end) =
                yard.listeners.push_poll_fds(&mut files, &yard.starter);
            let (starter_start, starter_watched) = yard.starter.push_poll_fds(&mut files);
            let starter_end = files.len();
            let mut exec_slices = Vec::with_capacity(yard.execs.len());
            for (&ch, exec) in &yard.execs {
                exec_slices.push((ch, exec.relay.push_poll_fds(&mut files)));
            }

            let mut left = next.saturating_duration_since(Instant::now());
            if let Some(pending_wait) = self
                .control
                .as_ref()
                .and_then(ControlListener::next_timeout)
            {
                left = left.min(pending_wait);
            }
            if let Some(starter_wait) = yard.starter.next_timeout() {
                left = left.min(starter_wait);
            }
            for exec in yard.execs.values() {
                if let Some(exec_wait) = exec.relay.next_timeout() {
                    left = left.min(exec_wait);
                }
            }

            wait(&mut files, Some(left), None)?;
            let events = files[4].revents != 0;
            let pending_expired = self
                .control
                .as_ref()
                .and_then(ControlListener::next_timeout)
                .is_some_and(|d| d.is_zero());
            let control_ready = files[5].revents != 0
                || files[control_pending_start..control_pending_end]
                    .iter()
                    .any(|f| f.revents != 0)
                || pending_expired;

            // Until `cause` has looked.
            self.journal.hold();
            self.note_sessions()?;

            if let Ok(starter_events) = yard
                .starter
                .drive(&starter_watched, &files[starter_start..starter_end])
            {
                self.handle_starter_events(yard, starter_events)?;
            }

            if let Some(cause) = self.cause(yard)? {
                return Ok(cause);
            }

            for (ch, slice_start) in exec_slices {
                let done = yard
                    .execs
                    .get_mut(&ch)
                    .is_some_and(|e| e.relay.drive(&files[slice_start..slice_start + 4]));
                if done {
                    yard.execs.remove(&ch);
                }
            }

            yard.listeners
                .drive(&files[listeners_start..listeners_end], &mut yard.starter);

            while let Some(req) = self.session.try_recv_request() {
                self.handle_run_request(yard, req)?;
            }

            if control_ready {
                self.handle_pending_control(Some((&mut yard.filter, &mut yard.events)))?;
            }
            if events || Instant::now() >= next {
                // Sync disk rules before reading filter events so a `not-on-list` block produced
                // by the filter's disk watcher is never logged ahead of `ServerDenied`.
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
            }
            if events {
                yard.events.read_if_ready(&mut self.journal)?;
            }
            if Instant::now() >= next {
                if self.session.has_let_go()? {
                    self.journal.note_dropped(OUTPUT_DROPPED)?;
                }
                self.journal.tell_waiting()?;
                self.journal.add_all(yard.record.drain()?)?;
                next = Instant::now() + RECORD_TIME;
            }
        }
    }

    fn note_sessions(&mut self) -> SandyardResult<()> {
        let time = Timestamp::now;
        for event in self.session.drain_session_events() {
            self.journal.add(match event {
                SessionEvent::Attached => LogEvent::Attached { time: time() },
                SessionEvent::Detached => LogEvent::Detached { time: time() },
            })?;
        }
        Ok(())
    }

    /// Answers the requests that came in before the door was closed, when the yard has ended.
    fn turn_away(&mut self) {
        while let Some(request) = self.session.try_recv_request() {
            let refusal = Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
            write_refusal_best_effort(&request.stream.into(), refusal);
        }
    }

    fn handle_starter_events(
        &mut self,
        yard: &mut Yard,
        events: Vec<StarterEvent>,
    ) -> SandyardResult<()> {
        for event in events {
            match event {
                StarterEvent::Opened { channel } => {
                    if let Some(exec) = yard.execs.get_mut(&channel) {
                        exec.relay.mark_opened();
                    }
                }
                StarterEvent::OpenFailed { channel, errno } => {
                    if let Some(exec) = yard.execs.get_mut(&channel) {
                        exec.relay.mark_open_failed(errno);
                    }
                }
                StarterEvent::ExecExited { channel, code } => {
                    let shell = if let Some(exec) = yard.execs.get_mut(&channel) {
                        exec.relay.mark_exited(code);
                        exec.shell
                    } else {
                        false
                    };
                    self.journal.add(LogEvent::Exec {
                        time: Timestamp::now(),
                        shell,
                        exit_code: Some(code),
                    })?;
                }
                StarterEvent::AgentExited { .. } => (),
            }
        }
        Ok(())
    }

    fn handle_run_request(
        &mut self,
        yard: &mut Yard,
        accepted: AcceptedRunRequest,
    ) -> SandyardResult<()> {
        let AcceptedRunRequest { stream, request } = accepted;
        if !yard.starter.is_usable() {
            let refusal = Refusal::new(RefusalKind::YardStopped, "The yard is no longer running.");
            write_refusal_best_effort(&stream.into(), refusal);
            return Ok(());
        }
        match request {
            RunSocketRequest::OpenExec {
                command,
                has_tty,
                size,
                shell,
            } => {
                let words: Vec<OsString> = command.into_iter().map(OsString::from).collect();
                let Ok((mut relay, child_stdio)) = ExecRelay::new(stream, has_tty, &size) else {
                    return Ok(());
                };
                match yard.starter.open_exec(&words, child_stdio) {
                    Ok(channel) => {
                        yard.execs.insert(channel, ActiveExec { relay, shell });
                    }
                    Err(_) => {
                        relay.mark_open_failed(libc::EIO);
                        let _ = relay.drive(&[]);
                    }
                }
            }
            RunSocketRequest::OpenPort { port } => {
                let fd: OwnedFd = stream.into();
                let hook = Box::new(move |stream_fd: &OwnedFd, res: Result<(), i32>| match res {
                    Ok(()) => write_port_opened(stream_fd),
                    Err(errno) => {
                        let refusal = Refusal::with_code(
                            RefusalKind::InternalError,
                            format!("errno-{errno}"),
                            format!(
                                "Could not connect to 127.0.0.1:{port} in the yard: {}.",
                                io::Error::from_raw_os_error(errno)
                            ),
                        );
                        write_refusal_best_effort(stream_fd, refusal);
                        Ok(())
                    }
                });
                let _ = yard.starter.open_port_with_hook(port, fd, Some(hook));
            }
            RunSocketRequest::Publish { spec } => {
                let fd: OwnedFd = stream.into();
                match yard.listeners.publish(spec) {
                    Ok((published, event)) => {
                        if let Err(log_err) = self.journal.add(event) {
                            let undo = PublishSpec {
                                host_port: Some(published.host_port),
                                yard_port: published.yard_port,
                            };
                            let _ = yard.listeners.unpublish(undo, &mut yard.starter);
                            write_refusal_best_effort(&fd, log_err.clone());
                            return Err(log_err);
                        }
                        crate::publish::reply_published(&fd, published);
                    }
                    Err(refusal) => write_refusal_best_effort(&fd, refusal),
                }
            }
            RunSocketRequest::Unpublish { spec } => {
                let fd: OwnedFd = stream.into();
                match yard.listeners.unpublish(spec, &mut yard.starter) {
                    Ok((removed, events)) => {
                        for event in events {
                            if let Err(log_err) = self.journal.add(event) {
                                write_refusal_best_effort(&fd, log_err.clone());
                                return Err(log_err);
                            }
                        }
                        crate::publish::reply_unpublished(&fd, &removed);
                    }
                    Err(refusal) => write_refusal_best_effort(&fd, refusal),
                }
            }
        }
        Ok(())
    }

    /// What ended the yard, if anything did.
    ///
    /// One end brings others with it: without its filter a download fails and the command ends,
    /// and systemd sends its order to stop to all processes, but to this one first. So this looks
    /// at the possible effects first and at their causes last. Whatever caused an end that is seen
    /// here is then seen too, and the cause wins.
    ///
    /// The log can wait for the disk, and a yard that must end is stopped first. So the events of this
    /// look are written only when there is no cause, and otherwise by [`Self::end`].
    fn cause(&mut self, yard: &mut Yard) -> SandyardResult<Option<(EndReason, Option<i32>)>> {
        self.journal.hold();
        let cause = self.look_for_cause(yard)?;
        if cause.is_none() {
            self.journal.release()?;
        }
        Ok(cause)
    }

    fn look_for_cause(
        &mut self,
        yard: &mut Yard,
    ) -> SandyardResult<Option<(EndReason, Option<i32>)>> {
        // The starter sends the exit code of the command before it ends, and the wall ends only
        // after the starter. So when the wall has ended here, a code that was sent is already in
        // the link, and the look at the link must come second. The other way around, both could
        // happen between the two looks, and a command that ended well would count as a starter
        // that died. A starter that could not send the code within `EXIT_FLUSH_TIME` ends without
        // it, and then the end is still reported as a failure.
        self.done(Step::AskWall)?;
        let mut wall = yard.wall.try_wait()?;
        self.done(Step::WallAsked)?;
        if let Ok(events) = yard.starter.poll_incoming() {
            self.handle_starter_events(yard, events)?;
        }
        let mut filter = yard.filter.try_wait()?;
        let mut terminal_closed = self.terminal_closed()?;
        let mut ordered = self.bell.heard();

        if ordered.is_none()
            && filter.is_none()
            && !terminal_closed
            && wall.is_none()
            && yard.starter.broken_reason().is_some()
        {
            let mut wall_pfd = [watch(Some(&yard.wall.poll_fd()), libc::POLLIN)];
            let _ = wait(&mut wall_pfd, Some(STARTER_WALL_GRACE), None);
            wall = yard.wall.try_wait()?;
            filter = yard.filter.try_wait()?;
            terminal_closed = self.terminal_closed()?;
            ordered = self.bell.heard();
        }

        Ok(Some(if let Some(reason) = ordered {
            (reason, None)
        } else if filter.is_some() {
            (EndReason::FilterDied, None)
        } else if terminal_closed {
            (EndReason::TerminalClosed, None)
        } else if let Some(status) = wall {
            end_of_wall(yard, status)?
        } else if let Some(reason) = yard.starter.broken_reason() {
            return Err(internal(reason));
        } else if self.began.elapsed() >= self.time {
            (EndReason::TimeLimitExceeded, None)
        } else {
            return Ok(None);
        }))
    }

    // -----------------------------------------------------------------------
    // The end
    // -----------------------------------------------------------------------

    /// An order to stop also kills the parts, so an error is then only what followed from it.
    /// Otherwise nobody but the events knows more than the reason, so the text comes along for the
    /// log. [`Self::end`] writes it, because the yard still runs here.
    fn explain(&mut self, error: Refusal) -> (EndReason, Option<String>) {
        match self.bell.heard() {
            Some(reason) => (reason, None),
            None => (reason_of(&error), Some(error.message)),
        }
    }

    /// Writes what waited until the stop. Without a place for it, the last line must say so.
    fn note_held(&mut self, reason: &mut EndReason) {
        if let Err(e) = self.journal.release().and_then(|()| self.note_sessions()) {
            *reason = reason_of(&e);
        }
    }

    /// Ends the processes and the network at once, and then collects what they left to say.
    fn end(
        &mut self,
        mut yard: Yard,
        mut reason: EndReason,
        exit_code: Option<i32>,
        problem: Option<String>,
    ) -> RunEnd {
        let ended = Instant::now();
        let first = reason;
        let closed = yard.listeners.close_all(&mut yard.starter);
        // A command that still runs ends with the yard, without a code. One that has exited keeps
        // its connection until nothing in the yard can write to its output any more.
        let exited: Vec<ExecRelay> = (yard.execs.drain())
            .map(|(_, exec)| exec.relay)
            .filter(ExecRelay::has_exited)
            .collect();
        // Nothing before this line may wait for a disk. The end often comes because a disk is nearly
        // full, and what wrote it full goes on until the yard is stopped.
        let door = self.session.close_door();
        let _ = yard.wall.stop();
        // Then nobody else can come, and the last who came is known.
        let _ = door.recv_timeout(DOOR_TIME);
        self.turn_away();
        self.note_held(&mut reason);
        if let Some(message) = problem {
            // A full log has no place for it, and needs no explanation.
            let _ = self.journal.add(LogEvent::Problem {
                time: Timestamp::now(),
                message,
            });
        }
        if let Err(e) = (closed.into_iter()).try_for_each(|event| self.journal.add(event)) {
            reason = reason_of(&e);
        }
        self.session.close_listener();
        let _ = self.sync_denied_from_disk(Some(&mut yard.filter), true);
        // The filter and the route process stay until the filter is stopped below.
        let route = yard.routes.as_ref().map(RouteHandle::pid);
        wait_until_alone(
            &[Some(yard.filter.pid()), route]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
        );
        ExecRelay::end_with_yard(exited);
        let _ = self.sync_denied_from_disk(Some(&mut yard.filter), true);
        let (filter, events) = (&mut yard.filter, &mut yard.events);
        thread::scope(|scope| {
            // The filter writes its last events while it stops, so somebody must read them.
            scope.spawn(|| filter.stop());
            while events.pipe.is_some() {
                if let Err(e) = events.read(&mut self.journal) {
                    // The log is incomplete now, and its last line must say so.
                    reason = reason_of(&e);
                    break;
                }
            }
            events.pipe = None;
        });
        let last_look = self.journal.last_look(&mut yard.record, &mut reason);
        let nono_audit = last_look.unwrap_or_else(|| yard.record.verify(&yard.nono, &self.run_dir));
        // The output of the yard ends only when nobody can write to it any more.
        self.journal.errors = None;
        if self.spec.mode == RunMode::Unattended {
            // Before the last line, because nothing can follow that one.
            let rest = self.session.finish_output(ended);
            let dropped = rest.and_then(|()| self.session.has_let_go());
            self.journal.note_rest(dropped, &mut reason);
        }
        // The code of a command that has ended stands in the last line anyway.
        if reason != first
            && first != EndReason::CommandExited
            && let Some(log) = &mut self.journal.file
        {
            let _ = note_first_reason(log, first);
        }
        // The last line has its place also when the limit is reached.
        let _ = self.journal.add(LogEvent::End {
            time: Timestamp::now(),
            reason,
            exit_code,
            nono_audit: nono_audit.clone(),
        });
        RunEnd {
            reason,
            exit_code,
            signal: None,
            nono_audit,
            log_path: self.journal.file.as_ref().map(|log| log.path.clone()),
            blocked_hints: std::mem::take(&mut self.journal.hints),
        }
    }
}

/// bubblewrap gives the code of nono on, and nono the one of the starter. When the command was
/// running, the starter must also have sent its exit frame before closing the link; otherwise the
/// starter died or broke early and the run fails closed.
fn end_of_wall(yard: &Yard, status: ExitStatus) -> SandyardResult<(EndReason, Option<i32>)> {
    classify_wall_end(
        status,
        nono_has_finished(&yard.state),
        yard.start.clone(),
        yard.starter.broken_reason(),
        yard.starter.agent_exit(),
    )
}

fn classify_wall_end(
    status: ExitStatus,
    nono_finished: bool,
    start: CommandStart,
    broken_reason: Option<&str>,
    agent_exit: Option<i32>,
) -> SandyardResult<(EndReason, Option<i32>)> {
    let Some(code) = status.code() else {
        return Ok((EndReason::WallDied, None));
    };
    if !nono_finished {
        return Ok((EndReason::NonoDied, None));
    }
    match start {
        CommandStart::NotStarted { .. } => Ok((EndReason::CommandNotStarted, Some(code))),
        CommandStart::FailedAfterStarted(refusal) => Err(refusal),
        CommandStart::Running => {
            if let Some(reason) = broken_reason {
                return Err(internal(reason));
            }
            let Some(agent_code) = agent_exit else {
                return Err(internal(
                    "The starter in the yard ended before the command.",
                ));
            };
            Ok((EndReason::CommandExited, Some(agent_code)))
        }
    }
}

fn stat_is_live_nono(stat: &str) -> bool {
    let Some((_, rest)) = stat.split_once(" (nono) ") else {
        return false;
    };
    !matches!(rest.as_bytes().first(), None | Some(b'Z' | b'X' | b'x'))
}

/// nono is a child of the first process of the yard, and that one is the child of bubblewrap. When
/// one of them dies, its children get another parent. Only true before the command runs, because
/// the command can give itself any name.
fn nono_runs(wall: u32) -> bool {
    let children = |pid: &str| {
        let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"));
        list.unwrap_or_default()
    };
    let first = children(&wall.to_string());
    children(first.trim()).split_whitespace().any(|pid| {
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        stat_is_live_nono(&state)
    })
}

/// nono writes the summary of its record as its last work. A killed command and a killed nono
/// end with the same code, and only this tells them apart. The command cannot write there.
fn nono_has_finished(state: &File) -> bool {
    let sessions = fs::read_dir(pinned(state).join("nono/audit"));
    sessions.is_ok_and(|mut all| {
        all.any(|entry| entry.is_ok_and(|e| e.path().join("session.json").exists()))
    })
}

fn reason_of(error: &Refusal) -> EndReason {
    match error.kind {
        RefusalKind::LogLimitExceeded => EndReason::LogLimitExceeded,
        RefusalKind::NonoVerificationFailed => EndReason::NonoRecordBroken,
        _ => EndReason::SupervisorError,
    }
}

/// Waits until the service holds nobody but this process and the parts named in `parts`: the
/// filter and the route process. A killed yard needs a moment for that, and its output only ends
/// with its last process.
fn wait_until_alone(parts: &[u32]) {
    let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let Some(group) = own.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return;
    };
    // Our own main subgroup holds every workload process. The unit itself is empty.
    let list = Path::new("/sys/fs/cgroup").join(group).join("cgroup.procs");
    let known: Vec<String> = (parts.iter().copied())
        .chain([std::process::id()])
        .map(|pid| pid.to_string())
        .collect();
    let end = Instant::now() + VANISH_TIME;
    while Instant::now() < end {
        let found = fs::read_to_string(&list).unwrap_or_default();
        if found.lines().all(|pid| known.iter().any(|k| k == pid)) {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
}

// ---------------------------------------------------------------------------
// Files and folders
// ---------------------------------------------------------------------------

/// The copy of this worktree, with the owner's new commits. Another worktree may have one in the same
/// yard already. The owner is told about an update.
fn prepare_copy(
    spec: &SupervisorStartSpec,
    run_dir: &Path,
    after: After,
    tell: Tell,
) -> SandyardResult<()> {
    let layout = &spec.layout;
    let there = layout.copy_dir.symlink_metadata();
    if there.is_err_and(|e| e.kind() == ErrorKind::NotFound) {
        create_initial_copy(&spec.project, &layout.copy_dir, &layout.copy_meta_file)?;
        if spec.resolve {
            tell(NOT_NEEDED);
        }
        return Ok(());
    }
    update_copy(spec, run_dir, after, tell)
}

fn open_dir(path: &Path) -> SandyardResult<CheckedDir> {
    let parts = path.parent().zip(path.file_name());
    let (parent, name) = parts.ok_or_else(|| internal("A folder of the yard has no name."))?;
    open_checked_dir(parent, name.as_ref())
}

struct StartWatch {
    bell: OwnedFd,
    terminal: Option<OwnedFd>,
    deadline: Instant,
    /// The folder and the reserve. A copy can be fast, so it does not wait for the monitor.
    disk: Option<(PathBuf, u64)>,
}

thread_local! {
    static START_WATCH: std::cell::RefCell<Option<StartWatch>> = const { std::cell::RefCell::new(None) };
}

fn during_start<T>(watch: Option<StartWatch>, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<StartWatch>);
    impl Drop for Restore {
        fn drop(&mut self) {
            START_WATCH.set(self.0.take());
        }
    }
    let _restore = Restore(START_WATCH.replace(watch));
    work()
}

pub(crate) fn finish_cleanup<T>(work: impl FnOnce() -> T) -> T {
    during_start(None, work)
}

pub(crate) fn check_start() -> SandyardResult<()> {
    START_WATCH.with_borrow(|current| {
        let Some(w) = current else { return Ok(()) };
        // First the disk, because this refusal says more than the letter of the monitor.
        if let Some((disk, reserve)) = &w.disk {
            check_disk_above_reserve(disk, *reserve)?;
        }
        let mut files = [
            watch(Some(&w.bell), libc::POLLIN),
            watch(w.terminal.as_ref(), libc::POLLIN),
        ];
        wait(&mut files, Some(Duration::ZERO), None)?;
        if files.iter().any(|f| f.revents != 0) || Instant::now() >= w.deadline {
            return Err(internal("Startup interrupted."));
        }
        Ok(())
    })
}

/// The agent may have left anything here, also a link in the place of the folder.
fn empty_tmp(home: &CheckedDir) -> SandyardResult<()> {
    let (path, name) = (home.path(), Path::new(".tmp"));
    let empty = || {
        let home = File::from(home.as_fd().try_clone_to_owned().map_err(error)?);
        let there = child(&home, name);
        if !there.is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            remove_child(&home, name)?;
        }
        mkdir(&home, name).map_err(error)
    };
    empty().map_err(|e| {
        let message = format!("Could not empty {:?}. {}", path.join(name), e.message);
        let hint = format!("The agent may have locked the folder. Try: chmod 700 {path:?}");
        Refusal { message, ..e }.with_hint(hint)
    })
}

fn at_place(file: CheckedFile, target: &str) -> VerifiedMount {
    VerifiedMount {
        source: CheckedHandle::File(file),
        target: target.into(),
        access: MountAccess::ReadOnly,
    }
}

fn checked(file: File, path: &Path) -> SandyardResult<CheckedFile> {
    let m = file.metadata().map_err(error)?;
    let (dev, ino, links, size) = (m.dev(), m.ino(), m.nlink(), m.len());
    let (file, path) = (file.into(), path.into());
    Ok(CheckedFile::from_verified(
        file, path, dev, ino, links, size,
    ))
}

/// The running program itself, also when the file at its path was replaced meanwhile.
fn own_program() -> SandyardResult<CheckedFile> {
    let path = Path::new("/proc/self/exe");
    checked(File::open(path).map_err(error)?, path)
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

fn start_event(spec: &SupervisorStartSpec) -> LogEvent {
    LogEvent::Start {
        time: Timestamp::now(),
        run_id: spec.run_id.clone(),
        yard: spec.layout.yard_id.clone(),
        preset: spec.effective_rules.preset,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        allowed_servers: spec.effective_rules.rules.allowed_servers.clone(),
        limits: spec.effective_rules.rules.limits.clone(),
        rules_checksum: spec.effective_rules.checksum_sha256.clone(),
    }
}

/// Takes all events of a run.
#[derive(Default)]
struct Journal {
    /// The first thing that a start makes.
    file: Option<LogWriter>,
    /// The list of this run.
    servers: Vec<AllowedServer>,
    hints: Vec<BlockedHint>,
    /// What nono has refused since the last look at its record. nono refuses a connection also
    /// because the filter has refused it, and then the owner needs only the reason of the filter.
    /// That one may be read a moment later, so these wait until the next look.
    waiting: Vec<BlockedHint>,
    /// The file with the same hints for the agent.
    blocked: PathBuf,
    /// When `allow` works in this run.
    moment: Moment,
    /// Where an unattended run shows a hint at once.
    errors: Option<File>,
    /// Events that wait in memory between [`Self::hold`] and [`Self::release`].
    held: Option<Vec<LogEvent>>,
}

impl Journal {
    /// From here on, [`Self::add`] touches no disk.
    fn hold(&mut self) {
        self.held.get_or_insert_default();
    }

    /// Writes what was held, in the same order.
    fn release(&mut self) -> SandyardResult<()> {
        let held = self.held.take().unwrap_or_default();
        held.into_iter().try_for_each(|event| self.add(event))
    }

    fn add(&mut self, event: LogEvent) -> SandyardResult<()> {
        if let Some(held) = &mut self.held {
            held.push(event);
            return Ok(());
        }
        let hint = blocked_hint(&event, &self.servers);
        let from_nono = matches!(
            event,
            LogEvent::Connection {
                source: EventSource::Nono,
                ..
            }
        );
        let file = self.file.as_mut();
        record_event(file.ok_or_else(|| internal("There is no log."))?, event)?;
        match hint {
            Some(hint) if from_nono => {
                if self.waiting.len() < MAX_HINTS && !self.waiting.contains(&hint) {
                    self.waiting.push(hint);
                }
                Ok(())
            }
            Some(hint) => self.tell(hint),
            None => Ok(()),
        }
    }

    fn tell(&mut self, hint: BlockedHint) -> SandyardResult<()> {
        if self.hints.len() >= MAX_HINTS || self.hints.contains(&hint) {
            return Ok(());
        }
        if let Some(mut errors) = self.errors.as_ref() {
            // When nobody takes the output, the hint is still in the log and in the end.
            let _ = errors.write_all(format_owner_hint_at(&hint, self.moment).as_bytes());
        }
        self.hints.push(hint);
        write_agent_blocked_file_at(&self.blocked, &self.hints, self.moment)
    }

    /// `allow` has opened `server` in this `--live` run: it is on the list now, and neither the
    /// owner nor the agent is told any more that it was blocked.
    fn opened(&mut self, server: &AllowedServer) -> SandyardResult<()> {
        if !self.servers.contains(server) {
            self.servers.push(server.clone());
        }
        self.waiting.retain(|hint| !is_about(hint, server));
        let before = self.hints.len();
        self.hints.retain(|hint| !is_about(hint, server));
        if self.hints.len() == before {
            return Ok(());
        }
        write_agent_blocked_file_at(&self.blocked, &self.hints, self.moment)
    }

    /// Tells what nono has refused, except where the owner knows the server already.
    fn tell_waiting(&mut self) -> SandyardResult<()> {
        for hint in std::mem::take(&mut self.waiting) {
            if !self.hints.iter().any(|told| same_server(told, &hint)) {
                self.tell(hint)?;
            }
        }
        Ok(())
    }

    fn add_all(&mut self, events: Vec<LogEvent>) -> SandyardResult<()> {
        events.into_iter().try_for_each(|event| self.add(event))
    }

    /// Nothing else in the log would explain why the owner has not seen the rest.
    fn note_dropped(&mut self, what: &str) -> SandyardResult<()> {
        self.add(LogEvent::Problem {
            time: Timestamp::now(),
            message: what.to_owned(),
        })
    }

    /// Notes whether the rest of the output was dropped. Without a place for that, the last line
    /// must say that the log is not complete: a launcher without its output looks for it there.
    ///
    /// An output that did not come to its end is no reason for the end of the yard. A process that
    /// waits for the disk can hold it open for a long time after the yard was stopped.
    fn note_rest(&mut self, dropped: SandyardResult<bool>, reason: &mut EndReason) {
        if dropped.unwrap_or(true)
            && let Err(e) = self.note_dropped(REST_DROPPED)
        {
            *reason = reason_of(&e);
        }
    }

    /// Reads the end of nono's record. Returns what is wrong with it, or nothing when nono can
    /// check it now. When connections are missing because of a limit, the last line must say so,
    /// whatever else has ended the yard.
    fn last_look(
        &mut self,
        record: &mut NonoRecord,
        reason: &mut EndReason,
    ) -> Option<NonoAuditStatus> {
        let error = self.finish(record).err()?;
        let detail = error.message;
        if error.kind != RefusalKind::LogLimitExceeded {
            return Some(NonoAuditStatus::Unavailable { detail });
        }
        *reason = EndReason::LogLimitExceeded;
        Some(NonoAuditStatus::Truncated { detail })
    }

    /// The last connections of nono. A record that breaks off still has names for the owner.
    fn finish(&mut self, record: &mut NonoRecord) -> SandyardResult<()> {
        let read = match record.finish() {
            Ok(events) => self.add_all(events),
            Err(e) => self.add_all(record.left_over()).and(Err(e)),
        };
        // The filter has ended, and all its events are read.
        let told = self.tell_waiting();
        read.and(told)
    }
}

/// The same pipe, opened once more. A full pipe then gives an error here instead of holding up
/// the supervisor, and the command still waits as usual.
fn never_waiting(pipe: &OwnedFd) -> SandyardResult<File> {
    let mut file = File::options();
    file.write(true).custom_flags(libc::O_NONBLOCK);
    file.open(pinned(pipe))
        .map_err(failed("open the error output"))
}

/// The events of the filter, one on each line.
struct Events {
    /// `None` after its end.
    pipe: Option<PipeReader>,
    rest: Vec<u8>,
}

impl Events {
    fn new(pipe: PipeReader) -> Self {
        Self {
            pipe: Some(pipe),
            rest: Vec::new(),
        }
    }

    /// Reads once only when the pipe already has data or EOF waiting, so it never blocks.
    fn read_if_ready(&mut self, journal: &mut Journal) -> SandyardResult<()> {
        let mut ready = [watch(self.pipe.as_ref(), libc::POLLIN)];
        if wait(&mut ready, Some(Duration::ZERO), None).is_ok() && ready[0].revents != 0 {
            self.read(journal)?;
        }
        Ok(())
    }

    /// Reads once, so it waits only when there is nothing to read.
    fn read(&mut self, journal: &mut Journal) -> SandyardResult<()> {
        let Some(pipe) = &mut self.pipe else {
            return Ok(());
        };
        let mut buffer = [0; 64 * 1024];
        let size = match pipe.read(&mut buffer) {
            Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(()),
            size => size.map_err(failed("read the events of the filter"))?,
        };
        if size == 0 {
            self.pipe = None;
            return Ok(());
        }
        self.rest.extend(&buffer[..size]);
        while let Some(end) = self.rest.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.rest.drain(..=end).collect();
            let event = serde_json::from_slice(&line);
            journal.add(event.map_err(|e| internal(format!("An event is broken: {e}.")))?)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The order to stop
// ---------------------------------------------------------------------------

const STOP: u8 = b's';
const DISK: u8 = b'd';
/// The free space could not be read.
const NO_LOOK: u8 = b'n';

fn disk_letter(trouble: &Refusal) -> u8 {
    match trouble.kind {
        RefusalKind::DiskReserveLow => DISK,
        _ => NO_LOOK,
    }
}

/// For the signal handler, which can reach nothing else.
static RING: AtomicI32 = AtomicI32::new(-1);

/// A pipe into which the signal of systemd and the watch over the disk write one letter. The
/// first one counts.
struct Bell {
    hear: PipeReader,
    ring: PipeWriter,
    first: Option<EndReason>,
}

impl Bell {
    fn new() -> io::Result<Self> {
        let (hear, ring) = io::pipe()?;
        RING.store(ring.as_raw_fd(), Ordering::Release);
        // SAFETY: the structure holds only numbers, for which zero is a valid value. It is live
        // during the call, and the handler uses only what is made for handlers. A handler is not
        // passed on to other programs, as a blocked signal would be.
        let done = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_term as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigaction(libc::SIGTERM, &raw const action, std::ptr::null_mut())
        };
        if done < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            hear,
            ring,
            first: None,
        })
    }

    /// Never waits.
    fn heard(&mut self) -> Option<EndReason> {
        if self.first.is_none() {
            let mut files = [watch(Some(&self.hear), libc::POLLIN)];
            let mut letter = [0];
            if wait(&mut files, Some(Duration::ZERO), None).is_ok()
                && files[0].revents != 0
                && self.hear.read(&mut letter).is_ok()
            {
                self.first = Some(match letter[0] {
                    DISK => EndReason::DiskReserveLow,
                    NO_LOOK => EndReason::DiskReserveUnknown,
                    _ => EndReason::StoppedByOwner,
                });
            }
        }
        self.first
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        RING.store(-1, Ordering::Release);
    }
}

extern "C" fn on_term(_: libc::c_int) {
    // SAFETY: both may be used in a handler, and `errno` is this thread's own. The pipe is open
    // as long as its number stands in `RING`, and a wrong number would only give an error.
    unsafe {
        let errno = *libc::__errno_location();
        libc::write(RING.load(Ordering::Acquire), [STOP].as_ptr().cast(), 1);
        *libc::__errno_location() = errno;
    }
}

/// Implements the `sandyard stop` CLI command.
///
/// systemd sends the order to the supervisor, which reports the reason to its launcher.
pub fn stop_running_yard(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
) -> SandyardResult<()> {
    let not_running =
        |reason| Refusal::with_code(RefusalKind::InternalError, "not-running", reason);
    if let Some(run_id) = run_id {
        // A dead run still has its record, or a failed service.
        let record = paths.run_spec_path(run_id).with_extension("stage");
        let record = record.symlink_metadata();
        if record.is_err_and(|e| e.kind() == ErrorKind::NotFound)
            && service_result(run_id).is_ok_and(|result| result.is_none())
        {
            return Err(
                not_running(format!("There is no run {run_id}.")).with_hint(format!(
                    "Without `--run`, `{}` ends the run of this project.",
                    here("sandyard stop")
                )),
            );
        }
        return stop(run_id);
    }
    let project = identify_project(project.unwrap_or(Path::new(".")))?;
    let layout = find_existing_yard(paths, &project, None, yard)?;
    match running(&layout.yard_dir)? {
        Some(run_id) => stop(&run_id),
        None => {
            let reason = format!("The yard {} does not run.", layout.yard_id);
            Err(not_running(reason).with_hint("While a yard starts for the first time, use `--run NAME`. Its first message has the name."))
        }
    }
}

/// The launcher may be gone, and then nobody else lets the ended service go. One that is still
/// there has the reason from the supervisor.
fn stop(run_id: &RunId) -> SandyardResult<()> {
    stop_yard_service(run_id)?;
    forget_yard_service(run_id)
}

/// The run that has this yard now. The name in the lock file is only a first guess: it can be an
/// old one, half of one or anything else. It counts when the main process of exactly this
/// service has this lock file open. If procfs denies inspection, require a
/// nonzero MainPID and a held lock before addressing that service.
pub(crate) fn running(yard_dir: &Path) -> SandyardResult<Option<RunId>> {
    let lock = open_checked_file(yard_dir, ".lock".as_ref(), true)?;
    let mut name = Vec::new();
    File::open(lock.fd_path())
        .and_then(|file| file.take(200).read_to_end(&mut name))
        .map_err(failed("read the name of the run"))?;
    let name = String::from_utf8(name).unwrap_or_default();
    let Ok(run_id) = RunId::new(name) else {
        return Ok(None);
    };
    let answer = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "5", "/usr/bin/systemctl", "--user"])
        .args(["show", "--property=MainPID", "--value"])
        .arg(unit_name_for_run(&run_id))
        .output()
        .map_err(failed("ask systemd for the run"))?;
    if !answer.status.success() {
        return Err(internal("systemd did not say whether the yard runs."));
    }
    // 0 when there is no such service.
    let main = String::from_utf8_lossy(&answer.stdout).trim().to_owned();
    let pid = main
        .parse::<u32>()
        .map_err(|_| internal("Invalid MainPID from systemd."))?;
    if pid == 0 {
        return Ok(None);
    }
    // A protected MainPID may hide either the directory or its links. In
    // that case retain the service named in the locked file for control and stop.
    let inspect = || -> io::Result<bool> {
        for file in fs::read_dir(format!("/proc/{pid}/fd"))? {
            match file?.path().metadata() {
                Ok(m) if (m.dev(), m.ino()) == (lock.dev(), lock.ino()) => return Ok(true),
                Ok(_) => (),
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    };
    let held = match inspect() {
        Ok(found) => found,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            match File::open(lock.fd_path())
                .map_err(failed("open the yard lock"))?
                .try_lock()
            {
                Err(fs::TryLockError::WouldBlock) => true,
                Err(fs::TryLockError::Error(e)) => return Err(failed("check the yard lock")(e)),
                Ok(()) => false,
            }
        }
        Err(e) => return Err(failed("inspect the running supervisor")(e)),
    };
    Ok(held.then_some(run_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn rule_check_requires_a_whole_reply_and_a_clean_exit() {
        let run = |script: &str| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            rule_reply(cmd, vec![], Duration::from_secs(2))
        };
        run(r#"printf '{"Ok":null}'"#).unwrap();
        let refused = internal("rule refused").with_hint("try later");
        let wire = serde_json::to_string(&SandyardResult::<()>::Err(refused.clone())).unwrap();
        assert_eq!(run(&format!("printf '{wire}'")), Err(refused));
        let (bell, mut stop) = io::pipe().unwrap();
        stop.write_all(&[STOP]).unwrap();
        let watch = StartWatch {
            bell: bell.into(),
            terminal: None,
            deadline: Instant::now() + Duration::from_secs(30),
            disk: None,
        };
        let stopped = during_start(Some(watch), || run("exec /usr/bin/sleep 30"));
        assert_eq!(stopped.unwrap_err().message, "Startup interrupted.");
        assert_eq!(
            run("kill -KILL $$").unwrap_err().message,
            "The rule check did not finish."
        );
        assert_eq!(
            run("exec /usr/bin/sleep 30").unwrap_err().message,
            "The rule check timed out."
        );
        for script in ["true", "echo nonsense", r#"printf '{"Ok":null}x'"#] {
            assert_eq!(run(script).unwrap_err().message, "Invalid rule reply.");
        }
        assert_eq!(
            run("exec /usr/bin/head -c 65537 /dev/zero")
                .unwrap_err()
                .message,
            "Oversized rule reply."
        );
    }

    #[test]
    fn the_rule_check_ends_with_the_program_that_started_it() {
        const FILE: &str = "SANDYARD_TEST_RULE_CHECK_PID";
        if let Some(file) = std::env::var_os(FILE) {
            // The program in the middle: this same test, started and killed by the part below.
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c")
                .arg(r#"echo $$ >"$0.new" && /usr/bin/mv "$0.new" "$0" && exec /usr/bin/sleep 60"#)
                .arg(file);
            let _ = rule_reply(cmd, vec![], Duration::from_secs(60));
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pid");
        let mut middle = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor::tests::the_rule_check_ends_with_the_program_that_started_it",
            ])
            .env(FILE, &file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let soon = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "{what}");
                thread::sleep(Duration::from_millis(20));
            }
        };
        soon("the rule check starts", &|| file.exists());
        let pid = fs::read_to_string(&file).unwrap().trim().to_owned();
        let lives = || {
            fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.contains(") Z "))
        };
        assert!(lives());
        middle.kill().unwrap();
        middle.wait().unwrap();
        soon("the rule check ends with it", &|| !lives());
    }

    #[test]
    fn stop_interrupts_git_while_it_waits_for_input() {
        use crate::safe_git::{Input, SafeGit};
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            println!("SKIPPED stopping a test process runs on GitHub");
            return;
        }
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let hash = |reader: PipeReader| {
            SafeGit::own(dir.path())
                .args(["hash-object", "--stdin"])
                .input(Input::File(File::from(OwnedFd::from(reader))))
                .time_limit(Duration::from_secs(8))
                .read()
        };
        let (input, sender) = io::pipe().unwrap();
        drop(sender);
        assert_eq!(
            hash(input).unwrap(),
            b"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\n"
        );
        let (input, held) = io::pipe().unwrap();
        let (bell, mut stop) = io::pipe().unwrap();
        let start = Instant::now();
        let watch = StartWatch {
            bell: bell.into(),
            terminal: None,
            deadline: start + Duration::from_secs(15),
            disk: None,
        };
        let signal = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            stop.write_all(&[STOP]).unwrap();
        });
        let e = during_start(Some(watch), || hash(input)).unwrap_err();
        signal.join().unwrap();
        assert_eq!(e.message, "Startup interrupted.");
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(held);
        dir.close().unwrap();
    }

    /// A supervisor whose launcher is there, with a yard that has no copy yet. The second value
    /// is its launcher.
    fn waiting_supervisor<'a>(
        dir: &Path,
        mode: RunMode,
        after: After<'a>,
    ) -> (Supervisor<'a>, crate::terminal::LauncherChannel) {
        let project = dir.join("project");
        let git_dir = project.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let history = b"commit refs/heads/main\ncommitter A <a@b.invalid> 0 +0000\ndata 5\nfirst\n\
            M 644 inline file\ndata 4\ntext\n";
        let git = || crate::safe_git::SafeGit::own(&git_dir);
        git()
            .args(["init", "-q", "--template=", "--initial-branch=main"])
            .read()
            .unwrap();
        git()
            .args(["fast-import", "--quiet"])
            .input(crate::safe_git::Input::Bytes(history.into()))
            .read()
            .unwrap();
        let project = identify_project(&project).unwrap();
        let paths = SandyardPaths::with_base(dir);
        let (layout, lock) = crate::yards::acquire_yard(&paths, &project, None, None).unwrap();
        let run_id = RunId::new("run").unwrap();
        let spec = SupervisorStartSpec {
            read_only: Vec::new(),
            env: Vec::new(),
            run_id: run_id.clone(),
            project,
            effective_rules: crate::types::EffectiveRules {
                rules: Default::default(),
                preset: None,
                checksum_sha256: String::new(),
            },
            preset: None,
            command: vec!["true".to_owned()],
            mode,
            has_tty: false,
            resolve: false,
            resolve_command: String::new(),
            place: Default::default(),
            live: false,
            socket_path: paths.run_socket_path(&run_id),
            paths,
            layout,
        };
        let mut session = create_supervisor_io(&spec.socket_path, mode, false).unwrap();
        let socket = spec.socket_path.clone();
        let launcher = thread::spawn(move || crate::terminal::handoff_yard_lock(&socket, lock));
        let yard = spec.layout.staging_dir.as_ref().unwrap();
        let lock = session.receive_yard_lock(&yard.join(".lock")).unwrap();
        let (hear, ring) = io::pipe().unwrap();
        let supervisor = Supervisor {
            began: Instant::now(),
            time: Duration::from_secs(60),
            // Not `Bell::new`, which changes what SIGTERM does to the whole test program.
            bell: Bell {
                hear,
                ring,
                first: None,
            },
            session,
            control: None,
            disk_backed: false,
            disk_stamps: [None, None, None],
            recent_disk_denies: HashMap::new(),
            run_dir: dir.join("run"),
            journal: Journal::default(),
            after,
            spec,
            lock,
            routes: RoutePlan::default(),
        };
        (supervisor, launcher.join().unwrap().unwrap())
    }

    /// The copy and the emptying of the temporary folder can take long. Each reason that ends a
    /// yard must end them too.
    #[test]
    fn every_reason_interrupts_the_long_work_of_a_start() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (mode, reason, code) in [
            (RunMode::Interactive, "stop", "stopped"),
            (RunMode::Interactive, "disk", "disk-reserve-low"),
            (RunMode::Interactive, "no look", "disk-reserve-unknown"),
            (RunMode::Interactive, "launcher", "terminal-closed"),
            (RunMode::Unattended, "launcher", ""),
            (RunMode::Unattended, "time", "time-limit"),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, launcher) = waiting_supervisor(dir.path(), mode, &mut after);
            s.spec.effective_rules.rules.disk_reserve_bytes = 1;
            // The control: nothing has happened yet.
            s.interruptible(check_start).unwrap();
            assert!(s.interrupted().unwrap().is_none());
            let trouble = |kind| disk_letter(&Refusal::new(kind, ""));
            match reason {
                "stop" => s.bell.ring.write_all(&[STOP]).unwrap(),
                "disk" => {
                    let letter = trouble(RefusalKind::DiskReserveLow);
                    s.bell.ring.write_all(&[letter]).unwrap();
                }
                "no look" => {
                    let letter = trouble(RefusalKind::LimitsNotEnforced);
                    s.bell.ring.write_all(&[letter]).unwrap();
                }
                "time" => s.time = s.began.elapsed(),
                _ => {
                    drop(launcher);
                    let end = Instant::now() + Duration::from_secs(10);
                    while !s.session.client_disconnected().unwrap() {
                        assert!(Instant::now() < end);
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            let work = s.interruptible(check_start);
            let refusal = s.interrupted().unwrap();
            if code.is_empty() {
                work.unwrap();
                assert!(refusal.is_none());
                continue;
            }
            let stopped = work.unwrap_err();
            assert_eq!(stopped.message, "Startup interrupted.");
            let refusal = refusal.unwrap();
            assert_eq!(refusal.code, code, "{reason}");
            assert!(refusal.hint.is_some(), "{reason}");
            if reason == "disk" {
                let letter = trouble(RefusalKind::DiskReserveLow);
                s.bell.ring.write_all(&[letter]).unwrap();
                assert_eq!(s.first_reason(stopped).code, code);
                // The work can find the full disk itself, also when the monitor was faster.
                s.bell.ring.write_all(&[letter]).unwrap();
                s.spec.effective_rules.rules.disk_reserve_bytes = u64::MAX;
                let found = s.interruptible(check_start).unwrap_err();
                let message = found.message.clone();
                assert!(message.contains("Keep at least"), "{message}");
                assert_eq!(s.first_reason(found).message, message);
            }
        }
    }

    #[test]
    fn a_start_empties_the_temporary_folder_only_until_it_is_stopped() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.spec.effective_rules.rules.disk_reserve_bytes = 1;
        let (home, copy) = (
            s.spec.layout.yard_home.clone(),
            s.spec.layout.copy_dir.clone(),
        );
        for folder in [&home, &copy] {
            ensure_private_dir(folder).unwrap();
        }
        let tmp = home.join(".tmp");
        fs::create_dir(&tmp).unwrap();
        fs::write(tmp.join("pending"), "").unwrap();
        // The plan only passes nono and pixi on, so any file will do.
        let nono = own_program().unwrap();
        s.bell.ring.write_all(&[STOP]).unwrap();
        let e = s.plan(&nono, &nono).unwrap_err();
        assert!(e.message.contains("Startup interrupted."), "{e}");
        assert!(tmp.join("pending").exists());
        // The control: without the order, the same call goes on, at least until it is empty.
        assert_eq!(s.bell.heard(), Some(EndReason::StoppedByOwner));
        let _ = s.plan(&nono, &nono);
        assert!(tmp.exists() && !tmp.join("pending").exists());
    }

    /// The order to stop must not stop the removal of what it has stopped.
    #[test]
    fn an_interrupted_copy_is_removed() {
        use std::os::unix::ffi::OsStrExt;
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let layout = s.spec.layout.clone();
        let yard = layout.copy_dir.parent().unwrap();
        let before = crate::yards::names(&File::open(yard).unwrap()).unwrap();
        // The kernel rings this bell as soon as the unfinished copy is there, and it rings on.
        let path = std::ffi::CString::new(yard.as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is a live C string, and the new descriptor belongs to nobody else.
        let bell = unsafe {
            let bell = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
            assert!(bell >= 0 && libc::inotify_add_watch(bell, path.as_ptr(), libc::IN_CREATE) > 0);
            std::os::fd::FromRawFd::from_raw_fd(bell)
        };
        let watch = StartWatch {
            bell,
            terminal: None,
            deadline: Instant::now() + Duration::from_secs(60),
            disk: None,
        };
        let copy =
            || create_initial_copy(&s.spec.project, &layout.copy_dir, &layout.copy_meta_file);
        let e = during_start(Some(watch), copy).unwrap_err();
        assert_eq!(e.message, "Startup interrupted.");
        let left = || crate::yards::names(&File::open(yard).unwrap()).unwrap();
        assert_eq!(left(), before);
        // Nothing watches the disk here but the copy itself.
        s.spec.effective_rules.rules.disk_reserve_bytes = u64::MAX;
        let e = s
            .interruptible(|| prepare_copy(&s.spec, &s.run_dir, &mut |_| Ok(()), &mut |_| ()))
            .unwrap_err();
        assert_eq!(e.kind, RefusalKind::DiskReserveLow, "{e}");
        assert_eq!(left(), before);
        s.spec.effective_rules.rules.disk_reserve_bytes = 1;
        // The control: the same copy works without the order and with enough space.
        s.interruptible(|| prepare_copy(&s.spec, &s.run_dir, &mut |_| Ok(()), &mut |_| ()))
            .unwrap();
        assert!(layout.copy_dir.join("file").exists());
    }

    #[test]
    fn interrupted_emptying_can_be_retried() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let home = open_dir(dir.path()).unwrap();
        let tmp = dir.path().join(".tmp");
        empty_tmp(&home).unwrap();
        for signal in [STOP, DISK, 0] {
            let (reader, mut writer) = io::pipe().unwrap();
            let (terminal, other) = io::pipe().unwrap();
            if signal == 0 {
                drop(other);
                // A concurrent fork can hold the writer until exec. Establish
                // the hangup before starting the watch and its own deadline.
                let mut pipe = [watch(Some(&terminal), 0)];
                let until = Instant::now() + Duration::from_secs(3);
                while pipe[0].revents == 0 {
                    let left = until
                        .checked_duration_since(Instant::now())
                        .expect("no pipe hangup");
                    wait(&mut pipe, Some(left), None).unwrap();
                }
                assert_eq!(pipe[0].revents, libc::POLLHUP);
            } else {
                writer.write_all(&[signal]).unwrap();
            }
            let watch = StartWatch {
                bell: reader.into(),
                terminal: Some(terminal.into()),
                deadline: Instant::now() + Duration::from_secs(10),
                disk: None,
            };
            fs::write(tmp.join("pending"), "").unwrap();
            let e = during_start(Some(watch), || empty_tmp(&home)).unwrap_err();
            assert!(e.message.contains("Startup interrupted."), "{e}");
            assert!(tmp.join("pending").exists());
            empty_tmp(&home).unwrap();
            assert!(fs::read_dir(&tmp).unwrap().next().is_none());
        }
        dir.close().unwrap();
    }

    #[test]
    fn the_temporary_folder_is_made_and_emptied_without_following_links() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("marker"), "keep").unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let (checked, tmp) = (open_dir(&home).unwrap(), home.join(".tmp"));
        let empty = || {
            empty_tmp(&checked).unwrap();
            let m = tmp.symlink_metadata().unwrap();
            assert!(m.is_dir() && m.mode() & 0o777 == 0o700);
            assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
            assert_eq!(fs::read_to_string(outside.join("marker")).unwrap(), "keep");
        };
        empty();
        fs::write(tmp.join("file"), "").unwrap();
        fs::create_dir(tmp.join("folder")).unwrap();
        symlink(&outside, tmp.join("folder/link")).unwrap();
        empty();
        fs::remove_dir(&tmp).unwrap();
        symlink(&outside, &tmp).unwrap();
        // The control: the link works.
        assert!(tmp.join("marker").exists());
        empty();

        // The agent can do this too. The owner must learn where it is and what helps.
        fs::set_permissions(&home, fs::Permissions::from_mode(0o500)).unwrap();
        let refusal = empty_tmp(&checked).unwrap_err();
        assert!(refusal.message.contains(tmp.to_str().unwrap()), "{refusal}");
        assert!(refusal.message.contains("Permission denied"), "{refusal}");
        assert!(
            refusal
                .hint
                .unwrap()
                .contains(&format!("chmod 700 {home:?}"))
        );
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        empty();
    }

    fn journal(dir: &Path) -> Journal {
        let paths = SandyardPaths::with_base(&dir.canonicalize().unwrap());
        Journal {
            file: Some(open_run_log(&paths, &RunId::new("run").unwrap()).unwrap()),
            blocked: dir.join("blocked"),
            ..Journal::default()
        }
    }

    fn blocked(port: u16) -> LogEvent {
        LogEvent::Connection {
            time: Timestamp::from_unix_ms(0),
            source: EventSource::Nono,
            host: "shop.example".to_owned(),
            port,
            decision: crate::types::ConnectionDecision::Blocked,
            rule: "nono".to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        }
    }

    #[test]
    fn hints_have_a_limit_and_never_wait_for_a_reader() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let (mut reader, errors) = io::pipe().unwrap();
        let mut journal = Journal {
            errors: Some(never_waiting(&errors.try_clone().unwrap().into()).unwrap()),
            ..journal(dir.path())
        };
        journal.add(blocked(1)).unwrap();
        journal.tell_waiting().unwrap();
        let mut buffer = [0; 200];
        let size = reader.read(&mut buffer).unwrap();
        assert_eq!(
            buffer[..size],
            *crate::hints::format_owner_hint(&journal.hints[0]).as_bytes()
        );
        // The reader stops, and the command has filled the pipe.
        let mut full = never_waiting(&errors.into()).unwrap();
        while full.write(&[b'x'; 64]).is_ok() {}
        for port in 1..=200 {
            journal.add(blocked(port)).unwrap();
            journal.add(blocked(port)).unwrap();
            journal.tell_waiting().unwrap();
        }
        assert_eq!(journal.hints.len(), MAX_HINTS);
        assert_eq!(
            journal.hints[6].allow_command,
            "sandyard allow shop.example:7"
        );
        let log = fs::read_to_string(journal.file.unwrap().path).unwrap();
        assert_eq!(log.lines().count(), 200);
    }

    /// F13: in a `--live` run, the owner and the agent read that `allow` works at once, and a name
    /// that `allow` has opened is no longer named as blocked. An ordinary run says "from the next
    /// start".
    #[test]
    fn a_live_run_says_at_once_and_forgets_what_allow_opened() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let (mut reader, errors) = io::pipe().unwrap();
        let mut live = Journal {
            errors: Some(never_waiting(&errors.into()).unwrap()),
            moment: Moment::AtOnce,
            ..journal(dir.path())
        };
        write_agent_blocked_file_at(&live.blocked, &[], live.moment).unwrap();
        let read = |journal: &Journal| fs::read_to_string(&journal.blocked).unwrap();
        assert!(read(&live).starts_with("This yard runs with --live: only Sandyard's filter"));
        live.add(blocked(443)).unwrap();
        live.add(blocked(8443)).unwrap();
        live.tell_waiting().unwrap();
        let now = "To allow it at once, while this --live yard runs: sandyard allow shop.example\n";
        let mut buffer = [0; 1000];
        let size = reader.read(&mut buffer).unwrap();
        let told = String::from_utf8_lossy(&buffer[..size]).into_owned();
        assert!(told.contains(now), "{told}");
        assert!(!told.contains("from the next start"), "{told}");
        let file = read(&live);
        assert!(
            file.contains(now) && file.contains("shop.example:8443"),
            "{file}"
        );

        // `allow` has opened shop.example:443, in another spelling.
        let opened = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        live.opened(&opened).unwrap();
        assert!(live.servers.contains(&opened));
        assert_eq!(live.hints.len(), 1);
        let file = read(&live);
        assert!(!file.contains(now), "{file}");
        assert!(file.contains("sandyard allow shop.example:8443"), "{file}");

        // The control: an ordinary run says "from the next start" and nothing about `--live`.
        let other = tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
        let other = other.unwrap();
        let mut ordinary = journal(other.path());
        write_agent_blocked_file_at(&ordinary.blocked, &[], ordinary.moment).unwrap();
        ordinary.add(blocked(443)).unwrap();
        ordinary.tell_waiting().unwrap();
        let file = read(&ordinary);
        assert!(file.contains("To allow it from the next start: sandyard allow shop.example\n"));
        assert!(!file.contains("--live"), "{file}");
    }

    /// `allow` through `RUN.ctl` in a `--live` run, without a yard. A name opens only when the
    /// rules files hold it: a server of the preset that the owner took away does not come back.
    /// A rules file that cannot be read leaves the name closed and the run going, and an `allow`
    /// that cannot finish ends the run.
    #[test]
    fn a_live_allow_opens_only_written_names_and_ends_the_run_when_it_fails() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.spec.live = true;
        s.spec.preset = Some(crate::presets::get_preset(crate::types::PresetKind::Codex).unwrap());
        let config = s.spec.paths.config_file.clone();
        let rules = |text: &str| {
            fs::create_dir_all(config.parent().unwrap()).unwrap();
            fs::write(&config, text).unwrap();
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        };
        rules("allowed_servers = [\"shop.example\", \"shop.example:8443\"]\n");
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        s.journal = Journal {
            moment: Moment::AtOnce,
            ..journal(dir.path())
        };
        write_agent_blocked_file_at(&s.journal.blocked, &[], s.journal.moment).unwrap();
        s.journal.add(blocked(443)).unwrap();
        s.journal.add(blocked(8443)).unwrap();
        s.journal.tell_waiting().unwrap();
        // Each answer, and whether the run goes on.
        let allow = |s: &mut Supervisor, target: &str| {
            let (paths, run) = (s.spec.paths.clone(), s.spec.run_id.clone());
            let server = validate_server_target(target).unwrap();
            let client = thread::spawn(move || {
                let request = ControlRequest::Allow { server };
                crate::control::send_control_request(&paths, &run, &request).unwrap()
            });
            let end = Instant::now() + Duration::from_secs(10);
            let mut goes_on = Ok(());
            while !client.is_finished() {
                assert!(Instant::now() < end, "no answer to allow {target}");
                if let Err(e) = s.handle_pending_control(None) {
                    goes_on = Err(e);
                }
                thread::sleep(Duration::from_millis(5));
            }
            (client.join().unwrap(), goes_on)
        };
        let refused = |answer: &ControlResponse| match answer {
            ControlResponse::Refused { refusal } => refusal.clone(),
            other => panic!("{other:?}"),
        };
        let listed = |s: &Supervisor, host: &str, port| {
            crate::rules::is_listed(&s.spec.effective_rules.rules.allowed_servers, host, port)
        };
        let blocked_file = |s: &Supervisor| fs::read_to_string(&s.journal.blocked).unwrap();

        // A server of the preset that no rules file names: the owner took it away with `deny`.
        let (answer, goes_on) = allow(&mut s, "chatgpt.com");
        assert_eq!(refused(&answer).code, NOT_ON_THIS_LIST);
        goes_on.unwrap();
        assert!(!listed(&s, "chatgpt.com", 443));

        // A rules file that cannot be read: the name stays closed and the run goes on.
        rules("allowed_servers = [\n");
        let (answer, goes_on) = allow(&mut s, "shop.example");
        let refusal = refused(&answer);
        assert!(![NOT_ON_THIS_LIST, NOT_LIVE, ALLOW_FAILED].contains(&&*refusal.code));
        goes_on.unwrap();
        assert!(!listed(&s, "shop.example", 443));

        // The control: a written name opens, and the agent no longer reads that it was blocked.
        rules("allowed_servers = [\"shop.example\", \"shop.example:8443\"]\n");
        let now = "To allow it at once, while this --live yard runs: sandyard allow shop.example\n";
        assert!(blocked_file(&s).contains(now));
        let (answer, goes_on) = allow(&mut s, "shop.example");
        assert!(
            matches!(answer, ControlResponse::Ok { cut: 0 }),
            "{answer:?}"
        );
        goes_on.unwrap();
        assert!(listed(&s, "shop.example", 443));
        assert!(!blocked_file(&s).contains(now), "{}", blocked_file(&s));

        // The list of blocked names cannot be written: the `allow` fails and the run ends.
        let new = s.journal.blocked.with_extension("new");
        fs::write(&new, "").unwrap();
        fs::set_permissions(&new, fs::Permissions::from_mode(0o400)).unwrap();
        let (answer, goes_on) = allow(&mut s, "shop.example:8443");
        assert_eq!(refused(&answer).code, ALLOW_FAILED);
        assert_eq!(goes_on.unwrap_err().code, ALLOW_FAILED);
        fs::remove_file(&new).unwrap();
    }

    /// Nobody knows which of the two is read first.
    #[test]
    fn the_reason_of_the_filter_counts_and_not_its_echo_from_nono() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let echo = |name: &str| {
            let mut event = blocked(443);
            if let LogEvent::Connection { host, .. } = &mut event {
                *host = name.to_owned();
            }
            event
        };
        let filter = || {
            let mut event = blocked(443);
            if let LogEvent::Connection { source, rule, .. } = &mut event {
                (*source, *rule) = (EventSource::Filter, "lookup-failed".to_owned());
            }
            event
        };
        for events in [
            vec![filter(), echo("shop.example")],
            vec![echo("shop.example"), filter()],
            vec![echo("Shop.Example."), filter()],
            vec![echo("shop.example")],
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut journal = journal(dir.path());
            let server = crate::rules::validate_server_target("shop.example");
            journal.servers = vec![server.unwrap()];
            let reason = match events.len() {
                2 => "Refused by the filter: lookup-failed.",
                _ => "On the list, but refused.",
            };
            journal.add_all(events).unwrap();
            journal.tell_waiting().unwrap();
            let told: Vec<_> = journal.hints.iter().map(|h| &h.reason[..]).collect();
            assert_eq!(told, [reason]);
            assert_eq!(journal.hints[0].allow_command, "");
        }
    }

    /// Its message may name folders of the owner, and the agent must not learn those.
    #[test]
    fn an_error_of_sandyard_is_in_the_log_and_nowhere_else() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let (mut reader, errors) = io::pipe().unwrap();
        let mut journal = Journal {
            errors: Some(never_waiting(&errors.into()).unwrap()),
            ..journal(dir.path())
        };
        let time = Timestamp::from_unix_ms(0);
        let message = "Could not read \"/home/owner/secret\".".to_owned();
        journal.add(LogEvent::Problem { time, message }).unwrap();
        // The control: a blocked name after it reaches all three places.
        journal.add(blocked(443)).unwrap();
        journal.tell_waiting().unwrap();
        journal.errors = None;
        let mut printed = String::new();
        reader.read_to_string(&mut printed).unwrap();
        let hints = format!("{:?}", journal.hints);
        let for_the_agent = fs::read_to_string(&journal.blocked).unwrap();
        for text in [printed, hints, for_the_agent] {
            assert!(text.contains("shop.example"), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
        let log = fs::read_to_string(journal.file.unwrap().path).unwrap();
        assert!(log.contains("/home/owner/secret"), "{log}");
    }

    /// Otherwise the yard would go on, and nobody would know what it connects to.
    #[test]
    fn a_full_log_is_an_error_wherever_an_event_comes_from() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = journal(dir.path());
        let long = || LogEvent::Problem {
            time: Timestamp::from_unix_ms(0),
            message: "\\".repeat(300),
        };
        let full = |result: SandyardResult<()>| {
            assert_eq!(result.unwrap_err().kind, RefusalKind::LogLimitExceeded);
        };
        let size = serde_json::to_string(&long()).unwrap().len() as u64;
        let room = crate::types::DEFAULT_LOG_MAX_BYTES / size;
        // The control: there is place for almost all of that.
        for _ in 0..room / 10 * 9 {
            journal.add(long()).unwrap();
        }
        full((0..room).try_for_each(|_| journal.add(long())));

        let (pipe, mut filter) = io::pipe().unwrap();
        let line = serde_json::to_string(&long()).unwrap() + "\n";
        filter.write_all(line.as_bytes()).unwrap();
        full(Events::new(pipe).read(&mut journal));

        // The last look, after a command that has ended by itself.
        let session = dir.path().join("nono/audit/session");
        fs::create_dir_all(&session).unwrap();
        let name = "x".repeat(250);
        let event = format!(
            r#"{{"event":{{"type":"network","event":{{"decision":"deny","port":443,"target":"{name}","timestamp_unix_ms":0}}}}}}"#
        );
        // Short lines may still have had their place.
        let lines: String = (0..50)
            .map(|n| event.replacen("xxxx", &format!("{n:04}"), 1) + "\n")
            .collect();
        fs::write(session.join("audit-events.ndjson"), lines).unwrap();
        let mut record = NonoRecord::new(File::open(dir.path()).unwrap().into());
        let mut reason = EndReason::CommandExited;
        let wrong = journal.last_look(&mut record, &mut reason);
        assert!(
            matches!(wrong, Some(NonoAuditStatus::Truncated { .. })),
            "{wrong:?}"
        );
        assert_eq!(reason, EndReason::LogLimitExceeded);

        // The same for the line about the output that nobody took.
        let mut reason = EndReason::CommandExited;
        journal.note_rest(Ok(false), &mut reason);
        assert_eq!(reason, EndReason::CommandExited);
        (0..50).for_each(|_| journal.note_rest(Ok(true), &mut reason));
        assert_eq!(reason, EndReason::LogLimitExceeded);
    }

    /// The first reason stays, and the log has the lost output beside it.
    #[test]
    fn an_output_without_an_end_is_not_the_reason_of_the_end() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = journal(dir.path());
        let mut reason = EndReason::DiskReserveLow;
        journal.note_rest(Err(internal("planted")), &mut reason);
        assert_eq!(reason, EndReason::DiskReserveLow);
        let log = journal.file.as_ref().unwrap().path.clone();
        let text = fs::read_to_string(log).unwrap();
        assert!(
            text.lines().count() == 1 && text.contains(REST_DROPPED),
            "{text}"
        );
    }

    /// The log can lie on the disk that the yard has filled, so nothing goes there before the stop.
    #[test]
    fn held_events_and_the_text_of_an_error_are_not_written_before_the_stop() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.journal = journal(dir.path());
        let log = s.journal.file.as_ref().unwrap().path.clone();
        let written = || {
            let text = fs::read_to_string(&log).unwrap();
            let events = text.lines().map(|line| serde_json::from_str(line).unwrap());
            events.collect::<Vec<LogEvent>>()
        };
        s.journal.hold();
        s.session.record_session_event(SessionEvent::Attached);
        s.session.record_session_event(SessionEvent::Detached);
        s.note_sessions().unwrap();
        let (reason, problem) = s.explain(internal("planted"));
        assert_eq!(reason, EndReason::SupervisorError);
        assert_eq!(problem.as_deref(), Some("planted"));
        assert_eq!(written(), []);
        s.journal.release().unwrap();
        let events = written();
        assert!(
            matches!(
                &events[..],
                [LogEvent::Attached { .. }, LogEvent::Detached { .. }]
            ),
            "{events:?}"
        );
        // An order to stop is the reason, and then the error explains nothing.
        s.bell.ring.write_all(&[DISK]).unwrap();
        let (reason, problem) = s.explain(internal("planted"));
        assert_eq!((reason, problem), (EndReason::DiskReserveLow, None));
    }

    /// The last line then only says that the log is not complete, so the reason stands above it.
    #[test]
    fn a_full_log_at_a_stop_is_told_beside_the_reason_of_the_stop() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.journal = journal(dir.path());
        let line = || LogEvent::Problem {
            time: Timestamp::from_unix_ms(0),
            message: "\\".repeat(300),
        };
        while s.journal.add(line()).is_ok() {}
        // Not even a short line has its place then.
        let short = || LogEvent::Detached {
            time: Timestamp::from_unix_ms(0),
        };
        while s.journal.add(short()).is_ok() {}
        s.bell.ring.write_all(&[DISK]).unwrap();
        assert_eq!(s.bell.heard(), Some(EndReason::DiskReserveLow));
        s.journal.hold();
        (0..50).for_each(|_| s.journal.add(line()).unwrap());
        let mut reason = EndReason::DiskReserveLow;
        s.note_held(&mut reason);
        assert_eq!(reason, EndReason::LogLimitExceeded);
        let log = s.journal.file.as_mut().unwrap();
        note_first_reason(log, EndReason::DiskReserveLow).unwrap();
        let detail = "\\".repeat(300);
        let end = LogEvent::End {
            time: Timestamp::from_unix_ms(0),
            reason,
            exit_code: None,
            nono_audit: NonoAuditStatus::Truncated { detail },
        };
        let path = s.journal.file.as_ref().unwrap().path.clone();
        s.journal.add(end).unwrap();
        let text = fs::read_to_string(path).unwrap();
        let mut last = text.lines().rev();
        assert!(last.next().unwrap().contains("log-limit-exceeded"));
        let told = last.next().unwrap();
        assert!(
            told.contains("The first reason for the end: disk-reserve-low."),
            "{told}"
        );
    }

    /// Nobody may get into a yard that has been stopped, also while its socket is still there. And
    /// whoever came just before that hears it.
    #[test]
    fn a_stopped_yard_lets_nobody_in_and_answers_who_waits() {
        use crate::terminal::{open_attach_session, open_exec_session, run_exec_collect};
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let socket = s.spec.socket_path.clone();
        s.session.enable_requests().unwrap();
        let exec = || open_exec_session(&socket, &["true".to_owned()], false, false);
        let waits = exec().unwrap();
        // The control: the door is open, and the request comes in.
        let mut request = [watch(Some(&s.session.request_poll_fd()), libc::POLLIN)];
        wait(&mut request, Some(Duration::from_secs(5)), None).unwrap();
        assert_ne!(request[0].revents, 0);

        let answer = s.session.close_door();
        answer.recv_timeout(Duration::from_secs(5)).unwrap();
        s.turn_away();
        let refusal = run_exec_collect(waits, b"").unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
        assert_eq!(refusal.message, "The yard is no longer running.");

        assert_eq!(exec().unwrap_err().kind, RefusalKind::YardStopped);
        let refusal = open_attach_session(&socket, false).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::YardStopped);
        assert!(socket.exists());
        s.session.close_listener();
        assert!(!socket.exists());
    }

    /// A killed yard leaves a half line, and a broken line can come at any time.
    #[test]
    fn the_names_before_the_damage_of_a_record_are_not_lost() {
        let line = |name: &str| {
            let event = r#""decision":"deny","port":443,"timestamp_unix_ms":0"#;
            format!(
                "{{\"event\":{{\"type\":\"network\",\"event\":{{{event},\"target\":\"{name}\"}}}}}}\n"
            )
        };
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for damage in [&line("half.test")[..40], "no JSON\n"] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let session = dir.path().join("nono/audit/session");
            fs::create_dir_all(&session).unwrap();
            let file = session.join("audit-events.ndjson");
            fs::write(&file, line("one.test") + &line("two.test") + damage).unwrap();
            let mut record = NonoRecord::new(File::open(dir.path()).unwrap().into());
            let mut journal = journal(dir.path());
            let e = journal.finish(&mut record).unwrap_err();
            assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
            let log = fs::read_to_string(journal.file.unwrap().path).unwrap();
            let logged: Vec<_> = log.lines().map(|l| l.contains(".test\"")).collect();
            assert_eq!(logged, [true; 2], "{damage:?}: {log}");
            let hosts: Vec<_> = journal.hints.iter().map(|hint| &hint.host[..]).collect();
            assert_eq!(hosts, ["one.test", "two.test"], "{damage:?}");
        }
    }

    #[test]
    fn the_supervisor_is_earlier_than_systemd() {
        for (limit, own) in [(30, 28_500), (60, 57_000), (43_200, 43_185_000)] {
            assert_eq!(own_time_limit(limit), Duration::from_millis(own));
        }
    }

    #[test]
    fn wall_end_requires_the_starters_exit_frame_when_the_command_ran() {
        use std::os::unix::process::ExitStatusExt;

        let exited = |code: i32| ExitStatus::from_raw((code & 0xff) << 8);
        let killed = ExitStatus::from_raw(libc::SIGKILL);

        assert_eq!(
            classify_wall_end(killed, true, CommandStart::Running, None, Some(0)).unwrap(),
            (EndReason::WallDied, None)
        );
        assert_eq!(
            classify_wall_end(exited(137), false, CommandStart::Running, None, None).unwrap(),
            (EndReason::NonoDied, None)
        );
        assert_eq!(
            classify_wall_end(
                exited(127),
                true,
                CommandStart::NotStarted {
                    errno: libc::ENOENT
                },
                None,
                None,
            )
            .unwrap(),
            (EndReason::CommandNotStarted, Some(127))
        );
        // When the command ran and the starter reported its exit code, the run ended cleanly.
        assert_eq!(
            classify_wall_end(exited(137), true, CommandStart::Running, None, Some(137)).unwrap(),
            (EndReason::CommandExited, Some(137))
        );
        // When the starter was killed (`nono` still wrote `session.json` and exited 137, but no
        // agent-exit frame ever came), the supervisor fails closed instead of calling it `CommandExited`.
        let err = classify_wall_end(exited(137), true, CommandStart::Running, None, None)
            .expect_err("missing agent-exit frame must fail closed");
        assert_eq!(reason_of(&err), EndReason::SupervisorError);
        assert!(
            err.message
                .contains("starter in the yard ended before the command")
        );

        let broken = classify_wall_end(
            exited(0),
            true,
            CommandStart::Running,
            Some("broken frame"),
            Some(0),
        )
        .expect_err("broken starter link must fail closed");
        assert_eq!(reason_of(&broken), EndReason::SupervisorError);
    }

    #[test]
    fn published_listeners_hook_bridges_loopback_and_cuts_on_unpublish() {
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::net::UnixStream;

        let (sup_sock, starter_sock) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(sup_sock).unwrap();
        let mut starter_end = crate::frames::FrameLink::new(starter_sock).unwrap();
        let mut listeners = PublishedListeners::default();

        assert_eq!(
            listeners
                .publish(PublishSpec {
                    host_port: Some(0),
                    yard_port: 3000,
                })
                .unwrap_err()
                .kind,
            RefusalKind::InvalidCommand
        );
        let (_, published) = (0..16)
            .find_map(|_| {
                let candidate = TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                listeners
                    .publish(PublishSpec {
                        host_port: Some(candidate),
                        yard_port: 3000,
                    })
                    .ok()
            })
            .expect("bind published loopback port");
        let host_port = match published {
            LogEvent::Published {
                host_port,
                yard_port: 3000,
                ..
            } => host_port,
            other => panic!("unexpected event: {other:?}"),
        };

        let mut client = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
        let mut pfds = Vec::new();
        let (ls_start, ls_end) = listeners.push_poll_fds(&mut pfds, &starter);
        wait(&mut pfds, Some(Duration::from_secs(2)), None).unwrap();
        listeners.drive(&pfds[ls_start..ls_end], &mut starter);

        starter_end.read_available().unwrap();
        let ch = match starter_end.next_frame().unwrap().unwrap() {
            crate::frames::Frame::OpenPort {
                channel,
                port: 3000,
            } => channel,
            other => panic!("expected OpenPort frame, got {other:?}"),
        };
        starter_end
            .enqueue(crate::frames::Frame::Opened { channel: ch })
            .unwrap();
        starter_end.flush().unwrap();

        let mut drive_fds = Vec::new();
        let (st_start, watched) = starter.push_poll_fds(&mut drive_fds);
        wait(&mut drive_fds, Some(Duration::from_secs(2)), None).unwrap();
        starter.drive(&watched, &drive_fds[st_start..]).unwrap();

        client.write_all(b"ping").unwrap();
        let mut drive_fds = Vec::new();
        let (st_start, watched) = starter.push_poll_fds(&mut drive_fds);
        wait(&mut drive_fds, Some(Duration::from_secs(2)), None).unwrap();
        starter.drive(&watched, &drive_fds[st_start..]).unwrap();

        starter_end.read_available().unwrap();
        match starter_end.next_frame().unwrap().unwrap() {
            crate::frames::Frame::Data { channel, data } => {
                assert_eq!((channel, data.as_slice()), (ch, &b"ping"[..]));
            }
            other => panic!("expected Data frame, got {other:?}"),
        }

        // Accept a second connection that has NOT received `Opened` yet when `unpublish` runs,
        // while `Opened` + banner `Data` from the starter are already in flight.
        let _client2 = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
        let mut pfds = Vec::new();
        let (ls_start, ls_end) = listeners.push_poll_fds(&mut pfds, &starter);
        wait(&mut pfds, Some(Duration::from_secs(2)), None).unwrap();
        listeners.drive(&pfds[ls_start..ls_end], &mut starter);

        starter_end.read_available().unwrap();
        let ch2 = match starter_end.next_frame().unwrap().unwrap() {
            crate::frames::Frame::OpenPort {
                channel,
                port: 3000,
            } => channel,
            other => panic!("expected second OpenPort frame, got {other:?}"),
        };

        let (removed, mut unpub_events) = listeners
            .unpublish(
                PublishSpec {
                    host_port: Some(host_port),
                    yard_port: 3000,
                },
                &mut starter,
            )
            .unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].cut, 2);
        let unpub = unpub_events.pop().unwrap();
        assert!(matches!(
            unpub,
            LogEvent::Unpublished {
                host_port: hp,
                yard_port: 3000,
                ..
            } if hp == host_port
        ));

        // Starter had already sent `Opened` + `Data` for `ch2` before seeing `Close`; the link
        // must absorb them cleanly without breaking.
        starter_end
            .enqueue(crate::frames::Frame::Opened { channel: ch2 })
            .unwrap();
        starter_end
            .enqueue(crate::frames::Frame::Data {
                channel: ch2,
                data: b"banner".to_vec(),
            })
            .unwrap();
        starter_end
            .enqueue(crate::frames::Frame::Close { channel: ch2 })
            .unwrap();
        starter_end.flush().unwrap();

        starter.poll_incoming().unwrap();
        assert!(starter.is_usable());
        assert_eq!(starter.broken_reason(), None);

        starter_end.read_available().unwrap();
        let mut closed = Vec::new();
        while let Some(frame) = starter_end.next_frame().unwrap() {
            if let crate::frames::Frame::Close { channel } = frame {
                closed.push(channel);
            }
        }
        assert_eq!(closed, vec![ch, ch2]);
    }

    #[test]
    fn stat_is_live_nono_rejects_zombie_and_exit_dead() {
        for live in [
            "42 (nono) R 1 2 3",
            "42 (nono) S 1 2 3",
            "42 (nono) D 1 2 3",
            "42 (nono) T 1 2 3",
            "42 (nono) t 1 2 3",
            "42 (nono) I 1 2 3",
        ] {
            assert!(stat_is_live_nono(live), "expected live state: {live}");
        }
        for dead in [
            "42 (nono) Z 1 2 3",
            "42 (nono) X 1 2 3",
            "42 (nono) x 1 2 3",
            "42 (nono) ",
            "42 (other) S 1 2 3",
            "",
        ] {
            assert!(!stat_is_live_nono(dead), "expected non-live state: {dead}");
        }
    }
}
