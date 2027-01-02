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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::guidance::{Inventory, ReadOnlyFolder, Route, SyncedRef, ToolFolder, Variable};
use crate::routes::RouteKind;
use std::sync::mpsc;

#[doc(hidden)]
pub mod closed;
#[doc(hidden)]
pub mod delivery;
use delivery::{Delivery, Next, Source};

use crate::conda::{OpenPixi, PixiStart};
use crate::control::{ControlListener, ControlRequest, ControlResponse};
use crate::copy::create_initial_copy;
use crate::doorway::{
    DoorwayProcess, WallKiller, create_handoff_socketpair, programs_dir, spawn_doorway_wall,
};
use crate::filter::{
    FilterHandle, FilterRoutes, KEY_ROUTE_ONLY, WITHOUT_A_NAME, WatchedRules,
    spawn_filter_with_routes,
};
use crate::folders::{
    anchor, child, ensure_private_dir, error, mkdir, open_checked_dir, open_checked_file, pinned,
    remove_child, remove_dir_no_follow,
};
use crate::hints::{
    MAX_HINTS, Moment, blocked_hint, format_owner_hint_at, is_about, is_no_refusal,
    is_npm_registry, npm_apt_hint, same_server, write_agent_blocked_file_at,
};
use crate::keys::{KeysHold, hold_key_metadata};
use crate::log::{LogWriter, note_first_reason, open_run_log, record_event};
use crate::logins::check_no_github_logins;
use crate::memory::MemoryWatch;
use crate::nono::{
    FOR_THE_COMMAND, NONO_RULE, NameCheck, NonoRecord, build_nono_args, locate_and_verify_nono,
    place_in_yard, write_profile_with_routes,
};
use crate::nono_words::{PROGRAM, STARTER};
use crate::printed::{self, here, here_for};
use crate::publish::PublishedListeners;
use crate::reserve::{ReserveMonitor, Trouble, check_disk_above_reserve, start_disk_monitor};
use crate::routes::{
    KeyOfServer, PUSHING_CLOSED, RouteHandle, RoutePlan, RouteSpec, key_of_server,
    plan_told_routes, route_link, spawn_route_process,
};
use crate::rules::{
    DENIALS_LOCK_WAIT, DenialScope, DenialSets, ExclusionsHold, FileStamp, RULES_STAMPS,
    checksum_effective_rules, hold_exclusions, load_rules_of_a_start, reload_effective_rules,
    rules_stamps, validate_listed_server, validate_server_target,
};
use crate::run::check_variables;
use crate::run::texts::{
    INPUT_CUT, MORE_TIME, OUTPUT_DROPPED, REST_DROPPED, allowed_during_start, closed_during_start,
    more_allowed_during_start,
};

use crate::presets::codex::{is_release, open_release, release_to_show};
use crate::presets::refuse_program_in_the_project;
use crate::run::throwaway::note_left;
use crate::service::{
    forget_yard_service, read_start_spec, service_result, stop_yard_service, unit_name_for_run,
    unit_of_supervisor, verify_membership,
};
use crate::socket_wall::{OWN_SOCKETS, SocketWall};
use crate::starter::{
    CommandStart, ImportOutcome, StartLink, StarterEvent, StarterLink, build_plan_env_with,
    plan_env_names_with,
};
use crate::terminal::{
    AcceptedRunRequest, Caller, EndedBy, ExecRelay, ReadyState, RunSocketRequest, SessionEvent,
    TerminalSession, YardEnd, create_supervisor_io, has_reader, wait, wait_in_time, watch,
    write_port_opened, write_refusal_best_effort,
};
use crate::tools::{Owner, refuse_tools_in_the_project, validate_tool_dirs};
use crate::types::{
    AgentStatus, AllowedServer, BlockedHint, CheckedDir, CheckedFile, CheckedHandle, ClosedReason,
    ConnectionDecision, DeliveryStatus, EndReason, EventSource, FilterSpec,
    INSIDE_BLOCKED_HINT_FILE, LogEvent, MemoryCause, MemoryHeld, MountAccess, MountPlan,
    NonoAuditStatus, OfflinePlan, OfflineYardSpec, ProjectIdentity, ProjectRules, PublishSpec,
    Refusal, RefusalKind, RunEnd, RunId, RunMode, RunOutcome, RunOverrides, SandyardPaths,
    SandyardResult, SupervisorMessage, SupervisorRoleArgs, SupervisorStartSpec, Timestamp,
    VerifiedMount, WallInputs, YardId,
};
use crate::update::{NOT_NEEDED, update_copy};
use crate::wall::{
    INSIDE_CA_BUNDLE, build_mount_plan_showing, detect_ca_bundle, env_for_a_test, open_root_dir,
    prepare_placeholders_with_git_route, protected_paths_for_run, read_only_places,
};
use crate::yards::{
    self, YardLock, check_same_folder, check_same_yard, find_open_yard_to_look_at, identify_project,
};

/// What a run answers over `RUN.ctl` to an `allow` that it does not take at once. `sandyard allow`
/// tells the owner the reason; nothing else reads these words.
pub const NOT_LIVE: &str = "not-live";
pub const NOT_ON_THIS_LIST: &str = "not-on-this-list";
/// `allow` for a server that this run never reaches directly, because of a key route or pushing.
pub const ONLY_A_ROUTE: &str = "only-a-route";
/// `allow --until-stop` naming a run other than this one.
pub const NOT_THIS_RUN: &str = "not-this-run";
/// `allow --until-stop` before the command runs with its filter.
pub const NOT_READY: &str = "not-ready";
/// `allow --until-stop` for a run that is already stopping.
pub const STOPPING: &str = "stopping";
/// `allow --until-stop` for a server that is not among the last servers that this run's filter
/// refused as off its list. No time counts: see [`MAX_REFUSED_SERVERS`].
pub const NO_BLOCK_SEEN: &str = "no-block-seen";
/// `allow --until-stop` for a server that the Git route of this run alone reaches while pushing
/// is on.
pub const CLOSED_FOR_PUSHING: &str = "closed-for-pushing";
/// `allow` or `allow --until-stop` for a preset's own cloud or sign-in server that stays closed
/// because this run uses a model server.
pub const CLOSED_FOR_MODEL: &str = "closed-for-model";
/// `allow --until-stop` for a server that the owner denied for every yard.
pub const DENIED_GLOBALLY: &str = "denied-globally";
/// `allow --until-stop` for a server that the owner denied for this project.
pub const DENIED_FOR_PROJECT: &str = "denied-for-project";
/// `allow --until-stop` for a server that the owner denied for this yard.
pub const DENIED_FOR_YARD: &str = "denied-for-yard";
/// `allow --until-stop` while another command of Sandyard holds the exclusions.
pub const EXCLUSIONS_BUSY: &str = "exclusions-busy";
/// `allow --until-stop` while the exclusions cannot be read.
pub const EXCLUSIONS_UNREADABLE: &str = "exclusions-unreadable";
/// `allow --until-stop` while another command of Sandyard holds the key bindings.
pub const KEYS_BUSY: &str = "keys-busy";
/// `allow --until-stop` while the key bindings cannot be read.
pub const KEYS_UNREADABLE: &str = "keys-unreadable";
/// `allow --until-stop` for a server that a key granted to this project is bound to.
pub const OPENS_A_KEY: &str = "opens-a-key";
/// `allow --until-stop` for a server that a key of no project yet is bound to.
pub const KEY_WITHOUT_PROJECT: &str = "key-without-project";
/// The rule with which the filter refuses a server that is not on the run's list.
const FILTER_NOT_ON_LIST: &str = "not-on-list";
/// How many servers that the filter refused this run remembers for `allow --until-stop`. The
/// oldest is forgotten first, and then needs another refused attempt. A remembered one stays
/// until it is opened or denied, however long ago it was refused: the owner answers `yes` for
/// each opening.
const MAX_REFUSED_SERVERS: usize = 64;
/// How long `allow --until-stop` waits for each of the two locks.
const UNTIL_STOP_LOCK_WAIT: Duration = Duration::from_millis(200);
/// From the first lock of `allow --until-stop` to the filter's answer, both lock waits
/// included. The owner's command waits 1.5 s for its answer.
const UNTIL_STOP_TIME: Duration = Duration::from_secs(1);
/// What must be left of it for the filter. With less the filter is not asked at all, because a
/// late answer ends the run, and a busy store is no reason for that.
const UNTIL_STOP_FILTER_TIME: Duration = Duration::from_millis(500);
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
/// How long the first start waits for the folder of all yards before the command goes on under the
/// temporary name.
const FINAL_NAME_TIME: Duration = Duration::from_secs(2);
/// When the rules on disk could not be read, the next look at them comes this much later.
const RULES_RETRY_TIME: Duration = Duration::from_millis(100);
/// How long the last look at the rules waits for a command that holds the exclusions, when a rule has
/// changed. Only when the command in the yard has ended by itself, see
/// [`Supervisor::last_look_at_the_rules`].
const LAST_LOOK_WAIT: Duration = Duration::from_secs(2);
/// How often it tries meanwhile, and looks whether somebody has ordered the end.
const LAST_LOOK_PAUSE: Duration = Duration::from_millis(20);
/// How long `allow` may hold up a running yard while another command changes the exclusions.
const ALLOW_LOCK_WAIT: Duration = Duration::from_millis(500);
/// How many servers that were allowed during the start get a line of their own.
const START_NEWS: usize = 20;
/// How long the killed processes of a yard may take to vanish. Usually it is a moment.
const VANISH_TIME: Duration = Duration::from_secs(5);
/// The end of a starter that nothing else explains. It says nothing about nono, because the time of
/// the run can end the wait for it early.
const STARTER_CAME_FIRST: &str =
    "The starter in the yard closed its connection before the command ended.";
/// The thread at the door answers at once, and it never waits for a disk.
const DOOR_TIME: Duration = Duration::from_secs(1);
/// Short wait for `wall` to become waitable when the starter has stopped a delivery or failed after
/// the start. What ended the yard does not depend on it, see [`Supervisor::cause`].
const STARTER_WALL_GRACE: Duration = Duration::from_millis(200);
const REQUEST_MS: u64 = 5_000;
const LOOKUP_MS: u64 = 5_000;

/// What has just been done. The tests force a failure, or kill the supervisor, after each one.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The supervisor has the rules that the launcher has read, and no other command sees the run.
    Unseen,
    /// `RUN.ctl` is bound and `.lock` names this run, before the rules on disk are read again.
    Published,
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
    /// The yard has checked a delivery of commits. The last looks and the go-ahead are missing.
    SyncReady,
    /// The yard has the go-ahead to publish it.
    SyncConfirmed,
    /// While the yard runs, again and again: the supervisor asks next whether the wall has ended.
    AskWall,
    /// It has asked, and reads next what the starter has sent.
    WallAsked,
    /// The starter has ended without a code. The supervisor waits next for nono.
    StarterGone,
    /// This wait is over, and nono still runs.
    NonoWentOn,
    /// The run ends, and the wall is stopped next.
    StopWall,
    /// The wall was stopped, and nothing about the end is written yet.
    WallStopped,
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
    type Request = (SandyardPaths, u64, String, Option<(u64, u64)>);
    let (paths, app_id, repository, known_ids): Request =
        serde_json::from_slice(&request).map_err(|_| internal("Invalid rule request."))?;
    let answer = crate::push::github::check_rule_for_app(&paths, app_id, &repository, known_ids);
    serde_json::to_writer(io::stdout(), &answer)
        .map_err(|_| internal("Cannot send rule check result."))?;
    Ok(0)
}

fn check_in_child(
    paths: &SandyardPaths,
    app_id: u64,
    repository: &str,
    known_ids: Option<(u64, u64)>,
) -> SandyardResult<u32> {
    let request = serde_json::to_vec(&(paths, app_id, repository, known_ids))
        .map_err(|_| internal("Invalid rule check paths."))?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("internal-rule-check");
    rule_reply(cmd, request, Duration::from_secs(90))
}

/// The answer of the check: how many of its short-lived tokens GitHub did not revoke.
fn rule_reply(mut cmd: Command, request: Vec<u8>, limit: Duration) -> SandyardResult<u32> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let parent = std::process::id();
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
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
            let _ = end_group(&mut child);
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

/// Writes the log line about tokens of the rule check that GitHub did not revoke, also when the
/// check refused: then the line is written before the start ends, and the refusal of the check
/// stays the answer, whatever happens to the line.
fn log_kept_rule_tokens(
    checked: SandyardResult<u32>,
    mut add: impl FnMut(LogEvent) -> SandyardResult<()>,
) -> SandyardResult<()> {
    use crate::push::github::{rule_tokens_not_revoked, rule_tokens_not_revoked_in};
    let note = match &checked {
        Ok(kept) => rule_tokens_not_revoked(*kept),
        Err(refusal) => rule_tokens_not_revoked_in(refusal),
    };
    let written = note.map_or(Ok(()), |message| {
        let time = Timestamp::now();
        add(LogEvent::Problem { time, message })
    });
    checked?;
    written
}

fn internal(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| internal(format!("Could not {what}: {e}."))
}

/// How many open files the table of the supervisor holds from the start. A start needs about 70.
const OPEN_FILES: RawFd = 256;

/// Lets the table of open files grow before there is a second thread. The kernel makes it larger at
/// 64 open files, and with more than one thread that open waits until every processor has let go of
/// the old table. That took 20 to 30 ms of a start on Debian 13. The table never shrinks again.
/// Nothing depends on it, so an error only means that the start is not faster.
fn widen_file_table() {
    if let Ok(null) = File::open("/dev/null") {
        // SAFETY: `null` is open, and the call only makes a new number for it.
        let last = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, OPEN_FILES - 1) };
        if last >= 0 {
            // SAFETY: the call above returned this new descriptor, and nothing else owns it.
            drop(unsafe { OwnedFd::from_raw_fd(last) });
        }
    }
}

/// Entry point for the hidden `internal-supervisor` role (main process of the systemd service).
pub fn run_supervisor_role(args: &SupervisorRoleArgs) -> SandyardResult<RunOutcome> {
    run_with_steps(args, &mut |_| Ok(()))
}

/// [`run_supervisor_role`] with something to do after each step, for the tests.
#[doc(hidden)]
pub fn run_with_steps(args: &SupervisorRoleArgs, after: After) -> SandyardResult<RunOutcome> {
    let clock = RunClock::start(boot_time);
    widen_file_table();
    let bell = Bell::new().map_err(failed("prepare for the order to stop"))?;
    let spec = read_start_spec(&args.spec_path)?;
    if spec.run_id != args.run_id {
        return Err(internal("The start file belongs to another run."));
    }
    printed::set(spec.place.clone());
    let mut session = create_supervisor_io(&spec.socket_path, spec.mode, spec.has_tty)?;
    session.set_run_id(spec.run_id.clone());
    let is_test = spec.mode == RunMode::Test;
    if is_test || spec.mode == RunMode::WaitedFor {
        session.watch_caller(caller(&bell, &spec)?);
    }
    let base = spec.layout.staging_dir.as_ref();
    let base = base.unwrap_or(&spec.layout.yard_dir);
    // Nothing is done in the yard without its lock. It is held until this process ends.
    let paths = yards::resolved(&spec.paths)?;
    let agents = paths.yard_dir(&spec.layout.yard_id).join(".lock");
    let (lock, agents) =
        session.receive_locks(&base.join(".lock"), is_test.then_some(agents.as_path()))?;
    // Before anything is done for this run, and the launcher hears why.
    let agent = closed::check(&spec, SandyardPaths::from_env)
        .and_then(|()| agents.map(closed::Agent::of).transpose());
    let agent = match agent {
        Ok(agent) => agent,
        Err(refusal) => {
            let refused = refusal.clone();
            let _ = session.send_message(&SupervisorMessage::Refused { refusal });
            return Ok(RunOutcome::Refused(refused));
        }
    };
    let run_dir = spec.paths.runtime_dir.join(spec.run_id.as_str());
    let disk_backed = !spec.effective_rules.checksum_sha256.is_empty();
    let supervisor = Supervisor {
        time: own_time_limit(spec.effective_rules.rules.limits.runtime_limit_secs),
        clock,
        bell,
        session,
        control: None,
        disk_backed,
        disk_stamps: [None; RULES_STAMPS],
        rules_unread: None,
        recent_disk_denies: HashMap::new(),
        run_dir,
        journal: Journal::default(),
        after,
        spec,
        lock,
        agent,
        routes: RoutePlan::default(),
        delivery: None,
        starter_was_first: false,
        guide: None,
        listeners: PublishedListeners::default(),
        start_failure: EndReason::StartRefused,
        pending: false,
        left_behind: false,
        model_turned_off: false,
        list_of_launcher: Vec::new(),
        allowed_meanwhile: Vec::new(),
        cut_inputs: Vec::new(),
    };
    supervisor.run()
}

/// The two things that the program can say which waits for this run. The mark for a dead one lies beside
/// the socket of the run, in memory, so that no disk holds it up.
fn caller(bell: &Bell, spec: &SupervisorStartSpec) -> SandyardResult<Caller> {
    let ring = bell.ring.try_clone().map_err(failed("copy a pipe"))?;
    let mark = spec.paths.run_alone_path(&spec.run_id);
    Ok(Caller {
        stop: Box::new(move || {
            let _ = (&ring).write(&[STOP]);
        }),
        gone: Box::new(move || {
            // The time limit ends the run also without it.
            let _ = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(mark);
        }),
    })
}

/// `HEAD`, every commit-bearing ref of the copy (branches, tags, stashes, remote refs,
/// `refs/sandyard`, etc.), the reflog of `refs/stash`, and the `HEAD` of every worktree of the
/// copy, recorded while nothing runs in it. The copy is the agent's, so its Git is asked behind
/// the same walls as for an update.
fn start_tips_of_the_copy(
    spec: &SupervisorStartSpec,
    nono: &CheckedFile,
    scratch: &Path,
) -> SandyardResult<crate::offline::TaskStartTips> {
    use crate::offline::{
        ALL_REFS_FORMAT, MAX_TASK_REFS_BYTES, TaskStartTips, parse_all_ref_tips,
        parse_worktree_heads,
    };
    let copy = &spec.layout.copy_dir;
    let parts = copy.parent().zip(copy.file_name());
    let (parent, name) = parts.ok_or_else(|| internal("The copy has no name."))?;
    let ask = |args: &[&str], limit: u64| {
        crate::offline::run(
            OfflineYardSpec {
                plan: OfflinePlan::Read,
                work_dir: open_checked_dir(parent, name.as_ref())?,
                command: crate::safe_git::offline_command(args),
                limits: spec.effective_rules.rules.limits.clone(),
                time_limit: START_TIME,
            },
            nono,
            scratch,
            |reader| crate::offline::bounded(reader, limit),
        )
    };
    let head_answer = ask(&["rev-parse", "-q", "--verify", "HEAD^{commit}"], 100)?;
    let head = String::from_utf8_lossy(head_answer.stdout.trim_ascii()).to_ascii_lowercase();
    if head_answer.status_code != 0
        || !head_answer.stderr.trim_ascii().is_empty()
        || !TaskStartTips::is_hex_commit(&head)
    {
        return Err(internal("Git did not name the commit of the copy."));
    }
    let format = format!("--format={ALL_REFS_FORMAT}");
    let refs_answer = ask(&["for-each-ref", &format], MAX_TASK_REFS_BYTES)?;
    if refs_answer.status_code != 0 || !refs_answer.stderr.trim_ascii().is_empty() {
        return Err(internal("Git did not list the refs of the copy."));
    }
    let (oids, has_stash) = parse_all_ref_tips(&refs_answer.stdout)
        .ok_or_else(|| internal("Git gave invalid ref commits."))?;
    let mut payload = head;
    for oid in oids {
        payload.push('\n');
        payload.push_str(&oid);
    }
    if has_stash {
        let stash_answer = ask(
            &[
                "log",
                "--no-mailmap",
                "--no-show-signature",
                "-g",
                "--format=%H",
                "refs/stash",
            ],
            MAX_TASK_REFS_BYTES,
        )?;
        if stash_answer.status_code != 0 || !stash_answer.stderr.trim_ascii().is_empty() {
            return Err(internal("Git did not list the stash reflog of the copy."));
        }
        let stash_text = std::str::from_utf8(&stash_answer.stdout)
            .map_err(|_| internal("Git gave non-UTF-8 stash reflog commits."))?;
        for line in stash_text.lines() {
            let oid = line.trim();
            if !oid.is_empty() {
                payload.push('\n');
                payload.push_str(oid);
            }
        }
    }
    let wt_answer = ask(
        &["worktree", "list", "--porcelain", "-z"],
        MAX_TASK_REFS_BYTES,
    )?;
    if wt_answer.status_code != 0 || !wt_answer.stderr.trim_ascii().is_empty() {
        return Err(internal("Git did not list the worktrees of the copy."));
    }
    let wt_oids = parse_worktree_heads(&wt_answer.stdout)
        .ok_or_else(|| internal("Git gave invalid worktree commits."))?;
    for oid in wt_oids {
        payload.push('\n');
        payload.push_str(&oid);
    }
    TaskStartTips::parse(&payload)
        .ok_or_else(|| internal("Git gave invalid or too many copy ref commits."))
}

/// Reads [`crate::siblings::Facts`] using the yard's current folder (its staging directory on a
/// first start before `finalize`, or `yard_dir` once finalized).
fn facts_of_active_layout(
    layout: &crate::types::YardLayout,
) -> SandyardResult<crate::siblings::Facts> {
    let mut active = layout.clone();
    active.yard_dir = yard_root(layout).to_path_buf();
    crate::siblings::Facts::of(&active)
}

/// The time of the run is the time that the owner gave, counted from the start of this process,
/// which is the start of the service. systemd ends the service only
/// [`crate::service::END_ROOM_SECS`] later, so the supervisor ends the yard first and the reason
/// reaches the launcher.
fn own_time_limit(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// The time since the start of the run, also while the computer slept. [`Instant`] stands still
/// during a sleep (it is `CLOCK_MONOTONIC`), so a time limit on it would come later by each sleep.
/// Linux counts the sleep in `CLOCK_BOOTTIME`. When that cannot be
/// read, the time awake still counts, and each sleep that was seen before.
#[derive(Clone)]
struct RunClock {
    began: Instant,
    boot_began: Option<Duration>,
    boot: fn() -> Option<Duration>,
    /// The last reading of `boot`, since the start, and when it was made. It is read at most once
    /// in [`RECORD_TIME`] of time awake.
    read: std::cell::Cell<Option<(Instant, Duration)>>,
}

impl RunClock {
    fn start(boot: fn() -> Option<Duration>) -> Self {
        Self {
            began: Instant::now(),
            boot_began: boot(),
            boot,
            read: std::cell::Cell::new(None),
        }
    }

    fn elapsed(&self) -> Duration {
        let now = Instant::now();
        let awake = now - self.began;
        let Some(boot_began) = self.boot_began else {
            return awake;
        };
        let last = self.read.get();
        let since_last = last.map_or(awake, |(at, all)| all + (now - at));
        let all = match last {
            Some((at, _)) if now - at < RECORD_TIME => since_last,
            _ => match (self.boot)() {
                Some(boot) => {
                    let all = boot.saturating_sub(boot_began);
                    self.read.set(Some((now, all)));
                    all
                }
                None => since_last,
            },
        };
        all.max(awake)
    }

    /// The moment of [`Instant`] at which `time` is over, as far as it is known now.
    fn deadline(&self, time: Duration) -> Instant {
        Instant::now() + time.saturating_sub(self.elapsed())
    }
}

/// `CLOCK_BOOTTIME`: the time since the computer started, with every sleep. It needs no file and no
/// memory, because the watch over the time asks when both may be short.
fn boot_time() -> Option<Duration> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is live and writable during the call.
    let done = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut now) };
    let secs = u64::try_from(now.tv_sec).ok()?;
    (done == 0).then(|| Duration::new(secs, now.tv_nsec as u32))
}

struct PlannedKey {
    name: String,
    grant_id: String,
    route: Route,
    host: String,
    port: u16,
}

impl PlannedKey {
    fn available(&self, paths: &crate::types::SandyardPaths) -> bool {
        crate::keys::load_stored_key(paths, &self.name).is_ok_and(|stored| {
            let binding = &stored.binding;
            crate::keys::key_allows_project(&stored, &self.grant_id)
                && binding.name == self.name
                && binding.host == self.host
                && binding.port == self.port
        })
    }
}

struct PlannedPush {
    generation: Option<u64>,
    app_id: Option<u64>,
    project: String,
    grant_id: String,
    yard: crate::types::YardId,
    repository: String,
    pulls: bool,
}

impl PlannedPush {
    fn available(&self, paths: &crate::types::SandyardPaths) -> bool {
        crate::push::github::Permission {
            paths,
            project_id: &self.project,
            grant_id: &self.grant_id,
            yard: &self.yard,
            repository: &self.repository,
            app_id: self.app_id,
            generation: self.generation,
        }
        .check()
        .is_ok()
    }
}

#[derive(Default, Clone, PartialEq)]
struct Available {
    keys: Vec<Route>,
    push: bool,
    pulls: bool,
}

struct RouteStatus {
    updates: mpsc::Receiver<(Instant, Available)>,
    _stop: mpsc::Sender<()>,
    last: Instant,
}

fn stamp(path: &Path) -> Option<(u64, u64, u64, i64, i64, i64, i64)> {
    let m = fs::symlink_metadata(path).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

impl RouteStatus {
    fn start(spec: &SupervisorStartSpec, plan: &RoutePlan) -> io::Result<Option<Self>> {
        let mut keys = Vec::new();
        let mut push = None;
        let paths = spec.paths.clone();
        let base = paths.yards_dir.parent().ok_or_else(invalid_guide)?;
        let mut files = Vec::new();
        for route in &plan.routes {
            match &route.kind {
                RouteKind::Key {
                    key,
                    host,
                    port,
                    grant_id,
                    ..
                } => {
                    let route = Route::from_name(key).ok_or_else(invalid_guide)?;
                    let dir = base.join("keys");
                    let scoped = dir.join("scoped");
                    files.extend([
                        scoped.join(format!("{key}.json")),
                        scoped,
                        dir.join(format!("{key}.json")),
                        dir.join(format!(".pending.{key}")),
                        dir,
                    ]);
                    keys.push(PlannedKey {
                        route,
                        name: key.clone(),
                        grant_id: grant_id.clone(),
                        host: host.clone(),
                        port: *port,
                    });
                }
                RouteKind::Git {
                    generation,
                    project_id,
                    grant_id,
                    yard,
                    repository,
                    app_id,
                    ..
                } => {
                    let dir = base.join("push/projects");
                    let apps = base.join("push/apps");
                    files.extend([
                        base.join("push"),
                        dir.join(format!("{project_id}.json")),
                        dir,
                    ]);
                    if let Some(app_id) = app_id {
                        files.extend([apps.join(format!("{app_id}.json")), apps]);
                    }
                    let pulls = plan.routes.iter().any(
                        |r| matches!(&r.kind, RouteKind::Pulls(pr) if pr.repository == *repository),
                    );
                    push = Some(PlannedPush {
                        generation: *generation,
                        app_id: *app_id,
                        project: project_id.clone(),
                        grant_id: grant_id.clone(),
                        yard: yard.clone(),
                        repository: repository.clone(),
                        pulls,
                    });
                }
                _ => {}
            }
        }
        if files.is_empty() {
            return Ok(None);
        }
        files.sort();
        files.dedup();
        let (send, updates) = mpsc::sync_channel(2);
        let (stop, done) = mpsc::channel();
        // Never join a reader waiting for the key lock on the stop path. Dropping
        // both channels wakes it at the next send or wait.
        thread::Builder::new().name("guide".into()).spawn(move || {
            let stamps = || files.iter().map(|p| stamp(p)).collect::<Vec<_>>();
            let mut previous = Vec::new();
            let mut available = Available::default();
            loop {
                let now = Instant::now();
                let before = stamps();
                if before != previous {
                    available = Available::default();
                    if let Some(p) = &push {
                        available.push = p.available(&paths);
                        available.pulls = available.push && p.pulls;
                    }
                    for key in &keys {
                        if key.available(&paths) {
                            available.keys.push(key.route.clone());
                        }
                    }
                    if stamps() != before || now.elapsed() >= Duration::from_secs(1) {
                        available = Available::default();
                        previous.clear();
                    } else {
                        previous = before;
                    }
                }
                if send.send((now, available.clone())).is_err()
                    || !matches!(
                        done.recv_timeout(Duration::from_millis(750)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    )
                {
                    break;
                }
            }
        })?;
        Ok(Some(Self {
            updates,
            _stop: stop,
            last: Instant::now(),
        }))
    }
}

/// The moment until the end of the wall can be waited for, so that the owner hears why the yard
/// stopped. A signal to this thread, such as the end of a child of another one, does not cut it off.
fn wait_for_the_wall(wall: &mut [libc::pollfd]) {
    let _ = wait_in_time(wall, STARTER_WALL_GRACE);
}

fn invalid_guide() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid guide input")
}

/// The release of Codex's own installer that this run starts from, if it starts one. The launcher has
/// found it, and [`open_release`] checks it again.
fn codex_release(spec: &SupervisorStartSpec) -> Option<PathBuf> {
    let preset = spec.preset.as_ref()?;
    let program = Path::new(spec.command.first()?);
    let tools = spec.effective_rules.rules.tool_dirs.iter();
    let home = PathBuf::from(std::env::var_os("HOME")?);
    release_to_show(preset.kind, program, tools.map(PathBuf::as_path), &home)
}

/// The rules with the release among the tool folders, because the yard shows it like one of them.
fn with_release(rules: &crate::types::Rules, release: Option<PathBuf>) -> crate::types::Rules {
    let mut rules = rules.clone();
    rules.tool_dirs.extend(release);
    rules
}

/// The release among the mounts, so that the guide names what the yard shows and asks nothing again.
fn mounted_release(rules: &crate::types::Rules, plan: &MountPlan) -> Option<PathBuf> {
    let mut targets = plan.mounts().iter().map(|mount| &mount.target);
    let release = targets.find(|dir| is_release(dir) && !rules.tool_dirs.contains(dir));
    release.cloned()
}

struct LiveGuide {
    inventory: Inventory,
    generation: u64,
    status: Option<RouteStatus>,
    dirty: bool,
}

impl LiveGuide {
    fn new(
        spec: &SupervisorStartSpec,
        plan: &MountPlan,
        routes: &RoutePlan,
        ports: &[crate::publish::PublishedPort],
        sockets: SocketWall,
    ) -> io::Result<Self> {
        let rules = &spec.effective_rules.rules;
        let inventory = Inventory {
            servers: routes.without_bound(&rules.allowed_servers),
            until_stop_servers: Vec::new(),
            live: spec.live,
            next_start_pending: false,
            routes: Vec::new(),
            variables: spec
                .env
                .iter()
                .chain(&routes.variables)
                .map(Variable::from_pair)
                .collect::<Option<_>>()
                .ok_or_else(invalid_guide)?,
            read_only_folders: read_only_places(&spec.read_only)
                .iter()
                .map(|p| ReadOnlyFolder::from_place(p))
                .collect::<Option<_>>()
                .ok_or_else(invalid_guide)?,
            tool_folders: ToolFolder::from_plan(
                &with_release(rules, mounted_release(rules, plan)),
                plan,
            )
            .ok_or_else(invalid_guide)?,
            ports: ports.to_vec(),
            synced_ref: None,
            last_sync_status: None,
            last_sync_time: None,
            push: false,
            pull_requests: false,
            model: routes
                .routes
                .iter()
                .any(|route| matches!(route.kind, RouteKind::Model(_))),
            socket_files: sockets.is_own_only(),
            sockets_blocked_by_agent: sockets
                == SocketWall::Blocked(crate::socket_wall::WhyBlocked::Agent),
            limits: rules.limits.clone(),
            disk_reserve_bytes: rules.disk_reserve_bytes,
        };
        Ok(Self {
            inventory,
            generation: 0,
            status: RouteStatus::start(spec, routes)?,
            dirty: true,
        })
    }

    /// The log's line about what this run has: names only, never a value.
    fn access(&self, settings: Option<String>, routes: &RoutePlan) -> LogEvent {
        let variables = self.inventory.variables.iter();
        // The routes of the inventory come only with the first report of the route process.
        let routes = routes.routes.iter().map(|route| match &route.kind {
            RouteKind::Key { key, .. } => key.clone(),
            RouteKind::Git { .. } => "push".to_owned(),
            RouteKind::Pulls(_) => "pulls".to_owned(),
            RouteKind::Model(_) => "model".to_owned(),
            #[cfg(any(test, debug_assertions))]
            RouteKind::Text { .. } => route.name.clone(),
        });
        LogEvent::Access {
            time: Timestamp::now(),
            live: self.inventory.live,
            variables: variables.map(|v| v.name().to_owned()).collect(),
            routes: routes.collect(),
            ports: self.inventory.ports.clone(),
            settings,
        }
    }

    fn refresh(
        &mut self,
        dir: &Path,
        servers: &[AllowedServer],
        until_stop_servers: &[AllowedServer],
        ended: bool,
    ) -> io::Result<()> {
        let mut change = None;
        if ended {
            self.status = None;
            change = Some(Available::default());
        } else if let Some(status) = &mut self.status {
            if self.generation == 0
                && let Ok((at, state)) = status.updates.recv_timeout(Duration::from_millis(500))
            {
                status.last = at;
                change = Some(state);
            }
            loop {
                match status.updates.try_recv() {
                    Ok((at, state)) => {
                        status.last = at;
                        change = Some(state);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return Err(invalid_guide()),
                }
            }
            if status.last.elapsed() > Duration::from_millis(1300) {
                change = Some(Available::default());
            }
        }
        let i = &mut self.inventory;
        if let Some(state) = change {
            self.dirty |=
                i.routes != state.keys || i.push != state.push || i.pull_requests != state.pulls;
            i.routes = state.keys;
            i.push = state.push;
            i.pull_requests = state.pulls;
        }
        if servers != i.servers {
            i.servers = servers.to_vec();
            self.dirty = true;
        }
        if until_stop_servers != i.until_stop_servers {
            i.until_stop_servers = until_stop_servers.to_vec();
            self.dirty = true;
        }
        if self.dirty {
            let generation = self.generation.checked_add(1).ok_or_else(invalid_guide)?;
            publish_guide(dir, i.render(generation)?)?;
            self.generation = generation;
            self.dirty = false;
        }
        Ok(())
    }
}

// One writer per private run directory. Stage both outside the bind before
// changing either name. A reader between renames can detect the generation gap.
// No wait for the disk: without XDG_RUNTIME_DIR the folder is on it, and this runs in the loop
// that answers the yard. A guide that a crash loses belongs to a run that ended with it.
fn publish_guide(dir: &Path, files: crate::guidance::GuideFiles) -> io::Result<()> {
    publish_with(dir, files, |file, body| file.write_all(body))
}

fn publish_with(
    dir: &Path,
    files: crate::guidance::GuideFiles,
    mut write: impl FnMut(&mut File, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let pair = [("yard.json", files.json), ("yard.txt", files.text)];
    for (name, body) in &pair {
        let mut file = File::create_new(dir.join(name))?;
        write(&mut file, body.as_bytes())?;
    }
    for (name, _) in pair {
        fs::rename(dir.join(name), dir.join(SHOWN).join(name))?;
    }
    Ok(())
}

fn guide_error(_: io::Error) -> Refusal {
    internal("Could not refresh the yard guide.")
}

/// What the owner sees after a step has failed while the answer about `pixi` was still missing: that
/// `pixi` is wrong, or else what the step has said. The step may have set another `end` than a refusal.
fn pixi_first(proven: SandyardResult<()>, later: Refusal, end: &mut EndReason) -> Refusal {
    match proven {
        Err(refusal) if refusal.kind == RefusalKind::PixiVerificationFailed => {
            *end = EndReason::StartRefused;
            refusal
        }
        _ => later,
    }
}

struct Supervisor<'a> {
    /// A program of the yard was still there after the last wait for it. See [`wait_until_alone`].
    left_behind: bool,
    guide: Option<LiveGuide>,
    start_failure: EndReason,
    pending: bool,
    spec: SupervisorStartSpec,
    clock: RunClock,
    time: Duration,
    bell: Bell,
    session: TerminalSession,
    control: Option<ControlListener>,
    disk_backed: bool,
    disk_stamps: [FileStamp; RULES_STAMPS],
    /// When the rules on disk last could not be read.
    rules_unread: Option<Instant>,
    recent_disk_denies: HashMap<AllowedServer, (Instant, u64)>,
    /// In memory and only for this run: the profile, the blocked names and a copy of nono's
    /// record for its check.
    run_dir: PathBuf,
    journal: Journal,
    after: After<'a>,
    lock: YardLock,
    /// Only in a test: what it has from the yard whose commit it tests, with the lock of that yard.
    agent: Option<closed::Agent>,
    /// The routes of this run, made at step 4.
    routes: RoutePlan,
    /// Ports bound at the start, held until the yard takes them.
    listeners: PublishedListeners,
    /// Only one at a time, from the request to its end.
    delivery: Option<Delivery>,
    /// The starter had ended or had sent something wrong before the time of the run was over.
    starter_was_first: bool,
    /// `sandyard model off` has switched the model server off for the rest of this run.
    model_turned_off: bool,
    /// What the launcher read as the list, until the start is told.
    list_of_launcher: Vec<AllowedServer>,
    /// The servers that were allowed while this live run started, each with the reason when it stayed
    /// closed.
    allowed_meanwhile: Vec<(AllowedServer, Option<String>)>,
    /// See [`ExecRelay::into_input`]. Each stays open until nothing in the yard can read from it.
    cut_inputs: Vec<File>,
}

struct ActiveExec {
    relay: ExecRelay,
    shell: bool,
}

/// Drives the relay of each `exec` and `shell` with what `files` says from `slices`. When the
/// launcher of one has gone before its command ended, the starter kills the process group of that
/// command, and nothing else: no other `exec` and not the program of the run. The order needs a
/// moment to get there, so the input of the command goes to `cut_inputs` and stays open. The answer
/// says for each of these whether it was a shell, for its line in the log.
fn drive_execs(
    execs: &mut HashMap<u32, ActiveExec>,
    starter: &mut StarterLink,
    files: &[libc::pollfd],
    slices: Vec<(u32, usize)>,
    cut_inputs: &mut Vec<File>,
) -> Vec<bool> {
    let mut left = Vec::new();
    for (channel, start) in slices {
        let Some(exec) = execs.get_mut(&channel) else {
            continue;
        };
        let finished = exec.relay.drive(&files[start..start + 4]);
        if !finished && !exec.relay.owner_left() {
            continue;
        }
        if !finished {
            // The starter kills the group of the command. Its late exit frame is then absorbed.
            starter.close_channel(channel);
            left.push(exec.shell);
        }
        let exec = execs.remove(&channel);
        cut_inputs.extend(exec.and_then(|exec| exec.relay.into_input()));
    }
    left
}

/// A yard whose starter reached `started` without a pre-exec refusal. Dropping it ends everything
/// in it.
struct Yard {
    wall: DoorwayProcess,
    filter: FilterHandle,
    /// The route process, in a run with routes. It ends with the yard.
    routes: Option<RouteHandle>,
    /// The process of the model route, in a run with a model server. It ends with the yard too.
    model: Option<RouteHandle>,
    events: Events,
    record: NonoRecord,
    /// The folder of `record` once more, see [`nono_has_finished`].
    state: File,
    nono: CheckedFile,
    start: CommandStart,
    starter: StarterLink,
    /// The socket-file wall this start decided and confirmed.
    sockets: SocketWall,
    /// The process of nono. It can end long before `wall` does, see [`Supervisor::cause`].
    nono_process: OwnedFd,
    execs: HashMap<u32, ActiveExec>,
    listeners: PublishedListeners,
    _disk: ReserveMonitor,
    _memory: MemoryWatch,
    _time: TimeWatch,
}

impl Supervisor<'_> {
    fn run(mut self) -> SandyardResult<RunOutcome> {
        let started = self.start();
        let mut status = None;
        let mut task_signal = None;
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
                let command_exited = reason == EndReason::CommandExited;
                status = yard.starter.agent_status();
                let mut end = self.end(yard, reason, exit_code, problem);
                if command_exited {
                    match status {
                        Some(AgentStatus::Signaled(signal)) => {
                            end.signal = Some(signal);
                            // Keep `exit_code = Some(128 + signal)` on `RunEnd` so ordinary `run`
                            // messages and exit status match pre-K3; `sandyard task` checks
                            // `end.signal` first and reports `exit_code: null`.
                            task_signal = Some(signal);
                        }
                        Some(AgentStatus::Exited(code)) => {
                            end.exit_code = Some(code);
                            end.signal = None;
                        }
                        _ => {}
                    }
                }
                RunOutcome::Finished(end)
            }
            Err(refusal) => {
                // Whatever had been started was dropped with the error. An order to stop reaches
                // the parts as well, and then one of them may have failed before it was seen here.
                self.left_behind = !wait_until_alone(&[]);
                let refusal = self.first_reason(refusal);
                let closed = self.listeners.close_unused();
                if !closed.is_empty() {
                    let _ = self
                        .listeners
                        .record_closed(&self.run_dir, closed, |event| {
                            let _ = self.journal.add(event);
                            Ok(())
                        });
                }
                // Without a log there is no last line. The log gets only the short word for the
                // cause, because the message can name folders of the owner.
                let detail = refusal.code.clone();
                let _ = self.journal.add(LogEvent::End {
                    time: Timestamp::now(),
                    reason: self.start_failure,
                    memory_cause: None,
                    memory_unwritten: None,
                    exit_code: None,
                    nono_audit: NonoAuditStatus::Unavailable { detail },
                });
                if self.start_failure == EndReason::SupervisorError {
                    RunOutcome::Finished(RunEnd {
                        reason: self.start_failure,
                        memory_cause: None,
                        memory_held: None,
                        memory_unwritten: None,
                        exit_code: None,
                        signal: None,
                        nono_audit: NonoAuditStatus::Unavailable {
                            detail: refusal.code,
                        },
                        log_path: self.journal.file.as_ref().map(|log| log.path.clone()),
                        blocked_hints: std::mem::take(&mut self.journal.hints),
                    })
                } else {
                    RunOutcome::Refused(refusal)
                }
            }
        };
        let deleted = remove_dir_no_follow(&self.run_dir);
        let message = match outcome.clone() {
            RunOutcome::Finished(end) => SupervisorMessage::Ended { end },
            RunOutcome::Refused(refusal) => SupervisorMessage::Refused { refusal },
        };
        // Clear the run name in `.lock` before closing `RUN.ctl` so a concurrent `deny` or `allow`
        // that receives `SocketGone` immediately sees the run has already ended. A program that is
        // still there keeps the name, so that whoever takes the yard sees it, and the end is not
        // recorded, as after a crash. Then `deny` and `allow` look once more a moment later, when
        // this process has gone.
        let emptied = self.let_go_of_the_yard(status);
        if let Ok(ended_ok) = &emptied
            && self.spec.mode == RunMode::WaitedFor
        {
            if *ended_ok {
                let root = yard_root(&self.spec.layout);
                let _ = yards::write_task_stop(root, &self.lock, &self.spec.run_id, task_signal);
            }
            if let Ok(facts) = facts_of_active_layout(&self.spec.layout) {
                let _ = self.session.send_stop_facts(&facts);
            }
        }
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
        let heard = self.bell.heard();
        let (code, reason, hint): (&str, &str, std::borrow::Cow<'static, str>) = match heard {
            Some(EndReason::DiskReserveLow) => (
                "disk-reserve-low",
                "The disk had too little free space left",
                crate::reserve::MAKE_ROOM.into(),
            ),
            Some(EndReason::DiskReserveUnknown) => (
                "disk-reserve-unknown",
                "The free space of the disk could not be read",
                "Look at this disk. `sandyard check` tries to read the same.".into(),
            ),
            Some(EndReason::MemoryLimitExceeded) => (
                "memory-limit-exceeded",
                "Memory ran out",
                crate::run::texts::memory_cause_sentence_for(
                    self.bell.memory_cause(),
                    Some(&self.spec.effective_rules.rules.limits),
                    crate::run::texts::advice_limit(&self.spec.effective_rules.rules),
                    self.bell.held.get().copied(),
                )
                .into(),
            ),
            Some(EndReason::TimeLimitExceeded) => (
                "time-limit",
                "The time of the run was over",
                MORE_TIME.into(),
            ),
            Some(reason) if reason != EndReason::TerminalClosed => (
                "stopped",
                "The run was stopped",
                "Start it again when you are ready.".into(),
            ),
            _ if heard.is_some() || self.terminal_closed()? => (
                "terminal-closed",
                "The terminal was closed",
                "Start it again. With `--unattended` a run does not need its terminal.".into(),
            ),
            _ if self.clock.elapsed() >= self.time => (
                "time-limit",
                "The time of the run was over",
                MORE_TIME.into(),
            ),
            _ => return Ok(None),
        };
        let reason = format!("{reason} before the command started.");
        let refusal = Refusal::with_code(RefusalKind::InternalError, code, reason);
        Ok(Some(refusal.with_hint(hint.into_owned())))
    }

    /// The order to stop, if there was one. When the work itself found the same, it says more.
    fn first_reason(&mut self, refusal: Refusal) -> Refusal {
        let first = self.interrupted().ok().flatten();
        let first = first.filter(|first| first.code != refusal.code);
        first.unwrap_or(refusal)
    }

    /// The other kinds of runs go on without their launcher.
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
    ///
    /// The checksum of `pixi` is computed beside these steps. A step can fail before the answer is
    /// there, and which refusal the owner sees must not depend on which was faster. So the answer
    /// still counts first, as if it had been there before the step.
    fn start(&mut self) -> SandyardResult<Yard> {
        let mut pixi = None;
        let later = match self.start_beside_pixi(&mut pixi) {
            Ok(yard) => return Ok(yard),
            // The parts of the yard were dropped with it, so nothing of it waits here.
            Err(later) => later,
        };
        let Some(pixi) = pixi else {
            return Err(later);
        };
        let proven = self.interruptible(|| pixi.proven());
        Err(pixi_first(proven, later, &mut self.start_failure))
    }

    /// `unproven` holds `pixi` from the moment when its answer counts until that answer is there.
    fn start_beside_pixi(&mut self, unproven: &mut Option<OpenPixi>) -> SandyardResult<Yard> {
        let rules = &self.spec.effective_rules.rules;
        verify_membership(
            &self.spec.run_id,
            &rules.limits,
            &crate::budget::limits(rules)?,
        )?;
        self.list_of_launcher = rules.allowed_servers.clone();
        self.done(Step::Unseen)?;
        // Bind `RUN.ctl` and publish `run_id` into `.lock` before re-reading the rules on disk, so
        // any `sandyard deny` that writes the rules file first and then notifies running yards
        // either lands in the rules file read here or reaches `RUN.ctl`.
        self.control = Some(ControlListener::bind(&self.spec.paths, &self.spec.run_id)?);
        self.publish_run()?;
        self.done(Step::Published)?;
        let refreshed = self.refresh_network_rules()?;
        // There is no log yet that could say why the disk refuses the start.
        self.done(Step::Lock)?;
        self.interrupted()?.map_or(Ok(()), Err)?;

        self.journal.file = Some(open_run_log(&self.spec.paths, &self.spec.run_id)?);
        self.journal.servers = self.spec.effective_rules.rules.allowed_servers.clone();
        self.journal.add(start_event(&self.spec))?;
        // The record of the run says what the owner's exclusions or a concurrent `deny` took off
        // the list at the start, as it says later what `deny` took off while the yard ran.
        for server in refreshed.taken_off {
            self.journal.add(LogEvent::ServerDenied {
                time: Timestamp::now(),
                host: server.host,
                port: server.port,
                cut: 0,
                reason: None,
            })?;
        }
        self.allow_during_start(refreshed.added)?;
        let startup =
            crate::publish::bind_startup_for(&self.spec.paths, &self.spec.access.publish)?;
        self.listeners = startup.listeners;
        for event in startup.events {
            self.journal.add(event)?;
        }
        let (disk, to_kill) = self.watch_disk()?;
        let memory = self.watch_memory(Arc::clone(&to_kill))?;
        let time = self.watch_time(Arc::clone(&to_kill))?;
        let watch = self.start_watch()?;
        let files = self.session.child_stdio()?;
        // A line in the middle would break the screen of an interactive run. Its launcher shows
        // the same at the end. A test has no network and no switch opens a server for it, so its
        // own report names blocked servers instead of writing `sandyard allow` hints into test
        // output or `RUN.output`.
        let errors = match self.spec.mode {
            RunMode::Unattended | RunMode::WaitedFor => Some(never_waiting(&files.2)?),
            RunMode::Interactive | RunMode::Test => None,
        };
        let shown = File::from(files.2.try_clone().map_err(error)?);
        // The owner reads this before anything of the command, and also when a later step fails. If
        // nobody listens, the run goes on all the same. The session takes all of it, so this does not
        // wait for the launcher.
        let mut tell = |news: &str| {
            let _ = (&shown).write_all(format!("sandyard: {news}\n").as_bytes());
        };
        if let Some(why) = self.agent.as_ref().and_then(|agent| agent.left_out) {
            let _ = self.session.send_test_notice(&closed::without_env(why));
        }
        let pixi_result = PixiStart::begin();
        let (copy_result, nono_result) = thread::scope(|scope| {
            let nono_check = scope.spawn(locate_and_verify_nono);
            let copy = during_start(Some(watch), || {
                if self.agent.is_some() {
                    // The duplicate is the one that is tested. Nothing new comes into it.
                    return Ok(());
                }
                prepare_copy(&self.spec, &self.lock, &self.run_dir, self.after, &mut tell)
            });
            let nono = nono_check
                .join()
                .unwrap_or_else(|_| Err(internal("nono check stopped unexpectedly.")));
            (copy, nono)
        });
        drop(shown);
        copy_result?;
        self.prepared(Step::Copy)?;

        let nono = nono_result?;
        // Open, with the right owner and rights. Its checksum may still be missing, and nothing below
        // runs it or reads it. The wall mounts this open file, and the starter compares the mount
        // with it.
        let pixi = self.interruptible(|| pixi_result?.opened())?;
        let pixi = unproven.insert(pixi);
        if self.spec.mode == RunMode::WaitedFor {
            let tips =
                self.interruptible(|| start_tips_of_the_copy(&self.spec, &nono, &self.run_dir));
            self.interrupted()?.map_or(Ok(()), Err)?;
            // Without it, the program that waits says that the commits are not known.
            if let Ok(tips) = tips {
                let _ = self.session.send_start_commit(&tips.encode());
            }
            if let Ok(facts) = facts_of_active_layout(&self.spec.layout) {
                let _ = self.session.send_start_facts(&facts);
            }
        }
        self.handle_pending_control(None)?;
        self.sync_denied_from_disk(None, false)?;
        let (plan, sockets) = self.plan(
            &nono,
            pixi.file(),
            &programs_dir()?,
            crate::socket_wall::decide,
        )?;
        let guide = LiveGuide::new(
            &self.spec,
            &plan,
            &self.routes,
            &self.listeners.published_ports(),
            sockets,
        )
        .map_err(|e| {
            self.start_failure = EndReason::SupervisorError;
            guide_error(e)
        })?;
        let access = guide.access(self.spec.access.settings_digest.clone(), &self.routes);
        self.journal.add(access)?;
        self.guide = Some(guide);
        self.prepared(Step::Folders)?;

        let mut link = StartLink::for_plan(&plan)?.expecting(sockets);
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
        let ([mut routes, mut model], filter_routes) = self.start_routes(&writer)?;
        let spec = self.filter_spec(wall.pid());
        let mut filter =
            spawn_filter_with_routes(&spec, filter_routes, filters_end, writer.into())?;
        if let Err(refusal) = self.interruptible(|| filter.wait_ready()) {
            // The other one may know more, for example that Ubuntu's rule is missing.
            drop(filter);
            if self.interrupted()?.is_some() {
                return Err(refusal);
            }
            return Err(
                match self.interruptible(|| link.wait_until_checked(START_TIME)) {
                    Err(other) => Refusal {
                        message: format!("{}\n{}", refusal.message, other.message),
                        ..refusal
                    },
                    Ok(()) => refusal,
                },
            );
        }
        if self.has_disk_rules() {
            filter.watch_rules(WatchedRules {
                paths: self.spec.paths.clone(),
                project_id: self.spec.project.project_id.clone(),
                staging_dir: self.spec.layout.staging_dir.clone(),
                yard_dir: self.spec.layout.yard_dir.clone(),
                preset: self.spec.preset.as_ref().map(|p| p.kind),
                settings: self.settings_rules(),
                overrides: self.limit_overrides(),
            })?;
        }
        self.prepared(Step::Filter)?;

        // `wall` holds every `CheckedDir` and `CheckedFile` descriptor of `plan` open until after
        // `wait_until_checked` returns, pinning each kernel inode so no `(dev, ino)` can be freed
        // and reused before `internal-starter` finishes comparing the mounted places. Do not move
        // `release_mount_plan` above `wait_until_checked`.
        self.interruptible(|| link.wait_until_checked(START_TIME))?;
        wall.release_mount_plan();
        self.prepared(Step::Checked)?;
        let state = File::from(link.open_record_folder(wall.pid())?);
        let record = NonoRecord::new(state.try_clone().map_err(error)?.into());
        self.prepared(Step::Record)?;

        // The command waits for this. The yard is complete, but in it only nono and the starter run,
        // and the starter starts nothing before `start_command_proven`. All looks that must come
        // last still come after it.
        let pixi = unproven
            .take()
            .ok_or_else(|| internal("Nobody has checked pixi."))?;
        self.interruptible(|| pixi.proven())?;

        // Nothing else would notice this before the command runs. The starter outlives bubblewrap
        // only for a moment, but that is enough to start the command.
        if filter.try_wait()?.is_some() {
            return Err(internal("The filter ended before the command started."));
        }
        let Some(nono_process) = open_nono(wall.pid())? else {
            let reason = "Bubblewrap or nono ended before the command started.";
            return Err(internal(reason));
        };
        let mut events = Events::new(events);
        self.handle_pending_control(Some((&mut filter, &mut events, None, Some(&mut model))))?;
        self.sync_denied_from_disk(Some(&mut filter), false)?;
        self.refresh_guide(&mut routes, Some(&mut model))
            .inspect_err(|_| self.start_failure = EndReason::SupervisorError)?;
        // Nothing in the yard could write before this. From here on the watch over the disk does not
        // need this thread to end the yard. It has seen the wall, or its letter is seen here.
        let _ = to_kill.set(wall.killer()?);
        self.session
            .end_with_terminal(self.at_terminal_end(to_kill)?)?;
        self.interrupted()?.map_or(Ok(()), Err)?;
        let mut never_ran = false;
        self.mark_entered()?;
        let started = self.interruptible(|| {
            link.start_command_proven(files, start_command_time(), &mut never_ran)
        });
        if started.is_err() {
            self.record_start_command_error(never_ran);
        }
        let (start, starter) = started?;
        self.journal.errors = errors;
        Ok(Yard {
            wall,
            filter,
            routes,
            model,
            events,
            record,
            state,
            nono,
            start,
            starter,
            sockets,
            nono_process,
            execs: HashMap::new(),
            listeners: std::mem::take(&mut self.listeners),
            _disk: disk,
            _memory: memory,
            _time: time,
        })
    }

    /// Records the failure of `start_command_proven`: when the command is proven not to have run,
    /// clears the entry mark; when it may have started in a waited-for run or test without a stop,
    /// classifies the end as [`EndReason::SupervisorError`] ("not known") instead of `StartRefused`.
    fn record_start_command_error(&mut self, never_ran: bool) {
        if never_ran {
            self.unmark_entered();
        } else if matches!(self.spec.mode, RunMode::WaitedFor | RunMode::Test)
            && self.interrupted().ok().flatten().is_none()
        {
            self.start_failure = EndReason::SupervisorError;
        }
    }

    /// A new yard must not go when the supervisor dies between the start of the command and
    /// [`Self::finalize`]. Until then only this mark tells the cleanup that the command may have run.
    fn mark_entered(&self) -> SandyardResult<()> {
        match &self.spec.layout.staging_dir {
            Some(first) => yards::mark_entered(first),
            None => Ok(()),
        }
    }

    /// If this fails, the yard stays.
    fn unmark_entered(&self) {
        let yard = yard_root(&self.spec.layout);
        let _ = anchor(yard).and_then(|yard| yards::unmark_entered(&yard));
    }

    /// Gives a first copy its final name. The command may already run, so a folder of all yards that
    /// another command of Sandyard holds longer than `time` does not end it: the yard keeps its
    /// temporary name and its mark, [`Self::watch`] tries again, and after the end the cleanup gives
    /// the name.
    fn finalize(&mut self, time: Duration) -> SandyardResult<()> {
        match yards::finalize_staging_yard_within(&self.spec.layout, time) {
            Ok(layout) => self.spec.layout = layout,
            Err(busy) if busy.kind == RefusalKind::YardBusy => return Ok(()),
            Err(e) => return Err(e),
        }
        self.unmark_entered();
        Ok(())
    }

    fn publish_run(&self) -> SandyardResult<()> {
        if self.agent.is_some() {
            // The folder of a test keeps no record, and the one of the agent's yard is only read.
            return self.name_run(self.spec.run_id.as_str());
        }
        // Do this before any visible activity, including a start that never reaches the copy.
        // A failed record write must not prevent use of the yard.
        let _ = yards::begin_run(
            yard_root(&self.spec.layout),
            &self.lock,
            &self.spec.run_id,
            &self.spec.project,
        );
        self.name_run(self.spec.run_id.as_str())
    }

    fn clear_run(&self) -> SandyardResult<()> {
        match self.left_behind {
            true => Err(internal("A program of the yard is still there.")),
            // A refusal before binding the socket did not publish a run.
            false if self.control.is_none() => Ok(()),
            false => self.name_run(""),
        }
    }

    /// The end of the run in the lock and the record of the yard, when nothing of it is left.
    fn let_go_of_the_yard(&self, status: Option<AgentStatus>) -> SandyardResult<bool> {
        let emptied = self.clear_run();
        // Include the final lock stamp, also on refusal or detach. If the supervisor
        // dies here, the start still has no matching stop.
        let ended_ok = self.agent.is_none()
            && self.control.is_some()
            && emptied.is_ok()
            && yards::end_run(yard_root(&self.spec.layout), &self.lock, &self.spec.run_id).is_ok();
        if self.spec.access.rm && emptied.is_ok() {
            // Without it the yard stays, so nobody has to hear about an error.
            let _ = note_left(&self.spec.paths, &self.spec.run_id, status, &self.lock);
        }
        emptied.map(|()| ended_ok)
    }

    fn name_run(&self, name: &str) -> SandyardResult<()> {
        if name.is_empty() && self.agent.is_none() {
            yards::mark_missing_run(yard_root(&self.spec.layout), &self.lock, &self.spec.run_id)?;
        }
        // Do not lose an earlier unrecorded name if writing the new one fails.
        File::options()
            .write(true)
            .open(pinned(&self.lock.as_fd()))
            .and_then(|mut file| {
                file.write_all(name.as_bytes())?;
                file.set_len(name.len() as u64)
            })
            .map_err(failed("write down the run"))
    }

    /// Without enough space, the watch rings the bell. When a command runs, it also ends the yard
    /// itself, because this thread may be waiting for that same disk, for example with a line for the
    /// log. The kill brings only the end of everything in the yard. [`Self::end`] still does the rest:
    /// the filter, the routes, the ports, the connections of the owner, the record and the reason.
    fn watch_disk(&self) -> SandyardResult<(ReserveMonitor, Arc<OnceLock<WallKiller>>)> {
        let (disk, reserve) = self.disk();
        check_disk_above_reserve(&disk, reserve)?;
        let to_kill = Arc::new(OnceLock::new());
        let tell = self.end_yard(Arc::clone(&to_kill))?;
        let tell = Box::new(move |trouble| tell(disk_letter(trouble)));
        Ok((start_disk_monitor(&disk, reserve, tell)?, to_kill))
    }

    /// When all yards together have too little memory, they may agree that this one ends.
    fn watch_memory(&self, wall: Arc<OnceLock<WallKiller>>) -> SandyardResult<MemoryWatch> {
        let end = self.end_yard(wall)?;
        let settings = &self.spec.paths.config_file;
        let look = self.spec.paths.run_look_path(&self.spec.run_id);
        let held = Arc::clone(&self.bell.held);
        let end = Box::new(move |cause, was: Option<MemoryHeld>| {
            if let Some(was) = was {
                let _ = held.set(was);
            }
            end(memory_letter(cause));
        });
        crate::memory::start(&unit_of_supervisor()?, &look, settings, end)
    }

    /// Ends the yard at the end of its time, also while this thread waits. An order to stop needs no such
    /// watch, because systemd sends it to every process of the yard.
    fn watch_time(&self, wall: Arc<OnceLock<WallKiller>>) -> SandyardResult<TimeWatch> {
        let end = self.end_yard(Arc::clone(&wall))?;
        let (clock, time) = (self.clock.clone(), self.time);
        let (stop, stopped) = std::sync::mpsc::channel();
        let worker = thread::Builder::new()
            .name("time".into())
            .spawn(move || {
                // What has ended before keeps its own reason, however late it is written.
                if time_runs_out(&clock, time, &stopped)
                    && !wall.get().is_some_and(WallKiller::has_ended)
                {
                    end(TIME);
                }
            })
            .map_err(failed("watch the time of the run"))?;
        Ok(TimeWatch(Some((stop, worker))))
    }

    /// For the thread of the terminal. It closes the door itself.
    fn at_terminal_end(&self, wall: Arc<OnceLock<WallKiller>>) -> SandyardResult<YardEnd> {
        let ring = self.bell.ring.try_clone().map_err(failed("copy a pipe"))?;
        let mode = self.spec.mode;
        Ok(YardEnd(Box::new(move |by| {
            let letter = match (by, mode) {
                (EndedBy::BrokenInput, _) | (_, RunMode::WaitedFor | RunMode::Test) => STOP,
                (EndedBy::Launcher, RunMode::Interactive | RunMode::Unattended) => TERMINAL,
            };
            // A yard that an order to stop has ended already keeps that reason.
            if !wall.get().is_some_and(WallKiller::has_ended) {
                let _ = (&ring).write(&[letter]);
            }
            if let Some(wall) = wall.get() {
                wall.kill();
            }
        })))
    }

    fn end_yard(
        &self,
        wall: Arc<OnceLock<WallKiller>>,
    ) -> SandyardResult<impl FnOnce(u8) + Send + 'static> {
        let ring = self.bell.ring.try_clone().map_err(failed("copy a pipe"))?;
        let close_door = self.session.door_closer()?;
        Ok(move |letter| {
            // The letter comes first. Whoever sees the wall end then also finds the reason, see
            // `cause`. Nothing up to the kill may wait for a disk, for memory or for a lock.
            let _ = (&ring).write(&[letter]);
            if let Some(wall) = wall.get() {
                wall.kill();
                close_door();
            }
        })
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
            clock: self.clock.clone(),
            time: self.time,
            disk: Some(self.disk()),
        })
    }

    /// Opens and checks every folder, and puts the outer wall, nono, the starter and the command
    /// together. From here on only the open folders count, whatever happens to the paths. `programs`
    /// has the empty root. `decide` chooses the wall for sockets, and the second answer is what the
    /// starter has to confirm.
    fn plan(
        &mut self,
        nono: &CheckedFile,
        pixi: &CheckedFile,
        programs: &Path,
        decide: impl FnOnce(Option<crate::types::PresetKind>, &File) -> SocketWall,
    ) -> SandyardResult<(MountPlan, SocketWall)> {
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
        // The launcher holds the upgrade guard for the whole start.
        let routes = match &self.agent {
            // Not even a look at what the owner has stored for this project.
            Some(_) => RoutePlan::default(),
            None => plan_told_routes(
                paths,
                project,
                &layout.yard_id,
                rules,
                preset.map(|p| p.kind),
                &self.spec.access,
            )?,
        };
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
        let rule = self.interruptible(|| routes.check_pushing(paths, check_in_child));
        log_kept_rule_tokens(rule, |event| self.journal.add(event))?;
        self.interruptible(|| empty_tmp(&home))?;
        let protected = protected_paths_for_run(preset)?;
        let git = routes
            .pushing_target
            .as_ref()
            .map(|t| t.repository.as_str());
        let mut protected_mounts =
            prepare_placeholders_with_git_route(&copy, &home, &protected, git)?;
        if let Some(env) = self.agent.as_mut().and_then(|agent| agent.env.take()) {
            protected_mounts.push(env_for_a_test(env, &home)?);
        }
        if let (Some(preset), Some(key), Some(placeholder)) =
            (preset, routes.preset_key(), routes.preset_key_placeholder())
        {
            if preset.kind == crate::types::PresetKind::Omp {
                crate::presets::omp::route(&protected_mounts, key, placeholder)?;
            }
            crate::presets::prepare_key_route_home(preset.kind, &home, key, placeholder)?;
        }
        let release = codex_release(&self.spec);
        let shows_nothing = rules.tool_dirs.is_empty() && read_only.is_empty() && release.is_none();
        let (tool_dirs, shown_dirs) = if shows_nothing {
            (Vec::new(), Vec::new())
        } else {
            let owner = Owner::from_env(paths)?.starting_in(project);
            // Each folder of `--read-only` is opened here once, and the yard gets that handle.
            let open = |folder: &PathBuf| owner.open_read_only(folder, project);
            let mut tool_dirs = validate_tool_dirs(&rules.tool_dirs, &owner)?;
            refuse_tools_in_the_project(&tool_dirs, &owner)?;
            if let Some(release) = &release {
                tool_dirs.push(open_release(&owner, release)?);
            }
            if let (Some(preset), Some(program)) = (preset, self.spec.command.first()) {
                refuse_program_in_the_project(preset, program.as_ref(), &tool_dirs, &owner)?;
            }
            // The wall mounts outer folders first. Keep the owner's search order in the rules.
            crate::wall::in_mount_order(&mut tool_dirs);
            (
                tool_dirs,
                read_only.iter().map(open).collect::<SandyardResult<_>>()?,
            )
        };

        ensure_private_dir(&self.run_dir)?;
        crate::publish::write_published_ports(&self.run_dir, &self.listeners.published_ports())?;
        // The run's plan: its variables, with those of its routes, are the only ones that nono
        // lets through and that the starter accepts.
        let names = plan_env_names_with(preset, false, &routes.variables, env)?;
        // nono's list is open only in a yard started with `--live`. The file is checked again
        // after it is written. It has the route names, and never a server that only a key route
        // may reach.
        let check = NameCheck::of_run(self.spec.live);
        let mut listed = effective_rules.clone();
        listed.rules = with_release(rules, release);
        listed.rules.allowed_servers = routes.without_bound(&rules.allowed_servers);
        let profile = self.run_dir.join(PROFILE);
        let shown_places = read_only_places(read_only);
        let route_names = routes.names();
        // The only question about sockets in this start. The profile, the starter and the check of
        // the starter's answer all get this one decision.
        // A test has no preset, and gets the wall of the agent whose work it tests.
        let kind = match &self.agent {
            Some(agent) => agent.kind,
            None => preset.map(|p| p.kind),
        };
        let sockets = decide(kind, &anchor(&self.run_dir)?);
        write_profile_with_routes(
            &profile,
            &listed,
            &names,
            check,
            &route_names,
            &shown_places,
            sockets,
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
        if let (Some(preset), Some(model), Some(placeholder)) =
            (preset, routes.model_route(), routes.model_placeholder())
            && let Some(model_id) = model.selected_model.as_deref()
        {
            crate::presets::pin_model_route_command(
                preset.kind,
                &mut agent_command,
                &model.url,
                model_id,
                placeholder,
            )?;
        } else if let (Some(preset), Some(key), Some(placeholder)) =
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
        if sockets.is_own_only() {
            command.push(OWN_SOCKETS.into());
        }
        command.push("--".into());
        command.extend(agent_command.into_iter().map(Into::into));
        let mut inner_command = vec![place.into()];
        inner_command.extend(build_nono_args(INSIDE_PROFILE.as_ref(), false, &command));
        let inputs = WallInputs {
            root: open_root_dir(&programs.join("root"))?,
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
        let plan = build_mount_plan_showing(inputs, shown_dirs).inspect(|_| {
            // A blocked server is hinted as listed only when the yard may reach it directly.
            self.journal.servers = routes.without_bound(&self.journal.servers);
            self.journal.bound = routes.bound_servers.clone();
            self.journal.model_closed = self
                .spec
                .access
                .routes
                .model
                .as_ref()
                .map(|m| m.closed_servers.clone())
                .unwrap_or_default();
            self.routes = routes;
        })?;
        Ok((plan, sockets))
    }

    /// Starts the route process of a run with routes, and gives the filter its end of the link.
    /// A run without routes has neither, and the filter refuses every route name. The model route
    /// has a process and a link of its own, so that the process that reads what a yard wrote to a
    /// model never is the one that puts keys in.
    fn start_routes(
        &self,
        events: &io::PipeWriter,
    ) -> SandyardResult<([Option<RouteHandle>; 2], FilterRoutes)> {
        let mut filter_routes = FilterRoutes {
            names: self.routes.names(),
            bound_servers: self.routes.bound_servers.clone(),
            link: None,
            model_link: None,
        };
        let (model, others): (Vec<_>, Vec<_>) = (self.routes.routes.iter().cloned())
            .partition(|route| matches!(route.kind, RouteKind::Model(_)));
        let start = |routes: Vec<_>| -> SandyardResult<(Option<RouteHandle>, Option<OwnedFd>)> {
            if routes.is_empty() {
                return Ok((None, None));
            }
            let (filters_end, routes_end) = route_link()?;
            let spec = RouteSpec {
                run_id: self.spec.run_id.clone(),
                routes,
            };
            let writer = events.try_clone().map_err(failed("copy a pipe"))?;
            let program = Path::new("/proc/self/exe");
            let handle = spawn_route_process(program, &spec, routes_end, writer.into())?;
            Ok((Some(handle), Some(filters_end)))
        };
        let (routes, link) = start(others)?;
        let (model, model_link) = if self.model_turned_off {
            (None, None)
        } else {
            start(model)?
        };
        (filter_routes.link, filter_routes.model_link) = (link, model_link);
        Ok(([routes, model], filter_routes))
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
                self.finalize(FINAL_NAME_TIME)?;
                self.handle_pending_control(Some((
                    &mut yard.filter,
                    &mut yard.events,
                    None,
                    Some(&mut yard.model),
                )))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                self.done(Step::Kept)?;
                self.handle_pending_control(Some((
                    &mut yard.filter,
                    &mut yard.events,
                    None,
                    Some(&mut yard.model),
                )))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                if self.agent.is_none() {
                    let _ = self.session.enable_requests();
                }
                // Only now can we promise the ports. The command may already have filled its
                // output pipe, so send the lines with Ready instead of writing into that pipe.
                let newline = if self.spec.has_tty { "\r\n" } else { "\n" };
                let news = self.news_of_the_start();
                let mut notice: String = news
                    .iter()
                    .map(|line| format!("sandyard: {line}{newline}"))
                    .collect();
                for port in yard.listeners.published_ports() {
                    let line = crate::publish::published_line(&port, &self.spec.layout.yard_id);
                    notice.push_str(&format!("sandyard: {line}{newline}"));
                }
                let state = ReadyState {
                    model_turned_off: self.model_turned_off,
                    sockets: yard.sockets,
                    servers: self.changed_list(),
                };
                // If the launcher is gone, the loop finds out.
                let _ = self.session.send_ready(&notice, &state);
            }
            CommandStart::FailedAfterStarted(error) => {
                self.finalize(FINAL_NAME_TIME)?;
                self.handle_pending_control(Some((
                    &mut yard.filter,
                    &mut yard.events,
                    None,
                    Some(&mut yard.model),
                )))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
                let mut wall_pfd = [watch(Some(&yard.wall.poll_fd()), libc::POLLIN)];
                wait_for_the_wall(&mut wall_pfd);
                return Err(error.clone());
            }
            CommandStart::NotStarted { .. } => {
                self.unmark_entered();
                self.handle_pending_control(Some((
                    &mut yard.filter,
                    &mut yard.events,
                    None,
                    Some(&mut yard.model),
                )))?;
                self.sync_denied_from_disk(Some(&mut yard.filter), true)?;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // The running yard
    // -----------------------------------------------------------------------

    fn refresh_guide(
        &mut self,
        routes: &mut Option<RouteHandle>,
        model: Option<&mut Option<RouteHandle>>,
    ) -> SandyardResult<()> {
        let guide = self
            .guide
            .as_mut()
            .ok_or_else(|| guide_error(invalid_guide()))?;
        if guide.inventory.next_start_pending != self.pending {
            guide.inventory.next_start_pending = self.pending;
            guide.dirty = true;
        }
        if let Some(model) = model {
            let model_alive =
                !self.model_turned_off && model.as_mut().is_some_and(|handle| !handle.has_ended());
            if guide.inventory.model != model_alive {
                guide.inventory.model = model_alive;
                guide.dirty = true;
            }
        }
        // The project can get a second yard while this one runs, and the agent reads the guide then.
        crate::printed::always_naming(&self.spec.layout.yard_id, || {
            guide.refresh(
                &self.run_dir,
                &self.journal.servers,
                &self.journal.until_stop_servers,
                routes.as_mut().is_some_and(RouteHandle::has_ended),
            )
        })
        .map_err(guide_error)
    }

    fn active_rules_file(&self) -> PathBuf {
        if let Some(stage) = &self.spec.layout.staging_dir
            && stage.symlink_metadata().is_ok()
        {
            return stage.join("rules.toml");
        }
        self.spec.layout.yard_dir.join("rules.toml")
    }

    fn current_disk_stamps(&self) -> [FileStamp; RULES_STAMPS] {
        rules_stamps(
            &self.spec.paths,
            &self.spec.project.project_id,
            self.spec.layout.staging_dir.as_deref(),
            &self.spec.layout.yard_dir,
        )
    }

    fn has_disk_rules(&self) -> bool {
        if self.agent.is_some() {
            // A test has no server, and no file can give it one.
            return false;
        }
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

    /// The servers that the project's settings gave this run. The limits are fixed already, see
    /// [`Self::limit_overrides`].
    fn settings_rules(&self) -> ProjectRules {
        ProjectRules {
            servers: self.spec.access.project_servers.clone(),
            ..ProjectRules::default()
        }
    }

    /// The rules on disk as a run that goes on reads them, with the exclusions that stand for
    /// this yard. Without `preset`, the rules in the files alone.
    fn reload_disk_rules(
        &self,
        preset: Option<&crate::types::PresetSpec>,
        wait: Duration,
    ) -> SandyardResult<Option<(crate::types::EffectiveRules, DenialSets)>> {
        if !self.has_disk_rules() {
            return Ok(None);
        }
        let (paths, rules_file) = (&self.spec.paths, self.active_rules_file());
        reload_effective_rules(
            paths,
            Some(&rules_file),
            preset,
            &self.settings_rules(),
            &self.limit_overrides(),
            wait,
        )
        .map(Some)
    }

    /// The preset whose own servers the rules on disk add. As in the launcher, a run with a model
    /// server has none: they stay closed, so a `deny` of one does not refuse the start, and they
    /// are no change that waits for the next start.
    fn rules_preset(&self) -> Option<&crate::types::PresetSpec> {
        let has_model = self.spec.access.model_server.is_some();
        self.spec.preset.as_ref().filter(|_| !has_model)
    }

    /// Re-reads the rules on disk after `RUN.ctl` is bound, keeping the cgroup limits already set
    /// on this service. Only narrows `allowed_servers` so a concurrent `allow` cannot open a server
    /// in a yard without `--live` or bypass `allow_live` in a `--live` yard, which then gets the new
    /// ones through [`Self::allow_during_start`]. It is a part of the start, so it refuses when a
    /// server that the preset needs was denied in the meantime.
    fn refresh_network_rules(&mut self) -> SandyardResult<RefreshedRules> {
        self.disk_stamps = self.current_disk_stamps();
        if !self.has_disk_rules() {
            return Ok(RefreshedRules::default());
        }
        let (refreshed, taken_off) = load_rules_of_a_start(
            &self.spec.paths,
            Some(&self.active_rules_file()),
            self.rules_preset(),
            &self.settings_rules(),
            &self.limit_overrides(),
            &self.spec.project,
            &self.spec.access.skip_keys,
        )?;
        let before = &self.spec.effective_rules.rules.allowed_servers;
        let mut added = refreshed.rules.allowed_servers.clone();
        added.retain(|s| !before.contains(s));
        if !self.spec.live {
            self.pending = !added.is_empty();
            added.clear();
        }
        let mut denied: Vec<AllowedServer> = taken_off.into_iter().map(|e| e.server).collect();
        for server in before {
            if !refreshed.rules.allowed_servers.contains(server) && !denied.contains(server) {
                denied.push(server.clone());
            }
        }
        self.spec
            .effective_rules
            .rules
            .allowed_servers
            .retain(|s| refreshed.rules.allowed_servers.contains(s));
        self.spec.effective_rules.rules.own_addresses = refreshed.rules.own_addresses;
        self.spec.effective_rules.checksum_sha256 =
            checksum_effective_rules(&self.spec.effective_rules.rules)?;
        Ok(RefreshedRules {
            taken_off: denied,
            added,
        })
    }

    /// Opens the servers that an `allow` wrote after the launcher had read the rules, in a `--live`
    /// yard. That `allow` found no run to ask, so nobody else would. [`Self::allow_live`] decides as
    /// for every `allow` and reads the disk again, so a `deny` since then counts. As before, rules
    /// that cannot be read refuse the start. A lock that another command holds only leaves the servers
    /// closed, and it is waited for once.
    fn allow_during_start(&mut self, added: Vec<AllowedServer>) -> SandyardResult<()> {
        let mut busy = None;
        for server in added {
            let closed = match &busy {
                Some(_) => busy.clone(),
                None => match self.allow_live(&server, None) {
                    Ok(()) => None,
                    Err(e) if e.kind == RefusalKind::YardBusy => {
                        busy = Some(e.message);
                        busy.clone()
                    }
                    Err(e)
                        if [
                            CLOSED_FOR_MODEL,
                            ONLY_A_ROUTE,
                            NOT_LIVE,
                            NOT_ON_THIS_LIST,
                            OPENS_A_KEY,
                            KEY_WITHOUT_PROJECT,
                            KEYS_BUSY,
                            KEYS_UNREADABLE,
                        ]
                        .contains(&&*e.code) =>
                    {
                        Some(e.message)
                    }
                    Err(e) => return Err(e),
                },
            };
            self.allowed_meanwhile.push((server, closed));
        }
        Ok(())
    }

    /// The servers that the yard reaches directly, when the launcher would show another list.
    fn changed_list(&mut self) -> Option<Vec<AllowedServer>> {
        let routes = &self.spec.access.routes;
        let shown = routes.without_bound(&std::mem::take(&mut self.list_of_launcher));
        let now = routes.without_bound(&self.spec.effective_rules.rules.allowed_servers);
        (now != shown).then_some(now)
    }

    /// What the owner reads about the servers of [`Self::allow_during_start`] once the command runs.
    /// The list decides as it is now, so nothing is said of a server that a `deny` has closed again.
    fn news_of_the_start(&mut self) -> Vec<String> {
        let open = &self.spec.effective_rules.rules.allowed_servers;
        let meanwhile = std::mem::take(&mut self.allowed_meanwhile);
        let mut news = meanwhile.iter().filter_map(|(server, closed)| {
            if open.contains(server) {
                return Some(allowed_during_start(server));
            }
            closed.as_ref().map(|why| closed_during_start(server, why))
        });
        let mut lines: Vec<String> = news.by_ref().take(START_NEWS).collect();
        let more = news.count();
        if more > 0 {
            lines.push(more_allowed_during_start(more));
        }
        lines
    }

    #[cfg(test)]
    fn load_start_rules_from_disk(&mut self) -> SandyardResult<()> {
        let (loaded, _) = load_rules_of_a_start(
            &self.spec.paths,
            Some(&self.active_rules_file()),
            self.rules_preset(),
            &self.settings_rules(),
            &self.limit_overrides(),
            &self.spec.project,
            &self.spec.access.skip_keys,
        )?;
        self.spec.effective_rules = loaded;
        self.refresh_network_rules()?;
        Ok(())
    }

    /// Re-reads the rules files on disk when their stamps changed and removes any server that was
    /// denied while a starting, slow, or paused supervisor missed `RUN.ctl`. A `running` yard never
    /// stands still for this: when the rules cannot be read now, because a command changes them or
    /// a file is damaged, the list stays as it is and a later look reads them again.
    ///
    /// A server that is open until the run stops is on no list, so only an exclusion closes it,
    /// and so do exclusions that cannot be read. While a command of Sandyard holds them, the
    /// filter takes no new connection to it, and closes it after a short time.
    fn sync_denied_from_disk(
        &mut self,
        filter: Option<&mut FilterHandle>,
        running: bool,
    ) -> SandyardResult<()> {
        // While the yard runs, nothing waits for a file. A start can wait.
        let wait = if running {
            Duration::ZERO
        } else {
            DENIALS_LOCK_WAIT
        };
        if (self.rules_unread).is_some_and(|at| at.elapsed() < RULES_RETRY_TIME) {
            return Ok(());
        }
        self.sync_denied_within(filter, running, wait).map(drop)
    }

    /// The last look, when the yard has ended. A command that denied a server may have held the
    /// exclusions at the look before, and the filter may have cut the connection since then. Nobody
    /// looks again after this one, and without it the log would not say who cut it.
    ///
    /// It waits for that command only when the one in the yard has ended by itself, because a cut can
    /// be why. An end that was ordered must be quick, and gets one try. This process still counts as
    /// the yard: when memory is short, the other yards wait until it is gone, or kill it after half a
    /// second. After a stop, systemd kills it when its time is over, and the last line would be lost.
    fn last_look_at_the_rules(
        &mut self,
        filter: &mut FilterHandle,
        first: EndReason,
    ) -> SandyardResult<()> {
        let until = Instant::now() + LAST_LOOK_WAIT;
        while self.sync_denied_within(Some(&mut *filter), true, Duration::ZERO)?
            && first == EndReason::CommandExited
            && self.bell.heard().is_none()
            && Instant::now() < until
        {
            thread::sleep(LAST_LOOK_PAUSE);
        }
        Ok(())
    }

    /// Says whether a command still held the exclusions, so that a `running` yard has to look again.
    fn sync_denied_within(
        &mut self,
        mut filter: Option<&mut FilterHandle>,
        running: bool,
        wait: Duration,
    ) -> SandyardResult<bool> {
        let stamps = self.current_disk_stamps();
        // The same stamps mean that no rule and no exclusion was written, and that none of them,
        // nor a folder on the way, has a new owner or mode. A command that only holds the
        // lock of the exclusions writes nothing, so the last read stands; its write changes them.
        if stamps == self.disk_stamps {
            return Ok(false);
        }
        let read = self.reload_disk_rules(self.rules_preset(), wait);
        self.rules_unread = read.is_err().then(Instant::now);
        let refreshed = match read {
            Ok(rules) => rules,
            // The stamps stay the old ones, so the next look tries again.
            Err(e) if running => {
                let busy = e.kind == RefusalKind::YardBusy;
                if !busy {
                    // Nobody denied them: the log says that Sandyard closed them itself. But
                    // one that the owner excluded for every yard closes as their `deny`, as in
                    // the filter, whichever of the two is first.
                    let global = crate::rules::global_exclusions(&self.spec.paths, wait);
                    let global = global.unwrap_or_default();
                    let (denied, rest) = (self.journal.until_stop_servers.iter().cloned())
                        .partition(|s| global.contains(s));
                    let unread = Some(ClosedReason::ExclusionsUnread);
                    self.close_until_stop(filter.as_deref_mut(), denied, None)?;
                    self.close_until_stop(filter, rest, unread)?;
                }
                return Ok(busy);
            }
            Err(e) => return Err(e),
        };
        self.disk_stamps = stamps;
        let Some((refreshed, exclusions)) = refreshed else {
            return Ok(false);
        };
        let excluded = (self.journal.until_stop_servers.iter())
            .filter(|s| exclusions.excludes(s))
            .cloned()
            .collect();
        self.close_until_stop(filter.as_deref_mut(), excluded, None)?;
        self.pending = !self.spec.live
            && refreshed
                .rules
                .allowed_servers
                .iter()
                .any(|s| !self.spec.effective_rules.rules.allowed_servers.contains(s));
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
            return Ok(false);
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
            self.journal.until_stop_servers.retain(|s| s != &server);
            self.journal.refused.retain(|s| s != &server);
            if self.journal.file.is_some() {
                self.journal.add(LogEvent::ServerDenied {
                    time: Timestamp::now(),
                    host: server.host,
                    port: server.port,
                    cut,
                    reason: None,
                })?;
            }
        }
        Ok(false)
    }

    /// Closes `servers`, which were open until the run stops. The filter reports each one that it
    /// still had open in its events, where the log gets it, so this writes no event of its own.
    /// `reason` is `None` when an exclusion of the owner names them, and a `deny` soon after
    /// then gets the connections that were cut. It says why when Sandyard closes them by itself.
    fn close_until_stop(
        &mut self,
        mut filter: Option<&mut FilterHandle>,
        servers: Vec<AllowedServer>,
        reason: Option<ClosedReason>,
    ) -> SandyardResult<()> {
        for server in servers {
            let cut = match filter.as_deref_mut() {
                Some(f) => f.close_server(&server, reason)?,
                None => 0,
            };
            // A `deny` of the owner asks for the connections that their exclusion on disk cut. A
            // closing by Sandyard itself has its count in the filter's report alone.
            if reason.is_some() {
                self.recent_disk_denies.remove(&server);
            } else {
                self.recent_disk_denies
                    .insert(server.clone(), (Instant::now(), cut));
            }
            self.journal.servers.retain(|s| s != &server);
            self.journal.until_stop_servers.retain(|s| s != &server);
        }
        Ok(())
    }

    fn handle_pending_control(&mut self, mut live: Option<Live<'_>>) -> SandyardResult<()> {
        loop {
            let accepted = match &mut self.control {
                Some(control) => control.try_accept()?,
                None => None,
            };
            let Some((client, request)) = accepted else {
                return Ok(());
            };
            if self.agent.is_some() {
                // Whatever it is, also a kind of request that comes later.
                let refusal = crate::test::always_closed(Some(&self.spec.run_id));
                client.reply(&ControlResponse::Refused { refusal });
                continue;
            }
            match request {
                ControlRequest::AllowUntilStop { run, server } => {
                    let running = live
                        .as_mut()
                        .and_then(|(f, _, routes, _)| Some((&mut **f, routes.as_deref_mut()?)));
                    match self.allow_until_stop(&run, &server, running) {
                        Ok(()) => client.reply(&ControlResponse::Ok { cut: 0 }),
                        Err(refusal) if refusal.code == ALLOW_FAILED => {
                            client.reply(&ControlResponse::Refused {
                                refusal: refusal.clone(),
                            });
                            return Err(refusal);
                        }
                        Err(refusal) => client.reply(&ControlResponse::Refused { refusal }),
                    }
                }
                ControlRequest::Allow { server } => {
                    let reply = match self
                        .allow_live(&server, live.as_mut().map(|(f, _, _, _)| &mut **f))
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
                ControlRequest::ModelOff => {
                    let has_model = self.spec.access.model_server.is_some()
                        || self
                            .routes
                            .routes
                            .iter()
                            .any(|route| matches!(route.kind, RouteKind::Model(_)));
                    if !has_model {
                        client.reply(&ControlResponse::Refused {
                            refusal: Refusal::new(
                                RefusalKind::InvalidCommand,
                                "This run has no model server.",
                            ),
                        });
                        continue;
                    }
                    // The owner hears that it is off only when the log has the line.
                    if let Err(e) = self.turn_model_off(live.as_mut()) {
                        let message = format!(
                            "The model server is switched off, but the log of this run could not take it, so the run ends: {}",
                            e.message
                        );
                        client.reply(&ControlResponse::Refused {
                            refusal: Refusal {
                                message,
                                ..e.clone()
                            },
                        });
                        return Err(e);
                    }
                    client.reply(&ControlResponse::Ok { cut: 0 });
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
                    let live_cut = if let Some((filter, _, _, _)) = live.as_mut() {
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
                    self.journal.until_stop_servers.retain(|s| s != &server);
                    let logged = if was_allowed && self.journal.file.is_some() {
                        self.journal.add(LogEvent::ServerDenied {
                            time: Timestamp::now(),
                            host: server.host.clone(),
                            port: server.port,
                            cut,
                            reason: None,
                        })
                    } else {
                        Ok(())
                    };
                    // The owner hears "Denied" only when the log has the line.
                    if let Err(e) = logged {
                        let message = format!(
                            "{server} is closed, but the log of this run could not take it, so the run ends: {}",
                            e.message
                        );
                        client.reply(&ControlResponse::Refused {
                            refusal: Refusal {
                                message,
                                ..e.clone()
                            },
                        });
                        return Err(e);
                    }
                    client.reply(&ControlResponse::Ok { cut });
                    if let Some((filter, events, _, _)) = live.as_mut() {
                        // Sync any other disk-denied servers before draining filter events so a
                        // post-deny `not-on-list` block is never written ahead of `ServerDenied`.
                        self.sync_denied_from_disk(Some(*filter), true)?;
                        events.read_if_ready(&mut self.journal)?;
                    }
                }
            }
        }
    }

    /// `model off` from the owner over `RUN.ctl`: ends the route to the model server, tells the
    /// agent's guide, and writes one line into the log, however often the owner asks. Before the
    /// command runs there is no route yet, and none is started then.
    fn turn_model_off(&mut self, live: Option<&mut Live<'_>>) -> SandyardResult<()> {
        let first = !std::mem::replace(&mut self.model_turned_off, true);
        let (mut events, mut told) = (None, false);
        if let Some((filter, pipe, routes, model)) = live {
            events = Some((filter, pipe));
            if let Some(model) = model.as_deref_mut() {
                // Dropping `RouteHandle` ends its whole process group with SIGKILL,
                // cutting open answers at once and closing `model_link`.
                drop(model.take());
            }
            if let Some(routes) = routes.as_deref_mut() {
                let _ = self.refresh_guide(routes, model.as_deref_mut());
                told = true;
            }
        }
        if !told && let Some(guide) = &mut self.guide {
            guide.inventory.model = false;
            guide.dirty = true;
        }
        if !first {
            return Ok(());
        }
        // What the ended route has still said about its requests stands before the line.
        if let Some((filter, events)) = events {
            // The filter reads the rules by itself, so a refusal can wait here whose `deny` waits
            // behind this request. The log names that one first.
            self.sync_denied_from_disk(Some(&mut **filter), true)?;
            events.read_if_ready(&mut self.journal)?;
        }
        let server = self.spec.access.model_server.clone();
        self.journal.add(LogEvent::ModelOff {
            time: Timestamp::now(),
            server: server.unwrap_or_default(),
        })
    }

    /// `allow --until-stop` from the owner over `RUN.ctl`. `running` is the filter and the
    /// routes of a command that runs, and is `None` before and after. [`Self::until_stop_decision`]
    /// checks every reason for which the server may not open, and while it holds both locks the
    /// filter opens it, so that no `deny` and no key change overtakes the opening. Then the
    /// pending refusal is used up, and the agent's file, the log and the guide name the server
    /// and its end. Only then does the owner get `Ok`.
    ///
    /// A refusal changes nothing and the run goes on. Once the filter may have opened the
    /// server, every error is [`ALLOW_FAILED`] and ends the run: a filter that did not answer, or
    /// a log or guide that did not take the opening, would leave it open unseen.
    fn allow_until_stop(
        &mut self,
        run: &RunId,
        server: &AllowedServer,
        running: Option<(&mut FilterHandle, &mut Option<RouteHandle>)>,
    ) -> SandyardResult<()> {
        let may_open = self.until_stop_decision(run, server, running.is_some())?;
        let Some((filter, routes)) = running else {
            return Err(not_ready());
        };
        let MayOpen {
            server,
            exclusions,
            keys,
            deadline,
        } = may_open;
        let ends_the_run = |e: Refusal| Refusal {
            code: ALLOW_FAILED.to_owned(),
            ..e
        };
        // The locks are held until the filter has answered or the time is over.
        let Some(left) = time_for_the_filter(deadline, Instant::now()) else {
            return Err(Refusal::with_code(
                RefusalKind::YardBusy,
                KEYS_BUSY,
                format!(
                    "The exclusions and the key bindings took too long to read, so {server} stays closed. Try again in a moment."
                ),
            ));
        };
        let opened = filter.allow_until_stop(&server, left);
        drop(keys);
        drop(exclusions);
        match opened {
            Ok(()) => {}
            // A lost or late answer: the server may be open, and an answer may still come in the
            // place of the next one. Only the end of the filter closes it for sure.
            Err(e) if e.kind == RefusalKind::InternalError => {
                filter.end_now().map_err(ends_the_run)?;
                return Err(ends_the_run(Refusal::new(
                    e.kind,
                    format!(
                        "The filter did not confirm in time that {server} is open, so Sandyard has cut every connection of the yard and ends this run."
                    ),
                )));
            }
            // The filter answers a refusal only when it kept the server closed.
            Err(e) => return Err(e),
        }
        self.journal.refused.retain(|s| s != &server);
        let event = LogEvent::ServerAllowed {
            time: Timestamp::now(),
            host: server.host.clone(),
            port: server.port,
            until_stop: true,
        };
        let recorded = (self.journal.opened_until_stop(&server, true))
            .and_then(|()| self.journal.add(event))
            .and_then(|()| self.refresh_guide(routes, None));
        if let Err(e) = recorded {
            // Closed before the owner hears of it and before anything else of the end.
            filter.close_now(&server).map_err(ends_the_run)?;
            self.journal.servers.retain(|s| s != &server);
            self.journal.until_stop_servers.retain(|s| s != &server);
            return Err(ends_the_run(Refusal {
                message: format!(
                    "The opening of {server} could not be recorded, so it is closed again and this run ends: {}",
                    e.message
                ),
                ..e
            }));
        }
        Ok(())
    }

    /// Whether `server` may open in this run until it stops, checked in this order: the named
    /// run, `--live`, a command running with its filter, not stopping, the server as for
    /// `allow`, a refusal of exactly this server by this run's filter, the run's routes and
    /// pushing, then under a shared lock the owner's exclusions of every scope, and after them
    /// under a shared lock the stored keys with this project's grants and `--skip-key`. Every
    /// wait is bounded, and a store that cannot be read or locked in time refuses. The answer
    /// holds both locks, so that no `deny` and no key change overtakes the opening.
    fn until_stop_decision(
        &mut self,
        run: &RunId,
        server: &AllowedServer,
        has_filter: bool,
    ) -> SandyardResult<MayOpen> {
        let closed = |code: &str, message: String| {
            Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                code,
                message,
            ))
        };
        if run != &self.spec.run_id {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                NOT_THIS_RUN,
                format!(
                    "This message names run {}, but this is run {}, so nothing was opened.",
                    run, self.spec.run_id
                ),
            ));
        }
        if !self.spec.live {
            return closed(
                NOT_LIVE,
                "This yard was not started with `--live`, so `allow --until-stop` cannot open a server while it runs.".to_owned(),
            );
        }
        if !has_filter {
            return Err(not_ready());
        }
        if self.bell.heard().is_some() {
            return closed(
                STOPPING,
                "This run is already stopping, so `allow --until-stop` cannot open a server."
                    .to_owned(),
            );
        }
        let server = validate_listed_server(&server.to_string())?;
        // Only the filter's own refusal counts: no hint, no file of the agent and no line of
        // nono can name a server for this. One that is open already was not refused since.
        let listed = &self.spec.effective_rules.rules.allowed_servers;
        if !self.journal.refused.contains(&server) || listed.contains(&server) {
            return closed(
                NO_BLOCK_SEEN,
                format!(
                    "The filter of this run has no unused refusal for {server} among the last {MAX_REFUSED_SERVERS} servers it refused. This request changed nothing. If the agent still cannot reach it, let it try once more before allowing it again."
                ),
            );
        }
        let pair = (server.host.as_str(), server.port);
        if self.spec.access.routes.push.is_some() && PUSHING_CLOSED.contains(&pair) {
            return closed(
                CLOSED_FOR_PUSHING,
                format!(
                    "This run pushes through its Git route, so {server} stays closed for direct connections."
                ),
            );
        }
        if self
            .spec
            .access
            .routes
            .model
            .as_ref()
            .is_some_and(|m| m.closed_servers.contains(&server))
        {
            return closed(
                CLOSED_FOR_MODEL,
                format!("This run uses a model server, so {server} stays closed."),
            );
        }
        let one = std::slice::from_ref(&server);
        if self.spec.access.routes.without_bound(one).is_empty()
            || self.routes.without_bound(one).is_empty()
        {
            return closed(
                ONLY_A_ROUTE,
                format!(
                    "A route of this run serves {server}, so it stays closed for direct connections."
                ),
            );
        }
        let paths = &self.spec.paths;
        // From the first lock to the filter's answer, so that the owner's command hears in time,
        // and a `deny` or a key change waits no longer than this.
        let deadline = Instant::now() + UNTIL_STOP_TIME;
        let wait = || UNTIL_STOP_LOCK_WAIT.min(deadline.saturating_duration_since(Instant::now()));
        let exclusions = hold_exclusions(paths, wait()).map_err(unsure(
            EXCLUSIONS_BUSY,
            EXCLUSIONS_UNREADABLE,
            "exclusions",
            &server,
        ))?;
        let project_id = &self.spec.project.project_id;
        let scopes = exclusions
            .scopes_of(paths, project_id, &self.active_rules_file(), &server)
            .map_err(unsure(
                EXCLUSIONS_BUSY,
                EXCLUSIONS_UNREADABLE,
                "exclusions",
                &server,
            ))?;
        if let Some(scope) = scopes.first() {
            let (code, whom) = match scope {
                DenialScope::Global => (DENIED_GLOBALLY, "every yard"),
                DenialScope::Project => (DENIED_FOR_PROJECT, "this project"),
                DenialScope::Yard => (DENIED_FOR_YARD, "this yard"),
            };
            return closed(
                code,
                format!(
                    "You denied {server} for {whom}, so it stays closed. Only `sandyard allow` in the same scope takes the denial away."
                ),
            );
        }
        let keys = self.refuse_a_key_of(&server, wait())?;
        Ok(MayOpen {
            server,
            exclusions,
            keys,
            deadline,
        })
    }

    /// Refuses to open `server` directly while a stored key that a new start would use, or a key of
    /// no project yet, is bound to it. Key bindings that cannot be read refuse too. The hold on the
    /// bindings that it returns keeps them as they were read until the server is open.
    fn refuse_a_key_of(&self, server: &AllowedServer, wait: Duration) -> SandyardResult<KeysHold> {
        let closed = |code: &str, message: String| {
            Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                code,
                message,
            ))
        };
        let paths = &self.spec.paths;
        let keys = hold_key_metadata(paths, wait).map_err(unsure(
            KEYS_BUSY,
            KEYS_UNREADABLE,
            "key bindings",
            server,
        ))?;
        let stored = keys.stored_keys().map_err(unsure(
            KEYS_BUSY,
            KEYS_UNREADABLE,
            "key bindings",
            server,
        ))?;
        let (grant_id, skip) = (&self.spec.project.grant_id, &self.spec.access.skip_keys);
        match key_of_server(&stored, grant_id, skip, server) {
            Some(KeyOfServer::Granted(name)) => closed(
                OPENS_A_KEY,
                format!(
                    "The key `{name}` of this project is bound to {server}, so it stays closed for direct connections in this run. A new start uses the key through its route."
                ),
            ),
            Some(KeyOfServer::Unassigned(name)) => closed(
                KEY_WITHOUT_PROJECT,
                format!(
                    "The key `{name}` is bound to {server} and belongs to no project yet, so it stays closed in this run."
                ),
            ),
            None => Ok(keys),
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
        if self
            .spec
            .access
            .routes
            .model
            .as_ref()
            .is_some_and(|m| m.closed_servers.contains(&server))
        {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                CLOSED_FOR_MODEL,
                format!("This run uses a model server, so {server} stays closed."),
            ));
        }
        let direct = self
            .spec
            .access
            .routes
            .without_bound(std::slice::from_ref(&server));
        if direct.is_empty() {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                ONLY_A_ROUTE,
                format!(
                    "A route of this run serves {server}, so it stays closed for direct connections."
                ),
            ));
        }
        if !self.spec.live {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                NOT_LIVE,
                "This yard was not started with `--live`, so `allow` takes effect from the next start.",
            ));
        }
        // Only a name in the rules files, or in the settings that this run started with, opens.
        // The servers of a preset do not count here: the owner may have taken one away with
        // `deny` while this yard runs, and it must stay away until the next start, whatever else
        // is allowed. A file that cannot be read leaves the name closed and the yard running, and
        // `allow` says why.
        let on_disk = match self.reload_disk_rules(None, ALLOW_LOCK_WAIT)? {
            Some((rules, _)) => rules.rules.allowed_servers.contains(&server),
            None => false,
        };
        if !on_disk {
            return Err(Refusal::with_code(
                RefusalKind::InvalidCommand,
                NOT_ON_THIS_LIST,
                format!("{server} is not on the list of this yard, so it stays closed here."),
            ));
        }
        // A server that this run does not reach yet does not open while a key is bound to it, as
        // with `allow --until-stop`: the key is used through its route from the next start. One
        // that the run reaches already stays as it is.
        // One that `allow --until-stop` opened is open until the run ends, as `allow` then says.
        let is_open = self
            .spec
            .effective_rules
            .rules
            .allowed_servers
            .contains(&server)
            || self.journal.until_stop_servers.contains(&server);
        let _keys = match is_open {
            true => None,
            false => Some(self.refuse_a_key_of(&server, ALLOW_LOCK_WAIT)?),
        };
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
                until_stop: false,
            };
            self.journal.add(event).map_err(ends_the_run)?;
        }
        Ok(())
    }

    /// Waits for the first cause of an end. Nothing in here takes long: a flood of names fills
    /// nono's record within a few seconds, and every error in the record ends the yard.
    fn watch(&mut self, yard: &mut Yard) -> SandyardResult<(EndReason, Option<i32>)> {
        self.handle_pending_control(Some((
            &mut yard.filter,
            &mut yard.events,
            Some(&mut yard.routes),
            Some(&mut yard.model),
        )))?;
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
            if let Some(cause) = self.tend_delivery(yard)? {
                return Ok(cause);
            }

            for shell in drive_execs(
                &mut yard.execs,
                &mut yard.starter,
                &files,
                exec_slices,
                &mut self.cut_inputs,
            ) {
                self.journal.add(LogEvent::Exec {
                    time: Timestamp::now(),
                    shell,
                    exit_code: None,
                })?;
            }

            yard.listeners
                .drive(&files[listeners_start..listeners_end], &mut yard.starter);

            // Those that are left are answered at the end.
            while self.bell.heard().is_none()
                && let Some(req) = self.session.try_recv_request()
            {
                self.handle_run_request(yard, req)?;
            }

            if control_ready {
                self.handle_pending_control(Some((
                    &mut yard.filter,
                    &mut yard.events,
                    Some(&mut yard.routes),
                    Some(&mut yard.model),
                )))?;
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
                self.cut_inputs.retain(has_reader);
                if self.spec.layout.staging_dir.is_some()
                    && matches!(yard.start, CommandStart::Running)
                {
                    self.finalize(Duration::ZERO)?;
                }
                self.refresh_guide(&mut yard.routes, Some(&mut yard.model))?;
                let lost = self.session.lost()?;
                if lost.input {
                    self.journal.note_dropped(INPUT_CUT)?;
                }
                if lost.output {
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
            RunSocketRequest::Sync {
                project,
                branch,
                place,
            } => self.begin_delivery(yard, stream, project, branch, place)?,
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
                let published = yard.listeners.publish_for(&self.spec.paths, spec, &stream);
                let fd: OwnedFd = stream.into();
                match published {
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
                        if let Err(write_err) = crate::publish::write_published_ports(
                            &self.run_dir,
                            &yard.listeners.published_ports(),
                        ) {
                            // The port is open and logged as `Published`, but the list
                            // for `sandyard ls` did not take. Close the port again and
                            // log its `Unpublished` event, then answer with the refusal
                            // and go on: the run itself stays up.
                            let undo = PublishSpec {
                                host_port: Some(published.host_port),
                                yard_port: published.yard_port,
                            };
                            if let Ok((_removed, events)) =
                                yard.listeners.unpublish(undo, &mut yard.starter)
                            {
                                for event in events {
                                    if let Err(log_err) = self.journal.add(event) {
                                        write_refusal_best_effort(&fd, log_err.clone());
                                        return Err(log_err);
                                    }
                                }
                            }
                            write_refusal_best_effort(&fd, write_err);
                        } else {
                            if let Some(guide) = &mut self.guide {
                                guide.inventory.ports.push(published);
                                guide.dirty = true;
                            }
                            crate::publish::reply_published(&fd, published);
                        }
                    }
                    Err(refusal) => write_refusal_best_effort(&fd, refusal),
                }
            }
            RunSocketRequest::Unpublish { spec } => {
                let fd: OwnedFd = stream.into();
                match yard.listeners.unpublish(spec, &mut yard.starter) {
                    Ok((removed, events)) => {
                        if let Err(log_err) =
                            yard.listeners
                                .record_closed(&self.run_dir, events, |event| {
                                    self.journal.add(event)
                                })
                        {
                            write_refusal_best_effort(&fd, log_err.clone());
                            return Err(log_err);
                        }
                        if let Some(guide) = &mut self.guide {
                            guide
                                .inventory
                                .ports
                                .retain(|p| !removed.iter().any(|r| r.host_port == p.host_port));
                            guide.dirty = true;
                        }
                        crate::publish::reply_unpublished(&fd, &removed);
                    }
                    Err(refusal) => write_refusal_best_effort(&fd, refusal),
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // A delivery of the owner's commits
    // -----------------------------------------------------------------------

    fn begin_delivery(
        &mut self,
        yard: &mut Yard,
        stream: UnixStream,
        project: ProjectIdentity,
        branch: String,
        place: printed::Place,
    ) -> SandyardResult<()> {
        if self.delivery.is_some() {
            // The owner's side adds the next step.
            let busy = Refusal::new(
                RefusalKind::SyncBusy,
                "Another delivery of commits to this yard is still running. Nothing was delivered.",
            );
            let logged = self.log_delivery(Timestamp::now(), DeliveryStatus::Failed);
            write_refusal_best_effort(&stream.into(), busy);
            return logged;
        }
        let (disk_path, disk_reserve_bytes) = self.disk();
        let source = Source {
            paths: self.spec.paths.clone(),
            run: self.spec.run_id.clone(),
            project: self.spec.project.clone(),
            copy_meta_file: self.spec.layout.copy_meta_file.clone(),
            scratch_dir: self.spec.layout.yard_dir.join(crate::sync::SCRATCH_DIR),
            disk_path,
            disk_reserve_bytes,
        };
        let next = delivery::begin(stream, project, branch, place, source);
        self.go_on(yard, next).map(drop)
    }

    /// Brings the delivery under way as far as it goes without waiting. What has ended the yard
    /// meanwhile comes back, and then the yard gets no go-ahead.
    ///
    /// The delivery reads the link too, and then gets the answers to every `exec`. Those count also
    /// when the yard ends now, but their lines in the log then wait for the stop.
    fn tend_delivery(
        &mut self,
        yard: &mut Yard,
    ) -> SandyardResult<Option<(EndReason, Option<i32>)>> {
        match self.delivery.take() {
            Some(delivery) => {
                let next = delivery.tend(&mut yard.starter);
                let went_on = self.go_on(yard, next);
                self.journal.hold();
                let events = yard.starter.take_unheard();
                self.handle_starter_events(yard, events)?;
                if matches!(went_on, Ok(None)) {
                    self.journal.release()?;
                }
                went_on
            }
            None => Ok(None),
        }
    }

    fn go_on(
        &mut self,
        yard: &mut Yard,
        next: Next,
    ) -> SandyardResult<Option<(EndReason, Option<i32>)>> {
        let delivery = match next {
            Next::Wait(delivery) => {
                self.delivery = Some(delivery);
                return Ok(None);
            }
            Next::Ended(end) => return self.end_delivery(end).map(|()| None),
            Next::LastLook(delivery) => delivery,
        };
        // [`Self::end`] needs it, whatever comes next.
        self.delivery = Some(delivery);
        self.done(Step::SyncReady)?;
        if let Some(cause) = self.cause(yard)? {
            return Ok(Some(cause));
        }
        // The starter can close the delivery as soon as the command ends, a moment before the
        // wall is waitable. Wait that moment here, so the owner hears why the yard stopped.
        if matches!(yard.starter.finished_import(), Some(ImportOutcome::Lost))
            || !yard.starter.is_usable()
        {
            let mut wall_pfd = [watch(Some(&yard.wall.poll_fd()), libc::POLLIN)];
            wait_for_the_wall(&mut wall_pfd);
            if let Some(cause) = self.cause(yard)? {
                return Ok(Some(cause));
            }
        }
        let (disk, reserve) = self.disk();
        let room = check_disk_above_reserve(&disk, reserve).map_err(|mut low| {
            low.message += " Nothing was delivered.";
            low
        });
        let Some(delivery) = self.delivery.take() else {
            return Ok(None);
        };
        match delivery.go_ahead(&mut yard.starter, room) {
            Next::Ended(end) => self.end_delivery(end)?,
            Next::Wait(delivery) | Next::LastLook(delivery) => {
                self.delivery = Some(delivery);
                self.done(Step::SyncConfirmed)?;
            }
        }
        Ok(None)
    }

    /// In the log before the owner hears it. The owner hears it also when the log is full.
    fn end_delivery(&mut self, end: delivery::End) -> SandyardResult<()> {
        let time = Timestamp::now();
        let logged = self.log_delivery(time, end.status);
        if let (Some(reference), Some(guide)) = (&end.reference, &mut self.guide) {
            let inventory = &mut guide.inventory;
            inventory.synced_ref = SyncedRef::new(reference);
            inventory.last_sync_status = Some(end.status);
            inventory.last_sync_time = Some(time);
            guide.dirty = true;
        }
        end.tell();
        logged
    }

    fn log_delivery(&mut self, time: Timestamp, status: DeliveryStatus) -> SandyardResult<()> {
        self.journal.add(LogEvent::Sync { time, status })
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
            // That may have waited for the disk, and the yard may have been ended meanwhile.
            return Ok(self.bell.heard().map(|reason| (reason, None)));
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
        // that died. A link that was full to the end does not change this, because the starter
        // sends the code on a connection of its own too.
        self.done(Step::AskWall)?;
        let mut wall = yard.wall.try_wait()?;
        self.done(Step::WallAsked)?;
        if let Ok(events) = yard.starter.poll_incoming() {
            self.handle_starter_events(yard, events)?;
        }
        let mut filter = yard.filter.try_wait()?;
        let mut terminal_closed = self.terminal_closed()?;
        let mut ordered = self.bell.heard();

        // The starter has ended without a code. It either died alone, and then nono finishes its
        // record and ends, or everything in the yard was killed. When nono or the outer bubblewrap
        // dies, the wall ends before the starter does. But when the first process of the yard dies,
        // which is the inner bubblewrap, the kernel first ends every other process there, and the
        // wall hears of it only then. That can take any time, so nono itself is asked too, and
        // before the wall. What the starter sent wrong is a cause of its own and needs no wait.
        let mut nono_ended = false;
        if yard.starter.ended_without_code() {
            let end = (Instant::now() + VANISH_TIME).min(self.clock.deadline(self.time));
            let mut is_over = false;
            self.done(Step::StarterGone)?;
            while ordered.is_none()
                && filter.is_none()
                && !terminal_closed
                && wall.is_none()
                && !nono_ended
            {
                if is_over {
                    self.done(Step::NonoWentOn)?;
                    return Err(self.starter_ended(STARTER_CAME_FIRST));
                }
                let left = end.saturating_duration_since(Instant::now());
                is_over = left.is_zero();
                let interactive = self.spec.mode == RunMode::Interactive;
                let mut files = [
                    watch(Some(&yard.nono_process), libc::POLLIN),
                    watch(Some(&yard.wall.poll_fd()), libc::POLLIN),
                    watch(Some(&yard.filter.poll_fd()), libc::POLLIN),
                    watch(
                        interactive.then(|| self.session.poll_fd()).as_ref(),
                        libc::POLLIN,
                    ),
                    watch(Some(&self.bell.hear), libc::POLLIN),
                ];
                wait(&mut files, Some(left), None)?;
                nono_ended = files[0].revents != 0;
                wall = yard.wall.try_wait()?;
                filter = yard.filter.try_wait()?;
                terminal_closed = self.terminal_closed()?;
                ordered = self.bell.heard();
                // The time writes its letter before it ends the yard, and there was no letter when the
                // starter was already gone. So here it only ends this wait. What has ended with it says
                // nothing, and nono may be gone as well. Another letter that comes first stays the
                // reason: a stop reaches every process, and too little memory or disk is there before
                // its letter, so these can have ended the starter.
                if ordered == Some(EndReason::TimeLimitExceeded) {
                    return Err(self.starter_ended(STARTER_CAME_FIRST));
                }
            }
        }

        Ok(Some(if let Some(reason) = ordered {
            (reason, None)
        } else if filter.is_some() {
            (EndReason::FilterDied, None)
        } else if terminal_closed {
            (EndReason::TerminalClosed, None)
        } else if let Some(status) = wall {
            end_of_wall(yard, status)?
        } else if nono_ended && !nono_has_finished(&yard.state) {
            (EndReason::NonoDied, None)
        } else if let Some(reason) = yard.starter.broken_reason() {
            return Err(self.starter_ended(reason));
        } else if self.clock.elapsed() >= self.time {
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
            Some(reason) if !(self.starter_was_first && reason == EndReason::TimeLimitExceeded) => {
                (reason, None)
            }
            _ => (reason_of(&error), Some(error.message)),
        }
    }

    /// For [`Self::look_for_cause`], when the starter is the cause and no letter was there before.
    fn starter_ended(&mut self, message: impl Into<String>) -> Refusal {
        self.starter_was_first = true;
        internal(message)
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
        // A command that still runs ends with the yard, without a code, and hears no end of its input
        // before. One that has exited keeps its connection until nothing in the yard can write to its
        // output any more.
        let (exited, running): (Vec<_>, Vec<_>) = (yard.execs.drain())
            .map(|(_, exec)| exec.relay)
            .partition(ExecRelay::has_exited);
        let delivery = self.delivery.take();
        if let Some(delivery) = &delivery {
            delivery.cancel();
        }
        // Nothing before this line may wait for a disk. The end often comes because a disk is nearly
        // full, and what wrote it full goes on until the yard is stopped.
        let door = self.session.close_door();
        let stopped = (self.after)(Step::StopWall).and_then(|()| yard.wall.stop());
        let inputs = running.into_iter().filter_map(ExecRelay::into_input);
        self.cut_inputs.extend(inputs);
        // Then nobody else can come, and the last who came is known.
        let _ = door.recv_timeout(DOOR_TIME);
        self.turn_away();
        match stopped {
            Ok(()) => self.session.tell_stopped(),
            // Something may still run in the yard, and a missing entry would say the opposite.
            Err(_) => self.session.leave_socket(),
        }
        let _ = self.done(Step::WallStopped);
        self.note_held(&mut reason);
        if let Some(message) = problem {
            // A full log has no place for it, and needs no explanation.
            let _ = self.journal.add(LogEvent::Problem {
                time: Timestamp::now(),
                message,
            });
        }
        if let Err(e) = yard
            .listeners
            .record_closed(&self.run_dir, closed, |event| self.journal.add(event))
        {
            reason = reason_of(&e);
        }
        let _ = self.sync_denied_from_disk(Some(&mut yard.filter), true);
        // Its Git belongs to the parts that have to vanish below. The handover that follows this
        // run writes the same note of the copy, so nothing of a delivery may outlast this process.
        if let Some(delivery) = delivery {
            let end = delivery.give_up(&mut yard.starter, || delivery::stopped(reason));
            if let Err(e) = self.end_delivery(end) {
                reason = reason_of(&e);
            }
        }
        // The filter and the route processes stay until the filter is stopped below.
        let route = yard.routes.as_ref().map(RouteHandle::pid);
        let model = yard.model.as_ref().map(RouteHandle::pid);
        self.left_behind = !wait_until_alone(
            &[Some(yard.filter.pid()), route, model]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
        );
        ExecRelay::end_with_yard(exited);
        let _ = self.last_look_at_the_rules(&mut yard.filter, first);
        let (filter, events) = (&mut yard.filter, &mut yard.events);
        let helper = thread::Builder::new().name("filter-stop".into());
        note_last_events(filter, events, &mut self.journal, helper, &mut reason);
        let last_look = self.journal.last_look(&mut yard.record, &mut reason);
        let nono_audit = last_look.unwrap_or_else(|| yard.record.verify(&yard.nono, &self.run_dir));
        // The output of the yard ends only when nobody can write to it any more.
        self.journal.errors = None;
        if self.spec.mode.goes_on_alone() {
            // Before the last line, because nothing can follow that one.
            let rest = self.session.finish_output(ended);
            let lost = self.session.lost();
            // The command can have ended right after the end of its input.
            if lost.as_ref().is_ok_and(|lost| lost.input)
                && let Err(e) = self.journal.note_dropped(INPUT_CUT)
            {
                reason = reason_of(&e);
            }
            let dropped = rest.and_then(|()| lost.map(|lost| lost.output));
            self.journal.note_rest(dropped, &mut reason);
        }
        let first_memory_cause = (first == EndReason::MemoryLimitExceeded)
            .then(|| self.bell.memory_cause())
            .flatten();
        // The code of a command that has ended stands in the last line anyway.
        if reason != first
            && first != EndReason::CommandExited
            && let Some(log) = &mut self.journal.file
        {
            let _ = note_first_reason(log, first, first_memory_cause);
        }
        let memory_cause = (reason == EndReason::MemoryLimitExceeded)
            .then(|| self.bell.memory_cause())
            .flatten();
        // The last line has its place also when the limit is reached.
        let _ = self.journal.add(LogEvent::End {
            time: Timestamp::now(),
            reason,
            memory_cause,
            memory_unwritten: None,
            exit_code,
            nono_audit: nono_audit.clone(),
        });
        // Only for the words of the end. The log keeps the cause alone.
        let memory_held = memory_cause.and(self.bell.held.get().copied());
        RunEnd {
            reason,
            memory_cause,
            memory_held,
            memory_unwritten: None,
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
fn nono_pid(wall: u32) -> Option<libc::pid_t> {
    let children = |pid: &str| {
        let list = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"));
        list.unwrap_or_default()
    };
    let first = children(&wall.to_string());
    let all = children(first.trim());
    let nono = all.split_whitespace().find(|pid| {
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        stat_is_live_nono(&state)
    });
    nono?.parse().ok()
}

/// The process of nono, as [`nono_pid`] finds it, to watch for its end. `None` if it does not run.
fn open_nono(wall: u32) -> SandyardResult<Option<OwnedFd>> {
    let Some(pid) = nono_pid(wall) else {
        return Ok(None);
    };
    // SAFETY: takes plain numbers.
    let process = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if process < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            _ => Err(failed("watch nono")(e)),
        };
    }
    // SAFETY: the kernel has just given this number to us alone.
    let process = unsafe { OwnedFd::from_raw_fd(process as RawFd) };
    // The number could have been given to another program before it was opened.
    Ok((nono_pid(wall) == Some(pid)).then_some(process))
}

/// nono writes the summary of its record as its last work. A killed command and a killed nono
/// end with the same code, and only this tells them apart. The command cannot write there.
fn nono_has_finished(state: &File) -> bool {
    let sessions = fs::read_dir(pinned(state).join("nono/audit"));
    sessions.is_ok_and(|mut all| {
        all.any(|entry| entry.is_ok_and(|e| e.path().join("session.json").exists()))
    })
}

/// In the log, when [`last_events`] had no thread.
const NO_HELPER: &str = "No thread could be made at the end of the run, so the filter was stopped \
    before its last events were read. Some of them may be missing in this log.";

/// Stops the filter and writes its last events into the log. The filter writes them while it
/// stops, so a thread of `helper` stops it, and this thread reads meanwhile.
///
/// The supervisor counts for the limit of processes of its yard. When the killed yard is not gone
/// in time, that limit is still reached, and no thread can be made. Then this thread does both,
/// one after the other: it reads what waits, stops the filter, and reads the rest. The filter
/// waits only a moment for a reader, so last events that find no room in the pipe are lost then.
///
/// Returns whether this thread was alone, and the first problem with an event.
fn last_events(
    filter: &mut FilterHandle,
    events: &mut Events,
    journal: &mut Journal,
    helper: thread::Builder,
) -> (bool, SandyardResult<()>) {
    let helped = thread::scope(|scope| {
        let stopping = helper.spawn_scoped(scope, || filter.stop());
        stopping.is_ok().then(|| events.read_to_end(journal))
    });
    if let Some(read) = helped {
        return (false, read);
    }
    let waiting = events.read_waiting(journal);
    if waiting.is_err() {
        // The filter must not wait for a reader that has given up.
        events.pipe = None;
    }
    let _ = filter.stop();
    (true, waiting.and_then(|()| events.read_to_end(journal)))
}

/// [`last_events`], and what they change in the last line of the log.
fn note_last_events(
    filter: &mut FilterHandle,
    events: &mut Events,
    journal: &mut Journal,
    helper: thread::Builder,
    reason: &mut EndReason,
) {
    let (alone, read) = last_events(filter, events, journal, helper);
    // Nobody knows whether an event is missing after an end without a thread, so the line about it
    // is not the reason of the end. But it must be in the log.
    let noted = if alone {
        journal.note_dropped(NO_HELPER)
    } else {
        Ok(())
    };
    if let Err(e) = read.and(noted) {
        // The log is incomplete now, and its last line must say so.
        *reason = reason_of(&e);
    }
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
/// Returns whether nothing else was left in the end. Nobody knows is a yes, as before.
fn wait_until_alone(parts: &[u32]) -> bool {
    let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let Some(group) = own.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return true;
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
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

// ---------------------------------------------------------------------------
// Files and folders
// ---------------------------------------------------------------------------

/// The folder of the yard as it is now: the first start of a yard has its staging name.
fn yard_root(layout: &crate::types::YardLayout) -> &Path {
    layout.staging_dir.as_ref().unwrap_or(&layout.yard_dir)
}

/// The copy of this worktree, with the owner's new commits. Another worktree may have one in the same
/// yard already. The owner is told about an update.
fn prepare_copy(
    spec: &SupervisorStartSpec,
    lock: &YardLock,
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
    } else {
        update_copy(spec, run_dir, after, tell)?;
    }
    if layout.staging_dir.is_none() {
        yards::mark_used(layout)?;
    }
    // A previous start may have died between creating this copy and recording it.
    if let Some(name) = layout.copy_dir.file_name().and_then(|name| name.to_str()) {
        let _ = yards::note_copy(yard_root(layout), lock, name);
    }
    Ok(())
}

fn open_dir(path: &Path) -> SandyardResult<CheckedDir> {
    let parts = path.parent().zip(path.file_name());
    let (parent, name) = parts.ok_or_else(|| internal("A folder of the yard has no name."))?;
    open_checked_dir(parent, name.as_ref())
}

struct StartWatch {
    bell: OwnedFd,
    terminal: Option<OwnedFd>,
    /// The time of the run, which may pass in a sleep in the middle of the work.
    clock: RunClock,
    time: Duration,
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
        if files.iter().any(|f| f.revents != 0) || w.clock.elapsed() >= w.time {
            return Err(internal("Startup interrupted."));
        }
        Ok(())
    })
}

/// Ends `child` and every process in its group, then waits until the child is collected.
///
/// The child must have been started in a group of its own, or this would end the supervisor as
/// well. A child that was already collected is left alone: its number may already belong to
/// another group. A child that has ended and is not collected still holds its number, so the
/// group is still signalled, which ends a leftover that kept the pipes.
pub(crate) fn end_group(child: &mut Child) -> io::Result<()> {
    // SAFETY: siginfo_t is a C structure for which zero is a valid initial value. waitid writes
    // it only when it reports a child.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer leads to that live structure. WNOWAIT leaves the child uncollected.
    let seen = unsafe {
        libc::waitid(
            libc::P_PID,
            child.id() as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if seen < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ECHILD) {
            return Ok(());
        }
        return Err(error);
    }
    // SAFETY: waitid saw this child and did not collect it, so the group still has its number.
    // An error only means that nobody is left.
    let sent = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    if sent < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    child.wait().map(drop)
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
    start_event_on(&crate::budget::release(), spec)
}

/// `release` is the version of the running Linux.
fn start_event_on(release: &str, spec: &SupervisorStartSpec) -> LogEvent {
    let rules = &spec.effective_rules.rules;
    LogEvent::Start {
        time: Timestamp::now(),
        run_id: spec.run_id.clone(),
        yard: spec.layout.yard_id.clone(),
        worktree_id: crate::types::WorktreeId::new(&spec.project.worktree_id).ok(),
        preset: spec.effective_rules.preset,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        // The servers that the yard reaches directly, as the start message names them.
        allowed_servers: spec.access.routes.without_bound(&rules.allowed_servers),
        limits: rules.limits.clone(),
        shared_cpu_quota_percent: crate::budget::limits_on(release, rules)
            .ok()
            .and_then(|shared| shared.cpu_quota_percent),
        rules_checksum: spec.effective_rules.checksum_sha256.clone(),
    }
}

/// The filter and the events of a yard, and its route and model processes once the command runs.
type Live<'a> = (
    &'a mut FilterHandle,
    &'a mut Events,
    Option<&'a mut Option<RouteHandle>>,
    Option<&'a mut Option<RouteHandle>>,
);

fn not_ready() -> Refusal {
    Refusal::with_code(
        RefusalKind::InvalidCommand,
        NOT_READY,
        "The command of this run is not running with its filter yet, so `allow --until-stop` cannot open a server yet.",
    )
}

/// What the rules on disk say at the start, against those that the launcher has read.
#[derive(Debug, Default)]
struct RefreshedRules {
    /// Every listed server that the owner's exclusions or a concurrent `deny` took off the list,
    /// without duplicates.
    taken_off: Vec<AllowedServer>,
    /// The servers that a concurrent `allow` wrote. Always empty without `--live`, where they wait
    /// for the next start.
    added: Vec<AllowedServer>,
}

/// A server that `allow --until-stop` may open, with the shared locks of the exclusions and of
/// the key bindings that its decision took. They stand until the opening is done.
struct MayOpen {
    server: AllowedServer,
    exclusions: ExclusionsHold,
    keys: KeysHold,
    /// When the filter must have answered, [`UNTIL_STOP_TIME`] after the first lock.
    deadline: Instant,
}

/// How long the filter may take until `deadline`, or nothing when that is too little to ask it.
fn time_for_the_filter(deadline: Instant, now: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(now);
    (left >= UNTIL_STOP_FILTER_TIME).then_some(left)
}

/// The refusal of `allow --until-stop` when a store cannot be locked or read in time: `server`
/// stays closed, and the reason of the store is told.
fn unsure<'a>(
    busy: &'a str,
    unreadable: &'a str,
    store: &'a str,
    server: &'a AllowedServer,
) -> impl Fn(Refusal) -> Refusal + 'a {
    move |e| {
        if e.kind == RefusalKind::YardBusy {
            Refusal::with_code(
                RefusalKind::YardBusy,
                busy,
                format!(
                    "Another command of Sandyard still uses the {store}, so {server} stays closed. Try again in a moment."
                ),
            )
        } else {
            Refusal::with_code(
                e.kind,
                unreadable,
                format!(
                    "The {store} cannot be read, so {server} stays closed: {}",
                    e.message
                ),
            )
        }
    }
}

/// The server that the filter refused in `event` because it is not on the run's list. Only the
/// filter's own refusal counts, never one that nono or the supervisor recorded.
fn refused_by_filter(event: &LogEvent) -> Option<AllowedServer> {
    match event {
        LogEvent::Connection {
            source: EventSource::Filter,
            decision: ConnectionDecision::Blocked,
            host,
            port,
            rule,
            ..
        } if rule == FILTER_NOT_ON_LIST => validate_listed_server(&format!("{host}:{port}")).ok(),
        _ => None,
    }
}

/// Takes all events of a run.
#[derive(Default)]
struct Journal {
    /// The servers that this run's filter refused as off its list, after they were recorded, the
    /// newest last and at most [`MAX_REFUSED_SERVERS`].
    refused: VecDeque<AllowedServer>,
    /// The first thing that a start makes.
    file: Option<LogWriter>,
    /// The list of this run.
    servers: Vec<AllowedServer>,
    /// Those of `servers` that end with this run.
    until_stop_servers: Vec<AllowedServer>,
    /// The servers that this run never reaches directly, because a route serves them.
    bound: Vec<AllowedServer>,
    /// The preset's own cloud and sign-in servers that stay closed because this run uses a model
    /// server.
    model_closed: Vec<AllowedServer>,
    hints: Vec<BlockedHint>,
    /// What nono has refused since the last look at its record. When both refuse the same server, the
    /// owner needs only the reason of the filter. That one may be read a moment later, so these wait
    /// until the next look.
    waiting: Vec<BlockedHint>,
    /// How many refusals the filter has reported without the server, less those that nono's record
    /// has named, for each rule of [`WITHOUT_A_NAME`], and the last event without one. Each refusal
    /// is in the log once: with its name as soon as nono's line is read, and what no line of nono
    /// has named at the end.
    nameless: BTreeMap<String, (i64, Option<LogEvent>)>,
    /// The file with the same hints for the agent.
    blocked: PathBuf,
    /// When `allow` works in this run.
    moment: Moment,
    /// Where an unattended run shows a hint at once.
    errors: Option<File>,
    /// Events that wait in memory between [`Self::hold`] and [`Self::release`].
    held: Option<Vec<LogEvent>>,
    /// A request to the npm registry came without the proxy sign-in.
    npm_no_sign_in: bool,
    /// The npm registry later got past that sign-in: it was allowed, or refused for another reason.
    npm_got_through: bool,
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
        if self.keeps_nameless(&event) {
            return Ok(());
        }
        self.write(event)
    }

    /// Counts the refusals before the filter knew the server. Returns whether this one has no name
    /// and waits for the line of nono that has it. The filter itself never names one of these rules,
    /// so one with a name comes from nono's record.
    fn keeps_nameless(&mut self, event: &LogEvent) -> bool {
        let LogEvent::Connection {
            source: EventSource::Filter,
            decision: ConnectionDecision::Blocked,
            host,
            rule,
            count,
            ..
        } = event
        else {
            return false;
        };
        if !WITHOUT_A_NAME.contains(&rule.as_str()) {
            return false;
        }
        let count = i64::try_from(*count).unwrap_or(i64::MAX);
        let (open, last) = self.nameless.entry(rule.clone()).or_default();
        if !host.is_empty() {
            *open = open.saturating_sub(count);
            return false;
        }
        *open = open.saturating_add(count);
        *last = Some(event.clone());
        true
    }

    /// Writes the refusals that nono's record has not named, with how many they are.
    fn tell_nameless(&mut self) -> SandyardResult<()> {
        for (open, last) in std::mem::take(&mut self.nameless).into_values() {
            if let (Ok(left @ 1..), Some(mut event)) = (u64::try_from(open), last) {
                if let LogEvent::Connection { count, .. } = &mut event {
                    *count = left;
                }
                self.write(event)?;
            }
        }
        Ok(())
    }

    fn write(&mut self, mut event: LogEvent) -> SandyardResult<()> {
        self.name_the_route(&mut event);
        self.note_npm(&event);
        let hint = blocked_hint(&event, &self.servers);
        let from_nono = matches!(
            event,
            LogEvent::Connection {
                source: EventSource::Nono,
                ..
            }
        );
        let refused = refused_by_filter(&event);
        // This way the filter reports a server open until the run stops that it closed itself.
        let closed = match &event {
            LogEvent::ServerDenied { host, port, .. } => Some(AllowedServer {
                host: host.clone(),
                port: *port,
            }),
            _ => None,
        };
        let file = self.file.as_mut();
        record_event(file.ok_or_else(|| internal("There is no log."))?, event)?;
        if let Some(server) = closed {
            self.servers.retain(|s| s != &server);
            self.until_stop_servers.retain(|s| s != &server);
        }
        if let Some(server) = refused {
            self.refused.retain(|s| s != &server);
            if self.refused.len() >= MAX_REFUSED_SERVERS {
                self.refused.pop_front();
            }
            self.refused.push_back(server);
        }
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

    /// nono's list does not have a server that only a route reaches (or that a model-server run
    /// keeps closed), so in an ordinary yard nono refuses it and the filter never gets to say why.
    /// For preset servers closed by a model-server run, rewrite both nono's refusal and the
    /// filter's generic `key-route-only` rule to `closed-for-model` so hints, logs, and the
    /// summary state the true reason.
    fn name_the_route(&self, event: &mut LogEvent) {
        if let LogEvent::Connection {
            source,
            decision: ConnectionDecision::Blocked,
            host,
            port,
            rule,
            ..
        } = event
            && let Ok(named) = validate_server_target(&format!("{host}:{port}"))
        {
            if self.model_closed.contains(&named)
                && ((*source == EventSource::Nono && rule == NONO_RULE)
                    || (*source == EventSource::Filter && rule == KEY_ROUTE_ONLY))
            {
                *rule = CLOSED_FOR_MODEL.to_owned();
            } else if *source == EventSource::Nono
                && rule == NONO_RULE
                && self.bound.contains(&named)
            {
                *rule = KEY_ROUTE_ONLY.to_owned();
            }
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
        // A refusal from before this opening no longer lets `allow --until-stop` open it.
        self.refused.retain(|s| s != server);
        self.opened_until_stop(server, false)
    }

    /// As [`Journal::opened`], with the mark for an opening that ends with this run.
    /// An ordinary `allow` of a marked server removes the mark. An `until_stop`
    /// opening of a server that is already on the list adds no mark: it is open
    /// anyway.
    fn opened_until_stop(
        &mut self,
        server: &AllowedServer,
        until_stop: bool,
    ) -> SandyardResult<()> {
        if !self.servers.contains(server) {
            self.servers.push(server.clone());
            if until_stop {
                self.until_stop_servers.push(server.clone());
            }
        } else if !until_stop {
            self.until_stop_servers.retain(|s| s != server);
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
        let nameless = self.tell_nameless();
        let told = self.tell_waiting();
        let npm = self.tell_npm_hint();
        read.and(nameless).and(told).and(npm)
    }

    /// Remembers whether the npm registry stopped at the proxy sign-in, or got past it.
    fn note_npm(&mut self, event: &LogEvent) {
        let LogEvent::Connection {
            host,
            port: 443,
            decision,
            rule,
            source,
            ..
        } = event
        else {
            return;
        };
        if !is_npm_registry(host) {
            return;
        }
        match decision {
            ConnectionDecision::Allowed => self.npm_got_through = true,
            ConnectionDecision::Blocked if is_no_refusal(*source, rule) => {
                self.npm_no_sign_in = true;
            }
            ConnectionDecision::Blocked => self.npm_got_through = true,
        }
    }

    /// One hint, and only when nothing later showed that a program signed in.
    fn tell_npm_hint(&mut self) -> SandyardResult<()> {
        if self.npm_no_sign_in && !self.npm_got_through {
            self.tell(npm_apt_hint())?;
        }
        Ok(())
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

    /// Reads everything that is there now, and never waits.
    fn read_waiting(&mut self, journal: &mut Journal) -> SandyardResult<()> {
        loop {
            let mut ready = [watch(self.pipe.as_ref(), libc::POLLIN)];
            let found = wait(&mut ready, Some(Duration::ZERO), None).is_ok();
            if self.pipe.is_none() || !found || ready[0].revents == 0 {
                return Ok(());
            }
            self.read(journal)?;
        }
    }

    /// Reads until the pipe ends, or until the first problem. The pipe is closed after both.
    fn read_to_end(&mut self, journal: &mut Journal) -> SandyardResult<()> {
        let mut read = Ok(());
        while self.pipe.is_some() && read.is_ok() {
            read = self.read(journal);
        }
        self.pipe = None;
        read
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
/// All yards together had too little memory, and this one was chosen.
const MEMORY_YARDS: u8 = b'm';
/// The computer had too little memory available, and this yard was chosen.
const MEMORY_COMPUTER: u8 = b'c';
/// Programs waited too long for memory, and this yard was chosen before the guard of the system acts.
const MEMORY_GUARD: u8 = b'g';
/// The launcher of an interactive run is gone.
const TERMINAL: u8 = b't';
const TIME: u8 = b'l';

fn disk_letter(trouble: Trouble) -> u8 {
    match trouble {
        Trouble::Low { .. } => DISK,
        Trouble::Unreadable(_) | Trouble::NoReserve => NO_LOOK,
    }
}

fn memory_letter(cause: MemoryCause) -> u8 {
    match cause {
        MemoryCause::ForComputer => MEMORY_COMPUTER,
        MemoryCause::BeforeMemoryGuard => MEMORY_GUARD,
        _ => MEMORY_YARDS,
    }
}

/// For the signal handler, which can reach nothing else.
static RING: AtomicI32 = AtomicI32::new(-1);

/// A pipe into which the signal of systemd and the watches write one letter. The first one counts.
struct Bell {
    hear: PipeReader,
    ring: PipeWriter,
    first: Option<EndReason>,
    memory_cause: Option<MemoryCause>,
    /// What this yard held when its watch ended it, if it knew.
    held: Arc<OnceLock<MemoryHeld>>,
}

impl Bell {
    fn new() -> io::Result<Self> {
        let (mut hear, mut ring) = io::pipe()?;
        // The kernel gets memory for a pipe with the first letter, and keeps it when the pipe is empty
        // again. The watch over the disk must not wait for memory.
        ring.write_all(b".")?;
        hear.read_exact(&mut [0])?;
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
            memory_cause: None,
            held: Arc::default(),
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
                let (reason, cause) = match letter[0] {
                    DISK => (EndReason::DiskReserveLow, None),
                    NO_LOOK => (EndReason::DiskReserveUnknown, None),
                    MEMORY_YARDS => (
                        EndReason::MemoryLimitExceeded,
                        Some(MemoryCause::ForOtherYards),
                    ),
                    MEMORY_COMPUTER => (
                        EndReason::MemoryLimitExceeded,
                        Some(MemoryCause::ForComputer),
                    ),
                    MEMORY_GUARD => (
                        EndReason::MemoryLimitExceeded,
                        Some(MemoryCause::BeforeMemoryGuard),
                    ),
                    TERMINAL => (EndReason::TerminalClosed, None),
                    TIME => (EndReason::TimeLimitExceeded, None),
                    _ => (EndReason::StoppedByOwner, None),
                };
                self.first = Some(reason);
                self.memory_cause = cause;
            }
        }
        self.first
    }

    fn memory_cause(&mut self) -> Option<MemoryCause> {
        let _ = self.heard();
        self.memory_cause
    }
}

impl Drop for Bell {
    fn drop(&mut self) {
        RING.store(-1, Ordering::Release);
    }
}

/// How long a wait for the end of the time lasts at most. A computer that slept has not counted it.
const TIME_LOOK: Duration = Duration::from_secs(1);

/// Waits for the end of the time, and says false when nobody needs it any more. It takes no memory and
/// opens no file, see [`Supervisor::end_yard`].
fn time_runs_out(
    clock: &RunClock,
    time: Duration,
    stopped: &std::sync::mpsc::Receiver<std::convert::Infallible>,
) -> bool {
    loop {
        let left = time.saturating_sub(clock.elapsed());
        if left.is_zero() {
            return true;
        }
        if let Err(std::sync::mpsc::RecvTimeoutError::Disconnected) =
            stopped.recv_timeout(left.min(TIME_LOOK))
        {
            return false;
        }
    }
}

/// Ends with the drop. Drop it before the session, see [`TerminalSession::door_closer`].
#[derive(Debug)]
struct TimeWatch(
    Option<(
        std::sync::mpsc::Sender<std::convert::Infallible>,
        thread::JoinHandle<()>,
    )>,
);

impl Drop for TimeWatch {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.0.take() {
            drop(stop);
            let _ = worker.join();
        }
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
    stop_running_yard_with(paths, project, yard, run_id, running, stop)
}

fn stop_running_yard_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    run_id: Option<&RunId>,
    running: impl Fn(&Path) -> SandyardResult<Option<RunId>>,
    stop_run: impl Fn(&RunId) -> SandyardResult<()>,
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
        return stop_run(run_id);
    }
    let project = identify_project(project.unwrap_or(Path::new(".")))?;
    let (layout, folder) = match find_open_yard_to_look_at(paths, &project, yard) {
        // The service of a first start has the yard already, before it has its name.
        Err(refusal) if refusal.kind == RefusalKind::YardBusy => {
            let first = yards::find_first_starts(paths, &project, yard)?;
            if let [(one, _, _), _, ..] = &first[..] {
                return Err(refusal.with_hint(format!(
                    "Choose one with `--yard`, for example `{}`.",
                    here_for("sandyard stop", one)
                )));
            }
            if let Some((first_yard, draft, first_folder)) = first.first() {
                let published = draft.with_file_name(first_yard.as_str());
                for dir in [draft, &published] {
                    let Some(opened) = crate::folders::optional_anchor(dir)? else {
                        continue;
                    };
                    if yards::optional(&opened, ".lock")?.is_none() {
                        continue;
                    }
                    // Publication can move the lock even while we read it. Check the
                    // name we actually used before trusting either the run or an error.
                    let found = running(dir);
                    if let Err(error) = check_same_folder(dir, first_yard, first_folder) {
                        if crate::folders::optional_anchor(dir)?.is_none() {
                            continue;
                        }
                        return Err(error);
                    }
                    if let Some(run_id) = found? {
                        return stop_run(&run_id);
                    }
                    break;
                }
            }
            return Err(refusal.with_hint(
                "Run the same command again in a moment, or press Ctrl-C where that start goes on.",
            ));
        }
        found => found?,
    };
    match running(&layout.yard_dir)? {
        Some(run_id) => {
            // A new yard can have the same name. From here on the run belongs to this yard alone.
            check_same_yard(paths, &layout.yard_id, &folder)?;
            drop(folder);
            stop_run(&run_id)
        }
        None => {
            let reason = format!(
                "The yard {} is not running. There is nothing to stop.",
                layout.yard_id
            );
            Err(not_running(reason).with_hint(
                "If a first start is still going, `sandyard ls` shows its yard, and `sandyard stop --yard NAME` ends it.",
            ))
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
        .env("LC_ALL", "C")
        .output()
        .map_err(failed("ask systemd for the run"))?;
    if !answer.status.success() {
        let refusal = internal("systemd did not say whether the yard runs.");
        return Err(crate::service::with_the_reason(refusal, &answer.stderr));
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
    use crate::routes::plan_project_routes;
    use crate::socket_wall::WhyBlocked;
    use crate::terminal::open_attach_session;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn stop_follows_a_first_start_published_while_reading_the_lock() {
        let root = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(root.path());
        let project = root.path().join("project");
        fs::create_dir_all(project.join(".git/objects")).unwrap();
        fs::create_dir_all(project.join(".git/refs")).unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let id = identify_project(&project).unwrap();
        let (stage, _lock) = yards::acquire_yard(&paths, &id, None, None).unwrap();
        let run = RunId::new("first-run").unwrap();
        let stopped = std::cell::Cell::new(false);
        stop_running_yard_with(
            &paths,
            Some(&project),
            Some(&stage.yard_id),
            None,
            |dir| {
                if Some(dir) == stage.staging_dir.as_deref() {
                    yards::finalize_staging_yard(&stage).unwrap();
                    return running(dir);
                }
                assert_eq!(dir, stage.yard_dir);
                assert!(dir.join(".lock").is_file());
                Ok(Some(run.clone()))
            },
            |found| {
                assert_eq!(found, &run);
                assert!(!stopped.replace(true));
                Ok(())
            },
        )
        .unwrap();
        assert!(stopped.get());
    }

    #[test]
    fn stop_cannot_follow_a_reused_yard_name() {
        let _guard = yards::FORK_GUARD.write().unwrap();
        for named in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let paths = SandyardPaths::with_base(root.path());
            let project_a = root.path().join("project-a");
            let project_b = root.path().join("project-b");
            for project in [&project_a, &project_b] {
                fs::create_dir_all(project.join(".git/objects")).unwrap();
                fs::create_dir_all(project.join(".git/refs")).unwrap();
                fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            }
            let id_a = identify_project(&project_a).unwrap();
            let id_b = identify_project(&project_b).unwrap();
            let demo = YardId::new("demo").unwrap();
            let (stage_a, lock_a) = yards::acquire_yard(&paths, &id_a, None, Some(&demo)).unwrap();
            let layout = yards::finalize_staging_yard(&stage_a).unwrap();
            yards::tests::release(lock_a);

            let run_a = RunId::new("run-a").unwrap();
            let run_b = RunId::new("run-b").unwrap();
            let yard = named.then_some(&layout.yard_id);

            // Positive control: unchanged folder stops run_a.
            let stopped_a = std::cell::RefCell::new(Vec::new());
            stop_running_yard_with(
                &paths,
                Some(&project_a),
                yard,
                None,
                |dir| {
                    assert_eq!(dir, layout.yard_dir);
                    Ok(Some(run_a.clone()))
                },
                |run| {
                    stopped_a.borrow_mut().push(run.clone());
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(*stopped_a.borrow(), vec![run_a]);

            // Replacement case: swap project A's yard out for project B's yard of the same name
            // during lookup and verify stop refuses without stopping run_b.
            let stopped_b = std::cell::RefCell::new(Vec::new());
            let refusal = stop_running_yard_with(
                &paths,
                Some(&project_a),
                yard,
                None,
                |dir| {
                    assert_eq!(dir, layout.yard_dir);
                    fs::rename(dir, root.path().join("old-a")).unwrap();
                    let (stage_b, lock_b) =
                        yards::acquire_yard(&paths, &id_b, None, Some(&demo)).unwrap();
                    let _ = yards::finalize_staging_yard(&stage_b).unwrap();
                    yards::tests::release(lock_b);
                    Ok(Some(run_b.clone()))
                },
                |run| {
                    stopped_b.borrow_mut().push(run.clone());
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(stopped_b.borrow().is_empty(), "project B was stopped");
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
            assert!(
                refusal
                    .message
                    .contains("was deleted while this command ran"),
                "{refusal}"
            );
        }
    }

    /// A token of the rule check that GitHub did not revoke is in the log of the run, also when the
    /// check then refuses the start, and the start still ends with the refusal of the check.
    #[test]
    fn the_log_of_a_start_has_a_shared_processor_limit_only_where_there_is_one() {
        let mut case = crate::update::tests::Case::new();
        let rules = &mut case.spec.effective_rules.rules;
        rules.shared_cpu_quota_percent = Some(70);
        let logged = |release| match start_event_on(release, &case.spec) {
            LogEvent::Start {
                shared_cpu_quota_percent,
                limits,
                ..
            } => (shared_cpu_quota_percent, limits.cpu_quota_percent),
            other => panic!("{other:?}"),
        };
        assert_eq!(logged("6.8.0-163-generic"), (None, 150));
        assert_eq!(logged("7.0.0-48-generic"), (Some(70), 150));
    }

    #[test]
    fn a_kept_token_of_the_rule_check_is_logged_also_when_the_check_refuses() {
        use crate::push::github::rule_tokens_not_revoked;
        let logged = |checked: SandyardResult<u32>| {
            let mut lines = Vec::new();
            let result = log_kept_rule_tokens(checked, |event| {
                match event {
                    LogEvent::Problem { message, .. } => lines.push(message),
                    other => panic!("{other:?}"),
                }
                Ok(())
            });
            (result.map_err(|e| e.message), lines)
        };
        let one = rule_tokens_not_revoked(1).unwrap();
        let two = rule_tokens_not_revoked(2).unwrap();
        let refusal = |note: &str| {
            let said = format!("The repository rule has a bypass.{note}");
            // As the helper of the start sends it.
            let sent = serde_json::to_vec(&Err::<u32, _>(internal(said))).unwrap();
            serde_json::from_slice::<SandyardResult<u32>>(&sent).unwrap()
        };
        // The controls: a check that kept nothing, passed or refused, writes nothing.
        assert_eq!(logged(Ok(0)), (Ok(()), vec![]));
        let (result, lines) = logged(refusal(""));
        assert_eq!(result.unwrap_err(), "The repository rule has a bypass.");
        assert_eq!(lines, Vec::<String>::new());
        // A check that passed.
        assert_eq!(logged(Ok(1)), (Ok(()), vec![one.clone()]));
        assert_eq!(logged(Ok(2)), (Ok(()), vec![two.clone()]));
        // A check that refused: the line is written, and the refusal stays the answer.
        for note in [&one, &two] {
            let (result, lines) = logged(refusal(&format!(" {note}")));
            assert!(
                result
                    .unwrap_err()
                    .starts_with("The repository rule has a bypass.")
            );
            assert_eq!(&lines, std::slice::from_ref(note));
        }
        // A log that cannot be written does not take the place of the refusal of the check, but
        // it stops a start whose check passed.
        let full = |_| Err(internal("The log is full."));
        let refused = log_kept_rule_tokens(refusal(&format!(" {one}")), full).unwrap_err();
        assert!(
            refused.message.starts_with("The repository rule"),
            "{refused:?}"
        );
        let stopped = log_kept_rule_tokens(Ok(1), full).unwrap_err();
        assert_eq!(stopped.message, "The log is full.");
    }

    #[test]
    fn rule_check_requires_a_whole_reply_and_a_clean_exit() {
        let within = |script: &str, limit: Duration| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            rule_reply(cmd, vec![], limit)
        };
        // A busy computer can take long to start a shell, so where an answer comes, the limit
        // only ends a hang. It is short where the time has to run out.
        let run = |script: &str| within(script, Duration::from_secs(60));
        assert_eq!(run(r#"printf '{"Ok":0}'"#), Ok(0));
        // A token of the check that GitHub did not revoke.
        assert_eq!(run(r#"printf '{"Ok":2}'"#), Ok(2));
        let refused = internal("rule refused").with_hint("try later");
        let wire = serde_json::to_string(&SandyardResult::<()>::Err(refused.clone())).unwrap();
        assert_eq!(run(&format!("printf '{wire}'")), Err(refused));
        let (bell, mut stop) = io::pipe().unwrap();
        stop.write_all(&[STOP]).unwrap();
        let watch = StartWatch {
            bell: bell.into(),
            terminal: None,
            clock: RunClock::start(boot_time),
            time: Duration::from_secs(30),
            disk: None,
        };
        let stopped = during_start(Some(watch), || run("exec /usr/bin/sleep 30"));
        assert_eq!(stopped.unwrap_err().message, "Startup interrupted.");
        assert_eq!(
            run("kill -KILL $$").unwrap_err().message,
            "The rule check did not finish."
        );
        assert_eq!(
            within("exec /usr/bin/sleep 30", Duration::from_secs(2))
                .unwrap_err()
                .message,
            "The rule check timed out."
        );
        for script in [
            "true",
            "echo nonsense",
            r#"printf '{"Ok":0}x'"#,
            r#"printf '{"Ok":null}'"#,
        ] {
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
            clock: RunClock::start(boot_time),
            time: Duration::from_secs(15),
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

    #[test]
    fn guide_reopens_after_replacement_and_refuses_partial_writes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path();
        let shown = dir.join(SHOWN);
        fs::create_dir(&shown).unwrap();
        let text = shown.join("yard.txt");
        let json = shown.join("yard.json");
        let marker = dir.join("marker");
        fs::write(&marker, "outside").unwrap();
        symlink(&marker, &text).unwrap();
        let publish = |n| {
            publish_guide(
                dir,
                crate::guidance::GuideFiles {
                    text: format!("Generation {n}"),
                    json: format!(r#"{{"generation":{n}}}"#),
                },
            )
        };
        publish(1).unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), "outside");
        let held = [File::open(&text).unwrap(), File::open(&json).unwrap()];
        thread::scope(|scope| {
            let reader = scope.spawn(|| {
                for _ in 0..100 {
                    let t = fs::read_to_string(&text).unwrap();
                    assert!(matches!(t.as_str(), "Generation 1" | "Generation 2"));
                    let j: serde_json::Value =
                        serde_json::from_reader(File::open(&json).unwrap()).unwrap();
                    assert!(matches!(j["generation"].as_u64(), Some(1 | 2)));
                }
            });
            publish(2).unwrap();
            reader.join().unwrap();
        });
        assert_eq!(io::read_to_string(&held[0]).unwrap(), "Generation 1");
        assert_eq!(io::read_to_string(&held[1]).unwrap(), r#"{"generation":1}"#);
        assert_eq!(fs::read_to_string(&text).unwrap(), "Generation 2");
        let full = publish_with(
            dir,
            crate::guidance::GuideFiles {
                text: "next".into(),
                json: "{}".into(),
            },
            |file, bytes| {
                if bytes == b"next" {
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC));
                }
                file.write_all(bytes)
            },
        );
        assert_eq!(full.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(fs::read_to_string(&text).unwrap(), "Generation 2");
        assert_eq!(fs::read_to_string(&json).unwrap(), r#"{"generation":2}"#);
        fs::remove_file(dir.join("yard.txt")).unwrap();
        fs::remove_file(dir.join("yard.json")).unwrap();
        symlink(&marker, dir.join("yard.txt")).unwrap();
        assert_eq!(publish(3).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&marker).unwrap(), "outside");
        assert_eq!(fs::read_to_string(&json).unwrap(), r#"{"generation":2}"#);
    }

    /// The wait for the end of the wall lasts its whole moment, also when signals come. They cut
    /// off one plain wait, the control.
    #[test]
    fn a_signal_does_not_cut_off_the_wait_for_the_wall() {
        use std::os::unix::thread::JoinHandleExt;
        extern "C" fn nothing(_: libc::c_int) {}
        let handler = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: the handler does nothing, and the other tests with this signal have the same one.
        assert_ne!(
            unsafe { libc::signal(libc::SIGUSR2, handler) },
            libc::SIG_ERR
        );
        let interrupted = |plain: bool| {
            let (reader, _writer) = io::pipe().unwrap();
            let waiting = thread::spawn(move || {
                let mut files = [watch(Some(&reader.as_fd()), libc::POLLIN)];
                let begin = Instant::now();
                if plain {
                    wait(&mut files, Some(STARTER_WALL_GRACE), None).unwrap();
                } else {
                    wait_for_the_wall(&mut files);
                }
                begin.elapsed()
            });
            while !waiting.is_finished() {
                thread::sleep(Duration::from_millis(20));
                // SAFETY: the thread is not joined yet, so its handle is valid.
                let sent = unsafe { libc::pthread_kill(waiting.as_pthread_t(), libc::SIGUSR2) };
                assert!(sent == 0 || waiting.is_finished());
            }
            waiting.join().unwrap()
        };
        assert!(interrupted(true) < STARTER_WALL_GRACE);
        assert!(interrupted(false) >= STARTER_WALL_GRACE);
    }

    /// The guide is written in the loop that answers the yard, so it never waits for the disk.
    /// The file is swapped for a pipe, where a wait for the disk fails with EINVAL.
    #[test]
    fn the_guide_is_written_without_a_wait_for_the_disk() {
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path();
        fs::create_dir(dir.join(SHOWN)).unwrap();
        let mut pipes = Vec::new();
        let files = crate::guidance::GuideFiles {
            text: "Generation 1".into(),
            json: r#"{"generation":1}"#.into(),
        };
        publish_with(dir, files, |file, bytes| {
            file.write_all(bytes)?;
            let (reader, writer) = io::pipe()?;
            // The control: the pipe refuses the wait that a file on a disk would make.
            assert_eq!(
                File::from(OwnedFd::from(writer.try_clone()?))
                    .sync_all()
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EINVAL)
            );
            *file = File::from(OwnedFd::from(writer));
            pipes.push(reader);
            Ok(())
        })
        .unwrap();
        assert_eq!(pipes.len(), 2);
        let shown = dir.join(SHOWN);
        assert_eq!(
            fs::read_to_string(shown.join("yard.txt")).unwrap(),
            "Generation 1"
        );
        assert_eq!(
            fs::read_to_string(shown.join("yard.json")).unwrap(),
            r#"{"generation":1}"#
        );
    }

    #[test]
    fn guide_only_shows_public_fields_and_verified_tool_paths() {
        use crate::types::{MountStep, PresetKind};
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path().canonicalize().unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(&dir, RunMode::Unattended, &mut after);
        let spec = &mut s.spec;
        let tool = dir.join("tools");
        fs::create_dir(&tool).unwrap();
        spec.effective_rules.rules.tool_dirs.push(tool.clone());
        spec.effective_rules
            .rules
            .own_addresses
            .push("192.0.2.25".parse().unwrap());
        spec.env.push(("VISIBLE".into(), "private-value".into()));
        spec.read_only.push(dir.join("host-source/readable"));
        spec.socket_path = dir.join("private-socket");
        spec.paths.runtime_dir = dir.join("private-runtime");
        let mounts = MountPlan::new(
            vec![MountStep::Bind(VerifiedMount {
                source: CheckedHandle::Dir(open_dir(&tool).unwrap()),
                access: MountAccess::ReadOnly,
                target: tool.clone(),
            })],
            vec![
                "private-proxy".into(),
                "private-cgroup".into(),
                "private-pid".into(),
            ],
        );
        let mut routes = RoutePlan::default();
        routes.variables.extend([
            ("API_KEY".into(), "private-placeholder".into()),
            ("TOKEN".into(), "private-credential".into()),
        ]);
        let forbidden = [
            "private-value",
            "private-socket",
            "private-runtime",
            "private-placeholder",
            "private-credential",
            "host-source",
            "private-proxy",
            "private-cgroup",
            "private-pid",
            "192.0.2.25",
            dir.to_str().unwrap(),
        ];
        let leaks = |value: &str| forbidden.iter().any(|m| value.contains(m));
        for kind in [
            PresetKind::Claude,
            PresetKind::Codex,
            PresetKind::Grok,
            PresetKind::Omp,
        ] {
            let preset = crate::presets::get_preset(kind).unwrap();
            spec.command = preset.command.clone();
            spec.preset = Some(preset);
            let guide = LiveGuide::new(
                spec,
                &mounts,
                &routes,
                &[],
                SocketWall::Blocked(WhyBlocked::NotTried),
            )
            .unwrap();
            let files = guide.inventory.render(1).unwrap();
            let mut j: serde_json::Value = serde_json::from_str(&files.json).unwrap();
            assert_eq!(j["tool_folders"], serde_json::json!([tool]));
            j.as_object_mut().unwrap().remove("tool_folders");
            assert_eq!(
                j["variables"],
                serde_json::json!(["VISIBLE", "API_KEY", "TOKEN"])
            );
            assert_eq!(
                j["read_only_folders"],
                serde_json::json!(["/var/ro/readable"])
            );
            let yard_txt = "/run/sandyard/yard.txt";
            let instruction = if kind == PresetKind::Omp {
                let in_cmd = spec.command.iter().any(|v| v.contains(yard_txt));
                assert!(!in_cmd);
                let hint = Path::new(".omp/agent/APPEND_SYSTEM.md");
                let paths = &spec.preset.as_ref().unwrap().protected_paths;
                let entry = paths.iter().find(|p| p.relative_path == hint).unwrap();
                match crate::presets::setting(entry) {
                    Some(crate::presets::Setting::Locked(text)) => text,
                    _ => panic!("OMP hint must be locked in .omp/agent/APPEND_SYSTEM.md"),
                }
            } else {
                let found = spec.command.iter().find(|v| v.contains(yard_txt));
                found.unwrap().as_str()
            };
            assert!(instruction.contains(yard_txt));
            assert!(instruction.contains("/run/sandyard/blocked"));
            for body in [files.text.as_str(), &j.to_string(), instruction] {
                assert!(!leaks(body));
                for marker in forbidden {
                    assert!(leaks(&format!("{body}{marker}")));
                }
            }
        }
        assert!(
            LiveGuide::new(
                spec,
                &MountPlan::new(vec![], vec![]),
                &routes,
                &[],
                SocketWall::Blocked(WhyBlocked::NotTried),
            )
            .is_err()
        );
        spec.env.push(("bad-name".into(), String::new()));
        assert!(
            LiveGuide::new(
                spec,
                &mounts,
                &routes,
                &[],
                SocketWall::Blocked(WhyBlocked::NotTried),
            )
            .is_err()
        );
        assert!(Route::from_name("bad/name").is_none());
        assert!(ReadOnlyFolder::from_place(Path::new("/var/ro/..")).is_none());
        assert!(crate::guidance::SyncedRef::new("refs/sandyard/yours/../hidden").is_none());
    }

    /// A guide that cannot be made ends the run as a fault of the supervisor. A wrong `pixi` was
    /// checked before it, so it is a refusal all the same.
    #[test]
    fn a_wrong_pixi_is_a_refusal_whatever_end_a_later_step_has_set() {
        let refusal = |kind| Refusal::new(kind, "planted");
        let later = || guide_error(invalid_guide());
        let wrong = refusal(RefusalKind::PixiVerificationFailed);
        let stopped = refusal(RefusalKind::InternalError);
        for (proven, seen, reason) in [
            (Err(wrong.clone()), wrong, EndReason::StartRefused),
            (Err(stopped), later(), EndReason::SupervisorError),
            (Ok(()), later(), EndReason::SupervisorError),
        ] {
            let mut end = EndReason::SupervisorError;
            assert_eq!(pixi_first(proven, later(), &mut end), seen);
            assert_eq!(end, reason);
        }
    }

    /// The yard was the only one of its project at the start. Another yard can come while it runs,
    /// and then a command without the name would be refused, or mean another yard.
    #[test]
    fn the_guide_names_its_yard_also_when_the_project_had_only_this_one() {
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path().canonicalize().unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(&dir, RunMode::Unattended, &mut after);
        let plan = MountPlan::new(vec![], vec![]);
        let wall = SocketWall::Blocked(WhyBlocked::NotTried);
        let guide = LiveGuide::new(&s.spec, &plan, &RoutePlan::default(), &[], wall).unwrap();
        s.guide = Some(guide);
        let shown = s.run_dir.join(SHOWN);
        fs::create_dir_all(&shown).unwrap();
        s.refresh_guide(&mut None, None).unwrap();
        let guide = fs::read_to_string(shown.join("yard.json")).unwrap();
        let guide: serde_json::Value = serde_json::from_str(&guide).unwrap();
        let command = guide["pixi"].as_str().unwrap().split('`').nth(1).unwrap();
        let yard = &s.spec.layout.yard_id;
        assert!(command.contains(yard.as_str()), "{command}");
        assert_eq!(
            command,
            crate::printed::here_for("sandyard allow conda.anaconda.org", yard)
        );
        // The other messages of this run stay as they were.
        assert_eq!(crate::printed::here("sandyard diff"), "sandyard diff");
    }

    #[test]
    fn guide_tracks_only_planned_bindings_and_push_without_reading_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path().canonicalize().unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(&dir, RunMode::Unattended, &mut after);
        let spec = &mut s.spec;
        let paths = &spec.paths;
        let project = &spec.project.project_id;
        let keys = crate::keys::keys_dir_path(paths).unwrap();
        let projects = paths.yards_dir.parent().unwrap().join("push/projects");
        let scoped = keys.join("scoped");
        ensure_private_dir(&scoped).unwrap();
        let own = || vec![spec.project.grant_id.clone()];
        let granted = std::cell::RefCell::new(own());
        ensure_private_dir(&projects).unwrap();
        let write = |path: &Path, data: serde_json::Value| {
            let stage = path.with_extension("new");
            fs::write(&stage, data.to_string()).unwrap();
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(stage, path).unwrap();
        };
        let binding = |host: &str| {
            write(
                &scoped.join("sample.json"),
                serde_json::json!({
                    "projects":granted.borrow().iter().map(|id| serde_json::json!({
                        "id":id,"folder":"/project"
                    })).collect::<Vec<_>>(),
                    "name":"sample","host":host,"port":443,"methods":["POST"],"paths":["/v1/messages"],"header":"x-api-key"
                }),
            )
        };
        binding("api.example.com");
        let select_app = |id: u64| {
            write(
                &projects.join(format!("{project}.json")),
                serde_json::json!({
                    "project_id":project,"repository":"example/shop","repository_id":1,"installation_id":2,"app_id":id,
                    "all_yards":true,"enabled_yards":[],"disabled_yards":[]
                }),
            )
        };
        select_app(3);
        let grant = [(project.as_str(), spec.project.grant_id.as_str())];
        let no_creds = Some(Path::new("/nonexistent/systemd-creds"));
        crate::push::apps::store_app_for_test(paths, 3, Some(b"key"), no_creds, &grant).unwrap();
        let rules = &mut spec.effective_rules.rules;
        rules.allowed_servers = (0..100)
            .map(|n| AllowedServer {
                host: format!("s{n}.example.com"),
                port: 443,
            })
            .collect();
        rules.allowed_servers.push(AllowedServer {
            host: "api.example.com".into(),
            port: 443,
        });
        let yard = &spec.layout.yard_id;
        let plan = plan_project_routes(paths, &spec.project, yard, rules, None, &[]).unwrap();
        let servers = plan.without_bound(&rules.allowed_servers);
        assert_eq!(servers.len(), 100);
        spec.env
            .push(("PUBLIC_NAME".into(), "private-value".into()));
        spec.read_only.push(dir.join("private-source/manual"));
        let mounts = MountPlan::new(vec![], vec![]);
        let guide = std::cell::RefCell::new(
            LiveGuide::new(
                spec,
                &mounts,
                &plan,
                &[],
                SocketWall::Blocked(WhyBlocked::NotTried),
            )
            .unwrap(),
        );
        let shown = dir.join(SHOWN);
        fs::create_dir(&shown).unwrap();
        // A step waits for a reading of the stores that began after its change, not for a time:
        // how long that takes is for the computer to say, and the guide's files here are on a
        // disk, where a write can take seconds. The minute only ends a hang.
        let seen = std::cell::Cell::new(None::<Instant>);
        let shortest = std::cell::Cell::new(Duration::MAX);
        // With `locked`, no reading can be made: the guide has to turn off by itself. It notes
        // whether any reading has said that the key is gone.
        let wait = |key: bool, push: bool, ended: bool, locked: Option<&AtomicBool>| {
            let start = Instant::now();
            loop {
                guide
                    .borrow_mut()
                    .refresh(&dir, &servers, &[], ended)
                    .unwrap();
                let raw = fs::read_to_string(shown.join("yard.json")).unwrap();
                let text = fs::read_to_string(shown.join("yard.txt")).unwrap();
                let j: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(j["schema_version"], 1);
                assert_eq!(j["servers"], serde_json::json!(servers));
                assert_eq!(
                    j["read_only_folders"],
                    serde_json::json!(["/var/ro/manual"])
                );
                assert_eq!(j["variables"][0], "PUBLIC_NAME");
                assert_eq!(
                    j["limits"],
                    serde_json::json!(spec.effective_rules.rules.limits)
                );
                assert!(text.len() <= 1024 && text.contains("Servers: 100."));
                assert!(text.starts_with(&format!("Generation {}\n", j["generation"])));
                for marker in [
                    "private-value",
                    "private-source",
                    dir.to_str().unwrap(),
                    "example/shop",
                ] {
                    assert!(!raw.contains(marker) && !text.contains(marker));
                }
                assert!(start.elapsed() < Duration::from_secs(60), "{text}");
                let read = guide.borrow().status.as_ref().map(|s| s.last);
                if let (Some(before), Some(at)) = (seen.replace(read), read)
                    && at > before
                {
                    shortest.set(shortest.get().min(at - before));
                }
                let fresh = read.is_none_or(|at| at > start);
                let routes = if key {
                    serde_json::json!(["sample"])
                } else {
                    serde_json::json!([])
                };
                if j["routes"] == routes && j["push"] == push && j["pull_requests"] == push {
                    if let Some(said_gone) = locked {
                        assert!(!said_gone.load(Ordering::SeqCst), "{text}");
                        break;
                    }
                    if fresh {
                        break;
                    }
                } else if fresh && locked.is_none() {
                    // A reading made after the change never shows what was before it. It can
                    // show nothing, as one that took too long does.
                    assert!(
                        j["routes"] == serde_json::json!([])
                            && j["push"] == false
                            && j["pull_requests"] == false,
                        "{text}"
                    );
                }
                thread::sleep(Duration::from_millis(25));
            }
        };
        let check = |key, push, ended| wait(key, push, ended, None);
        check(true, true, false);
        crate::push::apps::store_app_for_test(paths, 4, Some(b"key"), no_creds, &grant).unwrap();
        select_app(4);
        check(true, false, false);
        select_app(3);
        check(true, true, false);
        binding("other.example.com");
        check(false, true, false);
        binding("api.example.com");
        check(true, true, false);
        // The grant goes to another project, then to nobody, and comes back.
        for other in [vec!["c".repeat(64)], vec![]] {
            granted.replace(other);
            binding("api.example.com");
            check(false, true, false);
            granted.replace(own());
            binding("api.example.com");
            check(true, true, false);
        }
        crate::keys::run_key_rm_with(paths, "sample", &mut Vec::new()).unwrap();
        check(false, true, false);
        // The start of this yard would have done the upgrade.
        let upgrade = paths.yards_dir.with_file_name("upgrade");
        ensure_private_dir(&upgrade).unwrap();
        fs::write(upgrade.join("state"), "0.3\n").unwrap();
        fs::set_permissions(upgrade.join("state"), fs::Permissions::from_mode(0o600)).unwrap();
        // Taken away, and then given again with another number: not for this run, for which the
        // route stays refused too. A new start has it.
        let root = &spec.project.worktree_root;
        let grant = |change| {
            crate::push::apps::change_app_grant(paths, 3, root, change, &mut Vec::new()).unwrap();
        };
        grant(crate::types::GrantChange::Revoke);
        check(false, false, false);
        grant(crate::types::GrantChange::Grant);
        select_app(3);
        // Three readings of the new permission, and each leaves it refused.
        for _ in 0..3 {
            check(false, false, false);
        }
        binding("api.example.com");
        let rules = &spec.effective_rules.rules;
        let plan = plan_project_routes(paths, &spec.project, yard, rules, None, &[]).unwrap();
        guide.replace(
            LiveGuide::new(
                spec,
                &mounts,
                &plan,
                &[],
                SocketWall::Blocked(WhyBlocked::NotTried),
            )
            .unwrap(),
        );
        // Another reader from here on.
        seen.set(None);
        check(true, true, false);
        crate::push::github::run_push_off(paths, Some(root), None).unwrap();
        check(true, false, false);
        let lock = File::open(&keys).unwrap();
        lock.lock().unwrap();
        // From before the change on, every reading passes through here. A time could not tell
        // them apart: one that still shows the key can begin just before the change.
        let said_gone = Arc::new(AtomicBool::new(false));
        {
            let mut guide = guide.borrow_mut();
            let status = guide.status.as_mut().unwrap();
            let (send, updates) = mpsc::sync_channel(2);
            let readings = std::mem::replace(&mut status.updates, updates);
            let said_gone = Arc::clone(&said_gone);
            thread::spawn(move || {
                for (at, state) in readings {
                    if state.keys.is_empty() {
                        said_gone.store(true, Ordering::SeqCst);
                    }
                    if send.send((at, state)).is_err() {
                        break;
                    }
                }
            });
        }
        binding("other.example.com");
        wait(false, false, false, Some(&said_gone));
        lock.unlock().unwrap();
        binding("api.example.com");
        check(true, false, false);
        check(false, false, true);
        // The reader looks again in less than two seconds. A busy computer can make one pause
        // longer, but not every one of them.
        assert!(
            shortest.get() < Duration::from_secs(2),
            "{:?}",
            shortest.get()
        );

        // Only the marks change: a new generation, and the guide names them.
        let generation = || {
            let raw = fs::read_to_string(shown.join("yard.json")).unwrap();
            serde_json::from_str::<serde_json::Value>(&raw).unwrap()["generation"]
                .as_u64()
                .unwrap()
        };
        let before = generation();
        let marked = vec![servers[0].clone()];
        guide
            .borrow_mut()
            .refresh(&dir, &servers, &marked, false)
            .unwrap();
        assert_eq!(generation(), before + 1);
        let raw = fs::read_to_string(shown.join("yard.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&raw).unwrap()["until_stop_servers"],
            serde_json::json!(marked)
        );
        let text = fs::read_to_string(shown.join("yard.txt")).unwrap();
        assert!(
            text.contains("1 server closes when this run stops.\n"),
            "{text}"
        );
        // The same marks again make no new generation.
        guide
            .borrow_mut()
            .refresh(&dir, &servers, &marked, false)
            .unwrap();
        assert_eq!(generation(), before + 1);
        // Removing the mark makes a new generation and drops the sentence.
        guide
            .borrow_mut()
            .refresh(&dir, &servers, &[], false)
            .unwrap();
        assert_eq!(generation(), before + 2);
        let text = fs::read_to_string(shown.join("yard.txt")).unwrap();
        assert!(!text.contains("closes when this run stops"), "{text}");
    }

    /// The rule that turns the guide off when the stores cannot be read, with readings and their
    /// times given by hand.
    #[test]
    fn a_reading_older_than_1300_ms_turns_the_guide_off() {
        let root = tempfile::tempdir_in("target").unwrap();
        let dir = root.path().canonicalize().unwrap();
        let mut after = |_| Ok(());
        let (s, _launcher) = waiting_supervisor(&dir, RunMode::Unattended, &mut after);
        let shown = dir.join(SHOWN);
        fs::create_dir(&shown).unwrap();
        let mounts = MountPlan::new(vec![], vec![]);
        let mut guide = LiveGuide::new(
            &s.spec,
            &mounts,
            &RoutePlan::default(),
            &[],
            SocketWall::Blocked(WhyBlocked::NotTried),
        )
        .unwrap();
        let (send, updates) = mpsc::sync_channel(1);
        guide.status = Some(RouteStatus {
            updates,
            _stop: mpsc::channel().0,
            last: Instant::now(),
        });
        // The generation, the routes, pushing and pull requests of the written guide.
        let written = || {
            let raw = fs::read_to_string(shown.join("yard.json")).unwrap();
            let j: serde_json::Value = serde_json::from_str(&raw).unwrap();
            serde_json::json!([j["generation"], j["routes"], j["push"], j["pull_requests"]])
        };
        let mut refresh_at_age = |age: Option<u64>| {
            if let Some(age) = age {
                let then = Instant::now().checked_sub(Duration::from_millis(age));
                guide.status.as_mut().unwrap().last = then.unwrap();
            }
            guide.refresh(&dir, &[], &[], false).unwrap();
        };
        let on = Available {
            keys: vec![Route::from_name("sample").unwrap()],
            push: true,
            pulls: true,
        };
        send.send((Instant::now(), on)).unwrap();
        refresh_at_age(None);
        assert_eq!(written(), serde_json::json!([1, ["sample"], true, true]));
        // No new reading: one of just now stays.
        refresh_at_age(Some(0));
        assert_eq!(written(), serde_json::json!([1, ["sample"], true, true]));
        // No new reading, and the last one is older than 1300 ms: the guide is written again.
        refresh_at_age(Some(1301));
        assert_eq!(written(), serde_json::json!([2, [], false, false]));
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
            access: Default::default(),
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
            clock: RunClock::start(boot_time),
            time: Duration::from_secs(60),
            // Not `Bell::new`, which changes what SIGTERM does to the whole test program.
            bell: Bell {
                hear,
                ring,
                first: None,
                memory_cause: None,
                held: Arc::default(),
            },
            session,
            control: None,
            disk_backed: false,
            disk_stamps: [None; RULES_STAMPS],
            rules_unread: None,
            recent_disk_denies: HashMap::new(),
            run_dir: dir.join("run"),
            journal: Journal::default(),
            after,
            spec,
            lock,
            agent: None,
            delivery: None,
            starter_was_first: false,
            routes: RoutePlan::default(),
            guide: None,
            listeners: PublishedListeners::default(),
            start_failure: EndReason::StartRefused,
            pending: false,
            left_behind: false,
            model_turned_off: false,
            list_of_launcher: Vec::new(),
            allowed_meanwhile: Vec::new(),
            cut_inputs: Vec::new(),
        };
        (supervisor, launcher.join().unwrap().unwrap())
    }

    /// The command of a first start runs while another command of Sandyard holds the folder of all
    /// yards, as a `deny --global` over many yards can for longer than the wait. The run goes on
    /// under the temporary name, and the yard gets its name once the folder is free.
    #[test]
    fn a_first_start_goes_on_while_the_folder_of_all_yards_is_held() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let stage = s.spec.layout.staging_dir.clone().unwrap();
        let named = s.spec.layout.yard_dir.clone();
        s.mark_entered().unwrap();
        let held = File::open(&s.spec.paths.yards_dir).unwrap();
        held.lock().unwrap();
        let began = Instant::now();
        s.finalize(Duration::from_millis(200)).unwrap();
        assert!(began.elapsed() >= Duration::from_millis(200));
        assert_eq!(s.spec.layout.staging_dir.as_ref(), Some(&stage));
        assert!(stage.join(yards::ENTERED).exists());
        assert!(!named.exists());

        held.unlock().unwrap();
        s.finalize(Duration::ZERO).unwrap();
        assert_eq!(s.spec.layout.staging_dir, None);
        assert!(named.join(".lock").exists());
        assert!(!named.join(yards::ENTERED).exists());
        assert!(!stage.exists());
    }

    /// The watch of a running first start gives it its name once the folder of all yards is free,
    /// and not while another command holds it. This test has no guide, so the first look at the
    /// guide ends the watch, right after the try.
    #[test]
    fn the_watch_names_a_first_start_once_the_folder_of_all_yards_is_free() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        fs::write(dir.path().join("nono"), "").unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let stage = s.spec.layout.staging_dir.clone().unwrap();
        let named = s.spec.layout.yard_dir.clone();
        s.mark_entered().unwrap();
        let held = File::open(&s.spec.paths.yards_dir).unwrap();
        held.lock().unwrap();
        s.finalize(Duration::ZERO).unwrap();
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let filter = FilterHandle::stand_in(idle_process(), ours.try_clone().unwrap());
        let (mut yard, _nono) = stand_in_yard(dir.path(), filter, ours);
        let no_guide = guide_error(invalid_guide()).message;

        assert_eq!(s.watch(&mut yard).unwrap_err().message, no_guide);
        assert_eq!(s.spec.layout.staging_dir.as_ref(), Some(&stage));
        assert!(stage.join(yards::ENTERED).exists() && !named.exists());

        held.unlock().unwrap();
        assert_eq!(s.watch(&mut yard).unwrap_err().message, no_guide);
        assert_eq!(s.spec.layout.staging_dir, None);
        assert!(named.join(".lock").exists() && !stage.exists());
        assert!(!named.join(yards::ENTERED).exists());
    }

    /// A program that is still there after the run keeps the name of the run in the lock, so that
    /// whoever takes the yard sees it, and the end of the run is not recorded.
    #[test]
    fn a_program_left_behind_keeps_the_name_of_the_run() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        let lock = s.spec.layout.staging_dir.clone().unwrap().join(".lock");
        s.name_run("run").unwrap();
        s.left_behind = true;
        assert!(s.let_go_of_the_yard(None).is_err());
        assert_eq!(fs::read_to_string(&lock).unwrap(), "run");
        // The control: without a program the lock is empty again.
        s.left_behind = false;
        s.let_go_of_the_yard(None).unwrap();
        assert_eq!(fs::read_to_string(&lock).unwrap(), "");
    }

    /// A start refuses when a server that its preset needs is denied. A yard that runs goes on
    /// without the server. Rules that cannot be read now are read at a later look, and until then
    /// the list stays as it is and the yard does not stand still.
    #[test]
    fn a_running_yard_goes_on_without_a_denied_server_and_reads_the_rules_again() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let paths = s.spec.paths.clone();
        let project = s.spec.project.worktree_root.clone();
        let deny = |server: &str| {
            crate::control::run_deny_command(&paths, server, false, Some(&project), None).unwrap();
        };
        let write = |path: &Path, text: &str| {
            let new = path.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(&new, path).unwrap();
        };
        let list = |hosts: &[&str]| format!("allowed_servers = {hosts:?}\n");
        let hosts = |s: &Supervisor| -> Vec<String> {
            let servers = &s.spec.effective_rules.rules.allowed_servers;
            servers.iter().map(|server| server.host.clone()).collect()
        };
        s.spec.preset = Some(crate::presets::get_preset(crate::types::PresetKind::Claude).unwrap());
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        write(&paths.config_file, &list(&["cut.example", "keep.example"]));
        // The first exclusion makes the folder that is locked below.
        deny("other.example");
        s.load_start_rules_from_disk().unwrap();
        let (api, web) = ("api.anthropic.com", "platform.claude.com");
        assert_eq!(hosts(&s), [api, "cut.example", "keep.example", web]);

        // A command that stopped while it changed the exclusions holds their lock.
        let denials = dir.path().join("share/sandyard/denials");
        let held = File::open(&denials).unwrap();
        held.lock().unwrap();
        write(&paths.config_file, &list(&["keep.example"]));
        let began = Instant::now();
        s.sync_denied_from_disk(None, true).unwrap();
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "the yard stood still for {:?}",
            began.elapsed()
        );
        assert_eq!(hosts(&s), [api, "cut.example", "keep.example", web]);
        // Closing is not enough: a program that another test starts now has a copy.
        held.unlock().unwrap();
        thread::sleep(RULES_RETRY_TIME);
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(hosts(&s), [api, "keep.example", web]);

        // A damaged file: the yard goes on, and the server closes when the file is whole again.
        deny(api);
        let file = denials
            .join("projects")
            .join(format!("{}.json", s.spec.project.project_id));
        let good = fs::read_to_string(&file).unwrap();
        write(&file, "{broken");
        write(&paths.config_file, &list(&["keep.example", "new.example"]));
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(hosts(&s), [api, "keep.example", web]);
        write(&file, &good);
        thread::sleep(RULES_RETRY_TIME);
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(hosts(&s), ["keep.example", web]);

        // The same list at a start: the preset needs the server, so nothing starts.
        let refusal = s.refresh_network_rules().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules);
        assert!(refusal.message.contains(api), "{refusal}");
    }

    /// Takes `cut.example` off the list on the disk, and holds the exclusions as a `deny` does that is
    /// not through yet. Closing the file is not enough to let go: a program that another test starts
    /// meanwhile has a copy.
    fn take_a_server_off(s: &mut Supervisor) -> File {
        let paths = s.spec.paths.clone();
        let write = |text: &str| {
            let new = paths.config_file.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(&new, &paths.config_file).unwrap();
        };
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        write("allowed_servers = [\"cut.example\"]\n");
        // The first exclusion makes the folder that is locked below.
        crate::control::run_deny_command(&paths, "other.example", true, None, None).unwrap();
        s.load_start_rules_from_disk().unwrap();
        let held = File::open(paths.yards_dir.with_file_name("denials")).unwrap();
        held.lock().unwrap();
        write("allowed_servers = []\n");
        held
    }

    /// The filter reads a denial from the disk too, and can cut a connection before `deny` has told
    /// the yard. When the command in the yard ends because of that, the log must still say it, also
    /// when the exclusions were held at the look just before, or are held a moment longer.
    #[test]
    fn the_last_look_at_the_rules_finds_a_denial_that_was_just_written() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for held_longer in [Duration::ZERO, Duration::from_millis(300)] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
            let held = take_a_server_off(&mut s);
            let (mut filter, got) = stand_in_filter(usize::MAX, Duration::ZERO);
            s.sync_denied_from_disk(Some(&mut filter), true).unwrap();
            let holder = thread::spawn(move || {
                thread::sleep(held_longer);
                held.unlock().unwrap();
            });
            if held_longer.is_zero() {
                holder.join().unwrap();
            }
            s.last_look_at_the_rules(&mut filter, EndReason::CommandExited)
                .unwrap();
            drop(filter);
            assert_eq!(got.join().unwrap(), ["deny cut.example"], "{held_longer:?}");
            let log = s.journal.file.as_ref().unwrap().path.clone();
            let text = fs::read_to_string(&log).unwrap();
            let events = text.lines().map(|line| serde_json::from_str(line).unwrap());
            let events: Vec<LogEvent> = events.collect();
            assert!(
                matches!(&events[..], [LogEvent::ServerDenied { host, cut: 1, reason: None, .. }]
                    if host == "cut.example"),
                "{events:?}"
            );
        }
    }

    /// `model off` waits in front of a `deny`, and the refusal that this `deny` has caused waits in
    /// the pipe of the filter. The log must name the cause first.
    #[test]
    fn model_off_logs_a_denial_before_the_refusal_that_it_caused() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        take_a_server_off(&mut s).unlock().unwrap();
        s.journal.servers = s.spec.effective_rules.rules.allowed_servers.clone();
        let (mut filter, got) = stand_in_filter(usize::MAX, Duration::ZERO);
        let (pipe, mut from_filter) = io::pipe().unwrap();
        let mut events = Events::new(pipe);
        let refused = refused_event(EventSource::Filter, "cut.example", 443, "not-on-list");
        let line = serde_json::to_string(&refused).unwrap() + "\n";
        from_filter.write_all(line.as_bytes()).unwrap();
        s.turn_model_off(Some(&mut (&mut filter, &mut events, None, None)))
            .unwrap();
        drop(filter);
        assert_eq!(got.join().unwrap(), ["deny cut.example"]);
        let log = s.journal.file.as_ref().unwrap().path.clone();
        let text = fs::read_to_string(&log).unwrap();
        let events: Vec<LogEvent> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(
            matches!(&events[..], [
                LogEvent::ServerDenied { host: denied, .. },
                LogEvent::Connection { host: refused, .. },
                LogEvent::ModelOff { .. },
            ] if denied == "cut.example" && refused == "cut.example"),
            "{events:?}"
        );
    }

    /// The same through the whole end: the exclusions are held at the look right after the stop of the
    /// wall, and free a moment later.
    #[test]
    fn the_end_of_a_yard_looks_at_the_rules_once_more() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        fs::write(dir.path().join("nono"), "").unwrap();
        let holds: std::cell::RefCell<Option<File>> = Default::default();
        let mut after = |step| {
            if step == Step::WallStopped {
                let held = holds.take().unwrap();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(300));
                    held.unlock().unwrap();
                });
            }
            Ok(())
        };
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        holds.replace(Some(take_a_server_off(&mut s)));
        let (filter, got) = stand_in_filter(usize::MAX, Duration::ZERO);
        // Its place is only taken, so its end needs no wait.
        // SAFETY: a plain call with the number of a child that nobody has waited for yet.
        assert_eq!(unsafe { libc::kill(filter.pid() as i32, libc::SIGKILL) }, 0);
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let (yard, _nono) = stand_in_yard(dir.path(), filter, ours);
        s.end(yard, EndReason::CommandExited, Some(0), None);
        assert!(holds.take().is_none(), "the wall was never stopped");
        let got = got.join().unwrap();
        assert_eq!(got.first().map(String::as_str), Some("deny cut.example"));
        let log = s.journal.file.as_ref().unwrap().path.clone();
        let text = fs::read_to_string(log).unwrap();
        let events = text.lines().map(|line| serde_json::from_str(line).unwrap());
        let events: Vec<LogEvent> = events.collect();
        let denied = |event: &LogEvent| matches!(event, LogEvent::ServerDenied { host, .. } if host == "cut.example");
        assert!(events.iter().any(denied), "{events:?}");
        assert!(
            matches!(events.last(), Some(LogEvent::End { .. })),
            "{events:?}"
        );
    }

    /// When memory or the disk runs short, the others wait until this process is gone, so nothing may
    /// hold it up. The same after a stop, and when the order comes while the last look waits.
    #[test]
    fn the_last_look_at_the_rules_does_not_hold_up_an_end_that_was_ordered() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let held = take_a_server_off(&mut s);
        let (mut filter, got) = stand_in_filter(usize::MAX, Duration::ZERO);
        // The exclusions stay held, so a look that waits needs all of its time.
        for (first, order) in [
            (EndReason::MemoryLimitExceeded, None),
            (EndReason::DiskReserveLow, None),
            (EndReason::DiskReserveUnknown, None),
            (EndReason::StoppedByOwner, None),
            (EndReason::TimeLimitExceeded, None),
            (EndReason::CommandExited, Some(MEMORY_GUARD)),
        ] {
            let mut ring = s.bell.ring.try_clone().unwrap();
            let orders = thread::spawn(move || {
                thread::sleep(Duration::from_millis(100));
                if let Some(letter) = order {
                    ring.write_all(&[letter]).unwrap();
                }
            });
            let began = Instant::now();
            s.last_look_at_the_rules(&mut filter, first).unwrap();
            let took = began.elapsed();
            orders.join().unwrap();
            assert!(took < LAST_LOOK_WAIT, "{first:?}, {order:?}: {took:?}");
        }
        // It still makes its one try.
        held.unlock().unwrap();
        s.last_look_at_the_rules(&mut filter, EndReason::MemoryLimitExceeded)
            .unwrap();
        drop(filter);
        assert_eq!(got.join().unwrap(), ["deny cut.example"]);
    }

    /// A `deny` that was killed before it told the yard leaves only its exclusion file behind.
    /// The next look at the stamps finds that file and reads the rules again.
    #[test]
    fn a_running_yard_notices_an_exclusion_that_nobody_told_it() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let paths = s.spec.paths.clone();
        let project = s.spec.project.worktree_root.clone();
        let hosts = |s: &Supervisor| -> Vec<String> {
            s.spec
                .effective_rules
                .rules
                .allowed_servers
                .iter()
                .map(|server| server.host.clone())
                .collect()
        };
        let write = |path: &Path, text: &str| {
            let new = path.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(&new, path).unwrap();
        };
        s.spec.preset = Some(crate::presets::get_preset(crate::types::PresetKind::Claude).unwrap());
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        write(&paths.config_file, "allowed_servers = []\n");
        s.load_start_rules_from_disk().unwrap();
        let (api, web) = ("api.anthropic.com", "platform.claude.com");
        assert_eq!(hosts(&s), [api, web]);

        // The project exclusion only writes its file: `config.toml` stays as it was.
        let before = fs::read_to_string(&paths.config_file).unwrap();
        crate::control::run_deny_command(&paths, api, false, Some(&project), None).unwrap();
        assert_eq!(fs::read_to_string(&paths.config_file).unwrap(), before);
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(hosts(&s), [web]);

        // The same for a global exclusion, again with no rules file changed.
        let before = fs::read_to_string(&paths.config_file).unwrap();
        crate::control::run_deny_command(&paths, web, true, None, None).unwrap();
        assert_eq!(fs::read_to_string(&paths.config_file).unwrap(), before);
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(hosts(&s), Vec::<String>::new());
    }

    /// What is open until the run stops is on no list, so an edit of a list leaves it open, and
    /// a lock on the exclusions leaves it to the filter, which takes no new connection meanwhile.
    /// An exclusion closes it, and so do exclusions that cannot be read.
    #[test]
    fn an_opening_until_stop_closes_on_an_exclusion_or_unreadable_exclusions() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let paths = s.spec.paths.clone();
        let write = |path: &Path, text: &str| {
            let new = path.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(&new, path).unwrap();
        };
        let list = |hosts: &[&str]| format!("allowed_servers = {hosts:?}\n");
        let marked = |s: &Supervisor| -> Vec<String> {
            let servers = &s.journal.until_stop_servers;
            servers.iter().map(|server| server.host.clone()).collect()
        };
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        write(&paths.config_file, &list(&["keep.example"]));
        // The first exclusion makes the folder that is locked below.
        crate::control::run_deny_command(&paths, "other.example", true, None, None).unwrap();
        s.load_start_rules_from_disk().unwrap();
        for host in ["a.example", "b.example"] {
            let server = AllowedServer {
                host: host.to_owned(),
                port: 443,
            };
            s.journal.opened_until_stop(&server, true).unwrap();
        }

        write(&paths.config_file, &list(&["keep.example", "new.example"]));
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(marked(&s), ["a.example", "b.example"]);

        let denials = dir.path().join("share/sandyard/denials");
        let held = File::open(&denials).unwrap();
        held.lock().unwrap();
        write(&paths.config_file, &list(&["keep.example"]));
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(marked(&s), ["a.example", "b.example"]);
        // Closing is not enough: a program that another test starts now has a copy.
        held.unlock().unwrap();
        thread::sleep(RULES_RETRY_TIME);
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(marked(&s), ["a.example", "b.example"]);

        crate::control::run_deny_command(&paths, "a.example", true, None, None).unwrap();
        s.sync_denied_from_disk(None, true).unwrap();
        assert_eq!(marked(&s), ["b.example"]);
        assert!(s.journal.servers.iter().all(|s| s.host != "a.example"));
        assert!(s.recent_disk_denies.keys().any(|s| s.host == "a.example"));

        write(&denials.join("global.json"), "{broken");
        s.sync_denied_from_disk(None, true).unwrap();
        assert!(marked(&s).is_empty() && s.journal.servers.is_empty());
        let hosts = &s.spec.effective_rules.rules.allowed_servers;
        assert_eq!(hosts.len(), 1, "the list stays as it is: {hosts:?}");
    }

    /// The filter reports a server open until the run stops that it closed itself, and then the
    /// log, the live view and the guide no longer name it.
    #[test]
    fn a_report_of_the_filter_closes_an_opening_until_stop_in_the_journal() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = journal(dir.path());
        let server = |host: &str| AllowedServer {
            host: host.to_owned(),
            port: 443,
        };
        for host in ["closed.example", "open.example"] {
            journal.opened_until_stop(&server(host), true).unwrap();
        }
        journal
            .add(LogEvent::ServerDenied {
                time: Timestamp::now(),
                host: "closed.example".to_owned(),
                port: 443,
                cut: 1,
                reason: None,
            })
            .unwrap();
        assert_eq!(journal.servers, [server("open.example")]);
        assert_eq!(journal.until_stop_servers, [server("open.example")]);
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
            (RunMode::Interactive, "launcher letter", "terminal-closed"),
            (RunMode::Unattended, "launcher", ""),
            (RunMode::Unattended, "time", "time-limit"),
            (RunMode::Unattended, "time letter", "time-limit"),
            (RunMode::Unattended, "sleep", "time-limit"),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, launcher) = waiting_supervisor(dir.path(), mode, &mut after);
            s.spec.effective_rules.rules.disk_reserve_bytes = 1;
            // The control: nothing has happened yet.
            s.interruptible(check_start).unwrap();
            assert!(s.interrupted().unwrap().is_none());
            let low = disk_letter(Trouble::Low {
                bytes: 0,
                entries: 0,
                reserve: 1,
            });
            match reason {
                "stop" => s.bell.ring.write_all(&[STOP]).unwrap(),
                "disk" => s.bell.ring.write_all(&[low]).unwrap(),
                "no look" => {
                    let letter = disk_letter(Trouble::Unreadable(libc::EIO));
                    s.bell.ring.write_all(&[letter]).unwrap();
                }
                "launcher letter" => s.bell.ring.write_all(&[TERMINAL]).unwrap(),
                "time letter" => s.bell.ring.write_all(&[TIME]).unwrap(),
                "time" => s.time = s.clock.elapsed(),
                // An hour of sleep, and hardly any time awake.
                "sleep" => {
                    s.clock = RunClock {
                        boot_began: Some(Duration::ZERO),
                        boot: || Some(Duration::from_secs(3600)),
                        ..RunClock::start(boot_time)
                    };
                    assert!(s.clock.began.elapsed() < s.time);
                }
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
                s.bell.ring.write_all(&[low]).unwrap();
                assert_eq!(s.first_reason(stopped).code, code);
                // The work can find the full disk itself, also when the monitor was faster.
                s.bell.ring.write_all(&[low]).unwrap();
                s.spec.effective_rules.rules.disk_reserve_bytes = u64::MAX;
                let found = s.interruptible(check_start).unwrap_err();
                let message = found.message.clone();
                assert!(message.contains("Keep at least"), "{message}");
                assert_eq!(s.first_reason(found).message, message);
            }
        }
    }

    /// The computer sleeps for an hour in the middle of one long step of the start, for example of
    /// the copy. The step ends once the clock is read again, and not only after it is done.
    #[test]
    fn a_sleep_in_the_middle_of_a_long_step_of_the_start_counts() {
        thread_local! {
            static SLEPT: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
        }
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.spec.effective_rules.rules.disk_reserve_bytes = 1;
        s.clock = RunClock::start(|| Some(SLEPT.get()));
        let stopped = s.interruptible(|| {
            // The control: it has not slept yet.
            check_start().unwrap();
            SLEPT.set(Duration::from_secs(3600));
            thread::sleep(RECORD_TIME);
            check_start()
        });
        assert_eq!(stopped.unwrap_err().message, "Startup interrupted.");
        assert!(s.clock.began.elapsed() < s.time);
        assert_eq!(s.interrupted().unwrap().unwrap().code, "time-limit");
    }

    /// Opens the door for requests and says `Ready`, as [`Supervisor::keep`] does. Returns when the
    /// thread at the door knows both.
    ///
    /// Each of the two only leaves an order. A request that comes in together with it is refused.
    /// The thread takes its orders one after the other, and it answers the last one: with a refusal,
    /// because a hook comes too late after `Ready`.
    fn open_for_requests(session: &mut TerminalSession) {
        session.enable_requests().unwrap();
        session.send_message(&SupervisorMessage::Ready).unwrap();
        let tap = crate::attach::ReplayBuffer::with_default_capacity();
        session.set_replay_tap(Box::new(tap)).unwrap_err();
    }

    /// Waits until one of the files has something, for at most `limit` in all. [`wait`] also
    /// returns after an interruption, for example at the end of a child of another test.
    fn wait_for_one(files: &mut [libc::pollfd], limit: Duration) {
        let end = Instant::now() + limit;
        while files.iter().all(|f| f.revents == 0) {
            let left = end.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "nothing came in time");
            wait(files, Some(left), None).unwrap();
        }
    }

    /// Whether the door of the run says within a moment that the yard has stopped.
    fn door_closes(socket: &Path) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match open_attach_session(socket, false) {
                Err(refusal) => return refusal.kind == RefusalKind::YardStopped,
                // The thread at the door has not heard of it yet.
                Ok(_) if Instant::now() < end => thread::sleep(Duration::from_millis(10)),
                Ok(_) => return false,
            }
        }
    }

    /// How the wall ends within this time.
    fn ends_within(wall: &mut std::process::Child, limit: Duration) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        let end = Instant::now() + limit;
        let mut ended = None;
        while ended.is_none() && Instant::now() < end {
            ended = wall.try_wait().unwrap();
            thread::sleep(Duration::from_millis(10));
        }
        let _ = wall.kill();
        wall.wait().unwrap();
        ended.and_then(|e| e.signal())
    }

    /// The supervisor does nothing here, as if it waited for the disk.
    #[test]
    fn a_closed_terminal_ends_the_yard_without_the_supervisor() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Way {
            Closed,
            /// Before the session gets the yard.
            ClosedEarly,
            /// An order to stop has ended the yard before.
            Stopped,
            /// Another launcher has taken the run over and is gone too, so the run goes on alone.
            TakenOver,
        }
        for (mode, way) in [
            (RunMode::Interactive, Way::Closed),
            (RunMode::Interactive, Way::ClosedEarly),
            (RunMode::Interactive, Way::Stopped),
            (RunMode::Interactive, Way::TakenOver),
            (RunMode::Unattended, Way::Closed),
            (RunMode::Unattended, Way::ClosedEarly),
        ] {
            let what = format!("{mode:?} {way:?}");
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, launcher) = waiting_supervisor(dir.path(), mode, &mut after);
            open_for_requests(&mut s.session);
            let socket = s.spec.socket_path.clone();
            let mut wall = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
            let gone = |s: &Supervisor| {
                let mut files = [watch(Some(&s.session.poll_fd()), libc::POLLIN)];
                wait_for_one(&mut files, Duration::from_secs(10));
            };
            let mut launcher = Some(launcher);
            if way == Way::ClosedEarly {
                launcher = None;
                gone(&s);
            }
            let to_kill = Arc::new(OnceLock::new());
            to_kill.set(WallKiller::of(&wall)).unwrap();
            let at_end = s.at_terminal_end(to_kill).unwrap();
            s.session.end_with_terminal(at_end).unwrap();
            if way != Way::ClosedEarly {
                thread::sleep(Duration::from_millis(200));
                assert!(wall.try_wait().unwrap().is_none(), "the terminal is there");
            }
            if way == Way::Stopped {
                wall.kill().unwrap();
                wall.wait().unwrap();
            }
            if way == Way::TakenOver {
                drop(open_attach_session(&socket, false).unwrap());
            }
            drop(launcher);
            let ends = mode == RunMode::Interactive && way != Way::TakenOver;
            if way != Way::TakenOver {
                gone(&s);
            }
            let limit = Duration::from_secs(if ends { 10 } else { 1 });
            let expected = ends.then_some(libc::SIGKILL);
            assert_eq!(ends_within(&mut wall, limit), expected, "{what}");
            // Nobody else gets in when the yard ends, and before that everybody does.
            match ends {
                true => assert!(door_closes(&socket), "{what}"),
                false => drop(open_attach_session(&socket, false).unwrap()),
            }
            // An order that is only heard later is the reason when it has ended the yard.
            if ends {
                s.bell.ring.write_all(&[STOP]).unwrap();
            }
            // An error that only followed from this end does not take the place of the reason.
            let reason = match way {
                _ if !ends => EndReason::SupervisorError,
                Way::Stopped => EndReason::StoppedByOwner,
                _ => EndReason::TerminalClosed,
            };
            assert_eq!(s.explain(internal("a part has ended")).0, reason, "{what}");
        }
    }

    /// The supervisor does nothing here, as if it waited for the disk.
    #[test]
    fn the_end_of_the_time_ends_the_yard_without_the_supervisor() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let (long, short) = (Duration::from_secs(3600), Duration::from_millis(1));
        // The time, whether the yard has ended before, and the reason. The last one is the control.
        for (time, over, reason) in [
            (short, false, Some(EndReason::TimeLimitExceeded)),
            (short, true, None),
            (long, false, None),
        ] {
            let what = format!("{time:?} {over}");
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
            open_for_requests(&mut s.session);
            s.time = time;
            let mut wall = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
            let to_kill = Arc::new(OnceLock::new());
            to_kill.set(WallKiller::of(&wall)).unwrap();
            if over {
                wall.kill().unwrap();
                wall.wait().unwrap();
            }
            let watch = s.watch_time(to_kill).unwrap();
            let limit = Duration::from_secs(if reason.is_some() { 10 } else { 2 });
            let expected = (over || reason.is_some()).then_some(libc::SIGKILL);
            assert_eq!(ends_within(&mut wall, limit), expected, "{what}");
            if over {
                // The watch gets the moment to say something wrong.
                thread::sleep(Duration::from_millis(500));
            }
            match reason {
                Some(_) => assert!(door_closes(&s.spec.socket_path), "{what}"),
                None => drop(open_attach_session(&s.spec.socket_path, false).unwrap()),
            }
            // An order that comes later is not the reason.
            if reason.is_some() {
                s.bell.ring.write_all(&[STOP]).unwrap();
            }
            drop(watch);
            // Also the second look finds the first letter.
            for _ in 0..2 {
                assert_eq!(s.bell.heard(), reason, "{what}");
            }
        }
    }

    /// The memory watch, the terminal and the end of the time can all end a yard in the same moment. The
    /// first one is the reason, and only a memory end has a cause.
    #[test]
    fn the_first_end_keeps_its_reason_and_only_memory_has_a_cause() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let yards = (
            EndReason::MemoryLimitExceeded,
            Some(MemoryCause::ForOtherYards),
        );
        let computer = (
            EndReason::MemoryLimitExceeded,
            Some(MemoryCause::ForComputer),
        );
        let guard = (
            EndReason::MemoryLimitExceeded,
            Some(MemoryCause::BeforeMemoryGuard),
        );
        for (_, cause) in [yards, computer, guard] {
            let mut bell = Bell::new().unwrap();
            let letter = memory_letter(cause.unwrap());
            io::Write::write_all(&mut bell.ring, &[letter]).unwrap();
            assert_eq!(bell.memory_cause(), cause);
        }
        let terminal = (EndReason::TerminalClosed, None);
        let time = (EndReason::TimeLimitExceeded, None);
        let at_once = [MEMORY_COMPUTER, TERMINAL, TIME];
        let mut cases = vec![
            (vec![MEMORY_YARDS, TERMINAL, TIME], false, vec![yards]),
            (vec![MEMORY_COMPUTER, TIME, TERMINAL], false, vec![computer]),
            (vec![MEMORY_GUARD, TIME, TERMINAL], false, vec![guard]),
            (vec![TERMINAL, MEMORY_YARDS], false, vec![terminal]),
            (vec![TIME, MEMORY_COMPUTER], false, vec![time]),
        ];
        for _ in 0..20 {
            cases.push((at_once.to_vec(), true, vec![computer, terminal, time]));
        }
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        for (n, (letters, together, allowed)) in cases.into_iter().enumerate() {
            let what = format!("{n} {letters:?}");
            // The letters of the case before are gone.
            loop {
                (s.bell.first, s.bell.memory_cause) = (None, None);
                if s.bell.heard().is_none() {
                    break;
                }
            }
            let mut wall = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
            let to_kill = Arc::new(OnceLock::new());
            to_kill.set(WallKiller::of(&wall)).unwrap();
            // Each of these is what its own thread calls in a run. That of the time first asks
            // whether the wall has ended, which has a test of its own.
            let mut ends: Vec<Box<dyn FnOnce() + Send>> = vec![];
            for letter in letters {
                if letter == TERMINAL {
                    let end = s.at_terminal_end(Arc::clone(&to_kill)).unwrap().0;
                    ends.push(Box::new(move || end(EndedBy::Launcher)));
                } else {
                    let end = s.end_yard(Arc::clone(&to_kill)).unwrap();
                    ends.push(Box::new(move || end(letter)));
                }
            }
            let start = std::sync::Barrier::new(ends.len());
            thread::scope(|scope| {
                for end in ends {
                    let start = &start;
                    let one = scope.spawn(move || {
                        if together {
                            start.wait();
                        }
                        end();
                    });
                    if !together {
                        one.join().unwrap();
                    }
                }
            });
            let ended = ends_within(&mut wall, Duration::from_secs(10));
            assert_eq!(ended, Some(libc::SIGKILL), "{what}");
            // The rest of the end asks more than once, and an error that followed changes nothing.
            for _ in 0..2 {
                let (reason, _) = s.explain(internal("a part has ended"));
                assert!(allowed.contains(&(reason, s.bell.memory_cause())), "{what}");
            }
        }
    }

    /// Counts what each thread asks for, for the tests of what must not wait for memory.
    struct Counted;

    thread_local! {
        static ASKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    // SAFETY: every call goes on to the allocator of the system with the same words. The counter is a
    // plain number that needs no memory and no cleanup.
    unsafe impl std::alloc::GlobalAlloc for Counted {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            ASKED.set(ASKED.get() + 1);
            // SAFETY: the caller keeps the rules of this call.
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, at: *mut u8, layout: std::alloc::Layout) {
            // SAFETY: the memory comes from the same allocator, see above.
            unsafe { std::alloc::System.dealloc(at, layout) }
        }
    }

    #[global_allocator]
    static COUNTED: Counted = Counted;

    /// Its moment can be the one in which the computer has no memory and the disk does not answer.
    #[test]
    fn the_watch_over_the_time_asks_for_no_memory() {
        let (_stop, stopped) = std::sync::mpsc::channel();
        // The first wait of a thread prepares something, and a run has that behind it by then.
        let _ = stopped.recv_timeout(Duration::from_millis(1));
        let clock = RunClock::start(boot_time);
        let before = ASKED.get();
        // More than two rounds.
        let time = TIME_LOOK * 2 + Duration::from_millis(200);
        assert!(time_runs_out(&clock, time, &stopped));
        let asked = ASKED.get() - before;
        assert!(clock.elapsed() >= time);
        assert_eq!(asked, 0);
        // The control: the counter sees what is asked for.
        drop(std::hint::black_box(Box::new(1)));
        assert_eq!(ASKED.get() - before, 1);
    }

    /// The supervisor does nothing here, as if it waited for the disk.
    #[test]
    fn the_watch_over_the_disk_ends_the_yard_without_the_supervisor() {
        use std::os::unix::process::ExitStatusExt;
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let socket = s.spec.socket_path.clone();
        open_for_requests(&mut s.session);
        let mut wall = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
        let to_kill = Arc::new(OnceLock::new());

        // The control: before the command runs, only the letter comes, and the start refuses.
        s.end_yard(Arc::clone(&to_kill)).unwrap()(NO_LOOK);
        assert_eq!(s.bell.heard(), Some(EndReason::DiskReserveUnknown));
        assert!(wall.try_wait().unwrap().is_none());
        drop(open_attach_session(&socket, false).unwrap());

        s.bell.first = None;
        to_kill.set(WallKiller::of(&wall)).unwrap();
        let tell = s.end_yard(to_kill).unwrap();
        let watch = thread::spawn(move || tell(DISK));
        assert_eq!(wall.wait().unwrap().signal(), Some(libc::SIGKILL));
        // Whoever sees the wall end finds the reason at once.
        assert_eq!(s.bell.heard(), Some(EndReason::DiskReserveLow));
        watch.join().unwrap();
        assert!(door_closes(&socket));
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
        let today = |_: Option<crate::types::PresetKind>, _: &File| {
            SocketWall::Blocked(WhyBlocked::NotTried)
        };
        let e = s.plan(&nono, &nono, dir.path(), today).unwrap_err();
        assert!(e.message.contains("Startup interrupted."), "{e}");
        assert!(tmp.join("pending").exists());
        // The control: without the order, the same call goes on, at least until it is empty.
        assert_eq!(s.bell.heard(), Some(EndReason::StoppedByOwner));
        let _ = s.plan(&nono, &nono, dir.path(), today);
        assert!(tmp.exists() && !tmp.join("pending").exists());
    }

    /// One decision reaches the profile, the starter and the one who waits for the starter.
    #[test]
    fn a_plan_gives_its_one_decision_about_sockets_to_everybody() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (wall, mode, agent) in [
            (SocketWall::Blocked(WhyBlocked::NotTried), "pathname", None),
            (SocketWall::OwnOnly, "off", None),
            (
                SocketWall::Blocked(WhyBlocked::Agent),
                "pathname",
                Some(crate::types::PresetKind::Omp),
            ),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
            s.spec.effective_rules.rules.disk_reserve_bytes = 1;
            s.spec.preset = agent.map(|kind| crate::presets::get_preset(kind).unwrap());
            let git = s.spec.layout.copy_dir.join(".git");
            for folder in [&s.spec.layout.yard_home, &s.spec.layout.copy_dir, &git] {
                ensure_private_dir(folder).unwrap();
            }
            let root = dir.path().join("root");
            for name in "dev etc home proc root run tmp usr var work".split(' ') {
                fs::create_dir_all(root.join(name)).unwrap();
            }
            for name in ["bin", "lib", "lib64", "sbin"] {
                std::os::unix::fs::symlink(Path::new("usr").join(name), root.join(name)).unwrap();
            }
            let nono = own_program().unwrap();
            let mut asked = Vec::new();
            let plan = s.plan(&nono, &nono, dir.path(), |agent, _| {
                asked.push(agent);
                wall
            });
            let (plan, confirmed) = plan.unwrap();
            assert_eq!(asked, [agent]);
            assert_eq!(confirmed, wall);
            let profile = fs::read(s.run_dir.join(PROFILE)).unwrap();
            let profile: serde_json::Value = serde_json::from_slice(&profile).unwrap();
            assert_eq!(profile["linux"]["af_unix_mediation"], mode);
            let words = plan.bwrap_args();
            let end = words.iter().rposition(|word| word == "--").unwrap();
            let told = words[..end].iter().filter(|word| *word == OWN_SOCKETS);
            assert_eq!(told.count(), usize::from(wall.is_own_only()), "{words:?}");
        }
    }

    /// `yard.txt` and `yard.json` keep the confirmed socket-file decision across every refresh.
    #[test]
    fn guide_keeps_confirmed_socket_wall_across_refreshes() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for wall in [
            SocketWall::OwnOnly,
            SocketWall::Blocked(WhyBlocked::NotTried),
            SocketWall::Blocked(WhyBlocked::Agent),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
            let shown = dir.path().join(SHOWN);
            fs::create_dir(&shown).unwrap();
            let mounts = MountPlan::new(vec![], vec![]);
            let mut guide =
                LiveGuide::new(&s.spec, &mounts, &RoutePlan::default(), &[], wall).unwrap();
            let initial = vec![AllowedServer {
                host: "one.example".into(),
                port: 443,
            }];
            let refreshed = vec![
                AllowedServer {
                    host: "one.example".into(),
                    port: 443,
                },
                AllowedServer {
                    host: "two.example".into(),
                    port: 443,
                },
            ];
            for (expected_gen, servers) in [(1u64, &initial), (2u64, &refreshed)] {
                guide.refresh(dir.path(), servers, &[], false).unwrap();
                let txt = fs::read_to_string(shown.join("yard.txt")).unwrap();
                let raw = fs::read_to_string(shown.join("yard.json")).unwrap();
                let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(json["generation"], expected_gen);
                assert_eq!(json["socket_files"], wall.is_own_only());
                let workarounds = json["workarounds"].as_str().unwrap();
                let restrictions = json["restrictions"].as_str().unwrap();
                if wall.is_own_only() {
                    assert!(txt.contains("Socket files work in yards here"), "{txt}");
                    assert!(!txt.contains("They are blocked here"), "{txt}");
                    assert!(!txt.contains("node --import tsx"), "{txt}");
                    assert!(
                        !workarounds.contains("BLACK_NUM_WORKERS=1"),
                        "{workarounds}"
                    );
                } else {
                    assert!(txt.contains("They are blocked here"), "{txt}");
                    assert!(!txt.contains("Socket files work in yards here"), "{txt}");
                    assert!(txt.contains("node --import tsx"), "{txt}");
                    assert!(workarounds.contains("BLACK_NUM_WORKERS=1"), "{workarounds}");
                    let by_agent = wall == SocketWall::Blocked(WhyBlocked::Agent);
                    assert_eq!(txt.contains("OMP"), by_agent, "{txt}");
                    assert_eq!(workarounds.contains("OMP"), by_agent, "{workarounds}");
                    assert_eq!(restrictions.contains("OMP"), by_agent, "{restrictions}");
                }
            }
        }
    }

    #[test]
    fn a_failed_control_bind_leaves_the_previous_stop_alone() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let yard = yard_root(&s.spec.layout);
        let folder = File::open(yard).unwrap();
        let old = RunId::new("old").unwrap();
        yards::begin_run(yard, &s.lock, &old, &s.spec.project).unwrap();
        yards::end_run(yard, &s.lock, &old).unwrap();
        let before = yards::history(&folder).unwrap();
        assert_eq!(before.uncertain, None);

        let bind = || ControlListener::bind(&s.spec.paths, &s.spec.run_id);
        let listener = bind().unwrap();
        let e = bind().err().unwrap();
        assert!(e.message.contains("Address already in use"), "{e:?}");
        thread::sleep(Duration::from_millis(50));
        s.clear_run().unwrap();
        assert_eq!(yards::history(&folder).unwrap(), before);

        s.control = Some(listener);
        s.publish_run().unwrap();
        s.clear_run().unwrap();
        assert_eq!(fs::read(yard.join(".lock")).unwrap(), b"");
    }

    #[test]
    fn the_marker_of_a_missing_start_can_only_go_beside_its_own_lock() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let mut after = |_| Ok(());
        let (s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let yard = yard_root(&s.spec.layout);
        s.name_run(s.spec.run_id.as_str()).unwrap();
        let moved = dir.path().join("moved");
        fs::rename(yard, &moved).unwrap();
        ensure_private_dir(yard).unwrap();
        fs::write(yard.join(".lock"), "").unwrap();
        let e = s.name_run("").unwrap_err();
        assert_eq!(e.message, "wrong lock descriptor");
        assert!(!yard.join(yards::RECORD_NEW).exists());
        assert_eq!(fs::read_to_string(moved.join(".lock")).unwrap(), "run");
    }

    #[test]
    fn two_missing_writes_do_not_bring_back_the_earlier_run() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let mut after = |_| Ok(());
        let (s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let yard = yard_root(&s.spec.layout);
        let folder = File::open(yard).unwrap();
        let old = RunId::new("old").unwrap();
        yards::begin_run(yard, &s.lock, &old, &s.spec.project).unwrap();
        let history = || yards::history(&folder).unwrap();
        assert_eq!(history().last_run(), Some(&old));
        assert!(!history().may_lack_a_run);

        // The old stop was lost. The next start cannot even create the marker.
        fs::set_permissions(yard, fs::Permissions::from_mode(0o500)).unwrap();
        s.publish_run().unwrap();
        assert!(!yard.join(yards::RECORD_NEW).exists());
        assert!(history().may_lack_a_run);
        let e = s.name_run("").unwrap_err();
        assert!(e.message.contains("expected private directory"), "{e}");
        assert_eq!(fs::read_to_string(yard.join(".lock")).unwrap(), "run");

        // If a marker fits again at the end, the lock can be emptied.
        fs::set_permissions(yard, fs::Permissions::from_mode(0o700)).unwrap();
        s.name_run("").unwrap();
        assert!(yard.join(yards::RECORD_NEW).exists());
        let _ = yards::end_run(yard, &s.lock, &s.spec.run_id);
        assert!(history().may_lack_a_run);
        assert_eq!(history().last_run(), Some(&old));

        s.publish_run().unwrap();
        s.name_run("").unwrap();
        yards::end_run(yard, &s.lock, &s.spec.run_id).unwrap();
        assert_eq!(history().uncertain, None);
        assert!(!history().may_lack_a_run);
    }

    #[test]
    fn publishing_the_name_already_counts_as_a_start() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let mut after = |_| Ok(());
        let (s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let yard = yard_root(&s.spec.layout);
        let folder = File::open(yard).unwrap();
        let old = RunId::new("old").unwrap();
        yards::begin_run(yard, &s.lock, &old, &s.spec.project).unwrap();
        yards::end_run(yard, &s.lock, &old).unwrap();
        assert_eq!(yards::history(&folder).unwrap().uncertain, None);
        s.publish_run().unwrap();
        assert_eq!(
            fs::read_to_string(yard.join(".lock")).unwrap(),
            s.spec.run_id.as_str()
        );
        let history = yards::history(&folder).unwrap();
        assert_eq!(history.last_run(), Some(&s.spec.run_id));
        assert_eq!(
            history.uncertain,
            Some("A run began in it and its end is not recorded.")
        );
        // Even a refusal that empties the lock without recording a stop cannot revive the old one.
        s.name_run("").unwrap();
        assert!(yards::history(&folder).unwrap().uncertain.is_some());
    }

    #[test]
    fn prepare_copy_recovers_a_copy_made_just_before_a_crash() {
        use std::os::unix::fs::MetadataExt;
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let yard = yard_root(&s.spec.layout).to_owned();
        let folder = File::open(&yard).unwrap();
        let copies = || yards::history(&folder).unwrap().record.unwrap().copies;
        let prepare = |s: &Supervisor<'_>| {
            prepare_copy(&s.spec, &s.lock, &s.run_dir, &mut |_| Ok(()), &mut |_| ()).unwrap();
        };
        s.publish_run().unwrap();
        prepare(&s);
        let first = format!("copy-{}", s.spec.project.worktree_id);
        assert_eq!(copies(), [first.clone()].into());

        let original = s.spec.clone();
        let linked = dir.path().join("linked");
        crate::safe_git::SafeGit::own(&s.spec.project.git_common_dir)
            .args(["worktree", "add", "-b", "linked"])
            .args([&linked])
            .read()
            .unwrap();
        s.spec.project = identify_project(&linked).unwrap();
        let second = format!("copy-{}", s.spec.project.worktree_id);
        let layout = &mut s.spec.layout;
        layout.copy_dir = yard.join(&second);
        layout.copy_meta_file = yard.join(format!("{second}.json"));
        // This supervisor dies just before it can note the new worktree.
        s.spec.run_id = RunId::new("linked").unwrap();
        s.publish_run().unwrap();
        let layout = &s.spec.layout;
        create_initial_copy(&s.spec.project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        assert_eq!(copies(), [first.clone()].into());
        // The next start can be from the original worktree.
        s.spec = original;
        s.spec.run_id = RunId::new("restart").unwrap();
        s.publish_run().unwrap();
        prepare(&s);
        assert_eq!(copies(), [first.clone(), second.clone()].into());
        // Each start tells 0.4 to refuse this yard, for the copy of every worktree and also when it has
        // nothing to change.
        let notes = [first, second].map(|copy| yard.join(format!("{copy}.json")));
        for note in &notes {
            yards::unmark(note);
            assert!(!yards::unmark(note));
        }
        // From the second start on, a yard has its place.
        s.spec.layout.staging_dir = None;
        s.spec.layout.yard_dir = yard.clone();
        prepare(&s);
        for note in &notes {
            assert!(yards::unmark(note), "{note:?}");
        }
        // An ordinary update must not replace the same record on every start.
        let inode = || fs::metadata(yard.join(yards::RECORD)).unwrap().ino();
        let before = inode();
        prepare(&s);
        assert_eq!(inode(), before);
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
            clock: RunClock::start(boot_time),
            time: Duration::from_secs(60),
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
            .interruptible(|| {
                prepare_copy(&s.spec, &s.lock, &s.run_dir, &mut |_| Ok(()), &mut |_| ())
            })
            .unwrap_err();
        assert_eq!(e.kind, RefusalKind::DiskReserveLow, "{e}");
        assert_eq!(left(), before);
        s.spec.effective_rules.rules.disk_reserve_bytes = 1;
        // The control: the same copy works without the order and with enough space.
        s.interruptible(|| {
            prepare_copy(&s.spec, &s.lock, &s.run_dir, &mut |_| Ok(()), &mut |_| ())
        })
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
                let until = Instant::now() + Duration::from_secs(60);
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
                clock: RunClock::start(boot_time),
                time: Duration::from_secs(10),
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
    fn the_journal_keeps_the_until_stop_mark_until_an_ordinary_allow_or_a_denial() {
        let mut journal = Journal::default();
        let server = AllowedServer {
            host: "extra.example".into(),
            port: 443,
        };
        // A new opening with the mark is on the list and marked.
        journal.opened_until_stop(&server, true).unwrap();
        assert_eq!(journal.servers, vec![server.clone()]);
        assert_eq!(journal.until_stop_servers, vec![server.clone()]);
        // An ordinary `allow` of the same server removes the mark and keeps the server.
        journal.opened(&server).unwrap();
        assert_eq!(journal.servers, vec![server.clone()]);
        assert!(journal.until_stop_servers.is_empty());
        // An `until_stop` opening of a server already on the list adds no mark.
        journal.opened_until_stop(&server, true).unwrap();
        assert!(journal.until_stop_servers.is_empty());
        // Still on the list, then a denial as the deny paths do it.
        journal.opened_until_stop(&server, true).unwrap();
        assert_eq!(journal.servers, vec![server.clone()]);
        assert!(journal.until_stop_servers.is_empty());
        journal.servers.retain(|s| s != &server);
        journal.until_stop_servers.retain(|s| s != &server);
        assert!(journal.servers.is_empty() && journal.until_stop_servers.is_empty());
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

    fn connection(host: &str, decision: ConnectionDecision, rule: &str) -> LogEvent {
        LogEvent::Connection {
            time: Timestamp::from_unix_ms(0),
            source: EventSource::Nono,
            host: host.to_owned(),
            port: 443,
            decision,
            rule: rule.to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        }
    }

    /// npm 9.2 never signs in, so the run ends with one hint. A later request that got through, or
    /// another server, or another refusal, keeps today's hints.
    #[test]
    fn npm_registry_sign_in_gives_one_hint_unless_a_later_request_got_through() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let npm = |journal: &mut Journal| {
            journal.tell_waiting().unwrap();
            journal.tell_npm_hint().unwrap();
        };

        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut once = journal(dir.path());
        once.add(connection(
            "registry.npmjs.org",
            ConnectionDecision::Blocked,
            "no-sign-in",
        ))
        .unwrap();
        once.add(connection(
            "Registry.npmjs.org.",
            ConnectionDecision::Blocked,
            "no-sign-in",
        ))
        .unwrap();
        npm(&mut once);
        assert_eq!(once.hints.len(), 1, "{:?}", once.hints);
        assert!(once.hints[0].reason.contains("npm 9.2"), "{:?}", once.hints);
        assert!(
            once.hints[0].reason.contains("sudo npm install -g npm@10"),
            "{:?}",
            once.hints
        );
        once.tell_npm_hint().unwrap();
        assert_eq!(once.hints.len(), 1, "{:?}", once.hints);

        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut other = journal(dir.path());
        other
            .add(connection(
                "shop.example",
                ConnectionDecision::Blocked,
                "no-sign-in",
            ))
            .unwrap();
        npm(&mut other);
        assert!(other.hints.is_empty(), "{:?}", other.hints);

        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut allowed = journal(dir.path());
        allowed
            .add(connection(
                "registry.npmjs.org",
                ConnectionDecision::Blocked,
                "no-sign-in",
            ))
            .unwrap();
        allowed
            .add(connection(
                "registry.npmjs.org",
                ConnectionDecision::Allowed,
                "on-list",
            ))
            .unwrap();
        npm(&mut allowed);
        assert!(allowed.hints.is_empty(), "{:?}", allowed.hints);

        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut listed = journal(dir.path());
        listed
            .add(connection(
                "registry.npmjs.org",
                ConnectionDecision::Blocked,
                "no-sign-in",
            ))
            .unwrap();
        listed
            .add(connection(
                "registry.npmjs.org",
                ConnectionDecision::Blocked,
                "nono",
            ))
            .unwrap();
        npm(&mut listed);
        assert_eq!(listed.hints.len(), 1, "{:?}", listed.hints);
        assert_eq!(listed.hints[0].reason, "Not on the list.");
        assert!(!listed.hints[0].reason.contains("npm 9.2"));
    }

    /// The filter reports some refusals before it knows the server, and only nono's record has the
    /// name. Whichever comes first, each is in the log once, and none is missing.
    #[test]
    fn a_refusal_without_a_name_gets_the_one_of_nono_and_is_there_once() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = journal(dir.path());
        let event = |host: &str, rule: &str| {
            let port = if host.is_empty() { 0 } else { 443 };
            refused_event(EventSource::Filter, host, port, rule)
        };
        let (unclear, busy) = ("unclear-request", "too-many-connections");
        // Reading a log starts behind its first line, which is no connection in a real one.
        journal.note_dropped("first").unwrap();
        for (host, rule) in [
            ("", unclear),
            ("a_b.example", unclear),
            ("c_d.example", unclear),
            ("", unclear),
            ("", busy),
            ("", busy),
            ("busy.example", busy),
            ("", busy),
            ("", "request-timeout"),
            // Every other refusal without a name is no business of nono.
            ("", "filter-stopped"),
        ] {
            journal.add(event(host, rule)).unwrap();
        }
        assert_eq!(journal.hints.len(), 3, "{:?}", journal.hints);
        // A record that cannot be read to its end changes nothing about it.
        let state = dir.path().join("record");
        fs::create_dir(&state).unwrap();
        let mut record = NonoRecord::new(File::open(&state).unwrap().into());
        let _ = journal.finish(&mut record);
        let path = journal.file.as_ref().unwrap().path.clone();
        let log = crate::log::read_run_log(&path).unwrap();
        let found: Vec<_> = (log.events.iter())
            .map(|event| match event {
                LogEvent::Connection {
                    host, rule, count, ..
                } => (host.as_str(), rule.as_str(), *count),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            found,
            [
                ("a_b.example", unclear, 1),
                ("c_d.example", unclear, 1),
                ("busy.example", busy, 1),
                ("", "filter-stopped", 1),
                ("", "request-timeout", 1),
                ("", busy, 2),
            ]
        );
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

    /// `model off` through `RUN.ctl` has one line in the log, however often the owner asks. A run
    /// without a model server refuses it and writes nothing, and a log that cannot take the line
    /// ends the run, and the owner hears why.
    #[test]
    fn model_off_has_one_line_in_the_log() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (model, full) in [(true, false), (false, false), (true, true)] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
            keep_a_log(&mut s, dir.path());
            s.spec.access.model_server = model.then(|| "home".to_owned());
            s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
            let log = s.journal.file.as_ref().unwrap().path.clone();
            if full {
                s.journal.file.as_mut().unwrap().bytes_written = u64::MAX / 2;
            }
            let mut goes_on = Ok(());
            for time in 0..2 {
                let (paths, run) = (s.spec.paths.clone(), s.spec.run_id.clone());
                let client = thread::spawn(move || {
                    let request = ControlRequest::ModelOff;
                    crate::control::send_control_request(&paths, &run, &request).unwrap()
                });
                let end = Instant::now() + Duration::from_secs(10);
                while !client.is_finished() {
                    assert!(Instant::now() < end, "no answer to model off");
                    goes_on = goes_on.and(s.handle_pending_control(None));
                    thread::sleep(Duration::from_millis(1));
                }
                match client.join().unwrap() {
                    ControlResponse::Ok { cut } => assert!(model && !full && cut == 0),
                    ControlResponse::Refused { refusal } if full => {
                        let said = &refusal.message;
                        assert!(
                            said.starts_with("The model server is switched off, but"),
                            "{said}"
                        );
                    }
                    ControlResponse::Refused { refusal } => {
                        assert!(!model, "{time}: {refusal}");
                        assert_eq!(refusal.message, "This run has no model server.");
                    }
                }
                assert_eq!(s.model_turned_off, model);
                if full {
                    break;
                }
            }
            assert_eq!(goes_on.is_err(), full, "{goes_on:?}");
            let text = fs::read_to_string(&log).unwrap();
            let events: Vec<LogEvent> = (text.lines())
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let named = |event: &LogEvent| matches!(event, LogEvent::ModelOff { server, .. } if server == "home");
            assert_eq!(events.len(), usize::from(model && !full), "{events:?}");
            assert!(events.iter().all(named), "{events:?}");
        }
    }

    /// The same socket answers an ordinary run otherwise, see the tests around this one.
    #[test]
    fn a_test_refuses_every_order_and_reads_no_rules() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let config = s.spec.paths.config_file.clone();
        ensure_private_dir(config.parent().unwrap()).unwrap();
        fs::write(&config, "allowed_servers = [\"shop.example\"]\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(s.has_disk_rules());
        let yard = dir.path().join("agent");
        ensure_private_dir(&yard).unwrap();
        let identity = yard.join("identity");
        fs::write(
            &identity,
            r#"{"project_id":"p","preset":"omp","project":"/p"}"#,
        )
        .unwrap();
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o600)).unwrap();
        s.agent = Some(closed::Agent::of(yards::try_lock_yard(&yard).unwrap()).unwrap());
        // Also when somebody has opened everything else by mistake.
        s.spec.live = true;
        s.spec.access.model_server = Some("home".to_owned());
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        s.load_start_rules_from_disk().unwrap();
        s.spec.effective_rules.rules.allowed_servers.clear();
        s.sync_denied_from_disk(None, false).unwrap();
        let server = validate_server_target("shop.example").unwrap();
        let (paths, run) = (s.spec.paths.clone(), s.spec.run_id.clone());
        for request in [
            ControlRequest::Allow {
                server: server.clone(),
            },
            ControlRequest::AllowUntilStop {
                run: run.clone(),
                server: server.clone(),
            },
            ControlRequest::Deny { server },
            ControlRequest::ModelOff,
        ] {
            let what = format!("{request:?}");
            let (paths, run) = (paths.clone(), run.clone());
            let client = thread::spawn(move || {
                crate::control::send_control_request(&paths, &run, &request).unwrap()
            });
            let end = Instant::now() + Duration::from_secs(10);
            while !client.is_finished() {
                assert!(Instant::now() < end, "no answer to {what}");
                s.handle_pending_control(None).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            let ControlResponse::Refused { refusal } = client.join().unwrap() else {
                panic!("{what} was not refused");
            };
            assert_eq!(refusal.code, "closed-test", "{what}");
        }
        assert!(s.spec.effective_rules.rules.allowed_servers.is_empty());
        assert!(!s.model_turned_off && !s.has_disk_rules());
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

        // A server of a key route stays closed, with `--live` and without, and the log says
        // nothing of an `allow`.
        s.spec.access.routes.keys.push(crate::types::ToldKey {
            key: "shop".to_owned(),
            host: "shop.example".to_owned(),
            port: 8443,
            header: "x-api-key".to_owned(),
        });
        for live in [true, false] {
            s.spec.live = live;
            let (answer, goes_on) = allow(&mut s, "shop.example:8443");
            assert_eq!(refused(&answer).code, ONLY_A_ROUTE);
            goes_on.unwrap();
            assert!(!listed(&s, "shop.example", 8443));
        }
        s.spec.live = true;
        s.spec.access.routes.keys.clear();

        // The list of blocked names cannot be written: the `allow` fails and the run ends.
        let new = s.journal.blocked.with_extension("new");
        fs::write(&new, "").unwrap();
        fs::set_permissions(&new, fs::Permissions::from_mode(0o400)).unwrap();
        let (answer, goes_on) = allow(&mut s, "shop.example:8443");
        assert_eq!(refused(&answer).code, ALLOW_FAILED);
        assert_eq!(goes_on.unwrap_err().code, ALLOW_FAILED);
        fs::remove_file(&new).unwrap();
    }

    /// In an ordinary yard only nono refuses a server of a key route. The log, the owner and the
    /// agent read the true reason, and nobody is sent to `allow`.
    #[test]
    fn a_refusal_of_nono_names_the_route_of_the_server() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = Journal {
            bound: vec![AllowedServer {
                host: "shop.example".to_owned(),
                port: 443,
            }],
            ..journal(dir.path())
        };
        journal.add(blocked(443)).unwrap();
        // The control: another port of the same server has no route.
        journal.add(blocked(8443)).unwrap();
        journal.tell_waiting().unwrap();
        let [bound, other] = &journal.hints[..] else {
            panic!("{:?}", journal.hints);
        };
        assert!(
            bound.reason.contains("only through its key route") && bound.allow_command.is_empty(),
            "{bound:?}"
        );
        assert_eq!(other.allow_command, "sandyard allow shop.example:8443");
        let told = fs::read_to_string(&journal.blocked).unwrap();
        assert!(told.contains("only through its key route"), "{told}");
        assert!(!told.contains("sandyard allow shop.example\n"), "{told}");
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

    /// A yard at its limit of processes leaves no place for a thread of the supervisor, which
    /// counts for the same limit. The end of the run must not depend on one.
    #[test]
    fn the_filter_is_stopped_and_read_also_when_no_thread_can_be_made() {
        use std::os::unix::process::CommandExt;
        // The system refuses this one: nowhere is room for such a stack.
        let refused = || thread::Builder::new().stack_size(1 << 60);
        assert!(refused().spawn(|| ()).is_err(), "the control");
        let event = |message: &str| {
            let (time, message) = (Timestamp::from_unix_ms(0), message.to_owned());
            serde_json::to_string(&LogEvent::Problem { time, message }).unwrap()
        };
        // In place of the filter: one event at once, and the last one when the order to stop comes.
        // Then it ends, and with it the pipe of its events.
        let script = r#"printf '%s\n' "$0"; head -c 4 >/dev/null; printf '%s\n' "$1""#;
        for (helper, alone) in [(thread::Builder::new(), false), (refused(), true)] {
            let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
            let dir = tempfile::tempdir_in(target).unwrap();
            let mut journal = journal(dir.path());
            let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            let (pipe, writer) = io::pipe().unwrap();
            let mut stand_in = Command::new("/bin/sh");
            stand_in.args(["-c", script, &event("first"), &event("last")]);
            stand_in.stdin(OwnedFd::from(theirs)).stdout(writer);
            let child = stand_in.process_group(0).spawn().unwrap();
            // Only the stand-in has the other ends now.
            drop(stand_in);
            let mut filter = FilterHandle::stand_in(child, ours);
            let mut events = Events::new(pipe);

            let mut reason = EndReason::CommandExited;
            note_last_events(&mut filter, &mut events, &mut journal, helper, &mut reason);
            assert_eq!(reason, EndReason::CommandExited);
            assert!(events.pipe.is_none());
            assert!(
                filter.try_wait().unwrap().is_some(),
                "the filter still runs"
            );
            let log = fs::read_to_string(journal.file.unwrap().path).unwrap();
            let messages: Vec<_> = (log.lines())
                .filter_map(|line| line.split_once(r#""message":""#))
                .map(|(_, rest)| rest.trim_end_matches(r#""}"#))
                .collect();
            let all = ["first", "last", NO_HELPER];
            assert_eq!(messages, all[..2 + usize::from(alone)], "{log}");
        }
    }

    /// The line about the missing thread can be the one that finds no room. Then the last line
    /// must not look as if the log were complete.
    #[test]
    fn a_full_log_is_named_when_no_thread_can_be_made_at_the_end() {
        use std::os::unix::process::CommandExt;
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut journal = journal(dir.path());
        let line = |length| LogEvent::Problem {
            time: Timestamp::from_unix_ms(0),
            message: "x".repeat(length),
        };
        // Up to the last byte: a shorter line than the one about the thread finds no room either.
        while journal.add(line(4000)).is_ok() {}
        while journal.add(line(0)).is_ok() {}
        // In place of the filter: no last events, it only waits for the order to stop.
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let (pipe, writer) = io::pipe().unwrap();
        let mut stand_in = Command::new("/bin/sh");
        stand_in.args(["-c", "head -c 4 >/dev/null"]);
        stand_in.stdin(OwnedFd::from(theirs)).stdout(writer);
        let child = stand_in.process_group(0).spawn().unwrap();
        drop(stand_in);
        let mut filter = FilterHandle::stand_in(child, ours);
        let mut events = Events::new(pipe);

        let helper = thread::Builder::new().stack_size(1 << 60);
        let mut reason = EndReason::CommandExited;
        note_last_events(&mut filter, &mut events, &mut journal, helper, &mut reason);
        assert_eq!(reason, EndReason::LogLimitExceeded);
        assert!(
            filter.try_wait().unwrap().is_some(),
            "the filter still runs"
        );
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

    /// The letter of the time can come when the wait for nono is over already, and the starter was dead
    /// before both. An order that can have ended the starter stays the reason.
    #[test]
    fn a_starter_that_ended_first_is_the_reason_and_not_the_end_of_the_time() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let time = EndReason::TimeLimitExceeded;
        for (letter, was_first, reason) in [
            (TIME, true, EndReason::SupervisorError),
            // What only followed from the end of the time does not take its place.
            (TIME, false, time),
            (STOP, true, EndReason::StoppedByOwner),
            (MEMORY_YARDS, true, EndReason::MemoryLimitExceeded),
            (MEMORY_COMPUTER, true, EndReason::MemoryLimitExceeded),
            (MEMORY_GUARD, true, EndReason::MemoryLimitExceeded),
            (DISK, true, EndReason::DiskReserveLow),
            (NO_LOOK, true, EndReason::DiskReserveUnknown),
            (TERMINAL, true, EndReason::TerminalClosed),
        ] {
            (s.bell.first, s.bell.memory_cause, s.starter_was_first) = (None, None, false);
            let error = match was_first {
                true => s.starter_ended("the starter"),
                false => internal("the starter"),
            };
            s.bell.ring.write_all(&[letter]).unwrap();
            let text = (reason == EndReason::SupervisorError).then(|| "the starter".to_owned());
            let what = format!("{} {was_first}", char::from(letter));
            assert_eq!(s.explain(error), (reason, text), "{what}");
        }
    }

    fn idle_process() -> Child {
        use std::os::unix::process::CommandExt;
        let mut idle = Command::new("/usr/bin/sleep");
        idle.arg("60").process_group(0).spawn().unwrap()
    }

    /// A yard of processes that do nothing, and its nono, which ends when it is dropped. `dir` has an
    /// empty file `nono`.
    fn stand_in_yard(
        dir: &Path,
        filter: FilterHandle,
        starter: std::os::unix::net::UnixStream,
    ) -> (Yard, DoorwayProcess) {
        let folder = || File::open(dir).unwrap();
        let wall = DoorwayProcess::stand_in(idle_process());
        let nono = DoorwayProcess::stand_in(idle_process());
        let yard = Yard {
            filter,
            routes: None,
            model: None,
            events: Events::new(io::pipe().unwrap().0),
            record: NonoRecord::new(folder().into()),
            state: folder(),
            nono: open_checked_file(dir, Path::new("nono"), true).unwrap(),
            start: CommandStart::Running,
            starter: StarterLink::new(starter).unwrap(),
            sockets: SocketWall::Blocked(WhyBlocked::NotTried),
            nono_process: nono.poll_fd().try_clone_to_owned().unwrap(),
            execs: HashMap::new(),
            listeners: PublishedListeners::default(),
            _disk: start_disk_monitor(dir, 1, Box::new(|_| ())).unwrap(),
            _memory: MemoryWatch::stand_in(),
            _time: TimeWatch(None),
            wall,
        };
        (yard, nono)
    }

    /// The same through the look for the cause, with three processes that do nothing in place of a
    /// yard. An order ends the wall and nono before the supervisor looks at them again.
    #[test]
    fn the_look_for_the_cause_says_only_what_is_known_of_a_dead_starter() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        fs::write(dir.path().join("nono"), "").unwrap();
        type Order = (Step, Box<dyn FnOnce()>);
        let order: std::cell::RefCell<Option<Order>> = Default::default();
        let mut after = |step| {
            if order.borrow().as_ref().is_some_and(|(at, _)| *at == step) {
                order.take().unwrap().1();
            }
            Ok(())
        };
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let (time, stop) = (EndReason::TimeLimitExceeded, EndReason::StoppedByOwner);
        let died = EndReason::SupervisorError;
        for (letter, at, seconds, reason) in [
            (TIME, Step::StarterGone, 60, died),
            // The end of the time cuts the wait short, before its letter is there.
            (TIME, Step::NonoWentOn, 0, died),
            (STOP, Step::StarterGone, 60, stop),
            // The starter still lives, and ends with the yard.
            (TIME, Step::AskWall, 60, time),
        ] {
            let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            let theirs = (at == Step::AskWall).then_some(theirs);
            let filter = FilterHandle::stand_in(idle_process(), ours.try_clone().unwrap());
            let (mut yard, nono) = stand_in_yard(dir.path(), filter, ours);
            (s.bell.first, s.starter_was_first) = (None, false);
            s.time = Duration::from_secs(seconds);
            let ends = [yard.wall.killer().unwrap(), nono.killer().unwrap()];
            let mut ring = s.bell.ring.try_clone().unwrap();
            let act = move || {
                ring.write_all(&[letter]).unwrap();
                ends.iter().for_each(WallKiller::kill);
                while !ends.iter().all(WallKiller::has_ended) {
                    thread::sleep(Duration::from_millis(1));
                }
                drop(theirs);
            };
            order.replace(Some((at, Box::new(act))));
            let told = match s.look_for_cause(&mut yard) {
                Ok(end) => (end.unwrap().0, None),
                Err(error) => s.explain(error),
            };
            assert!(order.take().is_none(), "{at:?} never came");
            let text = "The starter in the yard closed its connection before the command ended.";
            let text = (reason == died).then(|| text.to_owned());
            assert_eq!(told, (reason, text), "{at:?}");
        }
    }

    /// The log can wait for the disk, and a yard that must end is stopped first. So what this look has
    /// to log is written at once only when nothing ends the yard.
    #[test]
    fn the_look_for_the_cause_writes_nothing_before_the_stop() {
        use crate::frames::{Frame, FrameLink};
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        fs::write(dir.path().join("nono"), "").unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.journal = journal(dir.path());
        let log = s.journal.file.as_ref().unwrap().path.clone();
        let codes = || {
            let text = fs::read_to_string(&log).unwrap();
            let events = text.lines().map(|line| serde_json::from_str(line).unwrap());
            let code = |event| match event {
                LogEvent::Exec { exit_code, .. } => exit_code,
                _ => None,
            };
            events.filter_map(code).collect::<Vec<i32>>()
        };
        let (ours, theirs) = UnixStream::pair().unwrap();
        let filter = FilterHandle::stand_in(idle_process(), ours.try_clone().unwrap());
        let (mut yard, _nono) = stand_in_yard(dir.path(), filter, ours);
        let mut theirs = FrameLink::new(theirs).unwrap();
        // A second command of the owner in this yard ends with this code.
        let mut ends_with = |yard: &mut Yard, code| {
            let null = || OwnedFd::from(File::open("/dev/null").unwrap());
            let files = (null(), null(), null());
            let channel = yard.starter.open_exec(&["true".into()], files).unwrap();
            theirs.enqueue(Frame::Opened { channel }).unwrap();
            theirs.enqueue(Frame::Exit { channel, code }).unwrap();
            theirs.flush().unwrap();
        };
        ends_with(&mut yard, 3);
        assert_eq!(s.cause(&mut yard).unwrap(), None);
        assert_eq!(codes(), [3]);
        ends_with(&mut yard, 4);
        s.bell.ring.write_all(&[STOP]).unwrap();
        let stopped = Some((EndReason::StoppedByOwner, None));
        assert_eq!(s.cause(&mut yard).unwrap(), stopped);
        assert_eq!(codes(), [3], "written before the stop");
        s.journal.release().unwrap();
        assert_eq!(codes(), [3, 4]);
    }

    /// The owner ends a `sync` with Ctrl-C while an `exec` runs, and the command of that ends in the
    /// same moment. The `exec` must hear its code all the same, and the log too. Without room in the
    /// log the yard ends, and the `exec` still has its code.
    #[test]
    fn an_exec_hears_its_code_also_when_the_delivery_beside_it_has_read_it() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for full in [false, true] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            fs::write(dir.path().join("nono"), "").unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
            s.journal = journal(dir.path());
            let log = s.journal.file.as_ref().unwrap().path.clone();
            let line = |length| LogEvent::Problem {
                time: Timestamp::from_unix_ms(0),
                message: "x".repeat(length),
            };
            while full && s.journal.add(line(4000)).is_ok() {}
            while full && s.journal.add(line(0)).is_ok() {}
            let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            let filter = FilterHandle::stand_in(idle_process(), ours.try_clone().unwrap());
            let (mut yard, _nono) = stand_in_yard(dir.path(), filter, ours);
            let (delivery, owner, starter, mut inside, _) = delivery::tests::ready();
            yard.starter = starter;
            s.delivery = Some(delivery);
            let (_client, supervisor_end) = std::os::unix::net::UnixStream::pair().unwrap();
            let (relay, stdio) = ExecRelay::new(supervisor_end, false, &[]).unwrap();
            let channel = yard.starter.open_exec(&["true".into()], stdio).unwrap();
            let shell = true;
            yard.execs.insert(channel, ActiveExec { relay, shell });

            // The control: with nothing on the link, the delivery waits and the command runs.
            assert!(s.tend_delivery(&mut yard).unwrap().is_none());
            assert!(s.delivery.is_some() && !yard.execs[&channel].relay.has_exited());

            use crate::frames::Frame;
            inside.enqueue(Frame::Opened { channel }).unwrap();
            inside.enqueue(Frame::Exit { channel, code: 5 }).unwrap();
            inside.flush().unwrap();
            // Not a drop: a child of another test can still hold the socket for a moment.
            owner.shutdown(std::net::Shutdown::Both).unwrap();
            let went_on = s.tend_delivery(&mut yard);
            assert!(s.delivery.is_none(), "the delivery has ended");
            assert!(yard.execs[&channel].relay.has_exited());
            if full {
                assert_eq!(went_on.unwrap_err().kind, RefusalKind::LogLimitExceeded);
                // [`Supervisor::end`] writes it after the stop, as far as there is room.
                assert_eq!(s.journal.held.as_ref().map(Vec::len), Some(1));
                continue;
            }
            assert!(went_on.unwrap().is_none());
            let log = fs::read_to_string(log).unwrap();
            let events: Vec<LogEvent> = (log.lines())
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert!(
                matches!(
                    events[..],
                    [
                        LogEvent::Sync { .. },
                        LogEvent::Exec {
                            shell: true,
                            exit_code: Some(5),
                            ..
                        }
                    ]
                ),
                "{events:?}"
            );
        }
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
        note_first_reason(log, EndReason::DiskReserveLow, None).unwrap();
        let detail = "\\".repeat(300);
        let end = LogEvent::End {
            time: Timestamp::from_unix_ms(0),
            reason,
            memory_cause: None,
            memory_unwritten: None,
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
        open_for_requests(&mut s.session);
        let exec = || open_exec_session(&socket, &["true".to_owned()], false, false);
        let waits = exec().unwrap();
        // The control: the door is open, and the request comes in.
        let mut request = [watch(Some(&s.session.request_poll_fd()), libc::POLLIN)];
        wait_for_one(&mut request, Duration::from_secs(5));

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

    /// An `exec` with and one without a terminal lose their launcher, as by Ctrl-C or a closed
    /// window. The starter is told to end exactly these two. A third `exec`, whose launcher is
    /// still there, is the control: it goes on, and the starter hears nothing about it. The first
    /// has no end of its input before the starter could kill it, and only the control gets one, when
    /// its launcher sends it. An input that nobody can read any more is closed.
    #[test]
    fn a_command_whose_exec_has_gone_ends_and_no_other() {
        use crate::frames::{Frame, FrameLink};
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut starter = StarterLink::new(ours).unwrap();
        let mut inside = FrameLink::new(theirs).unwrap();
        let mut execs = HashMap::new();
        let mut launchers = Vec::new();
        let mut inputs = HashMap::new();
        for has_tty in [false, true, false] {
            let (launcher, supervisor_end) = UnixStream::pair().unwrap();
            let (relay, stdio) = ExecRelay::new(supervisor_end, has_tty, &[]).unwrap();
            let channel = starter.open_exec(&["sleep".into()], stdio).unwrap();
            execs.insert(
                channel,
                ActiveExec {
                    relay,
                    shell: has_tty,
                },
            );
            launchers.push((channel, launcher));
        }
        // Both ends are in this process, so each frame is there once it has been sent.
        inside.read_available().unwrap();
        while let Some(frame) = inside.next_frame().unwrap() {
            let Frame::OpenExec { channel, stdio, .. } = frame else {
                panic!("{frame:?}");
            };
            let [stdin, _, _] = stdio;
            inputs.insert(channel, stdin);
            inside.enqueue(Frame::Opened { channel }).unwrap();
        }
        inside.flush().unwrap();
        let events = starter.poll_incoming().unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        for event in events {
            let StarterEvent::Opened { channel } = event else {
                panic!("{event:?}");
            };
            execs.get_mut(&channel).unwrap().relay.mark_opened();
        }
        let (kept, still_there) = launchers.pop().unwrap();
        let piped = launchers[0].0;
        let mut gone: Vec<u32> = launchers.iter().map(|(channel, _)| *channel).collect();
        gone.sort();
        drop(launchers);

        let mut cut = Vec::new();
        let mut cut_inputs = Vec::new();
        let mut turn = |execs: &mut HashMap<u32, ActiveExec>, cut_inputs: &mut Vec<File>| {
            let mut files = Vec::new();
            let slices = (execs.iter())
                .map(|(&channel, exec)| (channel, exec.relay.push_poll_fds(&mut files)))
                .collect();
            wait(&mut files, Some(Duration::from_millis(100)), None).unwrap();
            drive_execs(execs, &mut starter, &files, slices, cut_inputs)
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while execs.len() > 1 && Instant::now() < deadline {
            cut.extend(turn(&mut execs, &mut cut_inputs));
        }
        cut.sort();
        assert_eq!(cut, [false, true], "which of them were shells");
        assert_eq!(execs.keys().copied().collect::<Vec<_>>(), [kept]);

        // The starter has not read the order yet. A test beside this one that is just starting a
        // program can hold a copy of the writer, so the list counts too.
        let ended = |channel: u32, limit| input_ends(&inputs[&channel], limit);
        assert_eq!(cut_inputs.len(), 1, "only the one without a terminal");
        assert!(!ended(piped, Duration::ZERO));
        assert!(!ended(kept, Duration::ZERO));
        crate::terminal::send_input_end(&still_there);
        assert!(turn(&mut execs, &mut cut_inputs).is_empty());
        assert!(ended(kept, Duration::from_secs(10)), "a real end");
        assert_eq!((execs.len(), cut_inputs.len()), (1, 1));
        cut_inputs.retain(has_reader);
        assert_eq!(cut_inputs.len(), 1, "somebody can still read");
        inputs.remove(&piped);
        while !cut_inputs.is_empty() && Instant::now() < deadline + Duration::from_secs(5) {
            cut_inputs.retain(has_reader);
        }
        assert!(cut_inputs.is_empty());

        let mut closed = Vec::new();
        inside.read_available().unwrap();
        while let Some(frame) = inside.next_frame().unwrap() {
            let Frame::Close { channel } = frame else {
                panic!("{frame:?}");
            };
            closed.push(channel);
        }
        closed.sort();
        assert_eq!(closed, gone, "the control {kept} goes on");
    }

    /// Whether a command that reads from here finds the end of its input within `limit`.
    fn input_ends(stdin: &OwnedFd, limit: Duration) -> bool {
        let mut files = [watch(Some(stdin), libc::POLLIN)];
        wait_in_time(&mut files, limit).unwrap();
        files[0].revents & libc::POLLHUP != 0
    }

    /// A yard ends while an `exec` still runs and has got only a part of its input. The command hears
    /// no end of it, neither before the wall is stopped nor before the supervisor goes.
    #[test]
    fn a_yard_that_ends_gives_its_commands_no_end_of_input() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        fs::write(dir.path().join("nono"), "").unwrap();
        let input: std::cell::RefCell<Option<OwnedFd>> = Default::default();
        let looks = std::cell::RefCell::new(Vec::new());
        let mut after = |step| {
            if matches!(step, Step::StopWall | Step::WallStopped)
                && let Some(stdin) = &*input.borrow()
            {
                looks
                    .borrow_mut()
                    .push((step, input_ends(stdin, Duration::ZERO)));
            }
            Ok(())
        };
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let (filter, _got) = stand_in_filter(usize::MAX, Duration::ZERO);
        // Its place is only taken, so its end needs no wait.
        // SAFETY: a plain call with the number of a child that nobody has waited for yet.
        assert_eq!(unsafe { libc::kill(filter.pid() as i32, libc::SIGKILL) }, 0);
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let (mut yard, _nono) = stand_in_yard(dir.path(), filter, ours);
        let (_client, supervisor_end) = UnixStream::pair().unwrap();
        let (relay, (stdin, stdout, stderr)) = ExecRelay::new(supervisor_end, false, &[]).unwrap();
        input.replace(Some(stdin.try_clone().unwrap()));
        let channel = (yard.starter)
            .open_exec(&["cat".into()], (stdin, stdout, stderr))
            .unwrap();
        let shell = false;
        yard.execs.insert(channel, ActiveExec { relay, shell });
        s.end(yard, EndReason::StoppedByOwner, None, None);
        assert_eq!(s.cut_inputs.len(), 1);
        assert_eq!(
            *looks.borrow(),
            [(Step::StopWall, false), (Step::WallStopped, false)]
        );
        // The control: this is how an end looks.
        s.cut_inputs.clear();
        let stdin = input.take().unwrap();
        assert!(input_ends(&stdin, Duration::from_secs(10)));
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

    /// The clock of the run is given a boot clock that has gone on by an hour, as after a sleep,
    /// while hardly any time awake has passed. The control is a boot clock that went on with the
    /// time awake: then only the time awake counts.
    #[test]
    fn the_time_of_a_run_counts_the_sleep_of_the_computer() {
        let slept = RunClock {
            boot_began: Some(Duration::from_secs(100)),
            boot: || Some(Duration::from_secs(3700)),
            ..RunClock::start(boot_time)
        };
        assert!(slept.began.elapsed() < Duration::from_secs(60));
        assert!(slept.elapsed() >= Duration::from_secs(3600));
        assert!(slept.deadline(Duration::from_secs(3600)) <= Instant::now());

        let awake = RunClock {
            boot_began: Some(Duration::from_secs(3700)),
            boot: || Some(Duration::from_secs(3700)),
            ..RunClock::start(boot_time)
        };
        thread::sleep(Duration::from_millis(20));
        let elapsed = awake.elapsed();
        assert!(elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(60));
        let unknown = RunClock {
            boot: || None,
            ..RunClock::start(|| None)
        };
        assert!(unknown.elapsed() < Duration::from_secs(60));
        // The boot clock cannot be read any more, after it has shown a sleep of an hour.
        let lost = RunClock {
            boot_began: Some(Duration::ZERO),
            read: std::cell::Cell::new(Some((unknown.began, Duration::from_secs(3600)))),
            ..RunClock::start(|| None)
        };
        thread::sleep(RECORD_TIME);
        let elapsed = lost.elapsed();
        assert!(
            elapsed >= Duration::from_secs(3600) + RECORD_TIME,
            "{elapsed:?}"
        );

        // The clock of this computer, as the run reads it.
        let a = boot_time().unwrap();
        let b = boot_time().unwrap();
        assert!(a <= b && a > Duration::ZERO);
        let text = fs::read_to_string("/proc/uptime").unwrap();
        let shown: f64 = text.split(' ').next().unwrap().parse().unwrap();
        assert!((shown - b.as_secs_f64()).abs() < 5.0, "{shown} {b:?}");
    }

    #[test]
    fn the_supervisor_ends_at_the_time_asked_and_systemd_later() {
        use crate::service::{END_ROOM_SECS, safety_net_usec};
        for limit in [1, 30, 45, 60, 43_200] {
            let own = own_time_limit(limit);
            assert_eq!(own, Duration::from_secs(limit));
            let net = Duration::from_micros(safety_net_usec(limit).unwrap());
            assert_eq!(net - own, Duration::from_secs(END_ROOM_SECS));
        }
        assert_eq!(safety_net_usec(u64::MAX), None);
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

        // Each wait below is for what is already on its way. The limit only ends a hang.
        let hang = Duration::from_secs(60);
        let mut client = TcpStream::connect(("127.0.0.1", host_port)).unwrap();
        let mut pfds = Vec::new();
        let (ls_start, ls_end) = listeners.push_poll_fds(&mut pfds, &starter);
        wait_for_one(&mut pfds, hang);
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
        wait_for_one(&mut drive_fds, hang);
        starter.drive(&watched, &drive_fds[st_start..]).unwrap();

        client.write_all(b"ping").unwrap();
        let mut drive_fds = Vec::new();
        let (st_start, watched) = starter.push_poll_fds(&mut drive_fds);
        wait_for_one(&mut drive_fds, hang);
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
        wait_for_one(&mut pfds, hang);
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

    /// A leader in its own group, and a second process in that same group.
    fn group_with_a_second_process() -> (Child, i32) {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        let mut leader = Command::new("/bin/sh")
            .args(["-c", "/bin/sleep 60 & echo $!; wait"])
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(leader.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (leader, line.trim().parse().unwrap())
    }

    fn still_alive(pid: i32) -> bool {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        // The command name sits in parentheses and may itself hold spaces or ')'.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            return false;
        };
        !matches!(rest.as_bytes().get(1), None | Some(b'Z' | b'X' | b'x'))
    }

    fn wait_until_gone(pid: i32) -> bool {
        // Only ends a hang. It is well below the 60 s after which the process ends by itself.
        let end = Instant::now() + Duration::from_secs(20);
        while still_alive(pid) && Instant::now() < end {
            thread::sleep(Duration::from_millis(10));
        }
        !still_alive(pid)
    }

    fn end_pid(pid: i32) {
        // SAFETY: the test started this process and ends only that one.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    #[test]
    fn end_group_leaves_a_collected_leader_alone() {
        let (mut leader, second) = group_with_a_second_process();
        // SAFETY: the leader is still this test's child, and only that process is ended.
        unsafe { libc::kill(leader.id() as i32, libc::SIGKILL) };
        leader.wait().unwrap();
        end_group(&mut leader).unwrap();
        let lived = still_alive(second);
        end_pid(second);
        assert!(lived, "the second process ended with a collected leader");

        let (mut leader, second) = group_with_a_second_process();
        end_group(&mut leader).unwrap();
        let gone = wait_until_gone(second);
        end_pid(second);
        assert!(
            gone,
            "the second process stayed when the leader was not collected"
        );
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

    fn snapshot_files(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, out);
                } else if let Ok(bytes) = fs::read(&path) {
                    out.insert(path.strip_prefix(root).unwrap_or(&path).to_owned(), bytes);
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    /// `allow --until-stop` through `RUN.ctl`, before the command runs: a wrong run, an
    /// ordinary run, and a `--live` run with no filter yet. Each is refused, the run goes
    /// on, and the rules folder is the same byte for byte.
    #[test]
    fn allow_until_stop_over_the_control_socket_refuses_before_the_command_runs() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        let before = snapshot_files(dir.path());
        let rules_before = s.spec.effective_rules.clone();
        let server = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        let ask = |s: &mut Supervisor, run: RunId| {
            let (paths, own) = (s.spec.paths.clone(), s.spec.run_id.clone());
            let server = server.clone();
            let client = thread::spawn(move || {
                let request = ControlRequest::AllowUntilStop { run, server };
                crate::control::send_control_request(&paths, &own, &request).unwrap()
            });
            let end = Instant::now() + Duration::from_secs(10);
            while !client.is_finished() {
                assert!(Instant::now() < end, "no answer to allow --until-stop");
                s.handle_pending_control(None).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
            let answer = client.join().unwrap();
            match answer {
                ControlResponse::Refused { refusal } => refusal,
                other => panic!("{other:?}"),
            }
        };

        // The named run is not this run, even though this run is ordinary.
        let refusal = ask(&mut s, RunId::new("run-other").unwrap());
        assert_eq!(refusal.code, NOT_THIS_RUN);
        assert_eq!(snapshot_files(dir.path()), before);
        assert_eq!(s.spec.effective_rules, rules_before);

        // An ordinary run.
        let own = s.spec.run_id.clone();
        let refusal = ask(&mut s, own.clone());
        assert_eq!(refusal.code, NOT_LIVE);
        assert_eq!(snapshot_files(dir.path()), before);

        // A `--live` run, but the command has not run with its filter yet.
        s.spec.live = true;
        let refusal = ask(&mut s, own);
        assert_eq!(refusal.code, NOT_READY);
        assert_eq!(snapshot_files(dir.path()), before);
        assert_eq!(s.spec.effective_rules, rules_before);
    }

    /// The code for a server that passed every check of `allow --until-stop`.
    const MAY_OPEN: &str = "may-open";

    impl Supervisor<'_> {
        /// The refusal of [`Supervisor::until_stop_decision`], or [`MAY_OPEN`] when the server
        /// passed every check; both locks are released again.
        fn allow_until_stop_refusal(
            &mut self,
            run: &RunId,
            server: &AllowedServer,
            has_filter: bool,
        ) -> Refusal {
            match self.until_stop_decision(run, server, has_filter) {
                Ok(may_open) => Refusal::with_code(
                    RefusalKind::InvalidCommand,
                    MAY_OPEN,
                    format!("{} may open.", may_open.server),
                ),
                Err(refusal) => refusal,
            }
        }
    }

    /// The checks in order, without a filter handle: stopping comes before the server
    /// check, and a bad server before the check of a refusal. Nothing changes.
    #[test]
    fn allow_until_stop_checks_in_order() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Unattended, &mut after);
        let own = s.spec.run_id.clone();
        let other = RunId::new("run-other").unwrap();
        let good = AllowedServer {
            host: "shop.example".to_owned(),
            port: 443,
        };
        let bad = AllowedServer {
            host: "shop.example".to_owned(),
            port: 80,
        };
        let rules_before = s.spec.effective_rules.clone();

        // A wrong run first, even for an ordinary run with no filter and a bad server.
        assert_eq!(
            s.allow_until_stop_refusal(&other, &bad, false).code,
            NOT_THIS_RUN
        );
        // Then `--live`, then a filter.
        assert_eq!(s.allow_until_stop_refusal(&own, &bad, true).code, NOT_LIVE);
        s.spec.live = true;
        assert_eq!(
            s.allow_until_stop_refusal(&own, &bad, false).code,
            NOT_READY
        );
        // Then stopping, before the server is checked.
        s.bell.ring.write_all(&[STOP]).unwrap();
        assert_eq!(s.allow_until_stop_refusal(&own, &bad, true).code, STOPPING);
        assert_eq!(s.spec.effective_rules, rules_before);

        // A fresh run: a bad server is refused as for `allow`, and a good one may open
        // once this run's filter has refused it.
        let dir2 = tempfile::tempdir_in(&target).unwrap();
        let (mut s, _launcher) = waiting_supervisor(dir2.path(), RunMode::Unattended, &mut after);
        s.spec.live = true;
        let own = s.spec.run_id.clone();
        let refusal = s.allow_until_stop_refusal(&own, &bad, true);
        assert_eq!(refusal.kind, RefusalKind::InvalidRules);
        assert!(refusal.message.contains("Port 80"), "{}", refusal.message);
        let refusal = s.allow_until_stop_refusal(&own, &good, true);
        assert_eq!(refusal.code, NO_BLOCK_SEEN);
        assert!(
            refusal
                .message
                .contains("no unused refusal for shop.example:443"),
            "{}",
            refusal.message
        );
        assert!(
            refusal.message.contains("changed nothing")
                && !refusal.message.contains("stays closed"),
            "{}",
            refusal.message
        );
        keep_a_log(&mut s, dir2.path());
        s.journal
            .add(refused_event(
                EventSource::Filter,
                "shop.example",
                443,
                "not-on-list",
            ))
            .unwrap();
        let refusal = s.allow_until_stop_refusal(&own, &good, true);
        assert_eq!(refusal.code, MAY_OPEN);
        assert!(
            refusal.message.contains("shop.example:443"),
            "{}",
            refusal.message
        );
        assert_eq!(s.spec.effective_rules, rules_before);
    }

    /// With damaged exclusions of the project nobody knows what is excluded, so what is open
    /// until the run stops closes, by Sandyard itself. But a server that the owner's
    /// `deny --global` names closes as their `deny`: the supervisor reads the global exclusions
    /// alone, as the filter does, so both give the log the same reason, whichever is first.
    #[test]
    fn an_opening_until_stop_that_a_global_exclusion_names_closes_as_a_deny() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let paths = s.spec.paths.clone();
        let project = s.spec.project.worktree_root.clone();
        let server = |host: &str| AllowedServer {
            host: host.to_owned(),
            port: 443,
        };
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        fs::write(&paths.config_file, "allowed_servers = []\n").unwrap();
        fs::set_permissions(&paths.config_file, fs::Permissions::from_mode(0o600)).unwrap();
        // The first exclusion of the project makes its file.
        crate::control::run_deny_command(&paths, "other.example", false, Some(&project), None)
            .unwrap();
        s.load_start_rules_from_disk().unwrap();
        let (named, unnamed) = (server("named.example"), server("unnamed.example"));
        s.journal.opened_until_stop(&named, true).unwrap();
        s.journal.opened_until_stop(&unnamed, true).unwrap();

        crate::control::run_deny_command(&paths, &named.host, true, None, None).unwrap();
        let of_projects = dir.path().join("share/sandyard/denials/projects");
        let files: Vec<_> = fs::read_dir(&of_projects).unwrap().collect();
        assert_eq!(files.len(), 1);
        fs::write(files[0].as_ref().unwrap().path(), "{broken").unwrap();
        let (mut filter, got) = stand_in_filter(usize::MAX, Duration::ZERO);
        s.sync_denied_from_disk(Some(&mut filter), true).unwrap();
        drop(filter);
        assert_eq!(
            got.join().unwrap(),
            [
                "deny named.example",
                "deny unnamed.example exclusions-unread"
            ]
        );
        assert!(s.journal.until_stop_servers.is_empty() && s.journal.servers.is_empty());

        // Each closing cut one connection. A `deny` soon after counts the one that the owner's
        // exclusion cut, and not the one that Sandyard closed itself: the log has that already.
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        let mut deny = |server: &AllowedServer| {
            let (paths, own) = (s.spec.paths.clone(), s.spec.run_id.clone());
            let request = ControlRequest::Deny {
                server: server.clone(),
            };
            let client = thread::spawn(move || {
                crate::control::send_control_request(&paths, &own, &request).unwrap()
            });
            let end = Instant::now() + Duration::from_secs(10);
            while !client.is_finished() {
                assert!(Instant::now() < end, "no answer to deny");
                s.handle_pending_control(None).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
            match client.join().unwrap() {
                ControlResponse::Ok { cut } => cut,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(deny(&unnamed), 0, "counted a second time");
        assert_eq!(deny(&named), 1);
    }

    /// `deny` says "Denied" only when the log of the run has its line. A log that cannot take it
    /// gets the owner a refusal that says so, and the run ends.
    #[test]
    fn deny_answers_ok_only_with_its_line_in_the_log() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
        let server = |host: &str| AllowedServer {
            host: host.to_owned(),
            port: 443,
        };
        let allowed = &mut s.spec.effective_rules.rules.allowed_servers;
        allowed.extend([server("kept.example"), server("lost.example")]);
        s.journal.file = Some(open_run_log(&s.spec.paths, &s.spec.run_id).unwrap());
        s.control = Some(ControlListener::bind(&s.spec.paths, &s.spec.run_id).unwrap());
        let deny = |s: &mut Supervisor, host: &str| {
            let (paths, own) = (s.spec.paths.clone(), s.spec.run_id.clone());
            let request = ControlRequest::Deny {
                server: server(host),
            };
            let client = thread::spawn(move || {
                crate::control::send_control_request(&paths, &own, &request).unwrap()
            });
            let end = Instant::now() + Duration::from_secs(10);
            let mut handled = Ok(());
            while !client.is_finished() {
                assert!(Instant::now() < end, "no answer to deny");
                if let Err(e) = s.handle_pending_control(None) {
                    handled = Err(e);
                }
                thread::sleep(Duration::from_millis(5));
            }
            (client.join().unwrap(), handled)
        };
        let log = s.journal.file.as_ref().unwrap().path.clone();
        let denied = |host: &str| {
            let text = fs::read_to_string(&log).unwrap();
            text.lines()
                .any(|line| line.contains("server_denied") && line.contains(host))
        };

        // With a log that takes it: `Ok`, and the line is there.
        let (answer, handled) = deny(&mut s, "kept.example");
        assert_eq!(answer, ControlResponse::Ok { cut: 0 });
        handled.unwrap();
        assert!(denied("kept.example"));

        // A full log: no `Ok`, and the run ends.
        s.journal.file.as_mut().unwrap().bytes_written = crate::types::DEFAULT_LOG_MAX_BYTES;
        let (answer, handled) = deny(&mut s, "lost.example");
        let ControlResponse::Refused { refusal } = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(refusal.kind, RefusalKind::LogLimitExceeded, "{refusal:?}");
        assert!(
            refusal.message.contains("lost.example:443 is closed"),
            "{refusal:?}"
        );
        assert_eq!(handled.unwrap_err().kind, RefusalKind::LogLimitExceeded);
        assert!(!denied("lost.example"));
        let allowed = &s.spec.effective_rules.rules.allowed_servers;
        assert!(!allowed.contains(&server("lost.example")));
    }

    /// A stand-in for the filter that answers `Ok` to the first `answers` commands and then
    /// reads on without an answer. Returns the operations and hosts in the order it got them.
    /// Answers the first `answers` commands at once and each later one only after `late`. The
    /// second value gives every command that it got, once the handle is dropped.
    fn stand_in_filter(
        answers: usize,
        late: Duration,
    ) -> (FilterHandle, thread::JoinHandle<Vec<String>>) {
        use std::io::Read;
        use std::os::unix::process::CommandExt;
        let child = Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let (running, runs) = std::sync::mpsc::channel();
        let got = thread::spawn(move || {
            running.send(()).unwrap();
            let mut got = Vec::new();
            for n in 0.. {
                let mut len = [0u8; 4];
                if theirs.read_exact(&mut len).is_err() {
                    break;
                }
                let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
                theirs.read_exact(&mut frame).unwrap();
                let command: serde_json::Value = serde_json::from_slice(&frame).unwrap();
                let mut op = format!("{} {}", command["op"], command["server"]["host"]);
                if let Some(reason) = command["reason"].as_str() {
                    op = format!("{op} {reason}");
                }
                got.push(op.replace('"', ""));
                if n >= answers {
                    thread::sleep(late);
                }
                // A closing of a server cut one connection.
                let reply: &[u8] = match command["op"].as_str() {
                    Some("deny") => br#"{"status":"ok","cut":1}"#,
                    _ => br#"{"status":"ok","cut":0}"#,
                };
                let _ = theirs.write_all(&(reply.len() as u32).to_be_bytes());
                let _ = theirs.write_all(reply);
            }
            got
        });
        // The time for an answer is short, and the start of a thread is no part of it.
        runs.recv().unwrap();
        (FilterHandle::stand_in(child, ours), got)
    }

    /// After the filter has opened the server, a log that cannot take it ends the run, and the
    /// filter is told to close the server before the owner hears anything. When the filter does
    /// not confirm that, or does not answer the opening within the time, it ends at once: then
    /// nobody knows whether the server is open.
    #[test]
    fn until_stop_closes_the_server_at_once_when_the_opening_fails_behind_the_filter() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let own = s.spec.run_id.clone();
        let open = server("open.example");
        // One `allow --until-stop` with a filter that answers `answers` commands at once and the
        // next one after `late`. It gives the refusal, the commands that the filter got and
        // whether it has ended. A computer that is too busy to read the exclusions and the keys
        // in time refuses without asking the filter: that asks for another try.
        let attempt = |s: &mut Supervisor, answers, late, with_log: bool| {
            let end = Instant::now() + Duration::from_secs(60);
            loop {
                let (mut filter, got) = stand_in_filter(answers, late);
                let event = refused_event(EventSource::Filter, "open.example", 443, "not-on-list");
                s.journal.add(event).unwrap();
                let log = if with_log {
                    None
                } else {
                    s.journal.file.take()
                };
                let mut routes = None;
                let result = s.allow_until_stop(&own, &open, Some((&mut filter, &mut routes)));
                if log.is_some() {
                    s.journal.file = log;
                }
                let refusal = result.unwrap_err();
                let ended = filter.try_wait().unwrap().is_some();
                drop(filter);
                let got = got.join().unwrap();
                if refusal.code != KEYS_BUSY {
                    return (refusal, got, ended);
                }
                assert!(got.is_empty(), "{got:?}");
                assert!(Instant::now() < end, "{refusal}");
            }
        };

        // With its log, the opening is written there, and then the guide, which this test
        // does not have, fails: closed again in the filter at once.
        let (refusal, got, _) = attempt(&mut s, usize::MAX, Duration::ZERO, true);
        assert_eq!(refusal.code, ALLOW_FAILED);
        assert!(refusal.message.contains("guide"), "{}", refusal.message);
        let asked = ["allow_until_stop open.example", "deny open.example"];
        assert_eq!(got, asked);
        assert!(s.journal.until_stop_servers.is_empty());

        // No log: closed again in the filter at once, which goes on.
        let (refusal, got, ended) = attempt(&mut s, usize::MAX, Duration::ZERO, false);
        assert_eq!(refusal.code, ALLOW_FAILED);
        assert!(refusal.message.contains("no log"), "{}", refusal.message);
        assert!(refusal.message.contains("this run ends"), "{refusal:?}");
        assert_eq!(got, asked);
        assert!(!ended);
        assert!(s.journal.until_stop_servers.is_empty());

        // The filter does not confirm the closing: it has ended. A confirmation comes after a
        // second, so a closing that waited that long would have had it and left the filter.
        let (refusal, got, ended) = attempt(&mut s, 1, Duration::from_secs(1), false);
        assert_eq!(refusal.code, ALLOW_FAILED);
        assert_eq!(got, asked);
        assert!(ended);

        // The opening is not answered within the time: it has ended, without a second command.
        // The answer comes long before the five seconds of the other commands are over.
        let (refusal, got, ended) = attempt(&mut s, 0, 2 * UNTIL_STOP_TIME, false);
        assert_eq!(refusal.code, ALLOW_FAILED);
        assert_eq!(got, ["allow_until_stop open.example"]);
        assert!(ended);
        assert!(refusal.message.contains("ends this run"), "{refusal:?}");
    }

    /// Two busy stores must not leave a healthy filter a moment only: its late answer ends the
    /// run. Then it is not asked.
    #[test]
    fn the_filter_is_asked_only_with_enough_time() {
        let now = Instant::now();
        let time = |left| time_for_the_filter(now + left, now);
        let short = UNTIL_STOP_FILTER_TIME - Duration::from_millis(1);
        assert_eq!(time(UNTIL_STOP_FILTER_TIME), Some(UNTIL_STOP_FILTER_TIME));
        assert_eq!(time(short), None);
        assert_eq!(time_for_the_filter(now, now + UNTIL_STOP_TIME), None);
        // Both waits for a lock leave this much.
        assert!(UNTIL_STOP_TIME - 2 * UNTIL_STOP_LOCK_WAIT > UNTIL_STOP_FILTER_TIME);
    }

    /// An ordinary opening uses up the refusal from before it: `allow --until-stop` then says
    /// that the server is not among the refused ones, also when a late refusal comes in after it.
    #[test]
    fn an_ordinary_opening_uses_up_the_refusal() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let own = s.spec.run_id.clone();
        let shop = server("shop.example");
        assert_eq!(
            until_stop_after_a_block(&mut s, "shop.example").code,
            MAY_OPEN
        );
        s.journal.opened(&shop).unwrap();
        let refusal = s.allow_until_stop_refusal(&own, &shop, true);
        assert_eq!(refusal.code, NO_BLOCK_SEEN);
        s.spec.effective_rules.rules.allowed_servers.push(shop);
        assert_eq!(
            until_stop_after_a_block(&mut s, "shop.example").code,
            NO_BLOCK_SEEN
        );
    }

    /// Gives `s` a log and a file for the agent's hints, as a running yard has.
    fn keep_a_log(s: &mut Supervisor, dir: &Path) {
        s.journal.file = Some(open_run_log(&s.spec.paths, &s.spec.run_id).unwrap());
        s.journal.blocked = dir.join("blocked");
    }

    fn refused_event(source: EventSource, host: &str, port: u16, rule: &str) -> LogEvent {
        LogEvent::Connection {
            time: Timestamp::from_unix_ms(0),
            source,
            host: host.to_owned(),
            port,
            decision: crate::types::ConnectionDecision::Blocked,
            rule: rule.to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        }
    }

    /// A `--live` run whose command runs with its filter, with a log.
    fn live_supervisor<'a>(
        dir: &Path,
        after: After<'a>,
    ) -> (Supervisor<'a>, crate::terminal::LauncherChannel) {
        let (mut s, launcher) = waiting_supervisor(dir, RunMode::Unattended, after);
        s.spec.live = true;
        keep_a_log(&mut s, dir);
        (s, launcher)
    }

    fn server(host: &str) -> AllowedServer {
        AllowedServer {
            host: host.to_owned(),
            port: 443,
        }
    }

    /// The code with which `allow --until-stop` refuses `host:443` after this run's filter
    /// refused it as off the list.
    fn until_stop_after_a_block(s: &mut Supervisor, host: &str) -> Refusal {
        let event = refused_event(EventSource::Filter, host, 443, "not-on-list");
        s.journal.add(event).unwrap();
        let own = s.spec.run_id.clone();
        s.allow_until_stop_refusal(&own, &server(host), true)
    }

    fn write_private(path: &Path, text: &str) {
        let stage = path.with_extension("new");
        fs::write(&stage, text).unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(stage, path).unwrap();
    }

    /// Only a refusal by this run's filter for exactly this server lets the decision go on: no
    /// line of nono, no refusal for another reason or port, and no hint in the agent's file. The
    /// remembered servers are bounded, and a forgotten one needs another refused attempt. The
    /// same server, refused by the filter, goes through every check. The refusal names that
    /// bound and no time, because no time is checked.
    #[test]
    fn until_stop_needs_a_remembered_refusal_by_this_runs_filter() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let own = s.spec.run_id.clone();
        let shop = server("shop.example");
        let ask = |s: &mut Supervisor| s.allow_until_stop_refusal(&own, &shop, true).code;
        assert_eq!(ask(&mut s), NO_BLOCK_SEEN);
        let said = s.allow_until_stop_refusal(&own, &shop, true).message;
        let bound = format!("among the last {MAX_REFUSED_SERVERS} servers it refused");
        assert!(said.contains(&bound) && !said.contains("lately"), "{said}");

        let forged = [
            refused_event(EventSource::Nono, "shop.example", 443, "nono"),
            refused_event(EventSource::Nono, "shop.example", 443, "not-on-list"),
            refused_event(EventSource::Supervisor, "shop.example", 443, "not-on-list"),
            refused_event(EventSource::Filter, "shop.example", 443, "private-address"),
            refused_event(EventSource::Filter, "shop.example", 8443, "not-on-list"),
            refused_event(EventSource::Filter, "other.example", 443, "not-on-list"),
        ];
        for event in forged {
            s.journal.add(event).unwrap();
            assert_eq!(ask(&mut s), NO_BLOCK_SEEN);
        }
        // The agent's file and the owner's hints name it now, and that is not enough.
        assert!(!s.journal.hints.is_empty());
        let agent_file = fs::read_to_string(dir.path().join("blocked")).unwrap();
        assert!(agent_file.contains("shop.example"), "{agent_file}");
        assert_eq!(ask(&mut s), NO_BLOCK_SEEN);

        // The filter's own refusal, spelled as the filter may get it, counts.
        let upper = refused_event(EventSource::Filter, "Shop.Example.", 443, "not-on-list");
        s.journal.add(upper).unwrap();
        assert_eq!(ask(&mut s), MAY_OPEN);

        // Enough other refusals push it out, and a new refusal brings it back.
        for n in 0..MAX_REFUSED_SERVERS {
            let host = format!("s{n}.example");
            let event = refused_event(EventSource::Filter, &host, 443, "not-on-list");
            s.journal.add(event).unwrap();
        }
        assert_eq!(s.journal.refused.len(), MAX_REFUSED_SERVERS);
        assert_eq!(ask(&mut s), NO_BLOCK_SEEN);
        assert_eq!(
            until_stop_after_a_block(&mut s, "shop.example").code,
            MAY_OPEN
        );
        // A route name is never remembered and never a server of a list.
        let route = "x.sandyard.internal";
        let refusal = until_stop_after_a_block(&mut s, route);
        assert_eq!(refusal.kind, RefusalKind::InvalidRules);
        assert!(!s.journal.refused.iter().any(|s| s.host == route));
        assert_eq!(s.spec.effective_rules.rules.allowed_servers, []);
    }

    /// Each scope of the owner's exclusions keeps the server closed, also when it is on no list.
    /// A held lock, a damaged file and a stray file refuse within the bound; the same server
    /// passes once the store is in order again. On first use only the empty folders are made.
    #[test]
    fn until_stop_refuses_every_denial_and_exclusions_it_cannot_read_in_time() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let paths = s.spec.paths.clone();
        let denials = paths.yards_dir.parent().unwrap().join("denials");
        let keys = crate::keys::keys_dir_path(&paths).unwrap();
        assert!(!denials.exists() && !keys.exists());

        // First use: both folders are made, empty, and the server passes every check.
        assert_eq!(
            until_stop_after_a_block(&mut s, "open.example").code,
            MAY_OPEN
        );
        assert_eq!(fs::read_dir(&denials).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&keys).unwrap().count(), 0);

        let project = s.spec.project.worktree_root.clone();
        crate::control::run_deny_command(&paths, "g.example", true, None, None).unwrap();
        crate::control::run_deny_command(&paths, "p.example", false, Some(&project), None).unwrap();
        let yard_dir = s.active_rules_file().parent().unwrap().to_path_buf();
        let yard_denials = yard_dir.join("denials.json");
        write_private(&yard_denials, r#"{"denied_servers":["y.example:443"]}"#);
        let rules_before = s.spec.effective_rules.clone();
        for (host, code) in [
            ("g.example", DENIED_GLOBALLY),
            ("p.example", DENIED_FOR_PROJECT),
            ("y.example", DENIED_FOR_YARD),
            ("open.example", MAY_OPEN),
        ] {
            assert_eq!(until_stop_after_a_block(&mut s, host).code, code, "{host}");
        }
        assert_eq!(s.spec.effective_rules, rules_before);

        // A `deny` that holds the lock: refused within the bound, and open once it is gone.
        let lock = File::open(&denials).unwrap();
        lock.lock().unwrap();
        let began = Instant::now();
        let refusal = until_stop_after_a_block(&mut s, "open.example");
        assert_eq!(refusal.code, EXCLUSIONS_BUSY);
        assert_eq!(refusal.kind, RefusalKind::YardBusy);
        assert!(began.elapsed() >= UNTIL_STOP_LOCK_WAIT);
        assert!(
            began.elapsed() < Duration::from_millis(1500),
            "{:?}",
            began.elapsed()
        );
        // The denial that it stores counts at once.
        lock.unlock().unwrap();
        crate::control::run_deny_command(&paths, "open.example", false, Some(&project), None)
            .unwrap();
        let refusal = until_stop_after_a_block(&mut s, "open.example");
        assert_eq!(refusal.code, DENIED_FOR_PROJECT);
        assert_eq!(
            until_stop_after_a_block(&mut s, "fine.example").code,
            MAY_OPEN
        );

        // Damaged files of each scope, and a stray file, refuse; nothing is repaired.
        let project_file = denials
            .join("projects")
            .join(format!("{}.json", s.spec.project.project_id));
        for file in [denials.join("global.json"), project_file, yard_denials] {
            let good = fs::read(&file).unwrap();
            write_private(&file, "{not json");
            let refusal = until_stop_after_a_block(&mut s, "fine.example");
            assert_eq!(refusal.code, EXCLUSIONS_UNREADABLE, "{file:?}");
            assert_eq!(fs::read_to_string(&file).unwrap(), "{not json");
            write_private(&file, std::str::from_utf8(&good).unwrap());
        }
        let stray = denials.join("stray");
        write_private(&stray, "");
        let refusal = until_stop_after_a_block(&mut s, "fine.example");
        assert_eq!(refusal.code, EXCLUSIONS_UNREADABLE);
        fs::remove_file(&stray).unwrap();
        assert_eq!(
            until_stop_after_a_block(&mut s, "fine.example").code,
            MAY_OPEN
        );
    }

    /// A server that a key of this project is bound to stays closed, also when the grant came
    /// after the start, and so does one with a key of no project. A key of another project, or
    /// one that this run skips, does not count. The exclusions are asked first, and a key folder
    /// that is held or damaged refuses within the bound.
    #[test]
    fn until_stop_never_puts_a_key_in_play() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let paths = s.spec.paths.clone();
        let keys = crate::keys::keys_dir_path(&paths).unwrap();
        let scoped = keys.join("scoped");
        ensure_private_dir(&scoped).unwrap();
        let binding = |name: &str, host: &str, projects: Option<&[&str]>| {
            let mut record = serde_json::json!({
                "name":name,"host":host,"port":443,"methods":["POST"],
                "paths":["/v1/messages"],"header":"x-api-key"
            });
            let file = match projects {
                Some(ids) => {
                    record["projects"] = ids
                        .iter()
                        .map(|id| serde_json::json!({"id":id,"folder":"/project"}))
                        .collect();
                    scoped.join(format!("{name}.json"))
                }
                None => keys.join(format!("{name}.json")),
            };
            write_private(&file, &record.to_string());
        };
        let own = s.spec.project.grant_id.clone();
        let other = "0".repeat(own.len());
        binding("granted", "k.example", Some(&[&other]));
        assert_eq!(until_stop_after_a_block(&mut s, "k.example").code, MAY_OPEN);
        // Granted to this project while the yard runs.
        binding("granted", "k.example", Some(&[&other, &own]));
        let refusal = until_stop_after_a_block(&mut s, "k.example");
        assert_eq!(refusal.code, OPENS_A_KEY);
        assert!(refusal.message.contains("`granted`"), "{}", refusal.message);
        s.spec.access.skip_keys = vec!["granted".to_owned()];
        assert_eq!(until_stop_after_a_block(&mut s, "k.example").code, MAY_OPEN);
        s.spec.access.skip_keys.clear();

        binding("legacy", "u.example", None);
        let refusal = until_stop_after_a_block(&mut s, "u.example");
        assert_eq!(refusal.code, KEY_WITHOUT_PROJECT);

        // Denied and keyed: the exclusions are asked first.
        let project = s.spec.project.worktree_root.clone();
        crate::control::run_deny_command(&paths, "k.example", false, Some(&project), None).unwrap();
        let refusal = until_stop_after_a_block(&mut s, "k.example");
        assert_eq!(refusal.code, DENIED_FOR_PROJECT);

        let lock = File::open(&keys).unwrap();
        lock.lock().unwrap();
        let began = Instant::now();
        let refusal = until_stop_after_a_block(&mut s, "free.example");
        assert_eq!(refusal.code, KEYS_BUSY);
        assert!(
            began.elapsed() < Duration::from_millis(1500),
            "{:?}",
            began.elapsed()
        );
        lock.unlock().unwrap();

        write_private(&scoped.join("granted.json"), "{not json");
        let refusal = until_stop_after_a_block(&mut s, "free.example");
        assert_eq!(refusal.code, KEYS_UNREADABLE);
        fs::remove_file(scoped.join("granted.json")).unwrap();
        assert_eq!(
            until_stop_after_a_block(&mut s, "free.example").code,
            MAY_OPEN
        );
    }

    /// A server that a key route of this run serves, and the servers that pushing closes, stay
    /// closed for direct connections. Without pushing the same server passes.
    #[test]
    fn until_stop_keeps_routes_and_pushing_closed() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let (github, _) = PUSHING_CLOSED.into_iter().find(|(_, p)| *p == 443).unwrap();
        assert_eq!(until_stop_after_a_block(&mut s, github).code, MAY_OPEN);
        s.spec.access.routes.push = Some(crate::types::ToldPush {
            repository: "example/shop".to_owned(),
            app_id: 3,
            generation: None,
        });
        assert_eq!(
            until_stop_after_a_block(&mut s, github).code,
            CLOSED_FOR_PUSHING
        );
        s.spec.access.routes.keys.push(crate::types::ToldKey {
            key: "sample".to_owned(),
            host: "bound.example".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
        });
        assert_eq!(
            until_stop_after_a_block(&mut s, "bound.example").code,
            ONLY_A_ROUTE
        );
        assert_eq!(
            until_stop_after_a_block(&mut s, "free.example").code,
            MAY_OPEN
        );
    }

    /// A run with a model server closes the preset's own servers, as the launcher has told the owner.
    /// They are no pending change. The control: the same preset without a model server lists them.
    #[test]
    fn a_model_run_has_no_pending_change_for_the_servers_of_its_preset() {
        model_run_reads_its_rules(false);
    }

    #[test]
    fn a_model_run_starts_although_a_server_of_its_preset_is_denied() {
        model_run_reads_its_rules(true);
    }

    fn model_run_reads_its_rules(denied: bool) {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for model in [false, true] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
            let paths = s.spec.paths.clone();
            let project = s.spec.project.worktree_root.clone();
            s.spec.preset =
                Some(crate::presets::get_preset(crate::types::PresetKind::Claude).unwrap());
            s.spec.access.model_server = model.then(|| "local".to_owned());
            // Without a file nothing is read again.
            ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
            fs::write(&paths.config_file, "allowed_servers = [\"keep.example\"]\n").unwrap();
            fs::set_permissions(&paths.config_file, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(s.has_disk_rules());
            // What the launcher reads for this run, as in `run::launch_plan`.
            let preset = s.spec.preset.clone().filter(|_| !model);
            let (told, _) = load_rules_of_a_start(
                &paths,
                Some(&s.active_rules_file()),
                preset.as_ref(),
                &s.settings_rules(),
                &s.limit_overrides(),
                &s.spec.project,
                &s.spec.access.skip_keys,
            )
            .unwrap();
            s.spec.effective_rules = told;
            let api = validate_server_target("api.anthropic.com").unwrap();
            let listed = |s: &Supervisor| {
                let servers = &s.spec.effective_rules.rules.allowed_servers;
                servers.contains(&api)
            };
            assert_eq!(listed(&s), !model);
            if denied {
                crate::control::run_deny_command(
                    &paths,
                    "api.anthropic.com",
                    false,
                    Some(&project),
                    None,
                )
                .unwrap();
            }
            let read = s.refresh_network_rules();
            assert_eq!(read.is_err(), denied && !model, "model {model}: {read:?}");
            assert!(
                !s.pending,
                "model {model}: a change waits for the next start"
            );
            assert_eq!(listed(&s), !model);
        }
    }

    #[test]
    fn refresh_network_rules_only_narrows_and_reports_removed_servers() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for live in [false, true] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) = if live {
                live_supervisor(dir.path(), &mut after)
            } else {
                waiting_supervisor(dir.path(), RunMode::Interactive, &mut after)
            };
            let paths = s.spec.paths.clone();
            let write = |text: &str| {
                let new = paths.config_file.with_extension("new");
                fs::write(&new, text).unwrap();
                fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(&new, &paths.config_file).unwrap();
            };
            let hosts = |s: &Supervisor| -> Vec<String> {
                s.spec
                    .effective_rules
                    .rules
                    .allowed_servers
                    .iter()
                    .map(|server| server.host.clone())
                    .collect()
            };
            ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
            write("allowed_servers = [\"cut.example\", \"keep.example\"]\n");
            s.load_start_rules_from_disk().unwrap();
            assert_eq!(hosts(&s), ["cut.example", "keep.example"]);
            assert!(!s.pending);

            // Simulate a concurrent `deny` removing `cut.example` and a concurrent `allow`
            // adding `new.example` between `publish_run()` and `refresh_network_rules()`.
            write("allowed_servers = [\"keep.example\", \"new.example\"]\n");
            let refreshed = s.refresh_network_rules().unwrap();
            let named = |servers: Vec<AllowedServer>| -> Vec<String> {
                servers.into_iter().map(|server| server.host).collect()
            };
            assert_eq!(named(refreshed.taken_off), ["cut.example"]);
            let added = named(refreshed.added);
            assert_eq!(added, if live { &["new.example"][..] } else { &[] });
            assert_eq!(hosts(&s), ["keep.example"]);
            assert_eq!(s.pending, !live);
        }
    }

    /// A server that `allow` wrote while a live run started opens as after every `allow`: with its
    /// line in the log, once, and only while the lists still hold it and nothing in the run keeps
    /// it closed.
    #[test]
    fn a_live_start_opens_what_was_allowed_since_the_launcher_read_the_rules() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for meanwhile in ["nothing", "a deny", "a key"] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
            let paths = s.spec.paths.clone();
            ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
            write_private(&paths.config_file, "allowed_servers = [\"keep.example\"]\n");
            s.load_start_rules_from_disk().unwrap();
            s.list_of_launcher = s.spec.effective_rules.rules.allowed_servers.clone();
            let both = "allowed_servers = [\"keep.example\", \"new.example\"]\n";
            write_private(&paths.config_file, both);
            let new = server("new.example");
            assert_eq!(
                s.refresh_network_rules().unwrap().added,
                std::slice::from_ref(&new)
            );
            match meanwhile {
                "a deny" => {
                    crate::control::run_deny_command(&paths, "new.example", true, None, None)
                        .unwrap();
                }
                "a key" => s.spec.access.routes.keys.push(crate::types::ToldKey {
                    key: "sample".to_owned(),
                    host: "new.example".to_owned(),
                    port: 443,
                    header: "x-api-key".to_owned(),
                }),
                _ => (),
            }
            s.allow_during_start(vec![new.clone()]).unwrap();
            let news = s.news_of_the_start().concat();
            let open = meanwhile == "nothing";
            let listed = &s.spec.effective_rules.rules.allowed_servers;
            assert_eq!(listed.contains(&new), open, "{meanwhile}");
            assert!(listed.contains(&server("keep.example")), "{meanwhile}");
            assert_eq!(news.contains("is open in this run"), open, "{news}");
            // The launcher shows this list, so both say the same.
            let list = open.then(|| vec![server("keep.example"), new.clone()]);
            assert_eq!(s.changed_list(), list, "{meanwhile}");
            assert_eq!(news.contains("stays closed"), !open, "{news}");
            // The answer of an `allow` that is still on its way: open, and no second line.
            assert_eq!(s.allow_live(&new, None).is_ok(), open, "{meanwhile}");
            let log = fs::read_to_string(&s.journal.file.as_ref().unwrap().path).unwrap();
            let lines = log.matches("server_allowed").count();
            assert_eq!(lines, usize::from(open), "{meanwhile}: {log}");
        }
    }

    /// Every line would carry the whole damaged rules, and nobody reads the pipe of the command yet.
    #[test]
    fn rules_damaged_during_a_live_start_refuse_it_once() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (text, code) in [
            (
                format!("allowed_servers = [\"{}\"]\n", "x".repeat(600_000)),
                "invalid-rules",
            ),
            ("allowed_servers = []\n".to_owned(), ""),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
            let file = s.spec.paths.config_file.clone();
            ensure_private_dir(file.parent().unwrap()).unwrap();
            write_private(&file, &text);
            let added = ["a.example", "b.example", "c.example"].map(server).to_vec();
            let result = s.allow_during_start(added);
            assert_eq!(result.is_err(), !code.is_empty());
            if let Err(e) = result {
                assert_eq!(e.code, code);
                assert!(s.news_of_the_start().is_empty());
            } else {
                // The control: rules that can be read and no longer hold them.
                assert_eq!(s.news_of_the_start().len(), 3);
            }
        }
    }

    #[test]
    fn a_live_start_waits_once_for_rules_that_another_command_changes() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let paths = s.spec.paths.clone();
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        let names: Vec<String> = (0..10).map(|n| format!("s{n}.example")).collect();
        write_private(
            &paths.config_file,
            &format!("allowed_servers = {names:?}\n"),
        );
        let added: Vec<_> = names.iter().map(|name| server(name)).collect();
        let denials = paths.yards_dir.with_file_name("denials");
        ensure_private_dir(&denials).unwrap();
        let held = File::open(&denials).unwrap();
        held.lock().unwrap();
        let begin = Instant::now();
        s.allow_during_start(added).unwrap();
        let waited = begin.elapsed();
        assert!(
            waited >= ALLOW_LOCK_WAIT,
            "the lock was not held: {waited:?}"
        );
        assert!(waited < ALLOW_LOCK_WAIT * 5, "{waited:?}");
        drop(held);
        let news = s.news_of_the_start();
        assert_eq!(news.len(), 10);
        assert!(
            news.iter().all(|line| line.contains("does not open it")),
            "{news:?}"
        );
    }

    /// The lines agree with the list as it is when the command runs, and there are never many.
    #[test]
    fn the_news_of_a_live_start_is_short_and_from_its_end() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let paths = s.spec.paths.clone();
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        let names: Vec<String> = (0..START_NEWS + 11)
            .map(|n| format!("s{n}.example"))
            .collect();
        write_private(
            &paths.config_file,
            &format!("allowed_servers = {names:?}\n"),
        );
        s.list_of_launcher = vec![server("gone.example")];
        s.allow_during_start(names.iter().map(|name| server(name)).collect())
            .unwrap();
        assert!(
            s.spec
                .effective_rules
                .rules
                .allowed_servers
                .contains(&server("s0.example"))
        );
        crate::control::run_deny_command(&paths, "s0.example", true, None, None).unwrap();
        s.sync_denied_from_disk(None, true).unwrap();
        let list = s.changed_list().unwrap();
        assert_eq!(list.len(), START_NEWS + 10);
        assert!(!list.contains(&server("s0.example")) && !list.contains(&server("gone.example")));
        let news = s.news_of_the_start();
        assert_eq!(news.len(), START_NEWS + 1);
        assert!(
            news[0].starts_with("s1.example:443 was allowed"),
            "{news:?}"
        );
        assert!(!news.concat().contains("s0.example"), "{news:?}");
        let last = "10 more servers were allowed while this run started.";
        assert!(news[START_NEWS].starts_with(last), "{news:?}");
        assert!(s.news_of_the_start().is_empty());
    }

    /// A starter that dies after receiving the command's descriptors for a `RunMode::Test` run may
    /// have already started the command, so the supervisor must record [`EndReason::SupervisorError`]
    /// (`not-known`, exit 15) and never `StartRefused` (`not-started`, exit 12). When the starter
    /// explicitly proves the command never ran (`refused`), it stays `StartRefused` (`not-started`).
    #[test]
    fn a_starter_that_dies_after_the_start_of_a_test_is_not_known_never_not_started() {
        use crate::task::report::VerifiedLogFacts;
        use crate::test::report::{TestEnd, assemble_test_report};
        use std::os::unix::net::UnixStream;

        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        for (reply, expected_reason, expected_end) in [
            // Starter crashes/closes right after receiving `f`: command may have started -> not-known.
            (None, EndReason::SupervisorError, TestEnd::NotKnown),
            // Control: starter proves it refused before exec -> not-started.
            (
                Some(&b"checked\nstarted\nrefused\nno program\n"[..]),
                EndReason::StartRefused,
                TestEnd::NotStarted,
            ),
        ] {
            let dir = tempfile::tempdir_in(&target).unwrap();
            let mut after = |_| Ok(());
            let (mut s, _launcher) =
                waiting_supervisor(dir.path(), RunMode::Interactive, &mut after);
            s.spec.mode = RunMode::Test;

            let mut link = StartLink::new().unwrap();
            let peer_fd = link.take_yard_output().unwrap();
            let peer = UnixStream::from(peer_fd);
            let starter = thread::spawn(move || {
                // Receive initial ("r", [ready_in, mounts_out]) then ("f", [stdin, stdout, stderr, ...]).
                let mut buf = [0u8; 64];
                let mut fds = [0i32; 8];
                let mut recv_one = |sock: &UnixStream, out_fds: &mut [i32; 8]| -> usize {
                    let mut iov = libc::iovec {
                        iov_base: buf.as_mut_ptr().cast(),
                        iov_len: buf.len(),
                    };
                    let mut cmsg_space = [0u8; 128];
                    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                    msg.msg_iov = &raw mut iov;
                    msg.msg_iovlen = 1;
                    msg.msg_control = cmsg_space.as_mut_ptr().cast();
                    msg.msg_controllen = cmsg_space.len();
                    // SAFETY: `sock` is a valid UnixStream and `msg` points to valid buffers.
                    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, 0) };
                    assert!(n > 0, "recvmsg failed: {n}");
                    let mut count = 0;
                    // SAFETY: iterating valid cmsg headers returned by `recvmsg`.
                    unsafe {
                        let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
                        while !c.is_null() {
                            if (*c).cmsg_level == libc::SOL_SOCKET
                                && (*c).cmsg_type == libc::SCM_RIGHTS
                            {
                                let data_len = (*c).cmsg_len - libc::CMSG_LEN(0) as usize;
                                let nfds = data_len / std::mem::size_of::<i32>();
                                let ptr = libc::CMSG_DATA(c).cast::<i32>();
                                for i in 0..nfds {
                                    if count < out_fds.len() {
                                        out_fds[count] = std::ptr::read_unaligned(ptr.add(i));
                                        count += 1;
                                    }
                                }
                            }
                            c = libc::CMSG_NXTHDR(&raw const msg, c);
                        }
                    }
                    count
                };
                let n1 = recv_one(&peer, &mut fds);
                assert_eq!(n1, 2);
                // SAFETY: `fds[0]` and `fds[1]` are fresh owned FDs received via `SCM_RIGHTS`.
                let mut ready_in = unsafe { File::from_raw_fd(fds[0]) };
                let _mounts_out = unsafe { File::from_raw_fd(fds[1]) };
                let n2 = recv_one(&peer, &mut fds);
                assert_eq!(n2, 5);
                let _cmd_fds: Vec<File> = (0..n2)
                    // SAFETY: fresh owned FDs received via `SCM_RIGHTS`.
                    .map(|i| unsafe { File::from_raw_fd(fds[i]) })
                    .collect();
                if let Some(bytes) = reply {
                    let _ = ready_in.write_all(bytes);
                }
                drop(ready_in);
                drop(peer);
            });

            let devnull = || File::open("/dev/null").unwrap().into();
            let mut never_ran = false;
            let err = link
                .start_command_proven(
                    (devnull(), devnull(), devnull()),
                    Duration::from_secs(2),
                    &mut never_ran,
                )
                .unwrap_err();
            starter.join().unwrap();
            assert_eq!(never_ran, reply.is_some());
            s.record_start_command_error(never_ran);
            assert_eq!(s.start_failure, expected_reason);

            let outcome = if s.start_failure == EndReason::SupervisorError {
                Ok(RunOutcome::Finished(RunEnd {
                    reason: s.start_failure,
                    memory_cause: None,
                    memory_held: None,
                    memory_unwritten: None,
                    exit_code: None,
                    signal: None,
                    nono_audit: NonoAuditStatus::Unavailable { detail: err.code },
                    log_path: None,
                    blocked_hints: Vec::new(),
                }))
            } else {
                Ok(RunOutcome::Refused(err))
            };
            let report = assemble_test_report(
                Some(s.spec.layout.yard_id.clone()),
                Some(s.spec.run_id.clone()),
                None,
                None,
                &outcome,
                false,
                false,
                &VerifiedLogFacts::default(),
            );
            assert_eq!(report.end, expected_end);
        }
    }

    /// `allow` in a `--live` yard does not open a server that a stored key of this project, or a
    /// key of no project yet, is bound to, as `allow --until-stop` does not. When the key bindings
    /// cannot be read, the server stays closed and the answer says why. The controls: a server
    /// without a key opens, and a server that this run reaches already stays as it is.
    #[test]
    fn allow_live_does_not_open_a_server_that_a_stored_key_is_bound_to() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        let dir = tempfile::tempdir_in(&target).unwrap();
        let mut after = |_| Ok(());
        let (mut s, _launcher) = live_supervisor(dir.path(), &mut after);
        let paths = s.spec.paths.clone();
        ensure_private_dir(paths.config_file.parent().unwrap()).unwrap();
        write_private(
            &paths.config_file,
            "allowed_servers = [\"free.example\", \"keyed.example\", \"unassigned.example\", \
             \"open.example\"]\n",
        );
        s.spec
            .effective_rules
            .rules
            .allowed_servers
            .push(server("open.example"));

        let keys = crate::keys::keys_dir_path(&paths).unwrap();
        let scoped = keys.join("scoped");
        ensure_private_dir(&scoped).unwrap();
        let own = s.spec.project.grant_id.clone();
        for (name, host) in [("partner", "keyed.example"), ("opened", "open.example")] {
            let record = serde_json::json!({
                "name": name,
                "host": host,
                "port": 443,
                "methods": ["POST"],
                "paths": ["/v1/orders"],
                "header": "Authorization",
                "projects": [{"id": own, "folder": "/project"}]
            });
            write_private(&scoped.join(format!("{name}.json")), &record.to_string());
        }
        let unassigned_record = serde_json::json!({
            "name": "legacy",
            "host": "unassigned.example",
            "port": 443,
            "methods": ["POST"],
            "paths": ["/v1/orders"],
            "header": "Authorization"
        });
        write_private(&keys.join("legacy.json"), &unassigned_record.to_string());

        // The controls: a listed server without a key opens, and one that is open stays so.
        s.allow_live(&server("free.example"), None).unwrap();
        s.allow_live(&server("open.example"), None).unwrap();

        let code = |s: &mut Supervisor<'_>, host: &str| {
            let refused = s.allow_live(&server(host), None).unwrap_err();
            assert!(refused.message.contains("stays closed"), "{refused:?}");
            refused.code
        };
        assert_eq!(code(&mut s, "keyed.example"), OPENS_A_KEY);
        assert_eq!(code(&mut s, "unassigned.example"), KEY_WITHOUT_PROJECT);
        // A server that `allow --until-stop` has opened is open until the yard stops, also when a
        // key is bound to it since: `allow` says so, and does not say that it stays closed.
        s.journal.servers.push(server("keyed.example"));
        s.journal.until_stop_servers.push(server("keyed.example"));
        s.allow_live(&server("keyed.example"), None).unwrap();
        s.journal
            .servers
            .retain(|other| *other != server("keyed.example"));
        s.journal.until_stop_servers.clear();
        s.spec
            .effective_rules
            .rules
            .allowed_servers
            .retain(|other| *other != server("keyed.example"));
        // Key bindings that cannot be read keep the server closed.
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code(&mut s, "keyed.example"), KEYS_UNREADABLE);
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        for host in ["keyed.example", "unassigned.example"] {
            assert!(
                !s.spec
                    .effective_rules
                    .rules
                    .allowed_servers
                    .contains(&server(host)),
                "{host}"
            );
        }
    }
}
