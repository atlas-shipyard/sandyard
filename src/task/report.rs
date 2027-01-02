//! Structured facts-only report for `sandyard task` (F175).
//!
//! Every fact in [`TaskReport`] comes from something Sandyard observed outside the yard. Nothing
//! chosen by the yard (no commit message, path, branch, server name, or agent output) ever enters
//! this report. What was not looked at or could not be verified is `None` (`null` in JSON), never
//! `0` and never a success.

use serde::{Deserialize, Serialize};

use crate::log::RunLog;
use crate::nono::KeptNono;
use crate::offline::{self, TaskQuery};
use crate::result::{NotCommitted, blocked_connections, may_lack_connections};
use crate::siblings::{self, Facts, Looked, Mine};
use crate::types::{
    EndReason, LogEvent, MemoryCause, NonoAuditStatus, ProjectIdentity, RunId, RunOutcome,
    SandyardPaths, SandyardResult, Timestamp, YardId, YardLayout, YardLimits,
};
use crate::yards::YardLock;

/// Exit codes for `sandyard task` (and shared by `sandyard test`), one fixed code for each ending
/// word, plus a dedicated exit code when the report itself could not be delivered to standard output.
pub const EXIT_WITH_COMMITS: i32 = 0;
pub const EXIT_EXITED_ZERO: i32 = EXIT_WITH_COMMITS;
pub const EXIT_WITHOUT_COMMITS: i32 = 10;
pub const EXIT_COMMAND_FAILED: i32 = 11;
pub const EXIT_NOT_STARTED: i32 = 12;
pub const EXIT_STOPPED: i32 = 13;
pub const EXIT_LIMIT: i32 = 14;
pub const EXIT_NOT_KNOWN: i32 = 15;
pub const EXIT_REPORT_WRITE_FAILED: i32 = 16;

/// Shared run-end classification used by both `sandyard task` and `sandyard test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunEndKind {
    ExitedZero,
    CommandFailed,
    NotStarted,
    Stopped,
    Limit,
    NotKnown,
}

/// The seven words for how a task ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskEnd {
    /// The command exited with status 0 and added at least one new commit in this task.
    WithCommits,
    /// The command exited with status 0 and added no new commit in this task.
    WithoutCommits,
    /// The command exited with a non-zero status or was ended by a signal.
    CommandFailed,
    /// The command never started (a pre-start refusal or `command-not-started`).
    NotStarted,
    /// The task was stopped by the owner or by the waiting program.
    Stopped,
    /// The run ended because a resource or log limit was reached.
    Limit,
    /// The outcome or this task's work could not be verified.
    NotKnown,
}

impl TaskEnd {
    /// Fixed process exit code corresponding to each ending word.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::WithCommits => EXIT_WITH_COMMITS,
            Self::WithoutCommits => EXIT_WITHOUT_COMMITS,
            Self::CommandFailed => EXIT_COMMAND_FAILED,
            Self::NotStarted => EXIT_NOT_STARTED,
            Self::Stopped => EXIT_STOPPED,
            Self::Limit => EXIT_LIMIT,
            Self::NotKnown => EXIT_NOT_KNOWN,
        }
    }

    /// The input broke, and the command ended by itself, because it had closed its own. Nobody knows
    /// what it would have done with the rest, so this is no good end, with commits or without.
    pub(crate) fn without_whole_input(self) -> Self {
        match self {
            Self::WithCommits | Self::WithoutCommits => Self::NotKnown,
            end => end,
        }
    }
}

/// Which limit ended the run when [`TaskReport::end`] is [`TaskEnd::Limit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LimitKind {
    Time,
    Memory,
    Disk,
    Log,
}

/// The three numbers from comparing this yard against other yards of the project (F185).
/// Never carries a yard name or a file path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherYards {
    /// Other yards that share at least one changed file with this yard.
    pub yards: usize,
    /// Distinct file places shared with those yards.
    pub files: usize,
    /// Other yards whose work could not be checked completely.
    pub not_known: usize,
}

/// Facts-only report emitted on standard output as one versioned JSON line by `sandyard task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskReport {
    pub yard: Option<YardId>,
    pub run: Option<RunId>,
    pub end: TaskEnd,
    pub limit: Option<LimitKind>,
    pub memory_cause: Option<MemoryCause>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub started_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    pub duration_ms: Option<u64>,
    pub commits: Option<usize>,
    pub files_changed: Option<usize>,
    pub not_committed: Option<NotCommitted>,
    pub blocked_connections: Option<u64>,
    pub blocked_connections_more: bool,
    pub other_yards: Option<OtherYards>,
}

impl TaskReport {
    /// Report for a start refused before any run began.
    pub fn not_started(yard: Option<YardId>, run: Option<RunId>) -> Self {
        Self {
            yard,
            run,
            end: TaskEnd::NotStarted,
            limit: None,
            memory_cause: None,
            exit_code: None,
            signal: None,
            started_at: None,
            ended_at: None,
            duration_ms: None,
            commits: None,
            files_changed: None,
            not_committed: None,
            blocked_connections: None,
            blocked_connections_more: false,
            other_yards: None,
        }
    }
}

/// Facts gathered inside the offline service under the yard lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TaskWorkFacts {
    /// Whether the yard's stop history was certain and its last run matched `query.run_id`.
    pub(crate) run_matched: bool,
    pub(crate) commits: Option<usize>,
    pub(crate) files_changed: Option<usize>,
    pub(crate) not_committed: Option<NotCommitted>,
}

impl TaskWorkFacts {
    pub(crate) fn not_known() -> Self {
        Self {
            run_matched: false,
            commits: None,
            files_changed: None,
            not_committed: None,
        }
    }
}

/// Offline service entry point for [`crate::offline::Job::TaskFacts`].
///
/// Verifies under the yard lock that the yard's history is certain (`History::uncertain.is_none()`)
/// and that its last run is `query.run_id`. If another run intervened or the record could not be
/// verified, every fact about work is returned as `None` ("not known").
pub(crate) fn facts_locked(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    query: &TaskQuery,
) -> SandyardResult<TaskWorkFacts> {
    crate::service::verify_active_cgroup_limits(limits)?;
    facts_locked_in(layout, lock, limits, binary, query)
}

/// Compares the copy-identity and external-mutation fields of two [`Facts`] snapshots (used when
/// a stalled caller lost its socket before receiving `stop_facts`, while `history` already pins
/// `last_run`, `uncertain`, and the final `.lock` stamp).
fn same_copy_state(a: &Facts, b: &Facts) -> bool {
    let (Ok(va), Ok(vb)) = (serde_json::to_value(a), serde_json::to_value(b)) else {
        return false;
    };
    if va["copy_birth"].is_null() || vb["copy_birth"].is_null() {
        return false;
    }
    [
        "copy_number",
        "copy_birth",
        "base_commit",
        "landed",
        "is_landing_open",
        "admitted",
    ]
    .iter()
    .all(|k| va[k] == vb[k])
}

fn facts_match_guard(now: &Facts, start_facts: Option<&Facts>, stop_facts: Option<&Facts>) -> bool {
    if let Some(expected) = stop_facts {
        return *now == *expected;
    }
    if let Some(started) = start_facts {
        return same_copy_state(started, now);
    }
    false
}

fn facts_locked_in(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    query: &TaskQuery,
) -> SandyardResult<TaskWorkFacts> {
    let anchor = crate::folders::anchor(&layout.yard_dir)?;
    let history = crate::yards::history(&anchor)?;
    if history.uncertain.is_some() || history.last_run() != Some(&query.run_id) {
        return Ok(TaskWorkFacts::not_known());
    }
    let copy_name = layout
        .copy_dir
        .file_name()
        .ok_or_else(|| crate::folders::refuse("The copy has no name."))?;
    let copy_fd = crate::folders::child(&anchor, std::path::Path::new(copy_name))
        .map_err(crate::folders::error)?;
    if crate::yards::btime(&copy_fd).is_none() {
        return Ok(TaskWorkFacts::not_known());
    }
    let before = Facts::of(layout)?;
    if !facts_match_guard(
        &before,
        query.start_facts.as_ref(),
        query.stop_facts.as_ref(),
    ) {
        return Ok(TaskWorkFacts::not_known());
    }
    let facts = crate::handover::lend_for_task(
        layout,
        lock,
        limits,
        binary,
        query.start_tips.as_ref(),
        |checked, counts| {
            let not_committed =
                if !checked.knows_admitted || checked.handover.left.unknown.is_some() {
                    None
                } else {
                    Some(NotCommitted {
                        files: checked.handover.uncommitted_count,
                        files_more: checked.handover.more_uncommitted,
                        hidden: checked.handover.left.hidden,
                        nested: checked.handover.left.nested,
                        unfinished: checked.handover.left.unfinished
                            || crate::work::has_more_to_do(&layout.copy_dir).unwrap_or(true),
                        ignored: checked.handover.left.ignored,
                    })
                };
            Ok(TaskWorkFacts {
                run_matched: true,
                commits: counts.commits,
                files_changed: counts.files_changed,
                not_committed,
            })
        },
    )?;
    if Facts::of(layout)? != before {
        return Ok(TaskWorkFacts::not_known());
    }
    Ok(facts)
}

/// Verified facts extracted from this run's own JSONL log.
#[derive(Debug, Clone, Default)]
pub(crate) struct VerifiedLogFacts {
    pub(crate) started_at: Option<Timestamp>,
    pub(crate) ended_at: Option<Timestamp>,
    pub(crate) end_reason: Option<EndReason>,
    pub(crate) memory_cause: Option<MemoryCause>,
    pub(crate) exit_code: Option<i32>,
    pub(crate) start_refused_code: Option<String>,
    pub(crate) blocked_connections: Option<u64>,
    pub(crate) blocked_connections_more: bool,
}

impl VerifiedLogFacts {
    fn unread() -> Self {
        Self {
            blocked_connections_more: true,
            ..Self::default()
        }
    }

    pub(crate) fn from_log(run: &RunId, yard: &YardId, log: &RunLog) -> Self {
        let Some(LogEvent::Start {
            time,
            run_id,
            yard: log_yard,
            ..
        }) = log.events.first()
        else {
            return Self::unread();
        };
        if run_id != run || log_yard != yard {
            return Self::unread();
        }
        let mut facts = Self {
            started_at: Some(*time),
            ended_at: None,
            end_reason: None,
            memory_cause: None,
            exit_code: None,
            start_refused_code: None,
            blocked_connections: Some(blocked_connections(&log.events)),
            blocked_connections_more: may_lack_connections(log),
        };
        for event in &log.events {
            if let LogEvent::End {
                time,
                reason,
                memory_cause,
                memory_unwritten: _,
                exit_code,
                nono_audit,
            } = event
            {
                facts.ended_at = Some(*time);
                facts.end_reason = Some(*reason);
                facts.memory_cause = (*reason == EndReason::MemoryLimitExceeded)
                    .then_some(*memory_cause)
                    .flatten();
                facts.exit_code = *exit_code;
                facts.start_refused_code = if *reason == EndReason::StartRefused {
                    match nono_audit {
                        NonoAuditStatus::Unavailable { detail } => Some(detail.clone()),
                        _ => None,
                    }
                } else {
                    None
                };
            }
        }
        facts
    }
}

/// Shared exhaustive classification of [`EndReason`] into [`RunEndKind`], [`LimitKind`], and
/// [`MemoryCause`]. Intentionally has no wildcard arm so any new [`EndReason`] must be placed
/// explicitly.
pub(crate) fn classify_run_end_reason(
    reason: EndReason,
    exit_code: Option<i32>,
    signal: Option<i32>,
    ambiguous_failure: bool,
    memory_cause: Option<MemoryCause>,
    start_refused_code: Option<&str>,
) -> (RunEndKind, Option<LimitKind>, Option<MemoryCause>) {
    match reason {
        EndReason::CommandExited => match (exit_code, signal, ambiguous_failure) {
            // A signal always takes precedence, even over a contradictory 0 exit code.
            (_, Some(_), _) => (RunEndKind::CommandFailed, None, None),
            // A public log code above 128 without a matching private stop proves failure
            // (non-zero exit or signal) without proving which one.
            (_, None, true) => (RunEndKind::CommandFailed, None, None),
            (Some(0), None, false) => (RunEndKind::ExitedZero, None, None),
            (Some(_), None, false) => (RunEndKind::CommandFailed, None, None),
            (None, None, false) => (RunEndKind::NotKnown, None, None),
        },
        EndReason::StoppedByOwner | EndReason::TerminalClosed => (RunEndKind::Stopped, None, None),
        EndReason::TimeLimitExceeded => (RunEndKind::Limit, Some(LimitKind::Time), None),
        EndReason::MemoryLimitExceeded => (
            RunEndKind::Limit,
            Some(LimitKind::Memory),
            Some(memory_cause.unwrap_or(MemoryCause::Unknown)),
        ),
        EndReason::DiskReserveLow => (RunEndKind::Limit, Some(LimitKind::Disk), None),
        EndReason::LogLimitExceeded => (RunEndKind::Limit, Some(LimitKind::Log), None),
        EndReason::CommandNotStarted => (RunEndKind::NotStarted, None, None),
        EndReason::StartRefused => classify_start_refusal_kind(start_refused_code),
        EndReason::DiskReserveUnknown
        | EndReason::FilterDied
        | EndReason::WallDied
        | EndReason::NonoDied
        | EndReason::SupervisorError
        | EndReason::NonoRecordBroken => (RunEndKind::NotKnown, None, None),
    }
}

/// Shared mapping of a pre-command refusal code (from `RunOutcome::Refused` or a `StartRefused` log
/// record) into [`RunEndKind`]. A stop or limit during start is reported as `stopped` or `limit`,
/// not `not-started`.
pub(crate) fn classify_start_refusal_kind(
    code: Option<&str>,
) -> (RunEndKind, Option<LimitKind>, Option<MemoryCause>) {
    match code {
        Some("stopped") | Some("terminal-closed") => (RunEndKind::Stopped, None, None),
        Some("time-limit") => (RunEndKind::Limit, Some(LimitKind::Time), None),
        Some("memory-limit-exceeded") => (
            RunEndKind::Limit,
            Some(LimitKind::Memory),
            Some(MemoryCause::Unknown),
        ),
        Some("disk-reserve-low") => (RunEndKind::Limit, Some(LimitKind::Disk), None),
        _ => (RunEndKind::NotStarted, None, None),
    }
}

/// Builds the final [`TaskReport`] after `wait_for_run` returns.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_report(
    paths: &SandyardPaths,
    project: Option<&ProjectIdentity>,
    yard: Option<YardId>,
    run: Option<RunId>,
    start_tips: Option<crate::offline::TaskStartTips>,
    start_facts: Option<Facts>,
    stop_facts: Option<Facts>,
    outcome: &SandyardResult<RunOutcome>,
    outcome_from_log: bool,
    was_asked: bool,
    asked_by_the_end: u64,
) -> TaskReport {
    let log_facts = match (&run, &yard) {
        (Some(run_id), Some(yard_id)) => read_verified_log(paths, run_id, yard_id),
        _ => VerifiedLogFacts::default(),
    };
    let should_inspect_work = match outcome {
        Ok(RunOutcome::Refused(_)) => false,
        Ok(RunOutcome::Finished(end))
            if matches!(
                end.reason,
                EndReason::StartRefused | EndReason::CommandNotStarted
            ) =>
        {
            false
        }
        Err(_) if run.is_none() => false,
        _ => true,
    };
    let work = if should_inspect_work
        && let (Some(run_id), Some(yard_id), Some(project)) = (&run, &yard, project)
    {
        let query = TaskQuery {
            run_id: run_id.clone(),
            start_tips: start_tips.clone(),
            start_facts: start_facts.clone(),
            stop_facts: stop_facts.clone(),
        };
        offline::task_facts(
            paths,
            yard_id,
            &project.worktree_root,
            query,
            asked_by_the_end,
        )
        .unwrap_or_else(|_| TaskWorkFacts::not_known())
    } else {
        TaskWorkFacts::not_known()
    };
    let other_yards = if work.run_matched
        && let (Some(run_id), Some(yard_id), Some(project)) = (&run, &yard, project)
    {
        compare_other_yards(
            paths,
            project,
            yard_id,
            run_id,
            start_facts.as_ref(),
            stop_facts.as_ref(),
        )
    } else {
        None
    };
    let stop_signal = match (project, &yard, &run) {
        (Some(project), Some(yard_id), Some(run_id)) => {
            read_verified_stop_signal(paths, project, yard_id, run_id)
        }
        _ => StopSignal::Unavailable,
    };
    assemble_report(
        yard,
        run,
        start_tips.as_ref().map(|t| t.head.as_str()),
        outcome,
        outcome_from_log,
        was_asked,
        &log_facts,
        stop_signal,
        work,
        other_yards,
    )
}

/// Private terminating-signal evidence from the yard's stop record for this exact run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopSignal {
    /// The yard's verified stop record matches this exact run (`Some(sig)` for a signal death,
    /// `None` for a normal exit).
    Verified(Option<i32>),
    /// No verified stop record for this exact run is available (no stop saved, uncertain yard
    /// history, unreadable record, or a later run has replaced the stop).
    Unavailable,
}

fn read_verified_stop_signal(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    run_id: &RunId,
) -> StopSignal {
    let Ok((_layout, anchor)) = crate::yards::find_open_yard(paths, project, None, Some(yard))
    else {
        return StopSignal::Unavailable;
    };
    let Ok(history) = crate::yards::history(&anchor) else {
        return StopSignal::Unavailable;
    };
    if history.uncertain.is_some() {
        return StopSignal::Unavailable;
    }
    let Some(stop) = history.record.as_ref().and_then(|r| r.stopped.as_ref()) else {
        return StopSignal::Unavailable;
    };
    if stop.run != *run_id {
        return StopSignal::Unavailable;
    }
    match crate::yards::read_task_stop(&anchor, run_id) {
        Some(signal) => StopSignal::Verified(signal),
        None => StopSignal::Unavailable,
    }
}

/// Resolves `(exit_code, signal, ambiguous_failure)` when command status is taken from the public
/// log after a lost live reply. A public log code above 128 cannot distinguish a normal exit from
/// a signal (`128 + sig`) unless the yard's verified stop record for this exact run is present;
/// without that stop, both `exit_code` and `signal` stay `None` while `ambiguous_failure` keeps
/// the known failure reason.
pub(crate) fn resolve_log_command_status(
    log_code: Option<i32>,
    stop_signal: StopSignal,
) -> (Option<i32>, Option<i32>, bool) {
    match stop_signal {
        StopSignal::Verified(Some(sig)) => (None, Some(sig), false),
        StopSignal::Verified(None) => (log_code, None, false),
        StopSignal::Unavailable => match log_code {
            Some(c) if c > 128 => (None, None, true),
            other => (other, None, false),
        },
    }
}

/// Compares this yard's files against other yards of the same project using [`siblings::compare`],
/// outside the offline service and outside every yard, returning only the three counts of F185
/// (`yards`, `files`, `not_known`) and never any yard or file name.
///
/// Returns `None` ("not known") whenever this yard's history is uncertain, another run intervened,
/// the copy was swapped or changed since the stop, its note is missing/stale/unreadable, the yards
/// directory cannot be read, or this yard changed during the comparison.
pub(crate) fn compare_other_yards(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    run_id: &RunId,
    start_facts: Option<&Facts>,
    stop_facts: Option<&Facts>,
) -> Option<OtherYards> {
    let (layout, anchor) = crate::yards::find_open_yard(paths, project, None, Some(yard)).ok()?;
    let before_history = crate::yards::history(&anchor).ok()?;
    if before_history.uncertain.is_some() || before_history.last_run() != Some(run_id) {
        return None;
    }
    let meta = crate::yards::read_copy_metadata(&layout.copy_meta_file).ok()?;
    let before_facts = Facts::of(&layout).ok()?;
    if !facts_match_guard(&before_facts, start_facts, stop_facts) {
        return None;
    }
    let note = siblings::read_note(&layout).ok()?;
    let files = note.looked(&before_facts);
    if !matches!(files, Looked::Known(_)) {
        return None;
    }
    let comparison = siblings::compare(
        paths,
        &Mine {
            layout: &layout,
            lock: None,
            place: &meta.place,
            branch: &meta.branch,
            from: &meta.base_commit,
            files: &files,
        },
    );
    let after_history = crate::yards::history(&anchor).ok()?;
    if after_history.uncertain.is_some() || after_history.last_run() != Some(run_id) {
        return None;
    }
    crate::yards::check_same_yard(paths, yard, &anchor).ok()?;
    let after_facts = Facts::of(&layout).ok()?;
    if after_facts != before_facts {
        return None;
    }
    let numbers = crate::result::other_yard_numbers(&comparison).ok()?;
    Some(OtherYards {
        yards: numbers.yards,
        files: numbers.files,
        not_known: numbers.not_known,
    })
}

pub(crate) fn read_verified_log(
    paths: &SandyardPaths,
    run: &RunId,
    yard: &YardId,
) -> VerifiedLogFacts {
    read_verified_log_with_events(paths, run, yard).0
}

pub(crate) fn read_verified_log_with_events(
    paths: &SandyardPaths,
    run: &RunId,
    yard: &YardId,
) -> (VerifiedLogFacts, Vec<LogEvent>) {
    let path = paths.run_log_path(run);
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (VerifiedLogFacts::default(), Vec::new());
        }
        Err(_) => return (VerifiedLogFacts::unread(), Vec::new()),
        Ok(_) => {}
    }
    match crate::log::read_run_log(&path) {
        Ok(log) => {
            let facts = VerifiedLogFacts::from_log(run, yard, &log);
            let events = if facts.started_at.is_some() {
                log.events
            } else {
                Vec::new()
            };
            (facts, events)
        }
        Err(_) => (VerifiedLogFacts::unread(), Vec::new()),
    }
}

/// Shared extraction of run-end classification, limit, memory cause, exit code, and signal from a
/// live or log-recovered [`RunOutcome`]. Used by both `sandyard task` and `sandyard test`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_run_end(
    outcome: &SandyardResult<RunOutcome>,
    outcome_from_log: bool,
    was_asked: bool,
    has_run: bool,
    has_start_marker: bool,
    log: &VerifiedLogFacts,
    stop_signal: StopSignal,
) -> (
    RunEndKind,
    Option<LimitKind>,
    Option<MemoryCause>,
    Option<i32>,
    Option<i32>,
) {
    // The last log or audit checks can change the reason after a command exited.
    // A failed start, on the other hand, can carry the starter's own code.
    let can_have_command_status = |reason| {
        matches!(
            reason,
            EndReason::CommandExited
                | EndReason::LogLimitExceeded
                | EndReason::SupervisorError
                | EndReason::NonoRecordBroken
        )
    };
    match outcome {
        Ok(RunOutcome::Finished(finished)) => {
            let (code, sig, ambiguous_failure) = if let Some(sig) = finished.signal {
                (None, Some(sig), false)
            } else if can_have_command_status(finished.reason) {
                if outcome_from_log || finished.exit_code.is_none() {
                    resolve_log_command_status(finished.exit_code.or(log.exit_code), stop_signal)
                } else {
                    (finished.exit_code, None, false)
                }
            } else {
                (None, None, false)
            };
            let cause = finished.memory_cause.or(log.memory_cause);
            let start_code = log.start_refused_code.as_deref().or_else(|| {
                if finished.reason == EndReason::StartRefused {
                    match &finished.nono_audit {
                        NonoAuditStatus::Unavailable { detail } => Some(detail.as_str()),
                        _ => None,
                    }
                } else {
                    None
                }
            });
            let (kind, limit, cause) = classify_run_end_reason(
                finished.reason,
                code,
                sig,
                ambiguous_failure,
                cause,
                start_code,
            );
            (kind, limit, cause, code, sig)
        }
        Ok(RunOutcome::Refused(refusal)) => {
            let (kind, limit, cause) = classify_start_refusal_kind(Some(&refusal.code));
            (kind, limit, cause, None, None)
        }
        Err(_) => {
            if !has_run {
                let kind = if was_asked {
                    RunEndKind::Stopped
                } else {
                    RunEndKind::NotStarted
                };
                (kind, None, None, None, None)
            } else if let Some(reason) = log.end_reason {
                let (code, sig, ambiguous_failure) = if can_have_command_status(reason) {
                    resolve_log_command_status(log.exit_code, stop_signal)
                } else {
                    (None, None, false)
                };
                let (kind, limit, cause) = classify_run_end_reason(
                    reason,
                    code,
                    sig,
                    ambiguous_failure,
                    log.memory_cause,
                    log.start_refused_code.as_deref(),
                );
                (kind, limit, cause, code, sig)
            } else if was_asked && log.started_at.is_none() && !has_start_marker {
                (RunEndKind::Stopped, None, None, None, None)
            } else {
                (RunEndKind::NotKnown, None, None, None, None)
            }
        }
    }
}

/// Whether a started run's log is missing (`blocked_connections` is `None`), so
/// `blocked_connections_more` must be `true`. Returns `false` when the run never started
/// (no run ID, pre-start refusal, `not-started`, or stopped before starting) or when the log
/// was read (including a complete log with 0 blocked connections).
pub(crate) fn missing_log_after_start(
    has_run: bool,
    has_start_marker: bool,
    outcome: &SandyardResult<RunOutcome>,
    was_asked: bool,
    kind: RunEndKind,
    log: &VerifiedLogFacts,
) -> bool {
    if !has_run || log.blocked_connections.is_some() || kind == RunEndKind::NotStarted {
        return false;
    }
    match outcome {
        Ok(RunOutcome::Refused(_)) => false,
        Ok(RunOutcome::Finished(end))
            if matches!(
                end.reason,
                EndReason::StartRefused | EndReason::CommandNotStarted
            ) =>
        {
            false
        }
        Err(_) if was_asked && log.started_at.is_none() && !has_start_marker => false,
        _ => true,
    }
}

/// Pure assembly function so every combination of outcome, log, work facts, and comparison numbers
/// can be verified directly in unit tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_report(
    yard: Option<YardId>,
    run: Option<RunId>,
    start_commit: Option<&str>,
    outcome: &SandyardResult<RunOutcome>,
    outcome_from_log: bool,
    was_asked: bool,
    log: &VerifiedLogFacts,
    stop_signal: StopSignal,
    work: TaskWorkFacts,
    other_yards: Option<OtherYards>,
) -> TaskReport {
    let (commits, files_changed, not_committed, other_yards) = if work.run_matched {
        (
            work.commits,
            work.files_changed,
            work.not_committed,
            other_yards,
        )
    } else {
        (None, None, None, None)
    };

    let (kind, limit, memory_cause, exit_code, signal) = extract_run_end(
        outcome,
        outcome_from_log,
        was_asked,
        run.is_some(),
        start_commit.is_some(),
        log,
        stop_signal,
    );
    let end = match kind {
        RunEndKind::ExitedZero => match (commits, files_changed) {
            (Some(1..), Some(_)) => TaskEnd::WithCommits,
            (Some(0), Some(0)) => TaskEnd::WithoutCommits,
            _ => TaskEnd::NotKnown,
        },
        RunEndKind::CommandFailed => TaskEnd::CommandFailed,
        RunEndKind::NotStarted => TaskEnd::NotStarted,
        RunEndKind::Stopped => TaskEnd::Stopped,
        RunEndKind::Limit => TaskEnd::Limit,
        RunEndKind::NotKnown => TaskEnd::NotKnown,
    };

    let duration_ms = match (log.started_at, log.ended_at) {
        (Some(start), Some(stop)) => stop.unix_ms().checked_sub(start.unix_ms()),
        _ => None,
    };
    let blocked_connections_more = log.blocked_connections_more
        || missing_log_after_start(
            run.is_some(),
            start_commit.is_some(),
            outcome,
            was_asked,
            kind,
            log,
        );

    TaskReport {
        yard,
        run,
        end,
        limit,
        memory_cause,
        exit_code,
        signal,
        started_at: log.started_at,
        ended_at: log.ended_at,
        duration_ms,
        commits,
        files_changed,
        not_committed,
        blocked_connections: log.blocked_connections,
        blocked_connections_more,
        other_yards,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Refusal, RefusalKind, RunEnd};

    fn run_end(reason: EndReason, exit_code: Option<i32>, signal: Option<i32>) -> RunOutcome {
        RunOutcome::Finished(RunEnd {
            reason,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code,
            signal,
            nono_audit: NonoAuditStatus::Intact,
            log_path: None,
            blocked_hints: vec![],
        })
    }

    #[test]
    fn no_end_with_a_broken_input_is_a_good_one() {
        for end in [
            TaskEnd::WithCommits,
            TaskEnd::WithoutCommits,
            TaskEnd::NotKnown,
        ] {
            assert_eq!(end.without_whole_input(), TaskEnd::NotKnown);
        }
        for end in [
            TaskEnd::CommandFailed,
            TaskEnd::NotStarted,
            TaskEnd::Stopped,
            TaskEnd::Limit,
        ] {
            assert_eq!(end.without_whole_input(), end);
        }
    }

    fn work_with(commits: Option<usize>, files: Option<usize>) -> TaskWorkFacts {
        TaskWorkFacts {
            run_matched: true,
            commits,
            files_changed: files,
            not_committed: Some(NotCommitted {
                files: 0,
                files_more: false,
                hidden: 0,
                nested: 0,
                unfinished: false,
                ignored: 0,
            }),
        }
    }

    #[test]
    fn seven_end_words_and_distinct_exit_codes() {
        let all = [
            TaskEnd::WithCommits,
            TaskEnd::WithoutCommits,
            TaskEnd::CommandFailed,
            TaskEnd::NotStarted,
            TaskEnd::Stopped,
            TaskEnd::Limit,
            TaskEnd::NotKnown,
        ];
        let mut codes = std::collections::BTreeSet::new();
        for end in all {
            assert!(codes.insert(end.exit_code()), "duplicate code for {end:?}");
        }
        assert_eq!(TaskEnd::WithCommits.exit_code(), 0);
        for end in &all[1..] {
            assert_ne!(end.exit_code(), 0);
        }
    }

    #[test]
    fn commits_with_bad_exit_code_are_command_failed_not_with_commits() {
        let outcome = Ok(run_end(EndReason::CommandExited, Some(1), None));
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some("1111111111111111111111111111111111111111"),
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(Some(2), Some(3)),
            None,
        );
        assert_eq!(report.end, TaskEnd::CommandFailed);
        assert_eq!(report.exit_code, Some(1));
        assert_eq!(report.commits, Some(2));
        assert_eq!(report.files_changed, Some(3));
    }

    #[test]
    fn exit_zero_with_unknown_commits_is_not_known_never_success() {
        let outcome = Ok(run_end(EndReason::CommandExited, Some(0), None));
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            None,
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(None, None),
            None,
        );
        assert_eq!(report.end, TaskEnd::NotKnown);
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(report.commits, None);
    }

    #[test]
    fn memory_limit_without_known_cause_reports_unknown_cause() {
        let outcome = Ok(run_end(EndReason::MemoryLimitExceeded, None, None));
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some("1111111111111111111111111111111111111111"),
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(Some(0), Some(0)),
            None,
        );
        assert_eq!(report.end, TaskEnd::Limit);
        assert_eq!(report.limit, Some(LimitKind::Memory));
        assert_eq!(report.memory_cause, Some(MemoryCause::Unknown));
    }

    #[test]
    fn error_after_signal_respects_real_end_reason_in_log() {
        let outcome: SandyardResult<RunOutcome> =
            Err(Refusal::new(RefusalKind::InternalError, "lost channel"));
        let log = VerifiedLogFacts {
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(5_000)),
            end_reason: Some(EndReason::MemoryLimitExceeded),
            memory_cause: Some(MemoryCause::OwnLimit),
            exit_code: None,
            start_refused_code: None,
            blocked_connections: Some(0),
            blocked_connections_more: false,
        };
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some("1111111111111111111111111111111111111111"),
            &outcome,
            false,
            true,
            &log,
            StopSignal::Unavailable,
            work_with(Some(0), Some(0)),
            None,
        );
        assert_eq!(report.end, TaskEnd::Limit);
        assert_eq!(report.limit, Some(LimitKind::Memory));
        assert_eq!(report.memory_cause, Some(MemoryCause::OwnLimit));
        assert_eq!(report.duration_ms, Some(4_000));
    }

    #[test]
    fn an_error_before_systemd_was_asked_is_a_definite_answer() {
        let outcome = Err(Refusal::new(RefusalKind::SharedLimitExceeded, "no room"));
        for (run, was_asked, end) in [
            (None, false, TaskEnd::NotStarted),
            (None, true, TaskEnd::Stopped),
            // Systemd was asked, so the command may have run.
            (Some(RunId::new("run-1").unwrap()), false, TaskEnd::NotKnown),
        ] {
            let report = assemble_report(
                Some(YardId::new("yard-1").unwrap()),
                run,
                None,
                &outcome,
                false,
                was_asked,
                &VerifiedLogFacts::default(),
                StopSignal::Unavailable,
                TaskWorkFacts::not_known(),
                None,
            );
            assert_eq!(report.end, end);
        }
    }

    #[test]
    fn start_refused_by_stop_is_stopped() {
        let outcome = Ok(RunOutcome::Refused(Refusal::with_code(
            RefusalKind::InternalError,
            "stopped",
            "The run was stopped before the command started.",
        )));
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            None,
            &outcome,
            false,
            true,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            TaskWorkFacts::not_known(),
            None,
        );
        assert_eq!(report.end, TaskEnd::Stopped);
        assert_eq!(report.end.exit_code(), EXIT_STOPPED);
    }

    #[test]
    fn mismatched_run_clears_all_work_and_comparison_facts() {
        let outcome = Ok(run_end(EndReason::CommandExited, Some(0), None));
        let report = assemble_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(RunId::new("run-1").unwrap()),
            Some("1111111111111111111111111111111111111111"),
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            TaskWorkFacts::not_known(),
            Some(OtherYards {
                yards: 1,
                files: 2,
                not_known: 0,
            }),
        );
        assert_eq!(report.end, TaskEnd::NotKnown);
        assert_eq!(report.commits, None);
        assert_eq!(report.files_changed, None);
        assert_eq!(report.not_committed, None);
        assert_eq!(report.other_yards, None);
    }

    #[test]
    fn task_report_matches_committed_schema_and_golden_file() {
        let schema_raw = include_str!("../../docs/schema/task.json");
        let schema_json: serde_json::Value = serde_json::from_str(schema_raw).unwrap();
        let validator = jsonschema::validator_for(&schema_json).unwrap();
        let golden = include_str!("../../docs/schema/task.golden.json");
        let report = TaskReport {
            yard: Some(YardId::new("yard-1").unwrap()),
            run: Some(RunId::new("run-1").unwrap()),
            end: TaskEnd::WithCommits,
            limit: None,
            memory_cause: None,
            exit_code: Some(0),
            signal: None,
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(9_000)),
            duration_ms: Some(8_000),
            commits: Some(1),
            files_changed: Some(2),
            not_committed: Some(NotCommitted {
                files: 1,
                files_more: false,
                hidden: 0,
                nested: 0,
                unfinished: false,
                ignored: 3,
            }),
            blocked_connections: Some(2),
            blocked_connections_more: false,
            other_yards: Some(OtherYards {
                yards: 1,
                files: 1,
                not_known: 0,
            }),
        };
        let line = crate::json::to_line(&report).unwrap();
        assert_eq!(line, golden);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(validator.is_valid(&value), "{value}");

        // Removing, renaming, or retyping any top-level field must fail the schema.
        let obj = value.as_object().unwrap();
        for key in obj.keys() {
            let mut removed = value.clone();
            let old = removed.as_object_mut().unwrap().remove(key).unwrap();
            assert!(!validator.is_valid(&removed), "removed {key}");
            removed
                .as_object_mut()
                .unwrap()
                .insert("renamed".into(), old);
            assert!(!validator.is_valid(&removed), "renamed {key}");
            let mut retyped = value.clone();
            retyped
                .as_object_mut()
                .unwrap()
                .insert(key.clone(), serde_json::json!(1.5));
            assert!(!validator.is_valid(&retyped), "retyped {key}");
        }
    }

    #[test]
    fn signal_clears_exit_code_beats_zero_and_log_limit_keeps_command_status() {
        let yard = Some(YardId::new("yard-1").unwrap());
        let run = Some(RunId::new("run-1").unwrap());
        let start = Some("1111111111111111111111111111111111111111");

        // 1. Signal 9 with contradictory exit_code 0 -> signal takes precedence, exit_code is None.
        let contradicted = Ok(run_end(EndReason::CommandExited, Some(0), Some(9)));
        let report = assemble_report(
            yard.clone(),
            run.clone(),
            start,
            &contradicted,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(Some(1), Some(1)),
            None,
        );
        assert_eq!(report.end, TaskEnd::CommandFailed);
        assert_eq!(report.end.exit_code(), 11);
        assert_eq!(report.exit_code, None);
        assert_eq!(report.signal, Some(9));

        // 2. Command exited 7 and final log collection hit LogLimitExceeded -> end=limit(log), exit_code=7.
        let log_after_exit = Ok(run_end(EndReason::LogLimitExceeded, Some(7), None));
        let report = assemble_report(
            yard.clone(),
            run.clone(),
            start,
            &log_after_exit,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(Some(0), Some(0)),
            None,
        );
        assert_eq!(report.end, TaskEnd::Limit);
        assert_eq!(report.limit, Some(LimitKind::Log));
        assert_eq!(report.end.exit_code(), 14);
        assert_eq!(report.exit_code, Some(7));
        assert_eq!(report.signal, None);

        // 3. Command exited 0 with commits=2 but files_changed=None (e.g. multiple boundary
        //    commits) -> end=not-known (15).
        let multi_boundary = Ok(run_end(EndReason::CommandExited, Some(0), None));
        let report = assemble_report(
            yard.clone(),
            run.clone(),
            start,
            &multi_boundary,
            false,
            false,
            &VerifiedLogFacts::default(),
            StopSignal::Unavailable,
            work_with(Some(2), None),
            None,
        );
        assert_eq!(report.end, TaskEnd::NotKnown);
        assert_eq!(report.end.exit_code(), 15);
        assert_eq!(report.commits, Some(2));
        assert_eq!(report.files_changed, None);

        // 4. Lost outcome falls back to the log + private yard stop signal:
        //    - matching stop with signal 9 -> exit_code=None, signal=Some(9)
        //    - matching stop with None (true exit 137) -> exit_code=Some(137), signal=None
        //    - missing/replaced stop with code > 128 -> exit_code=None, signal=None, reason kept
        //    - missing/replaced stop with code <= 128 -> unambiguous normal exit code kept
        let lost: SandyardResult<RunOutcome> =
            Err(Refusal::new(RefusalKind::InternalError, "lost channel"));
        // A failure in the last checks changes the reason, even after a known exit.
        for reason in [EndReason::SupervisorError, EndReason::NonoRecordBroken] {
            for code in [7, 137] {
                let direct = Ok(run_end(reason, Some(code), None));
                let log = VerifiedLogFacts {
                    end_reason: Some(reason),
                    exit_code: Some(code),
                    ..VerifiedLogFacts::default()
                };
                for (outcome, from_log, known) in [
                    (&direct, false, true),
                    (&direct, true, code == 7),
                    (&lost, false, code == 7),
                ] {
                    let report = assemble_report(
                        yard.clone(),
                        run.clone(),
                        start,
                        outcome,
                        from_log,
                        false,
                        &log,
                        StopSignal::Unavailable,
                        work_with(Some(0), Some(0)),
                        None,
                    );
                    assert_eq!(report.end, TaskEnd::NotKnown);
                    assert_eq!(report.exit_code, known.then_some(code));
                    assert_eq!(report.signal, None);
                }
            }
        }
        let sig_log = VerifiedLogFacts {
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(2_000)),
            end_reason: Some(EndReason::CommandExited),
            memory_cause: None,
            exit_code: Some(137),
            start_refused_code: None,
            blocked_connections: Some(0),
            blocked_connections_more: false,
        };
        let from_log_137 = Ok(run_end(EndReason::CommandExited, Some(137), None));
        for (outcome, outcome_from_log) in [(&lost, false), (&from_log_137, true)] {
            let report = assemble_report(
                yard.clone(),
                run.clone(),
                start,
                outcome,
                outcome_from_log,
                false,
                &sig_log,
                StopSignal::Verified(Some(9)),
                work_with(Some(0), Some(0)),
                None,
            );
            assert_eq!(report.end, TaskEnd::CommandFailed);
            assert_eq!(report.end.exit_code(), 11);
            assert_eq!(report.exit_code, None);
            assert_eq!(report.signal, Some(9));

            let report = assemble_report(
                yard.clone(),
                run.clone(),
                start,
                outcome,
                outcome_from_log,
                false,
                &sig_log,
                StopSignal::Verified(None),
                work_with(Some(0), Some(0)),
                None,
            );
            assert_eq!(report.end, TaskEnd::CommandFailed);
            assert_eq!(report.end.exit_code(), 11);
            assert_eq!(report.exit_code, Some(137));
            assert_eq!(report.signal, None);

            let report = assemble_report(
                yard.clone(),
                run.clone(),
                start,
                outcome,
                outcome_from_log,
                false,
                &sig_log,
                StopSignal::Unavailable,
                work_with(Some(0), Some(0)),
                None,
            );
            assert_eq!(report.end, TaskEnd::CommandFailed);
            assert_eq!(report.end.exit_code(), 11);
            assert_eq!(report.exit_code, None);
            assert_eq!(report.signal, None);
        }

        // Same for LogLimitExceeded recovered from log: matching stop keeps signal/exit,
        // unavailable stop clears >128 while keeping end=limit(log).
        let log_limit_sig = VerifiedLogFacts {
            end_reason: Some(EndReason::LogLimitExceeded),
            ..sig_log.clone()
        };
        let from_log_limit_137 = Ok(run_end(EndReason::LogLimitExceeded, Some(137), None));
        for (outcome, outcome_from_log) in [(&lost, false), (&from_log_limit_137, true)] {
            let report = assemble_report(
                yard.clone(),
                run.clone(),
                start,
                outcome,
                outcome_from_log,
                false,
                &log_limit_sig,
                StopSignal::Verified(Some(9)),
                work_with(Some(0), Some(0)),
                None,
            );
            assert_eq!(report.end, TaskEnd::Limit);
            assert_eq!(report.limit, Some(LimitKind::Log));
            assert_eq!(report.exit_code, None);
            assert_eq!(report.signal, Some(9));

            let report = assemble_report(
                yard.clone(),
                run.clone(),
                start,
                outcome,
                outcome_from_log,
                false,
                &log_limit_sig,
                StopSignal::Unavailable,
                work_with(Some(0), Some(0)),
                None,
            );
            assert_eq!(report.end, TaskEnd::Limit);
            assert_eq!(report.limit, Some(LimitKind::Log));
            assert_eq!(report.exit_code, None);
            assert_eq!(report.signal, None);
        }

        // Code <= 128 without a stop is unambiguous; live reply exit 137 without a stop keeps 137.
        let exit7_log = VerifiedLogFacts {
            exit_code: Some(7),
            ..sig_log.clone()
        };
        let report = assemble_report(
            yard.clone(),
            run.clone(),
            start,
            &lost,
            false,
            false,
            &exit7_log,
            StopSignal::Unavailable,
            work_with(Some(0), Some(0)),
            None,
        );
        assert_eq!(report.end, TaskEnd::CommandFailed);
        assert_eq!(report.exit_code, Some(7));
        assert_eq!(report.signal, None);

        let report = assemble_report(
            yard,
            run,
            start,
            &from_log_137,
            false,
            false,
            &sig_log,
            StopSignal::Unavailable,
            work_with(Some(0), Some(0)),
            None,
        );
        assert_eq!(report.end, TaskEnd::CommandFailed);
        assert_eq!(report.exit_code, Some(137));
        assert_eq!(report.signal, None);
    }

    #[test]
    fn parse_all_ref_tips_peels_tags_skips_non_commits_and_detects_stash() {
        use crate::offline::parse_all_ref_tips;
        let c1 = "1111111111111111111111111111111111111111";
        let c2 = "2222222222222222222222222222222222222222";
        let c3 = "3333333333333333333333333333333333333333";
        let t1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let b1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let input = format!(
            "commit {c1}  \n\
             tag {t1} commit {c2}\n\
             blob {b1}  \n\
             tag {t1} blob {b1}\n\
             tree {b1}  \n\
             commit {c3}   S\n"
        );
        let (oids, has_stash) = parse_all_ref_tips(input.as_bytes()).unwrap();
        assert!(has_stash);
        assert_eq!(oids, vec![c1, c2, c3]);

        // Malformed lines fail closed.
        assert!(parse_all_ref_tips(b"commit not-a-hex-oid\n").is_none());
        assert!(
            parse_all_ref_tips(b"unknown 1111111111111111111111111111111111111111\n").is_none()
        );

        // Worktree HEADs: collect non-unborn HEADs, skip all-zero unborn HEAD, reject malformed.
        use crate::offline::parse_worktree_heads;
        let wt = format!(
            "worktree /a\0HEAD {c1}\0branch refs/heads/main\0\0\
             worktree /b\0HEAD {c2}\0detached\0\0\
             worktree /c\0HEAD 0000000000000000000000000000000000000000\0branch refs/heads/orph\0\0"
        );
        assert_eq!(parse_worktree_heads(wt.as_bytes()).unwrap(), vec![c1, c2]);
        assert!(parse_worktree_heads(b"worktree /a\0HEAD bad\0\0").is_none());
    }

    #[test]
    fn read_verified_log_marks_more_on_read_error_and_reads_private_stop_signal() {
        use std::os::unix::fs::PermissionsExt;
        let case = crate::result::tests::Case::new();
        let run = RunId::new("run-sig").unwrap();

        // Missing log file in readable logs_dir -> blocked_connections_more stays false.
        let missing = read_verified_log(&case.paths, &run, &case.layout.yard_id);
        assert_eq!(missing.blocked_connections, None);
        assert!(!missing.blocked_connections_more);

        // Real read/stat error (unreadable logs_dir) -> blocked_connections_more is true.
        std::fs::create_dir_all(&case.paths.logs_dir).unwrap();
        std::fs::set_permissions(&case.paths.logs_dir, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let unreadable = read_verified_log(&case.paths, &run, &case.layout.yard_id);
        std::fs::set_permissions(&case.paths.logs_dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        assert_eq!(unreadable.blocked_connections, None);
        assert!(unreadable.blocked_connections_more);

        // Write a real public log with exit_code=137 for `run` so `build_report` exercises
        // missing stop, true exit 137 with its stop, signal 9 with its stop, and replaced stop.
        let write_end_137 = |run_id: &RunId| {
            let start_ev = LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                run_id: run_id.clone(),
                yard: case.layout.yard_id.clone(),
                preset: None,
                version: "0.0.0".into(),
                allowed_servers: vec![],
                limits: YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".repeat(64),
            };
            let end_ev = LogEvent::End {
                time: Timestamp::from_unix_ms(2_000),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(137),
                nono_audit: NonoAuditStatus::Intact,
            };
            let body = format!(
                "{}\n{}\n",
                serde_json::to_string(&start_ev).unwrap(),
                serde_json::to_string(&end_ev).unwrap()
            );
            std::fs::write(case.paths.run_log_path(run_id), body).unwrap();
        };
        let report_of = |run_id: &RunId, out: &SandyardResult<RunOutcome>, from_log: bool| {
            let log = read_verified_log(&case.paths, run_id, &case.layout.yard_id);
            let stop_signal =
                read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, run_id);
            assemble_report(
                Some(case.layout.yard_id.clone()),
                Some(run_id.clone()),
                None,
                out,
                from_log,
                false,
                &log,
                stop_signal,
                TaskWorkFacts::not_known(),
                None,
            )
        };
        let from_log_137 = Ok(run_end(EndReason::CommandExited, Some(137), None));
        let lost: SandyardResult<RunOutcome> =
            Err(Refusal::new(RefusalKind::InternalError, "lost channel"));
        write_end_137(&run);

        // 1. No stop saved yet -> Unavailable -> code > 128 gives exit_code=None, signal=None,
        //    while preserving CommandFailed.
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run, &case.project).unwrap();
        assert_eq!(
            read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, &run),
            StopSignal::Unavailable
        );
        for (outcome, outcome_from_log) in [(&from_log_137, true), (&lost, false)] {
            let rep = report_of(&run, outcome, outcome_from_log);
            assert_eq!(rep.end, TaskEnd::CommandFailed);
            assert_eq!(rep.exit_code, None);
            assert_eq!(rep.signal, None);
        }

        // 2. True exit 137 with its own stop (signal: None) -> Verified(None) -> exit_code=137.
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &run).unwrap();
        // Without `task-stop`, `instance` alone still gives Unavailable (fail closed).
        assert_eq!(
            read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, &run),
            StopSignal::Unavailable
        );
        crate::yards::write_task_stop(&case.layout.yard_dir, &case.lock, &run, None).unwrap();
        assert_eq!(
            read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, &run),
            StopSignal::Verified(None)
        );
        for (outcome, outcome_from_log) in [(&from_log_137, true), (&lost, false)] {
            let rep = report_of(&run, outcome, outcome_from_log);
            assert_eq!(rep.end, TaskEnd::CommandFailed);
            assert_eq!(rep.exit_code, Some(137));
            assert_eq!(rep.signal, None);
        }

        // 3. Signal 9 with its own stop -> Verified(Some(9)) -> exit_code=None, signal=Some(9),
        //    and `instance` itself carries no `signal` field (0.5 byte compatibility).
        let run_sig = RunId::new("run-sig-9").unwrap();
        write_end_137(&run_sig);
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run_sig, &case.project)
            .unwrap();
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &run_sig).unwrap();
        crate::yards::write_task_stop(&case.layout.yard_dir, &case.lock, &run_sig, Some(9))
            .unwrap();
        let raw_instance =
            std::fs::read_to_string(case.layout.yard_dir.join(crate::yards::RECORD)).unwrap();
        assert!(
            !raw_instance.contains("\"signal\""),
            "yard instance record must stay 0.5-compatible: {raw_instance}"
        );
        assert_eq!(
            read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, &run_sig),
            StopSignal::Verified(Some(9))
        );
        for (outcome, outcome_from_log) in [(&from_log_137, true), (&lost, false)] {
            let rep = report_of(&run_sig, outcome, outcome_from_log);
            assert_eq!(rep.end, TaskEnd::CommandFailed);
            assert_eq!(rep.exit_code, None);
            assert_eq!(rep.signal, Some(9));
        }

        // 4. Later run replaces the yard stop -> Unavailable for run_sig -> exit_code=None,
        //    signal=None, CommandFailed preserved.
        let other = RunId::new("run-other").unwrap();
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &other, &case.project).unwrap();
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &other).unwrap();
        assert_eq!(
            read_verified_stop_signal(&case.paths, &case.project, &case.layout.yard_id, &run_sig),
            StopSignal::Unavailable
        );
        for (outcome, outcome_from_log) in [(&from_log_137, true), (&lost, false)] {
            let rep = report_of(&run_sig, outcome, outcome_from_log);
            assert_eq!(rep.end, TaskEnd::CommandFailed);
            assert_eq!(rep.exit_code, None);
            assert_eq!(rep.signal, None);
        }
    }

    #[test]
    fn facts_locked_checks_run_id_copy_identity_tips_admissions_and_merges() {
        use crate::offline::TaskStartTips;
        let case = crate::result::tests::Case::new();
        let copy = &case.layout.copy_dir;
        let run1 = RunId::new("run-1").unwrap();
        let run2 = RunId::new("run-2").unwrap();
        let git_in = |args: &[&str]| {
            let out = crate::handover::fixtures::test_git::git_command(copy)
                .args(["-c", "user.name=A", "-c", "user.email=a@example.invalid"])
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let tips_now = || {
            use crate::offline::{ALL_REFS_FORMAT, parse_all_ref_tips};
            let head = git_in(&["rev-parse", "HEAD"]);
            let format = format!("--format={ALL_REFS_FORMAT}");
            let refs = git_in(&["for-each-ref", &format]);
            let (oids, has_stash) = parse_all_ref_tips(refs.as_bytes()).unwrap();
            let mut payload = head;
            for oid in oids {
                payload.push('\n');
                payload.push_str(&oid);
            }
            if has_stash {
                let stashes = git_in(&["log", "-g", "--format=%H", "refs/stash"]);
                for oid in stashes.lines().map(str::trim).filter(|s| !s.is_empty()) {
                    payload.push('\n');
                    payload.push_str(oid);
                }
            }
            TaskStartTips::parse(&payload).unwrap()
        };

        let limits = YardLimits::default();
        let walls = crate::work::tests::no_walls();
        let ask = |run_id: &RunId, start_tips: Option<TaskStartTips>, stop_facts: Option<Facts>| {
            facts_locked_in(
                &case.layout,
                &case.lock,
                &limits,
                &walls,
                &TaskQuery {
                    run_id: run_id.clone(),
                    start_tips,
                    start_facts: None,
                    stop_facts,
                },
            )
            .unwrap()
        };

        // 1. Control: matching run1, start_tips, and stop_facts -> 1 commit, 1 changed file.
        let start1 = tips_now();
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run1, &case.project).unwrap();
        std::fs::write(copy.join("one.txt"), "hello\n").unwrap();
        git_in(&["add", "one.txt"]);
        git_in(&["commit", "-q", "-m", "one"]);
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &run1).unwrap();
        let stop1 = Facts::of(&case.layout).unwrap();

        let ok = ask(&run1, Some(start1.clone()), Some(stop1.clone()));
        assert!(ok.run_matched);
        assert_eq!((ok.commits, ok.files_changed), (Some(1), Some(1)));
        assert!(ok.not_committed.is_some());

        // Missing start_tips -> commits and files_changed are None ("not known").
        let no_start = ask(&run1, None, Some(stop1.clone()));
        assert!(no_start.run_matched);
        assert_eq!((no_start.commits, no_start.files_changed), (None, None));

        // 2. Unreadable admission file makes not_committed None (Must 7).
        let admitted_path = case.layout.copy_dir.with_extension("admitted");
        crate::yards::tests::private_file(&admitted_path);
        std::fs::write(&admitted_path, "{broken").unwrap();
        let stop_bad_admit = Facts::of(&case.layout).unwrap();
        let bad_admit = ask(&run1, Some(start1.clone()), Some(stop_bad_admit));
        assert!(bad_admit.run_matched);
        assert_eq!(bad_admit.not_committed, None);
        std::fs::remove_file(&admitted_path).unwrap();

        // 3. Detached behind main (Must 1): commit on main exists, HEAD detached at base, idle task -> 0!
        git_in(&["checkout", "-q", "--detach", "HEAD~1"]);
        let start_detached_idle = tips_now();
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run2, &case.project).unwrap();
        crate::yards::end_run(&case.layout.yard_dir, &case.lock, &run2).unwrap();
        let stop2 = Facts::of(&case.layout).unwrap();

        // Asking for stale run1 now returns not_known.
        let stale = ask(&run1, Some(start1), Some(stop1));
        assert!(!stale.run_matched);
        assert_eq!(
            (stale.commits, stale.files_changed, stale.not_committed),
            (None, None, None)
        );

        let idle_detached = ask(&run2, Some(start_detached_idle), Some(stop2.clone()));
        assert!(idle_detached.run_matched);
        assert_eq!(
            (idle_detached.commits, idle_detached.files_changed),
            (Some(0), Some(0))
        );

        // 4. Start on main at C, detach and commit D (Must 1) -> 1 commit, 1 changed file!
        git_in(&["checkout", "-q", "main"]);
        let start_detach_commit = tips_now();
        git_in(&["checkout", "-q", "--detach"]);
        std::fs::write(copy.join("detached.txt"), "d\n").unwrap();
        git_in(&["add", "detached.txt"]);
        git_in(&["commit", "-q", "-m", "detached"]);
        let stop_d = Facts::of(&case.layout).unwrap();
        let detached_work = ask(&run2, Some(start_detach_commit), Some(stop_d));
        assert_eq!(
            (detached_work.commits, detached_work.files_changed),
            (Some(1), Some(1))
        );

        // 5. Merge M(P, Q) above B, reset to Q and add R changing 1 file (Must 6) -> 1 commit, 1 file!
        git_in(&["checkout", "-q", "main"]);
        git_in(&["checkout", "-q", "-b", "branch-p"]);
        std::fs::write(copy.join("p.txt"), "p\n").unwrap();
        git_in(&["add", "p.txt"]);
        git_in(&["commit", "-q", "-m", "P"]);
        git_in(&["checkout", "-q", "main"]);
        git_in(&["checkout", "-q", "-b", "branch-q"]);
        std::fs::write(copy.join("q1.txt"), "q1\n").unwrap();
        std::fs::write(copy.join("q2.txt"), "q2\n").unwrap();
        git_in(&["add", "q1.txt", "q2.txt"]);
        git_in(&["commit", "-q", "-m", "Q"]);
        let q_oid = git_in(&["rev-parse", "HEAD"]);
        git_in(&["checkout", "-q", "main"]);
        git_in(&["merge", "-q", "--no-ff", "-m", "M", "branch-p", "branch-q"]);
        git_in(&["branch", "-q", "-D", "branch-p", "branch-q"]);
        let start_merge = tips_now();
        git_in(&["reset", "-q", "--hard", &q_oid]);
        std::fs::write(copy.join("r.txt"), "r\n").unwrap();
        git_in(&["add", "r.txt"]);
        git_in(&["commit", "-q", "-m", "R"]);
        let stop_r = Facts::of(&case.layout).unwrap();
        let merge_reset = ask(&run2, Some(start_merge), Some(stop_r));
        assert_eq!(
            (merge_reset.commits, merge_reset.files_changed),
            (Some(1), Some(1))
        );

        // 6. Two independent tips holding new commits -> commits=None, files_changed=None.
        let start_two = tips_now();
        git_in(&["checkout", "-q", "-b", "side-a"]);
        std::fs::write(copy.join("sa.txt"), "a\n").unwrap();
        git_in(&["add", "sa.txt"]);
        git_in(&["commit", "-q", "-m", "side-a"]);
        git_in(&["checkout", "-q", "main"]);
        std::fs::write(copy.join("mb.txt"), "b\n").unwrap();
        git_in(&["add", "mb.txt"]);
        git_in(&["commit", "-q", "-m", "main-b"]);
        let stop_two = Facts::of(&case.layout).unwrap();
        let two = ask(&run2, Some(start_two.clone()), Some(stop_two.clone()));
        assert_eq!((two.commits, two.files_changed), (None, None));

        // 6b. Several boundary commits (merging two recorded branches) -> commits=Some(1),
        //     files_changed=None (never takes the first boundary and overcounts).
        let start_merge_two = tips_now();
        git_in(&["merge", "-q", "--no-ff", "-m", "merge-side", "side-a"]);
        let stop_merge_two = Facts::of(&case.layout).unwrap();
        let merged_two = ask(&run2, Some(start_merge_two), Some(stop_merge_two));
        assert_eq!(
            (merged_two.commits, merged_two.files_changed),
            (Some(1), None)
        );

        // 6c. HEAD behind main at start; task checks out main and changes 1 file -> (1, 1), not 2!
        git_in(&["checkout", "-q", "--detach", "HEAD~1"]);
        let start_behind = tips_now();
        git_in(&["checkout", "-q", "main"]);
        std::fs::write(copy.join("after-behind.txt"), "x\n").unwrap();
        git_in(&["add", "after-behind.txt"]);
        git_in(&["commit", "-q", "-m", "after-behind"]);
        let stop_behind = Facts::of(&case.layout).unwrap();
        let behind = ask(&run2, Some(start_behind), Some(stop_behind));
        assert_eq!((behind.commits, behind.files_changed), (Some(1), Some(1)));

        // 6d. Two tips in a line (wip at HEAD~1, main at HEAD) -> (2, 2).
        let start_line = tips_now();
        std::fs::write(copy.join("l1.txt"), "1\n").unwrap();
        git_in(&["add", "l1.txt"]);
        git_in(&["commit", "-q", "-m", "l1"]);
        std::fs::write(copy.join("l2.txt"), "2\n").unwrap();
        git_in(&["add", "l2.txt"]);
        git_in(&["commit", "-q", "-m", "l2"]);
        git_in(&["branch", "-q", "wip-line", "HEAD~1"]);
        let stop_line = Facts::of(&case.layout).unwrap();
        let in_line = ask(&run2, Some(start_line), Some(stop_line));
        assert_eq!((in_line.commits, in_line.files_changed), (Some(2), Some(2)));
        git_in(&["branch", "-q", "-D", "wip-line"]);

        // 6e. Owner commits recorded in `meta.offers` (plus a missing dummy offer ignored via
        //     `--ignore-missing`) do not count as task commits, and merging one yields
        //     `files_changed: None`.
        let start_offer = tips_now();
        git_in(&["checkout", "-q", "-b", "owner-offer"]);
        std::fs::write(copy.join("owner-o1.txt"), "o1\n").unwrap();
        git_in(&["add", "owner-o1.txt"]);
        git_in(&["commit", "-q", "-m", "O1"]);
        let o1_oid = git_in(&["rev-parse", "HEAD"]);
        git_in(&["checkout", "-q", "main"]);
        git_in(&["branch", "-q", "-D", "owner-offer"]);
        let mut meta = crate::yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        meta.offers.push(o1_oid.clone());
        meta.offers
            .push("0000000000000000000000000000000000000001".to_owned());
        crate::yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
        git_in(&["merge", "-q", "--ff-only", &o1_oid]);
        let stop_offer_ff = Facts::of(&case.layout).unwrap();
        let offer_ff = ask(&run2, Some(start_offer.clone()), Some(stop_offer_ff));
        assert_eq!(
            (offer_ff.commits, offer_ff.files_changed),
            (Some(0), Some(0))
        );

        // 6f. Stash reflog entry below newest (`stash@{1}`) and annotated/blob tags at start
        //     never count as new commits later.
        std::fs::write(copy.join("st1.txt"), "s1\n").unwrap();
        git_in(&["add", "st1.txt"]);
        git_in(&["stash", "push", "-q", "-m", "first-stash"]);
        std::fs::write(copy.join("st2.txt"), "s2\n").unwrap();
        git_in(&["add", "st2.txt"]);
        git_in(&["stash", "push", "-q", "-m", "second-stash"]);
        let blob_oid = git_in(&["hash-object", "-w", "one.txt"]);
        git_in(&["tag", "blob-tag", &blob_oid]);
        git_in(&["tag", "-a", "-m", "ann", "ann-tag", "HEAD"]);
        let start_stash = tips_now();
        git_in(&["branch", "-q", "from-old-stash", "stash@{1}"]);
        let stop_stash = Facts::of(&case.layout).unwrap();
        let old_stash = ask(&run2, Some(start_stash), Some(stop_stash));
        assert_eq!(
            (old_stash.commits, old_stash.files_changed),
            (Some(0), Some(0))
        );
        git_in(&["branch", "-q", "-D", "from-old-stash"]);

        // 6g. A Git step that warns while exiting 0 (broken loose ref) fails closed to (None, None).
        let start_warn = tips_now();
        std::fs::write(copy.join("warn.txt"), "w\n").unwrap();
        git_in(&["add", "warn.txt"]);
        git_in(&["commit", "-q", "-m", "warn"]);
        let broken_ref = copy.join(".git/refs/heads/broken-ref");
        std::fs::write(&broken_ref, "not-a-commit\n").unwrap();
        let stop_warn = Facts::of(&case.layout).unwrap();
        let warned = ask(&run2, Some(start_warn), Some(stop_warn));
        assert_eq!((warned.commits, warned.files_changed), (None, None));
        std::fs::remove_file(&broken_ref).unwrap();

        // 6h. A Git step that fails (pruned/non-existent start tip) fails closed to (None, None).
        let mut missing_tip = tips_now();
        missing_tip
            .tips
            .push("0000000000000000000000000000000000000002".to_owned());
        let stop_missing = Facts::of(&case.layout).unwrap();
        let failed_git = ask(&run2, Some(missing_tip), Some(stop_missing));
        assert_eq!((failed_git.commits, failed_git.files_changed), (None, None));

        // 6i. Pending sequencer (`has_more_to_do`) marks `not_committed.unfinished = true` just
        //     like `siblings::Found` does.
        let seq_dir = copy.join(".git/sequencer");
        std::fs::create_dir(&seq_dir).unwrap();
        let stop_seq = Facts::of(&case.layout).unwrap();
        let seq_facts = ask(&run2, Some(tips_now()), Some(stop_seq));
        assert!(
            seq_facts
                .not_committed
                .as_ref()
                .is_some_and(|nc| nc.unfinished),
            "pending sequencer must set not_committed.unfinished: {seq_facts:?}"
        );
        std::fs::remove_dir(&seq_dir).unwrap();

        // 7. Copy swapped (simulating undo after stop while run_id stays run2) -> not_known (Must 2).
        let backup = case.layout.yard_dir.join("copy-backup");
        std::fs::rename(copy, &backup).unwrap();
        let cp = std::process::Command::new("cp")
            .arg("-a")
            .args([&backup, copy])
            .status()
            .unwrap();
        assert!(cp.success());
        let swapped = ask(&run2, Some(start_two), Some(stop_two));
        assert!(!swapped.run_matched);
        assert_eq!(
            (
                swapped.commits,
                swapped.files_changed,
                swapped.not_committed
            ),
            (None, None, None)
        );
        std::fs::remove_dir_all(&backup).unwrap();

        // 8. Uncertain history (unrecorded .lock change) -> not_known.
        let lock_path = case.layout.yard_dir.join(".lock");
        std::fs::write(&lock_path, "unrecorded\n").unwrap();
        std::fs::write(&lock_path, "").unwrap();
        let uncertain = ask(&run2, None, Some(stop2));
        assert!(!uncertain.run_matched);
        assert_eq!(
            (
                uncertain.commits,
                uncertain.files_changed,
                uncertain.not_committed
            ),
            (None, None, None)
        );
    }

    #[test]
    fn finished_task_and_test_with_missing_log_set_blocked_connections_more() {
        let dir = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        crate::folders::ensure_private_dir(&paths.logs_dir).unwrap();

        let yard = YardId::new("yard-1").unwrap();
        let run = RunId::new("run-missing-log").unwrap();
        let ok_end = Ok(run_end(EndReason::CommandExited, Some(0), None));

        // 1. Controls: never-started runs (`not-started`, refused-as-stopped, refused-as-limit,
        //    or no run ID) keep `blocked_connections_more: false` when no log file exists.
        let missing_log = read_verified_log(&paths, &run, &yard);
        for (run_opt, outcome) in [
            (
                None,
                Err(Refusal::new(
                    RefusalKind::NotAGitRepository,
                    "no repository",
                )),
            ),
            (
                Some(run.clone()),
                Ok(RunOutcome::Refused(Refusal::with_code(
                    RefusalKind::InternalError,
                    "stopped",
                    "stopped before start",
                ))),
            ),
            (
                Some(run.clone()),
                Ok(RunOutcome::Refused(Refusal::with_code(
                    RefusalKind::DiskReserveLow,
                    "disk-reserve-low",
                    "low disk before start",
                ))),
            ),
            (
                Some(run.clone()),
                Ok(run_end(EndReason::CommandNotStarted, None, None)),
            ),
        ] {
            let task_r = assemble_report(
                Some(yard.clone()),
                run_opt.clone(),
                None,
                &outcome,
                false,
                false,
                &missing_log,
                StopSignal::Unavailable,
                TaskWorkFacts::not_known(),
                None,
            );
            assert!(
                !task_r.blocked_connections_more,
                "unstarted task must keep blocked_connections_more=false: {task_r:?}"
            );
            let (test_r, _, _) = crate::test::report::build_test_report(
                &paths,
                Some(yard.clone()),
                run_opt,
                None,
                None,
                &outcome,
                false,
                false,
            );
            assert!(
                !test_r.blocked_connections_more,
                "unstarted test must keep blocked_connections_more=false: {test_r:?}"
            );
        }

        // 2. Control: a read, complete log with zero blocked connections keeps
        //    `blocked_connections: Some(0)` and `blocked_connections_more: false`.
        let clean_run = RunId::new("run-clean-empty-blocks").unwrap();
        let mut writer = crate::log::open_run_log(&paths, &clean_run).unwrap();
        crate::log::record_event(
            &mut writer,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                run_id: clean_run.clone(),
                yard: yard.clone(),
                preset: None,
                version: "0.10.0".into(),
                allowed_servers: vec![],
                limits: YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".repeat(64),
            },
        )
        .unwrap();
        crate::log::record_event(
            &mut writer,
            LogEvent::End {
                time: Timestamp::from_unix_ms(2_000),
                reason: EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        drop(writer);
        let clean_log = read_verified_log(&paths, &clean_run, &yard);
        let clean_task = assemble_report(
            Some(yard.clone()),
            Some(clean_run.clone()),
            Some("1111111111111111111111111111111111111111"),
            &ok_end,
            false,
            false,
            &clean_log,
            StopSignal::Unavailable,
            work_with(Some(1), Some(1)),
            None,
        );
        assert_eq!(clean_task.blocked_connections, Some(0));
        assert!(!clean_task.blocked_connections_more);
        let (clean_test, _, _) = crate::test::report::build_test_report(
            &paths,
            Some(yard.clone()),
            Some(clean_run),
            None,
            None,
            &ok_end,
            false,
            false,
        );
        assert_eq!(clean_test.blocked_connections, Some(0));
        assert!(!clean_test.blocked_connections_more);

        // 3. Finished `sandyard task` and `sandyard test --json` with a missing log file must set
        //    `blocked_connections: None` and `blocked_connections_more: true`.
        let task_report = assemble_report(
            Some(yard.clone()),
            Some(run.clone()),
            Some("1111111111111111111111111111111111111111"),
            &ok_end,
            false,
            false,
            &missing_log,
            StopSignal::Unavailable,
            work_with(Some(1), Some(1)),
            None,
        );
        assert_eq!(task_report.end, TaskEnd::WithCommits);
        assert_eq!(task_report.blocked_connections, None);

        let (test_report, _, _) = crate::test::report::build_test_report(
            &paths,
            Some(yard),
            Some(run),
            None,
            None,
            &ok_end,
            false,
            false,
        );
        assert_eq!(test_report.end, crate::test::report::TestEnd::ExitedZero);
        assert_eq!(test_report.blocked_connections, None);

        assert!(
            task_report.blocked_connections_more && test_report.blocked_connections_more,
            "missing log on finished run must set blocked_connections_more: true \
             (task={}, test={})",
            task_report.blocked_connections_more,
            test_report.blocked_connections_more
        );
    }
}
