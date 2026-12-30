//! `sandyard result`: what a stopped yard has left, as facts for a program or a person.
//!
//! **It is no review.** It writes nothing about the yard, so `land` still takes exactly what `diff`
//! has shown, and an earlier review stays in force.
//!
//! **It says no word that the yard has chosen.** There are only numbers, commit numbers, times, names
//! that Sandyard has made, and words of Sandyard: no file, branch, message or server.
use crate::{
    handover::{Checked, with_checked_commits},
    log::RunLog,
    nono::KeptNono,
    printed::here,
    rules::validate_server_target,
    siblings,
    types::*,
    yards::{self, YardLock},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::Path,
};

/// The three numbers from comparing this yard against other yards of the project.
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

/// The data of `sandyard result --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YardResult {
    pub yard: YardId,
    /// The commit of the owner that the agent's work continues.
    pub base_commit: String,
    pub head_commit: String,
    /// The same numbers as in `diff`.
    pub commits: usize,
    pub files_changed: usize,
    /// The agent's work has the present commit of the owner's branch.
    pub up_to_date: bool,
    /// What is in the copy and in no commit. When unknown, a successful `diff` says why.
    pub not_committed: Option<NotCommitted>,
    /// Counts from comparing this yard against other yards of the same project. Always `None`
    /// inside the offline service; populated by [`collect`] after the service has ended, and
    /// `None` whenever this yard's own look is not known or the yards list could not be read.
    pub other_yards: Option<OtherYards>,
    /// `None` when no run of the yard is recorded, or when nobody knows which one was the last.
    pub run: Option<RunFacts>,
}

/// The same numbers as in `diff`, without the names of the folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotCommitted {
    /// Changed and new files.
    pub files: usize,
    /// There are more than `files` says.
    pub files_more: bool,
    /// Files whose changes Git was told not to show.
    pub hidden: u64,
    /// Repositories that lie in a folder with committed files.
    pub nested: u64,
    /// The agent is in the middle of a merge, a rebase or the like.
    pub unfinished: bool,
    pub ignored: u64,
}

/// What the log says about the last run. Everything that it does not say is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFacts {
    pub id: RunId,
    pub started_at: Option<Timestamp>,
    /// Also `None` after a kill: the last line of the log is then written later.
    pub ended_at: Option<Timestamp>,
    pub end_reason: Option<EndReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_cause: Option<MemoryCause>,
    pub exit_code: Option<i32>,
    pub blocked_connections: Option<u64>,
    /// The log is not complete, so there can be more blocked connections.
    pub blocked_connections_more: bool,
    /// The command got only a part of its input, and the run went on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub input_cut: bool,
}

/// Internal reply from the offline service for [`collect`], binding the reported facts to the exact
/// copy folder and [`siblings::Facts`] observed under the service lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LookedResult {
    pub result: YardResult,
    pub copy_name: String,
    pub facts: Option<siblings::Facts>,
}

/// Only for the offline service, under its lock of the yard.
pub(crate) fn facts_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<YardResult> {
    yards::check_run_copy(layout, None)?;
    let counted = with_checked_commits(layout, lock, limits, binary, true, count)?;
    facts(paths, project, layout, counted)
}

/// Only for the offline service, under its lock of the yard. Also returns the exact copy name and
/// [`siblings::Facts`] observed under that lock so [`collect`] never pairs one run's facts with a
/// different run's comparison.
pub(crate) fn facts_locked_with_look(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<LookedResult> {
    let result = facts_locked(paths, project, layout, lock, limits, binary)?;
    let copy_name = layout
        .copy_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    let facts = siblings::Facts::of(layout).ok();
    Ok(LookedResult {
        result,
        copy_name,
        facts,
    })
}

/// `diff` counts in the same way. The name of the branch is not needed for that.
fn count(checked: &Checked) -> SandyardResult<(ReviewReport, bool)> {
    let report = crate::report::build_review_report(&checked.handover, "")?;
    Ok((report, checked.up_to_date))
}

fn facts(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    (report, up_to_date): (ReviewReport, bool),
) -> SandyardResult<YardResult> {
    Ok(YardResult {
        yard: layout.yard_id.clone(),
        base_commit: report.base_commit,
        head_commit: report.head_commit,
        commits: report.commits.len(),
        files_changed: report.files_changed,
        up_to_date,
        not_committed: match report.left.unknown {
            Some(_) => None,
            None => Some(NotCommitted {
                files: report.uncommitted_in_yard,
                files_more: report.more_uncommitted,
                hidden: report.left.hidden,
                nested: report.left.nested,
                unfinished: report.left.unfinished,
                ignored: report.left.ignored,
            }),
        },
        // Never computed inside the offline service, so the service never learns other yards.
        other_yards: None,
        run: last_run(paths, project, layout)?,
    })
}

fn last_run(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
) -> SandyardResult<Option<RunFacts>> {
    let history = yards::history(&crate::folders::anchor(&layout.yard_dir)?)?;
    if history.may_lack_a_run {
        // The facts of an earlier run would stand beside the work of a later one.
        return Ok(None);
    }
    let Some(run) = history.last_run() else {
        return Ok(None);
    };
    let is_end_known = (history.record.as_ref()).is_some_and(|record| record.running.is_none());
    let yard = &layout.yard_id;
    // Exactly this run. The newest log can be another one, because a clock can go back.
    let log = crate::log::summary(paths, Some(&project.worktree_root), Some(yard), Some(run));
    let log = match log {
        Ok((log, _)) => Some(log),
        // Its first line comes only a moment after the start.
        Err(e) if e.code == crate::log::NO_LOG => None,
        // `diff` reads no log, so it cannot say why. See [`without_words_of_the_yard`].
        Err(e) => return Err(Refusal::with_code(e.kind, e.code, LOG_UNREADABLE)),
    };
    Ok(Some(run_facts(run, yard, log.as_ref(), is_end_known)))
}

/// `log` has the name of the run. If its first line is about another run or yard, nobody knows more
/// than the name.
fn run_facts(run: &RunId, yard: &YardId, log: Option<&RunLog>, is_end_known: bool) -> RunFacts {
    let mut facts = RunFacts {
        id: run.clone(),
        started_at: None,
        ended_at: None,
        end_reason: None,
        memory_cause: None,
        exit_code: None,
        blocked_connections: None,
        blocked_connections_more: true,
        input_cut: false,
    };
    let Some(log) = log else { return facts };
    apply_run_log_to_facts(&mut facts, run, yard, log, is_end_known);
    facts
}

fn apply_run_log_to_facts(
    facts: &mut RunFacts,
    run: &RunId,
    yard: &YardId,
    log: &crate::log::RunLog,
    is_end_known: bool,
) {
    match log.events.first() {
        Some(LogEvent::Start {
            time,
            run_id,
            yard: of,
            ..
        }) if run_id == run && of == yard => facts.started_at = Some(*time),
        _ => return,
    }
    facts.blocked_connections = Some(blocked_connections(&log.events));
    for event in &log.events {
        if let LogEvent::End {
            time,
            reason,
            memory_cause,
            exit_code,
            ..
        } = event
        {
            facts.ended_at = is_end_known.then_some(*time);
            facts.end_reason = Some(*reason);
            facts.memory_cause = (*reason == EndReason::MemoryLimitExceeded)
                .then_some(*memory_cause)
                .flatten();
            facts.exit_code = *exit_code;
        }
    }
    facts.blocked_connections_more = may_lack_connections(log);
    facts.input_cut = crate::run::texts::input_was_cut(&log.events);
}

/// Notice written to the run log when the supervisor could not spawn a helper thread to drain
/// the filter's final events.
const MISSING_FILTER_EVENTS_NOTICE: &str = "No thread could be made at the end of the run, so \
    the filter was stopped before its last events were read. Some of them may be missing in this \
    log.";

/// Whether `events` contains a logged notice that filter events may be missing from this log.
pub(crate) fn has_missing_events_notice(events: &[LogEvent]) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            LogEvent::Problem { message, .. } if message == MISSING_FILTER_EVENTS_NOTICE
        )
    })
}

/// Whether the log of a run that has ended may lack connections: a line of it is damaged, it was full,
/// filter events may have been dropped, the record of nono is not intact, or it has no last line.
pub(crate) fn may_lack_connections(log: &RunLog) -> bool {
    let is_whole = |event: &LogEvent| {
        matches!(
            event,
            LogEvent::End { reason, nono_audit: NonoAuditStatus::Intact, .. }
                if *reason != EndReason::LogLimitExceeded
        )
    };
    !log.problems.is_empty()
        || has_missing_events_notice(&log.events)
        || !log.events.iter().any(is_whole)
}

/// How many connections were blocked, each one once.
///
/// A line stands for as many as its count says. And in a log of Sandyard 0.4 or older, a connection
/// that the filter has refused has a second line, as a refusal of nono. So of the lines about one
/// server those of nono count only as far as there are more of them. nono's list never changes in a
/// run: it refuses a server always by itself, or never.
///
/// Requests without the sign-in of nono's proxy are none: the program asks again with it. A connection
/// to a route of the run that was open and ended too early is none either. In such an older log, when
/// the filter has closed a connection before it knew the server, for example because too many were
/// open, nothing says which line of nono belongs to it, and both count.
pub(crate) fn blocked_connections(events: &[LogEvent]) -> u64 {
    let mut servers = BTreeMap::<(String, u16), [u64; 2]>::new();
    for event in events {
        let LogEvent::Connection {
            source,
            host,
            port,
            decision: ConnectionDecision::Blocked,
            rule,
            count,
            ..
        } = event
        else {
            continue;
        };
        let is_nono = *source == EventSource::Nono;
        if crate::hints::is_no_refusal(*source, rule) {
            continue;
        }
        // nono writes the name as the program has spelled it.
        let name = validate_server_target(&format!("{host}:443"));
        let name = name.map_or_else(|_| host.clone(), |server| server.host);
        let sum = &mut servers.entry((name, *port)).or_default()[usize::from(is_nono)];
        *sum = sum.saturating_add(*count);
    }
    let all = servers.values().map(|[others, nono]| *others.max(nono));
    all.fold(0, u64::saturating_add)
}

/// The facts about the yard for `sandyard result --json`: never names other yards in refusals.
pub(crate) fn collect_for_json(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<YardResult> {
    collect_with(paths, project, yard, false).map(|(result, _)| result)
}

/// The facts about the yard, for both forms of the command.
fn collect_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    list_names: bool,
) -> SandyardResult<(YardResult, Option<siblings::Why>)> {
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let layout = if list_names {
        yards::find_existing_yard(paths, &project, None, yard)?
    } else {
        yards::find_existing_yard_without_names(paths, &project, None, yard)?
    };
    let looked = crate::offline::result(paths, &layout.yard_id, &project.worktree_root)
        .map_err(without_words_of_the_yard)?;
    let mut result = looked.result;
    // The service has read the work of the yard, so its answer is not simply trusted.
    if result.yard != layout.yard_id
        || !is_commit(&result.base_commit)
        || !is_commit(&result.head_commit)
    {
        return Err(crate::offline::invalid("The offline yard gave no result."));
    }
    // Computed here, outside the offline service, overwriting anything the service returned.
    let other = compare_other_yards(
        paths,
        &layout,
        &result,
        &looked.copy_name,
        looked.facts.as_ref(),
    );
    result.other_yards = other.as_ref().ok().copied();
    Ok((result, other.err()))
}

/// Compares this yard's files against other yards of the same project using [`siblings::compare`],
/// outside the offline service and outside every yard, returning only the three counts
/// (`yards`, `files`, `not_known`) and never any yard or file name.
///
/// Bound to the exact copy folder and [`siblings::Facts`] observed under the offline service lock:
/// returns `Err(why)` (`null` in JSON) whenever anything differs, the yard is in use, its note is
/// missing/stale/unreadable or does not cover the reported commits, its own look was incomplete, it
/// changed during the comparison, or the yards list could not be read.
fn compare_other_yards(
    paths: &SandyardPaths,
    layout: &YardLayout,
    result: &YardResult,
    service_copy_name: &str,
    service_facts: Option<&siblings::Facts>,
) -> Result<OtherYards, siblings::Why> {
    use siblings::Why;
    if layout.copy_dir.file_name().and_then(|n| n.to_str()) != Some(service_copy_name) {
        return Err(Why::ChangedDuring);
    }
    let Some(service_facts) = service_facts else {
        return Err(Why::CannotBeRead);
    };
    if yards::is_in_use(&layout.yard_dir).map_err(|_| Why::CannotBeRead)? {
        return Err(Why::RunsNow);
    }
    let meta = yards::read_copy_metadata(&layout.copy_meta_file).map_err(|_| Why::CannotBeRead)?;
    let before_facts = siblings::Facts::of(layout).map_err(|_| Why::CannotBeRead)?;
    if &before_facts != service_facts {
        return Err(Why::ChangedDuring);
    }
    let note = siblings::read_note(layout)?;
    // It can begin before the base of the result, or after it: see [`siblings::Note::work`].
    if note.work.to != result.head_commit {
        return Err(Why::ChangedDuring);
    }
    let from = note.work.from.clone();
    let files = note.looked(&before_facts);
    if let siblings::Looked::NotKnown { why, .. } = files {
        return Err(why);
    }
    let comparison = siblings::compare(
        paths,
        &siblings::Mine {
            layout,
            lock: None,
            place: &meta.place,
            branch: &meta.branch,
            from: &from,
            files: &files,
        },
    );
    if yards::is_in_use(&layout.yard_dir).map_err(|_| Why::CannotBeRead)? {
        return Err(Why::ChangedDuring);
    }
    let after_facts = siblings::Facts::of(layout).map_err(|_| Why::CannotBeRead)?;
    if &after_facts != service_facts {
        return Err(Why::ChangedDuring);
    }
    let numbers = other_yard_numbers(&comparison)?;
    Ok(numbers)
}

/// Counts other yards for `other_yards` (`yards`, `files`, `not_known`):
/// - `yards` and `files` count confirmed overlaps across all copies of each yard: every shared
///   file of a completely known copy, plus confirmed missing `landed` files of any copy
///   (independently of whether another copy of the same yard is unknown). Merely last-seen
///   committed/uncommitted files from an unknown copy are never counted here.
/// - `not_known` counts distinct yards with at least one unknown copy (a yard with both a proven
///   overlap in one copy and an unknown copy counts in both `yards` and `not_known`, matching
///   `docs/schema/result.json`).
pub(crate) fn other_yard_numbers(
    comparison: &siblings::Comparison,
) -> Result<OtherYards, siblings::Why> {
    // Counts for a branch that is somewhere else by now are none.
    if comparison.tip == Err(siblings::Why::ChangedDuring) {
        return Err(siblings::Why::ChangedDuring);
    }
    // With more files of this yard there could be more of the others.
    comparison.mine?;
    let others = comparison.others.as_ref().map_err(|why| *why)?;
    let mut proven_yards: BTreeSet<&str> = BTreeSet::new();
    let mut proven_files: BTreeSet<&Path> = BTreeSet::new();
    let mut unknown_yards: BTreeSet<&str> = BTreeSet::new();
    for other in others {
        if other.is_known.is_err() {
            unknown_yards.insert(other.yard.as_str());
            if !other.shared.landed.is_empty() {
                proven_yards.insert(other.yard.as_str());
                for path in &other.shared.landed {
                    proven_files.insert(path.as_path());
                }
            }
        } else if other.shared.all().next().is_some() {
            proven_yards.insert(other.yard.as_str());
            for path in other.shared.all() {
                proven_files.insert(path.as_path());
            }
        }
    }
    Ok(OtherYards {
        yards: proven_yards.len(),
        files: proven_files.len(),
        not_known: unknown_yards.len(),
    })
}

/// As Git writes it, and as the schema says.
fn is_commit(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What the service says when only the log cannot be read, and not the work.
const LOG_UNREADABLE: &str = "The log of the last run could not be read.";

/// Git's own words can name a branch or a file of the agent. `diff` shows them, and `log` says what
/// is wrong with the log.
fn without_words_of_the_yard(refusal: Refusal) -> Refusal {
    match refusal.kind {
        RefusalKind::BranchMoved => Refusal::with_code(
            refusal.kind,
            refusal.code,
            "Sandyard cannot match the agent's work to your branch. It may have been renamed or deleted.",
        )
        .with_hint("Start the yard again. It says how to go on."),
        RefusalKind::YardBusy
        | RefusalKind::MissingProtection
        | RefusalKind::SetupFailed
        | RefusalKind::UnsupportedProject => refusal,
        kind if refusal.message == LOG_UNREADABLE => {
            Refusal::with_code(kind, refusal.code, LOG_UNREADABLE)
                .with_hint(format!("`{}` says why.", here("sandyard log")))
        }
        kind => Refusal::with_code(
            kind,
            refusal.code,
            "The result of the yard could not be read.",
        )
        .with_hint(format!("`{}` says why.", here("sandyard diff"))),
    }
}

/// Implements `sandyard result` without `--json`.
pub fn run_result_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    let (result, other_why) = collect_with(paths, project, yard, true)?;
    let text = text_with_why(&result, other_why);
    match io::stdout().lock().write_all(text.as_bytes()) {
        // The reader has seen enough, for example `head`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        shown => shown.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write the result: {e}."),
            )
        }),
    }
}

#[cfg(test)]
fn text(result: &YardResult) -> String {
    text_with_why(result, None)
}

fn text_with_why(result: &YardResult, other_why: Option<siblings::Why>) -> String {
    let mut out = format!(
        "Yard {}\n  commits  {}, from {} to {}\n  files    {} changed\nNot committed\n{}Other yards\n{}",
        result.yard,
        result.commits,
        result.base_commit,
        result.head_commit,
        result.files_changed,
        not_committed_text(result),
        other_yards_text(result.other_yards.as_ref(), other_why)
    );
    if !result.up_to_date {
        out += "Your branch has moved since, and the agent's work does not have your present commit \
                yet.\n";
    }
    match &result.run {
        None => out += "The last run of this yard is not known, or none is recorded.\n",
        Some(run) => out += &run_text(run),
    }
    out + &format!(
        "This is no review. `{}` shows the changes, and `{}` takes only what it has shown.\n",
        here("sandyard diff"),
        here("sandyard land")
    )
}

fn other_yards_text(found: Option<&OtherYards>, why: Option<siblings::Why>) -> String {
    let Some(found) = found else {
        return match why {
            Some(siblings::Why::ChangedDuring) => {
                "  not known (the yard or a branch changed after the look)\n".into()
            }
            Some(siblings::Why::CannotBeRead) => {
                "  not known (could not be read completely)\n".into()
            }
            Some(why) => format!("  not known (this yard {})\n", why.says()),
            None => "  not known\n".into(),
        };
    };
    format!(
        "  yards      {}\n  files      {}\n  not known  {}\n  Counts committed and uncommitted \
         files; a successful `sandyard diff` checks only the commits to land.\n",
        found.yards, found.files, found.not_known
    )
}

fn not_committed_text(result: &YardResult) -> String {
    let Some(found) = &result.not_committed else {
        if !result.up_to_date {
            return format!(
                "  not known. Once the agent has your present commit, `{}` can say why.\n",
                here("sandyard diff")
            );
        }
        return format!("  not known, and `{}` says why\n", here("sandyard diff"));
    };
    let more = ["", "more than "][usize::from(found.files_more)];
    let mut out = format!(
        "  files    {more}{}\n  hidden   {} (Git was told not to show their changes)\n  nested   {} \
         (repositories)\n  ignored  {}\n",
        found.files, found.hidden, found.nested, found.ignored
    );
    if found.unfinished {
        out += &format!("  {}\n", crate::work::UNFINISHED_LINE);
    }
    out
}

fn run_text(run: &RunFacts) -> String {
    let time = |time: Option<Timestamp>| time.map_or("not known".into(), Timestamp::to_rfc3339);
    let reason = run
        .end_reason
        .map(|reason| crate::log::end_reason_with_cause(&reason, run.memory_cause));
    let code = match run.exit_code {
        Some(code) => code.to_string(),
        // The end is known, and the command had none, for example because the owner stopped it.
        None if run.end_reason.is_some() && run.ended_at.is_some() => "none".into(),
        None => "not known".into(),
    };
    let blocked = match (run.blocked_connections, run.blocked_connections_more) {
        (None, _) => "not known".to_owned(),
        (Some(n), true) => format!("at least {n}"),
        (Some(n), false) => n.to_string(),
    };
    let input = match run.input_cut {
        true => "  input    cut off, so the command got only a part of it\n",
        false => "",
    };
    format!(
        "Last run {}\n  start    {}\n  end      {}\n  reason   {}\n  code     {}\n  blocked  \
         {blocked} (connections)\n{input}",
        run.id,
        time(run.started_at),
        time(run.ended_at),
        reason.as_deref().unwrap_or("not known"),
        code,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        handover::{fixtures::TrapProject, lend},
        log::{open_run_log, record_event},
        work::tests::{Trap, no_walls},
    };
    use std::{ffi::OsStr, fs, os::unix::ffi::OsStrExt};

    /// Words of an agent that somebody could take for an order, with signs that steer a screen.
    const ORDER: &str = "LAND-IT-NOW \x1b[2J\u{202e}";

    fn blocked(source: EventSource, host: &str, rule: &str, count: u64) -> LogEvent {
        LogEvent::Connection {
            time: Timestamp::from_unix_ms(2_000),
            source,
            host: host.into(),
            port: 443,
            decision: ConnectionDecision::Blocked,
            rule: rule.into(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count,
        }
    }

    fn start(run: &RunId, time: u64) -> LogEvent {
        LogEvent::Start {
            time: Timestamp::from_unix_ms(time),
            run_id: run.clone(),
            yard: YardId::new("yard-1").unwrap(),
            preset: None,
            version: "1".into(),
            allowed_servers: vec![],
            limits: YardLimits::default(),
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        }
    }

    fn end(reason: EndReason, exit_code: Option<i32>, nono_audit: NonoAuditStatus) -> LogEvent {
        LogEvent::End {
            time: Timestamp::from_unix_ms(9_000),
            reason,
            memory_cause: None,
            exit_code,
            nono_audit,
        }
    }

    pub(crate) struct Case {
        _folder: tempfile::TempDir,
        pub(crate) git: TrapProject,
        pub(crate) paths: SandyardPaths,
        pub(crate) project: ProjectIdentity,
        pub(crate) layout: YardLayout,
        pub(crate) lock: YardLock,
    }

    impl Case {
        /// A yard with a copy, in which no run has been.
        pub(crate) fn new() -> Self {
            Self::of(|_| ())
        }

        /// The same for a project in which the owner has done something first.
        fn of(first: impl FnOnce(&TrapProject)) -> Self {
            let folder = tempfile::tempdir_in("target").unwrap();
            let git = TrapProject::harmless(folder.path());
            first(&git);
            let paths = SandyardPaths::with_base(&git.root);
            let project = yards::identify_project(&git.owner).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
                .unwrap();
            let paths = SandyardPaths {
                yards_dir: layout.yard_dir.parent().unwrap().into(),
                ..paths
            };
            Self {
                _folder: folder,
                git,
                paths,
                project,
                layout,
                lock,
            }
        }

        /// Three commits with five files, and every name in them is an order: also with line breaks, very
        /// long, or in bytes that are no text.
        fn work(&self) {
            let copy = &self.layout.copy_dir;
            let long = "LAND-IT-NOW".repeat(20);
            let files: [&[&[u8]]; 3] = [
                &[ORDER.as_bytes()],
                &[b"one\nLAND-IT-NOW\r\n", b"LAND-IT-NOW \xff\xfe"],
                &[long.as_bytes(), b"LAND-IT-NOW \"'`$(x)"],
            ];
            for (n, names) in files.iter().enumerate() {
                for name in *names {
                    fs::write(copy.join(OsStr::from_bytes(name)), "text\n").unwrap();
                }
                let more = format!("one\nLAND-IT-NOW\r\n{}", long.repeat(50));
                self.git.commit(copy, &format!("{ORDER} {n}\n\n{more}"));
            }
            self.git.must(copy, &["branch", &long]);
            self.git.must(copy, &["switch", "-q", &long]);
            self.git
                .must(copy, &["commit", "-q", "--allow-empty", "-m", ORDER]);
            self.git.must(copy, &["switch", "-q", "main"]);
        }

        fn run(&self, name: &str, events: &[LogEvent], has_ended: bool) -> RunId {
            self.run_at(name, 1_000, events, has_ended)
        }

        fn run_at(&self, name: &str, time: u64, events: &[LogEvent], has_ended: bool) -> RunId {
            let run = RunId::new(name).unwrap();
            let yard = &self.layout.yard_dir;
            yards::begin_run(yard, &self.lock, &run, &self.project).unwrap();
            let mut log = open_run_log(&self.paths, &run).unwrap();
            record_event(&mut log, start(&run, time)).unwrap();
            for event in events {
                record_event(&mut log, event.clone()).unwrap();
            }
            if has_ended {
                yards::end_run(yard, &self.lock, &run).unwrap();
            }
            run
        }

        fn result(&self) -> SandyardResult<YardResult> {
            let Self { layout, lock, .. } = self;
            let limits = YardLimits::default();
            let counted = lend(layout, lock, &limits, &no_walls(), true, count)?;
            facts(&self.paths, &self.project, layout, counted)
        }

        /// The short report after a run asks in this way, and `diff` refuses for the same reasons.
        fn look(&self) -> SandyardResult<usize> {
            let Self { layout, lock, .. } = self;
            let limits = YardLimits::default();
            let walls = &no_walls();
            lend(layout, lock, &limits, walls, false, |checked| {
                Ok(count(checked)?.0.commits.len())
            })
        }

        fn leftovers(&self) -> Vec<String> {
            let all = fs::read_dir(&self.paths.reviews_dir).into_iter().flatten();
            all.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    /// Git looks for attributes beside each file that it exports. The commits come out all the same, and
    /// the count of the files says why there is none.
    #[test]
    fn a_pipe_beside_an_exported_file_holds_nobody_up() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        fs::create_dir(copy.join("a")).unwrap();
        fs::write(copy.join("a/file"), "text\n").unwrap();
        case.git.commit(copy, "One");
        let traps = [".gitattributes", "a/.gitattributes"].map(|name| Trap::at(copy.join(name)));
        let Case { layout, lock, .. } = &case;
        let limits = YardLimits::default();
        let (commits, unknown) = lend(layout, lock, &limits, &no_walls(), false, |checked| {
            let unknown = checked.handover.left.unknown.clone();
            Ok((count(checked)?.0.commits.len(), unknown))
        })
        .unwrap();
        assert_eq!(traps.map(Trap::remove), [false; 2]);
        assert_eq!(commits, 1);
        let unknown = unknown.unwrap();
        assert!(
            unknown.contains("/.gitattributes\" is a pipe")
                || unknown.contains("\".gitattributes\" is a pipe"),
            "{unknown}"
        );
    }

    #[test]
    fn the_facts_are_those_of_the_work_and_no_word_of_the_agent_is_among_them() {
        let case = Case::new();
        let empty = case.result().unwrap();
        assert_eq!((empty.commits, empty.files_changed), (0, 0));
        assert_eq!((empty.up_to_date, &empty.run), (true, &None));

        case.work();
        let events = [
            blocked(EventSource::Nono, ORDER, "nono", 1),
            // One connection, which both have written down.
            blocked(EventSource::Filter, "listed.example", "address-refused", 1),
            blocked(EventSource::Nono, "LISTED.example.", "nono", 1),
            end(EndReason::CommandExited, Some(7), NonoAuditStatus::Intact),
        ];
        let run = case.run("run-1", &events, true);
        let note = fs::read(&case.layout.copy_meta_file).unwrap();
        let result = case.result().unwrap();
        let expected = YardResult {
            yard: YardId::new("yard-1").unwrap(),
            base_commit: case.git.head(&case.git.owner),
            head_commit: case.git.head(&case.layout.copy_dir),
            commits: 3,
            files_changed: 5,
            up_to_date: true,
            not_committed: Some(NotCommitted {
                files: 0,
                files_more: false,
                hidden: 0,
                nested: 0,
                unfinished: false,
                ignored: 0,
            }),
            other_yards: None,
            run: Some(RunFacts {
                id: run,
                started_at: Some(Timestamp::from_unix_ms(1_000)),
                ended_at: Some(Timestamp::from_unix_ms(9_000)),
                end_reason: Some(EndReason::CommandExited),
                memory_cause: None,
                exit_code: Some(7),
                blocked_connections: Some(2),
                blocked_connections_more: false,
                input_cut: false,
            }),
        };
        assert_eq!(result, expected);
        // Nothing is noted, and nothing is left, not even an unfinished folder.
        assert_eq!(fs::read(&case.layout.copy_meta_file).unwrap(), note);
        assert_eq!(case.leftovers(), [""; 0]);

        // The control: the names are there, and what `diff` reads has them.
        let shown = lend(
            &case.layout,
            &case.lock,
            &YardLimits::default(),
            &no_walls(),
            true,
            |checked| Ok(crate::report::format_review_report(&count(checked)?.0)),
        );
        let shown = shown.unwrap();
        assert!(shown.contains("LAND-IT-NOW \\x1b[2J\\u{202e} 2"), "{shown}");
        // `diff` cuts a very long name.
        assert!(shown.contains("  \"LAND-IT-NOWLAND-IT-NOW"), "{shown}");
        assert!(shown.contains("more bytes)\" (1 commit)"), "{shown}");
        let list = ["ls-tree", "-r", "-z", "--name-only", "HEAD"];
        let files = case.git.must(&case.layout.copy_dir, &list);
        assert_eq!(files.matches("LAND-IT-NOW").count(), 4 + 20, "{files:?}");
        for said in [text(&result), crate::json::to_line(&result).unwrap()] {
            assert!(!said.contains("LAND-IT"), "{said}");
            assert!(!said.contains("listed.example"), "{said}");
            assert!(said.is_ascii() && !said.contains('\x1b'), "{said}");
        }
        let said = text(&result);
        assert!(said.contains("  blocked  2 (connections)\n"), "{said}");
        assert!(!said.contains(crate::work::UNFINISHED_LINE), "{said}");
    }

    /// `diff`, `result` and `delete` must never say different things about what goes with the yard.
    #[test]
    fn what_git_does_not_list_is_left_in_the_yard_too() {
        let case = Case::of(|git| {
            fs::create_dir(git.owner.join("sources")).unwrap();
            for name in ["assumed", "skipped", "sources/one", ".gitignore"] {
                git.write(name, "node_modules/\n/target/\n*.log\n");
            }
            git.must(&git.owner, &["add", "-A"]);
            let link = format!("160000,{},module", git.head(&git.owner));
            git.must(&git.owner, &["update-index", "--add", "--cacheinfo", &link]);
            git.must(&git.owner, &["commit", "-qm", "More"]);
        });
        let copy = &case.layout.copy_dir;
        let report = || {
            let Case { layout, lock, .. } = &case;
            let limits = YardLimits::default();
            let walls = &no_walls();
            lend(layout, lock, &limits, walls, false, |c| Ok(count(c)?.0)).unwrap()
        };
        let left = |report: &ReviewReport| -> Vec<String> {
            let text = crate::report::format_review_report(report);
            let lines = text
                .lines()
                .filter_map(|l| l.strip_prefix("Left in the yard: "));
            lines.map(str::to_owned).collect()
        };
        // The control: nothing is there.
        assert_eq!(left(&report()), ["0 uncommitted files"]);

        for (name, how) in [
            ("assumed", "--assume-unchanged"),
            ("skipped", "--skip-worktree"),
        ] {
            case.git.must(copy, &["update-index", how, name]);
            fs::write(copy.join(name), "the agent's work\n").unwrap();
        }
        for (folder, files) in [
            ("node_modules/a", 5),
            ("app/node_modules", 3),
            ("target", 2),
            ("module", 1),
        ] {
            fs::create_dir_all(copy.join(folder)).unwrap();
            for n in 0..files {
                fs::write(copy.join(folder).join(n.to_string()), "").unwrap();
            }
        }
        fs::write(copy.join("run.log"), "").unwrap();
        case.git
            .must(copy, &["init", "-q", "--template=", "sources"]);
        fs::write(copy.join(".git/MERGE_HEAD"), "").unwrap();
        // The control: this is what Git lists by itself, so all of it would be missing.
        let status = ["status", "--porcelain", "--ignore-submodules=dirty"];
        assert_eq!(case.git.must(copy, &status), "");

        let report = report();
        let expected = [
            "1 uncommitted file",
            "a merge, a rebase or the like that is not finished",
            "2 files whose changes Git was told not to show",
            "1 repository inside a folder with committed files, where Git does not show it",
            "11 files that Git ignores, most of them in \"node_modules\" (5), \"app\" (3), \
             \"target\" (2)",
        ];
        assert_eq!(left(&report), expected);
        let look = crate::work::Eye {
            layout: &case.layout,
            limits: &YardLimits::default(),
            binary: &no_walls(),
            scratch: &case.layout.yard_dir,
            time_limit: std::time::Duration::from_secs(60),
            also: None,
            landed: None,
        }
        .look(&mut 20)
        .unwrap();
        let of_delete = crate::work::lines(&look);
        assert_eq!(of_delete.len(), expected.len(), "{of_delete:?}");
        assert!(of_delete.contains(&"1 file new and not committed".to_owned()));
        for line in &expected[1..] {
            assert!(of_delete.iter().any(|l| l == line), "{line}: {of_delete:?}");
        }

        // The numbers are facts for a program, and the names of the folders stay out.
        let result = case.result().unwrap();
        let numbers = NotCommitted {
            files: 1,
            files_more: false,
            hidden: 2,
            nested: 1,
            unfinished: true,
            ignored: 11,
        };
        assert_eq!(result.not_committed, Some(numbers));
        let said = text(&result);
        assert!(said.contains("\n  hidden   2 ("), "{said}");
        assert!(
            said.contains("\n  ignored  11\n  a merge, a rebase"),
            "{said}"
        );
        assert!(!said.contains("node_modules"), "{said}");
    }

    /// After a run the owner may read only this one line, so it must not sound as if nothing is there.
    #[test]
    fn the_line_after_a_run_says_that_there_is_work_without_commits() {
        let case = Case::new();
        let Case { layout, lock, .. } = &case;
        let limits = YardLimits::default();
        let walls = &no_walls();
        let empty = lend(layout, lock, &limits, walls, false, |c| Ok(count(c)?.0)).unwrap();
        let said = |change: fn(&mut ReviewReport)| {
            let mut report = empty.clone();
            change(&mut report);
            crate::report::short_text(&report)
        };
        assert_eq!(said(|_| ()), "No new commits.\n");
        // Files that Git ignores are no work, also for `delete`.
        assert_eq!(said(|r| r.left.ignored = 1), "No new commits.\n");
        assert_eq!(
            said(|r| r.left.unknown = Some(crate::report::Shown::new(b"closed", 20))),
            "No new commits. Sandyard could not check what other work remains.\n"
        );
        let work: [fn(&mut ReviewReport); 4] = [
            |r| r.uncommitted_in_yard = 1,
            |r| r.left.hidden = 1,
            |r| r.left.nested = 1,
            |r| r.left.unfinished = true,
        ];
        for (n, change) in work.into_iter().enumerate() {
            let said = said(change);
            let expected = "No new commits. Other work stays in the yard, and `";
            assert!(said.starts_with(expected), "{n}: {said}");
        }
    }

    /// The commits can still be read then, and nobody may take the silence for "nothing is there".
    #[test]
    fn a_copy_that_git_cannot_look_through_is_not_known_and_not_empty() {
        use std::os::unix::fs::PermissionsExt;
        let case = Case::new();
        case.work();
        let closed = case.layout.copy_dir.join("closed");
        fs::create_dir(&closed).unwrap();
        fs::write(closed.join("work"), "").unwrap();
        let rights = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
        rights(0o000);
        let Case { layout, lock, .. } = &case;
        let limits = YardLimits::default();
        let walls = &no_walls();
        let report = lend(layout, lock, &limits, walls, false, |c| Ok(count(c)?.0));
        let result = case.result();
        case.git.write("later", "owner");
        case.git.commit(&case.git.owner, "later");
        let behind = case.result();
        let refused = case.look();
        rights(0o700);
        let (report, result) = (report.unwrap(), result.unwrap());
        assert_eq!((report.commits.len(), report.uncommitted_in_yard), (3, 0));
        // Also a program that reads only the older fields sees that 0 is not all.
        assert!(report.more_uncommitted);
        assert!(report.left.has_work());
        let shown = crate::report::format_review_report(&report);
        assert!(!shown.contains("0 uncommitted files"), "{shown}");
        let line = "\nLeft in the yard: not known: Git gives no clear answer about it";
        assert!(shown.contains(line), "{shown}");
        assert!(shown.contains("chmod u+rwx"), "{shown}");
        assert_eq!((result.commits, &result.not_committed), (3, &None));
        assert!(text(&result).contains("  not known, and `sandyard diff` says why\n"));
        let behind = behind.unwrap();
        assert_eq!(refused.unwrap_err().kind, RefusalKind::BranchMoved);
        assert_eq!(behind.not_committed, None);
        assert!(!behind.up_to_date);
        let shown = text(&behind);
        assert!(!shown.contains("`sandyard diff` says why"), "{shown}");
        assert!(
            shown.contains("Once the agent has your present commit, `sandyard diff` can say why"),
            "{shown}"
        );
    }

    #[test]
    fn a_branch_that_has_gone_on_is_a_fact_and_no_refusal() {
        let case = Case::new();
        case.work();
        let before = case.result().unwrap();
        assert_eq!(case.look(), Ok(3));

        // Another yard has landed, or the owner has committed.
        case.git.write("kept.txt", "three\n");
        case.git.commit(&case.git.owner, "later");
        let after = case.result().unwrap();
        assert_eq!(
            after,
            YardResult {
                up_to_date: false,
                ..before
            }
        );
        assert!(text(&after).contains("Your branch has moved since"));
        // The control: `diff` and the short report refuse it as before.
        assert_eq!(case.look().unwrap_err().kind, RefusalKind::BranchMoved);

        // The agent has its work, but not on any commit of the owner.
        let copy = &case.layout.copy_dir;
        case.git.must(copy, &["switch", "-q", "--orphan", "alone"]);
        case.git
            .must(copy, &["commit", "-q", "--allow-empty", "-m", "alone"]);
        case.git
            .must(copy, &["branch", "-q", "-M", "alone", "main"]);
        let refusal = case.result().unwrap_err();
        assert!(refusal.message.contains("rewritten"), "{refusal:?}");
        assert_eq!(case.leftovers(), [""; 0]);
    }

    #[test]
    fn the_folder_with_the_checked_commits_is_gone_also_after_an_error() {
        let case = Case::new();
        case.work();
        let lent = |fails: bool| {
            let Case { layout, lock, .. } = &case;
            let limits = YardLimits::default();
            lend(layout, lock, &limits, &no_walls(), true, |checked| {
                // The control: here it is, with both commits.
                let repo = &checked.handover.review_repo_dir;
                assert_eq!(case.leftovers(), [".handover-yard-1"]);
                for (name, commit) in [
                    ("base", &checked.handover.base_commit),
                    ("review", &checked.handover.head_commit),
                ] {
                    let name = format!("refs/heads/{name}");
                    assert_eq!(&case.git.must(repo, &["rev-parse", &name]), commit);
                }
                match fails {
                    true => Err(crate::offline::invalid("the caller has failed")),
                    false => Ok(()),
                }
            })
        };
        lent(false).unwrap();
        assert_eq!(case.leftovers(), [""; 0]);
        assert_eq!(lent(true).unwrap_err().message, "the caller has failed");
        assert_eq!(case.leftovers(), [""; 0]);
    }

    #[test]
    fn result_keeps_the_log_code_even_when_it_can_mean_a_signal() {
        let run = RunId::new("run").unwrap();
        let yard = YardId::new("yard-1").unwrap();
        let last = end(EndReason::CommandExited, Some(137), NonoAuditStatus::Intact);
        let log = RunLog {
            events: vec![start(&run, 1_000), last],
            problems: vec![],
        };
        assert_eq!(
            run_facts(&run, &yard, Some(&log), true).exit_code,
            Some(137)
        );
        assert_eq!(run_facts(&run, &yard, None, false).exit_code, None);
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
        let meaning = schema["properties"]["data"]["properties"]["run"]["properties"]["exit_code"]
            ["description"]
            .as_str()
            .unwrap();
        for word in ["128", "signal", "137", "null"] {
            assert!(meaning.contains(word), "{meaning}");
        }
    }

    #[test]
    fn a_log_that_is_not_complete_gives_only_what_it_says() {
        let run = RunId::new("run").unwrap();
        let facts = |last: Option<LogEvent>, problems: &[&str], is_end_known: bool| {
            let one = blocked(EventSource::Filter, "a.example", "not-on-list", 4);
            let log = RunLog {
                events: [start(&run, 1_000), one].into_iter().chain(last).collect(),
                problems: problems.iter().map(|p| p.to_string()).collect(),
            };
            let yard = YardId::new("yard-1").unwrap();
            let found = run_facts(&run, &yard, Some(&log), is_end_known);
            assert_eq!(found.blocked_connections, Some(4));
            found
        };
        let exited = || end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        assert!(!facts(Some(exited()), &[], true).blocked_connections_more);

        // The log was full, nono's record was not checked, or a line is damaged.
        let full = end(
            EndReason::LogLimitExceeded,
            Some(0),
            NonoAuditStatus::Intact,
        );
        assert!(facts(Some(full), &[], true).blocked_connections_more);
        let detail = String::new();
        let unchecked = NonoAuditStatus::Unavailable { detail };
        let stopped = end(EndReason::StoppedByOwner, None, unchecked.clone());
        let found = facts(Some(stopped), &[], true);
        assert!(found.blocked_connections_more);
        // Here somebody knows that there was none.
        assert!(run_text(&found).contains("  code     none\n"));
        assert!(facts(Some(exited()), &["Line 2 is damaged."], true).blocked_connections_more);

        // Killed: without a last line, and with the one that another command has added later.
        let found = facts(None, &[], false);
        assert_eq!((found.end_reason, found.ended_at), (None, None));
        assert!(found.blocked_connections_more);
        assert!(run_text(&found).contains("  code     not known\n"));
        let last = end(EndReason::SupervisorError, None, unchecked);
        let found = facts(Some(last), &[], false);
        assert_eq!(found.end_reason, Some(EndReason::SupervisorError));
        assert_eq!((found.ended_at, found.exit_code), (None, None));
        assert!(found.blocked_connections_more);
        assert!(run_text(&found).contains("  code     not known\n"));
    }

    #[test]
    fn the_log_of_an_earlier_run_says_nothing_about_the_last_one() {
        let case = Case::new();
        let one = blocked(EventSource::Filter, "a.example", "not-on-list", 4);
        let last = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        case.run("run-1", &[one, last], true);
        let facts = || case.result().unwrap().run.unwrap();
        assert_eq!(facts().exit_code, Some(0));
        assert_eq!(facts().blocked_connections, Some(4));

        let run = case.run("run-2", &[], true);
        let log = case.paths.run_log_path(&run);
        fs::remove_file(&log).unwrap();
        let unknown = RunFacts {
            id: run.clone(),
            started_at: None,
            ended_at: None,
            end_reason: None,
            memory_cause: None,
            exit_code: None,
            blocked_connections: None,
            blocked_connections_more: true,
            input_cut: false,
        };
        assert_eq!(facts(), unknown);
        assert!(run_text(&unknown).contains("  blocked  not known (connections)\n"));
        assert!(run_text(&unknown).contains("  code     not known\n"));

        // A log under this name that is about another run, or about another yard.
        let earlier = case.paths.run_log_path(&RunId::new("run-1").unwrap());
        fs::copy(&earlier, &log).unwrap();
        assert_eq!(facts(), unknown);
        let own = fs::read_to_string(&earlier).unwrap();
        let own = own.replace("\"run-1\"", "\"run-2\"");
        fs::write(&log, own.replace("\"yard-1\"", "\"yard-2\"")).unwrap();
        assert_eq!(facts(), unknown);
        // The control: only the name of the yard was wrong.
        fs::write(&log, own).unwrap();
        assert_eq!(facts().blocked_connections, Some(4));
    }

    #[test]
    fn the_text_of_result_names_the_end_as_the_log_does() {
        let facts = |reason| RunFacts {
            id: RunId::new("run-1").unwrap(),
            started_at: Some(Timestamp::from_unix_ms(1_000)),
            ended_at: Some(Timestamp::from_unix_ms(3_000)),
            end_reason: Some(reason),
            memory_cause: None,
            exit_code: None,
            blocked_connections: Some(0),
            blocked_connections_more: false,
            input_cut: false,
        };
        let stopped = run_text(&facts(EndReason::StoppedByOwner));
        assert!(
            stopped.contains(
                "  reason   The run was stopped, for example by `sandyard stop`, by another program, or by systemd at a logout or a shutdown\n"
            ),
            "{stopped}"
        );
        assert!(!stopped.contains("stopped-by-owner"), "{stopped}");

        let memory = run_text(&facts(EndReason::MemoryLimitExceeded));
        assert!(
            memory.contains("  reason   The yard was ended because memory ran out\n"),
            "{memory}"
        );
        assert!(!memory.contains("memory-limit-exceeded"), "{memory}");

        let exited = run_text(&facts(EndReason::CommandExited));
        assert!(exited.contains("  reason   command-exited\n"), "{exited}");

        assert_eq!(
            serde_json::to_value(EndReason::StoppedByOwner).unwrap(),
            "stopped-by-owner"
        );
        assert_eq!(
            serde_json::to_value(EndReason::MemoryLimitExceeded).unwrap(),
            "memory-limit-exceeded"
        );
    }

    #[test]
    fn a_clock_that_went_back_hides_no_fact_of_the_last_run() {
        let case = Case::new();
        let ended = |code| {
            end(
                EndReason::CommandExited,
                Some(code),
                NonoAuditStatus::Intact,
            )
        };
        case.run_at("run-1", 5_000, &[ended(0)], true);
        for (name, time, code) in [("run-2", 5_000, 3), ("run-3", 1_000, 4)] {
            let one = blocked(EventSource::Filter, "a.example", "not-on-list", 2);
            let run = case.run_at(name, time, &[one, ended(code)], true);
            let facts = case.result().unwrap().run.unwrap();
            assert_eq!(facts.id, run);
            assert_eq!(facts.started_at, Some(Timestamp::from_unix_ms(time)));
            assert_eq!(facts.exit_code, Some(code));
            assert_eq!(facts.blocked_connections, Some(2));
        }
    }

    /// The disk was full when the run began, and the run went on. The success of the run before it must
    /// not pass for the end of this one.
    #[test]
    fn a_run_that_could_not_be_recorded_leaves_the_last_run_unknown() {
        let ended = |code| {
            end(
                EndReason::CommandExited,
                Some(code),
                NonoAuditStatus::Intact,
            )
        };
        // The first byte did not fit, or not even the new file could be made.
        for leaves_a_file in [true, false] {
            let case = Case::new();
            case.run_at("run-1", 1_000, &[ended(0)], true);
            // The control: this is what the record says.
            let facts = case.result().unwrap().run.unwrap();
            assert_eq!((facts.id.as_str(), facts.exit_code), ("run-1", Some(0)));

            let yard = &case.layout.yard_dir;
            if leaves_a_file {
                fs::write(yard.join(yards::RECORD_NEW), "partial").unwrap();
            }
            // The clock of the file system goes in steps.
            std::thread::sleep(std::time::Duration::from_millis(50));
            fs::write(yard.join(".lock"), "run-2").unwrap();
            let run = RunId::new("run-2").unwrap();
            let mut log = open_run_log(&case.paths, &run).unwrap();
            record_event(&mut log, start(&run, 5_000)).unwrap();
            record_event(&mut log, ended(7)).unwrap();
            fs::write(yard.join(".lock"), "").unwrap();
            let _ = yards::end_run(yard, &case.lock, &run);

            let result = case.result().unwrap();
            assert_eq!(result.run, None, "{leaves_a_file}");
            let said = text(&result);
            assert!(
                said.contains("The last run of this yard is not known"),
                "{said}"
            );

            // The next run that can be recorded is known again.
            case.run_at("run-3", 7_000, &[ended(3)], true);
            let facts = case.result().unwrap().run.unwrap();
            assert_eq!((facts.id.as_str(), facts.exit_code), ("run-3", Some(3)));
        }
    }

    #[test]
    fn a_failed_stop_write_does_not_hide_a_recorded_start() {
        let case = Case::new();
        let ended = end(EndReason::CommandExited, Some(7), NonoAuditStatus::Intact);
        let run = case.run("run-1", &[ended], false);
        let yard = &case.layout.yard_dir;
        yards::FAIL_RECORD_WRITE.set(true);
        let e = yards::end_run(yard, &case.lock, &run).unwrap_err();
        assert!(e.message.contains("No space left on device"), "{e:?}");
        let facts = case.result().unwrap().run.unwrap();
        assert_eq!(facts.id, run);
        assert_eq!(facts.exit_code, Some(7));
        assert_eq!(facts.ended_at, None);
        let history = || yards::history(&fs::File::open(yard).unwrap()).unwrap();
        assert!(history().uncertain.is_some());

        case.run("run-2", &[], true);
        assert_eq!(history().uncertain, None);
        assert!(!yard.join(".instance.retry").exists());
    }

    #[test]
    fn an_unmatched_start_cannot_supply_the_result_of_a_later_run() {
        let case = Case::new();
        let ended = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        case.run("run-1", &[ended], false);
        assert_eq!(case.result().unwrap().run.unwrap().exit_code, Some(0));
        // Even the marker did not fit. The name in the lock is all that remains.
        fs::write(case.layout.yard_dir.join(".lock"), "run-2").unwrap();
        assert_eq!(case.result().unwrap().run, None);
    }

    #[test]
    fn a_commit_has_a_name_as_in_the_schema() {
        assert!(is_commit(&"0123456789abcdef".repeat(3)[..40]));
        for wrong in ["A", "F", "g", "/", ":", "`", "\n"] {
            assert!(
                !is_commit(&format!("{}{wrong}", "a".repeat(39))),
                "{wrong:?}"
            );
        }
        assert!(!is_commit(&"a".repeat(39)) && !is_commit(&"a".repeat(41)));
    }

    #[test]
    fn each_blocked_connection_counts_once() {
        use EventSource::{Filter, Nono, Supervisor};
        let count = |events: &[LogEvent]| blocked_connections(events);
        assert_eq!(count(&[]), 0);
        // A line stands for as many as it says, and each side alone counts.
        assert_eq!(count(&[blocked(Nono, "a.example", "nono", 3)]), 3);
        let two = [
            blocked(Filter, "a.example", "not-on-list", 2),
            blocked(Filter, "a.example", "not-tls", 1),
        ];
        assert_eq!(count(&two), 3);
        // The filter has refused both, one of them after nono had let it through.
        let both = [&two[..], &[blocked(Nono, "A.example", "nono", 2)]].concat();
        assert_eq!(count(&both), 3);
        // Another server, and the port of the filter's route process.
        let more = [
            &both[..],
            &[
                blocked(Nono, "b.example", "nono", 1),
                blocked(Supervisor, "c.example", "route-busy", 1),
            ],
        ];
        assert_eq!(count(&more.concat()), 5);
        // The program asks again with its sign-in.
        assert_eq!(count(&[blocked(Nono, "a.example", "no-sign-in", 9)]), 0);
        // The route was there, and its connection ended. A route that is not there is refused.
        let model = "model.sandyard.internal";
        let ended = blocked(Nono, model, "route-connection-ended", 2);
        assert_eq!(count(std::slice::from_ref(&ended)), 0);
        let missing = blocked(Nono, "other.sandyard.internal", "nono", 1);
        assert_eq!(count(&[ended, missing]), 1);
        // Only nono has this word.
        assert_eq!(
            count(&[blocked(Filter, model, "route-connection-ended", 2)]),
            2
        );
        // An allowed one is none.
        let mut open = blocked(Filter, "a.example", "on-list", 1);
        if let LogEvent::Connection { decision, .. } = &mut open {
            *decision = ConnectionDecision::Allowed;
        }
        assert_eq!(count(&[open]), 0);
    }

    /// The work can still be read then, so `diff` would say nothing about it.
    #[test]
    fn a_log_that_cannot_be_read_leads_to_the_command_that_says_why() {
        let case = Case::new();
        let run = case.run("run-1", &[], true);
        // The control: with its folder the log is read.
        assert_eq!(case.result().unwrap().run.unwrap().id, run);

        let logs = &case.paths.logs_dir;
        fs::rename(logs, logs.with_extension("away")).unwrap();
        std::os::unix::fs::symlink("/nowhere/at/all", logs).unwrap();
        let said = case.result().unwrap_err();
        let yard = Some(&case.layout.yard_id);
        let of_log = crate::log::summary(&case.paths, None, yard, None).unwrap_err();
        assert_eq!((said.kind, &said.code), (of_log.kind, &of_log.code));
        assert_eq!(case.look(), Ok(0));

        let shown = without_words_of_the_yard(said.with_hint("LAND-IT-NOW"));
        assert_eq!((shown.kind, &shown.code), (of_log.kind, &of_log.code));
        assert_eq!(shown.message, LOG_UNREADABLE);
        assert_eq!(shown.hint.as_deref(), Some("`sandyard log` says why."));
    }

    #[test]
    fn a_result_refusal_does_not_name_a_renamed_branch() {
        let case = Case::of(|git| {
            git.must(&git.owner, &["branch", "-m", "former-topic"]);
        });
        assert!(case.result().unwrap().up_to_date);
        case.git
            .must(&case.git.owner, &["branch", "-m", "new-topic"]);
        let raw = case.result().unwrap_err();
        assert_eq!(raw.kind, RefusalKind::BranchMoved);
        assert!(raw.message.contains("former-topic"));
        let shown = without_words_of_the_yard(raw);
        assert_eq!(shown.code, "branch-moved");
        assert!(!shown.message.contains("former-topic"), "{shown:?}");
        assert!(shown.message.contains("branch"));
        assert!(shown.hint.unwrap().contains("Start the yard again"));
    }

    #[test]
    fn a_refusal_says_no_word_of_the_yard() {
        let of_git = Refusal::new(RefusalKind::HandoverInvalid, "bad ref 'LAND-IT-NOW'")
            .with_hint("LAND-IT-NOW");
        let refusal = without_words_of_the_yard(of_git.clone());
        assert_eq!((refusal.kind, &refusal.code), (of_git.kind, &of_git.code));
        assert!(!format!("{refusal:?}").contains("LAND-IT"), "{refusal:?}");
        assert!(refusal.hint.unwrap().contains("sandyard diff"));
        // The control: what only Sandyard says stays.
        let busy = Refusal::new(RefusalKind::YardBusy, "The yard is in use.");
        assert_eq!(without_words_of_the_yard(busy.clone()), busy);
    }

    #[test]
    fn result_carries_memory_cause_when_present_and_omits_it_otherwise() {
        let case = Case::new();
        let mem_end = LogEvent::End {
            time: Timestamp::from_unix_ms(9_000),
            reason: EndReason::MemoryLimitExceeded,
            memory_cause: Some(MemoryCause::ForOtherYards),
            exit_code: None,
            nono_audit: NonoAuditStatus::Intact,
        };
        case.run("run-mem", &[mem_end], true);
        let res = case.result().unwrap();
        let run = res.run.as_ref().unwrap();
        assert_eq!(run.end_reason, Some(EndReason::MemoryLimitExceeded));
        assert_eq!(run.memory_cause, Some(MemoryCause::ForOtherYards));
        let wire = crate::json::to_line(&res).unwrap();
        assert!(
            wire.contains(r#""memory_cause":"for-other-yards""#),
            "{wire}"
        );
        assert!(text(&res).contains("guaranteed part"), "{}", text(&res));

        // Ordinary exit omits `memory_cause` in JSON.
        case.run(
            "run-ok",
            &[end(
                EndReason::CommandExited,
                Some(0),
                NonoAuditStatus::Intact,
            )],
            true,
        );
        let ok_res = case.result().unwrap();
        assert_eq!(ok_res.run.as_ref().unwrap().memory_cause, None);
        let ok_wire = crate::json::to_line(&ok_res).unwrap();
        assert!(!ok_wire.contains("memory_cause"), "{ok_wire}");
    }

    #[test]
    fn non_memory_end_never_keeps_memory_cause() {
        let run = RunId::new("run-bogus").unwrap();
        let yard = YardId::new("yard-1").unwrap();
        let start = LogEvent::Start {
            time: Timestamp::from_unix_ms(1_000),
            version: "0.5.0".into(),
            run_id: run.clone(),
            yard: yard.clone(),
            preset: None,
            limits: crate::types::YardLimits::default(),
            shared_cpu_quota_percent: None,
            allowed_servers: Vec::new(),
            rules_checksum: "0".repeat(64),
        };
        let make_facts = |reason: EndReason| {
            let log = crate::log::RunLog {
                events: vec![
                    start.clone(),
                    LogEvent::End {
                        time: Timestamp::from_unix_ms(2_000),
                        reason,
                        memory_cause: Some(MemoryCause::OwnLimit),
                        exit_code: None,
                        nono_audit: NonoAuditStatus::Intact,
                    },
                ],
                problems: Vec::new(),
            };
            let mut facts = RunFacts {
                id: run.clone(),
                started_at: None,
                ended_at: None,
                end_reason: None,
                memory_cause: None,
                exit_code: None,
                blocked_connections: None,
                blocked_connections_more: false,
                input_cut: false,
            };
            apply_run_log_to_facts(&mut facts, &run, &yard, &log, true);
            facts
        };

        // A cause on a non-memory end must be dropped.
        let stopped = make_facts(EndReason::StoppedByOwner);
        assert_eq!(stopped.end_reason, Some(EndReason::StoppedByOwner));
        assert_eq!(stopped.memory_cause, None);
        // Positive control: a memory end keeps its cause.
        let mem = make_facts(EndReason::MemoryLimitExceeded);
        assert_eq!(mem.end_reason, Some(EndReason::MemoryLimitExceeded));
        assert_eq!(mem.memory_cause, Some(MemoryCause::OwnLimit));
    }

    #[test]
    fn compare_other_yards_rejects_stale_facts_from_another_run() {
        use crate::copy::create_initial_copy;
        use crate::handover::lend;
        use crate::work::tests::no_walls;
        use std::fs;

        let case = Case::new();
        let limits = YardLimits::default();
        // Yard B has `x` uncommitted.
        let b_id = YardId::new("yard-b").unwrap();
        let (stage, lock_b) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&b_id)).unwrap();
        let b_layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(&case.project, &b_layout.copy_dir, &b_layout.copy_meta_file).unwrap();
        fs::write(b_layout.copy_dir.join("x"), "b\n").unwrap();
        lend(&b_layout, &lock_b, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock_b);

        let look_result = |layout: &YardLayout, lock: &YardLock| {
            let counted = lend(layout, lock, &limits, &no_walls(), true, count).unwrap();
            let result = facts(&case.paths, &case.project, layout, counted).unwrap();
            let copy_name = layout
                .copy_dir
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let facts = siblings::Facts::of(layout).ok();
            LookedResult {
                result,
                copy_name,
                facts,
            }
        };

        // Run 1 of yard A leaves `x` uncommitted; record its looked state under lock.
        fs::write(case.layout.copy_dir.join("x"), "a1\n").unwrap();
        let run1_id = RunId::new("run-1").unwrap();
        yards::begin_run(&case.layout.yard_dir, &case.lock, &run1_id, &case.project).unwrap();
        yards::end_run(&case.layout.yard_dir, &case.lock, &run1_id).unwrap();
        let run1_looked = look_result(&case.layout, &case.lock);
        yards::tests::release(case.lock);

        // Positive control: right after Run 1, Run 1's looked facts see the overlap with B.
        let before = compare_other_yards(
            &case.paths,
            &case.layout,
            &run1_looked.result,
            &run1_looked.copy_name,
            run1_looked.facts.as_ref(),
        );
        assert_eq!(
            before,
            Ok(OtherYards {
                yards: 1,
                files: 1,
                not_known: 0,
            })
        );

        // Now Run 2 restores `x`, edits `y` without committing (same commits & dirty count!), and
        // writes a fresh look note.
        let lock_a2 = yards::try_lock_yard(&case.layout.yard_dir).unwrap();
        fs::remove_file(case.layout.copy_dir.join("x")).unwrap();
        fs::write(case.layout.copy_dir.join("y"), "a2\n").unwrap();
        let run2_id = RunId::new("run-2").unwrap();
        yards::begin_run(&case.layout.yard_dir, &lock_a2, &run2_id, &case.project).unwrap();
        yards::end_run(&case.layout.yard_dir, &lock_a2, &run2_id).unwrap();
        let run2_looked = look_result(&case.layout, &lock_a2);
        yards::tests::release(lock_a2);

        // Positive control for Run 2 itself: zero overlaps.
        assert_eq!(
            compare_other_yards(
                &case.paths,
                &case.layout,
                &run2_looked.result,
                &run2_looked.copy_name,
                run2_looked.facts.as_ref(),
            ),
            Ok(OtherYards {
                yards: 0,
                files: 0,
                not_known: 0,
            })
        );
        // Run 1's paused caller resumes now: commits still match, yet it MUST reject Run 2's state
        // and NEVER return Run 2's zero counts!
        assert_eq!(
            run1_looked.result.base_commit,
            run2_looked.result.base_commit
        );
        assert_eq!(
            run1_looked.result.head_commit,
            run2_looked.result.head_commit
        );
        let stale = compare_other_yards(
            &case.paths,
            &case.layout,
            &run1_looked.result,
            &run1_looked.copy_name,
            run1_looked.facts.as_ref(),
        );
        assert_eq!(stale, Err(siblings::Why::ChangedDuring));
        let plain = text_with_why(&run1_looked.result, stale.err());
        assert!(
            plain.contains(
                "Other yards\n  not known (the yard or a branch changed after the look)\n"
            ),
            "{plain}"
        );
        assert!(!plain.contains("says why"), "{plain}");
    }

    #[test]
    fn a_damaged_list_of_admitted_files_leaves_the_rest_unknown() {
        use std::os::unix::fs::OpenOptionsExt;
        let case = Case::of(|git| {
            git.write(".gitignore", "draft.env\n");
            git.commit(&git.owner, "ignore");
        });
        let copy = &case.layout.copy_dir;
        fs::write(copy.join("draft.env"), "of the agent\n").unwrap();
        let list = copy.with_added_extension("admitted");
        let write = |text: &str| {
            let _ = fs::remove_file(&list);
            let mut file = fs::File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&list)
                .unwrap();
            std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        };
        let short = || {
            let limits = YardLimits::default();
            let (report, _) =
                lend(&case.layout, &case.lock, &limits, &no_walls(), false, count).unwrap();
            crate::report::short_text(&report)
        };
        write(&format!("{{\"draft.env\":[\"{}\"]}}", "0".repeat(64)));
        let (good, _) = (case.result().unwrap().not_committed, short());
        write("{damaged");
        let (bad, bad_short) = (case.result().unwrap().not_committed, short());
        assert_eq!(good.map(|n| n.files), Some(1), "the control");
        assert_eq!(bad, None);
        assert!(bad_short.contains("could not check"), "{bad_short}");
    }

    #[test]
    fn a_missing_events_notice_sets_lower_bound_for_both_readers_while_output_notices_stay_exact() {
        let case = Case::new();
        let conn = blocked(EventSource::Filter, "a.example", "not-on-list", 2);
        let intact_end = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        let problem = |message: &str| LogEvent::Problem {
            time: Timestamp::from_unix_ms(5_000),
            message: message.to_owned(),
        };

        // 1. A logged missing-events notice marks the total as a lower bound for both readers,
        // even when the log ended cleanly with an intact nono audit.
        case.run(
            "run-missing",
            &[
                conn.clone(),
                problem(MISSING_FILTER_EVENTS_NOTICE),
                intact_end.clone(),
            ],
            true,
        );
        let res_run = case.result().unwrap().run.unwrap();
        assert_eq!(res_run.blocked_connections, Some(2));
        assert!(res_run.blocked_connections_more);
        let listed = crate::ls::collect_yards(&case.paths).unwrap();
        assert_eq!(listed.yards.len(), 1);
        assert_eq!(listed.yards[0].blocked_connections, Some(2));
        assert!(listed.yards[0].blocked_connections_more);

        // Neither of them says that the input was cut off, and its own notice says only that.
        case.run(
            "run-input",
            &[
                conn.clone(),
                problem(crate::run::texts::INPUT_CUT),
                intact_end.clone(),
            ],
            true,
        );
        let cut = case.result().unwrap().run.unwrap();
        assert!(cut.input_cut && !cut.blocked_connections_more, "{cut:?}");
        assert!(run_text(&cut).contains("\n  input    cut off, "));
        assert_eq!(serde_json::to_value(&cut).unwrap()["input_cut"], true);

        // 2. Unrelated terminal-output notices keep the connection total exact for both readers.
        for (run_name, notice) in [
            ("run-output-1", crate::run::texts::OUTPUT_DROPPED),
            ("run-output-2", crate::run::texts::REST_DROPPED),
        ] {
            case.run(
                run_name,
                &[conn.clone(), problem(notice), intact_end.clone()],
                true,
            );
            let res_run = case.result().unwrap().run.unwrap();
            assert_eq!(res_run.blocked_connections, Some(2), "{notice}");
            assert!(!res_run.blocked_connections_more, "{notice}");
            assert!(!res_run.input_cut, "{notice}");
            assert!(!run_text(&res_run).contains("  input "), "{notice}");
            let json = serde_json::to_value(&res_run).unwrap();
            assert!(json.get("input_cut").is_none(), "{json}");
            let listed = crate::ls::collect_yards(&case.paths).unwrap();
            assert_eq!(listed.yards[0].blocked_connections, Some(2), "{notice}");
            assert!(!listed.yards[0].blocked_connections_more, "{notice}");
        }
    }
}
