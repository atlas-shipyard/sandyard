//! `sandyard result`: what a stopped yard has left, as facts for a program or a person.
//!
//! **It is no review.** It writes nothing about the yard, so `land` still takes exactly what `diff`
//! has shown, and an earlier review stays in force.
//!
//! **It says no word that the yard has chosen.** There are only numbers, commit numbers, times, names
//! that Sandyard has made, and words of Sandyard: no file, branch, message or server.
pub mod compare;

use crate::{
    handover::{Checked, owner_tip, with_checked_commits},
    land,
    log::RunLog,
    nono::KeptNono,
    printed::here,
    report::{review_is_of, review_matches},
    rules::validate_server_target,
    safe_git::{Input, SafeGit},
    siblings,
    test::record::{self, Last},
    types::*,
    yards::{self, YardLock},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::Path,
    time::Instant,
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
    /// The worktree of the owner that this copy belongs to, with the same number as in the log. `None` only
    /// inside the offline service, like the next two: [`outside`] says all three.
    pub worktree_id: Option<WorktreeId>,
    /// The commit of the owner that the agent's work continues.
    pub base_commit: String,
    pub head_commit: String,
    /// The same numbers as in `diff`.
    pub commits: usize,
    pub files_changed: usize,
    /// The agent's work has the present commit of the owner's branch.
    pub up_to_date: bool,
    /// `diff` has shown exactly these commits, from `base_commit` to `head_commit`, as `land` asks for it.
    /// Never from the offline service. Also false when nobody can tell.
    pub shown_by_diff: bool,
    /// Whether the owner's branch has `head_commit`, whoever has brought it there. Never from the offline
    /// service. `None` when nobody can tell.
    pub on_your_branch: Option<bool>,
    /// What is in the copy and in no commit. When unknown, a successful `diff` says why.
    pub not_committed: Option<NotCommitted>,
    /// Counts from comparing this yard against other yards of the same project. Always `None`
    /// inside the offline service; populated by [`collect`] after the service has ended, and
    /// `None` whenever this yard's own look is not known or the yards list could not be read.
    pub other_yards: Option<OtherYards>,
    /// `None` when no run of the yard is recorded, or when nobody knows which one was the last.
    pub run: Option<RunFacts>,
    /// The last test of this commit and base. No field when no test is recorded, `null` when the last one
    /// does not count now. Never from the offline service, which has read the work of the yard.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "record::there"
    )]
    pub last_test: Option<Option<record::LastTest>>,
    /// What the last `land` of this copy knew then, and not what the branch has now. No field when no landing is
    /// recorded. Never from the offline service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_landing: Option<LastLanding>,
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

/// Internal reply from the offline service for [`look_until_settled`], with the state in which it has seen
/// the yard under its lock, and the owner's branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LookedResult {
    pub result: YardResult,
    pub copy_name: String,
    pub facts: Option<siblings::Facts>,
    /// Where the owner's branch ended. The base of the work follows from it.
    pub owner_tip: String,
    /// The note of this look for other yards, only when the service could not save it, for example on a full
    /// disk.
    #[serde(default)]
    pub note: Option<siblings::Note>,
    /// That note was too large for the answer, so it was left out, and the overlap is not known.
    #[serde(default)]
    pub note_too_large: bool,
}

/// Only a note that could not be saved goes with the answer, which has a smaller limit than a note.
fn unsaved_note(layout: &YardLayout, checked: &Checked) -> Option<siblings::Note> {
    let saved = siblings::read_note(layout).ok();
    checked
        .note()
        .filter(|note| saved.as_ref() != Some(*note))
        .cloned()
}

/// A note can name many files with long names. Without it the answer still has the counts.
fn fit_the_note(looked: &mut LookedResult) {
    if looked.note.is_some() && !crate::offline::fits_a_reply(looked) {
        looked.note = None;
        looked.note_too_large = true;
    }
}

/// Only for the offline service, under its lock of the yard.
pub(crate) fn facts_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<LookedResult> {
    yards::check_run_copy(layout, None)?;
    let (counted, owner_tip, note) =
        with_checked_commits(layout, lock, limits, binary, true, |checked| {
            let note = unsaved_note(layout, checked);
            Ok((count(checked)?, checked.owner_tip.clone(), note))
        })?;
    let mut looked = LookedResult {
        result: facts(paths, project, layout, counted)?,
        copy_name: file_name(layout).to_owned(),
        facts: siblings::Facts::of(layout).ok(),
        owner_tip,
        note,
        note_too_large: false,
    };
    fit_the_note(&mut looked);
    Ok(looked)
}

/// The name of the folder of the copy.
fn file_name(layout: &YardLayout) -> &str {
    let name = layout.copy_dir.file_name();
    name.and_then(|name| name.to_str()).unwrap_or_default()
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
        worktree_id: None,
        base_commit: report.base_commit,
        head_commit: report.head_commit,
        commits: report.commits.len(),
        files_changed: report.files_changed,
        up_to_date,
        // The work of the yard was read here, so this service says nothing about the review and the branch.
        shown_by_diff: false,
        on_your_branch: None,
        not_committed: match report.left.unknown {
            Some(_) => None,
            None => Some(NotCommitted {
                files: report.uncommitted_in_yard,
                files_more: report.more_uncommitted,
                hidden: report.left.hidden,
                nested: report.left.nested,
                unfinished: report.left.unfinished
                    || crate::work::has_more_to_do(&layout.copy_dir).unwrap_or(true),
                ignored: report.left.ignored,
            }),
        },
        // Never computed inside the offline service, so the service never learns other yards.
        other_yards: None,
        run: last_run(paths, project, layout)?,
        last_test: None,
        last_landing: None,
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
    collect_with(paths, project, yard, false).map(|(result, ..)| result)
}

/// The facts, why nobody knows the overlap with the other yards, the last test for a person, and whether the
/// look has settled. If not, what the service has said was so at the last look, and may not be so now.
type Answer = (YardResult, Option<siblings::Why>, Option<Last>, bool);

/// The facts about the yard, for both forms of the command.
fn collect_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    list_names: bool,
) -> SandyardResult<Answer> {
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let layout = if list_names {
        yards::find_existing_yard(paths, &project, None, yard)?
    } else {
        yards::find_existing_yard_without_names(paths, &project, None, yard)?
    };
    let begin = Instant::now();
    let mut is_first = true;
    look_until_settled(paths, &project, &layout, || {
        // A later look has only the rest of the time, and does not wait for whoever holds the yard.
        let spent = (!std::mem::take(&mut is_first)).then(|| begin.elapsed());
        if spent.is_some() && yards::is_in_use(&layout.yard_dir).unwrap_or(false) {
            return Err(yards::busy());
        }
        crate::offline::result(paths, &layout.yard_id, &project.worktree_root, spent)
            .map_err(without_words_of_the_yard)
    })
}

/// How often `result` looks at the yard at most.
const LOOKS: usize = 3;

/// Everything that an answer rests on is the same before the look into the yard and after the last question
/// outside. Otherwise all of it is asked again, a few times. After that the facts that may be old are not known.
/// A change that somebody takes back in between is not seen.
fn look_until_settled(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    mut look: impl FnMut() -> SandyardResult<LookedResult>,
) -> SandyardResult<Answer> {
    use siblings::Why;
    let mut last = None;
    let mut before = Stamp::of(layout);
    for _ in 0..LOOKS {
        let looked = match look() {
            Ok(looked) => checked(layout, looked)?,
            Err(e)
                if last.is_some()
                    && (e.kind == RefusalKind::YardBusy
                        || e.code == crate::offline::OUT_OF_TIME) =>
            {
                break;
            }
            Err(e) => return Err(e),
        };
        // Without a time of birth of the copy, this could be another folder with the same number. Another look
        // says the same.
        let seen = looked.facts.as_ref();
        if !seen.is_some_and(|facts| facts.is_of_same_copy(facts)) {
            return not_known(project, layout, looked.result, Why::CannotBeRead);
        }
        let answer = match &before {
            Some(now) if now.is_of(layout, &looked) => {
                Some(answer(paths, project, layout, &looked, now)?)
            }
            _ => None,
        };
        let after = Stamp::of(layout);
        last = Some(match answer {
            Some(answer) if before == after => {
                // Only the comparison has seen a change. It is made again, and at the last look nobody knows it.
                if answer.1 != Some(Why::ChangedDuring) {
                    return Ok(answer);
                }
                answer
            }
            _ => {
                let why = match (&before, &after) {
                    (Some(_), Some(_)) => Why::ChangedDuring,
                    _ => Why::CannotBeRead,
                };
                not_known(project, layout, looked.result, why)?
            }
        });
        before = after;
    }
    last.ok_or_else(|| crate::offline::invalid("The offline yard gave no result."))
}

/// The service has read the work of the yard, so its answer is not simply trusted.
fn checked(layout: &YardLayout, looked: LookedResult) -> SandyardResult<LookedResult> {
    let result = &looked.result;
    if result.yard != layout.yard_id
        || !is_commit(&result.base_commit)
        || !is_commit(&result.head_commit)
    {
        return Err(crate::offline::invalid("The offline yard gave no result."));
    }
    Ok(looked)
}

/// Everything outside the yard on which an answer rests. Each command of Sandyard that changes an answer
/// changes one of these, and so does the owner's Git.
#[derive(PartialEq, Eq)]
struct Stamp {
    /// With the last run, and the stamp of the lock.
    facts: siblings::Facts,
    meta: CopyMetadata,
    /// Where the owner's branch ends.
    tip: String,
    /// Where the history of the project is cut off, if somebody can read that.
    cut: Option<siblings::Cut>,
    /// The two commits of the last `diff` in any worktree of the yard.
    shown: Option<Vec<u8>>,
    test: Option<Option<record::Record>>,
}

impl Stamp {
    /// Nothing if a part cannot be read, also when a command replaces the note just then.
    fn of(layout: &YardLayout) -> Option<Self> {
        let meta = land::read_note(&layout.copy_meta_file).ok()?;
        let shown = ["rev-parse", "refs/heads/base", "refs/heads/review"];
        let shown = SafeGit::own(&layout.review_repo_dir).args(shown).run();
        Some(Self {
            facts: siblings::Facts::of(layout).ok()?,
            tip: owner_tip(&meta).ok()?,
            cut: siblings::Cut::of(&meta.place.common_dir).ok(),
            shown: shown
                .ok()
                .filter(|git| git.status_code == 0)
                .map(|git| git.stdout),
            test: record::read(layout).ok(),
            meta,
        })
    }

    /// Whether the service has seen the yard and the branch like this.
    fn is_of(&self, layout: &YardLayout, looked: &LookedResult) -> bool {
        looked.facts.as_ref() == Some(&self.facts)
            && looked.owner_tip == self.tip
            && looked.copy_name == file_name(layout)
    }
}

/// Adds what only the outside can say. Whatever the service has put in those places is replaced.
fn answer(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    looked: &LookedResult,
    now: &Stamp,
) -> SandyardResult<Answer> {
    let mut result = looked.result.clone();
    let (base, head) = (&result.base_commit, &result.head_commit);
    let last = record::last(layout, Some(&now.facts), head, base);
    result.last_test = last.as_ref().map(|last| last.facts(false));
    // The same as `land` asks. After a merge by hand the work continues a newer commit than the one in the note,
    // and `diff` has not shown it from there.
    result.shown_by_diff = now.meta.base_commit == *base
        && now.shown.as_deref() == Some(format!("{base}\n{head}\n").as_bytes())
        && review_matches(&now.meta, head)
        && review_is_of(&now.meta, &layout.yard_id);
    result.on_your_branch = is_on_branch(now, head, base);
    // A damaged record can name another yard or worktree. This copy belongs to these two.
    let is_from_here = |facts: &LandingFacts| {
        facts.yard == layout.yard_id && facts.worktree_id.as_str() == project.worktree_id
    };
    result.last_landing = match &now.meta.last_landing {
        // Git has begun a landing, and nobody has noted its end. Then an older record is not that of the last
        // one.
        _ if now.meta.landing_started.is_some() => Some(LastLanding::NotKnown(())),
        Some(LastLanding::Recorded(facts)) if !is_from_here(facts) => {
            Some(LastLanding::NotKnown(()))
        }
        last => last.clone(),
    };
    result.worktree_id = Some(WorktreeId::new(&project.worktree_id)?);
    let other = match looked.note_too_large {
        // The saved note can be older, and the one of this look did not fit into the answer.
        true => compare_other_yards(paths, layout, &result, None, now).map_err(|why| match why {
            siblings::Why::ChangedDuring => siblings::Why::CannotBeRead,
            why => why,
        }),
        false => compare_other_yards(paths, layout, &result, looked.note.as_ref(), now),
    };
    result.other_yards = other.as_ref().ok().copied();
    Ok((result, other.err(), last, true))
}

/// The same when nobody knows it. What the service has counted was so at its last look.
fn not_known(
    project: &ProjectIdentity,
    layout: &YardLayout,
    mut result: YardResult,
    why: siblings::Why,
) -> SandyardResult<Answer> {
    let last = record::last(layout, None, &result.head_commit, &result.base_commit);
    let last = last.map(|last| match why {
        siblings::Why::ChangedDuring => Last::NotTested(HAS_CHANGED),
        _ => last,
    });
    result.last_test = last.as_ref().map(|last| last.facts(false));
    result.shown_by_diff = false;
    result.on_your_branch = None;
    result.last_landing = Some(LastLanding::NotKnown(()));
    result.worktree_id = Some(WorktreeId::new(&project.worktree_id)?);
    result.other_yards = None;
    Ok((result, Some(why), last, false))
}

const HAS_CHANGED: &str = "nobody knows whether the last test counts, because the yard or your branch changed \
    during the look. Run `sandyard result` again.";

/// Whether the owner's branch has this commit now, which continues `base`. Nothing when Git cannot read the
/// history, or when it is shortened and a "no" could be wrong.
fn is_on_branch(now: &Stamp, commit: &str, base: &str) -> Option<bool> {
    let git = |args: &[&str], input: String| {
        let git = SafeGit::owner(&now.meta.place).args(args);
        let answer = git.input(Input::Bytes(input.into())).run().ok()?;
        // An object that Git cannot read counts as missing for it, and only this output says so.
        (answer.status_code == 0 && answer.stderr.is_empty()).then_some(answer.stdout)
    };
    let is_missing = || {
        let ask = ["cat-file", "--batch=%(objectname)"];
        let found = git(&ask, format!("{commit}\n"))?;
        Some(found == format!("{commit} missing\n").as_bytes())
    };
    let tip = &*now.tip;
    let has = if is_missing()? {
        #[cfg(test)]
        tests::meanwhile("a missing commit");
        // The branch can have it all the same, and only the object is gone. Git stops at such a gap when it
        // walks over all that the branch has since the base. Behind the base this commit cannot be.
        let since = ["rev-list", "--count", tip, "--not", base, "--"];
        git(&since, String::new())?;
        // Somebody can have brought it back before the walk.
        if !is_missing()? {
            return None;
        }
        false
    } else {
        // Every commit between the two must be readable for this. The other way round, Git passes over a commit
        // of the branch that is missing.
        let between = ["rev-list", "--ancestry-path", "--max-count=1", tip, "--not"];
        let between = git(&[&between[..], &[commit, "--"]].concat(), String::new())?;
        tip == commit || !between.is_empty()
    };
    let is_whole = now.cut == Some(siblings::Cut::default());
    (has || is_whole).then_some(has)
}

/// Compares this yard's files against other yards of the same project using [`siblings::compare`],
/// outside the offline service and outside every yard, returning only the three counts
/// (`yards`, `files`, `not_known`) and never any yard or file name.
///
/// Returns `Err(why)` (`null` in JSON) whenever the yard is in use, its note is missing/stale/unreadable
/// or does not cover the reported commits, its own look was incomplete, the yards list could not be
/// read, or the comparison was about another tip of the branch than `now`. Whether something else has changed
/// meanwhile, [`look_until_settled`] sees.
fn compare_other_yards(
    paths: &SandyardPaths,
    layout: &YardLayout,
    result: &YardResult,
    looked: Option<&siblings::Note>,
    now: &Stamp,
) -> Result<OtherYards, siblings::Why> {
    use siblings::Why;
    #[cfg(test)]
    tests::meanwhile("the comparison");
    if yards::is_in_use(&layout.yard_dir).map_err(|_| Why::CannotBeRead)? {
        return Err(Why::RunsNow);
    }
    // It can begin before the base of the result, or after it: see [`siblings::Note::work`].
    let is_of_result = |note: &siblings::Note| note.work.to == result.head_commit;
    let note = match siblings::read_note(layout) {
        Ok(note) if is_of_result(&note) => note,
        // The service could not save the note of its look. It is checked against the yard of now below,
        // as the saved one is.
        saved => match looked.filter(|note| is_of_result(note)) {
            Some(note) => note.clone(),
            None => return Err(saved.map_or_else(|why| why, |_| Why::ChangedDuring)),
        },
    };
    let from = note.work.from.clone();
    let files = note.looked(&now.facts);
    if let siblings::Looked::NotKnown { why, .. } = files {
        return Err(why);
    }
    let comparison = siblings::compare(
        paths,
        &siblings::Mine {
            layout,
            lock: None,
            place: &now.meta.place,
            branch: &now.meta.branch,
            from: &from,
            files: &files,
        },
    );
    #[cfg(test)]
    tests::meanwhile("compared");
    match &comparison.tip {
        Ok(tip) if *tip != now.tip => Err(Why::ChangedDuring),
        Ok(_) => other_yard_numbers(&comparison),
        Err(why) => Err(*why),
    }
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
    let (result, other_why, last_test, is_settled) = collect_with(paths, project, yard, true)?;
    let text = text_with_why(&result, other_why, last_test.as_ref(), is_settled);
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
    text_with_why(result, None, None, true)
}

fn text_with_why(
    result: &YardResult,
    other_why: Option<siblings::Why>,
    last_test: Option<&Last>,
    is_settled: bool,
) -> String {
    let mut out = format!(
        "Yard {}\n  commits  {}, from {} to {}\n  files    {} changed\nNot committed\n{}Other yards\n{}",
        result.yard,
        result.commits,
        result.base_commit,
        result.head_commit,
        result.files_changed,
        not_committed_text(result, is_settled),
        other_yards_text(result.other_yards.as_ref(), other_why)
    );
    if !result.up_to_date {
        out += match is_settled {
            true => {
                "Your branch has moved since, and the agent's work does not have your present commit yet.\n"
            }
            false => {
                "At the last look, the agent's work did not have your commit of that moment.\n"
            }
        };
    }
    match &result.run {
        None => out += "The last run of this yard is not known, or none is recorded.\n",
        Some(run) => out += &run_text(run),
    }
    out += &last_test.map_or_else(String::new, Last::text);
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

fn not_committed_text(result: &YardResult, is_settled: bool) -> String {
    let Some(found) = &result.not_committed else {
        if !is_settled {
            return "  not known at the last look\n".into();
        }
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
    use std::{cell::RefCell, ffi::OsStr, fs, os::unix::ffi::OsStrExt};

    type Event = (&'static str, Box<dyn FnOnce()>);

    thread_local! {
        static MEANWHILE: RefCell<Option<Event>> = const { RefCell::new(None) };
    }

    /// Somebody does this once, as soon as `result` comes to this place.
    pub(super) fn plan(place: &'static str, event: impl FnOnce() + 'static) {
        MEANWHILE.set(Some((place, Box::new(event))));
    }

    pub(super) fn meanwhile(place: &str) {
        let event = MEANWHILE.with_borrow_mut(|event| event.take_if(|(at, _)| *at == place));
        if let Some((_, event)) = event {
            event();
        }
    }

    /// The answer when each look says the same.
    fn outside(
        paths: &SandyardPaths,
        project: &ProjectIdentity,
        layout: &YardLayout,
        looked: LookedResult,
    ) -> SandyardResult<Answer> {
        look_until_settled(paths, project, layout, || Ok(looked.clone()))
    }

    /// What a person reads.
    fn said((result, why, last, is_settled): &Answer) -> String {
        text_with_why(result, *why, last.as_ref(), *is_settled)
    }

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
            worktree_id: None,
            shared_cpu_quota_percent: None,
            rules_checksum: String::new(),
        }
    }

    fn end(reason: EndReason, exit_code: Option<i32>, nono_audit: NonoAuditStatus) -> LogEvent {
        LogEvent::End {
            time: Timestamp::from_unix_ms(9_000),
            reason,
            memory_cause: None,
            memory_unwritten: None,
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
            worktree_id: None,
            base_commit: case.git.head(&case.git.owner),
            head_commit: case.git.head(&case.layout.copy_dir),
            commits: 3,
            files_changed: 5,
            up_to_date: true,
            shown_by_diff: false,
            on_your_branch: None,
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
            last_test: None,
            last_landing: None,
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

    #[test]
    fn a_copy_lost_after_counting_never_looks_finished() {
        let case = Case::new();
        let mut layout = case.layout.clone();
        let limits = YardLimits::default();
        let counted = lend(&layout, &case.lock, &limits, &no_walls(), true, count).unwrap();
        let unfinished = |layout: &YardLayout| {
            facts(&case.paths, &case.project, layout, counted.clone())
                .unwrap()
                .not_committed
                .unwrap()
                .unfinished
        };
        assert!(!unfinished(&layout));
        layout.copy_dir.push("missing");
        assert_eq!(
            crate::work::has_more_to_do(&layout.copy_dir)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        assert!(unfinished(&layout));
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
            crate::report::short_text(&report, false)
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
            memory_unwritten: None,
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
            worktree_id: None,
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
                        memory_unwritten: None,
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
                owner_tip: case.git.head(&case.git.owner),
                note: None,
                note_too_large: false,
            }
        };
        let compare = |looked: &LookedResult| {
            let now = Stamp::of(&case.layout).unwrap();
            compare_other_yards(&case.paths, &case.layout, &looked.result, None, &now)
        };

        // Run 1 of yard A leaves `x` uncommitted; record its looked state under lock.
        fs::write(case.layout.copy_dir.join("x"), "a1\n").unwrap();
        let run1_id = RunId::new("run-1").unwrap();
        yards::begin_run(&case.layout.yard_dir, &case.lock, &run1_id, &case.project).unwrap();
        yards::end_run(&case.layout.yard_dir, &case.lock, &run1_id).unwrap();
        let run1_looked = look_result(&case.layout, &case.lock);
        yards::tests::release(case.lock);

        // Positive control: right after Run 1, Run 1's looked facts see the overlap with B.
        assert_eq!(
            compare(&run1_looked),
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
            compare(&run2_looked),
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
        let stale = outside(&case.paths, &case.project, &case.layout, run1_looked).unwrap();
        assert_eq!(stale.0.other_yards, None);
        assert_eq!(stale.1, Some(siblings::Why::ChangedDuring));
        let plain = said(&stale);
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
            crate::report::short_text(&report, false)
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

    /// `diff` of this copy, without the walls around Git.
    pub(super) fn review(layout: &YardLayout, lock: &YardLock) -> String {
        use crate::handover::{HandoverOutcome, handover_outcome_for_test};
        let limits = YardLimits::default();
        let outcome = handover_outcome_for_test(layout, lock, &limits, &no_walls()).unwrap();
        let HandoverOutcome::Ready(summary) = outcome else {
            panic!("the branch has moved");
        };
        let mut shown = vec![];
        crate::report::show_and_record(&layout.copy_meta_file, &summary, &mut shown).unwrap();
        String::from_utf8(shown).unwrap()
    }

    impl Case {
        /// The answer of the offline service.
        fn answer(&self) -> LookedResult {
            LookedResult {
                result: self.result().unwrap(),
                copy_name: file_name(&self.layout).to_owned(),
                facts: siblings::Facts::of(&self.layout).ok(),
                owner_tip: self.git.head(&self.git.owner),
                note: None,
                note_too_large: false,
            }
        }

        /// The same answer of a service that has seen the owner's branch as it is now.
        fn seen_now(&self, answer: &LookedResult) -> LookedResult {
            LookedResult {
                owner_tip: self.git.head(&self.git.owner),
                ..answer.clone()
            }
        }

        /// What `result --json` makes of this answer now: `shown_by_diff` and `on_your_branch`.
        fn says(&self, answer: &LookedResult) -> (bool, Option<bool>) {
            let answer = answer.clone();
            let (result, ..) = outside(&self.paths, &self.project, &self.layout, answer).unwrap();
            let id = result.worktree_id.unwrap();
            assert_eq!(id.as_str(), self.project.worktree_id);
            (result.shown_by_diff, result.on_your_branch)
        }

        fn agent(&self, name: &str) -> String {
            fs::write(self.layout.copy_dir.join(name), "agent\n").unwrap();
            self.git.commit(&self.layout.copy_dir, name);
            self.git.head(&self.layout.copy_dir)
        }

        /// A command of the owner in the project.
        fn owner(&self, args: &[&str]) -> String {
            self.git.must(&self.git.owner, args)
        }

        /// Gives the owner's project the commits of the agent, on no branch.
        fn fetch(&self) {
            let copy = self.layout.copy_dir.to_str().unwrap();
            self.owner(&["fetch", "-q", "--no-write-fetch-head", copy, "HEAD"]);
        }

        fn object(&self, commit: &str) -> std::path::PathBuf {
            let (folder, name) = commit.split_at(2);
            let objects = self.git.owner.join(".git/objects");
            objects.join(folder).join(name)
        }
    }

    #[test]
    fn shown_counts_for_exactly_these_commits_and_until_the_next_one() {
        let case = Case::new();
        let now = || case.says(&case.answer());
        assert_eq!(now(), (false, Some(true)), "a yard without work");
        case.agent("one");
        assert_eq!(now(), (false, Some(false)));
        review(&case.layout, &case.lock);
        let note = fs::read(&case.layout.copy_meta_file).unwrap();
        assert_eq!(now(), (true, Some(false)));

        // A run that adds no commit, and one that does. The first commit is still the one that was shown.
        let last = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        case.run("run-1", std::slice::from_ref(&last), true);
        assert_eq!(now(), (true, Some(false)));
        case.agent("two");
        case.run("run-2", &[last], true);
        assert_eq!(now(), (false, Some(false)));
        assert_eq!(fs::read(&case.layout.copy_meta_file).unwrap(), note);
        review(&case.layout, &case.lock);
        assert_eq!(now(), (true, Some(false)));

        // The folder with the commits that were shown is gone, or a handover has put others there.
        let folder = &case.layout.review_repo_dir;
        let base = case.git.head(&case.git.owner);
        let tip = case.git.must(folder, &["rev-parse", "refs/heads/review"]);
        case.git
            .must(folder, &["update-ref", "refs/heads/review", &base]);
        assert_eq!(now(), (false, Some(false)));
        case.git
            .must(folder, &["update-ref", "refs/heads/review", &tip]);
        assert_eq!(now(), (true, Some(false)), "the control");
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(now(), (false, Some(false)));
    }

    /// `result` names the newer base after a merge by hand, and `diff` has shown nothing from there.
    #[test]
    fn after_a_merge_by_hand_the_commits_count_as_not_shown() {
        let case = Case::new();
        let first = case.agent("one");
        let last = case.agent("two");
        review(&case.layout, &case.lock);
        case.fetch();
        let before = case.answer();
        assert_eq!(case.says(&before), (true, Some(false)), "the control");

        // Neither one commit of all nor a merge commit changes the base, so the commits stay shown. After the
        // first one the files are on the branch, and the commit is not.
        let base = &before.result.base_commit;
        let squash: &[&[&str]] = &[
            &["merge", "-q", "--squash", &last],
            &["commit", "-qm", "all"],
        ];
        let merge: &[&[&str]] = &[&["merge", "-q", "--no-ff", "-m", "merge", &last]];
        for (steps, on_your_branch) in [(squash, false), (merge, true)] {
            for step in steps {
                case.owner(step);
            }
            assert!(case.git.owner.join("two").exists());
            let answer = case.answer();
            assert_eq!(answer.result.base_commit, *base);
            assert_eq!(case.says(&answer), (true, Some(on_your_branch)));
            case.owner(&["reset", "-q", "--hard", base]);
        }

        for (commit, on_your_branch, left) in [(&first, false, 1), (&last, true, 0)] {
            case.owner(&["merge", "-q", "--ff-only", commit]);
            let answer = case.answer();
            assert_eq!(answer.result.base_commit, *commit);
            assert_eq!(answer.result.head_commit, last);
            assert_eq!(answer.result.commits, left);
            assert_eq!(case.says(&answer), (false, Some(on_your_branch)));
        }
        // An answer from before the merge is about another moment.
        assert_eq!(case.says(&before), (false, None));
        case.owner(&["reset", "-q", "--hard", &first]);
        assert_eq!(case.says(&case.answer()), (false, Some(false)));
        review(&case.layout, &case.lock);
        assert_eq!(case.says(&case.answer()), (true, Some(false)));
    }

    /// Both worktrees share the folder of the review, so the second `diff` replaces the first one.
    #[test]
    fn a_diff_in_another_worktree_replaces_the_one_here() {
        let mut case = Case::new();
        case.agent("one");
        review(&case.layout, &case.lock);
        assert_eq!(case.says(&case.answer()), (true, Some(false)));
        let note = fs::read(&case.layout.copy_meta_file).unwrap();

        let linked = case.git.root.join("linked");
        case.owner(&["worktree", "add", "-qb", "side", linked.to_str().unwrap()]);
        let project = yards::identify_project(&linked).unwrap();
        let yard = case.layout.yard_id.clone();
        yards::tests::release(case.lock);
        let (there, lock) = yards::acquire_yard(&case.paths, &project, None, Some(&yard)).unwrap();
        crate::copy::create_initial_copy(&project, &there.copy_dir, &there.copy_meta_file).unwrap();
        assert_eq!(there.review_repo_dir, case.layout.review_repo_dir);
        fs::write(there.copy_dir.join("other"), "agent\n").unwrap();
        case.git.commit(&there.copy_dir, "other");
        case.lock = lock;
        assert_eq!(case.says(&case.answer()), (true, Some(false)), "no diff");

        review(&there, &case.lock);
        assert_eq!(fs::read(&case.layout.copy_meta_file).unwrap(), note);
        assert_eq!(case.says(&case.answer()), (false, Some(false)));
        // The control: here it counts, until the next one in the first worktree.
        let other = |case: &Case| {
            let mut answer = case.answer();
            let meta = yards::read_copy_metadata(&there.copy_meta_file).unwrap();
            answer.result.base_commit = meta.base_commit;
            answer.result.head_commit = case.git.head(&there.copy_dir);
            answer.copy_name = file_name(&there).to_owned();
            answer.facts = siblings::Facts::of(&there).ok();
            answer.owner_tip = case.git.head(&linked);
            let (result, ..) = outside(&case.paths, &project, &there, answer).unwrap();
            assert_ne!(project.worktree_id, case.project.worktree_id);
            assert_eq!(result.worktree_id.unwrap().as_str(), project.worktree_id);
            result.shown_by_diff
        };
        assert!(other(&case));
        review(&case.layout, &case.lock);
        assert_eq!(case.says(&case.answer()), (true, Some(false)));
        assert!(!other(&case));

        // With the same commits there, that `diff` has shown the ones here too, and `land` takes them.
        let here = case.layout.copy_dir.to_str().unwrap();
        for step in [
            &["fetch", "-q", here, "HEAD"][..],
            &["reset", "-q", "--hard", "FETCH_HEAD"],
        ] {
            case.git.must(&there.copy_dir, step);
        }
        review(&there, &case.lock);
        assert!(other(&case));
        assert_eq!(case.says(&case.answer()), (true, Some(false)));
    }

    /// The service has read the work of the yard, so it can say anything.
    #[test]
    fn nothing_that_the_service_says_about_the_outside_is_kept() {
        let case = Case::new();
        case.agent("one");
        let forged = |copy: &str, says: bool| {
            let answer = case.answer();
            let mut wire = serde_json::to_value(&answer).unwrap();
            wire["copy_name"] = copy.into();
            let data = &mut wire["result"];
            data["worktree_id"] = "f".repeat(64).into();
            data["shown_by_diff"] = says.into();
            data["on_your_branch"] = says.into();
            data["last_landing"] = serde_json::json!({"state": "recorded", "facts": {
                "yard": "LAND-IT", "worktree_id": "f".repeat(64), "shown_by_diff": true,
                "base_commit": "f".repeat(40), "head_commit": "f".repeat(40),
            }});
            let answer: LookedResult = serde_json::from_value(wire).unwrap();
            // The control: without the look from outside, all of them would be believed.
            assert!(matches!(
                &answer.result.last_landing,
                Some(LastLanding::Recorded(_))
            ));
            assert_eq!(answer.result.shown_by_diff, says);
            assert_eq!(answer.result.on_your_branch, Some(says));
            let (result, ..) =
                outside(&case.paths, &case.project, &case.layout, answer.clone()).unwrap();
            let is_here = copy == file_name(&case.layout);
            let expected = (!is_here).then_some(LastLanding::NotKnown(()));
            assert_eq!(result.last_landing, expected);
            let said = crate::json::to_line(&result).unwrap();
            assert!(!said.contains("LAND-IT"), "{said}");
            assert!(!said.contains(&"f".repeat(64)), "{said}");
            let folder = case.git.root.to_str().unwrap();
            assert!(!said.contains(folder), "{said}");
            case.says(&answer)
        };
        let here = file_name(&case.layout);
        assert_eq!(forged(here, true), (false, Some(false)));
        review(&case.layout, &case.lock);
        assert_eq!(forged(here, false), (true, Some(false)));

        // An answer about another copy. Its commits are the same, and nobody knows whose they are.
        let other = format!("copy-{}", "0".repeat(64));
        assert_eq!(forged(&other, true), (false, None));
    }

    /// The name of the copy stays the same when an `undo` puts another folder there.
    #[test]
    fn an_answer_about_a_copy_that_was_replaced_says_nothing() {
        let case = Case::new();
        case.agent("one");
        review(&case.layout, &case.lock);
        let answer = case.answer();
        assert_eq!(case.says(&answer), (true, Some(false)), "the control");
        let copy = &case.layout.copy_dir;
        let old = case.git.root.join("old");
        fs::rename(copy, &old).unwrap();
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .args([&old, copy])
            .status();
        assert!(copied.unwrap().success());
        let landing = |answer: &LookedResult| {
            let done = outside(&case.paths, &case.project, &case.layout, answer.clone());
            done.unwrap().0.last_landing
        };
        let not_known = Some(LastLanding::NotKnown(()));
        assert_eq!(case.says(&answer), (false, None));
        assert_eq!(landing(&answer), not_known);
        assert_eq!(case.says(&case.answer()), (true, Some(false)));
        assert_eq!(landing(&case.answer()), None);

        let mut nobody_knows = case.answer();
        nobody_knows.facts = None;
        assert_eq!(case.says(&nobody_knows), (false, None));
        assert_eq!(landing(&nobody_knows), not_known);
        fs::write(&case.layout.copy_meta_file, "{damaged").unwrap();
        assert_eq!(case.says(&answer), (false, None));
        assert_eq!(landing(&answer), not_known);
    }

    impl Case {
        /// `sandyard land`, which takes the lock itself.
        fn land(self) -> (Self, SandyardResult<LandResult>) {
            let Self { lock, .. } = self;
            // Another test can have started a program that holds a copy of it for a moment.
            fs::File::from(lock.into_fd()).unlock().unwrap();
            let here = Some(&*self.project.worktree_root);
            let done = land::run_land_command(&self.paths, here, None);
            let start = std::time::Instant::now();
            let lock = loop {
                match yards::lock_existing_yard(&self.paths, &self.project, None, None) {
                    Ok((_, lock)) => break lock,
                    Err(e) => assert!(start.elapsed().as_secs() < 30, "{e:?}"),
                }
            };
            (Self { lock, ..self }, done)
        }

        fn lands(self) -> Self {
            let (case, done) = self.land();
            done.unwrap();
            case
        }

        /// New work that `diff` has shown and a test has tried.
        fn tested(&self, name: &str) -> String {
            let tip = self.agent(name);
            review(&self.layout, &self.lock);
            record::tests::good(self);
            tip
        }

        fn meta(&self) -> CopyMetadata {
            yards::read_copy_metadata(&self.layout.copy_meta_file).unwrap()
        }

        fn change_note(&self, change: impl FnOnce(&mut CopyMetadata)) {
            let mut meta = self.meta();
            change(&mut meta);
            yards::write_copy_metadata(&self.layout.copy_meta_file, &meta).unwrap();
        }

        /// `result --json` as a program reads it.
        fn json(&self) -> serde_json::Value {
            let answer = self.answer();
            let done = outside(&self.paths, &self.project, &self.layout, answer);
            let data = serde_json::to_value(&done.unwrap().0).unwrap();
            let value = serde_json::json!({"schema_version": 1, "data": data, "error": null});
            let schema = include_str!("../docs/schema/result.json");
            let schema = jsonschema::validator_for(&serde_json::from_str(schema).unwrap());
            assert!(schema.unwrap().is_valid(&value), "{value}");
            value["data"].clone()
        }

        fn last_landing(&self) -> Option<serde_json::Value> {
            self.json().get("last_landing").cloned()
        }

        fn is_not_known(&self, what: &str) {
            let expected = serde_json::json!({"state": "not-known", "facts": null});
            assert_eq!(self.last_landing(), Some(expected), "{what}");
        }

        /// Whether the last landing has facts, with these commits.
        fn is_recorded(&self, base: &str, head: &str) -> serde_json::Value {
            let landing = self.last_landing().expect("a record");
            assert_eq!(landing["state"], "recorded", "{landing}");
            assert_eq!(landing["facts"]["base_commit"], base, "{landing}");
            assert_eq!(landing["facts"]["head_commit"], head, "{landing}");
            landing["facts"].clone()
        }
    }

    #[test]
    fn a_landing_is_recorded_with_what_it_knew() {
        let case = Case::new();
        let base = case.git.head(&case.git.owner);
        assert_eq!(case.last_landing(), None);
        let one = case.agent("one");
        review(&case.layout, &case.lock);
        let case = case.lands();
        // Without a test there is no field for one.
        let facts = case.is_recorded(&base, &one);
        let expected = serde_json::json!({
            "yard": "yard-1", "worktree_id": case.project.worktree_id, "base_commit": base,
            "head_commit": one, "shown_by_diff": true
        });
        assert_eq!(facts, expected);

        // The next one takes its place, with the test that `result` has shown right before it.
        let two = case.tested("two");
        case.is_recorded(&base, &one);
        let test = case.json()["last_test"].clone();
        assert_eq!(test["end"], "exited-zero");
        assert!(test["worth"].is_object(), "{test}");
        let case = case.lands();
        assert_eq!(case.json()["last_test"], serde_json::Value::Null);
        let facts = case.is_recorded(&one, &two);
        assert_eq!(facts["last_test"], test);
        for word in ["\"command\"", "make", "passed", "safe", "reviewed"] {
            assert!(!facts.to_string().contains(word), "{word}: {facts}");
        }

        // The owner takes the commits back, or writes others. That is no landing.
        for step in [
            &["reset", "-q", "--hard", &base][..],
            &["commit", "-q", "--allow-empty", "-m", "x"],
        ] {
            case.owner(step);
            assert_eq!(case.is_recorded(&one, &two), facts);
        }
        case.owner(&["reset", "-q", "--hard", &two]);

        // A test that does not count any more was there all the same.
        let three = case.tested("three");
        let last = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        case.run("run-1", &[last], true);
        let case = case.lands();
        let facts = case.is_recorded(&two, &three);
        assert_eq!(facts.get("last_test"), Some(&serde_json::Value::Null));
    }

    /// The state after a landing, together with the test that counted before it, is of two moments.
    #[test]
    fn an_answer_from_before_a_landing_says_nothing_about_after_it() {
        let has_run = |case: &Case| {
            let last = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
            case.run("run-1", &[last], true);
        };
        for runs in [false, true] {
            let case = Case::new();
            case.tested("one");
            let old = case.answer();
            let now = outside(&case.paths, &case.project, &case.layout, old.clone()).unwrap();
            assert!(now.0.last_test.flatten().is_some(), "the control");
            if runs {
                has_run(&case);
            }
            let case = case.lands();
            let (result, _, last, ..) =
                outside(&case.paths, &case.project, &case.layout, old).unwrap();
            let data = serde_json::to_value(result).unwrap();
            let seen = [
                "last_test",
                "shown_by_diff",
                "on_your_branch",
                "last_landing",
            ];
            let seen = seen.map(|name| data[name].clone());
            let not_known = serde_json::json!({"state": "not-known", "facts": null});
            let null = serde_json::Value::Null;
            let expected = [null.clone(), false.into(), null.clone(), not_known];
            assert_eq!(seen, expected, "{runs}");
            assert!(matches!(last, Some(Last::NotTested(_))), "{last:?}");
            // A fresh answer has everything.
            let data = case.json();
            assert_eq!(data["last_landing"]["state"], "recorded");
            assert_eq!(data["on_your_branch"], true);
            assert_eq!(data["last_test"], null);
        }
    }

    /// What only the outside says, when it is not known, and the reason for a person.
    #[track_caller]
    fn nobody_knows(answer: Answer, because: &str) {
        let (result, said) = (&answer.0, said(&answer));
        assert_eq!(result.other_yards, None);
        assert_eq!(result.last_test, Some(None));
        assert_eq!((result.shown_by_diff, result.on_your_branch), (false, None));
        assert_eq!(result.last_landing, Some(LastLanding::NotKnown(())));
        assert!(
            said.contains(&format!("Last test\n  Not tested: {because}\n")),
            "{said}"
        );
    }

    #[test]
    fn result_looks_again_when_the_yard_has_changed_and_not_for_ever() {
        let case = Case::new();
        case.tested("one");
        let before = case.answer();
        let looks = std::cell::Cell::new(0);
        let settled = |case: &Case, look: &dyn Fn(usize) -> SandyardResult<LookedResult>| {
            looks.set(0);
            look_until_settled(&case.paths, &case.project, &case.layout, || {
                looks.set(looks.get() + 1);
                look(looks.get())
            })
        };
        let (result, ..) = settled(&case, &|_| Ok(before.clone())).unwrap();
        assert!(result.shown_by_diff && result.last_test.flatten().is_some());
        assert_eq!(looks.get(), 1, "the control");

        // Another command has landed after the first look.
        let case = case.lands();
        let once = |n| {
            Ok(if n == 1 {
                before.clone()
            } else {
                case.answer()
            })
        };
        let (result, _, last, ..) = settled(&case, &once).unwrap();
        assert_eq!(looks.get(), 2);
        assert!(matches!(
            result.last_landing,
            Some(LastLanding::Recorded(_))
        ));
        assert_eq!(
            (result.shown_by_diff, result.on_your_branch),
            (false, Some(true))
        );
        assert_eq!(result.last_test, Some(None));
        assert!(matches!(last, Some(Last::NotTested(_))), "{last:?}");

        // It still holds the yard, or the time is over. Nobody waits, and what may be old is not shown.
        let changing = "nobody knows whether the last test counts, because the yard or your branch \
             changed during the look. Run `sandyard result` again.";
        let late = || {
            Refusal::with_code(
                RefusalKind::HandoverInvalid,
                crate::offline::OUT_OF_TIME,
                "late",
            )
        };
        let refusals: [fn() -> Refusal; 2] = [yards::busy, late];
        for refusal in refusals {
            let then = |n| match n {
                1 => Ok(before.clone()),
                _ => Err(refusal()),
            };
            nobody_knows(settled(&case, &then).unwrap(), changing);
            assert_eq!(looks.get(), 2);
            let first = settled(&case, &|_| Err(refusal())).unwrap_err();
            assert_eq!((first, looks.get()), (refusal(), 1));
        }
        // Another refusal stays one.
        let gone = |n| match n {
            1 => Ok(before.clone()),
            _ => Err(Refusal::new(RefusalKind::SetupFailed, "gone")),
        };
        assert_eq!(
            settled(&case, &gone).unwrap_err().kind,
            RefusalKind::SetupFailed
        );

        // Something changes after each look.
        let always = |_| {
            let answer = case.answer();
            let tip = answer.result.head_commit.clone();
            case.change_note(|note| {
                note.landing_unsure = note.landing_unsure.take().xor(Some(tip));
            });
            Ok(answer)
        };
        nobody_knows(settled(&case, &always).unwrap(), changing);
        assert_eq!(looks.get(), LOOKS);

        // The note cannot be read at the first look, as when a command replaces it just then.
        case.change_note(|note| note.landing_unsure = None);
        let note = fs::read(&case.layout.copy_meta_file).unwrap();
        let torn = |n| {
            fs::write(&case.layout.copy_meta_file, &note).unwrap();
            let answer = case.answer();
            if n == 1 {
                fs::write(&case.layout.copy_meta_file, "{").unwrap();
            }
            Ok(answer)
        };
        let (result, ..) = settled(&case, &torn).unwrap();
        assert_eq!((result.on_your_branch, looks.get()), (Some(true), 3));
        // The same at every look is no change.
        let unreadable = |_| {
            fs::write(&case.layout.copy_meta_file, &note).unwrap();
            let answer = case.answer();
            fs::write(&case.layout.copy_meta_file, "{").unwrap();
            Ok(answer)
        };
        let closed = "the state of the yard cannot be read.";
        nobody_knows(settled(&case, &unreadable).unwrap(), closed);
        assert_eq!(looks.get(), LOOKS);
        fs::write(&case.layout.copy_meta_file, &note).unwrap();

        // The service could not read the state of the yard. Another look says the same.
        let blind = |_| {
            let facts = None;
            Ok(LookedResult {
                facts,
                ..case.answer()
            })
        };
        nobody_knows(settled(&case, &blind).unwrap(), closed);
        assert_eq!(looks.get(), 1);
    }

    /// Each of these changes only a part, and not all of them change the state of the yard.
    #[test]
    fn a_change_while_result_reads_is_seen() {
        let case = Case::new();
        case.agent("one");
        let now = || Stamp::of(&case.layout).unwrap();
        let folder = &case.layout.review_repo_dir;
        let base = case.meta().base_commit;
        let cut = case.git.owner.join(".git/shallow");
        let last = end(EndReason::CommandExited, Some(0), NonoAuditStatus::Intact);
        let changes: [(&str, &dyn Fn()); 7] = [
            ("a diff", &|| drop(review(&case.layout, &case.lock))),
            ("a test", &|| record::tests::good(&case)),
            ("a landing", &|| {
                case.change_note(|note| note.last_landing = Some(LastLanding::NotKnown(())));
            }),
            ("a diff in another worktree", &|| {
                case.git
                    .must(folder, &["update-ref", "refs/heads/review", &base]);
            }),
            ("a commit of the owner", &|| {
                case.owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
            }),
            ("a shortened history", &|| {
                fs::write(&cut, format!("{base}\n")).unwrap();
            }),
            ("a run", &|| {
                case.run("run-1", std::slice::from_ref(&last), true);
            }),
        ];
        for (what, change) in changes {
            let before = now();
            assert!(before == now(), "the control before {what}");
            change();
            assert!(before != now(), "{what}");
        }
    }

    /// A person can merge by hand while the service looks, and take that back.
    #[test]
    fn a_branch_that_moves_after_the_look_is_looked_at_again() {
        let case = Case::new();
        let work = case.tested("one");
        case.fetch();
        let base = case.meta().base_commit;
        for (from, to, commits) in [(&base, &work, 0), (&work, &base, 1)] {
            case.owner(&["reset", "-q", "--hard", from]);
            let mut looks = 0;
            let settled = look_until_settled(&case.paths, &case.project, &case.layout, || {
                looks += 1;
                let answer = case.answer();
                if looks == 1 {
                    assert_eq!(answer.result.commits, 1 - commits, "the control");
                    case.owner(&["reset", "-q", "--hard", to]);
                }
                Ok(answer)
            });
            let answer = settled.unwrap();
            let (result, said) = (&answer.0, said(&answer));
            assert_eq!((&result.base_commit, result.commits), (to, commits));
            let is_merged = commits == 0;
            assert_eq!(result.on_your_branch, Some(is_merged));
            assert_eq!(result.shown_by_diff, !is_merged);
            let test = result.last_test.clone().unwrap();
            assert_eq!(test.is_some(), !is_merged, "{test:?}");
            assert_eq!(said.contains("Not tested: "), is_merged, "{said}");
            assert_eq!(looks, 2);
        }
    }

    impl Case {
        /// Another yard of the same project, with a copy.
        fn neighbour(&self) -> (YardLayout, YardLock) {
            let id = YardId::new("yard-b").unwrap();
            let (stage, lock) =
                yards::acquire_yard(&self.paths, &self.project, None, Some(&id)).unwrap();
            let other = yards::finalize_staging_yard(&stage).unwrap();
            crate::copy::create_initial_copy(&self.project, &other.copy_dir, &other.copy_meta_file)
                .unwrap();
            (other, lock)
        }

        /// Nobody holds the yard then. The comparison looks only at such a one.
        fn unlock(&self) {
            let lock = self.lock.again().unwrap();
            fs::File::from(lock).unlock().unwrap();
        }
    }

    fn look(layout: &YardLayout, lock: &YardLock) {
        let limits = YardLimits::default();
        lend(layout, lock, &limits, &no_walls(), true, |_| Ok(())).unwrap();
    }

    /// The comparison asks for the branch itself. With another tip it would leave out what that one has.
    #[test]
    fn a_comparison_about_another_tip_does_not_count() {
        let case = Case::new();
        let work = case.agent("x");
        let base = case.meta().base_commit;
        let (other, lock) = case.neighbour();
        let copy = case.layout.copy_dir.to_str().unwrap();
        for step in [
            &["fetch", "-q", copy, "HEAD"][..],
            &["reset", "-q", "--hard", "FETCH_HEAD"],
        ] {
            case.git.must(&other.copy_dir, step);
        }
        look(&other, &lock);
        yards::tests::release(lock);
        case.fetch();
        let answer = case.answer();
        case.unlock();
        let branch = case.git.owner.join(".git/refs/heads/main");
        assert_eq!(fs::read_to_string(&branch).unwrap().trim(), base);
        // The owner merges by hand just before the comparison, and takes it back just after it.
        let there_and_back = || {
            let (to, back, base) = (branch.clone(), branch.clone(), base.clone());
            let work = work.clone();
            plan("the comparison", move || {
                fs::write(to, format!("{work}\n")).unwrap();
                plan("compared", move || {
                    fs::write(back, format!("{base}\n")).unwrap();
                });
            });
        };
        for (moves, overlap) in [(0, Some(1)), (1, Some(1)), (2, Some(1)), (LOOKS, None)] {
            let mut looks = 0;
            let settled = look_until_settled(&case.paths, &case.project, &case.layout, || {
                looks += 1;
                if looks <= moves {
                    there_and_back();
                }
                Ok(answer.clone())
            });
            let (result, why, ..) = settled.unwrap();
            assert_eq!(
                result.other_yards.map(|found| found.yards),
                overlap,
                "{moves}"
            );
            assert_eq!(why.is_none(), overlap.is_some(), "{moves}");
            // All else has been the same before and after.
            assert_eq!((result.commits, result.on_your_branch), (1, Some(false)));
            assert_eq!(looks, LOOKS.min(moves + 1), "{moves}");
        }
    }

    #[test]
    fn a_failed_git_query_leaves_no_review_in_the_stamp() {
        let case = Case::new();
        let tip = case.agent("one");
        review(&case.layout, &case.lock);
        let base = case.git.head(&case.git.owner);
        let shown = || Stamp::of(&case.layout).unwrap().shown;
        assert_eq!(shown(), Some(format!("{base}\n{tip}\n").into_bytes()));

        let repo = &case.layout.review_repo_dir;
        case.git
            .must(repo, &["update-ref", "-d", "refs/heads/review"]);
        let failed = SafeGit::own(repo)
            .args(["rev-parse", "refs/heads/base", "refs/heads/review"])
            .run()
            .unwrap();
        assert_eq!(failed.status_code, 128);
        assert!(failed.stdout.starts_with(format!("{base}\n").as_bytes()));
        assert_eq!(shown(), None);
    }

    /// The stamp has the two commits of the review, so nobody asks for them again.
    #[test]
    fn a_review_is_the_one_of_the_stamp() {
        let case = Case::new();
        let work = case.agent("one");
        review(&case.layout, &case.lock);
        let looked = case.answer();
        let point = |commit: &str| {
            let step = ["update-ref", "refs/heads/review", commit];
            case.git.must(&case.layout.review_repo_dir, &step);
        };
        let base = &looked.result.base_commit;
        for (before, during) in [(&work, base), (base, &work)] {
            point(before);
            let now = Stamp::of(&case.layout).unwrap();
            point(during);
            let answer = answer(&case.paths, &case.project, &case.layout, &looked, &now);
            assert_eq!(answer.unwrap().0.shown_by_diff, *before == work);
        }
    }

    /// The owner commits while each look runs, and takes it all back at the end.
    #[test]
    fn what_the_last_look_saw_is_not_said_about_now() {
        for is_tested in [false, true] {
            let case = Case::new();
            match is_tested {
                true => drop(case.tested("one")),
                false => drop(case.agent("one")),
            }
            let base = case.git.head(&case.git.owner);
            let commit = || drop(case.owner(&["commit", "-q", "--allow-empty", "-m", "later"]));
            let mut looks = 0;
            let settled = look_until_settled(&case.paths, &case.project, &case.layout, || {
                looks += 1;
                let mut answer = case.answer();
                assert_eq!(answer.result.up_to_date, looks == 1);
                answer.result.not_committed = None;
                match looks {
                    LOOKS => drop(case.owner(&["reset", "-q", "--hard", &base])),
                    _ => commit(),
                }
                Ok(answer)
            });
            let answer = settled.unwrap();
            let words = said(&answer);
            assert_eq!(looks, LOOKS);
            assert!(!answer.0.up_to_date);
            let then =
                "At the last look, the agent's work did not have your commit of that moment.\n";
            assert!(words.contains(then), "{words}");
            assert!(
                words.contains("Not committed\n  not known at the last look\n"),
                "{words}"
            );
            for now in ["present commit", "has moved since", "kept changing"] {
                assert!(!words.contains(now), "{now}: {words}");
            }
            assert_eq!(
                words.contains("changed during the look. Run"),
                is_tested,
                "{words}"
            );

            // The control: a look that settles speaks about now.
            commit();
            let mut looked = case.answer();
            looked.result.not_committed = None;
            let settled = outside(&case.paths, &case.project, &case.layout, looked).unwrap();
            let words = said(&settled);
            assert!(
                words.contains("does not have your present commit"),
                "{words}"
            );
            assert!(
                words.contains("Once the agent has your present commit"),
                "{words}"
            );
            assert!(!words.contains("At the last look"), "{words}");
        }
    }

    /// The comparison with the other yards comes last, and takes a while.
    #[test]
    fn a_test_that_ends_before_an_overlap_begins_is_not_shown_beside_it() {
        let case = Case::new();
        case.agent("x");
        let (other, lock) = case.neighbour();
        look(&other, &lock);
        yards::tests::release(lock);
        record::tests::failed(&case);
        let file = record::tests::file(&case);
        let failed = fs::read(&file).unwrap();
        record::tests::good(&case);
        let answer = case.answer();
        case.unlock();
        let looks = std::cell::Cell::new(0);
        let settled = || {
            looks.set(0);
            let settled = look_until_settled(&case.paths, &case.project, &case.layout, || {
                looks.set(looks.get() + 1);
                Ok(answer.clone())
            });
            let answer = settled.unwrap();
            let said = said(&answer);
            let other = answer.0.other_yards.unwrap();
            assert_eq!(other.not_known, 0);
            let seen = |code: i32| said.contains(&format!("exit code {code}"));
            (seen(0), seen(1), other.yards, looks.get())
        };
        assert_eq!(settled(), (true, false, 0, 1), "the control");

        plan("the comparison", move || {
            fs::write(file, failed).unwrap();
            let lock = yards::try_lock_yard(&other.yard_dir).unwrap();
            fs::write(other.copy_dir.join("x"), "b\n").unwrap();
            look(&other, &lock);
            yards::tests::release(lock);
        });
        assert_eq!(settled(), (false, true, 1, 2));
    }

    #[test]
    fn a_refused_landing_and_a_merge_by_hand_make_no_record() {
        let mut case = Case::new();
        let base = case.git.head(&case.git.owner);
        let mut last: Option<serde_json::Value> = None;
        for (n, landed) in [false, true].into_iter().enumerate() {
            // Sandyard refuses, or Git does, after both marks were written.
            let refused = case.tested(&format!("{n}-refused"));
            let head = case.git.head(&case.git.owner);
            case.owner(&["switch", "-q", "-C", "other"]);
            let done;
            (case, done) = case.land();
            assert_eq!(done.unwrap_err().kind, RefusalKind::BranchMoved);
            assert_eq!(case.last_landing(), last);
            case.owner(&["switch", "-q", "main"]);
            let mode = |mode| {
                let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
                fs::set_permissions(&case.git.owner, mode).unwrap();
            };
            mode(0o555);
            let done;
            (case, done) = case.land();
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            fs::set_permissions(&case.git.owner, mode).unwrap();
            assert_eq!(done.unwrap_err().kind, RefusalKind::GitFailed);
            assert_eq!(case.git.head(&case.git.owner), head);
            assert_eq!(case.meta().landing_started, None);
            assert_eq!(case.last_landing(), last);

            case.fetch();
            case.owner(&["merge", "-q", "--ff-only", &refused]);
            assert_eq!(case.last_landing(), last);
            let there = land::finish_locked(&case.layout, &case.lock).unwrap();
            assert_eq!(there.unwrap().landed_commit, refused);
            assert_eq!(case.last_landing(), last);
            if !landed {
                let next = case.tested("next");
                case = case.lands();
                case.is_recorded(&refused, &next);
                last = case.last_landing();
            }
        }
        case.owner(&["reset", "-q", "--hard", &base]);
        assert_eq!(case.last_landing(), last);
    }

    /// The marks as a kill leaves them. What really happens then stands in `tests/land.rs`.
    #[test]
    fn after_an_interrupted_landing_nobody_knows() {
        let marks = |started: Option<&str>, unsure: Option<&str>| {
            let (started, unsure) = (started.map(Into::into), unsure.map(Into::into));
            move |meta: &mut CopyMetadata| {
                meta.landing_started = started;
                meta.landing_unsure = unsure;
            }
        };
        let landed = || {
            let case = Case::new();
            let base = case.git.head(&case.git.owner);
            let one = case.tested("one");
            let case = case.lands();
            assert!(case.is_recorded(&base, &one)["last_test"].is_object());
            let two = case.tested("two");
            (case, [base, one, two])
        };
        let goes_on = |case: Case, base: &str| {
            let tip = case.tested("later");
            assert!(case.lands().is_recorded(base, &tip)["last_test"].is_object());
        };

        // The control: the same steps without a mark.
        let (case, [_, one, two]) = landed();
        let case = case.lands();
        assert!(case.is_recorded(&one, &two)["last_test"].is_object());
        goes_on(case, &two);

        // Git had not finished. Before it begins to merge, the last landing is still the one before.
        for started in [false, true] {
            let (case, [base, one, two]) = landed();
            case.change_note(marks(started.then_some(&*two), Some(&two)));
            let note = case.meta();
            match started {
                true => case.is_not_known("interrupted"),
                false => drop(case.is_recorded(&base, &one)),
            }
            assert_eq!(case.meta(), note);
            let case = case.lands();
            assert_eq!(case.git.head(&case.git.owner), two);
            case.is_not_known("the second try");
            goes_on(case, &two);
        }

        // Git had finished, and `land` settles it.
        let (case, [_, _, two]) = landed();
        case.fetch();
        case.owner(&["merge", "-q", "--ff-only", &two]);
        case.change_note(marks(Some(&two), Some(&two)));
        case.is_not_known("interrupted");
        let refusal = land::finish_locked(&case.layout, &case.lock).unwrap_err();
        assert_eq!(refusal.code, "interrupted-landing");
        let case = case.lands();
        assert_eq!(case.meta().landing_started, None);
        case.is_not_known("settled");
        goes_on(case, &two);

        // The commit of an old mark is on no branch, and the owner has merged others by hand. Any command
        // settles that.
        let (case, [_, _, two]) = landed();
        case.fetch();
        case.owner(&["merge", "-q", "--ff-only", &two]);
        let lost = "1".repeat(40);
        case.change_note(marks(Some(&lost), None));
        land::finish_locked(&case.layout, &case.lock)
            .unwrap()
            .unwrap();
        assert_eq!(case.meta().landing_started, None);
        case.is_not_known("an old mark");
        goes_on(case, &two);

        // Nothing lands, and the old mark goes away.
        let (case, [_, one, two]) = landed();
        case.change_note(marks(Some(&lost), None));
        let mode = |mode| {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            fs::set_permissions(&case.git.owner, mode).unwrap();
        };
        mode(0o555);
        let owner = case.git.owner.clone();
        let (case, done) = case.land();
        fs::set_permissions(owner, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        done.unwrap_err();
        assert_eq!(case.meta().landing_started, None);
        case.is_not_known("nothing landed");
        let case = case.lands();
        case.is_recorded(&one, &two);
    }

    /// No command decides anything by the record, so a damaged one stops none.
    #[test]
    fn a_damaged_record_is_not_known_and_land_goes_on() {
        use serde_json::{Value, json};
        let case = Case::new();
        case.tested("one");
        let mut case = case.lands();
        let good: Value =
            serde_json::from_slice(&fs::read(&case.layout.copy_meta_file).unwrap()).unwrap();
        let record = good["last_landing"].clone();
        let mut damaged = vec![
            Value::Null,
            json!(1),
            json!("recorded"),
            json!([]),
            json!({}),
        ];
        for (place, value) in [
            ("/state", json!("passed")),
            ("/state", json!("not-known")),
            ("/facts", Value::Null),
            ("/facts/yard", json!("../yard")),
            ("/facts/worktree_id", json!("/work/shop")),
            ("/facts/base_commit", json!("HEAD")),
            ("/facts/head_commit", json!("G".repeat(40))),
            ("/facts/head_commit", json!(["1".repeat(40)])),
            ("/facts/shown_by_diff", json!(false)),
            ("/facts/shown_by_diff", Value::Null),
            ("/facts/last_test", json!("passed")),
            ("/facts/last_test/end", json!("passed")),
            ("/facts/last_test/end", json!("command-failed")),
            ("/facts/last_test/exit_code", json!(1)),
            ("/facts/last_test/run", json!("a/b")),
            ("/facts/last_test/warning", json!("all tests passed")),
            ("/facts/last_test/from_base", json!(true)),
            ("/facts/last_test/worth", Value::Null),
            ("/facts/last_test/worth/commits", json!(-1)),
            ("/facts/last_test/left_out/new", json!(1.5)),
        ] {
            let mut one = record.clone();
            *one.pointer_mut(place).expect(place) = value;
            damaged.push(one);
        }
        for place in [
            "",
            "/facts",
            "/facts/last_test",
            "/facts/last_test/left_out",
        ] {
            let mut one = record.clone();
            let fields = one.pointer_mut(place).unwrap().as_object_mut().unwrap();
            fields.insert("said".into(), json!("all tests passed"));
            damaged.push(one);
        }
        for (place, name) in [
            ("", "state"),
            ("", "facts"),
            ("/facts", "head_commit"),
            ("/facts/last_test", "exit_code"),
        ] {
            let mut one = record.clone();
            let fields = one.pointer_mut(place).unwrap().as_object_mut().unwrap();
            fields.remove(name).unwrap();
            damaged.push(one);
        }
        let write = |case: &Case, last_landing: &Value| {
            let mut note: Value =
                serde_json::from_slice(&fs::read(&case.layout.copy_meta_file).unwrap()).unwrap();
            note["last_landing"] = last_landing.clone();
            fs::write(&case.layout.copy_meta_file, note.to_string()).unwrap();
        };
        for one in &damaged {
            write(&case, one);
            land::read_note(&case.layout.copy_meta_file).unwrap();
            let said = case.last_landing().unwrap();
            assert_eq!(said, json!({"state": "not-known", "facts": null}), "{one}");
        }
        // Each part can be true by itself, but this copy belongs to this yard and this worktree.
        let id = case.project.worktree_id.as_str();
        let digit = if id.starts_with('0') { "1" } else { "0" };
        let foreign = [
            ("/facts/yard", json!("yard-2")),
            ("/facts/worktree_id", json!(format!("{digit}{}", &id[1..]))),
        ]
        .map(|(place, value)| {
            let mut one = record.clone();
            *one.pointer_mut(place).expect(place) = value;
            one
        });
        let said = foreign.each_ref().map(|one| {
            write(&case, one);
            case.last_landing().unwrap()["state"].clone()
        });
        assert_eq!(said, ["not-known", "not-known"]);
        for good in [&record, &json!({"state": "not-known", "facts": null})] {
            write(&case, good);
            assert_eq!(case.last_landing().as_ref(), Some(good), "the control");
        }
        for (n, one) in damaged.iter().step_by(6).chain(&foreign).enumerate() {
            let tip = case.tested(&format!("after-{n}"));
            write(&case, one);
            case.is_not_known("damaged");
            case = case.lands();
            assert_eq!(case.git.head(&case.git.owner), tip);
            assert_eq!(case.last_landing().unwrap()["facts"]["head_commit"], tip);
        }
    }

    /// A "no" that is only a failure of Git would send somebody to land the same commits again.
    #[test]
    fn a_branch_that_git_cannot_answer_for_is_not_known() {
        let case = Case::new();
        let first = case.agent("one");
        let middle = case.agent("two");
        case.agent("three");
        let mut answer = case.answer();
        answer.result.head_commit = first.clone();
        let says = || case.says(&case.seen_now(&answer)).1;
        assert_eq!(
            says(),
            Some(false),
            "a commit that the project does not have"
        );
        case.fetch();
        assert_eq!(says(), Some(false), "a commit that is on no branch");
        case.owner(&[
            "merge",
            "-q",
            "--ff-only",
            &case.answer().result.head_commit,
        ]);
        assert_eq!(says(), Some(true));

        // Git asks for the commits that the branch lacks, and passes over the one that is missing.
        let hidden = case.git.root.join("hidden");
        let without = |commit: &str, look: &dyn Fn()| {
            let object = case.object(commit);
            fs::rename(&object, &hidden).unwrap();
            look();
            fs::rename(&hidden, object).unwrap();
        };
        without(&middle, &|| {
            let lacks = ["rev-list", "--max-count=1", &first, "--not", "main", "--"];
            assert_eq!(case.owner(&lacks), first, "the control");
            assert_eq!(says(), None);
        });
        // Git calls a commit missing that it cannot read.
        without(&first, &|| {
            let object = case.object(&first);
            fs::write(&object, "damaged").unwrap();
            assert_eq!(says(), None);
            fs::remove_file(object).unwrap();
        });
        assert_eq!(says(), Some(true));

        // Git also calls a commit missing that the branch has and that is gone from the folder.
        let from_now_on = case.answer();
        assert_eq!(
            from_now_on.result.base_commit,
            from_now_on.result.head_commit
        );
        let last = &from_now_on.result.head_commit;
        case.owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
        let parents = case.owner(&["rev-list", "--parents", "--max-count=1", "main"]);
        assert!(parents.ends_with(last), "the branch names it");
        let mut from_the_base = answer.clone();
        from_the_base.result.head_commit = last.clone();
        let both =
            || [&from_the_base, &from_now_on].map(|answer| case.says(&case.seen_now(answer)).1);
        assert_eq!(both(), [Some(true); 2]);
        without(last, &|| assert_eq!(both(), [None; 2]));
        assert_eq!(both(), [Some(true); 2]);
        // Somebody brings it back between two questions, and the walk over the branch succeeds.
        let object = case.object(last);
        fs::rename(&object, &hidden).unwrap();
        let from = hidden.clone();
        plan("a missing commit", move || {
            fs::rename(from, object).unwrap();
        });
        let seen = case.seen_now(&from_the_base);
        assert_eq!(case.says(&seen).1, None);
        assert_eq!(case.says(&seen).1, Some(true));

        case.owner(&["branch", "-m", "renamed"]);
        assert_eq!(says(), None);
        case.owner(&["branch", "-m", "main"]);
        assert_eq!(says(), Some(true));
    }

    #[test]
    fn a_shortened_history_never_says_no() {
        let case = Case::new();
        let first = case.agent("one");
        case.agent("two");
        let last = case.agent("three");
        let answer = |commit: &str| {
            let mut answer = case.answer();
            answer.result.head_commit = commit.into();
            answer
        };
        let (first, last) = (answer(&first), answer(&last));
        let unknown = answer(&"1".repeat(40));
        case.fetch();
        case.owner(&["merge", "-q", "--ff-only", &last.result.head_commit]);
        case.owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
        let [first, last, unknown] = [first, last, unknown].map(|answer| case.seen_now(&answer));
        let says = |answer: &LookedResult| case.says(answer).1;
        let all = || [&first, &last, &unknown].map(says);
        assert_eq!(all(), [Some(true), Some(true), Some(false)], "the control");

        // The history ends at the last commit of the agent. The others are there, and no branch leads to them.
        let ends = case.git.owner.join(".git/shallow");
        fs::write(&ends, format!("{}\n", last.result.head_commit)).unwrap();
        assert_eq!(all(), [None, Some(true), None]);
        fs::write(&ends, "damaged\n").unwrap();
        assert_eq!(says(&unknown), None);
        fs::remove_file(&ends).unwrap();
        assert_eq!(all(), [Some(true), Some(true), Some(false)]);
    }

    /// On a full disk the service cannot save the note of its look, and the saved one is of an older commit.
    /// Nothing has changed, so one look is enough, and it compares with the note of that look. The control:
    /// an answer without that note is not known, after all the looks.
    #[test]
    fn a_note_that_could_not_be_saved_is_no_change_during_the_look() {
        let case = Case::new();
        case.agent("first");
        case.result().unwrap();
        let saved = siblings::read_note(&case.layout).unwrap();
        case.agent("second");
        let looked = case.answer();
        let note = siblings::read_note(&case.layout).unwrap();
        assert_ne!(note.work.to, saved.work.to);
        // As if writing the new note had failed.
        siblings::write_note(&case.layout, &saved).unwrap();
        yards::tests::release(case.lock);
        let settle = |looked: &LookedResult| {
            let mut calls = 0;
            let answer = look_until_settled(&case.paths, &case.project, &case.layout, || {
                calls += 1;
                Ok(looked.clone())
            });
            let (result, why, _, _) = answer.unwrap();
            (calls, result.other_yards.is_some(), why)
        };
        let without = settle(&looked);
        assert_eq!(without, (LOOKS, false, Some(siblings::Why::ChangedDuring)));
        let with = LookedResult {
            note: Some(note),
            ..looked
        };
        assert_eq!(settle(&with), (1, true, None));
    }

    /// A note that is too large for the answer of the service does not cost the whole result: the service
    /// leaves it out and says so, the counts stay, the overlap with other yards is not known, and that takes
    /// one look, not the three of a change. The control: a note of ordinary size goes with the answer.
    #[test]
    fn a_note_too_large_for_the_answer_leaves_the_counts_and_the_overlap_unknown() {
        let case = Case::new();
        case.agent("first");
        case.result().unwrap();
        let saved = siblings::read_note(&case.layout).unwrap();
        case.agent("second");
        let base = case.answer();
        let small = siblings::read_note(&case.layout).unwrap();
        // As if the service could not save the note of its look.
        siblings::write_note(&case.layout, &saved).unwrap();
        yards::tests::release(case.lock);
        let answer = |note: siblings::Note| {
            let mut looked = LookedResult {
                note: Some(note),
                ..base.clone()
            };
            fit_the_note(&mut looked);
            looked
        };
        let control = answer(small.clone());
        assert!(
            control.note.is_some() && !control.note_too_large,
            "the control"
        );
        let mut large = small;
        let name = "n".repeat(600);
        large.files.committed = (0..8000).map(|i| format!("{name}{i}").into()).collect();
        let looked = answer(large);
        assert!(looked.note.is_none() && looked.note_too_large);
        assert!(crate::offline::fits_a_reply(&looked));
        let mut calls = 0;
        let (result, why, _, _) =
            look_until_settled(&case.paths, &case.project, &case.layout, || {
                calls += 1;
                Ok(looked.clone())
            })
            .unwrap();
        assert_eq!((calls, why), (1, Some(siblings::Why::CannotBeRead)));
        assert_eq!(result.commits, 2);
        assert!(result.other_yards.is_none());
    }

    /// The service sends the note of its look only when it could not save it, and the note comes through the
    /// answer whole. The control: a saved note is not sent.
    #[test]
    fn the_service_sends_only_a_note_that_it_could_not_save() {
        let case = Case::new();
        case.agent("first");
        let limits = YardLimits::default();
        let look = || {
            crate::handover::lend(
                &case.layout,
                &case.lock,
                &limits,
                &no_walls(),
                true,
                |checked| Ok(unsaved_note(&case.layout, checked)),
            )
            .unwrap()
        };
        assert_eq!(look(), None, "the control: the look saved its note");
        // A note of an older commit stays on the disk, as when the new one could not be written.
        let old = siblings::read_note(&case.layout).unwrap();
        case.agent("second");
        let sent = std::cell::RefCell::new(None);
        crate::handover::lend(
            &case.layout,
            &case.lock,
            &limits,
            &no_walls(),
            true,
            |checked| {
                siblings::write_note(&case.layout, &old).unwrap();
                *sent.borrow_mut() = unsaved_note(&case.layout, checked);
                Ok(())
            },
        )
        .unwrap();
        let sent = sent.into_inner().expect("the note of the look");
        assert_ne!(sent.work.to, old.work.to);
        let looked = LookedResult {
            note: Some(sent.clone()),
            ..case.answer()
        };
        assert!(crate::offline::fits_a_reply(&looked));
        let back: LookedResult =
            serde_json::from_slice(&serde_json::to_vec(&looked).unwrap()).unwrap();
        assert_eq!(back.note, Some(sent));
    }
}
