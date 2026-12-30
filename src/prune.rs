//! `sandyard prune`: a read-only list of the yards that could go, and of the ones that stay, and
//! with `--yes` the removal of exactly the yards whose review tokens the owner gives.
//!
//! The list changes nothing. It does not remove, repair, rename or name a yard, and it never
//! finishes a step that another command left behind. With `--dry-run` it does exactly what it does
//! without. A removal checks each yard again under its lock, see [`remove_chosen`].
//!
//! The list follows the catalog the way [`crate::ls`] walks it: the same checks, the same limits,
//! and no links are followed. A yard that cannot be read stays in the list with a reason, and one
//! broken yard never stops the others. The size of a yard is the apparent length of its regular
//! files, each file once however many hard links it has, over the yard folder and its review
//! storage.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::delete::retention::{
    Confirmed, Inspection, KeepKind, KeepReason, Recheck, Rechecked, Retention, ReviewToken,
};
use crate::escape::{escape_already_escaped, escape_untrusted};
use crate::folders::{at, child, error, optional_anchor, pinned, private};
use crate::ls::{CountMode, LsLimits, compute_disk_bytes_with_limits};
use crate::types::{
    REFUSAL_EXIT_CODE, Refusal, RefusalKind, SandyardPaths, SandyardResult, Timestamp, YardId,
    escape_control_chars,
};
use crate::yards::{self, optional, regular, resolved};

/// Maximum bytes read from a yard's `identity` file (matches `yards.rs`).
const MAX_IDENTITY_BYTES: u64 = 65_536;
/// Maximum characters shown for a name from a yard in the plain-text list.
const MAX_TEXT_CHARS: usize = 200;
/// How many characters of an ID the plain-text list shows.
const SHORT_ID_CHARS: usize = 12;
/// Counting a yard's size after its look into the copies, which runs in a service of its own
/// for each yard, so the list counts for longer than `sandyard ls` does: 10 seconds per yard
/// and 10 minutes for all yards together.
const PRUNE_MAX_WALK_DURATION: Duration = Duration::from_secs(10);
const PRUNE_MAX_TOTAL_DURATION: Duration = Duration::from_secs(600);

/// The warning that goes with every removable yard, in text and in JSON. Removing a yard destroys
/// more than its copies.
pub const WARNING: &str =
    "Removing a yard also destroys its home, with saved sign-ins and files outside Git.";

/// One yard in the list. Unknown values are `None`, never left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneEntry {
    /// The name of the yard, or the name of its folder when it has no name yet.
    pub yard: String,
    /// The ID of the yard, if it could be read.
    pub id: Option<String>,
    /// The folder of the project, if the yard's own `identity` could be read.
    pub project: Option<String>,
    /// The run of the last stop, if the stop could be read.
    pub last_run: Option<String>,
    /// When the last run stopped, if the stop could be read.
    pub stopped_at: Option<Timestamp>,
    /// How long ago the last stop was, if the stop is not in the future.
    pub stopped_for_seconds: Option<u64>,
    /// Apparent bytes of regular files, each once. A lower bound when `bytes_complete` is false.
    pub bytes: u64,
    /// False when anything could not be counted, or a limit stopped the count.
    pub bytes_complete: bool,
    /// True only when there is no reason to keep the yard and the ID and the last stop are known.
    pub removable: bool,
    /// The review token of a removable yard, see [`ReviewToken`]. `None` for every other yard.
    pub token: Option<String>,
    /// Every reason to keep the yard, as [`KeepReason`] serializes them.
    pub keep: Vec<KeepReason>,
}

/// The whole list, as the data of `sandyard prune --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneOutput {
    pub yards: Vec<PruneEntry>,
    /// [`WARNING`] when a removable yard is listed, else `None`.
    pub warning: Option<&'static str>,
}

impl PruneOutput {
    fn new(yards: Vec<PruneEntry>) -> Self {
        Self {
            warning: yards.iter().any(|yard| yard.removable).then_some(WARNING),
            yards,
        }
    }
}

/// Runs the list of `sandyard prune`, with `--dry-run` or without: both only list. With `json` the
/// list goes through [`crate::json_commands::prune`].
pub fn run_prune_command(paths: &SandyardPaths, json: bool) -> SandyardResult<()> {
    if json {
        return crate::json_commands::prune(paths).map(|_| ());
    }
    let list = collect(paths)?;
    write_out(&format_text(&list), "the list of yards")
}

fn write_out(text: &str, what: &str) -> SandyardResult<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write {what}: {e}."),
            )
        }),
    }
}

// ------------------------------------------------------------------ the command line

/// The exit code of a command line that `sandyard prune` refuses before it looks at any yard.
pub const USAGE_EXIT_CODE: i32 = 2;

/// How the list ends a command that removes. Each token follows, as the list prints it.
pub const REMOVE_COMMAND: &str = "sandyard prune --yes";

/// What the command line asks for, checked as a whole before anything is looked at: `None` for
/// the list, or the review tokens to remove, in their order. One wrong part refuses all of it.
pub fn request(
    dry_run: bool,
    yes: bool,
    force: bool,
    tokens: &[String],
) -> Result<Option<Vec<ReviewToken>>, Refusal> {
    let refuse = |message: String, hint: &str| {
        Refusal::new(RefusalKind::InvalidCommand, message).with_hint(hint.to_owned())
    };
    if force {
        return Err(refuse(
            "`sandyard prune` has no --force. It removes only the yards that its list has shown \
             as could go, each by its review token."
                .into(),
            "Run `sandyard prune` to see the list, and then `sandyard prune --yes TOKEN...` with \
             the tokens of the yards to remove. To see what deleting one yard with its work would \
             do: sandyard delete --dry-run --yard NAME",
        ));
    }
    if dry_run && yes {
        return Err(refuse(
            "--dry-run and --yes do not go together. Nothing was looked at or removed.".into(),
            "`sandyard prune --dry-run` only lists the yards. `sandyard prune --yes TOKEN...` \
             removes the yards of these tokens.",
        ));
    }
    if !yes {
        return match tokens.is_empty() {
            true => Ok(None),
            false => Err(refuse(
                "A review token removes a yard only together with --yes. Nothing was looked at \
                 or removed."
                    .into(),
                "To remove the yards of these tokens: sandyard prune --yes TOKEN... To see the \
                 list: sandyard prune",
            )),
        };
    }
    let copy = "Copy the whole tokens from the last line of a new `sandyard prune` list, and \
                give each one once.";
    if tokens.is_empty() {
        return Err(refuse(
            "--yes needs the review token of each yard to remove. Nothing was looked at or \
             removed."
                .into(),
            "Run `sandyard prune`. Its last line is the whole command for the yards that could go.",
        ));
    }
    let mut parsed: Vec<ReviewToken> = Vec::with_capacity(tokens.len());
    for text in tokens {
        if text.is_empty() {
            return Err(refuse(
                "An empty review token. Nothing was looked at or removed.".into(),
                copy,
            ));
        }
        let shown = escape_untrusted(text.as_bytes(), MAX_TEXT_CHARS);
        let Ok(token) = text.parse::<ReviewToken>() else {
            return Err(refuse(
                format!(
                    "\"{shown}\" is no review token, or only a part of one. Nothing was looked \
                     at or removed."
                ),
                copy,
            ));
        };
        if parsed
            .iter()
            .any(|seen| seen.instance() == token.instance())
        {
            return Err(refuse(
                format!(
                    "Two review tokens are for the yard with the ID {}. Nothing was looked at or \
                     removed.",
                    token.instance()
                ),
                copy,
            ));
        }
        parsed.push(token);
    }
    Ok(Some(parsed))
}

// ------------------------------------------------------------------ the removal

/// What became of one chosen yard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Gone by this command, with its home. Its logs stay.
    Removed,
    /// Nothing of it was removed, for `reason`.
    Kept,
    /// It has lost its name and is gone for every command, but a part of it is still there.
    PartlyRemoved,
    /// Ctrl-C ended the command before this yard was looked at. Nothing of it was removed.
    NotLookedAt,
}

/// One chosen yard, as `sandyard prune --yes` reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chosen {
    /// The token as it was given.
    pub token: String,
    /// The ID of the yard in the token.
    pub id: String,
    /// The name of the yard with this ID, if one was found.
    pub yard: Option<String>,
    pub outcome: Outcome,
    /// Why it was kept. `None` for every other outcome.
    pub reason: Option<Recheck>,
    /// Every reason to keep it that the check found.
    pub keep: Vec<KeepReason>,
    /// The last run of the yard, whose log stays.
    pub last_run: Option<String>,
    /// What is still there of a yard that was removed only in part.
    pub left: Option<String>,
    /// What finishes the removal of a yard that was removed only in part.
    pub next: Option<String>,
}

impl Chosen {
    fn new(token: &ReviewToken, yard: Option<&YardId>, outcome: Outcome) -> Self {
        Self {
            token: token.to_string(),
            id: token.instance().into(),
            yard: yard.map(|yard| yard.as_str().into()),
            outcome,
            reason: None,
            keep: vec![],
            last_run: None,
            left: None,
            next: None,
        }
    }

    fn kept(token: &ReviewToken, yard: Option<&YardId>, answer: Rechecked) -> Self {
        Self {
            reason: Some(answer.answer),
            keep: answer.reasons,
            ..Self::new(token, yard, Outcome::Kept)
        }
    }
}

/// The answer of the offline service for one yard: `None` when it ended without one, and whether
/// the owner pressed Ctrl-C meanwhile.
type Asked = (Option<SandyardResult<Confirmed>>, bool);

/// Removes the yards of these tokens, one after the other in their order, each in its own offline
/// service and only if it is still exactly as the list has shown it. `each` hears of every yard
/// as soon as it is done. After Ctrl-C no further yard is looked at, and nothing goes on later.
pub fn remove_chosen(
    paths: &SandyardPaths,
    tokens: &[ReviewToken],
    each: &mut dyn FnMut(&Chosen),
) -> SandyardResult<Vec<Chosen>> {
    // Ctrl-C reaches the service only through [`crate::offline::wait_or_stop`], which waits for
    // its end, so that what is said is what was done.
    crate::terminal::hold_interrupts();
    remove_with(
        paths,
        tokens,
        &|paths, yard, project, token| {
            let (send, answer) = std::sync::mpsc::channel();
            let (paths, yard, project) = (paths.clone(), yard.clone(), project.to_owned());
            let token = token.clone();
            let place = crate::printed::place();
            std::thread::spawn(move || {
                crate::printed::set(place);
                send.send(crate::offline::confirm(&paths, &yard, &project, &token))
            });
            crate::offline::wait_or_stop(&answer)
        },
        &crate::terminal::was_interrupted,
        each,
    )
}

pub(crate) fn remove_with(
    paths: &SandyardPaths,
    tokens: &[ReviewToken],
    confirm: &dyn Fn(&SandyardPaths, &YardId, &Path, &ReviewToken) -> Asked,
    interrupted: &dyn Fn() -> bool,
    each: &mut dyn FnMut(&Chosen),
) -> SandyardResult<Vec<Chosen>> {
    let paths = resolved(paths)?;
    let mut all = Vec::with_capacity(tokens.len());
    let mut stopped = false;
    for token in tokens {
        stopped = stopped || interrupted();
        let chosen = match stopped {
            true => Chosen::new(token, None, Outcome::NotLookedAt),
            false => match find(&paths, token, Instant::now() + FIND_TIME) {
                Err(answer) => Chosen::kept(token, None, answer),
                Ok((yard, project)) => {
                    // The search of the yard can take a minute. A service that is started after
                    // a Ctrl-C in it would only be stopped again, without an answer of its own.
                    stopped = interrupted();
                    match stopped {
                        true => Chosen::new(token, Some(&yard), Outcome::NotLookedAt),
                        false => asked(&paths, token, &yard, &project, confirm, &mut stopped),
                    }
                }
            },
        };
        each(&chosen);
        all.push(chosen);
    }
    Ok(all)
}

/// What became of one yard that was found, after its service has answered.
fn asked(
    paths: &SandyardPaths,
    token: &ReviewToken,
    yard: &YardId,
    project: &Path,
    confirm: &dyn Fn(&SandyardPaths, &YardId, &Path, &ReviewToken) -> Asked,
    stopped: &mut bool,
) -> Chosen {
    let (answer, was_interrupted) = confirm(paths, yard, project, token);
    *stopped = *stopped || was_interrupted;
    match answer {
        Some(Ok(confirmed)) => confirmed_as(token, yard, confirmed),
        // The service refused before its removal began, so this command has removed nothing,
        // whatever another command has done with the yard meanwhile.
        Some(Err(e)) if e.kind != RefusalKind::HandoverInvalid => {
            Chosen::kept(token, Some(yard), Rechecked::failed(&e))
        }
        // No service was started, so whatever is gone now was removed by another command.
        Some(Err(e)) if e.code == crate::offline::NOT_STARTED => {
            still_there(token, yard, Some(Err(e)), *stopped)
        }
        // The service ended without an answer that says what it has done.
        answer => after_no_answer(paths, token, yard, answer, *stopped),
    }
}

fn confirmed_as(token: &ReviewToken, yard: &YardId, confirmed: Confirmed) -> Chosen {
    let Confirmed {
        answer,
        last_run,
        retention,
    } = confirmed;
    let chosen = match retention {
        Retention::Removed => Chosen::new(token, Some(yard), Outcome::Removed),
        Retention::Kept(reasons) => Chosen::kept(token, Some(yard), Rechecked { answer, reasons }),
        Retention::NotAllRemoved(e) => {
            partly(token, yard, shown_line(e.message), e.hint.map(shown_line))
        }
    };
    Chosen { last_run, ..chosen }
}

fn partly(token: &ReviewToken, yard: &YardId, left: String, next: Option<String>) -> Chosen {
    Chosen {
        left: Some(left),
        next: Some(next.unwrap_or_else(|| {
            "Look inside what is left before deciding whether to remove it.".to_owned()
        })),
        ..Chosen::new(token, Some(yard), Outcome::PartlyRemoved)
    }
}

/// The service ended without an answer, after an error, a limit of time or Ctrl-C. Only the
/// rename of the yard to its temporary name removes it, and only that service could do it, so
/// what is there now says what it has done.
fn after_no_answer(
    paths: &SandyardPaths,
    token: &ReviewToken,
    yard: &YardId,
    answer: Option<SandyardResult<Confirmed>>,
    stopped: bool,
) -> Chosen {
    // A yard under this name counts as still there unless it is surely gone. One whose ID or
    // folder cannot be read may be the one of the token. One with another ID only says that the
    // chosen yard has lost its name, not which command has removed it.
    match optional_anchor(&paths.yard_dir(yard)) {
        Ok(None) => (),
        Ok(Some(dir)) => match crate::yards::history(&dir) {
            Ok(history) if history.instance != token.instance() => {
                return Chosen::kept(
                    token,
                    Some(yard),
                    Rechecked::without_look(
                        Recheck::Replaced,
                        KeepKind::Unreadable,
                        "the offline service ended without an answer, and another yard has \
                         taken the name of the chosen one",
                    ),
                );
            }
            _ => return still_there(token, yard, answer, stopped),
        },
        Err(_) => return still_there(token, yard, answer, stopped),
    }
    let aside = paths.yards_dir.join(format!(".tmp-{yard}"));
    if aside.symlink_metadata().is_ok() {
        let left = format!(
            "The yard {yard} is gone, but its removal stopped half-way. Still there: {}",
            escape_untrusted(aside.as_os_str().as_bytes(), MAX_TEXT_CHARS)
        );
        let next = optional_anchor(&aside)
            .ok()
            .flatten()
            .and_then(|dir| yards::rest_deletion(&dir, yard, Some(token.instance())));
        return partly(token, yard, left, next);
    }
    // The review storage goes first in a removal, and it is the one part that the rights of a
    // folder can keep from going, so it may be all that is left.
    let review = paths.review_repo_dir(yard);
    match review.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        found => return review_left(token, yard, &review, found.is_ok()),
    }
    Chosen::new(token, Some(yard), Outcome::Removed)
}

/// The yard is still there under its name, with the ID of the token or with one that cannot be
/// read, so the removal has not begun.
fn still_there(
    token: &ReviewToken,
    yard: &YardId,
    answer: Option<SandyardResult<Confirmed>>,
    stopped: bool,
) -> Chosen {
    let answer = match (answer, stopped) {
        (_, true) => Rechecked::without_look(
            Recheck::Stopped,
            KeepKind::Unreadable,
            "you ended the check with Ctrl-C before the removal began",
        ),
        (Some(Err(e)), false) => Rechecked::failed(&e),
        (_, false) => Rechecked::without_look(
            Recheck::Unreadable,
            KeepKind::Unreadable,
            "the offline service ended without an answer, and the yard is still there",
        ),
    };
    Chosen::kept(token, Some(yard), answer)
}

/// The yard has lost its name, and its review storage is still there (`there`), or it cannot be
/// looked at. What `sandyard delete` says then, see `delete::review_left`.
fn review_left(token: &ReviewToken, yard: &YardId, review: &Path, there: bool) -> Chosen {
    let shown = escape_untrusted(review.as_os_str().as_bytes(), MAX_TEXT_CHARS);
    let state = if there {
        "is still there"
    } else {
        "cannot be looked at"
    };
    let path = crate::escape::shell_name(review.as_os_str().as_bytes());
    partly(
        token,
        yard,
        format!(
            "The yard {yard} and its sign-in are gone, but not all: its review storage {state}: \
             {shown}"
        ),
        Some(format!(
            "It holds the commits that `sandyard diff` has shown. Look inside {path} before \
             deciding whether to remove it."
        )),
    )
}

/// Runs `sandyard prune --yes TOKEN...` in text. The exit code is 0 only when every chosen yard
/// is gone by this command.
pub fn run_removal(paths: &SandyardPaths, tokens: &[ReviewToken]) -> SandyardResult<i32> {
    let mut failed = None;
    let all = remove_chosen(paths, tokens, &mut |chosen| {
        if failed.is_none()
            && let Err(e) = write_out(&chosen_text(chosen), "what was removed")
        {
            failed = Some(e);
        }
    })?;
    let done = all_removed(&all);
    let text = summary_text(&all);
    // Every yard is handled before an error of the output is told.
    failed.map_or(Ok(()), Err)?;
    write_out(&text, "what was removed")?;
    Ok(if done { 0 } else { REFUSAL_EXIT_CODE })
}

/// Whether every chosen yard is gone by this command.
pub fn all_removed(all: &[Chosen]) -> bool {
    all.iter().all(|chosen| chosen.outcome == Outcome::Removed)
}

/// One sentence for each reason of a kept yard.
fn reason_text(answer: Recheck) -> &'static str {
    match answer {
        Recheck::Unchanged => "nothing speaks against it, but it was not removed",
        Recheck::Replaced => "another yard has taken its place",
        Recheck::Gone => {
            "no yard has this ID any more; a yard of the same name would be a new one, with \
             another ID"
        }
        Recheck::StartedAgain => "it was started again since the list",
        Recheck::ChangedFiles => {
            "files in it, in its home or in its review storage changed since the list"
        }
        Recheck::NewCheckpoint => "it has a new checkpoint",
        Recheck::Busy => "a run or another command of Sandyard uses it",
        Recheck::StillWriting => "a program still has a file of it open for writing",
        Recheck::Unreadable => "something in it could not be read for certain",
        Recheck::OutOfTime => "its check ran out of time",
        Recheck::Stopped => "you ended its check with Ctrl-C",
    }
}

fn chosen_text(chosen: &Chosen) -> String {
    let id = &chosen.id[..SHORT_ID_CHARS.min(chosen.id.len())];
    let yard = match &chosen.yard {
        Some(name) => format!("the yard {} (ID {id})", shown_line(name.clone())),
        None => format!("the yard with the ID {id}"),
    };
    match chosen.outcome {
        Outcome::Removed => {
            let log = match &chosen.last_run {
                Some(run) => format!(": sandyard log --run {}", shown_line(run.clone())),
                None => String::new(),
            };
            format!("Removed {yard} with its home. Its logs stay{log}\n")
        }
        Outcome::Kept => {
            let why = match chosen.reason {
                Some(Recheck::ChangedFiles)
                    if chosen.keep.iter().any(|why| {
                        matches!(
                            why.kind,
                            KeepKind::Delivery
                                | KeepKind::Unlanded
                                | KeepKind::ReviewNotLanded
                                | KeepKind::Unreadable
                        ) || why.kind == KeepKind::ChangedMeanwhile && why.detail.is_some()
                    }) =>
                {
                    "the conditions for removal changed since the list"
                }
                other => other.map_or("", reason_text),
            };
            let mut text = format!("Kept {yard}: {why}. Nothing of it was removed.\n");
            for reason in &chosen.keep {
                text.push_str(&format!("  - {}\n", shown_line(reason.to_string())));
            }
            text
        }
        Outcome::PartlyRemoved => format!(
            "Removed only in part: {yard}. It is gone for every command, but not all of it is \
             deleted.\n  {}\n  To finish it: {}\n",
            chosen.left.as_deref().unwrap_or_default(),
            chosen.next.as_deref().unwrap_or_default()
        ),
        Outcome::NotLookedAt => format!(
            "Not looked at: {yard}, because Ctrl-C ended the command. Nothing of it was \
             removed.\n"
        ),
    }
}

fn summary_text(all: &[Chosen]) -> String {
    let number = |outcome| all.iter().filter(|c| c.outcome == outcome).count();
    let removed = number(Outcome::Removed);
    let partial = number(Outcome::PartlyRemoved);
    let mut text = if partial == 0 {
        format!("Removed {removed} of {} chosen yards.\n", all.len())
    } else {
        let chosen = crate::types::count(all.len() as u64, "chosen yard", "chosen yards");
        format!(
            "Of {chosen}, Sandyard removed {removed} completely and {partial} only in part.\n\
             For each partial removal, follow the step under \"To finish it\" above.\n"
        )
    };
    if removed + partial < all.len() {
        text.push_str("Run `sandyard prune` to see which yards can go now.\n");
    }
    text
}

// ------------------------------------------------------------------ the list

/// Lists every yard, reading nothing but what a read-only look may read. The inspection runs in
/// its own offline service, once per yard that has a readable `identity`.
pub fn collect(paths: &SandyardPaths) -> SandyardResult<PruneOutput> {
    let limits = LsLimits {
        max_walk_duration: PRUNE_MAX_WALK_DURATION,
        max_total_duration: PRUNE_MAX_TOTAL_DURATION,
        ..LsLimits::standard()
    };
    collect_with(
        paths,
        limits,
        &mut Instant::now,
        &mut SystemTime::now,
        &|paths, yard, project| crate::offline::inspect(paths, yard, project),
    )
}

pub(crate) fn collect_with(
    paths: &SandyardPaths,
    limits: LsLimits,
    now: &mut dyn FnMut() -> Instant,
    now_wall: &mut dyn FnMut() -> SystemTime,
    inspect: &dyn Fn(&SandyardPaths, &YardId, &Path) -> SandyardResult<Inspection>,
) -> SandyardResult<PruneOutput> {
    let mut overall_deadline = now() + limits.max_total_duration;
    let paths = resolved(paths)?;
    let Some(yards_root) = optional_anchor(&paths.yards_dir)? else {
        return Ok(PruneOutput::new(Vec::new()));
    };
    private(&yards_root).map_err(at(&paths.yards_dir))?;

    let reviews_root = match optional_anchor(&paths.reviews_dir)? {
        Some(dir) => {
            private(&dir).map_err(at(&paths.reviews_dir))?;
            Some(dir)
        }
        None => None,
    };

    let all_names = catalog_names(&yards_root).map_err(at(&paths.yards_dir))?;
    let finalized: HashSet<&str> = all_names
        .iter()
        .filter_map(|name| name.to_str())
        .filter(|name| YardId::new(*name).is_ok())
        .collect();

    let mut yards = Vec::new();
    for raw_name in &all_names {
        let Some(name) = raw_name.to_str() else {
            yards.push(not_a_yard(raw_name.as_bytes()));
            continue;
        };
        let staging = name
            .strip_prefix(".tmp-")
            .filter(|id| YardId::new(*id).is_ok());
        let yard_id = match staging {
            Some(id) => YardId::new(id).expect("checked above"),
            None => {
                let Ok(id) = YardId::new(name) else {
                    yards.push(not_a_yard(name.as_bytes()));
                    continue;
                };
                id
            }
        };
        let current = now();
        if current >= overall_deadline {
            yards.push(timed_out_entry(name));
            continue;
        }
        let entry = if staging.is_some() {
            collect_staging(
                &yards_root,
                reviews_root.as_ref(),
                name,
                &yard_id,
                finalized.contains(yard_id.as_str()),
                limits,
                current,
                overall_deadline,
            )
        } else {
            collect_one(
                &paths,
                &yards_root,
                reviews_root.as_ref(),
                &yard_id,
                limits,
                &mut overall_deadline,
                now,
                now_wall,
                inspect,
            )
        };
        if let Some(entry) = entry {
            yards.push(entry);
        }
    }
    Ok(PruneOutput::new(yards))
}

/// Every entry of the yards folder, by its raw bytes, sorted by those bytes. Unlike
/// [`yards::names`], which drops names that are not UTF-8, this keeps them so the list can
/// show that something is there which Sandyard does not understand. Sandyard puts only yards
/// and `.tmp-…` staging folders directly into this folder, so every other entry is not a yard.
fn catalog_names(dir: &File) -> SandyardResult<Vec<OsString>> {
    let mut names = Vec::new();
    for item in fs::read_dir(pinned(dir)).map_err(error)? {
        names.push(item.map_err(error)?.file_name());
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(names)
}

/// An entry of the yards folder that is neither a yard nor a `.tmp-…` staging folder. Listed
/// with its name made safe, no facts, and never opened or followed.
fn not_a_yard(name: &[u8]) -> PruneEntry {
    PruneEntry {
        yard: escape_untrusted(name, usize::MAX),
        id: None,
        project: None,
        last_run: None,
        stopped_at: None,
        stopped_for_seconds: None,
        bytes: 0,
        bytes_complete: false,
        removable: false,
        token: None,
        keep: vec![unreadable("this entry is not a yard")],
    }
}

fn timed_out_entry(name: &str) -> PruneEntry {
    PruneEntry {
        yard: name.to_owned(),
        id: None,
        project: None,
        last_run: None,
        stopped_at: None,
        stopped_for_seconds: None,
        bytes: 0,
        bytes_complete: false,
        removable: false,
        token: None,
        keep: vec![unreadable(
            "overall time limit reached before this yard was inspected",
        )],
    }
}

/// A finished yard. `None` only when the folder vanished between listing the catalog and opening
/// it, as in `sandyard ls`.
#[allow(clippy::too_many_arguments)]
fn collect_one(
    paths: &SandyardPaths,
    yards_root: &File,
    reviews_root: Option<&File>,
    yard_id: &YardId,
    limits: LsLimits,
    overall_deadline: &mut Instant,
    now: &mut dyn FnMut() -> Instant,
    now_wall: &mut dyn FnMut() -> SystemTime,
    inspect: &dyn Fn(&SandyardPaths, &YardId, &Path) -> SandyardResult<Inspection>,
) -> Option<PruneEntry> {
    let mut entry = PruneEntry {
        yard: yard_id.as_str().to_owned(),
        id: None,
        project: None,
        last_run: None,
        stopped_at: None,
        stopped_for_seconds: None,
        bytes: 0,
        bytes_complete: false,
        removable: false,
        token: None,
        keep: Vec::new(),
    };
    let yard_dir = match child(yards_root, Path::new(yard_id.as_str())) {
        Ok(dir) => dir,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => {
            entry.keep.push(unreadable(e.to_string()));
            return Some(entry);
        }
    };
    if let Err(e) = private(&yard_dir) {
        entry.keep.push(unreadable(e.message));
        return Some(entry);
    }

    match read_identity(&yard_dir) {
        Ok(Some(identity)) => {
            let project = project_root(&identity.project);
            entry.project = Some(project.clone());
            let waited_before = crate::offline::waited();
            let inspected = inspect(paths, yard_id, Path::new(&project));
            // Waiting for an offline place does not consume prune's own time budget.
            *overall_deadline += crate::offline::waited().saturating_sub(waited_before);
            match inspected {
                Ok(found) => fill_from_inspection(&mut entry, found, now_wall),
                Err(e) => entry.keep.push(from_refusal(&e)),
            }
        }
        Ok(None) => {
            entry.keep.push(unreadable("missing identity file"));
        }
        Err(e) => {
            entry.keep.push(from_refusal(&e));
        }
    }

    // The look into the copies runs in a service of its own and can take longer than the
    // counting may, so the counting starts at a new time, not at the start of the look.
    let count_started = now();
    let disk = compute_disk_bytes_with_limits(
        &yard_dir,
        reviews_root,
        yard_id,
        limits,
        count_started,
        *overall_deadline,
        CountMode::Apparent,
    );
    entry.bytes = disk.bytes;
    entry.bytes_complete = !disk.more;
    entry.removable = finish(&entry);
    if !entry.removable {
        entry.token = None;
    }
    Some(entry)
}

fn fill_from_inspection(
    entry: &mut PruneEntry,
    found: Inspection,
    now_wall: &mut dyn FnMut() -> SystemTime,
) {
    entry.id = found.instance;
    entry.keep = found.reasons;
    entry.token = found.token;
    let Some(stop) = found.stopped else {
        return;
    };
    entry.last_run = Some(stop.run.as_str().to_owned());
    entry.stopped_at = Some(stop.ended());
    let when = UNIX_EPOCH + Duration::from_millis(stop.ended_unix_ms);
    match now_wall().duration_since(when) {
        Ok(ago) => entry.stopped_for_seconds = Some(ago.as_secs()),
        Err(_) => entry
            .keep
            .push(unreadable("the last stop of this yard is in the future")),
    }
}

/// A yard that has no name yet: the rest of an interrupted first start, or the rest of an
/// interrupted deletion. Listed under the name of its folder, kept, and never inspected, renamed
/// or finished. `None` only when the folder vanished after the catalog was listed.
#[allow(clippy::too_many_arguments)]
fn collect_staging(
    yards_root: &File,
    reviews_root: Option<&File>,
    folder_name: &str,
    yard_id: &YardId,
    has_finalized: bool,
    limits: LsLimits,
    started: Instant,
    overall_deadline: Instant,
) -> Option<PruneEntry> {
    let mut entry = PruneEntry {
        yard: folder_name.to_owned(),
        id: None,
        project: None,
        last_run: None,
        stopped_at: None,
        stopped_for_seconds: None,
        bytes: 0,
        bytes_complete: false,
        removable: false,
        token: None,
        keep: Vec::new(),
    };
    let yard_dir = match child(yards_root, Path::new(folder_name)) {
        Ok(dir) => dir,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => {
            entry.keep.push(unreadable(e.to_string()));
            return Some(entry);
        }
    };
    if let Err(e) = private(&yard_dir) {
        entry.keep.push(unreadable(e.message));
        return Some(entry);
    }
    let first_start = yards::not_ready_yet(yards_root, yard_id);
    match optional(&yard_dir, "entered") {
        _ if let Some(refusal) = first_start => entry.keep.push(from_refusal(&Refusal {
            hint: None,
            ..refusal
        })),
        Ok(Some(_)) => entry.keep.push(unreadable(
            "the first start of this yard did not finish, so it has no name yet",
        )),
        // A first start that was cut off before its command ran leaves the same folder.
        Ok(None) => entry.keep.push(unreadable(
            "only the rest of a yard that was being deleted is there, or of a first start that \
             was cut off before its command ran",
        )),
        Err(e) => entry.keep.push(from_refusal(&e)),
    }
    let disk = compute_disk_bytes_with_limits(
        &yard_dir,
        if has_finalized { None } else { reviews_root },
        yard_id,
        limits,
        started,
        overall_deadline,
        CountMode::Apparent,
    );
    entry.bytes = disk.bytes;
    entry.bytes_complete = !disk.more;
    entry.removable = finish(&entry);
    Some(entry)
}

/// The removable rule, in one place: no reason to keep it, and the ID, the last stop and the
/// review token known.
fn finish(entry: &PruneEntry) -> bool {
    entry.keep.is_empty()
        && entry.id.is_some()
        && entry.stopped_at.is_some()
        && entry.token.is_some()
}

/// How long the search for the yard of a token may take, before its check under the lock.
const FIND_TIME: Duration = Duration::from_secs(60);

/// Checks one review token from the list again, right before a removal. It reads everything anew:
/// the yard with this ID is searched in the catalog, and then inspected in its own offline service
/// under its lock exactly as for the list. Nothing but the token comes from the caller, and the
/// token decides nothing: only a fresh inspection that finds no reason to keep the yard and gives
/// the same token is [`Recheck::Unchanged`]. A token that is not one is an error.
pub fn recheck(paths: &SandyardPaths, token: &str) -> SandyardResult<Rechecked> {
    let token: ReviewToken = token.parse()?;
    recheck_with(
        paths,
        &token,
        Instant::now() + FIND_TIME,
        &|paths, yard, project| crate::offline::recheck(paths, yard, project, &token),
    )
}

fn recheck_with(
    paths: &SandyardPaths,
    token: &ReviewToken,
    end: Instant,
    check: &dyn Fn(&SandyardPaths, &YardId, &Path) -> SandyardResult<Rechecked>,
) -> SandyardResult<Rechecked> {
    let paths = resolved(paths)?;
    Ok(match find(&paths, token, end) {
        Err(answer) => answer,
        Ok((yard_id, project)) => match check(&paths, &yard_id, &project) {
            Ok(answer) => answer,
            Err(e) => Rechecked::failed(&e),
        },
    })
}

/// The one yard with the ID of the token, by its name, and the folder of its project. Searched
/// in the catalog anew: nothing but the token comes from the caller. Otherwise why it stays.
fn find(
    paths: &SandyardPaths,
    token: &ReviewToken,
    end: Instant,
) -> Result<(YardId, PathBuf), Rechecked> {
    let unclear =
        |answer, detail: &str| Rechecked::without_look(answer, KeepKind::Unreadable, detail);
    let yards_root = match optional_anchor(&paths.yards_dir) {
        Ok(Some(root)) => root,
        Ok(None) => return Err(gone()),
        Err(e) => return Err(Rechecked::failed(&e)),
    };
    let names = private(&yards_root).and_then(|_| catalog_names(&yards_root));
    let names = names.map_err(|e| Rechecked::failed(&at(&paths.yards_dir)(e)))?;
    let mut found = Vec::new();
    let mut unread = 0u64;
    for name in names {
        if Instant::now() >= end {
            return Err(unclear(
                Recheck::OutOfTime,
                "the time for the search of the yard is up",
            ));
        }
        // Staging folders and foreign entries are never a yard with an ID.
        let Some(yard_id) = name.to_str().and_then(|name| YardId::new(name).ok()) else {
            continue;
        };
        let Ok(dir) = child(&yards_root, Path::new(yard_id.as_str())) else {
            continue;
        };
        // A yard whose ID cannot be read may be the one of the token.
        match private(&dir).and_then(|_| crate::yards::history(&dir)) {
            Ok(history) if history.instance == token.instance() => found.push((yard_id, dir)),
            Ok(_) => (),
            Err(_) => unread += 1,
        }
    }
    let (yard_id, dir) = match found.len() {
        0 if unread > 0 => {
            return Err(unclear(
                Recheck::Unreadable,
                "no yard that could be read has the ID of this token, and the ID of another \
                 could not be read",
            ));
        }
        0 => return Err(gone()),
        1 => found.pop().expect("one"),
        _ => {
            return Err(unclear(
                Recheck::Unreadable,
                "more than one yard has the ID of this token",
            ));
        }
    };
    match read_identity(&dir) {
        Ok(Some(identity)) => Ok((yard_id, project_root(&identity.project).into())),
        Ok(None) => Err(unclear(Recheck::Unreadable, "missing identity file")),
        Err(e) => Err(Rechecked::failed(&e)),
    }
}

/// No yard has the ID of the token any more.
fn gone() -> Rechecked {
    Rechecked::without_look(
        Recheck::Gone,
        KeepKind::Unreadable,
        "no yard has the ID of this token any more",
    )
}

fn unreadable(detail: impl Into<String>) -> KeepReason {
    KeepReason {
        kind: KeepKind::Unreadable,
        copy: None,
        count: 1,
        detail: Some(clean(detail.into())),
    }
}

/// An error as a reason to keep, with its text made safe to show, as the inspection does.
fn from_refusal(e: &Refusal) -> KeepReason {
    let text = match &e.hint {
        Some(hint) => format!("{}. {hint}", e.message.trim_end_matches('.')),
        None => e.message.clone(),
    };
    KeepReason {
        // A yard that is in use is running, as in `delete::retention::locking`.
        kind: match e.kind {
            RefusalKind::YardBusy => KeepKind::Running,
            _ => KeepKind::Unreadable,
        },
        copy: None,
        count: 1,
        detail: Some(clean(text)),
    }
}

fn clean(text: String) -> String {
    escape_control_chars(&text.replace('\n', " "), false)
}

/// Text that the list shows, which can already hold an escaped name. Hide every unseen sign that
/// remains, without doubling a backslash. A line break becomes a space so one reason stays one line.
fn shown_line(text: String) -> String {
    escape_already_escaped(&text.replace('\n', " "), usize::MAX)
}

/// The `identity` file, read the way `sandyard ls` reads it. `Ok(None)` when it is not there.
fn read_identity(yard_dir: &File) -> SandyardResult<Option<Identity>> {
    let info = match child(yard_dir, Path::new("identity")) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    regular(&info)?;
    let file = File::open(pinned(&info)).map_err(error)?;
    let identity: Identity = serde_json::from_reader(file.take(MAX_IDENTITY_BYTES))
        .map_err(|e| crate::folders::refuse(e.to_string()))?;
    if identity.project.is_empty() || project_root(&identity.project).is_empty() {
        return Err(crate::folders::refuse("empty project path"));
    }
    Ok(Some(identity))
}

#[derive(Debug, Deserialize)]
struct Identity {
    #[allow(dead_code)]
    project_id: String,
    project: String,
}

/// The folder of the project, from the common directory of its Git.
fn project_root(common_dir: &str) -> String {
    let path = Path::new(common_dir);
    if path.file_name() == Some(std::ffi::OsStr::new(".git"))
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        return path_for_json(parent);
    }
    path_for_json(path)
}

fn path_for_json(path: &Path) -> String {
    match path.to_str() {
        Some(valid) => valid.to_owned(),
        None => escape_untrusted(path.as_os_str().as_bytes(), usize::MAX),
    }
}

/// The plain-text list: first the yards that could go, then the ones that stay with every
/// reason, then one line with the sum. Every name from a yard, a project or a run is escaped.
pub fn format_text(output: &PruneOutput) -> String {
    if output.yards.is_empty() {
        return "No yards.\nThis command removes nothing.\n".to_owned();
    }
    let mut out = String::new();
    let (could_go, staying): (Vec<&PruneEntry>, Vec<&PruneEntry>) =
        output.yards.iter().partition(|yard| yard.removable);
    if !could_go.is_empty() {
        out.push_str(&format!("Could go ({}):\n", could_go.len()));
        for yard in &could_go {
            out.push_str(&yard_line(yard));
            if let Some(token) = &yard.token {
                out.push_str(&format!("  token: {}\n", shown_line(token.clone())));
            }
        }
    }
    if !staying.is_empty() {
        out.push_str(&format!("Staying ({}):\n", staying.len()));
        for yard in &staying {
            out.push_str(&yard_line(yard));
            for reason in &yard.keep {
                // The finished text can hold a raw folder or detail, so escape it once here.
                out.push_str(&format!("  - {}\n", shown_line(reason.to_string())));
            }
        }
    }
    out.push_str(&format!(
        "Total: {} could go, {} staying.\n",
        could_go.len(),
        staying.len()
    ));
    out.push_str("This command removes nothing.\n");
    if !could_go.is_empty() {
        out.push_str(WARNING);
        out.push_str(
            "\nNot checked: whether the home holds files of value, because a clean copy says \
             nothing about them.\nTo remove the yards that could go, with their homes, run:\n",
        );
        out.push_str(REMOVE_COMMAND);
        for token in could_go.iter().filter_map(|yard| yard.token.as_ref()) {
            out.push(' ');
            out.push_str(&shown_line(token.clone()));
        }
        out.push('\n');
    }
    out
}

fn yard_line(yard: &PruneEntry) -> String {
    let shown = |text: &str| escape_untrusted(text.as_bytes(), MAX_TEXT_CHARS);
    let project = yard
        .project
        .as_deref()
        .map_or_else(|| "unknown".to_owned(), shown);
    let id = match &yard.id {
        Some(id) if id.chars().count() > SHORT_ID_CHARS => {
            // Cut on characters, never inside one, then escape like every other piece.
            let cut: String = id.chars().take(SHORT_ID_CHARS).collect();
            shown(&format!("{cut}…"))
        }
        Some(id) => shown(id),
        None => "unknown".to_owned(),
    };
    let last_run = match &yard.last_run {
        Some(run) => shown(run),
        None => "none".to_owned(),
    };
    let stopped = match (yard.stopped_at, yard.stopped_for_seconds) {
        (Some(when), Some(ago)) => format!("{} ({})", format_ago(ago), when.to_rfc3339()),
        (Some(when), None) => when.to_rfc3339(),
        (None, _) => "unknown".to_owned(),
    };
    let size = if yard.bytes_complete {
        crate::ls::format_bytes(yard.bytes)
    } else {
        format!(
            "at least {}",
            crate::ls::format_bytes_lower_bound(yard.bytes)
        )
    };
    format!(
        "- {} — project: {project}, id: {id}, last run: {last_run}, stopped {stopped}, {size}\n",
        escape_already_escaped(&yard.yard, MAX_TEXT_CHARS)
    )
}

/// The same with `ago`, where that fits.
pub(crate) fn format_ago(seconds: u64) -> String {
    match seconds {
        0 => format_age(0),
        _ => format!("{} ago", format_age(seconds)),
    }
}

/// A whole number of seconds as an age: `just now`, `3 minutes ago`, `2 hours ago`, and so on.
fn format_age(seconds: u64) -> String {
    match seconds {
        0 => "just now".to_owned(),
        1 => "1 second".to_owned(),
        2..=59 => format!("{seconds} seconds"),
        60..=119 => "1 minute".to_owned(),
        120..=3599 => format!("{} minutes", seconds / 60),
        3600..=7199 => "1 hour".to_owned(),
        7200..=86_399 => format!("{} hours", seconds / 3_600),
        86_400..=172_799 => "1 day".to_owned(),
        _ => format!("{} days", seconds / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delete::retention::KeptCopy;
    use crate::folders::ensure_private_dir;
    use crate::json::{VERSION_FIELD, to_line};
    use crate::types::RefusalKind;
    use serde_json::{Value, json};
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Seek;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    const PRUNE_SCHEMA: &str = include_str!("../docs/schema/prune.json");
    /// 2023-11-14T22:13:20.000Z, the fixed "now" of the tests.
    const NOW_MS: u64 = 1_700_000_000_000;

    fn now_wall() -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(NOW_MS)
    }

    fn scratch_dir() -> tempfile::TempDir {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        tempfile::tempdir_in(target).unwrap()
    }

    fn validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(PRUNE_SCHEMA).unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    /// Every entry below `root` with its inode, mode, size and change times. Reading a file
    /// changes none of them, so a read-only command must leave the snapshot equal.
    fn snapshot(root: &Path, skip: &dyn Fn(&Path) -> bool) -> BTreeMap<PathBuf, [i64; 7]> {
        let mut all = BTreeMap::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(path) = todo.pop() {
            if skip(&path) {
                continue;
            }
            let m = fs::symlink_metadata(&path).unwrap();
            if m.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    todo.push(entry.unwrap().path());
                }
            }
            all.insert(
                path,
                [
                    m.ino() as i64,
                    i64::from(m.mode()),
                    m.len() as i64,
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec(),
                ],
            );
        }
        all
    }

    fn assert_unchanged(root: &Path, before: &BTreeMap<PathBuf, [i64; 7]>) {
        assert_eq!(
            &snapshot(root, &|_| false),
            before,
            "the list changed the test folder"
        );
    }

    fn write_yard(paths: &SandyardPaths, name: &str, project: &str) -> PathBuf {
        ensure_private_dir(&paths.yards_dir).unwrap();
        let yard_dir = paths.yard_dir(&YardId::new(name).unwrap());
        ensure_private_dir(&yard_dir).unwrap();
        ensure_private_dir(&yard_dir.join("home")).unwrap();
        let lock = yard_dir.join(".lock");
        fs::write(&lock, "").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = yard_dir.join("identity");
        fs::write(
            &identity,
            serde_json::to_string(&json!({
                "project_id": format!("pid-{name}"),
                "preset": null,
                "project": project,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o600)).unwrap();
        yard_dir
    }

    fn inspection(
        instance: Option<&str>,
        stopped: Option<(&str, u64)>,
        reasons: Vec<KeepReason>,
    ) -> Inspection {
        // The shared inspection gives a token exactly when nothing speaks against removal.
        let token =
            (instance.is_some() && stopped.is_some() && reasons.is_empty()).then_some(GOLDEN_TOKEN);
        let stopped =
            stopped.map(|(run, ms)| json!({"run": run, "ended_unix_ms": ms, "lock_changed": null}));
        serde_json::from_value(json!({
            "instance": instance,
            "stopped": stopped,
            "reasons": reasons,
            "token": token,
        }))
        .unwrap()
    }

    fn reason(kind: KeepKind, detail: Option<&str>) -> KeepReason {
        KeepReason {
            kind,
            copy: None,
            count: 1,
            detail: detail.map(str::to_owned),
        }
    }

    const CLEAN_ID: &str = "0123456789abcdef0123456789abcdef";
    const GOLDEN_TOKEN: &str = "v1.0123456789abcdef0123456789abcdef.1700000000000.\
        00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn collect(
        paths: &SandyardPaths,
        inspect: &dyn Fn(&SandyardPaths, &YardId, &Path) -> SandyardResult<Inspection>,
    ) -> PruneOutput {
        collect_with(
            paths,
            LsLimits::standard(),
            &mut Instant::now,
            &mut now_wall,
            inspect,
        )
        .unwrap()
    }

    fn by_name<'a>(output: &'a PruneOutput, name: &str) -> &'a PruneEntry {
        output
            .yards
            .iter()
            .find(|yard| yard.yard == name)
            .unwrap_or_else(|| panic!("no entry for {name} in {output:?}"))
    }

    fn data_line(output: &PruneOutput) -> String {
        to_line(&json!({"data": output, "error": null})).unwrap()
    }

    #[test]
    fn a_clean_stopped_yard_is_removable() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = write_yard(&paths, "clean-1", "/projects/alpha/.git");
        fs::write(yard_dir.join("home/data.bin"), vec![b'a'; 100]).unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            assert_eq!(yard.as_str(), "clean-1");
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS - 7_200_000)),
                vec![],
            ))
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);

        let entry = by_name(&output, "clean-1");
        assert_eq!(entry.id.as_deref(), Some(CLEAN_ID));
        assert_eq!(entry.project.as_deref(), Some("/projects/alpha"));
        assert_eq!(entry.last_run.as_deref(), Some("run-1"));
        assert_eq!(
            entry.stopped_at,
            Some(Timestamp::from_unix_ms(NOW_MS - 7_200_000))
        );
        assert_eq!(entry.stopped_for_seconds, Some(7_200));
        assert!(entry.bytes_complete);
        assert!(entry.bytes >= 100, "bytes: {}", entry.bytes);
        assert!(entry.removable);
        assert!(entry.keep.is_empty());
        assert_eq!(output.warning, Some(WARNING));

        let text = format_text(&output);
        assert!(text.contains("Could go (1):"), "{text}");
        assert!(!text.contains("Staying"), "{text}");
        assert!(text.contains("clean-1"), "{text}");
        assert!(text.contains("2 hours ago"), "{text}");
        assert!(text.contains("0123456789ab…"), "{text}");
        assert!(text.contains(WARNING), "{text}");
        assert!(text.contains("Total: 1 could go, 0 staying."), "{text}");
        assert!(text.contains("This command removes nothing."), "{text}");

        let line = data_line(&output);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value[VERSION_FIELD], json!(1));
        assert!(
            validator().is_valid(&value),
            "{:?}",
            validator().iter_errors(&value).collect::<Vec<_>>()
        );
        assert_eq!(value["data"]["yards"][0]["removable"], json!(true));
        assert_eq!(value["data"]["yards"][0]["bytes"], json!(entry.bytes));
        assert_eq!(value["data"]["warning"], json!(WARNING));
    }

    #[test]
    fn each_unknown_value_alone_keeps_the_yard() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "no-id", "/projects/a/.git");
        write_yard(&paths, "no-stop", "/projects/b/.git");
        write_yard(&paths, "no-identity", "/projects/c/.git");
        // Remove the identity of one yard, so it stays without ever being inspected.
        fs::remove_file(
            paths
                .yard_dir(&YardId::new("no-identity").unwrap())
                .join("identity"),
        )
        .unwrap();
        write_yard(&paths, "nothing-known", "/projects/d/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            match yard.as_str() {
                "no-id" => Ok(inspection(None, Some(("run-1", NOW_MS - 1_000)), vec![])),
                "no-stop" => Ok(inspection(Some(CLEAN_ID), None, vec![])),
                "nothing-known" => Ok(inspection(None, None, vec![])),
                other => panic!("{other} must not be inspected"),
            }
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 4);
        assert_eq!(output.warning, None);

        let no_id = by_name(&output, "no-id");
        assert_eq!(no_id.id, None);
        assert_eq!(no_id.last_run.as_deref(), Some("run-1"));
        assert!(!no_id.removable);

        let no_stop = by_name(&output, "no-stop");
        assert_eq!(no_stop.id.as_deref(), Some(CLEAN_ID));
        assert_eq!(no_stop.last_run, None);
        assert_eq!(no_stop.stopped_at, None);
        assert_eq!(no_stop.stopped_for_seconds, None);
        assert!(!no_stop.removable);

        let no_identity = by_name(&output, "no-identity");
        assert_eq!(no_identity.project, None);
        assert_eq!(no_identity.id, None);
        assert_eq!(no_identity.keep.len(), 1);
        assert_eq!(no_identity.keep[0].kind, KeepKind::Unreadable);
        assert_eq!(
            no_identity.keep[0].detail.as_deref(),
            Some("missing identity file")
        );
        assert!(!no_identity.removable);

        assert!(!by_name(&output, "nothing-known").removable);
    }

    #[test]
    fn an_inspection_error_keeps_the_yard_and_the_list_goes_on() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "broken-1", "/projects/a/.git");
        write_yard(&paths, "clean-2", "/projects/b/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            match yard.as_str() {
                "broken-1" => Err(Refusal::new(
                    RefusalKind::InternalError,
                    "offline yard did not answer",
                )),
                _ => Ok(inspection(
                    Some(CLEAN_ID),
                    Some(("run-2", NOW_MS - 1_000)),
                    vec![],
                )),
            }
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        assert_eq!(
            output
                .yards
                .iter()
                .map(|y| y.yard.as_str())
                .collect::<Vec<_>>(),
            vec!["broken-1", "clean-2"]
        );

        let broken = by_name(&output, "broken-1");
        assert!(!broken.removable);
        assert_eq!(broken.id, None);
        assert_eq!(broken.keep.len(), 1);
        assert_eq!(broken.keep[0].kind, KeepKind::Unreadable);
        assert!(
            broken.keep[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("offline yard did not answer")
        );
        assert!(by_name(&output, "clean-2").removable);
    }

    #[test]
    fn a_busy_refusal_is_running_and_other_refusals_are_unreadable() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "busy-1", "/projects/a/.git");
        write_yard(&paths, "other-1", "/projects/b/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            match yard.as_str() {
                "busy-1" => Err(Refusal::new(RefusalKind::YardBusy, "yard is in use")),
                _ => Err(Refusal::new(
                    RefusalKind::InternalError,
                    "offline yard did not answer",
                )),
            }
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);

        let busy = by_name(&output, "busy-1");
        assert!(!busy.removable);
        assert_eq!(busy.keep.len(), 1);
        assert_eq!(busy.keep[0].kind, KeepKind::Running);
        assert!(
            busy.keep[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("yard is in use")
        );

        let other = by_name(&output, "other-1");
        assert!(!other.removable);
        assert_eq!(other.keep.len(), 1);
        assert_eq!(other.keep[0].kind, KeepKind::Unreadable);
        assert!(
            other.keep[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("offline yard did not answer")
        );
    }

    #[test]
    fn entries_that_are_not_yards_are_listed_and_not_opened() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let target = dir.path().join("outside");
        ensure_private_dir(&target).unwrap();
        fs::write(target.join("identity"), "SECRET_MARKER").unwrap();
        fs::write(paths.yards_dir.join("not a yard"), "not a yard").unwrap();
        fs::write(paths.yards_dir.join(".orphan"), "orphan").unwrap();
        // A link whose name is not a yard name: listed, never followed.
        symlink(&target, paths.yards_dir.join("odd link")).unwrap();
        let bad_utf8 = std::ffi::OsStr::from_bytes(&[b'b', b'a', b'd', 0xff]);
        fs::write(paths.yards_dir.join(bad_utf8), "bad").unwrap();
        ensure_private_dir(&paths.yards_dir.join(".tmp-bad name")).unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let output = collect(&paths, &never_inspected);
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 5, "{output:?}");
        for name in ["not a yard", ".orphan", "odd link", ".tmp-bad name"] {
            let entry = by_name(&output, name);
            assert_eq!(entry.id, None, "{name}");
            assert_eq!(entry.project, None, "{name}");
            assert_eq!(entry.last_run, None, "{name}");
            assert_eq!(entry.stopped_at, None, "{name}");
            assert_eq!(entry.stopped_for_seconds, None, "{name}");
            assert_eq!(entry.bytes, 0, "{name}");
            assert!(!entry.bytes_complete, "{name}");
            assert!(!entry.removable, "{name}");
            assert_eq!(entry.keep.len(), 1, "{name}");
            assert_eq!(entry.keep[0].kind, KeepKind::Unreadable, "{name}");
            assert_eq!(
                entry.keep[0].detail.as_deref(),
                Some("this entry is not a yard"),
                "{name}"
            );
        }
        let escaped = escape_untrusted(&[b'b', b'a', b'd', 0xff], usize::MAX);
        assert_eq!(escaped, r"bad\xff");
        let entry = output
            .yards
            .iter()
            .find(|yard| yard.yard == escaped)
            .unwrap_or_else(|| panic!("no entry for escaped name {escaped} in {output:?}"));
        assert_eq!(entry.bytes, 0);
        assert!(!entry.bytes_complete);
        assert!(!entry.removable);
        assert_eq!(entry.keep.len(), 1);
        assert_eq!(entry.keep[0].kind, KeepKind::Unreadable);
        assert_eq!(
            entry.keep[0].detail.as_deref(),
            Some("this entry is not a yard")
        );
        assert!(!format!("{output:?}").contains("SECRET_MARKER"));
        // The escaped name also goes through the text list, still without raw bytes.
        let text = format_text(&output);
        // The yard name was made safe when listed. The text list shows that form once.
        assert!(text.contains(r"bad\xff"), "{text}");
        assert!(!text.contains(r"bad\\xff"), "{text}");
        assert!(!text.as_bytes().contains(&0xff), "{text}");
        let line = data_line(&output);
        let value: Value = serde_json::from_str(&line).unwrap();
        let yards = value["data"]["yards"].as_array().unwrap();
        let json_yard = yards
            .iter()
            .find(|yard| yard["yard"] == escaped)
            .unwrap_or_else(|| panic!("no JSON entry for {escaped} in {line}"));
        assert_eq!(json_yard["yard"], escaped, "{line}");
        assert!(!line.contains('\u{ff}'), "{line}");
    }

    /// A folder name with a line break, an escape, a right-to-left mark and a byte that is no
    /// text is shown escaped once, in the text list and in JSON.
    #[test]
    fn a_name_that_is_no_text_is_escaped_once_in_the_list_and_in_json() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let raw = [
            b'n', b'\n', b'\x1b', 0xe2, 0x80, 0xae, 0xff, // \n ESC U+202E 0xff
        ];
        fs::write(paths.yards_dir.join(std::ffi::OsStr::from_bytes(&raw)), "x").unwrap();
        let output = collect(&paths, &never_inspected);
        let escaped = escape_untrusted(&raw, usize::MAX);
        assert_eq!(escaped, "n\\n\\x1b\\u{202e}\\xff");
        let entry = output
            .yards
            .iter()
            .find(|yard| yard.yard == escaped)
            .unwrap_or_else(|| panic!("no entry for {escaped} in {output:?}"));
        assert_eq!(entry.yard, escaped);

        let text = format_text(&output);
        assert!(text.contains(&escaped), "{text}");
        assert!(!text.contains(r"\\n"), "{text}");
        assert!(!text.contains(r"\\x1b"), "{text}");
        assert!(!text.contains(r"\\u{202e}"), "{text}");
        assert!(!text.contains(r"\\xff"), "{text}");
        assert!(!text.as_bytes().contains(&0xff), "{text}");
        assert_eq!(text.lines().count(), text.matches('\n').count(), "{text}");
        for line in text.lines() {
            assert!(!line.contains('\x1b'), "{line:?}");
            assert!(!line.contains('\u{202e}'), "{line:?}");
        }

        let json = data_line(&output);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["data"]["yards"][0]["yard"], escaped, "{json}");
        assert!(!json.contains('\x1b'), "{json}");
        assert!(!json.contains('\u{202e}'), "{json}");
        assert_eq!(json.matches('\n').count(), 1, "{json}");
        for field in ["id", "project", "last_run"] {
            assert!(value["data"]["yards"][0][field].is_null(), "{field} {json}");
        }
    }

    /// The counting looks at the real clock. So this inspection really takes longer than the
    /// counting may, and the size is complete only when its time starts after the inspection.
    #[test]
    fn the_time_for_the_size_starts_after_the_inspection() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard = write_yard(&paths, "a-first", "/projects/a/.git");
        fs::write(yard.join("data.bin"), vec![b'a'; 100]).unwrap();
        let limits = LsLimits {
            max_walk_duration: Duration::from_secs(1),
            max_total_duration: Duration::from_secs(60),
            ..LsLimits::standard()
        };
        let slow = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            std::thread::sleep(limits.max_walk_duration + Duration::from_millis(100));
            Ok(inspection(Some(CLEAN_ID), None, vec![]))
        };
        let output = collect_with(&paths, limits, &mut Instant::now, &mut now_wall, &slow).unwrap();
        let first = by_name(&output, "a-first");
        assert!(first.bytes_complete, "{first:?}");
        assert!(first.bytes >= 100, "{first:?}");
    }

    #[test]
    fn a_yard_behind_the_total_limit_is_listed_and_stays() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "a-first", "/projects/a/.git");
        write_yard(&paths, "b-second", "/projects/b/.git");
        let clock = Cell::new(Instant::now());
        let limits = LsLimits {
            max_total_duration: Duration::from_secs(3),
            ..LsLimits::standard()
        };
        let slow = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            assert_eq!(yard.as_str(), "a-first");
            clock.set(clock.get() + Duration::from_secs(5));
            Ok(inspection(Some(CLEAN_ID), None, vec![]))
        };
        let output =
            collect_with(&paths, limits, &mut || clock.get(), &mut now_wall, &slow).unwrap();
        let second = by_name(&output, "b-second");
        assert!(!second.removable && !second.bytes_complete, "{second:?}");
        assert_eq!(second.keep[0].kind, KeepKind::Unreadable);
        let detail = second.keep[0].detail.as_deref().unwrap();
        assert!(detail.contains("time limit"), "{detail}");
    }

    #[test]
    fn text_and_json_hold_the_same_facts() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "clean-1", "/projects/a/.git");
        write_yard(&paths, "dirty-1", "/projects/b/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, yard: &YardId, _: &Path| -> SandyardResult<Inspection> {
            match yard.as_str() {
                "clean-1" => Ok(inspection(
                    Some(CLEAN_ID),
                    Some(("run-1", NOW_MS - 3_600_000)),
                    vec![],
                )),
                _ => Ok(inspection(
                    Some(CLEAN_ID),
                    Some(("run-2", NOW_MS - 60_000)),
                    vec![reason(KeepKind::Untracked, None)],
                )),
            }
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);

        let text = format_text(&output);
        assert!(
            text.find("Could go").unwrap() < text.find("Staying").unwrap(),
            "{text}"
        );
        assert!(text.contains("1 file new and not committed"), "{text}");
        assert!(text.contains("Total: 1 could go, 1 staying."), "{text}");

        let line = data_line(&output);
        assert!(validator().is_valid(&serde_json::from_str::<Value>(&line).unwrap()));
        let value: Value = serde_json::from_str(&line).unwrap();
        let json_yards = value["data"]["yards"].as_array().unwrap();
        assert_eq!(json_yards.len(), output.yards.len());
        for (json_yard, entry) in json_yards.iter().zip(&output.yards) {
            assert_eq!(json_yard["yard"], json!(entry.yard));
            assert_eq!(json_yard["id"], json!(entry.id));
            assert_eq!(json_yard["project"], json!(entry.project));
            assert_eq!(json_yard["last_run"], json!(entry.last_run));
            assert_eq!(json_yard["stopped_at"], json!(entry.stopped_at));
            assert_eq!(
                json_yard["stopped_for_seconds"],
                json!(entry.stopped_for_seconds)
            );
            assert_eq!(json_yard["bytes"], json!(entry.bytes));
            assert_eq!(json_yard["bytes_complete"], json!(entry.bytes_complete));
            assert_eq!(json_yard["removable"], json!(entry.removable));
            assert_eq!(
                json_yard["keep"],
                serde_json::to_value(&entry.keep).unwrap()
            );
        }
    }

    fn never_inspected(_: &SandyardPaths, _: &YardId, _: &Path) -> SandyardResult<Inspection> {
        panic!("must not be inspected")
    }

    #[test]
    fn an_unnamed_yard_is_listed_under_its_folder_name() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let staging = paths.yards_dir.join(".tmp-yard-9");
        ensure_private_dir(&staging).unwrap();
        fs::write(staging.join("entered"), "").unwrap();
        fs::write(staging.join("data.bin"), vec![b'a'; 42]).unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let output = collect(&paths, &never_inspected);
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 1);
        let entry = &output.yards[0];
        assert_eq!(entry.yard, ".tmp-yard-9");
        assert_eq!(entry.id, None);
        assert_eq!(entry.project, None);
        assert!(!entry.removable);
        assert_eq!(entry.keep.len(), 1);
        assert_eq!(entry.keep[0].kind, KeepKind::Unreadable);
        assert!(
            entry.keep[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("no name yet")
        );
        assert!(entry.bytes >= 42);
        assert!(entry.bytes_complete);
    }

    #[test]
    fn the_rest_of_a_deletion_is_listed_under_its_folder_name() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let rest = paths.yards_dir.join(".tmp-yard-2");
        ensure_private_dir(&rest).unwrap();
        fs::write(rest.join("data.bin"), vec![b'a'; 7]).unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let output = collect(&paths, &never_inspected);
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 1);
        let entry = &output.yards[0];
        assert_eq!(entry.yard, ".tmp-yard-2");
        assert!(!entry.removable);
        assert_eq!(entry.keep.len(), 1);
        let detail = entry.keep[0].detail.as_deref().unwrap();
        assert!(detail.contains("being deleted"), "{detail}");
        assert!(
            detail.contains("a first start that was cut off before its command ran"),
            "{detail}"
        );
    }

    #[test]
    fn a_link_and_a_file_in_the_catalog_are_kept_not_followed() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let target = dir.path().join("outside");
        ensure_private_dir(&target).unwrap();
        fs::write(target.join("identity"), "SECRET_MARKER").unwrap();
        symlink(&target, paths.yards_dir.join("link-yard")).unwrap();
        fs::write(paths.yards_dir.join("file-yard"), vec![b'x'; 10]).unwrap();
        // A name that is not a yard name at all is listed as not a yard, not skipped.
        fs::write(paths.yards_dir.join("not a yard"), "not a yard").unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let output = collect(&paths, &never_inspected);
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 3, "{output:?}");
        for name in ["link-yard", "file-yard"] {
            let entry = by_name(&output, name);
            assert!(!entry.removable, "{name}");
            assert_eq!(entry.project, None, "{name}");
            assert!(!entry.bytes_complete, "{name}");
            assert_eq!(entry.keep.len(), 1, "{name}");
            assert_eq!(entry.keep[0].kind, KeepKind::Unreadable, "{name}");
        }
        let odd = by_name(&output, "not a yard");
        assert_eq!(odd.bytes, 0);
        assert_eq!(
            odd.keep[0].detail.as_deref(),
            Some("this entry is not a yard")
        );
        assert!(!format!("{output:?}").contains("SECRET_MARKER"));
    }

    #[test]
    fn a_sparse_file_counts_its_apparent_length() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = write_yard(&paths, "sparse-1", "/projects/a/.git");
        let sparse = yard_dir.join("sparse.bin");
        let mut file = File::create(&sparse).unwrap();
        file.seek(std::io::SeekFrom::Start(1024 * 1024)).unwrap();
        file.write_all(b"z").unwrap();
        drop(file);
        let meta = fs::metadata(&sparse).unwrap();
        assert_eq!(meta.len(), 1024 * 1024 + 1);
        assert!(
            meta.blocks() * 512 < meta.len(),
            "the file must really be sparse: blocks {} len {}",
            meta.blocks(),
            meta.len()
        );
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS - 1_000)),
                vec![],
            ))
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        let entry = by_name(&output, "sparse-1");
        assert!(entry.bytes > 1024 * 1024, "bytes: {}", entry.bytes);
        assert!(entry.bytes_complete);
    }

    #[test]
    fn hard_links_are_counted_once_in_the_yard_and_across_the_review() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = write_yard(&paths, "linked-1", "/projects/a/.git");
        let data = yard_dir.join("data.bin");
        fs::write(&data, vec![b'a'; 4096]).unwrap();
        fs::hard_link(&data, yard_dir.join("link2.bin")).unwrap();
        ensure_private_dir(&paths.reviews_dir.join("linked-1")).unwrap();
        fs::hard_link(&data, paths.reviews_dir.join("linked-1/data.bin")).unwrap();
        let expected = fs::metadata(yard_dir.join("identity")).unwrap().len() + 4096;
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS - 1_000)),
                vec![],
            ))
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        let entry = by_name(&output, "linked-1");
        assert_eq!(entry.bytes, expected, "hard links must count once");
        assert!(entry.bytes_complete);
    }

    #[test]
    fn an_unreadable_folder_makes_the_bytes_incomplete() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = write_yard(&paths, "locked-1", "/projects/a/.git");
        let locked = yard_dir.join("no-read");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("inside.bin"), vec![b'z'; 16 * 1024]).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        // The locked folder's mode and change time are restored by the test, so it is left out
        // of the snapshot; everything else must be exactly as it was.
        let is_locked = |path: &Path| path == locked.as_path() || path.starts_with(&locked);
        let before = snapshot(dir.path(), &is_locked);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS - 1_000)),
                vec![reason(KeepKind::Running, None)],
            ))
        };
        let output = collect(&paths, &fake);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(&snapshot(dir.path(), &is_locked), &before);

        let entry = by_name(&output, "locked-1");
        assert!(!entry.bytes_complete);
        assert!(!entry.removable);
        assert_eq!(entry.keep.len(), 1);
        assert_eq!(entry.keep[0].kind, KeepKind::Running);
    }

    #[test]
    fn a_walk_limit_that_is_reached_makes_the_bytes_incomplete() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = write_yard(&paths, "capped-1", "/projects/a/.git");
        for i in 0..10 {
            fs::write(yard_dir.join(format!("f{i}.bin")), vec![b'a'; 8192]).unwrap();
        }
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS - 1_000)),
                vec![],
            ))
        };
        let limits = LsLimits {
            max_walk_entries: 1,
            ..LsLimits::standard()
        };
        let output = collect_with(&paths, limits, &mut Instant::now, &mut now_wall, &fake).unwrap();
        assert_unchanged(dir.path(), &before);
        let entry = by_name(&output, "capped-1");
        assert!(!entry.bytes_complete, "entry limit must stop the count");
    }

    #[test]
    fn the_overall_time_limit_lists_the_rest_as_kept() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "a-first", "/projects/a/.git");
        write_yard(&paths, "b-second", "/projects/b/.git");
        let before = snapshot(dir.path(), &|_| false);

        let limits = LsLimits {
            max_total_duration: Duration::ZERO,
            ..LsLimits::standard()
        };
        let output = collect_with(
            &paths,
            limits,
            &mut Instant::now,
            &mut now_wall,
            &never_inspected,
        )
        .unwrap();
        assert_unchanged(dir.path(), &before);
        assert_eq!(output.yards.len(), 2);
        for entry in &output.yards {
            assert!(!entry.removable);
            assert_eq!(entry.bytes, 0);
            assert!(!entry.bytes_complete);
            assert_eq!(entry.keep.len(), 1);
            assert_eq!(entry.keep[0].kind, KeepKind::Unreadable);
            assert!(
                entry.keep[0]
                    .detail
                    .as_deref()
                    .unwrap()
                    .contains("time limit")
            );
        }
    }

    #[test]
    fn names_with_control_characters_are_escaped_in_the_text() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "ctrl-1", "/projects/\u{1b}[31mred/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                // An ESC and a newline in the ID, past the 12 shown characters.
                Some("\u{1b}ab\ncdefghijklmnop"),
                Some(("run-1", NOW_MS - 1_000)),
                vec![
                    reason(
                        KeepKind::Untracked,
                        // As the inspection makes them: already escaped, with no raw control code.
                        Some(r#"new file "a\x1b[31m"\nnext"#),
                    ),
                    KeepReason {
                        kind: KeepKind::Untracked,
                        copy: Some(KeptCopy {
                            folder: "f\u{1b}old\nx".to_owned(),
                            worktree: None,
                        }),
                        count: 1,
                        // Not escaped before: the text list must escape it itself.
                        detail: Some("raw \u{1b}bad\nnext".to_owned()),
                    },
                ],
            ))
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        assert_eq!(
            by_name(&output, "ctrl-1").project.as_deref(),
            Some("/projects/\u{1b}[31mred")
        );

        let text = format_text(&output);
        assert!(
            !text.as_bytes().contains(&0x1b),
            "raw control code in:\n{text}"
        );
        assert!(text.contains(r"\x1b"), "{text}");
        assert!(text.contains("Staying"), "{text}");
        // The ID is cut on characters, then escaped, so the raw ESC and newline never reach
        // the text; the copy folder and the unescaped detail are escaped too, with a newline
        // in a reason shown as a space by `clean`.
        assert!(text.contains(r"f\x1bold x"), "{text}");
        assert!(text.contains(r"raw \x1bbad next"), "{text}");
        assert!(!text.contains("\u{1b}ab\ncdef"), "raw ID in:\n{text}");
        // Only the list's own line ends are present: every line ends with \n and none of the
        // yard's lines carries a raw newline inside it.
        assert_eq!(
            text.matches('\n').count(),
            text.lines().count(),
            "text must only use its own line ends:\n{text}"
        );

        let line = data_line(&output);
        assert!(line.contains(r"\u001b"), "{line}");
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            value["data"]["yards"][0]["project"],
            json!("/projects/\u{1b}[31mred")
        );
    }

    #[test]
    fn format_age_reports_just_now_for_zero_seconds() {
        assert_eq!(format_age(0), "just now");
        assert_eq!(format_age(59), "59 seconds");
        assert_eq!(format_age(60), "1 minute");
        assert_eq!(format_age(3_600), "1 hour");

        let entry = PruneEntry {
            yard: "yard-1".into(),
            id: None,
            project: None,
            last_run: None,
            stopped_at: Some(Timestamp::from_unix_ms(NOW_MS)),
            stopped_for_seconds: Some(0),
            bytes: 0,
            bytes_complete: true,
            removable: false,
            token: None,
            keep: vec![],
        };
        let line = yard_line(&entry);
        assert!(line.contains("stopped just now ("), "{line}");
        assert!(!line.contains("just now ago"), "{line}");
    }

    #[test]
    fn a_stop_in_the_future_has_no_age_and_keeps_the_yard() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "future-1", "/projects/a/.git");
        let before = snapshot(dir.path(), &|_| false);

        let fake = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Inspection> {
            Ok(inspection(
                Some(CLEAN_ID),
                Some(("run-1", NOW_MS + 60_000)),
                vec![],
            ))
        };
        let output = collect(&paths, &fake);
        assert_unchanged(dir.path(), &before);
        let entry = by_name(&output, "future-1");
        assert_eq!(
            entry.stopped_at,
            Some(Timestamp::from_unix_ms(NOW_MS + 60_000))
        );
        assert_eq!(entry.stopped_for_seconds, None);
        assert!(!entry.removable);
        assert_eq!(entry.keep.len(), 1);
        assert_eq!(entry.keep[0].kind, KeepKind::Unreadable);
        assert!(
            entry.keep[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("in the future")
        );
    }

    #[test]
    fn no_yards_says_so() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let before = snapshot(dir.path(), &|_| false);

        let output = collect(&paths, &never_inspected);
        assert_unchanged(dir.path(), &before);
        assert!(output.yards.is_empty());
        assert_eq!(output.warning, None);
        assert_eq!(
            format_text(&output),
            "No yards.\nThis command removes nothing.\n"
        );
        let line = data_line(&output);
        assert!(validator().is_valid(&serde_json::from_str::<Value>(&line).unwrap()));
    }

    #[test]
    fn golden_fixture_matches_schema_and_exact_json() {
        let output = PruneOutput::new(vec![
            PruneEntry {
                yard: "yard-1".into(),
                id: Some(CLEAN_ID.into()),
                project: Some("/example".into()),
                last_run: Some("run-1".into()),
                stopped_at: Some(Timestamp::from_unix_ms(1_700_000_000_000)),
                stopped_for_seconds: Some(3_600),
                bytes: 1_024,
                bytes_complete: true,
                removable: true,
                token: Some(GOLDEN_TOKEN.into()),
                keep: vec![],
            },
            PruneEntry {
                yard: "yard-2".into(),
                id: None,
                project: None,
                last_run: None,
                stopped_at: None,
                stopped_for_seconds: None,
                bytes: 512,
                bytes_complete: false,
                removable: false,
                token: None,
                keep: vec![reason(KeepKind::Untracked, None)],
            },
        ]);
        let line = data_line(&output);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(
            validator().is_valid(&value),
            "schema rejected golden fixture: {:?}",
            validator().iter_errors(&value).collect::<Vec<_>>()
        );
        let golden = include_str!("../docs/schema/prune.golden.json");
        assert_eq!(golden.lines().next(), Some(line.trim_end()));
    }

    // ------------------------------------------------------------------ the removal

    fn token_for(id: &str) -> ReviewToken {
        format!("v1.{id}.1.{}", "0".repeat(64)).parse().unwrap()
    }

    /// Gives the yard a record with this ID, as a run would.
    fn with_instance(yard_dir: &Path, name: &str, instance: &str) {
        let lock = fs::metadata(yard_dir.join(".lock")).unwrap();
        let birth = lock.created().ok().map(|time| {
            let since = time.duration_since(UNIX_EPOCH).unwrap();
            (since.as_secs() as i64, since.subsec_nanos())
        });
        let record = json!({
            "version": 1, "instance": instance, "project_id": format!("pid-{name}"),
            "lock": {"ino": lock.ino(), "birth": birth}, "derived": false, "copies": [],
            "pending_copy": null, "running": null, "started_unix_ms": null, "stopped": null,
        });
        let path = yard_dir.join("instance");
        fs::write(&path, record.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ID_C: &str = "cccccccccccccccccccccccccccccccc";

    #[test]
    fn every_wrong_command_line_is_refused_as_a_whole() {
        let good = GOLDEN_TOKEN.to_owned();
        let other = token_for(ID_A).to_string();
        // The same yard with another digest.
        let twin = format!("{}{}", &good[..good.len() - 1], "0");
        let cut = good[..good.len() - 1].to_owned();
        let list: &[String] = &[];
        assert_eq!(request(false, false, false, list).unwrap(), None);
        assert_eq!(request(true, false, false, list).unwrap(), None);
        let both = [good.clone(), other.clone()];
        let tokens = request(false, true, false, &both).unwrap().unwrap();
        let shown: Vec<_> = tokens.iter().map(ToString::to_string).collect();
        assert_eq!(shown, both, "in the order given");

        let wrong: &[(bool, bool, bool, Vec<String>, &str)] = &[
            (false, false, true, vec![], "has no --force"),
            (false, true, true, vec![good.clone()], "has no --force"),
            (true, false, true, vec![], "has no --force"),
            (true, true, false, vec![good.clone()], "--dry-run and --yes"),
            (false, true, false, vec![], "--yes needs"),
            (
                false,
                false,
                false,
                vec![good.clone()],
                "only together with --yes",
            ),
            (
                true,
                false,
                false,
                vec![good.clone()],
                "only together with --yes",
            ),
            (
                false,
                true,
                false,
                vec![String::new()],
                "An empty review token",
            ),
            (
                false,
                true,
                false,
                vec![good.clone(), cut],
                "only a part of one",
            ),
            (
                false,
                true,
                false,
                vec!["v1.x".into()],
                "is no review token",
            ),
            (
                false,
                true,
                false,
                vec![good.clone(), good.clone()],
                "Two review tokens",
            ),
            (
                false,
                true,
                false,
                vec![good.clone(), twin],
                "Two review tokens",
            ),
            (
                false,
                true,
                false,
                vec![other, "\x1b[2J".into()],
                "is no review token",
            ),
        ];
        for (dry_run, yes, force, tokens, said) in wrong {
            let e = request(*dry_run, *yes, *force, tokens).unwrap_err();
            assert_eq!(e.kind, RefusalKind::InvalidCommand, "{tokens:?}");
            assert!(e.message.contains(said), "{said}: {}", e.message);
            assert!(!e.message.contains('\x1b'), "{}", e.message);
            assert!(
                e.hint
                    .as_deref()
                    .is_some_and(|hint| hint.contains("sandyard"))
            );
        }
    }

    #[test]
    fn the_yard_of_a_token_is_searched_anew_and_only_one_may_have_its_id() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let later = || Instant::now() + FIND_TIME;
        let never = |_: &SandyardPaths, _: &YardId, _: &Path| -> SandyardResult<Rechecked> {
            panic!("checked")
        };
        let answer = |end, id| recheck_with(&paths, &token_for(id), end, &never).unwrap();
        // No yards folder at all.
        assert_eq!(answer(later(), ID_A).answer, Recheck::Gone);

        let a = write_yard(&paths, "yard-a", "/projects/alpha/.git");
        with_instance(&a, "yard-a", ID_A);
        let b = write_yard(&paths, "yard-b", "/projects/beta/.git");
        with_instance(&b, "yard-b", ID_B);
        let asked = Cell::new(0);
        let check = |_: &SandyardPaths, yard: &YardId, project: &Path| {
            assert_eq!(
                (yard.as_str(), project),
                ("yard-a", Path::new("/projects/alpha"))
            );
            asked.set(asked.get() + 1);
            Ok(Rechecked {
                answer: Recheck::Unchanged,
                reasons: vec![],
            })
        };
        let found = recheck_with(&paths, &token_for(ID_A), later(), &check).unwrap();
        assert_eq!((found.answer, asked.get()), (Recheck::Unchanged, 1));
        assert_eq!(answer(later(), ID_C).answer, Recheck::Gone);

        // The time of the search is up.
        let late = answer(Instant::now(), ID_A);
        assert_eq!(late.answer, Recheck::OutOfTime, "{late:?}");

        // Two yards with the same ID: neither is the one.
        with_instance(&b, "yard-b", ID_A);
        let two = answer(later(), ID_A);
        assert_eq!(two.answer, Recheck::Unreadable, "{two:?}");
        assert!(format!("{two:?}").contains("more than one yard"), "{two:?}");

        // A yard without its identity may be the one, so the token is not called gone.
        with_instance(&b, "yard-b", ID_B);
        fs::remove_file(a.join("identity")).unwrap();
        let unread = answer(later(), ID_A);
        assert_eq!(unread.answer, Recheck::Unreadable, "{unread:?}");
    }

    fn confirmed(answer: Recheck, retention: Retention) -> Asked {
        let last_run = Some("run-1".into());
        let done = Confirmed {
            answer,
            last_run,
            retention,
        };
        (Some(Ok(done)), false)
    }

    #[test]
    fn each_chosen_yard_is_handled_alone_in_its_order_and_ctrl_c_ends_the_rest() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        for (name, id) in [("yard-a", ID_A), ("yard-b", ID_B), ("yard-c", ID_C)] {
            let yard = write_yard(&paths, name, "/projects/alpha/.git");
            with_instance(&yard, name, id);
        }
        let tokens = [
            token_for(ID_C),
            token_for(ID_A),
            token_for(CLEAN_ID),
            token_for(ID_B),
        ];
        let asked = std::cell::RefCell::new(vec![]);
        let half = Refusal::with_code(RefusalKind::UnsafeFolder, "not-all-deleted", "left")
            .with_hint("finish it");
        let confirm = |_: &SandyardPaths, yard: &YardId, _: &Path, token: &ReviewToken| {
            asked.borrow_mut().push(yard.to_string());
            assert!(tokens.contains(token));
            match yard.as_str() {
                "yard-a" => confirmed(Recheck::Unchanged, Retention::Removed),
                "yard-b" => confirmed(Recheck::Unchanged, Retention::NotAllRemoved(half.clone())),
                _ => confirmed(Recheck::ChangedFiles, Retention::Kept(vec![])),
            }
        };
        let mut heard = vec![];
        let all = remove_with(&paths, &tokens, &confirm, &|| false, &mut |c| {
            heard.push(c.clone());
        })
        .unwrap();
        assert_eq!(heard, all);
        assert_eq!(*asked.borrow(), ["yard-c", "yard-a", "yard-b"]);
        let outcomes: Vec<_> = all.iter().map(|c| (c.outcome, c.reason)).collect();
        assert_eq!(
            outcomes,
            [
                (Outcome::Kept, Some(Recheck::ChangedFiles)),
                (Outcome::Removed, None),
                (Outcome::Kept, Some(Recheck::Gone)),
                (Outcome::PartlyRemoved, None),
            ]
        );
        assert_eq!(all[3].left.as_deref(), Some("left"));
        assert_eq!(all[3].next.as_deref(), Some("finish it"));
        assert!(!all_removed(&all));
        let text: String = all.iter().map(chosen_text).collect();
        for said in [
            "Kept the yard yard-c (ID cccccccccccc): files in it",
            "Removed the yard yard-a (ID aaaaaaaaaaaa) with its home. Its logs stay: sandyard \
             log --run run-1",
            "Kept the yard with the ID 0123456789ab: no yard has this ID",
            "Removed only in part: the yard yard-b (ID bbbbbbbbbbbb)",
            "To finish it: finish it",
        ] {
            assert!(text.contains(said), "{said}\n{text}");
        }

        let summary = summary_text(&all);
        assert!(
            summary.contains("1 completely and 1 only in part"),
            "{summary}"
        );
        assert!(!summary.contains("stays as it was"), "{summary}");

        // Ctrl-C during the first yard: nothing after it is looked at.
        asked.borrow_mut().clear();
        let stopped = |_: &SandyardPaths, yard: &YardId, _: &Path, _: &ReviewToken| {
            asked.borrow_mut().push(yard.to_string());
            let (answer, _) = confirmed(Recheck::Unchanged, Retention::Removed);
            (answer, true)
        };
        let all = remove_with(&paths, &tokens[1..], &stopped, &|| false, &mut |_| ()).unwrap();
        assert_eq!(*asked.borrow(), ["yard-a"]);
        let outcomes: Vec<_> = all.iter().map(|c| c.outcome).collect();
        assert_eq!(
            outcomes,
            [Outcome::Removed, Outcome::NotLookedAt, Outcome::NotLookedAt]
        );
        assert!(chosen_text(&all[1]).starts_with("Not looked at: the yard with the ID"));
        // Ctrl-C before the command begins.
        let all = remove_with(&paths, &tokens[..1], &never_asked, &|| true, &mut |_| ()).unwrap();
        assert_eq!(all[0].outcome, Outcome::NotLookedAt);
    }

    fn never_asked(_: &SandyardPaths, _: &YardId, _: &Path, _: &ReviewToken) -> Asked {
        panic!("asked")
    }

    /// Without an answer of the service, what is there says what it has done.
    #[test]
    fn a_service_without_an_answer_is_judged_by_what_is_left() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let failed = || {
            Some(Err(Refusal::with_code(
                RefusalKind::HandoverInvalid,
                OUT,
                "late",
            )))
        };
        const OUT: &str = crate::offline::OUT_OF_TIME;
        let not_started = || {
            Some(Err(Refusal::with_code(
                RefusalKind::HandoverInvalid,
                crate::offline::NOT_STARTED,
                "Interrupted while waiting for an offline command.",
            )))
        };
        let review = paths.review_repo_dir(&YardId::new("yard-a").unwrap());
        // The next step that `sandyard delete` names for review storage that stays, see
        // `delete::review_left`.
        let next_step = |review: &Path| {
            format!(
                "It holds the commits that `sandyard diff` has shown. Look inside {} before \
                 deciding whether to remove it.",
                crate::escape::shell_name(review.as_os_str().as_bytes())
            )
        };
        /// What the command says about what is left of the yard.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Left {
            /// The removal has not begun, so nothing is named.
            Nothing,
            /// The yard lost its name, and its temporary folder is still there.
            Aside,
            /// The temporary folder belongs to a different instance.
            Other,
            /// Only the review storage of the yard is there (true), or it cannot be looked at,
            /// because something else than a folder stands in the place of its catalog.
            Review(bool),
        }
        struct Case {
            what: &'static str,
            /// Changes the yard and its review storage while the service would run.
            change: fn(&Path, &Path),
            asked: Asked,
            outcome: Outcome,
            reason: Option<Recheck>,
            left: Left,
        }
        let cases: &[Case] = &[
            Case {
                what: "untouched",
                change: |_, _| (),
                asked: (failed(), false),
                outcome: Outcome::Kept,
                reason: Some(Recheck::OutOfTime),
                left: Left::Nothing,
            },
            Case {
                what: "stopped",
                change: |_, _| (),
                asked: (None, true),
                outcome: Outcome::Kept,
                reason: Some(Recheck::Stopped),
                left: Left::Nothing,
            },
            Case {
                what: "renamed",
                change: |yard, _| fs::rename(yard, yard.with_file_name(".tmp-yard-a")).unwrap(),
                asked: (None, true),
                outcome: Outcome::PartlyRemoved,
                reason: None,
                left: Left::Aside,
            },
            Case {
                what: "another removal has left a rest",
                change: |yard, _| {
                    with_instance(yard, "yard-a", ID_B);
                    fs::rename(yard, yard.with_file_name(".tmp-yard-a")).unwrap();
                },
                asked: (None, true),
                outcome: Outcome::PartlyRemoved,
                reason: None,
                left: Left::Other,
            },
            Case {
                what: "the ID cannot be read",
                change: |yard, _| fs::write(yard.join("instance"), "{").unwrap(),
                asked: (failed(), false),
                outcome: Outcome::Kept,
                reason: Some(Recheck::OutOfTime),
                left: Left::Nothing,
            },
            Case {
                what: "deleted",
                change: |yard, _| fs::remove_dir_all(yard).unwrap(),
                asked: (failed(), false),
                outcome: Outcome::Removed,
                reason: None,
                left: Left::Nothing,
            },
            // Ctrl-C in the wait for an offline place, while another command deleted the yard.
            Case {
                what: "deleted by another command before the service started",
                change: |yard, _| fs::remove_dir_all(yard).unwrap(),
                asked: (not_started(), true),
                outcome: Outcome::Kept,
                reason: Some(Recheck::Stopped),
                left: Left::Nothing,
            },
            Case {
                what: "deleted by another command when systemd-run could not start",
                change: |yard, _| fs::remove_dir_all(yard).unwrap(),
                asked: (not_started(), false),
                outcome: Outcome::Kept,
                reason: Some(Recheck::Unreadable),
                left: Left::Nothing,
            },
            // As `yards::remove_rest` leaves it when the review storage cannot be deleted: the
            // temporary folder goes, and the review stays.
            Case {
                what: "only the review storage is left",
                change: |yard, review| {
                    fs::remove_dir_all(yard).unwrap();
                    ensure_private_dir(review).unwrap();
                },
                asked: (None, true),
                outcome: Outcome::PartlyRemoved,
                reason: None,
                left: Left::Review(true),
            },
            Case {
                what: "the review storage cannot be looked at",
                change: |yard, review| {
                    fs::remove_dir_all(yard).unwrap();
                    fs::write(review.parent().unwrap(), "not a folder").unwrap();
                },
                asked: (failed(), false),
                outcome: Outcome::PartlyRemoved,
                reason: None,
                left: Left::Review(false),
            },
        ];
        for Case {
            what,
            change,
            asked,
            outcome,
            reason,
            left,
        } in cases
        {
            let yard = write_yard(&paths, "yard-a", "/projects/alpha/.git");
            with_instance(&yard, "yard-a", ID_A);
            let answer = std::cell::RefCell::new(Some(match asked {
                (Some(Err(e)), stop) => (Some(Err(e.clone())), *stop),
                (_, stop) => (None, *stop),
            }));
            let confirm = |_: &SandyardPaths, _: &YardId, _: &Path, _: &ReviewToken| {
                change(&yard, &review);
                answer.borrow_mut().take().unwrap()
            };
            let all = remove_with(&paths, &[token_for(ID_A)], &confirm, &|| false, &mut |_| ());
            let chosen = &all.unwrap()[0];
            assert_eq!(
                (chosen.outcome, chosen.reason),
                (*outcome, *reason),
                "{what}"
            );
            match left {
                Left::Nothing => {
                    assert!(chosen.left.is_none() && chosen.next.is_none(), "{what}")
                }
                Left::Aside => {
                    let line = format!(
                        "sandyard delete --project /projects/alpha --yard yard-a --instance {ID_A}"
                    );
                    assert_eq!(chosen.next.as_deref(), Some(line.as_str()), "{what}");
                    assert!(
                        chosen.left.as_deref().unwrap().contains(".tmp-yard-a"),
                        "{what}"
                    );
                }
                Left::Other => {
                    assert!(chosen.left.as_deref().unwrap().contains(".tmp-yard-a"));
                    let next = chosen.next.as_deref().unwrap();
                    assert!(next.contains("Look inside") && !next.contains("sandyard delete"));
                }
                Left::Review(there) => {
                    let text = chosen.left.as_deref().unwrap();
                    assert!(
                        text.contains(&review.display().to_string()),
                        "{what}: {text}"
                    );
                    assert_eq!(text.contains("is still there"), *there, "{what}: {text}");
                    assert_eq!(
                        chosen.next.as_deref(),
                        Some(next_step(&review).as_str()),
                        "{what}"
                    );
                }
            }
            let _ = fs::remove_dir_all(&yard);
            let _ = fs::remove_dir_all(paths.yards_dir.join(".tmp-yard-a"));
            let _ = fs::remove_dir_all(&review);
            let _ = fs::remove_dir(review.parent().unwrap());
            let _ = fs::remove_file(review.parent().unwrap());
        }
    }

    /// A refusal of the service comes before its removal began, so this command has removed
    /// nothing, whatever another command has done with the yard meanwhile. Only a service that
    /// ended without an answer is judged by what is left, and a yard with another ID under the
    /// name of the chosen one does not prove a removal.
    #[test]
    fn a_refusal_of_the_service_keeps_the_yard_and_a_replaced_yard_is_no_removal() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir = paths.yard_dir(&YardId::new("yard-a").unwrap());
        let asked: std::cell::RefCell<Option<Asked>> = std::cell::RefCell::new(None);
        let fresh = || {
            let yard = write_yard(&paths, "yard-a", "/projects/alpha/.git");
            with_instance(&yard, "yard-a", ID_A);
        };
        // One removal whose service first changes the yard, as `answer` does, and then answers.
        let removed = |answer: &dyn Fn(&YardId)| {
            let confirm = |_: &SandyardPaths, yard: &YardId, _: &Path, _: &ReviewToken| {
                answer(yard);
                asked.borrow_mut().take().unwrap()
            };
            remove_with(&paths, &[token_for(ID_A)], &confirm, &|| false, &mut |_| ()).unwrap()
        };
        // Another command has removed the yard while the service answered.
        let gone = |_: &YardId| fs::remove_dir_all(&yard_dir).unwrap();
        for (kind, reason) in [
            (RefusalKind::YardBusy, Recheck::Busy),
            (RefusalKind::NotAGitRepository, Recheck::Unreadable),
            (RefusalKind::SetupFailed, Recheck::Unreadable),
            (RefusalKind::NonoVerificationFailed, Recheck::Unreadable),
            (RefusalKind::UnsafeFolder, Recheck::Unreadable),
        ] {
            fresh();
            *asked.borrow_mut() = Some((Some(Err(Refusal::new(kind, "refused"))), false));
            let all = removed(&gone);
            let chosen = &all[0];
            assert_eq!(
                (chosen.outcome, chosen.reason),
                (Outcome::Kept, Some(reason)),
                "{kind:?}"
            );
            assert!(
                chosen.left.is_none() && chosen.next.is_none(),
                "{kind:?}: {chosen:?}"
            );
            assert!(!all_removed(&all), "{kind:?}");
            assert!(
                chosen_text(chosen).contains("Kept the yard yard-a (ID aaaaaaaaaaaa)"),
                "{kind:?}"
            );
            // The control: when the service ends without an answer, the yard that is gone
            // counts as removed.
            fresh();
            *asked.borrow_mut() = Some((None, false));
            assert_eq!(removed(&gone)[0].outcome, Outcome::Removed, "{kind:?}");
        }

        // Without an answer, a new yard under the same name does not prove that this command
        // has removed the chosen one, after Ctrl-C as without.
        let replaced = |yard: &YardId| with_instance(&paths.yard_dir(yard), "yard-a", ID_B);
        for stop in [false, true] {
            fresh();
            *asked.borrow_mut() = Some((None, stop));
            let all = removed(&replaced);
            let chosen = &all[0];
            assert_eq!(
                (chosen.outcome, chosen.reason),
                (Outcome::Kept, Some(Recheck::Replaced)),
                "stopped: {stop}"
            );
            assert!(
                chosen.left.is_none() && chosen.next.is_none(),
                "stopped: {stop}: {chosen:?}"
            );
            assert!(
                chosen_text(chosen).contains("another yard has taken its place"),
                "stopped: {stop}"
            );
            assert!(!all_removed(&all), "stopped: {stop}");
            let _ = fs::remove_dir_all(&yard_dir);
        }
    }

    /// Ctrl-C during the search of the yard ends the command before a service is started, which
    /// would only be stopped again.
    #[test]
    fn ctrl_c_during_the_search_of_a_yard_starts_no_service() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        for (name, id) in [("yard-a", ID_A), ("yard-b", ID_B)] {
            let yard = write_yard(&paths, name, "/projects/alpha/.git");
            with_instance(&yard, name, id);
        }
        // The second question comes after the search of the first yard.
        let presses = Cell::new(0);
        let pressed = || {
            presses.set(presses.get() + 1);
            presses.get() == 2
        };
        let all = remove_with(
            &paths,
            &[token_for(ID_A), token_for(ID_B)],
            &never_asked,
            &pressed,
            &mut |_| (),
        )
        .unwrap();
        let found: Vec<_> = all.iter().map(|c| (c.outcome, c.yard.as_deref())).collect();
        assert_eq!(
            found,
            [
                (Outcome::NotLookedAt, Some("yard-a")),
                (Outcome::NotLookedAt, None)
            ]
        );
        assert!(all[0].reason.is_none() && all[0].keep.is_empty());
        let text = chosen_text(&all[0]);
        assert!(
            text.starts_with("Not looked at: the yard yard-a (ID aaaaaaaaaaaa)"),
            "{text}"
        );
        assert!(text.contains("Nothing of it was removed."), "{text}");
    }

    #[test]
    fn the_list_ends_with_the_whole_command_and_its_warning() {
        let entry = |name: &str, token: Option<&str>| PruneEntry {
            yard: name.into(),
            id: Some(CLEAN_ID.into()),
            project: Some("/example".into()),
            last_run: Some("run-1".into()),
            stopped_at: Some(Timestamp::from_unix_ms(NOW_MS)),
            stopped_for_seconds: Some(60),
            bytes: 1,
            bytes_complete: true,
            removable: token.is_some(),
            token: token.map(str::to_owned),
            keep: match token {
                Some(_) => vec![],
                None => vec![reason(KeepKind::Untracked, None)],
            },
        };
        let other = token_for(ID_A).to_string();
        let output = PruneOutput::new(vec![
            entry("yard-1", Some(GOLDEN_TOKEN)),
            entry("yard-2", None),
            entry("yard-3", Some(&other)),
        ]);
        let text = format_text(&output);
        let last: Vec<_> = text.lines().rev().take(4).collect();
        assert_eq!(
            last[0],
            format!("sandyard prune --yes {GOLDEN_TOKEN} {other}")
        );
        assert!(last[3].starts_with(WARNING), "{text}");
        assert!(text.contains("This command removes nothing."), "{text}");
        // Without a yard that could go there is no command.
        let staying = format_text(&PruneOutput::new(vec![entry("yard-2", None)]));
        assert!(
            !staying.contains("--yes") && !staying.contains(WARNING),
            "{staying}"
        );
    }

    #[test]
    fn one_command_accepts_the_tokens_of_the_removal_example() {
        let golden = include_str!("../docs/schema/prune.golden.json");
        let line: Value = serde_json::from_str(golden.lines().nth(1).unwrap()).unwrap();
        let chosen = line["data"]["chosen"].as_array().unwrap();
        let tokens: Vec<_> = chosen
            .iter()
            .map(|c| c["token"].as_str().unwrap().to_owned())
            .collect();
        let parsed = request(false, true, false, &tokens).unwrap().unwrap();
        for (token, entry) in parsed.iter().zip(chosen) {
            assert_eq!(entry["id"], token.instance());
        }
    }

    #[test]
    fn a_delivery_can_keep_a_yard_without_a_change_to_its_files() {
        let mut chosen = Chosen {
            reason: Some(Recheck::ChangedFiles),
            keep: vec![reason(
                KeepKind::Delivery,
                Some("no branch holds this delivery"),
            )],
            ..Chosen::new(&token_for(ID_A), None, Outcome::Kept)
        };
        let text = chosen_text(&chosen);
        assert!(
            text.contains("conditions for removal changed")
                && text.contains("no branch holds this delivery"),
            "{text}"
        );
        assert!(!text.contains("files in it"), "{text}");
        chosen.keep.clear();
        assert!(chosen_text(&chosen).contains("files in it"));
    }

    #[test]
    fn what_was_removed_matches_the_schema() {
        let done = |n, id, outcome| Chosen {
            last_run: Some(format!("run-{n}")),
            ..Chosen::new(
                &token_for(id),
                YardId::new(format!("yard-{n}")).ok().as_ref(),
                outcome,
            )
        };
        let chosen = vec![
            done(1, CLEAN_ID, Outcome::Removed),
            Chosen {
                reason: Some(Recheck::ChangedFiles),
                keep: vec![reason(KeepKind::ChangedMeanwhile, None)],
                ..done(2, ID_A, Outcome::Kept)
            },
            Chosen {
                left: Some("Still there: /x".into()),
                next: Some(format!(
                    "sandyard delete --project /x --yard yard-3 --instance {ID_B}"
                )),
                ..done(3, ID_B, Outcome::PartlyRemoved)
            },
            Chosen::new(&token_for(ID_C), None, Outcome::NotLookedAt),
        ];
        let error = json!({
            "code": "not-all-removed",
            "message": "Not every chosen yard was removed by this command.",
            "hint": "Each entry of `chosen` says what became of its yard. For a yard removed only in part, `left` says what remains and `next` says how to finish removing it.",
        });
        let line = to_line(&json!({"data": {"chosen": chosen}, "error": error})).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(
            validator().is_valid(&value),
            "{:?}",
            validator().iter_errors(&value).collect::<Vec<_>>()
        );
        let golden = include_str!("../docs/schema/prune.golden.json");
        assert_eq!(golden.lines().nth(1), Some(line.trim_end()));
    }

    const UNSEEN_SIGNS: [char; 6] = [
        '\u{200d}', // joins
        '\u{2800}', // Braille blank
        '\u{a0}',   // looks like a space
        '\u{ad}',   // soft hyphen
        '\u{3164}', // filler
        '\u{fe0f}', // variation selector
    ];

    fn listed(yard: &str) -> PruneEntry {
        PruneEntry {
            yard: yard.into(),
            id: None,
            project: None,
            last_run: None,
            stopped_at: None,
            stopped_for_seconds: None,
            bytes: 0,
            bytes_complete: false,
            removable: false,
            token: None,
            keep: vec![unreadable("this entry is not a yard")],
        }
    }

    /// Each unseen sign in a folder name is hidden in the text list. JSON keeps the escaped
    /// name that `collect` already wrote.
    #[test]
    fn each_unseen_sign_in_a_folder_name_is_hidden_in_the_list_and_kept_in_json() {
        for sign in UNSEEN_SIGNS {
            let dir = scratch_dir();
            let paths = SandyardPaths::with_base(dir.path());
            ensure_private_dir(&paths.yards_dir).unwrap();
            let raw = format!("bad{sign}");
            fs::write(paths.yards_dir.join(&raw), "x").unwrap();

            let output = collect(&paths, &never_inspected);
            let escaped = escape_untrusted(raw.as_bytes(), usize::MAX);
            assert_eq!(escaped, format!("bad\\u{{{:x}}}", sign as u32));
            let entry = output
                .yards
                .iter()
                .find(|yard| yard.yard == escaped)
                .unwrap_or_else(|| panic!("no entry for {escaped} in {output:?}"));
            assert_eq!(entry.yard, escaped);

            let text = format_text(&output);
            assert!(
                !text.contains(sign),
                "leaked U+{:04X} in {text}",
                sign as u32
            );
            assert!(text.contains(&escaped), "{text}");
            assert!(
                !text.contains(&format!("\\\\u{{{:x}}}", sign as u32)),
                "{text}"
            );

            let json = data_line(&output);
            let value: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value["data"]["yards"][0]["yard"], escaped, "{json}");
        }
    }

    /// A caller of `format_text` can pass a raw name. The list still hides every unseen sign.
    #[test]
    fn format_text_hides_each_unseen_sign_in_a_raw_yard_name() {
        for sign in UNSEEN_SIGNS.into_iter().chain(['\n', '\u{1b}', '\u{202e}']) {
            let raw = format!("raw{sign}name");
            let output = PruneOutput::new(vec![listed(&raw)]);
            let text = format_text(&output);
            for line in text.lines() {
                assert!(
                    !line.contains(sign),
                    "leaked U+{:04X} in {line}",
                    sign as u32
                );
            }
            assert!(!text.contains('\u{1b}'), "{text}");
            assert_eq!(text.matches('\n').count(), text.lines().count(), "{text}");
        }
    }

    #[test]
    fn a_listed_name_of_escape_bytes_stays_within_the_cell() {
        for raw in ["\u{1b}".repeat(120), "\u{e0041}".repeat(200)] {
            let output = PruneOutput::new(vec![listed(&raw)]);
            let text = format_text(&output);
            let line = text.lines().find(|line| line.starts_with("- ")).unwrap();
            let name = line.trim_start_matches("- ").split(" — ").next().unwrap();
            let body = name.split("\\…(").next().unwrap();
            assert!(
                body.chars().count() <= MAX_TEXT_CHARS,
                "{} chars in {name}",
                body.chars().count()
            );
            assert!(name.contains("\\…("), "{name}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
    }

    /// JSON of a folder name with a line break, an escape, a right-to-left mark and a byte that
    /// is no text is the same form as before this pull request.
    #[test]
    fn json_of_a_name_with_a_break_escape_mark_and_odd_byte_is_unchanged() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let raw = [
            b'n', b'\n', b'\x1b', 0xe2, 0x80, 0xae, 0xff, // \n ESC U+202E 0xff
        ];
        fs::write(paths.yards_dir.join(std::ffi::OsStr::from_bytes(&raw)), "x").unwrap();
        let output = collect(&paths, &never_inspected);
        let escaped = "n\\n\\x1b\\u{202e}\\xff";
        assert_eq!(output.yards[0].yard, escaped);

        let text = format_text(&output);
        assert!(text.contains(escaped), "{text}");
        assert!(!text.contains(r"\\n"), "{text}");
        assert!(!text.as_bytes().contains(&0xff), "{text}");

        let json = data_line(&output);
        assert!(
            json.contains(r#""yard":"n\\n\\x1b\\u{202e}\\xff""#),
            "{json}"
        );
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["data"]["yards"][0]["yard"], escaped, "{json}");
        assert!(!json.contains('\u{1b}'), "{json}");
        assert!(!json.contains('\u{202e}'), "{json}");
        assert_eq!(json.matches('\n').count(), 1, "{json}");
        assert!(!json.as_bytes().contains(&0xff), "{json}");
    }

    /// A keep reason can hold a raw copy folder. The text list hides every unseen sign; JSON
    /// keeps the folder as it was stored.
    #[test]
    fn format_text_hides_each_unseen_sign_in_a_keep_reason_folder() {
        for sign in UNSEEN_SIGNS.into_iter().chain(['\n', '\u{1b}', '\u{202e}']) {
            let folder = format!("copy-bad{sign}");
            let mut entry = listed("yard-a");
            entry.keep = vec![KeepReason {
                kind: KeepKind::ExtraCopy,
                copy: Some(KeptCopy {
                    folder: folder.clone(),
                    worktree: None,
                }),
                count: 1,
                detail: None,
            }];
            let output = PruneOutput::new(vec![entry]);
            let text = format_text(&output);
            for line in text.lines() {
                assert!(
                    !line.contains(sign),
                    "leaked U+{:04X} in {line}",
                    sign as u32
                );
            }
            assert!(!text.contains('\u{1b}'), "{text}");
            assert_eq!(text.matches('\n').count(), text.lines().count(), "{text}");

            let json = data_line(&output);
            let value: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(
                value["data"]["yards"][0]["keep"][0]["copy"]["folder"], folder,
                "{json}"
            );
        }
    }

    #[test]
    fn offline_queue_wait_does_not_consume_prune_time_budget() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        write_yard(&paths, "yard-a", "/tmp/shop/.git");
        write_yard(&paths, "yard-b", "/tmp/shop/.git");
        let limits = LsLimits {
            max_total_duration: Duration::from_secs(5),
            ..LsLimits::standard()
        };
        let run = |credit_wait: bool| {
            let clock = std::cell::Cell::new(Instant::now());
            let mut now = || clock.get();
            let mut now_wall = || SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            collect_with(&paths, limits, &mut now, &mut now_wall, &|_, yard, _| {
                if yard.as_str() == "yard-a" {
                    // Simulate a 10-second wait exceeding the 5-second budget.
                    clock.set(clock.get() + Duration::from_secs(10));
                    if credit_wait {
                        crate::offline::record_wait_for_test(Duration::from_secs(10));
                    }
                }
                Ok(Inspection {
                    instance: Some("inst".into()),
                    stopped: None,
                    reasons: vec![],
                    token: None,
                })
            })
            .unwrap()
        };
        let timed_out = |entry: &PruneEntry| {
            entry.keep.iter().any(|r| {
                r.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("overall time limit reached"))
            })
        };
        // Control: without queue wait credit, yard-b times out.
        let control = run(false);
        assert!(timed_out(&control.yards[1]), "{:?}", control.yards[1]);
        // With queue wait credit, yard-b is still inspected within budget.
        let credited = run(true);
        assert!(!timed_out(&credited.yards[1]), "{:?}", credited.yards[1]);
    }

    #[test]
    fn partial_prune_size_rounds_down_while_exact_size_keeps_nearest_rounding() {
        let gib_plus_64_mib = (1_u64 << 30) + (64_u64 << 20);
        let make = |bytes: u64, bytes_complete: bool| PruneEntry {
            yard: "yard-1".into(),
            id: Some("12345678".into()),
            project: Some("/tmp/shop".into()),
            last_run: None,
            stopped_at: None,
            stopped_for_seconds: None,
            bytes,
            bytes_complete,
            removable: false,
            token: None,
            keep: vec![],
        };
        let partial = yard_line(&make(gib_plus_64_mib, false));
        assert!(partial.contains("at least 1.0 GiB"), "{partial}");
        assert!(!partial.contains("1.1 GiB"), "{partial}");
        let exact = yard_line(&make(gib_plus_64_mib, true));
        assert!(exact.contains("1.1 GiB"), "{exact}");
        assert!(!exact.contains("at least"), "{exact}");
        let equal = yard_line(&make(8192, false));
        assert!(equal.contains("at least 8.0 KiB"), "{equal}");
    }
}
