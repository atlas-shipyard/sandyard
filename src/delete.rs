//! Safe deletion of a stopped yard (`sandyard delete`).
//!
//! **Nothing of the agent's work is lost by accident.** First Git looks into every copy of the yard,
//! in an offline yard that can write nowhere ([`look_locked`]). Commits that were not landed and
//! files that were not committed refuse the deletion, and so does everything that is no clear answer.
//! `--force` is the only confirmation. What a copy answers comes from the agent. It decides only
//! whether the owner is warned, and never what is deleted.
//!
//! **`--dry-run` only looks.** It asks the same questions and gives the same answer, and it deletes,
//! renames, writes down and clears away nothing. With `--yard` it can be run from any folder. Only what
//! a sudden end has left is finished first, as by every other command, and then it says so.
//!
//! **A yard is whole, or it is not there.** Under the lock on the yards folder, one rename turns the
//! yard into a temporary folder like that of an unfinished first start. Only then it is deleted. After
//! a sudden end [`yards::cleanup_abandoned_temp_dirs`] removes the rest.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub mod retention;
pub(crate) mod witness;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::checkpoint::Saved;
use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, at, check_removal, child, ensure_private_dir, error, inode, pinned, refuse,
};
use crate::handover::cleanup_handover;
use crate::nono::KeptNono;
use crate::presets::{get_preset, has_sign_in_file};
use crate::printed::{CHOOSE_AGAIN, deletion, here_for, in_that_folder, yard_option};
use crate::types::{
    CopyMetadata, PresetKind, ProjectIdentity, Refusal, RefusalKind, SandyardPaths, SandyardResult,
    YardId, YardLayout, YardLimits, escape_control_chars,
};
use crate::work::{Eye, Look, MAX_PLACES, REMOVE_WORKTREES, Search, count, lines};
use crate::yards::{self, YardLock};
use crate::{land, land::GoneState, offline, run};

/// How long the look may take. With `--force` the answer only tells the owner what is gone, and a
/// program of the agent must not hold that up.
const TIME: u64 = 900;
const TIME_WITH_FORCE: u64 = 60;
/// So many copies are listed.
const MAX_COPIES: usize = 20;
const MAX_NAME: usize = 300;

/// Implements `sandyard delete` (and `--force`): refuses if the yard is running or if any copy holds
/// work that is nowhere else (unless `force` is true), renames the yard folder aside before deleting
/// without following links, and removes sign-ins and receiving repos while keeping audit logs.
///
/// With `dry_run` only the recovery of an interrupted command can change the yard.
pub fn run_delete_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    instance: Option<&str>,
    force: bool,
    dry_run: bool,
) -> SandyardResult<()> {
    let mut facts = Preview::default();
    let result = execute(paths, project, yard, instance, force, dry_run, &mut facts);
    if force
        && !dry_run
        && result.is_ok()
        && let Ok(paths) = yards::resolved(paths)
    {
        let _ = crate::offline::cleanup_waiting(&paths);
    }
    if !dry_run || result.is_err() {
        say(&facts.text);
        return result;
    }
    let mut out = io::stdout().lock();
    let written = out.write_all(facts.text.as_bytes());
    match written.and_then(|()| out.flush()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write the deletion preview: {e}."),
            )
        }),
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Preview {
    #[serde(skip)]
    text: String,
    would_delete: bool,
    yard: Option<String>,
    project: Option<String>,
    copies: Vec<CopyPreview>,
    checkpoints: Option<u64>,
    sign_ins: Vec<SignIn>,
    /// The yard had only the name of a first copy, and it has its own now.
    named_first: bool,
    /// The lock of the yard has finished what an earlier command had left.
    #[serde(skip)]
    finished: bool,
    /// The command asked for this data, so a command that is printed asks for it too.
    #[serde(skip)]
    json: bool,
}

impl Preview {
    fn unchanged(&self) -> &'static str {
        if self.named_first || self.finished {
            "Nothing else was changed."
        } else {
            yards::UNCHANGED
        }
    }

    // Finishing an earlier command can itself delete something. Giving a yard its name cannot.
    fn not_deleted(&self) -> &'static str {
        if self.finished {
            "Nothing else was deleted or changed."
        } else if self.named_first {
            "Nothing was deleted, and nothing else was changed."
        } else {
            "Nothing was deleted or changed."
        }
    }
}

#[derive(Serialize)]
struct SignIn {
    preset: PresetKind,
    state: &'static str,
}

#[derive(Serialize)]
struct CopyPreview {
    folder: Option<String>,
    gone: Option<bool>,
    safe: bool,
    look: Option<WorkPreview>,
    reason: Option<&'static str>,
}

/// The numbers of a [`Look`] that the JSON promises. A new one there does not get in by itself.
#[derive(Serialize)]
struct WorkPreview {
    commits: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deliveries: Vec<String>,
    unnamed: u64,
    places: Vec<(String, u64)>,
    more_places: bool,
    changed: u64,
    staged: u64,
    unstaged: u64,
    new: u64,
    hidden: u64,
    nested: u64,
    ignored: u64,
    folders: Vec<(String, u64)>,
    admitted: u64,
    unfinished: bool,
    worktrees: crate::types::Worktrees,
}

impl WorkPreview {
    fn of(look: Look) -> Option<Self> {
        let Look {
            commits,
            unnamed,
            // A preview does not count these, so a zero would be wrong.
            lost: _,
            deliveries,
            places,
            more_places,
            changed,
            staged,
            unstaged,
            new,
            // Each kind of change stands here by itself, and there is no total.
            twice: _,
            hidden,
            nested,
            ignored,
            folders,
            admitted,
            unfinished,
            worktrees,
            taken_back,
            // Only for the deletion.
            owned: _,
        } = look;
        // The preview promises an exact number. Git may already have collected the landing.
        let taken_back = taken_back.map_or(Some(0), |gone| gone.commits)?;
        Some(Self {
            commits: commits + taken_back,
            deliveries,
            unnamed,
            places,
            more_places,
            changed,
            staged,
            unstaged,
            new,
            hidden,
            nested,
            ignored,
            folders,
            admitted,
            unfinished,
            worktrees,
        })
    }
}

impl View {
    fn previews(&self) -> Vec<CopyPreview> {
        self.held
            .iter()
            .map(|held| {
                let result = self.seen.as_ref().ok().and_then(|seen| held.look(seen));
                let look = result
                    .and_then(|r| r.as_ref().ok())
                    .cloned()
                    .and_then(WorkPreview::of);
                let reason = match result {
                    Some(Ok(_)) if look.is_some() => None,
                    None if self.seen.is_ok() => Some("missing_copy"),
                    _ => Some("unreadable"),
                };
                CopyPreview {
                    folder: held
                        .meta
                        .as_ref()
                        .map(|m| m.place.worktree.to_string_lossy().into_owned()),
                    gone: held.meta.as_ref().map(|_| held.is_gone()),
                    safe: Self::is_safe(result),
                    look,
                    reason,
                }
            })
            .collect()
    }
}

pub(crate) fn preview(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    instance: Option<&str>,
) -> (Preview, SandyardResult<()>) {
    let mut facts = Preview {
        json: true,
        ..Default::default()
    };
    let result = execute(paths, project, yard, instance, false, true, &mut facts);
    facts.would_delete = result.is_ok();
    (facts, result)
}

fn execute(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    instance: Option<&str>,
    force: bool,
    dry_run: bool,
    facts: &mut Preview,
) -> SandyardResult<()> {
    if let Some(id) = instance {
        let yard = yard.ok_or_else(|| refuse("--instance needs --yard."))?;
        let paths = yards::resolved(paths)?;
        if crate::folders::optional_anchor(&paths.yard_dir(yard))?.is_none() {
            let project = yards::identify_project(project.unwrap_or(Path::new(".")))?;
            return matching_rest(&paths, &project, yard, id, dry_run, facts);
        }
    } else if let Some(rest) = named_rest(paths, yard)
        && name_first(paths, rest)?
    {
        facts.named_first = true;
        let text = format!(
            "The first run in the yard {rest} ended suddenly, before the yard had its name. It has \
             its name now.\n"
        );
        match dry_run {
            true => facts.text.push_str(&text),
            false => say(&text),
        }
    }
    if instance.is_none() {
        if dry_run {
            if let Some(yard) = named_rest(paths, yard) {
                facts.yard = Some(yard.to_string());
                return tell_of_rest(paths, yard, facts);
            }
        } else if remove_rests(paths, yard)? {
            return Ok(());
        }
    }
    // With `--dry-run --yard` it does not matter where the owner stands.
    let recorded = yard.filter(|_| dry_run && project.is_none() && instance.is_none());
    let recorded = recorded.and_then(|yard| yards::recorded_root(paths, yard));
    // What this preview prints is copied where the owner stands, which can be another project.
    if let Some(root) = &recorded {
        crate::printed::set_project(Some(root));
    }
    let start = project.or(recorded.as_deref()).unwrap_or(Path::new("."));
    // A copied command must never fall back to a different project's recorded name.
    let project = match instance {
        Some(_) => yards::identify_project(start)?,
        None => yards::identify_project_of(paths, start, yard)?,
    };
    facts.project = Some(project.worktree_root.to_string_lossy().into_owned());
    let take = |yard: Option<&YardId>, facts: &Preview| {
        yards::lock_yard_to_delete(paths, &project, yard, instance, force, facts.unchanged())
    };
    let before = match dry_run {
        true => Some(yards::names_as_they_are(
            paths,
            &project,
            yard,
            facts.unchanged(),
        )?),
        false => None,
    };
    let (layout, lock) = take(yard, facts)?;
    // Remember the instance we looked at, not one that took its name during the look.
    let observed = anchor(&layout.yard_dir)
        .ok()
        .and_then(|dir| yards::recorded_instance(&dir));
    let line = |command| {
        observed
            .as_deref()
            .filter(|_| !project.grant_id.is_empty())
            .map(|id| deletion(command, &project.worktree_root, &layout.yard_id, id))
    };
    // Nothing is written into a yard that this version does not know.
    let only_look = dry_run || yards::needs_newer(&layout);
    if dry_run {
        facts.yard = Some(layout.yard_id.to_string());
        // Debug formatting: a name cannot send anything to the terminal.
        facts
            .text
            .push_str(&format!("Project: {:?}\n", project.worktree_root));
        if before != Some(yards::names_in(&layout)?) {
            facts.finished = true;
            facts.text.push_str(
                "An earlier command had left something unfinished in this yard. It is finished now.\n",
            );
        }
    }
    let mut held = vec![];
    for layout in yards::copies(&layout)? {
        // A landing that ended before its note gets it now. If that fails, nothing is lost: the look
        // asks the owner's branch itself whether the commits are there.
        let landing = match only_look {
            false => land::finish_locked(&layout, &lock).map(|there| {
                if let Some(there) = there {
                    say(&land::already_landed(&there));
                }
            }),
            true => yards::read_copy_metadata(&layout.copy_meta_file)
                .and_then(|meta| land::is_landed(&meta))
                .map(|landed| {
                    if landed {
                        facts.text.push_str(
                            "Your branch already contains the reviewed commits, and that is not \
                             noted yet. `sandyard delete` writes that note first.\n",
                        );
                    }
                }),
        };
        held.push(Held {
            gone: Default::default(),
            landing: landing.err(),
            meta: yards::read_copy_metadata(&layout.copy_meta_file).ok(),
            layout,
        });
    }
    let before = Moment::of(&layout, &lock, force)?;
    // The service takes the lock itself, and holds it over all copies.
    drop(lock);
    let seconds = if force { TIME_WITH_FORCE } else { TIME };
    let seen = match held.is_empty() {
        true => Ok(vec![]),
        false => look(paths, &layout.yard_id, &project.worktree_root, seconds),
    };
    let mut view = View { held, seen };
    let (layout, lock) = take(Some(&layout.yard_id), facts)?;
    if Moment::of(&layout, &lock, force)? != before {
        // After a preview only another preview, in the same form. Always with the name of the yard:
        // the folder where the owner stands can have a yard of its own.
        let again = match (dry_run, facts.json) {
            (false, _) if force => "sandyard delete --force",
            (false, _) => "sandyard delete",
            (true, false) => "sandyard delete --dry-run",
            (true, true) => "sandyard delete --dry-run --json",
        };
        let again = line(again).map_or_else(
            || CHOOSE_AGAIN.to_owned(),
            |line| format!("Run `{line}` again."),
        );
        return Err(Refusal::new(
            RefusalKind::YardBusy,
            "The yard was used while Sandyard looked for work in it. Nothing was deleted.",
        )
        .with_hint(again));
    }
    facts.sign_ins = sign_ins(&layout);
    let sign_ins = describe_sign_ins(&facts.sign_ins);
    let mut lost = String::new();
    let saved = crate::checkpoint::checkpoint_summary(&layout, &mut lost);
    // What the look has counted as the owner's. Right before the yard goes, a branch or a tag of the
    // owner must still hold it, see [`witness`].
    // `whose` is the copy of each claim, where it has one.
    let (mut owned, mut whose, mut unclear) = (vec![], vec![], None);
    let mut unsafe_copies = std::collections::BTreeSet::new();
    for (n, held) in view.held.iter().enumerate() {
        let look = view.seen.as_ref().ok().and_then(|seen| held.seen(seen));
        if let (Some(meta), Some(seen @ Seen { look: Ok(_), .. })) = (&held.meta, look) {
            match witness::Claim::all(meta, &seen.owned) {
                Ok(claims) => {
                    whose.extend(claims.iter().map(|_| n));
                    owned.extend(claims);
                }
                Err(e) => {
                    unsafe_copies.insert(n);
                    unclear = unclear.or(Some(e));
                }
            }
        }
    }
    if let Ok(Some(saved)) = &saved {
        owned.extend(saved.held.iter().cloned());
    }
    let check_unsure =
        |held_copies: &[Held], unsafe_copies: &mut std::collections::BTreeSet<usize>| {
            let mut first = None;
            for (n, held) in held_copies.iter().enumerate() {
                if let Some(meta) = &held.meta
                    && let Err(e) = land::check_sure([meta])
                {
                    unsafe_copies.insert(n);
                    first = first.or(Some(e));
                }
            }
            first
        };
    let mut unsure = None;
    if dry_run {
        for held in &mut view.held {
            held.gone = Some(held.is_gone());
        }
        facts.copies = view.previews();
        if !force {
            unsure = check_unsure(&view.held, &mut unsafe_copies);
            for &n in &unsafe_copies {
                if let Some(preview) = facts.copies.get_mut(n) {
                    preview.safe = false;
                }
            }
        }
        facts.checkpoints = saved
            .as_ref()
            .ok()
            .map(|saved| saved.as_ref().map_or(0, |saved| saved.all));
    }
    let copies = count(view.held.len() as u64, "copy", "copies");
    // Only for the advice.
    let in_a_yard = matches!(yards::own_place(paths, &project), Ok(Some(_)));
    let anyway = line("sandyard delete --force");
    let unchanged = facts.unchanged();
    // Nothing answers at the recorded place of the project. What needs it was not checked, and no
    // command with `--force` can be guarded then.
    let away = project.grant_id.is_empty();
    let refused = |mut refusal: Refusal| {
        let unchecked = matches!(
            refusal.kind,
            RefusalKind::UnlandedCommits | RefusalKind::GitFailed | RefusalKind::UncommittedWork
        );
        if away && unchecked {
            // What Git says to repair is in the project, which is not there.
            let hint = match refusal.kind {
                RefusalKind::GitFailed => String::new(),
                _ => refusal.hint.take().unwrap_or_default(),
            };
            let hint = hint.replace(CHOOSE_AGAIN, "");
            let hint = hint.trim();
            let hint = match hint.is_empty() {
                true => String::new(),
                false => format!("{hint}\n"),
            };
            refusal.hint = Some(format!("{PROJECT_AWAY}\n{hint}{FORCE_YOURSELF}"));
        }
        if dry_run {
            refusal.message.push('\n');
            refusal.message += unchanged;
        }
        refusal
    };
    // Before returning an earlier refusal in preview mode, mark any still-safe copy whose own
    // witness check would also block deletion.
    let mark_remaining_witnesses = |facts: &mut Preview| {
        if !dry_run || force {
            return;
        }
        let mut rem_claims = vec![];
        let mut rem_whose = vec![];
        for (claim, &copy_idx) in owned.iter().zip(&whose) {
            if facts.copies.get(copy_idx).is_some_and(|p| p.safe) {
                rem_claims.push(claim.clone());
                rem_whose.push(copy_idx);
            }
        }
        if rem_claims.is_empty() {
            return;
        }
        let mut held = witness::Held::new(
            rem_claims,
            Instant::now() + Duration::from_secs(TIME),
            false,
        );
        if held.find().is_err() {
            for n in &held.blocked {
                if let Some(preview) = rem_whose.get(*n).and_then(|c| facts.copies.get_mut(*c)) {
                    preview.safe = false;
                }
            }
        }
    };
    // Undo replaces a copy, so never recommend it while that copy may hold unique work.
    if !force
        && let Some(mut refusal) =
            view.refusal(&layout.yard_id, dry_run, in_a_yard, anyway.as_deref())
    {
        mark_remaining_witnesses(facts);
        match saved {
            Ok(None) => {}
            Ok(Some(saved)) => {
                let saved = count(saved.all, "checkpoint", "checkpoints");
                refusal.message += &format!(" The yard also holds {saved}.{lost}");
            }
            Err(_) => refusal.message += " Sandyard cannot count the checkpoints in this yard.",
        }
        return Err(refused(refusal));
    }
    if !force && let Some(mut e) = unclear {
        mark_remaining_witnesses(facts);
        if dry_run {
            e.message = e
                .message
                .replace(" Nothing was deleted.", " `sandyard delete` would refuse.");
        }
        add_deletion_hint(&mut e, anyway.as_deref());
        return Err(refused(e));
    }
    // The look at the copies cannot see this. What has landed is in the project, but maybe not on its disk.
    if !force
        && let Some(mut e) = if dry_run {
            unsure
        } else {
            check_unsure(&view.held, &mut unsafe_copies)
        }
    {
        mark_remaining_witnesses(facts);
        e.message += &lost;
        e.message += match dry_run {
            true => " `sandyard delete` would refuse.",
            false => " Nothing was deleted.",
        };
        add_deletion_hint(&mut e, anyway.as_deref());
        return Err(refused(e));
    }
    let old_copies = saved.as_ref().map_or(String::new(), old_copies);
    let checkpoints = checkpoints(&layout, force, dry_run, saved, &lost, anyway.as_deref())
        .map_err(|mut refusal| {
            mark_remaining_witnesses(facts);
            // A checkpoint can be the only reason to refuse while a copy still holds
            // ignored files or a delivery that the owner can save on a branch.
            let copies = view.describe() + &old_copies;
            if !copies.is_empty() {
                refusal.message += "\n";
                refusal.message += copies.trim_end();
            }
            refused(refusal)
        })?;

    // The search for the branches gets as much time as the look.
    let until = Instant::now() + Duration::from_secs(TIME);
    let advice = |mut e: Refusal| {
        match e.kind {
            RefusalKind::GitFailed => add_deletion_hint(&mut e, anyway.as_deref()),
            // The last copy of a delivery: first the way to save it.
            RefusalKind::UnlandedCommits if e.hint.is_some() => {
                add_deletion_hint(&mut e, anyway.as_deref())
            }
            // A landing that has gone meanwhile. The next look counts it.
            RefusalKind::UnlandedCommits => {
                e.hint = Some(line("sandyard delete").map_or_else(
                    || CHOOSE_AGAIN.to_owned(),
                    |line| {
                        format!(
                            "Run `{line}` again. It then counts these commits, and says what to do."
                        )
                    },
                ));
            }
            _ => (),
        }
        e
    };
    if dry_run {
        // The same search as before a deletion, which only reads. Only the last comparison is missing.
        let mut gone = String::new();
        if !force {
            let mut held = witness::Held::new(owned, until, false);
            if let Err(e) = held.find() {
                for n in &held.blocked {
                    if let Some(preview) = whose.get(*n).and_then(|c| facts.copies.get_mut(*c)) {
                        preview.safe = false;
                    }
                }
                return Err(refused(advice(e)));
            }
            gone = given_and_gone(&held);
        }
        let resolved = yards::resolved(paths)?;
        let name = Path::new(layout.yard_id.as_str());
        check_removal(&anchor(&resolved.yards_dir)?, name)
            .map_err(|e| would_stay(&layout.yard_id, &e, line("sandyard delete"), facts))?;
        crate::push::apps::names_yard(paths, &project, &layout.yard_id)
            .map_err(|e| name_stays(&layout.yard_id, &e))?;
        facts.text.push_str(&format!(
            "`sandyard delete` would delete the yard {}, with {copies}, {sign_ins}{checkpoints}, \
             the rules of the yard and everything else in the agent's home.\n{}{}\n",
            layout.yard_id,
            match view.describe() + &old_copies + &gone {
                text if text.is_empty() => text,
                text => format!("This would go with it:\n{text}"),
            },
            facts.not_deleted(),
        ));
        return Ok(());
    }
    let last = |dir: &File, _: &YardLock| match instance {
        Some(id) => yards::check_instance(dir, &project, &layout.yard_id, id),
        None => Ok(()),
    };
    let mut held = (!force).then(|| witness::Held::new(owned, until, false));
    remove(paths, &project, &layout, lock, force, held.as_mut(), last)
        .map_err(|e| refused(advice(e)))?;
    let meanwhile = held.as_ref().map_or(String::new(), given_and_gone);
    say(&format!(
        "Deleted the yard {}, with {copies}, {sign_ins}{checkpoints}, the rules of the yard and \
         everything else in the agent's home.\n{}The log stays. To see it: sandyard log {}\n",
        layout.yard_id,
        match view.describe() + &old_copies + &meanwhile {
            text if text.is_empty() => text,
            text => format!("This is gone with it:\n{text}"),
        },
        yard_option(&layout.yard_id)
    ));
    Ok(())
}

/// Deliveries do not stop a deletion while the project has them. Those that no branch or tag holds
/// are named with the way to keep them, once: the look has named those of the present copies already.
fn given_and_gone(held: &witness::Held) -> String {
    let mut lines = String::new();
    for claim in held.gone.iter().filter(|claim| !claim.named) {
        lines += &format!(
            "    {}\n",
            crate::work::delivery_line(&claim.commit, claim.offered, true)
        );
    }
    match lines.is_empty() {
        true => lines,
        false => format!("  Given to the yard, and on no branch or tag of yours now:\n{lines}"),
    }
}

/// The look of the offline service at every copy, for which `delete` has given the lock away.
fn look(
    paths: &SandyardPaths,
    yard: &YardId,
    project: &Path,
    seconds: u64,
) -> SandyardResult<Vec<Seen>> {
    #[cfg(test)]
    if let Some(look) = LOOK.take() {
        return look(paths, yard, project);
    }
    offline::look(paths, yard, project, seconds)
}

/// A look without walls in its place, after which a test can change something.
#[cfg(test)]
pub(crate) type TestLook =
    Box<dyn FnOnce(&SandyardPaths, &YardId, &Path) -> SandyardResult<Vec<Seen>>>;

#[cfg(test)]
thread_local! {
    pub(crate) static LOOK: std::cell::RefCell<Option<TestLook>> = const { std::cell::RefCell::new(None) };
}

/// For a project that is not at its recorded place. Then `delete` cannot tell what it still has.
const PROJECT_AWAY: &str = "Sandyard could not check the project, so this check may be incomplete. \
    If the project is only away, for example on a disk that is not mounted, bring it back and run \
    the command again without `--force`.";

/// When no command with `--force` can be printed with its guard.
const FORCE_YOURSELF: &str = "To delete the yard all the same, look with `sandyard ls`, check the \
    yard that has this name now, because a name can be used again, and give `--force` and \
    `--yard=NAME` yourself.";

fn add_deletion_hint(e: &mut Refusal, line: Option<&str>) {
    let hint = e.hint.take().unwrap_or_default();
    e.hint = Some(match line {
        Some(line) => format!("{hint}\nTo delete the yard all the same, run `{line}`."),
        None => format!("{hint}\n{CHOOSE_AGAIN}"),
    });
}

/// Every run writes its name into the lock file. So the time of the last change tells whether one
/// came and went while nobody held the lock here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Stamp {
    pub(crate) file: (u64, u64),
    changed: (i64, i64),
}

impl Stamp {
    pub(crate) fn of(lock: &YardLock) -> SandyardResult<Self> {
        let file = File::from(lock.as_fd().try_clone_to_owned().map_err(error)?);
        let info = file.metadata().map_err(error)?;
        Ok(Self {
            file: (info.dev(), info.ino()),
            changed: (info.ctime(), info.ctime_nsec()),
        })
    }
}

/// What `delete` compares after its look, for which it has to give the lock away. The look itself writes
/// nothing in the folder of the yard, and an agent only sees folders below it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Moment {
    /// The lock file. Another one means another yard.
    lock: (u64, u64),
    used: Option<Used>,
}

/// Whatever uses the yard changes one of these: a run writes the lock file and its record. `undo`,
/// `checkpoint`, `diff`, `land` and a start that exchanges a copy put another file or folder in the place
/// of one that was there.
///
/// The times alone are not enough: some disks note whole seconds, and a clock can go back. The rest alone
/// is not either, because a disk can give a number again after two changes.
#[derive(Debug, Clone, PartialEq)]
struct Used {
    stamp: Stamp,
    folder: (i64, i64),
    /// Each name in the folder of the yard, with its disk and its number there: the copies, their notes
    /// and all else.
    entries: Vec<(String, Option<(u64, u64)>)>,
    last_run: Option<Vec<u8>>,
    last_checkpoint: Option<Vec<u8>>,
}

impl Moment {
    /// With `force` the owner gives up the work too, so only another yard counts, and nothing else in it
    /// can stop the deletion.
    pub(crate) fn of(layout: &YardLayout, lock: &YardLock, force: bool) -> SandyardResult<Self> {
        let stamp = Stamp::of(lock)?;
        let lock = stamp.file;
        let used = (!force).then(|| Used::of(layout, stamp)).transpose()?;
        Ok(Self { lock, used })
    }

    /// As if no clock had moved since then.
    #[cfg(test)]
    pub(crate) fn at_the_time_of(mut self, before: &Self) -> Self {
        if let (Some(used), Some(before)) = (&mut self.used, &before.used) {
            used.stamp.changed = before.stamp.changed;
            used.folder = before.folder;
        }
        self
    }
}

impl Used {
    fn of(layout: &YardLayout, stamp: Stamp) -> SandyardResult<Self> {
        let yard = anchor(&layout.yard_dir)?;
        let info = yard.metadata().map_err(error)?;
        let entries = yards::names(&yard)?.into_iter().map(|name| {
            // A link counts itself, and nobody follows it.
            let entry = match fs::symlink_metadata(pinned(&yard).join(&name)) {
                Ok(entry) => Some((entry.dev(), entry.ino())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(at(&layout.yard_dir.join(name))(error(e))),
            };
            Ok((name, entry))
        });
        let text = |name: &str| -> SandyardResult<Option<Vec<u8>>> {
            let read = || {
                let Some(file) = yards::optional(&yard, name)? else {
                    return Ok(None);
                };
                yards::regular(&file)?;
                let mut text = vec![];
                File::open(pinned(&file))
                    .and_then(|file| file.take(4096).read_to_end(&mut text))
                    .map_err(error)?;
                Ok(Some(text))
            };
            read().map_err(at(&layout.yard_dir.join(name)))
        };
        Ok(Self {
            stamp,
            folder: (info.ctime(), info.ctime_nsec()),
            entries: entries.collect::<SandyardResult<_>>()?,
            last_run: text(".lock")?,
            last_checkpoint: text(crate::checkpoint::LAST_NUMBER)?,
        })
    }
}

// ------------------------------------------------------------------ what a copy holds

/// The answer for one copy, by the name of its folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Seen {
    copy: String,
    look: SandyardResult<Look>,
    /// Used only inside the locked retention check, never in the reply to `delete`.
    #[serde(skip)]
    head: Option<String>,
    /// What the look has counted as the owner's.
    #[serde(default)]
    pub(crate) owned: witness::Owned,
}

/// Only for the offline service, which holds the lock over all copies. An error in one copy does
/// not hide the others.
pub(crate) fn look_locked(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<Vec<Seen>> {
    look_into_each(layout, lock, limits, binary, false)
}

/// With `also_lost` it also counts commits that nothing names any more, for [`retention`].
fn look_into_each(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    also_lost: bool,
) -> SandyardResult<Vec<Seen>> {
    let reviews = layout.review_repo_dir.parent();
    let reviews = reviews.ok_or_else(|| refuse("missing reviews folder"))?;
    ensure_private_dir(reviews)?;
    let scratch = reviews.join(format!(".handover-{}", layout.yard_id));
    // What an earlier handover has left stays, because a look removes nothing. It goes with the yard.
    let is_new = !scratch.try_exists().map_err(error)?;
    ensure_private_dir(&scratch)?;
    let all = look_with_scratch(layout, limits, binary, also_lost, &scratch)?;
    if is_new {
        cleanup_handover(layout, lock)?;
    }
    Ok(all)
}

/// The same with the profiles of the offline yards in `scratch`. Nothing in the yard or its review
/// storage is written for it.
fn look_with_scratch(
    layout: &YardLayout,
    limits: &YardLimits,
    binary: &KeptNono,
    also_lost: bool,
    scratch: &Path,
) -> SandyardResult<Vec<Seen>> {
    let mut names_left = MAX_PLACES;
    let mut all = vec![];
    for layout in yards::copies(layout)? {
        // `--dry-run` has written no note of an earlier landing, and `delete` can have failed to. So
        // this asks the owner's branch itself, and both count from the same commit.
        let note = yards::read_copy_metadata(&layout.copy_meta_file).ok();
        let older = note
            .as_ref()
            .is_some_and(|meta| meta.offers.len() > crate::handover::MAX_OFFERS);
        let gone = note.as_ref().and_then(land::landed_gone);
        // Undo clears the review, but retains the landing. Only exclude its history
        // if a branch or tag still holds it. The checkpoint can predate that tip,
        // so keep its own base and let Git skip an absent extra commit.
        let retained = note
            .as_ref()
            .and_then(|meta| meta.landed.as_ref())
            .filter(|landing| gone.is_none() && !land::is_nothing(landing));
        // Without a wait for the disk: that comes once, right before something goes.
        let landed = note
            .as_ref()
            .filter(|meta| land::is_landed(meta).unwrap_or(false))
            .and_then(|meta| meta.reviewed_commit.as_deref());
        let eye = Eye {
            layout: &layout,
            limits,
            binary,
            scratch,
            // As long as the whole service.
            time_limit: Duration::from_secs(limits.runtime_limit_secs),
            also: retained.map(|landing| landing.to.as_str()),
            landed,
        };
        let mut head = None;
        let search = if also_lost {
            Search::Retention
        } else {
            Search::Delete
        };
        let mut look = eye.inspect(&mut names_left, search);
        let mut owned = witness::Owned::default();
        if let Ok(seen) = &mut look {
            owned = std::mem::take(&mut seen.owned);
            seen.taken_back = gone;
            if also_lost && older {
                head = eye.head().ok();
            }
        }
        if let Ok(seen) = &mut look
            && let Err(e) = eye.separate_landing(seen, &mut names_left)
        {
            look = Err(e);
        }
        all.push(Seen {
            copy: file_name(&layout.copy_dir),
            look,
            head,
            owned,
        });
    }
    Ok(all)
}

pub(crate) fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

// ------------------------------------------------------------------ what the owner reads

struct Held {
    layout: YardLayout,
    gone: Option<bool>,
    meta: Option<CopyMetadata>,
    landing: Option<Refusal>,
}

impl Held {
    fn look<'a>(&self, seen: &'a [Seen]) -> Option<&'a SandyardResult<Look>> {
        self.seen(seen).map(|s| &s.look)
    }

    fn seen<'a>(&self, seen: &'a [Seen]) -> Option<&'a Seen> {
        let name = file_name(&self.layout.copy_dir);
        seen.iter().find(|s| s.copy == name)
    }

    /// The owner's folder, which can be gone by now.
    fn place(&self) -> String {
        let Some(meta) = &self.meta else {
            return "The copy of an unknown folder".into();
        };
        let place = &meta.place.worktree;
        let gone = if self.is_gone() {
            ", which is gone"
        } else {
            ""
        };
        format!("The copy of {}{gone}", quoted(place.as_os_str().as_bytes()))
    }

    fn is_gone(&self) -> bool {
        let place = self.meta.as_ref().map(|meta| &meta.place.worktree);
        self.gone
            .unwrap_or_else(|| place.is_some_and(|place| place.symlink_metadata().is_err()))
    }
}

struct View {
    held: Vec<Held>,
    seen: SandyardResult<Vec<Seen>>,
}

impl View {
    fn is_safe(look: Option<&SandyardResult<Look>>) -> bool {
        matches!(look, Some(Ok(look)) if !look.has_work() && look.unnamed == 0)
    }

    /// Without a clear answer for every copy there is one too.
    fn refusal(
        &self,
        yard: &YardId,
        dry_run: bool,
        in_a_yard: bool,
        anyway: Option<&str>,
    ) -> Option<Refusal> {
        if self.held.is_empty() {
            return None;
        }
        let empty = vec![];
        let seen = self.seen.as_ref().unwrap_or(&empty);
        let all = self.held.iter().map(|held| (held, held.look(seen)));
        let mut unsafe_ones: Vec<_> = all.filter(|(_, look)| !Self::is_safe(*look)).collect();
        if unsafe_ones.is_empty() {
            return None;
        }
        let known: Vec<_> = unsafe_ones
            .iter()
            .filter_map(|(_, look)| look.and_then(|look| look.as_ref().ok()))
            .collect();
        let gone = || known.iter().filter_map(|look| look.taken_back.as_ref());
        let is_sure = |gone: &land::Gone| gone.state != GoneState::Unknown;
        let has_other = |look: &&Look| {
            let other = Look {
                taken_back: None,
                ..(**look).clone()
            };
            !Self::is_safe(Some(&Ok(other)))
        };
        // Everything else that speaks against a deletion, also a copy without an answer.
        let has_more = known.len() < unsafe_ones.len() || known.iter().any(has_other);
        let work = "holds work to check before deletion";
        let (kind, code, why) = if known.iter().any(|look| look.commits + look.unnamed > 0) {
            let kind = RefusalKind::UnlandedCommits;
            (kind, kind.default_code(), work)
        } else if gone().any(is_sure) {
            let kind = RefusalKind::UnlandedCommits;
            let why = "holds landed commits that no branch and no tag of yours has any more";
            (kind, kind.default_code(), why)
        } else if known.iter().any(has_other) {
            let kind = RefusalKind::UncommittedWork;
            (kind, kind.default_code(), work)
        } else {
            let why = "can hold work that is nowhere else, and Sandyard cannot find out";
            (RefusalKind::UnlandedCommits, "work-unknown", why)
        };
        let first = match dry_run {
            false => "Nothing was deleted",
            true => "`sandyard delete` would refuse",
        };
        let message = format!(
            "{first}, because the yard {yard} {why}.\n{}\
             With the yard also go the agent's sign-in, its home and the rules of the yard.",
            self.describe()
        );
        let mut hint = String::new();
        if known.iter().any(|look| look.unnamed > 0) {
            hint += "To keep commits that no branch names, first ask the agent to put them on its \
                     branch. `git reflog` lists them. If nothing else is left and they are only older \
                     versions, for example after an `amend`, `--force` is the normal way.\n";
        }
        for way in gone().filter_map(land::Gone::way_back) {
            hint += &format!(
                "To get the landed commits back, run `{way}` in your project. After undo, they can \
                 still count from the saved base. If you have a newer version of them, `--force` is \
                 the normal way.\n"
            );
        }
        if known.iter().any(|look| look.worktrees.count() > 0) {
            hint += REMOVE_WORKTREES;
            hint += "\n";
        }
        if in_a_yard {
            hint += "This yard was made for the copy of another yard, where `sandyard run`, `diff` \
                     and `land` refuse. To keep something, copy its files out by hand.";
        } else if has_more {
            if known.iter().any(|look| look.commits > 0) {
                hint += "If you restored a checkpoint, these commits may already be on your branch. \
                         After a restore or if your branch moved, start the yard again in that \
                         worktree to bring in your branch, then check again.\n\
                         For work on other branches, under tags, in stashes or in other worktrees \
                         inside the yard, ask the agent to bring what you need onto its branch.\n";
            }
            hint += &format!(
                "Ask the agent to commit any files you want to keep. In the folder named for each \
                 copy, review its branch with `{}` before `{}`.",
                in_that_folder("sandyard diff"),
                in_that_folder("sandyard land")
            );
        }
        unsafe_ones.retain(|(held, _)| held.is_gone());
        let mut projects = unsafe_ones
            .iter()
            .filter_map(|(held, _)| held.meta.as_ref());
        let is_gone = |meta: &&CopyMetadata| meta.place.common_dir.symlink_metadata().is_err();
        if let Some(meta) = projects.find(is_gone) {
            hint += &format!(
                " The project {} is gone. If you have moved it, move it back first. A new clone in \
                 its place is another project.",
                quoted(meta.place.common_dir.as_os_str().as_bytes())
            );
        } else if let Some(meta) = unsafe_ones.iter().find_map(|(held, _)| held.meta.as_ref()) {
            hint += &land::way_back(&meta.place);
        }
        if !hint.ends_with('\n') && !hint.is_empty() {
            hint += "\n";
        }
        match anyway {
            Some(line) => hint += &format!("To delete all of this for good, run `{line}`."),
            None => hint += CHOOSE_AGAIN,
        }
        Some(Refusal::with_code(kind, code, message).with_hint(hint.trim_start()))
    }

    /// Which kinds of things go with the yard, and how many.
    fn describe(&self) -> String {
        let seen = match &self.seen {
            Ok(seen) => seen,
            Err(e) => {
                let copies = count(self.held.len() as u64, "copy", "copies");
                return format!("  What is in its {copies} is not known: {}\n", reason(e));
            }
        };
        let mut held: Vec<_> = self.held.iter().map(|h| (h, h.look(seen))).collect();
        held.sort_by_key(|(_, look)| Self::is_safe(*look));
        let mut text = String::new();
        for (held, look) in held.iter().take(MAX_COPIES) {
            let mut lines = match look {
                None => vec!["not known, because it is new".into()],
                Some(Err(e)) => vec![format!("not known: {}", reason(e))],
                Some(Ok(look)) => lines(look),
            };
            // Without its note, or with a broken one, the copy has told the same already.
            let told = lines.is_empty() || held.meta.is_none();
            let is_new = |e: &&Refusal| {
                !told && !matches!(look, Some(Err(seen)) if seen.message == e.message)
            };
            if let Some(e) = held.landing.as_ref().filter(is_new) {
                lines.push(match held.is_gone() {
                    true => {
                        "Sandyard cannot ask the owner's folder whether any of this has landed, \
                             because it is gone"
                            .into()
                    }
                    false => format!(
                        "maybe landed already, which Sandyard cannot find out: {}",
                        reason(e)
                    ),
                });
            }
            if !lines.is_empty() {
                text += &format!("  {}:\n    {}\n", held.place(), lines.join("\n    "));
            }
        }
        if held.len() > MAX_COPIES {
            let more = &held[MAX_COPIES..];
            let unsafe_ones = more.iter().filter(|(_, look)| !Self::is_safe(*look));
            text += &format!(
                "  and {} more, {} of them with such work\n",
                count(more.len() as u64, "copy", "copies"),
                unsafe_ones.count()
            );
        }
        text
    }
}

/// The message of another part, with its advice, on one line.
pub(crate) fn reason(e: &Refusal) -> String {
    let text = match &e.hint {
        Some(hint) => format!("{}. {hint}", e.message.trim_end_matches('.')),
        None => e.message.clone(),
    };
    escape_control_chars(&text.replace('\n', " "), false)
}

fn quoted(name: &[u8]) -> String {
    format!("\"{}\"", escape_untrusted(name, MAX_NAME))
}

/// A closed output must not turn a deletion into an error.
fn say(text: &str) {
    #[cfg(test)]
    SAID.with_borrow_mut(|said| said.push_str(text));
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

#[cfg(test)]
thread_local! {
    /// What this thread has said.
    pub(crate) static SAID: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Looks only for the name of the file, and never opens it.
fn sign_ins(layout: &YardLayout) -> Vec<SignIn> {
    let mut found = vec![];
    for &kind in PresetKind::value_variants() {
        let there = get_preset(kind).map(|preset| has_sign_in_file(&preset, &layout.yard_home));
        match there {
            // OMP has the same database with and without a sign-in.
            Ok(Ok(true)) if kind == PresetKind::Omp => found.push(SignIn {
                preset: kind,
                state: "maybe",
            }),
            Ok(Ok(true)) => found.push(SignIn {
                preset: kind,
                state: "there",
            }),
            // For example a link in its place.
            Ok(Err(_)) => found.push(SignIn {
                preset: kind,
                state: "maybe",
            }),
            _ => (),
        }
    }
    found
}

fn describe_sign_ins(items: &[SignIn]) -> String {
    let found: Vec<_> = items
        .iter()
        .map(|s| {
            if s.state == "there" {
                format!("the sign-in of {}", s.preset)
            } else {
                format!("maybe a sign-in of {}", s.preset)
            }
        })
        .collect();
    match found.is_empty() {
        true => "no sign-in".into(),
        false => found.join(", "),
    }
}

/// What goes with the yard besides its copies, in lines like those of a copy.
fn old_copies(saved: &Option<Saved>) -> String {
    let kept = saved.iter().flat_map(|saved| &saved.no_work);
    let lines = kept.map(|kept| {
        let branch = quoted(kept.branch.as_bytes());
        let holds = kept.holds.text();
        format!("  An old copy that was kept for the branch {branch}:\n    {holds}\n")
    });
    lines.collect()
}

/// Counts checkpoints in `yard_dir/checkpoints` without letting a broken folder block `--force`. An old
/// copy without commits or other work stops nothing, as such files in the present copy do not.
fn checkpoints(
    layout: &YardLayout,
    force: bool,
    dry_run: bool,
    saved: SandyardResult<Option<Saved>>,
    lost: &str,
    anyway: Option<&str>,
) -> SandyardResult<String> {
    let yard = &layout.yard_id;
    let (code, why, advice) = match saved {
        Ok(None) => return Ok(String::new()),
        Ok(Some(saved)) => {
            let n = |n| count(n, "checkpoint", "checkpoints");
            let Some((worktree, id, old_copy)) = saved.newest.filter(|_| !force) else {
                return Ok(format!(", {}", n(saved.all)));
            };
            let (what, first) = match &old_copy {
                None => (
                    String::new(),
                    "To restore the newest checkpoint, go to the project folder whose copy was \
                     saved"
                        .to_owned(),
                ),
                Some(kept) => {
                    let branch = quoted(kept.branch.as_bytes());
                    (
                        format!(" The newest is {}.", kept.named()),
                        format!(
                            "To restore it, change to the branch {branch} in the project folder \
                             whose copy was kept"
                        ),
                    )
                }
            };
            (
                "uncommitted-work",
                format!(
                    "The yard {yard} holds {} that may contain the only copy of your work.{what}{lost}",
                    n(saved.may_be_work)
                ),
                format!(
                    "{first} (recorded as {worktree:?}). {}",
                    match old_copy {
                        // Plain `undo` can take a newer old copy that holds no work.
                        None => format!(
                            "Running `sandyard undo --checkpoint {id} {}` there replaces this \
                             worktree's copy with it. The checkpoint stays saved.",
                            yard_option(yard)
                        ),
                        Some(kept) => format!(
                            "Running `{} {}` there replaces this worktree's copy with it.",
                            kept.undo_words(),
                            yard_option(yard)
                        ),
                    }
                ),
            )
        }
        Err(_) if force => return Ok(", maybe checkpoints".into()),
        Err(e) => {
            let store = layout.yard_dir.join(crate::checkpoint::CHECKPOINTS_DIR);
            (
                "work-unknown",
                format!(
                    "Sandyard cannot count the checkpoints in {store:?}. {}",
                    reason(&e)
                ),
                "Keep a separate copy of any work you need before deleting the yard.".to_owned(),
            )
        }
    };
    let message = if dry_run {
        format!("`sandyard delete` would refuse. {why}")
    } else {
        format!("Nothing was deleted. {why}")
    };
    let hint = match anyway {
        Some(line) => {
            format!("{advice} Only `{line}` deletes the entire yard with its checkpoints.")
        }
        None => format!("{advice} {CHOOSE_AGAIN}"),
    };
    Err(Refusal::with_code(RefusalKind::UncommittedWork, code, message).with_hint(hint))
}

// ------------------------------------------------------------------ the deletion

/// The name that [`yards::cleanup_abandoned_temp_dirs`] looks for. No other yard can have it, because
/// a new yard takes a name only if this one is free too.
fn aside(yard: &YardId) -> PathBuf {
    format!(".tmp-{yard}").into()
}

/// No command of Sandyard leads to this folder any more.
fn review_left(review: &Path, yard: &YardId, e: &Refusal) -> Refusal {
    let message = format!(
        "The yard {yard} and its sign-in are gone, but not all: {}",
        e.message
    );
    let path = crate::escape::shell_name(review.as_os_str().as_bytes());
    Refusal::with_code(RefusalKind::UnsafeFolder, "not-all-deleted", message).with_hint(format!(
        "It holds the commits that `sandyard diff` has shown. Look inside {path} before deciding \
         whether to remove it."
    ))
}

/// The yard that was named, if only the rest of an earlier command is there of it.
fn named_rest<'a>(paths: &SandyardPaths, yard: Option<&'a YardId>) -> Option<&'a YardId> {
    yard.filter(|yard| {
        let there = |path: PathBuf| path.symlink_metadata().is_ok();
        there(paths.yards_dir.join(aside(yard))) && !there(paths.yard_dir(yard))
    })
}

fn rest_in_use(root: &File, yard: &YardId) -> Refusal {
    yards::not_ready_yet(root, yard).unwrap_or_else(|| {
        Refusal::new(
            RefusalKind::YardBusy,
            format!("The yard {yard} is just being made or deleted by another command."),
        )
        .with_hint("Wait until that command has ended.")
    })
}

/// `--dry-run` has found something that `delete` could not delete.
fn would_stay(yard: &YardId, e: &Refusal, line: Option<String>, facts: &Preview) -> Refusal {
    Refusal::with_code(
        RefusalKind::UnsafeFolder,
        "not-all-deleted",
        format!(
            "`sandyard delete` could not delete all of the yard {yard}: {}\n{}",
            e.message,
            facts.not_deleted()
        ),
    )
    .with_hint(match line {
        Some(line) => {
            format!("Look at that first. `{line}` deletes the rest and names the next step.")
        }
        None => CHOOSE_AGAIN.to_owned(),
    })
}

/// A first copy in which the command may have run is no rest. It gets its name, also with `--dry-run`,
/// because only then can anyone look into it. Returns whether this was one.
fn name_first(paths: &SandyardPaths, yard: &YardId) -> SandyardResult<bool> {
    let paths = yards::resolved(paths)?;
    let root = anchor(&paths.yards_dir)?;
    yards::name_entered(&paths, &root, yard).map_err(|e| match e.kind {
        RefusalKind::YardBusy => rest_in_use(&root, yard),
        _ => e,
    })
}

/// What `--dry-run` says of such a rest.
fn tell_of_rest(paths: &SandyardPaths, yard: &YardId, facts: &mut Preview) -> SandyardResult<()> {
    let paths = yards::resolved(paths)?;
    let root = anchor(&paths.yards_dir)?;
    if yards::in_use(&root, &format!(".tmp-{yard}"))? {
        return Err(rest_in_use(&root, yard));
    }
    let line = child(&root, &aside(yard))
        .ok()
        .and_then(|dir| yards::rest_deletion(&dir, yard, None));
    let look = || {
        let rest = paths.yards_dir.join(aside(yard));
        format!("Look inside {rest:?} before deciding whether to remove it.")
    };
    yards::check_rest(&paths, &root, yard).map_err(|e| match &line {
        Some(_) => would_stay(yard, &e, line.clone(), facts),
        None => would_stay(yard, &e, None, facts).with_hint(look()),
    })?;
    let next = line.map_or_else(look, |line| format!("`{line}` deletes it."));
    facts.text.push_str(&format!(
        "Only a rest of the yard {yard} is there, from a command that did not finish. \
         {next}\n{}\n",
        facts.not_deleted()
    ));
    Ok(())
}

/// A copied command only finishes the matching removal. In particular it never names or
/// collects a first copy in which a command may already have run.
fn matching_rest(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    id: &str,
    dry_run: bool,
    facts: &mut Preview,
) -> SandyardResult<()> {
    let root = anchor(&paths.yards_dir)?;
    let check = |dir: &File| {
        yards::check_instance(dir, project, yard, id)?;
        if yards::optional(dir, yards::ENTERED)?.is_some()
            || yards::optional(&root, yard.as_str())?.is_some()
        {
            return Err(yards::changed_instance(yard));
        }
        Ok(())
    };
    let path = paths.yards_dir.join(aside(yard));
    let found = yards::collect_checked(&root, &path, check, |root, _| {
        if dry_run {
            facts.yard = Some(yard.to_string());
            let line = deletion("sandyard delete", &project.worktree_root, yard, id);
            yards::check_rest(paths, root, yard)
                .map_err(|e| would_stay(yard, &e, Some(line), facts))?;
            facts.text.push_str(&format!(
                "Only a rest of the yard {yard} is there. {}\n",
                facts.not_deleted()
            ));
            Ok(())
        } else {
            yards::remove_rest(paths, root, yard).map_err(|e| not_all(paths, root, yard, &e))
        }
    })?;
    if !found {
        return Err(yards::changed_instance(yard));
    }
    if !dry_run {
        say(&format!("Deleted the rest of the yard {yard}.\n"));
    }
    Ok(())
}

/// Returns whether the owner asked for such a rest, and it is gone now. Otherwise this only puts away
/// what earlier commands have left, as every command does that works on a yard.
fn remove_rests(paths: &SandyardPaths, yard: Option<&YardId>) -> SandyardResult<bool> {
    let Some(yard) = named_rest(paths, yard) else {
        run::clean_up(paths);
        return Ok(false);
    };
    let paths = yards::resolved(paths)?;
    let root = anchor(&paths.yards_dir)?;
    let is_deleted = yards::collect_rest(&paths, &root, yard).map_err(|e| match e.kind {
        RefusalKind::YardBusy => rest_in_use(&root, yard),
        _ => not_all(&paths, &root, yard, &e),
    })?;
    // Otherwise another command was faster, and whatever is there now is no rest.
    if is_deleted {
        say(&format!("Deleted the rest of the yard {yard}.\n"));
    }
    run::clean_up(&paths);
    Ok(is_deleted)
}

/// The yard has no name any more. Either a part of it is still there, or only its review.
fn not_all(paths: &SandyardPaths, root: &File, yard: &YardId, e: &Refusal) -> Refusal {
    match child(root, &aside(yard)) {
        Ok(_) => left_over(&paths.yards_dir, yard, e),
        Err(_) => review_left(&paths.review_repo_dir(yard), yard, e),
    }
}

/// Every removal of a finished yard. The owner's disk has what has landed before anything goes. With
/// `force` an error there is only told, because the owner has asked for the end of all of it.
///
/// `last` sees the yard, with its lock, just before it loses its name. With an error from it nothing
/// is deleted. Before that the branches and tags of the owner must still hold what `held` names, see
/// [`witness`].
fn remove(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    force: bool,
    mut held: Option<&mut witness::Held>,
    mut last: impl FnMut(&File, &YardLock) -> SandyardResult<()>,
) -> SandyardResult<()> {
    // Before the lock on all yards, because this can take some seconds beside a program that writes a
    // lot.
    if let Err(mut e) = land::before_copies_go(
        &yards::copies(layout)?,
        crate::safe_git::record_place(project).ok().as_ref(),
        &mut || land::slow(land::NOTHING_DELETED),
    ) {
        if !force {
            e.message += " Nothing was deleted.";
            return Err(e);
        }
        // Nobody may hear it any more, and `eprintln!` would panic.
        let anyway = "It is deleted all the same, because of --force.";
        let _ = writeln!(io::stderr(), "{} {anyway}", e.message);
    }
    let yards_dir = layout.yard_dir.parent();
    let yards_dir = yards_dir.ok_or_else(|| refuse("missing yards folder"))?;
    let root = anchor(yards_dir)?;
    let aside = aside(&layout.yard_id);
    let resolved = yards::resolved(paths)?;
    let mut tries = 0;
    let guard = loop {
        tries += 1;
        // Outside the lock of all yards, because the search can take long in a large project.
        let found = match held.as_deref_mut() {
            Some(held) if !held.claims.is_empty() => Some(held.find()?),
            _ => None,
        };
        let mut answer = witness::Answer::Same;
        // This holds the lock on the yards folder, as `allow`, a start and the cleanup do.
        let taken = yards::edit_yard_to_delete(paths, project, Some(&layout.yard_id), |dir, _| {
            if found.as_ref().is_some_and(|found| found.moved) {
                answer = witness::Answer::Moved;
                return Err(refuse("A branch or tag has moved. Nothing was deleted."));
            }
            let mine = Stamp::of(&lock)?.file;
            if inode(&child(dir, Path::new(".lock")).map_err(error)?)? != mine {
                return Err(refuse("The yard was replaced. Nothing was deleted."));
            }
            // The cleanup of another command asks for this lock, also when the lock file is gone.
            let guard = File::open(pinned(dir)).map_err(error)?;
            guard.try_lock().map_err(|_| yards::busy())?;
            if child(&root, &aside).is_ok() {
                return Err(refuse("The temporary name is taken. Nothing was deleted."));
            }
            last(dir, &lock)?;
            if let Some(found) = &found {
                answer = found.compare();
                if !matches!(answer, witness::Answer::Same) {
                    return Err(refuse("The comparison refused. Nothing was deleted."));
                }
            }
            // Under its other name, this mark would bring a half deleted yard back.
            yards::unmark_entered(dir)?;
            // Only the rest of an earlier command. All else is whole until the yard has its other name.
            cleanup_handover(layout, &lock)?;
            let at = |name: &Path| pinned(&root).join(name);
            let (named, away) = (at(Path::new(layout.yard_id.as_str())), at(&aside));
            fs::rename(&named, &away).map_err(error)?;
            // What `push on --yard` gave to this yard must not wait for the next one with its name.
            // Only now, so that no refusal before can leave the yard without it. Nobody can use the
            // name meanwhile: a new yard needs this lock, and `push on --yard` finds the yard gone.
            // If it fails, the yard keeps its name and its settings.
            if let Err(e) = crate::push::apps::forget_yard(paths, project, &layout.yard_id) {
                // The yard has its name again, and with it everything that it had. Else the rest goes
                // as after a sudden end: a new yard with this name takes it out of the settings first.
                fs::rename(&away, &named).map_err(error)?;
                return Err(name_stays(&layout.yard_id, &e));
            }
            Ok(guard)
        });
        match (taken, answer) {
            (Ok(guard), _) => break guard,
            (Err(_), witness::Answer::Moved) if tries < witness::TRIES => continue,
            (Err(_), witness::Answer::Moved) => {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    format!(
                        "Your branches or tags moved each time Sandyard made sure that they still \
                         hold what the yard {} has counted as yours. Nothing was deleted.",
                        layout.yard_id
                    ),
                )
                .with_hint("Try again when nothing changes them."));
            }
            (Err(_), witness::Answer::Late(folder)) => {
                let folder = quoted(folder.as_os_str().as_bytes());
                return Err(Refusal::new(
                    RefusalKind::GitFailed,
                    format!(
                        "Git in your project {folder} did not answer within {} seconds, while \
                         Sandyard made sure that your branches and tags still hold what the yard {} \
                         has counted as yours. No other yard could start meanwhile, so Sandyard did \
                         not wait longer. Nothing was deleted.",
                        witness::COMPARE_TIME.as_secs_f32(),
                        layout.yard_id
                    ),
                )
                .with_hint("Try again when the computer and its disk are less busy."));
            }
            (Err(_), witness::Answer::Refused(mut e)) => {
                if !e.message.ends_with("Nothing was deleted.") {
                    e.message = format!("{} Nothing was deleted.", e.message.trim_end());
                }
                return Err(e);
            }
            (Err(e), witness::Answer::Same) => return Err(e),
        }
    };
    let removed = yards::remove_rest(&resolved, &root, &layout.yard_id);
    drop((guard, lock));
    removed.map_err(|e| not_all(&resolved, &root, &layout.yard_id, &e))
}

/// The settings of pushing may still hold the name of the yard. So the yard keeps it, and no other
/// yard can get it.
fn name_stays(yard: &YardId, e: &Refusal) -> Refusal {
    let message = format!(
        "Sandyard could not take the yard {yard} out of the settings of pushing: {} Nothing was \
         deleted.",
        sentence(&e.message)
    );
    Refusal::new(e.kind, message).with_hint(format!(
        "A later yard with this name must not get what `sandyard push on {}` gave to \
         this one. Run `{}`. {CHOOSE_AGAIN}",
        yard_option(yard),
        here_for("sandyard push off", yard)
    ))
}

/// With a full stop at its end.
fn sentence(text: &str) -> String {
    match text.ends_with('.') {
        true => text.to_owned(),
        false => format!("{text}."),
    }
}

/// Everything else is deleted already. So the first entry of each folder leads to something that
/// cannot be deleted.
fn left_over(yards_dir: &Path, yard: &YardId, e: &Refusal) -> Refusal {
    let rest = yards_dir.join(aside(yard));
    let mut path = rest.clone();
    let mut dir = anchor(yards_dir).and_then(|dir| child(&dir, &aside(yard)).map_err(error));
    for _ in 0..1000 {
        let Ok(now) = &dir else { break };
        let entry = fs::read_dir(pinned(now)).and_then(|mut all| all.next().transpose());
        let Ok(Some(entry)) = entry else { break };
        path.push(entry.file_name());
        dir = child(now, Path::new(&entry.file_name())).map_err(error);
    }
    Refusal::with_code(
        RefusalKind::UnsafeFolder,
        "not-all-deleted",
        format!(
            "The yard {yard} is gone, but a part of it could not be deleted: {}\nStill there: {}\n\
             Everything that the agent has put there is still in it. That can also be a copy of its \
             sign-in.",
            e.message,
            quoted(path.as_os_str().as_bytes())
        ),
    )
    .with_hint(format!(
        "Look inside {rest:?} before deciding whether to remove it. {CHOOSE_AGAIN}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn dash_commands_when_the_push_setting_stays() {
        let yard = YardId::new("-demo").unwrap();
        let cause = Refusal::new(RefusalKind::InternalError, "planted");
        let hint = name_stays(&yard, &cause).hint.unwrap();
        crate::printed::check_dash_commands(&hint, 2);
    }

    /// Without a yard. A whole one is compared with the schema in `tests/delete.rs`.
    #[test]
    fn the_preview_has_exactly_the_fields_of_its_example() {
        let preview = Preview {
            text: "not in the data".into(),
            would_delete: true,
            yard: Some("yard-1".into()),
            project: Some("/example".into()),
            copies: vec![CopyPreview {
                folder: Some("/example".into()),
                gone: Some(false),
                safe: true,
                look: WorkPreview::of(Look::default()),
                reason: None,
            }],
            checkpoints: Some(0),
            sign_ins: vec![SignIn {
                preset: PresetKind::Claude,
                state: "there",
            }],
            named_first: false,
            finished: false,
            json: false,
        };
        let line = crate::json::to_line(&serde_json::json!({"data":preview,"error":null}));
        assert_eq!(
            line.unwrap(),
            include_str!("../docs/schema/preview.golden.json")
        );
    }

    fn view(copies: usize, look: impl Fn(usize) -> SandyardResult<Look>) -> View {
        let yard = YardId::new("yard-1").unwrap();
        let held = |n: usize| {
            let name = format!("copy-{n:03}");
            let place = crate::types::RecordedPlace {
                worktree: format!("/nowhere\x1b/{n}").into(),
                git_dir: "/x".into(),
                common_dir: "/x".into(),
            };
            Held {
                layout: YardLayout {
                    yard_id: yard.clone(),
                    yard_dir: "/x".into(),
                    staging_dir: None,
                    yard_home: "/x".into(),
                    yard_rules_file: "/x".into(),
                    copy_dir: name.into(),
                    copy_meta_file: "/x".into(),
                    review_repo_dir: "/x".into(),
                    is_first_start: false,
                },
                meta: Some(CopyMetadata {
                    offers: Vec::new(),
                    review: None,
                    branch: "main".into(),
                    base_commit: "1".repeat(40),
                    place,
                    reviewed_commit: None,
                    reviewed_base: None,
                    reviewed_branch: None,
                    places_left_behind: 0,
                    landing_started: None,
                    landing_unsure: None,
                    landed: None,
                    given: vec![],
                    taken_over: vec![],
                    told: vec![],
                    finished_review: None,
                    uncommitted_excluded: vec![],
                    secret_warnings: vec![],
                    has_submodules: false,
                    has_git_lfs: false,
                    neutral_author: false,
                    last_run: None,
                    last_landing: None,
                }),
                gone: Default::default(),
                landing: (n == 0).then(|| refuse("the folder\x1b is gone")),
            }
        };
        let seen = |n: usize| Seen {
            copy: format!("copy-{n:03}"),
            look: look(n),
            head: None,
            owned: Default::default(),
        };
        View {
            held: (0..copies).map(held).collect(),
            seen: Ok((0..copies).map(seen).collect()),
        }
    }

    fn with(commits: u64, ignored: u64) -> Look {
        Look {
            commits,
            ignored,
            ..Default::default()
        }
    }

    /// A broken note stops both the look and the question whether something has landed.
    #[test]
    fn the_same_reason_is_told_once() {
        let told = |why: &str| {
            let mut view = view(1, |_| Err(refuse(why)));
            view.held[0].gone = Some(false);
            view.describe()
        };
        let text = "  The copy of \"/nowhere\\x1b/0\":\n    not known: the folder\\x1b is gone\n";
        assert_eq!(told("the folder\x1b is gone"), text);
        let landing =
            "maybe landed already, which Sandyard cannot find out: the folder\\x1b is gone";
        let text = format!("  The copy of \"/nowhere\\x1b/0\":\n    not known: x\n    {landing}\n");
        assert_eq!(told("x"), text);
    }

    #[test]
    fn every_copy_needs_a_clear_answer() {
        let yard = YardId::new("yard-1").unwrap();
        let code = |view: View| {
            view.refusal(&yard, false, false, None)
                .map(|refusal| refusal.code)
        };
        assert_eq!(code(view(0, |_| Ok(with(0, 0)))), None);
        assert_eq!(code(view(3, |_| Ok(with(0, 7)))), None);
        let one = |n| Ok(with(u64::from(n == 2), 0));
        assert_eq!(code(view(3, one)).unwrap(), "unlanded-commits");
        let one = |n| {
            if n == 2 {
                Err(refuse("x"))
            } else {
                Ok(with(0, 0))
            }
        };
        assert_eq!(code(view(3, one)).unwrap(), "work-unknown");
        // No answer for one of them, and no answer at all.
        let mut short = view(3, |_| Ok(with(0, 0)));
        short.seen.as_mut().unwrap().pop();
        assert_eq!(code(short).unwrap(), "work-unknown");
        let mut none = view(3, |_| Ok(with(0, 0)));
        none.seen = Err(refuse("x"));
        assert_eq!(code(none).unwrap(), "work-unknown");
    }

    /// Each part of the moment counts alone. A clock that stands still hides nothing, and neither does a
    /// disk that gives the numbers of the files again.
    #[test]
    fn each_part_of_the_moment_counts() {
        let folder = tempfile::tempdir().unwrap();
        let (_, _, layout, lock) = real_yard(folder.path());
        let now = |force| Moment::of(&layout, &lock, force).unwrap();
        let (before, forced) = (now(false), now(true));
        assert_eq!(now(false), before);
        let changes: [fn(&mut Used); 5] = [
            |used| used.stamp.changed.1 += 1,
            |used| used.folder.0 -= 1,
            |used| used.entries[0].1 = None,
            |used| used.last_run = None,
            |used| used.last_checkpoint = Some(vec![]),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut other = before.clone();
            change(other.used.as_mut().unwrap());
            assert_ne!(other, before, "{n}");
        }
        // A run that has not come to its end, without the clock. And with `--force` it does not matter.
        fs::write(layout.yard_dir.join(".lock"), "run-2").unwrap();
        assert_ne!(now(false).at_the_time_of(&before), before);
        assert_eq!(now(true), forced);
        // A link that somebody has put there stops nothing, wherever it leads. Another one is noticed.
        let link = layout.yard_dir.join("link");
        std::os::unix::fs::symlink("/nowhere", &link).unwrap();
        let with_link = now(false);
        assert_eq!(now(false), with_link);
        fs::rename(&link, layout.yard_dir.join("other")).unwrap();
        assert_ne!(now(false).at_the_time_of(&with_link), with_link);
        // Something that cannot be read stops only who has not given up everything, and it has a name.
        let number = layout.yard_dir.join(crate::checkpoint::LAST_NUMBER);
        let is_named = || {
            let refusal = Moment::of(&layout, &lock, false).unwrap_err();
            let hint = refusal.hint.unwrap();
            assert!(hint.contains(crate::checkpoint::LAST_NUMBER), "{hint}");
            assert_eq!(now(true), forced);
        };
        std::os::unix::fs::symlink("/nowhere", &number).unwrap();
        is_named();
        fs::remove_file(&number).unwrap();
        fs::create_dir(&number).unwrap();
        is_named();
    }

    /// A finished yard with a review, and its lock. No project is there any more.
    fn real_yard(folder: &Path) -> (SandyardPaths, ProjectIdentity, YardLayout, YardLock) {
        let paths = SandyardPaths::with_base(folder);
        let project = ProjectIdentity {
            project_id: "project".into(),
            grant_id: String::new(),
            project_name: "test".into(),
            git_common_dir: folder.join("gone/.git"),
            worktree_root: folder.join("gone"),
            worktree_id: "tree".into(),
            invoked_in_subdir: None,
        };
        // The lock is not taken again, because a program that another test starts just now can
        // still hold it for a moment.
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        ensure_private_dir(&layout.review_repo_dir).unwrap();
        fs::write(layout.review_repo_dir.join("object"), "x").unwrap();
        (paths, project, layout, lock)
    }

    #[test]
    fn deletion_preview_checks_the_project_push_record_without_changing_it() {
        use crate::update::tests::{git, make};
        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(folder.path());
        let root = folder.path().join("project");
        fs::create_dir(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        make(&root, "file", "first");
        let project = yards::identify_project(&root).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        yards::tests::release(lock);
        let yard = &layout.yard_id;
        let inspect = || preview(&paths, Some(&root), Some(yard), None);
        let (clear, result) = inspect();
        result.unwrap();
        assert!(clear.would_delete);
        let settings = paths.yards_dir.with_file_name("push").join("projects");
        ensure_private_dir(&settings).unwrap();
        let file = settings.join(format!("{}.json", project.project_id));
        fs::write(&file, b"{").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let (facts, result) = inspect();
        assert!(!facts.would_delete);
        let refusal = result.unwrap_err();
        assert!(
            refusal.message.contains("settings of pushing") && refusal.message.contains("EOF"),
            "{refusal}"
        );
        let actual = execute(
            &paths,
            Some(&root),
            Some(yard),
            None,
            false,
            false,
            &mut Preview::default(),
        )
        .unwrap_err();
        assert_eq!(refusal.message, actual.message);
        assert_eq!(fs::read(file).unwrap(), b"{");
        assert!(layout.yard_dir.is_dir());
    }

    /// Sixteen places, each with a landing on its branch, and a Git that is slow under the lock of all
    /// yards. Sixteen repositories end at the one time for all of them and say which folder was slow;
    /// sixteen worktrees of one repository are one question and go. Another yard starts meanwhile.
    #[test]
    fn sixteen_places_share_one_time_and_another_yard_starts_meanwhile() {
        use crate::delete::witness::{AFTER_FINDING, COMPARED, Claim, Held};
        use crate::update::tests::git as run;
        use std::os::unix::fs::PermissionsExt;
        for one_repository in [true, false] {
            let folder = tempfile::tempdir().unwrap();
            let root = folder.path().canonicalize().unwrap();
            let (paths, project, layout, lock) = real_yard(&root);
            let slow = root.join("slow");
            let git = root.join("slow-git");
            let script = format!(
                "#!/bin/sh\n[ -e '{}' ] && sleep 0.3\n\
                 exec /usr/bin/git \"$@\"\n",
                slow.display()
            );
            fs::write(&git, script).unwrap();
            fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
            let mut claims = vec![];
            let first = root.join("p0");
            for n in 0..16 {
                let top = root.join(format!("p{n}"));
                if n == 0 || !one_repository {
                    fs::create_dir(&top).unwrap();
                    run(&top, &["init", "-q", "-b", "main"]);
                    run(&top, &["commit", "-q", "--allow-empty", "-m", "landed"]);
                } else {
                    let branch = format!("b{n}");
                    let top = top.to_str().unwrap();
                    run(&first, &["worktree", "add", "-q", "-b", &branch, top]);
                }
                let identity = yards::identify_project(&top).unwrap();
                claims.push(Claim {
                    place: crate::safe_git::record_place(&identity).unwrap(),
                    branch: run(&top, &["branch", "--show-current"]),
                    commit: run(&top, &["rev-parse", "HEAD"]),
                    landed: true,
                    offered: false,
                    named: false,
                });
            }
            let other = yards::identify_project(&first).unwrap();
            let (to, mark) = (paths.clone(), slow.clone());
            // Without the signal of a search it gives up, so the test ends with what has gone wrong.
            let start = std::thread::spawn(move || {
                let by = Instant::now() + Duration::from_secs(20);
                while !mark.exists() {
                    if Instant::now() >= by {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(100));
                let began = Instant::now();
                let (stage, lock) = yards::acquire_yard(&to, &other, None, None).unwrap();
                yards::finalize_staging_yard(&stage).unwrap();
                yards::tests::release(lock);
                Some(began.elapsed())
            });
            let make_slow = slow.clone();
            AFTER_FINDING.set(Some(Box::new(move || fs::write(&make_slow, "").unwrap())));
            crate::safe_git::STAND_IN.set(Some(git));
            let mut held = Held::new(claims, Instant::now() + Duration::from_secs(60), false);
            let began = Instant::now();
            let removed = remove(
                &paths,
                &project,
                &layout,
                lock,
                false,
                Some(&mut held),
                |_, _| Ok(()),
            );
            let took = began.elapsed();
            crate::safe_git::STAND_IN.set(None);
            AFTER_FINDING.set(None);
            let waited = start.join().unwrap();
            let waited = waited.unwrap_or_else(|| panic!("no search: {removed:?}"));
            assert!(waited < Duration::from_secs(2), "{waited:?}");
            match one_repository {
                true => {
                    removed.unwrap();
                    assert_eq!(COMPARED.get(), (16, 1));
                }
                false => {
                    let e = removed.unwrap_err();
                    assert_eq!(e.kind, RefusalKind::GitFailed, "{e:?}");
                    assert!(e.message.starts_with("Git in your project \""), "{e:?}");
                    assert!(
                        e.message.contains("did not answer within 1.5 seconds"),
                        "{e:?}"
                    );
                    assert!(e.message.ends_with("Nothing was deleted."), "{e:?}");
                    assert_eq!(COMPARED.get(), (16, 16));
                    assert!(took < Duration::from_secs(4), "{took:?}");
                    assert!(layout.yard_dir.join("identity").exists());
                }
            }
        }
    }

    /// An old copy holds a commit that you delivered, and no branch has it any more, but your project
    /// does. The preview names it with the command that keeps it, before the deletion, as the
    /// deletion does.
    #[test]
    fn the_preview_names_a_delivery_of_an_old_copy_with_its_command() {
        use crate::update::tests::{Case, Change, What, git};
        let case = Case::new();
        let owner = case.spec.project.worktree_root.clone();
        let tree = git(&owner, &["rev-parse", "HEAD^{tree}"]);
        let side = git(
            &owner,
            &["commit-tree", &tree, "-p", "HEAD", "-m", "delivered"],
        );
        git(&owner, &["branch", "topic", &side]);
        git(
            case.copy(),
            &["fetch", "-q", owner.to_str().unwrap(), &side],
        );
        let file = &case.spec.layout.copy_meta_file;
        let mut note = yards::read_copy_metadata(file).unwrap();
        note.offers.push(side.clone());
        yards::write_copy_metadata(file, &note).unwrap();
        case.leave(What::Ignored);
        case.change(Change::Branch("other"));
        case.start();
        git(&owner, &["branch", "-D", "topic"]);
        File::from(case.lock.as_fd().try_clone_to_owned().unwrap())
            .unlock()
            .unwrap();
        let (paths, layout) = (&case.spec.paths, &case.spec.layout);
        let said = |dry_run| {
            LOOK.set(Some(Box::new(|paths, yard, at| {
                let project = yards::identify_project_of(paths, at, Some(yard))?;
                let (layout, lock) = yards::tests::once_free(|| {
                    yards::lock_existing_yard(paths, &project, None, Some(yard))
                });
                let limits = YardLimits::default();
                let seen = look_locked(&layout, &lock, &limits, &crate::work::tests::no_walls());
                yards::tests::release(lock);
                seen
            })));
            SAID.take();
            let mut facts = Preview::default();
            let yard = Some(&layout.yard_id);
            execute(paths, Some(&owner), yard, None, false, dry_run, &mut facts).unwrap();
            assert!(LOOK.take().is_none());
            facts.text + &SAID.take()
        };
        let keep = format!("`git branch delivered-{} {side}`", &side[..12]);
        let preview = said(true);
        assert_eq!(preview.matches(&keep).count(), 1, "{preview}");
        assert!(layout.yard_dir.exists());
        let deleted = said(false);
        assert_eq!(deleted.matches(&keep).count(), 1, "{deleted}");
        assert!(!layout.yard_dir.exists());
    }

    /// The reader's case: the last copy of a delivery is in an old copy, and the `.git` of the
    /// project is moved away. Then nobody can check the delivery. The preview and the deletion both
    /// refuse with the same guidance, and neither says that something is listed.
    #[test]
    fn a_delivery_that_cannot_be_checked_gets_the_same_guidance_twice() {
        use crate::update::tests::{Case, Change, What, git};
        let case = Case::new();
        let owner = case.spec.project.worktree_root.clone();
        let tree = git(&owner, &["rev-parse", "HEAD^{tree}"]);
        let side = git(
            &owner,
            &["commit-tree", &tree, "-p", "HEAD", "-m", "delivered"],
        );
        git(&owner, &["branch", "topic", &side]);
        git(
            case.copy(),
            &["fetch", "-q", owner.to_str().unwrap(), &side],
        );
        let file = &case.spec.layout.copy_meta_file;
        let mut note = yards::read_copy_metadata(file).unwrap();
        note.offers.push(side.clone());
        yards::write_copy_metadata(file, &note).unwrap();
        case.leave(What::Ignored);
        case.change(Change::Branch("other"));
        case.start();
        git(&owner, &["branch", "-D", "topic"]);
        fs::rename(owner.join(".git"), owner.with_file_name("away")).unwrap();
        // The test folders lie inside the repository of Sandyard. A `.git` beside the project that
        // leads nowhere stops Git there, as the end of the disk does elsewhere.
        fs::write(owner.with_file_name(".git"), "gitdir: /nonexistent\n").unwrap();
        File::from(case.lock.as_fd().try_clone_to_owned().unwrap())
            .unlock()
            .unwrap();
        let (paths, layout) = (&case.spec.paths, &case.spec.layout);
        let refused = |dry_run| {
            LOOK.set(Some(Box::new(|paths, yard, at| {
                let project = yards::identify_project_of(paths, at, Some(yard))?;
                let (layout, lock) = yards::tests::once_free(|| {
                    yards::lock_existing_yard(paths, &project, None, Some(yard))
                });
                let limits = YardLimits::default();
                let seen = look_locked(&layout, &lock, &limits, &crate::work::tests::no_walls());
                yards::tests::release(lock);
                seen
            })));
            let mut facts = Preview::default();
            let yard = Some(&layout.yard_id);
            let e = execute(paths, Some(&owner), yard, None, false, dry_run, &mut facts);
            LOOK.take();
            e.unwrap_err()
        };
        let preview = refused(true);
        let deletion = refused(false);
        assert!(layout.yard_dir.exists());
        for e in [&preview, &deletion] {
            let hint = e.hint.clone().unwrap_or_default();
            assert!(hint.contains("may be incomplete"), "{e:?}");
            assert!(!hint.contains("listed above"), "{e:?}");
            assert!(!hint.contains("`sandyard delete --force"), "{e:?}");
        }
        assert_eq!(preview.hint, deletion.hint);
    }

    #[test]
    fn a_refusal_at_the_last_moment_deletes_nothing() {
        let replace_lock = |layout: &YardLayout| {
            let new = layout.yard_dir.join("new");
            fs::copy(layout.yard_dir.join(".lock"), &new).unwrap();
            fs::rename(new, layout.yard_dir.join(".lock")).unwrap();
        };
        let take_name =
            |layout: &YardLayout| fs::create_dir(layout.yard_dir.with_file_name(".tmp-yard-1"));
        type Change<'a> = &'a dyn Fn(&YardLayout);
        let changes: [(Change, Option<&str>); 3] = [
            (&replace_lock, Some("The yard was replaced.")),
            (
                &|layout| take_name(layout).unwrap(),
                Some("The temporary name is taken."),
            ),
            (&|_| (), None),
        ];
        for (change, reason) in changes {
            let folder = tempfile::tempdir().unwrap();
            let (paths, project, layout, lock) = real_yard(folder.path());
            change(&layout);
            let removed = remove(&paths, &project, &layout, lock, false, None, |_, _| Ok(()));
            match reason {
                Some(reason) => {
                    let e = removed.unwrap_err();
                    assert!(e.message.starts_with(reason), "{e:?}");
                    assert!(e.message.ends_with("Nothing was deleted."), "{e:?}");
                }
                None => removed.unwrap(),
            }
            assert_eq!(layout.yard_dir.join("identity").exists(), reason.is_some());
            let review = layout.review_repo_dir.join("object");
            assert_eq!(review.exists(), reason.is_some());
        }
    }

    /// The yard of [`real_yard`] with a copy of a project that is there. Returns its Git folder too.
    /// A second removal takes the lock again, so only where no other test starts a program.
    fn yard_of_a_project(folder: &Path) -> (PathBuf, impl FnMut(bool) -> SandyardResult<()>) {
        use crate::update::tests::git as run;
        let (paths, project, layout, lock) = real_yard(folder);
        let (top, git) = (folder.join("project"), folder.join("project/.git"));
        fs::create_dir(&top).unwrap();
        run(&top, &["init", "-q", "-b", "main"]);
        let commit = |what| {
            run(&top, &["commit", "-q", "--allow-empty", "-m", what]);
            run(&top, &["rev-parse", "HEAD"])
        };
        let (from, to) = (commit("base"), commit("landed"));
        let mut note = view(1, |_| Ok(with(0, 0))).held.remove(0).meta.unwrap();
        note.branch = "main".into();
        note.base_commit = to.clone();
        note.landed = Some(crate::types::Landed {
            from,
            to,
            first: true,
            on_disk: false,
        });
        note.place = crate::types::RecordedPlace {
            worktree: folder.join("project"),
            git_dir: git.clone(),
            common_dir: git.clone(),
        };
        let copy = layout.yard_dir.join("copy-1");
        ensure_private_dir(&copy).unwrap();
        yards::write_copy_metadata(&copy.with_extension("json"), &note).unwrap();
        let mut lock = Some(lock);
        let go = move |force| {
            let again = || yards::lock_existing_yard(&paths, &project, None, Some(&layout.yard_id));
            let lock = lock
                .take()
                .map_or_else(|| again().map(|(_, lock)| lock), Ok)?;
            remove(&paths, &project, &layout, lock, force, None, |_, _| Ok(()))
        };
        (git, go)
    }

    /// A project whose disk is not mounted, whose `.git` was moved away, or whose folder cannot be
    /// opened keeps a yard with a landing. The preview and the deletion say the same: the check may be
    /// incomplete, bring the project back and run the command again without `--force`. No `--force`
    /// command is printed, because none can be guarded: the person looks with `sandyard ls`, checks the
    /// yard of that name, and gives `--force` and `--yard=NAME` themselves. That way works.
    #[test]
    fn a_project_that_cannot_answer_names_the_way_forward() {
        use std::os::unix::fs::PermissionsExt;
        let mut preview_hint = String::new();
        for (place, dry_run) in ["empty folder", ".git moved away", "cannot be opened"]
            .into_iter()
            .flat_map(|p| [(p, true), (p, false)])
        {
            let folder = tempfile::tempdir_in("target").unwrap();
            let folder = folder.path().canonicalize().unwrap();
            let paths = SandyardPaths::with_base(&folder);
            let root = folder.join("project");
            fs::create_dir(&root).unwrap();
            let git = |args: &[&str]| crate::update::tests::git(&root, args);
            git(&["init", "-q", "-b", "main"]);
            git(&["commit", "-q", "--allow-empty", "-m", "base"]);
            let from = git(&["rev-parse", "HEAD"]);
            git(&["commit", "-q", "--allow-empty", "-m", "landed"]);
            let to = git(&["rev-parse", "HEAD"]);
            let project = yards::identify_project(&root).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
                .unwrap();
            let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
            note.landed = Some(crate::types::Landed {
                from,
                to,
                first: true,
                on_disk: true,
            });
            yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();
            yards::tests::release(lock);
            git(&["reset", "-q", "--hard", "HEAD~1"]);
            match place {
                "empty folder" => {
                    fs::remove_dir_all(&root).unwrap();
                    fs::create_dir(&root).unwrap();
                }
                ".git moved away" => fs::rename(root.join(".git"), folder.join("away")).unwrap(),
                _ => fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap(),
            }
            let yard = &layout.yard_id;
            let elsewhere = folder.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            LOOK.set(Some(Box::new(|paths, yard, at| {
                let project = yards::identify_project_of(paths, at, Some(yard))?;
                let (layout, lock) = yards::tests::once_free(|| {
                    yards::lock_existing_yard(paths, &project, None, Some(yard))
                });
                let limits = YardLimits::default();
                let seen = look_locked(&layout, &lock, &limits, &crate::work::tests::no_walls());
                yards::tests::release(lock);
                seen
            })));
            let e = execute(
                &paths,
                Some(&elsewhere),
                Some(yard),
                None,
                false,
                dry_run,
                &mut Preview::default(),
            );
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let e = e.unwrap_err();
            let what = format!("{place}, dry run {dry_run}: {e:?}");
            let hint = e.hint.clone().unwrap_or_default();
            assert!(!hint.contains("--dry-run"), "{what}");
            // A folder that cannot be opened is no project that is gone: `--force` does not go on
            // either. Its way forward is to open it again and run the command there.
            if place == "cannot be opened" {
                assert_eq!(e.code, "unsafe-folder", "{what}");
                assert!(hint.contains("Run the command in that project"), "{what}");
                assert!(layout.yard_dir.exists(), "{what}");
                continue;
            }
            assert!(hint.contains("may be incomplete"), "{what}");
            assert!(hint.contains("without `--force`"), "{what}");
            assert!(hint.contains("`sandyard ls`"), "{what}");
            assert!(hint.contains("a name can be used again"), "{what}");
            assert!(!hint.contains("`sandyard delete --force"), "{what}");
            assert!(!hint.contains("listed above"), "{what}");
            assert!(layout.yard_dir.exists(), "{what}");
            match dry_run {
                true => preview_hint = hint.clone(),
                false => assert_eq!(hint, preview_hint, "{what}"),
            }
            // And that way works.
            if !dry_run {
                LOOK.set(Some(Box::new(|_, _, _| Ok(vec![]))));
                let mut facts = Preview::default();
                let forced = execute(
                    &paths,
                    Some(&elsewhere),
                    Some(yard),
                    None,
                    true,
                    false,
                    &mut facts,
                );
                forced.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                assert!(!layout.yard_dir.exists(), "{what}");
            }
        }
    }

    /// Nobody can wait for a disk that cannot be opened. Only `--force` goes on.
    #[test]
    fn a_project_that_cannot_be_opened_keeps_the_yard() {
        for force in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let (git, mut go) = yard_of_a_project(folder.path());
            let packs = git.join("objects/pack");
            fs::set_permissions(&packs, fs::Permissions::from_mode(0o000)).unwrap();
            let gone = go(force);
            let identity = SandyardPaths::with_base(folder.path())
                .yards_dir
                .join("yard-1/identity");
            assert_eq!(identity.exists(), !force);
            if force {
                gone.unwrap();
                continue;
            }
            let e = gone.unwrap_err();
            assert!(
                e.message.contains("/objects/pack\": Permission denied"),
                "{e:?}"
            );
            assert!(e.message.ends_with(" Nothing was deleted."), "{e:?}");
        }
    }

    /// A project that is not there now, as on a disk that is not mounted, where an empty folder takes
    /// its place, or after it was deleted and a file has its name, may still hold what has landed.
    /// Nobody can ask it, so `delete` does not know whether the landing is still on a branch, and
    /// keeps the yard (`work-unknown`). The control: the project itself says that it has it.
    #[test]
    fn a_project_that_is_not_there_keeps_a_landing() {
        let yard = YardId::new("yard-1").unwrap();
        for place in ["there", "an empty folder", "a file"] {
            let folder = tempfile::tempdir_in("target").unwrap();
            let (git, _go) = yard_of_a_project(folder.path());
            let note = SandyardPaths::with_base(folder.path())
                .yards_dir
                .join("yard-1/copy-1.json");
            let note = yards::read_copy_metadata(&note).unwrap();
            let top = git.parent().unwrap();
            if place != "there" {
                fs::remove_dir_all(top).unwrap();
                match place {
                    "a file" => fs::write(top, "a note").unwrap(),
                    _ => fs::create_dir(top).unwrap(),
                }
            }
            let gone = land::landed_gone(&note);
            let view = view(1, |_| {
                Ok(Look {
                    taken_back: gone.clone(),
                    ..with(0, 0)
                })
            });
            let code = view.refusal(&yard, false, false, None).map(|e| e.code);
            match place {
                "there" => assert_eq!((gone, code), (None, None)),
                _ => {
                    let state = gone.map(|gone| gone.state);
                    assert_eq!(state, Some(GoneState::Unknown), "{place}");
                    assert_eq!(code.as_deref(), Some("work-unknown"), "{place}");
                }
            }
        }
    }

    /// This program runs itself again under strace, which also answers for a broken disk.
    #[test]
    fn the_disk_has_the_project_before_a_yard_goes() {
        const PLACE: &str = "SANDYARD_TEST_REMOVAL";
        if let Some(folder) = std::env::var_os(PLACE) {
            let (_, mut go) = yard_of_a_project(Path::new(&folder));
            let gone = go(false);
            println!("{gone:?}");
            if gone.is_err() {
                // Linux tells an error only once. The yard has written it down.
                let again = go(false).unwrap_err();
                assert_eq!(again.code, "interrupted-landing", "{again:?}");
                assert!(
                    again.message.ends_with(" Nothing was deleted."),
                    "{again:?}"
                );
                println!("STAYS UNCERTAIN");
            }
            assert!(gone.is_ok(), "KEPT");
            return;
        }
        for (inject, goes) in [
            (None, true),
            (Some("inject=syncfs:error=EIO:when=1"), false),
        ] {
            // This disk has nothing to wait for.
            let folder = tempfile::tempdir_in("/dev/shm").unwrap();
            let log = folder.path().join("trace");
            let mut again = std::process::Command::new("/usr/bin/strace");
            again.args(["-f", "-y", "-qq", "-e", "signal=none", "-o"]);
            again.arg(&log);
            again.args(["-e", "trace=syncfs,rename,renameat,renameat2"]);
            again.args(inject.iter().flat_map(|inject| ["-e", inject]));
            let name = "delete::tests::the_disk_has_the_project_before_a_yard_goes";
            again.arg(std::env::current_exe().unwrap());
            again.args([name, "--exact", "--nocapture"]);
            let output = again
                .env(PLACE, folder.path())
                .env("SANDYARD_TEST_DISK", "real")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stdout);
            let trace = fs::read_to_string(&log).unwrap();
            assert_eq!(output.status.success(), goes, "{output:?}\n{trace}");
            let at = |what: &str| trace.lines().position(|line| line.contains(what));
            let waits = trace.matches("syncfs(").count();
            // Everything of this project is on one disk.
            assert_eq!(waits, 1, "{trace}");
            assert!(trace.contains("/project/.git>)"), "{trace}");
            let leaves = at("/.tmp-yard-1\"");
            if goes {
                assert!(at("syncfs(").unwrap() < leaves.unwrap(), "{trace}");
            } else {
                assert!(leaves.is_none(), "{trace}");
                assert!(said.contains("Input/output error"), "{said}");
                assert!(said.contains("STAYS UNCERTAIN"), "{said}");
                let yard = SandyardPaths::with_base(folder.path()).yards_dir;
                assert!(yard.join("yard-1/copy-1").exists());
            }
        }
    }

    /// Only what an older Sandyard has landed makes a removal wait, and a note that nobody can read when
    /// only `--force` goes on.
    #[test]
    fn a_yard_without_an_old_landing_goes_without_a_wait() {
        let folder = tempfile::tempdir().unwrap();
        let (git, _go) = yard_of_a_project(folder.path());
        let yard = SandyardPaths::with_base(folder.path())
            .yards_dir
            .join("yard-1");
        let mut layout = view(1, |_| Ok(with(0, 0))).held.remove(0).layout;
        layout.copy_meta_file = yard.join("copy-1.json");
        let old = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        // Nobody can open this one, so a wait is an error.
        let packs = git.join("objects/pack");
        fs::set_permissions(&packs, fs::Permissions::from_mode(0o000)).unwrap();
        let waits = |otherwise| {
            let copies = std::slice::from_ref(&layout);
            land::before_copies_go(copies, otherwise, &mut || ()).is_err()
        };
        assert!(waits(None));
        let mut new = old.clone();
        new.landed.as_mut().unwrap().on_disk = true;
        yards::write_copy_metadata(&layout.copy_meta_file, &new).unwrap();
        assert!(!waits(Some(&old.place)));
        new.landed = None;
        yards::write_copy_metadata(&layout.copy_meta_file, &new).unwrap();
        assert!(!waits(Some(&old.place)));
        fs::write(&layout.copy_meta_file, "{").unwrap();
        assert!(waits(Some(&old.place)) && !waits(None));
        fs::set_permissions(&packs, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_busy_yard_after_recovery_says_nothing_else_changed() {
        let case = crate::update::tests::Case::new();
        let (paths, project) = (&case.spec.paths, &case.spec.project);
        let yard = Some(&case.spec.layout.yard_id);
        // The first check can follow a rename. The second lock can follow a completed exchange.
        let named = Preview {
            named_first: true,
            ..Default::default()
        };
        let finished = Preview {
            finished: true,
            ..Default::default()
        };
        for e in [
            yards::names_as_they_are(paths, project, yard, named.unchanged()).unwrap_err(),
            yards::lock_yard_to_delete(paths, project, yard, None, false, finished.unchanged())
                .unwrap_err(),
        ] {
            assert_eq!(e.kind, RefusalKind::YardBusy);
            assert!(e.message.ends_with("Nothing else was changed."), "{e}");
        }
    }

    /// The old copy of an exchange cannot get its number, so every other command refuses. With `--force`
    /// the yard goes, and what the lock and `delete` do before that is still done, also a landing that was
    /// cut off.
    #[test]
    fn force_deletes_a_yard_with_an_exchange_that_cannot_be_finished() {
        use crate::{checkpoint::tests::killed_undo, update::tests::git};
        let (case, _) = killed_undo();
        ensure_private_dir(&case.store().join("000002")).unwrap();
        let crate::update::tests::Case { spec, lock, .. } = case;
        yards::tests::release(lock);
        let (paths, project, layout) = (&spec.paths, &spec.project, &spec.layout);
        // `land` has moved the branch, and ended before its note.
        let owner = &project.worktree_root;
        git(owner, &["commit", "-q", "--allow-empty", "-m", "Landed"]);
        let tip = git(owner, &["rev-parse", "HEAD"]);
        let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        note.reviewed_commit = Some(tip.clone());
        note.reviewed_base = Some(note.base_commit.clone());
        note.reviewed_branch = Some(note.branch.clone());
        note.review = None;
        yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();
        let scratch = layout.yard_dir.join(crate::sync::SCRATCH_DIR);
        ensure_private_dir(&scratch).unwrap();

        let id = Some(&layout.yard_id);
        let refusal = yards::lock_existing_yard(paths, project, None, id).map(|_| ());
        let text = "Another saved copy has the number of the old copy.";
        assert_eq!(refusal.unwrap_err().message, text);
        assert!(scratch.exists());

        let take = || yards::lock_yard_to_delete(paths, project, id, None, true, yards::UNCHANGED);
        let (layout, lock) = yards::tests::once_free(take);
        assert!(!scratch.exists());
        let copy = yards::copies(&layout).unwrap().remove(0);
        let landed = land::finish_locked(&copy, &lock).unwrap();
        assert!(landed.is_some());
        let note = yards::read_copy_metadata(&copy.copy_meta_file).unwrap();
        assert_eq!(note.landed.unwrap().to, tip);
        remove(paths, project, &layout, lock, true, None, |_, _| Ok(())).unwrap();
        assert!(!layout.yard_dir.exists());
    }

    /// Otherwise the next command would give the rest of a yard that is half deleted its name back.
    #[test]
    fn the_mark_of_a_first_copy_goes_before_the_yard_loses_its_name() {
        let folder = tempfile::tempdir().unwrap();
        let (paths, project, layout, lock) = real_yard(folder.path());
        yards::mark_entered(&layout.yard_dir).unwrap();
        // The new name is taken at the last moment, so the yard keeps the old one.
        let aside = layout.yard_dir.with_file_name(".tmp-yard-1");
        let last = |_: &File, _: &YardLock| fs::create_dir_all(aside.join("full")).map_err(error);
        remove(&paths, &project, &layout, lock, false, None, last).unwrap_err();
        assert!(layout.yard_dir.join(".lock").exists());
        assert!(!layout.yard_dir.join("entered").exists());
    }

    /// What would not stop the deletion of the present copy does not stop it in an old one either, and the
    /// owner reads what goes. Commits stop it, and so does a checkpoint of the owner.
    #[test]
    fn an_old_copy_stops_the_deletion_only_with_commits() {
        use crate::update::tests::{Case, Change, What};
        for (what, stops) in [
            (What::Ignored, false),
            (What::Empty, false),
            (What::Commit, true),
        ] {
            let case = Case::new();
            let layout = &case.spec.layout;
            case.leave(what);
            case.change(Change::Branch("other"));
            case.start();
            let ask = |force| {
                let saved =
                    crate::checkpoint::checkpoint_summary(layout, &mut String::new()).unwrap();
                assert_eq!(saved.as_ref().unwrap().all, 1);
                checkpoints(layout, force, false, Ok(saved), "", None)
            };
            assert_eq!(ask(true).unwrap(), ", 1 checkpoint");
            let saved = crate::checkpoint::checkpoint_summary(layout, &mut String::new()).unwrap();
            let goes = old_copies(&saved);
            if stops {
                let e = ask(false).unwrap_err();
                assert_eq!(e.code, "uncommitted-work");
                assert!(e.message.contains("1 commit that no branch names"), "{e:?}");
                let hint = e.hint.unwrap();
                assert!(hint.contains("change to the branch \"main\" in"), "{hint}");
                let way = "`sandyard undo --checkpoint 000001 --yard yard-1` there";
                assert!(hint.contains(way), "{hint}");
                assert_eq!(goes, "");
            } else {
                assert_eq!(ask(false).unwrap(), ", 1 checkpoint");
                let first = "  An old copy that was kept for the branch \"main\":\n    1 e";
                assert!(goes.starts_with(first), "{goes}");
            }
            case.save("000002");
            let saved = crate::checkpoint::checkpoint_summary(layout, &mut String::new());
            let e = checkpoints(layout, false, false, saved, "", None).unwrap_err();
            let n = if stops {
                "2 checkpoints"
            } else {
                "1 checkpoint"
            };
            assert!(e.message.contains(&format!("holds {n} that may")), "{e:?}");
            assert!(
                e.hint
                    .unwrap()
                    .contains("To restore the newest checkpoint, go")
            );
        }
    }

    #[test]
    fn deletion_dates_the_work_count_from_an_old_checkpoint_note() {
        use crate::update::tests::{Case, Change, What};
        let case = Case::new();
        case.leave(What::Commit);
        case.change(Change::Branch("other"));
        case.start();
        // An older undo wrote the result of the comparison at the time of saving.
        let path = case.store().join("000001.json");
        let mut note: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        note["aside"] = true.into();
        note["kept"]["commits"] = 0.into();
        note["kept"]["work"] = serde_json::json!(["1 commit not landed"]);
        fs::write(path, note.to_string()).unwrap();

        let layout = &case.spec.layout;
        for preview in [false, true] {
            let mut lost = String::new();
            let saved = crate::checkpoint::checkpoint_summary(layout, &mut lost);
            let err = checkpoints(layout, false, preview, saved, &lost, None).unwrap_err();
            assert_eq!(err.code, "uncommitted-work");
            assert!(
                err.message.contains("1 commit not landed when it was kept"),
                "{err}"
            );
            assert!(err.hint.unwrap().contains("undo --checkpoint 000001"));
        }
    }

    #[test]
    fn copies_with_work_come_first_and_the_list_has_an_end() {
        let mut view = view(50, |n| Ok(with(u64::from(n >= 25 || n == 0), 1)));
        let text = view.describe();
        assert!(
            text.starts_with(
                "  The copy of \"/nowhere\\x1b/0\", which is gone:\n    1 commit since the saved base\n    \
             1 file that Git ignores\n    Sandyard cannot ask the owner's folder whether any of \
             this has landed, because it is gone\n  The copy of \"/nowhere\\x1b/25\""
            ),
            "{text}"
        );
        assert_eq!(
            text.matches("1 commit since the saved base").count(),
            MAX_COPIES
        );
        assert!(
            text.ends_with("  and 30 copies more, 6 of them with such work\n"),
            "{text}"
        );
        // Only a folder that is there can give a reason.
        view.held[0].meta.as_mut().unwrap().place.worktree = "/".into();
        let text = view.describe();
        let line =
            "    maybe landed already, which Sandyard cannot find out: the folder\\x1b is gone\n";
        assert!(text.contains(line), "{text}");
    }

    #[test]
    fn delete_dry_run_json_marks_every_blocking_copy_unsafe() {
        use crate::update::tests::{git, make};

        let folder = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(folder.path());
        let root = folder.path().join("project");
        fs::create_dir(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        make(&root, "file", "first");
        let head_of = |dir: &Path| git(dir, &["rev-parse", "HEAD"]);
        let main_tip = head_of(&root);

        // 1. Single-copy yard with interrupted-landing (`landing_unsure`): must mark copy unsafe.
        let project = yards::identify_project(&root).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        crate::copy::create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file)
            .unwrap();
        let mut meta0 = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        meta0.landing_unsure = Some(main_tip.clone());
        yards::write_copy_metadata(&layout.copy_meta_file, &meta0).unwrap();
        yards::tests::release(lock);

        let copy0_name = file_name(&layout.copy_dir);
        let run_preview = |seen: Vec<Seen>| {
            // Each preview closes the lock of the yard, and the next one needs it.
            yards::tests::once_free(|| {
                let seen = seen.clone();
                LOOK.set(Some(Box::new(move |_, _, _| Ok(seen))));
                match preview(&paths, Some(&root), Some(&layout.yard_id), None) {
                    (_, Err(e)) if e.kind == RefusalKind::YardBusy => Err(e),
                    answer => Ok(answer),
                }
            })
        };
        let (facts, res) = run_preview(vec![Seen {
            copy: copy0_name.clone(),
            look: Ok(Look::default()),
            head: None,
            owned: witness::Owned::default(),
        }]);
        assert_eq!(res.unwrap_err().code, "interrupted-landing");
        assert!(!facts.would_delete);
        assert_eq!(facts.copies.len(), 1);
        assert!(
            !facts.copies[0].safe,
            "single copy with interrupted-landing must have safe: false, got {}",
            serde_json::to_value(&facts.copies[0]).unwrap()
        );

        // 2. Add a second copy for a linked worktree to test multi-copy and gone-worktree cases.
        let linked = folder.path().join("linked");
        git(
            &root,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "other",
                linked.to_str().unwrap(),
            ],
        );
        make(&linked, "other", "second");
        let linked_tip = head_of(&linked);
        let project1 = yards::identify_project(&linked).unwrap();
        let (layout1, lock1) =
            yards::lock_existing_yard(&paths, &project1, None, Some(&layout.yard_id)).unwrap();
        crate::copy::create_initial_copy(&project1, &layout1.copy_dir, &layout1.copy_meta_file)
            .unwrap();
        yards::tests::release(lock1);
        let copy1_name = file_name(&layout1.copy_dir);

        let set_unsure = |meta_path: &Path, val: Option<String>| {
            let mut m = yards::read_copy_metadata(meta_path).unwrap();
            m.landing_unsure = val;
            yards::write_copy_metadata(meta_path, &m).unwrap();
        };
        let clean_seen = || {
            vec![
                Seen {
                    copy: copy0_name.clone(),
                    look: Ok(Look::default()),
                    head: None,
                    owned: witness::Owned::default(),
                },
                Seen {
                    copy: copy1_name.clone(),
                    look: Ok(Look::default()),
                    head: None,
                    owned: witness::Owned::default(),
                },
            ]
        };

        let is_safe = |facts: &Preview, dir: &Path| {
            let want = dir.to_string_lossy();
            facts
                .copies
                .iter()
                .find(|c| c.folder.as_deref() == Some(want.as_ref()))
                .expect("copy for folder")
                .safe
        };

        // 2a. Both copies have interrupted-landing -> BOTH safe: false.
        set_unsure(&layout.copy_meta_file, Some(main_tip.clone()));
        set_unsure(&layout1.copy_meta_file, Some(linked_tip.clone()));
        let (facts, res) = run_preview(clean_seen());
        assert_eq!(res.unwrap_err().code, "interrupted-landing");
        assert!(!is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2b. Copy 0 clean, copy 1 interrupted-landing -> only copy 1 is unsafe.
        set_unsure(&layout.copy_meta_file, None);
        let (facts, res) = run_preview(clean_seen());
        assert_eq!(res.unwrap_err().code, "interrupted-landing");
        assert!(is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2c. Copy 0 uncommitted work (`view.refusal`), copy 1 interrupted-landing -> BOTH unsafe.
        let mut seen = clean_seen();
        seen[0].look = Ok(Look {
            changed: 1,
            unstaged: 1,
            ..Look::default()
        });
        let (facts, res) = run_preview(seen);
        assert_eq!(res.unwrap_err().kind, RefusalKind::UncommittedWork);
        assert!(!is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2d. Both copies have unclear claims (`owned.unknown: true`) -> BOTH unsafe.
        set_unsure(&layout1.copy_meta_file, None);
        let mut seen = clean_seen();
        seen[0].owned.unknown = true;
        seen[1].owned.unknown = true;
        let (facts, res) = run_preview(seen);
        assert_eq!(res.unwrap_err().code, "work-unknown");
        assert!(!is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2e. Both copies have lost landed commits in `witness::Held` -> BOTH unsafe.
        let ghost = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
        let mut seen = clean_seen();
        seen[0].owned.landed.push(ghost.clone());
        seen[1].owned.landed.push(ghost.clone());
        let (facts, res) = run_preview(seen);
        assert_eq!(res.unwrap_err().kind, RefusalKind::UnlandedCommits);
        assert!(!is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2f. Copy 0 uncommitted work, copy 1 lost landed commit -> BOTH unsafe.
        let mut seen = clean_seen();
        seen[0].look = Ok(Look {
            changed: 1,
            unstaged: 1,
            ..Look::default()
        });
        seen[1].owned.landed.push(ghost.clone());
        let (facts, res) = run_preview(seen);
        assert_eq!(res.unwrap_err().kind, RefusalKind::UncommittedWork);
        assert!(!is_safe(&facts, &root) && !is_safe(&facts, &linked));

        // 2g. Old/gone worktree copy (`gone: true`) with interrupted-landing -> still unsafe.
        fs::remove_dir_all(&linked).unwrap();
        {
            let mut m = yards::read_copy_metadata(&layout1.copy_meta_file).unwrap();
            m.landed = Some(crate::types::Landed {
                from: main_tip.clone(),
                to: linked_tip.clone(),
                first: true,
                on_disk: false,
            });
            m.landing_unsure = Some(linked_tip);
            yards::write_copy_metadata(&layout1.copy_meta_file, &m).unwrap();
        }
        let (facts, res) = run_preview(clean_seen());
        assert_eq!(res.unwrap_err().code, "interrupted-landing");
        let linked_want = linked.to_string_lossy();
        let linked_copy = facts
            .copies
            .iter()
            .find(|c| c.folder.as_deref() == Some(linked_want.as_ref()))
            .unwrap();
        assert_eq!(linked_copy.gone, Some(true));
        assert!(is_safe(&facts, &root) && !linked_copy.safe);

        // 2h. `witness::find` failing on a copy's missing worktree marks that copy unsafe too.
        {
            let mut m = yards::read_copy_metadata(&layout1.copy_meta_file).unwrap();
            m.landed = None;
            m.landing_unsure = None;
            yards::write_copy_metadata(&layout1.copy_meta_file, &m).unwrap();
        }
        let mut seen = clean_seen();
        seen[1].owned.landed.push(main_tip);
        let (facts, res) = run_preview(seen);
        assert!(res.is_err());
        assert!(is_safe(&facts, &root) && !is_safe(&facts, &linked));
    }
}
