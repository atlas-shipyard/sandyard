//! Safe deletion of a stopped yard (`sandyard delete`).
//!
//! **Nothing of the agent's work is lost by accident.** First Git looks into every copy of the yard,
//! in an offline yard that can write nowhere ([`look_locked`]). Commits that were not landed and
//! files that were not committed refuse the deletion, and so does everything that is no clear answer.
//! `--force` is the only confirmation. What a copy answers comes from the agent. It decides only
//! whether the owner is warned, and never what is deleted.
//!
//! **`--dry-run` only looks.** It asks the same questions and gives the same answer, and it deletes,
//! renames, writes down and clears away nothing. With `--yard` it can be run from any folder.
//!
//! **A yard is whole, or it is not there.** Under the lock on the yards folder, one rename turns the
//! yard into a temporary folder like that of an unfinished first start. Only then it is deleted. After
//! a sudden end [`yards::cleanup_abandoned_temp_dirs`] removes the rest.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, check_removal, child, ensure_private_dir, error, inode, pinned, refuse,
};
use crate::handover::cleanup_handover;
use crate::presets::{get_preset, has_sign_in};
use crate::printed::{here, here_for, in_that_folder};
use crate::types::{
    CopyMetadata, PresetKind, ProjectIdentity, Refusal, RefusalKind, SandyardPaths, SandyardResult,
    YardId, YardLayout, YardLimits, escape_control_chars,
};
use crate::work::{Eye, Look, MAX_PLACES, REMOVE_WORKTREES, count, lines};
use crate::yards::{self, YardLock};
use crate::{land, offline, run};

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
/// With `dry_run` it ends where it would rename the yard, and nothing before changes anything.
pub fn run_delete_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    force: bool,
    dry_run: bool,
) -> SandyardResult<()> {
    if dry_run {
        if let Some(yard) = named_rest(paths, yard) {
            return tell_of_rest(paths, yard);
        }
    } else if remove_rests(paths, yard)? {
        return Ok(());
    }
    // With `--dry-run --yard` it does not matter where the owner stands.
    let recorded = yard.filter(|_| dry_run && project.is_none());
    let recorded = recorded.and_then(|yard| yards::recorded_root(paths, yard));
    let start = project.or(recorded.as_deref()).unwrap_or(Path::new("."));
    let project = yards::identify_project_of(paths, start, yard)?;
    let (layout, lock) = yards::lock_existing_yard(paths, &project, None, yard)?;
    if dry_run {
        // Debug formatting: a name cannot send anything to the terminal.
        say(&format!("Project: {:?}\n", project.worktree_root));
    }
    let mut held = vec![];
    for layout in yards::copies(&layout)? {
        // A landing that ended before its note gets it now. If that fails, nothing is lost: the look
        // asks the owner's branch itself whether the commits are there.
        let landing = match dry_run {
            false => land::finish_locked(&layout, &lock).map(|there| {
                if let Some(there) = there {
                    say(&land::already_landed(&there));
                }
            }),
            true => yards::read_copy_metadata(&layout.copy_meta_file)
                .and_then(|meta| land::is_landed(&meta))
                .map(|landed| {
                    if landed {
                        say(
                            "An earlier `sandyard land` has landed commits and not noted it. \
                             `sandyard delete` writes that note first.\n",
                        );
                    }
                }),
        };
        held.push(Held {
            landing: landing.err(),
            meta: yards::read_copy_metadata(&layout.copy_meta_file).ok(),
            layout,
        });
    }
    let before = Stamp::of(&lock)?;
    // The service takes the lock itself, and holds it over all copies.
    drop(lock);
    let seconds = if force { TIME_WITH_FORCE } else { TIME };
    let seen = match held.is_empty() {
        true => Ok(vec![]),
        false => offline::look(paths, &layout.yard_id, &project.worktree_root, seconds),
    };
    let view = View { held, seen };
    let (layout, lock) = yards::lock_existing_yard(paths, &project, None, Some(&layout.yard_id))?;
    let now = Stamp::of(&lock)?;
    if now.file != before.file || (now != before && !force) {
        return Err(Refusal::new(
            RefusalKind::YardBusy,
            "The yard was used while Sandyard looked for work in it. Nothing was deleted.",
        )
        .with_hint(format!("Run `{}` again.", here("sandyard delete"))));
    }
    let sign_ins = sign_ins(&layout);
    let copies = count(view.held.len() as u64, "copy", "copies");
    // Only for the advice.
    let in_a_yard = matches!(yards::own_place(paths, &project), Ok(Some(_)));
    // Undo replaces a copy, so never recommend it while that copy may hold unique work.
    if !force && let Some(mut refusal) = view.refusal(&layout.yard_id, dry_run, in_a_yard) {
        match crate::checkpoint::checkpoint_summary(&layout) {
            Ok(None) => {}
            Ok(Some((n, _))) => {
                let saved = count(n, "checkpoint", "checkpoints");
                refusal.message += &format!(" The yard also holds {saved}.");
            }
            Err(_) => refusal.message += " Sandyard cannot count the checkpoints in this yard.",
        }
        if dry_run {
            refusal.message += "\nNothing was changed.";
        }
        return Err(refusal);
    }
    let checkpoints = checkpoints(&layout, force, dry_run)?;

    if dry_run {
        let resolved = yards::resolved(paths)?;
        let name = Path::new(layout.yard_id.as_str());
        check_removal(&anchor(&resolved.yards_dir)?, name)
            .map_err(|e| would_stay(&layout.yard_id, &e))?;
        say(&format!(
            "`sandyard delete` would delete the yard {}, with {copies}, {sign_ins}{checkpoints}, \
             the rules of the yard and everything else in the agent's home.\n{}Nothing was \
             deleted or changed.\n",
            layout.yard_id,
            match view.describe() {
                text if text.is_empty() => text,
                text => format!("This would go with it:\n{text}"),
            }
        ));
        return Ok(());
    }
    remove(paths, &project, &layout, lock)?;
    say(&format!(
        "Deleted the yard {}, with {copies}, {sign_ins}{checkpoints}, the rules of the yard and \
         everything else in the agent's home.\n{}The log stays. To see it: sandyard log --yard \
         {0}\n",
        layout.yard_id,
        match view.describe() {
            text if text.is_empty() => text,
            text => format!("This is gone with it:\n{text}"),
        }
    ));
    Ok(())
}

/// Every run writes its name into the lock file. So the time of the last change tells whether one
/// came and went while nobody held the lock here.
#[derive(PartialEq)]
struct Stamp {
    file: (u64, u64),
    changed: (i64, i64),
}

impl Stamp {
    fn of(lock: &YardLock) -> SandyardResult<Self> {
        let file = File::from(lock.as_fd().try_clone_to_owned().map_err(error)?);
        let info = file.metadata().map_err(error)?;
        Ok(Self {
            file: (info.dev(), info.ino()),
            changed: (info.ctime(), info.ctime_nsec()),
        })
    }
}

// ------------------------------------------------------------------ what a copy holds

/// The answer for one copy, by the name of its folder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Seen {
    copy: String,
    look: SandyardResult<Look>,
}

/// Only for the offline service, which holds the lock over all copies. An error in one copy does
/// not hide the others.
pub(crate) fn look_locked(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &Path,
) -> SandyardResult<Vec<Seen>> {
    let reviews = layout.review_repo_dir.parent();
    let reviews = reviews.ok_or_else(|| refuse("missing reviews folder"))?;
    ensure_private_dir(reviews)?;
    let scratch = reviews.join(format!(".handover-{}", layout.yard_id));
    // What an earlier handover has left stays, because a look removes nothing. It goes with the yard.
    let is_new = !scratch.try_exists().map_err(error)?;
    ensure_private_dir(&scratch)?;
    let mut names_left = MAX_PLACES;
    let mut all = vec![];
    for layout in yards::copies(layout)? {
        // `--dry-run` has written no note of an earlier landing, and `delete` can have failed to. So
        // this asks the owner's branch itself, and both count from the same commit.
        let note = yards::read_copy_metadata(&layout.copy_meta_file).ok();
        let landed = note.filter(|meta| land::is_landed(meta).unwrap_or(false));
        let landed = landed.and_then(|meta| meta.reviewed_commit);
        let eye = Eye {
            layout: &layout,
            limits,
            binary,
            scratch: &scratch,
            // As long as the whole service.
            time_limit: Duration::from_secs(limits.runtime_limit_secs),
            also: None,
            landed: landed.as_deref(),
        };
        all.push(Seen {
            copy: file_name(&layout.copy_dir),
            look: eye.look(&mut names_left),
        });
    }
    if is_new {
        cleanup_handover(layout, lock)?;
    }
    Ok(all)
}

fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

// ------------------------------------------------------------------ what the owner reads

struct Held {
    layout: YardLayout,
    meta: Option<CopyMetadata>,
    landing: Option<Refusal>,
}

impl Held {
    fn look<'a>(&self, seen: &'a [Seen]) -> Option<&'a SandyardResult<Look>> {
        let name = file_name(&self.layout.copy_dir);
        seen.iter().find(|s| s.copy == name).map(|s| &s.look)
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
        place.is_some_and(|place| place.symlink_metadata().is_err())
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
    fn refusal(&self, yard: &YardId, dry_run: bool, in_a_yard: bool) -> Option<Refusal> {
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
        let (kind, code, why) = if known.iter().any(|look| look.commits + look.unnamed > 0) {
            let kind = RefusalKind::UnlandedCommits;
            (kind, kind.default_code(), "holds work that is nowhere else")
        } else if !known.is_empty() {
            let kind = RefusalKind::UncommittedWork;
            (kind, kind.default_code(), "holds work that is nowhere else")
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
        if known.iter().any(|look| look.worktrees.count() > 0) {
            hint += REMOVE_WORKTREES;
            hint += "\n";
        }
        if in_a_yard {
            hint += "This yard was made for the copy of another yard, where `sandyard run`, `diff` \
                     and `land` refuse. To keep something, copy its files out by hand.";
        } else {
            hint += &format!(
                "To keep commits, run `{}` and `{}` in the folder of that copy. To keep anything \
                 else, start the agent there again and ask it to commit its files and to merge its \
                 branches.",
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
        } else if !unsafe_ones.is_empty() {
            hint += " If that folder is gone, bring it back first at the same path with `git worktree \
                     add`.";
        }
        hint += &format!(
            "\nTo delete all of this for good, run `{}`.",
            here_for("sandyard delete --force", yard)
        );
        Some(Refusal::with_code(kind, code, message).with_hint(hint))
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
            // Without its note, the copy has told the same already.
            let told = lines.is_empty() || held.meta.is_none();
            if let Some(e) = held.landing.as_ref().filter(|_| !told) {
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
fn reason(e: &Refusal) -> String {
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
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

/// Looks only for the name of the file, and never opens it.
fn sign_ins(layout: &YardLayout) -> String {
    let mut found = vec![];
    for kind in [PresetKind::Claude, PresetKind::Codex] {
        let there = get_preset(kind).map(|preset| has_sign_in(&preset, &layout.yard_home));
        match there {
            Ok(Ok(true)) => found.push(format!("the sign-in of {kind}")),
            // For example a link in its place.
            Ok(Err(_)) => found.push(format!("maybe a sign-in of {kind}")),
            _ => (),
        }
    }
    match found.is_empty() {
        true => "no sign-in".into(),
        false => found.join(", "),
    }
}

/// Counts checkpoints in `yard_dir/checkpoints` without letting a broken folder block `--force`.
fn checkpoints(layout: &YardLayout, force: bool, dry_run: bool) -> SandyardResult<String> {
    let yard = &layout.yard_id;
    let (code, why, advice) = match crate::checkpoint::checkpoint_summary(layout) {
        Ok(None) => return Ok(String::new()),
        Ok(Some((n, worktree))) => {
            let saved = count(n, "checkpoint", "checkpoints");
            if force {
                return Ok(format!(", {saved}"));
            }
            (
                "uncommitted-work",
                format!(
                    "The yard {yard} holds {saved} that may contain the only copy of your work."
                ),
                format!(
                    "To restore the newest checkpoint, go to the project folder whose copy was \
                     saved (recorded as {worktree:?}). Running `sandyard undo --yard {yard}` there \
                     replaces this worktree's copy with its newest saved state. The checkpoint stays saved."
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
        format!("`sandyard delete` would refuse. {why}\nNothing was changed.")
    } else {
        format!("Nothing was deleted. {why}")
    };
    let hint = format!(
        "{advice} Only `{}` deletes the entire yard with its checkpoints.",
        here_for("sandyard delete --force", yard)
    );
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
    // Bash ANSI-C quoting, as for a subvolume.
    let path = review.as_os_str().as_bytes().escape_ascii();
    Refusal::with_code(RefusalKind::UnsafeFolder, "not-all-deleted", message).with_hint(format!(
        "It holds the commits that `sandyard diff` has shown. Look at the rights of the folder above \
         it, and then run: rm -rf --one-file-system -- $'{path}'"
    ))
}

/// The yard that was named, if only the rest of an earlier command is there of it.
fn named_rest<'a>(paths: &SandyardPaths, yard: Option<&'a YardId>) -> Option<&'a YardId> {
    yard.filter(|yard| {
        let there = |path: PathBuf| path.symlink_metadata().is_ok();
        there(paths.yards_dir.join(aside(yard))) && !there(paths.yard_dir(yard))
    })
}

fn rest_in_use(yard: &YardId) -> Refusal {
    Refusal::new(
        RefusalKind::YardBusy,
        format!("The yard {yard} is just being made or deleted by another command."),
    )
    .with_hint("Wait until that command has ended.")
}

/// `--dry-run` has found something that `delete` could not delete.
fn would_stay(yard: &YardId, e: &Refusal) -> Refusal {
    Refusal::with_code(
        RefusalKind::UnsafeFolder,
        "not-all-deleted",
        format!(
            "`sandyard delete` could not delete all of the yard {yard}: {}\nNothing was deleted or \
             changed.",
            e.message
        ),
    )
    .with_hint("Look at that first. `sandyard delete` deletes the rest and names the next step.")
}

/// What `--dry-run` says of such a rest.
fn tell_of_rest(paths: &SandyardPaths, yard: &YardId) -> SandyardResult<()> {
    let paths = yards::resolved(paths)?;
    let root = anchor(&paths.yards_dir)?;
    if yards::in_use(&root, &format!(".tmp-{yard}"))? {
        return Err(rest_in_use(yard));
    }
    yards::check_rest(&paths, &root, yard).map_err(|e| would_stay(yard, &e))?;
    say(&format!(
        "Only a rest of the yard {yard} is there, from a command that did not finish. \
         `{}` deletes it.\nNothing was deleted or changed.\n",
        here_for("sandyard delete", yard)
    ));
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
    yards::collect_rest(&paths, &root, yard).map_err(|e| match e.kind {
        RefusalKind::YardBusy => rest_in_use(yard),
        _ => not_all(&paths, &root, yard, &e),
    })?;
    say(&format!("Deleted the rest of the yard {yard}.\n"));
    run::clean_up(&paths);
    Ok(true)
}

/// The yard has no name any more. Either a part of it is still there, or only its review.
fn not_all(paths: &SandyardPaths, root: &File, yard: &YardId, e: &Refusal) -> Refusal {
    match child(root, &aside(yard)) {
        Ok(_) => left_over(&paths.yards_dir, yard, e),
        Err(_) => review_left(&paths.review_repo_dir(yard), yard, e),
    }
}

fn remove(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
) -> SandyardResult<()> {
    let yards_dir = layout.yard_dir.parent();
    let yards_dir = yards_dir.ok_or_else(|| refuse("missing yards folder"))?;
    let root = anchor(yards_dir)?;
    let aside = aside(&layout.yard_id);
    let resolved = yards::resolved(paths)?;
    // This holds the lock on the yards folder, as `allow`, a start and the cleanup do.
    let guard = yards::edit_existing_yard(paths, project, Some(&layout.yard_id), |dir, _| {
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
        // Only the rest of an earlier command. All else is whole until the yard has its other name.
        cleanup_handover(layout, &lock)?;
        let at = |name: &Path| pinned(&root).join(name);
        fs::rename(at(Path::new(layout.yard_id.as_str())), at(&aside)).map_err(error)?;
        Ok(guard)
    })?;
    let removed = yards::remove_rest(&resolved, &root, &layout.yard_id);
    drop((guard, lock));
    removed.map_err(|e| not_all(&resolved, &root, &layout.yard_id, &e))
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
    // Bash ANSI-C quoting, as for a subvolume.
    let all = rest.as_os_str().as_bytes().escape_ascii();
    let command = match e.message.contains("sudo btrfs subvolume delete") {
        true => "Run the command above.".into(),
        false => format!("Look at it, and then run: sudo rm -rf --one-file-system -- $'{all}'\n"),
    };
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
        "{command} After that, `{}` deletes the rest, or names the next thing that is in the way.",
        here_for("sandyard delete", yard)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    branch: "main".into(),
                    base_commit: "1".repeat(40),
                    place,
                    reviewed_commit: None,
                    reviewed_base: None,
                    reviewed_branch: None,
                    places_left_behind: 0,
                    landing_started: None,
                    given: vec![],
                    taken_over: vec![],
                    told: vec![],
                    uncommitted_excluded: vec![],
                    secret_warnings: vec![],
                    has_submodules: false,
                    has_git_lfs: false,
                    neutral_author: false,
                }),
                landing: (n == 0).then(|| refuse("the folder\x1b is gone")),
            }
        };
        let seen = |n: usize| Seen {
            copy: format!("copy-{n:03}"),
            look: look(n),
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

    #[test]
    fn every_copy_needs_a_clear_answer() {
        let yard = YardId::new("yard-1").unwrap();
        let code = |view: View| {
            view.refusal(&yard, false, false)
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

    /// A finished yard with a review, and its lock. No project is there any more.
    fn real_yard(folder: &Path) -> (SandyardPaths, ProjectIdentity, YardLayout, YardLock) {
        let paths = SandyardPaths::with_base(folder);
        let project = ProjectIdentity {
            project_id: "project".into(),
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
            let removed = remove(&paths, &project, &layout, lock);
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

    #[test]
    fn copies_with_work_come_first_and_the_list_has_an_end() {
        let mut view = view(50, |n| Ok(with(u64::from(n >= 25 || n == 0), 1)));
        let text = view.describe();
        assert!(
            text.starts_with(
                "  The copy of \"/nowhere\\x1b/0\", which is gone:\n    1 commit not landed\n    \
             1 file that Git ignores\n    Sandyard cannot ask the owner's folder whether any of \
             this has landed, because it is gone\n  The copy of \"/nowhere\\x1b/25\""
            ),
            "{text}"
        );
        assert_eq!(text.matches("1 commit not landed").count(), MAX_COPIES);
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
}
