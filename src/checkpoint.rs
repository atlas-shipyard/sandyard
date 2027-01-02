//! `sandyard checkpoint` and `sandyard undo`: save and restore a stopped yard's copy without its
//! home or sign-in.
//!
//! Both commands run inside the offline service (`src/offline.rs`) using the `duplicate` offline
//! yard (`nono_words::DUPLICATE`), which mounts one folder read-only at `/work/copy`, mounts one
//! fresh folder read-write at `/work/shop`, has no network and no yard home, and runs `cp -a
//! --reflink=auto` without following links.
//!
//! Checkpoints live under `~/.local/share/sandyard/yards/NAME/checkpoints/ID/` alongside a `0600`
//! metadata note `ID.json`. No yard ever mounts `checkpoints/`. `undo` duplicates the newest
//! checkpoint of the current worktree's copy into a fresh staging folder next to the copy, swaps
//! the two folders atomically with `renameat2(RENAME_EXCHANGE)`, marks any earlier `sandyard diff`
//! review out of date, and deletes the old copy without following links.
//!
//! **Old copies that Sandyard keeps.** When the owner has changed or rewritten the branch, a start puts
//! a new copy in the place of the old one ([`crate::update`]). An old copy that holds something of
//! its own comes here by a rename, with a [`Holds`] in its note. At most [`MAX_KEPT`] of those without
//! work stay for each copy, plus one extra until the next start if a landing is missing.
//! A copy with work of its own stays until the owner acts. A start says once that it is there. `undo` takes an
//! old copy only on the branch that it is from, and it is the agent's copy again then, so it does not
//! stay here. A checkpoint without [`Holds`] is one of the owner. Nothing but the deletion of the yard
//! removes it.
//!
//! `undo` keeps the copy that it takes away by the same rule, also one with work. That one is `aside`:
//! `undo` alone never takes it, so that a second `undo` still gives the checkpoint. The owner gets its
//! number.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::admit;
use crate::copy::branch_and_commit;
use crate::delete::witness::{Claim, Owned};
use crate::escape::{escape_untrusted, shell_name};
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, inode, mkdir, open_checked_dir, owned, pinned,
    private, refuse, remove_child, remove_dir_no_follow, wait_for_disk,
};
use crate::handover::cleanup_handover;
use crate::land;
use crate::nono::KeptNono;
use crate::offline;
use crate::presets;
use crate::printed::{here, start_first};
use crate::reserve::{self, FREE_ENTRIES};
use crate::rules;
use crate::safe_git::SafeGit;
use crate::service;
use crate::supervisor::Step;
use crate::terminal;
use crate::types::{
    CheckedDir, CopyMetadata, LandResult, OfflinePlan, OfflineYardSpec, ProjectIdentity, Refusal,
    RefusalKind, SandyardPaths, SandyardResult, YardId, YardLayout, YardLimits,
};
use crate::update::{
    BACK, KEPT, MERGED, exchange_copies, finish_exchange, leaves, next_copy, remove_unfinished,
    waiting,
};
use crate::work::{Eye, Look, count, delivery_advice, work_lines};
use crate::yards::{self, YardLock};

pub(crate) const CHECKPOINTS_DIR: &str = "checkpoints";
/// The highest number that a saved state of this yard ever had, in a file beside them. A message can have
/// named a state that is gone, and its command must never bring another one.
pub(crate) const LAST_NUMBER: &str = "checkpoint-number";
const SCRATCH_DIR: &str = ".scratch";
const MAX_NOTE_BYTES: u64 = 256 << 10;
/// Keeps open directory descriptors well below `RLIMIT_NOFILE` during [`walk_usage`].
const MAX_WALK_DEPTH: usize = 512;
/// So many old copies without work stay for each copy. The next one takes the place of the oldest.
pub(crate) const MAX_KEPT: usize = 2;
/// So many names of each kind stand in the note of an old copy.
const MAX_HELD: usize = 5;
/// For each question of the look at the present copy before `undo` takes it away.
const LOOK_TIME: Duration = Duration::from_secs(3 * 60);
/// The beginning of the name of an old copy that is being deleted.
const GOING: &str = ".gone-";

/// What a duplicate is made for.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Action {
    Checkpoint,
    Undo,
    /// A test of the last commit, see [`crate::test::copy`]. It is thrown away.
    Test,
}

/// Stored beside `checkpoints/ID/` as `checkpoints/ID.json` (`0600`), so `checkpoints/ID/` holds
/// only the exact duplicated copy tree. Never holds anything from the yard's home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CheckpointNote {
    seq: u64,
    copy: String,
    meta: CopyMetadata,
    #[serde(default)]
    admitted: BTreeMap<String, Vec<String>>,
    /// Only for an old copy that a start has kept. The owner did not ask for this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept: Option<Holds>,
    /// `undo` has kept it, and not a start. Only its number brings it back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    aside: bool,
    /// A start has said that it is there and holds work, see [`tell_of_work`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    told: bool,
    /// A start has named this copy for rotation. Older notes get another warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notice: Option<Notice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Notice {
    /// A start has named the next candidate and its undo command.
    Next,
    /// A start has also named its missing landing and the command to save it.
    Extra,
}

/// What an old copy has that is no work, and that would be gone with it. The names come from the agent,
/// and they are escaped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Holds {
    /// Commits that only a reflog names.
    commits: u64,
    /// What Git ignores, a whole folder as one name.
    ignored: Names,
    /// Folders with nothing in them, which Git does not name at all.
    empty: Names,
    /// What is work, in words. A start refuses then, so only `undo` keeps such a copy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    work: Vec<String>,
    /// Sandyard could not look at everything, so nobody knows what else is there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unclear: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Names {
    count: u64,
    /// The first ones.
    first: Vec<String>,
}

impl Names {
    fn of(names: &[Vec<u8>]) -> Self {
        let first = names.iter().take(MAX_HELD);
        Self {
            count: names.len() as u64,
            first: first.map(|name| escape_untrusted(name, 180)).collect(),
        }
    }

    fn list(&self) -> String {
        let names: Vec<_> = self
            .first
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect();
        let more = self.count.saturating_sub(names.len() as u64);
        match more {
            0 => names.join(", "),
            more => format!("{} and {more} more", names.join(", ")),
        }
    }
}

impl Holds {
    pub(crate) fn new(commits: u64, ignored: &[Vec<u8>], empty: &[Vec<u8>]) -> Self {
        Self {
            commits,
            ignored: Names::of(ignored),
            empty: Names::of(empty),
            ..Self::default()
        }
    }

    pub(crate) fn is_nothing(&self) -> bool {
        self.ignored.count + self.empty.count == 0 && !self.may_be_work()
    }

    /// Whether it can be the only place of somebody's work. The other files do not stop a deletion.
    pub(crate) fn may_be_work(&self) -> bool {
        self.commits > 0 || !self.work.is_empty() || self.unclear
    }

    /// Goes on after "it holds".
    pub(crate) fn text(&self) -> String {
        let mut parts = self.work.clone();
        if self.commits > 0 {
            let commits = count(self.commits, "commit", "commits");
            parts.push(format!("{commits} that no branch names"));
        }
        for (names, one, more) in [
            (
                &self.ignored,
                "entry that Git ignores",
                "entries that Git ignores",
            ),
            (&self.empty, "empty folder", "empty folders"),
        ] {
            if names.count > 0 {
                parts.push(format!(
                    "{} ({})",
                    count(names.count, one, more),
                    names.list()
                ));
            }
        }
        if self.unclear {
            parts.push("something that Sandyard could not read".into());
        }
        let last = parts.pop().unwrap_or_default();
        match parts.is_empty() {
            true => last,
            false => format!("{} and {last}", parts.join(", ")),
        }
    }
}

/// An old copy that is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Kept {
    id: String,
    /// The branch of the owner that it is from, and its commit there.
    pub(crate) branch: String,
    pub(crate) base: String,
    pub(crate) holds: Holds,
    aside: bool,
}

impl Kept {
    fn of(id: String, note: &CheckpointNote) -> Option<Self> {
        Some(Self {
            id,
            branch: note.meta.branch.clone(),
            base: note.meta.base_commit.clone(),
            holds: note.kept.clone()?,
            aside: note.aside,
        })
    }

    /// The command that brings exactly this one back, on its branch.
    pub(crate) fn undo(&self) -> String {
        here(&self.undo_words())
    }

    pub(crate) fn undo_words(&self) -> String {
        format!("sandyard undo --checkpoint {}", self.id)
    }

    /// Goes on after "To get it back, ".
    fn way_back(&self, present: Option<&str>) -> String {
        match present == Some(&*self.branch) {
            true => format!("run `{}`", self.undo()),
            false => format!(
                "go back to the branch {} and run `{}`",
                quoted(&self.branch),
                self.undo()
            ),
        }
    }

    /// For a list of all that is saved.
    pub(crate) fn named(&self) -> String {
        format!("{}, an old copy {}", self.id, self.about())
    }

    /// The command that deletes it for good, for the yard with this layout.
    pub(crate) fn give_up(&self, layout: &YardLayout) -> String {
        give_up(&layout.yard_dir.join(CHECKPOINTS_DIR), &self.id)
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    fn about(&self) -> String {
        // These words were saved by `undo`. Even a count of commits described
        // as "not landed" by an older version belongs to that moment.
        let when = if self.holds.work.is_empty() {
            ""
        } else {
            " when it was kept"
        };
        format!(
            "from the branch {}, with {}{when}",
            quoted(&self.branch),
            self.holds.text()
        )
    }
}

/// What `undo` has done.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Undone {
    id: String,
    /// Advice about the previous copy and notices of removed copies, never part of a checkpoint note. An older
    /// service did not check for deliveries when restoring a checkpoint.
    #[serde(default)]
    deliveries: Option<Vec<String>>,
    /// It was an old copy that was kept for this branch.
    old_copy: Option<String>,
    /// A landing that it has finished first.
    finished: Option<LandResult>,
    /// The copy that was there, if it is kept.
    kept: Option<Kept>,
    /// The other old copies still there, the oldest first.
    others: Vec<Kept>,
    /// The branch of the owner.
    present: Option<String>,
}

impl Undone {
    fn text(&self, yard: &YardId) -> String {
        let what = match &self.old_copy {
            Some(branch) => {
                "the old copy that was kept for the branch ".to_owned() + &quoted(branch)
            }
            None => format!("checkpoint {}", self.id),
        };
        let mut text = format!(
            "Restored {what} of yard {yard}. Run `{}` before `{}`.\n",
            here("sandyard diff"),
            here("sandyard land"),
        );
        let present = self.present.as_deref();
        match &self.deliveries {
            Some(lines) => {
                for line in lines {
                    text += &format!(
                        "{}.\n",
                        crate::escape::escape_already_escaped(line, usize::MAX)
                    );
                }
            }
            None => text += "Sandyard could not check the previous copy for earlier deliveries.\n",
        }
        if let Some(kept) = &self.kept {
            text += &format!(
                "The copy that was there is kept, because it holds {}. To get it back, {}.\n",
                kept.holds.text(),
                kept.way_back(present),
            );
        }
        for other in self
            .others
            .iter()
            .filter(|other| present == Some(&*other.branch))
        {
            text += &format!(
                "There is also an old copy {}. To get it back, {}.\n",
                other.about(),
                other.way_back(present)
            );
        }
        text
    }
}

/// What is saved in a yard.
#[derive(Debug)]
pub(crate) struct Saved {
    /// All of it, also what does not stop a deletion.
    pub(crate) all: u64,
    /// The checkpoints of the owner, and the old copies with commits or other work.
    pub(crate) may_be_work: u64,
    /// The newest one of these: the owner's folder that it is from, its number, and what it is, if
    /// it is an old copy.
    pub(crate) newest: Option<(PathBuf, String, Option<Kept>)>,
    /// The old copies that hold no work.
    pub(crate) no_work: Vec<Kept>,
    /// The old copies that can hold work.
    pub(crate) old_work: Vec<Kept>,
    /// The landings of old copies that count as saved, because a branch or tag of the owner has them.
    pub(crate) held: Vec<Claim>,
    /// The old copies to which a commit was delivered, or that could not be asked about one. Each can
    /// hold its last copy, so nothing offers a command that deletes them.
    pub(crate) delivers: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DiskUsage {
    pub(crate) bytes: u64,
    pub(crate) entries: u64,
}

/// Saves the copy of the stopped yard of this place.
pub fn run_checkpoint_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    crate::run::clean_up(paths);
    let project = yards::identify_project(project.unwrap_or(Path::new(".")))?;
    let (layout, lock) = yards::lock_existing_yard(paths, &project, None, yard)?;
    cleanup_interrupted(&layout, &lock)?;
    let (copy_dir, meta) = inspect_copy_for_checkpoint(&layout, &project)?;
    let disk_reserve = load_disk_reserve(paths, &layout)?;
    let usage = walk_usage(&copy_dir)?;
    let explained = |refusal| with_old_copies(refusal, &layout, None);
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Checkpoint)
        .map_err(explained)?;
    warn_about_old_lock(&copy_dir, &meta.branch);
    drop((copy_dir, lock));

    let id =
        offline::checkpoint(paths, &layout.yard_id, &project.worktree_root).map_err(explained)?;
    say(&saved_checkpoint(&id, &layout.yard_id));
    // A Ctrl-C after the end of the service ends the command only now, once the owner has read it.
    terminal::end_if_asked();
    Ok(())
}

fn saved_checkpoint(id: &str, yard: &YardId) -> String {
    format!("Saved checkpoint {id} of yard {yard}.\n")
}

/// Brings a checkpoint of a stopped yard back, exactly, and clears any earlier `diff` review state. It
/// is the newest one, or the one with the number `asked`.
pub fn run_undo_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    asked: Option<u64>,
) -> SandyardResult<()> {
    run_undo_with(paths, project, yard, asked, offline::undo)
}

/// What the owner reads when `checkpoint` or `undo` was asked to end and its answer is not whole. Only a
/// whole answer says what the offline yard has done. `ended` is false when there is no reply at all.
pub(crate) fn stopped(action: Action, yard: &YardId, ended: bool) -> String {
    let what = match action {
        Action::Undo => format!(
            "Stopped. Sandyard could not confirm whether it restored the copy of yard {yard}. If the copy \
             is available, run `{}`, and run `sandyard prune` to look for kept copies.",
            here("sandyard diff"),
        ),
        _ => format!(
            "Stopped. Sandyard could not confirm whether the checkpoint of yard {yard} was saved."
        ),
    };
    match ended {
        true => what,
        false => format!(
            "{what} Cleanup may be incomplete. The next checkpoint or undo will retry cleanup when it can \
             lock the yard."
        ),
    }
}

fn run_undo_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    asked: Option<u64>,
    run_offline: impl FnOnce(&SandyardPaths, &YardId, &Path, Option<u64>) -> SandyardResult<Undone>,
) -> SandyardResult<()> {
    crate::run::clean_up(paths);
    let project = yards::identify_project(project.unwrap_or(Path::new(".")))?;
    let (layout, lock) = yards::lock_existing_yard(paths, &project, None, yard)?;
    cleanup_interrupted(&layout, &lock)?;
    let copy_name = copy_dir_name(&layout)?;
    let meta = inspect_copy_for_undo(&layout, &project)?;
    // Without the review, which `undo` clears, nobody could see any more that it has landed.
    if let Some(there) = land::finish_locked(&layout, &lock)? {
        say(&land::already_landed(&there));
    }
    let chosen = choose(&layout, copy_name, &meta, asked)?;
    let disk_reserve = load_disk_reserve(paths, &layout)?;
    let usage = walk_usage(&chosen.dir)?;
    let seq = chosen.note.seq;
    let explained = |refusal| with_old_copies(refusal, &layout, Some(seq));
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Undo)
        .map_err(explained)?;
    warn_about_old_lock(&chosen.dir, &chosen.note.meta.branch);
    drop((chosen, lock));

    let undone = run_offline(paths, &layout.yard_id, &project.worktree_root, Some(seq))
        .map_err(explained)?;
    if let Some(there) = &undone.finished {
        say(&land::already_landed(there));
    }
    say(&undone.text(&layout.yard_id));
    // As after `checkpoint`.
    terminal::end_if_asked();
    Ok(())
}

/// Called inside `internal-offline` while holding `lock` and inside the verified service cgroup.
pub(crate) fn checkpoint_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<String> {
    service::verify_active_cgroup_limits(limits)?;
    cleanup_interrupted(layout, lock)?;

    let copy_name = copy_dir_name(layout)?;
    let (copy_dir, mut meta) = inspect_copy_for_checkpoint(layout, project)?;
    let admitted = admit::read_admissions(layout)?;
    let disk_reserve = load_disk_reserve(paths, layout)?;
    let usage = walk_usage(&copy_dir)?;
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Checkpoint)?;

    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let checkpoints_checked = ensure_private_dir(&checkpoints_path)?;
    let checkpoints_fd = File::from(checkpoints_checked.into_fd());

    let existing = list_checkpoints(&checkpoints_fd, &checkpoints_path)?;
    let next_seq = existing
        .iter()
        .map(|entry| entry.note.seq)
        .max()
        .unwrap_or(0)
        .max(last_number(layout)?)
        .checked_add(1)
        .ok_or_else(|| refuse("Too many checkpoints in this yard."))?;
    let id = format_id(next_seq);
    let stage_name = format!(".tmp-{id}");
    let scratch_path = checkpoints_path.join(SCRATCH_DIR);

    let work = || {
        mkdir(&checkpoints_fd, Path::new(&stage_name))
            .map_err(error)
            .map_err(at(&checkpoints_path.join(&stage_name)))?;
        ensure_private_dir(&scratch_path)?;
        let stage_dir = open_checked_dir(&checkpoints_path, Path::new(&stage_name))?;
        duplicate_with_reserve(
            copy_dir,
            stage_dir,
            &layout.copy_dir,
            &layout.yard_dir,
            disk_reserve,
            limits,
            binary,
            &scratch_path,
            Action::Checkpoint,
        )?;
        meta.invalidate_review();
        let note = CheckpointNote {
            seq: next_seq,
            copy: copy_name.to_owned(),
            meta,
            admitted,
            kept: None,
            aside: false,
            told: false,
            notice: None,
        };
        let note_bytes = serde_json::to_vec(&note).map_err(refuse)?;
        if note_bytes.len() as u64 > MAX_NOTE_BYTES {
            return Err(refuse("Checkpoint metadata is too large."));
        }
        let tmp_note_name = format!(".tmp-{id}.json");
        write_private_file(
            &checkpoints_fd,
            &tmp_note_name,
            &note_bytes,
            &checkpoints_path,
        )?;
        take_new_number(layout, &checkpoints_fd, &id)?;
        rename_new(&checkpoints_fd, &stage_name, &checkpoints_fd, &id)
            .map_err(at(&checkpoints_path.join(&id)))?;
        fs::rename(
            pinned(&checkpoints_fd).join(&tmp_note_name),
            pinned(&checkpoints_fd).join(format!("{id}.json")),
        )
        .map_err(error)
        .map_err(at(&checkpoints_path.join(format!("{id}.json"))))?;
        sync_dir(&checkpoints_fd)?;
        Ok(id.clone())
    };

    let yard = &layout.yard_id;
    clean_after(layout, lock, work(), |id| saved_checkpoint(id, yard))
}

/// Called inside `internal-offline` while holding `lock` and inside the verified service cgroup.
pub(crate) fn undo_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    asked: Option<u64>,
) -> SandyardResult<Undone> {
    service::verify_active_cgroup_limits(limits)?;
    let place = (paths, project, layout, lock);
    exchange_with_saved(place, limits, binary, asked, &mut |_| Ok(()))
}

/// `after` hears of each step, so that a test can end there.
fn exchange_with_saved(
    (paths, project, layout, lock): (&SandyardPaths, &ProjectIdentity, &YardLayout, &YardLock),
    limits: &YardLimits,
    binary: &KeptNono,
    asked: Option<u64>,
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
) -> SandyardResult<Undone> {
    cleanup_interrupted(layout, lock)?;

    let copy_name = copy_dir_name(layout)?;
    let mut current_meta = inspect_copy_for_undo(layout, project)?;
    // The command has done this already, but it had to give the lock away in between.
    let finished = land::finish_locked(layout, lock)?;
    if finished.is_some() {
        current_meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    }
    let current_admitted = admit::read_admissions(layout)?;
    let Chosen {
        id,
        dir: checkpoint_dir,
        note,
        present,
    } = choose(layout, copy_name, &current_meta, asked)?;

    let disk_reserve = load_disk_reserve(paths, layout)?;
    let usage = walk_usage(&checkpoint_dir)?;
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Undo)?;
    // The present copy goes, and what has landed from it is maybe on another disk than the yard.
    let late = &mut || land::slow(land::COPY_STAYS);
    land::before_copies_go(std::slice::from_ref(layout), None, late)
        .map_err(|e| with_unchanged_hint(e, Action::Undo))?;
    // The restored note gets this, so the next `undo` does not wait for the same landing again.
    if let Some(landed) = &mut current_meta.landed {
        landed.on_disk = true;
    }

    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let stage_path = next_copy(layout);
    let stage_name = stage_path.file_name().unwrap_or_default().to_owned();
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let scratch_path = checkpoints_path.join(SCRATCH_DIR);

    let work = || {
        ensure_private_dir(&scratch_path)?;
        let (holds, mut deliveries) =
            what_it_holds(layout, &current_meta, limits, binary, &scratch_path)?;
        mkdir(&yard_fd, Path::new(&stage_name))
            .map_err(error)
            .map_err(at(&stage_path))?;
        let stage_dir = open_checked_dir(&layout.yard_dir, Path::new(&stage_name))?;
        let checkpoint_path = checkpoint_dir.path().to_path_buf();
        duplicate_with_reserve(
            checkpoint_dir,
            stage_dir,
            &checkpoint_path,
            &layout.yard_dir,
            disk_reserve,
            limits,
            binary,
            &scratch_path,
            Action::Undo,
        )?;
        after(Step::Duplicated)?;

        // All of these have the inode of the new copy in their names, so `update::finish_exchange`
        // finishes everything on the next lock, even if this process is killed right after
        // `RENAME_EXCHANGE`. Before it they are only leftovers.
        let old_copy = note.kept.as_ref().map(|_| note.meta.branch.clone());
        if old_copy.is_some() {
            // It is the agent's copy again. Once more here, it would take the place of another one.
            let back = waiting(layout, &stage_path, BACK)?;
            let name = back.file_name().and_then(|name| name.to_str());
            let name = name.ok_or_else(|| refuse("No name."))?;
            write_private_file(&yard_fd, name, id.as_bytes(), &layout.yard_dir)?;
        }
        let (kept, mut others) = match holds.is_nothing() {
            true => (None, kept_copies(layout)?),
            false => {
                let note = waiting(layout, &stage_path, KEPT)?;
                let (kept, others) = prepare_keeping(layout, &note, holds, true)?;
                (Some(kept), others)
            }
        };
        others.retain(|other| other.id != id);
        if note.admitted != current_admitted {
            // Only the saved record can say which files of the restored copy may be replaced.
            let history = merge_admissions(&current_admitted, &note.admitted);
            admit::remember(&yard_fd, layout, &history)?;
            let pending = waiting(layout, &stage_path, "admitted")?;
            let name = pending.file_name().and_then(|name| name.to_str());
            let name = name.ok_or_else(|| refuse("No name."))?;
            let bytes = serde_json::to_vec(&note.admitted).map_err(refuse)?;
            write_private_file(&yard_fd, name, &bytes, &layout.yard_dir)?;
        }
        let restored_meta = restored_note(note.meta, current_meta);
        yards::write_copy_metadata(&waiting(layout, &stage_path, MERGED)?, &restored_meta)?;

        // Re-verify right before the atomic exchange that `copy_dir` (if present) is still a real
        // directory owned by us and not a link.
        if yards::optional(&yard_fd, copy_name)?.is_some() {
            open_checked_dir(&layout.yard_dir, Path::new(copy_name))?;
        }
        exchange_copies(layout, &stage_path)?;
        after(Step::Exchanged)?;

        finish_exchange(layout)?;
        after(Step::Noted)?;
        sync_dir(&yard_fd)?;
        invalidate_review_repo(paths, layout, lock)?;
        if kept.as_ref().is_some_and(|copy| !copy.holds.may_be_work())
            && let Some(lines) = &mut deliveries
        {
            // Only a start can give a warning or use up the extra turn.
            let deleted = rotate(layout, None, &mut |line| {
                lines.push(line.trim_end_matches('.').into())
            });
            others.retain(|other| !deleted.contains(&other.id));
        }
        Ok(Undone {
            id,
            deliveries,
            old_copy,
            finished,
            kept,
            others,
            present,
        })
    };

    clean_after(layout, lock, work(), |undone| undone.text(&layout.yard_id))
}

/// Always try cleanup. Its failure must not hide either the original error or the completed work.
fn clean_after<T>(
    layout: &YardLayout,
    lock: &YardLock,
    result: SandyardResult<T>,
    done: impl FnOnce(&T) -> String,
) -> SandyardResult<T> {
    let clean = cleanup_interrupted(layout, lock);
    let value = result?;
    clean.map_err(|mut e| {
        e.message = format!("{}Cleanup failed. {}", done(&value), e.message);
        e.with_hint("Sandyard tries cleanup again before the next checkpoint or undo.")
    })?;
    Ok(value)
}

/// What would be gone with the present copy. `undo` never refuses because of it, so whatever cannot be
/// read is a reason to keep the copy.
fn what_it_holds(
    layout: &YardLayout,
    meta: &CopyMetadata,
    limits: &YardLimits,
    binary: &KeptNono,
    scratch: &Path,
) -> SandyardResult<(Holds, Option<Vec<String>>)> {
    // The agent can have the owner's present commit already, and that is no work.
    let head = branch_and_commit(&meta.place).ok().map(|(_, head)| head);
    let eye = Eye {
        layout,
        limits,
        binary,
        scratch,
        // The service has fifteen minutes for all of it.
        time_limit: LOOK_TIME,
        also: head.as_deref(),
        // The landing is in the note by now.
        landed: None,
    };
    let mut holds = Holds::default();
    let mut deliveries = None;
    match eye.look(&mut 0) {
        Ok(look) => {
            deliveries = Some(delivery_advice(&look.deliveries));
            holds.commits = look.unnamed;
            holds.work = work_lines(&Look {
                // These two have words of their own here.
                unnamed: 0,
                taken_back: None,
                more_places: false,
                places: vec![],
                ..look
            });
        }
        Err(_) => holds.unclear = true,
    }
    if let Some(gone) = land::landed_gone(meta) {
        if let Some(lines) = &mut deliveries {
            lines.push(gone.advice());
        }
        match eye.landed_here(meta, &gone) {
            Ok(0) => (),
            Ok(n) => holds
                .work
                .push(format!("{} that had landed", count(n, "commit", "commits"))),
            Err(_) => holds.unclear = true,
        }
    }
    let preset = yards::preset_of(layout)?.map(presets::get_preset);
    let preset = preset.transpose()?;
    match leaves(&eye, preset.as_ref(), &admit::read_admissions(layout)?) {
        Ok(leaves) => {
            holds.ignored = Names::of(&leaves.ignored);
            holds.empty = Names::of(&leaves.empty);
        }
        Err(_) => holds.unclear = true,
    }
    Ok((holds, deliveries))
}

/// The note of the checkpoint, with what the present one knows about the owner's project and
/// copy history. Undo restores files, not run history.
pub(crate) fn restored_note(mut saved: CopyMetadata, mut current: CopyMetadata) -> CopyMetadata {
    // The restored copy still has its saved base. A later landing can speak for
    // both tips only when a branch made at its tip also recovers the saved one.
    // An old copy put aside by undo already has its own, unmodified note.
    if let (Some(then), Some(now)) = (&saved.landed, &current.landed)
        && !land::is_nothing(then)
        && !land::is_nothing(now)
        && then.to != now.to
        && land::check_note(&saved).is_ok()
        && land::check_note(&current).is_ok()
        && !SafeGit::owner(&current.place)
            .args([
                "rev-list",
                "--max-count=1",
                &then.to,
                "--not",
                &now.to,
                "--",
            ])
            .read()
            .is_ok_and(|out| out.is_empty())
    {
        current.landed = None;
    }
    saved.invalidate_review();
    saved.landing_started = current.landing_started;
    saved.landing_unsure = current.landing_unsure;
    saved.last_run = current.last_run;
    // Also when there is none. The one of the checkpoint would say that an older landing was the last.
    saved.last_landing = current.last_landing;
    // What has landed since then can be nowhere else one day, although this copy does not have it.
    // Nothing is between two same ends, so such a note does not hide the one of the checkpoint.
    let (landing, none) = match current.landed {
        Some(landed) if land::is_nothing(&landed) => (None, Some(landed)),
        landed => (landed, None),
    };
    saved.landed = landing.or(saved.landed).or(none);
    saved
}

/// A rewrite can leave every file of the landing on a branch. Only for old copies,
/// and only after the ordinary check for the commits themselves found them missing.
/// A tag at a different commit or the same tree on an unrelated branch is no proof.
pub(crate) fn tree_arrived(meta: &CopyMetadata) -> bool {
    arrived_in(meta).is_some()
}

/// The commit on a branch that has the files of the landing.
fn arrived_in(meta: &CopyMetadata) -> Option<String> {
    let landed = meta.landed.as_ref()?;
    land::check_note(meta).ok()?;
    let tip = format!("{}^{{tree}}", landed.to);
    let git = || SafeGit::owner(&meta.place);
    let tree = git().args(["rev-parse", "--verify", &tip]).read().ok()?;
    let tree = tree.trim_ascii();
    if tree.len() != 40 || !tree.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    // rev-list writes a "commit …" header and then just the tree number on its own line.
    let output = git()
        .args([
            "rev-list",
            "--format=%T",
            "--ancestry-path",
            "--branches",
            "--not",
            &landed.from,
            "--",
        ])
        .read()
        .ok()?;
    let mut commit = None;
    for line in output.split(|b| *b == b'\n') {
        if let Some(number) = line.strip_prefix(b"commit ") {
            commit = std::str::from_utf8(number).ok();
        } else if line == tree {
            return commit.map(str::to_owned);
        }
    }
    None
}

/// The files have not changed since the old copy was kept, but the owner's branches
/// and tags can have moved. Ask once per worktree, then count only missing landings.
/// The answer belongs to this look only. Never write it into the old note.
fn lost_landings(entries: &[StoredCheckpoint]) -> BTreeMap<String, land::Gone> {
    lost_and_held(entries).0
}

/// The same, and the commits that a branch or tag holds for the others.
fn lost_and_held(entries: &[StoredCheckpoint]) -> (BTreeMap<String, land::Gone>, Vec<Claim>) {
    let mut groups = BTreeMap::new();
    for entry in entries {
        let meta = &entry.note.meta;
        if let Some(landed) = &meta.landed
            && !land::is_nothing(landed)
        {
            let place = &meta.place;
            let key = (&place.worktree, &place.git_dir, &place.common_dir);
            groups
                .entry(key)
                .or_insert_with(Vec::new)
                .push((entry, landed.to.as_str()));
        }
    }
    let mut lost = BTreeMap::new();
    let mut held = vec![];
    for group in groups.values() {
        let missing = land::unkept(&group[0].0.note.meta, group.iter().map(|&(_, tip)| tip));
        for &(entry, tip) in group {
            let meta = &entry.note.meta;
            let there = !missing.contains_key(tip) && land::check_note(meta).is_ok();
            let arrived = match there {
                true => Some(tip.to_owned()),
                false => entry.note.kept.as_ref().and_then(|_| arrived_in(meta)),
            };
            let owned = Owned {
                landed: arrived.into_iter().collect(),
                ..Owned::default()
            };
            match Claim::all(meta, &owned) {
                Ok(claims) if !claims.is_empty() => held.extend(claims),
                _ => {
                    if let Some(gone) = land::landed_gone(meta) {
                        lost.insert(entry.id.clone(), gone);
                    }
                }
            }
        }
    }
    (lost, held)
}

/// Everything that is saved in a yard. Report lost landings separately so that
/// neither a newer checkpoint nor a limit on the number of names can hide one.
pub(crate) fn checkpoint_summary(
    layout: &YardLayout,
    advice: &mut String,
) -> SandyardResult<Option<Saved>> {
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? else {
        return Ok(None);
    };
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    private(&checkpoints_fd).map_err(at(&checkpoints_path))?;
    let mut saved = Saved {
        all: 0,
        may_be_work: 0,
        newest: None,
        no_work: vec![],
        old_work: vec![],
        held: vec![],
        delivers: BTreeSet::new(),
    };
    let entries = list_checkpoints(&checkpoints_fd, &checkpoints_path)?;
    let (lost, held) = lost_and_held(&entries);
    saved.held = held;
    for StoredCheckpoint { id, mut note } in entries {
        saved.all += 1;
        // An old copy whose worktree has nothing at its place and no Git folder, as after `git
        // worktree remove` or when the whole project is deleted, asks nothing about what landed
        // from it or was given to it. A worktree that was moved, or whose disk is not mounted now,
        // still has its Git folder. An empty folder or any other error keeps the yard too.
        let place = &note.meta.place;
        let gone = note.kept.is_some()
            && [&place.worktree, &place.git_dir].into_iter().all(|path| {
                (path.symlink_metadata()).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            });
        if let Some(gone) = lost.get(&id).filter(|_| !gone) {
            let kind = if let Some(holds) = &mut note.kept {
                holds.work.push("a landing to check".into());
                "Old copy"
            } else {
                "Checkpoint"
            };
            *advice += &format!(" {kind} {id} records {}.", gone.advice());
        }
        // What you gave to an old copy can be its last copy, as for the present one. `delete` asks
        // about each right before the yard goes, see `delete::witness`.
        let meta = &note.meta;
        let given = meta.given.iter().chain(&meta.offers);
        let delivered: Vec<_> = given.filter(|c| **c != meta.base_commit).cloned().collect();
        // No command deletes such a copy, also when nothing is asked about it.
        if note.kept.is_some() && !delivered.is_empty() {
            saved.delivers.insert(id.clone());
        }
        if let Some(holds) = note.kept.as_mut().filter(|_| !gone) {
            let meta = &note.meta;
            let owned = Owned {
                delivered,
                ..Owned::default()
            };
            match Claim::all(meta, &owned) {
                Ok(claims) => {
                    if !claims.is_empty() {
                        saved.delivers.insert(id.clone());
                    }
                    saved.held.extend(claims);
                }
                Err(_) => {
                    saved.delivers.insert(id.clone());
                    holds.work.push("a delivery to check".into());
                }
            }
        }
        match Kept::of(id.clone(), &note) {
            // Such files do not stop the deletion of the agent's present copy either.
            Some(kept) if !kept.holds.may_be_work() => saved.no_work.push(kept),
            kept => {
                saved.may_be_work += 1;
                saved.old_work.extend(kept.clone());
                saved.newest = Some((note.meta.place.worktree, id, kept));
            }
        }
    }
    Ok((saved.all > 0).then_some(saved))
}

/// How many entries [`checkpoint_summary`] passes over: unfinished ones and names that are no text.
pub(crate) fn unfinished_entries(layout: &YardLayout) -> SandyardResult<u64> {
    let store = child(&anchor(&layout.yard_dir)?, Path::new(CHECKPOINTS_DIR)).map_err(error)?;
    let mut found = 0;
    for entry in fs::read_dir(pinned(&store)).map_err(error)? {
        let name = entry.map_err(error)?.file_name();
        found += u64::from(name.to_str().is_none_or(|name| name.starts_with('.')));
    }
    Ok(found)
}

/// Removes unfinished `.tmp-*` / `.scratch` checkpoint files and any leftover `copy-*.swap*`
/// staging folders under the held yard lock. Never touches finished checkpoints or live copies.
/// A saved folder without its note stays, unless [`is_unfinished`] is sure or it is empty: its note can
/// have been lost or moved, and [`list_checkpoints`] names it.
pub(crate) fn cleanup_interrupted(layout: &YardLayout, lock: &YardLock) -> SandyardResult<()> {
    if lock.lock_path() != layout.yard_dir.join(".lock") {
        return Err(refuse("Wrong yard lock."));
    }
    for copy_layout in yards::copies(layout)? {
        finish_exchange(&copy_layout)?;
        remove_unfinished(&copy_layout);
    }
    // Also clean the leftovers of `layout.copy_dir` itself in case it had no live `copy-*` yet.
    finish_exchange(layout).ok();
    remove_unfinished(layout);

    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? else {
        return Ok(());
    };
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    private(&checkpoints_fd).map_err(at(&checkpoints_path))?;

    let names = yards::names(&checkpoints_fd)?;
    // The folder goes before the name that tells what it is.
    for name in &names {
        // The names are sorted under the yard lock. Only an unmatched
        // temporary note calls for another look before deleting a folder.
        if parse_id(name).is_some()
            && names.binary_search(&format!(".tmp-{name}.json")).is_ok()
            && names.binary_search(&format!("{name}.json")).is_err()
            && is_unfinished(&checkpoints_fd, &checkpoints_path, name)
                .map_err(at(&checkpoints_path.join(name)))?
        {
            remove_child(&checkpoints_fd, Path::new(name))
                .map_err(at(&checkpoints_path.join(name)))?;
        }
    }
    for name in names.iter().filter(|name| name.starts_with('.')) {
        remove_child(&checkpoints_fd, Path::new(name)).map_err(at(&checkpoints_path.join(name)))?;
    }

    let remaining = yards::names(&checkpoints_fd)?;
    let set: HashSet<&str> = remaining.iter().map(String::as_str).collect();
    for name in &remaining {
        if let Some(stem) = name.strip_suffix(".json") {
            if parse_id(stem).is_some() && !set.contains(stem) {
                remove_child(&checkpoints_fd, Path::new(name))
                    .map_err(at(&checkpoints_path.join(name)))?;
            }
        } else if parse_id(name).is_some() && !set.contains(format!("{name}.json").as_str()) {
            // This removes only an empty folder.
            let _ = fs::remove_dir(pinned(&checkpoints_fd).join(name));
        }
    }

    if yards::names(&checkpoints_fd)?.is_empty() {
        drop(checkpoints_fd);
        remove_child(&yard_fd, Path::new(CHECKPOINTS_DIR)).map_err(at(&checkpoints_path))?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static FAIL_NOTE_LOOKUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the folder `id` is from a `checkpoint` that ended before its last step: its note is still at
/// the first name. An old copy has such a file too while [`mark_notice`] writes, but that one says what it is.
/// When the file cannot be read, nobody knows, and it must stay for the next look.
fn is_unfinished(store: &File, path: &Path, id: &str) -> SandyardResult<bool> {
    let (first, last) = (format!(".tmp-{id}.json"), format!("{id}.json"));
    #[cfg(test)]
    if id == "000001" && FAIL_NOTE_LOOKUP.replace(false) {
        return Err(error(std::io::Error::from_raw_os_error(libc::EIO)));
    }
    if yards::optional(store, &last)?.is_some() || yards::optional(store, &first)?.is_none() {
        return Ok(false);
    }
    let note = read_note(store, &first, &path.join(&first)).map_err(|mut e| {
        let hint = e.hint.take().unwrap_or_default();
        e.with_hint(format!(
            "{hint} If the file is damaged, move the folder {id} beside it to a folder of your own, and \
             then run the command again."
        ))
    })?;
    Ok(parse_id(id) == Some(note.seq) && note.kept.is_none())
}

// ---------------------------------------------------------------------------
// Copy, checkpoint, and metadata inspection
// ---------------------------------------------------------------------------

fn copy_dir_name(layout: &YardLayout) -> SandyardResult<&str> {
    layout
        .copy_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| s.starts_with("copy-") && !s.contains('.'))
        .ok_or_else(|| refuse("Invalid copy name."))
}

pub(crate) fn inspect_copy_for_checkpoint(
    layout: &YardLayout,
    project: &ProjectIdentity,
) -> SandyardResult<(CheckedDir, CopyMetadata)> {
    let copy_name = copy_dir_name(layout)?;
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    if yards::optional(&yard_fd, copy_name)?.is_none() {
        return Err(no_copy_here(&layout.yard_id));
    }
    let copy_dir = open_checked_dir(&layout.yard_dir, Path::new(copy_name))?;
    let meta = land::read_note(&layout.copy_meta_file)?;
    if meta.place.worktree != project.worktree_root {
        return Err(refuse("The copy belongs to another worktree."));
    }
    Ok((copy_dir, meta))
}

fn inspect_copy_for_undo(
    layout: &YardLayout,
    project: &ProjectIdentity,
) -> SandyardResult<CopyMetadata> {
    let copy_name = copy_dir_name(layout)?;
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    if yards::optional(&yard_fd, copy_name)?.is_none() {
        return Err(no_copy_here(&layout.yard_id));
    }
    let _ = open_checked_dir(&layout.yard_dir, Path::new(copy_name))?;
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    if meta.place.worktree != project.worktree_root {
        return Err(refuse("The copy belongs to another worktree."));
    }
    Ok(meta)
}

fn no_copy_here(yard: &YardId) -> Refusal {
    refuse(format!("The yard {yard} has no copy of this worktree.")).with_hint(start_first())
}

struct StoredCheckpoint {
    id: String,
    note: CheckpointNote,
}

fn format_id(seq: u64) -> String {
    format!("{seq:06}")
}

fn parse_id(raw: &str) -> Option<u64> {
    if raw.len() < 6 || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = raw.parse::<u64>().ok().filter(|&n| n > 0)?;
    (format_id(seq) == raw).then_some(seq)
}

/// The last number of all yards of this user, in the folder above them. A deleted yard takes its own
/// last number with it, and a new yard of the same name must never give it again: an old message
/// names a checkpoint by its number, and a printed line by its path.
pub(crate) const ALL_NUMBERS: &str = ".checkpoint-number";

/// Zero in a yard that never had a saved state, or that is from before this file. Also above the
/// last number of every yard before it, see [`ALL_NUMBERS`].
fn last_number(layout: &YardLayout) -> SandyardResult<u64> {
    let own = number_in(&layout.yard_dir, LAST_NUMBER)?;
    Ok(own.max(number_in(&above_all_yards(&layout.yard_dir)?, ALL_NUMBERS)?))
}

fn above_all_yards(yard_dir: &Path) -> SandyardResult<PathBuf> {
    let above = yard_dir.parent().and_then(Path::parent).map(Path::to_owned);
    above.ok_or_else(|| refuse("No folder above the yards."))
}

fn number_in(dir: &Path, name: &str) -> SandyardResult<u64> {
    let yard = anchor(dir)?;
    let read = || {
        let file = match child(&yard, Path::new(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            file => file.map_err(error)?,
        };
        yards::regular(&file)?;
        let mut text = String::new();
        File::open(pinned(&file))
            .and_then(|file| file.take(100).read_to_string(&mut text))
            .map_err(error)?;
        let damaged = refuse("The last number of a checkpoint is not readable.");
        let damaged = damaged.with_hint(format!(
            "{:?}: write the highest checkpoint number that Sandyard has given into this file, as \
             six digits such as 000042, or a higher one, and run the command again.",
            dir.join(name)
        ));
        parse_id(&text).ok_or(damaged)
    };
    read().map_err(at(&dir.join(name)))
}

/// Raises the last number of all yards to the one of this yard, under the lock of all yards.
fn raise_all_numbers(yard_dir: &Path) -> SandyardResult<()> {
    raise_all_numbers_to(yard_dir, number_in(yard_dir, LAST_NUMBER)?)
}

fn raise_all_numbers_to(yard_dir: &Path, own: u64) -> SandyardResult<()> {
    let yards = yard_dir.parent();
    let yards = yards.ok_or_else(|| refuse("No folder of all yards."))?;
    let above = above_all_yards(yard_dir)?;
    yards::under_the_lock_of_all_yards(yards, |_| {
        if own <= number_in(&above, ALL_NUMBERS)? {
            return Ok(());
        }
        let dir = anchor(&above)?;
        let new = format!("{ALL_NUMBERS}.new");
        write_private_file(&dir, &new, format_id(own).as_bytes(), &above)?;
        let place = above.join(ALL_NUMBERS);
        fs::rename(pinned(&dir).join(&new), pinned(&dir).join(ALL_NUMBERS))
            .and_then(|()| File::open(pinned(&dir))?.sync_all())
            .map_err(error)
            .map_err(at(&place))
    })
}

/// The number of a new checkpoint is taken before anybody can see it. 0.4 does not know the file with the
/// last number and would give one twice, so before that every note of the yard tells it to refuse.
fn take_new_number(layout: &YardLayout, store: &File, id: &str) -> SandyardResult<()> {
    yards::mark_used(layout)?;
    let name = ".tmp-number";
    write_private_file(
        store,
        name,
        id.as_bytes(),
        &layout.yard_dir.join(CHECKPOINTS_DIR),
    )?;
    let yard = anchor(&layout.yard_dir)?;
    take_number(store, name, &yard, &layout.yard_dir)?;
    sync_dir(&yard)
}

/// Moves a written number to its place, over the one before it, and raises the one of all yards.
fn take_number(from: &File, name: &str, yard: &File, yard_dir: &Path) -> SandyardResult<()> {
    move_number(from, name, yard, yard_dir)?;
    raise_all_numbers(yard_dir)
}

/// The same without the number of all yards, which needs its lock and a new file.
fn move_number(from: &File, name: &str, yard: &File, yard_dir: &Path) -> SandyardResult<()> {
    match fs::rename(pinned(from).join(name), pinned(yard).join(LAST_NUMBER)) {
        // It is there already, when an earlier command has ended after this step.
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(at(&yard_dir.join(LAST_NUMBER))(error(e)))
        }
        _ => Ok(()),
    }
}

fn read_note(dir: &File, name: &str, path: &Path) -> SandyardResult<CheckpointNote> {
    let read = || {
        let note = child(dir, Path::new(name)).map_err(error)?;
        yards::regular(&note)?;
        let mut bytes = Vec::new();
        File::open(pinned(&note))
            .and_then(|f| f.take(MAX_NOTE_BYTES + 1).read_to_end(&mut bytes))
            .map_err(error)?;
        if bytes.len() as u64 > MAX_NOTE_BYTES {
            return Err(refuse("Checkpoint metadata is too large."));
        }
        serde_json::from_slice(&bytes).map_err(refuse)
    };
    read().map_err(at(path))
}

fn list_checkpoints(
    checkpoints_fd: &File,
    checkpoints_path: &Path,
) -> SandyardResult<Vec<StoredCheckpoint>> {
    let names = yards::names(checkpoints_fd).map_err(at(checkpoints_path))?;
    let set: HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut ids = Vec::new();
    for name in &names {
        if name.starts_with('.') {
            continue;
        }
        if let Some(stem) = name.strip_suffix(".json") {
            if parse_id(stem).is_none() || !set.contains(stem) {
                return Err(at(&checkpoints_path.join(name))(refuse(
                    "Unexpected file in the checkpoints folder.",
                )));
            }
        } else if let Some(seq) = parse_id(name) {
            if !set.contains(format!("{name}.json").as_str()) {
                return Err(refuse("Checkpoint metadata file is missing.").with_hint(format!(
                    "{:?} — Sandyard deletes nothing in this folder. Put its note {name}.json back beside \
                     it, or move the folder to a folder of your own, and then run the command again.",
                    checkpoints_path.join(name)
                )));
            }
            ids.push((seq, name.clone()));
        } else {
            return Err(at(&checkpoints_path.join(name))(refuse(
                "Unexpected entry in the checkpoints folder.",
            )));
        }
    }
    ids.sort_by_key(|(seq, _)| *seq);

    let mut out = Vec::with_capacity(ids.len());
    for (seq, id) in ids {
        let _ = open_checked_dir(checkpoints_path, Path::new(&id))?;
        let note_name = format!("{id}.json");
        let note_path = checkpoints_path.join(&note_name);
        let note = read_note(checkpoints_fd, &note_name, &note_path).map_err(|mut e| {
            let hint = e.hint.take().unwrap_or_default();
            e.with_hint(format!(
                "{hint} If the file is damaged, move first the folder {id} beside it and then the file to \
                 a folder of your own, and then run the command again."
            ))
        })?;
        if note.seq != seq {
            return Err(at(&note_path)(refuse(
                "Checkpoint sequence number does not match its folder.",
            )));
        }
        out.push(StoredCheckpoint { id, note });
    }
    Ok(out)
}

/// What `undo` brings back.
struct Chosen {
    id: String,
    dir: CheckedDir,
    note: CheckpointNote,
    /// The branch of the owner. Without one, for example during a rebase, no old copy fits.
    present: Option<String>,
}

/// The one with the number `asked`, or else the newest one that `undo` may take by itself for this copy:
/// a checkpoint of the owner, or an old copy that a start has kept for the branch on which the owner is
/// now. On another branch the next start would only put a new copy in its place again.
fn choose(
    layout: &YardLayout,
    copy_name: &str,
    present: &CopyMetadata,
    asked: Option<u64>,
) -> SandyardResult<Chosen> {
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut all = vec![];
    if let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? {
        private(&checkpoints_fd).map_err(at(&checkpoints_path))?;
        all = list_checkpoints(&checkpoints_fd, &checkpoints_path)?;
        all.retain(|entry| entry.note.copy == copy_name);
    }
    let branch = branch_and_commit(&present.place).ok();
    let branch = branch.map(|(branch, _)| branch);
    let fits =
        |note: &CheckpointNote| note.kept.is_none() || branch.as_ref() == Some(&note.meta.branch);
    let yard = &layout.yard_id;
    // Those that can come back, for the case that the chosen one is broken.
    let sound = all
        .iter()
        .filter(|entry| fits(&entry.note) && land::check_note(&entry.note.meta).is_ok());
    let sound = sound.map(|entry| entry.id.clone()).next_back();
    let kept: Vec<_> = all
        .iter()
        .filter_map(|entry| Kept::of(entry.id.clone(), &entry.note))
        .collect();
    let chosen = match asked {
        None => all
            .into_iter()
            .rfind(|entry| !entry.note.aside && fits(&entry.note))
            .ok_or_else(|| {
                let ways = kept.iter().rev().map(|kept| {
                    format!(
                        "It keeps an old copy for the branch {}. To get it back, {}.",
                        quoted(&kept.branch),
                        kept.way_back(branch.as_deref())
                    )
                });
                let ways: Vec<_> = ways.collect();
                let what = format!("The yard {yard} has no checkpoint for this worktree.");
                refuse(what).with_hint(match ways.is_empty() {
                    true => format!("Save one first with `{}`.", here("sandyard checkpoint")),
                    false => ways.join("\n"),
                })
            })?,
        Some(seq) => {
            let ids: Vec<_> = all.iter().map(|entry| entry.id.clone()).collect();
            let entry = all.into_iter().find(|entry| entry.note.seq == seq);
            let entry = entry.ok_or_else(|| {
                let id = format_id(seq);
                let what = format!("The yard {yard} has no checkpoint {id} for this worktree.");
                refuse(what).with_hint(match ids.is_empty() {
                    true => format!("Save one first with `{}`.", here("sandyard checkpoint")),
                    false => format!("It has {}.", ids.join(", ")),
                })
            })?;
            if !fits(&entry.note) {
                let branch = quoted(&entry.note.meta.branch);
                let what = format!(
                    "Checkpoint {} is an old copy for the branch {branch}.",
                    entry.id
                );
                return Err(refuse(what).with_hint(format!(
                    "On another branch the next start would put a new copy in its place again. Go back \
                     to the branch {branch} first, and then run the same command."
                )));
            }
            entry
        }
    };
    // It becomes the note of the copy.
    land::check_note(&chosen.note.meta)
        .map_err(|e| broken_saved(e, &checkpoints_path, &chosen.id, sound.as_deref()))?;
    land::check_note(present)?;
    Ok(Chosen {
        dir: open_checked_dir(&checkpoints_path, Path::new(&chosen.id))?,
        id: chosen.id,
        note: chosen.note,
        present: branch,
    })
}

/// The way out when the note of one saved state is broken. Nobody has looked at the agent's copy or at
/// each other state, so this says nothing about them, and nothing here may cost more than this one.
/// `other` is the newest one that can come back.
fn broken_saved(e: Refusal, store: &Path, id: &str, other: Option<&str>) -> Refusal {
    let note = store.join(format!("{id}.json"));
    let other = other.map_or(String::new(), |other| {
        let undo = here(&format!("sandyard undo --checkpoint {other}"));
        format!(" To bring another one back, run `{undo}`.")
    });
    e.with_hint(format!(
        "The saved state {id} is broken, and nothing was changed. {}{other} This command deletes only {id}, for good and with all that it holds:\n  {}",
        land::put_back(&note),
        give_up(store, id)
    ))
}

pub(crate) fn quoted(branch: &str) -> String {
    format!("\"{}\"", escape_untrusted(branch.as_bytes(), 300))
}

// ---------------------------------------------------------------------------
// Old copies after a change of branch
// ---------------------------------------------------------------------------

/// The end of the name of a number that waits beside the note of an old copy.
const NUMBER: &str = "number";
/// The same for a second file with the note itself. It becomes `ID.json`, while the first one stays until
/// the old copy has its place.
const SAVED: &str = "saved";

/// Writes the note of an old copy as `waiting`, a file in the yard, before the new copy takes its
/// place. The note counts only once [`finish_keeping`] is done. For undo, also return
/// the others that are kept for this copy, the oldest first.
pub(crate) fn prepare_keeping(
    layout: &YardLayout,
    waiting: &Path,
    holds: Holds,
    aside: bool,
) -> SandyardResult<(Kept, Vec<Kept>)> {
    let mut meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    meta.invalidate_review();
    let store = ensure_private_dir(&layout.yard_dir.join(CHECKPOINTS_DIR))?;
    let store = File::from(store.into_fd());
    // Also after what has no note, so that no name is taken.
    let names = yards::names(&store)?;
    let numbers = names
        .iter()
        .filter_map(|name| parse_id(name.strip_suffix(".json").unwrap_or(name)));
    let next = numbers.max().unwrap_or(0).max(last_number(layout)?);
    let next = next.checked_add(1);
    let note = CheckpointNote {
        seq: next.ok_or_else(|| refuse("Too many checkpoints in this yard."))?,
        copy: copy_dir_name(layout)?.to_owned(),
        meta,
        admitted: admit::read_admissions(layout)?,
        kept: Some(holds),
        aside,
        told: false,
        notice: None,
    };
    let kept = Kept::of(format_id(note.seq), &note).ok_or_else(|| refuse("No old copy."))?;
    let bytes = serde_json::to_vec(&note).map_err(refuse)?;
    // Nobody could read a longer one.
    if bytes.len() as u64 > MAX_NOTE_BYTES {
        return Err(refuse("The note of the old copy is too large."));
    }
    // Before the exchange, as everything that needs a lock or room: a number that is not used
    // then does no harm.
    raise_all_numbers_to(&layout.yard_dir, note.seq)?;
    let yard = anchor(&layout.yard_dir)?;
    // The others wait like the note, so that nothing after the exchange needs room on the disk. The note
    // is the last one, because it says that there is something to finish.
    for (path, bytes) in [
        (&*waiting.with_extension(NUMBER), kept.id.as_bytes()),
        (&*waiting.with_extension(SAVED), &bytes),
        (waiting, &bytes),
    ] {
        let name = path.file_name().and_then(|name| name.to_str());
        let name = name.ok_or_else(|| refuse("The note of the old copy has no name."))?;
        write_private_file(&yard, name, bytes, &layout.yard_dir)?;
    }
    // A start looks at the others after the exchange, when it knows what was kept.
    Ok((
        kept,
        if aside {
            kept_copies(layout)?
        } else {
            Vec::new()
        },
    ))
}

/// `undo` has made an old copy the agent's copy again, and `waiting` has its number. After a sudden end
/// the next command that takes the lock calls this once more, so that the old copy is not there twice.
pub(crate) fn finish_taking_back(layout: &YardLayout, waiting: &Path) -> SandyardResult<()> {
    let id = fs::read_to_string(waiting)
        .map_err(error)
        .map_err(at(waiting))?;
    let seq = parse_id(&id).ok_or_else(|| refuse("The restored copy has no valid number."))?;
    if let Some(store) = yards::optional(&anchor(&layout.yard_dir)?, CHECKPOINTS_DIR)? {
        finish_dropping_in(&store);
        // 0.4 does not know the last number, so by now it can have given this one to a checkpoint.
        // An unreadable note or a failed rename must leave the marker for the next lock.
        if yards::optional(&store, &id)?.is_some() {
            let name = format!("{id}.json");
            let path = layout.yard_dir.join(CHECKPOINTS_DIR).join(&name);
            let note = read_note(&store, &name, &path)?;
            if note.seq == seq && note.copy == copy_dir_name(layout)? && note.kept.is_some() {
                drop_kept(&store, &id)?;
            }
        }
        sync_dir(&store)?;
    }
    fs::remove_file(waiting).map_err(error).map_err(at(waiting))
}

/// Moves the old copy into the checkpoints. The caller holds the lock of the yard, and the new copy is in
/// the place of the old one. After a sudden end the next command that takes the lock calls this once
/// more. The old copy is never copied or deleted.
///
/// Its note is there before it, and `waiting` goes only when both are there. `checkpoint` and `undo` of 0.4
/// clean up before they refuse: they remove a saved copy without a note, and a note without its copy. So
/// at each end the old copy is either beside the agent's copy, where 0.4 does not know its name, or it
/// has its note. When only the note was there and 0.4 has removed it, `waiting` still has all of it.
pub(crate) fn finish_keeping(
    layout: &YardLayout,
    waiting: &Path,
    old: &Path,
) -> SandyardResult<()> {
    let yard = anchor(&layout.yard_dir)?;
    let name = |path: &Path| {
        let name = path.file_name().and_then(|name| name.to_str());
        name.map(str::to_owned).ok_or_else(|| refuse("No name."))
    };
    let (note_name, old_name) = (name(waiting)?, name(old)?);
    let note = read_note(&yard, &note_name, waiting)?;
    let number = name(&waiting.with_extension(NUMBER))?;
    // prepare_keeping has raised the number of all yards already.
    move_number(&yard, &number, &yard, &layout.yard_dir)?;
    let id = format_id(note.seq);
    let store_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let store = File::from(ensure_private_dir(&store_path)?.into_fd());
    ends_here("number")?;
    let last = format!("{id}.json");
    let last_path = store_path.join(&last);
    let folder = yards::optional(&yard, &old_name)?;
    let taken = |what| {
        let (copy, note) = (store_path.join(&id), &last_path);
        Err(refuse(what).with_hint(format!(
            "Nothing is lost: the old copy waits in {old:?}. Move {copy:?} and {note:?} to a folder of \
             your own, whichever of them is there, and run the command again."
        )))
    };
    let is_there = yards::optional(&store, &last)?.is_some();
    if is_there && read_note(&store, &last, &last_path)? != note {
        return taken("Another saved state has the number of the old copy.");
    }
    // This one would otherwise get the note of the old copy, before the move of the old copy fails.
    if folder.is_some() && yards::optional(&store, &id)?.is_some() {
        return taken("Another saved copy has the number of the old copy.");
    }
    // Somebody has removed the old copy by hand. A note alone would look like damage.
    if folder.is_none() && yards::optional(&store, &id)?.is_none() {
        if is_there {
            fs::remove_file(pinned(&store).join(&last))
                .map_err(error)
                .map_err(at(&last_path))?;
        }
        return fs::remove_file(waiting).map_err(error).map_err(at(waiting));
    }
    if !is_there {
        let saved_path = waiting.with_extension(SAVED);
        let saved = name(&saved_path)?;
        let is_whole = || read_note(&yard, &saved, &saved_path).is_ok_and(|saved| saved == note);
        if !is_whole() {
            // It is from a version that did not write it, or 0.4 has removed the note in the store, or
            // a command ended while it wrote this. When the disk is full, the note comes after the old
            // copy, as it did in that version.
            let bytes = serde_json::to_vec(&note).map_err(refuse)?;
            let _ = write_private_file(&yard, &saved, &bytes, &layout.yard_dir);
            ends_here("note again")?;
        }
        if is_whole() {
            rename_new(&yard, &saved, &store, &last).map_err(at(&last_path))?;
            ends_here("note")?;
        }
    }
    // Also when an earlier command has ended between the two: after a loss of power the old copy is
    // never there without its note.
    sync_dir(&store)?;
    if let Some(folder) = folder {
        // Linux moves a folder to another place only for somebody who may write to it, and the
        // agent can have taken this right away.
        let mode = folder.metadata().map_err(error)?.mode();
        if mode & 0o700 != 0o700 {
            fs::set_permissions(pinned(&folder), Permissions::from_mode(mode | 0o700))
                .map_err(error)
                .map_err(at(old))?;
        }
        rename_new(&yard, &old_name, &store, &id).map_err(at(&store_path.join(&id)))?;
        ends_here("copy")?;
    }
    if yards::optional(&store, &last)?.is_none() {
        rename_new(&yard, &note_name, &store, &last).map_err(at(&last_path))?;
        ends_here("note")?;
        sync_dir(&store)?;
        return sync_dir(&yard);
    }
    // After a loss of power, too, the old copy is in its place before nothing says any more that it moves.
    sync_dir(&store)?;
    fs::remove_file(waiting)
        .map_err(error)
        .map_err(at(waiting))?;
    ends_here("end")?;
    sync_dir(&yard)
}

/// A test can end [`finish_keeping`] after each change on the disk.
#[cfg(test)]
fn ends_here(change: &str) -> SandyardResult<()> {
    tests::STEPS.with_borrow_mut(|steps| steps.push(change.into()));
    tests::AT_A_CHANGE.with_borrow(|look| look.iter().for_each(|look| look()));
    match tests::CHANGES_LEFT.get() {
        Some(0) => Err(refuse("The test ends here.")),
        left => {
            tests::CHANGES_LEFT.set(left.map(|left| left - 1));
            Ok(())
        }
    }
}

#[cfg(not(test))]
fn ends_here(_: &str) -> SandyardResult<()> {
    Ok(())
}

/// The old copies that are kept for this copy, the oldest first. An entry that cannot be read is none of
/// them, so nothing here ever removes it.
pub(crate) fn kept_copies(layout: &YardLayout) -> SandyardResult<Vec<Kept>> {
    Ok(our_old_copies(layout)?
        .into_iter()
        .filter_map(|entry| Kept::of(entry.id, &entry.note))
        .collect())
}

fn our_old_copies(layout: &YardLayout) -> SandyardResult<Vec<StoredCheckpoint>> {
    let copy = copy_dir_name(layout)?;
    let mut all = all_kept(layout)?;
    all.retain(|entry| entry.note.copy == copy);
    Ok(all)
}

/// The old copies of every worktree in the yard, the oldest first.
fn all_kept(layout: &YardLayout) -> SandyardResult<Vec<StoredCheckpoint>> {
    let yard = anchor(&layout.yard_dir)?;
    let Some(store) = yards::optional(&yard, CHECKPOINTS_DIR)? else {
        return Ok(vec![]);
    };
    let mut ids: Vec<_> = yards::names(&store)?
        .into_iter()
        .filter_map(|name| parse_id(&name).map(|seq| (seq, name)))
        .collect();
    ids.sort();
    let mut all = vec![];
    for (seq, id) in ids {
        let name = format!("{id}.json");
        let path = layout.yard_dir.join(CHECKPOINTS_DIR).join(&name);
        if let Ok(note) = read_note(&store, &name, &path)
            && note.seq == seq
            && note.kept.is_some()
        {
            all.push(StoredCheckpoint { id, note });
        }
    }
    Ok(all)
}

/// Every lock of a yard does this first, for what a sudden end has left of [`drop_kept`].
pub(crate) fn finish_dropping(layout: &YardLayout) {
    if let Some(store) = store_of(layout) {
        finish_dropping_in(&store);
        // Only an empty one goes, for example after the owner has deleted every old copy.
        let _ = fs::remove_dir(layout.yard_dir.join(CHECKPOINTS_DIR));
    }
}

fn store_of(layout: &YardLayout) -> Option<File> {
    let yard = anchor(&layout.yard_dir).ok()?;
    yards::optional(&yard, CHECKPOINTS_DIR).ok()?
}

/// The copies beyond the limit, and the one that reaches it next. A missing landing
/// changes what happens at the limit, never which copy reaches it.
fn rotation(
    all: &mut Vec<StoredCheckpoint>,
) -> (&mut [StoredCheckpoint], Option<&mut StoredCheckpoint>) {
    all.retain(|entry| {
        entry
            .note
            .kept
            .as_ref()
            .is_some_and(|holds| !holds.may_be_work())
    });
    let excess = all.len().saturating_sub(MAX_KEPT);
    let (over, last) = all.split_at_mut(excess);
    let next = if last.len() == MAX_KEPT {
        last.first_mut()
    } else {
        None
    };
    (over, next)
}

pub(crate) fn rotate_on_start(
    layout: &YardLayout,
    way: &dyn Fn(&Kept) -> String,
    tell: &mut dyn FnMut(&str),
) {
    rotate(layout, Some(way), tell);
}

/// Decide once, after the exchange. Say that a copy went only after its name
/// has gone. A failed mark or deletion leaves it for the next start. An undo
/// can displace an ordinary copy a start has named, never use up a warning.
fn rotate(
    layout: &YardLayout,
    start: Option<&dyn Fn(&Kept) -> String>,
    tell: &mut dyn FnMut(&str),
) -> Vec<String> {
    let mut deleted = Vec::new();
    let Some(store) = store_of(layout) else {
        return deleted;
    };
    finish_dropping_in(&store);
    let mut all = our_old_copies(layout).unwrap_or_default();
    let (over, next) = rotation(&mut all);
    let lost = lost_landings(over);
    let path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut messages = Vec::new();
    let mut marks = Vec::new();
    for entry in over {
        let Some(copy) = Kept::of(entry.id.clone(), &entry.note) else {
            continue;
        };
        let extra = entry.note.notice == Some(Notice::Extra);
        if let Some(gone) = lost.get(&copy.id)
            && (!extra || gone.state != land::GoneState::InGit)
        {
            let Some(way) = start else { continue };
            let mut text = format!("Old copy {} records {}.", copy.id, gone.advice());
            if gone.state == land::GoneState::InGit {
                text += " Sandyard kept one extra copy. The next start may delete it.";
                marks.push((entry, Notice::Extra));
            }
            messages.push(format!("{text} To get the copy back, {}.", way(&copy)));
            continue;
        }
        if entry.note.notice.is_none() {
            // A previous start could have ended just after the exchange.
            if let Some(way) = start {
                messages.push(format!(
                    "The next start may delete old copy {}. To get it back, {}.",
                    copy.id,
                    way(&copy)
                ));
                marks.push((entry, Notice::Next));
            }
            continue;
        }
        if extra && start.is_none() {
            continue;
        }
        if drop_kept(&store, &copy.id).is_err() {
            messages.push(format!(
                "Sandyard could not delete old copy {}. It will try again at the next start.",
                copy.id
            ));
            break;
        }
        messages.push(if extra {
            format!("Sandyard deleted old copy {} {}.", copy.id, copy.about())
        } else {
            format!("The oldest one goes now: {}.", copy.about())
        });
        deleted.push(copy.id);
    }
    if let (Some(way), Some(entry)) = (start, next)
        && entry.note.notice.is_none()
        && let Some(copy) = Kept::of(entry.id.clone(), &entry.note)
    {
        let lead = if entry.note.meta.landed.is_some() {
            format!("The older of the last {MAX_KEPT} old copies is the one")
        } else {
            format!(
                "Sandyard keeps at most {MAX_KEPT} old copies that hold no work, so the next one takes the place of the one"
            )
        };
        messages.push(format!(
            "{lead} {}. To get that one back first, {}.",
            copy.about(),
            way(&copy)
        ));
        marks.push((entry, Notice::Next));
    }
    if !messages.is_empty() {
        tell(&messages.join(" "));
        // Never consume a warning if this start ended before it could give it.
        for (entry, notice) in marks {
            entry.note.notice = Some(notice);
            let _ = mark_notice(&store, &path, &format!("{}.json", entry.id), &entry.note);
        }
    }
    // Only an empty one goes, for example that of a start that failed before it kept anything.
    let _ = fs::remove_dir(path);
    deleted
}

/// Without its name the folder is no checkpoint any more. Whatever a sudden end leaves of it, the next
/// command that takes the lock removes.
fn drop_kept(store: &File, id: &str) -> SandyardResult<()> {
    rename_new(store, id, store, &format!("{GOING}{id}"))?;
    finish_dropping_in(store);
    Ok(())
}

fn finish_dropping_in(store: &File) {
    for name in yards::names(store).unwrap_or_default() {
        let Some(id) = name.strip_prefix(GOING).filter(|id| parse_id(id).is_some()) else {
            continue;
        };
        // A later one can have the same number by now.
        if matches!(yards::optional(store, id), Ok(None)) {
            let _ = fs::remove_file(pinned(store).join(format!("{id}.json")));
        }
        let _ = remove_child(store, Path::new(&name));
    }
}

/// So many entries of all old copies together are counted for one message, and for so long. An agent can
/// have made any number of them.
const COUNTED: u64 = 100_000;
const COUNT_TIME: Duration = Duration::from_secs(3);

/// What one message may still count.
struct Counting {
    entries: u64,
    end: Instant,
}

impl Counting {
    fn new(entries: u64, time: Duration) -> Self {
        let end = Instant::now() + time;
        Self { entries, end }
    }

    /// How much room the old copy `id` takes, in words. It is one of `left` that are still to be counted,
    /// and a large one leaves something for those after it.
    fn size(&mut self, store: &Path, id: &str, left: usize) -> Option<String> {
        let now = Instant::now();
        let time = self.end.saturating_duration_since(now);
        let end = now + time / u32::try_from(left).unwrap_or(u32::MAX);
        let most = self.entries / left as u64;
        let dir = open_checked_dir(store, Path::new(id)).ok()?;
        let (usage, is_all) = walk_usage_within(&dir, most, Some(end)).ok()?;
        self.entries = self.entries.saturating_sub(usage.entries);
        Some(match is_all {
            true => format!("{} MiB", usage.bytes.div_ceil(1 << 20)),
            false => format!("at least {} MiB", usage.bytes >> 20),
        })
    }
}

/// The command that deletes an old copy. An agent can have closed a folder in it, and some tools make
/// folders that nobody may write.
fn give_up(store: &Path, id: &str) -> String {
    let name = |path: &Path| shell_name(path.as_os_str().as_bytes());
    let place = store.join(id);
    let folder = name(&place);
    format!(
        "chmod -R u+rwX {folder} && rm -rf {folder} {}",
        name(&place.with_extension("json"))
    )
}

/// Instead of the command that deletes an old copy, for one to which a commit was delivered.
/// It goes on after the number of the old copy, or after "It".
pub(crate) const MAY_DELIVER: &str = "can hold the last copy of a commit that was delivered to it, \
    so no command that deletes it is given here.";

/// The command that deletes `kept`, or [`MAY_DELIVER`] for one in `delivers`. After "This command
/// deletes ID for good: " or in its place.
pub(crate) fn way_to_delete(
    layout: &YardLayout,
    kept: &Kept,
    delivers: &BTreeSet<String>,
) -> String {
    match delivers.contains(kept.id()) {
        true => format!("It {MAY_DELIVER}"),
        false => format!(
            "This command deletes {} for good: {}",
            kept.id(),
            kept.give_up(layout)
        ),
    }
}

/// Each old copy with ignored files or empty folders gets its own line in the list. As in the
/// warning about free space, all sizes for one yard share a single budget.
pub(crate) fn ignored_for_prune(
    layout: &YardLayout,
    mut copies: Vec<Kept>,
    delivers: &BTreeSet<String>,
) -> Vec<String> {
    copies.retain(|copy| copy.holds.ignored.count > 0 || copy.holds.empty.count > 0);
    let store = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut counting = Counting::new(COUNTED, COUNT_TIME);
    let mut lines = Vec::new();
    for (n, kept) in copies.iter().enumerate() {
        let size = counting.size(&store, kept.id(), copies.len() - n);
        let size = size.as_deref().unwrap_or("of unknown size");
        let only = match kept.holds.ignored.count > 0 {
            true => " This may be the only copy of a file that Git ignores.",
            false => "",
        };
        lines.push(format!(
            "{}, {size}.{only} {}",
            kept.named(),
            way_to_delete(layout, kept, delivers)
        ));
    }
    lines
}

/// Says once of each old copy that can hold work that it is there. Sandyard never deletes one by itself,
/// so they can add up. `way` goes on after "To get it back, ".
pub(crate) fn tell_of_work(
    layout: &YardLayout,
    way: &dyn Fn(&Kept) -> String,
    tell: &mut dyn FnMut(&str),
) {
    let Some(store) = store_of(layout) else {
        return;
    };
    let path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut new = our_old_copies(layout).unwrap_or_default();
    new.retain(|entry| {
        !entry.note.told && entry.note.kept.as_ref().is_some_and(Holds::may_be_work)
    });
    let lost = lost_landings(&new);
    let mut counting = Counting::new(COUNTED, COUNT_TIME);
    let all = new.len();
    for (n, StoredCheckpoint { id, mut note }) in new.into_iter().enumerate() {
        let Some(kept) = Kept::of(id, &note) else {
            continue;
        };
        let name = format!("{}.json", kept.id);
        let size = counting.size(&path, &kept.id, all - n);
        tell(&format!(
            "The yard keeps an old copy {}. Its work may be nowhere else, so Sandyard does not delete this \
             copy by itself. It takes {}. To get it back, {}. This command deletes it for good:\n  {}",
            kept.about(),
            size.as_deref().unwrap_or("an unknown amount of room"),
            way(&kept),
            give_up(&path, &kept.id)
        ));
        if let Some(gone) = lost.get(&kept.id) {
            tell(&format!("Old copy {} records {}.", kept.id, gone.advice()));
        }
        // Without the mark the next start says it once more, and nothing else is wrong.
        note.told = true;
        let _ = mark_notice(&store, &path, &name, &note);
    }
}

fn mark_notice(store: &File, path: &Path, name: &str, note: &CheckpointNote) -> SandyardResult<()> {
    let bytes = serde_json::to_vec(note).map_err(refuse)?;
    // Nobody could read a longer one.
    if bytes.len() as u64 > MAX_NOTE_BYTES {
        return Err(refuse("The note of the old copy is too large."));
    }
    let new = format!(".tmp-{name}");
    write_private_file(store, &new, &bytes, path)?;
    let from = pinned(store).join(&new);
    fs::rename(&from, pinned(store).join(name))
        .inspect_err(|_| drop(fs::remove_file(&from)))
        .map_err(error)
}

/// One of the old copies can be what takes the room.
fn with_old_copies(refusal: Refusal, layout: &YardLayout, but: Option<u64>) -> Refusal {
    match refusal.code == RefusalKind::DiskReserveLow.default_code() {
        true => name_kept(refusal, layout, but),
        false => refusal,
    }
}

/// A command that has too little room names the old copies of the yard, because the owner may not need
/// them. `but` is the one that the owner is just bringing back.
pub(crate) fn name_kept(refusal: Refusal, layout: &YardLayout, but: Option<u64>) -> Refusal {
    name_kept_within(refusal, layout, but, COUNTED, COUNT_TIME)
}

fn name_kept_within(
    mut refusal: Refusal,
    layout: &YardLayout,
    but: Option<u64>,
    entries: u64,
    time: Duration,
) -> Refusal {
    let store = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut counting = Counting::new(entries, time);
    let (mut others, mut work) = (String::new(), String::new());
    let mut all = all_kept(layout).unwrap_or_default();
    all.retain(|entry| Some(entry.note.seq) != but);
    let lost = lost_landings(&all);
    for (n, entry) in all.iter().enumerate() {
        let Some(kept) = Kept::of(entry.id.clone(), &entry.note) else {
            continue;
        };
        let size = counting.size(&store, &kept.id, all.len() - n);
        let size = size.as_deref().unwrap_or("of unknown size");
        let gone = lost.get(&kept.id);
        let lines = match kept.holds.may_be_work() || gone.is_some() {
            true => &mut work,
            false => &mut others,
        };
        *lines += &format!(
            "\n  {size}, {}{}:\n    {}",
            kept.about(),
            gone.map_or_else(String::new, |gone| format!(
                ". This copy records {}",
                gone.advice()
            )),
            give_up(&store, &kept.id)
        );
    }
    if others.is_empty() && work.is_empty() {
        return refusal;
    }
    let hint = refusal
        .hint
        .take()
        .map_or(String::new(), |hint| hint + "\n");
    let mut text = format!("{hint}The yard {} keeps old copies.", layout.yard_id);
    if !others.is_empty() {
        text += &format!(" These commands delete them for good:{others}");
    }
    if !work.is_empty() {
        text += &format!(
            "\nThese hold commits or other work that can be nowhere else, and the commands delete that \
             too:{work}"
        );
    }
    refusal.hint = Some(text);
    refusal
}

// ---------------------------------------------------------------------------
// Offline duplication and disk reserve
// ---------------------------------------------------------------------------

pub(crate) fn load_disk_reserve(paths: &SandyardPaths, layout: &YardLayout) -> SandyardResult<u64> {
    let rules = rules::load_rules_of_the_files(paths, Some(&layout.yard_rules_file))?;
    Ok(rules.disk_reserve_bytes)
}

/// Walks a verified directory without following symlinks and without double-counting hard-linked
/// inodes, returning allocated bytes (`st_blocks * 512`) and total directory entries.
///
/// Holds at most one open descriptor per active ancestor level (bounded by [`MAX_WALK_DEPTH`])
/// rather than one per sibling directory, so wide trees such as `node_modules/` with thousands of
/// subdirectories never exhaust open file descriptors.
pub(crate) fn walk_usage(root: &CheckedDir) -> SandyardResult<DiskUsage> {
    walk_usage_within(root, u64::MAX, None).map(|(usage, _)| usage)
}

/// The same, but it ends after so many entries or at this time. Returns also whether that was all.
fn walk_usage_within(
    root: &CheckedDir,
    most: u64,
    end: Option<Instant>,
) -> SandyardResult<(DiskUsage, bool)> {
    let start = File::from(
        root.as_fd()
            .try_clone_to_owned()
            .map_err(error)
            .map_err(at(root.path()))?,
    );
    let root_meta = start.metadata().map_err(error).map_err(at(root.path()))?;
    owned(&root_meta).map_err(at(root.path()))?;

    let mut seen = HashSet::new();
    seen.insert((root_meta.dev(), root_meta.ino()));
    let mut bytes = root_meta.blocks().saturating_mul(512);
    let mut entries = 1u64;

    let is_enough = |entries: u64| {
        entries >= most
            || end.is_some_and(|end| entries.is_multiple_of(64) && Instant::now() >= end)
    };
    let mut is_all = true;

    let scan_dir = |dir: &File,
                    seen: &mut HashSet<(u64, u64)>,
                    bytes: &mut u64,
                    entries: &mut u64|
     -> SandyardResult<Vec<OsString>> {
        let reader = fs::read_dir(pinned(dir)).map_err(|e| unreadable_tree(root.path(), e))?;
        let mut subdirs = Vec::new();
        for item in reader {
            if is_enough(*entries) {
                break;
            }
            let item = item.map_err(|e| unreadable_tree(root.path(), e))?;
            let name = item.file_name();
            let meta = fs::symlink_metadata(pinned(dir).join(&name))
                .map_err(|e| unreadable_tree(root.path(), e))?;
            *entries = entries.saturating_add(1);
            if seen.insert((meta.dev(), meta.ino())) {
                *bytes = bytes.saturating_add(meta.blocks().saturating_mul(512));
            }
            if meta.file_type().is_dir() {
                subdirs.push(name);
            }
        }
        Ok(subdirs)
    };

    let first_subdirs = scan_dir(&start, &mut seen, &mut bytes, &mut entries)?;
    let mut stack: Vec<(File, Vec<OsString>)> = vec![(start, first_subdirs)];

    loop {
        // The limit may coincide with the final entry, so this is a lower bound.
        if entries >= most || end.is_some_and(|end| Instant::now() >= end) {
            is_all = false;
            break;
        }
        let depth = stack.len();
        let Some((parent, subdirs)) = stack.last_mut() else {
            break;
        };
        let Some(name) = subdirs.pop() else {
            stack.pop();
            continue;
        };
        if depth >= MAX_WALK_DEPTH {
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!(
                    "The folder {:?} is nested deeper than {MAX_WALK_DEPTH} levels.",
                    root.path()
                ),
            )
            .with_hint("Shorten the directory nesting inside the copy and try again."));
        }
        let sub = child(parent, Path::new(&name)).map_err(|e| unreadable_tree(root.path(), e))?;
        let sub_meta = sub
            .metadata()
            .map_err(|e| unreadable_tree(root.path(), e))?;
        owned(&sub_meta).map_err(at(root.path()))?;
        let next_subdirs = scan_dir(&sub, &mut seen, &mut bytes, &mut entries)?;
        stack.push((sub, next_subdirs));
    }
    Ok((DiskUsage { bytes, entries }, is_all))
}

fn unreadable_tree(root: &Path, err: io::Error) -> Refusal {
    if err.raw_os_error() == Some(libc::ENOSYS) {
        return error(err);
    }
    Refusal::new(
        RefusalKind::UnsafeFolder,
        format!("Could not inspect {:?} before duplicating it: {err}.", root),
    )
    .with_hint(format!(
        "A folder inside may have lost read or search permission. To restore access:\n  \
         chmod -R u+rwX {}",
        shell_name(root.as_os_str().as_bytes())
    ))
}

pub(crate) fn check_space_for_duplicate(
    yard_dir: &Path,
    reserve_bytes: u64,
    usage: DiskUsage,
    action: Action,
) -> SandyardResult<()> {
    reserve::check_disk_above_reserve(yard_dir, reserve_bytes)?;

    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(yard_dir)
        .map_err(|e| {
            Refusal::new(
                RefusalKind::LimitsNotEnforced,
                format!("Cannot monitor the yard filesystem. {e}"),
            )
        })?;
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: `dir` is a live open directory descriptor and `stat` points to writable storage for
    // one `statvfs` structure.
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        let e = io::Error::last_os_error();
        return Err(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            format!("Cannot monitor the yard filesystem. {e}"),
        ));
    }
    // SAFETY: `fstatvfs` returned 0 and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    let avail_bytes = stat.f_bavail.saturating_mul(stat.f_frsize);
    space_for_duplicate(
        reserve_bytes,
        usage,
        action,
        avail_bytes,
        stat.f_files,
        stat.f_favail,
    )
}

fn space_for_duplicate(
    reserve_bytes: u64,
    usage: DiskUsage,
    action: Action,
    avail_bytes: u64,
    entries: u64,
    free: u64,
) -> SandyardResult<()> {
    let required_bytes = reserve_bytes.saturating_add(usage.bytes);
    let required_entries = FREE_ENTRIES.saturating_add(usage.entries);

    let short_entries = entries != 0 && free < required_entries;
    if avail_bytes < required_bytes || short_entries {
        let needed_mib = usage.bytes.div_ceil(1 << 20);
        let reserve_mib = reserve_bytes.div_ceil(1 << 20);
        let avail_mib = avail_bytes >> 20;
        let (reserve, hint) = if short_entries {
            (format!("{FREE_ENTRIES} entries"), reserve::FREE_FILES)
        } else {
            (format!("{reserve_mib} MiB"), reserve::MAKE_ROOM)
        };
        let available = if entries == 0 {
            format!("{avail_mib} MiB")
        } else {
            format!("{avail_mib} MiB and {free} free entries")
        };
        let message = match action {
            Action::Checkpoint => format!(
                "Saving a checkpoint needs up to {needed_mib} MiB and {} entries, which would \
                 cross the disk reserve of {reserve} (the yard disk has {available}).",
                usage.entries
            ),
            Action::Undo => format!(
                "Restoring the checkpoint needs room for a fresh copy of up to {needed_mib} MiB \
                 and {} entries before replacing the old one, which would cross the disk reserve \
                 of {reserve} (the yard disk has {available}).",
                usage.entries
            ),
            Action::Test => {
                let missing = if short_entries {
                    format!("{} free entries", required_entries - free)
                } else {
                    let bytes = required_bytes - avail_bytes;
                    format!("{} MiB", bytes.div_ceil(1 << 20))
                };
                format!(
                    "A test needs up to {needed_mib} MiB and {} entries for a second copy of the \
                     agent's folder and of its package folders. With the disk reserve of {reserve}, \
                     {missing} are missing on the yard disk.",
                    usage.entries
                )
            }
        };
        let unchanged = match action {
            Action::Checkpoint => "Nothing was changed.",
            Action::Undo => "The agent's copy is as it was.",
            Action::Test => NOT_TESTED,
        };
        return Err(Refusal::new(RefusalKind::DiskReserveLow, message)
            .with_hint(format!("{hint}\n{unchanged}")));
    }
    Ok(())
}

/// An older checkpoint may already have lost the file numbers in its import journal.
/// Leave such locks (and replacements) alone. Only the owner can tell whose they are.
fn warn_about_old_lock(source: &CheckedDir, branch: &str) {
    let Ok(fd) = source.as_fd().try_clone_to_owned() else {
        return;
    };
    let source = File::from(fd);
    if child(&source, Path::new(".git/sandyard-import")).is_err() {
        return;
    }
    let known = crate::starter::import_locks(&source);
    let reference = format!(".git/{}{branch}.lock", crate::sync::DELIVERY_REF_PREFIX);
    for path in [Path::new(&reference), Path::new(".git/shallow.lock")] {
        if !known.iter().any(|p| p == path) && child(&source, path).is_ok() {
            say(&format!(
                "Sandyard cannot tell who made {path:?} and will keep it. If sync stays busy after undo, \
                 ask the agent to check that no Git command still uses this lock, then move it \
                 aside in the copy and retry sync.\n"
            ));
        }
    }
}

const NOT_TESTED: &str = "No test has started, and the agent's copy is as it was.";

/// Only this exact line is forwarded from the offline service. The lock name comes from the copy.
pub(crate) const LOCK_KEPT: &str = "Sandyard could not remove an import lock from the duplicate. \
    If sync stays busy after undo, ask the agent to check for a stale Git lock. Move it aside only \
    when no Git command is using it.";

#[allow(clippy::too_many_arguments)]
pub(crate) fn duplicate_with_reserve(
    source: CheckedDir,
    dest: CheckedDir,
    source_path: &Path,
    yard_dir: &Path,
    disk_reserve: u64,
    limits: &YardLimits,
    binary: &KeptNono,
    scratch: &Path,
    action: Action,
) -> SandyardResult<()> {
    // Not in the program: tests that exchange copies which they have made themselves.
    #[cfg(test)]
    if binary.path() == Path::new(crate::work::tests::NO_WALLS) {
        return tests::duplicate(&source, &dest);
    }
    let nono_checked = binary.for_a_wall()?;
    // Only the idle source still has the file numbers in the import journal. A kept copy
    // reached its checkpoint by rename, so this works on the way back from it too.
    let original = File::from(source.as_fd().try_clone_to_owned().map_err(error)?);
    // The Git folder of a test keeps none of these files.
    let locks = match action {
        Action::Test => vec![],
        _ => crate::starter::import_locks(&original),
    };
    // Open from the beginning, because `syncfs` reports only the write errors since then.
    let written = File::open(pinned(&dest.as_fd())).map_err(error)?;
    let trouble: Arc<Mutex<Option<Refusal>>> = Arc::new(Mutex::new(None));
    let recorded = Arc::clone(&trouble);
    let monitor = reserve::start_disk_monitor(
        yard_dir,
        disk_reserve,
        Box::new(move |trouble| {
            *recorded.lock().unwrap() = Some(trouble.refusal());
        }),
    )
    .map_err(|e| with_unchanged_hint(e, action))?;

    let watched_trouble = Arc::clone(&trouble);
    let output = offline::run_watched(
        OfflineYardSpec {
            plan: OfflinePlan::Duplicate(source),
            work_dir: dest,
            command: Vec::new(),
            limits: limits.clone(),
            time_limit: Duration::from_secs(limits.runtime_limit_secs),
        },
        &nono_checked,
        scratch,
        move || match watched_trouble.lock().unwrap().clone() {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        },
        |reader| offline::bounded(reader, 65536),
    );
    drop(monitor);

    if let Some(refusal) = trouble.lock().unwrap().take() {
        return Err(with_unchanged_hint(refusal, action));
    }
    let output = output.map_err(|e| with_unchanged_hint(e, action))?;
    reserve::check_disk_above_reserve(yard_dir, disk_reserve)
        .map_err(|e| with_unchanged_hint(e, action))?;

    if output.status_code != 0 {
        let what = match action {
            Action::Checkpoint => "The agent's copy could not be duplicated into a checkpoint.",
            Action::Undo => "The checkpoint could not be duplicated into a fresh copy.",
            Action::Test => "A folder of the yard could not be duplicated for the test.",
        };
        let detail = crate::report::said_by_git(&output.stderr, 1000);
        let message = if detail.is_empty() {
            what.to_owned()
        } else {
            format!("{what}\n{detail}")
        };
        return Err(Refusal::new(RefusalKind::UnsafeFolder, message).with_hint(format!(
            "A file or folder may have lost read permission. This gives you the rights back:\n  \
             chmod -R u+rwX {}",
            shell_name(source_path.as_os_str().as_bytes())
        )));
    }
    // The owner can still be working on a stopped copy. Do not unlink the duplicate of
    // a replacement that appeared while the offline copy was running.
    if !locks.is_empty() && crate::starter::import_locks(&original) != locks {
        let why = refuse("The interrupted import changed while the copy was being made.")
            .with_hint("Wait for changes to the copy to finish and try again.");
        return Err(with_unchanged_hint(why, action));
    }
    // Only change the unpublished duplicate. Never follow a link or remove a folder.
    // A lock we cannot clear must not keep the owner from saving or restoring work.
    let mut kept_lock = false;
    for lock in locks {
        let remove = || {
            let parent = child(&written, lock.parent().unwrap())?;
            fs::remove_file(pinned(&parent).join(lock.file_name().unwrap()))
        };
        if let Err(e) = remove()
            && e.kind() != io::ErrorKind::NotFound
        {
            kept_lock = true;
        }
    }
    if kept_lock {
        let _ = writeln!(io::stderr(), "{LOCK_KEPT}");
    }
    // Nobody needs a duplicate for a test after a power loss.
    if action == Action::Test {
        return Ok(());
    }
    // A checkpoint gets its name after this, and `undo` deletes the old copy. So the files must be
    // on the disk, and not only their names. The offline yard has ended by now. This is one call for
    // the whole filesystem, so it also waits for what other programs write. One for each file would
    // not, but took four times as long with 60,000 small files.
    if let Err(e) = wait_for_disk(&written) {
        let what = format!("The disk did not take the new folder: {e}.");
        return Err(with_unchanged_hint(refuse(what), action));
    }
    Ok(())
}

pub(crate) fn with_unchanged_hint(mut refusal: Refusal, action: Action) -> Refusal {
    let more = match action {
        Action::Checkpoint => "Nothing was saved, and the agent's copy is as it was.",
        Action::Undo => "The agent's copy is as it was.",
        Action::Test => NOT_TESTED,
    };
    let prefix = refusal
        .hint
        .take()
        .map_or_else(String::new, |hint| format!("{hint}\n"));
    refusal.hint = Some(format!("{prefix}{more}"));
    refusal
}

// ---------------------------------------------------------------------------
// Atomic file helpers and review invalidation
// ---------------------------------------------------------------------------

fn write_private_file(
    dir_fd: &File,
    name: &str,
    bytes: &[u8],
    dir_path: &Path,
) -> SandyardResult<()> {
    let target = pinned(dir_fd).join(name);
    match fs::remove_file(&target) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(at(&dir_path.join(name))(error(e))),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .map_err(error)
        .map_err(at(&dir_path.join(name)))?;
    let written = (|| {
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&target);
        return Err(at(&dir_path.join(name))(error(e)));
    }
    if inode(&file)? != inode(&child(dir_fd, Path::new(name)).map_err(error)?)? {
        let _ = fs::remove_file(&target);
        return Err(at(&dir_path.join(name))(refuse(
            "File changed while writing.",
        )));
    }
    yards::regular(&file).map_err(at(&dir_path.join(name)))?;
    Ok(())
}

/// Never replaces anything.
fn rename_new(from_dir: &File, from: &str, to_dir: &File, to: &str) -> SandyardResult<()> {
    #[cfg(test)]
    if crate::update::tests::BROKEN.get() == Some(to) {
        return Err(error(io::Error::from_raw_os_error(libc::EIO)));
    }
    let from_c = CString::new(from).map_err(refuse)?;
    let to_c = CString::new(to).map_err(refuse)?;
    // SAFETY: both descriptors are live open directories, and `from_c` / `to_c` are NUL-terminated
    // single-component names live for the duration of the syscall.
    if unsafe {
        libc::renameat2(
            from_dir.as_raw_fd(),
            from_c.as_ptr(),
            to_dir.as_raw_fd(),
            to_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(error(io::Error::last_os_error()));
    }
    Ok(())
}

fn sync_dir(dir_fd: &File) -> SandyardResult<()> {
    #[cfg(test)]
    tests::note_wait(dir_fd);
    File::open(pinned(dir_fd))
        .and_then(|f| f.sync_all())
        .map_err(error)
}

/// For warnings only. Keep all the outgoing digests and as many saved ones as fit in this
/// record. The complete saved list goes with the restored copy.
fn merge_admissions(
    current: &BTreeMap<String, Vec<String>>,
    saved: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    let mut merged = current.clone();
    for (path, hashes) in saved {
        let entry = merged.entry(path.clone()).or_default();
        for hash in hashes {
            if !entry.contains(hash) && entry.len() < 2 {
                entry.push(hash.clone());
            }
        }
    }
    merged
}

/// Removes the yard's `diff` receiving repository unless another worktree's copy in the same yard
/// still holds an active review pointing at its `refs/heads/review` tip.
fn invalidate_review_repo(
    paths: &SandyardPaths,
    layout: &YardLayout,
    lock: &YardLock,
) -> SandyardResult<()> {
    cleanup_handover(layout, lock)?;
    if !layout.review_repo_dir.try_exists().map_err(error)? {
        return Ok(());
    }
    let review_tip = SafeGit::own(&layout.review_repo_dir)
        .args(["rev-parse", "--verify", "refs/heads/review"])
        .run()
        .ok()
        .filter(|out| out.status_code == 0)
        .map(|out| String::from_utf8_lossy(out.stdout.trim_ascii()).into_owned());

    let still_owned_by_sibling = if let Some(tip) = review_tip.as_deref() {
        yards::copies(layout)?.into_iter().any(|other| {
            other.copy_dir != layout.copy_dir
                && yards::read_copy_metadata(&other.copy_meta_file)
                    .ok()
                    .is_some_and(|meta| crate::report::review_matches(&meta, tip))
        })
    } else {
        false
    };

    if !still_owned_by_sibling {
        let resolved = yards::resolved(paths)?;
        let review = resolved.review_repo_dir(&layout.yard_id);
        if review.try_exists().map_err(error)? {
            remove_dir_no_follow(&review)?;
        }
    }
    Ok(())
}

fn say(text: &str) {
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::delete::Moment;
    use crate::types::RecordedPlace;
    use crate::update::FRESH;
    use crate::update::tests::{BROKEN, Case, Change, What, make, tree};
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::symlink;

    #[test]
    fn a_duplicate_short_of_entries_does_not_advise_lowering_the_byte_reserve() {
        for action in [Action::Undo, Action::Checkpoint] {
            let usage = DiskUsage {
                bytes: 1 << 20,
                entries: 1,
            };
            let check = |bytes, entries, free| {
                space_for_duplicate(1 << 20, usage, action, bytes, entries, free)
            };
            check(2 << 20, 0, 0).unwrap();
            let low = check(1 << 20, 0, 0).unwrap_err();
            assert_eq!(low.kind, RefusalKind::DiskReserveLow);
            assert!(!low.message.contains("free entries"), "{low}");
            assert!(
                check(1 << 20, 8192, 0)
                    .unwrap_err()
                    .message
                    .contains("0 free entries")
            );
            check(2 << 20, 8192, 4097).unwrap();
            let err = check(2 << 20, 8192, 4096).unwrap_err();
            assert_eq!(err.kind, RefusalKind::DiskReserveLow);
            assert!(err.message.contains("reserve of 4096 entries"), "{err}");
            let hint = err.hint.unwrap();
            assert!(hint.contains("Free file entries"), "{hint}");
            assert!(!hint.contains("lower disk_reserve"), "{hint}");
            let err = check(1 << 20, 8192, 4097).unwrap_err();
            assert!(err.hint.unwrap().starts_with(reserve::MAKE_ROOM));
        }
    }

    #[test]
    fn a_test_without_room_hears_how_much_is_missing() {
        let usage = DiskUsage {
            bytes: 5 << 20,
            entries: 7,
        };
        let check =
            |bytes, free| space_for_duplicate(1 << 20, usage, Action::Test, bytes, 1 << 20, free);
        check(6 << 20, FREE_ENTRIES + 7).unwrap();
        for (bytes, free, missing) in [
            (
                3 << 20,
                FREE_ENTRIES + 7,
                "reserve of 1 MiB, 3 MiB are missing",
            ),
            (
                6 << 20,
                FREE_ENTRIES + 2,
                "reserve of 4096 entries, 5 free entries are missing",
            ),
        ] {
            let e = check(bytes, free).unwrap_err();
            assert_eq!(e.kind, RefusalKind::DiskReserveLow);
            assert!(e.message.contains("up to 5 MiB and 7 entries"), "{e}");
            assert!(e.message.contains(missing), "{e}");
            assert!(e.hint.unwrap().ends_with(NOT_TESTED));
        }
    }

    thread_local! {
        /// After so many changes [`finish_keeping`] ends. Without a number it goes to its end.
        pub(super) static CHANGES_LEFT: Cell<Option<u32>> = const { Cell::new(None) };
        /// Its changes, and the folders whose names the disk has from then on.
        pub(super) static STEPS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
        /// Looks at something else after each of its changes.
        pub(super) static AT_A_CHANGE: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
    }

    pub(super) fn note_wait(dir: &File) {
        let path = fs::read_link(pinned(dir)).unwrap();
        let name = match path.ends_with(CHECKPOINTS_DIR) {
            true => "disk: checkpoints",
            false => "disk: yard",
        };
        STEPS.with_borrow_mut(|steps| steps.push(name.into()));
    }

    fn sample_meta(worktree: &Path) -> CopyMetadata {
        CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".into(),
            base_commit: "a".repeat(40),
            place: RecordedPlace {
                worktree: worktree.to_path_buf(),
                git_dir: worktree.join(".git"),
                common_dir: worktree.join(".git"),
            },
            reviewed_commit: Some("b".repeat(40)),
            reviewed_base: Some("a".repeat(40)),
            reviewed_branch: Some("main".into()),
            places_left_behind: 2,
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
        }
    }

    #[test]
    fn checkpoint_ids_are_strict_six_digit_positive_numbers() {
        assert_eq!(format_id(1), "000001");
        assert_eq!(parse_id("000001"), Some(1));
        assert_eq!(parse_id("999999"), Some(999_999));
        assert_eq!(parse_id("1000000"), Some(1_000_000));
        for bad in [
            "",
            "0",
            "000000",
            "1",
            "01",
            "00001",
            "0000001",
            "../000001",
            "00000a",
        ] {
            assert_eq!(parse_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn walk_usage_counts_hardlinks_once_and_never_follows_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside_secret");
        fs::write(&outside, vec![b'S'; 1 << 20]).unwrap();

        let copy = tmp.path().join("copy");
        ensure_private_dir(&copy).unwrap();
        let file_a = copy.join("a");
        fs::write(&file_a, vec![b'x'; 256 * 1024]).unwrap();
        let a_bytes = fs::symlink_metadata(&file_a).unwrap().blocks() * 512;
        assert!(
            a_bytes >= 256 * 1024,
            "expected >= 256 KiB allocated for hard-link test, got {a_bytes}"
        );
        for i in 1..=8 {
            fs::hard_link(&file_a, copy.join(format!("hard_{i}"))).unwrap();
        }
        let link_out = copy.join("link_out");
        let broken_link = copy.join("broken_link");
        symlink(&outside, &link_out).unwrap();
        symlink("/nonexistent/target", &broken_link).unwrap();

        let checked = open_checked_dir(tmp.path(), Path::new("copy")).unwrap();
        let usage = walk_usage(&checked).unwrap();
        // Root + a + 8 hard links + link_out + broken_link = 12 entries; hard-linked inodes are
        // counted strictly once and the 1 MiB outside symlink target is never counted.
        assert_eq!(usage.entries, 12);
        let expected_bytes: u64 = [
            copy.as_path(),
            file_a.as_path(),
            link_out.as_path(),
            broken_link.as_path(),
        ]
        .into_iter()
        .map(|p| fs::symlink_metadata(p).unwrap().blocks() * 512)
        .sum();
        assert_eq!(
            usage.bytes, expected_bytes,
            "hard links must be deduplicated and symlink targets never counted"
        );

        // 1,500 sibling subdirectories (exceeding a 1,024 FD cap if opened all at once) succeed
        // because `walk_usage` keeps only one open descriptor per active depth level.
        let wide = tmp.path().join("wide");
        ensure_private_dir(&wide).unwrap();
        for i in 0..1500 {
            let sub = wide.join(format!("pkg-{i:04}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join("index.js"), b"x").unwrap();
        }
        let wide_checked = open_checked_dir(tmp.path(), Path::new("wide")).unwrap();
        let wide_usage = walk_usage(&wide_checked).unwrap();
        assert_eq!(wide_usage.entries, 1 + 1500 * 2);
    }

    #[test]
    fn walk_usage_enforces_max_walk_depth_of_512() {
        let _alone = crate::work::tests::one_deep_test();
        let tmp = tempfile::tempdir().unwrap();
        let copy = tmp.path().join("deep");
        ensure_private_dir(&copy).unwrap();

        // Build 511 nested subdirectories below `deep` (512 directory levels including `deep`
        // itself), which is the deepest allowed tree.
        let mut cur = anchor(&copy).unwrap();
        for _ in 0..(MAX_WALK_DEPTH - 1) {
            mkdir(&cur, Path::new("d")).unwrap();
            cur = child(&cur, Path::new("d")).unwrap();
        }
        let checked = open_checked_dir(tmp.path(), Path::new("deep")).unwrap();
        let ok_usage = walk_usage(&checked).unwrap();
        assert_eq!(ok_usage.entries, MAX_WALK_DEPTH as u64);

        // Adding the 512th subdirectory below `deep` (513 directory levels including `deep`)
        // crosses `MAX_WALK_DEPTH` and must refuse with `UnsafeFolder`.
        mkdir(&cur, Path::new("d")).unwrap();
        drop(cur);
        let err = walk_usage(&checked).unwrap_err();
        drop(checked);
        assert_eq!(err.kind, RefusalKind::UnsafeFolder, "{err:?}");
        assert!(
            err.message
                .contains(&format!("nested deeper than {MAX_WALK_DEPTH} levels")),
            "unexpected refusal message: {}",
            err.message
        );

        // Remove the 513-level tree through fd-relative `remove_child` so `TempDir::drop` stays
        // shallow and fast.
        let tmp_fd = anchor(tmp.path()).unwrap();
        remove_child(&tmp_fd, Path::new("deep")).unwrap();
    }

    #[test]
    fn cleanup_interrupted_removes_partial_checkpoints_and_keeps_complete_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(tmp.path());
        let worktree = tmp.path().join("project");
        fs::create_dir_all(&worktree).unwrap();
        let project = ProjectIdentity {
            project_id: "proj".into(),
            grant_id: String::new(),
            project_name: "project".into(),
            git_common_dir: worktree.join(".git"),
            worktree_root: worktree.clone(),
            worktree_id: "tree1".into(),
            invoked_in_subdir: None,
        };
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        ensure_private_dir(&layout.copy_dir).unwrap();
        let meta = sample_meta(&worktree);
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();

        let cp = layout.yard_dir.join(CHECKPOINTS_DIR);
        let cp_fd = File::from(ensure_private_dir(&cp).unwrap().into_fd());

        // Complete checkpoint 000001.
        ensure_private_dir(&cp.join("000001")).unwrap();
        fs::write(cp.join("000001/file.txt"), "saved").unwrap();
        let note = CheckpointNote {
            seq: 1,
            copy: copy_dir_name(&layout).unwrap().to_owned(),
            meta,
            admitted: BTreeMap::new(),
            kept: None,
            aside: false,
            told: false,
            notice: None,
        };
        write_private_file(
            &cp_fd,
            "000001.json",
            &serde_json::to_vec(&note).unwrap(),
            &cp,
        )
        .unwrap();

        // Incomplete artifacts from crashes at every stage.
        ensure_private_dir(&cp.join(".tmp-000002")).unwrap();
        ensure_private_dir(&cp.join(".scratch")).unwrap();
        ensure_private_dir(&cp.join("000003")).unwrap(); // directory without .json
        write_private_file(&cp_fd, "000004.json", b"{}", &cp).unwrap(); // .json without directory
        ensure_private_dir(
            &layout
                .yard_dir
                .join(format!("{}.new", copy_dir_name(&layout).unwrap())),
        )
        .unwrap();

        cleanup_interrupted(&layout, &lock).unwrap();

        assert_eq!(
            checkpoint_summary(&layout, &mut String::new())
                .unwrap()
                .unwrap()
                .all,
            1
        );
        assert!(cp.join("000001/file.txt").exists());
        assert!(cp.join("000001.json").exists());
        assert!(!cp.join(".tmp-000002").exists());
        assert!(!cp.join(".scratch").exists());
        assert!(!cp.join("000003").exists());
        assert!(!cp.join("000004.json").exists());
    }

    /// A folder without its note is unfinished only when the file that `checkpoint` writes just before is
    /// there. Without it, or with the one of an old copy, everything in the folder stays.
    #[test]
    fn a_saved_folder_without_its_note_stays_unless_it_is_unfinished() {
        let case = Case::new();
        let layout = &case.spec.layout;
        let (store, note) = (case.store(), case.store().join("000002.json"));
        let first = store.join(".tmp-000002.json");
        let clean = || cleanup_interrupted(layout, &case.lock).unwrap();
        let there = || ids(&case).contains(&"000002".to_owned());
        case.save("000001");
        case.save("000002");
        let good = fs::read_to_string(&note).unwrap();

        // As `checkpoint` leaves it before its last step.
        fs::rename(&note, &first).unwrap();
        clean();
        assert_eq!(Case::names(&store), ["000001", "000001.json"]);

        // One look that fails deletes neither of the two, so a later one still knows what they are.
        for text in [&*good, "{"] {
            case.save("000002");
            fs::rename(&note, &first).unwrap();
            fs::write(&first, text).unwrap();
            if text == good {
                fs::set_permissions(&first, Permissions::from_mode(0o000)).unwrap();
            }
            let refusal = cleanup_interrupted(layout, &case.lock).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{refusal}");
            assert!(first.exists() && store.join("000002/mine").exists());
            let hint = refusal.hint.unwrap();
            assert!(hint.starts_with(&format!("{first:?} — ")), "{hint}");
            assert!(hint.contains("move the folder 000002"), "{hint}");
            match text == good {
                true => fs::set_permissions(&first, Permissions::from_mode(0o600)).unwrap(),
                // What the hint says works.
                false => fs::remove_dir_all(store.join("000002")).unwrap(),
            }
            clean();
            assert_eq!(Case::names(&store), ["000001", "000001.json"]);
        }

        let mut of_old_copy: CheckpointNote = serde_json::from_str(&good).unwrap();
        of_old_copy.kept = Some(Holds::default());
        let of_old_copy = serde_json::to_string(&of_old_copy).unwrap();
        let of_another = good.replace("\"seq\":2", "\"seq\":3");
        assert_ne!(of_another, good);
        for text in [None, Some(&*of_another), Some(&*of_old_copy)] {
            case.save("000002");
            fs::remove_file(&note).unwrap();
            if let Some(text) = text {
                fs::write(&first, text).unwrap();
                fs::set_permissions(&first, Permissions::from_mode(0o600)).unwrap();
            }
            clean();
            assert!(there(), "{text:?}");
            let mine = fs::read_to_string(store.join("000002/mine")).unwrap();
            assert_eq!(mine, "000002", "{text:?}");
            assert!(!first.exists(), "{text:?}");
            let refusal = checkpoint_summary(layout, &mut String::new()).unwrap_err();
            let what = "Checkpoint metadata file is missing.";
            assert!(refusal.message.contains(what), "{refusal}");
            let hint = refusal.hint.unwrap();
            let named = format!("{:?} — ", store.join("000002"));
            assert!(hint.starts_with(&named), "{hint}");
            assert!(hint.contains("000002.json"), "{hint}");
            // Both ways of the hint work: the note back, and the folder away.
            fs::write(&note, &good).unwrap();
            fs::set_permissions(&note, Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                checkpoint_summary(layout, &mut String::new())
                    .unwrap()
                    .unwrap()
                    .all,
                2
            );
            fs::remove_file(&note).unwrap();
            fs::remove_dir_all(store.join("000002")).unwrap();
            assert_eq!(
                checkpoint_summary(layout, &mut String::new())
                    .unwrap()
                    .unwrap()
                    .all,
                1
            );
        }
    }

    /// `undo` would refuse such a checkpoint, so nobody may count on it.
    #[test]
    fn no_checkpoint_is_made_with_a_broken_note() {
        let case = Case::new();
        let (layout, project) = (&case.spec.layout, &case.spec.project);
        let look = || inspect_copy_for_checkpoint(layout, project).map(|(_, note)| note);
        let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert_eq!(look().unwrap(), note);
        note.told = vec!["HEAD".into()];
        yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();
        let refusal = look().unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
        let what = "The recorded commit of the copy is no commit number.";
        assert_eq!(refusal.message, what);
        assert!(refusal.hint.unwrap().contains("Put Sandyard's own note"));
    }

    /// The note of a checkpoint becomes the one of the copy, so a broken one stops `undo` as well.
    #[test]
    fn undo_takes_no_checkpoint_with_a_broken_note() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.save("000001");
        let present = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let newest = || choose(layout, copy_dir_name(layout).unwrap(), &present, None);
        assert_eq!(newest().unwrap().id, "000001");
        let path = case.store().join("000001.json");
        let mut note: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        note["meta"]["landed"] = serde_json::json!({"from": "HEAD", "to": "HEAD", "first": true});
        fs::write(&path, serde_json::to_vec(&note).unwrap()).unwrap();
        let refusal = newest().map(|chosen| chosen.id).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder);
        let what = "The recorded commit of the copy is no commit number.";
        assert_eq!(refusal.message, what);
        // Nothing in the message may cost more than this one.
        let place = case.store().join("000001");
        let hint = |other: &str| {
            format!(
                "The saved state 000001 is broken, and nothing was changed. Put Sandyard's own note {path:?} back as it was, for example from a \
                 backup.{other} This command deletes only 000001, for good and with all that it \
                 holds:\n  chmod -R u+rwX {0} && rm -rf {0} {0}.json",
                place.display()
            )
        };
        assert_eq!(refusal.hint.unwrap(), hint(""));

        // Another one that is sound is named, and its command works.
        case.save("000002");
        let name = copy_dir_name(layout).unwrap();
        assert_eq!(newest().unwrap().id, "000002");
        let refusal = choose(layout, name, &present, Some(1)).map(|chosen| chosen.id);
        let other = " To bring another one back, run `sandyard undo --checkpoint 000002`.";
        assert_eq!(refusal.unwrap_err().hint.unwrap(), hint(other));
        assert_eq!(
            choose(layout, name, &present, Some(2)).unwrap().id,
            "000002"
        );

        // A newer old copy from another branch cannot come back here, so it is not the one.
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        case.start();
        let present = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let asked = |seq| choose(layout, name, &present, Some(seq)).map(|chosen| chosen.id);
        assert!(
            asked(3)
                .unwrap_err()
                .message
                .contains("old copy for the branch \"main\"")
        );
        assert_eq!(asked(1).unwrap_err().hint.unwrap(), hint(other));

        // A second broken one is not named either.
        fs::write(case.store().join("000002.json"), {
            note["seq"] = 2.into();
            note.to_string()
        })
        .unwrap();
        assert_eq!(asked(1).unwrap_err().hint.unwrap(), hint(""));
    }

    /// Without a note that can be read nobody knows what a saved state is, so `undo` refuses for all of
    /// them. The message has the way out, and after it the others come back.
    #[test]
    fn a_note_that_is_no_json_can_be_moved_aside() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.save("000001");
        case.save("000002");
        let present = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let name = copy_dir_name(layout).unwrap();
        let newest = || choose(layout, name, &present, None).map(|chosen| chosen.id);
        assert_eq!(newest().unwrap(), "000002", "the control");
        fs::write(case.store().join("000002.json"), "{").unwrap();
        let hint = newest().unwrap_err().hint.unwrap();
        assert!(hint.contains("000002.json"), "{hint}");
        let way = "move first the folder 000002 beside it and then the file to a folder of your own, \
                   and then run the command again.";
        assert!(hint.ends_with(way), "{hint}");
        let own = layout.yard_dir.with_file_name("own");
        fs::create_dir(&own).unwrap();
        for name in ["000002", "000002.json"] {
            fs::rename(case.store().join(name), own.join(name)).unwrap();
        }
        assert_eq!(newest().unwrap(), "000001");
    }

    /// The owner's checkpoints fit on every branch, as before, and an old copy only on its own.
    #[test]
    fn undo_takes_an_old_copy_only_on_its_branch() {
        let case = Case::new();
        let layout = &case.spec.layout;
        let newest = || {
            let present = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
            choose(layout, copy_dir_name(layout).unwrap(), &present, None)
                .map(|chosen| chosen.id)
                .map_err(|e| e.hint.unwrap())
        };
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        case.start();
        let hint = newest().unwrap_err();
        assert!(
            hint.contains(
                "an old copy for the branch \"main\". To get it back, go back to the branch \"main\" \
                 and run `sandyard undo --checkpoint 000001`."
            ),
            "{hint}"
        );
        case.change(Change::Branch("main"));
        assert_eq!(newest().unwrap(), "000001");
        case.leave(What::Empty);
        case.start();
        // The newest one is from `b` now.
        assert_eq!(newest().unwrap(), "000001");
        case.change(Change::Branch("b"));
        assert_eq!(newest().unwrap(), "000002");
        case.save("000003");
        assert_eq!(newest().unwrap(), "000003");
        case.change(Change::Branch("main"));
        assert_eq!(newest().unwrap(), "000003");
        case.change(Change::Branch("c"));
        assert_eq!(newest().unwrap(), "000003");

        // What `undo` has brought back does not stay here. Its place is free for another one.
        let store = File::from(ensure_private_dir(&case.store()).unwrap().into_fd());
        drop_kept(&store, "000002").unwrap();
        let left = ["000001", "000001.json", "000003", "000003.json"];
        assert_eq!(Case::names(&case.store()), left);
    }

    /// Of several copies in one yard, each has its own two old copies.
    #[test]
    fn an_old_copy_of_another_worktree_does_not_count() {
        let case = Case::new();
        let layout = &case.spec.layout;
        for (branch, id) in [("b", "000001"), ("c", "000002")] {
            case.leave(What::Ignored);
            case.change(Change::Branch(branch));
            case.start();
            let file = case.store().join(format!("{id}.json"));
            let note = fs::read_to_string(&file).unwrap();
            let name = copy_dir_name(layout).unwrap();
            fs::write(&file, note.replace(name, "copy-other")).unwrap();
        }
        assert_eq!(all_kept(layout).unwrap().len(), 2, "the control");
        assert!(kept_copies(layout).unwrap().is_empty());
        case.leave(What::Ignored);
        case.change(Change::Branch("d"));
        case.start();
        assert_eq!(all_kept(layout).unwrap().len(), 3);
    }

    /// A start with too little room names each old copy with its size, and nothing without one.
    #[test]
    fn too_little_room_names_the_old_copies() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.save("000001");
        let low = || Refusal::new(RefusalKind::DiskReserveLow, "low").with_hint("Make room.");
        assert_eq!(name_kept(low(), layout, None), low());
        case.leave(What::Ignored);
        fs::write(case.copy().join("build/big"), vec![b'x'; 3 << 20]).unwrap();
        case.change(Change::Branch("b"));
        case.start();
        let hint = name_kept(low(), layout, None).hint.unwrap();
        let place = case.store().join("000002");
        let size = walk_usage(&open_checked_dir(&case.store(), Path::new("000002")).unwrap());
        let size = size.unwrap().bytes.div_ceil(1 << 20);
        assert!(size >= 3, "{size}");
        let lines = format!(
            "\n  {size} MiB, from the branch \"main\", with 1 entry that Git ignores (\"build/\"):\n    \
             chmod -R u+rwX {0} && rm -rf {0} {0}.json",
            place.display()
        );
        assert!(hint.starts_with("Make room.\nThe yard "), "{hint}");
        assert!(hint.ends_with(&lines), "{hint}");
        // Not the one that is just being brought back.
        assert_eq!(name_kept(low(), layout, Some(2)), low());

        // One with commits stands last, although it is older, and says so.
        case.leave(What::Commit);
        case.change(Change::Branch("c"));
        case.start();
        case.leave(What::Empty);
        case.change(Change::Branch("d"));
        case.start();
        let hint = name_kept(low(), layout, None).hint.unwrap();
        let place = |text: &str| hint.find(text).unwrap_or_else(|| panic!("{text}: {hint}"));
        let warning = "These hold commits or other work that can be nowhere else, and the commands \
                       delete that too:\n";
        assert!(place("000004.json") < place(warning), "{hint}");
        assert!(place(warning) < place("000003.json"), "{hint}");
    }

    /// An agent can have closed a folder. The commands of the message delete the old copy all the same,
    /// and after the next lock nothing of it is left. A large one leaves some of the counting to the next.
    #[test]
    fn the_commands_of_the_message_delete_each_old_copy() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.leave(What::Ignored);
        for n in 0..200 {
            fs::write(case.copy().join(format!("build/{n}")), "x").unwrap();
        }
        case.change(Change::Branch("b"));
        case.start();
        case.leave(What::Ignored);
        let closed = case.copy().join("build/closed");
        fs::create_dir(&closed).unwrap();
        fs::write(closed.join("file"), "x").unwrap();
        case.change(Change::Branch("c"));
        case.start();
        let closed = case.store().join("000002/build/closed");
        fs::set_permissions(closed, Permissions::from_mode(0o000)).unwrap();

        let low = Refusal::new(RefusalKind::DiskReserveLow, "low");
        let refusal = name_kept_within(low, layout, None, 200, Duration::from_secs(600));
        let hint = refusal.hint.unwrap();
        assert!(
            hint.contains("\n  at least 0 MiB, from the branch \"main\""),
            "{hint}"
        );
        assert!(
            hint.contains("\n  of unknown size, from the branch \"b\""),
            "{hint}"
        );
        let commands = hint.lines().filter(|line| line.starts_with("    "));
        let commands: Vec<_> = commands.collect();
        assert_eq!(commands.len(), 2, "{hint}");
        for command in commands {
            let _guard = yards::FORK_GUARD.read().unwrap();
            let mut shell = std::process::Command::new("/bin/sh");
            assert!(shell.args(["-c", command]).status().unwrap().success());
        }
        finish_exchange(layout).unwrap();
        assert!(!case.store().exists());
    }

    /// An agent can have made any number of files. The message comes all the same.
    #[test]
    fn too_little_room_does_not_count_an_old_copy_to_its_end() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.leave(What::Ignored);
        for n in 0..200 {
            fs::write(case.copy().join(format!("build/{n}")), vec![b'x'; 10_000]).unwrap();
        }
        case.change(Change::Branch("b"));
        case.start();
        let low = || Refusal::new(RefusalKind::DiskReserveLow, "low");
        let said = |entries, time| {
            let refusal = name_kept_within(low(), layout, None, entries, time);
            refusal.hint.unwrap()
        };
        let long = Duration::from_secs(600);
        assert!(!said(u64::MAX, long).contains("at least"));
        let short = said(20, long);
        assert!(
            short.contains("\n  at least 0 MiB, from the branch"),
            "{short}"
        );
        assert!(short.contains("000001.json"), "{short}");
        assert!(said(u64::MAX, Duration::ZERO).contains("\n  at least 0 MiB"));
        // It really stops there.
        let folder = open_checked_dir(&case.store(), Path::new("000001")).unwrap();
        let (usage, is_all) = walk_usage_within(&folder, 20, None).unwrap();
        assert_eq!((usage.entries, is_all), (20, false));
        assert!(walk_usage(&folder).unwrap().entries > 200);
    }

    // ------------------------------------------------------------ undo

    /// In the place of the offline yard.
    pub(super) fn duplicate(from: &CheckedDir, to: &CheckedDir) -> SandyardResult<()> {
        let _guard = yards::FORK_GUARD.read().unwrap();
        let mut cp = std::process::Command::new("/usr/bin/cp");
        cp.arg("-a")
            .args([from.path().join("."), to.path().to_owned()]);
        assert!(cp.status().unwrap().success());
        Ok(())
    }

    fn undo_until(
        case: &Case,
        asked: Option<u64>,
        after: &mut dyn FnMut(Step) -> SandyardResult<()>,
    ) -> SandyardResult<Undone> {
        let spec = &case.spec;
        exchange_with_saved(
            (&spec.paths, &spec.project, &spec.layout, &case.lock),
            &spec.effective_rules.rules.limits,
            &crate::work::tests::no_walls(),
            asked,
            after,
        )
    }

    /// The number that came back, and what the owner reads.
    #[track_caller]
    fn undo(case: &Case, asked: Option<u64>) -> (String, String) {
        let undone = undo_until(case, asked, &mut |_| Ok(())).unwrap();
        let text = undone.text(&case.spec.layout.yard_id);
        println!("{text}");
        (undone.id, text)
    }

    /// Without the index, which Git refreshes when it looks.
    fn files(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        let mut all = tree(dir);
        all.remove(Path::new(".git/index"));
        all
    }

    /// A checkpoint of the owner with the files of the copy.
    fn save(case: &Case, id: &str) {
        case.save(id);
        let place = case.store().join(id);
        fs::remove_dir_all(&place).unwrap();
        let from = open_checked_dir(
            case.copy().parent().unwrap(),
            Path::new(case.copy().file_name().unwrap()),
        );
        ensure_private_dir(&place).unwrap();
        duplicate(
            &from.unwrap(),
            &open_checked_dir(&case.store(), Path::new(id)).unwrap(),
        )
        .unwrap();
    }

    fn ids(case: &Case) -> Vec<String> {
        let mut names = Case::names(&case.store());
        names.retain(|name| !name.ends_with(".json"));
        names
    }

    fn land_copy(case: &Case, name: &str) -> String {
        use crate::update::tests::git;
        let layout = &case.spec.layout;
        let owner = &case.spec.project.worktree_root;
        let tip = make(case.copy(), name, "new\n");
        git(
            owner,
            &["fetch", "-q", case.copy().to_str().unwrap(), "HEAD"],
        );
        git(owner, &["merge", "-q", "--ff-only", &tip]);
        let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        note.reviewed_commit = Some(tip.clone());
        note.reviewed_base = Some(note.base_commit.clone());
        note.reviewed_branch = Some(note.branch.clone());
        yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();
        assert_eq!(
            land::finish_locked(layout, &case.lock)
                .unwrap()
                .unwrap()
                .landed_commit,
            tip
        );
        tip
    }

    fn recovery_command(tip: &str) -> String {
        crate::printed::git_here(&format!("branch taken-back-{} {tip}", &tip[..12]))
    }

    fn rewritten_landing(case: &Case, n: usize, rewrite: &str) -> (String, String) {
        use crate::update::tests::git;
        let owner = &case.spec.project.worktree_root;
        let file = format!("file-{n}");
        if rewrite == "squash" {
            make(case.copy(), &format!("first-{n}"), "also new\n");
        }
        let tip = land_copy(case, &file);
        case.leave(What::Ignored);
        match rewrite {
            "change" => {
                fs::write(owner.join(&file), "different\n").unwrap();
                git(owner, &["commit", "-qam", "Changed", "--amend"]);
            }
            "squash" => {
                git(owner, &["reset", "--soft", "HEAD~2"]);
                git(owner, &["commit", "-qm", "Together"]);
            }
            "reword" => case.change(Change::Rewrite("New words")),
            _ => unreachable!(),
        }
        assert_ne!(git(owner, &["rev-parse", "HEAD"]), tip);
        let live = land::read_note(&case.spec.layout.copy_meta_file).unwrap();
        assert_eq!(land::landed_gone(&live).unwrap().last, tip);
        (tip, case.start())
    }

    #[test]
    fn six_changed_amends_warn_before_rotation_and_name_each_actual_deletion() {
        let case = Case::new();
        let mut tips = vec![];
        let mut warned = vec![];
        for n in 1..=6 {
            let (tip, news) = rewritten_landing(&case, n, "change");
            assert!(news.contains(&recovery_command(&tip)), "{news}");
            tips.push(tip);
            assert!(
                !news.contains("does not delete this copy by itself"),
                "{news}"
            );
            assert!(
                !news.contains("there and 1 entry") && !news.contains("The oldest one goes now"),
                "{news}"
            );
            let left = ids(&case);
            let last_three: Vec<_> = (n.saturating_sub(MAX_KEPT).max(1)..=n)
                .map(|i| format!("{i:06}"))
                .collect();
            assert_eq!(left, last_three, "{news}");
            if n > MAX_KEPT + 1 {
                let id = warned.last().unwrap();
                assert!(
                    news.contains(&format!("Sandyard deleted old copy {id}")),
                    "{news}"
                );
                assert!(!case.store().join(id).exists());
            }
            if n > MAX_KEPT {
                let id = &left[0];
                let lost = &tips[n - MAX_KEPT - 1];
                assert!(news.contains(&format!("Old copy {id} records")), "{news}");
                assert!(news.contains(&recovery_command(lost)), "{news}");
                assert!(
                    news.contains(&format!("sandyard undo --checkpoint {id}")),
                    "{news}"
                );
                assert!(news.contains("The next start may delete it"), "{news}");
                warned.push(id.clone());
            }
            let mut advice = String::new();
            let saved = checkpoint_summary(&case.spec.layout, &mut advice)
                .unwrap()
                .unwrap();
            assert_eq!(saved.may_be_work, left.len() as u64, "{advice}");
            for tip in tips.iter().rev().take(left.len()) {
                assert!(advice.contains(tip), "{advice}");
            }
        }
        let news = case.start();
        assert!(news.contains("Sandyard deleted old copy 000004"), "{news}");
        assert_eq!(ids(&case), ["000005", "000006"]);
        assert!(case.start().is_empty());
    }

    #[test]
    fn saving_every_landing_does_not_silence_the_next_deletion() {
        use crate::update::tests::git;
        let case = Case::new();
        let owner = &case.spec.project.worktree_root;
        let mut tips = vec![];
        for n in 1..=4 {
            let (tip, news) = rewritten_landing(&case, n, "change");
            if n == 4 {
                assert!(news.contains("Old copy 000002 records"), "{news}");
            }
            tips.push(tip);
        }
        for tip in tips {
            git(
                owner,
                &["branch", &format!("taken-back-{}", &tip[..12]), &tip],
            );
        }
        let news = case.start();
        assert!(news.contains("Sandyard deleted old copy 000002"), "{news}");
        assert!(!news.contains("taken-back-"), "{news}");
        assert_eq!(ids(&case), ["000003", "000004"]);
        assert!(case.start().is_empty());
    }

    #[test]
    fn a_new_lost_landing_counts_towards_the_same_limit_the_start_announces() {
        let case = Case::new();
        for other in ["b", "c"] {
            case.leave(What::Ignored);
            case.change(Change::Branch(other));
            case.start();
        }
        assert_eq!(ids(&case), ["000001", "000002"]);
        let (tip, news) = rewritten_landing(&case, 3, "change");
        assert!(
            news.contains("The oldest one goes now") && news.contains(&tip),
            "{news}"
        );
        assert_eq!(ids(&case), ["000002", "000003"], "{news}");
        assert!(case.start().is_empty());
    }

    #[test]
    fn a_failed_rotation_never_claims_to_have_removed_the_copy() {
        let case = Case::new();
        for branch in ["b", "c"] {
            case.leave(What::Ignored);
            case.change(Change::Branch(branch));
            case.start();
        }
        case.leave(What::Ignored);
        case.change(Change::Branch("d"));
        BROKEN.set(Some(".gone-000001"));
        let news = case.start();
        BROKEN.set(None);
        assert!(
            !news.contains("goes now") && !news.contains("deleted old copy"),
            "{news}"
        );
        assert_eq!(ids(&case), ["000001", "000002", "000003"]);
        let news = case.start();
        assert!(news.contains("The oldest one goes now"), "{news}");
        assert_eq!(ids(&case), ["000002", "000003"]);
    }

    #[test]
    fn an_older_notice_about_work_is_not_a_warning_before_deletion() {
        use crate::update::tests::git;
        let case = Case::new();
        let (tip, _) = rewritten_landing(&case, 1, "change");
        for branch in ["b", "c"] {
            case.leave(What::Ignored);
            case.change(Change::Branch(branch));
            case.start();
        }
        // As written by an earlier version, before the owner saved the landing.
        let path = case.store().join("000001.json");
        let mut note: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        note.as_object_mut().unwrap().remove("notice");
        note["told"] = true.into();
        fs::write(path, serde_json::to_vec(&note).unwrap()).unwrap();
        git(&case.spec.project.worktree_root, &["branch", "saved", &tip]);
        let news = case.start();
        assert!(news.contains("sandyard undo --checkpoint 000001"), "{news}");
        assert_eq!(ids(&case), ["000001", "000002", "000003"]);
        let news = case.start();
        assert!(news.contains("The oldest one goes now"), "{news}");
        assert_eq!(ids(&case), ["000002", "000003"]);
    }

    #[test]
    fn undo_can_displace_an_announced_copy_but_cannot_spend_a_landings_extra_start() {
        for missing in [false, true] {
            let case = Case::new();
            if missing {
                rewritten_landing(&case, 1, "change");
            } else {
                case.leave(What::Ignored);
                case.change(Change::Branch("b"));
                case.start();
            }
            case.leave(What::Ignored);
            case.change(Change::Branch("c"));
            let news = case.start();
            assert!(news.contains("undo --checkpoint 000001"), "{news}");
            save(&case, "000003");
            case.leave(What::Ignored);
            let (_, news) = undo(&case, Some(3));
            assert_eq!(news.contains("goes now"), !missing, "{news}");
            assert_eq!(case.store().join("000001").exists(), missing);
            if missing {
                let news = case.start();
                assert!(
                    news.contains("Old copy 000001 records") && news.contains("taken-back-"),
                    "{news}"
                );
                assert!(case.store().join("000001").exists());
                let news = case.start();
                assert!(news.contains("Sandyard deleted old copy 000001"), "{news}");
            }
            assert_eq!(ids(&case), ["000002", "000003", "000004"]);
        }
    }

    #[test]
    fn six_squashes_and_six_reworded_amends_leave_no_lost_landing_in_old_copies() {
        for rewrite in ["squash", "reword"] {
            let case = Case::new();
            for n in 1..=6 {
                let (tip, news) = rewritten_landing(&case, n, rewrite);
                assert!(
                    !news.contains("taken-back-") && !news.contains(&tip),
                    "{rewrite} {n}: {news}"
                );
                assert_eq!(ids(&case).len(), n.min(MAX_KEPT));
                let mut advice = String::new();
                let saved = checkpoint_summary(&case.spec.layout, &mut advice)
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.may_be_work, 0, "{rewrite} {n}: {advice}");
                assert!(advice.is_empty(), "{advice}");
            }
        }
    }

    #[test]
    fn only_a_branch_since_the_base_can_hold_an_old_landings_tree() {
        use crate::update::tests::git;
        let case = Case::new();
        let owner = &case.spec.project.worktree_root;
        let base = git(owner, &["rev-parse", "HEAD"]);
        let (tip, _) = rewritten_landing(&case, 1, "change");
        let tree = git(owner, &["rev-parse", &format!("{tip}^{{tree}}")]);
        // What holds it must still hold it when the yard goes, see `delete::witness`.
        let held = |commit: Option<&str>| {
            let saved = checkpoint_summary(&case.spec.layout, &mut String::new());
            let held = saved.unwrap().unwrap().held;
            let held: Vec<_> = held
                .iter()
                .map(|claim| (&*claim.commit, claim.landed))
                .collect();
            assert_eq!(held, Vec::from_iter(commit.map(|commit| (commit, true))));
        };
        let lost = || {
            let mut advice = String::new();
            let saved = checkpoint_summary(&case.spec.layout, &mut advice)
                .unwrap()
                .unwrap();
            assert_eq!(
                saved.may_be_work,
                u64::from(advice.contains(&tip)),
                "{advice}"
            );
            !advice.is_empty()
        };
        assert!(lost());
        held(None);
        let unrelated = git(owner, &["commit-tree", &tree, "-m", "Orphan"]);
        git(owner, &["branch", "unrelated", &unrelated]);
        assert!(lost());
        let same = git(
            owner,
            &["commit-tree", &tree, "-p", &base, "-m", "New words"],
        );
        git(owner, &["tag", "same", &same]);
        assert!(lost());
        git(owner, &["branch", "other", &same]);
        assert!(!lost());
        held(Some(&same));
        git(owner, &["branch", "-D", "other"]);
        assert!(lost());
        git(owner, &["tag", "original", &tip]);
        assert!(!lost());
        held(Some(&tip));
    }

    #[test]
    fn a_missing_project_does_not_turn_an_old_landing_alone_into_work() {
        let case = Case::new();
        let (tip, _) = rewritten_landing(&case, 1, "change");
        let owner = &case.spec.project.worktree_root;
        let moved = owner.with_file_name("moved");
        fs::rename(owner, &moved).unwrap();
        let mut advice = String::new();
        let saved = checkpoint_summary(&case.spec.layout, &mut advice)
            .unwrap()
            .unwrap();
        assert_eq!(saved.may_be_work, 0, "{advice}");
        assert_eq!(saved.no_work[0].id(), "000001");
        assert!(advice.is_empty(), "{advice}");
        fs::rename(&moved, owner).unwrap();
        let saved = checkpoint_summary(&case.spec.layout, &mut advice)
            .unwrap()
            .unwrap();
        assert_eq!(saved.may_be_work, 1);
        assert!(advice.contains(&tip), "{advice}");
    }

    #[test]
    fn ten_old_copies_share_one_look_at_the_owners_branches() {
        use crate::update::tests::git;
        let case = Case::new();
        let owner = &case.spec.project.worktree_root;
        let layout = &case.spec.layout;
        let base = git(owner, &["rev-parse", "HEAD"]);
        let mut tips = vec![];
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"] {
            tips.push(land_copy(&case, name));
            case.leave(What::Commit);
            case.change(Change::Branch(name));
            case.start();
        }
        assert_eq!(ids(&case).len(), 10);
        case.start(); // Tell the owner about the last copy too.
        land::DELIVERY_QUERIES.set(0);
        assert!(case.start().is_empty());
        assert_eq!(land::DELIVERY_QUERIES.get(), 0);
        let mut advice = String::new();
        let saved = checkpoint_summary(layout, &mut advice).unwrap().unwrap();
        assert_eq!(saved.old_work.len(), 10);
        assert_eq!(land::DELIVERY_QUERIES.get(), 1);
        assert!(advice.is_empty(), "{advice}");

        // Even the copies beyond the first five have their own recovery command.
        git(owner, &["reset", "-q", "--hard", &base]);
        for name in ["main", "a", "b", "c", "d", "e", "f", "g", "h", "i"] {
            git(owner, &["branch", "-D", name]);
        }
        checkpoint_summary(layout, &mut advice).unwrap();
        for tip in tips {
            assert!(advice.contains(&recovery_command(&tip)), "{advice}");
        }
    }

    #[test]
    fn a_checkpoint_keeps_its_own_recovery_command_and_a_bad_landing_is_never_safe() {
        use crate::update::tests::git;
        let case = Case::new();
        let layout = &case.spec.layout;
        let owner = &case.spec.project.worktree_root;
        let tip = land_copy(&case, "one");
        save(&case, "000001");
        case.leave(What::Ignored);
        case.change(Change::Branch("side"));
        case.start();
        git(owner, &["branch", "-D", "main"]);
        git(owner, &["reset", "-q", "--hard", "HEAD^"]);
        let mut advice = String::new();
        let saved = checkpoint_summary(layout, &mut advice).unwrap().unwrap();
        assert_eq!(saved.may_be_work, 2);
        assert!(advice.contains("Checkpoint 000001") && advice.contains("Old copy 000002"));
        assert!(advice.contains(&recovery_command(&tip)));

        // Nothing can be counted for the damaged note. No Git command may use its text.
        git(owner, &["tag", "kept", &tip]);
        let file = case.store().join("000002.json");
        let mut note: CheckpointNote = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        note.meta.landed.as_mut().unwrap().to = "--all".into();
        fs::write(file, serde_json::to_vec(&note).unwrap()).unwrap();
        let mut advice = String::new();
        let saved = checkpoint_summary(layout, &mut advice).unwrap().unwrap();
        assert_eq!(saved.old_work[0].id(), "000002");
        assert!(
            advice.contains("Nobody can tell")
                && !advice.contains(&crate::printed::git_here("branch")),
            "{advice}"
        );
        assert!(!advice.contains("000001"));
    }

    #[test]
    fn a_reset_protects_the_old_copy_until_a_branch_holds_its_landing() {
        use crate::update::tests::git;
        let case = Case::new();
        let owner = &case.spec.project.worktree_root;
        let layout = &case.spec.layout;
        git(owner, &["branch", "side"]);
        let first = land_copy(&case, "one");
        case.leave(What::Ignored);
        git(owner, &["switch", "-q", "side"]);
        case.start();
        land_copy(&case, "two");
        git(owner, &["switch", "-q", "main"]);
        let summary = || {
            checkpoint_summary(layout, &mut String::new())
                .unwrap()
                .unwrap()
        };
        assert_eq!(summary().may_be_work, 0);
        git(owner, &["reset", "-q", "--hard", "HEAD^"]);
        assert_eq!(
            git(&case.store().join("000001"), &["rev-parse", "HEAD"]),
            first
        );
        assert_eq!(summary().may_be_work, 1);
        let command = recovery_command(&first);
        let mut advice = String::new();
        checkpoint_summary(layout, &mut advice).unwrap();
        assert!(advice.contains(&command), "{advice}");

        // The two newest old copies would normally displace the first.
        git(owner, &["switch", "-q", "side"]);
        for other in ["next", "another"] {
            case.leave(What::Ignored);
            case.change(Change::Branch(other));
            case.start();
        }
        assert_eq!(ids(&case), ["000001", "000002", "000003"]);
        git(
            owner,
            &command.split_whitespace().skip(1).collect::<Vec<_>>(),
        );
        assert_eq!(summary().may_be_work, 0);
        let news = case.start();
        assert!(news.contains("Sandyard deleted old copy 000001"), "{news}");
        assert_eq!(ids(&case), ["000002", "000003"]);
    }

    #[test]
    fn repeated_undo_does_not_keep_a_copy_without_the_missing_landing() {
        use crate::update::tests::git;
        for still_in_copy in [false, true] {
            let case = Case::new();
            save(&case, "000001");
            let tip = land_copy(&case, "one");
            if !still_in_copy {
                undo(&case, None);
                assert_eq!(ids(&case), ["000001"]);
            }
            let owner = &case.spec.project.worktree_root;
            git(owner, &["reset", "-q", "--hard", "HEAD^"]);
            let (_, text) = undo(&case, None);
            assert_eq!(
                text.contains("holds 1 commit that had landed"),
                still_in_copy
            );
            assert!(
                text.contains(&format!("branch taken-back-{} {tip}", &tip[..12])),
                "{text}"
            );
            undo(&case, None);
            if still_in_copy {
                assert_eq!(ids(&case), ["000001", "000002"]);
                assert!(case.store().join("000002/one").exists());
            } else {
                assert_eq!(ids(&case), ["000001"]);
            }
            let note = land::read_note(&case.spec.layout.copy_meta_file).unwrap();
            assert_eq!(land::landed_gone(&note).unwrap().last, tip);
        }
    }

    fn check_recovery(case: &Case, tip: &str) {
        use crate::update::tests::git;
        let note = land::read_note(&case.spec.layout.copy_meta_file).unwrap();
        assert_eq!(note.landed.as_ref().unwrap().to, tip);
        let lost = land::landed_gone(&note).unwrap();
        let command = recovery_command(tip);
        assert_eq!(lost.way_back().as_deref(), Some(command.as_str()));
        git(
            &case.spec.project.worktree_root,
            &command.split_whitespace().skip(1).collect::<Vec<_>>(),
        );
        assert_eq!(land::landed_gone(&note), None);
    }

    #[test]
    fn undo_across_an_owner_commit_keeps_the_later_landing() {
        use crate::update::tests::git;
        for after_start in [false, true] {
            let case = Case::new();
            let owner = &case.spec.project.worktree_root;
            let base = git(owner, &["rev-parse", "HEAD"]);
            let first = land_copy(&case, "one");
            if !after_start {
                save(&case, "000001");
            }
            let mine = make(owner, "mine", "mine\n");
            case.start();
            if after_start {
                save(&case, "000001");
            }
            let last = land_copy(&case, "two");
            assert_eq!(undo(&case, None).0, "000001");
            assert_eq!(
                git(case.copy(), &["rev-parse", "HEAD"]),
                if after_start { mine } else { first }
            );
            git(owner, &["reset", "-q", "--hard", &base]);
            check_recovery(&case, &last);
        }
    }

    #[test]
    fn undo_after_a_partial_reset_or_amend_recovers_the_saved_landing() {
        use crate::update::tests::git;
        for amend in [false, true] {
            let case = Case::new();
            let owner = &case.spec.project.worktree_root;
            make(case.copy(), "one", "one\n");
            land_copy(&case, "two");
            let last = land_copy(&case, "three");
            save(&case, "000001");
            if amend {
                git(owner, &["commit", "-q", "--amend", "-m", "amended"]);
            } else {
                git(owner, &["reset", "-q", "--hard", "HEAD^"]);
            }
            // A start can put the missing commit back into the copy for the agent.
            let scratch = owner.with_file_name("scratch");
            fs::create_dir_all(&scratch).unwrap();
            crate::update::update_copy(&case.spec, &scratch, &mut |_| Ok(()), &mut |_| {}).unwrap();
            if amend {
                land_copy(&case, "four");
            }
            assert_eq!(undo(&case, Some(1)).0, "000001");
            assert_eq!(git(case.copy(), &["rev-parse", "HEAD"]), last);
            check_recovery(&case, &last);
        }
    }

    #[test]
    fn undo_as_printed_on_a_branch_switch_keeps_the_right_landing() {
        use crate::update::tests::git;
        for (independent, aside) in [(true, false), (true, true), (false, false)] {
            let case = Case::new();
            let owner = &case.spec.project.worktree_root;
            if independent {
                git(owner, &["branch", "side"]);
            }
            let first = land_copy(&case, "one");
            case.leave(What::Ignored);
            if independent {
                git(owner, &["switch", "-q", "side"]);
            } else {
                git(owner, &["switch", "-qc", "side"]);
                make(owner, "mine", "mine\n");
            }
            let news = case.start();
            assert!(news.contains("sandyard undo --checkpoint 000001"), "{news}");
            let second = land_copy(&case, "two");
            if aside {
                case.leave(What::Ignored);
            }
            git(owner, &["switch", "-q", "main"]);
            assert_eq!(undo(&case, Some(1)).0, "000001");
            assert_eq!(git(case.copy(), &["rev-parse", "HEAD"]), first);
            assert!(!case.store().join("000001").exists());
            git(owner, &["reset", "-q", "--hard", "HEAD^"]);
            git(owner, &["branch", "-D", "side"]);
            check_recovery(&case, if independent { &first } else { &second });
            if aside {
                let file = case.store().join("000002.json");
                let note: CheckpointNote =
                    serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
                assert!(note.aside);
                assert_eq!(note.meta.landed.as_ref().unwrap().to, second);
                let gone = land::landed_gone(&note.meta).unwrap();
                assert_eq!(gone.way_back().unwrap(), recovery_command(&second));
            } else {
                assert!(ids(&case).is_empty());
            }
        }
    }

    #[test]
    fn undo_keeps_a_later_landing_on_the_same_line_of_history() {
        let case = Case::new();
        land_copy(&case, "one");
        save(&case, "000001");
        let tip = land_copy(&case, "two");
        undo(&case, None);
        let note = yards::read_copy_metadata(&case.spec.layout.copy_meta_file).unwrap();
        assert_eq!(note.landed.unwrap().to, tip);
    }

    /// 0.4 notes a landing without a word about the disk. One wait is enough for it, in `undo` and in a
    /// start that puts a new copy in the place of the old one.
    #[test]
    fn a_landing_of_0_4_is_waited_for_once() {
        use crate::folders::tests::NOTED;
        for undone in [true, false] {
            let case = Case::new();
            save(&case, "000001");
            let file = &case.spec.layout.copy_meta_file;
            let mut note = yards::read_copy_metadata(file).unwrap();
            note.landed = Some(crate::types::Landed {
                from: "1".repeat(40),
                to: note.base_commit.clone(),
                first: true,
                on_disk: false,
            });
            let landed = note.landed.clone();
            yards::write_copy_metadata(file, &note).unwrap();
            let waits = ["second", "third", "fourth"].map(|branch| {
                NOTED.take();
                if undone {
                    undo(&case, None);
                } else {
                    case.change(Change::Branch(branch));
                    assert!(case.start().contains("has a new copy now"));
                }
                NOTED.take().len()
            });
            assert_eq!(waits, [1, 0, 0], "{undone}");
            // Nothing else about the landing has changed.
            let mut now = yards::read_copy_metadata(file).unwrap().landed;
            assert!(std::mem::take(&mut now.as_mut().unwrap().on_disk));
            assert_eq!(now, landed);
        }
    }

    /// This program runs itself again under strace, which answers for a slow disk.
    #[test]
    fn undo_says_that_it_waits_for_the_disk() {
        const AGAIN: &str = "SANDYARD_TEST_SLOW_UNDO";
        if std::env::var_os(AGAIN).is_some() {
            let case = Case::new();
            save(&case, "000001");
            let file = &case.spec.layout.copy_meta_file;
            let mut note = yards::read_copy_metadata(file).unwrap();
            note.landed = Some(crate::types::Landed {
                from: "1".repeat(40),
                to: note.base_commit.clone(),
                first: true,
                on_disk: false,
            });
            yards::write_copy_metadata(file, &note).unwrap();
            undo(&case, None);
            return;
        }
        for (time, says) in [("0", false), ("1500000", true)] {
            let mut again = std::process::Command::new("/usr/bin/strace");
            again.args(["-f", "-qq", "-e", "signal=none", "-o", "/dev/null"]);
            let slow = format!("inject=syncfs:retval=0:delay_enter={time}");
            again.args(["-e", "trace=syncfs", "-e", &slow]);
            again.arg(std::env::current_exe().unwrap());
            let name = "checkpoint::tests::undo_says_that_it_waits_for_the_disk";
            again.args([name, "--exact", "--nocapture"]);
            again.env(AGAIN, "").env("SANDYARD_TEST_DISK", "real");
            let output = again.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            let said = String::from_utf8(output.stderr).unwrap();
            let line = "Sandyard waits until the disk of your project has everything. This takes longer \
                        while other programs write a lot. Ctrl-C stops it, and the agent's copy is as it was.";
            assert_eq!(
                said.lines().filter(|l| *l == line).count(),
                says as usize,
                "{said}"
            );
        }
    }

    /// It can take long, and the commands of all other yards need this lock.
    #[test]
    fn a_start_finishes_what_was_left_while_the_lock_of_all_yards_is_free() {
        let (case, taken) = killed_undo();
        let store = case.store();
        ensure_private_dir(&store.join(format!("{GOING}000009"))).unwrap();
        let Case { spec, lock, .. } = case;
        yards::tests::release(lock);
        let all = spec.layout.yard_dir.parent().unwrap();
        let probe = File::open(all).unwrap();
        // The control: this look notices when somebody holds it.
        let held = File::open(all).unwrap();
        held.try_lock().unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        held.unlock().unwrap();
        let seen = std::rc::Rc::new(Cell::new(0));
        let looks = seen.clone();
        AT_A_CHANGE.set(Some(Box::new(move || {
            // A child of another test can keep a copy until exec. The start itself cannot
            // release a lock it still holds here until this callback returns.
            yards::wait_lock(&probe, "the folder of all yards")
                .expect("the start held the lock of all yards during recovery");
            probe.unlock().unwrap();
            looks.set(looks.get() + 1);
        })));
        let id = Some(&spec.layout.yard_id);
        let start = yards::acquire_yard(&spec.paths, &spec.project, None, id);
        AT_A_CHANGE.set(None);
        let (layout, _lock) = start.unwrap();
        assert_eq!(layout.yard_dir, spec.layout.yard_dir);
        assert_eq!(seen.get(), 4);
        // All of it is done when the start goes on.
        assert_eq!(files(&store.join("000002")), taken);
        let mut names = Case::names(&store);
        // `checkpoint` and `undo` make this one, and clear it away.
        names.retain(|name| name != SCRATCH_DIR);
        assert_eq!(names, ["000001", "000001.json", "000002", "000002.json"]);
    }

    #[test]
    fn a_cleanup_error_names_the_finished_undo_and_the_copy_kept() {
        let case = Case::new();
        save(&case, "000001");
        let saved = files(case.copy());
        fs::write(case.copy().join("draft"), "new work").unwrap();
        let present = files(case.copy());
        let note = case.store().join("000001.json");
        let first = case.store().join(".tmp-000001.json");
        let e = undo_until(&case, None, &mut |step| {
            if matches!(step, Step::Noted) {
                fs::rename(&note, &first).unwrap();
                FAIL_NOTE_LOOKUP.set(true);
            }
            Ok(())
        })
        .unwrap_err();
        assert!(e.message.contains("Input/output error"), "{e}");
        assert_eq!(files(case.copy()), saved);
        assert_eq!(files(&case.store().join("000002")), present);
        assert!(first.is_file());
        assert!(e.message.starts_with("Restored checkpoint 000001"), "{e}");
        assert!(e.message.contains("undo --checkpoint 000002"), "{e}");
        assert!(e.message.contains("Cleanup failed"), "{e}");
    }

    #[test]
    fn a_finished_undo_does_not_look_up_another_complete_checkpoint_again() {
        let case = Case::new();
        save(&case, "000001");
        case.leave(What::Ignored);
        let old = files(case.copy());
        case.change(Change::Rewrite("Again"));
        case.start();
        assert_eq!(ids(&case), ["000001", "000002"]);

        let undone = undo_until(&case, None, &mut |step| {
            if matches!(step, Step::Noted) {
                FAIL_NOTE_LOOKUP.set(true);
            }
            Ok(())
        });
        assert_eq!(files(case.copy()), old);
        let undone = undone.unwrap();
        assert_eq!(undone.id, "000002");
        assert!(
            undone
                .text(&case.spec.layout.yard_id)
                .starts_with("Restored ")
        );
        assert_eq!(ids(&case), ["000001"]);

        // The same lookup is needed for an interrupted save, and its failure must be reported.
        let note = case.store().join("000001.json");
        let first = case.store().join(".tmp-000001.json");
        fs::rename(&note, &first).unwrap();
        let e = cleanup_interrupted(&case.spec.layout, &case.lock).unwrap_err();
        assert!(e.message.contains("Input/output error"), "{e}");
        assert!(first.exists() && case.store().join("000001").exists());
        fs::rename(first, note).unwrap();
    }

    /// The start has told the owner to run `undo`, and in the same run the agent has made a commit.
    #[test]
    fn undo_of_an_old_copy_deletes_nothing_of_the_present_one() {
        let case = Case::new();
        case.leave(What::Ignored);
        let old = files(case.copy());
        case.change(Change::Rewrite("Again"));
        case.start();
        make(case.copy(), "work", "of this run\n");
        fs::write(case.copy().join("draft"), "not committed\n").unwrap();
        let present = files(case.copy());

        let (id, text) = undo(&case, None);
        assert_eq!(id, "000001");
        assert_eq!(files(case.copy()), old);
        assert_eq!(ids(&case), ["000002"]);
        assert_eq!(files(&case.store().join("000002")), present);
        let kept = "The copy that was there is kept, because it holds 1 commit since the saved base and 1 file new \
                    and not committed. To get it back, run `sandyard undo --checkpoint 000002`.\n";
        assert!(text.ends_with(kept), "{text}");
        // It can be somebody's work, so `delete` asks.
        let saved = checkpoint_summary(&case.spec.layout, &mut String::new())
            .unwrap()
            .unwrap();
        assert_eq!((saved.all, saved.may_be_work), (1, 1));

        // Without the number nothing comes back, and the message gives it. With it the two change again.
        let refusal = undo_until(&case, None, &mut |_| Ok(())).unwrap_err();
        let hint = refusal.hint.unwrap();
        assert!(
            hint.contains("run `sandyard undo --checkpoint 000002`"),
            "{hint}"
        );
        let (id, _) = undo(&case, Some(2));
        assert_eq!(id, "000002");
        assert_eq!(files(case.copy()), present);
        assert_eq!(ids(&case), ["000003"]);
        assert_eq!(files(&case.store().join("000003")), old);

        // The control: a present copy with nothing of its own is replaced, and nothing is kept.
        let case = Case::new();
        case.leave(What::Ignored);
        case.change(Change::Rewrite("Again"));
        case.start();
        let (_, text) = undo(&case, None);
        assert!(!text.contains("kept, because"), "{text}");
        assert!(ids(&case).is_empty());
    }

    #[test]
    fn another_undo_dates_the_work_count_saved_by_an_older_version() {
        let case = Case::new();
        save(&case, "000001");
        make(case.copy(), "work", "of the agent\n");
        undo(&case, None);
        // Older notes stored these words, which a later landing can make untrue.
        let name = case.store().join("000002.json");
        let note = fs::read_to_string(&name).unwrap();
        assert!(note.contains("1 commit since the saved base"));
        fs::write(&name, note.replace("since the saved base", "not landed")).unwrap();
        let (_, text) = undo(&case, None);
        assert!(
            text.contains("1 commit not landed when it was kept"),
            "{text}"
        );
    }

    /// A checkpoint of the owner stays what `undo` takes, however often. Each copy that it takes away is
    /// kept by the same rule. Here each has work, so all of them stay.
    #[test]
    fn undo_of_a_checkpoint_keeps_the_present_copy_and_stays_the_same_command() {
        let case = Case::new();
        save(&case, "000001");
        let saved = files(case.copy());
        for (round, name) in ["one", "two", "three"].into_iter().enumerate() {
            fs::write(case.copy().join(name), name).unwrap();
            let present = files(case.copy());
            let (id, text) = undo(&case, None);
            assert_eq!(id, "000001");
            // Nobody has left the branch, also when no old copy was there before.
            let way = format!(
                "The copy that was there is kept, because it holds 1 file new and not committed. To get \
                 it back, run `sandyard undo --checkpoint {:06}`.",
                round + 2
            );
            assert!(text.contains(&way), "{text}");
            assert_eq!(files(case.copy()), saved);
            assert_eq!(
                files(&case.store().join(format!("{:06}", round + 2))),
                present
            );
            // Each holds work, so none of them goes, and those before are named with their commands.
            assert!(!text.contains("at most"), "{text}");
            assert!(!text.contains("goes now"), "{text}");
            for older in 0..round {
                let way = format!(
                    "There is also an old copy from the branch \"main\", with 1 file new and not committed \
                     when it was kept. To get it back, run `sandyard undo --checkpoint {:06}`.\n",
                    older + 2
                );
                assert!(text.contains(&way), "{text}");
            }
        }
        assert_eq!(ids(&case), ["000001", "000002", "000003", "000004"]);
    }

    /// A message has named the number of an old copy that is gone by now. No later one gets it, also when
    /// nothing is left in the store, or when `undo` or the owner has removed the newest one.
    #[test]
    fn a_number_never_comes_again() {
        let case = Case::new();
        case.leave(What::Ignored);
        case.change(Change::Rewrite("Again"));
        case.start();
        assert_eq!(ids(&case), ["000001"]);
        undo(&case, None);
        assert!(!case.store().exists());
        case.change(Change::Rewrite("Once more"));
        case.start();
        assert_eq!(ids(&case), ["000002"]);
        let refusal = undo_until(&case, Some(1), &mut |_| Ok(())).unwrap_err();
        assert!(refusal.message.contains("has no checkpoint 000001"));

        // By hand, as the message for a full disk says.
        fs::remove_dir_all(case.store()).unwrap();
        fs::write(case.copy().join("draft"), "x").unwrap();
        save(&case, "000001");
        fs::write(case.copy().join("draft"), "y").unwrap();
        undo(&case, None);
        assert_eq!(ids(&case), ["000001", "000003"]);

        // Something else in the file stops only what needs a number, and nothing is changed.
        let layout = &case.spec.layout;
        fs::write(layout.yard_dir.join(LAST_NUMBER), "x").unwrap();
        fs::write(case.copy().join("draft"), "z").unwrap();
        let present = files(case.copy());
        let refusal = undo_until(&case, None, &mut |_| Ok(())).unwrap_err();
        assert!(refusal.message.contains("last number"), "{refusal:?}");
        assert!(refusal.hint.unwrap().contains(LAST_NUMBER));
        assert_eq!(files(case.copy()), present);
        assert_eq!(ids(&case), ["000001", "000003"]);
    }

    /// A folder above the yard can have a name that is no text. The commands of the message are right all
    /// the same, in Bash and Zsh.
    #[test]
    fn the_commands_of_the_message_know_every_path() {
        let case = Case::new();
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        case.start();
        let mut layout = case.spec.layout.clone();
        let name = std::ffi::OsStr::from_bytes(b"a \xff'\n\x1b[31m$(true)");
        let place = layout.yard_dir.with_file_name(name);
        fs::rename(&layout.yard_dir, &place).unwrap();
        layout.yard_dir = place.clone();
        let low = Refusal::new(RefusalKind::DiskReserveLow, "low");
        let hint = with_old_copies(low, &layout, None).hint.unwrap();
        let commands = hint.lines().filter(|line| line.starts_with("    chmod "));
        let commands: Vec<_> = commands.collect();
        assert_eq!(commands.len(), 1, "{hint}");
        assert!(!hint.contains('\x1b'), "{hint}");
        {
            let _guard = yards::FORK_GUARD.read().unwrap();
            let mut shell = std::process::Command::new("/bin/bash");
            assert!(shell.args(["-c", commands[0]]).status().unwrap().success());
        }
        let store = place.join(CHECKPOINTS_DIR);
        assert_eq!(fs::read_dir(store).unwrap().count(), 0);
    }

    /// A checkpoint of the owner is newer than an old copy with a commit. The owner gets the command for
    /// that one from `undo`, and from the next start.
    #[test]
    fn a_newer_checkpoint_does_not_hide_an_old_copy() {
        let case = Case::new();
        case.leave(What::Commit);
        let old = files(case.copy());
        case.change(Change::Rewrite("Again"));
        case.start();
        save(&case, "000002");
        let (id, text) = undo(&case, None);
        assert_eq!(id, "000002");
        let way = "There is also an old copy from the branch \"main\", with 1 commit that no branch \
                   names. To get it back, run `sandyard undo --checkpoint 000001`.\n";
        assert!(text.ends_with(way), "{text}");
        case.leave(What::Ignored);
        case.change(Change::Rewrite("Third"));
        let news = case.start();
        let way = "with 1 commit that no branch names. Its work may be nowhere else, so Sandyard does not \
                   delete this copy by itself. It takes 1 MiB. To get it back, run `sandyard undo \
                   --checkpoint 000001`.";
        assert!(news.contains(way), "{news}");
        assert!(!news.contains("at most"), "{news}");
        let (id, _) = undo(&case, Some(1));
        assert_eq!(id, "000001");
        assert_eq!(files(case.copy()), old);
        assert_eq!(ids(&case), ["000002", "000003"]);
    }

    /// `undo` has kept a copy whose work is nowhere else. No later start deletes it, however many old
    /// copies come after it. A start says once that it is there, and `prune` names it each time.
    #[test]
    fn work_that_undo_has_kept_stays_until_the_owner_acts() {
        let case = Case::new();
        let layout = &case.spec.layout;
        save(&case, "000001");
        make(case.copy(), "work", "of the agent\n");
        fs::write(case.copy().join("draft"), "not committed\n").unwrap();
        let present = files(case.copy());
        undo(&case, None);
        let holds = "from the branch \"main\", with 1 commit since the saved base and 1 file new and \
                     not committed when it was kept";
        let place = case.store().join("000002");
        let said = |way: &str| {
            format!(
                "The yard keeps an old copy {holds}. Its work may be nowhere else, so Sandyard does not \
                 delete this copy by itself. It takes 1 MiB. To get it back, {way}`sandyard undo \
                 --checkpoint 000002`. This command deletes it for good:\n  chmod -R u+rwX {0} && rm -rf \
                 {0} {0}.json",
                place.display()
            )
        };
        // Also a start that changes nothing.
        assert_eq!(case.start(), said("run "));
        assert_eq!(case.start(), "");
        for (n, branch) in ["b", "c", "d", "e"].into_iter().enumerate() {
            case.leave(What::Ignored);
            case.change(Change::Branch(branch));
            let news = case.start();
            assert!(!news.contains("The yard keeps"), "{news}");
            // The two without work change places as if it were not there.
            assert_eq!(news.contains("takes the place"), n > 0, "{news}");
            assert_eq!(news.contains("The oldest one goes now"), n > 1, "{news}");
            assert!(!news.contains("not landed"), "{news}");
        }
        assert_eq!(ids(&case), ["000001", "000002", "000005", "000006"]);
        assert_eq!(files(&place), present);
        let saved = checkpoint_summary(layout, &mut String::new())
            .unwrap()
            .unwrap();
        let named: Vec<_> = saved.old_work.iter().map(Kept::named).collect();
        assert_eq!(named, [format!("000002, an old copy {holds}")]);

        // On another branch the sentence has the way to the branch of the old copy.
        let name = case.store().join("000002.json");
        let note = fs::read_to_string(&name).unwrap();
        fs::write(&name, note.replace(",\"told\":true", "")).unwrap();
        assert_eq!(
            case.start(),
            said("run `git switch --no-overwrite-ignore main` and then ")
        );
        assert_eq!(fs::read_to_string(&name).unwrap(), note);
        case.change(Change::Branch("main"));
        let (id, _) = undo(&case, Some(2));
        assert_eq!(id, "000002");
        assert_eq!(files(case.copy()), present);
    }

    /// `delete` gives the lock away for its look. Whatever exchanges or saves a copy meanwhile makes the
    /// look worthless: here the copy had no work, and then `undo` has brought back one with a commit.
    #[test]
    fn delete_notices_what_happens_during_its_look() {
        let case = Case::new();
        let layout = &case.spec.layout;
        case.leave(What::Ignored);
        case.change(Change::Rewrite("Again"));
        case.start();
        make(case.copy(), "work", "of this run\n");
        undo(&case, None);
        let now = || Moment::of(layout, &case.lock, false).unwrap();
        let before = now();
        // The control: what each lock of the yard does, and what `delete` reads.
        finish_exchange(layout).unwrap();
        assert_eq!(kept_copies(layout).unwrap().len(), 1);
        assert_eq!(
            checkpoint_summary(layout, &mut String::new())
                .unwrap()
                .unwrap()
                .may_be_work,
            1
        );
        assert_eq!(now(), before);

        let undo_it = || drop(undo(&case, Some(2)));
        let start = || drop(case.start());
        // As `diff` and `land` write it, here with nothing new in it.
        let note = || {
            let note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
            yards::write_copy_metadata(&layout.copy_meta_file, &note).unwrap();
        };
        let number = || {
            let store = store_of(layout).unwrap();
            write_private_file(&store, ".tmp-number", b"000009", &case.store()).unwrap();
            let yard = anchor(&layout.yard_dir).unwrap();
            take_number(&store, ".tmp-number", &yard, &layout.yard_dir).unwrap();
        };
        let steps: [(&str, &dyn Fn()); 4] = [
            ("a start with a new copy", &start),
            ("undo", &undo_it),
            ("the note of the copy", &note),
            ("the number of a checkpoint", &number),
        ];
        for (what, step) in steps {
            let before = now();
            step();
            // Also on a disk that notes whole seconds, and when the clock goes back.
            assert_ne!(now().at_the_time_of(&before), before, "{what}");
        }
        assert!(case.copy().join("work").exists());
    }

    /// A large old copy leaves something to count for the next one, and both together count no more than
    /// one message may.
    #[test]
    fn the_sizes_of_one_message_share_what_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        for id in ["000001", "000002"] {
            ensure_private_dir(&dir.path().join(id)).unwrap();
            for n in 0..200 {
                fs::write(dir.path().join(id).join(n.to_string()), "").unwrap();
            }
        }
        let long = Duration::from_secs(600);
        // Even a walk that reached its limit on the very last entry is partial.
        let mut exact = Counting::new(201, long);
        let partial = exact.size(dir.path(), "000001", 1).unwrap();
        assert!(partial.starts_with("at least "), "{partial}");
        assert_eq!(exact.entries, 0);
        let mut counting = Counting::new(300, long);
        let mut left = vec![];
        for (id, more) in [("000001", 2), ("000002", 1)] {
            let size = counting.size(dir.path(), id, more).unwrap();
            assert!(size.starts_with("at least "), "{size}");
            left.push(counting.entries);
        }
        assert_eq!(left, [150, 0]);
        // The control: with enough for both, each is counted to its end.
        let mut counting = Counting::new(1000, long);
        for (id, more) in [("000001", 2), ("000002", 1)] {
            let size = counting.size(dir.path(), id, more).unwrap();
            assert!(!size.contains("at least"), "{size}");
        }
        assert_eq!(counting.entries, 1000 - 2 * 201);
    }

    /// A new old copy with work does not count, so it pushes none of the two others out and none is next.
    #[test]
    fn an_old_copy_with_work_takes_no_place() {
        let case = Case::new();
        let keep = |branch, what| {
            case.leave(what);
            case.change(Change::Branch(branch));
            case.start()
        };
        keep("b", What::Ignored);
        keep("c", What::Commit);
        let news = keep("d", What::Ignored);
        assert!(news.contains("undo --checkpoint 000001"), "{news}");
        let news = keep("e", What::Commit);
        assert!(
            !news.contains("goes now") && !news.contains("takes the place"),
            "{news}"
        );
        assert_eq!(ids(&case), ["000001", "000002", "000003", "000004"]);
        let news = keep("f", What::Ignored);
        assert!(
            news.contains("goes now") && news.contains("undo --checkpoint 000003"),
            "{news}"
        );
        assert_eq!(ids(&case), ["000002", "000003", "000004", "000005"]);
    }

    /// Of several new ones each is told, and the start goes on when the note cannot be marked.
    #[test]
    fn each_old_copy_with_work_is_told_once() {
        let case = Case::new();
        save(&case, "000001");
        for name in ["one", "two", "three"] {
            fs::write(case.copy().join(name), name).unwrap();
            undo(&case, None);
        }
        let mut told = vec![];
        let way = |kept: &Kept| kept.undo();
        let blocked = case.store().join(".tmp-000003.json");
        fs::create_dir(&blocked).unwrap();
        tell_of_work(&case.spec.layout, &way, &mut |text| {
            told.push(text.to_owned())
        });
        assert_eq!(told.len(), 3, "{told:?}");
        for (text, id) in told.iter().zip(["000002", "000003", "000004"]) {
            assert!(text.contains(&format!("--checkpoint {id}")), "{text}");
        }
        fs::remove_dir(&blocked).unwrap();
        told.clear();
        tell_of_work(&case.spec.layout, &way, &mut |text| {
            told.push(text.to_owned())
        });
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("--checkpoint 000003"), "{told:?}");
        tell_of_work(&case.spec.layout, &way, &mut |text| panic!("{text}"));
    }

    #[test]
    fn a_number_that_does_not_fit_is_refused_and_nothing_changes() {
        let case = Case::new();
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        case.start();
        let present = files(case.copy());
        let refused = |asked| undo_until(&case, Some(asked), &mut |_| Ok(())).unwrap_err();
        let refusal = refused(1);
        assert!(
            refusal
                .message
                .contains("000001 is an old copy for the branch \"main\"")
        );
        assert!(
            refusal
                .hint
                .unwrap()
                .contains("Go back to the branch \"main\" first")
        );
        let refusal = refused(7);
        assert!(refusal.message.contains("has no checkpoint 000007"));
        assert_eq!(refusal.hint.unwrap(), "It has 000001.");
        assert_eq!(files(case.copy()), present);
        assert_eq!(ids(&case), ["000001"]);
    }

    #[test]
    fn an_interrupted_undo_restores_the_admissions_of_the_copy_in_place() {
        use sha2::{Digest, Sha256};
        let digest = |text: &str| format!("{:x}", Sha256::digest(text));
        let mut restored = None;
        for step in [Step::Noted, Step::Duplicated, Step::Exchanged] {
            let case = Case::new();
            let layout = &case.spec.layout;
            fs::write(case.copy().join("sample"), "A").unwrap();
            save(&case, "000001");
            let path = case.store().join("000001.json");
            let mut note: CheckpointNote =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            note.admitted.insert("sample".into(), vec![digest("A")]);
            fs::write(path, serde_json::to_vec(&note).unwrap()).unwrap();
            fs::write(case.copy().join("sample"), "B").unwrap();
            let record = serde_json::json!({"sample": [digest("B")]});
            let path = case.copy().with_extension("admitted");
            fs::write(&path, record.to_string()).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
            let ends = std::panic::AssertUnwindSafe(|| {
                undo_until(&case, None, &mut |at| match at == step {
                    true => std::panic::resume_unwind(Box::new("killed")),
                    false => Ok(()),
                })
            });
            assert!(std::panic::catch_unwind(ends).is_err());
            if step == Step::Exchanged {
                BROKEN.set(Some("admitted"));
                let cleanup = cleanup_interrupted(layout, &case.lock);
                BROKEN.set(None);
                let refusal = cleanup.unwrap_err();
                assert!(
                    refusal.message.contains("Input/output error"),
                    "{refusal:?}"
                );
                let before = admit::read_admissions(layout).unwrap();
                assert_eq!(before["sample"], [digest("B")]);
            }
            cleanup_interrupted(layout, &case.lock).unwrap();
            let expected = if step == Step::Duplicated { "B" } else { "A" };
            let sample = fs::read_to_string(case.copy().join("sample")).unwrap();
            assert_eq!(sample, expected);
            let records = admit::read_admissions(layout).unwrap();
            assert!(records["sample"].contains(&digest(expected)), "{step:?}");
            if step == Step::Noted {
                restored = Some(records);
            } else if step == Step::Exchanged {
                assert_eq!(Some(records), restored);
            }
        }
    }

    /// `undo` ends at each step, as after a kill. Then the next lock finishes it: each of the two copies is
    /// there once, and whole.
    #[test]
    fn an_end_of_undo_leaves_each_copy_once() {
        for step in [Step::Duplicated, Step::Exchanged, Step::Noted] {
            let case = Case::new();
            case.leave(What::Ignored);
            let old = files(case.copy());
            case.change(Change::Rewrite("Again"));
            case.start();
            make(case.copy(), "work", "1\n");
            let present = files(case.copy());
            let ends = std::panic::AssertUnwindSafe(|| {
                undo_until(&case, None, &mut |at| match at == step {
                    true => std::panic::resume_unwind(Box::new("killed")),
                    false => Ok(()),
                })
            });
            assert!(std::panic::catch_unwind(ends).is_err());
            cleanup_interrupted(&case.spec.layout, &case.lock).unwrap();
            let (copy, kept, id) = match step {
                Step::Duplicated => (&present, &old, "000001"),
                _ => (&old, &present, "000002"),
            };
            assert_eq!(&files(case.copy()), copy, "{step:?}");
            assert_eq!(ids(&case), [id], "{step:?}");
            assert_eq!(&files(&case.store().join(id)), kept, "{step:?}");
            let yard = Case::names(&case.spec.layout.yard_dir);
            let copies = yard.iter().filter(|name| name.starts_with("copy-"));
            assert_eq!(copies.count(), 2, "{yard:?}");
        }
    }

    /// `undo` ends right after the exchange, as after a kill, with work in the copy that it takes away.
    /// Returns that copy.
    pub(crate) fn killed_undo() -> (Case, BTreeMap<PathBuf, (u32, Vec<u8>)>) {
        let case = Case::new();
        save(&case, "000001");
        make(case.copy(), "work", "of the agent\n");
        fs::write(case.copy().join("draft"), "not committed\n").unwrap();
        let taken = files(case.copy());
        kill_after_exchange(&case, None);
        (case, taken)
    }

    fn kill_after_exchange(case: &Case, asked: Option<u64>) {
        let ends = std::panic::AssertUnwindSafe(|| {
            undo_until(case, asked, &mut |at| match at {
                Step::Exchanged => std::panic::resume_unwind(Box::new("killed")),
                _ => Ok(()),
            })
        });
        assert!(std::panic::catch_unwind(ends).is_err());
    }

    /// Every lock does this first. Here it ends after so many changes on the disk. Returns whether it did.
    fn ends_after(case: &Case, changes: u32) -> bool {
        CHANGES_LEFT.set(Some(changes));
        let done = finish_exchange(&case.spec.layout);
        CHANGES_LEFT.set(None);
        done.is_err_and(|e| e.message == "The test ends here.")
    }

    /// What `checkpoint` and `undo` of 0.4 remove in a yard before they read a note and refuse.
    fn clean_like_0_4(case: &Case) {
        let yard = &case.spec.layout.yard_dir;
        let old = copy_dir_name(&case.spec.layout).unwrap().to_owned() + ".new";
        let remove = |path: PathBuf| match path.is_dir() {
            true => fs::remove_dir_all(path).unwrap(),
            false => fs::remove_file(path).unwrap(),
        };
        for name in Case::names(yard) {
            if name.starts_with(&old) {
                remove(yard.join(name));
            }
        }
        let names = Case::names(&case.store());
        for name in &names {
            let other = match name.strip_suffix(".json") {
                Some(folder) => folder.to_owned(),
                None => format!("{name}.json"),
            };
            if name.starts_with('.') || !names.contains(&other) {
                remove(case.store().join(name));
            }
        }
    }

    #[track_caller]
    fn is_kept_once(case: &Case, taken: &BTreeMap<PathBuf, (u32, Vec<u8>)>) {
        cleanup_interrupted(&case.spec.layout, &case.lock).unwrap();
        assert_eq!(ids(case), ["000001", "000002"]);
        assert_eq!(&files(&case.store().join("000002")), taken);
        let kept = kept_copies(&case.spec.layout).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, "000002");
        let yard = Case::names(&case.spec.layout.yard_dir);
        let copies = yard.iter().filter(|name| name.starts_with("copy-"));
        assert_eq!(copies.count(), 2, "{yard:?}");
    }

    /// The move of an old copy ends after each of its changes, and the next command after each of its own.
    /// Each time 0.4 comes in between. The old copy is whole and there once, and it gets its place.
    #[test]
    fn neither_an_end_at_each_change_nor_0_4_loses_an_old_copy_that_moves() {
        // The number, the note, the copy, and then what says that it moves.
        const CHANGES: u32 = 4;
        for first in 0..=CHANGES {
            for second in 0..=CHANGES {
                println!("{first} {second}");
                let (case, taken) = killed_undo();
                clean_like_0_4(&case);
                for (round, changes) in [first, second].into_iter().enumerate() {
                    let ended = ends_after(&case, changes);
                    // Later there are fewer changes left.
                    assert!(round > 0 || ended == (first < CHANGES));
                    clean_like_0_4(&case);
                    let places = [next_copy(&case.spec.layout), case.store().join("000002")];
                    let whole = places.iter().filter(|place| place.exists());
                    let whole: Vec<_> = whole.map(|place| files(place)).collect();
                    assert_eq!(whole, std::slice::from_ref(&taken), "{first} {second}");
                }
                is_kept_once(&case, &taken);
            }
        }
    }

    /// The control: with the names of before, 0.4 deletes the old copy. That is why they have changed.
    #[test]
    fn under_its_former_name_0_4_deletes_an_old_copy_that_moves() {
        let (case, _) = killed_undo();
        with_former_names(&case);
        clean_like_0_4(&case);
        finish_exchange(&case.spec.layout).unwrap();
        assert_eq!(ids(&case), ["000001"]);
        assert!(!next_copy(&case.spec.layout).exists());
    }

    /// As a version leaves it that knows neither the new names nor the second file.
    fn with_former_names(case: &Case) {
        let yard = &case.spec.layout.yard_dir;
        for name in Case::names(yard) {
            if name.ends_with(".saved") {
                fs::remove_file(yard.join(name)).unwrap();
            } else if name.contains(".swap") {
                fs::rename(yard.join(&name), yard.join(name.replace(".swap", ".new"))).unwrap();
            }
        }
    }

    #[test]
    fn an_old_copy_with_its_former_name_is_kept_after_an_end_at_each_change() {
        for changes in 0..6 {
            let (case, taken) = killed_undo();
            with_former_names(&case);
            let ended = ends_after(&case, changes);
            // Here the second file is written first.
            assert_eq!(ended, changes < 5, "{changes}");
            is_kept_once(&case, &taken);
        }
    }

    /// Nothing takes the place of another saved state, and the owner can remove an old copy by hand.
    #[test]
    fn a_moving_old_copy_replaces_nothing_and_may_be_gone() {
        let (case, taken) = killed_undo();
        let other = fs::read(case.store().join("000001.json")).unwrap();
        let place = case.store().join("000002.json");
        fs::write(&place, &other).unwrap();
        fs::set_permissions(&place, Permissions::from_mode(0o600)).unwrap();
        let refusal = finish_exchange(&case.spec.layout).unwrap_err();
        assert_eq!(
            refusal.message,
            "Another saved state has the number of the old copy."
        );
        assert_eq!(fs::read(&place).unwrap(), other);
        assert_eq!(files(&next_copy(&case.spec.layout)), taken);
        fs::remove_file(&place).unwrap();
        is_kept_once(&case, &taken);

        // After the number, and after the note.
        for changes in [0, 1] {
            let (case, _) = killed_undo();
            assert!(ends_after(&case, changes));
            fs::remove_dir_all(next_copy(&case.spec.layout)).unwrap();
            cleanup_interrupted(&case.spec.layout, &case.lock).unwrap();
            assert_eq!(Case::names(&case.store()), ["000001", "000001.json"]);
        }
    }

    /// A command that writes the second note anew can end in the middle of it.
    #[test]
    fn half_a_note_of_an_old_copy_is_never_the_one_that_counts() {
        for part in [0, 2] {
            let (case, taken) = killed_undo();
            let layout = &case.spec.layout;
            let kept = waiting(layout, &layout.copy_dir, KEPT).unwrap();
            let whole = fs::read(&kept).unwrap();
            let saved = kept.with_extension(SAVED);
            assert_eq!(fs::read(&saved).unwrap(), whole);
            fs::write(&saved, &whole[..whole.len() * part / 4]).unwrap();
            is_kept_once(&case, &taken);
            assert_eq!(fs::read(case.store().join("000002.json")).unwrap(), whole);
        }
    }

    /// After a loss of power the disk has what a command has waited for, and maybe more. So the note of the
    /// old copy is safe before the old copy moves, also when an earlier command has moved the note and
    /// ended before it waited. And both are safe before nothing says any more that something moves.
    #[test]
    fn the_disk_has_the_note_before_the_old_copy_moves_and_both_before_the_end() {
        let (store, yard) = ("disk: checkpoints", "disk: yard");
        let whole = &["number", "note", store, "copy", store, "end", yard][..];
        for (ended_after, order) in [
            (None, whole),
            (Some(0), whole),
            (Some(1), &["number", store, "copy", store, "end", yard]),
            (Some(2), &["number", store, store, "end", yard]),
        ] {
            let (case, taken) = killed_undo();
            let number = || fs::read(case.spec.layout.yard_dir.join(LAST_NUMBER)).ok();
            assert_ne!(number().as_deref(), Some(&b"000002"[..]));
            if let Some(changes) = ended_after {
                assert!(ends_after(&case, changes));
                // The word alone does not say that the number is there.
                assert_eq!(number().as_deref(), Some(&b"000002"[..]), "{changes}");
            }
            STEPS.take();
            finish_exchange(&case.spec.layout).unwrap();
            assert_eq!(STEPS.take(), order, "{ended_after:?}");
            is_kept_once(&case, &taken);
        }
    }

    /// When the exchange cannot be finished, nothing that is unfinished is removed, and no command gets the
    /// yard.
    #[test]
    fn a_finishing_that_fails_stops_every_command_and_removes_nothing() {
        for former in [false, true] {
            let (case, taken) = killed_undo();
            let mut next = next_copy(&case.spec.layout);
            if former {
                with_former_names(&case);
                next = next.to_str().unwrap().replace(".swap", ".new").into();
            }
            let store = case.store();
            let strange = store.join("000002");
            ensure_private_dir(&strange).unwrap();
            let text = "Another saved copy has the number of the old copy.";
            let refusal = cleanup_interrupted(&case.spec.layout, &case.lock).unwrap_err();
            assert_eq!(refusal.message, text);
            assert_eq!(files(&next), taken);

            let Case { spec, lock, .. } = case;
            yards::tests::release(lock);
            let id = Some(&spec.layout.yard_id);
            let lock = || yards::lock_existing_yard(&spec.paths, &spec.project, None, id);
            assert_eq!(lock().map(|_| ()).unwrap_err().message, text);
            assert_eq!(files(&next), taken);
            // The control: when nothing is in the way, the same lock finishes it.
            fs::remove_dir(&strange).unwrap();
            yards::tests::once_free(lock);
            assert!(!next.exists() && store.join("000002.json").exists());
            assert_eq!(files(&strange), taken);
        }
    }

    /// One name that the disk gives an error for is no name that is not there. After an `undo` that was cut off
    /// no command gets the yard then, the old copy stays, and the next start keeps it once.
    #[test]
    fn an_error_for_what_waits_stops_every_command_and_removes_nothing() {
        for end in [KEPT, MERGED] {
            let (mut case, taken) = killed_undo();
            let layout = case.spec.layout.clone();
            let mark = waiting(&layout, &layout.copy_dir, end).unwrap();
            // What waits for the note has its place before that note is looked for.
            let places = [next_copy(&layout), case.store().join("000002")];
            let is_whole = |what: &str| {
                assert!(mark.exists(), "{end} is gone after {what}");
                let whole = places.iter().filter(|place| place.exists());
                let whole: Vec<_> = whole.map(|place| files(place)).collect();
                assert_eq!(whole, std::slice::from_ref(&taken), "{end}, {what}");
            };
            is_whole("the control");
            BROKEN.set(Some(end));
            let cleaned = cleanup_interrupted(&layout, &case.lock);
            is_whole("a cleanup");
            yards::tests::release(case.lock);
            let id = Some(&layout.yard_id);
            let start = || yards::acquire_yard(&case.spec.paths, &case.spec.project, None, id);
            let started = start().map(|_| ());
            is_whole("a start");
            BROKEN.set(None);
            for refusal in [cleaned.unwrap_err(), started.unwrap_err()] {
                assert!(
                    refusal.message.contains("Input/output error"),
                    "{refusal:?}"
                );
            }
            case.lock = yards::tests::once_free(start).1;
            assert!(!mark.exists());
            is_kept_once(&case, &taken);
        }
    }

    #[test]
    fn a_failed_removal_of_the_restored_copy_is_retried_before_rotation() {
        let case = Case::new();
        for branch in ["b", "c"] {
            case.leave(What::Ignored);
            case.change(Change::Branch(branch));
            case.start();
        }
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        kill_after_exchange(&case, Some(2));
        let layout = &case.spec.layout;
        let back = waiting(layout, &layout.copy_dir, BACK).unwrap();
        BROKEN.set(Some(".gone-000002"));
        let failed = finish_exchange(layout);
        BROKEN.set(None);
        assert!(failed.unwrap_err().message.contains("Input/output error"));
        assert_eq!(fs::read_to_string(&back).unwrap(), "000002");

        let path = case.store().join("000002.json");
        let note = fs::read(&path).unwrap();
        fs::write(&path, "{").unwrap();
        assert!(finish_exchange(layout).unwrap_err().message.contains("EOF"));
        assert_eq!(fs::read_to_string(&back).unwrap(), "000002");
        fs::write(&path, note).unwrap();
        cleanup_interrupted(layout, &case.lock).unwrap();
        case.start();
        assert!(!back.exists());
        assert_eq!(ids(&case), ["000001", "000003"]);
    }

    /// Taking a kept copy back leaves a BACK note as well as the work that it displaced.
    #[test]
    fn an_error_looking_up_back_keeps_the_displaced_copy_once() {
        let (mut case, restored) = killed_undo();
        is_kept_once(&case, &restored);
        fs::write(case.copy().join("later"), "another draft").unwrap();
        let displaced = files(case.copy());
        kill_after_exchange(&case, Some(2));

        let layout = case.spec.layout.clone();
        let back = waiting(&layout, &layout.copy_dir, BACK).unwrap();
        let store = case.store();
        let whole = || {
            assert_eq!(files(&layout.copy_dir), restored);
            let places = [next_copy(&layout), store.join("000003")];
            let copies = places.iter().filter(|p| p.exists()).map(|p| files(p));
            assert_eq!(copies.collect::<Vec<_>>(), std::slice::from_ref(&displaced));
        };
        assert_eq!(fs::read_to_string(&back).unwrap(), "000002");
        whole();
        BROKEN.set(Some(BACK));
        let cleaned = cleanup_interrupted(&layout, &case.lock);
        whole();
        yards::tests::release(case.lock);
        let id = Some(&layout.yard_id);
        let start = || yards::acquire_yard(&case.spec.paths, &case.spec.project, None, id);
        let started = start().map(|_| ());
        BROKEN.set(None);
        for refusal in [cleaned.unwrap_err(), started.unwrap_err()] {
            assert!(
                refusal.message.contains("Input/output error"),
                "{refusal:?}"
            );
        }
        assert_eq!(fs::read_to_string(&back).unwrap(), "000002");
        assert_eq!(files(&store.join("000002")), restored);
        whole();
        case.lock = yards::tests::once_free(start).1;
        cleanup_interrupted(&layout, &case.lock).unwrap();
        assert!(!back.exists());
        assert_eq!(ids(&case), ["000001", "000003"]);
        assert_eq!(kept_copies(&layout).unwrap().len(), 1);
        whole();
    }

    /// The note of the new copy waits under both names, and 0.4 itself leaves it under the former one.
    #[test]
    fn a_new_copy_gets_its_note_under_both_names() {
        for (end, former) in [
            (MERGED, false),
            (MERGED, true),
            (FRESH, false),
            (FRESH, true),
        ] {
            let case = Case::new();
            let layout = &case.spec.layout;
            let mut note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
            assert_ne!(note.branch, "new");
            note.branch = "new".into();
            let path = waiting(layout, &layout.copy_dir, end).unwrap();
            yards::write_copy_metadata(&path, &note).unwrap();
            if former {
                with_former_names(&case);
            }
            cleanup_interrupted(layout, &case.lock).unwrap();
            let now = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
            assert_eq!(now.branch, "new", "{end} {former}");
        }
    }

    /// `undo` to an old copy ends before it has dropped that copy from the store. A checkpoint that has got
    /// its number since then is another one, and stays.
    #[test]
    fn a_checkpoint_with_the_number_of_a_dropped_old_copy_stays() {
        let case = Case::new();
        save(&case, "000001");
        let layout = &case.spec.layout;
        let back = || {
            let back = waiting(layout, &layout.copy_dir, BACK).unwrap();
            fs::write(&back, "000001").unwrap();
            finish_exchange(layout).unwrap();
            assert!(!back.exists());
        };
        back();
        assert_eq!(Case::names(&case.store()), ["000001", "000001.json"]);
        // The control: it is an old copy of this one.
        let file = case.store().join("000001.json");
        let mut note: serde_json::Value =
            serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        note["kept"] = serde_json::to_value(Holds::default()).unwrap();
        fs::write(&file, note.to_string()).unwrap();
        assert_eq!(kept_copies(layout).unwrap().len(), 1);
        back();
        assert!(!file.exists() && !case.store().join("000001").exists());
    }

    /// A folder without a note can be anybody's. It never gets the note of the old copy.
    #[test]
    fn a_strange_folder_with_the_number_never_gets_the_note_of_the_old_copy() {
        let (case, taken) = killed_undo();
        let strange = case.store().join("000002");
        ensure_private_dir(&strange).unwrap();
        fs::write(strange.join("strange"), "of nobody").unwrap();
        for _ in 0..2 {
            let refusal = finish_exchange(&case.spec.layout).unwrap_err();
            let text = "Another saved copy has the number of the old copy.";
            assert_eq!(refusal.message, text);
            assert!(!case.store().join("000002.json").exists());
            assert_eq!(files(&next_copy(&case.spec.layout)), taken);
            assert_eq!(fs::read(strange.join("strange")).unwrap(), b"of nobody");
        }
        fs::remove_dir_all(&strange).unwrap();
        is_kept_once(&case, &taken);
    }

    /// A yard that is deleted takes its last number with it. A new yard of the same name goes on
    /// above it, so that a command from an old message never meets another checkpoint.
    #[test]
    fn a_new_yard_of_the_same_name_never_gives_a_number_again() {
        let case = Case::new();
        let layout = &case.spec.layout;
        let store = File::from(ensure_private_dir(&case.store()).unwrap().into_fd());
        let before = last_number(layout).unwrap();
        let id = format_id(before + 3);
        take_new_number(layout, &store, &id).unwrap();
        let all = above_all_yards(&layout.yard_dir).unwrap().join(ALL_NUMBERS);
        assert_eq!(fs::read_to_string(&all).unwrap(), id);
        // The yard is gone with its own number, and its name is free again.
        fs::remove_file(layout.yard_dir.join(LAST_NUMBER)).unwrap();
        assert_eq!(last_number(layout).unwrap(), before + 3);
        // A lower number of another yard does not take it back.
        take_new_number(layout, &store, &format_id(1)).unwrap();
        assert_eq!(fs::read_to_string(&all).unwrap(), id);
        // The control: without the last number of all yards it would begin anew.
        fs::remove_file(&all).unwrap();
        fs::remove_file(layout.yard_dir.join(LAST_NUMBER)).unwrap();
        assert_eq!(last_number(layout).unwrap(), 0);
    }

    /// After the exchange nothing needs the lock of all yards: another command that holds it does
    /// not stop the old copy from taking its place. The number of all yards was raised before.
    #[test]
    fn the_old_copy_takes_its_place_while_another_command_holds_all_yards() {
        let (case, taken) = killed_undo();
        let layout = &case.spec.layout;
        let yards = layout.yard_dir.parent().unwrap();
        let done = yards::under_the_lock_of_all_yards(yards, |_| finish_exchange(layout));
        done.unwrap();
        is_kept_once(&case, &taken);
        let all = above_all_yards(&layout.yard_dir).unwrap().join(ALL_NUMBERS);
        assert_eq!(fs::read_to_string(&all).unwrap(), "000002");
        // The control: a step that raises the number waits for the same lock, and is refused.
        let raise = |_: &File| raise_all_numbers_to(&layout.yard_dir, 3);
        let refused = yards::under_the_lock_of_all_yards(yards, raise);
        let refused = refused.unwrap_err();
        let busy = crate::types::RefusalKind::YardBusy;
        assert_eq!(refused.kind, busy, "{refused}");
    }

    /// A damaged last number says what to do.
    #[test]
    fn a_damaged_last_number_says_what_to_do() {
        let case = Case::new();
        let layout = &case.spec.layout;
        let all = above_all_yards(&layout.yard_dir).unwrap().join(ALL_NUMBERS);
        fs::write(&all, "not a number").unwrap();
        fs::set_permissions(&all, Permissions::from_mode(0o600)).unwrap();
        let refusal = last_number(layout).unwrap_err();
        let hint = refusal.hint.as_deref().unwrap_or_default();
        assert!(hint.contains("six digits"), "{refusal:?}");
    }

    /// Neither the copies change places nor a number is taken while 0.4 would still go on. Here the
    /// second step fails each time, and the note has the sentence already.
    #[test]
    fn a_note_is_marked_before_there_is_something_that_0_4_does_not_know() {
        let case = Case::new();
        save(&case, "000001");
        let layout = &case.spec.layout;
        let was_marked = || yards::unmark(&layout.copy_meta_file);
        was_marked();
        assert!(!was_marked());
        exchange_copies(layout, &layout.yard_dir.join("nothing")).unwrap_err();
        assert!(was_marked());

        let number = layout.yard_dir.join(LAST_NUMBER);
        let _ = fs::remove_file(&number);
        fs::create_dir(&number).unwrap();
        take_new_number(layout, &store_of(layout).unwrap(), "000002").unwrap_err();
        assert!(was_marked());
    }

    /// 0.4 would delete what `undo` keeps. So when the exchange has happened, each note says that it must
    /// not go on, also that of another worktree. A note that nobody can read stays as it is.
    #[test]
    fn every_note_is_marked_before_the_copies_change_places() {
        let is_marked = |path: &Path| {
            let note: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            // The project of the test has a submodule.
            let value = note["submodules"]
                .as_bool()
                .or(note["has_submodules"].as_bool());
            assert_eq!(value, Some(true));
            note["has_submodules"] == crate::types::USED_BY_NEWER
        };
        let case = Case::new();
        save(&case, "000001");
        let yard = &case.spec.layout.yard_dir;
        let own = &case.spec.layout.copy_meta_file;
        // The form of 0.4.
        let mut note: serde_json::Value = serde_json::from_slice(&fs::read(own).unwrap()).unwrap();
        note.as_object_mut().unwrap().remove("submodules");
        note["has_submodules"] = true.into();
        let old = serde_json::to_vec(&note).unwrap();
        let other = yard.join("copy-other.json");
        let broken = yard.join("copy-broken.json");
        for (path, text) in [(own, &old[..]), (&other, &old), (&broken, b"{")] {
            fs::write(path, text).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
            let folder = path.with_extension("");
            if !folder.exists() {
                ensure_private_dir(&folder).unwrap();
            }
        }
        assert!(!is_marked(own) && !is_marked(&other));
        let read = yards::read_copy_metadata(own).unwrap();
        assert!(read.has_submodules);
        // Nothing marks a yard for a command that takes the lock and then only looks.
        finish_exchange(&case.spec.layout).unwrap();
        assert_eq!(fs::read(own).unwrap(), old);

        fs::write(case.copy().join("draft"), "x").unwrap();
        let ends = std::panic::AssertUnwindSafe(|| {
            undo_until(&case, None, &mut |at| match at {
                Step::Exchanged => std::panic::resume_unwind(Box::new("killed")),
                _ => Ok(()),
            })
        });
        assert!(std::panic::catch_unwind(ends).is_err());
        let names = Case::names(yard);
        let merged = names.iter().find(|name| name.ends_with(".merged")).unwrap();
        for path in [own, &other, &yard.join(merged)] {
            assert!(is_marked(path), "{path:?}");
        }
        assert_eq!(fs::read(&broken).unwrap(), b"{");
        // Only the form has changed.
        assert_eq!(yards::read_copy_metadata(own).unwrap(), read);
        let moment = fs::metadata(&other).unwrap().ino();
        yards::mark_used(&case.spec.layout).unwrap();
        assert_eq!(fs::metadata(&other).unwrap().ino(), moment);
    }

    /// Nobody can say what is in it, so it stays. `undo` goes on, because it is there for this too.
    #[test]
    fn a_present_copy_that_cannot_be_read_is_kept() {
        let case = Case::new();
        save(&case, "000001");
        let saved = files(case.copy());
        fs::write(case.copy().join(".git/index"), "damaged").unwrap();
        let (_, text) = undo(&case, None);
        assert_eq!(files(case.copy()), saved);
        let kept = "because it holds something that Sandyard could not read. To get it back";
        assert!(text.contains(kept), "{text}");
        let index = case.store().join("000002/.git/index");
        assert_eq!(fs::read(index).unwrap(), b"damaged");
    }

    #[test]
    fn a_long_list_of_names_is_cut_and_the_names_are_escaped() {
        let names: Vec<_> = (0..8).map(|n| format!("a\x1b{n}").into_bytes()).collect();
        let text = Holds::new(2, &names, &names[..1]).text();
        assert_eq!(
            text,
            "2 commits that no branch names, 8 entries that Git ignores (\"a\\x1b0\", \"a\\x1b1\", \
             \"a\\x1b2\", \"a\\x1b3\", \"a\\x1b4\" and 3 more) and 1 empty folder (\"a\\x1b0\")"
        );
    }

    #[test]
    fn merge_admissions_keeps_at_most_two_digests_per_file() {
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let mut current = BTreeMap::new();
        current.insert("a.env".to_owned(), vec![h1.clone()]);
        current.insert("b.env".to_owned(), vec![h1.clone(), h2.clone()]);
        let mut saved = BTreeMap::new();
        saved.insert("a.env".to_owned(), vec![h2.clone()]);
        saved.insert("b.env".to_owned(), vec![h3]);
        saved.insert("c.env".to_owned(), vec![h1.clone()]);

        let merged = merge_admissions(&current, &saved);
        assert_eq!(merged["a.env"], vec![h1.clone(), h2.clone()]);
        assert_eq!(merged["b.env"], vec![h1.clone(), h2]);
        assert_eq!(merged["c.env"], vec![h1]);
    }

    #[test]
    fn undo_prints_the_whole_command_for_a_delivery_in_a_quoted_project() {
        use crate::update::tests::git;
        let case = Case::new();
        save(&case, "000001");
        let owner = &case.spec.project.worktree_root;
        let tip = make(owner, "draft", "first\n");
        git(case.copy(), &["fetch", "-q", owner.to_str().unwrap(), &tip]);
        let path = &case.spec.layout.copy_meta_file;
        let mut note = land::read_note(path).unwrap();
        note.offers.push(tip.clone());
        yards::write_copy_metadata(path, &note).unwrap();
        git(owner, &["reset", "-q", "--hard", "HEAD^"]);
        let other = owner.with_file_name(format!("a's {}", "x".repeat(210)));
        symlink(owner, &other).unwrap();
        crate::printed::in_project_path(&other, || {
            let branch = format!("delivered-{}", &tip[..12]);
            let command = crate::printed::git_here(&format!("branch {branch} {tip}"));
            let (_, text) = undo(&case, None);
            assert!(text.contains(&format!("`{command}`")), "{text}");
        });
    }

    #[test]
    fn undo_delivery_advice_is_bounded_escaped_and_unknown_in_an_older_reply() {
        let yard = YardId::new("one").unwrap();
        let lines = vec!["advice\n\u{1b}after".to_owned(); crate::work::MAX_PLACES + 1];
        let answer = Undone {
            id: "000001".into(),
            deliveries: Some(delivery_advice(&lines)),
            old_copy: None,
            finished: None,
            kept: None,
            others: vec![],
            present: None,
        };
        let text = answer.text(&yard);
        assert_eq!(text.matches("advice").count(), crate::work::MAX_PLACES);
        assert!(text.contains("1 more delivery not shown"), "{text}");
        assert!(
            !text.contains('\u{1b}') && !text.contains("advice\n"),
            "{text}"
        );
        let mut old = serde_json::to_value(answer).unwrap();
        old.as_object_mut().unwrap().remove("deliveries").unwrap();
        let old: Undone = serde_json::from_value(old).unwrap();
        assert!(
            old.text(&yard)
                .contains("could not check the previous copy")
        );
    }

    #[test]
    fn undo_without_number_pins_chosen_checkpoint_before_waiting() {
        let case = Case::new();
        save(&case, "000001");
        make(case.copy(), "work", "second\n");
        save(&case, "000002");

        // Destructure `Case` to release the yard lock while keeping its temporary directory alive.
        let paths = case.spec.paths.clone();
        let project = case.spec.project.worktree_root.clone();
        let layout = case.spec.layout.clone();
        let store = case.store();
        let _keep = case.keep_dir_unlocked();

        let mut passed_seq = None;
        let err = run_undo_with(
            &paths,
            Some(&project),
            Some(&layout.yard_id),
            None,
            |_, _, _, seq| {
                passed_seq = Some(seq);
                // Simulate checkpoint 000002 disappearing while `undo` waited for an offline place.
                fs::remove_dir_all(store.join("000002")).unwrap();
                fs::remove_file(store.join("000002.json")).unwrap();
                let copy_name = copy_dir_name(&layout)?;
                let meta = inspect_copy_for_undo(&layout, &yards::identify_project(&project)?)?;
                let chosen = choose(&layout, copy_name, &meta, seq)?;
                Ok(Undone {
                    id: chosen.id,
                    deliveries: Some(vec![]),
                    old_copy: None,
                    finished: None,
                    kept: None,
                    others: vec![],
                    present: None,
                })
            },
        )
        .unwrap_err();
        assert_eq!(
            passed_seq,
            Some(Some(2)),
            "undo without --checkpoint must pin the chosen sequence before waiting"
        );
        assert!(
            err.message.contains("has no checkpoint 000002"),
            "{}",
            err.message
        );
    }
    /// An empty folder in the place of the worktree of an old copy can be a disk that is not mounted,
    /// whose project still has what landed from the copy, or has lost it. Nobody can ask it, so the
    /// landing still keeps the yard. The control: with nothing at that place, the project is gone,
    /// and the landing keeps nothing.
    #[test]
    fn an_empty_folder_in_the_place_of_an_old_worktree_keeps_its_landing() {
        let case = Case::new();
        let layout = &case.spec.layout;
        let owner = &case.spec.project.worktree_root;
        land_copy(&case, "one");
        case.leave(What::Ignored);
        case.change(Change::Branch("side"));
        case.start();
        fs::remove_dir_all(owner).unwrap();
        let saved = checkpoint_summary(layout, &mut String::new());
        let saved = saved.unwrap().unwrap();
        assert_eq!(saved.may_be_work, 0);
        assert!(saved.old_work.is_empty());
        fs::create_dir(owner).unwrap();
        let mut advice = String::new();
        let saved = checkpoint_summary(layout, &mut advice).unwrap().unwrap();
        assert_eq!(saved.may_be_work, 1, "{advice}");
        let work = &saved.old_work[0].holds;
        assert!(work.text().contains("a landing to check"), "{work:?}");
    }

    /// The same absence as for deliveries: an old copy's landing keeps the yard unless both the
    /// worktree and the Git folder recorded for it are gone. A worktree moved with `git worktree move`
    /// still has its Git folder, so its landing keeps the yard; one removed with `git worktree remove`
    /// keeps nothing.
    #[test]
    fn a_moved_worktree_keeps_the_landing_of_its_old_copy() {
        use crate::update::tests::git;
        for moved in [true, false] {
            let case = Case::new();
            let layout = &case.spec.layout;
            let owner = case.spec.project.worktree_root.clone();
            let before = git(&owner, &["rev-parse", "HEAD"]);
            land_copy(&case, "one");
            case.leave(What::Ignored);
            case.change(Change::Branch("side"));
            case.start();
            let linked = owner.with_file_name("linked");
            let linked_arg = linked.to_str().unwrap();
            git(
                &owner,
                &["worktree", "add", "-q", "-b", "other", linked_arg, &before],
            );
            let saved = case.store().join("000001.json");
            let mut old: serde_json::Value =
                serde_json::from_slice(&fs::read(&saved).unwrap()).unwrap();
            let place = crate::safe_git::record_place(&yards::identify_project(&linked).unwrap());
            old["meta"]["place"] = serde_json::to_value(place.unwrap()).unwrap();
            fs::write(&saved, old.to_string()).unwrap();
            // The landing is on no branch of the project any more.
            git(&owner, &["switch", "-q", "--detach", &before]);
            git(&owner, &["branch", "-q", "-D", "side"]);
            git(&owner, &["branch", "-q", "-f", "main", &before]);
            match moved {
                true => {
                    let there = owner.with_file_name("moved");
                    git(
                        &owner,
                        &["worktree", "move", linked_arg, there.to_str().unwrap()],
                    );
                }
                false => drop(git(&owner, &["worktree", "remove", "--force", linked_arg])),
            }
            let mut advice = String::new();
            let saved = checkpoint_summary(layout, &mut advice).unwrap().unwrap();
            let kept = saved
                .old_work
                .iter()
                .any(|k| k.holds.text().contains("a landing to check"));
            assert_eq!(kept, moved, "moved {moved}: {advice} {:?}", saved.old_work);
        }
    }
}
