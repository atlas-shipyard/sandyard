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
//! work stay for each copy. One that can hold work, by the question that stops `delete`, does not count
//! there, and Sandyard never deletes it by itself: a start says once that it is there. `undo` takes an
//! old copy only on the branch that it is from, and it is the agent's copy again then, so it does not
//! stay here. A checkpoint without [`Holds`] is one of the owner. Nothing but the deletion of the yard
//! removes it.
//!
//! `undo` keeps the copy that it takes away by the same rule, also one with work. That one is `aside`:
//! `undo` alone never takes it, so that a second `undo` still gives the checkpoint. The owner gets its
//! number.

use std::collections::{BTreeMap, HashSet};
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
use crate::reserve;
use crate::rules;
use crate::safe_git::SafeGit;
use crate::service;
use crate::supervisor::Step;
use crate::types::{
    CheckedDir, CopyMetadata, LandResult, OfflinePlan, OfflineYardSpec, ProjectIdentity, Refusal,
    RefusalKind, SandyardPaths, SandyardResult, YardId, YardLayout, YardLimits,
};
use crate::update::{
    BACK, KEPT, MERGED, exchange_copies, finish_exchange, leaves, next_copy, remove_unfinished,
    waiting,
};
use crate::work::{Eye, Look, count, work_lines};
use crate::yards::{self, YardLock};

pub(crate) const CHECKPOINTS_DIR: &str = "checkpoints";
/// The highest number that a saved state of this yard ever had, in a file beside them. A message can have
/// named a state that is gone, and its command must never bring another one.
pub(crate) const LAST_NUMBER: &str = "checkpoint-number";
const SCRATCH_DIR: &str = ".scratch";
const MAX_NOTE_BYTES: u64 = 256 << 10;
const FREE_ENTRIES: u64 = 4096;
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

#[derive(Clone, Copy)]
enum Action {
    Checkpoint,
    Undo,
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
        format!(
            "from the branch {}, with {}",
            quoted(&self.branch),
            self.holds.text()
        )
    }
}

/// Which of the other old copies, the oldest first, go now that a `new` one is kept, and which one goes
/// next. One that can hold work never does.
fn rotation<'a>(new: &Holds, others: &'a [Kept]) -> (Vec<&'a Kept>, Option<&'a Kept>) {
    let without = others.iter().filter(|kept| !kept.holds.may_be_work());
    let mut gone: Vec<_> = without.collect();
    let counts = !new.may_be_work();
    let left = gone.split_off(gone.len().saturating_sub(MAX_KEPT - usize::from(counts)));
    // Beside a new one that does not count, nothing changes for the others.
    let next = left.first().copied().filter(|_| counts);
    (gone, next)
}

/// What the owner hears about the other old copies when a `new` one is kept now. `way` goes on after "To
/// get that one back first, ". An old copy goes only after the owner has read this about it.
pub(crate) fn about_others(new: &Holds, others: &[Kept], way: &dyn Fn(&Kept) -> String) -> String {
    let mut text = String::new();
    let (gone, next) = rotation(new, others);
    for gone in gone {
        text += &format!(" The oldest one goes now: {}.", gone.about());
    }
    if let Some(next) = next {
        text += &format!(
            " Sandyard keeps at most {MAX_KEPT} old copies that hold no work, so the next one takes the \
             place of the one {}. To get that one back first, {}.",
            next.about(),
            way(next)
        );
    }
    text
}

/// What `undo` has done.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Undone {
    id: String,
    /// It was an old copy that was kept for this branch.
    old_copy: Option<String>,
    /// A landing that it has finished first.
    finished: Option<LandResult>,
    /// The copy that was there, if it is kept.
    kept: Option<Kept>,
    /// The old copies beside it, the oldest first. Those that are too many go now.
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
        let mut named = vec![];
        if let Some(kept) = &self.kept {
            text += &format!(
                "The copy that was there is kept, because it holds {}. To get it back, {}.{}\n",
                kept.holds.text(),
                kept.way_back(present),
                about_others(&kept.holds, &self.others, &|other| other.way_back(present))
            );
            let (gone, next) = rotation(&kept.holds, &self.others);
            named = gone.into_iter().chain(next).map(|kept| &*kept.id).collect();
        }
        let others = self.others.iter();
        let rest = others.filter(|other| !named.contains(&&*other.id));
        for other in rest.filter(|other| present == Some(&*other.branch)) {
            text += &format!(
                "An old copy {}, is kept too. To get it back, {}.\n",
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
    /// The newest one of these: the owner's folder that it is from, and what it is, if it is an old
    /// copy.
    pub(crate) newest: Option<(PathBuf, Option<Kept>)>,
    /// The old copies that hold no work.
    pub(crate) no_work: Vec<Kept>,
    /// The old copies that can hold work.
    pub(crate) old_work: Vec<Kept>,
}

#[derive(Debug, Clone, Copy)]
struct DiskUsage {
    bytes: u64,
    entries: u64,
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
    let (copy_dir, _) = inspect_copy_for_checkpoint(&layout, &project)?;
    let disk_reserve = load_disk_reserve(paths, &layout)?;
    let usage = walk_usage(&copy_dir)?;
    let explained = |refusal| with_old_copies(refusal, &layout, None);
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Checkpoint)
        .map_err(explained)?;
    drop((copy_dir, lock));

    let id =
        offline::checkpoint(paths, &layout.yard_id, &project.worktree_root).map_err(explained)?;
    say(&format!(
        "Saved checkpoint {id} of yard {}.\n",
        layout.yard_id
    ));
    Ok(())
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
    drop((chosen, lock));

    let undone = run_offline(paths, &layout.yard_id, &project.worktree_root, Some(seq))
        .map_err(explained)?;
    if let Some(there) = &undone.finished {
        say(&land::already_landed(there));
    }
    say(&undone.text(&layout.yard_id));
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
        };
        let note_bytes = serde_json::to_vec(&note).map_err(refuse)?;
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

    let result = work();
    let clean = cleanup_interrupted(layout, lock);
    match result {
        Ok(saved_id) => {
            clean?;
            Ok(saved_id)
        }
        Err(err) => Err(err),
    }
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
        let holds = what_it_holds(layout, &current_meta, limits, binary, &scratch_path)?;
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
        let restored_meta = restored_note(note.meta, current_meta);
        yards::write_copy_metadata(&waiting(layout, &stage_path, MERGED)?, &restored_meta)?;

        // Re-verify right before the atomic exchange that `copy_dir` (if present) is still a real
        // directory owned by us and not a link.
        if yards::optional(&yard_fd, copy_name)?.is_some() {
            open_checked_dir(&layout.yard_dir, Path::new(copy_name))?;
        }
        exchange_copies(layout, &stage_path)?;
        after(Step::Exchanged)?;

        let merged_admitted = merge_admissions(&current_admitted, &note.admitted);
        write_admissions(&yard_fd, layout, copy_name, &merged_admitted)?;
        finish_exchange(layout)?;
        after(Step::Noted)?;
        sync_dir(&yard_fd)?;
        invalidate_review_repo(paths, layout, lock)?;
        drop_oldest_kept(layout);
        Ok(Undone {
            id,
            old_copy,
            finished,
            kept,
            others,
            present,
        })
    };

    let result = work();
    let clean = cleanup_interrupted(layout, lock);
    let undone = result?;
    clean?;
    Ok(undone)
}

/// What would be gone with the present copy. `undo` never refuses because of it, so whatever cannot be
/// read is a reason to keep the copy.
fn what_it_holds(
    layout: &YardLayout,
    meta: &CopyMetadata,
    limits: &YardLimits,
    binary: &KeptNono,
    scratch: &Path,
) -> SandyardResult<Holds> {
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
    match eye.look(&mut { 0 }) {
        Ok(look) => {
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
        holds.work.push(match gone.commits {
            Some(n) => format!("{} that had landed", count(n, "commit", "commits")),
            None => "commits that had landed".into(),
        });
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
    Ok(holds)
}

/// The note of the checkpoint, with what the present one knows about the owner's project. The
/// checkpoint is too old for that.
pub(crate) fn restored_note(mut saved: CopyMetadata, current: CopyMetadata) -> CopyMetadata {
    saved.invalidate_review();
    saved.landing_started = current.landing_started;
    saved.landing_unsure = current.landing_unsure;
    // What has landed since then can be nowhere else one day, although this copy does not have it.
    // Nothing is between two same ends, so such a note does not hide the one of the checkpoint.
    let (landing, none) = match current.landed {
        Some(landed) if land::is_nothing(&landed) => (None, Some(landed)),
        landed => (landed, None),
    };
    saved.landed = landing.or(saved.landed).or(none);
    saved
}

/// Everything that is saved in a yard, for all its copies, if there is anything.
pub(crate) fn checkpoint_summary(layout: &YardLayout) -> SandyardResult<Option<Saved>> {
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
    };
    for StoredCheckpoint { id, note } in list_checkpoints(&checkpoints_fd, &checkpoints_path)? {
        saved.all += 1;
        match Kept::of(id, &note) {
            // Such files do not stop the deletion of the agent's present copy either.
            Some(kept) if !kept.holds.may_be_work() => saved.no_work.push(kept),
            kept => {
                saved.may_be_work += 1;
                saved.old_work.extend(kept.clone());
                saved.newest = Some((note.meta.place.worktree, kept));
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
        if is_unfinished(&checkpoints_fd, &checkpoints_path, name)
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

/// Whether the folder `id` is from a `checkpoint` that ended before its last step: its note is still at
/// the first name. An old copy has such a file too while [`mark_told`] writes, but that one says what it is.
/// When the file cannot be read, nobody knows, and it must stay for the next look.
fn is_unfinished(store: &File, path: &Path, id: &str) -> SandyardResult<bool> {
    let (first, last) = (format!(".tmp-{id}.json"), format!("{id}.json"));
    if parse_id(id).is_none()
        || yards::optional(store, &last)?.is_some()
        || yards::optional(store, &first)?.is_none()
    {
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

fn inspect_copy_for_checkpoint(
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

/// Zero in a yard that never had a saved state, or that is from before this file.
fn last_number(layout: &YardLayout) -> SandyardResult<u64> {
    let yard = anchor(&layout.yard_dir)?;
    let read = || {
        let file = match child(&yard, Path::new(LAST_NUMBER)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            file => file.map_err(error)?,
        };
        yards::regular(&file)?;
        let mut text = String::new();
        File::open(pinned(&file))
            .and_then(|file| file.take(100).read_to_string(&mut text))
            .map_err(error)?;
        parse_id(&text).ok_or_else(|| refuse("The last number of a checkpoint is not readable."))
    };
    read().map_err(at(&layout.yard_dir.join(LAST_NUMBER)))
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

/// Moves a written number to its place, over the one before it.
fn take_number(from: &File, name: &str, yard: &File, yard_dir: &Path) -> SandyardResult<()> {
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
/// place. The note counts only once [`finish_keeping`] is done. Returns this one, and those that
/// are kept for the same copy already, the oldest first.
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
    };
    let kept = Kept::of(format_id(note.seq), &note).ok_or_else(|| refuse("No old copy."))?;
    let bytes = serde_json::to_vec(&note).map_err(refuse)?;
    // Nobody could read a longer one.
    if bytes.len() as u64 > MAX_NOTE_BYTES {
        return Err(refuse("The note of the old copy is too large."));
    }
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
    Ok((kept, kept_copies(layout)?))
}

/// `undo` has made an old copy the agent's copy again, and `waiting` has its number. After a sudden end
/// the next command that takes the lock calls this once more, so that the old copy is not there twice.
pub(crate) fn finish_taking_back(layout: &YardLayout, waiting: &Path) -> SandyardResult<()> {
    let id = fs::read_to_string(waiting)
        .map_err(error)
        .map_err(at(waiting))?;
    if let Some(store) = store_of(layout)
        && parse_id(&id).is_some()
    {
        finish_dropping_in(&store);
        // 0.4 does not know the last number, so by now it can have given this one to a checkpoint.
        if kept_copies(layout)?.iter().any(|kept| kept.id == id) {
            drop_kept(&store, &id);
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
    take_number(&yard, &number, &yard, &layout.yard_dir)?;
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
    let copy = copy_dir_name(layout)?;
    let all = all_kept(layout)?;
    let ours = all.into_iter().filter(|(of, _)| of == copy);
    Ok(ours.map(|(_, kept)| kept).collect())
}

/// The same for every copy of the yard, with the name of the copy.
fn all_kept(layout: &YardLayout) -> SandyardResult<Vec<(String, Kept)>> {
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
            && let Some(kept) = Kept::of(id, &note)
        {
            all.push((note.copy, kept));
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

/// Deletes the oldest of the old copies without work when there are more than [`MAX_KEPT`]. A failure is
/// no reason to stop a start: the next one tries again.
pub(crate) fn drop_oldest_kept(layout: &YardLayout) {
    let Some(store) = store_of(layout) else {
        return;
    };
    finish_dropping_in(&store);
    let mut kept = kept_copies(layout).unwrap_or_default();
    kept.retain(|kept| !kept.holds.may_be_work());
    for old in &kept[..kept.len().saturating_sub(MAX_KEPT)] {
        drop_kept(&store, &old.id);
    }
    // Only an empty one goes, for example that of a start that has failed before it kept anything.
    let _ = fs::remove_dir(layout.yard_dir.join(CHECKPOINTS_DIR));
}

/// Without its name the folder is no checkpoint any more. Whatever a sudden end leaves of it, the next
/// command that takes the lock removes.
fn drop_kept(store: &File, id: &str) {
    if rename_new(store, id, store, &format!("{GOING}{id}")).is_ok() {
        finish_dropping_in(store);
    }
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
            false => format!("more than {} MiB", usage.bytes >> 20),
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

/// Each old copy with ignored files gets its own line in the list. As in the warning about
/// free space, all sizes for one yard share a single budget.
pub(crate) fn ignored_for_prune(layout: &YardLayout, mut copies: Vec<Kept>) -> Vec<String> {
    copies.retain(|copy| copy.holds.ignored.count > 0);
    let store = layout.yard_dir.join(CHECKPOINTS_DIR);
    let mut counting = Counting::new(COUNTED, COUNT_TIME);
    let mut lines = Vec::new();
    for (n, kept) in copies.iter().enumerate() {
        let size = counting.size(&store, kept.id(), copies.len() - n);
        let size = size.as_deref().unwrap_or("of unknown size");
        lines.push(format!(
            "{}, {size}. This may be the only copy of a file that Git ignores. \
             This command deletes {} for good: {}",
            kept.named(),
            kept.id(),
            kept.give_up(layout)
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
    let mut new = vec![];
    for kept in kept_copies(layout).unwrap_or_default() {
        let name = format!("{}.json", kept.id);
        if kept.holds.may_be_work()
            && let Ok(note) = read_note(&store, &name, &path.join(&name))
            && !note.told
        {
            new.push((kept, name, note));
        }
    }
    let mut counting = Counting::new(COUNTED, COUNT_TIME);
    let all = new.len();
    for (n, (kept, name, note)) in new.into_iter().enumerate() {
        let size = counting.size(&path, &kept.id, all - n);
        tell(&format!(
            "The yard keeps an old copy {}. Its work may be nowhere else, so Sandyard does not delete this \
             copy by itself. It takes {}. To get it back, {}. This command deletes it for good:\n  {}",
            kept.about(),
            size.as_deref().unwrap_or("an unknown amount of room"),
            way(&kept),
            give_up(&path, &kept.id)
        ));
        // Without the mark the next start says it once more, and nothing else is wrong.
        let _ = mark_told(&store, &path, &name, note);
    }
}

fn mark_told(store: &File, path: &Path, name: &str, note: CheckpointNote) -> SandyardResult<()> {
    let bytes = serde_json::to_vec(&CheckpointNote { told: true, ..note }).map_err(refuse)?;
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
    all.retain(|(_, kept)| but.is_none() || parse_id(&kept.id) != but);
    for (n, (_, kept)) in all.iter().enumerate() {
        let size = counting.size(&store, &kept.id, all.len() - n);
        let size = size.as_deref().unwrap_or("of unknown size");
        let lines = match kept.holds.may_be_work() {
            true => &mut work,
            false => &mut others,
        };
        *lines += &format!(
            "\n  {size}, {}:\n    {}",
            kept.about(),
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

fn load_disk_reserve(paths: &SandyardPaths, layout: &YardLayout) -> SandyardResult<u64> {
    let rules = rules::load_rules_of_the_files(paths, Some(&layout.yard_rules_file))?;
    Ok(rules.disk_reserve_bytes)
}

/// Walks a verified directory without following symlinks and without double-counting hard-linked
/// inodes, returning allocated bytes (`st_blocks * 512`) and total directory entries.
///
/// Holds at most one open descriptor per active ancestor level (bounded by [`MAX_WALK_DEPTH`])
/// rather than one per sibling directory, so wide trees such as `node_modules/` with thousands of
/// subdirectories never exhaust open file descriptors.
fn walk_usage(root: &CheckedDir) -> SandyardResult<DiskUsage> {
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
        // An exact number at the limit counts as more, which is as good here.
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

fn check_space_for_duplicate(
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
    let required_bytes = reserve_bytes.saturating_add(usage.bytes);
    let required_entries = FREE_ENTRIES.saturating_add(usage.entries);

    if avail_bytes < required_bytes || (stat.f_files != 0 && stat.f_favail < required_entries) {
        let needed_mib = usage.bytes.div_ceil(1 << 20);
        let reserve_mib = reserve_bytes.div_ceil(1 << 20);
        let avail_mib = avail_bytes >> 20;
        let message = match action {
            Action::Checkpoint => format!(
                "Saving a checkpoint needs up to {needed_mib} MiB and {} entries, which would \
                 cross the disk reserve of {reserve_mib} MiB (the yard disk has {avail_mib} MiB \
                 and {} free entries).",
                usage.entries, stat.f_favail
            ),
            Action::Undo => format!(
                "Restoring the checkpoint needs room for a fresh copy of up to {needed_mib} MiB \
                 and {} entries before replacing the old one, which would cross the disk reserve \
                 of {reserve_mib} MiB (the yard disk has {avail_mib} MiB and {} free entries).",
                usage.entries, stat.f_favail
            ),
        };
        let unchanged = match action {
            Action::Checkpoint => "Nothing was changed.",
            Action::Undo => "The agent's copy is as it was.",
        };
        return Err(Refusal::new(RefusalKind::DiskReserveLow, message)
            .with_hint(format!("{}\n{unchanged}", reserve::MAKE_ROOM)));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn duplicate_with_reserve(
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
        };
        let detail = escape_untrusted(output.stderr.trim_ascii(), 1000);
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

fn with_unchanged_hint(mut refusal: Refusal, action: Action) -> Refusal {
    let more = match action {
        Action::Checkpoint => "Nothing was saved, and the agent's copy is as it was.",
        Action::Undo => "The agent's copy is as it was.",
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

/// Preserves every SHA-256 digest ever admitted to this copy across `undo` (capping each file's
/// digest list at 2 entries as `admit::read_admissions` requires), so `sandyard diff` still warns
/// if an admitted secret copied into `/home/yard` before `undo` is later committed.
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

fn write_admissions(
    yard_fd: &File,
    layout: &YardLayout,
    copy_name: &str,
    records: &BTreeMap<String, Vec<String>>,
) -> SandyardResult<()> {
    let record_name = format!("{copy_name}.admitted");
    if records.is_empty() {
        match fs::remove_file(pinned(yard_fd).join(&record_name)) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(at(&layout.yard_dir.join(&record_name))(error(e))),
        }
    }
    let tmp_name = format!(".{record_name}.new");
    let bytes = serde_json::to_vec(records).map_err(refuse)?;
    write_private_file(yard_fd, &tmp_name, &bytes, &layout.yard_dir)?;
    fs::rename(
        pinned(yard_fd).join(&tmp_name),
        pinned(yard_fd).join(&record_name),
    )
    .map_err(error)
    .map_err(at(&layout.yard_dir.join(&record_name)))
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
            uncommitted_excluded: vec![],
            secret_warnings: vec![],
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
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

        assert_eq!(checkpoint_summary(&layout).unwrap().unwrap().all, 1);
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
            let refusal = checkpoint_summary(layout).unwrap_err();
            let what = "Checkpoint metadata file is missing.";
            assert!(refusal.message.contains(what), "{refusal}");
            let hint = refusal.hint.unwrap();
            let named = format!("{:?} — ", store.join("000002"));
            assert!(hint.starts_with(&named), "{hint}");
            assert!(hint.contains("000002.json"), "{hint}");
            // Both ways of the hint work: the note back, and the folder away.
            fs::write(&note, &good).unwrap();
            fs::set_permissions(&note, Permissions::from_mode(0o600)).unwrap();
            assert_eq!(checkpoint_summary(layout).unwrap().unwrap().all, 2);
            fs::remove_file(&note).unwrap();
            fs::remove_dir_all(store.join("000002")).unwrap();
            assert_eq!(checkpoint_summary(layout).unwrap().unwrap().all, 1);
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
        drop_kept(&store, "000002");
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
            hint.contains("\n  more than 0 MiB, from the branch \"main\""),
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
        assert!(!said(u64::MAX, long).contains("more than"));
        let short = said(20, long);
        assert!(
            short.contains("\n  more than 0 MiB, from the branch"),
            "{short}"
        );
        assert!(short.contains("000001.json"), "{short}");
        assert!(said(u64::MAX, Duration::ZERO).contains("\n  more than 0 MiB"));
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
        let kept = "The copy that was there is kept, because it holds 1 commit not landed and 1 file new \
                    and not committed. To get it back, run `sandyard undo --checkpoint 000002`.\n";
        assert!(text.ends_with(kept), "{text}");
        // It can be somebody's work, so `delete` asks.
        let saved = checkpoint_summary(&case.spec.layout).unwrap().unwrap();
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
                    "An old copy from the branch \"main\", with 1 file new and not committed, is kept \
                     too. To get it back, run `sandyard undo --checkpoint {:06}`.\n",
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
        let way = "An old copy from the branch \"main\", with 1 commit that no branch names, is kept \
                   too. To get it back, run `sandyard undo --checkpoint 000001`.\n";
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
        let holds =
            "from the branch \"main\", with 1 commit not landed and 1 file new and not committed";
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
        let saved = checkpoint_summary(layout).unwrap().unwrap();
        let named: Vec<_> = saved.old_work.iter().map(Kept::named).collect();
        assert_eq!(named, [format!("000002, an old copy {holds}")]);

        // On another branch the sentence has the way to the branch of the old copy.
        let name = case.store().join("000002.json");
        let note = fs::read_to_string(&name).unwrap();
        fs::write(&name, note.replace(",\"told\":true", "")).unwrap();
        assert_eq!(case.start(), said("run `git switch main` and then "));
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
        assert_eq!(checkpoint_summary(layout).unwrap().unwrap().may_be_work, 1);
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
        let mut counting = Counting::new(300, long);
        let mut left = vec![];
        for (id, more) in [("000001", 2), ("000002", 1)] {
            let size = counting.size(dir.path(), id, more).unwrap();
            assert!(size.starts_with("more than "), "{size}");
            left.push(counting.entries);
        }
        assert_eq!(left, [150, 0]);
        // The control: with enough for both, each is counted to its end.
        let mut counting = Counting::new(1000, long);
        for (id, more) in [("000001", 2), ("000002", 1)] {
            let size = counting.size(dir.path(), id, more).unwrap();
            assert!(!size.contains("more than"), "{size}");
        }
        assert_eq!(counting.entries, 1000 - 2 * 201);
    }

    /// A new old copy with work does not count, so it pushes none of the two others out and none is next.
    #[test]
    fn an_old_copy_with_work_takes_no_place() {
        let kept = |id: &str, commits| Kept {
            id: id.into(),
            branch: "main".into(),
            base: String::new(),
            holds: Holds::new(commits, &[b"x".to_vec()], &[]),
            aside: false,
        };
        let others = [kept("000001", 0), kept("000002", 1), kept("000003", 0)];
        let ids = |new: u64| {
            let (gone, next) = rotation(&kept("000004", new).holds, &others);
            let gone: Vec<_> = gone.into_iter().map(Kept::id).collect();
            (gone, next.map(Kept::id))
        };
        assert_eq!(ids(1), (vec![], None));
        assert_eq!(ids(0), (vec!["000001"], Some("000003")));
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
        let ends = std::panic::AssertUnwindSafe(|| {
            undo_until(&case, None, &mut |at| match at {
                Step::Exchanged => std::panic::resume_unwind(Box::new("killed")),
                _ => Ok(()),
            })
        });
        assert!(std::panic::catch_unwind(ends).is_err());
        (case, taken)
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
            drop(lock);
            let id = Some(&spec.layout.yard_id);
            let lock = || yards::lock_existing_yard(&spec.paths, &spec.project, None, id);
            assert_eq!(lock().map(|_| ()).unwrap_err().message, text);
            assert_eq!(files(&next), taken);
            // The control: when nothing is in the way, the same lock finishes it.
            fs::remove_dir(&strange).unwrap();
            lock().unwrap();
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
            case.lock = start().unwrap().1;
            assert!(!mark.exists());
            is_kept_once(&case, &taken);
        }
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
}
