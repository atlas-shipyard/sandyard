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

use std::collections::{BTreeMap, HashSet};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::admit;
use crate::copy::remove_leftovers;
use crate::escape::{escape_untrusted, shell_word};
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, inode, mkdir, open_checked_dir, owned, pinned,
    private, refuse, remove_child, remove_dir_no_follow,
};
use crate::handover::{cleanup_handover, publish};
use crate::nono;
use crate::offline;
use crate::printed::here;
use crate::reserve;
use crate::rules;
use crate::safe_git::SafeGit;
use crate::service;
use crate::types::{
    CheckedDir, CopyMetadata, OfflinePlan, OfflineYardSpec, ProjectIdentity, Refusal, RefusalKind,
    RunOverrides, SandyardPaths, SandyardResult, YardId, YardLayout, YardLimits,
};
use crate::update::finish_exchange;
use crate::yards::{self, YardLock};

const CHECKPOINTS_DIR: &str = "checkpoints";
const SCRATCH_DIR: &str = ".scratch";
const MAX_NOTE_BYTES: u64 = 256 << 10;
const FREE_ENTRIES: u64 = 4096;
/// Keeps open directory descriptors well below `RLIMIT_NOFILE` during [`walk_usage`].
const MAX_WALK_DEPTH: usize = 512;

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
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Checkpoint)?;
    drop((copy_dir, lock));

    let id = offline::checkpoint(paths, &layout.yard_id, &project.worktree_root)?;
    say(&format!(
        "Saved checkpoint {id} of yard {}.\n",
        layout.yard_id
    ));
    Ok(())
}

/// Brings the newest checkpoint of a stopped yard back, exactly, and clears any earlier `diff`
/// review state.
pub fn run_undo_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<()> {
    crate::run::clean_up(paths);
    let project = yards::identify_project(project.unwrap_or(Path::new(".")))?;
    let (layout, lock) = yards::lock_existing_yard(paths, &project, None, yard)?;
    cleanup_interrupted(&layout, &lock)?;
    let copy_name = copy_dir_name(&layout)?;
    let _ = inspect_copy_for_undo(&layout, &project)?;
    let (_, checkpoint_dir, _) = newest_checkpoint(&layout, copy_name)?;
    let disk_reserve = load_disk_reserve(paths, &layout)?;
    let usage = walk_usage(&checkpoint_dir)?;
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Undo)?;
    drop((checkpoint_dir, lock));

    let id = offline::undo(paths, &layout.yard_id, &project.worktree_root)?;
    say(&format!(
        "Restored checkpoint {id} of yard {}. Run `{}` before `{}`.\n",
        layout.yard_id,
        here("sandyard diff"),
        here("sandyard land"),
    ));
    Ok(())
}

/// Called inside `internal-offline` while holding `lock` and inside the verified service cgroup.
pub(crate) fn checkpoint_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &Path,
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
        };
        let note_bytes = serde_json::to_vec(&note).map_err(refuse)?;
        let tmp_note_name = format!(".tmp-{id}.json");
        write_private_file(
            &checkpoints_fd,
            &tmp_note_name,
            &note_bytes,
            &checkpoints_path,
        )?;
        publish_new_dir(&checkpoints_fd, &stage_name, &id)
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
    binary: &Path,
) -> SandyardResult<String> {
    service::verify_active_cgroup_limits(limits)?;
    cleanup_interrupted(layout, lock)?;

    let copy_name = copy_dir_name(layout)?;
    let current_meta = inspect_copy_for_undo(layout, project)?;
    let current_admitted = admit::read_admissions(layout)?;
    let (id, checkpoint_dir, note) = newest_checkpoint(layout, copy_name)?;

    let disk_reserve = load_disk_reserve(paths, layout)?;
    let usage = walk_usage(&checkpoint_dir)?;
    check_space_for_duplicate(&layout.yard_dir, disk_reserve, usage, Action::Undo)?;

    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let stage_name = format!("{copy_name}.new");
    let stage_path = layout.yard_dir.join(&stage_name);
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    let scratch_path = checkpoints_path.join(SCRATCH_DIR);

    let work = || {
        mkdir(&yard_fd, Path::new(&stage_name))
            .map_err(error)
            .map_err(at(&stage_path))?;
        ensure_private_dir(&scratch_path)?;
        let stage_dir = open_checked_dir(&layout.yard_dir, Path::new(&stage_name))?;
        let stage_ino = stage_dir.ino();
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

        let mut restored_meta = note.meta;
        restored_meta.invalidate_review();
        restored_meta.landing_started = current_meta
            .landing_started
            .or(restored_meta.landing_started);

        // Keyed by the new copy's inode so `update::finish_exchange` finishes the metadata swap on
        // the next lock even if this process is killed right after `RENAME_EXCHANGE`.
        let waiting_meta = layout
            .yard_dir
            .join(format!("{copy_name}.new-{stage_ino}.merged"));
        yards::write_copy_metadata(&waiting_meta, &restored_meta)?;

        // Re-verify right before the atomic exchange that `copy_dir` (if present) is still a real
        // directory owned by us and not a link.
        if yards::optional(&yard_fd, copy_name)?.is_some() {
            open_checked_dir(&layout.yard_dir, Path::new(copy_name))?;
        }
        publish(&stage_path, &layout.copy_dir)?;

        let merged_admitted = merge_admissions(&current_admitted, &note.admitted);
        write_admissions(&yard_fd, layout, copy_name, &merged_admitted)?;
        finish_exchange(layout)?;
        sync_dir(&yard_fd)?;
        invalidate_review_repo(paths, layout, lock)?;
        Ok(id.clone())
    };

    let result = work();
    let clean = cleanup_interrupted(layout, lock);
    match result {
        Ok(restored_id) => {
            clean?;
            Ok(restored_id)
        }
        Err(err) => Err(err),
    }
}

/// Counts finished checkpoints across all copies of `layout`, for `sandyard delete`.
pub(crate) fn checkpoint_count(layout: &YardLayout) -> SandyardResult<u64> {
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? else {
        return Ok(0);
    };
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    private(&checkpoints_fd).map_err(at(&checkpoints_path))?;
    let entries = list_checkpoints_lenient(&checkpoints_fd)?;
    Ok(entries)
}

/// Removes unfinished `.tmp-*` / `.scratch` checkpoint files and any leftover `copy-*.new*`
/// staging folders under the held yard lock. Never touches finished checkpoints or live copies.
pub(crate) fn cleanup_interrupted(layout: &YardLayout, lock: &YardLock) -> SandyardResult<()> {
    if lock.lock_path() != layout.yard_dir.join(".lock") {
        return Err(refuse("Wrong yard lock."));
    }
    for copy_layout in yards::copies(layout)? {
        finish_exchange(&copy_layout)?;
        if let Some(name) = copy_layout.copy_dir.file_name() {
            let mut prefix = name.to_os_string();
            prefix.push(".new");
            remove_leftovers(&copy_layout.copy_dir, &prefix);
        }
    }
    // Also clean `.new` leftovers for `layout.copy_dir` itself in case it had no live `copy-*` yet.
    finish_exchange(layout).ok();
    if let Some(name) = layout.copy_dir.file_name() {
        let mut prefix = name.to_os_string();
        prefix.push(".new");
        remove_leftovers(&layout.copy_dir, &prefix);
    }

    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? else {
        return Ok(());
    };
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    private(&checkpoints_fd).map_err(at(&checkpoints_path))?;

    for name in yards::names(&checkpoints_fd)? {
        if name.starts_with('.') {
            remove_child(&checkpoints_fd, Path::new(&name))
                .map_err(at(&checkpoints_path.join(&name)))?;
        }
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
            remove_child(&checkpoints_fd, Path::new(name))
                .map_err(at(&checkpoints_path.join(name)))?;
        }
    }

    if yards::names(&checkpoints_fd)?.is_empty() {
        drop(checkpoints_fd);
        remove_child(&yard_fd, Path::new(CHECKPOINTS_DIR)).map_err(at(&checkpoints_path))?;
    }
    Ok(())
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
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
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
    refuse(format!("The yard {yard} has no copy of this worktree.")).with_hint(format!(
        "Use `{}` in this folder first. It makes the copy.",
        here("sandyard run")
    ))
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
                return Err(at(&checkpoints_path.join(name))(refuse(
                    "Checkpoint metadata file is missing.",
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
        let note_fd = child(checkpoints_fd, Path::new(&note_name))
            .map_err(error)
            .map_err(at(&note_path))?;
        yards::regular(&note_fd).map_err(at(&note_path))?;
        let mut bytes = Vec::new();
        File::open(pinned(&note_fd))
            .and_then(|f| f.take(MAX_NOTE_BYTES + 1).read_to_end(&mut bytes))
            .map_err(error)
            .map_err(at(&note_path))?;
        if bytes.len() as u64 > MAX_NOTE_BYTES {
            return Err(at(&note_path)(refuse("Checkpoint metadata is too large.")));
        }
        let note: CheckpointNote = serde_json::from_slice(&bytes)
            .map_err(refuse)
            .map_err(at(&note_path))?;
        if note.seq != seq {
            return Err(at(&note_path)(refuse(
                "Checkpoint sequence number does not match its folder.",
            )));
        }
        out.push(StoredCheckpoint { id, note });
    }
    Ok(out)
}

/// Counts pairs `(ID, ID.json)` without failing `delete` when an agent or interrupted command left
/// unreadable or partial files inside `checkpoints/` (which `delete` removes anyway).
fn list_checkpoints_lenient(checkpoints_fd: &File) -> SandyardResult<u64> {
    let names = yards::names(checkpoints_fd)?;
    let set: HashSet<&str> = names.iter().map(String::as_str).collect();
    let count = names
        .iter()
        .filter(|name| parse_id(name).is_some() && set.contains(format!("{name}.json").as_str()))
        .count();
    Ok(count as u64)
}

fn newest_checkpoint(
    layout: &YardLayout,
    copy_name: &str,
) -> SandyardResult<(String, CheckedDir, CheckpointNote)> {
    let no_checkpoint = || {
        refuse(format!(
            "The yard {} has no checkpoint for this worktree.",
            layout.yard_id
        ))
        .with_hint(format!(
            "Save one first with `{}`.",
            here("sandyard checkpoint")
        ))
    };
    let yard_fd = anchor(&layout.yard_dir)?;
    private(&yard_fd).map_err(at(&layout.yard_dir))?;
    let Some(checkpoints_fd) = yards::optional(&yard_fd, CHECKPOINTS_DIR)? else {
        return Err(no_checkpoint());
    };
    let checkpoints_path = layout.yard_dir.join(CHECKPOINTS_DIR);
    private(&checkpoints_fd).map_err(at(&checkpoints_path))?;
    let all = list_checkpoints(&checkpoints_fd, &checkpoints_path)?;
    let newest = all
        .into_iter()
        .filter(|entry| entry.note.copy == copy_name)
        .max_by_key(|entry| entry.note.seq)
        .ok_or_else(no_checkpoint)?;
    let dir = open_checked_dir(&checkpoints_path, Path::new(&newest.id))?;
    Ok((newest.id, dir, newest.note))
}

// ---------------------------------------------------------------------------
// Offline duplication and disk reserve
// ---------------------------------------------------------------------------

fn load_disk_reserve(paths: &SandyardPaths, layout: &YardLayout) -> SandyardResult<u64> {
    let effective = rules::load_effective_rules(
        paths,
        Some(&layout.yard_rules_file),
        None,
        &RunOverrides::default(),
    )?;
    Ok(effective.rules.disk_reserve_bytes)
}

/// Walks a verified directory without following symlinks and without double-counting hard-linked
/// inodes, returning allocated bytes (`st_blocks * 512`) and total directory entries.
///
/// Holds at most one open descriptor per active ancestor level (bounded by [`MAX_WALK_DEPTH`])
/// rather than one per sibling directory, so wide trees such as `node_modules/` with thousands of
/// subdirectories never exhaust open file descriptors.
fn walk_usage(root: &CheckedDir) -> SandyardResult<DiskUsage> {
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

    let scan_dir = |dir: &File,
                    seen: &mut HashSet<(u64, u64)>,
                    bytes: &mut u64,
                    entries: &mut u64|
     -> SandyardResult<Vec<OsString>> {
        let reader = fs::read_dir(pinned(dir)).map_err(|e| unreadable_tree(root.path(), e))?;
        let mut subdirs = Vec::new();
        for item in reader {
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
    Ok(DiskUsage { bytes, entries })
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
        shell_word(&root.to_string_lossy())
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
    binary: &Path,
    scratch: &Path,
    action: Action,
) -> SandyardResult<()> {
    let nono_checked = nono::verify_nono_binary(binary)?;
    let trouble: Arc<Mutex<Option<Refusal>>> = Arc::new(Mutex::new(None));
    let recorded = Arc::clone(&trouble);
    let monitor = reserve::start_disk_monitor(
        yard_dir,
        disk_reserve,
        Box::new(move |refusal| {
            *recorded.lock().unwrap() = Some(refusal.clone());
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
            shell_word(&source_path.to_string_lossy())
        )));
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

fn publish_new_dir(parent_fd: &File, from: &str, to: &str) -> SandyardResult<()> {
    let from_c = CString::new(from).map_err(refuse)?;
    let to_c = CString::new(to).map_err(refuse)?;
    let fd = parent_fd.as_raw_fd();
    // SAFETY: `fd` is a live open directory descriptor and `from_c` / `to_c` are NUL-terminated
    // single-component names live for the duration of the syscall.
    if unsafe {
        libc::renameat2(
            fd,
            from_c.as_ptr(),
            fd,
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
mod tests {
    use super::*;
    use crate::types::RecordedPlace;
    use std::os::unix::fs::symlink;

    fn sample_meta(worktree: &Path) -> CopyMetadata {
        CopyMetadata {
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

        assert_eq!(checkpoint_count(&layout).unwrap(), 1);
        assert!(cp.join("000001/file.txt").exists());
        assert!(cp.join("000001.json").exists());
        assert!(!cp.join(".tmp-000002").exists());
        assert!(!cp.join(".scratch").exists());
        assert!(!cp.join("000003").exists());
        assert!(!cp.join("000004.json").exists());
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
}
