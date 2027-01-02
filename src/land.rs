//! `sandyard land`: puts the commits that `diff` has shown on the owner's branch.
//!
//! This is the only place where Sandyard changes something in the owner's project, and Git does it.
//! Everything is compared first, and a refusal leaves the folder as it was. Only new objects can
//! stay in `.git`, which nothing points to.
//!
//! A sudden end can hit two moments. **During the merge** some files can be new or half written
//! while the branch is old. None of them held anything of the owner, and a note from right before
//! the merge tells the next `land`. **After the merge** the commits are there and only the note of
//! the copy is old. [`finish_locked`] sees that.
//!
//! **What has landed is on the disk.** `delete` and `prune` remove the only other copy of it, and Git
//! itself does not wait for the disk. So the objects are there before a branch names them, and the
//! branch before the note, see [`Disks`]. Linux tells an error of the disk only once, to whoever asks
//! first. So `land` writes down what it is about to wait for, and takes that back together with its note.
//! While it stands ([`CopyMetadata::landing_unsure`]), nothing of it counts as landed and no copy goes.
//! Only another `land` ends it, and it does not trust what is there: it writes the commits again.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::escape::{escape_untrusted, shell_name, shell_word};
use crate::folders::{self, DiskWaiter, anchor, child, pinned};
use crate::handover::MAX_GIVEN;
use crate::printed::{CHOOSE_AGAIN, git_here, here, in_that_folder};
use crate::report::{EMPTY_FILE, review_is_of, review_matches};
use crate::safe_git::{Input, READ_FILE_MODE, REPAIR, SafeGit, failed, moved_before};
use crate::test::record::{self, Last, LastTest};
use crate::types::{
    CopyMetadata, LandResult, Landed, LandingFacts, LastLanding, ProjectIdentity, RecordedPlace,
    Refusal, RefusalKind, SandyardPaths, SandyardResult, WorktreeId, YardId, YardLayout,
};
use crate::update::LONG;
use crate::yards::{self, YardLock};

/// How many files a message names.
const MAX_NAMES: usize = 20;
/// Ignored files, repositories, pipes and empty folders.
const BY_HAND: &str = "Git cannot put this aside. Move it away by hand.";
const OVERLOOKED: &str = "not as Git has it, and Git does not see that. Move it away by hand.";
/// A file that holds its commit with other line ends. Git can call it clean, so the stash would not
/// take it, and Sandyard does not ask Git's settings whether the difference counts.
const LINE_ENDS: &str = "not as Git has it, only in its line ends, and Git may not see that. Move \
    it away by hand.";
const LINE_ENDS_WAY: &str = " For a file that is not as Git has it only in its line ends, move it to \
    a safe place outside the project, and bring back the version of Git:\n  \
    `git --literal-pathspecs restore --worktree -- FILE`\n";
const NO_RIGHTS: &str = "If this disk keeps no Linux rights (FAT, exFAT, some NTFS and network \
    disks), `land` cannot change such a file there; keep the project on a Linux disk. ";
const STAGED: &str = "staged";
const CONFLICT: &str = "in conflict. Solve this first.";
// The hint has these parts, each only where it applies. Each command has a line of its own. A command
// for one file says `--literal-pathspecs`: without it, Git takes `pages/[id].js` for a pattern that also
// means `pages/i.js`. `git update-index` knows no patterns.
const TOP: &str = "Go to the top folder of your project.";
const DO_FIRST: &str = " Where it says `Move it away by hand`, do that first.";
const RESTORE: &str = " After moving each file that Git does not see, restore the staged \
    copy and clear any flags that hide edits:\n  \
    `git --literal-pathspecs restore --ignore-skip-worktree-bits -- FILE`\n  \
    `git update-index --no-skip-worktree -- FILE`\n  `git update-index --no-assume-unchanged -- FILE`\n  \
    `git sparse-checkout disable`\nThe last command is only for a sparse checkout, and brings \
    back all of them.";
/// The first command is there because the second one destroys edits that Git was told to overlook.
const PUT_ASIDE: &str = " Put all changes aside and land. It is fine if the first command says \
    `needs update`:\n  `git update-index --really-refresh`\n  `git stash push \
    --include-untracked`\n";
const BRING_BACK: &str = "Then bring your changes back:\n  `git stash apply`\nThis can end in \
    a conflict or stop at a file, because the commits may have the same files. The stash \
    stays. If you use several worktrees, look at `git stash list` first: the stash is one for \
    all of them.";
const LOOK_FIRST: &str = "The stash then holds what Git had written, maybe only a part of a \
    file, and what is yours. Look at it before you bring something back:\n  `git log -p \
    --diff-merges=1 'stash@{0}^..stash@{0}'`";
const TAKE_OUT: &str = "\nFor a single file, the first of these brings back a changed one, and \
    the second a new one. They replace the file in the folder, which can be the agent's:\n  \
    `git --literal-pathspecs checkout stash@{0} -- FILE`\n  \
    `git --literal-pathspecs checkout 'stash@{0}^3' -- FILE`";
/// `git stash apply` says nothing about such a version, or about such a removal.
const ONLY_STAGED: &str = "\nWhat was only staged stays in the stash. Look at it before you give \
    the stash up:\n  `git diff 'stash@{0}^1' 'stash@{0}^2'`";

const FSCK: &str = "Check the disk of your project, for example for free space and for errors in \
    `journalctl -k`. `git fsck` looks for damage in your project.";

/// Implements the `sandyard land` CLI command, and tells the owner the result.
pub fn run_land_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<LandResult> {
    let told = std::cell::Cell::new(false);
    let late = || {
        if !told.replace(true) {
            slow("After Ctrl-C, the next `sandyard land` goes on with it.");
        }
    };
    let prepare = || {
        let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
        let (layout, lock) = lock(paths, &project, yard)?;
        // A landing changes what this reads, so it comes first. It decides nothing.
        let before = Before::of(&layout);
        if let Some(there) = make_sure(&layout, &before.text, &mut { late })? {
            return Ok((there, None));
        }
        if let Some(there) = finish_locked(&layout, &lock)? {
            say(&(already_landed(&there) + &before.text));
            return Ok((there, None));
        }
        let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
        let landing = Landing {
            tip: meta.reviewed_commit.clone().unwrap_or_default(),
            layout,
            meta,
        };
        let disks = Disks::of([&landing.meta.place])?;
        let land_snapshot = crate::siblings::snapshot_for_land(&landing.layout);
        let (files, result) = landing.compare()?;
        let sibling_warning = if files.is_empty() {
            String::new()
        } else {
            let reviewed = reviewed_files_from_changes(&files);
            let comparison = crate::siblings::compare_within(
                paths,
                &crate::siblings::Mine {
                    layout: &landing.layout,
                    lock: Some(&lock),
                    place: &landing.meta.place,
                    branch: &landing.meta.branch,
                    from: &landing.meta.base_commit,
                    files: &reviewed,
                },
                std::time::Duration::from_secs(5),
            );
            crate::report::format_land_comparison(comparison.as_ref(), &landing.meta.place)
        };
        if landing.meta.landing_unsure.is_some() {
            // Git has not fetched what it had already.
            let Landing { layout, meta, tip } = &landing;
            write_again(layout, &meta.place, tip, Some(&meta.base_commit))?;
        }
        // After a loss of power a branch could otherwise name objects that are empty files.
        disks.wait(&mut { late })?;
        landing.note(Some(landing.tip.clone()))?;
        let known = before.known(&project, &landing);
        Ok((
            result,
            Some((
                landing,
                files,
                disks,
                lock,
                sibling_warning,
                before.text,
                known,
                land_snapshot,
            )),
        ))
    };
    let (result, todo) = prepare().map_err(nothing_changed)?;
    if let Some((landing, files, disks, _lock, sibling_warning, last_test, known, land_snapshot)) =
        todo
    {
        landing.merge(&files)?;
        // From here on the commits are on the branch, whatever happens.
        disks.wait(&mut { late }).map_err(not_on_the_disk)?;
        write_note(&landing.layout, &landing.meta, &landing.tip, Some(known))?;
        crate::siblings::renew_after_land(&landing.layout, land_snapshot, &landing.tip);
        say(&format!(
            "Landed {}{sibling_warning}{}{last_test}",
            describe(&result),
            startup_notice(&files)
        ));
    }
    Ok(result)
}

/// What `land` finds before it changes anything. Only in memory: a landing that is cut off has no facts.
struct Before {
    /// The last test of the commits that `diff` has shown, for the owner. The copy can have newer ones, and a
    /// test of those says nothing about these. Without a review or a record there is no text.
    text: String,
    /// The same test for the record of this landing.
    last_test: Option<Option<LastTest>>,
    /// An earlier landing has left a mark, or nobody can tell.
    is_open: bool,
}

impl Before {
    fn of(layout: &YardLayout) -> Self {
        let Ok(meta) = yards::read_copy_metadata(&layout.copy_meta_file) else {
            return Self {
                text: String::new(),
                last_test: None,
                is_open: true,
            };
        };
        let now = crate::siblings::Facts::of(layout).ok();
        let last = meta
            .reviewed_commit
            .and_then(|tip| record::last(layout, now.as_ref(), &tip, &meta.base_commit));
        Self {
            text: last.as_ref().map_or_else(String::new, Last::text),
            last_test: last.as_ref().map(|last| last.facts(false)),
            is_open: meta.landing_started.is_some() || meta.landing_unsure.is_some(),
        }
    }

    /// What this landing knew. Only one that was done in one go has facts.
    fn known(&self, project: &ProjectIdentity, landing: &Landing) -> LastLanding {
        match WorktreeId::new(&project.worktree_id) {
            Ok(worktree_id) if !self.is_open => LastLanding::Recorded(Box::new(LandingFacts {
                yard: landing.layout.yard_id.clone(),
                worktree_id,
                base_commit: landing.meta.base_commit.clone(),
                head_commit: landing.tip.clone(),
                shown_by_diff: true,
                last_test: self.last_test.clone(),
            })),
            _ => LastLanding::NotKnown(()),
        }
    }
}

fn startup_notice(files: &[Changed]) -> String {
    let mut text = String::new();
    for file in files {
        if let Some(detail) = file.startup {
            if text.is_empty() {
                text += "Files an agent can use at startup\n";
            }
            text += &format!("  {} ({detail})\n", quoted(&file.name));
        }
    }
    text
}

/// Builds the exact file set of the reviewed commit from [`Landing::changes`], never from the
/// copy's newer commits or uncommitted work.
fn reviewed_files_from_changes(files: &[Changed]) -> crate::siblings::Looked {
    let committed = files
        .iter()
        .map(|f| {
            let name = f.name.strip_suffix(b"/").unwrap_or(&f.name);
            PathBuf::from(OsString::from_vec(name.to_vec()))
        })
        .collect();
    crate::siblings::Looked::Known(crate::siblings::Files {
        committed,
        uncommitted: BTreeSet::new(),
    })
}

/// An earlier `land` has put these commits on the branch, and nobody knows whether the disk has them. So
/// their objects are written again, and only then the note says that they have landed. Returns what
/// had landed when nothing else is left to do.
fn make_sure(
    layout: &YardLayout,
    last_test: &str,
    late: &mut dyn FnMut(),
) -> SandyardResult<Option<LandResult>> {
    let mut meta = read_note(&layout.copy_meta_file)?;
    let Some(unsure) = meta.landing_unsure.clone() else {
        return Ok(None);
    };
    // A branch or tag can already have the commit, even after an empty
    // review. In that case finish the ordinary disk recovery below.
    let may_have_landed = maybe_only_in_memory(&meta);
    // After a fetch alone the agent may have dropped the commit. An empty
    // review then leaves no merge to retry. Never retire a mark for an earlier
    // landing or for a merge that could have touched the owner's files.
    if !may_have_landed
        && meta.landing_started.is_none()
        && meta.reviewed_commit.is_none()
        && meta
            .landed
            .as_ref()
            .is_none_or(|last| last.on_disk && last.to != unsure)
        && meta
            .finished_review
            .as_ref()
            .is_some_and(|review| review.branch == meta.branch && review.end == meta.base_commit)
    {
        let disks = Disks::of([&meta.place])?;
        let check = || {
            let answer = SafeGit::owner(&meta.place)
                .args([
                    "rev-list",
                    "--max-count=1",
                    &unsure,
                    "--not",
                    "--branches",
                    "--tags",
                    "--",
                ])
                .run()?;
            if !disks.all.is_empty()
                && answer.status_code == 0
                && answer.stderr.is_empty()
                && answer.stdout == format!("{unsure}\n").as_bytes()
                && crate::siblings::Cut::of(&meta.place.common_dir)? == Default::default()
            {
                return Ok(());
            }
            Err(Refusal::with_code(
                RefusalKind::GitFailed,
                "interrupted-landing",
                "Sandyard cannot confirm that the fetched commit is on no branch or tag. Keep the yard.",
            )
            .with_hint(format!(
                "Check that Git can read the full history of your project. If Git has pruned commit \
                 {unsure}, restore it from a backup into your project. Then run `{}` again.",
                here("sandyard land")
            )))
        };
        check()?;
        write_again(layout, &meta.place, &unsure, Some(&meta.base_commit))?;
        disks.wait(late)?;
        check()?;
        meta.landing_unsure = None;
        yards::write_copy_metadata(&layout.copy_meta_file, &meta)?;
        return Err(Refusal::new(
            RefusalKind::UnreviewedCommit,
            "The earlier landing stopped before the merge. Nothing was left to land at the last review.",
        ));
    }
    if !may_have_landed {
        // It has not come that far, or the owner has taken it back. The objects can be there all the
        // same, and `land` goes on from there.
        return Ok(None);
    }
    let disks = Disks::of([&meta.place])?;
    // Git writes only what the first of these does not have. It can be gone after the owner has rewritten
    // the history, or be a later commit. Without any, Git writes the whole history once more.
    let landed = meta.landed.iter().filter(|landed| !is_nothing(landed));
    let mut first = None;
    for commit in landed.map(|l| &l.from).chain([&meta.base_commit]) {
        if first.is_none() && count_commits(&meta, &[&unsure, "--not", commit])? > Some(0) {
            first = Some(commit.clone());
        }
    }
    write_again(layout, &meta.place, &unsure, first.as_deref())?;
    disks.wait(late).map_err(not_on_the_disk)?;
    meta.landing_unsure = None;
    if let Some(landed) = &mut meta.landed {
        landed.on_disk = true;
    }
    if is_landed(&meta)? {
        let tip = meta.reviewed_commit.clone().unwrap_or_default();
        let there = result(&meta, &tip)?;
        let mut text = already_landed(&there);
        if meta.landing_started.as_ref() == Some(&tip) {
            // Only the two reviewed commits can answer this. A fresh comparison
            // would describe other yards after the landing.
            let landing = Landing {
                layout: layout.clone(),
                meta: meta.clone(),
                tip: tip.clone(),
            };
            text += "The comparison from before this landing is unavailable.\n";
            match landing.changes() {
                Ok(files) => text += &startup_notice(&files),
                Err(_) => text += "Sandyard could not check the startup files of this landing.\n",
            }
        }
        write_note(layout, &meta, &tip, None)?;
        say(&(text + last_test));
        return Ok(Some(there));
    }
    yards::write_copy_metadata(&layout.copy_meta_file, &meta)?;
    say("The disk of your project has everything now that had landed from this yard.\n");
    if meta.reviewed_commit.is_some() {
        return Ok(None);
    }
    meta.base_commit = first.unwrap_or_else(|| unsure.clone());
    result(&meta, &unsure).map(Some)
}

/// Writes the commits up to `last` into the owner's project once more, with their files, as a new pack.
/// Git would leave out each object that is there, whatever the disk has of it. Only what `first` does not
/// have, if there is one: the other branches and the later commits of the owner can be very large.
fn write_again(
    layout: &YardLayout,
    place: &RecordedPlace,
    last: &str,
    first: Option<&str>,
) -> SandyardResult<()> {
    // The project can have lost a part of them. The storage of the review still has what was shown last.
    let review = || SafeGit::own(&layout.review_repo_dir);
    let shown = review()
        .args(["rev-parse", "-q", "--verify", "refs/heads/review"])
        .run();
    let source = match shown.is_ok_and(|shown| line(&shown.stdout) == last) {
        true => review(),
        false => SafeGit::owner(place),
    };
    // The disk of the project is only one of the reasons, and each has an advice of its own.
    let or = |hint: String| {
        move |e: Refusal| match e.hint.as_deref() {
            Some(REPAIR) => e.with_hint(hint),
            _ => e,
        }
    };
    let here_too = |e| {
        folders::error(e).with_hint(format!(
            "Check the disk of Sandyard's folder {}, for example for free space. Then run `{}` again.",
            quoted(layout.yard_dir.as_os_str().as_bytes()),
            here("sandyard land")
        ))
    };
    let commits = format!(
        "{last}\n{}",
        first.map_or(String::new(), |c| format!("^{c}\n"))
    );
    let write = || {
        // With this name the next start removes what a sudden end leaves.
        let mut name = layout.copy_dir.file_name().unwrap_or_default().to_owned();
        name.push(".new-bundle");
        let file = layout.copy_dir.with_file_name(name);
        match fs::remove_file(&file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(here_too(e)),
            _ => (),
        }
        let open = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file);
        let mut pack = open.map_err(here_too)?;
        fs::remove_file(&file).map_err(here_too)?;
        source
            .args(["pack-objects", "-q", "--revs", "--stdout"])
            .input(Input::Bytes(commits.into()))
            .time_limit(LONG)
            .stream(|out| io::copy(out, &mut pack).map_err(here_too))
            .map_err(or(format!(
                "Git cannot read these commits in your project. `git fsck` looks for damage there. The \
                 yard has them too, so keep it. When your project is whole again, run `{}` once more.",
                here("sandyard land")
            )))?;
        pack.rewind().map_err(here_too)?;
        SafeGit::owner(place)
            .args(["index-pack", "--stdin"])
            // Git itself then tells an error of the disk about these files.
            .setting("core.fsync", "all")
            .input(Input::File(pack))
            .time_limit(LONG)
            .read()
            .map(drop)
            .map_err(or(FSCK.into()))
    };
    write().map_err(|mut e| {
        e.message = format!(
            "Sandyard could not write the commits into your project once more: {}",
            e.message
        );
        e
    })
}

/// For every command that compares the copy with the owner's branch, before it does so: if an
/// earlier `land` ended after the merge and before its note, this writes the note and says so.
/// A command that holds the yard's lock already uses [`finish_locked`] and [`already_landed`].
pub fn finish_interrupted(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
) -> SandyardResult<()> {
    let (layout, lock) = lock(paths, project, Some(yard))?;
    if let Some(there) = finish_locked(&layout, &lock)? {
        say(&already_landed(&there));
    }
    Ok(())
}

fn lock(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: Option<&YardId>,
) -> SandyardResult<(YardLayout, YardLock)> {
    yards::lock_existing_yard(paths, project, None, yard)
}

/// The same for a command that holds the lock of this yard. Returns what had landed: the commits
/// that were shown and not noted as landed, if the owner's branch has them already. This looks at
/// the branch and not at `HEAD`, because the owner can be on another one by now.
///
/// This writes the note and says nothing. The caller shows [`already_landed`] where its own
/// messages go.
pub fn finish_locked(layout: &YardLayout, _: &YardLock) -> SandyardResult<Option<LandResult>> {
    let mut meta = read_note(&layout.copy_meta_file)?;
    if !is_landed(&meta)? {
        return Ok(None);
    }
    let tip = meta.reviewed_commit.clone().unwrap_or_default();
    let there = result(&meta, &tip)?;
    let disks = Disks::of([&meta.place])?;
    meta.landing_unsure = Some(tip.clone());
    yards::write_copy_metadata(&layout.copy_meta_file, &meta).map_err(not_noted)?;
    let late = &mut || slow(LAND_GOES_ON);
    disks.wait(late).map_err(not_on_the_disk)?;
    write_note(layout, &meta, &tip, None)?;
    Ok(Some(there))
}

/// Whether the owner's branch already has the commits that were shown, although the note of the copy
/// does not say so yet. This only looks. Whoever deletes something calls [`before_copies_go`].
pub(crate) fn is_landed(meta: &CopyMetadata) -> SandyardResult<bool> {
    check_note(meta)?;
    let tip = meta.reviewed_commit.as_deref().unwrap_or_default();
    if tip == meta.base_commit
        || !crate::report::previous_review(meta, tip)
        || (meta.review.is_some() && !review_matches(meta, tip))
    {
        return Ok(false);
    }
    let landed = branch_has(meta, tip)?;
    match landed && maybe_only_in_memory(meta) {
        true => Err(unsure(meta)),
        false => Ok(landed),
    }
}

fn branch_has(meta: &CopyMetadata, commit: &str) -> SandyardResult<bool> {
    // Nothing in the answer: the branch has all of them. An error: it does not know the commit.
    let branch = format!("refs/heads/{}", meta.branch);
    let missing = SafeGit::owner(&meta.place)
        .args(["rev-list", "--max-count=1", commit, "--not", &branch, "--"])
        .run()?;
    Ok(missing.status_code == 0 && missing.stdout.is_empty())
}

/// Refuses when nobody knows whether the disk has what has landed from these copies. Only `land` ends that.
pub(crate) fn check_sure<'a>(
    notes: impl IntoIterator<Item = &'a CopyMetadata>,
) -> SandyardResult<()> {
    for note in notes {
        check_note(note)?;
        if maybe_only_in_memory(note) {
            return Err(unsure(note));
        }
    }
    Ok(())
}

/// Whether the note has the mark, and the owner has these commits on any branch or tag. Without that they
/// count as not landed or as taken back, which stops a deletion too.
fn maybe_only_in_memory(meta: &CopyMetadata) -> bool {
    let Some(commit) = &meta.landing_unsure else {
        return false;
    };
    match count_commits(meta, &[commit, "--not", "--branches", "--tags"]) {
        Ok(Some(others)) => others == 0,
        // Git does not have it, or cannot read it, for example after a loss of power.
        _ => landed_gone(meta).is_some_and(|gone| gone.state == GoneState::Unknown),
    }
}

/// The way back to the branch of the copy, and then `command` again. For a branch that is gone it
/// prints no command: whether it was renamed, deleted or made again, and which branch is the right
/// one now, only the person knows. So it names the saved base of the yard. Only a branch of exactly
/// that name counts, no tag or remote branch, and the printed `git switch` does not guess one from a
/// remote either. A name that begins with a dash gets no command: Git takes `-` for the branch before.
pub(crate) fn back_to_the_branch(meta: &CopyMetadata, command: &str) -> String {
    let (place, branch) = (&meta.place, &meta.branch);
    let (mine, again) = (quoted(branch.as_bytes()), here(command));
    let full = format!("refs/heads/{branch}");
    // Asked by the whole name of the ref: a tag `refs/heads/NAME` makes the short name ambiguous, and
    // the pattern also finds `NAME/x`, which sorts after it. A branch that is only another name for a
    // second one is there too. When Git gives an error, nobody knows, and the words say nothing of it.
    let git = || SafeGit::owner(place);
    let format = "--format=%(objectname):%(refname)";
    let there = git()
        .args(["for-each-ref", "--count=1", format, &full])
        .run();
    let there = there.and_then(|there| {
        let line = there.stdout.trim_ascii_end();
        let found = line.splitn(2, |b| *b == b':').nth(1) == Some(full.as_bytes());
        match there.status_code {
            0 if found => Ok(true),
            0 => git()
                .args(["symbolic-ref", "-q", &full])
                .run()
                .map(|link| link.status_code == 0),
            _ => Err(Refusal::new(
                RefusalKind::GitFailed,
                "Git could not list the branch.",
            )),
        }
    });
    if there.as_ref().is_ok_and(|there| !there) {
        return format!(
            "There is no branch {mine} any more. The saved base of the yard on it is the commit {}. \
             Bring the branch back under that name; if you have renamed it, rename it back. Then \
             run `{again}` again.",
            meta.base_commit
        );
    }
    let first = match is_in_another_worktree(place, branch) {
        true => format!("{IN_ANOTHER_WORKTREE} "),
        false => String::new(),
    };
    // A Git that could not answer gets no command either.
    if branch.starts_with('-') || there.is_err() {
        return format!("{first}Go back to the branch {mine}, and run `{again}` again.");
    }
    let switch = git_here(&format!("switch --no-guess {}", shell_word(branch)));
    format!("{first}Go back with `{switch}`, and run `{again}` again.")
}

/// How a linked worktree that is gone from its place comes back there, where its yard knows it.
pub(crate) fn way_back(place: &RecordedPlace) -> String {
    let word = |path: &Path| shell_name(path.as_os_str().as_bytes());
    let old = word(&place.worktree);
    let main = word(place.common_dir.parent().unwrap_or(&place.common_dir));
    // The parent folder can be gone too, and `move` and `mv` do not make it.
    let above = place.worktree.parent().filter(|above| !above.exists());
    let above = above.map_or(String::new(), |above| {
        format!("mkdir -p {} && ", word(above))
    });
    let gone = format!(
        " The folder {} is gone.",
        quoted(place.worktree.as_os_str().as_bytes())
    );
    // Git writes down where a worktree is, and `git worktree move` and `repair` change that.
    let Ok(known) = fs::read(place.git_dir.join("gitdir")) else {
        return format!("{gone} Make it again first: `git -C {main} worktree add --detach {old}`.");
    };
    let now = place
        .git_dir
        .join(OsStr::from_bytes(known.trim_ascii_end()));
    match now.parent().and_then(|now| now.canonicalize().ok()) {
        Some(now) => format!(
            "{gone} Git has this worktree at another place now. Move it back first: `{above}git -C {main} \
             worktree move {} {old}`.",
            word(&now)
        ),
        // Git still has what belongs to this worktree alone: its HEAD, what is staged, its own refs. `repair`
        // keeps all of it. `add -f` would throw it away, and with it commits that are on no branch.
        None => {
            // From the project, `repair` writes only to the place that Git has written down. After a move
            // that is another one, so the folder itself first says where it belongs.
            let (first, from) = match now == place.worktree.join(".git") {
                true => (String::new(), &main),
                false => (
                    format!(
                        "printf 'gitdir: %s\\n' {} > {old}/.git && ",
                        word(&place.git_dir)
                    ),
                    &old,
                ),
            };
            format!(
                "{gone} If it is on a disk that is not mounted, mount that disk and do nothing else. If you \
                 have moved it, move it back first: `{above}mv -T FOLDER {old}`. If you have deleted it, \
                 bring it back first: `mkdir -p {old} && {first}git -C {from} worktree repair`. Git still has \
                 its commits and what was staged, and `git restore .` in that folder writes the files again."
            )
        }
    }
}

fn unsure(meta: &CopyMetadata) -> Refusal {
    let message = format!(
        "Commits from this yard are in your project, for the branch {}, but maybe not on its disk. An \
         earlier command ended while it waited for the disk, or the disk reported an error.",
        quoted(meta.branch.as_bytes())
    );
    let is_gone = |folder: &Path| folder.symlink_metadata().is_err();
    let first = match &meta.place {
        place if is_gone(&place.common_dir) => format!(
            " The project {} is gone. If you have moved it, move it back first.",
            quoted(place.common_dir.as_os_str().as_bytes())
        ),
        place if is_gone(&place.worktree) => way_back(place),
        _ => String::new(),
    };
    Refusal::with_code(RefusalKind::GitFailed, "interrupted-landing", message).with_hint(format!(
        "Run `{}` in the folder {}. It writes them again and waits for the disk.{first}",
        in_that_folder("sandyard land"),
        quoted(meta.place.worktree.as_os_str().as_bytes())
    ))
}

/// Every filesystem that holds a part of the owner's Git: the objects, the branches, and `HEAD` and the
/// list of files of a linked worktree. Mostly it is one. The files in the owner's folder do not count,
/// because Git can write them again.
///
/// Git's own setting for this, `core.fsync`, leaves out the names in the folders, and everything that an
/// earlier command has left there.
struct Disks {
    /// Each with the project that it was opened for.
    all: Vec<(DiskWaiter, PathBuf)>,
}

impl Disks {
    /// Open from the beginning, because `syncfs` reports only the write errors since then. A project
    /// that is gone has none.
    fn of<'a>(places: impl IntoIterator<Item = &'a RecordedPlace>) -> SandyardResult<Self> {
        let mut disks = BTreeMap::new();
        for place in places {
            // The owner can have made links of the last two.
            let inside = ["", "objects", "objects/pack", "refs/heads"];
            let folders = inside.map(|name| place.common_dir.join(name));
            for folder in folders.iter().chain([&place.git_dir]) {
                let opened = File::open(folder).and_then(|dir| Ok((dir.metadata()?.dev(), dir)));
                match opened {
                    Ok((disk, dir)) => {
                        disks.entry(disk).or_insert((dir, place.common_dir.clone()));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(maybe_not_there(folder, &e)),
                }
            }
        }
        let waiters = disks.into_values().map(|(dir, project)| {
            let waiter = DiskWaiter::of(&dir).map_err(|e| maybe_not_there(&project, &e))?;
            Ok((waiter, project))
        });
        Ok(Self {
            all: waiters.collect::<SandyardResult<_>>()?,
        })
    }

    fn wait(&self, late: &mut dyn FnMut()) -> SandyardResult<()> {
        self.all.iter().try_for_each(|(disk, project)| {
            disk.wait(late).map_err(|e| maybe_not_there(project, &e))
        })
    }
}

/// `then` says what the owner can do meanwhile. Only on standard error, because a program can read the rest.
pub(crate) fn slow(then: &str) {
    // Nobody may hear it any more, and `eprintln!` would panic.
    let _ = writeln!(io::stderr(), "{}", slow_line(then));
}

fn slow_line(then: &str) -> String {
    format!(
        "Sandyard waits until the disk of your project has everything. This takes longer while other \
         programs write a lot. {then}"
    )
}

/// What the owner can do while an offline service waits for the disk.
const LAND_GOES_ON: &str = "After Ctrl-C, `sandyard land` goes on with it.";
pub(crate) const NOTHING_DELETED: &str = "Ctrl-C stops it, and nothing has been deleted.";
pub(crate) const COPY_STAYS: &str = "Ctrl-C stops it, and the agent's copy is as it was.";

/// Whether an offline service has said that it waits for the disk. Only these whole lines, because an error
/// of another program can lead to words of the agent.
pub(crate) fn is_slow(line: &[u8]) -> bool {
    let known = [LAND_GOES_ON, NOTHING_DELETED, COPY_STAYS];
    known.iter().any(|then| line == slow_line(then).as_bytes())
}

fn maybe_not_there(folder: &Path, e: &io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::GitFailed,
        format!(
            "Sandyard cannot make sure that the disk has everything of {}: {e}.",
            quoted(folder.as_os_str().as_bytes())
        ),
    )
    .with_hint(FSCK)
}

fn not_on_the_disk(mut refusal: Refusal) -> Refusal {
    refusal.message = format!(
        "The commits are on your branch, but maybe not on the disk. {} The yard has them too, and does \
         not count them as landed.",
        refusal.message
    );
    refusal.with_hint(format!(
        "{FSCK} Keep the yard until then. `{}` writes the commits again and finishes this.",
        here("sandyard land")
    ))
}

/// For whatever deletes copies: waits until the disk has what has landed from them. The copy can be the
/// only other place of it, and a loss of power could still take it from the project. After an error the
/// copies must stay, and the caller says so.
///
/// `land` has waited itself, so this is only about landings of an older Sandyard and those without a
/// note. A copy whose note cannot be read counts as one of them, for the project `otherwise`, and a
/// project that is gone does not count. Only here, and not where somebody looks, so a removal waits once.
pub(crate) fn before_copies_go(
    copies: &[YardLayout],
    otherwise: Option<&RecordedPlace>,
    late: &mut dyn FnMut(),
) -> SandyardResult<()> {
    let notes = copies.iter().map(|copy| &copy.copy_meta_file);
    let notes = notes.map(|file| (file, yards::read_copy_metadata(file).ok()));
    let (notes, unread): (Vec<_>, Vec<_>) = notes.partition(|(_, note)| note.is_some());
    let notes = notes
        .into_iter()
        .filter_map(|(file, note)| Some((file, note?)));
    let mut notes: Vec<_> = notes.collect();
    check_sure(notes.iter().map(|(_, note)| note))?;
    notes.retain(|(_, note)| {
        let noted = note.landed.as_ref().filter(|landed| !is_nothing(landed));
        noted.is_some_and(|landed| !landed.on_disk) || is_landed(note).unwrap_or(true)
    });
    let otherwise = otherwise.filter(|_| !unread.is_empty());
    let only_copy = |mut e: Refusal| {
        e.message += " The yard may have the only other copy of what has landed there.";
        e
    };
    let disks = Disks::of(notes.iter().map(|(_, note)| &note.place).chain(otherwise));
    let disks = disks.map_err(only_copy)?;
    disks.wait(late).map_err(only_copy).map_err(|mut e| {
        // The next command would hear nothing of this error. Not before the wait, because `delete` must
        // also work when the disk of the yards is full.
        for (file, note) in &mut notes {
            let landed = note.landed.as_ref().map(|landed| &landed.to);
            note.landing_unsure = landed.or(note.reviewed_commit.as_ref()).cloned();
            if note.landing_unsure.is_some()
                && let Err(also) = yards::write_copy_metadata(file, note)
            {
                e.message += &format!(
                    " Sandyard could not write this down, so the next command does not know it: {}",
                    also.message
                );
            }
        }
        e
    })
}

/// Landed commits that no branch and no tag of the owner has any more.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Gone {
    pub(crate) last: String,
    /// Nothing if Git cannot count them.
    pub(crate) commits: Option<u64>,
    pub(crate) state: GoneState,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(crate) enum GoneState {
    /// The owner's Git still has the commits themselves.
    InGit,
    /// It has deleted them too.
    Deleted,
    /// Git gives no answer, so they may also still be on a branch.
    Unknown,
}

/// A commit number that may go to Git: forty hexadecimal digits, and nothing else.
fn is_commit_number(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Refuses a note in which something stands that is no commit number. It was damaged, and nobody knows
/// what it stood for. So nothing goes on with it, and no good note takes its place.
pub(crate) fn check_note(meta: &CopyMetadata) -> SandyardResult<()> {
    let landed = meta.landed.iter().flat_map(|l| [&l.from, &l.to]);
    let mut all = [&meta.base_commit]
        .into_iter()
        .chain(&meta.reviewed_commit)
        .chain(&meta.reviewed_base)
        .chain(&meta.landing_started)
        .chain(&meta.landing_unsure)
        .chain(landed)
        .chain(&meta.given)
        .chain(&meta.taken_over)
        .chain(&meta.told)
        .chain(&meta.offers);
    match all.all(|commit| is_commit_number(commit)) {
        true => Ok(()),
        false => Err(crate::folders::refuse(
            "The recorded commit of the copy is no commit number.",
        )),
    }
}

/// The way out for a note of Sandyard that cannot be read or is broken.
pub(crate) fn put_back(note: &Path) -> String {
    format!("Put Sandyard's own note {note:?} back as it was, for example from a backup.")
}

/// The same for the note of a copy. Without it no command can work on the yard any more.
fn put_copy_note_back(note: &Path) -> impl Fn(Refusal) -> Refusal {
    move |e| {
        e.with_hint(format!(
            "{} If you have no backup, deletion with `--force` loses all the work in the yard. {CHOOSE_AGAIN}",
            put_back(note)
        ))
    }
}

/// The note of a copy, after [`check_note`].
pub(crate) fn read_note(path: &Path) -> SandyardResult<CopyMetadata> {
    let meta = yards::read_copy_metadata(path).map_err(put_copy_note_back(path))?;
    check_note(&meta).map_err(put_copy_note_back(path))?;
    Ok(meta)
}

/// Whether nothing is between the two ends of a landing. They must be commit numbers: with anything
/// else the note is broken, and nobody knows what it stood for.
pub(crate) fn is_nothing(landed: &Landed) -> bool {
    landed.from == landed.to && is_commit_number(&landed.from)
}

/// How many commits these arguments of `rev-list` give. Nothing if Git answered and cannot count
/// them, for example because it does not have one of the commits.
fn count_commits(meta: &CopyMetadata, args: &[&str]) -> SandyardResult<Option<u64>> {
    let git = SafeGit::owner(&meta.place).args(["rev-list", "--count"]);
    let answer = git.args(args).args(["--"]).run()?;
    let number = std::str::from_utf8(&answer.stdout).unwrap_or_default();
    let number = number.trim().parse().ok();
    Ok(number.filter(|_| answer.status_code == 0))
}

#[cfg(test)]
thread_local! {
    pub(crate) static DELIVERY_QUERIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Deliveries that no branch or tag of the owner is known to hold. A true value means
/// that Git still has the commit, so the owner can make a branch at it.
pub(crate) fn unkept<'a>(
    meta: &CopyMetadata,
    commits: impl Iterator<Item = &'a str>,
) -> BTreeMap<&'a str, bool> {
    let mut missing: BTreeMap<_, _> = commits.map(|id| (id, false)).collect();
    if missing.is_empty() || !missing.keys().all(|id| is_commit_number(id)) {
        return missing;
    }
    // One walk lists the union of all the histories outside the owner's branches and
    // tags. Never use --ignore-missing here: an absent object would seem safe.
    #[cfg(test)]
    DELIVERY_QUERIES.set(DELIVERY_QUERIES.get() + 1);
    let answer = SafeGit::owner(&meta.place)
        .args(["rev-list"])
        .args(missing.keys())
        .args(["--not", "--branches", "--tags", "--"])
        .read();
    if missing
        .keys()
        .all(|id| !id.bytes().any(|c| c.is_ascii_uppercase()))
        && let Ok(bytes) = &answer
        && let Ok(lines) = std::str::from_utf8(bytes)
        && lines.lines().all(is_commit_number)
    {
        for line in lines.lines() {
            if let Some(present) = missing.get_mut(line) {
                *present = true;
            }
        }
        missing.retain(|_, present| *present);
    } else {
        // For example, a single object may have expired. Keep the other answers
        // independent and never suggest a branch for an unreadable object.
        missing.retain(|id, present| {
            #[cfg(test)]
            DELIVERY_QUERIES.set(DELIVERY_QUERIES.get() + 1);
            let refs = [*id, "--not", "--branches", "--tags"];
            match count_commits(meta, &refs) {
                Ok(Some(0)) => false,
                Ok(Some(_)) => {
                    *present = true;
                    true
                }
                _ => true,
            }
        });
    }
    missing
}

/// Whether landed commits are in danger. Neither remote branches nor stashes count, because a
/// `fetch` or a `drop` removes them. This never fails: what is not clear is
/// [`GoneState::Unknown`].
pub(crate) fn landed_gone(meta: &CopyMetadata) -> Option<Gone> {
    let landed = meta.landed.as_ref().filter(|landed| !is_nothing(landed))?;
    let Landed { from, to, .. } = landed;
    let gone = |commits, state| {
        let last = to.clone();
        Some(Gone {
            last,
            commits,
            state,
        })
    };
    if !is_commit_number(from) || !is_commit_number(to) {
        return gone(None, GoneState::Unknown);
    }
    let refs = ["--branches", "--tags"];
    match count_commits(meta, &[&[&**to, "--not"][..], &refs].concat()) {
        Ok(Some(0)) => None,
        Ok(Some(_)) => {
            let landed = count_commits(meta, &[&[&**to, "--not", from][..], &refs].concat());
            gone(landed.unwrap_or_default(), GoneState::InGit)
        }
        Ok(None) => {
            let name = format!("{to}^{{commit}}");
            let there = SafeGit::owner(&meta.place).args(["rev-parse", "-q", "--verify", &name]);
            match there.run() {
                Ok(answer) if answer.status_code == 1 => gone(None, GoneState::Deleted),
                _ => gone(None, GoneState::Unknown),
            }
        }
        Err(_) => gone(None, GoneState::Unknown),
    }
}

/// When the owner's branch went back to `now` and lost exactly commits that had landed from this
/// copy: how many, and what of the landing is left. Whatever is not certain is nothing.
pub(crate) fn only_landed_is_gone(
    meta: &CopyMetadata,
    now: &str,
) -> SandyardResult<Option<(u64, Option<Landed>)>> {
    let Some(Landed {
        from,
        to,
        first,
        on_disk,
    }) = &meta.landed
    else {
        return Ok(None);
    };
    if !is_commit_number(from) || !is_commit_number(to) {
        return Ok(None);
    }
    if *to != meta.base_commit || count_commits(meta, &[now, "--not", to])? != Some(0) {
        return Ok(None);
    }
    let gone = count_commits(meta, &[to, "--not", now])?;
    // The same without everything that the owner had, before the landing or merged by the agent.
    // Such a commit can only be missing in Git when no landed one needs it.
    let mut landed = vec![&**to, "--not", now, from, "--ignore-missing"];
    landed.extend(
        meta.given
            .iter()
            .chain(&meta.offers)
            .map(|commit| &**commit),
    );
    let landed = count_commits(meta, &landed)?;
    let Some(commits) = gone.filter(|gone| *gone > 0 && landed == Some(*gone)) else {
        return Ok(None);
    };
    // A later landing of this yard keeps the mark that it is not the first one, also when none of it
    // is left: an earlier one may be among what the owner's branch loses later.
    let left = (now != from || !*first).then(|| Landed {
        from: from.clone(),
        to: now.into(),
        first: *first,
        on_disk: *on_disk,
    });
    Ok(Some((commits, left)))
}

/// What the owner's branch has lost of a landing, when it lost something else too.
#[derive(Debug, PartialEq)]
pub(crate) struct TakenAway {
    pub(crate) from: String,
    pub(crate) to: String,
    /// The agent's commits and merges, each one after its parents.
    pub(crate) commits: Vec<String>,
    /// How many others the branch has lost.
    pub(crate) others: u64,
    /// What the branch still has of the landing. Without anything, both ends are `now`.
    pub(crate) left: Landed,
}

/// Which commits of the last landing the owner's branch does not have any more at `now`. The owner's
/// Git says it, and everything that the owner's branch has ever given to the copy is left out. When
/// it is not certain whose a commit is, this is nothing.
pub(crate) fn taken_away(meta: &CopyMetadata, now: &str) -> SandyardResult<Option<TakenAway>> {
    let Some(Landed {
        from,
        to,
        first,
        on_disk,
    }) = &meta.landed
    else {
        return Ok(None);
    };
    if !is_commit_number(from) || !is_commit_number(to) {
        return Ok(None);
    }
    // A full list can have forgotten a commit of the owner.
    if !meta.offers.is_empty() || meta.given.len() >= MAX_GIVEN {
        return Ok(None);
    }
    let landed = |without: &[&str]| {
        let git = SafeGit::owner(&meta.place).args(["rev-list", "--topo-order", "--reverse"]);
        let git = git.args(["--ignore-missing", to, "--not", from]);
        let git = git.args(
            meta.given
                .iter()
                .map(|commit| &**commit)
                .chain(without.iter().copied()),
        );
        let answer = git.args(["--"]).run()?;
        let list = String::from_utf8_lossy(&answer.stdout);
        let list: Vec<String> = list.lines().map(Into::into).collect();
        SandyardResult::Ok(list).map(|list| (answer.status_code == 0).then_some(list))
    };
    let (Some(all), Some(mut gone)) = (landed(&[])?, landed(&[now])?) else {
        return Ok(None);
    };
    let last = all.iter().rev().find(|commit| !gone.contains(commit));
    // Sandyard has made these. They hold what the owner had in the protected files.
    gone.retain(|commit| !meta.taken_over.contains(commit));
    let lost = [to, &*meta.base_commit, "--ignore-missing", "--not", now];
    let Some(lost) = count_commits(meta, &lost)? else {
        return Ok(None);
    };
    if gone.is_empty() {
        return Ok(None);
    }
    // Commits of an earlier landing can be among the others, and the note does not know them any more.
    if !first && count_commits(meta, &[to, "--not", now])? != Some(gone.len() as u64) {
        return Ok(None);
    }
    Ok(Some(TakenAway {
        from: from.clone(),
        to: to.clone(),
        others: lost.saturating_sub(gone.len() as u64),
        left: Landed {
            from: last.map_or(now, |_| from).into(),
            to: last.map_or(now, |last| last).into(),
            first: *first,
            on_disk: *on_disk,
        },
        commits: gone,
    }))
}

/// The landed commit is the new base of the copy, so the next `diff` shows only what is new. `known` is there
/// only for a landing that this `land` has done. Commits that somebody has merged by hand make no record.
fn write_note(
    layout: &YardLayout,
    meta: &CopyMetadata,
    tip: &str,
    known: Option<LastLanding>,
) -> SandyardResult<()> {
    let mut meta = meta.clone();
    meta.last_landing = known.or(meta.last_landing.take());
    end_started(&mut meta);
    let (from, first) = match meta.landed.take() {
        Some(last) if last.to == meta.base_commit => (last.from, last.first),
        last => (meta.base_commit.clone(), last.is_none()),
    };
    meta.landed = Some(Landed {
        from,
        to: tip.into(),
        first,
        on_disk: true,
    });
    meta.base_commit = tip.into();
    // `diff` has named the commits that the owner's Git does not have any more. Once is enough.
    meta.given.retain(|commit| {
        let kind = SafeGit::owner(&meta.place).args(["rev-parse", "-q", "--verify"]);
        let kind = kind.args([format!("{commit}^{{commit}}")]).run();
        // A Git that could not answer has not said that the commit is gone.
        kind.map_or(true, |kind| kind.status_code == 0)
    });
    meta.told = meta.given.clone();
    meta.invalidate_review();
    meta.landing_unsure = None;
    yards::write_copy_metadata(&layout.copy_meta_file, &meta).map_err(not_noted)
}

/// Takes the mark away that an earlier command left. Nobody has seen what became of that landing, so neither
/// its facts nor older ones are those of the last one.
fn end_started(meta: &mut CopyMetadata) {
    if meta.landing_started.take().is_some() {
        meta.last_landing = Some(LastLanding::NotKnown(()));
    }
}

fn not_noted(mut e: Refusal) -> Refusal {
    e.message = format!(
        "The commits are on your branch, but Sandyard could not write that down: {}",
        e.message
    );
    e.with_hint("Make room on the disk if it is full. The next `sandyard land` finishes this.")
}

fn result(meta: &CopyMetadata, tip: &str) -> SandyardResult<LandResult> {
    let count = SafeGit::owner(&meta.place)
        .args(["rev-list", "--count", tip, "--not", &meta.base_commit, "--"])
        .read()?;
    Ok(LandResult {
        branch: meta.branch.clone(),
        previous_commit: meta.base_commit.clone(),
        landed_commit: tip.into(),
        commit_count: line(&count).parse().map_err(broken)?,
        filtered_files: vec![],
        places_left_behind: meta.places_left_behind,
    })
}

// ------------------------------------------------------------------ what the owner reads

/// What the owner reads after [`finish_locked`] has found a landing.
pub fn already_landed(there: &LandResult) -> String {
    // Only the branch says so. The owner can have brought them there with Git, and `land` never ran. Then the
    // branch can also have more than the review.
    let commits = match there.commit_count {
        0 | 1 => "commit".into(),
        n => format!("{n} commits"),
    };
    format!(
        "Your branch {} already contains the reviewed {commits}.\n  after {}\n  up to {}\nIf the \
         agent has worked since then, run `{}` again.\n{}",
        quoted(there.branch.as_bytes()),
        there.previous_commit,
        there.landed_commit,
        here("sandyard diff"),
        left_behind(there)
    )
}

fn describe(r: &LandResult) -> String {
    let mut text = format!(
        "{} on your branch {}.\n  before {}\n  now    {}\nOnly what `sandyard diff` had shown \
         has landed. If the agent has worked since then, run `{}` again.\n",
        count(r.commit_count, "commit", "commits"),
        quoted(r.branch.as_bytes()),
        r.previous_commit,
        r.landed_commit,
        here("sandyard diff")
    );
    if !r.filtered_files.is_empty() {
        let names = r.filtered_files.iter().map(|p| p.as_os_str().as_bytes());
        text += &format!(
            "Sandyard runs no filter, such as Git LFS. These files are as the commit stores them:{}\n",
            list(names.map(quoted))
        );
    }
    text += &left_behind(r);
    text
}

fn left_behind(r: &LandResult) -> String {
    if r.places_left_behind == 0 {
        return String::new();
    }
    format!(
        "The last review left out commits in {}, such as a branch, a tag or a stash. \
         Check with `{diff}` again. If they are still separate, ask the agent to merge them \
         into its branch {}, then run `{diff}` and `{}`.\n",
        count(r.places_left_behind, "other place", "other places"),
        quoted(r.branch.as_bytes()),
        here("sandyard land"),
        diff = here("sandyard diff")
    )
}

fn count(n: usize, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// A closed output must not turn a landing into an error.
fn say(text: &str) {
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

/// Git refuses `git switch` then.
pub(crate) const IN_ANOTHER_WORKTREE: &str = "Another worktree of your project is on that branch now. \
    Change that one to another branch first.";

/// Whether another folder of the same project is on this branch.
pub(crate) fn is_in_another_worktree(place: &RecordedPlace, branch: &str) -> bool {
    let linked = fs::read_dir(place.common_dir.join("worktrees"));
    let linked = linked
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path());
    let others = linked.chain([place.common_dir.clone()]);
    let head = format!("ref: refs/heads/{branch}");
    let is_there = |dir: PathBuf| {
        let found = fs::read(dir.join("HEAD"));
        found.is_ok_and(|found| found.trim_ascii_end() == head.as_bytes())
    };
    others.filter(|dir| *dir != place.git_dir).any(is_there)
}

fn quoted(name: &[u8]) -> String {
    crate::report::quoted_name(name, 300)
}

/// The owner can copy this whole word for FILE or NAME. Keep the usual double quotes where
/// the shell will read the bytes unchanged, and never shorten a name used in a command.
fn command_name(name: &[u8]) -> String {
    let shown = escape_untrusted(name, usize::MAX);
    if shown.as_bytes() != name || shown.contains(['$', '`', '!']) {
        shell_name(name)
    } else {
        format!("\"{shown}\"")
    }
}

fn list(lines: impl ExactSizeIterator<Item = String>) -> String {
    let more = lines.len().saturating_sub(MAX_NAMES);
    let mut text: String = lines.take(MAX_NAMES).map(|l| format!("\n  {l}")).collect();
    if more > 0 {
        text += &format!("\n  and {more} more");
    }
    text
}

fn refuse(kind: RefusalKind, message: String, hint: &str) -> Refusal {
    Refusal::new(kind, message).with_hint(hint)
}

fn nothing_changed(mut refusal: Refusal) -> Refusal {
    refusal.message += "\nNothing was changed in your project.";
    refusal
}

fn broken(e: impl std::fmt::Display) -> Refusal {
    let message = format!("Cannot read Git's answer: {e}.");
    Refusal::new(RefusalKind::GitFailed, message)
}

fn line(output: &[u8]) -> String {
    String::from_utf8_lossy(output.trim_ascii()).into_owned()
}

// ------------------------------------------------------------------ the landing

/// One file that differs between the base and the new commit. The modes are text, as in `100644`.
struct Changed {
    name: Vec<u8>,
    old_mode: String,
    /// The number of the content in the base.
    old: String,
    new_mode: String,
    /// What can run or be read on startup according to the reviewed commit.
    startup: Option<&'static str>,
}

/// A file to compare with the folder, from the base commit or the index.
struct Stored<'a> {
    name: &'a [u8],
    mode: &'a str,
    number: &'a str,
}

/// Whether a mode stands for a file or for nothing.
fn is_there(mode: &str) -> bool {
    mode != "000000"
}

/// What is in the way, and what it is. A reason that ends with a full stop says what to do.
type Found = BTreeMap<Vec<u8>, String>;

struct Uncommitted {
    found: Found,
    staged: Found,
    /// Files whose folder bytes the stash can lose, though only a filter may explain them.
    save: Vec<Vec<u8>>,
    /// The commands without which the stash would stop at a staged file.
    first: Vec<String>,
    /// Whether the folder has another version of a staged file.
    two_versions: bool,
}

enum Compare {
    Base,
    Index { file_mode: bool },
}

struct Landing {
    meta: CopyMetadata,
    layout: YardLayout,
    /// The last commit that `diff` has shown.
    tip: String,
}

/// Whether `diff` has shown exactly the commits from the base of this copy to `tip`, and no later handover
/// brought something else: the review of this copy, with the same two commits in the receiving repository.
pub(crate) fn is_shown(
    layout: &YardLayout,
    meta: &CopyMetadata,
    tip: &str,
) -> SandyardResult<bool> {
    let review = ["rev-parse", "refs/heads/base", "refs/heads/review"];
    let last = SafeGit::own(&layout.review_repo_dir).args(review).run()?;
    let expected = format!("{}\n{tip}\n", meta.base_commit);
    Ok(last.status_code == 0
        && last.stdout == expected.as_bytes()
        && review_matches(meta, tip)
        && review_is_of(meta, &layout.yard_id))
}

impl Landing {
    fn owner(&self) -> SafeGit<'_> {
        SafeGit::owner(&self.meta.place)
    }

    /// Sandyard's own repository, where the commits were checked and from which `diff` read them.
    fn receiving(&self) -> SafeGit<'_> {
        SafeGit::own(&self.layout.review_repo_dir)
    }

    /// Writes down that nobody knows whether the disk has these commits, and whether Git has begun to
    /// land them.
    fn note(&self, started: Option<String>) -> SandyardResult<()> {
        let mut meta = self.meta.clone();
        // What an earlier landing may have written stays known until this one begins.
        meta.landing_started = started.or(meta.landing_started);
        meta.landing_unsure = Some(self.tip.clone());
        yards::write_copy_metadata(&self.layout.copy_meta_file, &meta)
    }

    /// No landing is open, and the disk has what Git has fetched.
    fn note_nothing(&self) -> SandyardResult<()> {
        let mut meta = self.meta.clone();
        end_started(&mut meta);
        meta.landing_unsure = None;
        yards::write_copy_metadata(&self.layout.copy_meta_file, &meta)
    }

    /// Everything before the merge. A refusal of Sandyard changes nothing. Only the last step brings new
    /// objects into `.git`.
    fn compare(&self) -> SandyardResult<(Vec<Changed>, LandResult)> {
        self.no_other_git()?;
        self.same_branch()?;
        self.was_shown()?;
        let files = self.changes()?;
        self.nothing_in_the_way(&files)?;
        let new = files.iter().filter(|f| f.new_mode.starts_with("100"));
        let filters = self.filters(&self.tip, new.map(|f| &*f.name))?;
        // Before Git writes anything: a `land` that ends here could otherwise leave files that the disk has
        // not taken, and the next one would not know that. So the mark also stays when Git fails.
        self.note(None)?;
        self.owner_fetch()?;
        let mut result = result(&self.meta, &self.tip)?;
        let names = filters
            .into_keys()
            .map(|name| OsString::from_vec(name).into());
        result.filtered_files = names.collect();
        Ok((files, result))
    }

    fn same_branch(&self) -> SandyardResult<()> {
        let mine = quoted(self.meta.branch.as_bytes());
        let head = self.owner().args(["symbolic-ref", "-q", "HEAD"]).run()?;
        let head = head.stdout.trim_ascii();
        if head != format!("refs/heads/{}", self.meta.branch).as_bytes() {
            let now = match head.strip_prefix(b"refs/heads/").unwrap_or(head) {
                b"" => "on no branch".into(),
                other => format!("on the branch {}", quoted(other)),
            };
            return Err(refuse(
                RefusalKind::BranchMoved,
                format!("The commits belong to the branch {mine}, and you are {now}."),
                &back_to_the_branch(&self.meta, "sandyard land"),
            ));
        }
        let (now, base) = (self.head()?, &self.meta.base_commit);
        if now != *base {
            return Err(refuse(
                RefusalKind::BranchMoved,
                format!("Your branch {mine} has moved. The commits continue {base}, not {now}."),
                &format!(
                    "Start the yard again, so that its copy gets your branch as it is now. Then use \
                     `{}` and `{}`.",
                    here("sandyard diff"),
                    here("sandyard land")
                ),
            ));
        }
        Ok(())
    }

    /// Only what `diff` has shown.
    fn was_shown(&self) -> SandyardResult<()> {
        if is_shown(&self.layout, &self.meta, &self.tip)? {
            return Ok(());
        }
        // A `diff` without commits records no review, and `land` drops the one that it has landed.
        // What the last of them showed is still noted, and another `diff` may show nothing new.
        let shown = self.meta.finished_review.as_ref();
        if self.meta.reviewed_commit.is_none()
            && shown.is_some_and(|s| s.branch == self.meta.branch && s.end == self.meta.base_commit)
        {
            return Err(Refusal::new(
                RefusalKind::UnreviewedCommit,
                format!(
                    "The last `sandyard diff` or `sandyard land` here left nothing to land. If the \
                     agent has worked since the last review, run `{}` first.",
                    here("sandyard diff")
                ),
            ));
        }
        Err(Refusal::new(
            RefusalKind::UnreviewedCommit,
            format!(
                "Run `{}` first, because `land` only lands commits that it has shown. \
                 A review in another worktree of this yard can replace the review here.",
                here("sandyard diff")
            ),
        ))
    }

    fn head(&self) -> SandyardResult<String> {
        self.commit_at("HEAD")
    }

    /// The commit and the full name of its branch, which is `HEAD` when there is none. This is one
    /// question, so that nobody changes the branch between the two.
    fn head_and_name(&self) -> SandyardResult<(String, Vec<u8>)> {
        let ask = ["rev-parse", "HEAD^{commit}", "--symbolic-full-name", "HEAD"];
        let answer = self.owner().args(ask).read()?;
        let mut lines = answer.splitn(2, |b| *b == b'\n');
        let commit = line(lines.next().unwrap_or_default());
        let name = lines.next().unwrap_or_default().trim_ascii();
        Ok((commit, name.into()))
    }

    fn commit_at(&self, name: &str) -> SandyardResult<String> {
        let name = format!("{name}^{{commit}}");
        let ask = self.owner().args(["rev-parse", "--verify", &name]);
        Ok(line(&ask.read()?))
    }

    /// Finds an unfinished merge, rebase, `am`, cherry-pick or revert of the owner, and lock files. A
    /// merge fails at those, and at the last two only after it has written everything.
    fn no_other_git(&self) -> SandyardResult<()> {
        let place = &self.meta.place;
        let left = "MERGE_HEAD rebase-apply rebase-merge CHERRY_PICK_HEAD REVERT_HEAD sequencer \
                    index.lock ORIG_HEAD.lock HEAD.lock";
        let left = left.split(' ').map(|name| place.git_dir.join(name));
        let branch = format!("refs/heads/{}.lock", self.meta.branch);
        let mut left = left.chain([place.common_dir.join(branch)]);
        let Some(left) = left.find(|path| path.symlink_metadata().is_ok()) else {
            return Ok(());
        };
        let left = quoted(left.as_os_str().as_bytes());
        Err(refuse(
            RefusalKind::GitFailed,
            format!("Git is in the middle of something here, or was stopped. It has left {left}."),
            "Wait for a Git command that is still running. `git status` says how to finish or end a \
             merge, a rebase, a cherry-pick or a revert. Delete a file that ends with `.lock` only \
             if no Git is running.",
        ))
    }

    /// Brings the commits, and makes sure that the owner's project has every object of them. The
    /// receiving repository only borrows some, and a `git gc` can have removed those since `diff`.
    /// The fetch alone looks at none of them when a branch or tag has the last commit already.
    fn owner_fetch(&self) -> SandyardResult<()> {
        let (tip, base) = (&*self.tip, &*self.meta.base_commit);
        let fetch = SafeGit::owner_fetch(&self.meta.place)
            .args("fetch -q --no-tags --no-write-fetch-head --no-recurse-submodules --".split(' '))
            .args([self.layout.review_repo_dir.as_os_str(), tip.as_ref()])
            // Git's default, also when the project has another one: a pack has its name only after the disk
            // has taken it. [`write_again`] cannot replace a pack that is there already.
            .setting("core.fsync", "pack");
        let list = ["rev-list", "--objects", "--quiet", tip, "--not", base, "--"];
        for git in [fetch, self.owner().args(list)] {
            git.read().map_err(|e| match &e.hint {
                // An address in the settings has an advice of its own.
                Some(hint) if hint.contains("insteadof") => e,
                _ => e.with_hint(format!(
                    "An object of the commits can be missing, because Git has cleaned up since \
                     `sandyard diff`. Run `{}` again. `git fsck` looks for damage in your project.",
                    here("sandyard diff")
                )),
            })?;
        }
        Ok(())
    }

    fn changes(&self) -> SandyardResult<Vec<Changed>> {
        let output = self
            .receiving()
            .args(["diff-tree", "-r", "-z", "--raw", "--no-renames"])
            .args([&self.meta.base_commit, &self.tip])
            .read()?;
        let through_omp = crate::report::linked_omp_files(&self.layout.review_repo_dir, &self.tip)?;
        let words: Vec<_> = output.split(|b| *b == 0).collect();
        let mut found = vec![];
        for [head, name] in words.as_chunks::<2>().0 {
            // `:OLD_MODE NEW_MODE OLD NEW LETTER`
            let head = line(head);
            let [old_mode, new_mode, old, _, _] = head.split(' ').collect::<Vec<_>>()[..] else {
                return Err(broken("a changed file without its five parts"));
            };
            let startup = if is_there(new_mode) {
                crate::report::agent_start_risk(name, new_mode == "120000", &through_omp)
                    .map(|(_, detail)| detail)
            } else {
                None
            };
            found.push(Changed {
                name: name.to_vec(),
                old_mode: old_mode.trim_start_matches(':').into(),
                old: old.into(),
                new_mode: new_mode.into(),
                startup,
            });
        }
        Ok(found)
    }

    /// Git itself overlooks some edits, brings back a deleted file, and removes a link in the place
    /// of a folder, or a whole folder in the place of a file. So every place that the commits touch
    /// is compared here before Git may write.
    fn nothing_in_the_way(&self, files: &[Changed]) -> SandyardResult<()> {
        let Uncommitted {
            mut found,
            staged,
            save,
            first,
            two_versions,
        } = self.uncommitted(files)?;
        // Only moving these away keeps them: the stash has nothing to save, or destroys them. So no
        // other reason may take the place of this one.
        let hidden = found.iter().filter(|(_, reason)| *reason == OVERLOOKED);
        let hidden: BTreeSet<_> = hidden.map(|(name, _)| name.clone()).collect();
        self.places(files, &mut found);
        let old = || files.iter().filter(|f| is_there(&f.old_mode));
        let rest = old().filter(|f| !found.contains_key(&f.name) && !staged.contains_key(&f.name));
        let rest = rest
            .map(|f| Stored {
                name: &f.name,
                mode: &f.old_mode,
                number: &f.old,
            })
            .collect();
        let overlooked = self.differ(rest, Compare::Base)?;
        found.extend(overlooked.into_iter().map(|name| (name, OVERLOOKED.into())));
        let names = old().filter(|f| found.contains_key(&f.name) && !hidden.contains(&f.name));
        let filters = self.filters(&self.meta.base_commit, names.map(|f| &*f.name))?;
        let flagged = self.flagged_filters(&filters)?;
        for (name, filter) in filters {
            // A flag can hide a real edit even when a filter explains different bytes.
            if flagged.contains(&name) && found[&name] == OVERLOOKED {
                continue;
            }
            let filter = quoted(&filter);
            let reason = format!(
                "a file of the filter {filter}, which Sandyard does not run, so the folder does \
                 not have the bytes that Git has. Ask the agent to commit this file as it was, \
                 and look at it with `{}`.",
                here("sandyard diff")
            );
            found.insert(name, reason);
        }
        // After an interruption a filtered file that the present commits do not touch can still be
        // leftover from that landing, or the landing's commit can be gone. Then the folder must
        // hold Git's bytes before the next landing, and the owner's edit must be saved first.
        let mut leftover = vec![];
        if self.meta.landing_started.is_some() {
            let present: BTreeSet<_> = old().map(|f| f.name.clone()).collect();
            let names = found.keys().filter(|name| {
                !present.contains(*name) && !hidden.contains(*name) && !found[*name].ends_with('.')
            });
            for (name, filter) in self.filters(&self.meta.base_commit, names.map(|n| &**n))? {
                leftover.push((name.clone(), filter.clone()));
                let filter = quoted(&filter);
                let reason = format!(
                    "a file of the filter {filter}, which Sandyard does not run. An interrupted \
                     landing may have written it. Look at it with your filter on, save it first, \
                     put back the bytes that Git has with the filter switched off, and after the \
                     landing either put your edit back or let Git write the file again."
                );
                found.insert(name, reason);
            }
        }
        let others = staged.iter().filter(|(name, _)| !hidden.contains(*name));
        found.extend(others.map(|(name, reason)| (name.clone(), reason.clone())));
        if found.is_empty() {
            return Ok(());
        }
        for name in self.only_line_ends(old().filter(|f| !staged.contains_key(&f.name)), &found)? {
            found.insert(name, LINE_ENDS.into());
        }
        for name in self.in_place_of_tracked(&staged)? {
            let reason = found.entry(name).or_default();
            if !reason.ends_with("by hand.") {
                // A step that the line has already stays.
                let step = reason.ends_with('.').then(|| format!("{reason} "));
                *reason = step.unwrap_or_default() + BY_HAND;
            }
        }
        let mut found: Vec<_> = found.iter().collect();
        found.sort_by_key(|(_, reason)| !reason.ends_with('.'));
        let names = found
            .iter()
            .map(|(name, why)| format!("{}: {why}", command_name(name)));
        let names = list(names);
        let needs_quotes = found
            .iter()
            .take(MAX_NAMES)
            .any(|(name, _)| shell_name(name).as_bytes() != name.as_slice());
        let (code, what, last) = if self.meta.landing_started.is_some() {
            let what = "An earlier landing was interrupted, and your branch is still the old one. Git \
                        may have written a part of the commits. So these are from Git or from you:";
            ("interrupted-landing", what, LOOK_FIRST)
        } else {
            let what = "These are staged, or the commits would overwrite them:";
            ("uncommitted-work", what, BRING_BACK)
        };
        let any = |test: &dyn Fn(&str) -> bool| found.iter().any(|(_, reason)| test(reason));
        // The stash comes only when no line has a step of its own. It could destroy what must be moved
        // first, and the list can have left that out.
        let steps = any(&|r| r.ends_with('.'));
        let land = here("sandyard land");
        let put_back = self.leftover_steps(&leftover, &land);
        let (backup, compare) = self.save_steps(&save);
        let stops = !first.is_empty();
        let first = format!(
            " The stash would stop at a file. Do this first:\n{}",
            first.concat()
        );
        let files = old().filter(|f| found.iter().any(|(name, _)| **name == f.name));
        let parts = [
            (self.a_right_to_run_is_in_the_way(files)?, NO_RIGHTS),
            (true, TOP),
            (
                needs_quotes,
                " In Bash or Zsh, copy each name with its quotes when replacing FILE or NAME.",
            ),
            (any(&|r| r.ends_with("by hand.")), DO_FIRST),
            (any(&|r| r == LINE_ENDS), LINE_ENDS_WAY),
            (any(&|r| r == OVERLOOKED), RESTORE),
            // In every round, because a step by hand can come before the stash.
            (true, &backup),
            (!leftover.is_empty(), put_back.as_str()),
            (
                steps && leftover.is_empty(),
                &*format!(" Then run `{land}` again."),
            ),
            (!steps && stops, &first),
            (!steps, PUT_ASIDE),
            (!steps, &*format!("  `{land}`\n")),
            (!steps, last),
            (!steps, TAKE_OUT),
            (!steps && two_versions, ONLY_STAGED),
            // Every step above can still write an older version, so the copies stay until here.
            (!steps, &compare),
        ];
        let hint = joined(parts.iter().filter(|p| p.0).map(|p| p.1));
        Err(
            Refusal::with_code(RefusalKind::UncommittedWork, code, format!("{what}{names}"))
                .with_hint(hint),
        )
    }

    /// The files among these, found changed and with no flag of Git, whose bytes in the folder are
    /// those of their commit with CRLF in the place of some LF. Only for the words of a refusal.
    fn only_line_ends<'a>(
        &self,
        files: impl Iterator<Item = &'a Changed>,
        found: &Found,
    ) -> SandyardResult<Vec<Vec<u8>>> {
        let changed = |f: &&Changed| {
            f.old_mode.starts_with("100")
                && found
                    .get(&f.name)
                    .is_some_and(|r| r == OVERLOOKED || r == "changed here")
        };
        let files: Vec<_> = files.filter(changed).collect();
        if files.is_empty() {
            return Ok(vec![]);
        }
        let tags = self.tags(|name| files.iter().any(|f| f.name == name))?;
        let filtered = self.any_filter(files.iter().map(|f| &*f.name))?;
        let root = anchor(&self.meta.place.worktree)?;
        let mut line_ends = vec![];
        for file in files {
            if tags.get(&file.name) != Some(&b'H') || filtered.contains(&file.name) {
                continue;
            }
            let Ok(Input::File(here)) = open(&root, &file.name, &file.old_mode, true) else {
                continue;
            };
            let committed = self
                .receiving()
                .args(["cat-file", "blob", &file.old])
                .read()?;
            let longer = here
                .metadata()
                .is_ok_and(|m| m.len() > committed.len() as u64);
            if longer && only_crlf(&here, &committed) {
                line_ends.push(file.name.clone());
            }
        }
        Ok(line_ends)
    }

    /// The files among these that may have a filter: by the base commit, by the index or by the folder,
    /// each with `.git/info/attributes` and the owner's own file of attributes. Git says `unspecified`
    /// also for a filter of that name, so with such a driver every file counts as filtered.
    fn any_filter<'n>(
        &self,
        names: impl Iterator<Item = &'n [u8]>,
    ) -> SandyardResult<BTreeSet<Vec<u8>>> {
        let names: Vec<u8> = names.flat_map(|name| [name, b"\0"].concat()).collect();
        let source = format!("--attr-source={}", self.meta.base_commit);
        let asks = [
            self.receiving().args([&*source, "check-attr"]),
            self.owner().args(["check-attr", "--cached"]),
            self.owner().args(["check-attr"]),
        ];
        let named = ["clean", "smudge", "process"].into_iter().map(|key| {
            let key = format!("filter.unspecified.{key}");
            let git = self
                .owner()
                .args(["config", "--includes", "-z", "--get", &key]);
            git.run().map(|answer| answer.status_code != 1)
        });
        let driver = named.collect::<SandyardResult<Vec<_>>>()?.contains(&true);
        let mut found = BTreeSet::new();
        for git in asks {
            let output = git
                .args(["-z", "--stdin", "filter"])
                .input(Input::Bytes(names.clone()))
                .read()?;
            // Name, `filter`, value.
            let words: Vec<_> = output.split(|b| *b == 0).collect();
            let words = words.as_chunks::<3>().0.iter();
            let filtered = words.filter(|w| driver || w[2] != b"unspecified");
            found.extend(filtered.map(|w| w[0].to_vec()));
        }
        Ok(found)
    }

    /// Whether one of these files differs from Git in nothing but the right to run, or Git was told
    /// to overlook that right. Only for one sentence of a refusal.
    fn a_right_to_run_is_in_the_way<'a>(
        &self,
        files: impl Iterator<Item = &'a Changed>,
    ) -> SandyardResult<bool> {
        let files: Vec<_> = files.filter(|f| f.old_mode.starts_with("100")).collect();
        if files.is_empty() {
            return Ok(false);
        }
        if self.owner().args(READ_FILE_MODE).run()?.stdout == b"false\n" {
            return Ok(true);
        }
        let root = anchor(&self.meta.place.worktree)?;
        let other_right: Vec<_> = files
            .into_iter()
            .filter(|f| {
                let opens = |file_mode| open(&root, &f.name, &f.old_mode, file_mode).is_ok();
                !opens(true) && opens(false)
            })
            .map(|f| Stored {
                name: &f.name,
                mode: &f.old_mode,
                number: &f.old,
            })
            .collect();
        let count = other_right.len();
        let other_content = self.differ(other_right, Compare::Index { file_mode: false })?;
        Ok(other_content.len() < count)
    }

    /// The first folder of this name beside the project that is not there yet, so that the advice also
    /// works when an earlier `land` has asked for one. And those that are there.
    fn free_folder(&self, name: &str) -> (String, Vec<String>) {
        let beside = self.meta.place.worktree.parent();
        let there = |name: &str| beside.is_some_and(|b| b.join(name).symlink_metadata().is_ok());
        let numbers = (2..).map(|number| format!("{name}-{number}"));
        let mut taken = vec![];
        for name in std::iter::once(name.to_string()).chain(numbers) {
            if !there(&name) {
                return (format!("../{name}"), taken);
            }
            taken.push(format!("`../{name}`"));
        }
        unreachable!("the numbers do not end")
    }

    /// The commands that copy these files into a new folder, and the last step, which looks at them.
    fn save_steps(&self, files: &[Vec<u8>]) -> (String, String) {
        if files.is_empty() {
            return Default::default();
        }
        let (folder, earlier) = self.free_folder("saved-before-land");
        let first = format!(
            " These files may hold an edit that Git does not see and would lose, or just the output \
             of a filter. Save them in this new folder beside your project. If a command fails, \
             stop:\n{}",
            save_commands(files.iter().map(|name| &**name), &folder, "")
        );
        let mut last = format!(
            "\nOnly when all that is yours is back, compare the files in `{folder}` with those in \
             your project, put back any edit that is missing, and delete that folder."
        );
        if !earlier.is_empty() {
            last += &format!(" Already there before, and kept: {}.", earlier.join(", "));
        }
        (first, last)
    }

    /// The commands that put leftover filtered files back, land, and restore what was saved.
    fn leftover_steps(&self, files: &[(Vec<u8>, Vec<u8>)], land: &str) -> String {
        if files.is_empty() {
            return String::new();
        }
        let (folder, _) = self.free_folder("saved");
        let root = shell_name(self.meta.place.worktree.as_os_str().as_bytes());
        let at = format!("cd {root} && ");
        let git = format!("{at}git --literal-pathspecs");
        let mut text = String::from(
            " Look at each of these files with your filter on. Save them in this new folder beside \
             your project, because they may hold your edit. Put back the bytes that Git has, with \
             the filter switched off for that one command. Then land. If a command fails, stop:\n",
        );
        for (name, _) in files {
            text += &format!("  `{git} diff -- {}`\n", shell_name(name));
        }
        text += &save_commands(files.iter().map(|(name, _)| &**name), &folder, &at);
        for (name, filter) in files {
            let file = shell_name(name);
            let setting = |word: &str, value: &str| {
                let key = format!(".{word}={value}");
                shell_name(&[b"filter.", &**filter, key.as_bytes()].concat())
            };
            text += &format!(
                "  `{git} -c {} -c {} -c {} -c {} checkout -- {file}`\n",
                setting("clean", ""),
                setting("smudge", ""),
                setting("process", ""),
                setting("required", "false"),
            );
        }
        text += &format!("  `{land}`\n");
        text += "If it held your edit:\n";
        for (name, _) in files {
            let file = shell_name(name);
            let saved = shell_name(&[folder.as_bytes(), b"/", name].concat());
            // Into the file that is there, others could read an edit that only the owner may read.
            text += &format!("  `{at}cp -pP --remove-destination -- {saved} {file}`\n");
        }
        text += "If it held what the interrupted landing wrote:\n";
        for (name, _) in files {
            let file = shell_name(name);
            text += &format!("  `{at}rm -- {file}`\n  `{git} checkout -- {file}`\n");
        }
        text
    }

    /// What lies where the last commit or the list of staged files has a file or a folder of another
    /// kind, in the whole project.
    /// The stash puts those back, and deletes what is there instead if Git ignores it. It also stops
    /// at a link in the place of a folder.
    fn in_place_of_tracked(&self, staged: &Found) -> SandyardResult<BTreeSet<Vec<u8>>> {
        let tree = self
            .owner()
            .args("ls-tree -r -z --full-tree HEAD".split(' '));
        let tree = tree.read()?;
        // `MODE TYPE NUMBER`, a tab and the name. A submodule has the type `commit`, and is a folder.
        let tracked = tree.split(|b| *b == 0).filter_map(|entry| {
            let tab = entry.iter().position(|b| *b == b'\t')?;
            Some((&entry[tab + 1..], entry.starts_with(b"160000")))
        });
        let (submodules, files): (Vec<_>, Vec<_>) = tracked.partition(|(_, is_one)| *is_one);
        // A staged repository is a folder too, and has a step of its own.
        let staged = staged.iter().filter(|(_, reason)| *reason == STAGED);
        let files = files.into_iter().map(|(name, _)| name);
        let files: BTreeSet<&[u8]> = files.chain(staged.map(|(name, _)| &**name)).collect();
        let mut folders: BTreeSet<&[u8]> = submodules.into_iter().map(|(name, _)| name).collect();
        let above = files
            .iter()
            .chain(&folders)
            .flat_map(|name| folders_of(name));
        let above: Vec<_> = above.collect();
        folders.extend(above);
        let is = |name: &[u8], folder: bool| {
            let path = self.meta.place.worktree.join(OsStr::from_bytes(name));
            path.symlink_metadata()
                .is_ok_and(|info| info.is_dir() == folder)
        };
        let files = files.into_iter().filter(|name| is(name, true));
        let folders = folders.into_iter().filter(|name| is(name, false));
        Ok(files.chain(folders).map(Into::into).collect())
    }

    /// Everything that is staged, also in files that the commits do not touch: Git moves the list of
    /// staged files along with the branch.
    fn staged(&self, entries: &[(&[u8], &[u8])], mut found: Found) -> SandyardResult<Uncommitted> {
        // A space in the second column says that Git sees no worktree edit.
        // Even the stricter status misses one with the same size and timestamps.
        // And it can leave out a staged file, so only what it calls changed counts as seen.
        let with = |test: &dyn Fn(&[u8]) -> bool| -> BTreeSet<&[u8]> {
            let entries = entries.iter().filter(|(entry, _)| test(entry));
            entries.map(|(_, name)| *name).collect()
        };
        let dirty = with(&|entry| entry[1] != b' ');
        let has_content = with(&|entry| matches!(entry[0], b'A' | b'M' | b'T'));
        let staged = "diff-index --cached --raw -z HEAD --".split(' ');
        let staged = self.owner().args(staged).read()?;
        let words: Vec<_> = staged.split(|b| *b == 0).collect();
        let mut files = Found::new();
        let (mut compare, mut announced, mut two_versions) = (vec![], BTreeSet::new(), false);
        for [head, name] in words.as_chunks::<2>().0 {
            // `:OLD_MODE NEW_MODE OLD NEW LETTER`
            let head = std::str::from_utf8(head).map_err(broken)?;
            let [old, mode, _, number, letter] = head.split(' ').collect::<Vec<_>>()[..] else {
                return Err(broken("a staged file without its five parts"));
            };
            let reason = match letter {
                "U" => CONFLICT,
                _ if old == ":160000" || mode == "160000" => {
                    "a staged repository. Run `git --literal-pathspecs restore --staged -- NAME` for it first."
                }
                _ => STAGED,
            };
            files.insert(name.to_vec(), reason.into());
            if reason != STAGED {
                continue;
            }
            if !is_there(mode) {
                // `git stash apply` makes a file tracked again that is still in the folder.
                let path = self.meta.place.worktree.join(OsStr::from_bytes(name));
                two_versions |= path.symlink_metadata().is_ok();
                continue;
            }
            let clean = !dirty.contains(name);
            // `git add -N` lists an empty file, which status does not call staged.
            if number == EMPTY_FILE && !has_content.contains(name) {
                announced.insert(*name);
                continue;
            }
            let overlooked = found.get(*name).is_some_and(|r| r == OVERLOOKED);
            // What Git overlooks is moved by hand first, or is only new rights that Git ignores.
            two_versions |= !clean && !overlooked;
            if clean || overlooked {
                compare.push(Stored { name, mode, number });
            }
        }
        let mut save = vec![];
        let names: BTreeSet<&[u8]> = compare.iter().map(|f| f.name).collect();
        let tags = match names.is_empty() && announced.is_empty() {
            true => BTreeMap::new(),
            false => self.tags(|name| names.contains(name) || announced.contains(name))?,
        };
        if !compare.is_empty() {
            // The stricter status can also have reported just the executable bit.
            // Only for staged files, let Git ignore it when the owner does.
            let mode = self.owner().args(READ_FILE_MODE).run()?;
            let file_mode = match (mode.status_code, mode.stdout.as_slice()) {
                (0, b"false\n") => false,
                (0, b"true\n") | (1, b"") => true,
                _ => return Err(failed("config", &mode)),
            };
            if !file_mode {
                for file in &compare {
                    if found.get(file.name).is_some_and(|r| r == OVERLOOKED) {
                        found.remove(file.name);
                    }
                }
            }
            let different = self.differ(compare, Compare::Index { file_mode })?;
            let mut filters = BTreeMap::new();
            if !different.is_empty() {
                let names = || different.iter().map(Vec::as_slice);
                filters = self.filters(&self.meta.base_commit, names())?;
                let attrs = || self.owner().args(["check-attr"]);
                filters.extend(filters_of(attrs(), names())?);
                filters.extend(filters_of(attrs().args(["--cached"]), names())?);
            }
            let flagged = self.flagged_filters(&filters)?;
            for name in different {
                if filters.contains_key(&name)
                    && !flagged.contains(&name)
                    && !dirty.contains(name.as_slice())
                {
                    // The filter could explain the difference, but so could an edit
                    // within the same second. Save the bytes before trusting the stash.
                    save.push(name);
                } else {
                    found.insert(name, OVERLOOKED.into());
                }
            }
        }
        let mut first = vec![];
        for (name, tag) in tags {
            let file = shell_name(&name);
            let announced = announced.contains(&*name);
            let path = self.meta.place.worktree.join(OsStr::from_bytes(&name));
            // The stash does not stop at a file that is not there.
            if announced && path.symlink_metadata().is_err() {
                continue;
            }
            // It stops at such a file also when only the time is new.
            if matches!(tag, b'S' | b's') {
                first.push(format!(
                    "  `git update-index --no-skip-worktree -- {file}`\n"
                ));
            }
            if announced {
                if tag.is_ascii_lowercase() {
                    first.push(format!(
                        "  `git update-index --no-assume-unchanged -- {file}`\n"
                    ));
                }
                // A sparse checkout refuses a file outside it without `--sparse`.
                first.push(format!(
                    "  `git --literal-pathspecs add --sparse -- {file}`\n"
                ));
            }
        }
        Ok(Uncommitted {
            found,
            staged: files,
            save,
            first,
            two_versions,
        })
    }

    /// The files with a filter that Git was told to overlook.
    fn flagged_filters(
        &self,
        filters: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> SandyardResult<BTreeSet<Vec<u8>>> {
        if filters.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut tags = self.tags(|name| filters.contains_key(name))?;
        tags.retain(|_, tag| *tag == b'S' || tag.is_ascii_lowercase());
        Ok(tags.into_keys().collect())
    }

    /// The tag of each wanted file. S means skip-worktree and lowercase means assume-unchanged, so s
    /// is both.
    fn tags(&self, wanted: impl Fn(&[u8]) -> bool) -> SandyardResult<BTreeMap<Vec<u8>, u8>> {
        let list = self.owner().args(["ls-files", "-v", "-z"]).read()?;
        let entries = list.split(|b| *b == 0);
        Ok(entries
            .filter_map(|entry| match entry {
                [tag, b' ', name @ ..] if wanted(name) => Some((name.to_vec(), *tag)),
                _ => None,
            })
            .collect())
    }

    /// The place of a new file must be empty, or a folder with nothing but files that the commits
    /// delete, and not inside another repository. This also finds what Git ignores, and pipes and
    /// empty folders, which it never names.
    fn places(&self, files: &[Changed], found: &mut Found) {
        let root = &self.meta.place.worktree;
        let deleted = files.iter().filter(|f| !is_there(&f.new_mode));
        let deleted: BTreeSet<&[u8]> = deleted.map(|f| &*f.name).collect();
        for file in files.iter().filter(|f| !is_there(&f.old_mode)) {
            let blocked = folders_of(&file.name).find(|folder| {
                let path = root.join(OsStr::from_bytes(folder));
                let info = path.symlink_metadata();
                !info.is_ok_and(|info| info.is_dir())
                    || path.join(".git").symlink_metadata().is_ok()
            });
            look_into(root, blocked.unwrap_or(&file.name), &deleted, found);
        }
    }

    /// What Git calls changed or new, and lies at or below a file of the commits.
    /// After an interrupted landing also every other changed or new file, because that landing can
    /// have written files that the commits no longer have.
    /// And every staged file with an edit that the owner's Git overlooks, because the stash destroys
    /// that edit.
    fn uncommitted(&self, files: &[Changed]) -> SandyardResult<Uncommitted> {
        let args = "status --porcelain=v1 -z --no-renames --untracked-files=all";
        let args = || self.owner().args(args.split(' '));
        let status = args().read()?;
        let mut overlooked = edited(&status);
        let owners;
        if !overlooked.is_empty() {
            owners = args().as_the_owner_compares().read()?;
            let seen = edited(&owners);
            overlooked.retain(|name| !seen.contains(name));
        }
        let names: BTreeSet<&[u8]> = files.iter().map(|f| &*f.name).collect();
        // Two letters, a space and the name. A repository in the folder ends with a slash.
        let entries: Vec<_> = status
            .split(|b| *b == 0)
            .filter(|e| e.len() > 3)
            .map(|e| (e, e[3..].strip_suffix(b"/").unwrap_or(&e[3..])))
            .collect();
        // A filtered file that neither the present commits nor the interrupted landing touch
        // cannot come from that landing. Sandyard runs no filter, so Git still calls it changed.
        let skip = self.untouched_filters(&entries, &names)?;
        let found = entries
            .iter()
            .copied()
            .filter(|(entry, name)| {
                !skip.contains(*name)
                    && (self.meta.landing_started.is_some()
                        || entry[0] != b' ' && overlooked.contains(name)
                        || names.contains(name)
                        || folders_of(name).any(|folder| names.contains(folder)))
            })
            .map(|(entry, name)| {
                let reason = match &entry[..2] {
                    _ if entry.ends_with(b"/") => BY_HAND,
                    b"??" => "a new file",
                    _ if overlooked.contains(name) => OVERLOOKED,
                    letters if letters.contains(&b'D') => "deleted here",
                    _ => "changed here",
                };
                (name.to_vec(), reason.into())
            })
            .collect();
        self.staged(&entries, found)
    }

    /// Compares the folder with Git, byte by byte. A file is the same if it holds the stored
    /// content, or what Git would write for it, such as other line ends.
    fn differ(&self, files: Vec<Stored<'_>>, compare: Compare) -> SandyardResult<Vec<Vec<u8>>> {
        let root = anchor(&self.meta.place.worktree)?;
        let file_mode = !matches!(compare, Compare::Index { file_mode: false });
        let (mut found, mut converted) = (vec![], vec![]);
        let numbers: String = files.iter().flat_map(|f| [f.number, "\n"]).collect();
        self.receiving()
            .args(["cat-file", "--batch=%(objectsize)"])
            .input(Input::Bytes(numbers.into()))
            .stream(|pipe| {
                // For each number: size, line break, content, line break.
                let mut pipe = BufReader::new(pipe);
                for file in files {
                    let mut size = String::new();
                    pipe.read_line(&mut size).map_err(broken)?;
                    let mut stored = (&mut pipe).take(size.trim_end().parse().map_err(broken)?);
                    let here = open(&root, file.name, file.mode, file_mode);
                    match here.map(|here| same(here, &mut stored)) {
                        Err(_) => found.push(file.name.to_vec()),
                        Ok(false) => converted.push(file),
                        Ok(true) => (),
                    }
                    io::copy(&mut stored, &mut io::sink()).map_err(broken)?;
                    pipe.read_exact(&mut [0]).map_err(broken)?;
                }
                Ok(())
            })?;
        // What Git would write for a file: number, line break, content, line break.
        for file in converted {
            let number = file.number.as_bytes();
            let written = self
                .owner()
                .args(["cat-file", "-z", "--filters", "--batch=%(objectname)"])
                .input(Input::Bytes([number, b" ", file.name, b"\0"].concat()))
                .read()?;
            let written = written.strip_prefix(&*[number, b"\n"].concat());
            let written = written.and_then(|content| content.strip_suffix(b"\n"));
            let here = open(&root, file.name, file.mode, file_mode).ok();
            if here
                .zip(written)
                .is_some_and(|(here, written)| same(here, written))
            {
                continue;
            }
            // With eol=lf or autocrlf=input Git can accept CRLF on add but
            // never write it on checkout. Only let Git explain extra CRs, as
            // normalization can also discard edits inside an expanded $Id$.
            if matches!(compare, Compare::Index { .. })
                && let Ok(Input::File(mut here)) = open(&root, file.name, file.mode, file_mode)
                && written.is_some_and(|bytes| only_crlf(&here, bytes))
            {
                here.rewind().map_err(broken)?;
                let path = OsString::from_vec([b"--path=", file.name].concat());
                let hash = self
                    .owner()
                    .args(["hash-object", "--stdin"])
                    .args([path])
                    .input(Input::File(here))
                    .read()?;
                if hash.trim_ascii() == number {
                    continue;
                }
            }
            found.push(file.name.to_vec());
        }
        Ok(found)
    }

    /// The files of `commit` that differ from the base. Nothing if Git does not know that commit.
    fn touched(&self, commit: &str) -> SandyardResult<Option<BTreeSet<Vec<u8>>>> {
        let output = self
            .receiving()
            .args(["diff-tree", "-r", "-z", "--raw", "--no-renames"])
            .args([&self.meta.base_commit, commit])
            .run()?;
        if output.status_code != 0 {
            return Ok(None);
        }
        let words: Vec<_> = output.stdout.split(|b| *b == 0).collect();
        let mut found = BTreeSet::new();
        for [_, name] in words.as_chunks::<2>().0 {
            found.insert(name.to_vec());
        }
        Ok(Some(found))
    }

    /// Tracked filtered files that an interrupted landing cannot have written.
    fn untouched_filters(
        &self,
        entries: &[(&[u8], &[u8])],
        present: &BTreeSet<&[u8]>,
    ) -> SandyardResult<BTreeSet<Vec<u8>>> {
        let Some(started) = &self.meta.landing_started else {
            return Ok(BTreeSet::new());
        };
        let Some(interrupted) = self.touched(started)? else {
            return Ok(BTreeSet::new());
        };
        let candidates = entries.iter().filter_map(|(entry, name)| {
            let of_present =
                present.contains(name) || folders_of(name).any(|folder| present.contains(folder));
            let of_landing = interrupted.contains(*name)
                || folders_of(name).any(|folder| interrupted.contains(folder));
            let untracked = entry.starts_with(b"??");
            (!of_present && !of_landing && !untracked).then_some(*name)
        });
        Ok(self
            .filters(&self.meta.base_commit, candidates)?
            .into_keys()
            .collect())
    }

    /// The filter of each file that has one, by the attributes of a commit.
    fn filters<'n>(
        &self,
        commit: &str,
        names: impl Iterator<Item = &'n [u8]>,
    ) -> SandyardResult<BTreeMap<Vec<u8>, Vec<u8>>> {
        let git = self
            .receiving()
            .args([&format!("--attr-source={commit}"), "check-attr"]);
        filters_of(git, names)
    }

    /// Git does the landing. **After it only `rev-parse` may run in the owner's folder:** a project
    /// can include a settings file from its own folder, and the commits may have changed it.
    fn merge(&self, files: &[Changed]) -> SandyardResult<()> {
        let stamp = |file: &Changed| {
            let path = self.meta.place.worktree.join(OsStr::from_bytes(&file.name));
            let info = path.symlink_metadata().ok()?;
            Some((info.ino(), info.ctime(), info.ctime_nsec()))
        };
        let before: Vec<_> = files.iter().map(stamp).collect();
        // The owner can have moved the branch since [`Self::same_branch`], for example during a wait for
        // the disk. A landing from another commit would bring what `diff` has not shown.
        let hooks = self.layout.review_repo_dir.join("land-hooks");
        let owner = self.owner().only_from(&self.meta.base_commit, &hooks);
        let owner = owner.map_err(|e| {
            // If this fails, the next `land` only speaks of an interruption for nothing.
            let _ = self.note_nothing();
            nothing_changed(e)
        })?;
        let merged = owner
            .args("merge --ff-only --no-overwrite-ignore --no-autostash --no-squash".split(' '))
            .args(["--no-verify-signatures", "--no-stat", &self.tip])
            // Then Git itself hears of an error at the file of the branch.
            .setting("core.fsync", "reference")
            .run();
        // Git lands on the branch of the folder, and the owner can have changed that meanwhile. So
        // the branch counts by its name.
        let branch = format!("refs/heads/{}", self.meta.branch);
        if self.commit_at(&branch).is_ok_and(|now| now == self.tip) {
            return Ok(());
        }
        if merged.as_ref().is_ok_and(moved_before) {
            let _ = self.note_nothing();
            let moved = self.same_branch().err().unwrap_or_else(|| {
                refuse(
                    RefusalKind::BranchMoved,
                    "Your branch was moved while `sandyard land` ran.".into(),
                    &format!("Run `{}` again.", here("sandyard land")),
                )
            });
            return Err(nothing_changed(moved));
        }
        match self.head_and_name() {
            Ok((head, name)) if head == self.tip => {
                return match name == branch.as_bytes() {
                    true => Ok(()),
                    false => Err(self.landed_elsewhere(&name)),
                };
            }
            // Git has landed them, and then somebody moved the branch or changed it. The mark stays,
            // so the next command that looks finishes the landing if the branch has the commits.
            Ok(_) if merged.as_ref().is_ok_and(|merged| merged.status_code == 0) => {
                return Err(refuse(
                    RefusalKind::BranchMoved,
                    "Git has landed the commits, and right after that the branch of your project was \
                     moved or changed. Sandyard cannot tell where they are now."
                        .into(),
                    &format!(
                        "Go to your branch {}, and run `{}` again. It sees whether they are there.",
                        quoted(self.meta.branch.as_bytes()),
                        here("sandyard land")
                    ),
                ));
            }
            Ok(_) => (),
            Err(e) => {
                let message = "Git does not say whether the commits have landed.";
                return Err(refuse(
                    e.kind,
                    format!("{message} {}", e.message),
                    &format!(
                        "The commits may have changed a settings file of your project. Repair what \
                         Git reports, and run `{}` again. It sees what is there already.",
                        here("sandyard land")
                    ),
                ));
            }
        }
        let refusal = merged.map_or_else(|e| e, |output| failed("merge", &output));
        let touched = files.iter().zip(&before).filter(|(f, b)| stamp(f) != **b);
        let touched = touched.count();
        if touched == 0 {
            // If this fails, the next `land` only speaks of an interruption for nothing.
            let _ = self.note_nothing();
            let message = format!(
                "{}\nYour files and your branch are as they were.",
                refusal.message
            );
            return Err(Refusal { message, ..refusal });
        }
        let message = format!(
            "Git stopped in the middle. {}\nYour branch is as it was, and nothing of yours is lost. \
             But Git has already written or removed {}.",
            refusal.message,
            count(touched, "file", "files")
        );
        let hint = format!(
            "Repair what Git reports. Then run `{}` again. It says how to go on.",
            here("sandyard land")
        );
        Err(Refusal::with_code(refusal.kind, "interrupted-landing", message).with_hint(hint))
    }

    /// The owner changed the branch while this ran, and Git has put the commits there. For the
    /// owner's branch nothing has landed, so the note of the copy stays as before the merge.
    fn landed_elsewhere(&self, name: &[u8]) -> Refusal {
        // If this fails, the next `land` only speaks of an interruption for nothing.
        let _ = self.note_nothing();
        let there = match name.strip_prefix(b"refs/heads/") {
            Some(name) => format!("on the branch {}", quoted(name)),
            None => "on no branch".into(),
        };
        let (mine, land) = (&self.meta.branch, here("sandyard land"));
        refuse(
            RefusalKind::BranchMoved,
            format!(
                "The branch of your project was changed while `sandyard land` ran. The commits are \
                 {there} now, and not on your branch {}.",
                quoted(mine.as_bytes())
            ),
            &format!(
                "Nothing is lost. To land them on your branch too:\n  `{}`\n  `{land}`",
                crate::printed::git_switch(mine)
            ),
        )
    }
}

/// Finds everything in this place that the commits do not delete. Follows no link.
fn look_into(root: &Path, name: &[u8], deleted: &BTreeSet<&[u8]>, found: &mut Found) {
    let path = root.join(OsStr::from_bytes(name));
    let is_folder = match path.symlink_metadata() {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => return,
        info => info.is_ok_and(|info| info.is_dir()),
    };
    if !is_folder && deleted.contains(name) {
        return;
    }
    let mut inside = vec![];
    if is_folder && path.join(".git").symlink_metadata().is_err() {
        // A folder that cannot be read counts as a thing that stays.
        let entries = fs::read_dir(&path).and_then(Iterator::collect::<io::Result<_>>);
        inside = entries.unwrap_or_default();
    }
    for entry in &inside {
        let name = [name, b"/", entry.file_name().as_bytes()].concat();
        look_into(root, &name, deleted, found);
    }
    if inside.is_empty() {
        found.entry(name.into()).or_insert(BY_HAND.into());
    }
}

/// The files in the answer of `status` that are not as staged: other content, other rights or another
/// kind.
fn edited(status: &[u8]) -> BTreeSet<&[u8]> {
    let entries = status.split(|b| *b == 0).filter(|e| e.len() > 3);
    let entries = entries.filter(|e| matches!(e[1], b'M' | b'T'));
    entries.map(|e| &e[3..]).collect()
}

fn filters_of<'n>(
    git: SafeGit<'_>,
    names: impl Iterator<Item = &'n [u8]>,
) -> SandyardResult<BTreeMap<Vec<u8>, Vec<u8>>> {
    let names = names.flat_map(|name| [name, b"\0"].concat()).collect();
    let output = git
        .args(["-z", "--stdin", "filter"])
        .input(Input::Bytes(names))
        .read()?;
    // Name, `filter`, value.
    let words: Vec<_> = output.split(|b| *b == 0).collect();
    Ok(words
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|w| !matches!(w[2], b"unspecified" | b"unset" | b"set"))
        .map(|w| (w[0].to_vec(), w[2].to_vec()))
        .collect())
}

/// The parts of a hint. One that begins a line has no space before it.
fn joined<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    let mut text = String::new();
    for part in parts {
        let begins = text.ends_with('\n') && !part.starts_with("  ");
        text += if begins { part.trim_start() } else { part };
    }
    text
}

/// Copies all these files into a new folder, which only the owner can open.
fn save_commands<'n>(files: impl Iterator<Item = &'n [u8]>, folder: &str, at: &str) -> String {
    let names: String = files.map(|name| shell_name(name) + " ").collect();
    format!("  `{at}mkdir -m 700 {folder}`\n  `{at}cp -pP --parents -- {names}{folder}`\n")
}

/// `a/b/c` lies in `a` and `a/b`.
fn folders_of(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let ends = name.iter().enumerate().filter(|(_, b)| **b == b'/');
    ends.map(|(end, _)| &name[..end])
}

/// Opens a file of the owner, without a link on the way to it. For a link this is its target.
/// Another kind of file, or one with other rights, is an error.
fn open(root: &File, name: &[u8], mode: &str, file_mode: bool) -> io::Result<Input> {
    let name = Path::new(OsStr::from_bytes(name));
    let folder = Path::new(".").join(name.parent().unwrap_or(Path::new("")));
    let folder = child(root, &folder)?;
    let path = pinned(&folder).join(name.file_name().unwrap_or_default());
    let info = path.symlink_metadata()?;
    let kind = match info.file_type() {
        t if t.is_symlink() => "120000",
        t if !t.is_file() => "",
        _ if info.permissions().mode() & 0o100 != 0 => "100755",
        _ => "100644",
    };
    if kind != mode && (file_mode || !kind.starts_with("100") || !mode.starts_with("100")) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if info.is_symlink() {
        let target = fs::read_link(&path)?.into_os_string();
        return Ok(Input::Bytes(target.into_vec()));
    }
    Ok(Input::File(File::open(&path)?))
}

/// The only differences allowed here are CRLF in place of LF.
fn only_crlf(here: &File, written: &[u8]) -> bool {
    let mut bytes = BufReader::new(here).bytes();
    for &expected in written {
        let Some(Ok(byte)) = bytes.next() else {
            return false;
        };
        if byte != expected
            && !(expected == b'\n' && byte == b'\r' && matches!(bytes.next(), Some(Ok(b'\n'))))
        {
            return false;
        }
    }
    bytes.next().is_none()
}

/// An error on either side never counts as the same.
fn same(a: Input, b: impl Read) -> bool {
    let a: Box<dyn Read> = match a {
        Input::Bytes(bytes) => Box::new(io::Cursor::new(bytes)),
        Input::File(file) => Box::new(file),
        Input::Nothing => return false,
    };
    let a = BufReader::new(a).bytes().map(|b| b.map_err(|_| "a"));
    let b = BufReader::new(b).bytes().map(|b| b.map_err(|_| "b"));
    a.eq(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_after_a_landing_is_quoted_and_has_no_run_of_spaces() {
        let name = format!("src/a{}Landed 3 commits", " ".repeat(200));
        assert_eq!(
            quoted(name.as_bytes()),
            "\"src/a \\…(199 more spaces)Landed 3 commits\""
        );
    }

    use super::*;
    use crate::types::RecordedPlace;
    use crate::update::tests::git;

    #[test]
    fn generated_copy_notes_keep_the_landing_and_refuse_bad_numbers() {
        use crate::generated::{Inputs, refused};
        use serde_json::json;

        let mut inputs = Inputs::new();
        for i in 0..256 {
            let base = inputs.oid();
            let tip = inputs.oid();
            let branch = format!("work/{}", inputs.number());
            let path = format!("/work/{}", inputs.text());
            let old = json!({
                "branch": branch, "base_commit": base,
                "place": {"worktree": path, "git_dir": "/repo/.git", "common_dir": "/repo/.git"},
                "has_submodules": i % 2 == 0, "has_git_lfs": false, "neutral_author": true,
                "uncommitted_excluded": [], "secret_warnings": []
            });
            inputs.case(&old);
            let mut note: CopyMetadata = serde_json::from_value(old).unwrap();
            assert_eq!(note.has_submodules, i % 2 == 0);
            note.landed = Some(Landed {
                from: base.clone(),
                to: tip.clone(),
                first: i % 3 == 0,
                on_disk: i % 5 == 0,
            });
            note.reviewed_commit = Some(tip.clone());
            note.reviewed_base = Some(base.clone());
            note.landing_started = Some(tip.clone());
            note.landing_unsure = Some(tip.clone());
            note.taken_over.push(tip.clone());
            note.told.push(base.clone());
            note.given.push(base);
            note.offers.push(tip);
            inputs.case(&note);
            let wire = serde_json::to_vec(&note).unwrap();
            let mut read: CopyMetadata = serde_json::from_slice(&wire).unwrap();
            assert_eq!(read, note);
            check_note(&read).unwrap();

            let (name, field) = match i % 11 {
                0 => ("base_commit", &mut read.base_commit),
                1 => ("landed.to", &mut read.landed.as_mut().unwrap().to),
                2 => ("reviewed_commit", read.reviewed_commit.as_mut().unwrap()),
                3 => ("given", &mut read.given[0]),
                4 => ("offers", &mut read.offers[0]),
                5 => ("reviewed_base", read.reviewed_base.as_mut().unwrap()),
                6 => ("landing_started", read.landing_started.as_mut().unwrap()),
                7 => ("landing_unsure", read.landing_unsure.as_mut().unwrap()),
                8 => ("landed.from", &mut read.landed.as_mut().unwrap().from),
                9 => ("taken_over", &mut read.taken_over[0]),
                _ => ("told", &mut read.told[0]),
            };
            let at = inputs.below(40);
            field.replace_range(at..at + 1, inputs.pick(&["g", "\n", "", "00"]));
            inputs.case((name, field));
            refused(
                check_note(&read).unwrap_err(),
                RefusalKind::UnsafeFolder,
                "no commit number",
            );
        }
    }

    fn meta_of(dir: &Path, from: &str, to: &str) -> CopyMetadata {
        let project = yards::identify_project(dir).unwrap();
        CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".into(),
            base_commit: to.into(),
            place: RecordedPlace {
                worktree: project.worktree_root,
                git_dir: project.git_common_dir.clone(),
                common_dir: project.git_common_dir,
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: Some(Landed {
                from: from.into(),
                to: to.into(),
                first: true,
                on_disk: true,
            }),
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

    fn repo() -> (tempfile::TempDir, PathBuf) {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path().canonicalize().unwrap();
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "one"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "two"]);
        (folder, dir)
    }

    /// Names that are no commit numbers never go to Git. `HEAD` would otherwise look like a
    /// landing that Git can still count.
    /// The owner's objects and the Git folder of a linked worktree can be on other disks than the rest.
    #[test]
    fn each_disk_of_the_project_is_waited_for() {
        let here = tempfile::tempdir_in("target").unwrap();
        let there = tempfile::tempdir_in("/dev/shm").unwrap();
        let dev = |path: &Path| fs::metadata(path).unwrap().dev();
        assert_ne!(dev(here.path()), dev(there.path()), "the control");
        let git = here.path().join(".git");
        fs::create_dir_all(git.join("refs/heads")).unwrap();
        let mut place = RecordedPlace {
            worktree: here.path().into(),
            git_dir: git.clone(),
            common_dir: git.clone(),
        };
        let disks = |place: &RecordedPlace| Disks::of([place]).unwrap();
        assert_eq!(disks(&place).all.len(), 1);
        place.git_dir = there.path().into();
        assert_eq!(disks(&place).all.len(), 2);
        place.git_dir = git.clone();
        std::os::unix::fs::symlink(there.path(), git.join("objects")).unwrap();
        let both = disks(&place);
        assert_eq!(both.all.len(), 2);
        both.wait(&mut || ()).unwrap();
        let mut noted = folders::tests::NOTED.take();
        let mut each = vec![dev(here.path()), dev(there.path())];
        noted.sort_unstable();
        each.sort_unstable();
        assert_eq!(noted, each);
        // A project that is gone has none.
        place.common_dir = "/nowhere".into();
        place.git_dir = "/nowhere".into();
        assert!(disks(&place).all.is_empty());
    }

    /// The owner can run `land` only in a folder that is there.
    #[test]
    fn who_is_sent_to_a_folder_that_is_gone_reads_how_it_comes_back() {
        let (folder, dir) = repo();
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let mut meta = meta_of(&dir, &head, &head);
        let hint = |meta: &CopyMetadata| unsure(meta).hint.unwrap();
        assert!(hint(&meta).ends_with("It writes them again and waits for the disk."));
        meta.place.worktree = folder.path().join("linked");
        let main = folder.path().display();
        assert!(hint(&meta).contains("is gone. Make it again first: `git -C "));
        assert!(hint(&meta).ends_with(&format!(" worktree add --detach {main}/linked`.")));
        meta.place.common_dir = folder.path().join("moved/.git");
        assert!(hint(&meta).ends_with("If you have moved it, move it back first."));
    }

    #[test]
    fn only_commit_numbers_go_to_git_when_landed_commits_are_looked_for() {
        let (_folder, dir) = repo();
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let before = git(&dir, &["rev-parse", "HEAD~1"]);
        for (from, to) in [
            ("HEAD~1", "HEAD"),
            (before.as_str(), "HEAD"),
            ("HEAD~1", head.as_str()),
            (before.as_str(), "not-a-commit-number"),
            ("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", head.as_str()),
            ("HEAD", "HEAD"),
        ] {
            let meta = meta_of(&dir, from, to);
            let gone = landed_gone(&meta).expect("a landing");
            assert_eq!(gone.state, GoneState::Unknown, "{from} {to}");
            assert_eq!(gone.commits, None, "{from} {to}");
            assert_eq!(
                only_landed_is_gone(&meta, &before).unwrap(),
                None,
                "{from} {to}"
            );
            assert_eq!(taken_away(&meta, &before).unwrap(), None, "{from} {to}");
        }
        let meta = meta_of(&dir, &before, &head);
        assert_eq!(landed_gone(&meta), None);
        let gone = taken_away(&meta, &before).unwrap().expect("a landing");
        assert_eq!(gone.commits, [head]);
    }

    /// Going back to a checkpoint keeps a landing of the checkpoint when nothing is between the ends of
    /// the present one. Two same ends that are no commit numbers are a broken note, and not nothing.
    #[test]
    fn a_broken_note_with_two_same_ends_does_not_get_lost_with_undo() {
        let (_folder, dir) = repo();
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let before = git(&dir, &["rev-parse", "HEAD~1"]);
        let landing = meta_of(&dir, &before, &head);
        assert_eq!(landed_gone(&landing), None);
        for end in ["HEAD", "", &head[..39]] {
            let broken = meta_of(&dir, end, end);
            for (saved, current) in [(&landing, &broken), (&broken, &meta_of(&dir, &head, &head))] {
                let note = crate::checkpoint::restored_note(saved.clone(), current.clone());
                assert_eq!(note.landed, broken.landed, "{end:?}");
                let gone = landed_gone(&note).expect("a landing");
                assert_eq!(gone.state, GoneState::Unknown, "{end:?}");
            }
        }
        // The control: nothing is between these two, so the landing of the checkpoint stays.
        let nothing = meta_of(&dir, &head, &head);
        let note = crate::checkpoint::restored_note(landing.clone(), nothing);
        assert_eq!(note.landed, landing.landed);
    }

    /// The checkpoint is older than the last landing, or than an older Sandyard that has dropped the record.
    #[test]
    fn undo_keeps_the_record_of_the_last_landing_and_brings_no_older_one_back() {
        let (_folder, dir) = repo();
        let head = git(&dir, &["rev-parse", "HEAD"]);
        let record = |commit: &str| {
            Some(LastLanding::Recorded(Box::new(LandingFacts {
                yard: YardId::new("yard-1").unwrap(),
                worktree_id: WorktreeId::new("2".repeat(64)).unwrap(),
                base_commit: commit.into(),
                head_commit: head.clone(),
                shown_by_diff: true,
                last_test: None,
            })))
        };
        let of = |last_landing: &Option<LastLanding>| CopyMetadata {
            last_landing: last_landing.clone(),
            ..meta_of(&dir, &head, &head)
        };
        let old = record(&"1".repeat(40));
        for current in [record(&head), None, Some(LastLanding::NotKnown(()))] {
            for saved in [&old, &None] {
                let note = crate::checkpoint::restored_note(of(saved), of(&current));
                assert_eq!(note.last_landing, current);
            }
        }
    }

    /// A later commit of the owner can stand in `meta.offers`. After `git reset --hard` to
    /// before the landing, the yard stays and says that a landed commit is in no branch.
    #[test]
    fn a_later_offer_does_not_hide_landed_work_after_a_reset() {
        let (_folder, dir) = repo();
        let from = git(&dir, &["rev-parse", "HEAD"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "landed"]);
        let to = git(&dir, &["rev-parse", "HEAD"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "owner"]);
        let later = git(&dir, &["rev-parse", "HEAD"]);
        git(&dir, &["reset", "-q", "--hard", &from]);
        let mut meta = meta_of(&dir, &from, &to);
        meta.offers = vec![later];
        let gone = landed_gone(&meta).expect("the yard stays");
        assert_eq!(gone.state, GoneState::InGit);
        let line = gone.line();
        assert!(
            line.contains("No branch and no tag of yours has them any more"),
            "{line}"
        );
    }

    /// A committed `notes.txt` that differs from its commit in its line ends alone, for example CRLF
    /// where Git stores LF and calls the file clean, still stops a landing, as in 0.9: Sandyard does
    /// not ask Git's settings which difference counts. The refusal says that only the line ends differ,
    /// without calling the file unchanged, and gives the way out that works: move the file out of the
    /// project, restore it from Git, and land again. A real edit gets no such words, and neither does a
    /// file with any filter attribute.
    #[test]
    fn a_file_that_differs_only_in_its_line_ends_is_named_with_its_way_out() {
        use crate::update::tests::{diff_and_record, make_yard};
        type Setting<'a> = &'a dyn Fn(&Path);
        let cases: [(&str, Setting, &[u8]); 7] = [
            (
                "autocrlf=input",
                &|owner| {
                    git(owner, &["config", "core.autocrlf", "input"]);
                },
                b"one\r\ntwo\r\n",
            ),
            (
                "eol=lf",
                &|owner| fs::write(owner.join(".gitattributes"), "*.txt text eol=lf\n").unwrap(),
                b"one\r\ntwo\r\n",
            ),
            (
                "text=auto",
                &|owner| fs::write(owner.join(".gitattributes"), "* text=auto\n").unwrap(),
                b"one\r\ntwo\r\n",
            ),
            (
                "a real edit",
                &|owner| fs::write(owner.join(".gitattributes"), "*.txt text eol=lf\n").unwrap(),
                b"one\r\nTWO\r\n",
            ),
            // With any filter the old words stay: a filter can write the other line ends again, and
            // then the way out would lead to the same refusal.
            (
                "a filter in .git/info/attributes",
                &|owner| {
                    fs::write(owner.join(".gitattributes"), "*.txt text eol=lf\n").unwrap();
                    fs::create_dir_all(owner.join(".git/info")).unwrap();
                    fs::write(owner.join(".git/info/attributes"), "*.txt filter=crlf\n").unwrap();
                },
                b"one\r\ntwo\r\n",
            ),
            (
                "a filter named unspecified",
                &|owner| {
                    let words = "*.txt text eol=lf filter=unspecified\n";
                    fs::write(owner.join(".gitattributes"), words).unwrap();
                    git(owner, &["config", "filter.unspecified.smudge", "cat"]);
                },
                b"one\r\ntwo\r\n",
            ),
            (
                "-filter in the commit",
                &|owner| {
                    fs::write(owner.join(".gitattributes"), "*.txt text eol=lf -filter\n").unwrap()
                },
                b"one\r\ntwo\r\n",
            ),
        ];
        for (what, setting, mine) in cases {
            let dir = tempfile::tempdir_in("target").unwrap();
            let root = dir.path().canonicalize().unwrap();
            let owner = root.join("owner");
            fs::create_dir(&owner).unwrap();
            git(&owner, &["init", "-q", "--template=", "-b", "main"]);
            setting(&owner);
            fs::write(owner.join("notes.txt"), "one\ntwo\n").unwrap();
            git(&owner, &["add", "."]);
            git(&owner, &["commit", "-qm", "base"]);
            let (paths, _, layout, lock) = make_yard(&root, &owner);
            fs::write(layout.copy_dir.join("notes.txt"), "one\ntwo\nthree\n").unwrap();
            git(&layout.copy_dir, &["add", "notes.txt"]);
            git(&layout.copy_dir, &["commit", "-qm", "agent edit"]);
            diff_and_record(&layout, &lock);
            yards::tests::release(lock);
            fs::write(owner.join("notes.txt"), mine).unwrap();
            let land = || run_land_command(&paths, Some(&owner), Some(&layout.yard_id));
            let e = land().unwrap_err();
            assert_eq!(e.kind, RefusalKind::UncommittedWork, "{what}: {e:?}");
            assert_eq!(fs::read(owner.join("notes.txt")).unwrap(), mine, "{what}");
            let said = format!("{}\n{}", e.message, e.hint.clone().unwrap_or_default());
            let way = "`git --literal-pathspecs restore --worktree -- FILE`";
            let named = "\"notes.txt\": not as Git has it, only in its line ends,";
            if what == "a real edit" || what.contains("filter") {
                assert!(
                    !said.contains(named) && !said.contains(way),
                    "{what}: {said}"
                );
                continue;
            }
            assert!(said.contains(named) && said.contains(way), "{what}: {said}");
            assert!(!said.contains("unchanged"), "{what}: {said}");
            // The way out, as it says.
            fs::rename(owner.join("notes.txt"), root.join("saved-notes.txt")).unwrap();
            git(&owner, &["restore", "--worktree", "--", "notes.txt"]);
            land().unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(
                fs::read(owner.join("notes.txt")).unwrap(),
                b"one\ntwo\nthree\n"
            );
            assert_eq!(
                fs::read(root.join("saved-notes.txt")).unwrap(),
                mine,
                "{what}"
            );
        }
    }
}
