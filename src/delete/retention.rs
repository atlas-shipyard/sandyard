//! Whether a stopped yard may be removed without asking the owner, and the removal itself.
//!
//! **When in doubt, the yard stays.** Every state that cannot be read, every error, and every kind
//! of entry that is not known here is a reason to keep it. The answer lists all reasons and not only
//! the first.
//!
//! **One lock from the first look to the removal.** No run, `checkpoint` or other command of Sandyard
//! can come between, because they all need this lock. A program that got past it, for example one that
//! a run has left behind, changes a file, and no program of a user can set the time at which the
//! kernel notes a change. So [`Print`] compares all of that after the last question.
//!
//! **The long look holds up no other yard.** It goes through every file before this program asks for
//! the lock of all yards. Under that lock, just before the yard loses its name, comes a short look at
//! the [`NEAREST`] entries. In a yard with no more than that, it is a look at everything.
//!
//! **Git in the copy is not the only witness.** Its settings, its index and its filters belong to the
//! agent, and each of them can make a changed file look unchanged. So every file of the copy is also
//! compared with the commit in the owner's own repository, without any Git of the copy. When the agent
//! has moved on to a commit that `sync` has delivered, that commit counts too, as long as the owner has
//! it on a branch or a tag.
//!
//! Three limits stay. In a larger yard, a program that writes far below the top between the two looks
//! is not noticed. A file that Git converts when it writes it, for example with `eol=crlf`, is never
//! as in the commit, so such a project keeps its yards. And in the Git folder only the names at the
//! top are compared with what Git makes there. Further down an agent can hide something on purpose.
//!
//! A forced deletion and the messages of `sandyard delete` have nothing to do with this.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use ring::digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Seen, Stamp, file_name, look_into_each, look_with_scratch, reason, remove, witness};
use crate::checkpoint::Kept;
use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, child, error, inode, open_in_root, optional_anchor, pinned, private, refuse,
};
use crate::handover::MAX_OFFERS;
use crate::nono::KeptNono;
use crate::offline::OUT_OF_TIME;
use crate::safe_git::SafeGit;
use crate::service::unit_name_for_run;
use crate::test::record;
use crate::types::{
    CopyMetadata, ProjectIdentity, ProtectedEntryKind, ProtectedRoot, Refusal, RefusalKind, RunId,
    SandyardPaths, SandyardResult, YardId, YardLayout, YardLimits,
};
use crate::work::{Look, count, entries, first_entries, walk};
use crate::yards::{self, YardLock};
use crate::{admit, checkpoint, land, siblings, wall};

const MAX_NAME: usize = 300;
/// So many old copies with work are named for one yard.
const MAX_OLD_COPIES: usize = 5;

/// Why a yard is kept. The list is fixed, so that a log and a program can rely on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepKind {
    /// A run or another command uses the yard, or something of its last run is still there.
    Running,
    /// Something changed while Sandyard looked, or just before the removal.
    ChangedMeanwhile,
    /// Another run has had this yard after the one that the caller asks about.
    UsedAgain,
    /// What the yard records about its runs, its stop and its copies cannot be relied on.
    UncertainHistory,
    /// Something gives no clear answer.
    Unreadable,
    /// An entry that Sandyard does not know, in the yard or in the Git folder of a copy.
    UnknownEntry,
    /// A copy that the yard must have, or that has a note, is not there.
    MissingCopy,
    /// A copy that the caller does not know of.
    ExtraCopy,
    Unlanded,
    /// A delivery in the copy that no branch or tag of the owner is known to hold.
    Delivery,
    /// Commits that were shown for a review, or whose landing has begun, and that did not land.
    ReviewNotLanded,
    /// Commits that only a reflog names.
    Unnamed,
    /// Commits that nothing names any more, annotated tags that the owner does not have, and names of
    /// files without a commit.
    Lost,
    Staged,
    Unstaged,
    Untracked,
    /// Files whose changes Git was told not to show.
    Hidden,
    Ignored,
    Admitted,
    /// Files, links and folders that are not as in the owner's commit, whatever Git says of them.
    NotAsCommitted,
    /// A repository inside the copy. Git does not show one in a folder with committed files.
    NestedRepository,
    UnfinishedOperation,
    Worktree,
    Checkpoint,
    /// Something unfinished or unknown in the place of the checkpoints.
    UnclearCheckpoint,
    /// Nothing speaks against it, but the removal was refused before it began.
    RemovalRefused,
    /// Another program has a file of the yard or of its review storage open for writing, or
    /// mapped so that it can write into it.
    Writing,
}

/// The copy that a reason belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptCopy {
    /// The name of its folder in the yard.
    pub folder: String,
    /// The owner's folder that it was made from, escaped, if its note can be read.
    pub worktree: Option<String>,
}

impl KeptCopy {
    fn of(folder: String, note: Option<&CopyMetadata>) -> Self {
        let place = note.map(|note| note.place.worktree.as_os_str().as_bytes());
        Self {
            folder,
            worktree: place.map(|place| escape_untrusted(place, MAX_NAME)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepReason {
    pub kind: KeepKind,
    /// Without one, the reason is about the whole yard.
    pub copy: Option<KeptCopy>,
    /// How many of them there are, at least 1.
    pub count: u64,
    /// What is known beyond that, escaped. It can hold names that the agent has chosen.
    pub detail: Option<String>,
}

impl KeepReason {
    /// Without the copy and the detail.
    pub(crate) fn what(&self) -> String {
        use KeepKind::*;
        let n = |one, more| count(self.count, one, more);
        let files = |what| format!("{} {what}", n("file", "files"));
        let commits = |what| format!("{} {what}", n("commit", "commits"));
        match self.kind {
            Running => "the yard is in use".into(),
            ChangedMeanwhile if self.detail.is_some() => {
                "the conditions for removal changed while Sandyard looked".into()
            }
            ChangedMeanwhile => "the yard changed while Sandyard looked".into(),
            UsedAgain => "another run has used the yard since".into(),
            UncertainHistory => "the history of the yard cannot be verified".into(),
            Unreadable => "something gives no clear answer".into(),
            UnknownEntry => n("unknown entry", "unknown entries"),
            MissingCopy => "a copy is missing".into(),
            ExtraCopy => "a copy that nobody has asked about".into(),
            // A lost landing has its own explanation. The ordinary count is relative
            // to the copy's base, which an undo can put back behind the owner's branch.
            Unlanded if self.detail.is_some() => commits("to check"),
            Unlanded => commits("since the saved base"),
            Delivery => n("delivery to check", "deliveries to check"),
            ReviewNotLanded => "a review or a landing that did not end".into(),
            Unnamed => commits("that only a reflog names"),
            Lost => format!(
                "{} that only the copy has",
                n("commit or tag", "commits or tags")
            ),
            Staged => files("staged and not committed"),
            Unstaged => files("changed and not committed"),
            Untracked => files("new and not committed"),
            Hidden => files("whose changes Git was told not to show"),
            Ignored => files("that Git ignores"),
            Admitted => files("that you admitted"),
            NotAsCommitted => format!(
                "{} different from the copy's base",
                n("file or folder", "files or folders")
            ),
            NestedRepository => n("repository inside the copy", "repositories inside the copy"),
            UnfinishedOperation => "a merge, a rebase or the like that is not finished".into(),
            Worktree => n("further worktree", "further worktrees"),
            Checkpoint => n("checkpoint", "checkpoints"),
            UnclearCheckpoint => "something unclear in the place of the checkpoints".into(),
            RemovalRefused => "the yard could not be removed".into(),
            Writing => "a program still writes into the yard".into(),
        }
    }
}

impl fmt::Display for KeepReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what())?;
        if let Some(copy) = &self.copy {
            match &copy.worktree {
                Some(place) => write!(f, ", in the copy of \"{place}\"")?,
                None => write!(f, ", {}", copy.folder)?,
            }
        }
        match &self.detail {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
        }
    }
}

/// What became of the yard. There is no error that a caller could take for a removal.
#[derive(Debug, Serialize, Deserialize)]
#[must_use]
pub enum Retention {
    Removed,
    /// Nothing was removed. There is at least one reason.
    Kept(Vec<KeepReason>),
    /// Nothing spoke against it and the yard is gone, but a part of it could not be deleted.
    NotAllRemoved(Refusal),
}

/// Removes this yard if nothing in it speaks against it. Takes the lock of the yard itself.
///
/// The caller is a service with exactly these limits, as for every look into a copy, and never the
/// service of the run. `copies` are the folders
/// of all copies that the yard must have, by their names in it. It is empty for a project without Git,
/// and any other set keeps the yard. `nono` is the checked program for the offline yards.
pub fn remove_if_nothing_is_lost(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    copies: &[&str],
    limits: &YardLimits,
    nono: &KeptNono,
) -> Retention {
    match yards::lock_existing_yard(paths, project, None, Some(yard)) {
        Ok((layout, lock)) => remove_locked(paths, project, &layout, lock, copies, limits, nono),
        Err(e) => {
            let mut keep = Keep::default();
            keep.error(locking(&e), None, &e);
            Retention::Kept(keep.reasons)
        }
    }
}

/// The same for a caller that has the lock already, so that it can check something more under it.
///
/// The caller waits until the service of its run has ended before it asks. After a normal end the
/// supervisor has emptied the name of the run, so nothing here can ask systemd about it. Only after
/// another end the name is still there, and then the yard counts as running while its service is.
/// And a lock that was handed to a supervisor is still the same one, so it keeps that one out of
/// nothing.
pub fn remove_locked(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    copies: &[&str],
    limits: &YardLimits,
    nono: &KeptNono,
) -> Retention {
    let look =
        |layout: &YardLayout, lock: &YardLock| look_into_each(layout, lock, limits, nono, true);
    // As long as the service, as the look.
    let until = Instant::now() + Duration::from_secs(limits.runtime_limit_secs);
    decide(paths, project, layout, lock, copies, until, look, || ())
}

/// The same for the yard of one run, as that run has left it. Every run writes into the lock file, so
/// `left` shows whether there was another one, and whether this is still the same yard.
pub(crate) fn remove_after_its_run(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    asked: &AfterRun,
    limits: &YardLimits,
    nono: &KeptNono,
) -> Retention {
    let mut keep = Keep::default();
    match Stamp::of(&lock) {
        Ok(now) if now == asked.left => {
            let copies: Vec<_> = asked.copies.iter().map(|copy| &**copy).collect();
            return remove_locked(paths, project, layout, lock, &copies, limits, nono);
        }
        Ok(_) => keep.add(KeepKind::UsedAgain, None, 1),
        Err(e) => keep.error(KeepKind::Unreadable, None, &e),
    }
    Retention::Kept(keep.reasons)
}

/// What the launcher of a run knows about the yard that it asks about.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AfterRun {
    /// The folders of all copies that the yard must have.
    pub(crate) copies: Vec<String>,
    /// The lock file after the last work of the supervisor.
    pub(crate) left: Stamp,
}

/// What an inspection of a stopped yard has found. Nothing was repaired, written or removed for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inspection {
    /// The ID of the yard, which stays across runs, if it could be read.
    pub instance: Option<String>,
    /// The last stop, only if the record of the yard proves it.
    pub stopped: Option<yards::Stop>,
    /// Every reason to keep the yard. Empty only if nothing speaks against removing it.
    pub reasons: Vec<KeepReason>,
    /// The review token of the yard, see [`ReviewToken`]. Only when there is no reason to keep it
    /// and its last stop is known.
    #[serde(default)]
    pub token: Option<String>,
}

/// Looks at everything in a yard that speaks against removing it, under the lock of the yard and
/// without changing it.
///
/// Unlike every other command it takes the lock as it finds the yard: an unfinished exchange of a
/// copy, an interrupted landing, a file that a command has left and an old handover stay as they
/// are, and each that is not clearly harmless is a reason to keep the yard. The copies that the yard
/// must have come from its record. The profiles of the offline yards are written into Sandyard's own
/// runtime folder, and removed again. The caller is a service with these limits, as for every look
/// into a copy.
pub fn inspect(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    limits: &YardLimits,
    nono: &KeptNono,
) -> Inspection {
    inspect_asking(paths, project, yard, &ask_systemd, |layout, _| {
        look_with_scratch(layout, limits, nono, true, &paths.runtime_dir)
    })
}

fn inspect_asking(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yard: &YardId,
    ask: Ask,
    look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
) -> Inspection {
    match yards::lock_yard_as_it_is(paths, project, yard) {
        Ok((layout, lock)) => inspect_locked(project, &layout, &lock, ask, look),
        Err(e) => {
            let mut keep = Keep::default();
            keep.error(locking(&e), None, &e);
            Inspection {
                instance: None,
                stopped: None,
                reasons: keep.reasons,
                token: None,
            }
        }
    }
}

/// The same for the offline service, which has taken the lock with [`yards::lock_yard_as_it_is`].
pub(crate) fn inspect_held(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    nono: &KeptNono,
) -> Inspection {
    inspect_locked(project, layout, lock, &ask_systemd, |layout, _| {
        look_with_scratch(layout, limits, nono, true, &paths.runtime_dir)
    })
}

/// Checks a review token again for the offline service, which has taken the lock with
/// [`yards::lock_yard_as_it_is`] and keeps it until it has answered. Everything is read anew by the
/// same inspection that made the token: nothing of an earlier list is trusted, only compared.
pub(crate) fn recheck_held(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    nono: &KeptNono,
    token: &ReviewToken,
) -> Rechecked {
    let now = gather(
        project,
        layout,
        lock,
        &ask_systemd,
        TREE_LIMITS,
        |layout, _| look_with_scratch(layout, limits, nono, true, &paths.runtime_dir),
    );
    Rechecked {
        answer: judge(token, &now),
        reasons: now.found.reasons,
    }
}

/// What `sandyard prune --yes` did with the yard of one review token.
#[derive(Debug, Serialize, Deserialize)]
#[must_use]
pub struct Confirmed {
    /// [`Recheck::Unchanged`] only when the yard was as the token says up to the rename that
    /// removed it. Otherwise the most telling reason why it stays.
    pub answer: Recheck,
    /// The last run of the yard, whose log stays.
    pub last_run: Option<String>,
    pub retention: Retention,
}

/// How long the look at the yard and the short look before its removal may take together.
/// The service has 300 seconds, and the rest is for the removal itself.
const CONFIRM_TIME: Duration = Duration::from_secs(240);

/// Removes the yard of a review token, for the offline service, which has taken the lock with
/// [`yards::lock_yard_as_it_is`]. Under this one lock: the same inspection as for the list, with the
/// whole fingerprint, its comparison with the token, and in the last step of [`remove`], under the
/// lock of the catalog, the [`NEAREST`] entries with the look for writers once more. Only if they are
/// as before the inspection, the yard loses its name.
pub(crate) fn remove_reviewed(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    limits: &YardLimits,
    nono: &KeptNono,
    token: &ReviewToken,
) -> Confirmed {
    let end = Instant::now() + CONFIRM_TIME;
    let look = |layout: &YardLayout, _: &YardLock| {
        look_with_scratch(layout, limits, nono, true, &paths.runtime_dir)
    };
    confirm(
        paths,
        project,
        layout,
        lock,
        token,
        end,
        &ask_systemd,
        look,
        || (),
    )
}

/// `meanwhile` runs between the long and the short look, so that a test can change the yard there.
#[allow(clippy::too_many_arguments)]
fn confirm(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    token: &ReviewToken,
    end: Instant,
    ask: Ask,
    look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
    meanwhile: impl FnOnce(),
) -> Confirmed {
    let within = || TreeLimits {
        time: end
            .saturating_duration_since(Instant::now())
            .min(TREE_LIMITS.time),
        ..TREE_LIMITS
    };
    let nearest = |yard: &File, lock: &YardLock| {
        Tree::within(
            yard,
            lock,
            review_storage(layout),
            within(),
            Reach::Nearest(NEAREST),
        )
    };
    // From before the long look, so that nothing falls between the two.
    let before = its_folder(layout, &lock).map(|yard| nearest(&yard, &lock));
    let now = gather(project, layout, &lock, ask, within(), look);
    let answer = judge(token, &now);
    let found = now.found;
    let keep = Keep {
        owned: now.owned,
        ..Keep::default()
    };
    let last_run = found.stopped.as_ref().map(|stop| stop.run.as_str().into());
    if answer != Recheck::Unchanged {
        return Confirmed {
            answer,
            last_run,
            retention: Retention::Kept(found.reasons),
        };
    }
    let mut answer = Recheck::Unchanged;
    let mut meanwhile = Some(meanwhile);
    let (retention, refused) = commit(
        paths,
        project,
        layout,
        lock,
        keep,
        end,
        |yard, lock, keep| {
            meanwhile.take().into_iter().for_each(|work| work());
            let (why, error) = match nearest(yard, lock) {
                Err(e) if e.late => (Recheck::OutOfTime, e.why),
                Err(e) => (Recheck::Unreadable, e.why),
                Ok(Tree {
                    written: Some(written),
                    ..
                }) => {
                    answer = Recheck::StillWriting;
                    keep.push(KeepKind::Writing, None, 1, Some(written));
                    return Err(refuse("A program writes into the yard."));
                }
                Ok(now) => match &before {
                    Ok(Ok(before)) if before.digest == now.digest => return Ok(()),
                    _ => {
                        answer = Recheck::ChangedFiles;
                        keep.add(KeepKind::ChangedMeanwhile, None, 1);
                        return Err(refuse("The yard changed."));
                    }
                },
            };
            answer = why;
            keep.error(KeepKind::Unreadable, None, &error);
            Err(error)
        },
    );
    if let (Retention::Kept(_), Recheck::Unchanged) = (&retention, answer) {
        // [`remove`] refused before its last step: another command has the catalog or the
        // temporary name, or the yard is not the one that was looked at.
        answer = match refused {
            Some(RefusalKind::YardBusy) => Recheck::Busy,
            Some(RefusalKind::UnlandedCommits) => Recheck::ChangedFiles,
            _ => Recheck::Unreadable,
        };
    }
    Confirmed {
        answer,
        last_run,
        retention,
    }
}

/// The review storage of a yard, which must be a private folder of the owner like the yard.
fn review_storage(layout: &YardLayout) -> SandyardResult<Option<File>> {
    let review = optional_anchor(&layout.review_repo_dir)?;
    if let Some(review) = &review {
        private(review)?;
    }
    Ok(review)
}

/// `look` is what Git says about every copy, and `ask` what systemd says about a run. The lock is
/// held from the first look to the last.
fn inspect_locked(
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    ask: Ask,
    look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
) -> Inspection {
    let Gathered {
        mut found,
        no_work,
        delivers,
        ..
    } = gather(project, layout, lock, ask, TREE_LIMITS, look);
    // Only the list needs the sizes. The decision about the token has already been made.
    let details = checkpoint::ignored_for_prune(layout, no_work, &delivers);
    if !details.is_empty() {
        // Count the copies below on their own lines, leaving all other checkpoints together.
        found.reasons.retain_mut(|reason| {
            if reason.kind == KeepKind::Checkpoint {
                reason.count -= details.len() as u64;
            }
            reason.count > 0
        });
        found
            .reasons
            .extend(details.into_iter().map(|detail| KeepReason {
                kind: KeepKind::Checkpoint,
                copy: None,
                count: 1,
                detail: Some(detail),
            }));
    }
    found
}

/// An inspection, and whether a limit of time ended a part of it.
struct Gathered {
    found: Inspection,
    late: bool,
    no_work: Vec<Kept>,
    /// The old copies that can hold the last copy of a delivery, see [`checkpoint::MAY_DELIVER`].
    delivers: BTreeSet<String>,
    owned: Vec<witness::Claim>,
}

/// The one inspection for the list and for the check of its token.
fn gather(
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: &YardLock,
    ask: Ask,
    limits: TreeLimits,
    look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
) -> Gathered {
    let mut keep = Keep::default();
    let mut found = Inspection {
        instance: None,
        stopped: None,
        reasons: vec![],
        token: None,
    };
    let yard = match its_folder(layout, lock) {
        Ok(yard) => yard,
        Err(e) => {
            keep.error(KeepKind::Unreadable, None, &e);
            found.reasons = keep.reasons;
            return Gathered {
                found,
                late: false,
                no_work: vec![],
                delivers: BTreeSet::new(),
                owned: vec![],
            };
        }
    };
    // A normal end empties `.lock`, so the run that the record names is asked about as well.
    match last_run_goes_on_with(&yard, ask) {
        Ok(false) => (),
        Ok(true) => keep.add(KeepKind::Running, None, 1),
        Err(e) => keep.error(KeepKind::Unreadable, None, &e),
    }
    let expected: Vec<String> = match yards::history(&yard) {
        Ok(history) => {
            found.instance = Some(history.instance);
            if let Some(why) = history.uncertain {
                keep.push(KeepKind::UncertainHistory, None, 1, Some(why.into()));
            }
            // Without a record no copy is expected, so every copy is a reason of its own.
            let record = history.record.map(|r| (r.stopped, r.copies));
            let (stopped, copies) = record.unwrap_or_default();
            found.stopped = stopped.filter(|_| history.uncertain.is_none());
            copies.into_iter().collect()
        }
        Err(e) => {
            keep.error(KeepKind::UncertainHistory, None, &e);
            vec![]
        }
    };
    let names = expected;
    let expected: Vec<_> = names.iter().map(|copy| &**copy).collect();
    let before = keep.examine(layout, lock, &yard, &expected, look);
    // What cannot be read any more has changed as well. A first look that failed has its reason.
    if let Ok(before) = &before
        && !Print::of(&yard, Reach::Whole).is_ok_and(|now| now == *before)
    {
        keep.add(KeepKind::ChangedMeanwhile, None, 1);
    }
    // After the look, so that the token holds what the look has seen.
    let mut late = false;
    let tree = Tree::of(&yard, lock, review_storage(layout), limits);
    match &tree {
        Ok(tree) => {
            if let Some(written) = &tree.written {
                keep.push(KeepKind::Writing, None, 1, Some(written.clone()));
            }
        }
        Err(e) => {
            late = e.late;
            keep.error(KeepKind::Unreadable, None, &e.why);
        }
    }
    if keep.reasons.is_empty()
        && let (Some(instance), Some(stop), Ok(tree)) = (&found.instance, &found.stopped, &tree)
    {
        match token_of(project, layout, instance, stop, &expected, lock, tree) {
            Ok(token) => found.token = Some(token.to_string()),
            Err(e) => keep.error(KeepKind::Unreadable, None, &e),
        }
    }
    found.reasons = keep.reasons;
    Gathered {
        found,
        late,
        no_work: keep.no_work,
        delivers: keep.delivers,
        owned: keep.owned,
    }
}

// ------------------------------------------------------------------ the review token

/// The first part of every token. A new kind of digest gets a new one, and every older token
/// then is malformed.
const TOKEN_VERSION: &str = "v1";
/// The first field of the digest.
const TOKEN_TAG: &[u8] = b"sandyard review token v1";
/// No token is longer.
const MAX_TOKEN: usize = 160;

/// What the list gives for each yard that could go, and what a removal checks again under the lock
/// of the yard: its ID, the end of its last stop, and a digest over all that the token stands for.
///
/// The digest covers, each with its length: the project, the name of the yard, its ID, its last
/// stop (run and time), the copies that it must have in order, the stamp of its lock file and
/// [`Tree`]. It covers no age, so that two lists one after the other give the same token as long
/// as nothing changed. The end of the stop is also there in clear, only to say why a token is old.
/// A token grants nothing: it only prevents that a removal hits something else than what the
/// owner has seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewToken {
    instance: String,
    stopped_ms: u64,
    digest: [u8; 32],
}

impl ReviewToken {
    /// The ID of the yard that the token is about.
    pub fn instance(&self) -> &str {
        &self.instance
    }
}

impl fmt::Display for ReviewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TOKEN_VERSION}.{}.{}.", self.instance, self.stopped_ms)?;
        self.digest.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl std::str::FromStr for ReviewToken {
    type Err = Refusal;

    /// Only exactly the form that [`fmt::Display`] writes.
    fn from_str(text: &str) -> Result<Self, Refusal> {
        let wrong = || Refusal::new(RefusalKind::InvalidCommand, "This is no review token.");
        let hex = |part: &str, len| {
            part.len() == len && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if text.len() > MAX_TOKEN {
            return Err(wrong());
        }
        let mut parts = text.split('.');
        let (Some(TOKEN_VERSION), Some(instance), Some(stopped), Some(digest), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(wrong());
        };
        let stopped_ms: u64 = match stopped.bytes().all(|b| b.is_ascii_digit()) {
            true => stopped.parse().map_err(|_| wrong())?,
            false => return Err(wrong()),
        };
        if !hex(instance, 32) || !hex(digest, 64) || stopped_ms.to_string() != stopped {
            return Err(wrong());
        }
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(digest.as_bytes().chunks(2)) {
            let pair = str::from_utf8(pair).map_err(|_| wrong())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| wrong())?;
        }
        Ok(Self {
            instance: instance.into(),
            stopped_ms,
            digest: bytes,
        })
    }
}

/// One field of a digest, with its length before it.
fn field(all: &mut Sha256, bytes: &[u8]) {
    all.update((bytes.len() as u64).to_le_bytes());
    all.update(bytes);
}

fn token_of(
    project: &ProjectIdentity,
    layout: &YardLayout,
    instance: &str,
    stop: &yards::Stop,
    copies: &[&str],
    lock: &YardLock,
    tree: &Tree,
) -> SandyardResult<ReviewToken> {
    let stamp = serde_json::to_vec(&Stamp::of(lock)?).map_err(|e| refuse(e.to_string()))?;
    let mut copies = copies.to_vec();
    copies.sort_unstable();
    let mut all = Sha256::new();
    field(&mut all, TOKEN_TAG);
    field(&mut all, project.project_id.as_bytes());
    field(&mut all, project.git_common_dir.as_os_str().as_bytes());
    field(&mut all, layout.yard_id.as_str().as_bytes());
    field(&mut all, instance.as_bytes());
    field(&mut all, stop.run.as_str().as_bytes());
    field(&mut all, &stop.ended_unix_ms.to_le_bytes());
    field(&mut all, &(copies.len() as u64).to_le_bytes());
    for copy in copies {
        field(&mut all, copy.as_bytes());
    }
    field(&mut all, &stamp);
    field(&mut all, &tree.digest);
    Ok(ReviewToken {
        instance: instance.into(),
        stopped_ms: stop.ended_unix_ms,
        digest: all.finalize().into(),
    })
}

/// What the check of a token under the lock of the yard says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recheck {
    /// The yard is still exactly what the token stands for, and nothing speaks against removing it.
    Unchanged,
    /// Another yard has taken the place in which the yard with this ID was found.
    Replaced,
    /// No yard has this ID any more. It was removed, or a new yard has taken its name, which has
    /// another ID.
    Gone,
    /// A run has had the yard since.
    StartedAgain,
    /// Something in the yard, its home or its review storage is not as it was.
    ChangedFiles,
    /// The yard has a checkpoint now.
    NewCheckpoint,
    /// A run or another command uses the yard, or it cannot be seen for certain that none does.
    Busy,
    /// A program has a file of the yard or its review storage open for writing, or mapped to
    /// share what it writes.
    StillWriting,
    /// Something gives no clear answer.
    Unreadable,
    /// A limit of time ended the check.
    OutOfTime,
    /// The owner ended the check with Ctrl-C before the removal began.
    Stopped,
}

/// The answer, with every reason to keep the yard that the check found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rechecked {
    pub answer: Recheck,
    pub reasons: Vec<KeepReason>,
}

impl Rechecked {
    /// The check could not begin, or not end.
    pub(crate) fn failed(e: &Refusal) -> Self {
        let kind = locking(e);
        let mut keep = Keep::default();
        keep.error(kind, None, e);
        let answer = match kind {
            KeepKind::Running => Recheck::Busy,
            _ if e.code == OUT_OF_TIME => Recheck::OutOfTime,
            _ => Recheck::Unreadable,
        };
        Self {
            answer,
            reasons: keep.reasons,
        }
    }

    /// No inspection took place, for this reason.
    pub(crate) fn without_look(answer: Recheck, kind: KeepKind, detail: &str) -> Self {
        let mut keep = Keep::default();
        keep.push(kind, None, 1, Some(detail.into()));
        Self {
            answer,
            reasons: keep.reasons,
        }
    }
}

/// The most telling reason why the fresh inspection does not match the token. Only an equal digest
/// over freshly read facts, without any reason to keep the yard, is unchanged.
fn judge(token: &ReviewToken, now: &Gathered) -> Recheck {
    use KeepKind::*;
    let found = &now.found;
    let has = |kinds: &[KeepKind]| found.reasons.iter().any(|r| kinds.contains(&r.kind));
    match &found.instance {
        Some(instance) if *instance != token.instance => return Recheck::Replaced,
        _ => (),
    }
    if has(&[Writing]) {
        return Recheck::StillWriting;
    }
    if has(&[Running]) {
        return Recheck::Busy;
    }
    if now.late {
        return Recheck::OutOfTime;
    }
    if let Some(stop) = &found.stopped
        && stop.ended_unix_ms != token.stopped_ms
    {
        return Recheck::StartedAgain;
    }
    if has(&[Checkpoint, UnclearCheckpoint]) {
        return Recheck::NewCheckpoint;
    }
    // Such a yard gets no token, so each of these has come since. An empty folder in the place of a
    // copy cannot be read as well, but that is not the news.
    if has(&[ExtraCopy, MissingCopy, UnknownEntry]) {
        return Recheck::ChangedFiles;
    }
    if found.instance.is_none() || found.stopped.is_none() || has(&[Unreadable, UncertainHistory]) {
        return Recheck::Unreadable;
    }
    match &found.token {
        Some(fresh) if found.reasons.is_empty() && *fresh == token.to_string() => {
            Recheck::Unchanged
        }
        _ => Recheck::ChangedFiles,
    }
}

fn locking(e: &Refusal) -> KeepKind {
    match e.kind {
        RefusalKind::YardBusy => KeepKind::Running,
        _ => KeepKind::Unreadable,
    }
}

/// `look` is what Git says about every copy. `meanwhile` is as for [`confirm`].
#[allow(clippy::too_many_arguments)]
fn decide(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    expected: &[&str],
    until: Instant,
    look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
    meanwhile: impl FnOnce(),
) -> Retention {
    let mut keep = Keep::default();
    let yard = match its_folder(layout, &lock) {
        Ok(yard) => yard,
        // Without the right lock nothing may be looked at.
        Err(e) => {
            keep.error(KeepKind::Unreadable, None, &e);
            return Retention::Kept(keep.reasons);
        }
    };
    // Once is enough: only a start can bring a run back, and it needs the lock that is held here.
    keep.run(&yard);
    if let Err(e) = yards::check_record(&yard) {
        keep.error(KeepKind::Unreadable, None, &e);
    }
    // From before the long look, so that nothing falls between the two.
    let nearest = Print::of(&yard, Reach::Nearest(NEAREST));
    let before = keep.examine(layout, &lock, &yard, expected, look);
    // Without the first look there is a reason already.
    if let Ok(before) = &before
        && !Print::of(&yard, Reach::Whole).is_ok_and(|now| now == *before)
    {
        keep.add(KeepKind::ChangedMeanwhile, None, 1);
    }
    if !keep.reasons.is_empty() {
        return Retention::Kept(keep.reasons);
    }
    let mut meanwhile = Some(meanwhile);
    let (retention, _) = commit(
        paths,
        project,
        layout,
        lock,
        keep,
        until,
        |yard, _, keep| {
            meanwhile.take().into_iter().for_each(|work| work());
            match (&nearest, Print::of(yard, Reach::Nearest(NEAREST))) {
                (Ok(before), Ok(now)) if *before == now => Ok(()),
                _ => {
                    keep.add(KeepKind::ChangedMeanwhile, None, 1);
                    Err(refuse("The yard changed."))
                }
            }
        },
    );
    retention
}

/// The one removal after a decision, for `run --rm`, `delete` and `prune --yes`: [`remove`], whose
/// `last` step sees the yard under the lock of the catalog right before it loses its name. It must be
/// short, because no other yard can start meanwhile. A reason that `last` adds to `keep` stays with
/// the yard. Also gives the kind of a refusal of [`remove`] itself, which keeps the yard as well.
///
/// What the look has counted as the owner's must still be on a branch or a tag, see [`witness`]. The
/// search for them has time `until`.
fn commit(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    layout: &YardLayout,
    lock: YardLock,
    mut keep: Keep,
    until: Instant,
    mut last: impl FnMut(&File, &YardLock, &mut Keep) -> SandyardResult<()>,
) -> (Retention, Option<RefusalKind>) {
    let mut held = witness::Held::new(std::mem::take(&mut keep.owned), until, true);
    let removed = remove(
        paths,
        project,
        layout,
        lock,
        false,
        Some(&mut held),
        |yard, lock| last(yard, lock, &mut keep),
    );
    match removed {
        Ok(()) => (Retention::Removed, None),
        // Every other error comes before the yard has lost its name.
        Err(e) if e.code == "not-all-deleted" => (Retention::NotAllRemoved(e), None),
        // A landing or a delivery has gone from the owner's branches and tags meanwhile.
        Err(e) if e.kind == RefusalKind::UnlandedCommits => {
            keep.error(KeepKind::ChangedMeanwhile, None, &e);
            (Retention::Kept(keep.reasons), Some(e.kind))
        }
        Err(e) => {
            if keep.reasons.is_empty() {
                keep.error(KeepKind::RemovalRefused, None, &e);
            }
            (Retention::Kept(keep.reasons), Some(e.kind))
        }
    }
}

/// The folder of the yard, if this is its lock and the yard is finished.
fn its_folder(layout: &YardLayout, lock: &YardLock) -> SandyardResult<File> {
    if layout.staging_dir.is_some() {
        return Err(refuse("The first start of this yard is not finished."));
    }
    let yard = anchor(&layout.yard_dir)?;
    let held = File::from(lock.as_fd().try_clone_to_owned().map_err(error)?);
    if inode(&child(&yard, Path::new(".lock")).map_err(error)?)? != inode(&held)? {
        return Err(refuse("The yard was replaced."));
    }
    Ok(yard)
}

// ------------------------------------------------------------------ the reasons

#[derive(Default)]
struct Keep {
    reasons: Vec<KeepReason>,
    no_work: Vec<Kept>,
    delivers: BTreeSet<String>,
    /// What the look has counted as the owner's.
    owned: Vec<witness::Claim>,
}

impl Keep {
    fn add(&mut self, kind: KeepKind, copy: Option<&KeptCopy>, count: u64) {
        self.push(kind, copy, count, None);
    }

    fn error(&mut self, kind: KeepKind, copy: Option<&KeptCopy>, e: &Refusal) {
        self.push(kind, copy, 1, Some(reason(e)));
    }

    fn named(&mut self, kind: KeepKind, copy: Option<&KeptCopy>, name: &OsStr) {
        self.found(kind, copy, &Found(1, Some(name.into())));
    }

    fn found(&mut self, kind: KeepKind, copy: Option<&KeptCopy>, Found(n, first): &Found) {
        let shown = |name: &PathBuf| escape_untrusted(name.as_os_str().as_bytes(), MAX_NAME);
        let first = first.as_ref().map(|name| format!("\"{}\"", shown(name)));
        self.push(kind, copy, *n, first);
    }

    /// Keep errors and missing landings separate from the ordinary counts.
    fn push(&mut self, kind: KeepKind, copy: Option<&KeptCopy>, n: u64, detail: Option<String>) {
        if n == 0 {
            return;
        }
        let same = |r: &&mut KeepReason| {
            r.kind == kind
                && r.copy.as_ref() == copy
                && !matches!(kind, KeepKind::Unreadable | KeepKind::Unlanded)
        };
        if let Some(reason) = self.reasons.iter_mut().find(same) {
            reason.count += n;
            return;
        }
        self.reasons.push(KeepReason {
            kind,
            copy: copy.cloned(),
            count: n,
            detail,
        });
    }

    fn run(&mut self, yard: &File) {
        match is_running(yard) {
            Ok(false) => (),
            Ok(true) => self.add(KeepKind::Running, None, 1),
            Err(e) => self.error(KeepKind::Unreadable, None, &e),
        }
    }

    /// Everything in the yard and every copy, for a removal and for an inspection alike. Returns
    /// what the kernel noted about the yard before the first look.
    fn examine(
        &mut self,
        layout: &YardLayout,
        lock: &YardLock,
        yard: &File,
        expected: &[&str],
        look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
    ) -> SandyardResult<Print> {
        let before = Print::of(yard, Reach::Whole);
        if let Err(e) = &before {
            self.error(KeepKind::Unreadable, None, e);
        }
        let copies = match entries(yard) {
            Ok(names) => self.entries(layout, &names, expected),
            Err(e) => {
                self.error(KeepKind::Unreadable, None, &e);
                vec![]
            }
        };
        let seen = look(layout, lock).unwrap_or_else(|e| {
            self.error(KeepKind::Unreadable, None, &e);
            vec![]
        });
        for copy in &copies {
            self.copy(copy, expected, &seen);
        }
        before
    }

    /// Only what Sandyard itself puts into a yard may be there. Returns its copies.
    fn entries(
        &mut self,
        layout: &YardLayout,
        names: &[OsString],
        expected: &[&str],
    ) -> Vec<YardLayout> {
        let mut copies = vec![];
        let mut needed: BTreeSet<&str> = expected.iter().copied().collect();
        // A look writes no folder, and what somebody has put into one can be work.
        let is_file = |name: &str| {
            let there = fs::symlink_metadata(layout.yard_dir.join(name));
            there.is_ok_and(|there| there.is_file())
        };
        for name in names {
            let known = name.to_str().unwrap_or_default();
            // Earlier checksums are for warnings only. They say nothing about the files
            // that are still in the copy, or even whether there still is a copy.
            let earlier = known
                .strip_prefix('.')
                .and_then(|s| s.split_once(".admitted-"));
            if let Some((copy, digest)) = earlier
                && copy.starts_with("copy-")
                && !copy.contains('.')
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            match known.split_once('.') {
                _ if [".lock", "identity", yards::RECORD, "home", "rules.toml"]
                    .contains(&known) => {}
                // A waited task writes `task-stop` via `.task-stop.new`; neither holds user work.
                _ if known == yards::TASK_STOP && is_file(known) => {}
                _ if known == yards::TASK_STOP_TMP && is_file(known) => {}
                // The states that had these numbers are gone, or they are in the folder below.
                _ if known == checkpoint::LAST_NUMBER => {}
                _ if known == checkpoint::CHECKPOINTS_DIR => self.checkpoints(layout),
                None if known.starts_with("copy-") => copies.push(YardLayout {
                    copy_dir: layout.yard_dir.join(known),
                    copy_meta_file: layout.yard_dir.join(format!("{known}.json")),
                    ..layout.clone()
                }),
                Some((copy, "json" | "admitted")) if copy.starts_with("copy-") => {
                    needed.insert(copy);
                }
                Some((copy, siblings::NOTE | record::NOTE))
                    if copy.starts_with("copy-") && is_file(known) =>
                {
                    needed.insert(copy);
                }
                // A look or a test was killed while it wrote its note, which holds no work.
                Some(("", rest)) if is_half_a_note(rest) && is_file(known) => {}
                _ => self.named(KeepKind::UnknownEntry, None, name),
            }
        }
        for folder in needed {
            if !names.iter().any(|name| name == folder) {
                let note = layout.yard_dir.join(format!("{folder}.json"));
                let meta = yards::read_copy_metadata(&note).ok();
                let folder = escape_untrusted(folder.as_bytes(), MAX_NAME);
                let copy = KeptCopy::of(folder, meta.as_ref());
                self.add(KeepKind::MissingCopy, Some(&copy), 1);
            }
        }
        copies
    }

    /// The folder is there, so it is a reason in any case.
    fn checkpoints(&mut self, layout: &YardLayout) {
        let mut lost = String::new();
        match checkpoint::checkpoint_summary(layout, &mut lost) {
            // Also the old copies that a start has kept, whatever they hold. Nobody asks the owner here.
            // Those with work stay until the owner acts, so they are what fills a disk over the weeks.
            Ok(Some(saved)) => {
                let named = saved.old_work.iter().take(MAX_OLD_COPIES).map(Kept::named);
                let mut named: Vec<_> = named.collect();
                let more = saved.old_work.len() - named.len();
                if more > 0 {
                    named.push(count(more as u64, "more old copy", "more old copies"));
                }
                let detail = saved
                    .old_work
                    .first()
                    .map(|first| match saved.delivers.contains(first.id()) {
                        true => format!(
                            "{}.{lost} Old copy {} {}",
                            named.join("; "),
                            first.id(),
                            checkpoint::MAY_DELIVER
                        ),
                        false => format!(
                            "{}.{lost} This command deletes {} for good: {}",
                            named.join("; "),
                            first.id(),
                            first.give_up(layout)
                        ),
                    })
                    .or_else(|| (!lost.is_empty()).then(|| lost.trim_start().to_owned()));
                self.push(KeepKind::Checkpoint, None, saved.all, detail);
                self.no_work = saved.no_work;
                self.delivers = saved.delivers;
            }
            Ok(None) => {
                let preview =
                    crate::printed::here_for("sandyard delete --dry-run", &layout.yard_id);
                let advice = format!(
                    "After removing the last old copy, run `{preview}` \
                     to clear the empty folder under the yard lock. Then list the yards again."
                );
                self.push(KeepKind::UnclearCheckpoint, None, 1, Some(advice));
            }
            Err(e) => self.error(KeepKind::UnclearCheckpoint, None, &e),
        }
        match checkpoint::unfinished_entries(layout) {
            Ok(n) => self.add(KeepKind::UnclearCheckpoint, None, n),
            Err(e) => self.error(KeepKind::UnclearCheckpoint, None, &e),
        }
    }

    fn copy(&mut self, layout: &YardLayout, expected: &[&str], seen: &[Seen]) {
        let folder = file_name(&layout.copy_dir);
        let found = seen.iter().find(|s| s.copy == folder);
        let look = found.map(|s| &s.look);
        let head = found.and_then(|s| s.head.as_deref());
        let meta = yards::read_copy_metadata(&layout.copy_meta_file);
        let is_expected = expected.contains(&&*folder);
        let copy = KeptCopy::of(folder, meta.as_ref().ok());
        let copy = Some(&copy);
        if let (
            Some(Seen {
                look: Ok(_), owned, ..
            }),
            Ok(meta),
        ) = (found, &meta)
        {
            match witness::Claim::all(meta, owned) {
                Ok(claims) => self.owned.extend(claims),
                Err(e) => self.error(KeepKind::Unreadable, copy, &e),
            }
        }
        self.add(KeepKind::ExtraCopy, copy, (!is_expected).into());
        let unreadable = KeepKind::Unreadable;
        match look {
            Some(Ok(look)) => {
                self.look(look, copy);
                // Recheck the current record under the lock, even after a clean look.
                // History is for reports and says nothing about the present copy.
                match admit::read_admissions(layout) {
                    Ok(current) => {
                        let extra = (current.len() as u64).saturating_sub(look.admitted);
                        self.add(KeepKind::Admitted, copy, extra);
                    }
                    Err(e) => self.error(unreadable, copy, &e),
                }
            }
            Some(Err(e)) => self.error(unreadable, copy, e),
            None => self.error(unreadable, copy, &refuse("Git did not look into it.")),
        }
        if let Err(e) = self.git_folder(layout, copy) {
            self.error(unreadable, copy, &e);
        }
        let files = meta.and_then(|meta| {
            let reviewed = meta.reviewed_commit.as_ref();
            let reviewed = reviewed.filter(|tip| **tip != meta.base_commit);
            let landed = reviewed.filter(|_| land::is_landed(&meta).unwrap_or(false));
            if meta.landing_unsure.is_some() && land::check_sure([&meta]).is_err()
                || landed.is_none() && (reviewed.is_some() || meta.landing_started.is_some())
            {
                self.add(KeepKind::ReviewNotLanded, copy, 1);
            }
            let files = compare(layout, &meta, landed.unwrap_or(&meta.base_commit), false)?;
            let same = files == Files::default()
                || files.repositories.0 == 0 && delivered(layout, &meta, head);
            Ok(if same { Files::default() } else { files })
        });
        match files {
            Ok(files) => {
                self.found(KeepKind::NestedRepository, copy, &files.repositories);
                self.found(KeepKind::NotAsCommitted, copy, &files.different);
            }
            Err(e) => self.error(unreadable, copy, &e),
        }
    }

    fn look(&mut self, look: &Look, copy: Option<&KeptCopy>) {
        let before = self.reasons.len();
        if !look.deliveries.is_empty() {
            self.push(
                KeepKind::Delivery,
                copy,
                look.deliveries.len() as u64,
                Some(look.deliveries.join("; ")),
            );
        }
        for (kind, n) in [
            (KeepKind::Unlanded, look.commits),
            (KeepKind::Unnamed, look.unnamed),
            (KeepKind::Lost, look.lost),
            (KeepKind::Staged, look.staged),
            (KeepKind::Unstaged, look.unstaged),
            (KeepKind::Untracked, look.new),
            (KeepKind::Hidden, look.hidden),
            (KeepKind::Ignored, look.ignored),
            (KeepKind::Admitted, look.admitted),
            (KeepKind::UnfinishedOperation, look.unfinished.into()),
            (KeepKind::Worktree, look.worktrees.count() as u64),
        ] {
            self.add(kind, copy, n);
        }
        if let Some(gone) = &look.taken_back {
            if let Some(commits) = gone.commits
                && gone.state != land::GoneState::Unknown
            {
                self.push(KeepKind::Unlanded, copy, commits, Some(gone.advice()));
            } else {
                self.error(KeepKind::Unreadable, copy, &refuse(gone.advice()));
            }
        }
        // [`compare`] counts the repositories inside the copy, and names the first one.
        let nothing = Look {
            nested: look.nested,
            ..Default::default()
        };
        // Whatever else a look may say one day.
        if self.reasons.len() == before && *look != nothing {
            let e = refuse("Git has found something that is not known here.");
            self.error(KeepKind::Unreadable, copy, &e);
        }
    }

    /// Git says nothing about what lies in its own folder.
    fn git_folder(&mut self, layout: &YardLayout, copy: Option<&KeptCopy>) -> SandyardResult<()> {
        let folder = child(&anchor(&layout.copy_dir)?, Path::new(".git")).map_err(error)?;
        if !folder.metadata().map_err(error)?.is_dir() {
            return Err(refuse("The Git folder of the copy is no folder."));
        }
        for name in entries(&folder)? {
            let known = name.to_str().unwrap_or_default();
            if crate::work::UNFINISHED.contains(&known) || ORDINARY.contains(&known) {
                // The look has counted the first ones.
            } else if OPERATIONS.iter().any(|start| known.starts_with(start)) {
                self.named(KeepKind::UnfinishedOperation, copy, &name);
            } else {
                self.named(KeepKind::UnknownEntry, copy, &name);
            }
        }
        Ok(())
    }
}

/// Whether [`yards::replace`] has left this for the note of a look or of a test. The dot at the beginning is
/// cut off.
fn is_half_a_note(name: &str) -> bool {
    let note = name.strip_suffix(".new").and_then(|n| n.split_once('.'));
    note.is_some_and(|(copy, end)| {
        copy.starts_with("copy-") && [siblings::NOTE, record::NOTE].contains(&end)
    })
}

/// What Git and the wall put into a Git folder when nothing is unfinished. The look reads what these
/// hold, or they hold no work. A commit that one of them names is counted as an object.
const ORDINARY: [&str; 22] = [
    "HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "AUTO_MERGE",
    "COMMIT_EDITMSG",
    "EDIT_DESCRIPTION",
    "REBASE_HEAD",
    "branches",
    "commondir",
    "config",
    "config.worktree",
    "description",
    "gc.log",
    "hooks",
    "index",
    "info",
    "logs",
    "objects",
    "packed-refs",
    "refs",
    "shallow",
    "worktrees",
];

/// The beginnings of the names that Git uses in the middle of something, beyond the known five.
const OPERATIONS: [&str; 7] = [
    "BISECT_",
    "MERGE_",
    "NOTES_MERGE_",
    "SQUASH_MSG",
    "index.lock",
    "sequencer",
    "HEAD.lock",
];

// ------------------------------------------------------------------ the last run

/// Whether something of the last run is still there. Its name is in the lock file, and only a service
/// of that name can hold programs of the agent.
fn is_running(yard: &File) -> SandyardResult<bool> {
    is_running_with(yard, &ask_systemd)
}

/// What systemd answers about a run, or the question.
type Ask<'a> = &'a dyn Fn(&RunId) -> SandyardResult<String>;

fn is_running_with(yard: &File, ask: Ask) -> SandyardResult<bool> {
    let lock = child(yard, Path::new(".lock")).map_err(error)?;
    yards::regular(&lock)?;
    let mut name = String::new();
    File::open(pinned(&lock))
        .and_then(|file| file.take(200).read_to_string(&mut name))
        .map_err(error)?;
    if name.is_empty() {
        return Ok(false);
    }
    goes_on(&RunId::new(name)?, ask)
}

/// Whether systemd still has anything of `run`: a unit that has not ended, or programs in its
/// group. An unclear answer is an error, and the yard stays.
fn goes_on(run: &RunId, ask: Ask) -> SandyardResult<bool> {
    has_ended(&ask(run)?).map(|ended| !ended)
}

fn ask_systemd(run: &RunId) -> SandyardResult<String> {
    let answer = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "5", "/usr/bin/systemctl", "--user", "show"])
        .args(["--property=ActiveState", "--property=ControlGroup"])
        .arg(unit_name_for_run(run))
        .env("LC_ALL", "C")
        .output()
        .map_err(error)?;
    match answer.status.success() {
        true => Ok(String::from_utf8_lossy(&answer.stdout).into_owned()),
        false => Err(crate::service::with_the_reason(
            refuse("systemd did not say whether the last run has ended."),
            &answer.stderr,
        )),
    }
}

/// For a preview or a confirmation of removal. A normal end leaves `.lock` empty, so the run that
/// the record of the yard names is asked about as well. `true` or an error keeps the yard.
pub fn last_run_goes_on(yard: &File) -> SandyardResult<bool> {
    last_run_goes_on_with(yard, &ask_systemd)
}

fn last_run_goes_on_with(yard: &File, ask: Ask) -> SandyardResult<bool> {
    if is_running_with(yard, ask)? {
        return Ok(true);
    }
    match yards::history(yard)?.last_run() {
        Some(run) => goes_on(run, ask),
        None => Ok(false),
    }
}

/// What `systemctl show` says about a service. It can have ended and still have programs.
fn has_ended(answer: &str) -> SandyardResult<bool> {
    let value = |key| answer.lines().find_map(|line| line.strip_prefix(key));
    let group = match (value("ActiveState="), value("ControlGroup=")) {
        (Some("inactive" | "failed"), Some(group)) => group,
        (Some(_), Some(_)) => return Ok(false),
        _ => {
            return Err(refuse(
                "systemd did not say whether the last run has ended.",
            ));
        }
    };
    if group.is_empty() {
        return Ok(true);
    }
    // populated covers descendants too, including main and the cleanup in .control.
    match fs::read_to_string(format!("/sys/fs/cgroup{group}/cgroup.events")) {
        Ok(events) => Ok(events.lines().any(|line| line == "populated 0")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(error(e)),
    }
}

// ------------------------------------------------------------------ the whole tree and its writers

/// The limits of one look at the whole tree of a yard.
#[derive(Debug, Clone, Copy)]
struct TreeLimits {
    /// Entries of the yard and its review storage together.
    entries: u64,
    time: Duration,
}

const TREE_LIMITS: TreeLimits = TreeLimits {
    entries: 2_000_000,
    time: Duration::from_secs(120),
};

/// So many entries of a folder, the nearest to its top, are looked at under the lock of the catalog.
/// A start waits two seconds for that lock.
const NEAREST: usize = 10_000;

/// How far a look goes.
#[derive(Debug, Clone, Copy)]
enum Reach {
    Whole,
    /// Only so many entries: all of the first level, then of the second, and so on.
    Nearest(usize),
}

impl Reach {
    /// Calls `each` as [`walk`] does.
    fn walk(
        self,
        top: &File,
        each: &mut dyn FnMut(&Path, &File, &File, &fs::Metadata) -> SandyardResult<bool>,
    ) -> SandyardResult<()> {
        match self {
            Self::Whole => walk(top, &mut PathBuf::new(), 0, each),
            Self::Nearest(limit) => walk_nearest(top, limit, NEAREST, each),
        }
    }
}

/// Of one folder it reads at most `most` names, which is never less than `left`. So a folder with millions
/// of files does not hold the lock for long.
fn walk_nearest(
    top: &File,
    mut left: usize,
    most: usize,
    each: &mut dyn FnMut(&Path, &File, &File, &fs::Metadata) -> SandyardResult<bool>,
) -> SandyardResult<()> {
    let disk = top.metadata().map_err(error)?.dev();
    let mut folders = VecDeque::from([PathBuf::new()]);
    while let Some(folder) = folders.pop_front() {
        let dir = match folder.as_os_str().is_empty() {
            true => top.try_clone(),
            false => child(top, &folder),
        };
        let dir = dir.map_err(error)?;
        for name in first_entries(&dir, most)? {
            if left == 0 {
                return Ok(());
            }
            left -= 1;
            let entry = open_in_root(&dir, Path::new(&name)).map_err(error)?;
            let info = entry.metadata().map_err(error)?;
            if info.dev() != disk {
                return Err(refuse("Another disk begins there."));
            }
            let path = folder.join(name);
            // The kernel takes no longer path at once. What lies below it is far from the top.
            let is_near = path.as_os_str().len() < libc::PATH_MAX as usize;
            if each(&path, &dir, &entry, &info)? && info.is_dir() && is_near {
                folders.push_back(path);
            }
        }
    }
    Ok(())
}

/// A look that did not end. `late` when its time was up.
#[derive(Debug)]
struct Unfinished {
    late: bool,
    why: Refusal,
}

/// What the kernel notes about every entry of the yard with its home, and of its review storage:
/// names, inodes, sizes, modes and change times, never contents. Whoever writes, makes, renames or
/// removes something, or changes its rights, changes this.
struct Tree {
    digest: [u8; 32],
    /// The first file that a program can still write into, in words.
    written: Option<String>,
}

impl Tree {
    /// `lock` is the one file that this program itself has open for writing.
    fn of(
        yard: &File,
        lock: &YardLock,
        review: SandyardResult<Option<File>>,
        limits: TreeLimits,
    ) -> Result<Self, Unfinished> {
        Self::within(yard, lock, review, limits, Reach::Whole)
    }

    fn within(
        yard: &File,
        lock: &YardLock,
        review: SandyardResult<Option<File>>,
        limits: TreeLimits,
        reach: Reach,
    ) -> Result<Self, Unfinished> {
        let end = Instant::now() + limits.time;
        let mut all = Sha256::new();
        let mut written = None;
        let mut late = false;
        let mut seen = 0u64;
        let both = || -> SandyardResult<()> {
            let held = File::from(lock.as_fd().try_clone_to_owned().map_err(error)?);
            let held = inode(&held)?;
            let mut each = |root: &str, path: &Path, entry: &File, info: &fs::Metadata| {
                seen += 1;
                if seen > limits.entries {
                    return Err(refuse(
                        "The yard has more entries than its fingerprint may cover.",
                    ));
                }
                if Instant::now() >= end {
                    late = true;
                    return Err(refuse("The time for the fingerprint of the yard is up."));
                }
                let own = (info.dev(), info.ino()) == held;
                if info.is_file() && !own && written.is_none() {
                    let name = || escape_untrusted(path.as_os_str().as_bytes(), MAX_NAME);
                    match has_writer(entry) {
                        Ok(false) => (),
                        Ok(true) => {
                            written = Some(format!(
                                "a program has \"{}\" in the {root} open for writing",
                                name()
                            ));
                        }
                        Err(e) => {
                            return Err(refuse(format!(
                                "\"{}\" in the {root}: nobody can say whether a program writes \
                                 into it: {e}",
                                name()
                            )));
                        }
                    }
                }
                // Read only now: a writer that was still there has either been found, or has
                // closed the file, and then these numbers show what it wrote.
                let info = entry.metadata().map_err(error)?;
                field(&mut all, root.as_bytes());
                field(&mut all, path.as_os_str().as_bytes());
                for number in [info.dev(), info.ino(), info.size(), u64::from(info.mode())] {
                    all.update(number.to_le_bytes());
                }
                for time in [info.ctime(), info.ctime_nsec()] {
                    all.update(time.to_le_bytes());
                }
                Ok(true)
            };
            let info = yard.metadata().map_err(error)?;
            each("yard", Path::new(""), yard, &info)?;
            reach.walk(yard, &mut |path, _, entry, info| {
                each("yard", path, entry, info)
            })?;
            let Some(review) = review? else {
                field(&mut all, b"no review");
                return Ok(());
            };
            let info = review.metadata().map_err(error)?;
            each("review storage", Path::new(""), &review, &info)?;
            reach.walk(&review, &mut |path, _, entry, info| {
                each("review storage", path, entry, info)
            })
        };
        match both() {
            Ok(()) => Ok(Self {
                digest: all.finalize().into(),
                written,
            }),
            Err(why) => Err(Unfinished { late, why }),
        }
    }
}

/// For so long a file with a writer is asked about again. A program that is being started has for a
/// moment everything open that the one that starts it has.
const WRITER_GRACE: Duration = Duration::from_millis(200);

/// Whether any program has this file open for writing, or keeps a mapping of a file that it had
/// opened for writing. The kernel counts both, and refuses a read lease while there is one. So this
/// also finds a program that nobody may look at in `/proc`. A file that cannot be opened for
/// reading, and a disk without leases, are errors.
///
/// Not found is a program that has nothing open for writing yet, for example a shell that only
/// stands in a folder of the yard.
fn has_writer(entry: &File) -> io::Result<bool> {
    let end = Instant::now() + WRITER_GRACE;
    loop {
        match lease(entry) {
            Ok(()) => return Ok(false),
            Err(e) if e.raw_os_error() != Some(libc::EAGAIN) => return Err(e),
            Err(_) if Instant::now() >= end => return Ok(true),
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Takes a read lease of the file and gives it back at once. Whoever opens the file for writing
/// between the two waits for these microseconds.
fn lease(entry: &File) -> io::Result<()> {
    /// `F_SETSIG` of the kernel, which the C library names only with `_GNU_SOURCE`.
    const F_SETSIG: libc::c_int = 10;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(pinned(entry))?;
    let set = |command, value: libc::c_int| {
        // SAFETY: the descriptor stays open for the whole call, and these commands take a number.
        match unsafe { libc::fcntl(file.as_raw_fd(), command, value) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    };
    // The kernel tells this program when somebody waits for the lease. The signal that it takes by
    // itself would end the program, and nobody sees this one.
    set(F_SETSIG, libc::SIGURG)?;
    set(libc::F_SETLEASE, libc::F_RDLCK)?;
    set(libc::F_SETLEASE, libc::F_UNLCK)
}

// ------------------------------------------------------------------ the files

/// What the kernel notes about everything in the yard but its home. Whoever writes something, makes
/// it, renames it or changes its rights changes this.
#[derive(Debug, PartialEq)]
struct Print([u8; 32]);

impl Print {
    fn of(yard: &File, reach: Reach) -> SandyardResult<Self> {
        let mut all = Sha256::new();
        reach.walk(yard, &mut |path, _, _, info| {
            if path == Path::new("home") {
                return Ok(false);
            }
            all.update(path.as_os_str().as_bytes());
            all.update([0]);
            for number in [info.dev(), info.ino(), info.nlink(), info.size()] {
                all.update(number.to_le_bytes());
            }
            all.update(info.mode().to_le_bytes());
            for time in [
                info.mtime(),
                info.mtime_nsec(),
                info.ctime(),
                info.ctime_nsec(),
            ] {
                all.update(time.to_le_bytes());
            }
            Ok(true)
        })?;
        Ok(Self(all.finalize().into()))
    }
}

#[derive(Debug, Default, PartialEq)]
struct Files {
    different: Found,
    repositories: Found,
}

/// How many, and the first of them.
#[derive(Debug, Default, PartialEq)]
struct Found(u64, Option<PathBuf>);

impl Found {
    fn add(&mut self, path: &Path) {
        self.0 += 1;
        self.1.get_or_insert_with(|| path.into());
    }
}

/// Whether everything in the copy is as in a commit that `sync` has delivered and that the owner still
/// has. Only the owner's repository and the note of the copy say which commits those are. What is not
/// clear is a no, and then the difference from the first commit stays a reason.
fn delivered(layout: &YardLayout, meta: &CopyMetadata, head: Option<&str>) -> bool {
    // The copy can point us at one older delivery, never supply a commit of its own.
    let split = meta.offers.len().saturating_sub(MAX_OFFERS);
    let (older, newest) = meta.offers.split_at(split);
    let taken = older.iter().find(|id| Some(id.as_str()) == head);
    let mut offers = taken
        .into_iter()
        .chain(newest.iter().rev())
        .map(String::as_str);
    let missing = land::unkept(meta, offers.clone());
    offers.any(|offer| {
        !missing.contains_key(offer)
            && compare(layout, meta, offer, true).is_ok_and(|files| files == Files::default())
    })
}

/// Compares everything in the copy but its Git folder with a commit in the owner's repository. No
/// filter runs, so a file that Git would convert counts as different. With `is_short`, the first
/// difference on the way is an error, so that nothing more is read.
fn compare(
    layout: &YardLayout,
    meta: &CopyMetadata,
    commit: &str,
    is_short: bool,
) -> SandyardResult<Files> {
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refuse(
            "The recorded commit of the copy is no commit number.",
        ));
    }
    let list = SafeGit::owner(&meta.place)
        .args(["ls-tree", "-r", "-z", "--full-tree", commit])
        .read()?;
    let mut committed = committed(&list)?;
    let folders: HashSet<PathBuf> = committed
        .keys()
        .flat_map(|path| path.ancestors().skip(1))
        .map(Into::into)
        .collect();
    // What the wall puts into every copy, as empty files and folders.
    let places: BTreeMap<PathBuf, ProtectedEntryKind> = wall::protected_paths_for_run(None)?
        .into_iter()
        .filter(|place| place.root == ProtectedRoot::Copy)
        .map(|place| (place.relative_path, place.kind))
        .collect();

    let mut files = Files::default();
    let copy = anchor(&layout.copy_dir)?;
    walk(
        &copy,
        &mut PathBuf::new(),
        0,
        &mut |path, dir, entry, info| {
            if path == Path::new(".git") {
                return Ok(false);
            }
            let name = path.file_name().unwrap_or_default();
            if name.eq_ignore_ascii_case(".git") {
                files.repositories.add(path);
            }
            let place = places.get(path);
            let kind = info.file_type();
            let is_same = if kind.is_dir() {
                let is_module = committed.get(path).is_some_and(|(mode, _)| mode == MODULE);
                if is_module {
                    committed.remove(path);
                }
                is_module || folders.contains(path) || place == Some(&ProtectedEntryKind::Directory)
            } else if let Some((mode, number)) = committed.remove(path) {
                if kind.is_symlink() {
                    let target = fs::read_link(pinned(dir).join(name)).map_err(error)?;
                    let target = target.as_os_str().as_bytes();
                    mode == "120000" && number == blob(target, target.len() as u64)?
                } else if kind.is_file() {
                    let runs = info.mode() & 0o100 != 0;
                    mode == if runs { "100755" } else { "100644" } && {
                        let content = File::open(pinned(entry)).map_err(error)?;
                        number == blob(content, info.len())?
                    }
                } else {
                    false
                }
            } else {
                kind.is_file() && info.len() == 0 && place == Some(&ProtectedEntryKind::File)
            };
            if !is_same && is_short {
                return Err(refuse("The copy differs from this commit."));
            }
            if !is_same {
                files.different.add(path);
            }
            Ok(true)
        },
    )?;
    // What is committed and not there. The folder of a submodule may be missing.
    committed.retain(|_, (mode, _)| mode != MODULE);
    let missing: BTreeSet<_> = committed.keys().collect();
    missing.iter().for_each(|path| files.different.add(path));
    Ok(files)
}

const MODULE: &str = "160000";

/// By the path, the mode and the number of the object.
fn committed(list: &[u8]) -> SandyardResult<HashMap<PathBuf, (String, String)>> {
    let mut all = HashMap::new();
    for entry in list.split(|b| *b == 0).filter(|entry| !entry.is_empty()) {
        // `MODE TYPE NUMBER`, a tab and the name.
        let tab = entry.iter().position(|b| *b == b'\t');
        let parts = tab.and_then(|tab| {
            let mut words = str::from_utf8(&entry[..tab]).ok()?.split(' ');
            let (mode, _, number) = (words.next()?, words.next()?, words.next()?);
            Some((&entry[tab + 1..], mode, number))
        });
        let (name, mode, number) =
            parts.ok_or_else(|| refuse("Git gives an unclear list of the committed files."))?;
        all.insert(
            Path::new(OsStr::from_bytes(name)).into(),
            (mode.into(), number.into()),
        );
    }
    Ok(all)
}

/// The number that Git gives to this content. It is no protection by itself: a file that only has the
/// same number was made for that.
fn blob(mut content: impl Read, length: u64) -> SandyardResult<String> {
    let mut hash = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    hash.update(format!("blob {length}\0").as_bytes());
    let mut buffer = vec![0; 1 << 16];
    loop {
        match content.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hash.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(error(e)),
        }
    }
    let number = hash.finish();
    Ok(number.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::create_initial_copy;
    use crate::folders::ensure_private_dir;
    use crate::update::tests::git;
    use crate::work::Look;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Case {
        folder: tempfile::TempDir,
        paths: SandyardPaths,
        project: ProjectIdentity,
        /// Of the second copy, which belongs to another worktree.
        layout: YardLayout,
        lock: YardLock,
        /// The copies that the caller knows of: both.
        copies: Vec<String>,
    }

    impl Case {
        /// A stopped yard with a copy for each of two worktrees, and nothing of the agent in it.
        fn new() -> Self {
            Self::of(|_| ())
        }

        /// The owner does something more before there is a yard.
        fn of(prepare: impl FnOnce(&Path)) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let root = folder.path().canonicalize().unwrap();
            let owner = root.join("owner");
            fs::create_dir_all(owner.join("folder/deep")).unwrap();
            fs::write(root.join("outside"), "outside").unwrap();
            fs::write(owner.join("kept.txt"), "owner").unwrap();
            fs::write(owner.join("folder/deep/run.sh"), "#!/bin/sh").unwrap();
            let runs = fs::Permissions::from_mode(0o755);
            fs::set_permissions(owner.join("folder/deep/run.sh"), runs).unwrap();
            symlink("../../../outside", owner.join("link")).unwrap();
            git(&owner, &["init", "-q", "-b", "main"]);
            git(&owner, &["add", "."]);
            let module = format!("160000,{},module", "1".repeat(40));
            git(&owner, &["update-index", "--add", "--cacheinfo", &module]);
            git(&owner, &["commit", "-q", "-m", "owner"]);
            prepare(&owner);
            git(&owner, &["worktree", "add", "-q", "../linked"]);

            let paths = SandyardPaths::with_base(&root);
            let first = yards::identify_project(&owner).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &first, None, None).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            create_initial_copy(&first, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            let mut copies = vec![file_name(&layout.copy_dir)];
            let project = yards::identify_project(&root.join("linked")).unwrap();
            let copy = format!("copy-{}", project.worktree_id);
            let layout = YardLayout {
                copy_dir: layout.yard_dir.join(&copy),
                copy_meta_file: layout.yard_dir.join(format!("{copy}.json")),
                ..layout
            };
            create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            copies.push(copy);
            Self {
                folder,
                paths,
                project,
                layout,
                lock,
                copies,
            }
        }

        fn yard(&self) -> &Path {
            &self.layout.yard_dir
        }

        fn copy(&self) -> &Path {
            &self.layout.copy_dir
        }

        fn put(&self, name: &str, content: &str) {
            let path = self.yard().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }

        /// Git says this about the second copy and nothing about the first.
        fn decide(self, look: SandyardResult<Look>, meanwhile: impl FnOnce(&Self)) -> Outcome {
            let seen = [Ok(Look::default()), look];
            let seen = self.copies.iter().cloned().zip(seen);
            let seen = seen.map(|(copy, look)| Seen {
                copy,
                look,
                head: None,
                owned: Default::default(),
            });
            let seen = seen.collect();
            self.decide_with(|_, _| Ok(seen), meanwhile)
        }

        /// Nothing speaks against it, and then this happens between the long and the short look.
        fn decide_and(self, between: impl FnOnce(&YardLayout)) -> Outcome {
            let seen = self.copies.iter().cloned();
            let seen = seen.map(|copy| Seen {
                copy,
                look: Ok(Look::default()),
                head: None,
                owned: Default::default(),
            });
            let seen = seen.collect();
            self.decide_between(|_, _| Ok(seen), |_| (), between)
        }

        /// What Git itself says about them, without the walls.
        fn ask_git(self) -> Outcome {
            let limits = YardLimits::default();
            let nono = &crate::work::tests::no_walls();
            let look = |layout: &_, lock: &_| look_into_each(layout, lock, &limits, nono, true);
            self.decide_with(look, |_| ())
        }

        fn decide_with(
            self,
            look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
            meanwhile: impl FnOnce(&Self),
        ) -> Outcome {
            self.decide_between(look, meanwhile, |_| ())
        }

        fn decide_between(
            self,
            look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
            meanwhile: impl FnOnce(&Self),
            between: impl FnOnce(&YardLayout),
        ) -> Outcome {
            let (paths, project, layout) = (
                self.paths.clone(),
                self.project.clone(),
                self.layout.clone(),
            );
            let lock = self.lock.as_fd().try_clone_to_owned().unwrap();
            let lock = YardLock::from_received_fd(lock, self.yard().join(".lock")).unwrap();
            let folder = file_name(self.copy());
            let copies = self.copies.clone();
            let copies: Vec<_> = copies.iter().map(|copy| &**copy).collect();
            let mut case = Some(self);
            let mut root = None;
            let look = |layout: &YardLayout, lock: &YardLock| {
                let case = case.take().unwrap();
                meanwhile(&case);
                // From here on only the decision has the lock.
                root = Some(case.folder);
                look(layout, lock)
            };
            let retention = decide(
                &paths,
                &project,
                &layout,
                lock,
                &copies,
                soon(),
                look,
                || between(&layout),
            );
            let root = root.unwrap_or_else(|| case.take().unwrap().folder);
            assert_eq!(fs::read(root.path().join("outside")).unwrap(), b"outside");
            assert!(root.path().join("linked/kept.txt").exists());
            let is_there = layout.yard_dir.join("identity").exists();
            let reasons = match retention {
                Retention::Removed => {
                    assert!(!is_there);
                    assert_eq!(fs::read_dir(&paths.yards_dir).unwrap().count(), 0);
                    vec![]
                }
                Retention::Kept(reasons) => {
                    assert!(is_there && !reasons.is_empty(), "{reasons:?}");
                    reasons
                }
                Retention::NotAllRemoved(e) => panic!("{e:?}"),
            };
            Outcome { reasons, folder }
        }
    }

    struct Outcome {
        reasons: Vec<KeepReason>,
        /// The second copy.
        folder: String,
    }

    impl Outcome {
        /// Exactly these reasons. Every one with `true` belongs to the second copy.
        #[track_caller]
        fn is(&self, what: &str, expected: &[(KeepKind, bool, u64)]) {
            let found: Vec<_> = (self.reasons.iter())
                .map(|r| {
                    let copy = r.copy.as_ref().map(|copy| &copy.folder);
                    assert!(copy.is_none_or(|copy| *copy == self.folder), "{what}");
                    let shown = r.to_string();
                    assert!(!shown.contains(char::is_control), "{what}: {shown:?}");
                    (r.kind, copy.is_some(), r.count)
                })
                .collect();
            assert_eq!(found, expected, "{what}: {:?}", self.reasons);
        }
    }

    use KeepKind::*;

    /// The control for every other test here: without a reason the yard goes, with everything that
    /// the owner's commit and the wall put into a copy, and nothing else does.
    #[test]
    fn a_yard_without_a_reason_is_removed() {
        let case = Case::new();
        for empty in [".claude", ".git/hooks"] {
            fs::create_dir_all(case.copy().join(empty)).unwrap();
        }
        fs::write(case.copy().join(".mcp.json"), "").unwrap();
        for left in ["REBASE_HEAD", "EDIT_DESCRIPTION"] {
            fs::write(case.copy().join(".git").join(left), "").unwrap();
        }
        fs::write(case.copy().join(".git/commondir"), "./\n").unwrap();
        fs::write(&case.layout.yard_rules_file, "").unwrap();
        // The notes of a look and of a test, and what one leaves that was killed at that.
        let copy = file_name(case.copy());
        for note in ["looked", "tested"] {
            for name in [format!("{copy}.{note}"), format!(".{copy}.{note}.new")] {
                fs::write(case.yard().join(name), "").unwrap();
            }
        }
        case.decide(Ok(Look::default()), |_| ()).is("clean", &[]);
    }

    #[test]
    fn only_the_current_admission_keeps_the_yard() {
        for (current, broken) in [(false, false), (true, false), (false, true)] {
            let case = Case::new();
            let file = file_name(case.copy());
            let record = format!(r#"{{"sample":["{}"]}}"#, "a".repeat(64));
            let name = format!(".{file}.admitted-{:x}", Sha256::digest(&record));
            let path = case.yard().join(name);
            fs::write(&path, if broken { "{" } else { &record }).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            let look = Look {
                admitted: current.into(),
                ..Look::default()
            };
            let expected = current.then_some((Admitted, true, 1));
            case.decide(Ok(look), |_| ())
                .is("earlier admission", expected.as_slice());
        }
    }

    /// The launcher knows the lock file only as its own run has left it.
    #[test]
    fn a_yard_that_was_used_again_stays() {
        for again in [false, true] {
            let case = Case::new();
            let left = Stamp::of(&case.lock).unwrap();
            if again {
                // As the next run does it, and it has emptied the file again at its end.
                std::thread::sleep(std::time::Duration::from_millis(20));
                let mut lock = File::options();
                let lock = lock.write(true).open(case.yard().join(".lock")).unwrap();
                lock.set_len(1).unwrap();
                lock.set_len(0).unwrap();
            }
            let asked = AfterRun {
                copies: case.copies.clone(),
                left,
            };
            let lock = case.lock.as_fd().try_clone_to_owned().unwrap();
            let lock = YardLock::from_received_fd(lock, case.yard().join(".lock")).unwrap();
            let retention = remove_after_its_run(
                &case.paths,
                &case.project,
                &case.layout,
                lock,
                &asked,
                &YardLimits::default(),
                &crate::work::tests::no_walls(),
            );
            match retention {
                Retention::Removed => assert!(!again && !case.yard().exists()),
                Retention::Kept(reasons) => {
                    let kinds: Vec<_> = reasons.iter().map(|reason| reason.kind).collect();
                    assert!(again && case.copy().exists(), "{reasons:?}");
                    assert_eq!(kinds, [UsedAgain]);
                }
                Retention::NotAllRemoved(e) => panic!("{e:?}"),
            }
        }
    }

    /// The look of the ordinary `delete` and of an update asks only Git, and Git says nothing about a
    /// repository that begins in a folder with committed files.
    #[test]
    fn every_look_counts_a_repository_that_git_does_not_show() {
        let case = Case::new();
        let limits = YardLimits::default();
        let nono = &crate::work::tests::no_walls();
        let look = || {
            let seen = look_into_each(&case.layout, &case.lock, &limits, nono, false).unwrap();
            let folder = file_name(case.copy());
            let seen = seen.into_iter().find(|seen| seen.copy == folder).unwrap();
            seen.look.unwrap()
        };
        assert_eq!(look(), Look::default());
        // Git ignores this one, and shows the next one as a new file. Both are told already.
        let info = case.copy().join(".git/info");
        fs::create_dir_all(&info).unwrap();
        fs::write(info.join("exclude"), "cache\n").unwrap();
        for folder in ["cache/repo", "fresh/repo"] {
            fs::create_dir_all(case.copy().join(folder)).unwrap();
            git(&case.copy().join(folder), &["init", "-q"]);
        }
        let told = look();
        assert_eq!((told.ignored, told.new, told.nested), (1, 1, 0));
        fs::remove_dir_all(case.copy().join("fresh")).unwrap();
        assert!(!look().has_work());

        let folder = case.copy().join("folder");
        git(&folder, &["init", "-q"]);
        git(&folder, &["commit", "-q", "--allow-empty", "-m", "agent"]);
        let status = ["status", "--porcelain", "--untracked-files=all"];
        assert_eq!(git(case.copy(), &status), "", "Git does not show it");
        let found = look();
        assert_eq!((found.nested, found.new, found.changed), (1, 0, 0));
        assert!(found.has_work());
        let lines = crate::work::lines(&found).join("\n");
        assert!(lines.contains("1 repository inside a folder"), "{lines}");
    }

    #[test]
    fn everything_that_git_finds_in_the_second_copy_is_a_reason_of_its_own() {
        type Set = fn(&mut Look);
        let mut worktrees = Look::default();
        worktrees.worktrees.add(b"/work/shop/x");
        let all: [(KeepKind, Set); 10] = [
            (Unlanded, |l| l.commits = 2),
            (Unnamed, |l| l.unnamed = 2),
            (Lost, |l| l.lost = 2),
            (Staged, |l| (l.changed, l.staged) = (2, 2)),
            (Unstaged, |l| (l.changed, l.unstaged) = (2, 2)),
            (Untracked, |l| l.new = 2),
            (Hidden, |l| l.hidden = 2),
            (Ignored, |l| l.ignored = 2),
            (Admitted, |l| l.admitted = 2),
            (Unreadable, |l| l.more_places = true),
        ];
        let mut every = Look::default();
        for (kind, set) in all {
            let mut look = Look::default();
            set(&mut look);
            let n = if kind == Unreadable { 1 } else { 2 };
            let outcome = Case::new().decide(Ok(look), |_| ());
            outcome.is(&format!("{kind:?}"), &[(kind, true, n)]);
            if kind != Unreadable {
                set(&mut every);
            }
        }
        let unfinished = Look {
            unfinished: true,
            ..Default::default()
        };
        let outcome = Case::new().decide(Ok(unfinished), |_| ());
        outcome.is("unfinished", &[(UnfinishedOperation, true, 1)]);
        let outcome = Case::new().decide(Ok(worktrees), |_| ());
        outcome.is("worktree", &[(Worktree, true, 1)]);

        // All of them at once, and not only the first.
        let expected: Vec<_> = all[..9].iter().map(|(kind, _)| (*kind, true, 2)).collect();
        Case::new()
            .decide(Ok(every), |_| ())
            .is("every one", &expected);
    }

    #[test]
    fn without_a_clear_answer_the_yard_stays() {
        let outcome = Case::new().decide(Err(refuse("no\x1b[2J answer")), |_| ());
        outcome.is("an error for one copy", &[(Unreadable, true, 1)]);
        let outcome = Case::new().decide_with(|_, _| Err(refuse("no answer")), |_| ());
        let kinds: Vec<_> = outcome.reasons.iter().map(|r| r.kind).collect();
        // For the whole yard and for each copy.
        assert_eq!(kinds, [Unreadable; 3], "{:?}", outcome.reasons);
        let case = Case::new();
        let first = Seen {
            copy: case.copies[0].clone(),
            look: Ok(Look::default()),
            head: None,
            owned: Default::default(),
        };
        let outcome = case.decide_with(|_, _| Ok(vec![first]), |_| ());
        outcome.is("a copy that is left out", &[(Unreadable, true, 1)]);
    }

    /// Git says about none of these that there is anything. So only what Sandyard sees by itself can
    /// keep the yard.
    #[test]
    fn what_git_does_not_say_keeps_the_yard() {
        let note = |case: &Case, change: fn(&mut CopyMetadata)| {
            let mut meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            change(&mut meta);
            yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
        };
        let file = |case: &Case, name: &str, content: &str| {
            case.put(&format!("{}/{name}", file_name(case.copy())), content)
        };
        let store = |case: &Case, name: &str| {
            let store = case.yard().join("checkpoints");
            ensure_private_dir(&store).unwrap();
            if !name.is_empty() {
                ensure_private_dir(&store.join(name)).unwrap();
            }
        };
        type Change<'a> = &'a dyn Fn(&Case);
        type Reasons<'a> = &'a [(KeepKind, bool, u64)];
        let cases: &[(&str, Change, Reasons)] = &[
            (
                "other content of the same length and time",
                &|c| {
                    let kept = c.copy().join("kept.txt");
                    let time = fs::metadata(&kept).unwrap().modified().unwrap();
                    fs::write(&kept, "agent").unwrap();
                    File::open(&kept).unwrap().set_modified(time).unwrap();
                },
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "a new file",
                &|c| file(c, "new\x1b[2J\n.txt", "x"),
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "a missing file",
                &|c| fs::remove_file(c.copy().join("kept.txt")).unwrap(),
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "other rights",
                &|c| {
                    let runs = fs::Permissions::from_mode(0o755);
                    fs::set_permissions(c.copy().join("kept.txt"), runs).unwrap();
                },
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "another target of a link",
                &|c| {
                    fs::remove_file(c.copy().join("link")).unwrap();
                    symlink("../../../elsewhere", c.copy().join("link")).unwrap();
                },
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "a link in the place of a folder, with the same files behind it",
                &|c| {
                    fs::remove_dir_all(c.copy().join("folder")).unwrap();
                    symlink("../../../owner/folder", c.copy().join("folder")).unwrap();
                },
                &[(NotAsCommitted, true, 2)],
            ),
            (
                "an empty folder",
                &|c| fs::create_dir(c.copy().join("new")).unwrap(),
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "a pipe",
                &|c| {
                    let _guard = yards::FORK_GUARD.read().unwrap();
                    let made = Command::new("mkfifo").arg(c.copy().join("pipe")).status();
                    assert!(made.unwrap().success());
                },
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "something in the place of a submodule",
                &|c| file(c, "module/work", "x"),
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "something in a place of the wall",
                &|c| file(c, ".mcp.json", "{}"),
                &[(NotAsCommitted, true, 1)],
            ),
            (
                "a repository in a folder with committed files",
                &|c| fs::create_dir(c.copy().join("folder/.git")).unwrap(),
                &[(NestedRepository, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "a repository under a name that Git can take for its own",
                &|c| fs::create_dir(c.copy().join("folder/.GIT")).unwrap(),
                &[(NestedRepository, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "a Git folder that is a file",
                &|c| {
                    let git = c.copy().join(".git");
                    fs::rename(&git, c.folder.path().join("moved")).unwrap();
                    fs::write(git, "gitdir: ../../../moved\n").unwrap();
                },
                &[(Unreadable, true, 1)],
            ),
            (
                "a Git folder that is a link",
                &|c| {
                    let git = c.copy().join(".git");
                    fs::rename(&git, c.folder.path().join("moved")).unwrap();
                    symlink("../../../moved", git).unwrap();
                },
                &[(Unreadable, true, 1)],
            ),
            (
                "a file of the agent in the Git folder",
                &|c| file(c, ".git/notes\x1b.txt", "x"),
                &[(UnknownEntry, true, 1)],
            ),
            (
                "a bisection",
                &|c| file(c, ".git/BISECT_LOG", "x"),
                &[(UnfinishedOperation, true, 1)],
            ),
            (
                "a row of picked commits",
                &|c| fs::create_dir(c.copy().join(".git/sequencer")).unwrap(),
                &[(UnfinishedOperation, true, 1)],
            ),
            (
                "a review that did not land",
                &|c| note(c, |meta| meta.reviewed_commit = Some("2".repeat(40))),
                &[(ReviewNotLanded, true, 1)],
            ),
            (
                "a landing that did not end",
                &|c| note(c, |meta| meta.landing_started = Some("2".repeat(40))),
                &[(ReviewNotLanded, true, 1)],
            ),
            (
                "a base that the owner does not have",
                &|c| note(c, |meta| meta.base_commit = "2".repeat(40)),
                &[(Unreadable, true, 1)],
            ),
            (
                "a base that is no commit",
                &|c| note(c, |meta| meta.base_commit = "--output=x".into()),
                &[(Unreadable, true, 1)],
            ),
            (
                "a project that is gone",
                &|c| note(c, |meta| meta.place.common_dir = "/nowhere/.git".into()),
                &[(Unreadable, true, 1)],
            ),
            (
                "a broken note",
                &|c| fs::write(&c.layout.copy_meta_file, "{").unwrap(),
                &[(Unreadable, true, 1)],
            ),
            (
                "a broken list of admitted files",
                &|c| c.put(&format!("{}.admitted", file_name(c.copy())), "{"),
                &[(Unreadable, true, 1)],
            ),
            (
                "a note without its copy",
                &|c| fs::rename(c.copy(), c.folder.path().join("away")).unwrap(),
                &[(MissingCopy, true, 1)],
            ),
            (
                "a copy that is gone without a trace",
                &|c| {
                    fs::rename(c.copy(), c.folder.path().join("away")).unwrap();
                    fs::remove_file(&c.layout.copy_meta_file).unwrap();
                },
                &[(MissingCopy, true, 1)],
            ),
            (
                "a copy that is not finished",
                &|c| fs::create_dir(c.yard().join("copy-x.new-1")).unwrap(),
                &[(UnknownEntry, false, 1)],
            ),
            (
                "files that only look like the note of a look",
                &|c| {
                    for name in [
                        "looked",
                        "x.looked",
                        ".copy-x.looked.old",
                        ".x.looked.new",
                        ".copy-xlooked.new",
                        ".copy-x.y.looked.new",
                        "tested",
                        "x.tested",
                        ".copy-x.tested.old",
                        ".copy-x.y.tested.new",
                    ] {
                        fs::write(c.yard().join(name), "").unwrap();
                    }
                },
                &[(UnknownEntry, false, 10)],
            ),
            (
                "folders in the place of the notes of a look and of a test",
                &|c| {
                    let copy = file_name(c.copy());
                    for note in ["looked", "tested"] {
                        for name in [format!("{copy}.{note}"), format!(".{copy}.{note}.new")] {
                            let folder = c.yard().join(name);
                            fs::create_dir(&folder).unwrap();
                            fs::write(folder.join("kept"), "").unwrap();
                        }
                    }
                },
                &[(UnknownEntry, false, 4)],
            ),
            (
                "an unknown file in the yard, with a name that is no text",
                &|c| fs::write(c.yard().join(OsStr::from_bytes(b"a\xff\x1b")), "").unwrap(),
                &[(UnknownEntry, false, 1)],
            ),
            (
                "an empty place for checkpoints",
                &|c| store(c, ""),
                &[(UnclearCheckpoint, false, 1)],
            ),
            (
                "a checkpoint that is not finished",
                &|c| store(c, ".tmp-000001"),
                &[(UnclearCheckpoint, false, 2)],
            ),
            (
                "a checkpoint without its note",
                &|c| store(c, "000001"),
                &[(UnclearCheckpoint, false, 1)],
            ),
            (
                "a finished checkpoint",
                &|c| {
                    store(c, "000001");
                    let meta = yards::read_copy_metadata(&c.layout.copy_meta_file).unwrap();
                    let note = serde_json::json!({
                        "seq": 1, "copy": file_name(c.copy()), "meta": meta
                    });
                    let path = c.yard().join("checkpoints/000001.json");
                    fs::write(&path, note.to_string()).unwrap();
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                },
                &[(Checkpoint, false, 1)],
            ),
            (
                "an old copy that a start has kept, with nothing but an empty folder",
                &|c| {
                    store(c, "000001");
                    let meta = yards::read_copy_metadata(&c.layout.copy_meta_file).unwrap();
                    let none = serde_json::json!({ "count": 0, "first": [] });
                    let note = serde_json::json!({
                        "seq": 1, "copy": file_name(c.copy()), "meta": meta, "kept": {
                            "commits": 0, "ignored": none, "empty": { "count": 1, "first": ["x"] },
                        }
                    });
                    let path = c.yard().join("checkpoints/000001.json");
                    fs::write(&path, note.to_string()).unwrap();
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                },
                &[(Checkpoint, false, 1)],
            ),
            (
                "a name of a run that is none",
                &|c| fs::write(c.yard().join(".lock"), "../x").unwrap(),
                &[(Unreadable, false, 1)],
            ),
        ];
        for (what, change, expected) in cases {
            let case = Case::new();
            change(&case);
            case.decide(Ok(Look::default()), |_| ()).is(what, expected);
        }
    }

    /// Old copies with work stay until the owner acts, and they can fill a disk. So the reason has their
    /// numbers, and says nothing more about a checkpoint or an old copy without work.
    #[test]
    fn old_copies_with_work_are_named() {
        let named = |all: &[(u64, Option<u64>)]| {
            let case = Case::new();
            let store = case.yard().join("checkpoints");
            let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            for (seq, commits) in all {
                ensure_private_dir(&store).unwrap();
                ensure_private_dir(&store.join(format!("{seq:06}"))).unwrap();
                let mut note = serde_json::json!({
                    "seq": seq, "copy": file_name(case.copy()), "meta": meta
                });
                if let Some(commits) = commits {
                    let none = serde_json::json!({ "count": 0, "first": [] });
                    note["kept"] =
                        serde_json::json!({ "commits": commits, "ignored": none, "empty": none });
                }
                let path = store.join(format!("{seq:06}.json"));
                fs::write(&path, note.to_string()).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let outcome = case.decide(Ok(Look::default()), |_| ());
            outcome.is("", &[(Checkpoint, false, all.len() as u64)]);
            let said = outcome.reasons[0].to_string();
            said.replace(store.to_str().unwrap(), "/store")
        };
        let command = |seq: u64, same: &str| {
            format!(
                ". This command deletes {seq:06} for good{same}: chmod -R u+rwX /store/{seq:06} && rm -rf \
                 /store/{seq:06} /store/{seq:06}.json"
            )
        };
        assert_eq!(named(&[(1, None), (2, Some(0))]), "2 checkpoints");
        let one = |seq: u64| {
            format!(
                "{seq:06}, an old copy from the branch \"linked\", with 1 commit that no branch names"
            )
        };
        assert_eq!(
            named(&[(1, None), (2, Some(1))]),
            format!("2 checkpoints: {}{}", one(2), command(2, ""))
        );
        assert_eq!(
            named(&[(1, None), (2, Some(1)), (3, Some(0)), (4, Some(1))]),
            format!("4 checkpoints: {}; {}{}", one(2), one(4), command(2, ""))
        );
        let many: Vec<_> = (1..=7).map(|seq| (seq, Some(1))).collect();
        let first: Vec<_> = (1..=5).map(one).collect();
        assert_eq!(
            named(&many),
            format!(
                "7 checkpoints: {}; 2 more old copies{}",
                first.join("; "),
                command(1, "")
            )
        );
    }

    #[test]
    fn a_folder_that_nobody_can_open_or_that_is_too_deep_keeps_the_yard() {
        let _alone = crate::work::tests::one_deep_test();
        let case = Case::new();
        let closed = case.copy().join("folder/closed");
        fs::create_dir(&closed).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        let outcome = case.decide(Ok(Look::default()), |_| ());
        outcome.is("closed", &[(Unreadable, false, 1), (Unreadable, true, 1)]);

        let case = Case::new();
        let deep = case
            .copy()
            .join(["d"; crate::work::MAX_DEPTH + 1].join("/"));
        fs::create_dir_all(deep).unwrap();
        let outcome = case.decide(Ok(Look::default()), |_| ());
        outcome.is("deep", &[(Unreadable, false, 1), (Unreadable, true, 1)]);
    }

    #[test]
    fn the_yard_has_exactly_the_copies_that_the_caller_knows() {
        let mut case = Case::new();
        let first = case.copies[0].clone();
        case.copies.remove(0);
        let clean = |copy: &String| Seen {
            copy: copy.clone(),
            look: Ok(Look::default()),
            head: None,
            owned: Default::default(),
        };
        let seen = vec![clean(&first), clean(&case.copies[0])];
        let reasons = case.decide_with(|_, _| Ok(seen), |_| ()).reasons;
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert_eq!(reasons[0].kind, ExtraCopy);
        assert_eq!(reasons[0].copy.as_ref().unwrap().folder, first);

        // A copy that is gone has the name of the owner's folder while its note is there.
        let case = Case::new();
        fs::remove_dir_all(case.copy()).unwrap();
        let place = case.folder.path().canonicalize().unwrap().join("linked");
        let reasons = case.decide(Ok(Look::default()), |_| ()).reasons;
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        let copy = reasons[0].copy.as_ref().unwrap();
        assert_eq!(copy.worktree.as_deref(), place.to_str());

        // No copy at all is right only if the caller says so.
        for known in [true, false] {
            let mut case = Case::new();
            for copy in &case.copies {
                fs::remove_dir_all(case.yard().join(copy)).unwrap();
                fs::remove_file(case.yard().join(format!("{copy}.json"))).unwrap();
            }
            let all = std::mem::take(&mut case.copies);
            case.copies = if known { vec![] } else { all.clone() };
            let reasons = case.decide_with(|_, _| Ok(vec![]), |_| ()).reasons;
            let missing: Vec<_> = reasons
                .iter()
                .map(|r| (r.kind, &r.copy.as_ref().unwrap().folder))
                .collect();
            let mut expected: Vec<_> = all.iter().map(|copy| (MissingCopy, copy)).collect();
            expected.sort_by_key(|(_, copy)| *copy);
            assert_eq!(missing, if known { vec![] } else { expected });
        }
    }

    #[test]
    fn the_first_path_that_is_not_as_committed_is_named() {
        let case = Case::new();
        fs::create_dir_all(case.copy().join("folder/a\x1b/.git")).unwrap();
        let outcome = case.decide(Ok(Look::default()), |_| ());
        let named: Vec<_> = (outcome.reasons.iter())
            .map(|r| (r.kind, r.detail.as_deref().unwrap()))
            .collect();
        let expected = [
            (NestedRepository, "\"folder/a\\x1b/.git\""),
            (NotAsCommitted, "\"folder/a\\x1b\""),
        ];
        assert_eq!(named, expected);
    }

    /// Real Git answers here, so this also shows that its numbers arrive as the right reasons.
    #[test]
    fn objects_that_only_the_copy_has_keep_the_yard() {
        type Change = fn(&Path);
        type Reasons<'a> = &'a [(KeepKind, bool, u64)];
        let cases: &[(&str, Change, Reasons)] = &[
            ("nothing", |_| (), &[]),
            (
                "a dropped stash",
                |copy| {
                    fs::write(copy.join("kept.txt"), "agent").unwrap();
                    git(copy, &["stash", "push", "-q"]);
                    git(copy, &["stash", "drop", "-q"]);
                },
                &[(Lost, true, 2)],
            ),
            (
                "an annotated tag of the owner's commit",
                |copy| drop(git(copy, &["tag", "-a", "v1", "-m", "notes of the agent"])),
                &[(Lost, true, 1)],
            ),
            (
                "a tag without a name",
                |copy| {
                    git(copy, &["tag", "-a", "v1", "-m", "notes of the agent"]);
                    git(copy, &["tag", "-d", "v1"]);
                },
                &[(Lost, true, 1)],
            ),
            (
                "names of a file and of a folder",
                |copy| {
                    for (name, object) in [("x", "HEAD:kept.txt"), ("y", "HEAD:folder")] {
                        git(copy, &["update-ref", &format!("refs/keep/{name}"), object]);
                    }
                },
                &[(Lost, true, 2)],
            ),
            (
                "a staged file and a changed one",
                |copy| {
                    fs::write(copy.join("new"), "agent").unwrap();
                    git(copy, &["add", "new"]);
                    fs::write(copy.join("kept.txt"), "agent").unwrap();
                },
                &[
                    (Staged, true, 1),
                    (Unstaged, true, 1),
                    (NotAsCommitted, true, 2),
                ],
            ),
        ];
        for (what, change, expected) in cases {
            let case = Case::new();
            change(case.copy());
            case.ask_git().is(what, expected);
        }
    }

    /// A history of the second copy and of the owner's branch, which is `linked`, with real Git and
    /// without a wall.
    struct History(Case);

    impl History {
        fn owner(&self, args: &[&str]) -> String {
            git(&self.0.folder.path().join("linked"), args)
        }

        fn note(&self) -> CopyMetadata {
            yards::read_copy_metadata(&self.0.layout.copy_meta_file).unwrap()
        }

        fn write(&self, note: &CopyMetadata) {
            yards::write_copy_metadata(&self.0.layout.copy_meta_file, note).unwrap();
        }

        fn commit(&self, whose: &str) {
            let args = ["commit", "-q", "--allow-empty", "-m", whose];
            match whose {
                "agent" => git(self.0.copy(), &args),
                _ => self.owner(&args),
            };
        }

        /// The agent makes commits, `diff` shows them, and the owner's Git merges them in this way.
        /// Then Sandyard notes it, as after a `land` that was interrupted.
        fn land_with(&self, commits: usize, merge: &[&str]) {
            let tip = self.merge_reviewed(commits, merge);
            let there = land::finish_locked(&self.0.layout, &self.0.lock).unwrap();
            assert!(there.is_some());
            assert_eq!(self.note().base_commit, tip);
        }

        /// The same without the note.
        fn merge_reviewed(&self, commits: usize, merge: &[&str]) -> String {
            (0..commits).for_each(|_| self.commit("agent"));
            let tip = git(self.0.copy(), &["rev-parse", "HEAD"]);
            let mut note = self.note();
            note.reviewed_commit = Some(tip.clone());
            note.reviewed_base = Some(note.base_commit.clone());
            note.reviewed_branch = Some(note.branch.clone());
            self.write(&note);
            self.owner(&["fetch", "-q", self.0.copy().to_str().unwrap(), &tip]);
            self.owner(&[&["merge", "-q"], merge, &[&tip]].concat());
            tip
        }

        fn land(&self, commits: usize) {
            self.land_with(commits, &["--ff-only"]);
        }

        /// The next start has given the owner's present commit to the agent.
        fn follow(&self) {
            let tip = self.owner(&["rev-parse", "HEAD"]);
            let from = self.0.folder.path().join("linked");
            git(
                self.0.copy(),
                &["pull", "-q", "--ff-only", from.to_str().unwrap(), &tip],
            );
            let mut note = self.note();
            note.base_commit = tip;
            self.write(&note);
        }

        fn back(&self, commits: usize) {
            self.owner(&["reset", "-q", "--hard", &format!("HEAD~{commits}")]);
        }

        /// Without what the agent has thrown away, which has reasons of its own.
        fn forget(&self) {
            for args in [
                &["reflog", "expire", "--expire=now", "--all"][..],
                &["gc", "-q", "--prune=now"],
            ] {
                git(self.0.copy(), args);
            }
        }
    }

    /// Nobody knows whether the owner's disk has them. The mark says so also after a restart, when Linux
    /// has forgotten the error, and neither `delete` nor `prune` takes the commits for landed ones.
    #[test]
    fn a_landing_whose_way_to_the_disk_is_uncertain_keeps_the_yard() {
        let look = |h: &History| {
            let nono = &crate::work::tests::no_walls();
            let limits = YardLimits::default();
            let seen = look_into_each(&h.0.layout, &h.0.lock, &limits, nono, false).unwrap();
            let own = file_name(h.0.copy());
            let look = seen.into_iter().find(|seen| seen.copy == own).unwrap();
            look.look.unwrap().commits
        };
        for (what, is_noted, unsure) in [
            ("noted", true, true),
            ("noted and sure", true, false),
            ("not noted", false, true),
        ] {
            let h = History(Case::new());
            let mut before = h.note();
            h.land(1);
            let mut note = h.note();
            let tip = note.base_commit.clone();
            if !is_noted {
                before.reviewed_commit = Some(tip.clone());
                before.reviewed_base = Some(before.base_commit.clone());
                before.reviewed_branch = Some(before.branch.clone());
                note = before;
            }
            note.landing_unsure = unsure.then_some(tip);
            h.write(&note);
            assert_eq!(look(&h), u64::from(!is_noted), "{what}");
            assert_eq!(land::check_sure([&note]).is_err(), unsure, "{what}");
            let expected: &[_] = match (is_noted, unsure) {
                (true, true) => &[(ReviewNotLanded, true, 1)],
                (true, false) => &[],
                (false, _) => &[(Unlanded, true, 1), (ReviewNotLanded, true, 1)],
            };
            h.0.ask_git().is(what, expected);
        }

        // The first wait was cancelled, so nothing has landed, and the agent's copy has gone back since.
        let h = History(Case::new());
        let mut note = h.note();
        let tree = h.owner(&["rev-parse", "HEAD^{tree}"]);
        let fetched = h.owner(&["commit-tree", "-m", "fetched", &tree]);
        note.landing_unsure = Some(fetched);
        h.write(&note);
        h.0.ask_git().is("nothing has landed", &[]);
    }

    /// What may happen to landed commits. `delete` and `prune` keep a yard only when no branch and no
    /// tag of the owner has them any more. The next start keeps the copy only when the branch lost
    /// exactly landed commits.
    #[test]
    fn only_landed_commits_that_are_nowhere_any_more_keep_the_yard() {
        type Steps = fn(&History);
        // The commits that keep the yard, and those that the next start gives back to the agent.
        let cases: &[(&str, Steps, u64, Option<u64>)] = &[
            ("nothing", |h| h.land(2), 0, None),
            (
                "a commit of the owner after it",
                |h| {
                    h.land(2);
                    h.commit("owner");
                },
                0,
                None,
            ),
            (
                "a reset",
                |h| {
                    h.land(2);
                    h.back(2);
                },
                2,
                Some(2),
            ),
            (
                "a reset behind one of two",
                |h| {
                    h.land(2);
                    h.back(1);
                },
                1,
                Some(1),
            ),
            (
                "a reset behind the second landing",
                |h| {
                    h.land(1);
                    h.land(1);
                    h.back(1);
                },
                1,
                Some(1),
            ),
            (
                "a reset behind both landings",
                |h| {
                    h.land(1);
                    h.land(1);
                    h.back(2);
                },
                2,
                Some(2),
            ),
            (
                "a reset behind a landing and the commit of the owner before it",
                |h| {
                    h.commit("owner");
                    h.follow();
                    h.land(1);
                    h.back(2);
                },
                1,
                None,
            ),
            (
                "a reset behind two landings with a commit of the owner between them",
                |h| {
                    h.land(1);
                    h.commit("owner");
                    h.follow();
                    h.land(1);
                    h.back(3);
                },
                1,
                None,
            ),
            (
                "a reset behind a landing and the commit of the owner after it",
                |h| {
                    h.land(1);
                    h.commit("owner");
                    h.follow();
                    h.back(2);
                },
                1,
                None,
            ),
            (
                "a reset and a commit of the owner",
                |h| {
                    h.land(2);
                    h.back(2);
                    h.commit("owner");
                },
                2,
                None,
            ),
            (
                "an amend",
                |h| {
                    h.land(1);
                    h.owner(&["commit", "-q", "--allow-empty", "--amend", "-m", "again"]);
                },
                1,
                None,
            ),
            (
                "a squash",
                |h| {
                    h.land(2);
                    h.owner(&["reset", "-q", "--soft", "HEAD~2"]);
                    h.commit("squash");
                },
                2,
                None,
            ),
            (
                "a rebase",
                |h| {
                    h.owner(&["switch", "-qc", "other"]);
                    h.commit("owner");
                    h.owner(&["switch", "-q", "linked"]);
                    h.land(1);
                    h.owner(&["rebase", "-q", "other"]);
                    assert_eq!(h.owner(&["rev-list", "--count", "other..linked"]), "1");
                },
                1,
                None,
            ),
            (
                "a branch that was merged and deleted",
                |h| {
                    h.land(2);
                    h.owner(&["switch", "-qc", "other", "main"]);
                    h.owner(&["merge", "-q", "linked"]);
                    h.owner(&["branch", "-qd", "linked"]);
                },
                0,
                None,
            ),
            (
                "a branch with another name",
                |h| {
                    h.land(2);
                    h.owner(&["branch", "-m", "linked", "other"]);
                },
                0,
                None,
            ),
            (
                "a reset with the log of Git switched off",
                |h| {
                    h.owner(&["config", "core.logAllRefUpdates", "false"]);
                    h.owner(&["reflog", "expire", "--expire=now", "--all"]);
                    h.land(2);
                    h.back(2);
                },
                2,
                Some(2),
            ),
            (
                "a merge by hand without fast-forward",
                |h| {
                    h.land_with(1, &["--no-ff", "-m", "owner"]);
                    h.follow();
                    h.back(1);
                },
                1,
                None,
            ),
            (
                "a landing of another yard after it, and a reset behind that",
                |h| {
                    h.land(1);
                    h.commit("the other yard");
                    h.follow();
                    h.back(1);
                },
                0,
                None,
            ),
            (
                "a landing of another yard before it, and a reset behind both",
                |h| {
                    h.commit("the other yard");
                    h.follow();
                    h.land(1);
                    h.back(2);
                },
                1,
                None,
            ),
            (
                "only a landing of another yard, and a reset behind it",
                |h| {
                    h.commit("the other yard");
                    h.follow();
                    h.back(1);
                },
                0,
                None,
            ),
            (
                "undo to a time before the landing, and a reset",
                |h| {
                    let saved = h.note();
                    h.land(1);
                    h.write(&checkpoint::restored_note(saved, h.note()));
                    git(h.0.copy(), &["reset", "-q", "--hard", "HEAD~1"]);
                    h.forget();
                    let review = &h.0.layout.review_repo_dir;
                    assert!(!review.exists());
                    h.back(1);
                },
                1,
                None,
            ),
            (
                "a reset with a tag on the last one",
                |h| {
                    h.land(1);
                    h.owner(&["tag", "kept"]);
                    h.back(1);
                },
                0,
                Some(1),
            ),
            (
                "a reset with only a remote branch and a stash on it",
                |h| {
                    h.land(1);
                    h.owner(&["update-ref", "refs/remotes/origin/linked", "HEAD"]);
                    h.owner(&["update-ref", "refs/stash", "HEAD"]);
                    h.back(1);
                },
                1,
                Some(1),
            ),
        ];
        for (what, steps, kept, again) in cases {
            let history = History(Case::new());
            steps(&history);
            let now = history.owner(&["rev-parse", "HEAD"]);
            let found = land::only_landed_is_gone(&history.note(), &now).unwrap();
            assert_eq!(found.map(|(commits, _)| commits), *again, "{what}");
            let reason = (Unlanded, true, *kept);
            let expected = (*kept > 0).then_some(reason);
            history.0.ask_git().is(what, expected.as_slice());
        }
    }

    #[test]
    fn a_missing_landing_counts_once_after_undo() {
        for (landed, reset, new) in [(1, 1, 0), (2, 1, 1), (2, 0, 1)] {
            let h = History(Case::new());
            let saved = h.note();
            h.land(landed);
            // The saved copy already had those commits, but its base was still the start.
            h.write(&checkpoint::restored_note(saved, h.note()));
            if reset > 0 {
                h.back(reset);
            }
            if new > 0 {
                h.commit("agent");
            }
            let case = &h.0;
            let seen = look_into_each(
                &case.layout,
                &case.lock,
                &YardLimits::default(),
                &crate::work::tests::no_walls(),
                false,
            )
            .unwrap();
            let look = seen
                .into_iter()
                .find(|s| s.copy == file_name(case.copy()))
                .unwrap()
                .look
                .unwrap();
            let missing = look.taken_back.as_ref().map_or(0, |g| g.commits.unwrap());
            // When the owner still holds the whole landing (`reset == 0`), restored commits
            // reachable from that retained landing are excluded from unlanded work.
            let expected_unlanded = if reset == 0 { new } else { landed + new } as u64;
            assert_eq!(look.commits + missing, expected_unlanded);
            let result = h.0.ask_git();
            let reasons: Vec<_> = result
                .reasons
                .iter()
                .filter(|r| r.kind == Unlanded)
                .collect();
            let count = |detail| {
                reasons
                    .iter()
                    .filter(|r| r.detail.is_some() == detail)
                    .map(|r| r.count)
                    .sum::<u64>()
            };
            assert_eq!(count(true), reset as u64);
            assert_eq!(count(false), expected_unlanded - reset as u64);
        }
    }

    /// After a reset behind the second of two commits, the agent throws that one away. Then the owner
    /// takes the first one back too, which nobody else has.
    #[test]
    fn what_is_left_of_a_landing_is_still_a_landing() {
        let h = History(Case::new());
        h.land(2);
        h.back(1);
        let now = h.owner(&["rev-parse", "HEAD"]);
        let mut note = h.note();
        let (commits, left) = land::only_landed_is_gone(&note, &now).unwrap().unwrap();
        assert_eq!((commits, &left.as_ref().unwrap().to), (1, &now));
        note.base_commit = now;
        note.landed = left;
        h.write(&note);
        git(h.0.copy(), &["reset", "-q", "--hard", "HEAD~1"]);
        h.forget();
        assert_eq!(land::landed_gone(&note), None);
        h.back(1);
        let now = h.owner(&["rev-parse", "HEAD"]);
        let found = land::only_landed_is_gone(&note, &now).unwrap();
        assert_eq!(found, Some((1, None)));
        h.0.ask_git().is("the first one", &[(Unlanded, true, 1)]);
    }

    /// The agent has merged a commit that the owner had given to it and then took back.
    #[test]
    fn a_landing_with_a_commit_of_the_owner_gives_no_copy_back() {
        let h = History(Case::new());
        h.commit("owner");
        let given = h.owner(&["rev-parse", "HEAD"]);
        let mut note = h.note();
        note.given = vec![given.clone()];
        h.write(&note);
        let from = h.0.folder.path().join("linked");
        let pull = ["pull", "-q", "--ff-only", from.to_str().unwrap(), &given];
        git(h.0.copy(), &pull);
        h.back(1);
        h.land(1);
        h.back(2);
        let now = h.owner(&["rev-parse", "HEAD"]);
        assert_eq!(land::only_landed_is_gone(&h.note(), &now).unwrap(), None);
    }

    /// Git has deleted the commits, or gives no answer at all. Only then there is no command.
    #[test]
    fn landed_commits_that_git_does_not_know_keep_the_yard_too() {
        let h = History(Case::new());
        h.land(2);
        h.back(2);
        let reason = || {
            let mut keep = Keep::default();
            let look = Look {
                taken_back: land::landed_gone(&h.note()),
                ..Default::default()
            };
            keep.look(&look, None);
            assert_eq!(keep.reasons.len(), 1);
            keep.reasons.remove(0)
        };
        let known = reason();
        assert_eq!((known.kind, known.count), (Unlanded, 2));
        assert!(known.to_string().contains("2 commits to check"));
        let state = || land::landed_gone(&h.note()).unwrap().state;
        assert_eq!(state(), land::GoneState::InGit);
        let root = h.0.folder.path();
        fs::rename(root.join("owner"), root.join("moved")).unwrap();
        assert_eq!(state(), land::GoneState::Unknown);
        fs::rename(root.join("moved"), root.join("owner")).unwrap();
        // `ORIG_HEAD` and `FETCH_HEAD` name them too.
        h.owner(&["update-ref", "-d", "ORIG_HEAD"]);
        let git_dir = PathBuf::from(h.owner(&["rev-parse", "--absolute-git-dir"]));
        fs::remove_file(git_dir.join("FETCH_HEAD")).unwrap();
        h.owner(&["reflog", "expire", "--expire=now", "--all"]);
        h.owner(&["gc", "-q", "--prune=now"]);
        assert_eq!(state(), land::GoneState::Deleted);
        let gone = land::landed_gone(&h.note());
        assert_eq!(gone.unwrap().way_back(), None);
        let unknown = reason();
        assert_eq!(unknown.kind, Unreadable);
        let text = unknown.to_string();
        assert!(
            text.contains("landed commits up to") && !text.contains("1 commit to check"),
            "{text}"
        );
    }

    fn check_after_long_look(h: History, change: &[&str], tagged: bool, prune: bool) {
        if tagged {
            h.owner(&["tag", "kept"]);
        }
        let owner = h.0.folder.path().join("linked");
        let move_branch = || {
            git(&owner, change);
        };
        let case = h.0;
        if prune {
            case.record(&case.copies);
            let done = case.confirm(&case.token(), soon(), move_branch);
            assert_eq!(
                done.answer,
                if tagged {
                    Recheck::Unchanged
                } else {
                    Recheck::ChangedFiles
                }
            );
            assert_eq!(case.yard().exists(), !tagged);
        } else {
            let limits = YardLimits::default();
            let nono = &crate::work::tests::no_walls();
            let look = |layout: &_, lock: &_| look_into_each(layout, lock, &limits, nono, true);
            let done = case.decide_between(look, |_| (), |_| move_branch());
            done.is(
                change[0],
                if tagged {
                    &[]
                } else {
                    &[(ChangedMeanwhile, false, 1)]
                },
            );
        }
    }

    #[test]
    fn a_reset_after_the_long_look_keeps_a_landing_unless_a_tag_holds_it() {
        for tagged in [true, false] {
            for prune in [true, false] {
                let h = History(Case::new());
                h.land(1);
                check_after_long_look(h, &["reset", "-q", "--hard", "HEAD^"], tagged, prune);
            }
        }
    }

    /// The same when the owner's branch has the reviewed commits and no note says so yet, as after a
    /// `land` that ended before its note. The look counts from them then.
    #[test]
    fn a_reset_after_the_long_look_keeps_a_landing_that_is_not_noted() {
        for tagged in [true, false] {
            for prune in [true, false] {
                let h = History(Case::new());
                h.merge_reviewed(1, &["--ff-only"]);
                assert!(land::is_landed(&h.note()).unwrap());
                check_after_long_look(h, &["reset", "-q", "--hard", "HEAD^"], tagged, prune);
            }
        }
    }

    /// The three ways in which a yard goes after a look.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Way {
        Delete,
        Prune,
        RunRm,
    }

    const WAYS: [Way; 3] = [Way::Delete, Way::Prune, Way::RunRm];

    /// What the owner does around the look.
    #[derive(Default)]
    struct Around {
        /// After the list of `prune`, before the look.
        start: Option<Box<dyn Fn()>>,
        /// Right before the look asks Git.
        before: Option<Box<dyn Fn()>>,
        /// As late as a test can come before the yard goes: for `delete` right after its look, which
        /// is all that Sandyard counts on, and for the others in the last step under the lock of all
        /// yards.
        late: Option<Box<dyn Fn()>>,
        /// After each search for the branches, outside the lock of all yards.
        after_finding: Option<Box<dyn FnMut()>>,
        /// At the end, while the folder of the case is still there. Not for `run --rm`.
        end: Option<Box<dyn FnOnce()>>,
        /// `delete` first gives both of its previews, which must say the same as the command.
        preview: bool,
    }

    /// Deletes the yard of `h` in this way. For `prune` the list comes first, as it is now. Gives what
    /// `delete` has said when the yard is gone, or why it stays.
    fn go(way: Way, h: History, around: Around) -> Result<String, String> {
        let Around {
            start,
            before,
            late,
            after_finding,
            end: at_end,
            preview,
        } = around;
        let shared = |step: Option<Box<dyn Fn()>>| -> Rc<dyn Fn()> {
            step.map_or_else(|| Rc::new(|| ()) as Rc<dyn Fn()>, Rc::from)
        };
        let (before, late) = (shared(before), shared(late));
        witness::AFTER_FINDING.set(after_finding);
        let token = (way == Way::Prune).then(|| {
            h.0.record(&h.0.copies);
            h.0.token()
        });
        start.into_iter().for_each(|start| start());
        let limits = YardLimits::default();
        let nono = crate::work::tests::no_walls();
        let end = match way {
            Way::Delete => {
                let History(Case {
                    folder,
                    paths,
                    project,
                    layout,
                    lock,
                    ..
                }) = h;
                yards::tests::release(lock);
                let look = || -> super::super::TestLook {
                    let (start, late) = (before.clone(), late.clone());
                    let limits = limits.clone();
                    let nono = crate::work::tests::no_walls();
                    Box::new(move |paths, yard, at| {
                        let project = yards::identify_project_of(paths, at, Some(yard))?;
                        let (layout, lock) = yards::tests::once_free(|| {
                            yards::lock_existing_yard(paths, &project, None, Some(yard))
                        });
                        start();
                        let seen = super::super::look_locked(&layout, &lock, &limits, &nono);
                        late();
                        yards::tests::release(lock);
                        seen
                    })
                };
                // What a preview may change nowhere: each entry of the yard, and the note of the copy.
                let state = || {
                    let mut names: Vec<_> = fs::read_dir(&layout.yard_dir)
                        .unwrap()
                        .map(|e| e.unwrap().file_name())
                        .collect();
                    names.sort();
                    (names, fs::read(&layout.copy_meta_file).unwrap())
                };
                let mut previews = vec![];
                for json in [false, true].into_iter().filter(|_| preview) {
                    let before = state();
                    super::super::LOOK.set(Some(look()));
                    let mut facts = super::super::Preview {
                        json,
                        ..Default::default()
                    };
                    let said = super::super::execute(
                        &paths,
                        Some(&project.worktree_root),
                        Some(&layout.yard_id),
                        None,
                        false,
                        true,
                        &mut facts,
                    );
                    facts.would_delete = said.is_ok();
                    let shown = serde_json::to_value(&facts).unwrap();
                    assert_eq!(state(), before, "json {json}");
                    previews.push((json, said.map_err(|e| e.code), shown, facts.text));
                }
                super::super::LOOK.set(Some(look()));
                super::super::SAID.take();
                let deleted = super::super::execute(
                    &paths,
                    Some(&project.worktree_root),
                    Some(&layout.yard_id),
                    None,
                    false,
                    false,
                    &mut super::super::Preview::default(),
                );
                assert!(super::super::LOOK.take().is_none());
                assert_eq!(layout.yard_dir.exists(), deleted.is_err(), "{deleted:?}");
                for (json, said, shown, text) in previews {
                    let what = format!("json {json}: {said:?} {text} {deleted:?} {shown}");
                    assert_eq!(shown["would_delete"], deleted.is_ok(), "{what}");
                    // Only the copy that stops the deletion is not safe.
                    let copies = shown["copies"].as_array().unwrap();
                    let unsafe_ones = copies.iter().filter(|c| c["safe"] == false).count();
                    assert_eq!(copies.len(), 2, "{what}");
                    assert_eq!(unsafe_ones, usize::from(deleted.is_err()), "{what}");
                    let code = deleted.as_ref().map_err(|e| e.code.clone());
                    assert_eq!(said, code.map(|_| ()), "{what}");
                    assert_eq!(
                        text.contains("would delete the yard"),
                        deleted.is_ok(),
                        "{what}"
                    );
                }
                at_end.into_iter().for_each(|end| end());
                drop(folder);
                deleted.map(|()| super::super::SAID.take()).map_err(|e| {
                    format!("{}: {} {}", e.code, e.message, e.hint.unwrap_or_default())
                })
            }
            Way::Prune => {
                let case = h.0;
                let lock = case.lock.as_fd().try_clone_to_owned().unwrap();
                let lock = YardLock::from_received_fd(lock, case.yard().join(".lock")).unwrap();
                let runtime = case.paths.runtime_dir.clone();
                let look = |layout: &YardLayout, _: &YardLock| {
                    before();
                    look_with_scratch(layout, &limits, &nono, true, &runtime)
                };
                let ended = |_: &RunId| Ok(ENDED.into());
                let done = super::confirm(
                    &case.paths,
                    &case.project,
                    &case.layout,
                    lock,
                    &token.unwrap(),
                    soon(),
                    &ended,
                    look,
                    || late(),
                );
                assert_eq!(case.yard().exists(), done.answer != Recheck::Unchanged);
                at_end.into_iter().for_each(|end| end());
                match (done.answer, done.retention) {
                    (Recheck::Unchanged, Retention::Removed) => Ok(String::new()),
                    (answer, retention) => Err(format!("{answer:?} {retention:?}")),
                }
            }
            Way::RunRm => {
                let look = |layout: &YardLayout, lock: &YardLock| {
                    before();
                    look_into_each(layout, lock, &limits, &nono, true)
                };
                let done = h.0.decide_between(look, |_| (), |_| late());
                match &done.reasons[..] {
                    [] => Ok(String::new()),
                    reasons => Err(format!("{reasons:?}")),
                }
            }
        };
        witness::AFTER_FINDING.set(None);
        end
    }

    /// Runs `git` in the owner's branch `linked`.
    fn owner_git(h: &History) -> impl Fn(&[&str]) -> String + Clone + 'static {
        let owner = h.0.folder.path().join("linked");
        move |args: &[&str]| git(&owner, args)
    }

    /// The landing of a reviewed commit without a note: it comes onto the owner's branch right before
    /// the look asks Git, and goes again. Nothing noted it before the look, so only what the look has
    /// counted can know it. Without the change the yard goes.
    #[test]
    fn a_landing_that_comes_and_goes_during_the_look_keeps_the_yard() {
        for way in WAYS {
            for goes in [false, true] {
                let h = History(Case::new());
                let tip = h.merge_reviewed(1, &["--ff-only"]);
                let owner = owner_git(&h);
                let base = owner(&["rev-parse", "HEAD^"]);
                let back = {
                    let owner = owner.clone();
                    move || drop(owner(&["reset", "-q", "--hard", &tip]))
                };
                let away = {
                    let owner = owner.clone();
                    let base = base.clone();
                    move || drop(owner(&["reset", "-q", "--hard", &base]))
                };
                let around = Around {
                    start: Some(Box::new(away.clone())),
                    before: Some(Box::new(back)),
                    late: goes.then(|| Box::new(away) as Box<dyn Fn()>),
                    ..Around::default()
                };
                let end = go(way, h, around);
                match goes {
                    false => assert!(end.is_ok(), "{way:?}: {end:?}"),
                    true => {
                        let why = end.unwrap_err();
                        match way {
                            Way::Delete => {
                                assert!(
                                    why.starts_with("unlanded-commits: Your branches"),
                                    "{why}"
                                );
                                assert!(why.contains("Nothing was deleted."), "{why}");
                                assert!(why.contains("again"), "{why}");
                            }
                            Way::Prune => assert!(why.starts_with("ChangedFiles"), "{why}"),
                            Way::RunRm => assert!(why.contains("ChangedMeanwhile"), "{why}"),
                        }
                    }
                }
            }
        }
    }

    /// A commit that the owner has delivered is on no branch before the look, on one while the look asks,
    /// and on none again. `delete` goes on, as for every delivery, and names it. The others keep the yard.
    #[test]
    fn a_delivery_that_comes_and_goes_during_the_look_is_named_or_keeps_the_yard() {
        for way in WAYS {
            for goes in [false, true] {
                let h = History(Case::new());
                h.commit("owner");
                let owner = owner_git(&h);
                let tip = owner(&["rev-parse", "HEAD"]);
                let linked = h.0.folder.path().join("linked");
                git(h.0.copy(), &["fetch", "-q", linked.to_str().unwrap(), &tip]);
                let mut note = h.note();
                note.offers.push(tip.clone());
                h.write(&note);
                owner(&["reset", "-q", "--hard", "HEAD^"]);
                let back = {
                    let (owner, tip) = (owner.clone(), tip.clone());
                    move || drop(owner(&["branch", "-f", "side", &tip]))
                };
                let away = {
                    let owner = owner.clone();
                    move || drop(owner(&["branch", "-D", "side"]))
                };
                // The list of `prune` sees it on a branch.
                back();
                let around = Around {
                    start: Some(Box::new(away.clone())),
                    before: Some(Box::new(back)),
                    late: goes.then(|| Box::new(away) as Box<dyn Fn()>),
                    ..Around::default()
                };
                let end = go(way, h, around);
                let named = "The commit ".to_owned() + &tip[..12];
                match (way, goes) {
                    (Way::Delete, _) => {
                        let said = end.unwrap();
                        assert_eq!(said.contains(&named), goes, "{said}");
                        let kept = format!("`git branch delivered-{} {tip}`", &tip[..12]);
                        assert_eq!(said.contains(&kept), goes, "{said}");
                    }
                    (_, false) => assert!(end.is_ok(), "{way:?}: {end:?}"),
                    (Way::Prune, true) => assert!(end.unwrap_err().starts_with("ChangedFiles")),
                    (Way::RunRm, true) => assert!(end.unwrap_err().contains("ChangedMeanwhile")),
                }
            }
        }
    }

    /// The owner takes the landing back after the search, before the comparison under the lock of all
    /// yards. The search begins again and finds nothing.
    #[test]
    fn a_reset_between_the_search_and_the_comparison_keeps_the_yard() {
        for way in WAYS {
            let h = History(Case::new());
            h.land(1);
            let owner = owner_git(&h);
            let mut searches = 0;
            let after_finding = move || {
                searches += 1;
                if searches == 1 {
                    owner(&["reset", "-q", "--hard", "HEAD^"]);
                }
            };
            let around = Around {
                after_finding: Some(Box::new(after_finding)),
                ..Around::default()
            };
            let why = go(way, h, around).unwrap_err();
            match way {
                Way::Delete => assert!(why.starts_with("unlanded-commits: Your branches"), "{why}"),
                Way::Prune => assert!(why.starts_with("ChangedFiles"), "{why}"),
                Way::RunRm => assert!(why.contains("ChangedMeanwhile"), "{why}"),
            }
        }
    }

    /// A branch that only moves forward meanwhile still holds the landing. The yard goes after a second
    /// search.
    #[test]
    fn a_branch_that_moves_forward_meanwhile_lets_the_yard_go() {
        for way in WAYS {
            let h = History(Case::new());
            h.land(1);
            let owner = owner_git(&h);
            let searches = Rc::new(std::cell::Cell::new(0));
            let counted = searches.clone();
            let after_finding = move || {
                counted.set(counted.get() + 1);
                if counted.get() == 1 {
                    owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
                }
            };
            let around = Around {
                after_finding: Some(Box::new(after_finding)),
                ..Around::default()
            };
            go(way, h, around).unwrap();
            assert_eq!(searches.get(), 2, "{way:?}");
        }
    }

    /// Four thousand other branches and tags, and only a tag holds the landing. The comparison under the
    /// lock of all yards reads one of them.
    #[test]
    fn with_many_branches_and_tags_only_the_witness_is_compared() {
        for way in [Way::Delete, Way::RunRm] {
            let h = History(Case::new());
            h.land(1);
            let owner = owner_git(&h);
            owner(&["tag", "kept"]);
            owner(&["reset", "-q", "--hard", "HEAD^"]);
            let base = owner(&["rev-parse", "HEAD"]);
            let common = PathBuf::from(owner(&["rev-parse", "--git-common-dir"]));
            let common = h.0.folder.path().join("linked").join(common);
            let packed = common.join("packed-refs");
            assert!(!packed.exists());
            let mut text = String::new();
            for n in 0..2000 {
                text += &format!("{base} refs/heads/many-{n:04}\n{base} refs/tags/many-{n:04}\n");
            }
            fs::write(&packed, text).unwrap();
            assert!(owner(&["for-each-ref"]).lines().count() > 4000);
            witness::COMPARED.set((0, 0));
            let end = go(way, h, Around::default());
            assert!(end.is_ok(), "{way:?}: {end:?}");
            assert_eq!(witness::COMPARED.get(), (1, 1), "{way:?}");
        }
    }

    /// Git takes seconds to find the branch, here a stand-in that waits. The search has the time of
    /// the look, and another yard can start meanwhile.
    #[test]
    fn a_slow_search_deletes_in_the_end_and_another_yard_starts_meanwhile() {
        let h = History(Case::new());
        h.land(1);
        let root = h.0.folder.path().to_owned();
        let (mark, slow) = (root.join("searching"), root.join("slow-git"));
        let script = format!(
            "#!/bin/sh\ncase \" $* \" in *\" --contains=\"*) : > '{}'; sleep 3 ;; esac\n\
             exec /usr/bin/git \"$@\"\n",
            mark.display()
        );
        fs::write(&slow, script).unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        let (paths, first) = (
            h.0.paths.clone(),
            yards::identify_project(&root.join("owner")).unwrap(),
        );
        let other = std::thread::spawn(move || {
            let by = Instant::now() + Duration::from_secs(60);
            while !mark.exists() {
                assert!(Instant::now() < by, "no search");
                std::thread::sleep(Duration::from_millis(20));
            }
            let started = Instant::now();
            let (stage, lock) = yards::acquire_yard(&paths, &first, None, None).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            let waited = started.elapsed();
            yards::tests::release(lock);
            (layout, waited)
        });
        crate::safe_git::STAND_IN.set(Some(slow));
        let began = Instant::now();
        let end = go(Way::Delete, h, Around::default());
        crate::safe_git::STAND_IN.set(None);
        let (other, waited) = other.join().unwrap();
        assert!(end.is_ok(), "{end:?}");
        assert!(began.elapsed() >= Duration::from_secs(3));
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        assert!(other.yard_dir.ends_with("yard-2"), "{other:?}");
    }

    /// A search that runs out of time says what took so long, and what else helps.
    #[test]
    fn a_search_out_of_time_says_what_took_so_long() {
        let h = History(Case::new());
        h.land(1);
        let note = h.note();
        let owned = witness::Owned {
            landed: vec![note.base_commit.clone()],
            ..witness::Owned::default()
        };
        let claims = witness::Claim::all(&note, &owned).unwrap();
        assert!(!witness::find(&claims, soon()).unwrap().moved);
        let e = witness::find(&claims, Instant::now()).unwrap_err();
        let short = &note.base_commit[..12];
        assert!(
            e.message.contains(&format!("holds the commit {short}")),
            "{e}"
        );
        assert!(e.message.ends_with("Nothing was deleted."), "{e}");
        assert!(e.hint.unwrap().contains("less busy"));
    }

    /// A delivery and a later landing on the same branch. The owner takes the
    /// landing back between the searches for the two. The branch then has two values, so it has moved,
    /// and the next search finds that the landing is gone.
    #[test]
    fn one_branch_seen_at_two_commits_has_moved() {
        for way in WAYS {
            let h = History(Case::new());
            h.commit("owner");
            let owner = owner_git(&h);
            let given = owner(&["rev-parse", "HEAD"]);
            h.follow();
            let mut note = h.note();
            note.offers.push(given.clone());
            h.write(&note);
            h.land(1);
            let mut claims = 0;
            let after_claim = move || {
                claims += 1;
                if claims == 1 {
                    owner(&["reset", "-q", "--hard", &given]);
                }
            };
            witness::AFTER_CLAIM.set(Some(Box::new(after_claim)));
            let searches = Rc::new(std::cell::Cell::new(0));
            let counted = searches.clone();
            let around = Around {
                after_finding: Some(Box::new(move || counted.set(counted.get() + 1))),
                ..Around::default()
            };
            let end = go(way, h, around);
            witness::AFTER_CLAIM.set(None);
            let why = end.unwrap_err();
            match way {
                Way::Delete => assert!(why.starts_with("unlanded-commits: Your branches"), "{why}"),
                Way::Prune => assert!(why.starts_with("ChangedFiles"), "{why}"),
                Way::RunRm => assert!(why.contains("ChangedMeanwhile"), "{why}"),
            }
            assert_eq!(searches.get(), 2, "{way:?}: {why}");
        }
    }

    /// A project that is gone cannot answer for its claim. When a branch of another project moves later in
    /// the same search, the refusal stays, so a preview does not say that the yard would go. The
    /// control: without the move, the same refusal.
    #[test]
    fn a_claim_that_failed_still_counts_when_a_branch_moves_later() {
        let (away, h) = (History(Case::new()), History(Case::new()));
        let claim = |h: &History| {
            let note = h.note();
            let owned = witness::Owned {
                landed: vec![note.base_commit.clone()],
                ..witness::Owned::default()
            };
            witness::Claim::all(&note, &owned).unwrap().remove(0)
        };
        let (failed, good) = (claim(&away), claim(&h));
        fs::remove_dir_all(away.0.folder.path().join("linked")).unwrap();
        for moves in [false, true] {
            let owner = owner_git(&h);
            witness::AFTER_CLAIM.set(Some(Box::new(move || {
                if moves {
                    owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
                }
            })));
            let claims = vec![failed.clone(), good.clone(), good.clone()];
            let mut held = witness::Held::new(claims, soon(), false);
            let found = held.find();
            witness::AFTER_CLAIM.set(None);
            let e = found.map(|found| found.moved).unwrap_err();
            assert_eq!(e.kind, RefusalKind::GitFailed, "moves {moves}: {e:?}");
            assert_eq!(held.blocked, [0], "moves {moves}");
        }
    }

    /// A branch that moves before every comparison, a folder that is gone after the search, and one that
    /// is gone before it: each says what it is.
    #[test]
    fn a_move_and_a_refusal_of_git_are_told_apart() {
        for way in WAYS {
            let h = History(Case::new());
            h.land(1);
            let owner = owner_git(&h);
            let around = Around {
                after_finding: Some(Box::new(move || {
                    owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
                })),
                ..Around::default()
            };
            let why = go(way, h, around).unwrap_err();
            match way {
                Way::Delete => {
                    assert!(
                        why.starts_with("yard-busy: Your branches or tags moved each time"),
                        "{why}"
                    );
                    assert!(
                        why.contains("Try again when nothing changes them."),
                        "{why}"
                    );
                }
                Way::Prune => assert!(why.starts_with("Busy"), "{why}"),
                Way::RunRm => assert!(why.contains("moved each time"), "{why}"),
            }
            // `run --rm` checks at its end that the project is there.
            let moves = [(true, "after"), (false, "before")];
            for (after, when) in moves.into_iter().filter(|_| way != Way::RunRm) {
                let h = History(Case::new());
                h.land(1);
                let linked = h.0.folder.path().join("linked");
                let away = linked.with_file_name("moved");
                let (from, to) = (linked.clone(), away.clone());
                let searches = Rc::new(std::cell::Cell::new(0));
                let counted = searches.clone();
                let gone = move || {
                    counted.set(counted.get() + 1);
                    if counted.get() == 1 {
                        fs::rename(&from, &to).unwrap();
                    }
                };
                let around = match after {
                    // A refusal under the lock of all yards is no move: nothing searches again.
                    true => Around {
                        after_finding: Some(Box::new(gone)),
                        ..Around::default()
                    },
                    false => Around {
                        late: Some(Box::new(gone)),
                        ..Around::default()
                    },
                };
                witness::SEARCHES.set(0);
                let why = go(way, h, around).unwrap_err();
                assert!(
                    !why.contains("in time") && !why.contains("moved each"),
                    "{when}: {why}"
                );
                assert_eq!(witness::SEARCHES.get(), 1, "{when}: {why}");
                assert!(!after || searches.get() == 1, "{when}: {why}");
                assert!(
                    why.contains("is gone") || why.contains("If you moved it"),
                    "{when}: {why}"
                );
            }
        }
    }

    /// A comparison that refuses leaves the yard with exactly the push setting that it had. The setting
    /// goes only behind the rename, and when that fails the yard gets its name back.
    #[test]
    fn a_refused_comparison_keeps_the_push_setting() {
        for way in [Way::Delete, Way::Prune] {
            let h = History(Case::new());
            h.land(1);
            let project = h.0.project.project_id.clone();
            let push = h.0.paths.yards_dir.with_file_name("push");
            ensure_private_dir(&push.join("projects")).unwrap();
            let settings = push.join(format!("projects/{project}.json"));
            let named = serde_json::json!({
                "project_id": project, "repository": "owner/repo", "repository_id": 1,
                "installation_id": 1, "app_id": 7, "all_yards": false,
                "enabled_yards": [h.0.layout.yard_id.as_str(), "other"], "disabled_yards": [],
            });
            fs::write(&settings, named.to_string()).unwrap();
            fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();
            let before = fs::read(&settings).unwrap();
            let owner = owner_git(&h);
            let after = Rc::new(std::cell::RefCell::new(None));
            let seen = after.clone();
            let around = Around {
                after_finding: Some(Box::new(move || {
                    owner(&["commit", "-q", "--allow-empty", "-m", "later"]);
                })),
                end: Some(Box::new(move || {
                    *seen.borrow_mut() = fs::read(&settings).ok()
                })),
                ..Around::default()
            };
            let why = go(way, h, around).unwrap_err();
            assert!(
                why.contains("moved each time") || why.starts_with("Busy"),
                "{way:?}: {why}"
            );
            assert_eq!(after.take(), Some(before), "{way:?}");
        }
    }

    /// The owner fetches a commit onto a branch without checking it out, the copy
    /// gets it, the owner deletes the branch, and after two weeks `git gc` takes the commit away. The
    /// copy has the last one, so `delete` keeps the yard and names the whole commit. Without `gc` the
    /// yard goes, and the printed `git branch` command works.
    #[test]
    fn delete_keeps_the_last_copy_of_a_delivery() {
        // `late`: Git collects it after the look, before the yard goes.
        for (collected, late) in [(false, false), (true, false), (true, true)] {
            let h = History(Case::new());
            let owner = owner_git(&h);
            let tree = owner(&["rev-parse", "HEAD^{tree}"]);
            let side = owner(&["commit-tree", &tree, "-p", "HEAD", "-m", "side"]);
            owner(&["branch", "side", &side]);
            let linked = h.0.folder.path().join("linked");
            git(
                h.0.copy(),
                &["fetch", "-q", linked.to_str().unwrap(), &side],
            );
            let mut note = h.note();
            note.offers.push(side.clone());
            h.write(&note);
            owner(&["branch", "-D", "side"]);
            let (by, commit) = (owner.clone(), side.clone());
            let collect = move || {
                let common = PathBuf::from(by(&[
                    "rev-parse",
                    "--path-format=absolute",
                    "--git-common-dir",
                ]));
                let old = std::time::SystemTime::now() - Duration::from_secs(21 * 24 * 3600);
                let mut todo = vec![common.join("objects")];
                while let Some(dir) = todo.pop() {
                    for entry in fs::read_dir(dir).unwrap() {
                        let entry = entry.unwrap();
                        match entry.file_type().unwrap().is_dir() {
                            true => todo.push(entry.path()),
                            false => File::open(entry.path())
                                .and_then(|f| f.set_modified(old))
                                .unwrap(),
                        }
                    }
                }
                by(&["gc", "-q"]);
                let gone = ["cat-file", "-e", &commit];
                let asked = crate::handover::fixtures::test_git::git_command_with(
                    &linked,
                    &crate::handover::fixtures::git_program(),
                )
                .args(gone)
                .output()
                .unwrap();
                assert!(!asked.status.success(), "the control: gc kept it");
            };
            if collected && !late {
                collect();
            }
            if !collected {
                // The line that `delete` prints works while the project has the commit.
                let keep = format!("delivered-{}", &side[..12]);
                owner(&["branch", &keep, &side]);
                owner(&["branch", "-D", &keep]);
            }
            let around = Around {
                // The previews would collect it before the command.
                preview: !late,
                late: late.then(|| Box::new(collect) as Box<dyn Fn()>),
                ..Around::default()
            };
            let end = go(Way::Delete, h, around);
            match collected {
                false => {
                    let said = end.unwrap();
                    let keep = format!("`git branch delivered-{} {side}`", &side[..12]);
                    // Once, as the look has named it, and not as gone during the check.
                    assert_eq!(said.matches(&keep).count(), 1, "{said}");
                    assert!(
                        !said.contains("on no branch or tag of yours now:"),
                        "{said}"
                    );
                }
                true => {
                    let why = end.unwrap_err();
                    let last = format!("can hold the last copy of the commit {side}");
                    assert!(why.starts_with("unlanded-commits: "), "{why}");
                    assert!(why.contains(&last), "{why}");
                    assert!(why.contains("no command yet"), "{why}");
                    assert!(why.contains("sandyard delete --force"), "{why}");
                }
            }
        }
    }

    /// The copy does not say which deliveries it has, and every other question has an answer. It may
    /// hold the last copy of one, so the yard stays, also in the preview.
    #[test]
    fn a_look_without_an_answer_about_deliveries_keeps_the_yard() {
        for (fails, way) in [
            (false, Way::Delete),
            (true, Way::Delete),
            (true, Way::RunRm),
        ] {
            let h = History(Case::new());
            let owner = owner_git(&h);
            let tree = owner(&["rev-parse", "HEAD^{tree}"]);
            let side = owner(&["commit-tree", &tree, "-p", "HEAD", "-m", "side"]);
            let linked = h.0.folder.path().join("linked");
            git(
                h.0.copy(),
                &["fetch", "-q", linked.to_str().unwrap(), &side],
            );
            let mut note = h.note();
            note.offers.push(side.clone());
            h.write(&note);
            crate::work::tests::NO_DELIVERIES.set(fails);
            let around = Around {
                preview: way == Way::Delete,
                ..Around::default()
            };
            let end = go(way, h, around);
            crate::work::tests::NO_DELIVERIES.set(false);
            match (fails, way) {
                (false, _) => assert!(end.unwrap().contains(&side[..12])),
                (true, Way::Delete) => {
                    let why = end.unwrap_err();
                    assert!(why.starts_with("work-unknown: "), "{why}");
                    assert!(why.contains("sandyard delete --force"), "{why}");
                }
                (true, _) => {
                    let why = end.unwrap_err();
                    assert!(why.contains("Unreadable"), "{why}");
                }
            }
        }
    }

    #[test]
    fn an_amend_after_the_long_look_keeps_a_delivery_unless_a_tag_holds_it() {
        for tagged in [true, false] {
            for prune in [true, false] {
                let h = History(Case::new());
                h.commit("owner");
                let tip = h.owner(&["rev-parse", "HEAD"]);
                let owner = h.0.folder.path().join("linked");
                git(h.0.copy(), &["fetch", "-q", owner.to_str().unwrap(), &tip]);
                let mut note = h.note();
                note.offers.push(tip);
                h.write(&note);
                let amend = &["commit", "-q", "--amend", "--allow-empty", "-m", "later"];
                check_after_long_look(h, amend, tagged, prune);
            }
        }
    }

    /// The files are then not as in the commit that the copy began with, and still nothing of the agent
    /// is among them. Real Git answers here.
    #[test]
    fn a_yard_that_moved_on_to_a_delivered_commit_goes() {
        /// The owner commits, `sync` notes it, and the commit arrives in the copy.
        fn deliver(h: &History, text: &str) -> String {
            fs::write(h.0.folder.path().join("linked/kept.txt"), text).unwrap();
            h.owner(&["add", "kept.txt"]);
            h.owner(&["commit", "-q", "-m", text]);
            let tip = h.owner(&["rev-parse", "HEAD"]);
            let from = h.0.folder.path().join("linked");
            git(h.0.copy(), &["fetch", "-q", from.to_str().unwrap(), &tip]);
            let mut note = h.note();
            note.offers.push(tip.clone());
            h.write(&note);
            tip
        }
        let take = |h: &History, tip: &str| {
            git(h.0.copy(), &["merge", "-q", "--ff-only", tip]);
        };
        let write = |h: &History, name: &str| {
            fs::write(h.0.copy().join(name), "agent").unwrap();
        };
        type Change<'a> = &'a dyn Fn(&History, &str);
        type Reasons<'a> = &'a [(KeepKind, bool, u64)];
        let cases: &[(&str, Change, Reasons)] = &[
            ("only delivered", &|_, _| (), &[]),
            (
                "an offer recorded before delivery that never arrived",
                &|h, _| {
                    let mut note = h.note();
                    note.offers.push("2".repeat(40));
                    h.write(&note);
                },
                &[],
            ),
            ("taken", &|h, tip| take(h, tip), &[]),
            (
                "taken and the agent's next commit landed",
                &|h, tip| {
                    take(h, tip);
                    h.land(1);
                },
                &[],
            ),
            (
                "a draft on a branch beside the replacement",
                &|h, tip| {
                    git(h.0.copy(), &["branch", "draft", tip]);
                    h.back(1);
                    take(h, &deliver(h, "final"));
                },
                &[(Delivery, true, 1)],
            ),
            (
                "an earlier delivery now recorded only as given",
                &|h, tip| {
                    git(h.0.copy(), &["branch", "draft", tip]);
                    h.back(1);
                    let mut note = h.note();
                    note.given = std::mem::take(&mut note.offers);
                    h.write(&note);
                    take(h, &deliver(h, "final"));
                },
                &[(Delivery, true, 1)],
            ),
            (
                "an earlier delivery remains only as a loose object",
                &|h, _| {
                    h.back(1);
                    take(h, &deliver(h, "final"));
                },
                &[(Delivery, true, 1)],
            ),
            (
                "an earlier delivery is held by the owner's tag",
                &|h, tip| {
                    git(h.0.copy(), &["branch", "draft", tip]);
                    h.owner(&["tag", "draft", tip]);
                    h.back(1);
                    take(h, &deliver(h, "final"));
                },
                &[],
            ),
            (
                "taken, and a later one only delivered",
                &|h, tip| {
                    deliver(h, "three");
                    take(h, tip);
                },
                &[],
            ),
            (
                "taken, and a commit that nobody has delivered is noted nowhere",
                &|h, tip| {
                    take(h, tip);
                    let mut note = h.note();
                    note.offers.clear();
                    h.write(&note);
                },
                &[(Unlanded, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "taken, and the owner has it no more",
                &|h, tip| {
                    take(h, tip);
                    h.back(1);
                },
                &[(Delivery, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "taken, and the owner has it only on a tag",
                &|h, tip| {
                    take(h, tip);
                    h.owner(&["tag", "kept"]);
                    h.back(1);
                },
                &[],
            ),
            (
                "taken, and a file changed",
                &|h, tip| {
                    take(h, tip);
                    write(h, "kept.txt");
                },
                &[(Unstaged, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "taken, and a change that Git was told not to show",
                &|h, tip| {
                    take(h, tip);
                    git(
                        h.0.copy(),
                        &["update-index", "--assume-unchanged", "kept.txt"],
                    );
                    write(h, "kept.txt");
                },
                &[(Hidden, true, 1), (NotAsCommitted, true, 1)],
            ),
            (
                "taken, and a commit of the agent",
                &|h, tip| {
                    take(h, tip);
                    h.commit("agent");
                },
                &[(Unlanded, true, 1)],
            ),
            (
                "taken, and a file of the first commit missing",
                &|h, tip| {
                    take(h, tip);
                    fs::remove_file(h.0.copy().join("link")).unwrap();
                },
                &[(Unstaged, true, 1), (NotAsCommitted, true, 2)],
            ),
        ];
        for (what, change, expected) in cases {
            let history = History(Case::new());
            let tip = deliver(&history, "two");
            change(&history, &tip);
            history.0.ask_git().is(what, expected);
        }
    }

    fn tags_in(repo: &Path) -> usize {
        let format = "--batch-check=%(objecttype)";
        let all = git(repo, &["cat-file", "--batch-all-objects", format]);
        all.lines().filter(|kind| *kind == "tag").count()
    }

    /// The copy gets the owner's tags without their names. Only the owner can say whose they are.
    #[test]
    fn the_tags_of_the_owner_are_no_work_of_the_agent() {
        let tagged = || {
            Case::of(|owner| {
                git(owner, &["tag", "-a", "v1", "-m", "owner"]);
                git(owner, &["tag", "-a", "v2", "-m", "a tag of a tag", "v1"]);
            })
        };
        type Change = fn(&Case, &Path);
        type Reasons<'a> = &'a [(KeepKind, bool, u64)];
        let cases: &[(&str, Change, Reasons)] = &[
            ("nothing", |_, _| (), &[]),
            (
                "a tag that the owner has moved",
                |_, owner| drop(git(owner, &["tag", "-f", "-a", "v1", "-m", "moved"])),
                &[],
            ),
            (
                "another tag of the agent",
                |case, _| drop(git(case.copy(), &["tag", "-a", "v3", "-m", "agent"])),
                &[(Lost, true, 1)],
            ),
            (
                "a tag of the agent with the name of the owner's",
                |case, _| drop(git(case.copy(), &["tag", "-a", "v1", "-m", "agent"])),
                &[(Lost, true, 1)],
            ),
        ];
        for (what, change, expected) in cases {
            let case = tagged();
            assert_eq!(tags_in(case.copy()), 2);
            change(&case, &case.folder.path().join("owner"));
            case.ask_git().is(what, expected);
        }

        // The owner does not have them any more, so nobody else can say whose they are.
        let case = tagged();
        let owner = case.folder.path().join("owner");
        git(&owner, &["tag", "-d", "v1", "v2"]);
        git(&owner, &["prune", "--expire=now"]);
        assert_eq!(tags_in(&owner), 0);
        let reasons = case.ask_git().reasons;
        // In both copies.
        let found: Vec<_> = reasons.iter().map(|r| (r.kind, r.count)).collect();
        assert_eq!(found, [(Lost, 2), (Lost, 2)], "{reasons:?}");
    }

    /// The graph names the commit of the agent as a parent of the owner's, so Git with its graph
    /// takes it for the owner's.
    #[test]
    fn a_graph_of_the_agent_hides_no_commit() {
        let case = Case::new();
        let copy = case.copy();
        let commit = ["commit-tree", "HEAD^{tree}", "-m", "agent"];
        let hidden = git(copy, &commit);
        let base = git(copy, &["rev-parse", "HEAD"]);
        git(copy, &["update-ref", "refs/heads/side", &hidden]);
        git(copy, &["commit-graph", "write", "--reachable"]);
        git(copy, &["update-ref", "-d", "refs/heads/side"]);
        let graph = copy.join(".git/objects/info/commit-graph");
        let mut bytes = fs::read(&graph).unwrap();
        forge(&mut bytes, &base, &hidden);
        fs::remove_file(&graph).unwrap();
        fs::write(&graph, bytes).unwrap();
        // The control: this is what Git says when it believes the graph.
        let all = git(copy, &["rev-list", &base]);
        assert_eq!(all, format!("{base}\n{hidden}"));
        case.ask_git().is("a graph", &[(Lost, true, 1)]);
    }

    /// Makes `parent` the first parent of `child` in a commit graph, and its checksum right again.
    fn forge(graph: &mut [u8], child: &str, parent: &str) {
        let chunk = |name: &[u8]| {
            let table = graph[8..].chunks(12).find(|c| c.starts_with(name));
            u64::from_be_bytes(table.unwrap()[4..12].try_into().unwrap()) as usize
        };
        let (names, data) = (chunk(b"OIDL"), chunk(b"CDAT"));
        let hex = |at: usize| -> String {
            let number = &graph[names + at * 20..][..20];
            number.iter().map(|b| format!("{b:02x}")).collect()
        };
        let place = |commit: &str| (0..2).find(|at| hex(*at) == commit).unwrap();
        let (child, parent) = (place(child), place(parent));
        // 36 bytes for each commit: its files, two parents, its generation and time.
        let row = data + child * 36;
        graph[row + 20..row + 24].copy_from_slice(&(parent as u32).to_be_bytes());
        let end = graph.len() - 20;
        let sum = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &graph[..end]);
        graph[end..].copy_from_slice(sum.as_ref());
    }

    #[test]
    fn a_shallow_project_is_like_any_other_and_hides_nothing() {
        // The owner has only the last of two commits, and a tag there.
        let case = Case::of(|owner| {
            git(owner, &["commit", "-q", "--allow-empty", "-m", "second"]);
            git(owner, &["tag", "-a", "v1", "-m", "owner"]);
            let whole = owner.with_file_name("whole");
            fs::rename(owner, &whole).unwrap();
            let from = format!("file://{}", whole.display());
            let root = owner.parent().unwrap();
            git(root, &["clone", "-q", "--depth=1", &from, "owner"]);
            assert!(owner.join(".git/shallow").exists());
            assert_eq!(git(owner, &["cat-file", "-t", "v1"]), "tag");
        });
        assert!(case.copy().join(".git/shallow").exists());
        assert_eq!(tags_in(case.copy()), 1);
        case.ask_git().is("nothing changed", &[]);

        // The agent says that its own second commit has no parent, and leaves only that one a name.
        let case = Case::new();
        let copy = case.copy();
        let commit = |parent: &str| {
            let commit = ["commit-tree", "HEAD^{tree}", "-p", parent, "-m", "agent"];
            git(copy, &commit)
        };
        let first = commit("HEAD");
        let second = commit(&first);
        git(copy, &["update-ref", "refs/heads/side", &second]);
        fs::write(copy.join(".git/shallow"), format!("{second}\n")).unwrap();
        assert_eq!(git(copy, &["rev-list", "side"]), second);
        let outcome = case.ask_git();
        outcome.is("a cut", &[(Unlanded, true, 1), (Lost, true, 1)]);
    }

    /// The caller hears "kept" exactly when the yard is still there.
    #[test]
    fn a_removal_that_fails_is_told_as_it_is() {
        let outcome = Case::new().decide(Ok(Look::default()), |case| {
            ensure_private_dir(&case.paths.yards_dir.join(".tmp-yard-1")).unwrap();
        });
        outcome.is("the other name is taken", &[(RemovalRefused, false, 1)]);

        let case = Case::new();
        ensure_private_dir(&case.layout.review_repo_dir).unwrap();
        fs::write(case.layout.review_repo_dir.join("object"), "x").unwrap();
        let rights = |mode| {
            let rights = fs::Permissions::from_mode(mode);
            fs::set_permissions(&case.paths.reviews_dir, rights).unwrap();
        };
        rights(0o500);
        let seen = case.copies.iter().map(|copy| Seen {
            copy: copy.clone(),
            look: Ok(Look::default()),
            head: None,
            owned: Default::default(),
        });
        let seen = seen.collect();
        let copies: Vec<_> = case.copies.iter().map(|copy| &**copy).collect();
        let (paths, project, layout) = (&case.paths, &case.project, &case.layout);
        let look = |_: &_, _: &_| Ok(seen);
        let answer = decide(
            paths,
            project,
            layout,
            case.lock,
            &copies,
            soon(),
            look,
            || (),
        );
        rights(0o700);
        assert!(matches!(&answer, Retention::NotAllRemoved(_)), "{answer:?}");
        assert!(!layout.yard_dir.exists() && layout.review_repo_dir.exists());
    }

    /// A program that a run has left behind needs no lock. It writes after the last question, and each
    /// time what it leaves is something that would not keep a yard.
    #[test]
    fn a_change_after_the_first_look_keeps_the_yard() {
        type Change = fn(&Case);
        let changes: [(&str, Change); 4] = [
            ("the same content again", |c| {
                let kept = c.copy().join("kept.txt");
                let time = fs::metadata(&kept).unwrap().modified().unwrap();
                fs::write(&kept, "owner").unwrap();
                File::open(&kept).unwrap().set_modified(time).unwrap();
            }),
            ("a file that came and went", |c| {
                fs::write(c.copy().join("new"), "x").unwrap();
                fs::remove_file(c.copy().join("new")).unwrap();
            }),
            ("an object of Git", |c| {
                fs::write(c.copy().join(".git/objects/new"), "x").unwrap();
            }),
            ("a new checkpoint", |c| {
                ensure_private_dir(&c.yard().join("checkpoints")).unwrap();
            }),
        ];
        for (what, change) in changes {
            let outcome = Case::new().decide(Ok(Look::default()), |case| {
                // The kernel notes the time in steps of some milliseconds.
                std::thread::sleep(std::time::Duration::from_millis(20));
                change(case);
            });
            outcome.is(what, &[(ChangedMeanwhile, false, 1)]);
        }
        // Beside another reason it is named too.
        let look = Look {
            commits: 1,
            ..Default::default()
        };
        let outcome = Case::new().decide(Ok(look), |case| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::write(case.copy().join(".git/objects/new"), "x").unwrap();
        });
        let both = [(Unlanded, true, 1), (ChangedMeanwhile, false, 1)];
        outcome.is("both", &both);
    }

    /// The long look is over, and nothing was found. Each of these changes comes before the yard loses
    /// its name.
    #[test]
    fn a_change_between_the_two_looks_keeps_the_yard() {
        type Change = fn(&YardLayout);
        let changes: [(&str, Change); 6] = [
            ("the same content again", |yard| {
                fs::write(yard.copy_dir.join("kept.txt"), "owner").unwrap();
            }),
            ("work in a folder", |yard| {
                fs::write(yard.copy_dir.join("folder/deep/work"), "x").unwrap();
            }),
            ("a file that came and went", |yard| {
                fs::write(yard.copy_dir.join("new"), "x").unwrap();
                fs::remove_file(yard.copy_dir.join("new")).unwrap();
            }),
            ("an object of Git", |yard| {
                fs::write(yard.copy_dir.join(".git/objects/new"), "x").unwrap();
            }),
            ("a new checkpoint", |yard| {
                ensure_private_dir(&yard.yard_dir.join("checkpoints")).unwrap();
            }),
            ("a note of another run", |yard| {
                let lock = fs::OpenOptions::new()
                    .write(true)
                    .open(yard.yard_dir.join(".lock"));
                lock.unwrap().set_len(0).unwrap();
            }),
        ];
        for (what, change) in changes {
            let outcome = Case::new().decide_and(|yard| {
                // The kernel notes the time in steps of some milliseconds.
                std::thread::sleep(std::time::Duration::from_millis(20));
                change(yard);
            });
            outcome.is(what, &[(ChangedMeanwhile, false, 1)]);
        }
        // The control: without a change it goes.
        Case::new().decide_and(|_| ()).is("clean", &[]);
    }

    /// Under the lock of all yards the look must end soon, whatever the agent has made. So it begins at
    /// the top, where Sandyard's own files and the Git folders are.
    #[test]
    fn the_short_look_sees_the_nearest_entries() {
        let folder = tempfile::tempdir().unwrap();
        let top = folder.path();
        fs::create_dir_all(top.join("a/deep/er")).unwrap();
        fs::write(top.join("a/deep/er/far"), "").unwrap();
        fs::write(top.join("a/near"), "").unwrap();
        fs::create_dir(top.join("b")).unwrap();
        fs::write(top.join("b/near"), "").unwrap();
        fs::write(top.join("z"), "").unwrap();
        symlink("a", top.join("link")).unwrap();
        let opened = anchor(top).unwrap();
        let seen = |limit| {
            let mut seen = vec![];
            walk_nearest(&opened, limit, NEAREST, &mut |path, _, _, _| {
                seen.push(path.to_str().unwrap().to_owned());
                Ok(true)
            })
            .unwrap();
            seen
        };
        let all = [
            "a",
            "b",
            "link",
            "z",
            "a/deep",
            "a/near",
            "b/near",
            "a/deep/er",
            "a/deep/er/far",
        ];
        assert_eq!(seen(NEAREST), all);
        for limit in 0..=all.len() {
            assert_eq!(seen(limit), all[..limit]);
        }

        let print = |limit| Print::of(&opened, Reach::Nearest(limit)).unwrap();
        let (few, every) = (print(7), print(NEAREST));
        std::thread::sleep(Duration::from_millis(20));
        fs::write(top.join("a/deep/er/far"), "work").unwrap();
        assert_eq!(print(7), few, "too far for this limit");
        assert_ne!(print(NEAREST), every);
        fs::write(top.join("b/near"), "work").unwrap();
        assert_ne!(print(7), few);
    }

    /// One folder with very many files must not hold the lock while all their names are read.
    #[test]
    fn the_short_look_does_not_read_a_large_folder_to_its_end() {
        let folder = tempfile::tempdir().unwrap();
        let top = folder.path();
        fs::create_dir(top.join("a")).unwrap();
        for n in 0..40 {
            fs::write(top.join(format!("a/{n:02}")), "").unwrap();
        }
        let opened = anchor(top).unwrap();
        let seen = |most| {
            let mut seen = vec![];
            walk_nearest(&opened, 100, most, &mut |path, _, _, _| {
                seen.push(path.to_owned());
                Ok(true)
            })
            .unwrap();
            seen
        };
        let few = seen(7);
        assert_eq!(few.len(), 1 + 7);
        assert!(few.is_sorted());
        assert_eq!(seen(7), few, "the same ones each time");
        assert_eq!(seen(100).len(), 1 + 40);
    }

    /// Every command that starts a run, saves a checkpoint or deletes asks for the yard like this.
    #[test]
    fn nobody_gets_the_yard_between_the_look_and_the_removal() {
        let case = Case::new();
        let (paths, project) = (case.paths.clone(), case.project.clone());
        let yard = case.layout.yard_id.clone();
        let yard_dir = case.layout.yard_dir.clone();
        let file = File::open(yard_dir.join(".lock")).unwrap();
        let (begun, done) = (AtomicBool::new(false), AtomicBool::new(false));
        std::thread::scope(|scope| {
            let others = scope.spawn(|| {
                while !begun.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                let mut tries = 0;
                while !done.load(Ordering::SeqCst) {
                    if file.try_lock().is_ok() {
                        // Only the lock of a yard that has gone is free.
                        assert!(!yard_dir.exists(), "the yard was free in between");
                        file.unlock().unwrap();
                    }
                    tries += 1;
                }
                tries
            });
            let outcome = case.decide(Ok(Look::default()), |case| {
                begun.store(true, Ordering::SeqCst);
                let start = yards::acquire_yard(&paths, &project, None, Some(&yard));
                assert_eq!(start.unwrap_err().kind, RefusalKind::YardBusy);
                let other = yards::lock_existing_yard(&paths, &project, None, Some(&yard));
                assert_eq!(other.unwrap_err().kind, RefusalKind::YardBusy);
                assert!(case.yard().exists());
            });
            done.store(true, Ordering::SeqCst);
            outcome.is("clean", &[]);
            assert!(others.join().unwrap() > 0);
        });
        let gone = yards::lock_existing_yard(&paths, &project, None, Some(&yard));
        assert_ne!(gone.unwrap_err().kind, RefusalKind::YardBusy);
    }

    #[test]
    fn a_yard_in_use_or_with_another_lock_is_not_even_looked_at() {
        let case = Case::new();
        let limits = YardLimits::default();
        let none = &KeptNono::at(Path::new("/nonexistent"));
        let yard = case.layout.yard_id.clone();
        let kept = remove_if_nothing_is_lost(&case.paths, &case.project, &yard, &[], &limits, none);
        let Retention::Kept(reasons) = kept else {
            panic!("{kept:?}")
        };
        assert_eq!(reasons.len(), 1);
        assert_eq!(reasons[0].kind, Running);
        let other = YardId::new("yard-9").unwrap();
        let kept =
            remove_if_nothing_is_lost(&case.paths, &case.project, &other, &[], &limits, none);
        assert!(matches!(&kept, Retention::Kept(r) if r[0].kind == Unreadable));

        // What a later version keeps in its yard is not known here.
        let path = case.layout.yard_dir.join("identity");
        let before = fs::read_to_string(&path).unwrap();
        fs::write(&path, before.replacen('{', "{\"needs\":11,", 1)).unwrap();
        let kept = remove_if_nothing_is_lost(&case.paths, &case.project, &yard, &[], &limits, none);
        let Retention::Kept(reasons) = kept else {
            panic!("{kept:?}")
        };
        let detail = reasons[0].detail.as_ref().unwrap();
        assert!(
            detail.contains("yard-1 needs Sandyard 0.11 or newer"),
            "{detail}"
        );
        fs::write(&path, before).unwrap();

        // A first start that is not finished, and a lock file that was replaced, so that somebody else
        // can hold the yard.
        let looked = AtomicBool::new(false);
        let path = case.layout.yard_dir.join(".lock");
        let fd = case.lock.as_fd().try_clone_to_owned().unwrap();
        let second = YardLock::from_received_fd(fd, path.clone()).unwrap();
        let kept = |layout: &YardLayout, lock: YardLock| {
            let look = |_: &_, _: &_| {
                looked.store(true, Ordering::SeqCst);
                Ok(vec![])
            };
            let kept = decide(
                &case.paths,
                &case.project,
                layout,
                lock,
                &[],
                soon(),
                look,
                || (),
            );
            let Retention::Kept(reasons) = kept else {
                panic!("{kept:?}")
            };
            assert_eq!(reasons.len(), 1, "{reasons:?}");
            assert_eq!(reasons[0].kind, Unreadable);
            reasons[0].detail.clone().unwrap()
        };
        let mut unfinished = case.layout.clone();
        unfinished.staging_dir = Some(case.layout.yard_dir.clone());
        let said = kept(&unfinished, second);
        assert_eq!(said, "The first start of this yard is not finished.");
        let new = case.layout.yard_dir.join("new");
        fs::copy(&path, &new).unwrap();
        fs::rename(new, path).unwrap();
        assert_eq!(kept(&case.layout, case.lock), "The yard was replaced.");
        assert!(!looked.into_inner() && case.layout.yard_dir.join("identity").exists());
    }

    #[test]
    fn a_service_has_ended_only_when_systemd_says_so() {
        let ended = |answer: &str| has_ended(answer).map_err(|e| e.message);
        assert_eq!(ended("ActiveState=inactive\nControlGroup=\n"), Ok(true));
        assert_eq!(ended("ActiveState=failed\nControlGroup=\n"), Ok(true));
        for state in ["active", "activating", "deactivating", "reloading", "new"] {
            assert_eq!(
                ended(&format!("ControlGroup=\nActiveState={state}\n")),
                Ok(false)
            );
        }
        assert!(ended("").is_err());
        assert!(ended("ControlGroup=\n").is_err());
        // It has ended, and the group of its programs is still there. This one has this test in it.
        let own = fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = own.lines().find_map(|line| line.strip_prefix("0::"));
        let answer = format!("ActiveState=failed\nControlGroup={}\n", own.unwrap());
        assert_eq!(ended(&answer), Ok(false));
        let answer = "ActiveState=failed\nControlGroup=/no-such-group\n";
        assert_eq!(ended(answer), Ok(true));
    }

    /// The record of the yard is known to the removal, and a record that does not fit keeps it.
    #[test]
    fn a_record_that_does_not_fit_keeps_the_yard() {
        type Change = fn(&mut serde_json::Value);
        let changes: [(&str, Change); 4] = [
            ("another lock", |r| {
                r["lock"]["ino"] = (r["lock"]["ino"].as_u64().unwrap() + 1).into()
            }),
            ("another project", |r| r["project_id"] = "other".into()),
            ("another version", |r| r["version"] = 2.into()),
            ("an unknown field", |r| r["more"] = true.into()),
        ];
        let record = |case: &Case| case.yard().join(yards::RECORD);
        let try_run = |case: &Case| {
            let before = fs::read(record(case)).unwrap();
            let run = RunId::new("run-2").unwrap();
            yards::begin_run(case.yard(), &case.lock, &run, &case.project).unwrap();
            yards::note_copy(case.yard(), &case.lock, "copy-new").unwrap();
            yards::end_run(case.yard(), &case.lock, &run).unwrap();
            assert_eq!(fs::read(record(case)).unwrap(), before);
        };
        for (what, change) in changes {
            let case = Case::new();
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(record(&case)).unwrap()).unwrap();
            change(&mut value);
            fs::write(record(&case), serde_json::to_vec(&value).unwrap()).unwrap();
            try_run(&case);
            case.decide(Ok(Look::default()), |_| ())
                .is(what, &[(Unreadable, false, 1)]);
        }
        let case = Case::new();
        fs::write(record(&case), "{").unwrap();
        try_run(&case);
        case.decide(Ok(Look::default()), |_| ())
            .is("not a record", &[(Unreadable, false, 1)]);
        let case = Case::new();
        fs::set_permissions(record(&case), fs::Permissions::from_mode(0o644)).unwrap();
        try_run(&case);
        case.decide(Ok(Look::default()), |_| ())
            .is("readable by others", &[(Unreadable, false, 1)]);
        let case = Case::new();
        case.put(".instance.new", "partial");
        case.decide(Ok(Look::default()), |_| ())
            .is("an interrupted write", &[(UnknownEntry, false, 1)]);
        // The control: the same record unchanged, rewritten in the same way.
        let case = Case::new();
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(record(&case)).unwrap()).unwrap();
        fs::write(record(&case), serde_json::to_vec(&value).unwrap()).unwrap();
        case.decide(Ok(Look::default()), |_| ())
            .is("unchanged", &[]);
    }

    /// The first run of a yard from before the record takes only the copies with folder and note.
    #[test]
    fn an_older_yard_takes_its_matching_copies_at_its_first_run() {
        let case = Case::new();
        fs::remove_file(case.yard().join(yards::RECORD)).unwrap();
        fs::create_dir(case.yard().join("copy-nonote")).unwrap();
        let yard = File::open(case.yard()).unwrap();
        let older = yards::history(&yard).unwrap();
        assert!(older.record.is_none() && older.uncertain.is_some());
        let run = RunId::new("run-1").unwrap();
        yards::begin_run(case.yard(), &case.lock, &run, &case.project).unwrap();
        let record = yards::history(&yard).unwrap().record.unwrap();
        let expected: BTreeSet<_> = case.copies.iter().cloned().collect();
        assert_eq!(record.copies, expected);
        assert!(record.derived && record.instance == older.instance);
        assert_eq!(record.running, Some(run));
    }

    /// A normal end leaves `.lock` empty, and only the record still names the run. Every answer of
    /// systemd except a finished unit without programs keeps the yard.
    #[test]
    fn the_recorded_run_is_asked_about_although_the_lock_is_empty() {
        let case = Case::new();
        let run = RunId::new("run-1").unwrap();
        yards::begin_run(case.yard(), &case.lock, &run, &case.project).unwrap();
        let lock = case.yard().join(".lock");
        fs::write(&lock, run.as_str()).unwrap();
        fs::write(&lock, "").unwrap();
        yards::end_run(case.yard(), &case.lock, &run).unwrap();
        let yard = File::open(case.yard()).unwrap();
        let asked = std::cell::RefCell::new(vec![]);
        let with = |answer: SandyardResult<&str>| {
            let ask = |run: &RunId| {
                asked.borrow_mut().push(run.clone());
                answer.clone().map(str::to_owned)
            };
            last_run_goes_on_with(&yard, &ask).map_err(|e| e.message)
        };
        let own = fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = own
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .unwrap();
        let populated = format!("ActiveState=inactive\nControlGroup={own}\n");
        assert_eq!(with(Ok("ActiveState=active\nControlGroup=/x\n")), Ok(true));
        assert_eq!(with(Ok(&populated)), Ok(true));
        let unavailable = "systemd did not say whether the last run has ended.";
        assert_eq!(with(Err(refuse(unavailable))), Err(unavailable.to_owned()));
        // The control: a unit that has ended without programs lets it go.
        assert_eq!(with(Ok("ActiveState=inactive\nControlGroup=\n")), Ok(false));
        assert_eq!(asked.take(), [run.clone(), run.clone(), run.clone(), run]);
        // The existing check reads only `.lock`, and asks nothing when it is empty.
        let never = |_: &RunId| -> SandyardResult<String> { panic!("asked") };
        assert_eq!(
            is_running_with(&yard, &never).map_err(|e| e.message),
            Ok(false)
        );
    }

    #[test]
    fn the_names_of_the_reasons_are_fixed() {
        let reason = KeepReason {
            kind: NotAsCommitted,
            copy: Some(KeptCopy {
                folder: "copy-1".into(),
                worktree: Some("/x".into()),
            }),
            count: 2,
            detail: None,
        };
        let expected = "2 files or folders different from the copy's base, in the copy of \"/x\"";
        assert_eq!(reason.to_string(), expected);
        let json = serde_json::to_value(&reason).unwrap();
        assert_eq!(json["kind"], "not_as_committed");
        assert_eq!(serde_json::from_value::<KeepReason>(json).unwrap(), reason);
        let json = serde_json::to_value(UncertainHistory).unwrap();
        assert_eq!(json, "uncertain_history");
    }

    // ------------------------------------------------------------------ inspections

    const ENDED: &str = "ActiveState=inactive\nControlGroup=\n";

    /// Everything that the kernel notes about each entry below the folder of a test, but the time
    /// of the last read.
    fn snapshot(root: &Path) -> BTreeMap<PathBuf, [i64; 7]> {
        let mut all = BTreeMap::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(path) = todo.pop() {
            let m = fs::symlink_metadata(&path).unwrap();
            if m.is_dir() {
                todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            }
            let (ino, mode, size) = (m.ino() as i64, i64::from(m.mode()), m.size() as i64);
            let times = [m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()];
            all.insert(
                path,
                [ino, mode, size, times[0], times[1], times[2], times[3]],
            );
        }
        all
    }

    impl Case {
        /// As after a run that has made these copies and ended normally.
        fn record(&self, copies: &[String]) -> RunId {
            let run = RunId::new("run-1").unwrap();
            yards::begin_run(self.yard(), &self.lock, &run, &self.project).unwrap();
            for copy in copies {
                yards::note_copy(self.yard(), &self.lock, copy).unwrap();
            }
            yards::end_run(self.yard(), &self.lock, &run).unwrap();
            run
        }

        /// Nothing below the folder of the test changes, whatever the inspection finds.
        fn inspect_with(
            &self,
            ask: Ask,
            look: impl FnOnce(&YardLayout, &YardLock) -> SandyardResult<Vec<Seen>>,
        ) -> Inspection {
            let before = snapshot(self.folder.path());
            let found = inspect_locked(&self.project, &self.layout, &self.lock, ask, look);
            assert_eq!(before, snapshot(self.folder.path()), "{found:?}");
            for reason in &found.reasons {
                assert!(!reason.to_string().contains(char::is_control), "{reason:?}");
            }
            found
        }

        /// What Git itself says, without the walls, after a last run that has ended.
        fn inspect(&self) -> Inspection {
            self.inspect_asking(&|_| Ok(ENDED.into()))
        }

        fn inspect_asking(&self, ask: Ask) -> Inspection {
            let limits = YardLimits::default();
            let nono = &crate::work::tests::no_walls();
            let runtime = self.paths.runtime_dir.clone();
            self.inspect_with(ask, |layout, _| {
                look_with_scratch(layout, &limits, nono, true, &runtime)
            })
        }

        fn second(&self) -> String {
            file_name(self.copy())
        }
    }

    /// Exactly these kinds of reasons, and each that belongs to a copy belongs to `copy`.
    #[track_caller]
    fn kinds_are(found: &Inspection, what: &str, copy: Option<&str>, expected: &[KeepKind]) {
        let kinds: BTreeSet<_> = found
            .reasons
            .iter()
            .map(|r| format!("{:?}", r.kind))
            .collect();
        let expected: BTreeSet<_> = expected.iter().map(|kind| format!("{kind:?}")).collect();
        assert_eq!(kinds, expected, "{what}: {:?}", found.reasons);
        if let Some(copy) = copy {
            for reason in &found.reasons {
                let place = reason.copy.as_ref().map(|c| &*c.folder);
                assert!(
                    place.is_none_or(|place| place == copy),
                    "{what}: {reason:?}"
                );
            }
        }
    }

    /// The control for every inspection below: a yard whose record proves its copies and its last
    /// stop. The rest of an earlier handover is neither used nor removed.
    #[test]
    fn an_inspection_of_a_clean_recorded_yard_finds_nothing_and_changes_nothing() {
        let case = Case::new();
        let run = case.record(&case.copies);
        let name = format!(".handover-{}", case.layout.yard_id);
        let handover = case.layout.review_repo_dir.with_file_name(name);
        ensure_private_dir(&handover.join("objects")).unwrap();
        fs::write(handover.join("objects/a"), "left").unwrap();
        let found = case.inspect();
        kinds_are(&found, "clean", None, &[]);
        assert_eq!(found.stopped.map(|stop| stop.run), Some(run));
        let history = yards::history(&File::open(case.yard()).unwrap()).unwrap();
        assert_eq!(found.instance, Some(history.instance));
        assert_eq!(fs::read(handover.join("objects/a")).unwrap(), b"left");
    }

    #[test]
    fn an_empty_checkpoint_folder_has_a_way_out_without_changing_the_list() {
        let case = Case::new();
        case.record(&case.copies);
        let store = case.yard().join("checkpoints");
        ensure_private_dir(&store).unwrap();
        let found = case.inspect();
        assert!(found.token.is_none());
        kinds_are(&found, "empty store", None, &[UnclearCheckpoint]);
        let tip = found.reasons[0].to_string();
        let yard = crate::printed::yard_option(&case.layout.yard_id);
        assert!(
            tip.contains(&format!("sandyard delete --dry-run {yard}")),
            "{tip}"
        );
        assert!(store.is_dir());
        crate::update::finish_exchange(&case.layout).unwrap();
        assert!(!store.exists());
        assert!(case.inspect().token.is_some());
    }

    #[test]
    fn prune_names_each_old_copy_with_ignored_files_and_gives_no_token() {
        let case = Case::new();
        case.record(&case.copies);
        assert!(case.inspect().token.is_some());
        let store = case.yard().join("checkpoints");
        ensure_private_dir(&store).unwrap();
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        for (seq, name) in [(1, None), (2, Some("target/")), (3, Some("my\nnotes"))] {
            let id = format!("{seq:06}");
            ensure_private_dir(&store.join(&id)).unwrap();
            let kept =
                name.map(|entry| checkpoint::Holds::new(0, &[entry.as_bytes().to_vec()], &[]));
            let note = serde_json::json!({
                "seq": seq, "copy": file_name(case.copy()), "meta": meta, "kept": kept
            });
            let path = store.join(format!("{id}.json"));
            fs::write(&path, note.to_string()).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        case.put("checkpoints/000002/target/out", "built");
        case.put("checkpoints/000003/my\nnotes", "unique");
        let found = case.inspect();
        assert!(found.token.is_none());
        kinds_are(&found, "saved", None, &[Checkpoint]);
        assert_eq!(found.reasons.len(), 3, "{found:?}");
        assert!(found.reasons.iter().all(|r| r.count == 1));
        assert_eq!(found.reasons[0].detail, None);
        for (reason, id, entry) in [
            (&found.reasons[1], "000002", "target/"),
            (&found.reasons[2], "000003", "my\\nnotes"),
        ] {
            let detail = reason.detail.as_deref().unwrap();
            let named = format!(
                "{id}, an old copy from the branch \"linked\", with 1 entry that Git ignores (\"{entry}\")"
            );
            assert!(detail.contains(&named), "{detail}");
            assert!(detail.contains(" MiB"), "{detail}");
            assert!(detail.contains("only copy"), "{detail}");
            let path = store.join(id);
            let folder = crate::escape::shell_name(path.as_os_str().as_bytes());
            let note =
                crate::escape::shell_name(path.with_extension("json").as_os_str().as_bytes());
            assert!(
                detail.ends_with(&format!(
                    "chmod -R u+rwX {folder} && rm -rf {folder} {note}"
                )),
                "{detail}"
            );
        }
    }

    #[test]
    fn prune_names_the_missing_project_folder() {
        let case = Case::new();
        case.record(&case.copies);
        let root = case.folder.path();
        fs::rename(root.join("owner"), root.join("moved")).unwrap();
        let found = case.inspect();
        assert!(found.token.is_none());
        let why = found
            .reasons
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            why.contains("project folder") && why.contains("/owner\" is gone"),
            "{why}"
        );
        assert!(why.contains("move it back"), "{why}");
        assert!(!why.contains("Install Git"), "{why}");
    }

    #[test]
    fn an_inspection_finds_each_reason_alone_and_changes_nothing() {
        type Make = fn(&Case);
        let landing: Make = |case| {
            let mut meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            meta.landing_started = Some(meta.base_commit.clone());
            yards::write_copy_metadata(&case.layout.copy_meta_file, &meta).unwrap();
        };
        let cases: &[(&str, Make, &[KeepKind])] = &[
            (
                "a missing copy",
                |case| crate::folders::remove_dir_no_follow(case.copy()).unwrap(),
                &[MissingCopy],
            ),
            ("an interrupted landing", landing, &[ReviewNotLanded]),
            (
                "an unreadable note of the copy",
                |case| fs::write(&case.layout.copy_meta_file, "{").unwrap(),
                &[Unreadable],
            ),
            (
                "a place for checkpoints without a checkpoint",
                |case| case.put(&format!("{}/x/y", checkpoint::CHECKPOINTS_DIR), ""),
                &[UnclearCheckpoint],
            ),
            (
                "a staged file",
                |case| {
                    case.put(&format!("{}/new.txt", case.second()), "agent");
                    git(case.copy(), &["add", "new.txt"]);
                },
                &[Staged, NotAsCommitted],
            ),
            (
                "a changed file",
                |case| case.put(&format!("{}/kept.txt", case.second()), "agent"),
                &[Unstaged, NotAsCommitted],
            ),
            (
                "assume-unchanged",
                |case| {
                    git(
                        case.copy(),
                        &["update-index", "--assume-unchanged", "kept.txt"],
                    );
                    case.put(&format!("{}/kept.txt", case.second()), "agent");
                },
                &[Hidden, NotAsCommitted],
            ),
            (
                "skip-worktree",
                |case| {
                    git(
                        case.copy(),
                        &["update-index", "--skip-worktree", "kept.txt"],
                    );
                    case.put(&format!("{}/kept.txt", case.second()), "agent");
                },
                &[Hidden, NotAsCommitted],
            ),
            (
                "a commit that only a reflog names",
                |case| {
                    git(
                        case.copy(),
                        &["commit", "-q", "--allow-empty", "-m", "agent"],
                    );
                    git(case.copy(), &["reset", "-q", "--hard", "HEAD~1"]);
                },
                &[Unnamed],
            ),
            (
                "a nested repository",
                |case| drop(git(&case.copy().join("folder"), &["init", "-q"])),
                &[NestedRepository, NotAsCommitted],
            ),
            (
                "a merge that waits",
                |case| {
                    let head = git(case.copy(), &["rev-parse", "HEAD"]);
                    case.put(&format!("{}/.git/MERGE_HEAD", case.second()), &head);
                },
                &[UnfinishedOperation],
            ),
        ];
        for (what, make, expected) in cases {
            let case = Case::new();
            case.record(&case.copies);
            make(&case);
            kinds_are(&case.inspect(), what, Some(&case.second()), expected);
        }
    }

    /// Waits until the kernel counts no writer of any of these files. The minute only ends a hang.
    fn wait_for_no_writer<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) {
        let end = Instant::now() + Duration::from_secs(60);
        for path in paths {
            if fs::symlink_metadata(path).unwrap().is_file() {
                let file = File::open(path).unwrap();
                while has_writer(&file).unwrap() {
                    assert!(Instant::now() < end, "{path:?} is still open for writing");
                }
            }
        }
    }

    /// What every other command repairs or clears away when it takes the lock stays, and each of it
    /// keeps the yard.
    #[test]
    fn an_inspection_repairs_nothing_that_a_command_left() {
        type Make = fn(&Case);
        let cases: &[(&str, Make, &[KeepKind])] = &[
            (
                "the scratch of a delivery",
                |case| case.put(&format!("{}/x", crate::sync::SCRATCH_DIR), ""),
                &[UnknownEntry],
            ),
            (
                "an unfinished admission",
                |case| case.put(".admit-tmp", ""),
                &[UnknownEntry],
            ),
            (
                "an interrupted exchange of a copy",
                |case| case.put(&format!("{}.new-1.fresh", case.second()), "{}"),
                &[UnknownEntry],
            ),
            (
                "an interrupted change of the record",
                |case| case.put(".instance.new", "{}"),
                &[UncertainHistory, UnknownEntry],
            ),
        ];
        for (what, make, expected) in cases {
            let case = Case::new();
            case.record(&case.copies);
            make(&case);
            // Through the lock that the offline service takes, so nothing may hold it here.
            let before = snapshot(case.folder.path());
            let Case {
                folder,
                paths,
                project,
                layout,
                lock,
                ..
            } = case;
            // A program that another test starts has for a moment everything open that this test
            // has: the lock, until it is released by name, and a file that was being written.
            File::from(lock.into_fd()).unlock().unwrap();
            wait_for_no_writer(before.keys());
            let limits = YardLimits::default();
            let nono = &crate::work::tests::no_walls();
            let found = inspect_asking(
                &paths,
                &project,
                &layout.yard_id,
                &|_| Ok(ENDED.into()),
                |layout, _| look_with_scratch(layout, &limits, nono, true, &paths.runtime_dir),
            );
            assert_eq!(before, snapshot(folder.path()), "{what}: {found:?}");
            kinds_are(&found, what, None, expected);
        }
    }

    #[test]
    fn an_inspection_keeps_a_yard_whose_copies_or_history_are_unclear() {
        // A copy that the record does not name.
        let case = Case::new();
        case.record(&case.copies[..1]);
        let found = case.inspect();
        kinds_are(
            &found,
            "an unexpected copy",
            Some(&case.second()),
            &[ExtraCopy],
        );
        assert!(found.stopped.is_some());

        // No run has ended yet, so no copy is proven.
        let case = Case::new();
        let found = case.inspect();
        kinds_are(&found, "no stop", None, &[UncertainHistory, ExtraCopy]);
        assert_eq!(
            found.reasons.iter().filter(|r| r.kind == ExtraCopy).count(),
            2
        );
        assert!(found.instance.is_some() && found.stopped.is_none());

        // A record that cannot be read.
        let case = Case::new();
        case.record(&case.copies);
        fs::write(case.yard().join(yards::RECORD), "{").unwrap();
        let found = case.inspect();
        // Nor can systemd be asked about its last run.
        let expected = [Unreadable, UncertainHistory, ExtraCopy];
        kinds_are(&found, "a broken record", None, &expected);
        assert!(found.instance.is_none() && found.stopped.is_none());
    }

    #[test]
    fn an_inspection_keeps_a_yard_without_clear_answers_from_systemd_or_git() {
        let case = Case::new();
        case.record(&case.copies);
        let active = |_: &RunId| Ok("ActiveState=active\nControlGroup=/x\n".to_owned());
        kinds_are(&case.inspect_asking(&active), "running", None, &[Running]);
        let silent = |_: &RunId| Err(refuse("systemd did not say."));
        let found = case.inspect_asking(&silent);
        kinds_are(&found, "no answer of systemd", None, &[Unreadable]);
        let ended = |_: &RunId| Ok(ENDED.to_owned());
        let failed = |_: &YardLayout, _: &YardLock| Err(refuse("The offline yard failed."));
        kinds_are(
            &case.inspect_with(&ended, failed),
            "offline",
            None,
            &[Unreadable],
        );
        // The control: the same yard with clear answers.
        kinds_are(&case.inspect(), "control", None, &[]);
    }

    /// `allow` writes the rules of a yard without its lock. A second look that sees another yard, or
    /// that cannot see it any more, keeps it.
    #[test]
    fn an_inspection_keeps_a_yard_that_changes_or_closes_meanwhile() {
        for mode in [0o700, 0o000] {
            let case = Case::new();
            case.record(&case.copies);
            let late = case.yard().join("rules.toml");
            let look = |layout: &YardLayout, _: &YardLock| {
                let nono = &crate::work::tests::no_walls();
                let runtime = &case.paths.runtime_dir;
                let seen = look_with_scratch(layout, &YardLimits::default(), nono, true, runtime);
                fs::create_dir(&late).unwrap();
                fs::set_permissions(&late, fs::Permissions::from_mode(mode)).unwrap();
                seen
            };
            let ended = |_: &RunId| Ok(ENDED.into());
            let found = inspect_locked(&case.project, &case.layout, &case.lock, &ended, look);
            fs::set_permissions(&late, fs::Permissions::from_mode(0o700)).unwrap();
            // A folder that cannot be read also leaves the fingerprint of the yard incomplete.
            let kinds: &[KeepKind] = match mode {
                0o000 => &[ChangedMeanwhile, Unreadable],
                _ => &[ChangedMeanwhile],
            };
            kinds_are(&found, &format!("{mode:o}"), None, kinds);
            assert!(found.token.is_none());
        }
    }

    /// A yard that another command holds, or whose lock is not the one held, is not looked into.
    #[test]
    fn an_inspection_needs_the_lock_of_the_yard() {
        let case = Case::new();
        case.record(&case.copies);
        let found = inspect(
            &case.paths,
            &case.project,
            &case.layout.yard_id,
            &YardLimits::default(),
            &crate::work::tests::no_walls(),
        );
        kinds_are(&found, "busy", None, &[Running]);
        let other = tempfile::tempdir().unwrap();
        fs::set_permissions(other.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let lock = yards::try_lock_yard(other.path()).unwrap();
        let never =
            |_: &YardLayout, _: &YardLock| -> SandyardResult<Vec<Seen>> { panic!("looked") };
        let ended = |_: &RunId| Ok(ENDED.into());
        let found = inspect_locked(&case.project, &case.layout, &lock, &ended, never);
        kinds_are(&found, "another lock", None, &[Unreadable]);
    }

    // ------------------------------------------------------------------ review tokens

    const GOOD: &str = "v1.0123456789abcdef0123456789abcdef.1700000000000.\
        00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    impl Case {
        fn gathered(&self, limits: TreeLimits) -> Gathered {
            let nono = &crate::work::tests::no_walls();
            let runtime = self.paths.runtime_dir.clone();
            let ended = |_: &RunId| Ok(ENDED.into());
            gather(
                &self.project,
                &self.layout,
                &self.lock,
                &ended,
                limits,
                |layout, _| look_with_scratch(layout, &YardLimits::default(), nono, true, &runtime),
            )
        }

        #[track_caller]
        fn token(&self) -> ReviewToken {
            let found = self.gathered(TREE_LIMITS).found;
            kinds_are(&found, "clean", None, &[]);
            found
                .token
                .expect("a clean yard has a token")
                .parse()
                .unwrap()
        }

        fn recheck(&self, token: &ReviewToken) -> Recheck {
            judge(token, &self.gathered(TREE_LIMITS))
        }
    }

    #[test]
    fn a_review_token_stays_while_nothing_changes() {
        let case = Case::new();
        case.put("home/.config/app/state", "first");
        case.record(&case.copies);
        let first = case.token();
        assert_eq!(case.token(), first);
        assert_eq!(first.to_string().parse::<ReviewToken>().unwrap(), first);
        let history = yards::history(&File::open(case.yard()).unwrap()).unwrap();
        assert_eq!(first.instance(), history.instance);
        assert_eq!(case.recheck(&first), Recheck::Unchanged);
    }

    /// Each change alone, against a fresh yard with its own token. The home and the review storage
    /// are covered, though no other check looks into them.
    #[test]
    fn every_change_makes_the_token_old() {
        type Make = fn(&Case);
        let cases: &[(&str, Make, Recheck)] = &[
            (
                "a new file in the home",
                |case| case.put("home/new", "x"),
                Recheck::ChangedFiles,
            ),
            (
                "a file in the home with new content of the same size",
                |case| case.put("home/.config/app/state", "other"),
                Recheck::ChangedFiles,
            ),
            (
                "new rights of a file in the home",
                |case| {
                    let state = case.yard().join("home/.config/app/state");
                    fs::set_permissions(state, fs::Permissions::from_mode(0o640)).unwrap();
                },
                Recheck::ChangedFiles,
            ),
            (
                "a new file in the review storage",
                |case| fs::write(case.layout.review_repo_dir.join("new"), "x").unwrap(),
                Recheck::ChangedFiles,
            ),
            (
                "another run",
                |case| {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    case.record(&case.copies);
                },
                Recheck::StartedAgain,
            ),
            (
                "a missing copy",
                |case| crate::folders::remove_dir_no_follow(case.copy()).unwrap(),
                Recheck::ChangedFiles,
            ),
        ];
        for (what, make, expected) in cases {
            let case = Case::new();
            case.put("home/.config/app/state", "first");
            ensure_private_dir(&case.layout.review_repo_dir).unwrap();
            fs::write(case.layout.review_repo_dir.join("kept"), "x").unwrap();
            case.record(&case.copies);
            let token = case.token();
            make(&case);
            assert_eq!(case.recheck(&token), *expected, "{what}");
            // The control: a token of the yard as it is now matches, unless something now keeps it.
            let now = case.gathered(TREE_LIMITS).found;
            if let Some(fresh) = now.token {
                assert_ne!(fresh, token.to_string(), "{what}");
                assert_eq!(
                    case.recheck(&fresh.parse().unwrap()),
                    Recheck::Unchanged,
                    "{what}"
                );
            }
        }
    }

    #[test]
    fn a_fingerprint_that_is_not_whole_gives_no_token() {
        let case = Case::new();
        case.record(&case.copies);
        let token = case.token();

        let few = TreeLimits {
            entries: 3,
            ..TREE_LIMITS
        };
        let now = case.gathered(few);
        assert!(now.found.token.is_none() && !now.late, "{:?}", now.found);
        kinds_are(&now.found, "a limit", None, &[Unreadable]);
        assert_eq!(judge(&token, &now), Recheck::Unreadable);

        let none = TreeLimits {
            time: Duration::ZERO,
            ..TREE_LIMITS
        };
        let now = case.gathered(none);
        assert!(now.found.token.is_none() && now.late, "{:?}", now.found);
        kinds_are(&now.found, "no time", None, &[Unreadable]);
        assert_eq!(judge(&token, &now), Recheck::OutOfTime);

        let hidden = case.yard().join("home/hidden");
        fs::create_dir(&hidden).unwrap();
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
        let now = case.gathered(TREE_LIMITS);
        fs::set_permissions(&hidden, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(now.found.token.is_none() && !now.late, "{:?}", now.found);
        kinds_are(&now.found, "an unreadable folder", None, &[Unreadable]);
        assert_eq!(judge(&token, &now), Recheck::Unreadable);

        // The control: the same yard with the folder readable again has a token.
        assert!(case.gathered(TREE_LIMITS).found.token.is_some());
    }

    /// In the home and in the review storage, though nobody writes meanwhile. The controls: the same
    /// files open for reading, and a file outside.
    #[test]
    fn a_file_that_is_open_for_writing_keeps_the_yard() {
        let case = Case::new();
        case.put("home/notes", "first");
        ensure_private_dir(&case.layout.review_repo_dir).unwrap();
        fs::write(case.layout.review_repo_dir.join("kept"), "x").unwrap();
        case.record(&case.copies);
        let token = case.token();
        let _outside = tempfile::NamedTempFile::new().unwrap();
        let notes = case.yard().join("home/notes");
        let kept = case.layout.review_repo_dir.join("kept");
        let cases = [
            (&notes, "\"home/notes\" in the yard"),
            (&kept, "\"kept\" in the review storage"),
        ];
        for (file, name) in cases {
            let reads = File::open(file).unwrap();
            assert_eq!(case.recheck(&token), Recheck::Unchanged, "{name}");
            let writes = fs::OpenOptions::new().append(true).open(file).unwrap();
            let now = case.gathered(TREE_LIMITS);
            assert!(now.found.token.is_none() && !now.late, "{:?}", now.found);
            kinds_are(&now.found, name, None, &[Writing]);
            let detail = now.found.reasons[0].detail.as_deref();
            let expected = format!("a program has {name} open for writing");
            assert_eq!(detail, Some(&*expected));
            assert_eq!(judge(&token, &now), Recheck::StillWriting, "{name}");
            drop((reads, writes));
            assert_eq!(case.recheck(&token), Recheck::Unchanged, "{name}");
        }
    }

    /// The look waits a moment for a writer. What this one writes in that moment, before it closes
    /// the file, is in the fingerprint.
    #[test]
    fn what_a_writer_does_during_the_wait_changes_the_fingerprint() {
        let case = Case::new();
        case.put("home/notes", "first");
        let yard = File::open(case.yard()).unwrap();
        let tree = || Tree::of(&yard, &case.lock, Ok(None), TREE_LIMITS).unwrap();
        let before = tree();
        assert!(before.digest == tree().digest && before.written.is_none());
        let notes = case.yard().join("home/notes");
        let mut writer = fs::OpenOptions::new().write(true).open(notes).unwrap();
        let writes = std::thread::spawn(move || {
            std::thread::sleep(WRITER_GRACE / 3);
            writer.write_all(b"other").unwrap();
        });
        let now = tree();
        writes.join().unwrap();
        // On a computer that is very slow the writer is still there, which is as good.
        assert!(now.written.is_some() || now.digest != before.digest);
    }

    /// Without the right to read it, nobody can ask the kernel for a lease.
    #[test]
    fn a_file_that_cannot_be_asked_about_gives_no_token() {
        let case = Case::new();
        case.put("home/closed", "x");
        case.record(&case.copies);
        let token = case.token();
        let closed = case.yard().join("home/closed");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o200)).unwrap();
        let now = case.gathered(TREE_LIMITS);
        assert!(now.found.token.is_none() && !now.late, "{:?}", now.found);
        kinds_are(&now.found, "a closed file", None, &[Unreadable]);
        assert_eq!(judge(&token, &now), Recheck::Unreadable);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(case.gathered(TREE_LIMITS).found.token.is_some());
    }

    /// Real programs that this test starts, also one that nobody may look at in `/proc`. The
    /// controls hold the same file only for reading, or another file.
    #[test]
    fn every_program_that_can_write_into_a_file_is_found() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("file");
        let other = folder.path().join("other");
        fs::write(&file, "x").unwrap();
        fs::write(&other, "y").unwrap();
        // `kind` is the kind of the mapping, or 0 for none. Only a mapping closes its descriptor.
        const HOLD: &str = "import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
kind, hidden = int(sys.argv[1]), sys.argv[2] == 'hidden'
fd = os.open(sys.argv[3], os.O_RDONLY if kind == 2 else os.O_RDWR)
if kind:
    place = libc.mmap(None, 1, 3, kind, fd, 0)
    assert place not in (None, ctypes.c_void_p(-1).value)
    os.close(fd)
if hidden:
    assert libc.prctl(4, 0, 0, 0, 0) == 0
print('ready', flush=True)
sys.stdin.read()
";
        let holds = |program: &str, args: &[&str], path: &Path| {
            let mut child = Command::new(program)
                .args(args)
                .arg(path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut ready = [0; 6];
            child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"ready\n");
            let seen = fs::read_dir(format!("/proc/{}/fd", child.id())).is_ok();
            let entry = child_of(folder.path(), "file");
            let found = has_writer(&entry).unwrap();
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
            assert!(!has_writer(&entry).unwrap(), "nobody is left");
            (found, seen)
        };
        let sh = |script: &'static str| ["-c", script];
        let writes = sh("exec 3>>\"$0\"; echo ready; read x; true");
        let reads = sh("exec 3<\"$0\"; echo ready; read x; true");
        assert!(holds("/bin/sh", &writes, &file).0, "open for writing");
        assert!(!holds("/bin/sh", &writes, &other).0, "another file");
        assert!(!holds("/bin/sh", &reads, &file).0, "open for reading");
        // MAP_SHARED is 1 and MAP_PRIVATE is 2.
        let hold = |kind, hidden, path: &Path| {
            holds("/usr/bin/python3", &["-c", HOLD, kind, hidden], path)
        };
        assert_eq!(hold("1", "seen", &file), (true, true), "a shared mapping");
        assert_eq!(hold("1", "seen", &other), (false, true), "of another file");
        assert_eq!(hold("2", "seen", &file), (false, true), "a private one");
        // Root sees everything, so only the first half holds for it.
        let root = fs::metadata("/proc/self").unwrap().uid() == 0;
        assert_eq!(hold("0", "hidden", &file), (true, root), "a hidden writer");
        assert_eq!(hold("1", "hidden", &file), (true, root), "a hidden mapping");
        assert_eq!(
            hold("0", "hidden", &other),
            (false, root),
            "of another file"
        );
    }

    fn child_of(folder: &Path, name: &str) -> File {
        child(&anchor(folder).unwrap(), Path::new(name)).unwrap()
    }

    #[test]
    fn the_check_names_the_most_telling_reason() {
        let token: ReviewToken = GOOD.parse().unwrap();
        let instance = "0123456789abcdef0123456789abcdef";
        let found = |instance: &str, ms: u64, kinds: &[KeepKind], late| Gathered {
            no_work: vec![],
            delivers: BTreeSet::new(),
            owned: vec![],
            found: serde_json::from_value(serde_json::json!({
                "instance": instance,
                "stopped": {"run": "run-1", "ended_unix_ms": ms, "lock_changed": null},
                "reasons": kinds.iter().map(|kind| KeepReason {
                    kind: *kind, copy: None, count: 1, detail: None,
                }).collect::<Vec<_>>(),
                "token": kinds.is_empty().then_some(GOOD),
            }))
            .unwrap(),
            late,
        };
        let ms = 1_700_000_000_000;
        let other = "ffffffffffffffffffffffffffffffff";
        let cases: &[(Gathered, Recheck)] = &[
            (found(instance, ms, &[], false), Recheck::Unchanged),
            (found(other, ms, &[], false), Recheck::Replaced),
            (found(other, ms + 1, &[Running], false), Recheck::Replaced),
            (
                found(instance, ms, &[Running, Writing], false),
                Recheck::StillWriting,
            ),
            (found(instance, ms + 1, &[Running], false), Recheck::Busy),
            (found(instance, ms, &[Unreadable], true), Recheck::OutOfTime),
            (found(instance, ms + 1, &[], false), Recheck::StartedAgain),
            (
                found(instance, ms, &[Checkpoint], false),
                Recheck::NewCheckpoint,
            ),
            (
                found(instance, ms, &[UnclearCheckpoint], false),
                Recheck::NewCheckpoint,
            ),
            (
                found(instance, ms, &[UncertainHistory], false),
                Recheck::Unreadable,
            ),
            (
                found(instance, ms, &[Untracked], false),
                Recheck::ChangedFiles,
            ),
            (
                found(instance, ms, &[ChangedMeanwhile], false),
                Recheck::ChangedFiles,
            ),
        ];
        for (now, answer) in cases {
            assert_eq!(judge(&token, now), *answer, "{:?}", now.found);
        }
        // Another digest with all else the same.
        let mut now = found(instance, ms, &[], false);
        now.found.token = Some(GOOD.replace(".0011", ".0111"));
        assert_eq!(judge(&token, &now), Recheck::ChangedFiles);
    }

    #[test]
    fn only_a_whole_token_is_one() {
        let good: ReviewToken = GOOD.parse().unwrap();
        assert_eq!(good.to_string(), GOOD);
        let digest = GOOD.rsplit('.').next().unwrap();
        let instance = "0123456789abcdef0123456789abcdef";
        let bad = [
            String::new(),
            GOOD.replacen("v1.", "v2.", 1),
            GOOD.to_uppercase(),
            format!("v1.{}.1700000000000.{digest}", &instance[1..]),
            format!("v1.{instance}.01700000000000.{digest}"),
            format!("v1.{instance}.+1700000000000.{digest}"),
            format!("v1.{instance}.99999999999999999999.{digest}"),
            format!("v1.{instance}.1700000000000.{}", &digest[1..]),
            format!("v1.{instance}.1700000000000.{digest}.1"),
            format!("v1.{instance}.{digest}"),
            format!("{GOOD} "),
            format!("v1.{instance}.1700000000000.{}g", &digest[1..]),
        ];
        for text in bad {
            assert!(text.parse::<ReviewToken>().is_err(), "{text:?}");
        }
    }

    // ------------------------------------------------------------------ the removal of a token

    impl Case {
        /// `prune --yes` for this token. `meanwhile` runs in the last step before the rename, after
        /// the long look.
        fn confirm(
            &self,
            token: &ReviewToken,
            end: Instant,
            meanwhile: impl FnOnce(),
        ) -> Confirmed {
            let lock = self.lock.as_fd().try_clone_to_owned().unwrap();
            let lock = YardLock::from_received_fd(lock, self.yard().join(".lock")).unwrap();
            let nono = &crate::work::tests::no_walls();
            let runtime = self.paths.runtime_dir.clone();
            let ended = |_: &RunId| Ok(ENDED.into());
            let look = |layout: &YardLayout, _: &YardLock| {
                look_with_scratch(layout, &YardLimits::default(), nono, true, &runtime)
            };
            super::confirm(
                &self.paths,
                &self.project,
                &self.layout,
                lock,
                token,
                end,
                &ended,
                look,
                meanwhile,
            )
        }

        /// A yard with a home and a review storage, recorded as stopped, and its token.
        fn reviewed() -> (Self, ReviewToken) {
            let case = Case::new();
            case.put("home/notes", "first");
            ensure_private_dir(&case.layout.review_repo_dir).unwrap();
            fs::write(case.layout.review_repo_dir.join("kept"), "x").unwrap();
            case.record(&case.copies);
            let token = case.token();
            (case, token)
        }
    }

    fn soon() -> Instant {
        Instant::now() + CONFIRM_TIME
    }

    /// The control for the next test: an unchanged yard goes with its home and review storage.
    #[test]
    fn a_reviewed_yard_that_is_unchanged_goes() {
        let (case, token) = Case::reviewed();
        let done = case.confirm(&token, soon(), || ());
        assert_eq!(done.answer, Recheck::Unchanged);
        assert!(matches!(done.retention, Retention::Removed), "{done:?}");
        assert_eq!(done.last_run.as_deref(), Some("run-1"));
        assert!(!case.yard().exists() && !case.layout.review_repo_dir.exists());
        assert_eq!(fs::read_dir(&case.paths.yards_dir).unwrap().count(), 0);
    }

    /// `prune --yes` and the end of `run --rm` take the name of the yard out of the settings of
    /// pushing, as `delete` does. While these cannot be changed, the yard stays, with its name.
    #[test]
    fn a_yard_that_goes_takes_its_name_out_of_the_push_settings() {
        for is_prune in [true, false] {
            for is_busy in [true, false] {
                let (case, token) = Case::reviewed();
                let project = case.project.project_id.clone();
                let push = case.paths.yards_dir.with_file_name("push");
                ensure_private_dir(&push.join("projects")).unwrap();
                let settings = push.join(format!("projects/{project}.json"));
                let named = serde_json::json!({
                    "project_id": project, "repository": "owner/repo", "repository_id": 1,
                    "installation_id": 1, "app_id": 7, "all_yards": false,
                    "enabled_yards": [case.layout.yard_id.as_str(), "other"], "disabled_yards": [],
                });
                fs::write(&settings, named.to_string()).unwrap();
                fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();
                let names = || {
                    let now: serde_json::Value =
                        serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
                    now["enabled_yards"].clone()
                };
                let store = File::open(&push).unwrap();
                if is_busy {
                    store.lock().unwrap();
                }
                let what = format!("prune {is_prune}, busy {is_busy}");
                let yard = case.yard().to_owned();
                let _folder;
                let retention = if is_prune {
                    let done = case.confirm(&token, soon(), || ());
                    _folder = case.folder;
                    done.retention
                } else {
                    let lock = case.lock.as_fd().try_clone_to_owned().unwrap();
                    let lock = YardLock::from_received_fd(lock, yard.join(".lock")).unwrap();
                    let nono = &crate::work::tests::no_walls();
                    let limits = YardLimits::default();
                    let copies: Vec<_> = case.copies.iter().map(|copy| &**copy).collect();
                    let (paths, project, layout) = (&case.paths, &case.project, &case.layout);
                    let done = remove_locked(paths, project, layout, lock, &copies, &limits, nono);
                    _folder = case.folder;
                    done
                };
                assert_eq!(yard.exists(), is_busy, "{what}: {retention:?}");
                if is_busy {
                    let Retention::Kept(reasons) = &retention else {
                        panic!("{what}: {retention:?}");
                    };
                    let kinds: Vec<_> = reasons.iter().map(|r| r.kind).collect();
                    assert_eq!(kinds, [RemovalRefused], "{what}: {reasons:?}");
                    assert_eq!(names().as_array().unwrap().len(), 2, "{what}");
                } else {
                    assert!(matches!(retention, Retention::Removed), "{retention:?}");
                    assert_eq!(names(), serde_json::json!(["other"]), "{what}");
                }
            }
        }
    }

    /// Each change after the inspection, in the last step under the lock of the catalog, keeps the
    /// yard whole. So does a token that is not the one of this yard, and a time that is up.
    #[test]
    fn a_change_right_before_the_rename_keeps_the_reviewed_yard() {
        type Change = fn(&Case, &std::cell::OnceCell<File>);
        let changes: &[(&str, Change, Recheck, KeepKind)] = &[
            (
                "a new file in the home",
                |case, _| case.put("home/new", "x"),
                Recheck::ChangedFiles,
                ChangedMeanwhile,
            ),
            (
                "a new file in the review storage",
                |case, _| fs::write(case.layout.review_repo_dir.join("new"), "x").unwrap(),
                Recheck::ChangedFiles,
                ChangedMeanwhile,
            ),
            (
                "a writer of a file in the home",
                |case, held| {
                    let notes = case.yard().join("home/notes");
                    let writer = fs::OpenOptions::new().append(true).open(notes).unwrap();
                    held.set(writer).unwrap();
                },
                Recheck::StillWriting,
                Writing,
            ),
            (
                "a review storage that others may read",
                |case, _| {
                    let review = &case.layout.review_repo_dir;
                    fs::set_permissions(review, fs::Permissions::from_mode(0o755)).unwrap();
                },
                Recheck::Unreadable,
                Unreadable,
            ),
        ];
        for (what, change, answer, kind) in changes {
            let (case, token) = Case::reviewed();
            let held = std::cell::OnceCell::new();
            let done = case.confirm(&token, soon(), || change(&case, &held));
            assert_eq!(done.answer, *answer, "{what}: {done:?}");
            let Retention::Kept(reasons) = &done.retention else {
                panic!("{what}: {done:?}");
            };
            let kinds: Vec<_> = reasons.iter().map(|r| r.kind).collect();
            assert_eq!(kinds, [*kind], "{what}");
            assert!(case.yard().join("home/notes").exists(), "{what}");
            assert!(case.layout.review_repo_dir.join("kept").exists(), "{what}");
        }

        let (case, _) = Case::reviewed();
        let done = case.confirm(&GOOD.parse().unwrap(), soon(), || panic!("removed"));
        assert_eq!(done.answer, Recheck::Replaced, "{done:?}");
        assert!(case.yard().join("home/notes").exists());

        let (case, token) = Case::reviewed();
        let done = case.confirm(&token, Instant::now(), || panic!("removed"));
        assert_eq!(done.answer, Recheck::OutOfTime, "{done:?}");
        assert!(case.yard().join("home/notes").exists());
    }

    /// The review storage must be a private folder of the owner, like the yard. The control: the
    /// same folder private again.
    #[test]
    fn a_review_storage_that_is_not_private_gives_no_token() {
        let (case, token) = Case::reviewed();
        let review = &case.layout.review_repo_dir;
        fs::set_permissions(review, fs::Permissions::from_mode(0o750)).unwrap();
        let now = case.gathered(TREE_LIMITS);
        assert!(now.found.token.is_none(), "{:?}", now.found);
        kinds_are(&now.found, "not private", None, &[Unreadable]);
        assert_eq!(judge(&token, &now), Recheck::Unreadable);
        fs::set_permissions(review, fs::Permissions::from_mode(0o700)).unwrap();
        let fresh = case.token();
        assert_eq!(case.recheck(&fresh), Recheck::Unchanged);
    }

    #[test]
    fn a_check_that_ran_out_of_time_says_so() {
        let late = Refusal::with_code(RefusalKind::HandoverInvalid, OUT_OF_TIME, "late");
        assert_eq!(Rechecked::failed(&late).answer, Recheck::OutOfTime);
        let other = Refusal::new(RefusalKind::HandoverInvalid, "broken");
        assert_eq!(Rechecked::failed(&other).answer, Recheck::Unreadable);
        let busy = Refusal::new(RefusalKind::YardBusy, "busy");
        assert_eq!(Rechecked::failed(&busy).answer, Recheck::Busy);
    }

    /// An old copy that a start kept only for an empty folder has its own line in the list of
    /// `prune`, with its size and the command that deletes it, as one with ignored files has. Neither
    /// gets that command while a commit was delivered to it: the copy can hold its last copy, and
    /// `delete` asks about that before anything goes.
    #[test]
    fn prune_names_an_old_copy_and_offers_no_command_that_deletes_a_delivery() {
        let kinds = [
            ("empty", false),
            ("empty", true),
            ("ignored", false),
            ("ignored", true),
            ("work", false),
            ("work", true),
        ];
        // Also when the worktree of the old copy and its Git folder are really gone.
        let all = kinds.into_iter().flat_map(|k| [(k, false), (k, true)]);
        for ((held, delivered), gone) in all {
            let case = Case::new();
            case.record(&case.copies);
            let cp = case.yard().join("checkpoints");
            ensure_private_dir(&cp).unwrap();
            let copy_dir = cp.join("000001");
            ensure_private_dir(&copy_dir).unwrap();
            fs::create_dir(copy_dir.join("kept")).unwrap();
            let mut meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            assert!(meta.place.worktree.exists());
            if delivered {
                meta.given = vec!["ab".repeat(20)];
            }
            if gone {
                meta.place.worktree = case.yard().join("removed");
                meta.place.git_dir = case.yard().join("removed-git");
            }
            let names = |is: bool| match is {
                true => serde_json::json!({ "count": 1, "first": ["kept"] }),
                false => serde_json::json!({ "count": 0, "first": [] }),
            };
            let note = serde_json::json!({
                "seq": 1,
                "copy": case.copies[1],
                "meta": meta,
                "kept": {
                    "commits": u64::from(held == "work"),
                    "ignored": names(held == "ignored"),
                    "empty": names(held == "empty"),
                }
            });
            let note_path = cp.join("000001.json");
            fs::write(&note_path, serde_json::to_vec(&note).unwrap()).unwrap();
            fs::set_permissions(&note_path, fs::Permissions::from_mode(0o600)).unwrap();

            let ended = |_: &RunId| Ok(ENDED.into());
            let seen: Vec<_> = case
                .copies
                .iter()
                .cloned()
                .map(|copy| Seen {
                    copy,
                    look: Ok(Look::default()),
                    head: None,
                    owned: Default::default(),
                })
                .collect();
            let found = inspect_locked(&case.project, &case.layout, &case.lock, &ended, |_, _| {
                Ok(seen)
            });
            let what = format!("{held}, delivered {delivered}, gone {gone}");
            let reason = found
                .reasons
                .iter()
                .find(|r| r.kind == KeepKind::Checkpoint)
                .expect("expected a Checkpoint keep reason");
            let rendered = reason.to_string();
            assert!(
                reason.detail.is_some() && rendered.contains("000001"),
                "{what}: {rendered:?}"
            );
            assert_eq!(
                rendered.contains("rm -rf"),
                !delivered,
                "{what}: {rendered}"
            );
            if delivered {
                assert!(
                    rendered
                        .contains("can hold the last copy of a commit that was delivered to it"),
                    "{what}: {rendered}"
                );
                // The preview can pick another yard or refuse for another reason first, and it asks
                // nothing once the worktree is gone. So nothing here promises what it says.
                assert!(!rendered.contains("--dry-run"), "{what}: {rendered}");
            }
            let words = match held {
                "empty" => "1 empty folder (\"kept\")",
                "work" => "1 commit that no branch names",
                _ => "1 entry that Git ignores (\"kept\")",
            };
            assert!(rendered.contains(words), "{what}: {rendered}");
            assert_eq!(
                rendered.contains("Git ignores."),
                held == "ignored",
                "{what}: {rendered}"
            );
            let all: u64 = found
                .reasons
                .iter()
                .filter(|r| r.kind == KeepKind::Checkpoint)
                .map(|r| r.count)
                .sum();
            assert_eq!(all, 1, "{what}: {:?}", found.reasons);
        }
    }

    /// Two old copies with work, and only the second holds a delivery. The command that deletes the
    /// first one does not invite anybody to put in the number of another copy.
    #[test]
    fn prune_invites_nobody_to_delete_another_old_copy() {
        let case = Case::new();
        case.record(&case.copies);
        let cp = case.yard().join("checkpoints");
        ensure_private_dir(&cp).unwrap();
        for (id, delivered) in [("000001", false), ("000002", true)] {
            ensure_private_dir(&cp.join(id)).unwrap();
            let mut meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            if delivered {
                meta.given = vec!["ab".repeat(20)];
            }
            let none = serde_json::json!({ "count": 0, "first": [] });
            let note = serde_json::json!({
                "seq": id.parse::<u64>().unwrap(),
                "copy": case.copies[1],
                "meta": meta,
                "kept": { "commits": 1, "ignored": none, "empty": none }
            });
            let path = cp.join(format!("{id}.json"));
            fs::write(&path, serde_json::to_vec(&note).unwrap()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let ended = |_: &RunId| Ok(ENDED.into());
        let seen: Vec<_> = (case.copies.iter().cloned())
            .map(|copy| Seen {
                copy,
                look: Ok(Look::default()),
                head: None,
                owned: Default::default(),
            })
            .collect();
        let found = inspect_locked(&case.project, &case.layout, &case.lock, &ended, |_, _| {
            Ok(seen)
        });
        let reason = (found.reasons.iter())
            .find(|r| r.kind == KeepKind::Checkpoint)
            .expect("expected a Checkpoint keep reason");
        let rendered = reason.to_string();
        assert!(
            rendered.contains("000001") && rendered.contains("000002"),
            "{rendered}"
        );
        assert!(!rendered.contains("another number"), "{rendered}");
        assert!(!rendered.contains("/000002 "), "{rendered}");
    }

    #[test]
    fn prune_names_the_copy_on_unclear_claims_and_interrupted_landing() {
        let case = Case::new();
        let copies = case.copies.clone();
        let outcome = case.decide_with(
            move |_, _| {
                Ok(vec![
                    Seen {
                        copy: copies[0].clone(),
                        look: Ok(Look::default()),
                        head: None,
                        owned: witness::Owned::default(),
                    },
                    Seen {
                        copy: copies[1].clone(),
                        look: Ok(Look::default()),
                        head: None,
                        owned: witness::Owned {
                            unknown: true,
                            ..witness::Owned::default()
                        },
                    },
                ])
            },
            |_| (),
        );
        let unreadable = outcome
            .reasons
            .iter()
            .find(|r| r.kind == Unreadable)
            .expect("unclear claims must produce an Unreadable keep reason");
        assert!(
            unreadable.copy.is_some(),
            "prune must name the copy with unclear claims: {unreadable:?}"
        );
    }
}
