//! What the agents of the other yards have changed. Each look into a copy leaves a note beside it, outside
//! the yard: which files the agent has changed, and in which state the yard was then. A reader compares
//! notes and does not have to look into ten copies.
//!
//! The worst mistake would be to call a yard harmless that nobody knows about. So a note counts only while
//! the yard is still in the state of the look, see [`Facts`], and [`Looked`] has no empty form. Only
//! [`Comparison::no_other`] makes a [`NoOther`], and nothing else may say that no other yard is concerned.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::ops::Bound;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::folders::{anchor, child, error, pinned, private, refuse};
use crate::printed::{git_here, here_for};
use crate::safe_git::{Input, SafeGit};
use crate::sync::is_commit_id;
use crate::types::{
    Landed, RecordedPlace, Refusal, RefusalKind, RunId, SandyardPaths, SandyardResult, YardId,
    YardLayout,
};
use crate::yards::{self, Beside, YardLock};

/// The end of the name of a note, after the name of the folder of the copy.
pub(crate) const NOTE: &str = "looked";
/// A look of the first version did not say whether the copy has work in other places too, and one of the second
/// did not say with which commits the work begins, see [`Note::first_commits`]. So only what they say about
/// landings counts.
const VERSION: u32 = 3;
/// So many names are noted, those from commits and the others together.
pub const MAX_NAMES: usize = 2000;
/// And together they are no longer than this, because an agent can make very long ones.
const MAX_BYTES: usize = 1 << 20;
/// So many commits with which the work begins are noted. There is one, unless the agent has merged.
const MAX_FIRST: usize = 100;
/// A shallow history has one line for each commit where it ends.
const MAX_CUT: u64 = 16 << 20;
/// Every byte of a name can take six in the file.
const MAX_NOTE: u64 = 8 << 20;

/// The answer about one other yard. Whoever reads it has to say what is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Looked {
    /// Every file that the agent has changed.
    Known(Files),
    NotKnown {
        why: Why,
        /// These are changed all the same.
        seen: Files,
    },
}

/// Why nobody knows what a yard has changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Also when it starts at this moment, or another command holds it.
    RunsNow,
    NeverLookedAt,
    ChangedSince,
    /// The yard has landed commits since the last look and the note could not be renewed.
    /// A confirmed landing happened after the last look and the note could not be renewed.
    LandedSince,
    /// A landing has begun and has not been confirmed as ended.
    LandingOpen,
    /// The yard's note starts from a commit that its branch in the project no longer has.
    CommitGone,
    /// The branch in the project has got some of the yard's commits, and the look was about all of them. What
    /// the others change is not the difference between the two ends any more.
    PartlyOnBranch,
    /// The same for the branch of the one who asks, while the yard belongs to another one.
    PartlyHere,
    /// The project has only a part of the history, see [`Cut`]. A commit of the yard can be on its branch then
    /// without Git seeing it there.
    HistoryCut,
    /// Somebody used the yard, or changed the owner's branch, while the yards were compared.
    ChangedDuring,
    /// There are more than [`MAX_NAMES`], or more landings than [`MAX_LANDINGS`].
    CutShort,
    /// The copy has commits on other branches, a stash, or further worktrees. The names are not from there.
    WorkElsewhere,
    /// A merge, a rebase or the like has stopped in the middle. Git can have put changes aside for it.
    Unfinished,
    /// The note, the copy, the state of the yard or Git.
    CannotBeRead,
    /// The project does not have a commit any more that has landed from the yard.
    LandingGone,
    /// It landed more than once before Sandyard noted each landing, so only the last one is known.
    EarlierLanding,
}

impl Why {
    /// The end of a sentence that begins with the yard.
    pub fn says(self) -> &'static str {
        match self {
            Self::RunsNow => "runs or is in use now",
            Self::NeverLookedAt => "was not looked at yet",
            Self::ChangedSince => "was used after the last look",
            Self::LandedSince => "has landed since the last look",
            Self::LandingOpen => "has a landing that has begun and may not have ended",
            Self::CommitGone => {
                "continues a commit that its branch in your project does not have any more"
            }
            Self::PartlyOnBranch => {
                "has commits of which its branch in your project has only some by now"
            }
            Self::PartlyHere => "has commits of which your branch here has only some",
            Self::HistoryCut => {
                "cannot be compared, because your project has only a part of the history"
            }
            Self::ChangedDuring => "changed during the look",
            Self::CutShort => "has changed more than Sandyard notes",
            Self::WorkElsewhere => {
                "has work on other branches or tags, in a stash or in further worktrees"
            }
            Self::Unfinished => "has a merge, a rebase or the like that is not finished",
            Self::CannotBeRead => "could not be read completely",
            Self::LandingGone => "has landed commits that your project does not have any more",
            Self::EarlierLanding => {
                "landed more than once before Sandyard noted what each landing changed"
            }
        }
    }

    /// Plural form of [`Self::says`] for several yards grouped onto one line.
    pub fn says_many(self) -> &'static str {
        match self {
            Self::RunsNow => "run or are in use now",
            Self::NeverLookedAt => "were not looked at yet",
            Self::ChangedSince => "were used after the last look",
            Self::LandedSince => "have landed since the last look",
            Self::LandingOpen => "have a landing that has begun and may not have ended",
            Self::CommitGone => {
                "continue commits that their branches in your project do not have any more"
            }
            Self::PartlyOnBranch => {
                "have commits of which their branches in your project have only some by now"
            }
            Self::PartlyHere => "have commits of which your branch here has only some",
            Self::HistoryCut => {
                "cannot be compared, because your project has only a part of the history"
            }
            Self::ChangedDuring => "changed during the look",
            Self::CutShort => "have changed more than Sandyard notes",
            Self::WorkElsewhere => {
                "have work on other branches or tags, in a stash or in further worktrees"
            }
            Self::Unfinished => "have a merge, a rebase or the like that is not finished",
            Self::CannotBeRead => "could not be read completely",
            Self::LandingGone => "have landed commits that your project does not have any more",
            Self::EarlierLanding => {
                "landed more than once before Sandyard noted what each landing changed"
            }
        }
    }

    /// What the owner can do, as whole sentences. For the last two, no look helps.
    pub fn helps(self, yard: &YardId) -> String {
        let diff = here_for("sandyard diff", yard);
        match self {
            Self::RunsNow => format!("When it has stopped, `{diff}` looks at it."),
            Self::NeverLookedAt | Self::ChangedSince | Self::LandedSince | Self::CommitGone => {
                format!("`{diff}` looks at it now.")
            }
            Self::PartlyOnBranch => format!(
                "`{diff}` looks at it now. If that refuses because your branch has moved, its agent has to \
                 merge your branch first: start it again with `--resolve`."
            ),
            Self::PartlyHere => format!(
                "Its own branch in your project needs these commits too: merge them there if they are \
                 missing. Then `{diff}` looks at it."
            ),
            Self::HistoryCut => {
                format!(
                    "Fetch the full history with `{}`. Then `{diff}` looks again.",
                    git_here("fetch --unshallow")
                )
            }
            Self::LandingOpen => format!(
                "`{}` finishes it, then `{diff}` looks at it.",
                here_for("sandyard land", yard)
            ),
            Self::ChangedDuring => "Try again in a moment.".into(),
            Self::CutShort => format!(
                "If Git should ignore some of its files, such as a build folder, name them in \
                 `.gitignore`. Then `{diff}` looks again."
            ),
            Self::WorkElsewhere => format!(
                "`{diff}` says where. Ask its agent to bring that work together on its branch, or to \
                 remove it."
            ),
            Self::Unfinished => {
                format!("Ask its agent to finish or to abort it. Then `{diff}` looks again.")
            }
            Self::CannotBeRead => format!("`{diff}` looks again, or says what is in the way."),
            Self::LandingGone | Self::EarlierLanding => {
                "A new look does not help. The comparison can include earlier copies. If no \
                 branch or tag still has a landed commit, the preview tells you whether Sandyard \
                 would refuse to delete the yard."
                    .into()
            }
        }
    }
}

/// The files that an agent has changed, by their paths in the project. The agent has chosen the names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// They differ between the two ends of the agent's commits. A change that was taken back is not here.
    #[serde(with = "names")]
    pub committed: BTreeSet<PathBuf>,
    /// Changed or new, in no commit, and not ignored by Git.
    #[serde(with = "names")]
    pub uncommitted: BTreeSet<PathBuf>,
}

impl Files {
    pub(crate) fn none() -> Self {
        Self {
            committed: BTreeSet::new(),
            uncommitted: BTreeSet::new(),
        }
    }
}

/// The commits after `from`, up to `to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commits {
    pub from: String,
    pub to: String,
}

/// Whether a look has seen every change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Extent {
    Whole,
    CutShort,
    /// The copy has work on other branches, in a stash or in further worktrees too.
    Elsewhere,
    /// A merge, a rebase or the like has stopped in the middle.
    Unfinished,
    /// Git gave no clear answer, or it does not show everything in this copy.
    Unclear,
}

/// What one look has found. It lies beside the note of the copy, and goes with the yard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    version: u32,
    pub facts: Facts,
    /// The agent's commits, from the commit where its history and the owner's branch parted at the look.
    pub work: Commits,
    /// Those of them that continue nothing but what is before all of them, usually one. If the owner's branch
    /// has any of these commits at a later time, it has one of the first ones. So nobody needs the others, which
    /// only the copy has. Without it there were too many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_commits: Option<Vec<String>>,
    /// Where the history ended for this look, see [`Cut::mark`]. Nothing if it was whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut: Option<String>,
    /// Older looks recorded the two ends only. They still suffice for comparing file names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_count: Option<usize>,
    pub files: Files,
    pub extent: Extent,
    /// What `land` would land after this look, if the owner has seen it.
    reviewed: Option<String>,
    /// Each landing from this copy, as far as Sandyard knows, the oldest first. One that goes on where
    /// another one has ended begins where that one began. So two with the same beginning can follow each
    /// other, or be on two branches.
    pub landings: Vec<Commits>,
    /// Without it, more has landed than [`Self::landings`] says.
    pub has_all_landings: bool,
}

/// The state of a yard. Each step that changes a copy changes one of these, also a step of 0.5, which knows
/// nothing of the note. The holder of the yard's lock reads them before a look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// Every command in the yard is a run.
    last_run: Option<RunId>,
    /// [`yards::History::uncertain`], for example after a run that was killed.
    uncertain: Option<String>,
    /// A start writes its name into the lock file, also when it cannot write a record.
    lock_text: String,
    lock_changed: (i64, i64),
    /// An `undo` and an update put another folder in the place of the copy.
    copy_number: u64,
    copy_birth: Option<(i64, u32)>,
    /// A landing changes only these.
    base_commit: String,
    landed: Option<Landed>,
    is_landing_open: bool,
    /// The list of admitted files. `admit` changes nothing else outside the copy.
    admitted: Option<Admitted>,
}

/// Each `admit` writes the list again, also the same one, because the agent can have deleted the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admitted {
    checksum: String,
    number: u64,
    changed: (i64, i64),
}

impl Facts {
    /// Why something that was noted in this state does not count in the state `now`. Nothing if it still
    /// does. The note of a look and the record of the last test ask in the same way.
    pub(crate) fn outdated(&self, now: &Self) -> Option<Why> {
        if self.copy_birth.is_none() || now.copy_birth.is_none() {
            // The number of the folder alone can come back with another one.
            Some(Why::CannotBeRead)
        } else if now.is_landing_open {
            Some(Why::LandingOpen)
        } else if self == now {
            None
        } else if self.landed != now.landed && now.landed.is_some() {
            Some(Why::LandedSince)
        } else {
            Some(Why::ChangedSince)
        }
    }

    /// Whether all else is as it was, and the copy continues another commit of the owner now.
    pub(crate) fn only_the_base_differs(&self, now: &Self) -> bool {
        let base_commit = now.base_commit.clone();
        let there = Self {
            base_commit,
            ..self.clone()
        };
        self != now && there == *now
    }

    /// Whether both are about the same folder. An `undo` and an update put another one in its place, with the
    /// same name. The number of the folder alone can come back with another one.
    pub(crate) fn is_of_same_copy(&self, now: &Self) -> bool {
        self.copy_birth.is_some()
            && (self.copy_number, self.copy_birth) == (now.copy_number, now.copy_birth)
    }

    /// Whether this commit of the owner is noted as the one that the copy continues.
    pub(crate) fn continues(&self, base: &str) -> bool {
        self.base_commit == base
    }

    fn same_except_landing(&self, other: &Self) -> bool {
        self.last_run == other.last_run
            && self.uncertain == other.uncertain
            && self.lock_text == other.lock_text
            && self.lock_changed == other.lock_changed
            && self.copy_number == other.copy_number
            && self.copy_birth == other.copy_birth
            && self.admitted == other.admitted
    }

    pub fn of(layout: &YardLayout) -> SandyardResult<Self> {
        let yard = anchor(&layout.yard_dir)?;
        let history = yards::history(&yard)?;
        let lock = child(&yard, Path::new(".lock")).map_err(error)?;
        let changed = yards::regular(&lock)?;
        let copy = child(&yard, Path::new(&copy_name(layout)?)).map_err(error)?;
        let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
        let admitted = yards::optional(&yard, &beside(layout, "admitted")?)?;
        let list = |list: File| -> SandyardResult<Admitted> {
            let there = yards::regular(&list)?;
            let mut hash = Sha256::new();
            let mut list = File::open(pinned(&list)).map_err(error)?;
            io::copy(&mut list, &mut hash).map_err(error)?;
            Ok(Admitted {
                checksum: format!("{:x}", hash.finalize()),
                number: there.ino(),
                changed: (there.ctime(), there.ctime_nsec()),
            })
        };
        Ok(Self {
            last_run: history.last_run().cloned(),
            uncertain: history.uncertain.map(str::to_owned),
            lock_text: String::from_utf8(read(&lock, 200)?).map_err(refuse)?,
            lock_changed: (changed.ctime(), changed.ctime_nsec()),
            copy_number: copy.metadata().map_err(error)?.ino(),
            copy_birth: yards::btime(&copy),
            base_commit: meta.base_commit,
            landed: meta.landed,
            is_landing_open: meta.landing_started.is_some() || meta.landing_unsure.is_some(),
            admitted: admitted.map(list).transpose()?,
        })
    }
}

impl Note {
    /// What the note says about a yard that has the state `now`. Whoever asks looks first whether the yard
    /// runs, and reads the state again afterwards.
    pub fn looked(self, now: &Facts) -> Looked {
        let why = if let Some(why) = self.facts.outdated(now) {
            why
        } else if !self.has_all_landings {
            Why::EarlierLanding
        } else {
            match self.extent {
                Extent::Whole => return Looked::Known(self.files),
                Extent::CutShort => Why::CutShort,
                Extent::Elsewhere => Why::WorkElsewhere,
                Extent::Unfinished => Why::Unfinished,
                Extent::Unclear => Why::CannotBeRead,
            }
        };
        Looked::NotKnown {
            why,
            seen: self.files,
        }
    }
}

fn copy_name(layout: &YardLayout) -> SandyardResult<OsString> {
    let name = layout.copy_dir.file_name();
    Ok(name
        .ok_or_else(|| refuse("The copy has no name."))?
        .to_owned())
}

/// The name of a file that lies beside the copy and belongs to it.
pub(crate) fn beside(layout: &YardLayout, end: &str) -> SandyardResult<String> {
    let name = copy_name(layout)?.into_string();
    let name = name.map_err(|_| refuse("The name of the copy is no text."))?;
    Ok(format!("{name}.{end}"))
}

/// The beginning of a file, and one byte more if it is longer.
fn begin(file: &File, most: u64) -> SandyardResult<Vec<u8>> {
    let mut bytes = vec![];
    File::open(pinned(file))
        .and_then(|file| file.take(most + 1).read_to_end(&mut bytes))
        .map_err(error)?;
    Ok(bytes)
}

fn read(file: &File, most: u64) -> SandyardResult<Vec<u8>> {
    let bytes = begin(file, most)?;
    if bytes.len() as u64 > most {
        return Err(refuse("The file is too large."));
    }
    Ok(bytes)
}

/// The note of the last look, whatever has happened since. Only [`Note::looked`] says whether it counts.
pub fn read_note(layout: &YardLayout) -> Result<Note, Why> {
    let file = stored(layout);
    let note = parsed(&file);
    usable(&file, note)
}

/// Like [`read_note`], also returning the exact on-disk [`Stamp`] of the note file.
pub(crate) fn read_note_with_stamp(layout: &YardLayout) -> Result<(Note, Stamp), Why> {
    let file = stored(layout);
    let stamp = file.as_ref().ok().and_then(|s| s.as_ref()).map(|s| s.stamp);
    let note = parsed(&file);
    let note = usable(&file, note)?;
    let stamp = stamp.ok_or(Why::CannotBeRead)?;
    Ok((note, stamp))
}

/// The file of a note as it was read.
struct Stored {
    bytes: Vec<u8>,
    /// Each look puts another file in its place, and nothing changes one.
    stamp: Stamp,
}

/// The number of a file, and when it was changed.
pub(crate) type Stamp = (u64, (i64, i64));

/// The file of the note, if there is one. An error says nothing about what is in it.
fn stored(layout: &YardLayout) -> SandyardResult<Option<Stored>> {
    let yard = anchor(&layout.yard_dir)?;
    let Some(file) = yards::optional(&yard, &beside(layout, NOTE)?)? else {
        return Ok(None);
    };
    let there = yards::regular(&file)?;
    Ok(Some(Stored {
        bytes: begin(&file, MAX_NOTE)?,
        stamp: (there.ino(), (there.ctime(), there.ctime_nsec())),
    }))
}

/// Also a note of an earlier version, because only it knows the earlier landings. Nothing if the note is
/// damaged or of a later version.
fn parsed(file: &SandyardResult<Option<Stored>>) -> Option<Note> {
    let bytes = &file.as_ref().ok()?.as_ref()?.bytes;
    let note: Note = (bytes.len() as u64 <= MAX_NOTE)
        .then(|| serde_json::from_slice(bytes).ok())
        .flatten()?;
    (1..=VERSION).contains(&note.version).then_some(note)
}

/// The note, if it can say something about the files.
fn usable(file: &SandyardResult<Option<Stored>>, note: Option<Note>) -> Result<Note, Why> {
    match (file, note) {
        (Ok(None), _) => Err(Why::NeverLookedAt),
        (_, Some(note)) if note.version == VERSION => Ok(note),
        (_, Some(_)) => Err(Why::NeverLookedAt),
        _ => Err(Why::CannotBeRead),
    }
}

/// Puts the note in the place of the last one in one step. The caller holds the lock of the yard.
pub fn write_note(layout: &YardLayout, note: &Note) -> SandyardResult<()> {
    let yard = anchor(&layout.yard_dir)?;
    private(&yard)?;
    let bytes = serde_json::to_vec(note).map_err(refuse)?;
    let name = beside(layout, NOTE)?;
    yards::replace(&yard, Path::new(&name), |file| {
        #[cfg(debug_assertions)]
        if crate::ls::WAITING_STEP
            .get()
            .is_some_and(|step| !step("write"))
        {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        file.write_all(&bytes)
    })
}

/// Gathers the names of one look, up to the limit.
pub(crate) struct Found {
    files: Files,
    bytes: usize,
    extent: Extent,
}

impl Found {
    pub(crate) fn new() -> Self {
        Self {
            files: Files::none(),
            bytes: 0,
            extent: Extent::Whole,
        }
    }

    pub(crate) fn committed(&mut self, name: &[u8]) {
        self.add(name, |files| &mut files.committed);
    }

    pub(crate) fn uncommitted(&mut self, name: &[u8]) {
        self.add(name, |files| &mut files.uncommitted);
    }

    fn add(&mut self, name: &[u8], list: impl Fn(&mut Files) -> &mut BTreeSet<PathBuf>) {
        // Git writes a repository inside the copy as a folder, with a slash at its end.
        let name = name.strip_suffix(b"/").unwrap_or(name);
        let path = PathBuf::from(OsString::from_vec(name.to_vec()));
        if list(&mut self.files).contains(&path) {
            return;
        }
        let names = self.files.committed.len() + self.files.uncommitted.len();
        if names == MAX_NAMES || self.bytes + name.len() > MAX_BYTES {
            self.lacks(Extent::CutShort);
            return;
        }
        self.bytes += name.len();
        list(&mut self.files).insert(path);
    }

    /// There can be changes that nobody has seen.
    pub(crate) fn unclear(&mut self) {
        self.lacks(Extent::Unclear);
    }

    /// There is work that `diff` leaves behind.
    pub(crate) fn elsewhere(&mut self) {
        self.lacks(Extent::Elsewhere);
    }

    /// Something in the copy has stopped in the middle.
    pub(crate) fn unfinished(&mut self) {
        self.lacks(Extent::Unfinished);
    }

    /// The reason that the owner has to hear first stays: what helps against another one would not help.
    fn lacks(&mut self, extent: Extent) {
        self.extent = self.extent.max(extent);
    }

    /// Notes this look. `before` is the state of the yard before it, and `base` is what the note of the copy
    /// gets as its base commit after it, or has already. `reviewed` is what `land` would land then.
    ///
    /// If something has changed meanwhile, the disk is full or nobody can read the last note, that one stays.
    /// It still counts only for the state that it names, and only it knows the earlier landings.
    pub(crate) fn note(
        self,
        layout: &YardLayout,
        before: SandyardResult<Facts>,
        base: &str,
        reviewed: Option<String>,
        work: Commits,
        (commit_count, first_commits, cut): (usize, Option<Vec<String>>, &Cut),
    ) -> SandyardResult<(Note, Option<Stamp>)> {
        let mut facts = before?;
        if Facts::of(layout)? != facts {
            return Err(refuse("The yard has changed during the look."));
        }
        facts.base_commit = base.into();
        let existing = stored(layout)?;
        let existing_stamp = existing.as_ref().map(|s| s.stamp);
        let last = parsed(&Ok(existing));
        let (landings, has_all_landings) = landings(last.as_ref(), facts.landed.as_ref());
        let note = Note {
            version: VERSION,
            facts,
            work,
            first_commits: first_commits.filter(|first| first.len() <= MAX_FIRST),
            cut: cut.mark(),
            commit_count: Some(commit_count),
            files: self.files,
            extent: self.extent,
            reviewed,
            landings,
            has_all_landings,
        };
        // A second look at the same yard changes nothing in it, so what `prune` has listed stays true.
        if last.as_ref() == Some(&note) {
            return Ok((note, existing_stamp));
        }
        // Failure to cache a complete answer does not undo the look itself, while a refused diff
        // receives `None` for the stamp so it never compares an uncached note.
        let stamp = match write_note(layout, &note) {
            Ok(()) => stored(layout).ok().flatten().map(|s| s.stamp),
            Err(_) => None,
        };
        Ok((note, stamp))
    }
}

/// Snapshot taken by `sandyard land` under its yard lock immediately before marking the landing
/// started. Present only when the yard's existing note counted completely for that exact state.
pub(crate) fn snapshot_for_land(layout: &YardLayout) -> Option<(Note, Facts)> {
    let facts = Facts::of(layout).ok()?;
    if facts.copy_birth.is_none() || facts.is_landing_open {
        return None;
    }
    let note = read_note(layout).ok()?;
    if note.facts != facts
        || !note.has_all_landings
        || note.extent != Extent::Whole
        || note.work.from != facts.base_commit
    {
        return None;
    }
    Some((note, facts))
}

/// Renews the yard's note under the lock `sandyard land` still holds after the merge and metadata
/// update. Renews ONLY when the note counted immediately before, covered the exact landed commit
/// range, and nothing changed except the base commit and landed pair. The landed commit range is
/// removed from `files.committed` while `files.uncommitted` stays as it was.
///
/// If the note did not count or writing fails, nothing is forged and later comparisons report
/// [`Why::LandedSince`].
pub(crate) fn renew_after_land(layout: &YardLayout, before: Option<(Note, Facts)>, tip: &str) {
    let Some((old_note, before_facts)) = before else {
        return;
    };
    if old_note.work.to != tip {
        return;
    }
    let Ok(after_facts) = Facts::of(layout) else {
        return;
    };
    if after_facts.copy_birth.is_none()
        || after_facts.is_landing_open
        || !before_facts.same_except_landing(&after_facts)
        || after_facts.base_commit != tip
    {
        return;
    }
    let Some(ref landed) = after_facts.landed else {
        return;
    };
    if landed.to != tip || !old_note.leads_to(landed) {
        return;
    }
    let (all_landings, has_all_landings) = landings(Some(&old_note), Some(landed));
    let renewed = Note {
        version: VERSION,
        facts: after_facts,
        work: Commits {
            from: tip.to_owned(),
            to: tip.to_owned(),
        },
        first_commits: Some(vec![]),
        cut: old_note.cut,
        commit_count: Some(0),
        files: Files {
            committed: BTreeSet::new(),
            uncommitted: old_note.files.uncommitted,
        },
        extent: Extent::Whole,
        reviewed: None,
        landings: all_landings,
        has_all_landings,
    };
    let _ = write_note(layout, &renewed);
}

impl Note {
    /// Whether this landing has landed what the look had shown, right from where the yard was then. Nothing
    /// else has landed in between, because that would be the beginning of this one or a part of it.
    fn leads_to(&self, landed: &Landed) -> bool {
        let base = &self.facts.base_commit;
        let from = match &self.facts.landed {
            Some(last) if last.to == *base => &last.from,
            _ => base,
        };
        self.reviewed.as_ref() == Some(&landed.to) && landed.from == *from
    }
}

/// The landings of the last note, and the one that the note of the copy names. That one alone tells neither
/// what has landed on another branch nor what has landed before the owner's own commits. Nothing is ever
/// left out here, also no landing that the owner has taken away: that says too much, and never too little.
fn landings(last: Option<&Note>, landed: Option<&Landed>) -> (Vec<Commits>, bool) {
    let (mut all, had_all) = match last {
        Some(note) => (note.landings.clone(), note.has_all_landings),
        None => (vec![], landed.is_none_or(|landed| landed.first)),
    };
    let Some(landed) = landed else {
        return (all, had_all);
    };
    let one = Commits {
        from: landed.from.clone(),
        to: landed.to.clone(),
    };
    let is_there = match one.from == one.to {
        // The owner has taken it away, and the copy has it again as work.
        true => all.iter().any(|known| known.from == one.from),
        false => all.contains(&one),
    };
    let is_next = last.is_none_or(|last| last.leads_to(landed));
    if !is_there && one.from != one.to {
        all.push(one);
    }
    (all, had_all && (landed.first || is_there || is_next))
}

// ------------------------------------------------------------------ comparing

/// The work that is compared with everything else, for example what one review shows.
pub struct Mine<'a> {
    pub layout: &'a YardLayout,
    /// The lock of this yard, if the caller has it. Then nobody else uses the yard, also not its copies for
    /// other worktrees.
    pub lock: Option<&'a YardLock>,
    /// The project, from the note of the copy.
    pub place: &'a RecordedPlace,
    /// The owner's branch on which it would land, without `refs/heads/`.
    pub branch: &'a str,
    /// The owner's commit that the work continues.
    pub from: &'a str,
    /// If not every file is known, nobody can say that no other yard changed one of them.
    pub files: &'a Looked,
}

/// The places in the project that the work of a yard shares with [`Mine`]. Where one side has a file and the
/// other a folder with files in it, the place is that file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shared {
    /// Changed by commits that have not landed.
    pub committed: BTreeSet<PathBuf>,
    pub uncommitted: BTreeSet<PathBuf>,
    /// Changed by commits that have landed, but not on the branch of [`Mine`].
    pub landed: BTreeSet<PathBuf>,
}

impl Shared {
    pub fn all(&self) -> impl Iterator<Item = &PathBuf> {
        (self.committed.iter())
            .chain(&self.uncommitted)
            .chain(&self.landed)
    }
}

/// One copy of another yard, or of the same yard for another worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    pub yard: YardId,
    /// The recorded instance at the time of the comparison, for a deletion preview.
    pub(crate) instance: Option<String>,
    /// The folder of the owner that the copy is for. Empty if nobody can tell.
    pub worktree: PathBuf,
    pub shared: Shared,
    /// Without it, there can be more than [`Self::shared`].
    pub is_known: Result<(), Why>,
}

/// What [`compare`] has found.
#[derive(Debug)]
pub struct Comparison {
    /// Places that have changed on the owner's branch too since the work began.
    pub on_branch: Result<BTreeSet<PathBuf>, Why>,
    /// Every copy of the project that shares something or is not known. An error if nobody knows which yards
    /// there are.
    pub others: Result<Vec<Other>, Why>,
    /// Those of all places here that a program writes: lock files, and what the owner's own
    /// `.gitattributes` call generated. They count like any other, and only stand on a line of their own.
    pub by_programs: BTreeSet<PathBuf>,
    /// The owner's branch that everything here is about, without `refs/heads/`.
    pub branch: String,
    /// Its commit. If a branch has moved before the end, nothing here is about the branches as they are now, and
    /// this is [`Why::ChangedDuring`].
    pub tip: Result<String, Why>,
    /// Without it, [`Mine`] can have changed more files than were compared.
    pub mine: Result<(), Why>,
}

/// The proof that every other yard was read completely after its last run, and that nothing is shared.
#[derive(Debug, PartialEq, Eq)]
pub struct NoOther(());

impl fmt::Display for NoOther {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("No other yard changed these files")
    }
}

/// All that a program may hear about other yards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Numbers {
    /// Yards that share something.
    pub yards: usize,
    /// Different places that are shared with them.
    pub files: usize,
    /// Yards that nobody knows completely. They can be among the first ones too.
    pub not_known: usize,
}

impl Comparison {
    /// The only place where a [`NoOther`] is made.
    pub fn no_other(&self) -> Option<NoOther> {
        let nothing_on_branch = self.on_branch.as_ref().is_ok_and(BTreeSet::is_empty);
        // Whoever shares nothing and is known does not stand in the list.
        let nobody = self.others.as_ref().is_ok_and(Vec::is_empty);
        (self.mine.is_ok() && nothing_on_branch && nobody).then_some(NoOther(()))
    }

    pub fn numbers(&self) -> Result<Numbers, Why> {
        let others = self.others.as_ref().map_err(|why| *why)?;
        let count = |which: fn(&Other) -> bool| {
            let yards = others.iter().filter(|other| which(other));
            yards
                .map(|other| other.yard.as_str())
                .collect::<BTreeSet<_>>()
                .len()
        };
        let files: BTreeSet<_> = others.iter().flat_map(|other| other.shared.all()).collect();
        Ok(Numbers {
            yards: count(|other| other.shared.all().next().is_some()),
            files: files.len(),
            not_known: count(|other| other.is_known.is_err()),
        })
    }
}

/// One copy as it was read, before anybody asks which of its landings the branch has.
#[derive(Debug, PartialEq, Eq)]
struct OneCopy {
    layout: YardLayout,
    instance: Option<String>,
    worktree: PathBuf,
    branch: Option<String>,
    base_commit: Option<String>,
    /// The state of the yard and the file of the note. Two readings with the same ones have seen the same.
    facts: Option<Facts>,
    note: Option<Stamp>,
    /// The commit range of `looked`'s committed files when the note itself was usable.
    work: Option<Commits>,
    first_commits: Option<Vec<String>>,
    cut: Option<String>,
    looked: Looked,
    landings: Vec<Commits>,
}

/// Optional overall wall-clock budget for [`compare_within`].
#[derive(Clone, Copy)]
struct Budget(Option<Instant>);

impl Budget {
    fn expired(self) -> bool {
        self.0.is_some_and(|end| Instant::now() >= end)
    }

    fn check(self) -> SandyardResult<()> {
        if self.expired() {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                "The comparison reached its time limit.",
            ));
        }
        Ok(())
    }

    fn apply<'a>(self, git: SafeGit<'a>, check: &'a dyn Fn() -> SandyardResult<()>) -> SafeGit<'a> {
        let Some(end) = self.0 else {
            return git;
        };
        let remaining = end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        git.time_limit(remaining).check(check)
    }
}

/// Looks for whoever else has changed the files of `mine`. It reads only the notes of the other yards and
/// asks the owner's Git, and it has no error: what it could not find out stands in the answer.
pub fn compare(paths: &SandyardPaths, mine: &Mine) -> Comparison {
    compare_impl(paths, mine, Budget(None)).expect("unbounded comparison always completes")
}

/// Like [`compare`], but gives the whole comparison (all yard reads and Git calls together) at most
/// `budget`. Returns `None` if the budget expires before the comparison finishes.
pub fn compare_within(paths: &SandyardPaths, mine: &Mine, budget: Duration) -> Option<Comparison> {
    compare_impl(paths, mine, Budget(Some(Instant::now() + budget)))
}

fn compare_impl(paths: &SandyardPaths, mine: &Mine, budget: Budget) -> Option<Comparison> {
    if budget.expired() {
        return None;
    }
    let check_budget = || budget.check();
    let (Looked::Known(files) | Looked::NotKnown { seen: files, .. }) = mine.files;
    let places = Places(files.committed.union(&files.uncommitted).cloned().collect());
    let branch = format!("refs/heads/{}", mine.branch);
    meanwhile("the beginning");
    let list = || {
        // A new clone can occupy the same path between two looks.
        let project =
            yards::identify_project(&mine.place.worktree).map_err(|_| Why::CannotBeRead)?;
        if project.git_common_dir != mine.place.common_dir {
            return Err(Why::ChangedDuring);
        }
        yards::yards_beside(paths, &project).map_err(|_| Why::CannotBeRead)
    };
    // The branch can go on meanwhile, or away and back. Two questions about two of its commits could each miss
    // the same file, so every question is about one: where the branch was at the moment of all the yards.
    let mut tip = None;
    let everyone = everyone(
        list,
        || tip = Some(target(mine.place, &branch, budget, &check_budget)),
        mine,
        budget,
    )?;
    if budget.expired() {
        return None;
    }
    let tip = tip.unwrap_or_else(|| target(mine.place, &branch, budget, &check_budget));
    if budget.expired() {
        return None;
    }
    let on_branch = match &tip {
        Ok(tip) if is_commit_id(mine.from.as_bytes()) => {
            places.between(mine.place, mine.from, tip, budget, &check_budget)
        }
        _ => Err(Why::CannotBeRead),
    };
    if budget.expired() {
        return None;
    }
    let mut is_mine_known = match (mine.files, &everyone) {
        (Looked::NotKnown { why, .. }, _) => Err(*why),
        (_, Ok(all)) if !all.is_mine_still => Err(Why::ChangedDuring),
        // Without a list of the yards nothing is said about them anyway.
        _ => Ok(()),
    };
    let mut copy_branch_tips = Ok(BTreeMap::new());
    let others = match everyone {
        Err(why) => Err(why),
        Ok(Everyone {
            copies: all,
            starting,
            mine: own,
            ..
        }) => {
            let ask = Landings {
                place: mine.place,
                tip: tip.as_deref().ok().filter(|_| on_branch.is_ok()),
                places: &places,
                budget,
                check: &check_budget,
            };
            let landed = ask.all(&all)?;
            // A note is about the copy, and the owner can move a branch without any step of the yard. So its
            // files count only if they are still what the copy would bring to its branch, see [`Standing`].
            let asks = |copy: &OneCopy, landed: &Landing| {
                matches!(copy.looked, Looked::Known(_)) && landed.1.is_ok()
            };
            copy_branch_tips = tips(
                mine.place,
                all.iter()
                    .zip(&landed)
                    .filter(|(copy, landed)| asks(copy, landed))
                    .filter_map(|(copy, _)| copy.branch.as_deref())
                    .filter(|copy_branch| *copy_branch != mine.branch)
                    .collect(),
                budget,
                &check_budget,
            );
            if budget.expired() {
                return None;
            }
            let tip_of = |copy: &OneCopy| match (copy.branch.as_deref(), &copy_branch_tips) {
                (Some(copy_branch), _) if copy_branch == mine.branch => tip.clone(),
                (Some(copy_branch), Ok(tips)) => {
                    tips.get(copy_branch).cloned().ok_or(Why::CannotBeRead)
                }
                _ => Err(Why::CannotBeRead),
            };
            // For each copy where it stands on its own branch, and where on this one.
            let mut questions = vec![];
            for (copy, landed) in all.iter().zip(&landed) {
                if let (true, Some(work)) = (asks(copy, landed), &copy.work) {
                    let range = Range::of(work, copy.first_commits.as_deref(), &copy.cut);
                    questions.push((tip_of(copy), range));
                    questions.push((tip.clone(), range));
                }
            }
            questions.push((tip.clone(), mine.range(own.as_ref())));
            let mut stands = standings(mine.place, &questions, budget, &check_budget).into_iter();
            if budget.expired() {
                return None;
            }
            let mut read = Vec::with_capacity(all.len());
            for (copy, landed) in all.iter().zip(landed) {
                if budget.expired() {
                    return None;
                }
                let is_asked = asks(copy, &landed) && copy.work.is_some();
                let (landed, is_landed_known) = landed;
                let (seen, mut known) = match &copy.looked {
                    Looked::Known(files) => (files, is_landed_known),
                    Looked::NotKnown { why, seen } => (seen, Err(*why)),
                };
                let mut is_on_mine = false;
                if is_asked && let (Some(own), Some(here)) = (stands.next(), stands.next()) {
                    is_on_mine = here == Ok(Standing::Inside);
                    known = match own {
                        Ok(Standing::Inside | Standing::Ahead) => Ok(()),
                        Ok(Standing::Partly) => Err(Why::PartlyOnBranch),
                        // The branch lacks what the yard continues. That is no secret if it is a landing of
                        // the yard that the owner has taken back, because its files are in `landed`.
                        Ok(Standing::Gone) => {
                            match tip_of(copy).and_then(|tip| ask.cover(copy, &tip)) {
                                Ok(true) => Ok(()),
                                Ok(false) => Err(Why::CommitGone),
                                Err(why) => Err(why),
                            }
                        }
                        Err(why) => Err(why),
                    };
                    if known.is_ok() && copy.branch.as_deref() != Some(mine.branch) {
                        // Another branch has nothing to do with this one, unless it has a part of the work.
                        known = match here {
                            Ok(Standing::Partly) => Err(Why::PartlyHere),
                            Ok(_) => Ok(()),
                            Err(why) => Err(why),
                        };
                    }
                    if budget.expired() {
                        return None;
                    }
                }
                // When the exact commit range recorded in the note was landed and every landing of
                // this copy has been checked against the branch, those committed files are either
                // already on the branch or already in `landed` (missing from this branch).
                // The same if the owner has brought them there without `land`.
                let work_landed = on_branch.is_ok()
                    && is_landed_known.is_ok()
                    && (is_on_mine
                        || copy
                            .work
                            .as_ref()
                            .is_some_and(|work| copy.landings.contains(work)));
                let committed = if work_landed {
                    BTreeSet::new()
                } else {
                    places.shared(&seen.committed)
                };
                read.push(Other {
                    yard: copy.layout.yard_id.clone(),
                    instance: copy.instance.clone(),
                    worktree: copy.worktree.clone(),
                    shared: Shared {
                        committed,
                        uncommitted: places.shared(&seen.uncommitted),
                        landed,
                    },
                    is_known: known.and(is_landed_known),
                });
            }
            if let (Ok(()), Some(stands)) = (is_mine_known, stands.next())
                && tip.is_ok()
            {
                is_mine_known = match stands {
                    Ok(Standing::Inside | Standing::Ahead) => Ok(()),
                    Ok(Standing::Partly) => Err(Why::PartlyOnBranch),
                    Ok(Standing::Gone) => Err(Why::CommitGone),
                    Err(why) => Err(why),
                };
            }
            let mut all: Vec<_> = read.into_iter().chain(starting).collect();
            all.retain(|other| other.is_known.is_err() || other.shared.all().next().is_some());
            Ok(all)
        }
    };
    if budget.expired() {
        return None;
    }
    let mut named = on_branch.clone().unwrap_or_default();
    let shared = others.iter().flatten().flat_map(|other| other.shared.all());
    named.extend(shared.cloned());
    let mut found = Comparison {
        on_branch,
        others,
        by_programs: by_programs(mine.place, named, budget, &check_budget),
        branch: mine.branch.to_owned(),
        tip: tip.clone(),
        mine: is_mine_known,
    };
    if budget.expired() {
        return None;
    }
    meanwhile("the end");
    // Whoever has something to say about the other yards still says it. But no count of them is right any more.
    let mut has_moved = target(mine.place, &branch, budget, &check_budget) != tip;
    if has_moved && found.no_other().is_some() {
        found.on_branch = Err(Why::ChangedDuring);
    }
    if let Ok(before) = &copy_branch_tips
        && !before.is_empty()
        && !budget.expired()
    {
        let branches = before.keys().map(String::as_str).collect();
        if tips(mine.place, branches, budget, &check_budget).as_ref() != Ok(before) {
            has_moved = true;
            if found.no_other().is_some() {
                found.others = Err(Why::ChangedDuring);
            }
        }
    }
    if has_moved {
        found.tip = Err(Why::ChangedDuring);
    }
    if budget.expired() {
        return None;
    }
    Some(found)
}

/// The commits of these branches of the owner now, by one question. One that is gone is not among them.
fn tips(
    project: &RecordedPlace,
    branches: BTreeSet<&str>,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Result<BTreeMap<String, String>, Why> {
    let mut all = BTreeMap::new();
    if branches.is_empty() {
        return Ok(all);
    }
    let names = branches
        .iter()
        .map(|name| format!("refs/heads/{name}^{{commit}}"));
    let git = budget.apply(
        SafeGit::owner(project)
            .args(["rev-parse", "-q"])
            .args(names),
        check,
    );
    let mut commits = vec![];
    let answer = records(b'\n', git, |line| commits.push(line.to_owned()));
    if answer.is_ok()
        && commits.len() == branches.len()
        && commits.iter().all(|commit| is_commit_id(commit))
    {
        let commits = commits.into_iter().map(String::from_utf8);
        for (name, commit) in branches.into_iter().zip(commits) {
            all.insert(name.to_owned(), commit.map_err(|_| Why::CannotBeRead)?);
        }
        return Ok(all);
    }
    // Git stops at the first branch that is gone, so each one is asked for alone.
    for name in branches {
        if budget.expired() {
            return Err(Why::CannotBeRead);
        }
        if let Ok(commit) = target(project, &format!("refs/heads/{name}"), budget, check) {
            all.insert(name.to_owned(), commit);
        }
    }
    Ok(all)
}

/// The commit of the owner's branch now.
fn target(
    project: &RecordedPlace,
    branch: &str,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Result<String, Why> {
    let commit = format!("{branch}^{{commit}}");
    let git = budget.apply(
        SafeGit::owner(project).args(["rev-parse", "-q", "--verify", &commit]),
        check,
    );
    let mut all = vec![];
    records(b'\n', git, |line| all.push(line.to_owned()))?;
    match &all[..] {
        [one] if is_commit_id(one) => Ok(String::from_utf8_lossy(one).into_owned()),
        _ => Err(Why::CannotBeRead),
    }
}

#[cfg(test)]
type Step = Box<dyn FnMut(&str)>;

#[cfg(test)]
thread_local! {
    /// What a test lets happen at a place in the middle of a comparison: once for each yard, after it was read.
    static MEANWHILE: std::cell::RefCell<Option<Step>> = const { std::cell::RefCell::new(None) };
}

/// Not in the program: here a test can change something at the worst moment.
fn meanwhile(_place: &str) {
    #[cfg(test)]
    if let Some(mut step) = MEANWHILE.take() {
        step(_place);
        MEANWHILE.set(Some(step));
    }
}

/// Compares while `step` is done at each place of [`meanwhile`].
#[cfg(test)]
pub(crate) fn while_it<T>(step: impl FnMut(&str) + 'static, compares: impl FnOnce() -> T) -> T {
    MEANWHILE.set(Some(Box::new(step)));
    let found = compares();
    MEANWHILE.set(None);
    found
}

type Yards = Vec<(YardId, Beside)>;

/// One yard as it was read.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    /// Only the lock itself says it, because the list of all locks can leave one out.
    is_held: bool,
    /// Another yard can get the same name.
    instance: Option<String>,
    copies: Vec<OneCopy>,
}

/// All yards as they were read one after the other.
type Round = BTreeMap<String, (YardId, Result<Seen, Why>)>;

/// Whether nobody has used this yard between its two readings. One that was busy both times is not known
/// anyway.
fn is_still(
    before: Option<&(YardId, Result<Seen, Why>)>,
    now: Option<&(YardId, Result<Seen, Why>)>,
) -> bool {
    let is_held = |seen: Option<&(YardId, Result<Seen, Why>)>| matches!(seen, Some((_, Ok(seen))) if seen.is_held);
    before == now || is_held(before) && is_held(now)
}

struct Everyone {
    /// Every other copy of the project.
    copies: Vec<OneCopy>,
    /// The yards that have none which anybody could read.
    starting: Vec<Other>,
    /// Without it, the copy that asks has changed meanwhile.
    is_mine_still: bool,
    /// The copy that asks.
    mine: Option<OneCopy>,
}

/// Reads all yards, and then all of them once more. If none has changed in between, all of this was true at the
/// same moment: when the first reading had ended. Otherwise a yard could take a change back after another one,
/// already read, has made the same one. After a change this tries once more, and what changes again is not known.
/// `at_the_moment` is called between two readings, and its last call belongs to the two that count.
fn everyone(
    mut list: impl FnMut() -> Result<Yards, Why>,
    mut at_the_moment: impl FnMut(),
    mine: &Mine,
    budget: Budget,
) -> Option<Result<Everyone, Why>> {
    let mut round = || -> Option<Result<Round, Why>> {
        if budget.expired() {
            return None;
        }
        let yards = match list() {
            Ok(yards) => yards,
            Err(why) => return Some(Err(why)),
        };
        let mut all = Round::new();
        for (yard, beside) in yards {
            if budget.expired() {
                return None;
            }
            let seen = match &beside {
                Beside::Starting => Err(Why::RunsNow),
                Beside::Unreadable => Err(Why::CannotBeRead),
                Beside::Yard(layout) => read_yard(layout, mine),
            };
            meanwhile(yard.as_str());
            all.insert(yard.as_str().to_owned(), (yard, seen));
        }
        Some(Ok(all))
    };
    let mut before = match round()? {
        Ok(before) => before,
        Err(why) => return Some(Err(why)),
    };
    if budget.expired() {
        return None;
    }
    at_the_moment();
    if budget.expired() {
        return None;
    }
    let mut now = match round()? {
        Ok(now) => now,
        Err(why) => return Some(Err(why)),
    };
    let names = |before: &Round, now: &Round| -> BTreeSet<String> {
        before.keys().chain(now.keys()).cloned().collect()
    };
    let mut all = names(&before, &now);
    if !all
        .iter()
        .all(|yard| is_still(before.get(yard), now.get(yard)))
    {
        if budget.expired() {
            return None;
        }
        at_the_moment();
        if budget.expired() {
            return None;
        }
        let next = match round()? {
            Ok(next) => next,
            Err(why) => return Some(Err(why)),
        };
        (before, now) = (now, next);
        all = names(&before, &now);
    }
    let (mut copies, mut starting, mut is_mine_still) = (vec![], vec![], None);
    let mut own = None;
    for name in all {
        let is_still = is_still(before.get(&name), now.get(&name));
        // One that has just been deleted is in the first reading only.
        let Some((yard, seen)) = now.remove(&name).or_else(|| before.remove(&name)) else {
            continue;
        };
        let changed = (!is_still).then_some(Why::ChangedDuring);
        let seen = match seen {
            Ok(seen) => seen,
            Err(why) => {
                starting.push(Other {
                    yard,
                    instance: None,
                    worktree: PathBuf::new(),
                    shared: Shared::default(),
                    is_known: Err(changed.unwrap_or(why)),
                });
                continue;
            }
        };
        let why = changed.or(seen.is_held.then_some(Why::RunsNow));
        for mut copy in seen.copies {
            if yard == mine.layout.yard_id
                && copy.layout.copy_dir.file_name() == mine.layout.copy_dir.file_name()
            {
                is_mine_still = Some(is_still);
                own = Some(copy);
                continue;
            }
            if let Some(why) = why {
                copy.looked = copy.looked.because(why);
            }
            copies.push(copy);
        }
    }
    Some(match is_mine_still {
        Some(is_mine_still) => Ok(Everyone {
            copies,
            starting,
            is_mine_still,
            mine: own,
        }),
        // A list without the yard that asks is not the list of all yards.
        None => Err(Why::CannotBeRead),
    })
}

/// Everything that is known about the copies of one yard. A start holds the lock before it changes anything,
/// and until everything is done.
fn read_yard(yard: &YardLayout, mine: &Mine) -> Result<Seen, Why> {
    let unreadable = |_| Why::CannotBeRead;
    let is_held = match mine.lock {
        Some(_) if yard.yard_id == mine.layout.yard_id => false,
        _ => yards::is_in_use(&yard.yard_dir).map_err(unreadable)?,
    };
    let folder = anchor(&yard.yard_dir).map_err(unreadable)?;
    // If nobody can read it, the state of each copy cannot be read either.
    let history = yards::history(&folder).ok();
    let mut names = copy_names(&folder).map_err(unreadable)?;
    let record = history.as_ref().and_then(|history| history.record.as_ref());
    names.extend(
        record
            .iter()
            .flat_map(|record| record.copies.iter().cloned()),
    );
    if names.is_empty() {
        return Err(match is_held {
            true => Why::RunsNow,
            // There is no yard without one, so somebody has taken it away.
            false => Why::CannotBeRead,
        });
    }
    // History already checked the binding. For older, derived IDs also check the
    // creation times before naming an instance in a command.
    let instance = record.and_then(|record| match record.derived {
        true => yards::recorded_instance(&folder),
        false => Some(record.instance.clone()),
    });
    let copy = |name: String| {
        let layout = YardLayout {
            copy_dir: yard.yard_dir.join(&name),
            copy_meta_file: yard.yard_dir.join(format!("{name}.json")),
            ..yard.clone()
        };
        read_copy(layout, &mine.place.common_dir, instance.clone())
    };
    Ok(Seen {
        is_held,
        copies: names.into_iter().map(copy).collect(),
        instance: history.map(|history| history.instance),
    })
}

/// The copies of a yard, also those of which only a note is there.
fn copy_names(yard: &File) -> SandyardResult<BTreeSet<String>> {
    let names = yards::names(yard)?.into_iter();
    let copy = |name: String| {
        let (copy, end) = name.split_once('.').unwrap_or((&*name, ""));
        let is_copy = copy.starts_with("copy-") && ["", "json", "admitted", NOTE].contains(&end);
        is_copy.then(|| copy.to_owned())
    };
    Ok(names.filter_map(copy).collect())
}

/// The caller reads everything once more, so a change between two of these questions is seen.
fn read_copy(layout: YardLayout, git_common_dir: &Path, instance: Option<String>) -> OneCopy {
    let file = stored(&layout);
    let last = parsed(&file);
    let facts = Facts::of(&layout);
    let meta = yards::read_copy_metadata(&layout.copy_meta_file);
    let landed = meta.as_ref().ok().and_then(|meta| meta.landed.as_ref());
    let (landings, _) = landings(last.as_ref(), landed);
    let is_ours = |meta: &crate::types::CopyMetadata| meta.place.common_dir == git_common_dir;
    let (mut first_commits, mut cut) = (None, None);
    let (work, looked) = match (usable(&file, last), &facts) {
        (Ok(mut note), Ok(now)) if meta.as_ref().is_ok_and(is_ours) => {
            let work = note.work.clone();
            first_commits = note.first_commits.take();
            cut = note.cut.take();
            (Some(work), note.looked(now))
        }
        (Err(why), _) if meta.as_ref().is_ok_and(is_ours) => (
            None,
            Looked::NotKnown {
                why,
                seen: Files::none(),
            },
        ),
        (note, _) => (
            None,
            Looked::NotKnown {
                why: Why::CannotBeRead,
                seen: note.map_or_else(|_| Files::none(), |note| note.files),
            },
        ),
    };
    let branch = meta.as_ref().ok().map(|meta| meta.branch.clone());
    let base_commit = facts.as_ref().ok().map(|facts| facts.base_commit.clone());
    OneCopy {
        layout,
        instance,
        worktree: meta.map_or_else(|_| PathBuf::new(), |meta| meta.place.worktree),
        branch,
        base_commit,
        facts: facts.ok(),
        note: file.ok().flatten().map(|file| file.stamp),
        work,
        first_commits,
        cut,
        looked,
        landings,
    }
}

impl Looked {
    fn because(self, why: Why) -> Self {
        let (Self::Known(seen) | Self::NotKnown { seen, .. }) = self;
        Self::NotKnown { why, seen }
    }
}

/// The files of [`Mine`]. Paths are compared by their parts, so `a/b` meets `a/b/c` and not `a/bc`, and they
/// are in that order too.
struct Places(BTreeSet<PathBuf>);

impl Places {
    /// Where `path` is the same place as one of these.
    fn meet(&self, path: &Path) -> Option<PathBuf> {
        if path.as_os_str().is_empty() {
            return None;
        }
        let mut above = path
            .ancestors()
            .filter(|above| !above.as_os_str().is_empty());
        if let Some(file) = above.find(|above| self.0.contains(*above)) {
            return Some(file.to_owned());
        }
        // Everything in a folder of this name comes right after the name.
        let after = (Bound::Excluded(path), Bound::Unbounded);
        let next = self.0.range::<Path, _>(after).next();
        next.filter(|next| next.starts_with(path))
            .map(|_| path.to_owned())
    }

    fn shared(&self, files: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
        files.iter().filter_map(|file| self.meet(file)).collect()
    }

    /// What differs between two commits of the project.
    fn between(
        &self,
        project: &RecordedPlace,
        from: &str,
        to: &str,
        budget: Budget,
        check: &dyn Fn() -> SandyardResult<()>,
    ) -> Result<BTreeSet<PathBuf>, Why> {
        let git = budget.apply(
            SafeGit::owner(project)
                .args(["diff-tree", "-r", "-z", "--name-only", "--no-renames"])
                .args([from, to, "--"]),
            check,
        );
        self.of(git)
    }

    fn of(&self, git: SafeGit) -> Result<BTreeSet<PathBuf>, Why> {
        let mut all = BTreeSet::new();
        records(0, git, |name| {
            all.extend(self.meet(Path::new(OsStr::from_bytes(name))));
        })?;
        Ok(all)
    }
}

/// Where the commits of a look stand on a branch of the owner as it is now. A look names the files between the
/// two ends of its commits, and that is what the yard changes only as long as the branch has none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The branch has all of them, whoever has brought them there.
    Inside,
    /// The branch has the commit that they continue, and none of them.
    Ahead,
    /// The branch has some of them. The last one can take back what the first one has done, and then the two ends
    /// do not show it.
    Partly,
    /// The branch does not have the commit that they continue. So the yard has more than these.
    Gone,
}

/// The commits at which the history in a Git folder ends although they continue others, as after a fetch with a
/// depth. Git does not say so: a commit behind them is just not there.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Cut(BTreeSet<String>);

impl Cut {
    /// `folder` is the common Git folder.
    pub(crate) fn of(folder: &Path) -> SandyardResult<Self> {
        let name = Path::new("shallow");
        match folder.join(name).symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            found => found.map_err(error)?,
        };
        let file = crate::folders::open_checked_file(folder, name, true)?;
        let bytes = read(&File::open(file.fd_path()).map_err(error)?, MAX_CUT)?;
        let lines = bytes.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
        let commits = lines.filter(|line| !line.is_empty()).map(|line| {
            let commit = str::from_utf8(line).map_err(refuse)?;
            match is_commit_id(line) {
                true => Ok(commit.to_owned()),
                false => Err(refuse(
                    "The list of the ends of the history cannot be read.",
                )),
            }
        });
        commits.collect::<SandyardResult<_>>().map(Self)
    }

    /// The same for the same commits, and nothing for a whole history.
    fn mark(&self) -> Option<String> {
        if self.0.is_empty() {
            return None;
        }
        let mut all = Sha256::new();
        for commit in &self.0 {
            all.update(commit);
            all.update(b"\n");
        }
        Some(all.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    pub(crate) fn has(&self, commit: &str) -> bool {
        self.0.contains(commit)
    }
}

/// The commits of a look, for a question about a branch.
#[derive(Debug, Clone, Copy)]
struct Range<'a> {
    from: &'a str,
    /// Nothing if only the caller knows it.
    to: Option<&'a str>,
    /// See [`Note::first_commits`].
    first: Option<&'a [String]>,
    /// See [`Note::cut`].
    cut: Option<&'a str>,
}

impl<'a> Range<'a> {
    fn of(work: &'a Commits, first: Option<&'a [String]>, cut: &'a Option<String>) -> Self {
        Self {
            from: &work.from,
            to: Some(&work.to),
            first,
            cut: cut.as_deref(),
        }
    }

    fn commits(self) -> impl Iterator<Item = &'a str> {
        let first = self.first.unwrap_or_default().iter().map(String::as_str);
        [self.from].into_iter().chain(self.to).chain(first)
    }
}

impl Mine<'_> {
    /// The commits behind [`Self::files`]. If these are the files of the last look, its note says it. A review
    /// has read its files itself, and then the note helps only if it begins at the same commit.
    fn range<'a>(&'a self, own: Option<&'a OneCopy>) -> Range<'a> {
        let (Looked::Known(files) | Looked::NotKnown { seen: files, .. }) = self.files;
        let unknown = Range {
            from: self.from,
            to: None,
            first: None,
            cut: None,
        };
        let Some((own, work)) = own.and_then(|own| Some((own, own.work.as_ref()?))) else {
            return unknown;
        };
        // The note can be older than these files, for example if the disk was full.
        let Looked::Known(noted) = &own.looked else {
            return unknown;
        };
        let first = own.first_commits.as_deref();
        if files.committed.is_empty() || files.committed == noted.committed {
            Range::of(work, first, &own.cut)
        } else if work.from == self.from {
            let cut = own.cut.as_deref();
            Range {
                first,
                cut,
                ..unknown
            }
        } else {
            unknown
        }
    }
}

/// Answers each question about a commit of the owner's branch and a range. A branch that is still where the look
/// has found it needs no Git. All others together need one command, and one more for each different commit.
fn standings(
    place: &RecordedPlace,
    questions: &[(Result<String, Why>, Range)],
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Vec<Result<Standing, Why>> {
    let is_open = |tip: &str, range: Range| {
        tip != range.from
            && range
                .commits()
                .all(|commit| is_commit_id(commit.as_bytes()))
    };
    let mut asked: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (tip, range) in questions {
        if let Ok(tip) = tip
            && is_open(tip, *range)
        {
            asked.entry(tip).or_default().extend(range.commits());
        }
    }
    let before = Cut::of(&place.common_dir);
    // Mostly the owner's Git knows only the commits that the work continues. The others are in the copy.
    let begins: BTreeSet<&str> = questions.iter().map(|(_, range)| range.from).collect();
    let others = asked.values().flatten().copied();
    let others = others.filter(|commit| !begins.contains(commit)).collect();
    let there = known_commits(place, others, budget, check);
    let on: BTreeMap<&str, Result<BTreeSet<&str>, Why>> = asked
        .into_iter()
        .map(|(tip, mut commits)| {
            let on = there.as_ref().map_err(|why| *why).and_then(|there| {
                commits.retain(|commit| begins.contains(commit) || there.contains(*commit));
                let mut missing = missing_from(place, tip, &commits, budget, check);
                if missing.is_err() {
                    // One of them can be gone, for example long after a reset.
                    for commit in begins.iter().filter(|commit| !there.contains(**commit)) {
                        if commits.contains(commit) && !is_there(place, commit, budget, check)? {
                            commits.remove(commit);
                        }
                    }
                    missing = missing_from(place, tip, &commits, budget, check);
                }
                let missing = missing?;
                commits.retain(|commit| !missing.contains(*commit));
                Ok(commits)
            });
            (tip, on)
        })
        .collect();
    // Another command can fetch while Git answers.
    let cut = match (before, Cut::of(&place.common_dir)) {
        (Ok(before), Ok(after)) if before == after => Ok(after),
        (Ok(_), Ok(_)) => Err(Why::ChangedDuring),
        _ => Err(Why::CannotBeRead),
    };
    let mut between = BTreeMap::new();
    // What Git finds is there. What it does not find can be behind an end of a history that is cut, and then
    // a look counts only if it has seen the same ends, and the branch and the look both reach none beyond the
    // other one. So everything that Git does not show is older than the commit that the yard continues.
    let mut is_whole = |tip: &'_ str, range: Range| -> Result<(), Why> {
        let cut = cut.as_ref().map_err(|why| *why)?;
        if cut.0.is_empty() {
            return Ok(());
        }
        if range.cut != cut.mark().as_deref() {
            return Err(Why::HistoryCut);
        }
        let ends = (tip.to_owned(), range.from.to_owned());
        let is_whole = between.entry(ends).or_insert_with(|| {
            [(tip, range.from), (range.from, tip)]
                .into_iter()
                .all(|(to, not)| {
                    let mut is_whole = true;
                    let git = SafeGit::owner(place).args(["rev-list", to, "--not", not, "--"]);
                    let read = records(b'\n', budget.apply(git, check), |commit| {
                        is_whole &= str::from_utf8(commit).is_ok_and(|commit| !cut.has(commit));
                    });
                    read.is_ok() && is_whole
                })
        });
        is_whole.then_some(()).ok_or(Why::HistoryCut)
    };
    let mut answer = |(tip, range): &(Result<String, Why>, Range)| {
        let tip = tip.as_ref().map_err(|why| *why)?;
        if tip == range.from {
            // What continues the end of the branch is not on it.
            return Ok(match range.to == Some(range.from) {
                true => Standing::Inside,
                false => Standing::Ahead,
            });
        }
        if !is_open(tip, *range) {
            return Err(Why::CannotBeRead);
        }
        let on = on.get(tip.as_str()).ok_or(Why::CannotBeRead)?;
        let on = on.as_ref().map_err(|why| *why)?;
        if range.to.is_some_and(|to| on.contains(to)) {
            return Ok(Standing::Inside);
        }
        match (on.contains(range.from), range.first) {
            (_, Some(first)) if first.iter().any(|commit| on.contains(commit.as_str())) => {
                Ok(Standing::Partly)
            }
            (true, Some(_)) => is_whole(tip, *range).map(|()| Standing::Ahead),
            // Nobody knows whether the branch has some of them.
            (true, None) => is_whole(tip, *range).and(Err(Why::CannotBeRead)),
            (false, _) => is_whole(tip, *range).map(|()| Standing::Gone),
        }
    };
    questions.iter().map(&mut answer).collect()
}

/// Where the commits of this look stand on a branch of the owner that ends at `tip` now.
pub(crate) fn standing(
    place: &RecordedPlace,
    note: &Note,
    tip: &str,
    until: Instant,
) -> Result<Standing, Why> {
    let budget = Budget(Some(until));
    let range = Range::of(&note.work, note.first_commits.as_deref(), &note.cut);
    let question = [(Ok(tip.to_owned()), range)];
    let answers = standings(place, &question, budget, &|| budget.check());
    answers.into_iter().next().unwrap_or(Err(Why::CannotBeRead))
}

/// Whether the owner's Git has this commit.
fn is_there(
    place: &RecordedPlace,
    commit: &str,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Result<bool, Why> {
    if !is_commit_id(commit.as_bytes()) {
        return Err(Why::CannotBeRead);
    }
    let git = SafeGit::owner(place)
        .args(["rev-parse", "-q", "--verify"])
        .args([format!("{commit}^{{commit}}")]);
    match budget.apply(git, check).run() {
        Ok(there) if there.status_code == 0 => Ok(true),
        Ok(there) if there.status_code == 1 => Ok(false),
        _ => Err(Why::CannotBeRead),
    }
}

/// Those of these commits that the owner's Git has. Most are only in a copy, and then this is one command.
fn known_commits(
    place: &RecordedPlace,
    mut commits: BTreeSet<&str>,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Result<BTreeSet<String>, Why> {
    let mut there = BTreeSet::new();
    while !commits.is_empty() {
        let all: Vec<_> = commits.iter().copied().collect();
        let before = there.len();
        for some in all.chunks(AT_ONCE) {
            // Git leaves out what it does not have, and also what another one of these continues. So each answer
            // is there, and without an answer none of them is.
            let git = budget.apply(
                SafeGit::owner(place)
                    .args(["rev-list", "--ignore-missing"])
                    .args(some)
                    .args(["--not"])
                    .args(some.iter().map(|commit| format!("{commit}^@")))
                    .args(["--"]),
                check,
            );
            let mut is_clear = true;
            records(b'\n', git, |commit| match std::str::from_utf8(commit) {
                Ok(commit) if commits.contains(commit) => {
                    there.insert(commit.to_owned());
                }
                _ => is_clear = false,
            })?;
            if !is_clear {
                return Err(Why::CannotBeRead);
            }
        }
        if there.len() == before {
            break;
        }
        commits.retain(|commit| !there.contains(*commit));
    }
    Ok(there)
}

/// Those of these commits that a branch does not have which ends at `tip`. The owner's Git has to know all.
fn missing_from(
    place: &RecordedPlace,
    tip: &str,
    commits: &BTreeSet<&str>,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> Result<BTreeSet<String>, Why> {
    let (mut missing, all) = (BTreeSet::new(), commits.iter().collect::<Vec<_>>());
    if !all.iter().all(|commit| is_commit_id(commit.as_bytes())) {
        return Err(Why::CannotBeRead);
    }
    for some in all.chunks(AT_ONCE) {
        let git = budget.apply(
            SafeGit::owner(place)
                .args(["rev-list"])
                .args(some)
                .args(["--not", tip, "--"]),
            check,
        );
        records(b'\n', git, |commit| {
            if let Ok(commit) = std::str::from_utf8(commit)
                && commits.contains(commit)
            {
                missing.insert(commit.to_owned());
            }
        })?;
    }
    Ok(missing)
}

/// The records of a whole answer of the owner's Git, which has a limit.
fn records(end: u8, git: SafeGit, read: impl FnMut(&[u8])) -> Result<(), Why> {
    let all = git.read().map_err(|_| Why::CannotBeRead)?;
    if all.is_empty() {
        return Ok(());
    }
    let all = all.strip_suffix(&[end]).ok_or(Why::CannotBeRead)?;
    all.split(|byte| *byte == end).for_each(read);
    Ok(())
}

/// So many landings of one comparison are looked at. Each one that the branch does not have costs three
/// commands of the owner's Git.
const MAX_LANDINGS: usize = 100;
/// So many commits go into one command.
const AT_ONCE: usize = 1000;

/// Asks the owner's Git which landings the branch of [`Mine`] does not have yet.
struct Landings<'a> {
    place: &'a RecordedPlace,
    /// The commit of the branch, if Git knows it.
    tip: Option<&'a str>,
    places: &'a Places,
    budget: Budget,
    check: &'a dyn Fn() -> SandyardResult<()>,
}

type Landing = (BTreeSet<PathBuf>, Result<(), Why>);

impl Landings<'_> {
    fn all(&self, copies: &[OneCopy]) -> Option<Vec<Landing>> {
        if self.budget.expired() {
            return None;
        }
        let ends: BTreeSet<&str> = (copies.iter().flat_map(|copy| &copy.landings))
            .map(|landing| &*landing.to)
            .collect();
        // One question for all of them. If a commit is gone, each copy is asked for alone.
        let together = self.missing(&ends);
        if self.budget.expired() {
            return None;
        }
        let mut left = MAX_LANDINGS;
        let mut out = Vec::with_capacity(copies.len());
        for copy in copies {
            if self.budget.expired() {
                return None;
            }
            let (mut found, mut known) = (BTreeSet::new(), Ok(()));
            if copy.landings.is_empty() {
                out.push((found, known));
                continue;
            }
            let own = copy.landings.iter().map(|landing| &*landing.to).collect();
            let missing = match &together {
                Ok(missing) => Ok(missing.clone()),
                Err(_) => self.missing(&own),
            };
            if self.budget.expired() {
                return None;
            }
            let Ok(missing) = missing else {
                let why = self.why_not(&own);
                if self.budget.expired() {
                    return None;
                }
                out.push((found, Err(why)));
                continue;
            };
            // Each one counts, also when a later one goes on where it had ended and takes its change back:
            // another branch can still have the change.
            for landing in &copy.landings {
                if self.budget.expired() {
                    return None;
                }
                if !missing.contains(&landing.to) {
                    continue;
                }
                if left == 0 {
                    known = Err(Why::CutShort);
                    break;
                }
                left -= 1;
                match self.of(landing) {
                    Ok(places) => found.extend(places),
                    Err(why) => known = Err(why),
                }
                if self.budget.expired() {
                    return None;
                }
            }
            out.push((found, known));
        }
        Some(out)
    }

    /// Those of these commits that the branch does not have.
    fn missing(&self, commits: &BTreeSet<&str>) -> Result<BTreeSet<String>, Why> {
        let tip = self.tip.ok_or(Why::CannotBeRead)?;
        missing_from(self.place, tip, commits, self.budget, self.check)
    }

    /// Whether everything that this copy continues and a branch lacks, which ends at `tip`, is in its landings.
    /// Then nothing is missing in what they and the last look say together.
    fn cover(&self, copy: &OneCopy, tip: &str) -> Result<bool, Why> {
        let Some(work) = &copy.work else {
            return Ok(false);
        };
        if copy.landings.is_empty() || !is_there(self.place, &work.from, self.budget, self.check)? {
            return Ok(false);
        }
        let commits = |to: &str, not: &str| {
            let git = SafeGit::owner(self.place).args(["rev-list", to, "--not", not, "--"]);
            let mut all = BTreeSet::new();
            records(b'\n', self.budget.apply(git, self.check), |commit| {
                all.insert(commit.to_vec());
            })?;
            Ok(all)
        };
        let mut left = commits(&work.from, tip)?;
        for landing in copy.landings.iter().rev().take(MAX_LANDINGS) {
            if left.is_empty() {
                break;
            }
            if !is_commit_id(landing.from.as_bytes()) || !is_commit_id(landing.to.as_bytes()) {
                return Err(Why::CannotBeRead);
            }
            let landed = commits(&landing.to, &landing.from)?;
            left.retain(|commit| !landed.contains(commit));
        }
        Ok(left.is_empty())
    }

    fn why_not(&self, commits: &BTreeSet<&str>) -> Why {
        let is_gone =
            |commit: &&str| is_there(self.place, commit, self.budget, self.check) == Ok(false);
        match self.tip.is_some() && commits.iter().any(is_gone) {
            true => Why::LandingGone,
            false => Why::CannotBeRead,
        }
    }

    /// The places of one landing whose end the branch does not have.
    fn of(&self, landing: &Commits) -> Result<BTreeSet<PathBuf>, Why> {
        let Commits { from, to } = landing;
        let tip = self.tip.ok_or(Why::CannotBeRead)?;
        if !is_commit_id(from.as_bytes()) {
            return Err(Why::CannotBeRead);
        }
        let commits = |not: &[&str]| {
            let git = self.budget.apply(
                SafeGit::owner(self.place)
                    .args(["rev-list", to, "--not", from])
                    .args(not)
                    .args(["--"]),
                self.check,
            );
            git.read().map_err(|_| Why::CannotBeRead)
        };
        let (all, missing) = (commits(&[])?, commits(&[tip])?);
        if all == missing {
            return self
                .places
                .between(self.place, from, to, self.budget, self.check);
        }
        // The branch begins in the middle of this landing. What a missing commit takes back again is not in
        // the difference between the two ends, so each of the missing ones counts.
        let git = self.budget.apply(
            SafeGit::owner(self.place)
                .args(["diff-tree", "--stdin", "--no-commit-id", "-r"])
                .args(["-m", "-z", "--name-only", "--no-renames"])
                .input(Input::Bytes(missing)),
            self.check,
        );
        self.places.of(git)
    }
}

/// The names of the files in which package managers write down what they have chosen.
const LOCK_FILES: [&str; 24] = [
    "Cargo.lock",
    "Gemfile.lock",
    "Package.resolved",
    "Pipfile.lock",
    "Podfile.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "conda-lock.yml",
    "deno.lock",
    "flake.lock",
    "go.sum",
    "gradle.lockfile",
    "mix.lock",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "packages.lock.json",
    "pdm.lock",
    "pixi.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pubspec.lock",
    "uv.lock",
    "yarn.lock",
];
/// What a project says of a file that a program has written.
const GENERATED: [&str; 2] = ["linguist-generated", "gitlab-generated"];

/// Those of these places that a program writes. Only the owner's index and settings say what is generated. If
/// Git gives no answer, nothing is.
fn by_programs(
    project: &RecordedPlace,
    places: BTreeSet<PathBuf>,
    budget: Budget,
    check: &dyn Fn() -> SandyardResult<()>,
) -> BTreeSet<PathBuf> {
    if places.is_empty() {
        return places;
    }
    let input: Vec<u8> = (places.iter())
        .flat_map(|place| [place.as_os_str().as_bytes(), b"\0"].concat())
        .collect();
    let git = budget.apply(
        SafeGit::owner(project)
            .args(["check-attr", "-z", "--stdin", "--cached"])
            .args(GENERATED)
            .input(Input::Bytes(input)),
        check,
    );
    // Three records for each place and attribute: the path, the attribute and its value.
    let (mut generated, mut row) = (BTreeSet::new(), vec![]);
    let read = records(0, git, |word| {
        row.push(word.to_owned());
        if let [path, _, value] = &mut row[..] {
            if matches!(&value[..], b"set" | b"true") {
                generated.insert(PathBuf::from(OsString::from_vec(std::mem::take(path))));
            }
            row.clear();
        }
    });
    if read.is_err() {
        generated.clear();
    }
    let is_lock = |place: &PathBuf| {
        let name = place.file_name().and_then(|name| name.to_str());
        name.is_some_and(|name| LOCK_FILES.contains(&name))
    };
    places
        .into_iter()
        .filter(|place| is_lock(place) || generated.contains(place))
        .collect()
}

/// JSON has only text, and a name can be any bytes.
mod names {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize)]
    #[serde(untagged)]
    enum Written<'a> {
        Text(&'a str),
        Bytes(&'a [u8]),
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Known {
        Text(String),
        Bytes(Vec<u8>),
    }

    pub(super) fn serialize<S: Serializer>(
        all: &BTreeSet<PathBuf>,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.collect_seq(all.iter().map(|path| match path.to_str() {
            Some(text) => Written::Text(text),
            None => Written::Bytes(path.as_os_str().as_bytes()),
        }))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<BTreeSet<PathBuf>, D::Error> {
        let all = Vec::<Known>::deserialize(from)?.into_iter();
        Ok(all
            .map(|name| match name {
                Known::Text(text) => PathBuf::from(text),
                Known::Bytes(bytes) => PathBuf::from(OsString::from_vec(bytes)),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CopyMetadata, ProjectIdentity, RefusalKind, YardLimits};
    use crate::{
        copy::create_initial_copy, handover::lend, result::tests::Case, work::tests::no_walls,
    };
    use std::fs;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    /// A look as `sandyard result` does it, with the Git of this computer in the place of the walls.
    fn look(case: &Case) -> Note {
        let limits = YardLimits::default();
        lend(&case.layout, &case.lock, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        read_note(&case.layout).unwrap()
    }

    fn now(case: &Case) -> Facts {
        Facts::of(&case.layout).unwrap()
    }

    /// Why the note of the last look does not count now, if it does not.
    fn why(case: &Case) -> Option<Why> {
        match read_note(&case.layout).unwrap().looked(&now(case)) {
            Looked::Known(_) => None,
            Looked::NotKnown { why, .. } => Some(why),
        }
    }

    fn facts(all: &Facts) -> serde_json::Map<String, serde_json::Value> {
        serde_json::to_value(all)
            .unwrap()
            .as_object()
            .unwrap()
            .clone()
    }

    fn run(case: &Case, name: &str) {
        let (run, yard) = (RunId::new(name).unwrap(), &case.layout.yard_dir);
        yards::begin_run(yard, &case.lock, &run, &case.project).unwrap();
        yards::end_run(yard, &case.lock, &run).unwrap();
    }

    fn change_meta(case: &Case, change: impl FnOnce(&mut CopyMetadata)) {
        let file = &case.layout.copy_meta_file;
        let mut meta = yards::read_copy_metadata(file).unwrap();
        change(&mut meta);
        yards::write_copy_metadata(file, &meta).unwrap();
    }

    #[test]
    fn a_note_counts_only_while_nothing_has_changed() {
        type Step = fn(&Case);
        // Each step with everything in the note that it changes. Each fact stands alone somewhere, so that
        // none can go without a red test.
        let steps: [(&str, &[&str], Step); 10] = [
            ("a run", &["last_run"], |case| run(case, "run-2")),
            (
                "a record that was not written to its end",
                &["uncertain"],
                |case| fs::write(case.layout.yard_dir.join(yards::RECORD_NEW), "").unwrap(),
            ),
            (
                "a start without a record",
                &["lock_changed", "lock_text", "uncertain"],
                |case| fs::write(case.layout.yard_dir.join(".lock"), "run-2").unwrap(),
            ),
            // The run before was killed, so its end was in doubt already.
            (
                "a start without a record that has ended",
                &["lock_changed"],
                |case| {
                    let lock = case.layout.yard_dir.join(".lock");
                    fs::write(&lock, "run-2").unwrap();
                    fs::write(&lock, "").unwrap();
                },
            ),
            ("another folder", &["copy_birth", "copy_number"], |case| {
                let copy = &case.layout.copy_dir;
                fs::rename(copy, copy.with_extension("old")).unwrap();
                fs::create_dir(copy).unwrap();
            }),
            ("another base", &["base_commit"], |case| {
                change_meta(case, |meta| meta.base_commit = "1".repeat(40));
            }),
            ("a landing", &["landed"], |case| {
                change_meta(case, |meta| {
                    let (from, to) = (meta.base_commit.clone(), meta.base_commit.clone());
                    let (first, on_disk) = (true, true);
                    meta.landed = Some(Landed {
                        from,
                        to,
                        first,
                        on_disk,
                    });
                });
            }),
            ("a landing that has begun", &["is_landing_open"], |case| {
                change_meta(case, |meta| meta.landing_started = Some("1".repeat(40)));
            }),
            ("a landing that is not sure", &["is_landing_open"], |case| {
                change_meta(case, |meta| meta.landing_unsure = Some("1".repeat(40)));
            }),
            ("an admitted file", &["admitted"], |case| {
                let list = case.layout.copy_dir.with_extension("admitted");
                yards::tests::private_file(&list);
                fs::write(list, "{}").unwrap();
            }),
        ];
        for (what, changes, step) in steps {
            let case = Case::new();
            run(&case, "run-1");
            if what.ends_with("that has ended") {
                let killed = RunId::new("killed").unwrap();
                yards::begin_run(&case.layout.yard_dir, &case.lock, &killed, &case.project)
                    .unwrap();
            }
            assert_eq!(read_note(&case.layout), Err(Why::NeverLookedAt));
            let before = facts(&look(&case).facts);
            assert_eq!(why(&case), None, "before {what}");
            step(&case);
            let expected_why = if changes.contains(&"is_landing_open") {
                Why::LandingOpen
            } else if changes.contains(&"landed") {
                Why::LandedSince
            } else {
                Why::ChangedSince
            };
            assert_eq!(why(&case), Some(expected_why), "{what}");
            let after = facts(&now(&case));
            let changed = before
                .iter()
                .filter(|(name, fact)| after[name.as_str()] != **fact);
            let changed: BTreeSet<_> = changed.map(|(name, _)| &**name).collect();
            assert_eq!(changed, changes.iter().copied().collect(), "{what}");
        }

        // The owner admits the same file once more, because the agent has deleted it.
        let case = Case::new();
        let list = case.layout.copy_dir.with_extension("admitted");
        yards::tests::private_file(&list);
        fs::write(&list, "{}").unwrap();
        look(&case);
        assert_eq!(why(&case), None);
        let again = list.with_extension("again");
        yards::tests::private_file(&again);
        fs::write(&again, "{}").unwrap();
        fs::rename(again, list).unwrap();
        assert_eq!(why(&case), Some(Why::ChangedSince));

        // A landing that was open already at the look, and a disk without times of birth.
        let case = Case::new();
        change_meta(&case, |meta| meta.landing_started = Some("1".repeat(40)));
        look(&case);
        assert_eq!(why(&case), Some(Why::LandingOpen));
        let case = Case::new();
        let mut note = look(&case);
        note.facts.copy_birth = None;
        let facts = note.facts.clone();
        let Looked::NotKnown { why, .. } = note.looked(&facts) else {
            panic!("it counts");
        };
        assert_eq!(why, Why::CannotBeRead);
        // Without them nothing says that the copy is still the same folder.
        assert!(!facts.is_of_same_copy(&facts));
        assert!(now(&case).is_of_same_copy(&now(&case)), "the control");
    }

    #[test]
    fn a_long_list_is_never_a_shorter_one() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        for n in 0..MAX_NAMES / 2 {
            fs::write(copy.join(format!("committed-{n}")), "").unwrap();
        }
        case.git.commit(copy, "many");
        for n in 0..MAX_NAMES / 2 {
            fs::write(copy.join(format!("new-{n}")), "").unwrap();
        }
        let files = look(&case).files;
        let names = |files: &Files| (files.committed.len(), files.uncommitted.len());
        assert_eq!(names(&files), (1000, 1000));
        assert_eq!(why(&case), None);
        fs::write(copy.join("one more"), "").unwrap();
        // The state of the yard is the same. Only this look says that there is more.
        let files = look(&case).files;
        assert_eq!(names(&files), (1000, 1000));
        assert_eq!(why(&case), Some(Why::CutShort));

        // Fewer names that are very long.
        let mut found = Found::new();
        let name = |n: usize| format!("{n:04}{}", "x".repeat(MAX_BYTES / 1000 - 4)).into_bytes();
        (0..1000).for_each(|n| found.committed(&name(n)));
        assert_eq!(
            (found.extent, found.files.committed.len()),
            (Extent::Whole, 1000)
        );
        (0..1000).for_each(|n| found.committed(&name(n)));
        assert_eq!(found.extent, Extent::Whole, "the same names again");
        found.uncommitted(&name(1000));
        assert_eq!(
            (found.extent, found.files.uncommitted.len()),
            (Extent::CutShort, 0)
        );
        // Then a shorter list does not help. In either order, what nobody has seen is the reason.
        found.unclear();
        assert_eq!(found.extent, Extent::Unclear);
        found.uncommitted(&name(1000));
        assert_eq!(found.extent, Extent::Unclear);
    }

    /// Git was told not to show a change, or does not show it by itself. The control is the same copy before.
    #[test]
    fn what_git_does_not_show_is_not_known() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        fs::create_dir(copy.join("folder")).unwrap();
        fs::write(copy.join("folder/file"), "one\n").unwrap();
        case.git.commit(copy, "one");
        look(&case);
        assert_eq!(why(&case), None);
        let must = |folder: &Path, args: &[&str]| case.git.must(folder, args);
        must(copy, &["update-index", "--assume-unchanged", "folder/file"]);
        fs::write(copy.join("folder/file"), "two\n").unwrap();
        assert_eq!(must(copy, &["status", "--porcelain"]), "");
        look(&case);
        assert_eq!(why(&case), Some(Why::CannotBeRead));
        must(
            copy,
            &["update-index", "--no-assume-unchanged", "folder/file"],
        );
        fs::write(copy.join("folder/file"), "one\n").unwrap();
        look(&case);
        assert_eq!(why(&case), None);
        // Whether the agent has changed an admitted file says only the list of them.
        let list = case.layout.copy_dir.with_extension("admitted");
        yards::tests::private_file(&list);
        for (text, expected) in [("{}", None), ("{", Some(Why::CannotBeRead)), ("{}", None)] {
            fs::write(&list, text).unwrap();
            look(&case);
            assert_eq!(why(&case), expected, "{text}");
        }
        must(&copy.join("folder"), &["init", "-q"]);
        look(&case);
        assert_eq!(why(&case), Some(Why::CannotBeRead));
    }

    #[test]
    fn a_damaged_note_is_no_empty_one() {
        let case = Case::new();
        look(&case);
        let file = case.layout.copy_dir.with_extension(NOTE);
        let whole = fs::read_to_string(&file).unwrap();
        for text in [
            String::new(),
            whole[..whole.len() / 2].to_owned(),
            whole.replace("\"version\":3", "\"version\":4"),
            whole.replace("\"extent\":\"whole\",", ""),
            whole.replace("{\"version\"", "{\"more\":1,\"version\""),
            " ".repeat(MAX_NOTE as usize) + &whole,
        ] {
            assert_ne!(text, whole);
            fs::write(&file, &text).unwrap();
            assert_eq!(read_note(&case.layout), Err(Why::CannotBeRead));
        }
        fs::write(&file, whole).unwrap();
        assert_eq!(why(&case), None);
    }

    /// The first version did not look for work in other places, so its list of files can lack some. The second one
    /// does not say with which commits the work begins, so nobody can prove it after a step of the owner. But
    /// nobody else knows the earlier landings.
    #[test]
    fn a_note_of_an_earlier_version_counts_only_for_its_landings() {
        let case = Case::new();
        let owner = &case.git.owner;
        let base = case.git.head(owner);
        case.git.must(owner, &["checkout", "-q", "-b", "side"]);
        case.git.write("landed", "");
        case.git.commit(owner, "landed");
        let landings = vec![Commits {
            from: base,
            to: case.git.head(owner),
        }];
        case.git.must(owner, &["checkout", "-q", "main"]);
        let yard = add(&case, &case.project, "yard-2");
        works(&case, &yard, "file");
        let found = |expected| {
            let found = compared(&case, &["landed", "mine"]);
            is_no_other(&found, false, "it has landed elsewhere");
            let others = found.others.unwrap();
            assert_eq!(others.len(), 1);
            assert_eq!(others[0].is_known, expected);
            assert_eq!(others[0].shared.landed, paths(&["landed"]));
        };
        for version in [1, 2] {
            change_note(&yard, |note| {
                note.version = version;
                note.first_commits = None;
                note.landings = landings.clone();
            });
            // As it is on the disk of an owner: without a word of the new facts.
            let there = fs::read_to_string(yard.copy_dir.with_extension(NOTE)).unwrap();
            assert!(!there.contains("first_commits"), "{there}");
            assert_eq!(read_note(&yard), Err(Why::NeverLookedAt));
            found(Err(Why::NeverLookedAt));
            is_no_other(&compared(&case, &["mine"]), false, "an earlier version");
            look_into(&yard);
            let new = read_note(&yard).unwrap();
            assert_eq!((new.version, &new.landings), (VERSION, &landings));
            found(Ok(()));
            is_no_other(&compared(&case, &["mine"]), true, "after a new look");
        }
    }

    /// Whoever cannot read the last note must not put one in its place that knows less. And a look that finds
    /// nothing new leaves the file as it is.
    #[test]
    fn a_look_replaces_only_a_note_that_it_has_read() {
        let case = Case::new();
        let mut note = look(&case);
        let pair = |from: &str, to: &str| Commits {
            from: from.repeat(40),
            to: to.repeat(40),
        };
        note.landings = vec![pair("1", "2"), pair("3", "4")];
        write_note(&case.layout, &note).unwrap();
        let file = case.layout.copy_dir.with_extension(NOTE);
        let state = || {
            let there = fs::metadata(&file).unwrap();
            (there.ino(), fs::read(&file).unwrap())
        };
        let before = state();
        let mode = |mode| fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        fs::write(case.layout.copy_dir.join("new"), "").unwrap();
        mode(0);
        let limits = YardLimits::default();
        lend(&case.layout, &case.lock, &limits, &no_walls(), true, |_| {
            Ok(())
        })
        .unwrap();
        assert_eq!(read_note(&case.layout), Err(Why::CannotBeRead));
        mode(0o600);
        assert_eq!(state(), before);

        let new = look(&case);
        assert_eq!(new.landings, note.landings);
        assert_eq!(new.files.uncommitted, BTreeSet::from(["new".into()]));
        let written = state();
        assert_ne!(written.0, before.0);
        look(&case);
        assert_eq!(state(), written);
    }

    /// The note of the copy names only the last landing. A new look must not forget the ones before, and
    /// must not hide that there can be more.
    #[test]
    fn earlier_landings_stay_in_the_note() {
        let landed = |from: &str, to: &str, first| Landed {
            from: from.into(),
            to: to.into(),
            first,
            on_disk: true,
        };
        let commits = |from: &str, to: &str| Commits {
            from: from.into(),
            to: to.into(),
        };
        let case = Case::new();
        let blank = look(&case);
        // A look at a yard that has the base `base`, after which `land` would land `reviewed`.
        let note =
            |all: &[Commits], has_all, base: &str, last: Option<Landed>, reviewed: &str| Note {
                facts: Facts {
                    base_commit: base.into(),
                    landed: last,
                    ..blank.facts.clone()
                },
                reviewed: Some(reviewed.into()),
                landings: all.to_vec(),
                has_all_landings: has_all,
                ..blank.clone()
            };
        assert_eq!(landings(None, None), (vec![], true));
        assert_eq!((blank.landings.len(), blank.has_all_landings), (0, true));
        let one = [commits("a", "b")];
        for first in [true, false] {
            let alone = landings(None, Some(&landed("a", "b", first)));
            assert_eq!(alone, (one.to_vec(), first));
        }
        // The next one goes on directly. Another branch can have only the first one.
        let two = [commits("a", "b"), commits("a", "c")];
        let seen = note(&one, true, "b", Some(landed("a", "b", true)), "c");
        let longer = landings(Some(&seen), Some(&landed("a", "c", true)));
        assert_eq!(longer, (two.to_vec(), true));
        // The first one is on one branch, and the next one begins at the same commit on another branch.
        let seen = note(&one, true, "a", Some(landed("a", "b", true)), "c");
        let fork = landings(Some(&seen), Some(&landed("a", "c", false)));
        assert_eq!(fork, (two.to_vec(), true));
        // The owner has taken the second one away, and then everything.
        let seen = note(&two, true, "c", Some(landed("a", "c", true)), "c");
        for to in ["b", "a"] {
            let back = landings(Some(&seen), Some(&landed("a", to, true)));
            assert_eq!(back, (two.to_vec(), true), "{to}");
        }
        // The owner's own commits are in between. It is the last one of all only if the look before it has
        // shown exactly this work, and there the yard has not moved on.
        let both = [commits("a", "b"), commits("d", "e")];
        let second = landed("d", "e", false);
        let first = || Some(landed("a", "b", true));
        for (base, reviewed, has_all) in [("d", "e", true), ("d", "x", false), ("b", "e", false)] {
            let seen = note(&one, true, base, first(), reviewed);
            let known = landings(Some(&seen), Some(&second));
            assert_eq!(known, (both.to_vec(), has_all), "{base} {reviewed}");
        }
        // One more goes on after that.
        let seen = note(&both, true, "e", Some(second.clone()), "f");
        let more = landings(Some(&seen), Some(&landed("d", "f", false)));
        assert_eq!(more, ([&both[..], &[commits("d", "f")]].concat(), true));
        // The same state again, and what was not known once is never known later.
        for has_all in [false, true] {
            let seen = note(&both, has_all, "e", Some(second.clone()), "e");
            let same = landings(Some(&seen), Some(&second));
            assert_eq!(same, (both.to_vec(), has_all));
            let seen = note(&one, has_all, "d", first(), "e");
            assert_eq!(landings(Some(&seen), Some(&second)).1, has_all);
        }

        change_meta(&case, |meta| {
            let base = meta.base_commit.clone();
            meta.landed = Some(landed(&base, &base, false));
        });
        look(&case);
        assert_eq!(why(&case), Some(Why::EarlierLanding));
        // Another look does not help, and the owner is not told so.
        look(&case);
        assert_eq!(why(&case), Some(Why::EarlierLanding));
    }

    /// What `diff` leaves behind is in no list of names. The control is the same copy without it.
    #[test]
    fn work_in_another_place_of_the_copy_is_not_known() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        let git = |args: &[&str]| case.git.must(copy, args);
        let elsewhere = |what: &str, is_there: bool| {
            let files = look(&case).files;
            assert_eq!(files, Files::none(), "{what}");
            let expected = is_there.then_some(Why::WorkElsewhere);
            assert_eq!(why(&case), expected, "{what}");
        };
        elsewhere("nothing", false);
        git(&["branch", "same"]);
        elsewhere("a branch without commits of its own", false);
        git(&["checkout", "-q", "same"]);
        git(&["commit", "-q", "--allow-empty", "-m", "aside"]);
        git(&["checkout", "-q", "main"]);
        elsewhere("a branch", true);
        git(&["tag", "aside", "same"]);
        git(&["branch", "-q", "-D", "same"]);
        elsewhere("a tag", true);
        git(&["tag", "-d", "aside"]);
        elsewhere("no tag", false);
        fs::write(copy.join("kept.txt"), "aside\n").unwrap();
        git(&["stash", "-q"]);
        elsewhere("a stash", true);
        git(&["stash", "drop", "-q"]);
        let extra = case.git.root.join("extra");
        let extra = extra.to_str().unwrap();
        git(&["worktree", "add", "-q", "--detach", extra]);
        elsewhere("a worktree", true);
        git(&["worktree", "remove", "--force", extra]);
        elsewhere("nothing again", false);
        // Work on no branch is the work, as long as the branch has none.
        git(&["checkout", "-q", "--detach"]);
        fs::write(copy.join("detached"), "").unwrap();
        case.git.commit(copy, "on no branch");
        assert_eq!(look(&case).files.committed, paths(&["detached"]));
        assert_eq!(why(&case), None);
        git(&["checkout", "-q", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "on the branch"]);
        git(&["checkout", "-q", "--detach", "HEAD~1"]);
        git(&["commit", "-q", "--allow-empty", "-m", "on no branch"]);
        elsewhere("a commit on no branch beside the branch", true);

        // Also where the look ends in a refusal, because the owner's branch has gone on. The control is the
        // same refusal without a branch beside.
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        fs::write(copy.join("work"), "").unwrap();
        case.git.commit(copy, "work");
        case.git.write("more", "");
        case.git.commit(&case.git.owner, "more");
        let refused = || {
            let limits = YardLimits::default();
            let look = lend(
                &case.layout,
                &case.lock,
                &limits,
                &no_walls(),
                false,
                |_| Ok(()),
            );
            assert_eq!(look.unwrap_err().kind, RefusalKind::BranchMoved);
            let seen = read_note(&case.layout).unwrap().files.committed;
            assert_eq!(seen, paths(&["work"]));
            why(&case)
        };
        assert_eq!(refused(), None);
        case.git.must(copy, &["checkout", "-q", "-b", "aside"]);
        case.git
            .must(copy, &["commit", "-q", "--allow-empty", "-m", "aside"]);
        case.git.must(copy, &["checkout", "-q", "main"]);
        assert_eq!(refused(), Some(Why::WorkElsewhere));
    }

    /// Git can keep changes where neither its status nor a branch names them.
    #[test]
    fn what_git_has_put_aside_is_not_known() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        let git = |args: &[&str]| case.git.must(copy, args);
        let looked = |names: &[&str], expected, what: &str| {
            let files = look(&case).files;
            assert_eq!(
                &files.committed | &files.uncommitted,
                paths(names),
                "{what}"
            );
            assert_eq!(why(&case), expected, "{what}");
        };
        // A merge that stops, with a change of the agent put aside for it.
        git(&["checkout", "-q", "-b", "theirs"]);
        fs::write(copy.join("shared.txt"), "theirs\n").unwrap();
        case.git.commit(copy, "theirs");
        let theirs = case.git.head(copy);
        git(&["checkout", "-q", "main"]);
        git(&["branch", "-q", "-D", "theirs"]);
        fs::write(copy.join("shared.txt"), "ours\n").unwrap();
        case.git.commit(copy, "ours");
        fs::write(copy.join("kept.txt"), "aside\n").unwrap();
        let both = ["kept.txt", "shared.txt"];
        let merge = |words: &[&str]| {
            let mut merge = case.git.plain(copy);
            let merge = merge.args(["merge", "-q"]).args(words).arg(&theirs);
            assert_eq!(merge.output().unwrap().status.code(), Some(1));
        };
        let put_aside = copy.join(".git/MERGE_AUTOSTASH");
        merge(&["--autostash"]);
        assert!(put_aside.exists());
        looked(&["shared.txt"], Some(Why::Unfinished), "a merge");
        git(&["merge", "--abort"]);
        looked(&both, None, "the merge has gone");
        merge(&[]);
        assert!(!put_aside.exists());
        looked(
            &both,
            Some(Why::Unfinished),
            "a merge that puts nothing aside",
        );
        git(&["merge", "--abort"]);
        looked(&both, None, "that one has gone too");
        // What Git leaves there without a merge that goes on.
        for name in ["MERGE_AUTOSTASH", "sequencer"] {
            let place = copy.join(".git").join(name);
            fs::write(&place, "").unwrap();
            looked(&both, Some(Why::Unfinished), name);
            fs::remove_file(place).unwrap();
        }
        looked(&both, None, "nothing");

        // The last stash is on the branch, so no name leads to the one before it.
        git(&["stash", "-q"]);
        fs::write(copy.join("data.plain"), "last\n").unwrap();
        git(&["stash", "-q"]);
        git(&["merge", "-q", "refs/stash"]);
        assert_eq!(git(&["stash", "list"]).lines().count(), 2);
        assert_eq!(git(&["for-each-ref", "--no-merged=HEAD", "refs/stash"]), "");
        looked(
            &["data.plain", "shared.txt"],
            Some(Why::WorkElsewhere),
            "two stashes",
        );
        git(&["stash", "drop", "-q"]);
        git(&["stash", "pop", "-q"]);
        looked(&["data.plain", "kept.txt", "shared.txt"], None, "no stash");
    }

    /// Git leaves such a branch out of its list, says so and ends well. The control is that the owner sees
    /// the same as without it.
    #[test]
    fn a_branch_that_git_cannot_read_is_not_known() {
        let case = Case::new();
        let copy = &case.layout.copy_dir;
        fs::write(copy.join("work"), "").unwrap();
        case.git.commit(copy, "work");
        let shown = || {
            let limits = YardLimits::default();
            lend(
                &case.layout,
                &case.lock,
                &limits,
                &no_walls(),
                true,
                |seen| Ok(format!("{:?}", seen.handover)),
            )
            .unwrap()
        };
        let before = shown();
        assert_eq!(why(&case), None);
        let broken = copy.join(".git/refs/heads/topic");
        fs::write(&broken, "broken\n").unwrap();
        assert_eq!(shown(), before);
        assert_eq!(why(&case), Some(Why::CannotBeRead));
        assert_eq!(
            read_note(&case.layout).unwrap().files.committed,
            paths(&["work"])
        );
        fs::remove_file(broken).unwrap();
        assert_eq!(shown(), before);
        assert_eq!(why(&case), None);
    }

    /// The same copy as [`Case`] has, in one more yard that nobody uses.
    fn add(case: &Case, project: &ProjectIdentity, name: &str) -> YardLayout {
        let id = YardId::new(name).unwrap();
        let (stage, lock) = yards::acquire_yard(&case.paths, project, None, Some(&id)).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        yards::tests::release(lock);
        layout
    }

    fn hold(layout: &YardLayout) -> YardLock {
        let begin = std::time::Instant::now();
        loop {
            match yards::try_lock_yard(&layout.yard_dir) {
                Ok(lock) => return lock,
                // A program that another test starts at this moment can have the lock of the last question.
                Err(e) if begin.elapsed().as_secs() > 5 => panic!("{e:?}"),
                Err(_) => std::thread::yield_now(),
            }
        }
    }

    fn look_into(layout: &YardLayout) {
        let lock = hold(layout);
        let limits = YardLimits::default();
        lend(layout, &lock, &limits, &no_walls(), true, |_| Ok(())).unwrap();
        yards::tests::release(lock);
    }

    /// A commit with one new file in it, and the look after it.
    fn works(case: &Case, layout: &YardLayout, name: &str) {
        fs::write(layout.copy_dir.join(name), "work\n").unwrap();
        case.git.commit(&layout.copy_dir, name);
        look_into(layout);
    }

    fn paths(names: &[&str]) -> BTreeSet<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    fn files(names: &[&str]) -> Looked {
        Looked::Known(Files {
            committed: paths(names),
            uncommitted: BTreeSet::new(),
        })
    }

    fn compare_on(case: &Case, branch: &str, files: &Looked) -> Comparison {
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        compare_from(case, &meta, branch, files)
    }

    fn compare_from(case: &Case, meta: &CopyMetadata, branch: &str, files: &Looked) -> Comparison {
        compare(
            &case.paths,
            &Mine {
                layout: &case.layout,
                lock: Some(&case.lock),
                place: &meta.place,
                branch,
                from: &meta.base_commit,
                files,
            },
        )
    }

    fn compared(case: &Case, names: &[&str]) -> Comparison {
        compare_on(case, "main", &files(names))
    }

    #[track_caller]
    fn is_no_other(found: &Comparison, expected: bool, what: &str) {
        assert_eq!(found.no_other().is_some(), expected, "{what}: {found:?}");
    }

    fn numbers(yards: usize, files: usize, not_known: usize) -> Result<Numbers, Why> {
        Ok(Numbers {
            yards,
            files,
            not_known,
        })
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn change_note(layout: &YardLayout, change: impl FnOnce(&mut Note)) {
        let mut note = read_note(layout).unwrap();
        change(&mut note);
        write_note(layout, &note).unwrap();
    }

    fn land(layout: &YardLayout, from: &str, to: &str, first: bool) {
        let mut meta = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        meta.landed = Some(Landed {
            from: from.into(),
            to: to.into(),
            first,
            on_disk: true,
        });
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
        look_into(layout);
    }

    #[test]
    fn a_missing_landing_offers_only_a_preview_of_the_yard_seen() {
        let case = Case::new();
        let place = yards::read_copy_metadata(&case.layout.copy_meta_file)
            .unwrap()
            .place;
        let base = case.git.head(&case.git.owner);
        let gone = |name| {
            let yard = add(&case, &case.project, name);
            land(&yard, &base, &"1".repeat(40), true);
            let instance = yards::recorded_instance(&anchor(&yard.yard_dir).unwrap()).unwrap();
            let preview = crate::printed::deletion(
                "sandyard delete --dry-run",
                &place.worktree,
                &yard.yard_id,
                &instance,
            );
            (yard, preview)
        };
        let show = |found: &Comparison| crate::report::format_comparison(found, &place, None, true);
        let (first, preview) = gone("-gone");
        let mut just_one = compared(&case, &["mine"]);
        let single = show(&just_one);
        assert!(
            single.contains("has landed commits that your project does not have any more"),
            "{single}"
        );
        assert!(single.contains(&preview), "{single}");
        assert!(single.contains("no branch or tag"), "{single}");

        let other = &mut just_one.others.as_mut().unwrap()[0];
        other.instance = None;
        other.is_known = Err(Why::EarlierLanding);
        other.worktree = case.git.root.join("side project");
        fs::create_dir(&other.worktree).unwrap();
        let unbound = show(&just_one);
        assert!(
            unbound.contains("sandyard delete --dry-run --project '"),
            "{unbound}"
        );
        assert!(unbound.contains("side project' --yard=-gone`"), "{unbound}");
        assert!(!unbound.contains("--instance"), "{unbound}");
        assert!(unbound.contains("earlier copies"), "{unbound}");

        let (_, second) = gone("another");
        let mut both = compared(&case, &["mine"]);
        fs::rename(&first.yard_dir, case.git.root.join("retired")).unwrap();
        let (_, replacement) = gone("-gone");
        let grouped = show(&both);
        assert!(grouped.contains("-gone, another:"), "{grouped}");
        assert!(
            grouped.contains(&preview) && grouped.contains(&second),
            "{grouped}"
        );
        assert!(!grouped.contains(&replacement), "{grouped}");

        for copy in both.others.as_mut().unwrap() {
            copy.worktree.clear();
        }
        let unknown = show(&both);
        assert!(
            unknown.contains("sandyard delete --dry-run --yard=-gone --instance "),
            "{unknown}"
        );
        assert!(
            unknown.contains("sandyard delete --dry-run --yard another --instance "),
            "{unknown}"
        );
        assert!(
            !unknown.contains(&place.worktree.display().to_string()),
            "{unknown}"
        );
        for text in [single, grouped, unknown, unbound] {
            assert!(
                !text
                    .replace("sandyard delete --dry-run", "")
                    .contains("sandyard delete"),
                "{text}"
            );
        }
    }

    #[test]
    fn an_earlier_copy_in_the_comparison_cannot_promise_the_yard_will_stay() {
        let case = Case::new();
        let yard = add(&case, &case.project, "another");
        land(
            &yard,
            &case.git.head(&case.git.owner),
            &"1".repeat(40),
            true,
        );
        // A clean replacement has no landing. The comparison still remembers it.
        let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
        meta.landed = None;
        yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
        look_into(&yard);
        assert!(crate::land::landed_gone(&meta).is_none());
        let found = compared(&case, &["mine"]);
        assert_eq!(
            found.others.as_ref().unwrap()[0].is_known,
            Err(Why::LandingGone)
        );
        let text = crate::report::format_comparison(&found, &meta.place, None, true);
        assert!(text.contains("earlier copies"), "{text}");
        assert!(text.contains("whether Sandyard would refuse"), "{text}");
        assert!(!text.contains("Sandyard keeps a yard"), "{text}");
    }

    #[test]
    fn a_missing_landing_can_be_previewed_after_the_worktree_goes() {
        let case = Case::new();
        let place = yards::read_copy_metadata(&case.layout.copy_meta_file)
            .unwrap()
            .place;
        let side = case.git.root.join("side tree");
        let path = side.to_str().unwrap();
        let git = |args: &[&str]| case.git.must(&case.git.owner, args);
        git(&["worktree", "add", "-q", "-b", "side", path]);
        let project = yards::identify_project(&side).unwrap();
        let yard = add(&case, &project, "another");
        land(
            &yard,
            &case.git.head(&case.git.owner),
            &"1".repeat(40),
            true,
        );
        let instance = yards::recorded_instance(&anchor(&yard.yard_dir).unwrap()).unwrap();
        let preview = |folder: &Path| {
            let found = compared(&case, &["mine"]);
            let text = crate::report::format_comparison(&found, &place, None, true);
            let command = crate::printed::deletion(
                "sandyard delete --dry-run",
                folder,
                &yard.yard_id,
                &instance,
            );
            assert!(text.contains(&command), "{text}");
        };
        preview(&side);
        git(&["worktree", "remove", path]);
        git(&["branch", "-D", "side"]);
        preview(&place.worktree);

        // The preview from the main worktree reaches the missing landing.
        let main = yards::identify_project(&place.worktree).unwrap();
        let layout =
            yards::find_existing_yard(&case.paths, &main, None, Some(&yard.yard_id)).unwrap();
        let copies = yards::copies(&layout).unwrap();
        assert_eq!(copies.len(), 1);
        let note = yards::read_copy_metadata(&copies[0].copy_meta_file).unwrap();
        assert_eq!(
            crate::land::landed_gone(&note).unwrap().last,
            "1".repeat(40)
        );
    }

    /// Nine good yards and one with each cause. The control before each: all ten are good.
    #[test]
    fn each_yard_that_nobody_knows_takes_the_all_clear_away() {
        type Plant = fn(&Case, &YardLayout) -> Option<YardLock>;
        let causes: [(&str, Why, Plant); 24] = [
            ("it runs", Why::RunsNow, |_, yard| Some(hold(yard))),
            ("no look", Why::NeverLookedAt, |_, yard| {
                fs::remove_file(yard.copy_dir.with_extension(NOTE)).unwrap();
                None
            }),
            ("a run", Why::ChangedSince, |case, yard| {
                let (lock, run) = (hold(yard), RunId::new("later").unwrap());
                yards::begin_run(&yard.yard_dir, &lock, &run, &case.project).unwrap();
                yards::end_run(&yard.yard_dir, &lock, &run).unwrap();
                yards::tests::release(lock);
                None
            }),
            ("a start without a record", Why::ChangedSince, |_, yard| {
                fs::write(yard.yard_dir.join(".lock"), "later").unwrap();
                None
            }),
            // `undo`, and an update at a start.
            (
                "another folder in its place",
                Why::ChangedSince,
                |_, yard| {
                    let old = yard.yard_dir.join("old");
                    fs::rename(&yard.copy_dir, &old).unwrap();
                    let copy = Command::new("cp")
                        .arg("-a")
                        .args([&old, &yard.copy_dir])
                        .status();
                    assert!(copy.unwrap().success());
                    None
                },
            ),
            ("another base", Why::ChangedSince, |_, yard| {
                let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
                meta.base_commit = "1".repeat(40);
                yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
                None
            }),
            ("a landing", Why::LandedSince, |_, yard| {
                let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
                let from = meta.base_commit.clone();
                meta.landed = Some(Landed {
                    from,
                    to: "1".repeat(40),
                    first: true,
                    on_disk: true,
                });
                yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
                None
            }),
            ("a landing that has begun", Why::LandingOpen, |_, yard| {
                let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
                meta.landing_started = Some("1".repeat(40));
                yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
                None
            }),
            ("an admitted file", Why::ChangedSince, |_, yard| {
                yards::tests::private_file(&yard.copy_dir.with_extension("admitted"));
                None
            }),
            ("too many names", Why::CutShort, |_, yard| {
                change_note(yard, |note| note.extent = Extent::CutShort);
                None
            }),
            ("a branch beside", Why::WorkElsewhere, |case, yard| {
                let git = |args: &[&str]| case.git.must(&yard.copy_dir, args);
                git(&["checkout", "-q", "-b", "aside"]);
                git(&["commit", "-q", "--allow-empty", "-m", "aside"]);
                git(&["checkout", "-q", "main"]);
                look_into(yard);
                None
            }),
            ("an unclear look", Why::CannotBeRead, |_, yard| {
                change_note(yard, |note| note.extent = Extent::Unclear);
                None
            }),
            ("a damaged note", Why::CannotBeRead, |_, yard| {
                fs::write(yard.copy_dir.with_extension(NOTE), "{").unwrap();
                None
            }),
            (
                "a damaged note of the copy",
                Why::CannotBeRead,
                |_, yard| {
                    fs::write(&yard.copy_meta_file, "{").unwrap();
                    None
                },
            ),
            ("no copy", Why::CannotBeRead, |_, yard| {
                fs::remove_dir_all(&yard.copy_dir).unwrap();
                None
            }),
            ("nothing of its copy", Why::CannotBeRead, |_, yard| {
                fs::remove_dir_all(&yard.copy_dir).unwrap();
                fs::remove_file(&yard.copy_meta_file).unwrap();
                fs::remove_file(yard.copy_dir.with_extension(NOTE)).unwrap();
                None
            }),
            // Beside one that is known.
            (
                "a copy that only the record names",
                Why::CannotBeRead,
                |case, yard| {
                    let (lock, run) = (hold(yard), RunId::new("later").unwrap());
                    yards::begin_run(&yard.yard_dir, &lock, &run, &case.project).unwrap();
                    yards::note_copy(&yard.yard_dir, &lock, "copy-gone").unwrap();
                    yards::end_run(&yard.yard_dir, &lock, &run).unwrap();
                    yards::tests::release(lock);
                    look_into(yard);
                    None
                },
            ),
            ("a merge in the middle", Why::Unfinished, |_, yard| {
                change_note(yard, |note| note.extent = Extent::Unfinished);
                None
            }),
            ("a closed folder", Why::CannotBeRead, |_, yard| {
                mode(&yard.yard_dir, 0);
                None
            }),
            ("a damaged identity", Why::CannotBeRead, |_, yard| {
                fs::write(yard.yard_dir.join("identity"), "{").unwrap();
                None
            }),
            ("a later version", Why::CannotBeRead, |_, yard| {
                let file = yard.yard_dir.join("identity");
                let text = fs::read_to_string(&file).unwrap();
                fs::write(file, text.replacen('{', "{\"needs\":999999,", 1)).unwrap();
                None
            }),
            ("a landed commit is gone", Why::LandingGone, |case, yard| {
                let base = case.git.head(&case.git.owner);
                land(yard, &base, &"1".repeat(40), true);
                None
            }),
            ("an earlier landing", Why::EarlierLanding, |case, yard| {
                let base = case.git.head(&case.git.owner);
                change_note(yard, |note| note.has_all_landings = false);
                land(yard, &format!("{base}~1"), &base, false);
                None
            }),
            ("landings without commits", Why::CannotBeRead, |_, yard| {
                land(yard, "HEAD~1", "HEAD", true);
                None
            }),
        ];

        let case = Case::new();
        for n in 2..=10 {
            let yard = add(&case, &case.project, &format!("yard-{n}"));
            works(&case, &yard, &format!("file-{n}"));
        }
        let nobody = compared(&case, &["mine"]);
        assert_eq!(
            nobody.no_other().unwrap().to_string(),
            "No other yard changed these files"
        );
        assert_eq!(nobody.numbers(), numbers(0, 0, 0));
        // One overlap takes it away.
        let one = compared(&case, &["mine", "file-3"]);
        is_no_other(&one, false, "one overlap");
        assert_eq!(one.numbers(), numbers(1, 1, 0));
        let others = one.others.unwrap();
        assert_eq!((others.len(), others[0].yard.as_str()), (1, "yard-3"));
        assert_eq!(others[0].shared.committed, paths(&["file-3"]));
        assert_eq!(others[0].worktree, case.git.owner);

        for (what, why, plant) in causes {
            let yard = add(&case, &case.project, "yard-x");
            works(&case, &yard, "file-x");
            is_no_other(&compared(&case, &["mine"]), true, what);
            let lock = plant(&case, &yard);
            let alone = compared(&case, &["mine"]);
            is_no_other(&alone, false, what);
            assert_eq!(alone.numbers(), numbers(0, 0, 1), "{what}");
            let others = alone.others.unwrap();
            let [other] = &others[..] else {
                panic!("{what}: {others:?}")
            };
            assert_eq!(
                (other.yard.as_str(), other.is_known),
                ("yard-x", Err(why)),
                "{what}"
            );
            // Beside an overlap that is known.
            let beside = compared(&case, &["mine", "file-3"]);
            assert_eq!(beside.numbers(), numbers(1, 1, 1), "{what}");
            assert_eq!(beside.others.unwrap().len(), 2, "{what}");
            if let Some(lock) = lock {
                // What was seen is said all the same.
                let seen = compared(&case, &["file-x"]);
                assert_eq!(seen.numbers(), numbers(1, 1, 1), "{what}");
                yards::tests::release(lock);
            }
            mode(&yard.yard_dir, 0o700);
            fs::remove_dir_all(&yard.yard_dir).unwrap();
        }
        is_no_other(&compared(&case, &["mine"]), true, "all ten again");

        // A first start at this moment has no yard yet, and what it left behind without a run has no work.
        let id = YardId::new("yard-y").unwrap();
        let (stage, lock) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&id)).unwrap();
        let starting = compared(&case, &["mine"]);
        is_no_other(&starting, false, "a first start");
        let others = starting.others.unwrap();
        assert_eq!(others.len(), 1);
        assert_eq!(
            (&others[0].yard, others[0].is_known),
            (&id, Err(Why::RunsNow))
        );
        yards::tests::release(lock);
        is_no_other(
            &compared(&case, &["mine"]),
            true,
            "the rest of a first start",
        );
        let stage = stage.staging_dir.unwrap();
        yards::tests::private_file(&stage.join(yards::ENTERED));
        is_no_other(
            &compared(&case, &["mine"]),
            false,
            "a first start that was killed",
        );
        fs::remove_dir_all(stage).unwrap();

        // Nobody knows which yards there are, or what this one has changed.
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        mode(&case.paths.yards_dir, 0);
        let closed = compare_from(&case, &meta, "main", &files(&["mine"]));
        mode(&case.paths.yards_dir, 0o700);
        is_no_other(&closed, false, "a closed list");
        assert_eq!(closed.numbers(), Err(Why::CannotBeRead));
        let mine = files(&["mine"]).because(Why::CutShort);
        is_no_other(
            &compare_on(&case, "main", &mine),
            false,
            "mine is cut short",
        );
        is_no_other(&compared(&case, &["mine"]), true, "at the end");
    }

    #[test]
    fn a_new_clone_at_the_same_path_has_its_own_yards() {
        let mut case = Case::new();
        let old = add(&case, &case.project, "old");
        works(&case, &old, "file");
        assert_eq!(compared(&case, &["file"]).numbers(), numbers(1, 1, 0));

        fs::rename(&case.git.owner, case.git.root.join("aside")).unwrap();
        case.git.must(
            &case.git.root,
            &["clone", "-q", "--no-local", "aside", "owner"],
        );
        let new = yards::identify_project(&case.git.owner).unwrap();
        assert_eq!(new.git_common_dir, case.project.git_common_dir);
        assert_ne!(new.project_id, case.project.project_id);
        case.project = new;
        case.layout = add(&case, &case.project, "new");
        yards::tests::release(case.lock);
        case.lock = hold(&case.layout);
        let alone = compared(&case, &["file"]);
        assert_eq!(alone.numbers(), numbers(0, 0, 0));
        is_no_other(&alone, true, "the old clone has moved away");
        works(&case, &add(&case, &case.project, "peer"), "file");
        assert_eq!(compared(&case, &["file"]).numbers(), numbers(1, 1, 0));
        let identity = old.yard_dir.join("identity");
        let mut damaged: serde_json::Value =
            serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
        damaged["project_id"] = "incomplete".into();
        fs::write(identity, damaged.to_string()).unwrap();
        assert_eq!(compared(&case, &["file"]).numbers(), numbers(1, 1, 1));
    }

    /// Yards of linked worktrees belong to the project, also as a second copy in one yard. Another project
    /// does not.
    #[test]
    fn every_copy_of_the_project_counts_and_no_other() {
        let case = Case::new();
        let git = |folder: &Path, args: &[&str]| case.git.must(folder, args);
        let foreign = case.git.root.join("foreign");
        git(&case.git.root, &["clone", "-q", "owner", "foreign"]);
        let foreign = yards::identify_project(&foreign).unwrap();
        let yard = add(&case, &foreign, "yard-foreign");
        works(&case, &yard, "file");
        is_no_other(&compared(&case, &["file"]), true, "another project");

        let linked = case.git.root.join("linked");
        git(
            &case.git.owner,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "linked",
                linked.to_str().unwrap(),
            ],
        );
        let project = yards::identify_project(&linked).unwrap();
        let yard = add(&case, &project, "yard-linked");
        works(&case, &yard, "file");
        let found = compared(&case, &["file"]).others.unwrap();
        assert_eq!((found.len(), &found[0].worktree), (1, &linked));
        assert_eq!(found[0].yard, yard.yard_id);

        // A second copy in that yard, and one in the yard that asks.
        for (id, project, name) in [
            (&yard.yard_id, &case.project, "second"),
            (&case.layout.yard_id, &project, "own"),
        ] {
            let layout = yards::find_existing_yard(&case.paths, project, None, Some(id)).unwrap();
            create_initial_copy(project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            let before = compared(&case, &[name]);
            is_no_other(&before, false, "a copy without a look");
            fs::write(layout.copy_dir.join(name), "").unwrap();
            let limits = YardLimits::default();
            let own = *id == case.layout.yard_id;
            let lock = (!own).then(|| hold(&layout));
            let lock = lock.as_ref().unwrap_or(&case.lock);
            lend(&layout, lock, &limits, &no_walls(), true, |_| Ok(())).unwrap();
            if !own {
                File::from(lock.as_fd().try_clone_to_owned().unwrap())
                    .unlock()
                    .unwrap();
            }
            let found = compared(&case, &[name]);
            assert_eq!(found.numbers(), numbers(1, 1, 0), "{name}");
            let others = found.others.unwrap();
            assert_eq!(
                (&others[0].yard, &others[0].worktree),
                (id, &project.worktree_root)
            );
            assert_eq!(others[0].shared.uncommitted, paths(&[name]));
        }
        is_no_other(&compared(&case, &["mine"]), true, "every copy is known");
    }

    /// A first start can give its yard the name at which nobody looks any more.
    #[test]
    fn a_yard_that_comes_while_the_others_are_read_counts() {
        let case = Case::new();
        works(&case, &add(&case, &case.project, "yard-2"), "file");
        let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        let files = files(&["file"]);
        let mine = Mine {
            layout: &case.layout,
            lock: Some(&case.lock),
            place: &meta.place,
            branch: "main",
            from: &meta.base_commit,
            files: &files,
        };
        // How many copies are found when the list has the second yard only at some of the questions.
        let found = |is_there: fn(usize) -> bool| {
            let mut asked = 0;
            let list = || {
                asked += 1;
                let mut all = yards::yards_beside(&case.paths, &case.project).unwrap();
                all.retain(|(yard, _)| yard.as_str() != "yard-2" || is_there(asked));
                Ok(all)
            };
            let found = everyone(list, || (), &mine, Budget(None)).unwrap().unwrap();
            assert!(found.is_mine_still && found.starting.is_empty());
            let known = found.copies.iter().map(|copy| match copy.looked {
                Looked::Known(_) => Ok(()),
                Looked::NotKnown { why, .. } => Err(why),
            });
            (known.collect::<Vec<_>>(), asked)
        };
        assert_eq!(found(|_| false), (vec![], 2));
        assert_eq!(found(|_| true), (vec![Ok(())], 2));
        assert_eq!(found(|asked| asked > 1), (vec![Ok(())], 3));
        assert_eq!(found(|asked| asked == 1), (vec![], 3));
        // It comes and goes. Nobody tries for ever.
        let changed = vec![Err(Why::ChangedDuring)];
        assert_eq!(found(|asked| asked % 2 == 0), (changed.clone(), 3));
        assert_eq!(found(|asked| asked % 2 == 1), (changed, 3));
    }

    /// Compares while `step` is done at each place of [`meanwhile`].
    fn compared_while(case: &Case, names: &[&str], step: impl FnMut(&str) + 'static) -> Comparison {
        while_it(step, || compared(case, names))
    }

    /// Work can land on the owner's branch between two questions about it. Before that the yard has to be
    /// named, and afterwards the branch. What counts is the branch at the moment of all the yards, between the
    /// two readings of `yard-2`.
    #[test]
    fn a_branch_that_moves_during_the_comparison_hides_no_file() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let base = case.git.head(owner);
        git(&["checkout", "-q", "-b", "side"]);
        case.git.write("file", "");
        case.git.commit(owner, "landed");
        let landed = case.git.head(owner);
        git(&["checkout", "-q", "-B", "later", &base]);
        case.git.write("own", "");
        case.git.commit(owner, "the owner's own");
        let own = case.git.head(owner);
        let main = owner.join(".git/refs/heads/main");
        let yard = add(&case, &case.project, "yard-2");
        look_into(&yard);
        change_note(&yard, |note| {
            note.landings = vec![Commits {
                from: base.clone(),
                to: landed.clone(),
            }]
        });
        let found = |names: &[&str], (place, time): (&'static str, usize), commit: &str| {
            fs::write(&main, format!("{base}\n")).unwrap();
            let (main, commit) = (main.clone(), format!("{commit}\n"));
            let mut times = 0;
            let found = compared_while(&case, names, move |at| {
                times += usize::from(at == place);
                if at == place && times == time {
                    fs::write(&main, &commit).unwrap();
                }
            });
            is_no_other(&found, false, place);
            found
        };
        for place in [("the beginning", 1), ("yard-2", 1)] {
            for (names, commit) in [(["file"], &landed), (["own"], &own)] {
                let found = found(&names, place, commit);
                assert_eq!(found.on_branch, Ok(paths(&names)), "{place:?}");
                assert_eq!(found.numbers(), numbers(0, 0, 0), "{place:?}");
            }
        }
        for place in [("yard-2", 2), ("the end", 1)] {
            let others = found(&["file"], place, &landed).others.unwrap();
            assert_eq!(others.len(), 1, "{place:?}");
            assert_eq!(others[0].shared.landed, paths(&["file"]), "{place:?}");
            // Nobody but the owner has changed this one, and only the last question can see it.
            let found = found(&["own"], place, &own);
            assert_eq!(found.on_branch, Err(Why::ChangedDuring), "{place:?}");
            assert_eq!(found.numbers(), numbers(0, 0, 0), "{place:?}");
        }
        // The control: both are said when the branch has moved before, and nothing when it stays.
        assert_eq!(compared(&case, &["own"]).on_branch, Ok(paths(&["own"])));
        fs::write(&main, format!("{landed}\n")).unwrap();
        assert_eq!(compared(&case, &["file"]).on_branch, Ok(paths(&["file"])));
        fs::write(&main, format!("{base}\n")).unwrap();
        is_no_other(&compared(&case, &["own"]), true, "it stays");
    }

    /// The branch gets a part of the work at the last moment. The counts are about the branch before, so nobody
    /// hears them, also when it is the branch of the other yard.
    #[test]
    fn a_branch_that_moves_at_the_last_moment_gives_no_counts() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let base = case.git.head(owner);
        look(&case);
        for branch in ["main", "side"] {
            git(&["checkout", "-q", "-B", branch, &base]);
            let yard = add(&case, &case.project, branch);
            git(&["checkout", "-q", "main"]);
            works(&case, &yard, "first");
            let part = case.git.head(&yard.copy_dir);
            fs::remove_file(yard.copy_dir.join("first")).unwrap();
            works(&case, &yard, "second");
            git(&["fetch", "-q", yard.copy_dir.to_str().unwrap(), "HEAD"]);
            let file = owner.join(".git/refs/heads").join(branch);
            let counts = |commit: &str| {
                let (file, commit) = (file.clone(), format!("{commit}\n"));
                let step = move |at: &str| {
                    if at == "the end" {
                        fs::write(&file, &commit).unwrap();
                    }
                };
                let found = compared_while(&case, &["first"], step);
                let counts = crate::result::other_yard_numbers(&found);
                counts.map(|counts| (counts.yards, counts.files, counts.not_known))
            };
            assert_eq!(counts(&base), Ok((0, 0, 0)), "{branch}: it stays");
            assert_eq!(counts(&part), Err(Why::ChangedDuring), "{branch}");
            assert_eq!(counts(&part), Ok((0, 0, 1)), "{branch}: the next question");
            fs::write(&file, format!("{base}\n")).unwrap();
        }
    }

    /// The branch loses a landing and gets it back at the end, and the yard has a change of its own in the same
    /// file whenever the branch has the landing. So there is an overlap all the time, but the first and the last
    /// look at the branch see the same commit.
    #[test]
    fn a_branch_that_moves_away_and_back_hides_no_file() {
        let case = Case::new();
        let owner = &case.git.owner;
        let base = case.git.head(owner);
        case.git.must(owner, &["checkout", "-q", "-b", "side"]);
        case.git.write(
            "file", "landed
",
        );
        case.git.commit(owner, "landed");
        let landed = case.git.head(owner);
        // The yard comes from a branch that stays.
        case.git
            .must(owner, &["checkout", "-q", "-B", "later", &base]);
        let main = owner.join(".git/refs/heads/main");
        let yard = add(&case, &case.project, "yard-2");
        let landing = Commits {
            from: base.clone(),
            to: landed.clone(),
        };
        let is_at = move |commit: &str, has_change: bool| {
            fs::write(
                &main,
                format!(
                    "{commit}
"
                ),
            )
            .unwrap();
            let own = yard.copy_dir.join("file");
            match has_change {
                true => fs::write(
                    own, "more
",
                )
                .unwrap(),
                false => drop(fs::remove_file(own)),
            }
            look_into(&yard);
            change_note(&yard, |note| note.landings = vec![landing.clone()]);
        };
        let mut meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        meta.base_commit = landed.clone();
        let found = |step: Step| {
            MEANWHILE.set(Some(step));
            let found = compare_from(&case, &meta, "main", &files(&["file"]));
            MEANWHILE.set(None);
            found
        };
        // The controls: nobody else has it while the branch stays, and each of the two states is an overlap.
        is_at(&landed, false);
        is_no_other(&found(Box::new(|_| ())), true, "nobody");
        is_at(&landed, true);
        is_no_other(&found(Box::new(|_| ())), false, "a change of its own");
        is_at(&base, false);
        is_no_other(&found(Box::new(|_| ())), false, "without the landing");

        // It moves before the first reading, or in the second one, so that the third one counts too.
        for (place, time) in [("the beginning", 1), ("yard-1", 2)] {
            is_at(&landed, true);
            let (is_at, base, landed) = (is_at.clone(), base.clone(), landed.clone());
            let mut times = 0;
            let found = found(Box::new(move |at| {
                times += usize::from(at == place);
                if at == place && times == time {
                    is_at(&base, false);
                }
                if at == "the end" {
                    assert!(times >= time);
                    is_at(&landed, true);
                }
            }));
            is_no_other(&found, false, place);
            let others = found.others.unwrap();
            assert_eq!(others.len(), 1, "{place}: {others:?}");
            assert_eq!(others[0].is_known, Ok(()), "{place}");
            assert_eq!(others[0].shared.landed, paths(&["file"]), "{place}");
        }
    }

    fn uses(case: &Case, layout: &YardLayout, n: usize, step: impl FnOnce()) {
        let (lock, run) = (hold(layout), RunId::new(format!("later-{n}")).unwrap());
        yards::begin_run(&layout.yard_dir, &lock, &run, &case.project).unwrap();
        step();
        yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
        yards::tests::release(lock);
    }

    /// One yard makes a change after it was read, and the next one takes the same change back before it is
    /// read. Every reading alone finds nothing, although there was always a yard with this change.
    #[test]
    fn a_change_that_goes_from_yard_to_yard_is_not_missed() {
        let case = std::rc::Rc::new(Case::new());
        let [first, second] = ["yard-2", "yard-3"].map(|name| add(&case, &case.project, name));
        look_into(&first);
        look_into(&second);
        is_no_other(&compared(&case, &["file"]), true, "before");
        let mut lock = Some(hold(&second));
        fs::write(second.copy_dir.join("file"), "").unwrap();
        is_no_other(&compared(&case, &["file"]), false, "the second one runs");
        let project = case.clone();
        let found = compared_while(&case, &["file"], move |at| {
            if at == "yard-2"
                && let Some(lock) = lock.take()
            {
                uses(&project, &first, 1, || {
                    fs::write(first.copy_dir.join("file"), "").unwrap();
                });
                fs::remove_file(second.copy_dir.join("file")).unwrap();
                yards::tests::release(lock);
                look_into(&second);
            }
        });
        is_no_other(&found, false, "the first one has it now");
        let others = found.others.unwrap();
        assert_eq!(others.len(), 1, "{others:?}");
        assert_eq!(others[0].yard.as_str(), "yard-2");
        assert_eq!(others[0].is_known, Err(Why::ChangedSince));
    }

    /// The names of the yards stay the same all the time. Whoever changes once is read once more, and
    /// whoever changes each time is not known.
    #[test]
    fn a_yard_that_changes_after_it_was_read_is_not_known() {
        type Step = fn(&Case, &YardLayout, usize);
        // What a comparison says when the step is done only once.
        let steps: [(&str, Result<(), Why>, Step); 7] = [
            ("a run", Err(Why::ChangedSince), |case, yard, n| {
                uses(case, yard, n, || ())
            }),
            ("a run and a look", Ok(()), |case, yard, n| {
                uses(case, yard, n, || ());
                look_into(yard);
            }),
            ("only a look", Ok(()), |_, yard, n| {
                fs::write(yard.copy_dir.join(format!("new-{n}")), "").unwrap();
                look_into(yard);
            }),
            ("an undo", Err(Why::ChangedSince), |_, yard, n| {
                let old = yard.yard_dir.join(format!("old-{n}"));
                fs::rename(&yard.copy_dir, &old).unwrap();
                let copy = Command::new("cp")
                    .arg("-a")
                    .args([&old, &yard.copy_dir])
                    .status();
                assert!(copy.unwrap().success());
            }),
            ("an admitted file", Err(Why::ChangedSince), |_, yard, n| {
                let list = yard.copy_dir.with_extension("admitted");
                let new = yard.yard_dir.join(format!("list-{n}"));
                yards::tests::private_file(&new);
                fs::rename(new, list).unwrap();
            }),
            ("a landing", Err(Why::LandedSince), |_, yard, n| {
                let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
                let from = meta.base_commit.clone();
                meta.landed = Some(Landed {
                    from,
                    to: format!("{n:040}"),
                    first: true,
                    on_disk: true,
                });
                yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
            }),
            ("another yard of this name", Ok(()), |case, yard, _| {
                fs::remove_dir_all(&yard.yard_dir).unwrap();
                look_into(&add(case, &case.project, yard.yard_id.as_str()));
            }),
        ];
        let case = std::rc::Rc::new(Case::new());
        look_into(&add(&case, &case.project, "yard-3"));
        for (what, once, step) in steps {
            for (most, expected, readings) in [
                (0, Ok(()), 2),
                (1, once, 3),
                (9, Err(Why::ChangedDuring), 3),
            ] {
                let yard = add(&case, &case.project, "yard-2");
                look_into(&yard);
                let done = std::rc::Rc::new(std::cell::Cell::new(0));
                let (project, layout, asked) = (case.clone(), yard.clone(), done.clone());
                let found = compared_while(&case, &["mine"], move |at| {
                    if at == "yard-2" {
                        asked.set(asked.get() + 1);
                        if asked.get() <= most {
                            step(&project, &layout, asked.get());
                        }
                    }
                });
                assert_eq!(done.get(), readings, "{what}, {most}");
                is_no_other(&found, expected.is_ok(), what);
                let known = found.others.unwrap().first().map(|other| {
                    assert_eq!(other.yard.as_str(), "yard-2");
                    other.is_known
                });
                assert_eq!(known.unwrap_or(Ok(())), expected, "{what}, {most}");
                fs::remove_dir_all(&yard.yard_dir).unwrap();
            }
        }
        // The copy that asks. It is no other yard, but nobody knows its files any more.
        let own = case.layout.clone();
        is_no_other(&compared(&case, &["mine"]), true, "it stays");
        let mut n = 0;
        let found = compared_while(&case, &["mine"], move |at| {
            if at == own.yard_id.as_str() {
                n += 1;
                let new = own.yard_dir.join(format!("list-{n}"));
                yards::tests::private_file(&new);
                fs::rename(new, own.copy_dir.with_extension("admitted")).unwrap();
            }
        });
        assert_eq!(found.numbers(), numbers(0, 0, 0));
        is_no_other(&found, false, "the copy that asks");
    }

    #[test]
    fn paths_are_compared_by_their_parts() {
        let places = Places(paths(&["a/b", "file", "folder/x", "folder/y", "z"]));
        let meet = |path: &str| places.meet(Path::new(path));
        for (path, place) in [
            ("a/b", Some("a/b")),
            // A folder in the place of the file, and a file in the place of the folder.
            ("a/b/c/d", Some("a/b")),
            ("a", Some("a")),
            ("folder", Some("folder")),
            ("a/bc", None),
            ("a/", Some("a")),
            ("fil", None),
            ("file.txt", None),
            ("folder-x", None),
            ("folder/", Some("folder")),
            ("folder/z", None),
            ("zz", None),
            ("", None),
        ] {
            assert_eq!(meet(path), place.map(PathBuf::from), "{path:?}");
        }
    }

    /// What has landed on one branch is news for every other one, also what a later landing takes back.
    #[test]
    fn landed_work_counts_until_the_branch_has_it() {
        let case = Case::new();
        // Later the branch goes on, and this yard has no commits.
        look(&case);
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let base = case.git.head(owner);
        let commit = |changes: &[(&str, Option<&str>)]| {
            for (name, text) in changes {
                match text {
                    Some(text) => case.git.write(name, text),
                    None => fs::remove_file(owner.join(name)).unwrap(),
                }
            }
            case.git.commit(owner, "one more");
            case.git.head(owner)
        };
        // One landing with a file, the next one takes it back and has another one. Then the owner's own
        // commit, and one more landing.
        let first = commit(&[("back", Some("work\n"))]);
        let second = commit(&[("back", None), ("left", Some("work\n"))]);
        let own = commit(&[("own", Some("owner\n"))]);
        let third = commit(&[("last", Some("work\n"))]);
        for (branch, at) in [("old", &base), ("middle", &first), ("later", &own)] {
            git(&["branch", branch, at]);
        }
        let yard = add(&case, &case.project, "yard-2");
        look_into(&yard);
        let pair = |from: &str, to: &str| Commits {
            from: from.into(),
            to: to.into(),
        };
        // Another branch has begun at the same commit as the first two, and has its own landing.
        git(&["checkout", "-q", "-b", "side", &base]);
        let side = commit(&[("side", Some("work\n"))]);
        git(&["checkout", "-q", "main"]);
        let step_by_step = [
            pair(&base, &first),
            pair(&base, &second),
            pair(&own, &third),
        ];
        let at_once = [pair(&base, &second), pair(&own, &third)];
        let two_branches = [pair(&base, &second), pair(&base, &side), pair(&own, &third)];
        let mine = ["back", "last/deeper", "left", "own", "side"];
        let from = |from: &str, to: &str| {
            let names = git(&["diff", "--name-only", "--no-renames", from, to]);
            names.lines().map(PathBuf::from).collect::<BTreeSet<_>>()
        };
        for landings in [&step_by_step[..], &at_once[..], &two_branches[..]] {
            let is_beside = landings.contains(&pair(&base, &side));
            change_note(&yard, |note| note.landings = landings.to_vec());
            // The first landing alone still has the file that the second one takes back.
            let is_split = landings.contains(&pair(&base, &first));
            for (branch, mut expected) in [
                ("main", BTreeSet::new()),
                ("later", from(&own, &third)),
                ("middle", &from(&first, &second) | &from(&own, &third)),
                ("old", &from(&base, &second) | &from(&own, &third)),
            ] {
                if is_split && branch == "old" {
                    expected.append(&mut from(&base, &first));
                }
                if is_beside {
                    expected.append(&mut from(&base, &side));
                }
                let found = compare_on(&case, branch, &files(&mine));
                let others = found.others.unwrap();
                let landed = others.first().map(|other| other.shared.landed.clone());
                assert_eq!(
                    landed.unwrap_or_default(),
                    expected,
                    "{branch}: {landings:?}"
                );
                assert!(
                    others.iter().all(|other| other.is_known.is_ok()),
                    "{others:?}"
                );
            }
        }
        // The branch `middle` still has that file, so it is no "nobody else" for one who changes only this.
        change_note(&yard, |note| note.landings = step_by_step.to_vec());
        let found = compare_on(&case, "old", &files(&["back"]));
        is_no_other(&found, false, "taken back by a later landing");
        let others = found.others.unwrap();
        assert_eq!(others[0].shared.landed, paths(&["back"]));
        change_note(&yard, |note| note.landings = at_once.to_vec());
        let found = compare_on(&case, "old", &files(&["back"]));
        is_no_other(&found, true, "never landed alone");
        change_note(&yard, |note| note.landings = two_branches.to_vec());

        // The control of the control: this is what plain Git has said above.
        assert_eq!(from(&base, &first), paths(&["back"]));
        assert_eq!(from(&base, &second), paths(&["left"]));
        assert_eq!(from(&first, &second), paths(&["back", "left"]));
        assert_eq!(from(&base, &side), paths(&["side"]));

        // The branch itself has changed since the work began.
        let found = compared(&case, &["back", "left", "own", "mine"]);
        assert_eq!(found.on_branch, Ok(paths(&["left", "own"])));
        assert_eq!(found.numbers(), numbers(0, 0, 0));
        is_no_other(&found, false, "changed on the branch");
        is_no_other(&compared(&case, &["mine"]), true, "nothing of it");
        let nowhere = compare_on(&case, "no-such-branch", &files(&["mine"]));
        assert_eq!(nowhere.on_branch, Err(Why::CannotBeRead));
        is_no_other(&nowhere, false, "no branch");

        // Too many landings are never fewer ones.
        git(&["checkout", "-q", "side"]);
        let mut last = side;
        let mut one_more = |_| {
            git(&["commit", "-q", "--allow-empty", "-m", "one more"]);
            let from = std::mem::replace(&mut last, case.git.head(owner));
            pair(&from, &last)
        };
        let landings = (0..=MAX_LANDINGS).map(&mut one_more).collect();
        change_note(&yard, |note| note.landings = landings);
        let many = compare_on(&case, "old", &files(&["mine"])).others.unwrap();
        assert_eq!(many[0].is_known, Err(Why::CutShort));
    }

    #[test]
    fn only_the_owner_says_what_a_program_has_written() {
        let case = Case::new();
        let yard = add(&case, &case.project, "yard-2");
        // The agent calls everything generated.
        fs::write(
            yard.copy_dir.join(".gitattributes"),
            "* linguist-generated\n",
        )
        .unwrap();
        fs::create_dir(yard.copy_dir.join("web")).unwrap();
        for name in ["code", "made", "other", "web/yarn.lock"] {
            fs::write(yard.copy_dir.join(name), "work\n").unwrap();
        }
        look_into(&yard);
        let mine = ["code", "made", "other", "web/yarn.lock"];
        let found = compared(&case, &mine);
        assert_eq!(found.by_programs, paths(&["web/yarn.lock"]));
        let rules =
            "made linguist-generated\nother gitlab-generated=true\ncode -linguist-generated\n";
        case.git.write(".gitattributes", rules);
        assert_eq!(
            compared(&case, &mine).by_programs,
            found.by_programs,
            "not staged"
        );
        case.git.commit(&case.git.owner, "rules");
        let found = compared(&case, &mine);
        assert_eq!(
            found.by_programs,
            paths(&["made", "other", "web/yarn.lock"])
        );
        // They are counted like all others.
        assert_eq!(found.numbers(), numbers(1, 4, 0));
    }

    #[test]
    fn sibling_note_with_mismatched_base_range_is_not_trusted_after_rollback() {
        let case = Case::new();
        let owner = &case.git.owner;
        let yard_a = add(&case, &case.project, "yard-a");

        // From S, A commits X (changing `x`), then T (changing `y`).
        fs::write(yard_a.copy_dir.join("x"), "a-x\n").unwrap();
        case.git.commit(&yard_a.copy_dir, "commit X");
        let commit_x = case.git.head(&yard_a.copy_dir);
        fs::write(yard_a.copy_dir.join("y"), "a-y\n").unwrap();
        case.git.commit(&yard_a.copy_dir, "commit T");

        // Owner commits Z off S (changing `z`).
        case.git.write("z", "owner-z\n");
        case.git.commit(owner, "commit Z");
        let commit_z = case.git.head(owner);

        // Temporarily put owner's branch at X (same commit from shared upstream) and run LookAnyway
        // (`result A`): writes note with `work = X..T` (only `y`), leaving `meta.base_commit = S`.
        case.git.must(
            owner,
            &["fetch", "-q", yard_a.copy_dir.to_str().unwrap(), "HEAD"],
        );
        case.git.must(owner, &["reset", "-q", "--hard", &commit_x]);
        look_into(&yard_a);
        let note_a = read_note(&yard_a).unwrap();
        assert_eq!(note_a.work.from, commit_x);
        assert_ne!(note_a.work.from, note_a.facts.base_commit);

        // Positive control while owner's branch is still at X: `work.from == X` IS on main, so
        // A's note counts and `y` is known (not `CommitGone`).
        let while_at_x = compared(&case, &["y"]);
        let others_at_x = while_at_x.others.unwrap();
        assert_eq!(others_at_x.len(), 1, "{others_at_x:?}");
        assert_eq!(others_at_x[0].yard.as_str(), "yard-a");
        assert_eq!(others_at_x[0].is_known, Ok(()));
        assert!(others_at_x[0].shared.committed.contains(Path::new("y")));

        // Roll owner's branch back to Z (does not contain X).
        case.git.must(owner, &["reset", "-q", "--hard", &commit_z]);

        // B changes `x`. A's shorter `X..T` note MUST NOT produce `NoOther`, and reports
        // `CommitGone` because X is no longer on A's branch.
        let found = compared(&case, &["x"]);
        assert_eq!(found.no_other(), None, "{found:?}");
        let others = found.others.unwrap();
        assert_eq!(others.len(), 1, "{others:?}");
        assert_eq!(others[0].yard.as_str(), "yard-a");
        assert_eq!(others[0].is_known, Err(Why::CommitGone));
    }

    /// Every way in which the owner can move the branch under a look, without a step of the yard. The yard has
    /// begun at `base` with `shared`, added `first`, and then taken it back and added `second`.
    #[test]
    fn a_look_counts_only_for_the_branch_as_it_is_now() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let start = case.git.head(owner);
        case.git.write("shared", "original\n");
        case.git.commit(owner, "base");
        let base = case.git.head(owner);
        let yard = add(&case, &case.project, "yard-2");
        works(&case, &yard, "first");
        let part = case.git.head(&yard.copy_dir);
        fs::remove_file(yard.copy_dir.join("first")).unwrap();
        works(&case, &yard, "second");
        let end = case.git.head(&yard.copy_dir);
        git(&["fetch", "-q", yard.copy_dir.to_str().unwrap(), "HEAD"]);
        let own = |name: &str| {
            case.git.write(name, "owner\n");
            case.git.commit(owner, name);
        };
        let to = |commit: &str| drop(git(&["reset", "-q", "--hard", commit]));
        let known = |names: &[&str]| (Ok(()), paths(names));
        let not = |why| (Err(why), BTreeSet::new());
        type Answer = (Result<(), Why>, BTreeSet<PathBuf>);
        // What the owner does, what the old look is worth then, and what a new one finds.
        let ways: [(&str, &dyn Fn(), Answer, Answer); 14] = [
            ("nothing", &|| (), known(&["second"]), known(&["second"])),
            (
                "goes on",
                &|| own("own"),
                known(&["second"]),
                known(&["second"]),
            ),
            (
                "back",
                &|| to(&start),
                not(Why::CommitGone),
                known(&["second", "shared"]),
            ),
            (
                "back, and then on",
                &|| {
                    to(&start);
                    own("own");
                },
                not(Why::CommitGone),
                known(&["second", "shared"]),
            ),
            (
                "rewritten",
                &|| {
                    git(&["commit", "-q", "--amend", "-m", "other words"]);
                },
                not(Why::CommitGone),
                known(&["second", "shared"]),
            ),
            (
                "partly forward",
                &|| to(&part),
                not(Why::PartlyOnBranch),
                known(&["first", "second"]),
            ),
            (
                "partly forward, and then on",
                &|| {
                    to(&part);
                    own("own");
                },
                not(Why::PartlyOnBranch),
                known(&["first", "second"]),
            ),
            (
                "a part merged by hand",
                &|| {
                    own("own");
                    git(&["merge", "-q", "--no-ff", "-m", "merge", &part]);
                },
                not(Why::PartlyOnBranch),
                known(&["first", "second"]),
            ),
            ("all of it", &|| to(&end), known(&[]), known(&[])),
            (
                "all of it, and then on",
                &|| {
                    to(&end);
                    own("own");
                },
                known(&[]),
                known(&[]),
            ),
            (
                "merged by hand",
                &|| {
                    own("own");
                    git(&["merge", "-q", "--no-ff", "-m", "merge", &end]);
                },
                known(&[]),
                known(&[]),
            ),
            (
                "squashed",
                &|| {
                    git(&["merge", "-q", "--squash", &end]);
                    git(&["commit", "-q", "-m", "squash"]);
                },
                known(&["second"]),
                known(&["second"]),
            ),
            (
                "another line without the base",
                &|| {
                    git(&["checkout", "-q", "--orphan", "alone"]);
                    git(&["commit", "-q", "-m", "alone"]);
                    git(&["checkout", "-q", "-B", "main"]);
                },
                not(Why::CommitGone),
                not(Why::CommitGone),
            ),
            (
                "renamed",
                &|| {
                    git(&["branch", "-m", "main", "new-name"]);
                    git(&["branch", "mine-only", &base]);
                },
                not(Why::CannotBeRead),
                not(Why::CannotBeRead),
            ),
        ];
        let mine = ["first", "second", "shared"];
        for (what, step, before, after) in ways {
            step();
            // The files of an old look are told as last seen, and they are no part of what is known.
            let branch = match what == "renamed" {
                true => "mine-only",
                false => "main",
            };
            let answer = || {
                let found = compare_on(&case, branch, &files(&mine));
                let mut others = found.others.unwrap();
                let Some(other) = others.pop() else {
                    return known(&[]);
                };
                assert!(others.is_empty());
                assert_eq!(other.yard, yard.yard_id);
                match other.is_known {
                    Ok(()) => (Ok(()), other.shared.all().cloned().collect()),
                    Err(why) => not(why),
                }
            };
            assert_eq!(answer(), before, "{what}: the old look");
            if what != "renamed" {
                look_into(&yard);
            }
            assert_eq!(answer(), after, "{what}: a new look");
            // The control: this is what plain Git says about the two histories as they are now.
            if after.0.is_ok() {
                let tip = git(&["rev-parse", "main"]);
                let from = git(&["merge-base", tip.trim(), &end]);
                let names = git(&["diff", "--name-only", "--no-renames", from.trim(), &end]);
                let plain: BTreeSet<_> = names.lines().map(PathBuf::from).collect();
                assert_eq!(plain, after.1, "{what}: plain Git");
            }
            // Back, and the note of the other place is not proven here either.
            if what == "renamed" {
                git(&["branch", "-m", "new-name", "main"]);
            }
            git(&["checkout", "-q", "main"]);
            to(&base);
            let back = answer();
            assert!(
                back == known(&["second"]) || back.0.is_err(),
                "{what}: {back:?}"
            );
            look_into(&yard);
            assert_eq!(answer(), known(&["second"]), "{what}: back again");
        }
    }

    /// The agent has merged the owner's commit, and the owner a commit of the agent. Then the two histories part at
    /// two commits, and no single range says what the branch lacks. Once the agent has the branch, one does.
    #[test]
    fn two_common_commits_prove_nothing() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let yard = add(&case, &case.project, "yard-2");
        let copy = &yard.copy_dir;
        let takes_the_branch = || {
            let main = [owner.to_str().unwrap(), "main"];
            case.git.must(copy, &["fetch", "-q", main[0], main[1]]);
            let merge = ["merge", "-q", "--no-ff", "-m", "merge", "FETCH_HEAD"];
            case.git.must(copy, &merge);
        };
        works(&case, &yard, "first");
        let part = case.git.head(copy);
        case.git.write("own", "owner\n");
        case.git.commit(owner, "own");
        takes_the_branch();
        works(&case, &yard, "second");
        let is_known = || {
            let mut others = compared(&case, &["second"]).others.unwrap();
            let other = others.pop().unwrap();
            other.is_known.map(|()| other.shared.committed)
        };
        assert_eq!(is_known(), Ok(paths(&["second"])), "the control");
        git(&["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
        git(&["merge", "-q", "--no-ff", "-m", "by hand", &part]);
        assert_eq!(is_known(), Err(Why::PartlyOnBranch), "the old look");
        look_into(&yard);
        assert_eq!(is_known(), Err(Why::PartlyOnBranch), "a new look");
        takes_the_branch();
        look_into(&yard);
        assert_eq!(is_known(), Ok(paths(&["second"])), "one common commit");
    }

    /// A fetch with a depth hides what is behind its last commits. The branch has the first commit of the yard then,
    /// and Git does not find it there.
    #[test]
    fn a_history_that_a_fetch_has_cut_proves_nothing() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let yard = add(&case, &case.project, "yard-2");
        let copy = &yard.copy_dir;
        works(&case, &yard, "first");
        works(&case, &yard, "middle");
        let middle = case.git.head(copy);
        fs::remove_file(copy.join("first")).unwrap();
        works(&case, &yard, "last");
        let is_known = || {
            let other = compared(&case, &["first", "last"]).others.unwrap().pop();
            let other = other.unwrap();
            other.is_known.map(|()| other.shared.committed)
        };
        assert_eq!(is_known(), Ok(paths(&["last"])), "the control");
        let upstream = owner.with_file_name("upstream");
        let place = upstream.to_str().unwrap();
        git(&["clone", "-q", "--no-local", ".", place]);
        let there = |args: &[&str]| case.git.must(&upstream, args);
        there(&["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
        there(&["merge", "-q", "--no-ff", "-m", "merge", &middle]);
        let url = format!("file://{place}");
        git(&["fetch", "-q", "--depth=2", &url, "main"]);
        git(&["merge", "-q", "--ff-only", "FETCH_HEAD"]);
        let tip = case.git.head(owner);
        assert!(owner.join(".git/shallow").exists());
        let found = compared(&case, &["first"]);
        is_no_other(&found, false, "a history that is cut");
        assert_eq!(is_known(), Err(Why::HistoryCut));
        // The control: with the whole history Git finds it, at the same commit.
        git(&["fetch", "-q", "--unshallow", &url, "main"]);
        assert_eq!(case.git.head(owner), tip);
        assert_eq!(is_known(), Err(Why::PartlyOnBranch));
        look_into(&yard);
        assert_eq!(is_known(), Ok(paths(&["first", "last"])));
    }

    /// Whoever has cloned with a depth and works on hears about other yards like everybody else.
    #[test]
    fn a_shallow_clone_that_stays_so_is_compared() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let base = case.git.head(owner);
        let file = owner.join(".git/shallow");
        let ends_at = |commit: &str| fs::write(&file, format!("{commit}\n")).unwrap();
        ends_at(&base);
        look(&case);
        let yard = add(&case, &case.project, "yard-2");
        works(&case, &yard, "first");
        let part = case.git.head(&yard.copy_dir);
        works(&case, &yard, "second");
        assert!(read_note(&yard).unwrap().cut.is_some());
        let answer = |what: &str| {
            let found = compared(&case, &["elsewhere"]);
            is_no_other(&found, found.others == Ok(vec![]), what);
            found.others.unwrap().pop().map(|other| other.is_known)
        };
        assert_eq!(answer("nothing"), None);
        case.git.write("own", "owner\n");
        case.git.commit(owner, "own");
        let own = case.git.head(owner);
        assert_eq!(answer("goes on"), None);
        // Other ends than at the look, more of them, and a list that nobody can read.
        ends_at(&own);
        assert_eq!(answer("another end"), Some(Err(Why::HistoryCut)));
        ends_at(&format!("{base}\n{own}"));
        assert_eq!(answer("one more end"), Some(Err(Why::HistoryCut)));
        ends_at("no commit");
        is_no_other(&compared(&case, &["elsewhere"]), false, "no commit");
        // A whole history shows everything, also for a look that had less.
        fs::remove_file(&file).unwrap();
        assert_eq!(answer("whole"), None);
        ends_at(&base);
        assert_eq!(answer("as before"), None);
        git(&["fetch", "-q", yard.copy_dir.to_str().unwrap(), "HEAD"]);
        git(&["merge", "-q", "--no-ff", "-m", "by hand", &part]);
        assert_eq!(answer("a part"), Some(Err(Why::PartlyOnBranch)));
    }

    /// The owner takes a landing back. What the yard continues is not on the branch, but its landings say what it
    /// is, so nothing is missing. Without them it is not known.
    #[test]
    fn a_landing_that_was_taken_back_is_known_by_its_landings() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let base = case.git.head(owner);
        let yard = add(&case, &case.project, "yard-2");
        works(&case, &yard, "landed");
        let tip = case.git.head(&yard.copy_dir);
        git(&["fetch", "-q", yard.copy_dir.to_str().unwrap(), "HEAD"]);
        git(&["reset", "-q", "--hard", &tip]);
        let mut meta = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
        meta.base_commit = tip.clone();
        yards::write_copy_metadata(&yard.copy_meta_file, &meta).unwrap();
        land(&yard, &base, &tip, true);
        works(&case, &yard, "later");
        for (what, move_on) in [("back", false), ("back and on", true)] {
            git(&["reset", "-q", "--hard", &base]);
            if move_on {
                case.git.write("own", "owner\n");
                case.git.commit(owner, "own");
            }
            let found = compared(&case, &["landed", "later"]);
            let others = found.others.unwrap();
            assert_eq!(others[0].is_known, Ok(()), "{what}");
            assert_eq!(others[0].shared.landed, paths(&["landed"]), "{what}");
            assert_eq!(others[0].shared.committed, paths(&["later"]), "{what}");
            let note = read_note(&yard).unwrap();
            change_note(&yard, |note| note.landings.clear());
            // The copy still names its last landing.
            let mut without = yards::read_copy_metadata(&yard.copy_meta_file).unwrap();
            let landed = without.landed.take();
            yards::write_copy_metadata(&yard.copy_meta_file, &without).unwrap();
            change_note(&yard, |note| note.facts = Facts::of(&yard).unwrap());
            let others = compared(&case, &["landed", "later"]).others.unwrap();
            assert_eq!(others[0].is_known, Err(Why::CommitGone), "{what}");
            without.landed = landed;
            yards::write_copy_metadata(&yard.copy_meta_file, &without).unwrap();
            write_note(&yard, &note).unwrap();
            git(&["reset", "-q", "--hard", &tip]);
        }
    }

    /// The other copy belongs to another branch. Its owner's step there counts, and so does a part of its work on
    /// the branch of the one who asks.
    #[test]
    fn a_step_on_the_branch_of_another_worktree_counts() {
        let case = Case::new();
        let owner = &case.git.owner;
        let git = |args: &[&str]| case.git.must(owner, args);
        let start = case.git.head(owner);
        git(&["checkout", "-q", "-b", "side"]);
        case.git.write("shared", "original\n");
        case.git.commit(owner, "base");
        let base = case.git.head(owner);
        let yard = add(&case, &case.project, "yard-2");
        git(&["checkout", "-q", "main"]);
        works(&case, &yard, "first");
        let part = case.git.head(&yard.copy_dir);
        fs::remove_file(yard.copy_dir.join("first")).unwrap();
        works(&case, &yard, "second");
        let end = case.git.head(&yard.copy_dir);
        git(&["fetch", "-q", yard.copy_dir.to_str().unwrap(), "HEAD"]);
        look(&case);
        type Answer = Option<(Result<(), Why>, BTreeSet<PathBuf>)>;
        let answer = |side: &str, main: &str| -> Answer {
            git(&["branch", "-f", "side", side]);
            git(&["reset", "-q", "--hard", main]);
            let mut others = compared(&case, &["first", "second", "shared"])
                .others
                .unwrap();
            let other = others.pop();
            other.map(|other| (other.is_known, other.shared.all().cloned().collect()))
        };
        let second = Some((Ok(()), paths(&["second"])));
        assert_eq!(answer(&base, &start), second, "the control");
        for (what, side, main, why) in [
            ("back there", &start, &start, Why::CommitGone),
            ("partly there", &part, &start, Why::PartlyOnBranch),
            ("partly here", &base, &part, Why::PartlyHere),
        ] {
            let (known, _) = answer(side, main).unwrap();
            assert_eq!(known, Err(why), "{what}");
        }
        // The text names the branch that has the part. A new look alone changes nothing, and what the text says
        // does.
        let told = || {
            let meta = yards::read_copy_metadata(&case.layout.copy_meta_file).unwrap();
            let found = compared(&case, &["first", "second"]);
            crate::report::format_comparison(&found, &meta.place, None, true)
        };
        let words = "has commits of which your branch \"main\" has only some. Its own branch";
        assert_eq!(answer(&base, &part).unwrap().0, Err(Why::PartlyHere));
        assert!(told().contains(words), "{}", told());
        look_into(&yard);
        assert_eq!(answer(&base, &part).unwrap().0, Err(Why::PartlyHere));
        answer(&part, &part);
        look_into(&yard);
        let both = Some((Ok(()), paths(&["first", "second"])));
        assert_eq!(answer(&part, &part), both, "the same part there");
        git(&["branch", "-f", "side", &base]);
        git(&["reset", "-q", "--hard", &start]);
        look_into(&yard);
        // All of it is there, and this branch does not have it.
        assert_eq!(answer(&end, &start), second, "all there");
        assert_eq!(answer(&end, &end), None, "all on both");
    }

    /// The one who asks can have an old look too.
    #[test]
    fn nobody_hears_an_all_clear_for_an_old_look_of_its_own() {
        let case = Case::new();
        let owner = &case.git.owner;
        let copy = &case.layout.copy_dir;
        let commit = |name: &str| {
            fs::write(copy.join(name), "work\n").unwrap();
            case.git.commit(copy, name);
            case.git.head(copy)
        };
        let part = commit("first");
        fs::remove_file(copy.join("first")).unwrap();
        commit("second");
        let note = look(&case);
        assert_eq!(note.files.committed, paths(&["second"]));
        assert_eq!(note.first_commits, Some(vec![part.clone()]));
        let yard = add(&case, &case.project, "yard-2");
        // Not the same commit once more, which the branch would have as soon as it has the other one.
        fs::write(yard.copy_dir.join("first"), "of the other yard\n").unwrap();
        case.git.commit(&yard.copy_dir, "other");
        look_into(&yard);
        let looked = || Looked::Known(read_note(&case.layout).unwrap().files);
        is_no_other(&compare_on(&case, "main", &looked()), true, "the control");
        case.git
            .must(owner, &["fetch", "-q", copy.to_str().unwrap(), "HEAD"]);
        case.git.must(owner, &["reset", "-q", "--hard", &part]);
        case.git.write("own", "owner\n");
        case.git.commit(owner, "own");
        let found = compare_on(&case, "main", &looked());
        assert_eq!(found.mine, Err(Why::PartlyOnBranch));
        is_no_other(&found, false, "an old look");
        let told = crate::result::other_yard_numbers(&found);
        assert_eq!(told, Err(Why::PartlyOnBranch));
        // A new look finds the file that both have changed.
        look(&case);
        let found = compare_on(&case, "main", &looked());
        assert_eq!(found.mine, Ok(()));
        assert_eq!(found.numbers(), numbers(1, 1, 0));
    }
}
