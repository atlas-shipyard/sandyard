//! The duplicate in which a test runs: the agent's last commit, and what comes along with it.
//!
//! The caller names an empty private folder, the one of [`crate::yards::make_test_folder`]. One job of the
//! offline service ([`crate::offline`]) makes two folders in it, under the lock of the yard: [`COPY`], and
//! [`HOME`] with the package folders of [`super::packages`]. Nothing in the yard is changed.
//!
//! **What is in the duplicate.** The files of the last commit, byte for byte as Git makes them. Besides:
//!
//! - what a `.gitignore` of that commit names, such as installed packages,
//! - a folder without any file of the commit that its own `.gitignore` hides completely, such as the
//!   `.venv` of uv. An agent can hide files that way, so each has its name in [`Hidden`],
//! - in the place of the agent's version, what the owner wants from their own commit, see
//!   [`super::from_base`].
//!
//! Everything else is left out and counted. The private list of Git, a mark on a file, a filter and a
//! merge that has stopped change nothing here: the script [`CLEAN`] makes a Git folder of its own, and the
//! commits come into it as with a push. Whoever receives them gives each object the number of its bytes, so
//! an object that the agent has forged is missing, and the copy is refused. The files are made from what
//! has arrived, and the test gets this Git folder and nothing of the agent's.
//!
//! **The second look** is another yard, which can only read. It compares each file with the number that
//! the commit has for it, and the service goes through all names again. A difference refuses the test.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, Permissions};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::from_base::{self, FromBase, Wanted};
use super::packages::{self, Package, Skipped};
use super::worth::{Worth, WorthWire};
use crate::checkpoint::{self, Action, DiskUsage};
use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, at, error, mkdir, open_checked_dir, open_in_root, pinned, private, refuse, remove_child,
};
use crate::nono::KeptNono;
use crate::offline;
use crate::reserve::{self, ReserveMonitor};
use crate::safe_git::{memory, offline_command};
use crate::service;
use crate::siblings::Facts;
use crate::types::{
    CheckedDir, CopyMetadata, OfflinePlan, OfflineYardSpec, ProjectIdentity, ProtectedRoot,
    Refusal, RefusalKind, SandyardPaths, SandyardResult, YardLayout, YardLimits,
};
use crate::wall;
use crate::work::{self, Part};
use crate::yards::YardLock;

/// The duplicate, in the folder of the caller.
pub const COPY: &str = "copy";
/// The new home of the test, beside it.
pub const HOME: &str = "home";
/// Only while the job runs: what comes from the owner's commit.
const BASE: &str = "base.git";

const CLEAN: &str = include_str!("clean_in_yard.sh");
/// For the lists of Git. A project with half a million files needs about this much.
const MAX_ANSWER: u64 = 64 << 20;
/// Git keeps its lists and the folders of the commit there. It counts as memory of the service.
const ROOM_FOR_LISTS: u64 = 512 << 20;
/// So many names of folders that hide themselves are given.
const MAX_NAMES: usize = 20;
/// So many folders with a `.gitignore` of their own are asked about. The others are left out.
const MAX_ASKED: usize = 1000;
/// For the end of a service that was stopped.
const PATIENCE: Duration = Duration::from_secs(5);

/// What the job has made.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestCopy {
    /// The last commit of the agent, which the test gets.
    pub commit: String,
    /// The commit of the owner that the copy began with.
    pub base: String,
    /// How many commits the agent has made up to this one. With 0 there is nothing of it to test.
    pub commits: u64,
    /// Commits that only another branch, a tag, a worktree or a stash of the copy has.
    pub commits_elsewhere: u64,
    /// How many `.gitignore` files differ between the base and the commit. Nothing if the copy has lost
    /// the base.
    pub changed_ignores: Option<u64>,
    pub left_out: LeftOut,
    /// What came along because a `.gitignore` of the commit names it.
    pub ignored: Amount,
    pub hidden: Hidden,
    pub packages: Vec<Package>,
    /// Package folders that are there and did not come along.
    pub skipped: Vec<Skipped>,
    /// What came from the owner's commit. Nothing if they have not asked for it.
    #[serde(default)]
    pub from_base: Option<FromBase>,
    /// The state of the yard, the same before and after the job.
    pub facts: Facts,
}

/// What is in no commit and not in the test.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// Files of the commit that the agent has changed, staged or deleted afterwards.
    pub changed: u64,
    /// Files that the commit does not have. What Sandyard itself puts into each copy does not count.
    pub new: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amount {
    /// Everything that is no folder.
    pub files: u64,
    pub bytes: u64,
}

impl Amount {
    pub(super) fn add(&mut self, info: &Metadata) {
        if !info.is_dir() {
            self.files += 1;
        }
        self.bytes += info.blocks() * 512;
    }
}

/// The folders that came along because their own `.gitignore` hides them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hidden {
    pub folders: u64,
    pub amount: Amount,
    /// The first ones, for a person. The agent has chosen these names, and they are escaped.
    pub names: Vec<String>,
}

/// After each of these a test can stop the job.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Measured,
    Duplicated,
    Restored,
    Swept,
    Looked,
    /// Only when files come from the owner's commit: they have replaced those of the agent.
    FromBase,
    /// After each package folder.
    Package,
    Done,
}

/// Only a test program sets this.
#[doc(hidden)]
#[cfg(debug_assertions)]
pub static STEP: std::sync::OnceLock<fn(Step)> = std::sync::OnceLock::new();

/// The yard whose lock the service holds.
pub(crate) type Yard<'a> = (
    &'a SandyardPaths,
    &'a ProjectIdentity,
    &'a YardLayout,
    &'a YardLock,
);

/// Internal reply from `internal-offline` carrying both the copy metadata and the bounded [`Worth`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CopyWithWorth {
    pub(crate) copy: TestCopy,
    pub(crate) worth: WorthWire,
}

/// Called inside `internal-offline` while holding the lock and inside the verified service cgroup.
pub(crate) fn make_locked(
    yard: Yard,
    limits: &YardLimits,
    binary: &KeptNono,
    folder: &Path,
    from_base: &[Vec<u8>],
) -> SandyardResult<CopyWithWorth> {
    service::verify_active_cgroup_limits(limits)?;
    make_with_worth(yard, limits, binary, folder, from_base, &mut |_step| {
        #[cfg(debug_assertions)]
        if let Some(step) = STEP.get() {
            step(_step);
        }
        Ok(())
    })
}

/// `after` hears of each step, so that a test can do something there.
#[cfg(test)]
fn make(
    yard: Yard,
    limits: &YardLimits,
    binary: &KeptNono,
    folder: &Path,
    from_base: &[Vec<u8>],
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
) -> SandyardResult<TestCopy> {
    make_with_worth(yard, limits, binary, folder, from_base, after).map(|both| both.copy)
}

/// Same as [`make`], also returning the bounded [`WorthWire`] computed from the complete set of
/// paths changed between the base and the tested commit.
fn make_with_worth(
    (paths, project, layout, lock): Yard,
    limits: &YardLimits,
    binary: &KeptNono,
    folder: &Path,
    from_base: &[Vec<u8>],
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
) -> SandyardResult<CopyWithWorth> {
    let end = Instant::now() + Duration::from_secs(limits.runtime_limit_secs);
    let place = Place::take(folder, Duration::ZERO)?;
    place.is_new()?;
    checkpoint::cleanup_interrupted(layout, lock)?;
    let facts = Facts::of(layout)?;
    let (copy, meta) = checkpoint::inspect_copy_for_checkpoint(layout, project)?;
    // Git would wait there, in the duplicate too. Here the refusal names the place in the copy.
    offline::nothing_keeps_git_waiting(&copy, Part::Files, &offline::until(left(end)?))?;
    let reserve = checkpoint::load_disk_reserve(paths, layout)?;
    let (found, skipped) = packages::find(&layout.yard_home)?;

    let work = || {
        // All of it before the first byte.
        let wanted = match from_base.is_empty() {
            true => None,
            false => Some(Wanted::read(&folder.join(BASE), &meta, from_base)?),
        };
        let mut usage = usage(&copy, &found)?;
        if let Some(wanted) = &wanted {
            // Twice as objects, here and in the Git folder of the test, and once as files.
            let bytes = wanted.bytes.saturating_mul(3);
            usage.bytes = usage.bytes.saturating_add(bytes);
        }
        checkpoint::check_space_for_duplicate(folder, reserve, usage, Action::Test)?;
        after(Step::Measured)?;

        let job = Job {
            folder,
            reserve,
            limits,
            binary,
            scratch: &paths.runtime_dir,
            end,
        };
        let duplicate = job.new_folder(&place, COPY)?;
        job.duplicate(copy, duplicate, &layout.copy_dir)?;
        after(Step::Duplicated)?;
        let mut made = clean(&job, &meta, wanted.as_ref(), after)?;
        after(Step::Looked)?;
        if wanted.is_some() {
            remove_child(&place.dir, Path::new(BASE))?;
        }

        let home = job.new_folder(&place, HOME)?;
        for package in found {
            made.packages.push(packages::copy(&job, &home, package)?);
            after(Step::Package)?;
        }
        made.skipped = skipped;
        made.facts = Some(Facts::of(layout)?);
        after(Step::Done)?;
        if made.facts.as_ref() != Some(&facts) {
            return Err(refuse("The yard has changed while the copy was made.")
                .with_hint("Wait until nobody changes it any more and try again."));
        }
        made.finish(meta.base_commit, wanted.as_ref())
    };
    let mut made = work();
    if let Err(refusal) = &mut made {
        place.clear(refusal);
    }
    made
}

pub(super) fn usage(copy: &CheckedDir, found: &[packages::Found]) -> SandyardResult<DiskUsage> {
    let mut usage = checkpoint::walk_usage(copy)?;
    // The history is written once more before the duplicate of the agent's goes.
    let objects = open_checked_dir(copy.path(), Path::new(".git/objects"))?;
    let objects = checkpoint::walk_usage(&objects)?;
    usage.bytes = usage.bytes.saturating_add(objects.bytes);
    for package in found {
        let more = checkpoint::walk_usage(&package.dir)?;
        usage.bytes = usage.bytes.saturating_add(more.bytes);
        usage.entries = usage.entries.saturating_add(more.entries);
    }
    Ok(usage)
}

fn left(end: Instant) -> SandyardResult<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(offline::invalid(
            "The copy for the test needed more time than it may use.",
        ));
    }
    Ok(left)
}

/// The folder of the caller, with a lock for as long as this lives. The kernel gives it back when the
/// service dies, and nothing that the service has started has it.
struct Place {
    dir: File,
    path: PathBuf,
    lock: File,
}

impl Place {
    fn take(path: &Path, patience: Duration) -> SandyardResult<Self> {
        if !path.is_absolute() {
            return Err(at(path)(refuse("The folder needs its whole path.")));
        }
        let dir = anchor(path)?;
        private(&dir).map_err(at(path))?;
        let lock = File::open(pinned(&dir)).map_err(error).map_err(at(path))?;
        let end = Instant::now() + patience;
        while let Err(e) = lock.try_lock() {
            if Instant::now() >= end {
                return Err(at(path)(error(e.into())));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(Self {
            dir,
            path: path.into(),
            lock,
        })
    }

    fn is_new(&self) -> SandyardResult<()> {
        // Whoever has the test holds this one, see [`crate::yards::make_test_folder`].
        let lock = OsStr::new(".lock");
        match work::entries(&self.dir)?.iter().all(|name| *name == lock) {
            true => Ok(()),
            false => Err(at(&self.path)(refuse(
                "The folder for the test is not empty.",
            ))),
        }
    }

    /// Takes everything away that the job has made. What stays is named, and goes with the folder later.
    fn clear(&self, refusal: &mut Refusal) {
        for name in [COPY, HOME, BASE] {
            if fs::symlink_metadata(pinned(&self.dir).join(name)).is_err() {
                continue;
            }
            if let Err(e) = remove_child(&self.dir, Path::new(name)) {
                let hint = refusal.hint.take();
                let hint = hint.map_or_else(String::new, |hint| hint + "\n");
                refusal.hint = Some(format!(
                    "{hint}A part of the copy is still in {}: {}",
                    crate::types::shown_path(&self.path),
                    e.message
                ));
            }
        }
    }
}

impl Drop for Place {
    /// A program that is just being started can still have a copy of the open file for a moment.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// The caller asks before the job, because it empties the folder after an error.
pub(crate) fn check_new(folder: &Path) -> SandyardResult<()> {
    Place::take(folder, Duration::ZERO)?.is_new()
}

/// After a service that did not answer. It is gone, but its last programs can need a moment to end.
pub(crate) fn remove_unfinished(folder: &Path, refusal: &mut Refusal) {
    if let Ok(place) = Place::take(folder, PATIENCE) {
        place.clear(refusal);
    }
}

/// What each step needs.
pub(super) struct Job<'a> {
    pub(super) folder: &'a Path,
    reserve: u64,
    limits: &'a YardLimits,
    binary: &'a KeptNono,
    scratch: &'a Path,
    end: Instant,
}

impl Job<'_> {
    fn new_folder(&self, place: &Place, name: &str) -> SandyardResult<CheckedDir> {
        let made = mkdir(&place.dir, Path::new(name));
        made.map_err(error).map_err(at(&self.folder.join(name)))?;
        open_checked_dir(self.folder, Path::new(name))
    }

    pub(super) fn duplicate(
        &self,
        from: CheckedDir,
        to: CheckedDir,
        shown: &Path,
    ) -> SandyardResult<()> {
        // The numbers are compared with those of the service, which systemd ends at its limit.
        left(self.end)?;
        checkpoint::duplicate_with_reserve(
            from,
            to,
            shown,
            self.folder,
            self.reserve,
            self.limits,
            self.binary,
            self.scratch,
            Action::Test,
        )
    }

    /// Runs [`CLEAN`] in the duplicate. Only `clean`, `take` and `put` can write there. Its words are in the
    /// script.
    fn script(
        &self,
        how: &str,
        commit: &str,
        [base, owned, taken_over]: [&str; 3],
        input: Option<File>,
    ) -> SandyardResult<Answer> {
        let mut command: Vec<OsString> = [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "/usr/bin/bash",
            "-p",
            "-c",
            CLEAN,
            "clean",
            how,
            commit,
            base,
            owned,
            taken_over,
        ]
        .map(Into::into)
        .into();
        command.extend(offline_command(&["-c", "core.commitGraph=false"]));
        let work_dir = open_checked_dir(self.folder, Path::new(COPY))?;
        let input = match input {
            Some(input) => input,
            None => File::open("/dev/null").map_err(error)?,
        };
        let watch = Watch::start(self.folder, self.reserve)?;
        let output = self.run(how, work_dir, command, input, &watch);
        // The full disk is the reason for whatever Git says about it.
        watch.check()?;
        let output = output?;
        if output.status_code != 0 {
            let detail = crate::report::said_by_git(&output.stderr, 1000);
            return Err(Refusal::new(
                RefusalKind::GitFailed,
                format!("Git could not make the copy for the test.\n{detail}"),
            )
            .with_hint("Look at the agent's copy with `git status` and `git fsck` in the yard."));
        }
        Answer::read(&output.stdout)
    }

    fn run(
        &self,
        how: &str,
        work_dir: CheckedDir,
        command: Vec<OsString>,
        input: File,
        watch: &Watch,
    ) -> SandyardResult<crate::types::SafeGitOutput> {
        let read = |pipe: &mut dyn Read| offline::bounded(pipe, MAX_ANSWER);
        // Not in the program: tests with real Git in a copy that they have made themselves.
        #[cfg(test)]
        if self.binary.path() == Path::new(work::tests::NO_WALLS) {
            return tests::without_walls(work_dir.path(), command, input, self.scratch, read);
        }
        let (plan, input) = match how {
            "clean" | "take" | "put" => (OfflinePlan::Merge(input), None),
            _ => (OfflinePlan::Read, Some(input)),
        };
        offline::run_watched_with_input(
            OfflineYardSpec {
                plan,
                work_dir,
                command,
                limits: YardLimits {
                    tmpfs_size_bytes: ROOM_FOR_LISTS,
                    ..self.limits.clone()
                },
                time_limit: left(self.end)?,
            },
            &*self.binary.for_a_wall()?,
            self.scratch,
            input,
            || watch.check(),
            read,
        )
    }
}

/// Ends the yard when what it writes would use up the disk. A small commit can have huge files.
struct Watch {
    trouble: Arc<Mutex<Option<Refusal>>>,
    _monitor: ReserveMonitor,
}

impl Watch {
    fn start(folder: &Path, reserve: u64) -> SandyardResult<Self> {
        let trouble = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&trouble);
        let monitor = reserve::start_disk_monitor(
            folder,
            reserve,
            Box::new(move |trouble| *seen.lock().unwrap() = Some(trouble.refusal())),
        )
        .map_err(|e| checkpoint::with_unchanged_hint(e, Action::Test))?;
        Ok(Self {
            trouble,
            _monitor: monitor,
        })
    }

    fn check(&self) -> SandyardResult<()> {
        match &*self.trouble.lock().unwrap() {
            Some(refusal) => Err(checkpoint::with_unchanged_hint(
                refusal.clone(),
                Action::Test,
            )),
            None => Ok(()),
        }
    }
}

pub(super) type Names = HashSet<Vec<u8>>;

/// The records that the script has printed. The first letter says what each one is.
#[derive(Debug, Default)]
struct Answer {
    commit: String,
    commits: u64,
    elsewhere: u64,
    ignores: Option<u64>,
    /// All paths differing between `base` and `commit` (`--no-renames`, raw bytes), when `base` exists.
    since: BTreeSet<PathBuf>,
    tree: Tree,
    /// Files of the commit that are different or gone.
    changed: Names,
    staged: Names,
    ignored: Names,
    own: Names,
    /// What the second look has found: names whose bytes are not those of the commit.
    wrong: Vec<Vec<u8>>,
    /// The words of `git status`.
    status: Vec<Vec<u8>>,
}

/// What the commit has.
#[derive(Debug, Default, PartialEq)]
struct Tree {
    files: Names,
    /// Every folder above one of them.
    folders: Names,
    /// The places of submodules. Their folders are empty in each copy.
    modules: Names,
}

impl Answer {
    fn read(bytes: &[u8]) -> SandyardResult<Self> {
        let unclear = || refuse("Git gave no clear answer about the copy for the test.");
        let records = bytes.strip_suffix(b"Z\0").ok_or_else(unclear)?;
        let mut answer = Self::default();
        for record in records.split_inclusive(|b| *b == 0) {
            let record = record.strip_suffix(&[0]).ok_or_else(unclear)?;
            let (letter, rest) = record.split_first().ok_or_else(unclear)?;
            let text = || std::str::from_utf8(rest).map_err(|_| unclear());
            let number = || text()?.parse().map_err(|_| unclear());
            // Git ends the name of a folder with a slash.
            let name = || rest.strip_suffix(b"/").unwrap_or(rest).to_vec();
            match letter {
                b'C' => answer.commit = text()?.into(),
                b'M' => answer.commits = number()?,
                b'B' => answer.elsewhere = number()?,
                b'G' => answer.ignores = Some(number()?),
                b'P' => drop(
                    answer
                        .since
                        .insert(PathBuf::from(OsString::from_vec(rest.into()))),
                ),
                b'T' => answer.tree.add(rest).ok_or_else(unclear)?,
                b'D' => drop(answer.changed.insert(rest.into())),
                b'S' => drop(answer.staged.insert(rest.into())),
                b'I' => drop(answer.ignored.insert(name())),
                b'O' => drop(answer.own.insert(name())),
                b'X' => answer.wrong.push(rest.into()),
                b'L' => answer.status.push(rest.into()),
                _ => return Err(unclear()),
            }
        }
        Ok(answer)
    }
}

impl Tree {
    /// `MODE TYPE NUMBER`, a tab and the name.
    fn add(&mut self, entry: &[u8]) -> Option<()> {
        let tab = entry.iter().position(|b| *b == b'\t')?;
        let name = &entry[tab + 1..];
        for above in ancestors(name).skip(1) {
            if !self.folders.insert(above.into()) {
                break;
            }
        }
        match entry.starts_with(b"160000 ") {
            true => self.modules.insert(name.into()),
            false => self.files.insert(name.into()),
        };
        Some(())
    }
}

/// The name itself, and then each folder above it.
pub(super) fn ancestors(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(name), |name| {
        let slash = name.iter().rposition(|b| *b == b'/')?;
        Some(&name[..slash])
    })
}

pub(super) fn is_under(names: &Names, name: &[u8]) -> bool {
    ancestors(name).any(|above| names.contains(above))
}

/// What [`make`] knows so far.
struct Made {
    commit: String,
    commits: u64,
    elsewhere: u64,
    ignores: Option<u64>,
    since: Option<BTreeSet<PathBuf>>,
    left_out: LeftOut,
    ignored: Amount,
    hidden: Hidden,
    packages: Vec<Package>,
    skipped: Vec<Skipped>,
    from_base: Option<FromBase>,
    facts: Option<Facts>,
}

impl Made {
    fn finish(self, base: String, wanted: Option<&Wanted>) -> SandyardResult<CopyWithWorth> {
        let copy = TestCopy {
            commit: self.commit,
            base,
            commits: self.commits,
            commits_elsewhere: self.elsewhere,
            changed_ignores: self.ignores,
            left_out: self.left_out,
            ignored: self.ignored,
            hidden: self.hidden,
            packages: self.packages,
            skipped: self.skipped,
            from_base: self.from_base,
            facts: self.facts.ok_or_else(|| refuse("No state of the yard."))?,
        };
        let worth = Worth::for_test(&copy, self.since.as_ref(), wanted)?.to_wire();
        Ok(CopyWithWorth { copy, worth })
    }
}

fn check_list_size(bytes: usize) -> SandyardResult<()> {
    if bytes > MAX_ANSWER as usize {
        let reason = "The list of files for the test is too long.";
        let hint = "Ignored packages count too, so remove unneeded packages in the yard.";
        return Err(refuse(reason).with_hint(hint));
    }
    Ok(())
}

/// A forced checkout can remove a whole folder or replace a file with a folder.
/// Keep the names in one bounded list until we have the verified tree of the commit.
fn before_checkout(job: &Job<'_>) -> SandyardResult<Vec<u8>> {
    let copy = open_checked_dir(job.folder, Path::new(COPY))?;
    let mut names = Vec::new();
    let mut visit = |path: &Path, _: &File, _: &File, info: &Metadata| {
        left(job.end)?;
        if path == Path::new(".git") {
            return Ok(false);
        }
        if !info.is_dir() {
            let name = path.as_os_str().as_bytes();
            check_list_size(names.len() + name.len() + 1)?;
            names.extend_from_slice(name);
            names.push(0);
        }
        Ok(true)
    };
    let copy = File::from(copy.into_fd());
    work::walk(&copy, &mut PathBuf::new(), 0, &mut visit)?;
    Ok(names)
}

/// Brings the duplicate back to the last commit, and looks again.
fn clean(
    job: &Job,
    meta: &CopyMetadata,
    wanted: Option<&Wanted>,
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
) -> SandyardResult<Made> {
    let base = &*meta.base_commit;
    // What the owner has given to the copy is no work of the agent, and neither are the commits that
    // Sandyard has made there.
    let owned = [&meta.base_commit].into_iter();
    let owned = owned.chain(&meta.given).chain(&meta.offers);
    let owned: Vec<_> = owned.map(String::as_str).collect();
    let words = [base, &owned.join(" "), &meta.taken_over.join("\n")];
    let before = before_checkout(job)?;
    let first = job.script("clean", "", words, None)?;
    after(Step::Restored)?;
    let duplicate = open_checked_dir(job.folder, Path::new(COPY))?;
    let duplicate = File::from(duplicate.as_fd().try_clone_to_owned().map_err(error)?);

    let mut asked = vec![];
    folders_with_a_list(
        &duplicate,
        &mut PathBuf::new(),
        0,
        &first,
        false,
        &mut asked,
    )?;
    let own = match asked.is_empty() {
        true => Names::new(),
        false => {
            let names: Vec<_> = asked.iter().flat_map(|name| [name, &b"\0"[..]]).collect();
            let names = memory(&names.concat()).map_err(error)?;
            job.script("own", "", [""; 3], Some(names))?.own
        }
    };
    let mut sweep = Sweep::new(&first, &own, &before)?;
    drop(before);
    sweep.folder(&duplicate, &mut PathBuf::new(), 0)?;
    after(Step::Swept)?;

    // The agent's committed ignore lists decided which packages came along. Verify
    // those decisions independently before the owner's files can change the lists.
    let look = || job.script("look", &first.commit, [""; 3], None);
    let mut checked = Names::new();
    if (!sweep.kept.is_empty() || !sweep.kept_own.is_empty())
        && wanted.is_some_and(|files| files.touches_ignores(&first.tree.files))
    {
        checked = look_again(&duplicate, &first, &sweep, &look()?, None, checked)?;
    }
    let from_base = match wanted {
        Some(wanted) => {
            let words = [&*wanted.attributes, "", ""];
            let wrong = job
                .script("take", &wanted.tree, words, Some(wanted.pack()?))?
                .wrong;
            let taken = from_base::take_away(wanted, &duplicate, &sweep.ours)?;
            sweep.forget(&taken, wanted);
            job.script("put", &wanted.tree, words, None)?;
            after(Step::FromBase)?;
            let left = job.script("compare", &wanted.tree, words, None)?.wrong;
            if let Some(name) = left.first() {
                return Err(refuse(format!(
                    "{} in the copy for the test is not the file of your base commit.",
                    crate::report::quoted_name(name, 300)
                )));
            }
            wanted.is_all(&duplicate)?;
            let changed = wrong.into_iter().collect();
            Some(wanted.report(&taken, &changed, &first.tree.files))
        }
        None => None,
    };

    look_again(&duplicate, &first, &sweep, &look()?, wanted, checked)?;

    let Sweep {
        removed,
        ignored,
        hidden,
        ..
    } = sweep;
    let changed = first.staged.union(&first.changed);
    let changed = changed.filter(|name| first.tree.files.contains(*name));
    let since = first.ignores.map(|_| first.since);
    Ok(Made {
        left_out: LeftOut {
            changed: changed.count() as u64,
            new: removed.len() as u64,
        },
        commit: first.commit,
        commits: first.commits,
        elsewhere: first.elsewhere,
        ignores: first.ignores,
        since,
        ignored,
        hidden,
        packages: vec![],
        skipped: vec![],
        from_base,
        facts: None,
    })
}

/// Each entry of a folder, with its open handle. It follows no link and leaves no disk.
pub(super) fn each_entry(
    dir: &File,
    path: &mut PathBuf,
    depth: usize,
    each: &mut dyn FnMut(&OsStr, &mut PathBuf, &File, &Metadata) -> SandyardResult<()>,
) -> SandyardResult<()> {
    if depth > work::MAX_DEPTH {
        return Err(wrong_place(path, "It lies too deep."));
    }
    let disk = dir.metadata().map_err(error)?.dev();
    for name in work::entries(dir).map_err(|e| wrong_place(path, &e.message))? {
        path.push(&name);
        let entry = open_in_root(dir, Path::new(&name));
        let entry = entry.map_err(|e| wrong_place(path, &e.to_string()))?;
        let info = entry.metadata().map_err(error)?;
        if info.dev() != disk {
            return Err(wrong_place(path, "Another disk begins there."));
        }
        each(&name, path, &entry, &info)?;
        path.pop();
    }
    Ok(())
}

pub(super) fn wrong_place(path: &Path, what: &str) -> Refusal {
    let path = crate::report::quoted_name(path.as_os_str().as_bytes(), 300);
    refuse(format!("{path} in the copy for the test: {what}"))
}

fn is_top_git(depth: usize, name: &OsStr) -> bool {
    depth == 0 && name == ".git"
}

/// The folders that have no file of the commit and a `.gitignore` of their own. Git then says which of
/// them hide themselves.
fn folders_with_a_list(
    dir: &File,
    path: &mut PathBuf,
    depth: usize,
    first: &Answer,
    is_new: bool,
    found: &mut Vec<Vec<u8>>,
) -> SandyardResult<()> {
    each_entry(dir, path, depth, &mut |name, path, entry, info| {
        let bytes = path.as_os_str().as_bytes();
        if !info.is_dir() {
            if is_new && name == ".gitignore" && info.is_file() && found.len() < MAX_ASKED {
                found.extend(ancestors(bytes).nth(1).map(Into::into));
            }
            return Ok(());
        }
        if name == ".git" || first.ignored.contains(bytes) || first.tree.modules.contains(bytes) {
            return Ok(());
        }
        let is_new = !first.tree.folders.contains(bytes);
        folders_with_a_list(entry, path, depth + 1, first, is_new, found)
    })
}

/// Takes away what does not come along, and counts everything.
struct Sweep<'a> {
    first: &'a Answer,
    own: &'a Names,
    /// Where nobody in a yard can write. What is there and in no commit comes from Sandyard.
    ours: Vec<PathBuf>,
    /// The names that came along: whole folders and single files.
    kept: Names,
    kept_own: Names,
    /// The files that did not.
    removed: Names,
    ignored: Amount,
    hidden: Hidden,
    /// The folders that Git has made for the owner's files. Nothing of the agent's lies in them.
    made: Names,
}

impl<'a> Sweep<'a> {
    fn new(first: &'a Answer, own: &'a Names, before: &[u8]) -> SandyardResult<Self> {
        let ours = wall::protected_paths_for_run(None)?.into_iter();
        let ours = ours.filter(|place| place.root == ProtectedRoot::Copy);
        let ours: Vec<_> = ours.map(|place| place.relative_path).collect();
        // A submodule in the index is no file, but a file in its place on disk is.
        // Strike out any files we find in packages that come along.
        let staged = first.staged.difference(&first.tree.modules);
        let files = before.split(|b| *b == 0).filter(|name| !name.is_empty());
        let removed = files.chain(staged.map(Vec::as_slice)).filter(|name| {
            let path = Path::new(OsStr::from_bytes(name));
            !first.tree.files.contains(*name) && !ours.iter().any(|place| path.starts_with(place))
        });
        Ok(Self {
            first,
            own,
            removed: removed.map(<[u8]>::to_vec).collect(),
            ours,
            kept: Names::new(),
            kept_own: Names::new(),
            ignored: Amount::default(),
            hidden: Hidden::default(),
            made: Names::new(),
        })
    }

    /// What was in the places of the owner's files did not come along after all.
    fn forget(&mut self, taken: &from_base::Taken, wanted: &Wanted) {
        for (names, files) in [(&taken.files, 1), (&taken.folders, 0)] {
            for (name, bytes) in names {
                let total = match (is_under(&self.kept_own, name), is_under(&self.kept, name)) {
                    (true, _) => &mut self.hidden.amount,
                    (false, true) => &mut self.ignored,
                    (false, false) => continue,
                };
                total.files = total.files.saturating_sub(files);
                total.bytes = total.bytes.saturating_sub(*bytes);
            }
        }
        for name in self.kept_own.iter().filter(|name| wanted.is_in(name)) {
            self.hidden.folders -= 1;
            let name = escape_untrusted(name, 180);
            self.hidden.names.retain(|shown| *shown != name);
        }
        self.kept.retain(|name| !wanted.is_in(name));
        self.kept_own.retain(|name| !wanted.is_in(name));
        self.made.extend(taken.made.iter().cloned());
    }

    /// Returns whether anything in the folder stays.
    fn folder(&mut self, dir: &File, path: &mut PathBuf, depth: usize) -> SandyardResult<bool> {
        let mut stays = false;
        each_entry(dir, path, depth, &mut |name, path, entry, info| {
            if is_top_git(depth, name) {
                return Ok(());
            }
            stays |= self.entry(dir, name, path, depth, entry, info)?;
            Ok(())
        })?;
        Ok(stays)
    }

    fn entry(
        &mut self,
        dir: &File,
        name: &OsStr,
        path: &mut PathBuf,
        depth: usize,
        entry: &File,
        info: &Metadata,
    ) -> SandyardResult<bool> {
        let bytes = path.as_os_str().as_bytes().to_vec();
        let tree = &self.first.tree;
        if tree.files.contains(&bytes) {
            // The second look compares it.
            return Ok(true);
        }
        if tree.modules.contains(&bytes) {
            if info.is_dir() {
                self.empty(entry, path, depth + 1)?;
            }
            return Ok(true);
        }
        let is_own = self.own.contains(&bytes);
        if is_own || self.first.ignored.contains(&bytes) {
            let mut amount = Amount::default();
            Self::count(&self.ours, path, depth, entry, info, &mut |path, info| {
                amount.add(info);
                if !info.is_dir() {
                    self.removed.remove(path.as_os_str().as_bytes());
                }
            })?;
            let total = match is_own {
                true => &mut self.hidden.amount,
                false => &mut self.ignored,
            };
            total.files += amount.files;
            total.bytes += amount.bytes;
            if is_own {
                self.hidden.folders += 1;
                if self.hidden.names.len() < MAX_NAMES {
                    self.hidden.names.push(escape_untrusted(&bytes, 180));
                }
                self.kept_own.insert(bytes);
            } else {
                self.kept.insert(bytes);
            }
            return Ok(true);
        }
        let is_folder_of_commit = tree.folders.contains(&bytes);
        // Git never shows what lies in a folder with this name.
        if info.is_dir() && name != ".git" {
            let stays = self.folder(entry, path, depth + 1)?;
            if stays || is_folder_of_commit {
                return Ok(true);
            }
        }
        self.remove(dir, name, path, depth, entry, info)?;
        Ok(false)
    }

    fn empty(&mut self, dir: &File, path: &mut PathBuf, depth: usize) -> SandyardResult<()> {
        each_entry(dir, path, depth, &mut |name, path, entry, info| {
            self.remove(dir, name, path, depth, entry, info)
        })
    }

    fn remove(
        &mut self,
        dir: &File,
        name: &OsStr,
        path: &mut PathBuf,
        depth: usize,
        entry: &File,
        info: &Metadata,
    ) -> SandyardResult<()> {
        Self::count(&self.ours, path, depth, entry, info, &mut |path, info| {
            if !info.is_dir() {
                self.removed.insert(path.as_os_str().as_bytes().to_vec());
            }
        })?;
        // The agent can have taken away the right to write there.
        let mode = dir.metadata().map_err(error)?.mode();
        if mode & 0o300 != 0o300 {
            let mode = Permissions::from_mode(mode & 0o7777 | 0o700);
            fs::set_permissions(pinned(dir), mode).map_err(error)?;
        }
        remove_child(dir, Path::new(name)).map_err(|e| wrong_place(path, &e.message))
    }

    /// Calls `each` for this entry and all below it except Sandyard's own.
    fn count(
        ours: &[PathBuf],
        path: &mut PathBuf,
        depth: usize,
        entry: &File,
        info: &Metadata,
        each: &mut dyn FnMut(&Path, &Metadata),
    ) -> SandyardResult<()> {
        if !ours.iter().any(|place| path.starts_with(place)) {
            each(path, info);
        }
        if info.is_dir() {
            each_entry(entry, path, depth + 1, &mut |_, path, entry, info| {
                Self::count(ours, path, depth + 1, entry, info, each)
            })?;
        }
        Ok(())
    }
}

/// Goes through the duplicate once more, with what Git says about it now. The places of the owner's files are
/// not the commit of the agent, and [`clean`] has compared them already.
fn look_again(
    duplicate: &File,
    first: &Answer,
    sweep: &Sweep,
    second: &Answer,
    wanted: Option<&Wanted>,
    checked: Names,
) -> SandyardResult<Names> {
    let is_other = |name: &[u8]| wanted.is_some_and(|wanted| wanted.covers(name));
    let differs = |name: &[u8]| {
        let name = crate::report::quoted_name(name, 300);
        Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("The copy for the test is not the commit {}: {name}.", first.commit),
        )
        .with_hint(
            "The second look found a difference that the first one should have taken away. The history in \
             the agent's copy can be damaged: `git fsck` in the yard says so. No test has started.",
        )
    };
    if let Some(name) = second.wrong.iter().find(|name| !is_other(name)) {
        return Err(differs(name));
    }
    if second.tree != first.tree {
        return Err(differs(b"the list of files"));
    }
    // Only an untracked entry already verified as ignored can have become visible.
    // The walk below also requires that the sweep kept it.
    let was_ignored = |name: &[u8]| is_under(&checked, name);
    let mut ignored = Names::new();
    for line in &second.status {
        match line.strip_prefix(b"!! ") {
            Some(name) => ignored.insert(name.strip_suffix(b"/").unwrap_or(name).into()),
            None if line.strip_prefix(b"?? ").is_some_and(was_ignored) => true,
            // Git reads a file of the commit with its attributes, and can read other bytes than those
            // of the commit from one that has exactly the bytes that it writes. The script has compared
            // the bytes and the mode of each file of the commit already, in `second.wrong`.
            None if line
                .strip_prefix(b" M ")
                .is_some_and(|name| second.tree.files.contains(name)) =>
            {
                true
            }
            // A file that Git shows, so it is in no commit and no list names it.
            None if line.get(3..).is_some_and(is_other) => true,
            None => return Err(differs(line.get(3..).unwrap_or(line))),
        };
    }
    ignored.extend(checked);
    let mut above = Names::new();
    for name in sweep.kept.iter().chain(&sweep.kept_own) {
        above.extend(ancestors(name).skip(1).map(<[u8]>::to_vec));
    }
    let known = Known {
        tree: &second.tree,
        kept: &sweep.kept,
        own: &sweep.kept_own,
        made: &sweep.made,
        above,
        ignored,
        wanted,
    };
    match known.unknown(duplicate, &mut PathBuf::new(), 0)? {
        Some(name) => Err(differs(&name)),
        None => Ok(known.ignored),
    }
}

struct Known<'a> {
    tree: &'a Tree,
    kept: &'a Names,
    own: &'a Names,
    made: &'a Names,
    /// The folders above what came along.
    above: Names,
    /// What Git says now.
    ignored: Names,
    wanted: Option<&'a Wanted>,
}

impl Known<'_> {
    /// The first entry that should not be there.
    fn unknown(
        &self,
        dir: &File,
        path: &mut PathBuf,
        depth: usize,
    ) -> SandyardResult<Option<Vec<u8>>> {
        let mut found = None;
        each_entry(dir, path, depth, &mut |name, path, entry, info| {
            let bytes = path.as_os_str().as_bytes();
            let is_in = self.wanted.is_some_and(|wanted| wanted.is_in(bytes));
            if found.is_some() || is_top_git(depth, name) || is_in {
                return Ok(());
            }
            let is_above = self.wanted.is_some_and(|wanted| wanted.is_above(bytes));
            // What came along is not looked at, except a folder on the way to the owner's files and
            // everything in a folder that Git has made for them.
            let is_made = is_under(self.made, bytes);
            let is_way = is_above && info.is_dir();
            if !is_made && !is_way && is_under(self.own, bytes) {
                return Ok(());
            }
            // A folder without any file is nothing to Git, so there it says nothing.
            let is_kept = !is_made && is_under(self.kept, bytes);
            let is_right = match info.is_dir() {
                _ if !is_way && is_kept && is_under(&self.ignored, bytes) => return Ok(()),
                true => {
                    is_kept
                        || self.tree.folders.contains(bytes)
                        || self.tree.modules.contains(bytes)
                        || self.above.contains(bytes)
                        || is_above
                }
                false => self.tree.files.contains(bytes) && !is_above,
            };
            found = match (is_right, info.is_dir()) {
                (false, _) => Some(bytes.to_vec()),
                (true, true) => self.unknown(entry, path, depth + 1)?,
                (true, false) => None,
            };
            Ok(())
        })?;
        Ok(found)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::handover::fixtures::{git_program, test_git};
    use crate::nono::KeptNono;
    use crate::types::SafeGitOutput;
    use crate::update::tests::{Case, git, make as commit, tree};
    use crate::yards;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    /// The script with a folder of its own in the place of `/tmp`, which no other test may see.
    pub(super) fn without_walls(
        duplicate: &Path,
        mut command: Vec<OsString>,
        input: File,
        scratch: &Path,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        let own = scratch.join("tmp");
        let _ = fs::remove_dir_all(&own);
        fs::create_dir_all(&own).unwrap();
        for word in &mut command {
            if let Some(script) = word.to_str().filter(|word| word.contains("/tmp/")) {
                let place = format!("{}/", own.display());
                *word = script.replace("/tmp/", &place).into();
            }
        }
        let _guard = yards::FORK_GUARD.read().unwrap();
        let mut run = Command::new(&command[0]);
        let run = run.args(&command[1..]).current_dir(duplicate).stdin(input);
        let output = run.output().unwrap();
        Ok(SafeGitOutput {
            status_code: output.status.code().unwrap(),
            stdout: read(&mut &output.stdout[..])?,
            stderr: output.stderr,
        })
    }

    /// The folder for the test, beside the yards.
    pub(in crate::test) fn folder(case: &Case) -> PathBuf {
        let folder = case
            .spec
            .paths
            .yards_dir
            .with_file_name("tests")
            .join("run");
        crate::folders::ensure_private_dir(&folder).unwrap();
        folder
    }

    pub(in crate::test) fn make_until(
        case: &Case,
        after: &mut dyn FnMut(Step) -> SandyardResult<()>,
    ) -> SandyardResult<TestCopy> {
        make_with(case, &[], after)
    }

    pub(in crate::test) fn make_with(
        case: &Case,
        from_base: &[Vec<u8>],
        after: &mut dyn FnMut(Step) -> SandyardResult<()>,
    ) -> SandyardResult<TestCopy> {
        let spec = &case.spec;
        let binary: KeptNono = work::tests::no_walls();
        let yard = (&spec.paths, &spec.project, &spec.layout, &case.lock);
        let limits = &spec.effective_rules.rules.limits;
        fs::create_dir_all(&spec.paths.runtime_dir).unwrap();
        make(yard, limits, &binary, &folder(case), from_base, after)
    }

    #[track_caller]
    pub(in crate::test) fn made(case: &Case) -> TestCopy {
        let made = make_until(case, &mut |_| Ok(())).unwrap();
        println!("{made:#?}");
        made
    }

    /// The names in the duplicate without `.git`, folders with a slash.
    fn names(case: &Case) -> Vec<String> {
        let all = tree(&folder(case).join(COPY)).into_keys();
        let all = all.filter(|path| !path.starts_with(".git") && path != Path::new(""));
        let copy = folder(case).join(COPY);
        let shown = all.map(|path| {
            let is_dir = fs::symlink_metadata(copy.join(&path)).unwrap().is_dir();
            format!("{}{}", path.display(), if is_dir { "/" } else { "" })
        });
        let mut shown: Vec<_> = shown.collect();
        shown.sort();
        shown
    }

    pub(in crate::test) fn write(path: PathBuf, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Everything of the yard but the times.
    fn state(case: &Case) -> std::collections::BTreeMap<PathBuf, (u32, Vec<u8>)> {
        tree(&case.spec.layout.yard_dir)
    }

    #[test]
    fn a_staged_file_is_left_out_only_if_it_did_not_come_along() {
        let case = Case::new();
        let copy = case.copy();
        for name in ["new.log", "build/tool", ".venv/lib"] {
            write(copy.join(name), "new\n");
            git(copy, &["add", "-f", name]);
        }
        write(copy.join(".venv/.gitignore"), "*\n");
        let test = made(&case);
        assert_eq!(test.ignored.files, 2);
        assert_eq!(test.hidden.amount.files, 2);
        assert_eq!(test.left_out.new, 0);
        let duplicate = folder(&case).join(COPY);
        for name in ["new.log", "build/tool", ".venv/lib"] {
            assert_eq!(fs::read(duplicate.join(name)).unwrap(), b"new\n");
            fs::remove_file(copy.join(name)).unwrap();
        }
        fs::remove_dir_all(folder(&case)).unwrap();
        assert_eq!(made(&case).left_out.new, 3);
    }

    #[test]
    fn all_stashes_count_once_even_if_the_latest_is_on_the_branch() {
        let case = Case::new();
        let copy = case.copy();
        for text in ["first\n", "second\n"] {
            write(copy.join("file"), text);
            git(copy, &["add", "file"]);
            git(copy, &["stash", "push", "-q"]);
        }
        assert_eq!(git(copy, &["stash", "list"]).lines().count(), 2);
        assert_eq!(made(&case).commits_elsewhere, 4);
        fs::remove_dir_all(folder(&case)).unwrap();
        git(copy, &["merge", "-q", "refs/stash"]);
        assert_eq!(made(&case).commits_elsewhere, 2);
    }

    #[test]
    fn an_unstaged_file_in_the_way_of_a_folder_counts_as_left_out() {
        for name in ["src.tmp", "src"] {
            let case = Case::new();
            let copy = case.copy();
            commit(copy, "src/lib", "tracked\n");
            fs::remove_dir_all(copy.join("src")).unwrap();
            write(copy.join(name), "new\n");
            let test = made(&case);
            let duplicate = folder(&case).join(COPY);
            assert_eq!(fs::read(duplicate.join("src/lib")).unwrap(), b"tracked\n");
            assert_eq!(fs::read(copy.join(name)).unwrap(), b"new\n");
            assert_eq!(test.left_out, LeftOut { changed: 1, new: 1 }, "{name}");
        }
    }

    fn folder_in_the_way(link: bool) {
        for (name, staged) in [("config.d", false), ("config", true), ("config", false)] {
            let case = Case::new();
            let copy = case.copy();
            if link {
                symlink("file", copy.join("config")).unwrap();
                git(copy, &["add", "config"]);
                git(copy, &["commit", "-qm", "A link"]);
            } else {
                commit(copy, "config", "tracked\n");
            }
            fs::remove_file(copy.join("config")).unwrap();
            let dir = copy.join(name);
            write(dir.join("sub/-a\nb"), "new\n");
            symlink("../module", dir.join("link")).unwrap();
            if staged {
                git(copy, &["add", "--all"]);
            }
            let test = made(&case);
            let restored = folder(&case).join(COPY).join("config");
            if link {
                assert_eq!(fs::read_link(restored).unwrap(), Path::new("file"));
            } else {
                assert_eq!(fs::read(restored).unwrap(), b"tracked\n");
            }
            assert_eq!(fs::read(dir.join("sub/-a\nb")).unwrap(), b"new\n");
            assert!(dir.join("link").is_symlink());
            assert_eq!(
                test.left_out,
                LeftOut { changed: 1, new: 2 },
                "{name} {staged}"
            );
        }
    }

    #[test]
    fn a_folder_in_the_way_of_a_file_counts_as_left_out() {
        folder_in_the_way(false);
    }

    #[test]
    fn a_folder_in_the_way_of_a_link_counts_as_left_out() {
        folder_in_the_way(true);
    }

    #[test]
    fn a_file_in_the_way_of_a_submodule_counts_as_left_out() {
        for name in ["module.tmp", "module"] {
            let case = Case::new();
            let copy = case.copy();
            fs::remove_dir(copy.join("module")).unwrap();
            write(copy.join(name), "new\n");
            let test = made(&case);
            assert_eq!(
                Case::names(&folder(&case).join(COPY).join("module")),
                [""; 0]
            );
            assert_eq!(fs::read(copy.join(name)).unwrap(), b"new\n");
            assert_eq!(test.left_out, LeftOut { changed: 0, new: 1 }, "{name}");
        }
    }

    #[test]
    fn a_link_in_the_way_is_counted_without_following_it() {
        let case = Case::new();
        let copy = case.copy();
        commit(copy, "src/sub/file", "tracked\n");
        fs::remove_dir_all(copy.join("src")).unwrap();
        write(copy.join("build/sub/file/ignored"), "package\n");
        symlink("build", copy.join("src")).unwrap();
        let test = made(&case);
        let duplicate = folder(&case).join(COPY);
        assert_eq!(
            fs::read(duplicate.join("src/sub/file")).unwrap(),
            b"tracked\n"
        );
        assert_eq!(test.ignored.files, 1);
        assert_eq!(test.left_out, LeftOut { changed: 1, new: 1 });
    }

    #[test]
    fn the_file_list_limit_names_ignored_packages() {
        let limit = 64 << 20;
        check_list_size(limit).unwrap();
        let e = check_list_size(limit + 1).unwrap_err();
        assert_eq!(e.message, "The list of files for the test is too long.");
        let hint = e.hint.unwrap();
        assert!(hint.contains("Ignored packages count too"), "{hint}");
        assert!(hint.contains("remove unneeded packages"), "{hint}");
        assert!(hint.contains("in the yard"), "{hint}");
    }

    #[test]
    fn a_stash_that_git_cannot_list_has_a_reason() {
        let case = Case::new();
        let copy = case.copy();
        write(copy.join("file"), "new\n");
        git(copy, &["stash", "push", "-q"]);
        git(copy, &["config", "log.date", "unknown-date"]);
        let e = make_until(&case, &mut |_| Ok(())).unwrap_err();
        let why = e.message.lines().last();
        assert_eq!(why, Some("Git could not list the stashes."), "{e}");
    }

    #[test]
    fn an_empty_commit_has_a_reason() {
        let case = Case::new();
        let copy = case.copy();
        git(copy, &["rm", "-q", "-r", "--cached", "."]);
        git(copy, &["commit", "-qm", "No files"]);
        let e = make_until(&case, &mut |_| Ok(())).unwrap_err();
        assert!(e.message.contains("The last commit has no files."), "{e}");
    }

    #[test]
    fn a_converted_file_may_start_with_a_dash() {
        let case = Case::new();
        let copy = case.copy();
        commit(copy, ".gitattributes", "*.txt text eol=crlf\n");
        commit(copy, "-odd.txt", "line\n");
        made(&case);
        let duplicate = folder(&case).join(COPY);
        assert_eq!(fs::read(duplicate.join("-odd.txt")).unwrap(), b"line\r\n");
    }

    #[test]
    fn a_test_gets_the_last_commit_and_what_a_committed_list_names() {
        let case = Case::new();
        let copy = case.copy();
        commit(copy, "src/lib", "good\n");
        commit(copy, "src/run", "run\n");
        let head = commit(copy, "win.txt", "one\n");
        // Control: a duplicate without any of the agent's tricks has just the commit.
        let plain = made(&case);
        assert_eq!((&plain.commit, plain.commits), (&head, 3));
        assert_eq!(plain.left_out, LeftOut::default());
        assert_eq!((plain.ignored, plain.hidden), Default::default());
        let of_the_commit = [
            ".gitignore",
            "file",
            "module/",
            "src/",
            "src/lib",
            "src/run",
            "win.txt",
        ];
        assert_eq!(names(&case), of_the_commit);
        fs::remove_dir_all(folder(&case)).unwrap();

        // Changed, staged, deleted, and one that Git was told not to show.
        fs::write(copy.join("file"), "changed\n").unwrap();
        fs::write(copy.join("src/lib"), "staged\n").unwrap();
        git(copy, &["add", "src/lib"]);
        fs::write(copy.join("src/run"), "marked\n").unwrap();
        git(copy, &["update-index", "--assume-unchanged", "src/run"]);
        fs::remove_file(copy.join("win.txt")).unwrap();
        git(copy, &["update-index", "--skip-worktree", "win.txt"]);
        // New, also in the private list, in a list that is in no commit, where Git never looks, and staged.
        write(copy.join("new"), "new");
        write(copy.join("private"), "private");
        write(copy.join(".git/info/exclude"), "/private\n");
        write(copy.join("src/part/hidden"), "hidden");
        write(copy.join("src/.gitignore"), "part/\n.gitignore\n");
        write(copy.join("src/.git/hidden"), "hidden");
        write(copy.join("staged"), "staged");
        git(copy, &["add", "staged"]);
        fs::remove_file(copy.join("staged")).unwrap();
        fs::create_dir_all(copy.join("empty/deep")).unwrap();
        write(copy.join("module/file"), "in a submodule");
        write(copy.join("nest/inner"), "nested");
        git(&copy.join("nest"), &["init", "-q", "--template="]);
        // What comes along, also with a list and a repository of its own inside.
        write(copy.join("build/deep/result"), "built");
        write(copy.join("build/part/.git/config"), "[core]\n");
        write(copy.join("build/part/.gitignore"), "*\n!result\n");
        fs::create_dir_all(copy.join("build/empty")).unwrap();
        write(copy.join("fresh/one.log"), "log");
        write(copy.join("fresh/two"), "new");
        write(copy.join(".venv/.gitignore"), "# made by uv\n*\n");
        write(copy.join(".venv/bin/python"), "python");
        symlink("/nowhere", copy.join(".venv/lib64")).unwrap();
        // Sandyard's own does not count.
        write(copy.join(".mcp.json"), "");
        fs::create_dir_all(copy.join(".claude")).unwrap();
        let before = state(&case);

        let test = made(&case);
        let mut expected: Vec<_> = of_the_commit.map(str::to_owned).into();
        expected.extend(
            [
                ".venv/",
                ".venv/.gitignore",
                ".venv/bin/",
                ".venv/bin/python",
                ".venv/lib64",
                "build/",
                "build/deep/",
                "build/deep/result",
                "build/empty/",
                "build/part/",
                "build/part/.git/",
                "build/part/.git/config",
                "build/part/.gitignore",
                "fresh/",
                "fresh/one.log",
            ]
            .map(str::to_owned),
        );
        expected.sort();
        assert_eq!(names(&case), expected);
        let duplicate = folder(&case).join(COPY);
        let read = |name: &str| fs::read_to_string(duplicate.join(name)).unwrap();
        assert_eq!(
            (read("file"), read("src/lib")),
            ("one\n".into(), "good\n".into())
        );
        assert_eq!(
            (read("src/run"), read("win.txt")),
            ("run\n".into(), "one\n".into())
        );
        assert_eq!(test.commit, head);
        assert_eq!(test.left_out.changed, 4);
        // new, private, src/part/hidden, src/.gitignore, src/.git/hidden, staged, module/file, fresh/two and
        // the files of the repository inside.
        let nested = tree(&copy.join("nest"));
        let nested = nested
            .keys()
            .filter(|path| copy.join("nest").join(path).is_file());
        assert_eq!(test.left_out.new, 8 + nested.count() as u64);
        assert_eq!(test.ignored.files, 4);
        assert_eq!((test.hidden.folders, test.hidden.amount.files), (1, 3));
        assert_eq!(test.hidden.names, [".venv"]);

        // The Git of the test sees a clean project, and nothing of the agent's settings.
        assert_eq!(git(&duplicate, &["rev-parse", "HEAD"]), head);
        assert_eq!(git(&duplicate, &["status", "--porcelain"]), "");
        assert!(!duplicate.join(".git/info").exists());
        // Nothing in the yard has changed, and the hidden files are still there.
        assert_eq!(state(&case), before);
        assert!(copy.join("private").exists() && copy.join("src/part/hidden").exists());
    }

    /// An attribute for all names does not change a link or a submodule. Only files have such bytes.
    #[test]
    fn an_attribute_for_every_name_leaves_links_and_submodules_alone() {
        let case = Case::new();
        let copy = case.copy();
        write(copy.join(".gitattributes"), "* text eol=crlf\n");
        write(copy.join("win.txt"), "one\n");
        symlink("win.txt", copy.join("a-link")).unwrap();
        git(copy, &["add", ".gitattributes", "win.txt", "a-link"]);
        let module = format!("160000,{},a-module", "1".repeat(40));
        git(copy, &["update-index", "--add", "--cacheinfo", &module]);
        // A name that looks like an option. After the key, Git takes none any more.
        git(copy, &["config", "--", "user.name", "--unset"]);
        git(
            copy,
            &["commit", "-qm", "Everything with the ends of Windows"],
        );
        made(&case);
        let duplicate = folder(&case).join(COPY);
        assert_eq!(fs::read(duplicate.join("win.txt")).unwrap(), b"one\r\n");
        let link = fs::read_link(duplicate.join("a-link")).unwrap();
        assert_eq!(link, Path::new("win.txt"));
        assert_eq!(Case::names(&duplicate.join("a-module")), [""; 0]);
        assert_eq!(
            git(
                &duplicate,
                &["config", "--file", ".git/config", "user.name"]
            )
            .trim(),
            "--unset"
        );
    }

    #[test]
    fn hooks_and_filters_of_the_agent_do_not_run_and_do_not_come_along() {
        let case = Case::new();
        let copy = case.copy();
        write(
            copy.join(".gitattributes"),
            "* filter=planted\nwin.txt text eol=crlf\n",
        );
        write(copy.join("win.txt"), "one\ntwo\n");
        git(copy, &["add", "."]);
        git(copy, &["commit", "-qm", "Attributes"]);
        let ran = case.copy().with_file_name("ran");
        let run = format!("touch '{}'; cat", ran.display());
        for (key, value) in [
            ("filter.planted.clean", &*run),
            ("filter.planted.smudge", &run),
            ("filter.planted.required", "true"),
            ("core.fsmonitor", &run),
            ("core.hooksPath", "hooks"),
        ] {
            git(copy, &["config", key, value]);
        }
        write(
            copy.join("hooks/post-checkout"),
            &format!("#!/bin/sh\n{run}\n"),
        );
        fs::set_permissions(
            copy.join("hooks/post-checkout"),
            Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(copy.join("file"), "changed\n").unwrap();
        assert!(!ran.exists());
        let test = made(&case);
        assert!(!ran.exists());
        assert_eq!(test.left_out, LeftOut { changed: 1, new: 1 });
        let duplicate = folder(&case).join(COPY);
        // The ends of the lines are those that the commit asks for.
        assert_eq!(
            fs::read(duplicate.join("win.txt")).unwrap(),
            b"one\r\ntwo\r\n"
        );
        let settings = fs::read_to_string(duplicate.join(".git/config")).unwrap();
        assert!(
            !settings.contains("planted") && !settings.contains("hooks"),
            "{settings}"
        );
        // Control: in the agent's copy the filter runs.
        fs::write(copy.join("file"), "changed again\n").unwrap();
        git(copy, &["diff", "--stat"]);
        assert!(ran.exists());
    }

    #[test]
    fn an_unfinished_merge_and_other_branches_are_counted_and_left_out() {
        let case = Case::new();
        let copy = case.copy();
        git(copy, &["switch", "-qc", "side"]);
        commit(copy, "file", "side\n");
        git(copy, &["switch", "-q", "main"]);
        write(copy.join(".gitignore"), "build/\n*.log\n*.tmp\n");
        git(copy, &["commit", "-qam", "Another list"]);
        let head = commit(copy, "file", "main\n");
        // It ends with an error, because both have changed the same line.
        let who = ["-c", "user.name=a", "-c", "user.email=a@b"];
        let mut merge = test_git::git_command_with(copy, &git_program());
        merge.args(who).args(["merge", "-q", "side"]);
        assert!(!merge.output().unwrap().status.success());
        assert!(copy.join(".git/MERGE_HEAD").exists());
        write(copy.join("one.tmp"), "kept");
        let test = made(&case);
        assert_eq!(
            (test.commit, test.commits, test.commits_elsewhere),
            (head, 2, 1)
        );
        assert_eq!(test.changed_ignores, Some(1));
        assert_eq!((test.left_out.changed, test.ignored.files), (1, 1));
        let duplicate = folder(&case).join(COPY);
        assert!(!duplicate.join(".git/MERGE_HEAD").exists());
        assert_eq!(
            fs::read_to_string(duplicate.join("file")).unwrap(),
            "main\n"
        );
    }

    /// Without a commit of the agent there is nothing of it to test, and the numbers say so. What the owner
    /// has given is not the agent's.
    #[test]
    fn a_copy_without_work_has_only_zeros() {
        let case = Case::new();
        let test = made(&case);
        assert_eq!((test.commits, test.commits_elsewhere), (0, 0));
        assert_eq!((test.commit, test.changed_ignores), (test.base, Some(0)));
        assert_eq!((test.left_out, test.ignored), Default::default());
    }

    /// Gives the copy a new history of one commit, and returns it.
    fn begin_again(case: &Case, kind: &str) -> String {
        let copy = case.copy();
        fs::remove_dir_all(copy.join(".git")).unwrap();
        git(copy, &["init", "-q", "--template=", "-b", "main", kind]);
        git(copy, &["add", ".gitignore", "file"]);
        git(copy, &["commit", "-qm", "First"]);
        let note = &case.spec.layout.copy_meta_file;
        let mut meta = yards::read_copy_metadata(note).unwrap();
        meta.base_commit = git(copy, &["rev-parse", "HEAD"]);
        yards::write_copy_metadata(note, &meta).unwrap();
        meta.base_commit
    }

    #[test]
    fn other_kinds_of_repositories_work_too() {
        for kind in ["--ref-format=reftable", "detached"] {
            let case = Case::new();
            let copy = case.copy();
            if kind != "detached" {
                begin_again(&case, kind);
            }
            let head = commit(copy, "src/lib", "good\n");
            if kind == "detached" {
                git(copy, &["switch", "-q", "--detach", "HEAD"]);
            }
            fs::write(copy.join("src/lib"), "changed\n").unwrap();
            write(copy.join("new"), "new");
            let test = made(&case);
            assert_eq!((&test.commit, test.commits), (&head, 1), "{kind}");
            assert_eq!(test.left_out, LeftOut { changed: 1, new: 1 }, "{kind}");
            let duplicate = folder(&case).join(COPY);
            assert_eq!(git(&duplicate, &["rev-parse", "HEAD"]), head, "{kind}");
            assert_eq!(git(&duplicate, &["status", "--porcelain"]), "", "{kind}");
            let history = git(&duplicate, &["log", "--format=%s"]);
            assert!(history.starts_with("src/lib\n"), "{kind}: {history}");
            // The Git of the test can commit, as some tests do.
            git(
                &duplicate,
                &["commit", "-q", "--allow-empty", "-m", "of the test"],
            );
        }
    }

    /// A project of the owner can begin in the middle of its history. The control has the same history with
    /// a commit that nobody has marked as the first one.
    #[test]
    fn a_history_without_its_beginning_comes_along_as_it_is() {
        for is_marked in [true, false] {
            let case = Case::new();
            let copy = case.copy();
            let base = begin_again(&case, "--ref-format=files");
            let first = commit(copy, "src/lib", "one\n");
            let head = commit(copy, "src/lib", "two\n");
            if is_marked {
                write(copy.join(".git/shallow"), &format!("{first}\n"));
            }
            let object = Path::new(&base[..2]).join(&base[2..]);
            fs::remove_file(copy.join(".git/objects").join(object)).unwrap();
            let made = make_until(&case, &mut |_| Ok(()));
            if !is_marked {
                let e = made.unwrap_err();
                assert!(e.message.contains("an object is missing"), "{e}");
                continue;
            }
            let test = made.unwrap();
            assert_eq!((&test.commit, test.commits), (&head, 2));
            assert_eq!(test.changed_ignores, None);
            let duplicate = folder(&case).join(COPY);
            let history = git(&duplicate, &["log", "--format=%H"]);
            assert_eq!(history, format!("{head}\n{first}"));
            assert_eq!(git(&duplicate, &["status", "--porcelain"]), "");
        }
    }

    #[test]
    fn names_that_look_like_words_of_git_stay_names() {
        let case = Case::new();
        let copy = case.copy();
        for name in ["-f", ":(top)x", "a\nb", "sp ace/\t", "\u{fc}/ü"] {
            commit(copy, &format!("tracked/{name}"), "one\n");
            fs::write(copy.join("tracked").join(name), "changed\n").unwrap();
            write(copy.join("new").join(name), "new");
            write(
                copy.join("fresh").join(name).with_extension("log"),
                "ignored",
            );
            write(copy.join(format!(":{name}")).join("build/x"), "ignored");
        }
        let test = made(&case);
        assert_eq!(test.left_out, LeftOut { changed: 5, new: 5 });
        assert_eq!(test.ignored.files, 10);
    }

    /// Each of these gets past the first look, and only the second one finds it.
    #[test]
    fn the_second_look_finds_what_the_first_one_did_not_take_away() {
        type Plant = fn(&Path);
        let plants: [(&str, Plant); 7] = [
            ("extra", |copy| write(copy.join("extra"), "x")),
            ("src/lib", |copy| write(copy.join("src/lib"), "bad\n")),
            ("src/.git", |copy| write(copy.join("src/.git/x"), "x")),
            ("empty", |copy| fs::create_dir(copy.join("empty")).unwrap()),
            ("src/lib", |copy| {
                fs::remove_file(copy.join("src/lib")).unwrap()
            }),
            ("src/lib", |copy| {
                let mode = Permissions::from_mode(0o755);
                fs::set_permissions(copy.join("src/lib"), mode).unwrap();
            }),
            ("module/x", |copy| write(copy.join("module/x"), "x")),
        ];
        let case = Case::new();
        commit(case.copy(), "src/lib", "good\n");
        for (name, plant) in plants {
            let duplicate = folder(&case).join(COPY);
            let e = make_until(&case, &mut |step| {
                if step == Step::Swept {
                    plant(&duplicate);
                }
                Ok(())
            })
            .unwrap_err();
            assert!(e.message.contains(&format!("\"{name}\"")), "{name}: {e}");
            assert!(e.message.contains("is not the commit"), "{name}: {e}");
            assert_eq!(Case::names(&folder(&case)), [""; 0], "{name}");
        }
        made(&case);
    }

    /// A commit with a file, a link, a folder and a submodule, and the same one with one thing forged. The
    /// agent can write any bytes under any number into its own `.git`. Git itself then uses them without a
    /// word, which is the control: for a link also when it compares the files with the commit.
    #[test]
    fn a_forged_object_is_no_part_of_the_commit() {
        let forge = |what: &str, how: &str| {
            let case = Case::new();
            let copy = case.copy();
            commit(copy, "src/lib", "good\n");
            symlink("good", copy.join("link")).unwrap();
            git(copy, &["add", "link"]);
            git(copy, &["commit", "-qm", "A link"]);
            let head = git(copy, &["rev-parse", "HEAD"]);
            let real = git(copy, &["rev-parse", what]);
            // The same thing with other bytes, from a commit that is gone afterwards.
            write(copy.join("src/lib"), "evil\n");
            fs::remove_file(copy.join("link")).unwrap();
            symlink("evil", copy.join("link")).unwrap();
            let other = format!("160000,{},module", "2".repeat(40));
            git(copy, &["update-index", "--cacheinfo", &other]);
            git(copy, &["commit", "-qam", "Evil"]);
            let evil = git(copy, &["rev-parse", what]);
            assert_ne!(real, evil);
            let kind = git(copy, &["cat-file", "-t", &evil]);
            let mut bytes = test_git::git_command(copy);
            let bytes = bytes.args(["cat-file", &kind, &evil]).output().unwrap();
            git(copy, &["reset", "-q", "--hard", &head]);

            let objects = copy.join(".git/objects");
            let loose = |number: &str| objects.join(&number[..2]).join(&number[2..]);
            if how == "loose" {
                fs::set_permissions(loose(&real), Permissions::from_mode(0o600)).unwrap();
                fs::copy(loose(&evil), loose(&real)).unwrap();
            } else {
                // A pack whose list says the wrong number. Git trusts the list.
                fs::remove_file(loose(&real)).unwrap();
                forged_pack(&objects, &kind, &bytes.stdout, &real);
            }
            fs::remove_file(loose(&evil)).unwrap();
            (case, head)
        };
        for what in [
            "HEAD:src/lib",
            "HEAD:link",
            "HEAD:src",
            "HEAD^{tree}",
            "HEAD",
        ] {
            for how in ["loose", "packed"] {
                let (case, head) = forge(what, how);
                let copy = case.copy();
                if what == "HEAD:link" {
                    fs::remove_file(copy.join("link")).unwrap();
                    git(copy, &["checkout", "-q", "HEAD", "--", "link"]);
                    assert_eq!(fs::read_link(copy.join("link")).unwrap(), Path::new("evil"));
                    assert_eq!(git(copy, &["status", "--porcelain"]), "");
                }
                let before = state(&case);
                let e = make_until(&case, &mut |_| Ok(())).unwrap_err();
                println!("{what} {how}: {e}");
                assert!(e.message.contains("is not what its number says"), "{e}");
                assert_eq!(Case::names(&folder(&case)), [""; 0], "{what} {how}");
                assert_eq!(state(&case), before);
                assert_eq!(git(copy, &["rev-parse", "HEAD"]), head);
            }
        }
    }

    /// Writes a pack with this object, whose list calls it `number`.
    fn forged_pack(objects: &Path, kind: &str, bytes: &[u8], number: &str) {
        let script = r#"
import binascii, hashlib, struct, sys, zlib
folder, kind, number = sys.argv[1:]
data = sys.stdin.buffer.read()
size, head = len(data), []
byte = {'commit': 1, 'tree': 2, 'blob': 3}[kind] << 4 | size & 15
size >>= 4
while size:
    head.append(byte | 128)
    byte, size = size & 127, size >> 7
entry = bytes(head + [byte]) + zlib.compress(data)
pack = b'PACK' + struct.pack('>II', 2, 1) + entry
total = hashlib.sha1(pack).digest()
name = bytes.fromhex(number)
index = b'\xfftOc' + struct.pack('>I', 2)
index += b''.join(struct.pack('>I', int(i >= name[0])) for i in range(256))
index += name + struct.pack('>I', binascii.crc32(entry)) + struct.pack('>I', 12) + total
index += hashlib.sha1(index).digest()
place = f'{folder}/pack/pack-{hashlib.sha1(name).hexdigest()}'
open(place + '.pack', 'wb').write(pack + total)
open(place + '.idx', 'wb').write(index)
"#;
        fs::create_dir_all(objects.join("pack")).unwrap();
        let mut python = Command::new("/usr/bin/python3");
        python.args(["-I", "-c", script]).arg(objects);
        let input = crate::safe_git::memory(bytes).unwrap();
        let _guard = yards::FORK_GUARD.read().unwrap();
        let made = python.args([kind, number]).stdin(input).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// Two ways to show something else under the right number that forge no object. Neither comes along, and
    /// neither does a history of the agent that nobody has looked at.
    #[test]
    fn a_replaced_or_a_borrowed_object_shows_nothing_else() {
        let case = Case::new();
        let copy = case.copy();
        commit(copy, "src/lib", "evil\n");
        let evil = git(copy, &["rev-parse", "HEAD:src/lib"]);
        git(copy, &["reset", "-q", "--hard", "HEAD~1"]);
        let head = commit(copy, "src/lib", "good\n");
        git(copy, &["tag", "v1"]);
        git(copy, &["branch", "other", "HEAD~1"]);
        let good = git(copy, &["rev-parse", "HEAD:src/lib"]);
        git(copy, &["replace", &good, &evil]);
        // Half of the objects are in a folder of their own that the agent names.
        let objects = copy.join(".git/objects");
        write(objects.join("info/alternates"), "../borrowed\n");
        let of_it = Path::new(&good[..2]).join(&good[2..]);
        let borrowed = copy.join(".git/borrowed").join(&of_it);
        fs::create_dir_all(borrowed.parent().unwrap()).unwrap();
        fs::rename(objects.join(&of_it), borrowed).unwrap();
        // Control: in the agent's copy the number shows the other bytes.
        assert_eq!(git(copy, &["show", "HEAD:src/lib"]), "evil");

        assert_eq!(made(&case).commit, head);
        let duplicate = folder(&case).join(COPY);
        assert_eq!(fs::read(duplicate.join("src/lib")).unwrap(), b"good\n");
        assert_eq!(git(&duplicate, &["show", "HEAD:src/lib"]), "good");
        assert_eq!(git(&duplicate, &["fsck", "--full", "--strict"]), "");
        let refs = git(&duplicate, &["for-each-ref", "--format=%(refname)"]);
        assert_eq!(refs, "refs/heads/main\nrefs/heads/other\nrefs/tags/v1");
        assert_eq!(git(&duplicate, &["describe", "--tags"]), "v1");
        // One pack and its list, and nothing else that Git reads objects from.
        assert_eq!(
            Case::names(&duplicate.join(".git/objects")),
            ["info", "pack"]
        );
        assert_eq!(Case::names(&duplicate.join(".git/objects/info")), [""; 0]);
    }

    #[test]
    fn an_end_at_each_step_leaves_nothing_and_the_yard_as_it_was() {
        let case = Case::new();
        write(case.spec.layout.yard_home.join(".cargo/registry/a"), "a");
        // Go lets nobody write into its folders, and they have to go too.
        let go = case.spec.layout.yard_home.join("go/pkg/mod/pkg");
        write(go.join("file"), "a");
        fs::set_permissions(&go, Permissions::from_mode(0o555)).unwrap();
        commit(case.copy(), "src/lib", "good\n");
        let before = state(&case);
        let mut steps = vec![];
        make_until(&case, &mut |step| {
            steps.push(step);
            Ok(())
        })
        .unwrap();
        assert_eq!(steps.len(), 8, "{steps:?}");
        remove_unfinished(&folder(&case), &mut refuse("none"));
        for step in steps {
            let e = make_until(&case, &mut |now| match now == step {
                true => Err(refuse("planted")),
                false => Ok(()),
            });
            assert_eq!(e.unwrap_err().message, "planted");
            assert_eq!(Case::names(&folder(&case)), [""; 0], "{step:?}");
            assert_eq!(state(&case), before, "{step:?}");
        }
        // What the caller does after a service that was killed.
        make_until(&case, &mut |_| Ok(())).unwrap();
        let mut refusal = refuse("stopped");
        remove_unfinished(&folder(&case), &mut refusal);
        assert_eq!((Case::names(&folder(&case)), refusal.hint), (vec![], None));
        // So that the folder of this test can go.
        fs::set_permissions(&go, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn only_an_empty_private_folder_is_taken_and_no_yard_that_changes() {
        let case = Case::new();
        write(folder(&case).join("mine"), "mine");
        let e = make_until(&case, &mut |_| Ok(())).unwrap_err();
        assert!(e.message.contains("is not empty"), "{e}");
        assert_eq!(Case::names(&folder(&case)), ["mine"]);
        fs::remove_file(folder(&case).join("mine")).unwrap();
        // The lock of whoever has the test may be there.
        write(folder(&case).join(".lock"), "");
        check_new(&folder(&case)).unwrap();
        fs::remove_file(folder(&case).join(".lock")).unwrap();
        fs::set_permissions(folder(&case), Permissions::from_mode(0o755)).unwrap();
        let yard = (
            &case.spec.paths,
            &case.spec.project,
            &case.spec.layout,
            &case.lock,
        );
        let limits = &case.spec.effective_rules.rules.limits;
        let binary = work::tests::no_walls();
        let e = make(yard, limits, &binary, &folder_path(&case), &[], &mut |_| {
            Ok(())
        })
        .unwrap_err();
        assert!(e.message.contains("private directory"), "{e}");
        fs::set_permissions(folder_path(&case), Permissions::from_mode(0o700)).unwrap();

        let admitted = case.copy().with_extension("admitted.json");
        let e = make_until(&case, &mut |step| {
            if step == Step::Looked {
                let mut meta = yards::read_copy_metadata(&case.spec.layout.copy_meta_file)?;
                meta.base_commit = "1".repeat(40);
                yards::write_copy_metadata(&case.spec.layout.copy_meta_file, &meta)?;
            }
            Ok(())
        })
        .unwrap_err();
        assert!(
            e.message.contains("The yard has changed"),
            "{e} {admitted:?}"
        );
    }

    fn folder_path(case: &Case) -> PathBuf {
        case.spec
            .paths
            .yards_dir
            .with_file_name("tests")
            .join("run")
    }

    #[test]
    fn half_an_answer_is_none() {
        assert!(Answer::read(b"Cabc\0Z\0").is_ok());
        for bytes in [
            &b""[..],
            b"Cabc\0",
            b"Cabc",
            b"Qx\0Z\0",
            b"Mx\0Z\0",
            b"Tx\0Z\0",
            b"\0Z\0",
        ] {
            let e = Answer::read(bytes).unwrap_err();
            assert!(e.message.contains("no clear answer"), "{bytes:?}: {e}");
        }
    }

    #[test]
    fn make_with_worth_feeds_deletions_renames_non_utf8_and_missing_base() {
        let case = Case::new();
        let copy = case.copy();
        write(copy.join("tests/old_test.py"), "assert True\n");
        write(copy.join("src/keep.rs"), "fn f() {}\n");
        write(copy.join("Makefile"), "all:\n");
        git(copy, &["add", "-A"]);
        git(copy, &["commit", "-q", "-m", "base extras"]);
        let base = git(copy, &["rev-parse", "HEAD"]).trim().to_owned();
        let mut meta = yards::read_copy_metadata(&case.spec.layout.copy_meta_file).unwrap();
        meta.base_commit = base;
        yards::write_copy_metadata(&case.spec.layout.copy_meta_file, &meta).unwrap();

        // Delete a test file, rename a non-test file into a test file, touch Makefile and .gitignore,
        // and add a non-UTF-8 test filename.
        fs::remove_file(copy.join("tests/old_test.py")).unwrap();
        fs::rename(copy.join("src/keep.rs"), copy.join("src/keep_test.rs")).unwrap();
        write(copy.join("Makefile"), "all:\n\t@true\n");
        write(copy.join(".gitignore"), "*.tmp\n");
        let non_utf8 = copy.join(OsString::from_vec(b"\xff_test.go".to_vec()));
        fs::write(&non_utf8, "package p\n").unwrap();
        git(copy, &["add", "-A"]);
        git(copy, &["commit", "-q", "-m", "agent changes"]);

        let spec = &case.spec;
        let binary: KeptNono = work::tests::no_walls();
        let yard = (&spec.paths, &spec.project, &spec.layout, &case.lock);
        let limits = &spec.effective_rules.rules.limits;
        fs::create_dir_all(&spec.paths.runtime_dir).unwrap();
        let both =
            make_with_worth(yard, limits, &binary, &folder(&case), &[], &mut |_| Ok(())).unwrap();
        let worth = Worth::from_wire(both.worth);
        let json = serde_json::to_value(&worth).unwrap();
        assert_eq!(json["commits"], 1);
        // tests/old_test.py (deleted) + src/keep_test.rs (renamed target) + \xff_test.go = 3
        assert_eq!(json["test_files"], 3, "{worth}");
        assert_eq!(json["build_files"], 1, "{worth}");
        assert_eq!(json["changed_ignores"], 1, "{worth}");
        let text = worth.to_string();
        assert!(text.contains("\"tests/old_test.py\""), "{text}");
        assert!(text.contains("\"src/keep_test.rs\""), "{text}");
        assert!(text.contains("\"\\xff_test.go\""), "{text}");
        assert!(text.contains("\"Makefile\""), "{text}");
        assert!(text.contains("\".gitignore\""), "{text}");

        // When the copy has lost its base commit, changed counts stay null (never 0).
        let _ = fs::remove_dir_all(folder(&case).join(COPY));
        let _ = fs::remove_dir_all(folder(&case).join(HOME));
        let mut meta = yards::read_copy_metadata(&case.spec.layout.copy_meta_file).unwrap();
        meta.base_commit = "0".repeat(40);
        yards::write_copy_metadata(&case.spec.layout.copy_meta_file, &meta).unwrap();
        let lost =
            make_with_worth(yard, limits, &binary, &folder(&case), &[], &mut |_| Ok(())).unwrap();
        let lost_worth = Worth::from_wire(lost.worth);
        let lost_json = serde_json::to_value(&lost_worth).unwrap();
        assert!(lost_json["test_files"].is_null(), "{lost_json}");
        assert!(lost_json["build_files"].is_null(), "{lost_json}");
        assert!(lost_json["changed_ignores"].is_null(), "{lost_json}");
    }

    #[test]
    fn a_readonly_folder_inside_git_is_cleaned_without_following_links() {
        let case = Case::new();
        let copy = case.copy();
        let head = commit(copy, "src/lib", "good\n");

        // Read-only directories outside the copy: symlinks inside `.git` must never change
        // their permissions or delete their contents.
        let outside_a = case.spec.paths.yards_dir.join("outside-a");
        let outside_b = case.spec.paths.yards_dir.join("outside-b");
        write(outside_a.join("stay"), "stay-a\n");
        write(outside_b.join("stay"), "stay-b\n");
        fs::set_permissions(&outside_a, Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&outside_b, Permissions::from_mode(0o500)).unwrap();

        // Plant nested read-only directories (including hidden and dash-prefixed names) and
        // symlinks inside `.git`.
        let hooks = copy.join(".git/hooks");
        write(hooks.join("pre-commit"), "#!/bin/sh\nexit 1\n");
        fs::set_permissions(hooks.join("pre-commit"), Permissions::from_mode(0o400)).unwrap();
        let deep = copy.join(".git/deep");
        let nested = deep.join("nested");
        write(nested.join("file"), "nested\n");
        fs::set_permissions(nested.join("file"), Permissions::from_mode(0o400)).unwrap();
        symlink(&outside_a, nested.join("escape")).unwrap();
        let hidden = copy.join(".git/.hidden");
        write(hidden.join("file"), "hidden\n");
        let dash = copy.join(".git/-dash");
        write(dash.join("file"), "dash\n");
        symlink(&outside_b, copy.join(".git/link-outside")).unwrap();

        for dir in [&hooks, &nested, &deep, &hidden, &dash] {
            fs::set_permissions(dir, Permissions::from_mode(0o500)).unwrap();
        }
        let before = state(&case);

        let result = make_until(&case, &mut |_| Ok(()));
        // Restore write permissions before asserting so tempdir cleanup always succeeds.
        for dir in [&deep, &nested, &hooks, &hidden, &dash] {
            fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
        }
        let outside_a_mode = fs::metadata(&outside_a).unwrap().permissions().mode() & 0o777;
        let outside_b_mode = fs::metadata(&outside_b).unwrap().permissions().mode() & 0o777;
        let outside_a_text = fs::read_to_string(outside_a.join("stay")).unwrap();
        let outside_b_text = fs::read_to_string(outside_b.join("stay")).unwrap();
        fs::set_permissions(&outside_a, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&outside_b, Permissions::from_mode(0o700)).unwrap();

        let test = result.expect("read-only folders inside .git must not refuse the test");
        assert_eq!(test.commit, head);
        let duplicate = folder(&case).join(COPY);
        assert_eq!(git(&duplicate, &["rev-parse", "HEAD"]), head);
        assert_eq!(git(&duplicate, &["status", "--porcelain"]), "");
        for gone in [
            ".git/hooks/pre-commit",
            ".git/deep",
            ".git/.hidden",
            ".git/-dash",
            ".git/link-outside",
        ] {
            assert!(!duplicate.join(gone).exists(), "{gone} must be removed");
        }
        assert_eq!(
            outside_a_mode, 0o500,
            "symlink inside .git/deep was followed"
        );
        assert_eq!(
            outside_b_mode, 0o500,
            "symlink at .git/link-outside was followed"
        );
        assert_eq!(outside_a_text, "stay-a\n");
        assert_eq!(outside_b_text, "stay-b\n");
        // Check agent copy files stayed untouched (ignoring our restored permissions above).
        assert_eq!(before.len(), state(&case).len());
    }

    /// Under an attribute that changes the bytes, every change of a file of the commit counts once: a deletion,
    /// also behind a folder that is now a link, a new type, a new mode, new bytes and a new name.
    #[test]
    fn every_change_under_an_attribute_counts() {
        type Change = fn(&Path, &[u8]);
        let changes: [(&str, Change, LeftOut); 6] = [
            (
                "deleted",
                |copy, _| fs::remove_file(copy.join("src/sub/file")).unwrap(),
                LeftOut { changed: 1, new: 0 },
            ),
            (
                "behind a link",
                |copy, written| {
                    fs::remove_dir_all(copy.join("src")).unwrap();
                    fs::create_dir_all(copy.join("build/sub")).unwrap();
                    fs::write(copy.join("build/sub/file"), written).unwrap();
                    symlink("build", copy.join("src")).unwrap();
                },
                LeftOut { changed: 1, new: 1 },
            ),
            (
                "a link now",
                |copy, _| {
                    fs::remove_file(copy.join("src/sub/file")).unwrap();
                    symlink("other", copy.join("src/sub/file")).unwrap();
                },
                LeftOut { changed: 1, new: 0 },
            ),
            (
                "mode",
                |copy, _| {
                    let mode = Permissions::from_mode(0o755);
                    fs::set_permissions(copy.join("src/sub/file"), mode).unwrap();
                },
                LeftOut { changed: 1, new: 0 },
            ),
            (
                "bytes",
                |copy, _| write(copy.join("src/sub/file"), "other\r\n"),
                LeftOut { changed: 1, new: 0 },
            ),
            (
                "renamed",
                |copy, _| {
                    fs::rename(copy.join("src/sub/file"), copy.join("src/sub/moved")).unwrap()
                },
                LeftOut { changed: 1, new: 1 },
            ),
        ];
        for attrs in ["src/** text eol=crlf\n", "src/** ident\n", "src/** text\n"] {
            let case = Case::new();
            let copy = case.copy();
            write(copy.join("src/sub/file"), "tracked $Id$\r\n");
            write(copy.join(".gitattributes"), attrs);
            write(copy.join(".gitignore"), "/build\n");
            git(copy, &["add", "-A"]);
            git(copy, &["commit", "-qm", "A converted file"]);
            // What Git writes for it, which can be other bytes than those in the commit.
            fs::remove_file(copy.join("src/sub/file")).unwrap();
            git(copy, &["checkout", "--", "src/sub/file"]);
            let written = fs::read(copy.join("src/sub/file")).unwrap();
            // The control: without a change nothing counts.
            assert_eq!(made(&case).left_out, LeftOut::default(), "{attrs:?}");
            for (what, change, counted) in changes {
                fs::remove_dir_all(folder(&case)).unwrap();
                git(copy, &["checkout", "-qf", "HEAD"]);
                git(copy, &["clean", "-qfdx"]);
                let _ = fs::remove_file(copy.join("src"));
                git(copy, &["checkout", "-qf", "HEAD"]);
                change(copy, &written);
                let test = made(&case);
                assert_eq!(test.left_out, counted, "{attrs:?} {what}");
                let duplicate = folder(&case).join(COPY);
                assert_eq!(
                    fs::read(duplicate.join("src/sub/file")).unwrap(),
                    written,
                    "{attrs:?} {what}"
                );
            }
        }
    }

    #[test]
    fn windows_line_ends_under_a_later_gitattributes_are_no_difference() {
        // Control: a file with Unix line ends under `eol=crlf`, which Git reads back as it is.
        let control = Case::new();
        let copy = control.copy();
        write(copy.join(".gitattributes"), "*.txt eol=crlf\n");
        write(copy.join("notes.txt"), "hello\nworld\n");
        git(copy, &["add", ".gitattributes", "notes.txt"]);
        git(copy, &["commit", "-qm", "LF blob with eol=crlf"]);
        let ok = make_until(&control, &mut |_| Ok(())).unwrap();
        assert_eq!(ok.left_out.changed, 0);

        // A file with Windows line ends, committed before a `.gitattributes` that says to change them. Git
        // reads other bytes from it than those of the commit, though it has exactly those bytes.
        let mut failures = Vec::new();
        for attrs in ["*.txt eol=crlf\n", "*.txt text\n", "*.txt text eol=lf\n"] {
            let case = Case::new();
            let copy = case.copy();
            write(copy.join("notes.txt"), "hello\r\nworld\r\n");
            git(copy, &["add", "notes.txt"]);
            git(copy, &["commit", "-qm", "CRLF blob before gitattributes"]);
            write(copy.join(".gitattributes"), attrs);
            git(copy, &["add", ".gitattributes"]);
            git(copy, &["commit", "-qm", "Add gitattributes"]);
            // The history is whole.
            git(copy, &["fsck", "--full"]);
            match make_until(&case, &mut |_| Ok(())) {
                Err(e) => failures.push(format!("{attrs:?} -> refused: {e}")),
                Ok(made) if made.left_out.changed != 0 => failures.push(format!(
                    "{attrs:?} -> ok but left_out.changed={}",
                    made.left_out.changed
                )),
                Ok(_) => {}
            }
        }
        assert!(
            failures.is_empty(),
            "clean CRLF blobs under .gitattributes failed:\n{}",
            failures.join("\n---\n")
        );

        // Every real difference in such a file is still found by the second look, and a real change in
        // the yard still counts.
        type Plant = fn(&Path);
        let plants: [(&str, Plant); 6] = [
            ("bytes", |copy| {
                write(copy.join("notes.txt"), "hello\r\nworlds\r\n")
            }),
            ("line ends", |copy| {
                write(copy.join("notes.txt"), "hello\nworld\n")
            }),
            ("gone", |copy| {
                fs::remove_file(copy.join("notes.txt")).unwrap()
            }),
            ("mode", |copy| {
                fs::set_permissions(copy.join("notes.txt"), Permissions::from_mode(0o755)).unwrap()
            }),
            ("link", |copy| {
                fs::remove_file(copy.join("notes.txt")).unwrap();
                symlink("other.txt", copy.join("notes.txt")).unwrap();
            }),
            ("swapped", |copy| {
                fs::rename(copy.join("notes.txt"), copy.join("swap")).unwrap();
                fs::rename(copy.join("other.txt"), copy.join("notes.txt")).unwrap();
                fs::rename(copy.join("swap"), copy.join("other.txt")).unwrap();
            }),
        ];
        for attrs in ["*.txt eol=crlf\n", "*.txt text\n", "*.txt text eol=lf\n"] {
            let case = Case::new();
            let copy = case.copy();
            write(copy.join("notes.txt"), "hello\r\nworld\r\n");
            write(copy.join("other.txt"), "other\r\n");
            git(copy, &["add", "notes.txt", "other.txt"]);
            git(copy, &["commit", "-qm", "CRLF blobs before gitattributes"]);
            write(copy.join(".gitattributes"), attrs);
            git(copy, &["add", ".gitattributes"]);
            git(copy, &["commit", "-qm", "Add gitattributes"]);
            for (what, plant) in plants {
                let duplicate = folder(&case).join(COPY);
                let e = make_until(&case, &mut |step| {
                    if step == Step::Swept {
                        plant(&duplicate);
                    }
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(e.kind, RefusalKind::UnsafeFolder, "{attrs:?} {what}: {e}");
                assert!(
                    e.message.contains("is not the commit"),
                    "{attrs:?} {what}: {e}"
                );
                assert!(e.message.contains("\"notes.txt\""), "{attrs:?} {what}: {e}");
            }
            write(copy.join("notes.txt"), "hello\r\nchanged\r\n");
            let test = made(&case);
            assert_eq!(test.left_out, LeftOut { changed: 1, new: 0 }, "{attrs:?}");
            assert_eq!(
                fs::read(folder(&case).join(COPY).join("notes.txt")).unwrap(),
                b"hello\r\nworld\r\n",
                "{attrs:?}"
            );
        }
    }
}
