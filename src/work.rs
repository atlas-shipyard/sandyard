//! What a copy holds that is nowhere else. `sandyard delete` and an update that would replace the copy
//! ask the same question here. Git looks into the copy, in an offline yard that can write nowhere.
//! Every number and name in the answer comes from the agent.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::escape::escape_untrusted;
use crate::folders::{anchor, child, error, open_checked_dir, open_in_root, pinned, refuse};
use crate::handover::Inventory;
use crate::land::{Gone, GoneState};
use crate::nono::KeptNono;
use crate::safe_git::SafeGit;
use crate::types::{
    CheckedDir, CopyMetadata, INSIDE_COPY_DIR, LeftFiles, OfflinePlan, OfflineYardSpec,
    ProtectedRoot, Refusal, RefusalKind, SafeGitOutput, SandyardResult, Worktrees, YardLayout,
    YardLimits,
};
use crate::{admit, land, offline, safe_git, wall, yards};

/// So many places with commits are named for the whole yard, and so many folders for each copy.
pub(crate) const MAX_PLACES: usize = 20;
const MAX_FOLDERS: usize = 3;
const MAX_WORKTREES: usize = 10;
const MAX_PATH: usize = 180;
/// Among so many folders with ignored files the largest ones are searched.
const MAX_COUNTED: usize = 1000;
/// The owner is asked about so many annotated tags. Each further one counts as the agent's.
const MAX_TAGS: usize = 100_000;
/// No folder may lie deeper, because each one on the way stays open.
pub(crate) const MAX_DEPTH: usize = 256;
/// No larger file can be admitted.
const MAX_ADMITTED: u64 = 16 << 20;

/// What Git leaves in its folder in the middle of something.
pub(crate) const UNFINISHED: [&str; 5] = [
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
];
pub(crate) const REMOVE_WORKTREES: &str = "For each further worktree, ask the agent to commit its \
    files there, to merge its branch, and then to run `git worktree remove`.";

/// What Git has counted in one copy. Every number and name in it comes from the agent.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Look {
    /// Commits that are not in the base, in any branch, tag, stash or worktree.
    pub(crate) commits: u64,
    /// Further ones that only a reflog names.
    pub(crate) unnamed: u64,
    /// What only the objects of the copy show. Only [`Eye::lost`] counts it.
    pub(crate) lost: u64,
    /// Where the first ones are, escaped, with their number. One commit can be in several places.
    pub(crate) places: Vec<(String, u64)>,
    pub(crate) more_places: bool,
    pub(crate) changed: u64,
    /// The same files by where the change is. One file can be in both.
    pub(crate) staged: u64,
    pub(crate) unstaged: u64,
    pub(crate) new: u64,
    /// Files whose changes Git was told not to show.
    pub(crate) hidden: u64,
    /// Repositories that lie in a folder with committed files. Git shows any other one as a new file.
    pub(crate) nested: u64,
    pub(crate) ignored: u64,
    /// The folders with the most ignored files, escaped.
    pub(crate) folders: Vec<(String, u64)>,
    pub(crate) admitted: u64,
    /// The agent is in the middle of a merge, a rebase or the like.
    pub(crate) unfinished: bool,
    pub(crate) worktrees: Worktrees,
    /// The look asks only the copy. Who deletes a yard asks the owner's Git for this too.
    pub(crate) taken_back: Option<Gone>,
}

impl Gone {
    /// A command for the owner's project, if its Git can still do it. The branch then holds the last
    /// commit and all before it.
    pub(crate) fn way_back(&self) -> Option<String> {
        let last = &self.last;
        let short = last.get(..12).unwrap_or(last);
        let command = format!("git branch taken-back-{short} {last}");
        (self.state == GoneState::InGit).then_some(command)
    }

    pub(crate) fn line(&self) -> String {
        let last = escape_untrusted(self.last.as_bytes(), 40);
        let commits = match self.commits {
            Some(n) => format!(
                "{} that had landed, up to {last}",
                count(n, "commit", "commits")
            ),
            None => format!("landed commits up to {last}"),
        };
        match self.state {
            GoneState::Unknown => format!(
                "{commits}. Nobody can tell whether a branch or a tag of yours still has them"
            ),
            _ => format!(
                "{commits}. No branch and no tag of yours has them any more, for example after a \
                 reset, an amend, a squash or a rebase"
            ),
        }
    }
}

impl Look {
    /// Commits that only a reflog names are not in this answer, because a landed `amend` leaves them
    /// behind too. Deleting a yard asks for them as well.
    pub(crate) fn has_work(&self) -> bool {
        self.commits + self.changed + self.new + self.hidden + self.nested > 0
            || self.unfinished
            || self.worktrees.count() > 0
            || self.taken_back.is_some()
    }

    /// What `sandyard diff` says besides the number of uncommitted files.
    pub(crate) fn left(self) -> LeftFiles {
        LeftFiles {
            hidden: self.hidden,
            nested: self.nested,
            unfinished: self.unfinished,
            ignored: self.ignored,
            folders: self.folders,
            unknown: None,
        }
    }
}

impl<Text: fmt::Display> LeftFiles<Text> {
    /// Whether [`Look::has_work`] would be true for it. Without a clear answer it can be.
    pub(crate) fn has_work(&self) -> bool {
        self.hidden + self.nested > 0 || self.unfinished || self.unknown.is_some()
    }

    /// The same words as in [`lines`].
    pub(crate) fn lines(&self) -> Vec<String> {
        if let Some(reason) = &self.unknown {
            return vec![format!("not known: {reason}")];
        }
        let work = [
            self.unfinished.then(|| UNFINISHED_LINE.into()),
            hidden_line(self.hidden),
            nested_line(self.nested),
            ignored_line(self.ignored, &self.folders),
        ];
        work.into_iter().flatten().collect()
    }
}

impl Worktrees {
    pub(crate) fn count(&self) -> usize {
        self.names.len() + self.more
    }

    pub(crate) fn add(&mut self, path: &[u8]) {
        if self.names.len() < MAX_WORKTREES {
            let inside = path.strip_prefix(INSIDE_COPY_DIR.as_bytes());
            let inside = inside.and_then(|path| path.strip_prefix(b"/"));
            let shown = escape_untrusted(inside.unwrap_or(path), MAX_PATH);
            self.names.push(shown);
        }
    }

    /// Git does not list every damaged one, so the folder in the copy says how many there are.
    pub(crate) fn complete(&mut self, copy: CheckedDir) -> SandyardResult<()> {
        let there = match child(&File::from(copy.into_fd()), Path::new(".git/worktrees")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            all => fs::read_dir(pinned(&all.map_err(error)?))
                .map_err(error)?
                .count(),
        };
        self.more = there.saturating_sub(self.names.len());
        Ok(())
    }

    pub(crate) fn line(&self) -> Option<String> {
        let mut names: Vec<_> = self.names.iter().map(|w| format!("\"{w}\"")).collect();
        if self.more > 0 {
            names.push(format!("{} without a name here", self.more));
        }
        (!names.is_empty()).then(|| {
            format!(
                "{}, where files can be that are not committed: {}",
                count(self.count() as u64, "further worktree", "further worktrees"),
                names.join(", ")
            )
        })
    }
}

pub(crate) struct Eye<'a> {
    pub(crate) layout: &'a YardLayout,
    pub(crate) limits: &'a YardLimits,
    pub(crate) binary: &'a KeptNono,
    pub(crate) scratch: &'a Path,
    /// For each question.
    pub(crate) time_limit: Duration,
    /// A commit of the owner that the note of the copy does not have.
    pub(crate) also: Option<&'a str>,
    /// A commit that has landed, and that the note does not have as its base yet. The look counts
    /// from it, as after the note is written. Only `delete` gives one, for its dry run.
    pub(crate) landed: Option<&'a str>,
}

impl Eye<'_> {
    /// Asks the Git of the copy. A warning, for example about a folder that Git cannot open, is no
    /// clear answer.
    fn ask(
        &self,
        args: &[&str],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<Vec<u8>> {
        let answer = self.answer(args, read)?;
        let said = answer.stderr.trim_ascii();
        if answer.status_code == 0 && said.is_empty() {
            return Ok(answer.stdout);
        }
        let e = Refusal::new(
            RefusalKind::GitFailed,
            format!(
                "Git gives no clear answer about it (status {}): {}",
                answer.status_code,
                escape_untrusted(said, 300)
            ),
        );
        // What Git says only chooses between these sentences. It cuts a message off after 4096 bytes,
        // so with a path that is too long the reason is missing.
        let has = |text: &[u8]| said.windows(text.len()).any(|part| part == text);
        Err(if has(b"File name too long") || said.len() > 4000 {
            e.with_hint("Ask the agent to give it a shorter path.")
        } else if has(b"Permission denied") {
            e.with_hint("Ask the agent to open that folder again with `chmod u+rwx`.")
        } else {
            e
        })
    }

    pub(crate) fn answer(
        &self,
        args: &[&str],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        // Not in the program: tests with real Git in a copy that they have made themselves.
        #[cfg(test)]
        if self.binary.path() == Path::new(tests::NO_WALLS) {
            return tests::without_walls(&self.layout.copy_dir, args, read);
        }
        let spec = OfflineYardSpec {
            plan: OfflinePlan::Read,
            work_dir: self.open()?,
            command: safe_git::offline_command(args),
            limits: self.limits.clone(),
            time_limit: self.time_limit,
        };
        offline::run(spec, &*self.binary.for_a_wall()?, self.scratch, read)
    }

    fn open(&self) -> SandyardResult<CheckedDir> {
        let name = self.layout.copy_dir.file_name().unwrap_or_default();
        open_checked_dir(&self.layout.yard_dir, Path::new(name))
    }

    pub(crate) fn look(&self, names_left: &mut usize) -> SandyardResult<Look> {
        let mut meta = land::read_note(&self.layout.copy_meta_file)?;
        if let Some(landed) = self.landed {
            meta.base_commit = landed.into();
            land::check_note(&meta)?;
        }
        // What the owner has. Git stops if the copy does not have the base. But the agent may delete
        // a branch that `--resolve` has put there, so Git skips such a commit if it is gone.
        let mut owned = vec![&*meta.base_commit, "--ignore-missing"];
        owned.extend(meta.given.iter().map(|commit| &**commit));
        owned.extend(meta.offers.iter().map(String::as_str));
        owned.extend(self.also);
        let mut look = Look {
            unfinished: unfinished(&self.layout.copy_dir)?,
            ..Default::default()
        };
        self.worktrees(&mut look)?;
        // Every branch, tag and stash, and the commit of every worktree. What was landed is in the
        // base, wherever the owner's branch is now.
        let commits = [&["--all", "--not"], &*owned].concat();
        look.commits = self.commits(&commits, &meta.taken_over)?;
        if look.commits > 0 {
            self.places(&owned, &meta.taken_over, &mut look, names_left)?;
        }
        // What a commit without a branch, a reset, a deleted branch or an older stash leaves behind,
        // and also each older version after an `amend` or a rebase. Sandyard does not guess which is
        // which. One limit stays: no reflog names a stash that was dropped, or what was in a worktree
        // of the copy that was removed.
        let unnamed = [&["--reflog", "--not", "--all"], &*owned].concat();
        look.unnamed = self.commits(&unnamed, &meta.taken_over)?;
        self.files(&mut look)?;
        Ok(look)
    }

    /// Every commit in the copy that the owner does not have and that [`Self::look`] has not counted,
    /// such as a stash that was dropped or what a removed worktree held. It counts the objects
    /// themselves, so neither a name nor a list that the agent can write decides about it.
    ///
    /// Also every annotated tag that the owner does not have, and every name that points to files
    /// without a commit. A copy starts with the owner's tags, but without their names.
    pub(crate) fn lost(&self, look: &Look) -> SandyardResult<u64> {
        let meta = yards::read_copy_metadata(&self.layout.copy_meta_file)?;
        let is_number = |c: &String| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit());
        if !meta.offers.iter().all(is_number) {
            return Err(refuse("A recorded offer is no commit number."));
        }
        let (mut all, mut others, mut tags) = (0, 0, vec![]);
        let format = "--batch-check=%(objecttype) %(objectname)";
        let list = ["cat-file", "--batch-all-objects", "--unordered", format];
        self.ask(&list, |pipe| {
            records(pipe, b'\n', |object| {
                if let Some(commit) = object.strip_prefix(b"commit ") {
                    let is_ours = meta.taken_over.iter().any(|c| c.as_bytes() == commit);
                    all += u64::from(!is_ours);
                }
                if let Some(tag) = object.strip_prefix(b"tag ") {
                    let tag = String::from_utf8_lossy(tag).into_owned();
                    // These become words of a command in the owner's repository.
                    if !is_number(&tag) {
                        return Err(refuse("A tag in the copy has no object number."));
                    }
                    match tags.len() < MAX_TAGS {
                        true => tags.push(tag),
                        false => others += 1,
                    }
                }
                Ok(())
            })
        })?;
        others += foreign_tags(&meta, &tags)?;
        self.ask(
            &["for-each-ref", "--format=%(objecttype)", "refs/"],
            |pipe| {
                records(pipe, b'\n', |kind| {
                    others += u64::from(kind != b"commit" && kind != b"tag");
                    Ok(())
                })
            },
        )?;
        // Without the graph that Git keeps beside the commits, because it can name other parents.
        let mut range = vec!["-c", "core.commitGraph=false", "rev-list"];
        range.extend([self.landed.unwrap_or(&meta.base_commit), "--ignore-missing"]);
        range.extend(meta.given.iter().chain(&meta.offers).map(|c| &**c));
        range.extend(self.also);
        range.push("--");
        let owned = self.listed(&range, &meta.taken_over)?;
        Ok(others + all.saturating_sub(owned + look.commits + look.unnamed))
    }

    /// After undo the saved base can precede some or all of a landing. Count the
    /// missing commits under that landing only. A branch may still hold a prefix.
    pub(crate) fn separate_landing(
        &self,
        look: &mut Look,
        names_left: &mut usize,
    ) -> SandyardResult<()> {
        let Some(gone) = &look.taken_back else {
            return Ok(());
        };
        if gone.commits.is_none() || look.commits + look.unnamed == 0 {
            return Ok(());
        }
        let meta = land::read_note(&self.layout.copy_meta_file)?;
        let base = self.landed.unwrap_or(&meta.base_commit);
        if base == gone.last {
            return Ok(());
        }
        let landing = meta.landed.ok_or_else(|| refuse("The landing changed."))?;
        let ids = SafeGit::owner(&meta.place)
            .args([
                "rev-list",
                &landing.to,
                "--not",
                &landing.from,
                "--branches",
                "--tags",
                "--",
            ])
            .read()?;
        let ids = std::str::from_utf8(&ids).map_err(refuse)?;
        if Some(ids.lines().count() as u64) != gone.commits {
            return Err(refuse("Your branches or tags changed during the count."));
        }
        let mut omit = meta.taken_over;
        omit.extend(ids.lines().map(str::to_owned));
        let mut owned = vec![base, "--ignore-missing"];
        owned.extend(meta.given.iter().chain(&meta.offers).map(String::as_str));
        if look.commits > 0 {
            look.commits = self.commits(&[&["--all", "--not"], &*owned].concat(), &omit)?;
            *names_left += look.places.len();
            look.places.clear();
            look.more_places = false;
            if look.commits > 0 {
                self.places(&owned, &omit, look, names_left)?;
            }
        }
        if look.unnamed > 0 {
            let range = [&["--reflog", "--not", "--all"], &*owned].concat();
            look.unnamed = self.commits(&range, &omit)?;
        }
        Ok(())
    }

    /// Counts the commits, without those that Sandyard itself has made. They stand on the agent's, so
    /// Git cannot leave them out with `--not`.
    fn commits(&self, range: &[&str], taken_over: &[String]) -> SandyardResult<u64> {
        self.listed(&[&["rev-list"], range, &["--"]].concat(), taken_over)
    }

    fn listed(&self, command: &[&str], taken_over: &[String]) -> SandyardResult<u64> {
        let mut found = 0;
        let omit: HashSet<_> = taken_over.iter().map(String::as_bytes).collect();
        self.ask(command, |pipe| {
            records(pipe, b'\n', |commit| {
                found += u64::from(!omit.contains(commit));
                Ok(())
            })
        })?;
        Ok(found)
    }

    /// The same places that `sandyard diff` names when commits stay behind, and every other name that
    /// the agent has made in Git.
    /// `owned` begins with the base.
    fn places(
        &self,
        owned: &[&str],
        taken_over: &[String],
        look: &mut Look,
        names_left: &mut usize,
    ) -> SandyardResult<()> {
        let mut found = Inventory::default();
        let not_base = format!("--no-merged={}", owned[0]);
        for args in [
            &[
                "for-each-ref",
                &not_base,
                "--format=%(objectname) %(refname)",
                // Also notes and places of the agent's own.
                "refs/",
            ][..],
            &["worktree", "list", "--porcelain", "-z"],
        ] {
            self.ask(args, |pipe| found.read(args[0], pipe))?;
        }
        look.more_places = found.extra > 0;
        for left in found.names {
            if *names_left == 0 {
                look.more_places = true;
                break;
            }
            let mut range = vec![&*left.commit, "--not"];
            range.extend(owned);
            range.extend(left.unless_on_branch.then_some("--branches"));
            let count = self.commits(&range, taken_over)?;
            if count > 0 {
                *names_left -= 1;
                look.places.push((left.name, count));
            }
        }
        Ok(())
    }

    fn worktrees(&self, look: &mut Look) -> SandyardResult<()> {
        look.worktrees.complete(self.open()?)?;
        if look.worktrees.count() == 0 {
            return Ok(());
        }
        let mut is_first = true;
        self.ask(&["worktree", "list", "--porcelain", "-z"], |pipe| {
            records(pipe, 0, |line| {
                if let Some(path) = line.strip_prefix(b"worktree ") {
                    // The first one is the copy itself.
                    if !is_first {
                        look.worktrees.add(path);
                    }
                    is_first = false;
                }
                Ok(())
            })
        })?;
        look.worktrees.complete(self.open()?)
    }

    /// Only what is in no commit, for `sandyard diff`. It tells the commits itself.
    pub(crate) fn uncommitted(&self) -> SandyardResult<Look> {
        let mut look = Look {
            unfinished: unfinished(&self.layout.copy_dir)?,
            ..Default::default()
        };
        self.files(&mut look)?;
        Ok(look)
    }

    fn files(&self, look: &mut Look) -> SandyardResult<()> {
        let copy = File::from(self.open()?.into_fd());
        // Git says more clearly what it cannot open, so its answer comes before this trouble.
        let (mut repositories, trouble) = match repositories(&copy) {
            Ok(found) => (found, None),
            Err(e) => (HashSet::new(), Some(e)),
        };
        // `LETTER MODE NUMBER STAGE`, a tab and the name. `H` is a file that Git compares. The other
        // letters are for files whose changes it does not show, apart from `M`, a conflict.
        self.ask(&["ls-files", "-v", "-s", "-z"], |pipe| {
            records(pipe, 0, |entry| {
                let tab = entry.iter().position(|b| *b == b'\t');
                let tab = tab.ok_or_else(|| refuse("Git gives a file without a name."))?;
                if !repositories.is_empty() {
                    let path = Path::new(std::ffi::OsStr::from_bytes(&entry[tab + 1..]));
                    for folder in path.ancestors().skip(1) {
                        look.nested += u64::from(repositories.remove(folder));
                    }
                }
                if !entry.starts_with(b"H ") && !entry.starts_with(b"M ") {
                    look.hidden += 1;
                } else if entry.starts_with(b"H 160000 ") && !is_empty(&copy, &entry[tab + 1..]) {
                    // A submodule starts as an empty folder, and Git does not look into it here.
                    look.new += 1;
                }
                Ok(())
            })
        })?;

        // Without a readable list, a draft of the agent in an admitted file would pass for an ignored file.
        let admitted = admit::read_admissions(self.layout)?;
        look.admitted = admitted.len() as u64;
        let status = "status --porcelain=v1 -z --untracked-files=all --ignored --no-renames \
                      --ignore-submodules=dirty";
        let status: Vec<_> = status.split_whitespace().collect();
        self.ask(&status, |pipe| look.count_files(pipe, &copy, &admitted))?;
        trouble.map_or(Ok(()), Err)
    }
}

impl Eye<'_> {
    /// Every folder of the copy with nothing in it. Git does not name one. The places of `known` are
    /// left out, and so is an empty submodule, because a new copy has the same.
    pub(crate) fn empty_folders(
        &self,
        known: &dyn Fn(&Path) -> bool,
    ) -> SandyardResult<Vec<Vec<u8>>> {
        let copy = File::from(self.open()?.into_fd());
        let mut found = BTreeSet::new();
        walk(
            &copy,
            &mut PathBuf::new(),
            0,
            &mut |path, _, entry, info| {
                if !info.is_dir() || path == Path::new(".git") || known(path) {
                    return Ok(false);
                }
                let mut inside = fs::read_dir(pinned(entry)).map_err(|e| at(path, error(e)))?;
                if inside.next().is_none() {
                    found.insert(path.as_os_str().as_bytes().to_vec());
                }
                Ok(true)
            },
        )?;
        if !found.is_empty() {
            self.ask(&["ls-files", "-s", "-z"], |pipe| {
                records(pipe, 0, |entry| {
                    let tab = entry.iter().position(|b| *b == b'\t');
                    if entry.starts_with(b"160000 ")
                        && let Some(tab) = tab
                    {
                        found.remove(&entry[tab + 1..]);
                    }
                    Ok(())
                })
            })?;
        }
        Ok(found.into_iter().collect())
    }
}

/// The folders in the copy that are a repository of their own. The copy itself is none of them.
fn repositories(copy: &File) -> SandyardResult<HashSet<PathBuf>> {
    let mut found = HashSet::new();
    walk(copy, &mut PathBuf::new(), 0, &mut |path, _, _, _| {
        let name = path.file_name().unwrap_or_default();
        let is_git = name.eq_ignore_ascii_case(".git");
        let parent = path.parent().unwrap_or(Path::new(""));
        if is_git && parent != Path::new("") {
            found.insert(parent.into());
        }
        Ok(!is_git)
    })?;
    Ok(found)
}

/// Every name in a folder, also one that is no text, in order.
pub(crate) fn entries(dir: &File) -> SandyardResult<Vec<OsString>> {
    first_entries(dir, usize::MAX)
}

/// The same for at most `most` names. A folder with more is not read to its end, so then these are the
/// first ones in the order of the disk.
pub(crate) fn first_entries(dir: &File, most: usize) -> SandyardResult<Vec<OsString>> {
    let all = fs::read_dir(pinned(dir)).map_err(error)?.take(most);
    let names: io::Result<Vec<_>> = all.map(|entry| Ok(entry?.file_name())).collect();
    let mut names = names.map_err(error)?;
    names.sort();
    Ok(names)
}

/// Says where the trouble is. The agent has chosen this name.
fn at(path: &Path, mut e: Refusal) -> Refusal {
    if path != Path::new("") {
        let path = escape_untrusted(path.as_os_str().as_bytes(), MAX_PATH);
        e.message = format!("\"{path}\": {}", e.message);
    }
    e
}

/// Calls `each` with the path, its folder and the opened entry, in a fixed order. It follows no link,
/// leaves no disk and opens nothing for reading. `each` says whether to go into a folder.
pub(crate) fn walk(
    dir: &File,
    path: &mut PathBuf,
    depth: usize,
    each: &mut dyn FnMut(&Path, &File, &File, &Metadata) -> SandyardResult<bool>,
) -> SandyardResult<()> {
    let disk = dir.metadata().map_err(error)?.dev();
    for name in entries(dir).map_err(|e| at(path, e))? {
        path.push(&name);
        let entry = open_in_root(dir, Path::new(&name)).map_err(|e| at(path, error(e)))?;
        let info = entry.metadata().map_err(|e| at(path, error(e)))?;
        if info.dev() != disk {
            return Err(at(path, refuse("Another disk begins there.")));
        }
        if each(path, dir, &entry, &info)? && info.is_dir() {
            if depth == MAX_DEPTH {
                return Err(at(path, refuse("The folders are too deep.")));
            }
            walk(&entry, path, depth + 1, each)?;
        }
        path.pop();
    }
    Ok(())
}

impl Look {
    fn count_files(
        &mut self,
        pipe: &mut dyn Read,
        copy: &File,
        admitted: &BTreeMap<String, Vec<String>>,
    ) -> SandyardResult<Vec<u8>> {
        let look = self;
        // The places that nobody in the yard can write to. What is there comes from Sandyard.
        let locked = wall::protected_paths_for_run(None)?;
        let locked = locked.iter().filter(|p| p.root == ProtectedRoot::Copy);
        let locked: Vec<_> = locked.map(|p| &*p.relative_path).collect();
        let mut folders: HashMap<Vec<u8>, u64> = HashMap::new();
        records(pipe, 0, |entry| {
            // Two letters, a space and the name.
            let (Some(letters), Some(name)) = (entry.get(..2), entry.get(3..)) else {
                return Err(refuse("Git gives a file without a name."));
            };
            let path = Path::new(std::ffi::OsStr::from_bytes(name));
            // Something staged for such a place is still work.
            let staged = !matches!(letters[0], b' ' | b'?' | b'!');
            if !staged && locked.iter().any(|place| path.starts_with(place)) {
                return Ok(());
            }
            // Also what lies in a folder in the place of such a file.
            let mut above = path.ancestors().filter_map(Path::to_str);
            let was_admitted = above.any(|name| admitted.contains_key(name));
            match letters {
                // No placeholder is ever created here, even if Git ignores the name.
                b"!!" | b"??" if path.starts_with(wall::PROJECT_SETTINGS) => look.new += 1,
                b"!!" if was_admitted && !is_admitted(copy, path, admitted) => look.new += 1,
                b"!!" => {
                    look.ignored += 1;
                    let end = name.iter().position(|b| *b == b'/');
                    if let Some(folder) = end.map(|end| &name[..end]) {
                        if let Some(count) = folders.get_mut(folder) {
                            *count += 1;
                        } else if folders.len() < MAX_COUNTED {
                            folders.insert(folder.into(), 1);
                        }
                    }
                }
                b"??" if is_admitted(copy, path, admitted) => (),
                b"??" => look.new += 1,
                _ => {
                    look.changed += 1;
                    look.staged += u64::from(letters[0] != b' ');
                    look.unstaged += u64::from(letters[1] != b' ');
                }
            }
            Ok(())
        })?;
        let mut folders: Vec<_> = folders.into_iter().collect();
        folders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        folders.truncate(MAX_FOLDERS);
        let shown = folders
            .iter()
            .map(|(name, n)| (escape_untrusted(name, 60), *n));
        look.folders = shown.collect();
        Ok(Vec::new())
    }
}

/// How many of these tags the owner's repository does not have, by their numbers, whatever names it
/// has for them now. It looks at single tags only in the first group with such a one, so there can
/// be more.
fn foreign_tags(meta: &CopyMetadata, tags: &[String]) -> SandyardResult<u64> {
    // With one number that is not there, Git refuses the whole question. The base is always there,
    // and a tag can also point to no commit.
    let has = |tags: &[String]| -> SandyardResult<bool> {
        let git = SafeGit::owner(&meta.place).args(["rev-list", "--max-count=1"]);
        let answer = git.args([&meta.base_commit]).args(tags).run()?;
        Ok(answer.status_code == 0)
    };
    for group in tags.chunks(500) {
        if !has(group)? {
            let mut foreign = 0;
            for tag in group {
                foreign += u64::from(!has(std::slice::from_ref(tag))?);
            }
            return Ok(foreign.max(1));
        }
    }
    Ok(0)
}

/// Reads an answer with this byte after each record. No name is longer than this.
fn records(
    pipe: &mut dyn Read,
    end: u8,
    mut each: impl FnMut(&[u8]) -> SandyardResult<()>,
) -> SandyardResult<Vec<u8>> {
    let mut pipe = BufReader::new(pipe);
    let mut record = vec![];
    loop {
        record.clear();
        let mut piece = (&mut pipe).take(65536);
        if piece.read_until(end, &mut record).map_err(error)? == 0 {
            return Ok(vec![]);
        }
        if record.pop() != Some(end) {
            return Err(refuse("Incomplete or oversized answer from Git."));
        }
        each(&record)?;
    }
}

/// Anything but a clear "not there" counts.
pub(crate) fn unfinished(copy: &Path) -> SandyardResult<bool> {
    let copy = anchor(copy)?;
    let is_there = |name: &&str| {
        let there = child(&copy, &Path::new(".git").join(name));
        !there.is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    };
    Ok(UNFINISHED.iter().any(is_there))
}

/// A missing folder holds nothing either. A link, a file or a folder that cannot be read does.
fn is_empty(copy: &File, name: &[u8]) -> bool {
    match child(copy, Path::new(std::ffi::OsStr::from_bytes(name))) {
        Err(e) => e.kind() == io::ErrorKind::NotFound,
        Ok(folder) => fs::read_dir(pinned(&folder)).is_ok_and(|mut f| f.next().is_none()),
    }
}

/// Whether this is still the file of the owner. Follows no link.
fn is_admitted(copy: &File, path: &Path, admitted: &BTreeMap<String, Vec<String>>) -> bool {
    let Some(known) = path.to_str().and_then(|name| admitted.get(name)) else {
        return false;
    };
    let digest = || -> io::Result<String> {
        let file = child(copy, path)?;
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut hash = Sha256::new();
        // One more, because a longer file that only begins like the owner's is not theirs any more.
        io::copy(
            &mut File::open(pinned(&file))?.take(MAX_ADMITTED + 1),
            &mut hash,
        )?;
        Ok(format!("{:x}", hash.finalize()))
    };
    digest().is_ok_and(|digest| known.contains(&digest))
}

pub(crate) const UNFINISHED_LINE: &str = "a merge, a rebase or the like that is not finished";

fn hidden_line(n: u64) -> Option<String> {
    let files = count(n, "file", "files");
    (n > 0).then(|| format!("{files} whose changes Git was told not to show"))
}

fn nested_line(n: u64) -> Option<String> {
    let what = count(n, "repository", "repositories");
    let line = format!("{what} inside a folder with committed files, where Git does not show it");
    (n > 0).then_some(line)
}

fn ignored_line(n: u64, folders: &[(impl fmt::Display, u64)]) -> Option<String> {
    let mut line = format!("{} that Git ignores", count(n, "file", "files"));
    if !folders.is_empty() {
        line += &format!(", most of them in {}", list(folders));
    }
    (n > 0).then_some(line)
}

fn list(all: &[(impl fmt::Display, u64)]) -> String {
    let all: Vec<_> = all.iter().map(|(n, c)| format!("\"{n}\" ({c})")).collect();
    all.join(", ")
}

pub(crate) fn work_lines(look: &Look) -> Vec<String> {
    let mut lines = vec![];
    if look.commits > 0 {
        let commits = count(look.commits, "commit", "commits");
        let mut line = format!("{commits} not landed");
        line += &match (look.places.is_empty(), look.more_places) {
            (true, _) => String::new(),
            (false, false) => format!(", in {}", list(&look.places)),
            (false, true) => format!(", in {} and more places", list(&look.places)),
        };
        lines.push(line);
    }
    lines.extend(look.taken_back.as_ref().map(Gone::line));
    if look.unfinished {
        lines.push(UNFINISHED_LINE.into());
    }
    lines.extend(look.worktrees.line());
    if look.unnamed > 0 {
        let (it, older) = match look.unnamed {
            1 => ("It", "an older version of a commit"),
            _ => ("They", "older versions of commits"),
        };
        lines.push(format!(
            "{} that no branch names any more. {it} may be {older} that you have landed.",
            count(look.unnamed, "commit", "commits")
        ));
    }
    for (n, what) in [
        (look.changed, "changed and not committed"),
        (look.new, "new and not committed"),
    ] {
        if n > 0 {
            lines.push(format!("{} {what}", count(n, "file", "files")));
        }
    }
    lines.extend(hidden_line(look.hidden));
    lines.extend(nested_line(look.nested));
    lines
}

/// The same, and what goes with the copy and is no work of the agent.
pub(crate) fn lines(look: &Look) -> Vec<String> {
    let mut lines = work_lines(look);
    lines.extend(ignored_line(look.ignored, &look.folders));
    if look.admitted > 0 {
        let files = count(look.admitted, "file", "files");
        lines.push(format!("{files} that you admitted"));
    }
    lines
}

pub(crate) fn count(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// In the place of the path of nono.
    pub(crate) const NO_WALLS: &str = "no walls";

    pub(crate) fn no_walls() -> KeptNono {
        KeptNono::at(Path::new(NO_WALLS))
    }

    #[test]
    fn the_last_landed_commit_is_escaped_in_the_line() {
        let gone = Gone {
            last: "abc\nnot-a-commit".into(),
            commits: None,
            state: GoneState::Unknown,
        };
        let line = gone.line();
        assert!(!line.contains('\n'), "{line}");
        assert!(line.contains("abc\\nnot-a-commit"), "{line}");
        assert!(!line.contains("abc\nnot-a-commit"), "{line}");
    }

    #[test]
    fn a_walk_that_cannot_go_on_names_the_folder() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        let look = || {
            let root = anchor(&root).unwrap();
            walk(&root, &mut PathBuf::new(), 0, &mut |_, _, _, _| Ok(true))
        };
        look().unwrap();
        let closed = root.join("a/closed");
        fs::create_dir_all(&closed).unwrap();
        let rights = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
        rights(0o000);
        let e = look().unwrap_err();
        rights(0o700);
        assert!(e.message.starts_with("\"a/closed\": "), "{e:?}");
        fs::create_dir_all(root.join("b/".repeat(MAX_DEPTH + 2))).unwrap();
        let e = look().unwrap_err();
        assert!(e.message.starts_with("\"b/b/b/"), "{e:?}");
        assert!(e.message.ends_with("The folders are too deep."), "{e:?}");
    }

    pub(crate) fn without_walls(
        copy: &Path,
        args: &[&str],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        plainly(copy, &safe_git::offline_command(args), read)
    }

    /// A command of an offline yard, without the yard.
    pub(crate) fn plainly(
        copy: &Path,
        command: &[OsString],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        let _guard = yards::FORK_GUARD.read().unwrap();
        let output = std::process::Command::new(&command[0])
            .args(&command[1..])
            .current_dir(copy)
            .output()
            .unwrap();
        Ok(SafeGitOutput {
            status_code: output.status.code().unwrap(),
            stdout: read(&mut &output.stdout[..])?,
            stderr: output.stderr,
        })
    }

    #[test]
    fn project_settings_count_as_work_even_when_ignored() {
        let copy = File::open(".").unwrap();
        for status in [
            b"!! .sandyard.toml\0".as_slice(),
            b"?? .sandyard.toml\0",
            b"!! .sandyard.toml/child\0",
        ] {
            let mut look = Look::default();
            look.count_files(&mut &status[..], &copy, &BTreeMap::new())
                .unwrap();
            assert_eq!(look.new, 1);
            assert!(look.has_work());
        }
    }

    #[test]
    fn an_answer_that_is_cut_off_or_too_long_is_none() {
        let read = |bytes: &[u8]| {
            let mut found = vec![];
            let mut pipe = bytes;
            records(&mut pipe, 0, |entry| {
                found.push(entry.len());
                Ok(())
            })
            .map(|_| found)
        };
        assert!(read(b"").unwrap().is_empty());
        assert_eq!(read(b"a\0bc\0").unwrap(), [1, 2]);
        assert!(read(b"a\0bc").is_err());
        let long = |n| [vec![b'x'; n], vec![0]].concat();
        assert_eq!(read(&long(65535)).unwrap(), [65535]);
        assert!(read(&long(65536)).is_err());
    }

    #[test]
    fn only_the_file_itself_counts_as_admitted() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("file");
        let copy = anchor(folder.path()).unwrap();
        let sum = format!("{:x}", Sha256::digest("owner"));
        let admitted = BTreeMap::from([("file".to_string(), vec![sum])]);
        let check = || is_admitted(&copy, Path::new("file"), &admitted);
        fs::write(&path, "owner").unwrap();
        assert!(check());
        fs::write(&path, "agent").unwrap();
        assert!(!check());

        // The largest file that can be admitted, and the same with one more byte of the agent.
        let largest = vec![0; MAX_ADMITTED as usize];
        fs::write(&path, &largest).unwrap();
        let sum = format!("{:x}", Sha256::digest(&largest));
        let admitted_largest = BTreeMap::from([("file".to_string(), vec![sum])]);
        let check_largest = || is_admitted(&copy, Path::new("file"), &admitted_largest);
        assert!(check_largest());
        let mut longer = File::options().append(true).open(&path).unwrap();
        longer.write_all(b"x").unwrap();
        assert!(!check_largest());

        // A pipe that gives the same bytes. It is open for a moment, so that nothing waits for ever.
        fs::remove_file(&path).unwrap();
        let made = {
            let _guard = yards::FORK_GUARD.read().unwrap();
            std::process::Command::new("mkfifo").arg(&path).status()
        };
        assert!(made.unwrap().success());
        let mut pipe = File::options().read(true).write(true).open(&path).unwrap();
        pipe.write_all(b"owner").unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(pipe);
        });
        assert!(!check());
    }
}
