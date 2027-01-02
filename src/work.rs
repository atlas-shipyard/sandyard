//! What a copy holds that is nowhere else. `sandyard delete` and an update that would replace the copy
//! ask the same question here. Git looks into the copy, in an offline yard that can write nowhere.
//! Every number and name in the answer comes from the agent.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::delete::witness::Owned;
use crate::escape::{escape_untrusted, shell_name};
use crate::folders::{anchor, child, error, open_checked_dir, open_in_root, pinned, refuse};
use crate::handover::Inventory;
use crate::land::{Gone, GoneState};
use crate::nono::KeptNono;
use crate::printed::git_here;
use crate::safe_git::SafeGit;
use crate::types::{
    CheckedDir, CopyMetadata, INSIDE_COPY_DIR, LeftFiles, OfflinePlan, OfflineYardSpec,
    ProtectedRoot, Refusal, RefusalKind, SafeGitOutput, SandyardResult, Worktrees, YardLayout,
    YardLimits,
};
use crate::{admit, land, offline, safe_git, wall};

/// So many places with commits are named for the whole yard, and so many folders for each copy.
pub(crate) const MAX_PLACES: usize = 20;
const MAX_FOLDERS: usize = 3;
const MAX_WORKTREES: usize = 10;
const MAX_PATH: usize = 180;
/// Among so many folders with ignored files the largest ones are searched.
const MAX_COUNTED: usize = 1000;
/// So many different uncommitted files are counted exactly.
pub(crate) const MAX_UNCOMMITTED: u64 = 10_000;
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
    /// Advice for the owner, separate from work that would make manual deletion refuse.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) deliveries: Vec<String>,
    /// Where the first ones are, escaped, with their number. One commit can be in several places.
    pub(crate) places: Vec<(String, u64)>,
    pub(crate) more_places: bool,
    pub(crate) changed: u64,
    /// The same files by where the change is. One file can be in both.
    pub(crate) staged: u64,
    pub(crate) unstaged: u64,
    pub(crate) new: u64,
    /// So many files are in [`Self::changed`] or [`Self::new`] twice, for example one that the agent has taken
    /// out of Git and left in its folder. Git gives it as deleted and as new.
    #[serde(default)]
    pub(crate) twice: u64,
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
    /// What this look has counted as the owner's, because a branch or a tag had it. Who deletes the
    /// yard makes sure of it again, see [`crate::delete::witness`].
    #[serde(skip)]
    pub(crate) owned: Owned,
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

    pub(crate) fn advice(&self) -> String {
        let mut line = self.line();
        if let Some(command) = self.way_back() {
            line += &format!(". To keep them in your project, run `{command}` there");
        }
        line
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

    /// How many different files are in no commit. It is exact up to [`MAX_UNCOMMITTED`], and more than that is
    /// never less.
    pub(crate) fn uncommitted(&self) -> u64 {
        self.changed + self.new - self.twice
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

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Search {
    Delete,
    Retention,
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
                crate::report::said_by_git(said, 300)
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

    pub(crate) fn open(&self) -> SandyardResult<CheckedDir> {
        let name = self.layout.copy_dir.file_name().unwrap_or_default();
        open_checked_dir(&self.layout.yard_dir, Path::new(name))
    }

    /// Only a hint for which of the owner's recorded deliveries to compare.
    pub(crate) fn head(&self) -> SandyardResult<String> {
        let args = ["rev-parse", "--verify", "HEAD^{commit}"];
        let head = self.ask(&args, |pipe| offline::bounded(pipe, 41))?;
        let id = head.strip_suffix(b"\n").unwrap_or(&head);
        if !crate::sync::is_commit_id(id) {
            return Err(refuse("Git did not name the commit of the copy."));
        }
        String::from_utf8(id.to_vec()).map_err(offline::invalid)
    }

    pub(crate) fn look(&self, names_left: &mut usize) -> SandyardResult<Look> {
        self.inspect(names_left, Search::Delete)
    }

    pub(crate) fn inspect(&self, names_left: &mut usize, search: Search) -> SandyardResult<Look> {
        let mut meta = land::read_note(&self.layout.copy_meta_file)?;
        if let Some(landed) = self.landed {
            meta.base_commit = landed.into();
            land::check_note(&meta)?;
        }
        // What the owner has. Git stops if the copy does not have the base. But the agent may delete
        // a branch that `--resolve` has put there, so Git skips such a commit if it is gone.
        let mut owned = vec![&*meta.base_commit, "--ignore-missing"];
        let mut look = Look {
            unfinished: unfinished(&self.layout.copy_dir)?,
            ..Default::default()
        };
        let deliveries = meta.given.iter().chain(&meta.offers).map(String::as_str);
        let mut missing = land::unkept(
            &meta,
            deliveries.clone().filter(|id| *id != meta.base_commit),
        );
        owned.extend(deliveries.clone().filter(|id| !missing.contains_key(id)));
        let held = deliveries.clone().filter(|id| *id != meta.base_commit);
        let held = held
            .filter(|id| !missing.contains_key(id))
            .map(str::to_owned);
        look.owned.delivered = held.collect();
        look.owned.delivered.sort_unstable();
        look.owned.delivered.dedup();
        // A delivery is recorded before it arrives. Only a commit actually in the copy
        // can go with it. Count it separately from the agent's work, even when it is
        // loose. Never exclude an uncertain delivery from automatic checks without
        // giving the yard a reason to stay.
        if !missing.is_empty() {
            let mut args = vec!["rev-list", "--no-walk=unsorted", "--ignore-missing"];
            args.extend(missing.keys().copied());
            args.push("--");
            let mut present = HashSet::new();
            let read = self.ask(&args, |pipe| {
                records(pipe, b'\n', |line| {
                    if let Ok(name) = std::str::from_utf8(line)
                        && let Some((&id, _)) = missing.get_key_value(name)
                    {
                        present.insert(id);
                    }
                    Ok(())
                })
            });
            if search == Search::Retention {
                read?;
            } else if read.is_err() {
                look.deliveries.push(
                    "Git could not check which earlier deliveries would go with the copy".into(),
                );
                // One of them may be the last copy, and nobody can ask about it when the yard goes.
                look.owned.unknown = true;
            }
            // Show the newest syncs first, then the other commits the owner
            // gave the copy. A commit can be in both lists.
            for id in deliveries.rev() {
                let Some(available) = missing.remove(id) else {
                    continue;
                };
                if present.contains(id) {
                    let offered = meta.offers.iter().any(|offer| offer == id);
                    look.deliveries.push(delivery_line(id, offered, available));
                    // The owner's Git may not have it, now or when the yard goes: then the copy
                    // can have the last one. Who deletes the yard asks, see [`crate::delete::witness`].
                    look.owned.delivered.push(id.to_owned());
                    look.owned.named.push(id.to_owned());
                } else if search == Search::Retention {
                    continue;
                }
                owned.push(id);
            }
        }
        owned.extend(self.also);
        look.owned.landed = self
            .also
            .iter()
            .chain(&self.landed)
            .map(|c| c.to_string())
            .collect();
        look.owned.landed.sort_unstable();
        look.owned.landed.dedup();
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
        // Without a readable list, a draft of the agent in an admitted file would pass for an ignored file.
        let admitted = admit::read_admissions(self.layout)?;
        self.files(&mut look, &admitted, &mut |_| ())?;
        if search == Search::Retention {
            look.lost = self.lost(&look, &meta, &owned)?;
        }
        Ok(look)
    }

    /// Every commit in the copy that the owner does not have and that [`Self::look`] has not counted,
    /// such as a stash that was dropped or what a removed worktree held. It counts the objects
    /// themselves, so neither a name nor a list that the agent can write decides about it.
    ///
    /// Also every annotated tag that the owner does not have, and every name that points to files
    /// without a commit. A copy starts with the owner's tags, but without their names.
    fn lost(&self, look: &Look, meta: &CopyMetadata, owned: &[&str]) -> SandyardResult<u64> {
        let is_number = |c: &String| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit());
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
        others += foreign_tags(meta, &tags)?;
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
        range.extend_from_slice(owned);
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
        let ids = Self::missing_landing(&meta, gone)?;
        let mut omit = meta.taken_over;
        omit.extend(ids);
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

    fn missing_landing(meta: &CopyMetadata, gone: &Gone) -> SandyardResult<Vec<String>> {
        land::check_note(meta)?;
        let count = gone
            .commits
            .ok_or_else(|| refuse("The landing size is unknown."))?;
        let landing = meta
            .landed
            .as_ref()
            .ok_or_else(|| refuse("The landing changed."))?;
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
        if ids.lines().count() as u64 != count
            || !ids
                .lines()
                .all(|id| crate::sync::is_commit_id(id.as_bytes()))
        {
            return Err(refuse("Your branches or tags changed during the count."));
        }
        Ok(ids.lines().map(str::to_owned).collect())
    }

    /// A restored copy can predate the landing that its note remembers.
    pub(crate) fn landed_here(&self, meta: &CopyMetadata, gone: &Gone) -> SandyardResult<u64> {
        let ids = Self::missing_landing(meta, gone)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut range = vec!["rev-list", "--no-walk=unsorted", "--ignore-missing"];
        range.extend(ids.iter().map(String::as_str));
        range.push("--");
        self.listed(&range, &[])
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

    /// Only what is in no commit, for `sandyard diff`. It tells the commits itself. `name` gets the name of
    /// each file that counts as changed or new, some of them twice.
    ///
    /// `admitted` is the list that the caller has read. A second reading could fail alone, and then a
    /// changed file would be missing without a word.
    pub(crate) fn uncommitted(
        &self,
        admitted: &BTreeMap<String, Vec<String>>,
        name: &mut dyn FnMut(&[u8]),
    ) -> SandyardResult<Look> {
        let mut look = Look {
            unfinished: unfinished(&self.layout.copy_dir)?,
            ..Default::default()
        };
        self.files(&mut look, admitted, name)?;
        Ok(look)
    }

    fn files(
        &self,
        look: &mut Look,
        admitted: &BTreeMap<String, Vec<String>>,
        name: &mut dyn FnMut(&[u8]),
    ) -> SandyardResult<()> {
        let folder = self.open()?;
        let copy = File::from(self.open()?.into_fd());
        let mut wait = None;
        let until = offline::until(self.time_limit);
        let found = repositories(&copy, &mut wait, &offline::seldom(&until));
        if let Some(wait) = wait {
            return Err(offline::waits(folder.path(), &wait));
        }
        // Git says more clearly what it cannot open, so its answer comes before this trouble. But this has
        // not seen all files then.
        let (mut repositories, trouble) = match found {
            Ok(found) => {
                offline::nothing_waits(&folder, Part::Files)?;
                (found, None)
            }
            Err(e) => {
                offline::nothing_keeps_git_waiting(&folder, Part::Files, &until)?;
                (HashSet::new(), Some(e))
            }
        };
        // Files that Git can give once more.
        let mut again = HashSet::new();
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
                    name(&entry[tab + 1..]);
                    if again.len() as u64 <= MAX_UNCOMMITTED {
                        again.insert(entry[tab + 1..].to_vec());
                    }
                }
                Ok(())
            })
        })?;

        look.admitted = admitted.len() as u64;
        let status = "status --porcelain=v1 -z --untracked-files=all --ignored --no-renames \
                      --ignore-submodules=dirty";
        let status: Vec<_> = status.split_whitespace().collect();
        self.ask(&status, |pipe| {
            look.count_files(pipe, &copy, admitted, &mut again, name)
        })?;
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

/// The files outside of a Git folder that Git opens without a look at their kind.
const OPENED: [&str; 4] = [".gitattributes", ".gitignore", ".gitmodules", ".mailmap"];
/// Git makes this socket itself. To open a socket fails at once, so nothing waits there.
const MONITOR: &str = "fsmonitor--daemon.ipc";

/// Where Git opens files in a copy.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Part {
    /// The folder `.git`. Every question does that.
    Records,
    /// Everywhere else, also in the `.git` of a repository inside the copy. Only a question about the
    /// files of the agent does that. In a big project it takes long to look there.
    Files,
}

/// A place where Git would wait, and what is there.
pub(crate) type Wait = (PathBuf, &'static str);

/// The first pipe, socket or device at a place in this part that Git opens. This opens only folders, and
/// goes through no link. A folder that lets nobody in is left out, because Git cannot open anything there
/// either, and says that more clearly. Whatever else this cannot see is an error, and so is a `.git` of the
/// copy that is a link or a file, because it names another place.
pub(crate) fn keeps_git_waiting(
    copy: &File,
    part: Part,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Option<Wait>> {
    if part == Part::Files {
        return look_for_waits(copy, &mut PathBuf::new(), 0, false, check);
    }
    let mut path = PathBuf::from(".git");
    let elsewhere = || {
        let words = "This is no folder, so Git would look for its files somewhere else.";
        at(Path::new(".git"), refuse(words)).with_hint(format!(
            "Look at what the agent did in its copy. Deletion with `--force` removes everything \
             in the yard. {}",
            crate::printed::CHOOSE_AGAIN
        ))
    };
    let records = child(copy, &path);
    if matches!(&records, Err(e) if e.raw_os_error() == Some(libc::ELOOP)) {
        return Err(elsewhere());
    }
    let Some(records) = reached(records).map_err(|e| at(&path, e))? else {
        return Ok(None);
    };
    let kind = records.metadata().map_err(|e| at(&path, error(e)))?;
    if kind.is_dir() {
        return look_for_waits(&records, &mut path, 1, true, check);
    }
    match holds_up(kind.file_type(), OsStr::new(".git"), true) {
        Some(what) => Ok(Some((path, what))),
        None => Err(elsewhere()),
    }
}

/// The refusal of the folder at `path`, which lies in `dir`. The owner can always do what it says, also when
/// no yard starts with this copy.
fn too_deep(dir: &File, path: &Path) -> Refusal {
    let mut hint =
        "Move a folder of this path out of the agent's copy, and then try again.".to_owned();
    let above = path.components().count().saturating_sub(1);
    // The kernel does not name a very long path.
    if let Ok(place) = fs::read_link(pinned(dir))
        && let Some(copy) = place.ancestors().nth(above)
    {
        hint += &format!(
            " The copy is:\n  {}",
            shell_name(copy.as_os_str().as_bytes())
        );
    }
    at(path, refuse("The folders are too deep.")).with_hint(hint)
}

pub(crate) const A_SOCKET: &str = "a socket";

/// What holds Git up when it opens this entry.
fn holds_up(kind: fs::FileType, name: &OsStr, is_in_git: bool) -> Option<&'static str> {
    let is_opened = is_in_git || OPENED.iter().any(|opened| name == *opened);
    if !is_opened || kind.is_file() || kind.is_dir() || kind.is_symlink() {
        None
    } else if kind.is_fifo() {
        Some("a pipe")
    } else if !kind.is_socket() {
        Some("a device")
    } else {
        (name != MONITOR).then_some(A_SOCKET)
    }
}

/// Nothing if the entry is gone, is a link by now, or lies in a folder that lets nobody in.
fn reached<T>(entry: io::Result<T>) -> SandyardResult<Option<T>> {
    match entry {
        Ok(entry) => Ok(Some(entry)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::EACCES | libc::ELOOP)
            ) =>
        {
            Ok(None)
        }
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            Err(refuse("Another disk begins there."))
        }
        Err(e) => Err(error(e)),
    }
}

/// `check` is asked at each entry, because one folder can have a great many.
fn look_for_waits(
    dir: &File,
    path: &mut PathBuf,
    depth: usize,
    is_in_git: bool,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Option<Wait>> {
    check()?;
    let all = match fs::read_dir(pinned(dir)) {
        Ok(all) => all,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Who may enter a folder can open a name there without a list of the names.
            return match reached(child(dir, Path::new("."))).map_err(|e| at(path, e))? {
                None => Ok(None),
                Some(_) => {
                    let words = "Nobody can list this folder, but Git can open files in it.";
                    let e = at(path, refuse(words));
                    Err(match fs::read_link(pinned(dir)) {
                        Ok(place) => e.with_hint(format!(
                            "This gives you the rights back:\n  chmod u+rwx {}",
                            shell_name(place.as_os_str().as_bytes())
                        )),
                        Err(_) => e,
                    })
                }
            };
        }
        Err(e) => return Err(at(path, error(e))),
    };
    // They come later, so that only one folder is open for each level.
    let mut folders = vec![];
    for entry in all {
        check()?;
        let entry = entry.map_err(|e| at(path, error(e)))?;
        let name = entry.file_name();
        let kind = reached(entry.file_type()).map_err(|e| at(&path.join(&name), e))?;
        let Some(kind) = kind else { continue };
        if depth == 0 && name == ".git" {
            // The other part.
            continue;
        }
        let is_in_git = is_in_git || name.eq_ignore_ascii_case(".git");
        if kind.is_dir() {
            folders.push((name, is_in_git));
        } else if let Some(what) = holds_up(kind, &name, is_in_git) {
            return Ok(Some((path.join(&name), what)));
        }
    }
    for (name, is_in_git) in folders {
        path.push(&name);
        if let Some(inner) = reached(child(dir, Path::new(&name))).map_err(|e| at(path, e))? {
            // Not only at the limit: a look can begin below it.
            if depth >= MAX_DEPTH {
                return Err(too_deep(dir, path));
            }
            let found = look_for_waits(&inner, path, depth + 1, is_in_git, check)?;
            if found.is_some() {
                return Ok(found);
            }
        }
        path.pop();
    }
    Ok(None)
}

/// The folders in the copy that are a repository of their own. The copy itself is none of them. This sees
/// every file of the agent, so it is the look at [`Part::Files`] too, and ends at the first `wait`.
fn repositories(
    copy: &File,
    wait: &mut Option<Wait>,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<HashSet<PathBuf>> {
    let mut found = HashSet::new();
    walk(copy, &mut PathBuf::new(), 0, &mut |path, _, entry, info| {
        check()?;
        let name = path.file_name().unwrap_or_default();
        let is_git = name.eq_ignore_ascii_case(".git");
        if path == Path::new(".git") {
            return Ok(false);
        }
        *wait = if is_git && info.is_dir() {
            let depth = path.components().count();
            look_for_waits(entry, &mut path.into(), depth, true, check)?
        } else {
            holds_up(info.file_type(), name, is_git).map(|what| (path.into(), what))
        };
        if wait.is_some() {
            return Err(refuse("Git cannot go on there."));
        }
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
            if depth >= MAX_DEPTH {
                return Err(too_deep(dir, path));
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
        again: &mut HashSet<Vec<u8>>,
        found: &mut dyn FnMut(&[u8]),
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
            let before = look.changed + look.new;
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
            if look.changed + look.new > before {
                found(name);
                look.twice += u64::from(again.contains(name));
                // Not in the index any more, so it comes again if the file is still there. More of them than
                // this are too many for the total anyway.
                if letters[0] == b'D' && again.len() as u64 <= MAX_UNCOMMITTED {
                    again.insert(name.to_vec());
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
    is_any_there(copy, &UNFINISHED)
}

/// The same for what Git leaves there beside those, or without them: changes that it has put aside for a
/// merge, and the rest of several commits to pick. Only the comparison with other yards asks for it.
pub(crate) fn has_more_to_do(copy: &Path) -> SandyardResult<bool> {
    is_any_there(copy, &["MERGE_AUTOSTASH", "sequencer"])
}

fn is_any_there(copy: &Path, names: &[&str]) -> SandyardResult<bool> {
    let copy = anchor(copy)?;
    let is_there = |name: &&str| {
        let there = child(&copy, &Path::new(".git").join(name));
        !there.is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    };
    Ok(names.iter().any(is_there))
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
        let shown = folders.iter().map(|(_, files)| files).sum::<u64>();
        let part = match shown > n / 2 {
            true => "most of them in",
            false => "including those in",
        };
        line += &format!(", {part} {}", list(folders));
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
        let mut line = format!("{commits} since the saved base");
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
    lines.extend(look.deliveries.iter().cloned());
    lines.extend(ignored_line(look.ignored, &look.folders));
    if look.admitted > 0 {
        let files = count(look.admitted, "file", "files");
        lines.push(format!("{files} that you admitted"));
    }
    lines
}

/// Advice for a copy that is being replaced. Keep it out of the counts and saved
/// notes that decide whether to keep the previous copy.
pub(crate) fn delivery_advice(lines: &[String]) -> Vec<String> {
    // git_here has already quoted the project for the shell. Keep every
    // command whole, including its final commit number.
    let mut advice: Vec<_> = lines
        .iter()
        .take(MAX_PLACES)
        .map(|line| crate::escape::escape_already_escaped(line, usize::MAX))
        .collect();
    if lines.len() > MAX_PLACES {
        let more = count(
            (lines.len() - MAX_PLACES) as u64,
            "more delivery",
            "more deliveries",
        );
        advice.push(format!("{more} not shown"));
    }
    advice
}

/// The number comes from the checked copy note, never from the agent's Git.
pub(crate) fn delivery_line(id: &str, offered: bool, available: bool) -> String {
    let short = &id[..12];
    let how = if offered {
        "delivered with `sandyard sync`"
    } else {
        "gave the copy"
    };
    if !available {
        return format!(
            "Sandyard cannot tell whether a branch or tag of yours still has {short}, which you {how}. \
             The copy was the last known place for this commit"
        );
    }
    let keep = git_here(&format!("branch delivered-{short} {id}"));
    format!(
        "The commit {short} that you {how} is on no branch or tag of yours now. To keep it in your project, run `{keep}`"
    )
}

pub(crate) fn count(n: u64, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::yards;
    use std::io::Write;

    #[test]
    fn delivery_line_names_the_project_when_set() {
        let id = "0123456789abcdef0123456789abcdef01234567";
        let plain = crate::printed::without_project(|| delivery_line(id, true, true));
        let expected_plain = format!("`git branch delivered-0123456789ab {id}`");
        assert!(plain.contains(&expected_plain), "{plain}");
        let other = Path::new("/tmp/a b");
        let named = crate::printed::in_project_path(other, || delivery_line(id, true, true));
        let expected = format!("`git -C '/tmp/a b' branch delivered-0123456789ab {id}`");
        assert!(named.contains(&expected), "{named}");
    }

    #[test]
    fn an_unreadable_delivery_names_the_last_known_place_without_a_branch_command() {
        let line = delivery_line("0123456789abcdef0123456789abcdef01234567", true, false);
        assert!(line.contains("0123456789ab"), "{line}");
        assert!(line.contains("The copy was the last known place"), "{line}");
        assert!(!line.contains("branch delivered-"), "{line}");
    }

    #[test]
    fn one_question_covers_both_given_and_offered_commits() {
        use crate::update::tests::{Case, git};
        let case = Case::new();
        let layout = &case.spec.layout;
        let mut meta = land::read_note(&layout.copy_meta_file).unwrap();
        let owner = &meta.place.worktree;
        git(owner, &["commit", "--allow-empty", "-qm", "draft"]);
        let draft = git(owner, &["rev-parse", "HEAD"]);
        git(
            case.copy(),
            &["fetch", "-q", owner.to_str().unwrap(), &draft],
        );
        git(
            owner,
            &["commit", "--allow-empty", "--amend", "-qm", "final"],
        );
        meta.given.push(git(owner, &["rev-parse", "HEAD"]));
        meta.offers.push(draft.clone());
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
        let eye = Eye {
            layout,
            limits: &case.spec.effective_rules.rules.limits,
            binary: &no_walls(),
            scratch: &layout.yard_dir,
            time_limit: Duration::from_secs(10),
            also: None,
            landed: None,
        };
        land::DELIVERY_QUERIES.set(0);
        let look = eye.look(&mut 0).unwrap();
        assert_eq!(look.deliveries, [delivery_line(&draft, true, true)]);
        assert_eq!(land::DELIVERY_QUERIES.get(), 1);

        // An expired object must not hide a different delivery or suggest a branch
        // at an unknown commit. A tag still protects the draft.
        let expired = "f".repeat(40);
        let ids = [draft.as_str(), expired.as_str(), meta.given[0].as_str()];
        let check = || land::unkept(&meta, ids.into_iter());
        assert_eq!(
            check(),
            BTreeMap::from([(draft.as_str(), true), (expired.as_str(), false)])
        );
        git(owner, &["tag", "saved", &draft]);
        assert_eq!(check(), BTreeMap::from([(expired.as_str(), false)]));

        // Only the copy still has these commits. Put the latest delivery last
        // in hash order too, so sorting by hash would hide it past the limit.
        let mut ids: Vec<_> = (0..=MAX_PLACES)
            .map(|n| {
                git(
                    case.copy(),
                    &["commit-tree", "HEAD^{tree}", "-m", &n.to_string()],
                )
            })
            .collect();
        ids.sort();
        meta.given = vec![ids[MAX_PLACES].clone()];
        meta.offers = ids.clone();
        yards::write_copy_metadata(&layout.copy_meta_file, &meta).unwrap();
        let look = eye.look(&mut 0).unwrap();
        assert_eq!(look.deliveries.len(), ids.len());
        let advice = delivery_advice(&look.deliveries);
        for (line, id) in advice.iter().zip(ids.iter().rev().take(MAX_PLACES)) {
            assert_eq!(line, &delivery_line(id, true, false));
        }
        assert_eq!(advice[MAX_PLACES], "1 more delivery not shown");
    }

    #[test]
    fn generated_git_records_keep_their_boundaries() {
        use crate::generated::{Inputs, refused};

        let mut inputs = Inputs::new();
        for end in [0, b'\n'] {
            inputs.case((end, b"x"));
            let err = records(&mut &b"x"[..], end, |_| Ok(())).unwrap_err();
            refused(
                err,
                RefusalKind::UnsafeFolder,
                "Incomplete or oversized answer",
            );
            for _ in 0..256 {
                let mut wire = Vec::new();
                let mut expected = Vec::new();
                for _ in 0..1 + inputs.below(12) {
                    let mut bytes = inputs.bytes();
                    bytes.retain(|&b| b != end);
                    wire.extend(&bytes);
                    wire.push(end);
                    expected.push(bytes);
                }
                inputs.case((end, &wire));
                let mut seen = Vec::new();
                records(&mut &wire[..], end, |row| {
                    seen.push(row.to_vec());
                    Ok(())
                })
                .unwrap();
                assert_eq!(seen, expected);

                wire.push(b'x');
                inputs.case((end, &wire));
                let err = records(&mut &wire[..], end, |_| Ok(())).unwrap_err();
                refused(
                    err,
                    RefusalKind::UnsafeFolder,
                    "Incomplete or oversized answer",
                );
            }
            let mut answer = vec![b'a'; 65535];
            answer.push(end);
            inputs.case((end, answer.len()));
            records(&mut &answer[..], end, |_| Ok(())).unwrap();
            answer.insert(0, b'a');
            inputs.case((end, answer.len()));
            let err = records(&mut &answer[..], end, |_| Ok(())).unwrap_err();
            refused(
                err,
                RefusalKind::UnsafeFolder,
                "Incomplete or oversized answer",
            );
        }
    }

    thread_local! {
        /// The commands that [`without_walls`] got in this thread, without their arguments.
        pub(crate) static ASKED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(vec![]) };

        /// Nobody finds this folder between the end of `ls-files` and the beginning of `status`. The files in
        /// it do not change by that, not even their times.
        pub(crate) static AWAY: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
        /// The copy gives no answer about the deliveries that it has.
        pub(crate) static NO_DELIVERIES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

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
        let _alone = one_deep_test();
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

    /// A walk through folders down to [`MAX_DEPTH`] holds one of them open for each level. All tests together
    /// have 1024 open files, so only one such test runs at a time.
    pub(crate) fn one_deep_test() -> std::sync::MutexGuard<'static, ()> {
        static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ALONE.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes a pipe, and the folders above it.
    pub(crate) fn pipe(place: &Path) {
        fs::create_dir_all(place.parent().unwrap()).unwrap();
        let name = std::ffi::CString::new(place.as_os_str().as_bytes()).unwrap();
        // SAFETY: the name is NUL terminated and lives until the call has ended.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    /// A pipe in the place of a file, which notices whoever waits there. Nobody waits for long, because
    /// this opens the other end then.
    pub(crate) struct Trap {
        place: PathBuf,
        is_over: std::sync::Arc<std::sync::atomic::AtomicBool>,
        watch: Option<std::thread::JoinHandle<bool>>,
    }

    impl Trap {
        pub(crate) fn at(place: PathBuf) -> Self {
            use std::{os::unix::fs::OpenOptionsExt, sync::atomic::Ordering::SeqCst};
            let _ = fs::remove_file(&place);
            pipe(&place);
            let is_over = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (pipe, over) = (place.clone(), is_over.clone());
            let watch = std::thread::spawn(move || {
                let mut has_waited = false;
                while !over.load(SeqCst) {
                    let mut other_end = File::options();
                    other_end.write(true).custom_flags(libc::O_NONBLOCK);
                    // This works only while somebody waits.
                    has_waited |= other_end.open(&pipe).is_ok();
                    std::thread::sleep(Duration::from_millis(5));
                }
                has_waited
            });
            Self {
                place,
                is_over,
                watch: Some(watch),
            }
        }

        /// Removes the pipe, and says whether somebody has waited there.
        pub(crate) fn remove(mut self) -> bool {
            self.is_over
                .store(true, std::sync::atomic::Ordering::SeqCst);
            fs::remove_file(&self.place).unwrap();
            self.watch.take().unwrap().join().unwrap()
        }
    }

    impl Drop for Trap {
        fn drop(&mut self) {
            self.is_over
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_trap_notices_who_waits_and_lets_them_go() {
        let folder = tempfile::tempdir().unwrap();
        let place = folder.path().join("pipe");
        assert!(!Trap::at(place.clone()).remove());
        let trap = Trap::at(place.clone());
        assert_eq!(fs::read(&place).unwrap(), b"");
        assert!(trap.remove());
    }

    #[test]
    fn a_pipe_is_found_where_git_opens_it_and_nowhere_else() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        let seen = |part| keeps_git_waiting(&anchor(&root).unwrap(), part, &|| Ok(())).unwrap();
        let look = || {
            // The walk over all files sees the same as the look at that part.
            let (files, mut wait) = (seen(Part::Files), None);
            let walked = repositories(&anchor(&root).unwrap(), &mut wait, &|| Ok(()));
            assert_eq!(walked.is_err(), wait.is_some());
            assert_eq!(wait, files);
            (seen(Part::Records), files)
        };
        let make = |place: &str| {
            pipe(&root.join(place));
            root.join(place)
        };
        let is_pipe = |place: &str| Some((PathBuf::from(place), "a pipe"));
        for place in [
            ".git",
            ".git/packed-refs",
            ".git/objects/info/alternates",
            ".git/refs/heads/a/b",
            // Only a socket may have this name, which Git gives to one.
            ".git/fsmonitor--daemon.ipc",
            ".git/refs/heads/fsmonitor--daemon.ipc",
        ] {
            let pipe = make(place);
            assert_eq!(look(), (is_pipe(place), None));
            fs::remove_file(pipe).unwrap();
        }
        for place in [
            ".gitattributes",
            "a/.gitignore",
            ".gitmodules",
            ".mailmap",
            "b/.git",
            "c/.GIT/modules/d/HEAD",
            "d/e/.git/HEAD",
            "d/e/.git/fsmonitor--daemon.ipc",
        ] {
            let pipe = make(place);
            assert_eq!(look(), (None, is_pipe(place)));
            fs::remove_file(pipe).unwrap();
        }
        assert_eq!(look(), (None, None));

        // Git opens none of these, or they are no pipe.
        make("a/pipe");
        make("a/packed-refs");
        make("a/fsmonitor--daemon.ipc");
        symlink("../a/pipe", root.join(".git/index")).unwrap();
        fs::create_dir(root.join(".git/closed")).unwrap();
        make(".git/closed/pipe");
        let rights = |mode| {
            let closed = root.join(".git/closed");
            fs::set_permissions(closed, fs::Permissions::from_mode(mode)).unwrap();
        };
        rights(0o000);
        let found = look();
        rights(0o700);
        // Nothing is closed for root.
        assert!(
            crate::folders::euid() == 0 || found == (None, None),
            "{found:?}"
        );
        fs::remove_dir_all(root.join(".git/closed")).unwrap();
        let socket = |place: &str| std::os::unix::net::UnixListener::bind(root.join(place));
        let _monitor = socket(".git/fsmonitor--daemon.ipc").unwrap();
        let _nested = socket("d/e/.git/fsmonitor--daemon.ipc").unwrap();
        assert_eq!(look(), (None, None));
        let _other = socket(".git/HEAD").unwrap();
        assert_eq!(look().0, Some((".git/HEAD".into(), "a socket")));
    }

    /// What the look cannot see is no clean copy. Each of these hides a pipe that Git would open.
    #[test]
    fn a_look_that_cannot_see_everything_says_so() {
        let _alone = one_deep_test();
        use std::os::unix::fs::PermissionsExt;
        let deep = "a/".repeat(MAX_DEPTH + 2);
        for (part, place, words) in [
            (
                Part::Records,
                ".git/refs/heads/",
                "The folders are too deep.",
            ),
            (Part::Files, "", "The folders are too deep."),
            (
                Part::Files,
                "b/.git/refs/heads/",
                "The folders are too deep.",
            ),
            (
                Part::Records,
                ".git/refs/heads/",
                "Git can open files in it.",
            ),
            (Part::Files, "", "Git can open files in it."),
        ] {
            let folder = tempfile::tempdir().unwrap();
            let root = folder.path().canonicalize().unwrap();
            fs::create_dir(root.join(".git")).unwrap();
            let is_deep = words.contains("deep");
            let closed = root.join(place).join("closed");
            match is_deep {
                true => pipe(&root.join(place).join(&deep).join(".gitignore")),
                false => pipe(&closed.join(".gitignore")),
            }
            // Whoever knows a name in it can open it, but nobody can list the names.
            let rights = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode));
            if !is_deep {
                rights(0o300).unwrap();
            }
            let found = keeps_git_waiting(&anchor(&root).unwrap(), part, &|| Ok(()));
            if !is_deep {
                rights(0o700).unwrap();
            }
            if is_deep || crate::folders::euid() != 0 {
                let e = found.unwrap_err();
                assert!(e.message.ends_with(words), "{part:?} {place}: {e:?}");
                let begin = format!("\"{place}{}", if is_deep { "a/a/" } else { "closed\"" });
                assert!(e.message.starts_with(&begin), "{part:?}: {e:?}");
                // The owner can do this alone, because a start can refuse for the same reason.
                let hint = e.hint.unwrap();
                let way = match is_deep {
                    true => format!("The copy is:\n  {}", root.display()),
                    false => format!("\n  chmod u+rwx {}", closed.display()),
                };
                assert!(hint.ends_with(&way), "{part:?} {place}: {hint}");
            }
        }
    }

    /// The walk over the files calls the look for a `.git` that already lies below the limit.
    #[test]
    fn no_look_goes_deeper_than_the_limit_wherever_it_begins() {
        let _alone = one_deep_test();
        let look = |place: &str| {
            let folder = tempfile::tempdir().unwrap();
            let root = folder.path().canonicalize().unwrap();
            fs::create_dir_all(root.join(place)).unwrap();
            let copy = anchor(&root).unwrap();
            repositories(&copy, &mut None, &|| Ok(())).map(|found| found.len())
        };
        let above = |folders: usize| "a/".repeat(folders);
        for deep in [
            above(MAX_DEPTH) + ".git/x/y",
            above(MAX_DEPTH - 1) + ".git/x/y",
            above(MAX_DEPTH - 1) + ".git/x",
        ] {
            let e = look(&deep).unwrap_err();
            assert!(e.message.ends_with("The folders are too deep."), "{e:?}");
        }
        // Here nothing lies too deep, and nothing is left out.
        assert_eq!(look(&(above(MAX_DEPTH) + ".git")).unwrap(), 1);
        assert_eq!(look(&(above(MAX_DEPTH - 2) + ".git/x")).unwrap(), 1);
    }

    /// A `.git` of the copy itself that names another place would lead Git around the look.
    #[test]
    fn the_records_of_a_copy_are_a_folder() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        let look = || keeps_git_waiting(&anchor(&root).unwrap(), Part::Records, &|| Ok(()));
        let git = root.join(".git");
        assert_eq!(look().unwrap(), None);
        fs::create_dir(root.join("real")).unwrap();
        for is_link in [false, true] {
            match is_link {
                true => std::os::unix::fs::symlink("real", &git).unwrap(),
                false => fs::write(&git, "gitdir: real\n").unwrap(),
            }
            let e = look().unwrap_err();
            assert!(
                e.message.starts_with("\".git\": This is no folder"),
                "{e:?}"
            );
            let hint = e.hint.unwrap();
            assert!(hint.contains("--force") && hint.contains("choose the yard again"));
            fs::remove_file(&git).unwrap();
        }
        fs::create_dir(&git).unwrap();
        assert_eq!(look().unwrap(), None);
    }

    /// Who has asked for the end gets it also in the middle of a folder with a great many files.
    #[test]
    fn the_look_ends_in_the_middle_of_a_folder() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().canonicalize().unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        for n in 0..100 {
            fs::write(root.join(".git").join(n.to_string()), "").unwrap();
            fs::write(root.join(n.to_string()), "").unwrap();
        }
        for part in [Part::Records, Part::Files] {
            let asked = std::cell::Cell::new(0);
            let stop = || {
                asked.set(asked.get() + 1);
                match asked.get() {
                    50 => Err(refuse("stopped")),
                    _ => Ok(()),
                }
            };
            let e = keeps_git_waiting(&anchor(&root).unwrap(), part, &stop).unwrap_err();
            assert_eq!((&*e.message, asked.get()), ("stopped", 50));
            if part == Part::Files {
                // The walk over the same files, and then the look into a `.git` among them.
                asked.set(0);
                let e = repositories(&anchor(&root).unwrap(), &mut None, &stop).unwrap_err();
                assert_eq!((&*e.message, asked.get()), ("stopped", 50));
                let folder = tempfile::tempdir().unwrap();
                fs::create_dir(folder.path().join("a")).unwrap();
                fs::rename(root.join(".git"), folder.path().join("a/.git")).unwrap();
                asked.set(0);
                let copy = anchor(&folder.path().canonicalize().unwrap()).unwrap();
                let e = repositories(&copy, &mut None, &stop).unwrap_err();
                assert_eq!((&*e.message, asked.get()), ("stopped", 50));
            }
        }
    }

    pub(crate) fn without_walls(
        copy: &Path,
        args: &[&str],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        let name = args.iter().find(|word| !word.starts_with('-'));
        ASKED.with_borrow_mut(|all| all.extend(name.map(|name| name.to_string())));
        if NO_DELIVERIES.get() && args.contains(&"--no-walk=unsorted") {
            return Err(refuse("This test gives no answer about deliveries."));
        }
        let away = AWAY
            .with_borrow(|folder| Some((folder.clone()?, folder.as_ref()?.with_extension("away"))));
        if let (Some(&"status"), Some((folder, away))) = (name, &away) {
            fs::rename(away, folder).unwrap();
        }
        let answer = plainly_with_input(copy, &safe_git::offline_command(args), None, read);
        if let (Some(&"ls-files"), Some((folder, away))) = (name, &away) {
            fs::rename(folder, away).unwrap();
        }
        answer
    }

    pub(crate) fn without_walls_with_input(
        copy: &Path,
        args: &[&str],
        input: File,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        plainly_with_input(copy, &safe_git::offline_command(args), Some(input), read)
    }

    /// A command of an offline yard, without the yard.
    pub(crate) fn plainly(
        copy: &Path,
        command: &[OsString],
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        plainly_with_input(copy, command, None, read)
    }

    fn plainly_with_input(
        copy: &Path,
        command: &[OsString],
        input: Option<File>,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        let _guard = yards::FORK_GUARD.read().unwrap();
        let mut cmd = std::process::Command::new(&command[0]);
        cmd.args(&command[1..]).current_dir(copy);
        if let Some(file) = input {
            cmd.stdin(std::process::Stdio::from(file));
        }
        let output = cmd.output().unwrap();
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
            let none = &mut HashSet::new();
            look.count_files(&mut &status[..], &copy, &BTreeMap::new(), none, &mut |_| ())
                .unwrap();
            assert_eq!(look.new, 1);
            assert!(look.has_work());
        }
    }

    /// `git rm --cached` leaves the file, so Git gives it as deleted and as new. The categories keep both.
    #[test]
    fn one_path_counts_once_in_the_total() {
        let copy = File::open(".").unwrap();
        let count = |status: &[u8]| {
            let (mut look, mut names) = (Look::default(), BTreeSet::new());
            let mut again = HashSet::new();
            let none = BTreeMap::new();
            let mut name = |name: &[u8]| names.extend([name.to_vec()]);
            look.count_files(&mut &*status, &copy, &none, &mut again, &mut name)
                .unwrap();
            assert_eq!(look.uncommitted(), names.len() as u64, "{look:?}");
            (look.changed, look.new, look.uncommitted())
        };
        assert_eq!(count(b"D  memo\0?? memo\0"), (1, 1, 1));
        assert_eq!(count(b"D  memo\0 M a\0?? memo\0?? other\0"), (2, 2, 3));
        // The controls: a file that is really gone, and one whose place a folder has taken.
        assert_eq!(count(b"D  memo\0?? other\0"), (1, 1, 2));
        assert_eq!(count(b"D  memo\0?? memo/a\0"), (1, 1, 2));
        // More than the limit stays more than the limit.
        let many = |letters: &str| -> String {
            let name = |n| format!("{letters} {n}\0");
            (0..MAX_UNCOMMITTED + 10).map(name).collect()
        };
        let mut look = Look::default();
        let status = many("D ") + &many("??");
        let (none, again) = (BTreeMap::new(), &mut HashSet::new());
        look.count_files(&mut status.as_bytes(), &copy, &none, again, &mut |_| ())
            .unwrap();
        assert!(look.uncommitted() > MAX_UNCOMMITTED);
        assert!(again.len() as u64 <= MAX_UNCOMMITTED + 1);
    }

    #[test]
    fn most_is_said_only_of_more_than_half() {
        let line = |n, folders: &[(&str, u64)]| ignored_line(n, folders).unwrap();
        for (n, folders, expected) in [
            (
                4,
                &[("build", 1)][..],
                "4 files that Git ignores, including those in \"build\" (1)",
            ),
            (
                2,
                &[("build", 1)],
                "2 files that Git ignores, including those in \"build\" (1)",
            ),
            (
                3,
                &[("build", 2)],
                "3 files that Git ignores, most of them in \"build\" (2)",
            ),
            (
                5,
                &[("a", 2), ("b", 1)],
                "5 files that Git ignores, most of them in \"a\" (2), \"b\" (1)",
            ),
            (1, &[], "1 file that Git ignores"),
        ] {
            assert_eq!(line(n, folders), expected);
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
