//! What a copy holds that is nowhere else. `sandyard delete` and an update that would replace the copy
//! ask the same question here. Git looks into the copy, in an offline yard that can write nowhere.
//! Every number and name in the answer comes from the agent.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::escape::escape_untrusted;
use crate::folders::{anchor, child, error, open_checked_dir, pinned, refuse};
use crate::handover::Inventory;
use crate::types::{
    CheckedDir, INSIDE_COPY_DIR, OfflinePlan, OfflineYardSpec, ProtectedRoot, Refusal, RefusalKind,
    SandyardResult, Worktrees, YardLayout, YardLimits,
};
use crate::{admit, nono, offline, safe_git, wall, yards};

/// So many places with commits are named for the whole yard, and so many folders for each copy.
pub(crate) const MAX_PLACES: usize = 20;
const MAX_FOLDERS: usize = 3;
const MAX_WORKTREES: usize = 10;
const MAX_PATH: usize = 180;
/// Among so many folders with ignored files the largest ones are searched.
const MAX_COUNTED: usize = 1000;
/// No larger file can be admitted.
const MAX_ADMITTED: u64 = 16 << 20;

/// What Git leaves in its folder in the middle of something.
const UNFINISHED: [&str; 5] = [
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
    /// Where the first ones are, escaped, with their number. One commit can be in several places.
    pub(crate) places: Vec<(String, u64)>,
    pub(crate) more_places: bool,
    pub(crate) changed: u64,
    pub(crate) new: u64,
    /// Files whose changes Git was told not to show.
    pub(crate) hidden: u64,
    pub(crate) ignored: u64,
    /// The folders with the most ignored files, escaped.
    pub(crate) folders: Vec<(String, u64)>,
    pub(crate) admitted: u64,
    /// The agent is in the middle of a merge, a rebase or the like.
    pub(crate) unfinished: bool,
    pub(crate) worktrees: Worktrees,
}

impl Look {
    /// Commits that only a reflog names are not in this answer, because a landed `amend` leaves them
    /// behind too. Deleting a yard asks for them as well.
    pub(crate) fn has_work(&self) -> bool {
        self.commits + self.changed + self.new + self.hidden > 0
            || self.unfinished
            || self.worktrees.count() > 0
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
    pub(crate) binary: &'a Path,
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
        let spec = OfflineYardSpec {
            plan: OfflinePlan::Read,
            work_dir: self.open()?,
            command: safe_git::offline_command(args),
            limits: self.limits.clone(),
            time_limit: self.time_limit,
        };
        let binary = nono::verify_nono_binary(self.binary)?;
        let answer = offline::run(spec, &binary, self.scratch, read)?;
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

    fn open(&self) -> SandyardResult<CheckedDir> {
        let name = self.layout.copy_dir.file_name().unwrap_or_default();
        open_checked_dir(&self.layout.yard_dir, Path::new(name))
    }

    pub(crate) fn look(&self, names_left: &mut usize) -> SandyardResult<Look> {
        let note = &self.layout.copy_meta_file;
        let mut meta = yards::read_copy_metadata(note).map_err(|e| {
            e.with_hint(format!(
                "Put Sandyard's own note {note:?} back as it was, for example from a backup."
            ))
        })?;
        if let Some(landed) = self.landed {
            meta.base_commit = landed.into();
        }
        let is_number = |c: &String| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_number(&meta.base_commit) || !meta.given.iter().all(is_number) {
            return Err(refuse(
                "The recorded commit of the copy is no commit number.",
            ));
        }
        // What the owner has. Git stops if the copy does not have the base. But the agent may delete
        // a branch that `--resolve` has put there, so Git skips such a commit if it is gone.
        let mut owned = vec![&*meta.base_commit, "--ignore-missing"];
        owned.extend(meta.given.iter().map(|commit| &**commit));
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

    /// Counts the commits, without those that Sandyard itself has made. They stand on the agent's, so
    /// Git cannot leave them out with `--not`.
    fn commits(&self, range: &[&str], taken_over: &[String]) -> SandyardResult<u64> {
        let mut found = 0;
        self.ask(&[&["rev-list"], range, &["--"]].concat(), |pipe| {
            records(pipe, b'\n', |commit| {
                let is_ours = taken_over.iter().any(|ours| ours.as_bytes() == commit);
                found += u64::from(!is_ours);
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

    fn files(&self, look: &mut Look) -> SandyardResult<()> {
        let copy = File::from(self.open()?.into_fd());
        // `LETTER MODE NUMBER STAGE`, a tab and the name. `H` is a file that Git compares. The other
        // letters are for files whose changes it does not show, apart from `M`, a conflict.
        self.ask(&["ls-files", "-v", "-s", "-z"], |pipe| {
            records(pipe, 0, |entry| {
                let tab = entry.iter().position(|b| *b == b'\t');
                let tab = tab.ok_or_else(|| refuse("Git gives a file without a name."))?;
                if !entry.starts_with(b"H ") && !entry.starts_with(b"M ") {
                    look.hidden += 1;
                } else if entry.starts_with(b"H 160000 ") && !is_empty(&copy, &entry[tab + 1..]) {
                    // A submodule starts as an empty folder, and Git does not look into it here.
                    look.new += 1;
                }
                Ok(())
            })
        })?;

        // Without a readable list, such a file counts as a new file.
        let admitted = admit::read_admissions(self.layout).unwrap_or_default();
        look.admitted = admitted.len() as u64;
        // The places that nobody in the yard can write to. What is there comes from Sandyard.
        let locked = wall::protected_paths_for_run(None)?;
        let locked = locked.iter().filter(|p| p.root == ProtectedRoot::Copy);
        let locked: Vec<_> = locked.map(|p| &*p.relative_path).collect();
        let mut folders: HashMap<Vec<u8>, u64> = HashMap::new();
        let status = "status --porcelain=v1 -z --untracked-files=all --ignored --no-renames \
                      --ignore-submodules=dirty";
        let status: Vec<_> = status.split_whitespace().collect();
        self.ask(&status, |pipe| {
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
                    b"!!" if was_admitted && !is_admitted(&copy, path, &admitted) => look.new += 1,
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
                    b"??" if is_admitted(&copy, path, &admitted) => (),
                    b"??" => look.new += 1,
                    _ => look.changed += 1,
                }
                Ok(())
            })
        })?;
        let mut folders: Vec<_> = folders.into_iter().collect();
        folders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        folders.truncate(MAX_FOLDERS);
        let shown = folders
            .iter()
            .map(|(name, n)| (escape_untrusted(name, 60), *n));
        look.folders = shown.collect();
        Ok(())
    }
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
        io::copy(
            &mut File::open(pinned(&file))?.take(MAX_ADMITTED),
            &mut hash,
        )?;
        Ok(format!("{:x}", hash.finalize()))
    };
    digest().is_ok_and(|digest| known.contains(&digest))
}

fn list(all: &[(String, u64)]) -> String {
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
    if look.unfinished {
        lines.push("a merge, a rebase or the like that is not finished".into());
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
        (look.hidden, "whose changes Git was told not to show"),
    ] {
        if n > 0 {
            lines.push(format!("{} {what}", count(n, "file", "files")));
        }
    }
    lines
}

/// The same, and what goes with the copy and is no work of the agent.
pub(crate) fn lines(look: &Look) -> Vec<String> {
    let mut lines = work_lines(look);
    if look.ignored > 0 {
        let mut line = format!("{} that Git ignores", count(look.ignored, "file", "files"));
        if !look.folders.is_empty() {
            line += &format!(", most of them in {}", list(&look.folders));
        }
        lines.push(line);
    }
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
mod tests {
    use super::*;
    use std::io::Write;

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
