//! Brings the owner's new commits into the agent's copy at the start of a yard.
//!
//! Everything in the copy is hostile: settings, filters, merge drivers, names and links. So no Git
//! runs on it outside. A fixed command duplicates the copy in one offline yard, and Git merges in a
//! second one, which sees only the duplicate and the owner's commits. Outside, Sandyard compares the
//! protected places and exchanges the two folders in one step. Until then the old copy is not
//! touched, and every refusal leaves it as it was.
//!
//! What cannot simply be merged refuses the start. With `--resolve` the agent starts all the same.
//! Its new copy then has the owner's commits only as a branch `yours/BRANCH`, and the agent merges
//! them. The base stays the old one until the agent's branch contains the owner's present commit.
//!
//! All unfinished work has names that begin with `copy-KEY.new`. The next start removes it.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::{
    admit::read_admissions,
    copy::{branch_and_commit, create_initial_copy, inspect_owner_repo, remove_leftovers},
    escape::{escape_untrusted, shell_name, shell_word},
    folders::{at, child, error, open_checked_dir, pinned},
    handover::{move_base, publish, remember},
    nono::locate_and_verify_nono,
    offline,
    printed::{here, in_project},
    safe_git::{Input, SafeGit, offline_command},
    supervisor::{Step, finish_cleanup},
    types::*,
    wall::protected_paths_for_run,
    work::{Eye, Look, MAX_PLACES, REMOVE_WORKTREES, count, unfinished, work_lines},
    yards::write_copy_metadata,
};

/// For the duplicate, and again for the merge. The time of the run ends both as well.
const TIME: Duration = Duration::from_secs(10 * 60);
/// The owner's Git reads the whole history for the first bundle of a large project.
const LONG: Duration = Duration::from_secs(30 * 60);
const MERGE: &str = include_str!("merge_in_yard.sh");
/// So many names of files stand in one message.
const MAX_SHOWN: usize = 20;
/// The protected places of one copy may hold so much.
const MAX_PROTECTED_FILES: usize = 20_000;
const MAX_PROTECTED_BYTES: u64 = 256 << 20;
/// The list of all files of a copy, with their numbers.
const MAX_LIST: u64 = 64 << 20;
/// The note of a copy remembers so many commits for protected files.
const MAX_TAKEN_OVER: usize = 50;
pub const NOT_NEEDED: &str = "Nothing stopped this start, so `--resolve` was not needed.";

fn new_yard() -> String {
    let run = in_project("sandyard run");
    format!("To go on without that work, use another yard:\n  {run} --yard NAME ...")
}

struct Update<'a> {
    spec: &'a SupervisorStartSpec,
    /// A folder of this run.
    scratch: &'a Path,
    old: CopyMetadata,
    /// What the owner's project has now.
    now: OwnerRepoSummary,
    after: &'a mut dyn FnMut(Step) -> SandyardResult<()>,
    tell: &'a mut dyn FnMut(&str),
}

/// The caller holds the lock of the yard, and nothing runs in it. `scratch` belongs to this run.
/// `tell` hears what has happened to the copy as soon as it has happened. Without a new commit there
/// is nothing to say.
pub fn update_copy(
    spec: &SupervisorStartSpec,
    scratch: &Path,
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
    tell: &mut dyn FnMut(&str),
) -> SandyardResult<()> {
    let layout = &spec.layout;
    let clean = || remove_leftovers(&layout.copy_dir, beside(layout, ".new").as_ref());
    clean();
    let old = crate::yards::read_copy_metadata(&layout.copy_meta_file)?;
    let (branch, head) = branch_and_commit(&old.place)?;
    if branch == old.branch && head == old.base_commit {
        if spec.resolve {
            tell(NOT_NEEDED);
        }
        return Ok(());
    }
    let now = inspect_owner_repo(&spec.project)?;
    let mut update = Update {
        spec,
        scratch,
        old,
        now,
        after,
        tell,
    };
    let result = update.run();
    // A failed cleanup is tried again at the next start.
    finish_cleanup(clean);
    result
}

/// A name next to the copy, which begins with the name of the copy.
fn beside(layout: &YardLayout, end: &str) -> String {
    let name = layout.copy_dir.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned() + end
}

fn next_to(layout: &YardLayout, end: &str) -> PathBuf {
    layout.copy_dir.with_file_name(beside(layout, end))
}

/// Where the metadata of a new copy waits for the exchange. The number is that of the new folder,
/// so after a sudden end it is clear whether the exchange has happened. `fresh` is a copy that has
/// nothing of the old one.
fn waiting(layout: &YardLayout, copy: &Path, fresh: bool) -> SandyardResult<PathBuf> {
    let number = fs::symlink_metadata(copy)
        .map_err(error)
        .map_err(at(copy))?
        .ino();
    let end = if fresh { "fresh" } else { "merged" };
    Ok(next_to(layout, &format!(".new-{number}.{end}")))
}

/// Makes the metadata fit the copy that is there now. Every lock of a yard does this first.
pub(crate) fn finish_exchange(layout: &YardLayout) -> SandyardResult<()> {
    for fresh in [false, true] {
        let meta = waiting(layout, &layout.copy_dir, fresh)?;
        if meta.symlink_metadata().is_err() {
            continue;
        }
        if fresh {
            // The admitted files went with the old copy.
            match fs::remove_file(next_to(layout, ".admitted")) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(error(e)),
                _ => (),
            }
        }
        fs::rename(&meta, &layout.copy_meta_file)
            .map_err(error)
            .map_err(at(&layout.copy_meta_file))?;
    }
    Ok(())
}

/// What the script does in the new copy.
#[derive(Clone, Copy, PartialEq)]
enum How {
    Merge,
    /// Only puts the owner's branch beside the agent's.
    Give,
    /// The same while the agent is in the middle of something.
    Busy,
}

impl Update<'_> {
    fn run(&mut self) -> SandyardResult<()> {
        let unfinished = unfinished(&self.spec.layout.copy_dir)?;
        if self.now.branch != self.old.branch || self.was_rewritten()? {
            return self.start_again(unfinished);
        }
        let merged = match unfinished {
            true => Err(self.in_the_way(
                "The agent is in the middle of a merge, a rebase or a cherry-pick in its copy.",
            )),
            false => self.fill(How::Merge),
        };
        match merged {
            Ok(_) => (),
            // Only these say that the two do not fit together.
            Err(Refusal {
                kind: RefusalKind::GitConflict | RefusalKind::UncommittedWork,
                ..
            }) if self.spec.resolve => return self.give(unfinished, false),
            Err(e) => return Err(e),
        }
        let mut meta = self.next_note();
        move_base(&mut meta, &self.now.head_commit);
        let mut news = match self.new_commits() {
            Some(0) => {
                "Your branch went back to an earlier commit, and the agent's copy knows that \
                        now."
                    .into()
            }
            Some(1) => "Your new commit is in the agent's copy now.".into(),
            Some(n) => format!("Your {n} new commits are in the agent's copy now."),
            // The owner's Git has deleted the old base, so nobody can count what is new.
            None => "Your branch has changed, and the agent's copy knows that now.".into(),
        };
        if self.spec.resolve {
            news += &format!(" {NOT_NEEDED}");
        }
        self.exchange(&self.duplicate(), &meta, false, &news)
    }

    /// Whether the owner's branch no longer has the base, and the agent has not followed it yet. An
    /// agent that has moved its work onto the branch as it is now can go on from there.
    fn was_rewritten(&self) -> SandyardResult<bool> {
        let (base, now) = (&*self.old.base_commit, &*self.now.head_commit);
        if self.owner_count(base, now) == Some(0) {
            return Ok(false);
        }
        // When the owner only went back, the agent has their present commit from the beginning.
        let went_back = self.owner_count(now, base) == Some(0);
        let branch = format!("refs/heads/{}", self.now.branch);
        // An agent that only stands on the owner's commit has not moved its own branch there.
        let stands = self.has(&branch, &branch)? && self.has(now, "HEAD")?;
        for (tip, counts) in [(&*branch, true), ("HEAD", !stands)] {
            if counts && self.has(tip, now)? && !(went_back && self.has(tip, base)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether this commit or branch of the copy contains another one. Everything but a clear yes
    /// means that the copy does not even know one of them.
    fn has(&self, tip: &str, commit: &str) -> SandyardResult<bool> {
        let ask = offline_command(&["merge-base", "--is-ancestor", commit, tip]);
        let answer = self.offline(OfflinePlan::Read, &self.spec.layout.copy_dir, ask, 4096)?;
        Ok(answer.status_code == 0)
    }

    /// Where the duplicate is.
    fn duplicate(&self) -> PathBuf {
        next_to(&self.spec.layout, ".new")
    }

    /// The same copy with what is true about the owner's project now. The base is not changed here.
    fn next_note(&self) -> CopyMetadata {
        let now = self.now.clone();
        let mut meta = CopyMetadata {
            place: now.place,
            uncommitted_excluded: now.uncommitted_excluded,
            secret_warnings: now.secret_warnings,
            has_submodules: now.has_submodules,
            has_git_lfs: now.has_git_lfs,
            neutral_author: now.neutral_author,
            ..self.old.clone()
        };
        meta.invalidate_review();
        meta
    }

    fn new_commits(&self) -> Option<u64> {
        self.owner_count(&self.now.head_commit, &self.old.base_commit)
    }

    fn owner(&self, args: &[&str]) -> SandyardResult<SafeGitOutput> {
        SafeGit::owner(&self.now.place).args(args).run()
    }

    /// How many commits of the first the second does not have. Nothing if Git does not know one.
    fn owner_count(&self, of: &str, without: &str) -> Option<u64> {
        let count = self.owner(&["rev-list", "--count", of, "--not", without, "--"]);
        let count = count.ok().filter(|c| c.status_code == 0)?;
        std::str::from_utf8(&count.stdout).ok()?.trim().parse().ok()
    }

    /// Runs one command in an offline yard with a folder of this yard as its place of work.
    fn offline(
        &self,
        plan: OfflinePlan,
        folder: &Path,
        command: Vec<std::ffi::OsString>,
        limit: u64,
    ) -> SandyardResult<SafeGitOutput> {
        offline::run(
            OfflineYardSpec {
                plan,
                work_dir: self.open(folder)?,
                command,
                limits: self.spec.effective_rules.rules.limits.clone(),
                time_limit: TIME,
            },
            &locate_and_verify_nono()?,
            self.scratch,
            |reader| offline::bounded(reader, limit),
        )
    }

    fn open(&self, folder: &Path) -> SandyardResult<CheckedDir> {
        let name = folder.file_name().unwrap_or_default();
        open_checked_dir(&self.spec.layout.yard_dir, name.as_ref())
    }

    // ------------------------------------------------------------ the owner's commits go in

    /// Duplicates the copy, and runs the script in the duplicate. Returns what it printed.
    fn fill(&mut self, how: How) -> SandyardResult<String> {
        self.try_to_fill(how).map_err(|mut e| {
            let more = match e.kind {
                RefusalKind::DiskReserveLow => {
                    "The update needs room for a second copy. The old one is as it was."
                }
                // Those say it themselves.
                RefusalKind::GitConflict | RefusalKind::UncommittedWork => return e,
                _ => "The agent's copy is as it was.",
            };
            let hint = e.hint.take().map_or(String::new(), |hint| hint + "\n");
            e.hint = Some(hint + more);
            e
        })
    }

    fn try_to_fill(&mut self, how: How) -> SandyardResult<String> {
        let (layout, new) = (&self.spec.layout, &self.duplicate());
        let branch = format!("refs/heads/{}", self.now.branch);
        let file = next_to(layout, ".new-bundle");
        let base = &self.old.base_commit;
        // Git makes no empty bundle, and the copy may have all of them. And the owner's Git may have
        // deleted the base after a rewrite.
        let range = match self.new_commits() {
            Some(0) => vec!["--max-count=1".to_owned(), branch.clone()],
            Some(_) => vec![format!("{base}..{branch}")],
            None => vec![branch.clone()],
        };
        SafeGit::owner(&self.now.place)
            .args(["bundle", "create", "-q", "--version=2"])
            .args([file.as_os_str()])
            .args(range)
            .time_limit(LONG)
            .read()?;
        let bundle = File::open(&file).map_err(error).map_err(at(&file))?;
        // From here on it lives only as long as this open file.
        fs::remove_file(&file).map_err(error).map_err(at(&file))?;

        // Whatever is still there after the cleanup must not come into the duplicate.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(new)
            .map_err(error)
            .map_err(at(new))?;
        let plan = OfflinePlan::Duplicate(self.open(&layout.copy_dir)?);
        let copied = self.offline(plan, new, vec![], MAX_LIST)?;
        if copied.status_code != 0 {
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!(
                    "The agent's copy could not be duplicated, so your new commits cannot go into it.\n{}",
                    escape_untrusted(copied.stderr.trim_ascii(), 1000)
                ),
            )
            .with_hint(format!(
                "The agent may have locked a file. This gives you the rights back:\n  \
                 chmod -R u+rwX {}",
                shell_word(&layout.copy_dir.to_string_lossy())
            )));
        }
        (self.after)(Step::Duplicated)?;

        let protected = protected_places()?;
        let locked: Vec<_> = protected.iter().filter(|p| !in_git(p)).cloned().collect();
        let (head, locked) = (&self.now.head_commit, locked.join(" "));
        let ours: Vec<_> = [base].into_iter().chain(&self.old.given).cloned().collect();
        let mut command: Vec<std::ffi::OsString> = [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "LC_ALL=C",
            "/usr/bin/sh",
            "-c",
            MERGE,
            "merge",
            match how {
                How::Merge => "merge",
                How::Give => "give",
                How::Busy => "busy",
            },
            head,
            &branch,
            &ours.join(" "),
            &locked,
        ]
        .map(Into::into)
        .into();
        command.extend(offline_command(&[
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "submodule.recurse=false",
        ]));
        let merged = self.offline(OfflinePlan::Merge(bundle), new, command, MAX_LIST)?;
        let reason = || escape_untrusted(merged.stderr.trim_ascii(), 1000);
        match merged.status_code {
            0 => (),
            _ if how != How::Merge => {
                let what = "Your new commits could not go into the agent's copy as a branch.";
                let what = format!("{what}\n{}", reason());
                return Err(Refusal::new(RefusalKind::GitFailed, what).with_hint(new_yard()));
            }
            10 => {
                // The number of the half-merged tree, and then the names.
                let files = merged.stdout.split(|b| *b == 0).skip(1);
                let what = format!(
                    "Your new commits and the agent's work change the same lines:{}",
                    names(files, false)
                );
                return Err(self.refuse(RefusalKind::GitConflict, &what));
            }
            11 if !merged.stdout.is_empty() => {
                let what = format!(
                    "Your new commits change files that the agent has deleted or renamed, and not \
                     committed:{}",
                    names(merged.stdout.split(|b| *b == 0), false)
                );
                return Err(self.in_the_way(&what));
            }
            11 if merged.stderr.windows(2).any(|w| w == b"\n\t") => {
                // Git puts each name on a line of its own, after a tab. It cuts a long list.
                let lines = merged.stderr.split(|b| *b == b'\n');
                let files = lines.filter_map(|line| line.strip_prefix(b"\t"));
                let what = format!(
                    "Your new commits change files that the agent has changed or made, and not \
                     committed:{}",
                    names(files, merged.stderr.len() > 3000)
                );
                return Err(self.in_the_way(&what));
            }
            13 => {
                let what = format!(
                    "The agent has the branch \"{}\" open in a second worktree.",
                    show(&self.now.branch)
                );
                return Err(self.in_the_way(&what));
            }
            _ => {
                let what = "Git could not merge your new commits into the copy.";
                return Err(self.in_the_way(&format!("{what}\n{}", reason())));
            }
        }
        (self.after)(Step::Merged)?;
        self.check_protected(new, &protected)?;
        Ok(String::from_utf8_lossy(&merged.stdout).into_owned())
    }

    /// The protected places decide what the next agent does and what runs in Git. In the yard
    /// nobody can write to them, but the merge had to. So what is there now must be as before, or
    /// what the owner has committed.
    fn check_protected(&self, new: &Path, places: &[String]) -> SandyardResult<()> {
        let look = |copy: &Path| protected_files(&self.open(copy)?, places);
        let (before, after) = (look(&self.spec.layout.copy_dir)?, look(new)?);
        // After a rewrite the owner's Git may have deleted an earlier commit. Then nobody knows what
        // it had, and any file may be gone that the owner does not have now.
        let mut all_there = true;
        let mut earlier = |commit: &str| {
            let name = format!("{commit}^{{commit}}");
            if self
                .owner(&["rev-parse", "-q", "--verify", &name])?
                .status_code
                != 0
            {
                all_there = false;
                return Ok(BTreeMap::new());
            }
            self.committed(commit, places)
        };
        let base = earlier(&self.old.base_commit)?;
        let mut names: BTreeSet<_> = base.keys().cloned().collect();
        for commit in &self.old.given {
            names.extend(earlier(commit)?.into_keys());
        }
        let now = self.committed(&self.now.head_commit, places)?;
        let files = before.keys().chain(after.keys()).chain(now.keys());
        let files: BTreeSet<_> = files.collect();
        for name in files {
            let (was, is) = (before.get(name), after.get(name));
            let as_committed = match (now.get(name), is) {
                (Some(entry), Some(found)) => self.is_written(name, entry, found)?,
                (None, None) => !all_there || names.contains(name),
                _ => false,
            };
            let unchanged = base.get(name) == now.get(name);
            if !as_committed && !(unchanged && same(was, is)) {
                let what = format!(
                    "\"{}\" is a protected file, and after the merge it does not hold \
                     what you have committed.",
                    escape_untrusted(name, 300)
                );
                return Err(self.in_the_way(&what));
            }
        }
        Ok(())
    }

    /// The mode and the number of each file that a commit of the owner has in these places.
    fn committed(
        &self,
        commit: &str,
        places: &[String],
    ) -> SandyardResult<BTreeMap<Vec<u8>, (String, String)>> {
        let list = SafeGit::owner(&self.now.place)
            .args(["ls-tree", "-r", "-z", "--full-tree", commit, "--"])
            .args(places.iter().filter(|p| !in_git(p)))
            .read()?;
        // `MODE TYPE NUMBER`, a tab and the name. A submodule has an empty folder.
        let entries = list.split(|b| *b == 0).filter_map(|entry| {
            let tab = entry.iter().position(|b| *b == b'\t')?;
            let words = String::from_utf8_lossy(&entry[..tab]).into_owned();
            let mut words = words.split(' ').map(String::from);
            let (mode, kind, number) = (words.next()?, words.next()?, words.next()?);
            (kind == "blob").then(|| (entry[tab + 1..].to_vec(), (mode, number)))
        });
        Ok(entries.collect())
    }

    /// Whether a file holds the committed content, or what Git writes for it, such as other line
    /// ends.
    fn is_written(
        &self,
        name: &[u8],
        (mode, number): &(String, String),
        found: &Found,
    ) -> SandyardResult<bool> {
        if *mode != found.mode {
            return Ok(false);
        }
        let number = number.as_bytes();
        let written = [number, b" ", name, b"\0"].concat();
        let stored = [number, b"\0"].concat();
        for (filters, request) in [(Some("--filters"), written), (None, stored)] {
            let content = SafeGit::owner(&self.now.place)
                .args(["cat-file", "-z", "--batch=%(objectname)"])
                .args(filters)
                .input(Input::Bytes(request))
                .read()?;
            let content = content.strip_prefix(&*[number, b"\n"].concat());
            let content = content.and_then(|c| c.strip_suffix(b"\n"));
            if content.is_some_and(|c| hex(&Sha256::digest(c)) == found.digest) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Only for `--resolve`: the agent goes on with its own files, and has the owner's commits beside
    /// them.
    fn give(&mut self, unfinished: bool, rewritten: bool) -> SandyardResult<()> {
        remove_leftovers(
            &self.spec.layout.copy_dir,
            beside(&self.spec.layout, ".new").as_ref(),
        );
        let printed = self.fill(if unfinished { How::Busy } else { How::Give })?;
        // The number in the name of the branch, the commit that the script has made or `-`, and two
        // lists of protected places.
        let (words, left) = printed.split_once(':').unwrap_or_default();
        let mut taken = words.split_whitespace();
        let number: u32 = taken.next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let made = taken.next().unwrap_or_default();
        let is_number = made.len() == 40 && made.bytes().all(|b| b.is_ascii_hexdigit());
        let (taken, left): (Vec<_>, Vec<_>) = (taken.collect(), left.split_whitespace().collect());
        let places = protected_places()?;
        if number == 0
            || is_number == taken.is_empty()
            || !taken
                .iter()
                .chain(&left)
                .all(|w| places.iter().any(|p| p == w))
        {
            let what = "The yard of the update gave no clear answer.";
            return Err(Refusal::new(RefusalKind::GitFailed, what).with_hint(new_yard()));
        }
        let made = is_number.then_some(made);
        let number = match number {
            1 => String::new(),
            n => format!("-{n}"),
        };
        let word = shell_name(format!("yours{number}/{}", self.now.branch).as_bytes());
        let branch = format!("yours{number}/{}", show(&self.now.branch));
        let mut meta = self.next_note();
        remember(&mut meta, self.now.head_commit.clone());
        if let Some(made) = made {
            meta.taken_over.push(made.into());
            let old = meta.taken_over.len().saturating_sub(MAX_TAKEN_OVER);
            meta.taken_over.drain(..old);
        }
        let way = match rewritten {
            true => self.without_taken_back(&branch, &word)?,
            false => None,
        };
        let mut news = format!(
            "The agent starts with its own files. Your commits are in its copy as the branch \
             `{branch}`, and nothing is merged.\nAsk the agent to commit what it has changed, and {}\
             Then `{}` shows its work again.",
            way.unwrap_or_else(|| format!("to merge `{branch}` into its own branch. ")),
            here("sandyard diff")
        );
        if !taken.is_empty() {
            news += &format!(
                "\nGit in the yard cannot write to protected files, and your commits change some. So \
                 Sandyard has added one commit with your version of them to the agent's branch, \
                 \"Take over the protected files of the project\": {}.",
                taken.join(", ")
            );
        }
        if !left.is_empty() {
            news += &format!(
                "\nGit in the yard cannot write to these protected files, and your commits change \
                 them: {}. So ask the agent to take over your version first, and to commit that:{}",
                left.join(", "),
                self.take_over(&word, &left)?
            );
        }
        self.exchange(&self.duplicate(), &meta, false, &news)
    }

    /// How the agent's work gets onto the owner's branch without what the owner has taken back.
    /// Nothing if it has none of that. A merge would bring it back, and one `git rebase` can leave
    /// out only one commit with everything before it.
    fn without_taken_back(&self, branch: &str, word: &str) -> SandyardResult<Option<String>> {
        let mut back = vec![];
        for commit in [&self.old.base_commit].into_iter().chain(&self.old.given) {
            let is_there = self.owner_count(commit, &self.now.head_commit) == Some(0);
            if !is_there && self.has("HEAD", commit)? {
                back.push(&**commit);
            }
        }
        if back.is_empty() {
            return Ok(None);
        }
        for last in &back {
            let mut has_all = true;
            for commit in &back {
                has_all = has_all && (commit == last || self.has(last, commit)?);
            }
            if has_all {
                return Ok(Some(format!(
                    "to run this on its own branch. It leaves out the commits that you have taken \
                     back:\n  git rebase --onto {word} {last}\n"
                )));
            }
        }
        let mut words = vec!["log", "--no-show-signature", "--format=%H %s"];
        words.extend(&back);
        // The old copy does not know the owner's present commit.
        words.extend(["--not", &self.now.head_commit, "--"]);
        let words = offline_command(&words);
        let list = self.offline(OfflinePlan::Read, &self.duplicate(), words, MAX_LIST)?;
        if list.status_code != 0 {
            let what = "Git in the copy does not say which commits you have taken back.";
            return Err(Refusal::new(RefusalKind::GitFailed, what).with_hint(new_yard()));
        }
        Ok(Some(format!(
            "to bring its own commits onto `{branch}`, but not these, which you have taken \
             back:{}\n",
            names(list.stdout.split(|b| *b == b'\n'), false)
        )))
    }

    /// The commands, each on a line of its own, that put the owner's version of exactly the files that
    /// the owner has changed into the next commit. The agent can have files of its own in the same
    /// place. Many files are not named, and Git lists them in the yard once more.
    fn take_over(&self, branch: &str, places: &[&str]) -> SandyardResult<String> {
        let (base, now) = (&*self.old.base_commit, &*self.now.head_commit);
        let restore = format!("git restore --staged --source={branch}");
        let mut commands = String::new();
        // Git stops at a name that it does not find, and only `rm` can overlook that.
        for (kind, command) in [
            ("d", &*restore),
            ("D", "git rm -q --cached --ignore-unmatch"),
        ] {
            let list = format!("diff-tree -r -z --name-only --no-renames --diff-filter={kind}");
            let mut words: Vec<_> = list.split(' ').chain([base, now, "--"]).collect();
            words.extend(places);
            let mut files = self.owner(&words)?;
            if files.status_code != 0 {
                // After a rewrite the owner's Git may have deleted the base. The copy has it.
                let words = offline_command(&words);
                files = self.offline(OfflinePlan::Read, &self.duplicate(), words, MAX_LIST)?;
            }
            if files.status_code != 0 {
                let what = "Git does not say which protected files you have changed.";
                return Err(Refusal::new(RefusalKind::GitFailed, what).with_hint(new_yard()));
            }
            let files: Vec<_> = files
                .stdout
                .split(|b| *b == 0)
                .filter(|f| !f.is_empty())
                .collect();
            if files.len() > MAX_SHOWN {
                commands += &format!(
                    "\n  git {list} {base} {branch} -- {} | {command} --pathspec-from-file=- \
                     --pathspec-file-nul",
                    places.join(" ")
                );
            } else if !files.is_empty() {
                let files: Vec<_> = files.into_iter().map(shell_name).collect();
                commands += &format!("\n  {command} -- {}", files.join(" "));
            }
        }
        Ok(commands)
    }

    // ------------------------------------------------------------ another or a rewritten branch

    /// The owner's branch does not continue the old one. There is nothing to merge then, so the
    /// agent gets a new copy, but only if the old one has nothing of its own.
    fn start_again(&mut self, unfinished: bool) -> SandyardResult<()> {
        let layout = &self.spec.layout;
        let admitted = read_admissions(layout)?;
        let look = self.look();
        let found = match look {
            Ok(look) if !look.has_work() => self
                .ignored(&admitted)
                .map(|gone| (look, gone))
                .map_err(Err),
            found => Err(found),
        };
        let (look, gone) = match found {
            Ok(found) => found,
            Err(_) if self.spec.resolve && self.now.branch == self.old.branch => {
                return self.give(unfinished, true);
            }
            Err(work) => return Err(self.stays(work)),
        };
        let new = next_to(layout, ".new-next");
        let meta = next_to(layout, ".new-next.json");
        let mut made = create_initial_copy(&self.spec.project, &new, &meta)?;
        // This is about the owner's project, and not about the copy.
        made.landing_started = self.old.landing_started.clone();
        (self.after)(Step::Duplicated)?;
        let mut news = format!(
            "{} The agent had no work of its own, so it has a new copy now.",
            self.why()
        );
        if look.unnamed > 0 {
            let commits = count(look.unnamed, "commit", "commits");
            news += &format!(" It had {commits} that no branch named any more.");
        }
        if !gone.is_empty() {
            let gone = names(gone.iter().map(|name| &**name), false);
            news += &format!(" What Git ignores went with the old one:{gone}");
        }
        if !admitted.is_empty() {
            let end = if gone.is_empty() { " " } else { "\n" };
            news += &format!(
                "{end}The files that you had admitted went with the old one. Run `{}` again \
                 for:{}",
                here("sandyard admit"),
                names(admitted.keys().map(|name| name.as_bytes()), false)
            );
        }
        if self.spec.resolve {
            news += &format!("\n{NOT_NEEDED}");
        }
        self.exchange(&new, &made, true, &news)
    }

    fn why(&self) -> String {
        let (old, now) = (show(&self.old.branch), show(&self.now.branch));
        match old == now {
            true => format!("Your branch \"{now}\" was rewritten since the agent started."),
            false => format!("You are on the branch \"{now}\" now, and not on \"{old}\" any more."),
        }
    }

    /// Asks the Git of the copy, in an offline yard that can write nowhere. Whatever is not a clear
    /// answer is an error.
    fn ask(&self, args: &[&str]) -> SandyardResult<Vec<u8>> {
        let (copy, command) = (&self.spec.layout.copy_dir, offline_command(args));
        let answer = self.offline(OfflinePlan::Read, copy, command, MAX_LIST)?;
        match answer.status_code {
            0 => Ok(answer.stdout),
            _ => Err(Refusal::new(
                RefusalKind::GitFailed,
                escape_untrusted(answer.stderr.trim_ascii(), 1000),
            )),
        }
    }

    /// The same question that `sandyard delete` asks.
    fn look(&self) -> SandyardResult<Look> {
        let nono = locate_and_verify_nono()?;
        let eye = Eye {
            layout: &self.spec.layout,
            limits: &self.spec.effective_rules.rules.limits,
            binary: nono.path(),
            scratch: self.scratch,
            time_limit: TIME,
            // The agent can have it already.
            also: Some(&self.now.head_commit),
            // A start has noted an earlier landing by now.
            landed: None,
        };
        eye.look(&mut { MAX_PLACES })
    }

    /// What Git ignores in the copy, a whole folder as one name.
    fn ignored(&self, admitted: &BTreeMap<String, Vec<String>>) -> SandyardResult<Vec<Vec<u8>>> {
        let places = protected_places()?;
        let list = "ls-files -z --others --ignored --exclude-standard --directory";
        let list: Vec<_> = list.split(' ').collect();
        let list = self.ask(&list)?;
        let names = list.split(|b| *b == 0).filter(|name| {
            let path = Path::new(OsStr::from_bytes(name));
            // The wall has made these, and the others have a sentence of their own.
            let is_known = places.iter().any(|place| path.starts_with(place))
                || path
                    .to_str()
                    .is_some_and(|name| admitted.contains_key(name));
            !name.is_empty() && !is_known
        });
        Ok(names.map(Into::into).collect())
    }

    // ------------------------------------------------------------ the end, and the refusals

    /// Puts the new copy in the place of the old one, and deletes that. The owner hears it at once,
    /// because a later step of this start can still fail.
    fn exchange(
        &mut self,
        new: &Path,
        meta: &CopyMetadata,
        fresh: bool,
        news: &str,
    ) -> SandyardResult<()> {
        let layout = &self.spec.layout;
        write_copy_metadata(&waiting(layout, new, fresh)?, meta)?;
        publish(new, &layout.copy_dir)?;
        (self.tell)(news);
        (self.after)(Step::Exchanged)?;
        finish_exchange(layout)?;
        (self.after)(Step::Noted)
    }

    /// The agent has work, and the owner's branch is another one.
    fn stays(&self, found: SandyardResult<Look>) -> Refusal {
        let mut advice = String::new();
        let work = match &found {
            Ok(look) => {
                if look.worktrees.count() > 0 {
                    advice = format!("{REMOVE_WORKTREES}\n");
                }
                format!(
                    "The agent still has work that is not in your project, so its copy stays as it \
                     is:\n    {}",
                    work_lines(look).join("\n    ")
                )
            }
            Err(e) => format!(
                "Sandyard cannot tell whether the agent still has work of its own ({}), so its copy \
                 stays as it is.",
                e.message
            ),
        };
        let message = format!("{} {work}", self.why());
        let (old, base) = (&self.old.branch, &self.old.base_commit);
        let hint = if self.now.branch == *old {
            format!("{}\n{}", self.way_out(), new_yard())
        } else {
            let branch = format!("refs/heads/{old}");
            let there = self.owner(&["rev-parse", "-q", "--verify", &branch]);
            let make = match there.is_ok_and(|there| there.status_code == 0) {
                true => "",
                false => "-c ",
            };
            let from = if make.is_empty() { "" } else { base };
            let command = format!("{make}{} {from}", shell_word(old));
            format!(
                "To land that work, go back to its branch, and run `{}` and `{}` there:\n  \
                 git switch {}\n{}",
                here("sandyard diff"),
                here("sandyard land"),
                command.trim_end(),
                new_yard()
            )
        };
        Refusal::new(RefusalKind::UnlandedCommits, message).with_hint(advice + &hint)
    }

    /// The one command that goes on from every refusal here.
    fn way_out(&self) -> String {
        if self.spec.resolve {
            return new_yard();
        }
        format!(
            "Let the agent bring both together. This starts it with its own files, and with your \
             commits beside them as a branch:\n  {}",
            self.spec.resolve_command
        )
    }

    /// Something in the copy must change first, and only the agent can do that.
    fn in_the_way(&self, what: &str) -> Refusal {
        self.refuse(RefusalKind::UncommittedWork, what)
    }

    fn refuse(&self, kind: RefusalKind, what: &str) -> Refusal {
        let message = format!(
            "{what}\nThe agent did not start. Nothing is lost: your commits are in your project, and \
             the agent's copy is as it was."
        );
        Refusal::new(kind, message).with_hint(self.way_out())
    }
}

// ------------------------------------------------------------------ the files of a copy

/// A file in a protected place.
#[derive(Debug, PartialEq)]
struct Found {
    /// As Git writes it, or nothing for what Git does not store.
    mode: &'static str,
    digest: String,
    length: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An empty file stands for a missing one. The wall puts these where nothing is.
fn same(a: Option<&Found>, b: Option<&Found>) -> bool {
    let there = |f: Option<&Found>| f.is_some_and(|f| f.length > 0 || f.mode != "100644");
    a == b || !there(a) && !there(b)
}

/// The folder of an entry, and a path to the entry that has no link on the way. The entry itself can
/// be a link.
fn locate(copy: &File, path: &Path) -> io::Result<(File, PathBuf)> {
    let folder = Path::new(".").join(path.parent().unwrap_or(Path::new("")));
    let folder = child(copy, &folder)?;
    let path = pinned(&folder).join(path.file_name().unwrap_or_default());
    Ok((folder, path))
}

/// Reads an entry that is no folder. `most` is how much it may hold.
fn read_entry(copy: &File, path: &Path, most: u64) -> io::Result<Found> {
    let (_folder, path) = locate(copy, path)?;
    let info = path.symlink_metadata()?;
    let mut hash = Sha256::new();
    let mut length = 0;
    let mode = match info.file_type() {
        t if t.is_symlink() => {
            hash.update(fs::read_link(&path)?.as_os_str().as_bytes());
            "120000"
        }
        t if !t.is_file() => "",
        _ => {
            length = io::copy(&mut File::open(&path)?.take(most + 1), &mut hash)?;
            if length > most {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            ["100644", "100755"][usize::from(info.mode() & 0o100 != 0)]
        }
    };
    Ok(Found {
        mode,
        digest: hex(&hash.finalize()),
        length,
    })
}

/// Every file in these places, by its name in the copy.
fn protected_files(
    copy: &CheckedDir,
    places: &[String],
) -> SandyardResult<BTreeMap<Vec<u8>, Found>> {
    let copy = File::from(copy.as_fd().try_clone_to_owned().map_err(error)?);
    let mut files = BTreeMap::new();
    let mut left = MAX_PROTECTED_BYTES;
    let mut open: Vec<PathBuf> = places.iter().map(Into::into).collect();
    let mut seen = 0;
    while let Some(path) = open.pop() {
        crate::supervisor::check_start()?;
        // Nothing here, also if the folder above is missing.
        let none = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
        let info = locate(&copy, &path).and_then(|(_folder, path)| path.symlink_metadata());
        let info = match info {
            Err(e) if none(&e) => continue,
            info => info.map_err(error).map_err(at(&path))?,
        };
        seen += 1;
        if seen > MAX_PROTECTED_FILES {
            let what = "There are too many files in the protected places of the copy.";
            return Err(crate::folders::refuse(what).with_hint(format!("{path:?}")));
        }
        if info.is_dir() {
            let folder = child(&copy, &path).map_err(error).map_err(at(&path))?;
            for inner in fs::read_dir(pinned(&folder)).map_err(error)? {
                open.push(path.join(inner.map_err(error)?.file_name()));
            }
            continue;
        }
        let found = read_entry(&copy, &path, left);
        let found = found.map_err(error).map_err(at(&path))?;
        left -= found.length;
        files.insert(path.as_os_str().as_bytes().to_vec(), found);
    }
    Ok(files)
}

/// The places of a copy that are protected in every yard.
fn protected_places() -> SandyardResult<Vec<String>> {
    let all = protected_paths_for_run(None)?;
    let all = all.iter().filter(|p| p.root == ProtectedRoot::Copy);
    Ok(all
        .map(|p| p.relative_path.to_string_lossy().into_owned())
        .collect())
}

fn in_git(place: &str) -> bool {
    place.starts_with(".git/")
}

// ------------------------------------------------------------------ what the owner reads

fn show(branch: &str) -> String {
    escape_untrusted(branch.as_bytes(), 300)
}

/// `more` says that there are others that nobody has counted.
fn names<'a>(files: impl Iterator<Item = &'a [u8]>, more: bool) -> String {
    let files: Vec<_> = files.filter(|file| !file.is_empty()).collect();
    let mut text = String::new();
    for file in files.iter().take(MAX_SHOWN) {
        text += &format!("\n  {}", escape_untrusted(file, 300));
    }
    let hidden = files.len().saturating_sub(MAX_SHOWN);
    text + &match (more, hidden) {
        (true, _) => "\n  and more".to_owned(),
        (false, 0) => String::new(),
        (false, hidden) => format!("\n  and {hidden} more"),
    }
}
