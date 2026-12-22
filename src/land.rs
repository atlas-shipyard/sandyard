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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use crate::escape::{escape_untrusted, shell_name};
use crate::folders::{anchor, child, pinned};
use crate::printed::here;
use crate::report::review_matches;
use crate::safe_git::{Input, READ_FILE_MODE, SafeGit, failed};
use crate::types::{
    CopyMetadata, LandResult, ProjectIdentity, Refusal, RefusalKind, SandyardPaths, SandyardResult,
    YardId, YardLayout,
};
use crate::yards::{self, YardLock};

/// How many files a message names.
const MAX_NAMES: usize = 20;
/// Ignored files, repositories, pipes and empty folders.
const BY_HAND: &str = "Git cannot put this aside. Move it away by hand.";
const OVERLOOKED: &str = "not as Git has it, and Git does not see that. Move it away by hand.";
const STAGED: &str = "staged";
const CONFLICT: &str = "in conflict. Solve this first.";
// The hint has these parts, each only where it applies. Each command has a line of its own.
const TOP: &str = "Go to the top folder of your project.";
const DO_FIRST: &str = " Where it says `Move it away by hand`, do that first.";
const RESTORE: &str = " After moving each file that Git does not see, restore the staged \
    copy and clear any flags that hide edits:\n  `git restore --ignore-skip-worktree-bits -- FILE`\n  \
    `git update-index --no-skip-worktree -- FILE`\n  `git update-index --no-assume-unchanged -- FILE`\n  \
    `git sparse-checkout disable`\nThe last command is only for a sparse checkout, and brings \
    back all of them.";
/// The first command is there because the second one destroys edits that Git was told to overlook.
const PUT_ASIDE: &str = " Put all changes aside and land. It is fine if the first command says \
    `needs update`:\n  `git update-index --really-refresh`\n  `git stash push \
    --include-untracked`\n";
const BRING_BACK: &str = "Then bring your changes back:\n  `git stash apply`\nThis can end in \
    a conflict or stop at a file, because the commits may have the same files. The stash \
    stays.";
const LOOK_FIRST: &str = "The stash then holds what Git had written, maybe only a part of a \
    file, and what is yours. Look at it before you bring something back:\n  `git log -p \
    --diff-merges=1 'stash@{0}^..stash@{0}'`";
const TAKE_OUT: &str = "\nFor a single file, the first of these brings back a changed one, and \
    the second a new one. They replace the file in the folder, which can be the agent's:\n  \
    `git checkout stash@{0} -- FILE`\n  `git checkout 'stash@{0}^3' -- FILE`";
const ONLY_STAGED: &str = "\nThe stash also holds what was only staged. If Git calls a file \
    `not uptodate`, run `git add` for it and try again.";

/// Implements the `sandyard land` CLI command, and tells the owner the result.
pub fn run_land_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<LandResult> {
    let prepare = || {
        let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
        let (layout, lock) = lock(paths, &project, yard)?;
        if let Some(there) = finish_locked(&layout, &lock)? {
            say(&already_landed(&there));
            return Ok((there, None));
        }
        let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
        let landing = Landing {
            tip: meta.reviewed_commit.clone().unwrap_or_default(),
            layout,
            meta,
        };
        let (files, result) = landing.compare()?;
        landing.note_start(Some(landing.tip.clone()))?;
        Ok((result, Some((landing, files, lock))))
    };
    let (result, todo) = prepare().map_err(nothing_changed)?;
    if let Some((landing, files, _lock)) = todo {
        landing.merge(&files)?;
        // From here on the commits are on the branch, whatever happens.
        write_note(&landing.layout, &landing.meta, &landing.tip)?;
        say(&format!("Landed {}", describe(&result)));
    }
    Ok(result)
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
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    if !is_landed(&meta)? {
        return Ok(None);
    }
    let tip = meta.reviewed_commit.as_deref().unwrap_or_default();
    let there = result(&meta, tip)?;
    write_note(layout, &meta, tip)?;
    Ok(Some(there))
}

/// Whether the owner's branch already has the commits that were shown, although the note of the copy
/// does not say so yet.
pub(crate) fn is_landed(meta: &CopyMetadata) -> SandyardResult<bool> {
    let tip = meta.reviewed_commit.as_deref().unwrap_or_default();
    if tip == meta.base_commit || !review_matches(meta, tip) {
        return Ok(false);
    }
    // Nothing in the answer: the branch has all of them. An error: it does not know the commit.
    let branch = format!("refs/heads/{}", meta.branch);
    let missing = SafeGit::owner(&meta.place)
        .args(["rev-list", "--max-count=1", tip, "--not", &branch, "--"])
        .run()?;
    Ok(missing.status_code == 0 && missing.stdout.is_empty())
}

/// The landed commit is the new base of the copy, so the next `diff` shows only what is new.
fn write_note(layout: &YardLayout, meta: &CopyMetadata, tip: &str) -> SandyardResult<()> {
    let mut meta = meta.clone();
    meta.base_commit = tip.into();
    // `diff` has named the commits that the owner's Git does not have any more. Once is enough.
    meta.given.retain(|commit| {
        let kind = SafeGit::owner(&meta.place).args(["rev-parse", "-q", "--verify"]);
        let kind = kind.args([format!("{commit}^{{commit}}")]).run();
        kind.is_ok_and(|kind| kind.status_code == 0)
    });
    meta.told = meta.given.clone();
    meta.invalidate_review();
    meta.landing_started = None;
    yards::write_copy_metadata(&layout.copy_meta_file, &meta).map_err(|mut e| {
        e.message = format!(
            "The commits are on your branch, but Sandyard could not write that down: {}",
            e.message
        );
        e.with_hint("Make room on the disk if it is full. The next `sandyard land` finishes this.")
    })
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
    let text = describe(there);
    format!("An earlier `sandyard land` has already landed {text}")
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
    if r.places_left_behind > 0 {
        text += &format!(
            "Left in the yard: commits in {}, such as a branch, a tag or a stash. To land them too, \
             ask the agent to merge them into its branch {}, and run `{}` and `{}` again.\n",
            count(r.places_left_behind, "other place", "other places"),
            quoted(r.branch.as_bytes()),
            here("sandyard diff"),
            here("sandyard land")
        );
    }
    text
}

fn count(n: usize, one: &str, more: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { more })
}

/// A closed output must not turn a landing into an error.
fn say(text: &str) {
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

fn quoted(name: &[u8]) -> String {
    format!("\"{}\"", escape_untrusted(name, 300))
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
    save: Vec<Vec<u8>>,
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

impl Landing {
    fn owner(&self) -> SafeGit<'_> {
        SafeGit::owner(&self.meta.place)
    }

    /// Sandyard's own repository, where the commits were checked and from which `diff` read them.
    fn receiving(&self) -> SafeGit<'_> {
        SafeGit::own(&self.layout.review_repo_dir)
    }

    /// Writes down that Git begins to land this commit, or that no landing is open.
    fn note_start(&self, commit: Option<String>) -> SandyardResult<()> {
        let mut meta = self.meta.clone();
        meta.landing_started = commit;
        yards::write_copy_metadata(&self.layout.copy_meta_file, &meta)
    }

    /// Everything before the merge. Changes nothing, apart from new objects in `.git`.
    fn compare(&self) -> SandyardResult<(Vec<Changed>, LandResult)> {
        self.no_other_git()?;
        self.same_branch()?;
        self.was_shown()?;
        self.owner_fetch()?;
        let files = self.changes()?;
        self.nothing_in_the_way(&files)?;
        let new = files.iter().filter(|f| f.new_mode.starts_with("100"));
        let filters = self.filters(&self.tip, new.map(|f| &*f.name))?;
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
                &format!("Go back with `git switch {mine}`, and start again."),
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

    /// Only what `diff` has shown, and only if no later handover brought something else.
    fn was_shown(&self) -> SandyardResult<()> {
        let review = ["rev-parse", "--verify", "refs/heads/review"];
        let last = self.receiving().args(review).run()?;
        if line(&last.stdout) == self.tip && review_matches(&self.meta, &self.tip) {
            return Ok(());
        }
        Err(Refusal::new(
            RefusalKind::UnreviewedCommit,
            format!(
                "Run `{}` first, because `land` only lands commits that it has shown.",
                here("sandyard diff")
            ),
        ))
    }

    fn head(&self) -> SandyardResult<String> {
        let head = ["rev-parse", "--verify", "HEAD^{commit}"];
        Ok(line(&self.owner().args(head).read()?))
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
            .args([self.layout.review_repo_dir.as_os_str(), tip.as_ref()]);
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
        let words: Vec<_> = output.split(|b| *b == 0).collect();
        let mut found = vec![];
        for [head, name] in words.as_chunks::<2>().0 {
            // `:OLD_MODE NEW_MODE OLD NEW LETTER`
            let head = line(head);
            let [old_mode, new_mode, old, _, _] = head.split(' ').collect::<Vec<_>>()[..] else {
                return Err(broken("a changed file without its five parts"));
            };
            found.push(Changed {
                name: name.to_vec(),
                old_mode: old_mode.trim_start_matches(':').into(),
                old: old.into(),
                new_mode: new_mode.into(),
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
            let reason = format!("written by the filter {filter}, which Sandyard does not run");
            found.insert(name, format!("changed here, or {reason}"));
        }
        let others = staged.iter().filter(|(name, _)| !hidden.contains(*name));
        found.extend(others.map(|(name, reason)| (name.clone(), reason.clone())));
        if found.is_empty() {
            return Ok(());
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
            .map(|(name, why)| format!("{}: {why}", quoted(name)));
        let names = list(names);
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
        let backup = before_stash(&save);
        let parts = [
            (true, TOP),
            (any(&|r| r.ends_with("by hand.")), DO_FIRST),
            (any(&|r| r == OVERLOOKED), RESTORE),
            (steps, &*format!(" Then run `{land}` again.")),
            (!steps, &backup),
            (!steps, PUT_ASIDE),
            (!steps, &*format!("  `{land}`\n")),
            (!steps, last),
            (!steps, TAKE_OUT),
            (!steps && any(&|r| r == STAGED), ONLY_STAGED),
        ];
        let hint: String = parts.iter().filter(|p| p.0).map(|p| p.1).collect();
        Err(
            Refusal::with_code(RefusalKind::UncommittedWork, code, format!("{what}{names}"))
                .with_hint(hint),
        )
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
        let clean: BTreeSet<_> = entries
            .iter()
            .filter_map(|(entry, name)| (entry[1] == b' ').then_some(*name))
            .collect();
        let staged = "diff-index --cached --raw -z HEAD --".split(' ');
        let staged = self.owner().args(staged).read()?;
        let words: Vec<_> = staged.split(|b| *b == 0).collect();
        let mut files = Found::new();
        let mut compare = vec![];
        for [head, name] in words.as_chunks::<2>().0 {
            // `:OLD_MODE NEW_MODE OLD NEW LETTER`
            let head = std::str::from_utf8(head).map_err(broken)?;
            let [old, mode, _, number, letter] = head.split(' ').collect::<Vec<_>>()[..] else {
                return Err(broken("a staged file without its five parts"));
            };
            let reason = match letter {
                "U" => CONFLICT,
                _ if old == ":160000" || mode == "160000" => {
                    "a staged repository. Run `git restore --staged NAME` for it first."
                }
                _ => STAGED,
            };
            files.insert(name.to_vec(), reason.into());
            if reason == STAGED
                && is_there(mode)
                && (clean.contains(name) || found.get(*name).is_some_and(|r| r == OVERLOOKED))
            {
                compare.push(Stored { name, mode, number });
            }
        }
        let mut save = vec![];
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
                    && clean.contains(name.as_slice())
                {
                    // The filter could explain the difference, but so could an edit
                    // within the same second. Save the bytes before trusting the stash.
                    save.push(name);
                } else {
                    found.insert(name, OVERLOOKED.into());
                }
            }
        }
        Ok(Uncommitted {
            found,
            staged: files,
            save,
        })
    }

    /// With ls-files -v, S means skip-worktree and lowercase means assume-unchanged.
    fn flagged_filters(
        &self,
        filters: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> SandyardResult<BTreeSet<Vec<u8>>> {
        if filters.is_empty() {
            return Ok(BTreeSet::new());
        }
        let list = self.owner().args(["ls-files", "-v", "-z"]).read()?;
        let entries = list.split(|b| *b == 0);
        Ok(entries
            .filter_map(|entry| match entry {
                [tag, b' ', name @ ..]
                    if (*tag == b'S' || tag.is_ascii_lowercase()) && filters.contains_key(name) =>
                {
                    Some(name.to_vec())
                }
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
        let found = entries
            .iter()
            .copied()
            .filter(|(entry, name)| {
                self.meta.landing_started.is_some()
                    || entry[0] != b' ' && overlooked.contains(name)
                    || names.contains(name)
                    || folders_of(name).any(|folder| names.contains(folder))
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
        let merged = self
            .owner()
            .args("merge --ff-only --no-overwrite-ignore --no-autostash --no-squash".split(' '))
            .args(["--no-verify-signatures", "--no-stat", &self.tip])
            .run();
        match self.head() {
            Ok(head) if head == self.tip => return Ok(()),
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
            let _ = self.note_start(None);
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

fn before_stash(files: &[Vec<u8>]) -> String {
    if files.is_empty() {
        return String::new();
    }
    let mut text = String::from(
        " These files may hold an edit that the stash will lose, or just the output of a filter. \
         Save them first. Stop if the folder already exists or any copy fails. After applying \
         the stash, compare the saved files with your project and put back any missing edits.\n  \
         `mkdir -m 700 ../saved-before-land`\n",
    );
    for name in files {
        text += &format!(
            "  `cp -pP --parents -- {} ../saved-before-land`\n",
            shell_name(name)
        );
    }
    text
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
