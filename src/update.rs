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
//! All unfinished work has names that begin with `copy-KEY.swap`. The next start removes it. 0.4 has used
//! `copy-KEY.new` for it, and deletes whatever begins with that. So 0.5 uses it no more for what somebody
//! can still need, and still finishes and removes what is there with such a name.
//!
//! When the owner's branch does not continue the old one because a landing was taken away with other
//! commits, the agent's commits of that landing go onto the branch as it is now, see
//! [`Update::bring_back`]. In every other case the agent gets a new copy. The old one goes only if it
//! has nothing of its own. Otherwise it is work, and the start is refused, or it moves into
//! the checkpoints, see [`crate::checkpoint`].

use std::{
    cell::OnceCell,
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
    checkpoint::{self, Holds, Kept},
    copy::{branch_and_commit, create_initial_copy, inspect_owner_repo, remove_leftovers},
    escape::{escape_untrusted, shell_name, shell_word},
    folders::{at, child, error, open_checked_dir, pinned},
    handover::{
        MAX_OFFERS, candidates, choose_in_copy, matching_history, move_base, publish, remember,
        settle,
    },
    land::{self, Gone},
    nono::{KeptNono, locate_nono},
    offline,
    printed::{git_here, here, in_project},
    safe_git::{Input, SafeGit, offline_command},
    supervisor::{Step, finish_cleanup},
    types::*,
    wall::{
        PROJECT_SETTINGS, all_copy_protected_places, copy_protected_places, project_settings_file,
        protected_paths_for_run,
    },
    work::{
        Eye, Look, MAX_PLACES, Part, REMOVE_WORKTREES, count, delivery_advice, unfinished,
        work_lines,
    },
    yards::{self, write_copy_metadata},
};

/// For the duplicate, and again for the merge. The time of the run ends both as well.
const TIME: Duration = Duration::from_secs(10 * 60);
/// The owner's Git reads the whole history for the first bundle of a large project.
pub(crate) const LONG: Duration = Duration::from_secs(30 * 60);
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
/// So many landed commits go onto a changed branch by themselves. They are words of one command.
const MAX_AGAIN: usize = 1000;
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
    /// The base in the note. `old` can continue a delivered commit of the owner instead.
    recorded: String,
    /// The places that the script restores. Each `fill` decides them, before it duplicates the copy.
    protected: Vec<String>,
    /// What the owner's project has now.
    now: OwnerRepoSummary,
    after: &'a mut dyn FnMut(Step) -> SandyardResult<()>,
    tell: &'a mut dyn FnMut(&str),
    /// For all walls of this update.
    nono: OnceCell<KeptNono>,
}

/// The caller holds the lock of the yard, and nothing runs in it. `scratch` belongs to this run.
/// `tell` hears what has happened to the copy as soon as it has happened. Even without a new
/// commit an old copy can have reached its last start.
pub fn update_copy(
    spec: &SupervisorStartSpec,
    scratch: &Path,
    after: &mut dyn FnMut(Step) -> SandyardResult<()>,
    tell: &mut dyn FnMut(&str),
) -> SandyardResult<()> {
    let layout = &spec.layout;
    let clean = || {
        // While a new copy has no note, or the old one no place, both stay for the next command. Also when
        // nobody knows it.
        let waits = |names| {
            waiting_as(names, layout, &layout.copy_dir, FRESH)
                .and_then(|note| is_waiting(&note))
                .unwrap_or(true)
        };
        if !NAMES.into_iter().any(waits) || finish_exchange(layout).is_ok() {
            remove_unfinished(layout);
            return true;
        }
        false
    };
    let ready = clean();
    let old = land::read_note(&layout.copy_meta_file)?;
    let (branch, head) = branch_and_commit(&old.place)?;
    checkpoint::tell_of_work(layout, &|kept| way_back(&old.place, &branch, kept), tell);
    // Even when no commit needs to come in, the start message names today's uncommitted files.
    let refresh = |mut note: CopyMetadata, missing: Vec<String>| {
        if note.uncommitted_excluded != missing {
            note.uncommitted_excluded = missing;
            write_copy_metadata(&layout.copy_meta_file, &note)?;
        }
        Ok(())
    };
    if branch == old.branch && head == old.base_commit && old.offers.is_empty() {
        if spec.resolve {
            tell(NOT_NEEDED);
        }
        let missing = crate::copy::left_out(&old.place)?;
        if ready {
            checkpoint::rotate_on_start(layout, &|kept| way_back(&old.place, &branch, kept), tell);
        }
        return refresh(old, missing);
    }
    let now = inspect_owner_repo(&spec.project)?;
    let mut update = Update {
        spec,
        scratch,
        recorded: old.base_commit.clone(),
        old,
        protected: vec![],
        now,
        after,
        tell,
        nono: OnceCell::new(),
    };
    let result = match update.settle() {
        Ok(true) => {
            if spec.resolve {
                (update.tell)(NOT_NEEDED);
            }
            refresh(update.old, update.now.uncommitted_excluded)
        }
        Ok(false) => update.run(),
        Err(e) => Err(e),
    };
    // A failed cleanup is tried again at the next start.
    if finish_cleanup(clean) && result.is_ok() {
        checkpoint::rotate_on_start(
            layout,
            &|kept| way_back(&update.now.place, &branch, kept),
            update.tell,
        );
    }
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

/// What the names of unfinished work beside a copy begin with, after the name of the copy: now, and
/// before 0.5.
const NAMES: [&str; 2] = [SWAP, ".new"];
const SWAP: &str = ".swap";

/// Whether this name in the folder of a yard is a note that waits until its copy is in place. Until it has
/// its own place, the note of the copy can be about an older one.
pub(crate) fn waits_for_its_copy(name: &str) -> bool {
    let end = name.rsplit_once('.').map(|(_, end)| end);
    name.starts_with("copy-") && matches!(end, Some(MERGED | FRESH))
}

/// Removes what no exchange needs any more. The caller has called [`finish_exchange`].
pub(crate) fn remove_unfinished(layout: &YardLayout) {
    for names in NAMES {
        remove_leftovers(&layout.copy_dir, beside(layout, names).as_ref());
    }
}

/// What waits for the exchange, by the end of its name. The metadata of a copy that continues the old
/// one, and of a copy that has nothing of it. And the note of an old copy that is kept.
pub(crate) const MERGED: &str = "merged";
pub(crate) const FRESH: &str = "fresh";
pub(crate) const KEPT: &str = "kept";
/// The number of an old copy that `undo` has made the agent's copy again. It is no longer kept then.
pub(crate) const BACK: &str = "back";

/// Where something waits for the exchange. The number is that of the new folder, so after a sudden end
/// it is clear whether the exchange has happened.
pub(crate) fn waiting(layout: &YardLayout, copy: &Path, end: &str) -> SandyardResult<PathBuf> {
    waiting_as(SWAP, layout, copy, end)
}

fn waiting_as(names: &str, layout: &YardLayout, copy: &Path, end: &str) -> SandyardResult<PathBuf> {
    let number = fs::symlink_metadata(copy)
        .map_err(error)
        .map_err(at(copy))?
        .ino();
    Ok(next_to(layout, &format!("{names}-{number}.{end}")))
}

/// Whether something waits there. Only a name that is not there means no. After a wrong "no" the old copy
/// would be deleted as a leftover.
fn is_waiting(path: &Path) -> SandyardResult<bool> {
    #[cfg(test)]
    let found = tests::info(path);
    #[cfg(not(test))]
    let found = path.symlink_metadata();
    match found {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("Could not check {path:?}: {e}."),
        )
        .with_hint("Restore access to the disk or yard folder and run the command again.")),
    }
}

/// Where a new copy without anything of the old one is made. After the exchange the old one is there.
pub(crate) fn next_copy(layout: &YardLayout) -> PathBuf {
    next_copy_as(SWAP, layout)
}

fn next_copy_as(names: &str, layout: &YardLayout) -> PathBuf {
    next_to(layout, &format!("{names}-next"))
}

/// Puts the new copy in the place of the present one, which is then at the place of the new one. From
/// here on 0.4 could lose something, so before that every note of the yard tells it to refuse.
pub(crate) fn exchange_copies(layout: &YardLayout, new: &Path) -> SandyardResult<()> {
    yards::mark_used(layout)?;
    publish(new, &layout.copy_dir)
}

/// Makes the metadata fit the copy that is there now, and moves an old copy that is kept to its place.
/// Every lock of a yard does this first.
pub(crate) fn finish_exchange(layout: &YardLayout) -> SandyardResult<()> {
    for names in NAMES {
        let kept = waiting_as(names, layout, &layout.copy_dir, KEPT)?;
        if is_waiting(&kept)? {
            checkpoint::finish_keeping(layout, &kept, &next_copy_as(names, layout))?;
        }
        let back = waiting_as(names, layout, &layout.copy_dir, BACK)?;
        if is_waiting(&back)? {
            checkpoint::finish_taking_back(layout, &back)?;
        }
    }
    checkpoint::finish_dropping(layout);
    // An undo may also have prepared the admissions that go with the restored copy.
    let admitted = waiting(layout, &layout.copy_dir, "admitted")?;
    if is_waiting(&admitted)? {
        fs::rename(&admitted, next_to(layout, ".admitted"))
            .map_err(error)
            .map_err(at(&admitted))?;
    }
    for (names, end) in NAMES.into_iter().flat_map(|n| [(n, MERGED), (n, FRESH)]) {
        let meta = waiting_as(names, layout, &layout.copy_dir, end)?;
        if !is_waiting(&meta)? {
            continue;
        }
        if end == FRESH {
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

/// What an old copy has that is no work, by its name in the copy.
pub(crate) struct Leaves {
    /// A whole folder as one name, with a slash at its end.
    pub(crate) ignored: Vec<Vec<u8>>,
    pub(crate) empty: Vec<Vec<u8>>,
}

/// What is no work, and would go with the copy all the same.
pub(crate) fn leaves(
    eye: &Eye,
    preset: Option<&PresetSpec>,
    admitted: &BTreeMap<String, Vec<String>>,
) -> SandyardResult<Leaves> {
    // The wall has made these. Each agent can have some of its own.
    let places = protected_paths_for_run(preset)?;
    let places = places.iter().filter(|p| p.root == ProtectedRoot::Copy);
    let places: Vec<_> = places.map(|p| &*p.relative_path).collect();
    let is_place = |path: &Path| places.iter().any(|place| path.starts_with(place));
    let list = "ls-files -z --others --ignored --exclude-standard --directory";
    let list: Vec<_> = list.split(' ').collect();
    offline::nothing_keeps_git_waiting(&eye.open()?, Part::Files, &offline::until(eye.time_limit))?;
    let answer = eye.answer(&list, |reader| offline::bounded(reader, MAX_LIST))?;
    if answer.status_code != 0 {
        return Err(Refusal::new(
            RefusalKind::GitFailed,
            crate::report::said_by_git(&answer.stderr, 1000),
        ));
    }
    let ignored = answer.stdout.split(|b| *b == 0).filter(|name| {
        let path = Path::new(OsStr::from_bytes(name));
        // The admitted files have a sentence of their own.
        let is_known = is_place(path)
            || path
                .to_str()
                .is_some_and(|name| admitted.contains_key(name));
        !name.is_empty() && !is_known
    });
    let ignored: Vec<Vec<u8>> = ignored.map(Into::into).collect();
    // What lies in an ignored folder is named with it.
    let folders: BTreeSet<_> = ignored
        .iter()
        .map(|name| {
            Path::new(OsStr::from_bytes(name))
                .components()
                .collect::<PathBuf>()
        })
        .collect();
    let known = |path: &Path| is_place(path) || folders.contains(path);
    let empty = eye.empty_folders(&known)?;
    Ok(Leaves { ignored, empty })
}

/// What the script does in the new copy.
#[derive(Clone, Copy, PartialEq)]
enum How<'a> {
    Merge,
    /// Only puts the owner's branch beside the agent's.
    Give,
    /// The same while the agent is in the middle of something.
    Busy,
    /// Puts landed commits of the agent onto the owner's branch. The words are the end of the landing,
    /// and then the commits.
    Again(&'a str),
}

impl Update<'_> {
    /// After a sync the agent may have merged a delivered commit of the owner. This finds which one
    /// with the rule of `diff`, but from what the Git of the copy says, so only for this start: the
    /// note gets it when `diff` has checked it outside. Returns whether the agent's work has the
    /// owner's present commit already, and nothing needs to go in.
    fn settle(&mut self) -> SandyardResult<bool> {
        if self.old.offers.is_empty() || self.now.branch != self.old.branch {
            return Ok(false);
        }
        let tip = self.now.head_commit.clone();
        if tip != self.recorded && self.owner_count(&tip, &self.recorded)? == Some(0) {
            return Ok(false);
        }
        let mut view = self.old.clone();
        let old = view.offers.len().saturating_sub(MAX_OFFERS);
        view.offers.drain(..old);
        let order = candidates(&view, &tip)?;
        let branch = format!("refs/heads/{}", self.old.branch);
        let mut ask = |args: &[&str]| self.read(args, &order);
        let hint = choose_in_copy(&branch, &self.old, &order, &mut ask)?;
        let Some(hint) = hint else {
            return Ok(false);
        };
        let mut has = |of: &str, commit: &str| match of == hint.tip {
            _ if of == commit => Ok(true),
            true => self.has(of, commit),
            false => Ok(self.owner_count(commit, of)? == Some(0)),
        };
        let settled = settle(
            &order,
            &tip,
            &view.base_commit,
            &view.offers,
            &hint.tip,
            &mut has,
        )?;
        let Some(settled) = settled else {
            return Ok(false);
        };
        if settled.base == tip {
            return Ok(true);
        }
        if settled.base != self.recorded {
            move_base(&mut self.old, &settled.base);
        }
        for offer in settled.discarded {
            remember(&mut self.old, offer);
        }
        Ok(false)
    }

    /// Asks the Git of the copy. `rev-parse -q` finds nothing with an empty answer.
    fn read(&self, args: &[&str], order: &[String]) -> SandyardResult<Vec<u8>> {
        let (copy, command) = (&self.spec.layout.copy_dir, offline_command(args));
        // `choose_in_copy` only asks whether commits of `order` are in a `rev-list` answer,
        // so keep only those lines instead of the whole history.
        let answer = self.offline(OfflinePlan::Read, copy, command, |reader| match args {
            ["rev-list", "--ignore-missing", ..] => matching_history(order, reader),
            _ => offline::bounded(reader, MAX_LIST),
        })?;
        let nothing = answer.status_code == 1 && answer.stderr.is_empty();
        match answer.status_code {
            0 => Ok(answer.stdout),
            _ if nothing && args.starts_with(&["rev-parse", "-q"]) => Ok(vec![]),
            _ => Err(Refusal::new(
                RefusalKind::GitFailed,
                crate::report::said_by_git(&answer.stderr, 1000),
            )),
        }
    }

    fn run(&mut self) -> SandyardResult<()> {
        let unfinished = unfinished(&self.spec.layout.copy_dir)?;
        let landed_again = self.keep_landed()?;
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
        // The copy has the owner's present commit now, and with it every offer that it has.
        // Decide every offer before the list is changed. A Git that cannot answer must not drop one.
        let mut kept = vec![];
        for offer in &meta.offers {
            if self.owner_count(offer, &self.now.head_commit)? != Some(0) {
                kept.push(offer.clone());
            }
        }
        meta.offers = kept;
        let mut news = match self.new_commits()? {
            Some(0) if landed_again > 0 => format!(
                "Your branch went back to an earlier commit. The agent's copy still has {} that had \
                 landed and that your branch does not have any more, so `{}` shows this work again. \
                 If you do not want it, ask the agent to take it out of its branch.",
                count(landed_again, "commit", "commits"),
                here("sandyard diff")
            ),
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
        self.exchange(&self.duplicate(), &meta, MERGED, &news)
    }

    /// Whether the update may put the owner's version of the settings into the copy. The merge script
    /// does that without looking, so a file that only the agent has made is left out of its list, and
    /// nothing that the agent has not committed is ever replaced.
    ///
    /// What is only staged needs no look here: the script does not touch Git's index for a file that
    /// is staged, and Git itself stops a merge that would.
    fn protect_settings(&self) -> SandyardResult<bool> {
        let copy = self.open(&self.spec.layout.copy_dir)?;
        let Some(file) = project_settings_file(&copy)? else {
            // Nothing to overwrite. A first owner version may need a takeover commit.
            return Ok(true);
        };
        let places = [PROJECT_SETTINGS.to_owned()];
        let name = PROJECT_SETTINGS.as_bytes();
        let now = self.committed(&self.now.head_commit, &places)?;
        let base = self.earlier(&self.old.base_commit, &places)?;
        // Each with its commit, whose attributes Git used when it wrote the file.
        let with = |commit: &String, entry: Option<&(String, String)>| {
            entry.map(|entry| (commit.clone(), entry.clone()))
        };
        let mut versions = vec![with(&self.now.head_commit, now.get(name))];
        let old_base = base.as_ref().and_then(|base| base.get(name));
        versions.push(with(&self.old.base_commit, old_base));
        for commit in &self.old.given {
            let given = self.earlier(commit, &places)?;
            versions.push(with(
                commit,
                given.as_ref().and_then(|given| given.get(name)),
            ));
        }
        let mut versions: Vec<_> = versions.into_iter().flatten().collect();
        versions.sort();
        versions.dedup();

        // Sandyard may have put any of these there itself, also while the agent has not merged yet.
        if !versions.is_empty() {
            let found = read_entry(
                &File::from(copy.into_fd()),
                Path::new(PROJECT_SETTINGS),
                MAX_PROTECTED_BYTES,
            )
            .map_err(error)?;
            for (commit, entry) in &versions {
                if self.is_written(name, entry, &found, commit)? {
                    return Ok(true);
                }
            }
        }
        // Without a file of the owner, now or in the base, nothing of theirs replaces this one. Nobody
        // knows what a deleted base had, so the file stays then too, also when it is committed.
        let is_there = now.contains_key(name);
        if !is_there && !base.is_some_and(|base| base.contains_key(name)) {
            return Ok(false);
        }
        // Compare the working bytes to HEAD independently of index flags such
        // as assume-unchanged. The index is evidence of work, never of ownership.
        let head = self.ask(&["ls-tree", "-z", "HEAD", "--", PROJECT_SETTINGS])?;
        let mode = if file.metadata().map_err(error)?.mode() & 0o100 == 0 {
            "100644"
        } else {
            "100755"
        };
        let hash = self.ask(&["hash-object", "--no-filters", "--", PROJECT_SETTINGS])?;
        let hash = String::from_utf8_lossy(hash.trim_ascii());
        if head == format!("{mode} blob {hash}\t{PROJECT_SETTINGS}\0").as_bytes() {
            return Ok(true);
        }
        let path = self.spec.layout.copy_dir.join(PROJECT_SETTINGS);
        let does = match is_there {
            true => "replace",
            false => "replace or remove",
        };
        Err(self
            .in_the_way(&format!(
                "Sandyard would {does} .sandyard.toml, which the agent has changed or made and \
                 not committed."
            ))
            .with_hint(format!(
                "Move this file out of the agent's copy, and then start again:\n  {}",
                shell_name(path.as_os_str().as_bytes())
            )))
    }

    /// When the owner's branch only went back, and everything that it lost had landed from this copy,
    /// that is the agent's work again. So the base goes back too, and nothing of it counts as the
    /// owner's. Returns how many commits that are.
    fn keep_landed(&mut self) -> SandyardResult<u64> {
        let (base, now) = (&*self.old.base_commit, &*self.now.head_commit);
        if self.now.branch != self.old.branch || base == now {
            return Ok(0);
        }
        let Some((commits, landed)) = land::only_landed_is_gone(&self.old, now)? else {
            return Ok(0);
        };
        // The agent can have moved its branch away from them already.
        if !self.has(&format!("refs/heads/{}", self.now.branch), base)? {
            return Ok(0);
        }
        self.old.base_commit = self.now.head_commit.clone();
        self.old.landed = landed;
        self.recorded = self.old.base_commit.clone();
        Ok(commits)
    }

    /// Whether the owner's branch no longer has the base, and the agent has not followed it yet. An
    /// agent that has moved its work onto the branch as it is now can go on from there.
    fn was_rewritten(&self) -> SandyardResult<bool> {
        let (base, now) = (&*self.old.base_commit, &*self.now.head_commit);
        if self.owner_count(base, now)? == Some(0) {
            return Ok(false);
        }
        // When the owner only went back, the agent has their present commit from the beginning.
        let went_back = self.owner_count(now, base)? == Some(0);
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
        let answer = self.offline(
            OfflinePlan::Read,
            &self.spec.layout.copy_dir,
            ask,
            |reader| offline::bounded(reader, 4096),
        )?;
        Ok(answer.status_code == 0)
    }

    /// Where the duplicate is.
    fn duplicate(&self) -> PathBuf {
        next_to(&self.spec.layout, SWAP)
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

    fn new_commits(&self) -> SandyardResult<Option<u64>> {
        self.owner_count(&self.now.head_commit, &self.old.base_commit)
    }

    fn owner(&self, args: &[&str]) -> SandyardResult<SafeGitOutput> {
        SafeGit::owner(&self.now.place).args(args).run()
    }

    /// How many commits of the first the second does not have. Nothing if Git answered and does
    /// not know one of the commits. A Git that was ended by force is an error, never that nothing.
    fn owner_count(&self, of: &str, without: &str) -> SandyardResult<Option<u64>> {
        let count = self.owner(&["rev-list", "--count", of, "--not", without, "--"])?;
        if count.status_code != 0 {
            return Ok(None);
        }
        Ok(std::str::from_utf8(&count.stdout)
            .ok()
            .and_then(|count| count.trim().parse().ok()))
    }

    /// Runs one command in an offline yard with a folder of this yard as its place of work.
    fn offline(
        &self,
        plan: OfflinePlan,
        folder: &Path,
        command: Vec<std::ffi::OsString>,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        // Not in the program: a test with real Git in a copy that it has made itself.
        #[cfg(test)]
        if tests::WITHOUT_WALLS.get() {
            return tests::without_walls(plan, folder, command, self.scratch, read);
        }
        offline::run(
            OfflineYardSpec {
                plan,
                work_dir: self.open(folder)?,
                command,
                limits: self.spec.effective_rules.rules.limits.clone(),
                time_limit: TIME,
            },
            &*self.nono()?.for_a_wall()?,
            self.scratch,
            read,
        )
    }

    fn open(&self, folder: &Path) -> SandyardResult<CheckedDir> {
        let name = folder.file_name().unwrap_or_default();
        open_checked_dir(&self.spec.layout.yard_dir, name.as_ref())
    }

    // ------------------------------------------------------------ the owner's commits go in

    /// Duplicates the copy, and runs the script in the duplicate. Returns what it printed.
    fn fill(&mut self, how: How<'_>) -> SandyardResult<String> {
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

    fn try_to_fill(&mut self, how: How<'_>) -> SandyardResult<String> {
        // Only the script replaces files in a copy that stays. So a start that does not come here
        // has its own reason to refuse.
        self.protected = copy_protected_places(self.spec.preset.as_ref())?;
        if self.protect_settings()? {
            self.protected.push(PROJECT_SETTINGS.into());
        }
        let (layout, new) = (&self.spec.layout, &self.duplicate());
        // The script opens files of the agent in the duplicate, which has the same ones. Here the refusal
        // names the place in the copy.
        let copy = self.open(&layout.copy_dir)?;
        offline::nothing_keeps_git_waiting(&copy, Part::Files, &offline::until(TIME))?;
        let branch = format!("refs/heads/{}", self.now.branch);
        let file = next_to(layout, &format!("{SWAP}-bundle"));
        let base = &self.old.base_commit;
        // Git makes no empty bundle, and the copy may have all of them. And the owner's Git may have
        // deleted the base after a rewrite.
        let range = match self.new_commits()? {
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
        let source = File::from(copy.as_fd().try_clone_to_owned().map_err(error)?);
        let locks = crate::starter::import_locks(&source);
        let plan = OfflinePlan::Duplicate(copy);
        let copied = self.offline(plan, new, vec![], |reader| {
            offline::bounded(reader, MAX_LIST)
        })?;
        if copied.status_code != 0 {
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!(
                    "The agent's copy could not be duplicated, so your new commits cannot go into it.\n{}",
                    crate::report::said_by_git(&copied.stderr, 1000)
                ),
            )
            .with_hint(format!(
                "The agent may have locked a file. This gives you the rights back:\n  \
                 chmod -R u+rwX {}",
                shell_name(layout.copy_dir.as_os_str().as_bytes())
            )));
        }
        (self.after)(Step::Duplicated)?;

        let protected = &self.protected;
        let locked: Vec<_> = protected.iter().filter(|p| !in_git(p)).cloned().collect();
        let placeholders: Vec<_> = all_copy_protected_places()?
            .into_iter()
            .filter(|p| !in_git(p))
            .collect();
        let (head, locked, placeholders) = (
            &self.now.head_commit,
            locked.join(" "),
            placeholders.join(" "),
        );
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
                How::Again(_) => "again",
            },
            head,
            &branch,
            &ours.join(" "),
            &locked,
            &placeholders,
            match how {
                How::Again(commits) => commits,
                _ => "",
            },
        ]
        .map(Into::into)
        .into();
        command.push(locks.len().to_string().into());
        command.extend(locks.into_iter().map(PathBuf::into_os_string));
        command.extend(offline_command(&[
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "submodule.recurse=false",
        ]));
        let merged = self.offline(OfflinePlan::Merge(bundle), new, command, |reader| {
            offline::bounded(reader, MAX_LIST)
        })?;
        let reason = || crate::report::said_by_git(&merged.stderr, 1000);
        match merged.status_code {
            0 => (),
            _ if matches!(how, How::Give | How::Busy) => {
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
            15 if !merged.stdout.is_empty() => {
                let what = format!(
                    "Your new commits change files that the agent has changed or made, and not \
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
        self.check_protected(new, protected)?;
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
            let files = self.earlier(commit, places)?;
            all_there &= files.is_some();
            SandyardResult::Ok(files.unwrap_or_default())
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
                (Some(entry), Some(found)) => {
                    self.is_written(name, entry, found, &self.now.head_commit)?
                }
                (None, None) => !all_there || names.contains(name),
                _ => false,
            };
            let unchanged = base.get(name) == now.get(name);
            if !as_committed && !(unchanged && same(was, is)) {
                let what = format!(
                    "{} is a protected file, and after the merge it does not hold \
                     what you have committed.",
                    crate::report::quoted_name(name, 300)
                );
                return Err(self.in_the_way(&what));
            }
        }
        Ok(())
    }

    /// The mode and the number of each file that a commit of the owner has in these places.
    fn committed(&self, commit: &str, places: &[String]) -> SandyardResult<Committed> {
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

    /// The same for an earlier commit, or nothing if the owner's Git has deleted it.
    fn earlier(&self, commit: &str, places: &[String]) -> SandyardResult<Option<Committed>> {
        let name = format!("{commit}^{{commit}}");
        let found = self.owner(&["rev-parse", "-q", "--verify", &name])?;
        match found.status_code {
            0 => self.committed(commit, places).map(Some),
            _ => Ok(None),
        }
    }

    /// Whether a file holds the committed content, or what Git writes for it, such as other line
    /// ends.
    fn is_written(
        &self,
        name: &[u8],
        (mode, number): &(String, String),
        found: &Found,
        commit: &str,
    ) -> SandyardResult<bool> {
        if *mode != found.mode {
            return Ok(false);
        }
        let number = number.as_bytes();
        let written = [number, b" ", name, b"\0"].concat();
        let stored = [number, b"\0"].concat();
        for (filters, request) in [(Some("--filters"), written), (None, stored)] {
            // With the attributes of that commit, as the merge writes the file, and not those that the
            // owner's folder has now. No filter runs.
            let content = SafeGit::owner(&self.now.place)
                .attributes_of(commit)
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
        remove_unfinished(&self.spec.layout);
        let printed = self.fill(if unfinished { How::Busy } else { How::Give })?;
        // The number in the name of the branch, the commit that the script has made or `-`, and two
        // lists of protected places.
        let (words, left) = printed.split_once(':').unwrap_or_default();
        let mut taken = words.split_whitespace();
        let number: u32 = taken.next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let made = taken.next().unwrap_or_default();
        let is_number = made.len() == 40 && made.bytes().all(|b| b.is_ascii_hexdigit());
        let (taken, left): (Vec<_>, Vec<_>) = (taken.collect(), left.split_whitespace().collect());
        let places = &self.protected;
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
        // Only `diff` moves the base to a delivered commit, after its checks outside.
        if meta.base_commit != self.recorded {
            let delivered = std::mem::replace(&mut meta.base_commit, self.recorded.clone());
            remember(&mut meta, delivered);
        }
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
        self.exchange(&self.duplicate(), &meta, MERGED, &news)
    }

    /// How the agent's work gets onto the owner's branch without what the owner has taken back.
    /// Nothing if it has none of that. A merge would bring it back, and one `git rebase` can leave
    /// out only one commit with everything before it.
    fn without_taken_back(&self, branch: &str, word: &str) -> SandyardResult<Option<String>> {
        let mut back = vec![];
        for commit in [&self.old.base_commit].into_iter().chain(&self.old.given) {
            let is_there = self.owner_count(commit, &self.now.head_commit)? == Some(0);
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
        let mut words = vec![
            "log",
            "--no-show-signature",
            "--no-mailmap",
            "--format=%H %s",
        ];
        words.extend(&back);
        // The old copy does not know the owner's present commit.
        words.extend(["--not", &self.now.head_commit, "--"]);
        let words = offline_command(&words);
        let list = self.offline(OfflinePlan::Read, &self.duplicate(), words, |reader| {
            offline::bounded(reader, MAX_LIST)
        })?;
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
        // A name such as `[id].md` is a pattern for Git without this.
        let restore = format!("git --literal-pathspecs restore --staged --source={branch}");
        let mut commands = String::new();
        // Git stops at a name that it does not find, and only `rm` can overlook that.
        for (kind, command) in [
            ("d", &*restore),
            (
                "D",
                "git --literal-pathspecs rm -q --cached --ignore-unmatch",
            ),
        ] {
            let list = format!("diff-tree -r -z --name-only --no-renames --diff-filter={kind}");
            let mut words: Vec<_> = list.split(' ').chain([base, now, "--"]).collect();
            words.extend(places);
            let mut files = self.owner(&words)?;
            if files.status_code != 0 {
                // After a rewrite the owner's Git may have deleted the base. The copy has it.
                let words = offline_command(&words);
                files = self.offline(OfflinePlan::Read, &self.duplicate(), words, |reader| {
                    offline::bounded(reader, MAX_LIST)
                })?;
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
        let lost = land::landed_gone(&self.old);
        let look = self.look().map(|mut look| {
            // With the old copy they would be gone for good, or nobody can tell.
            look.taken_back = lost.clone().filter(|lost| lost.way_back().is_none());
            look
        });
        let found = match look {
            Ok(look) if !look.has_work() => {
                let preset = self.spec.preset.as_ref();
                self.with_eye(|eye| leaves(&eye, preset, &admitted))
                    .map(|gone| (look, gone))
                    .map_err(Err)
            }
            found => Err(found),
        };
        let (look, gone) = match found {
            Ok(found) => found,
            Err(_) if self.spec.resolve && self.now.branch == self.old.branch => {
                return self.give(unfinished, true);
            }
            Err(work) => return Err(self.stays(work)),
        };
        if self.bring_back(lost.as_ref())? {
            return Ok(());
        }
        // A fresh copy drops the current admissions. Their bytes can still be in the yard's
        // home, so save the checksums for warnings before the exchange can be interrupted.
        if !admitted.is_empty() {
            let state = crate::folders::anchor(&layout.yard_dir)?;
            crate::admit::remember(&state, layout, &admitted)?;
        }
        let holds = Holds::new(look.unnamed, &gone.ignored, &gone.empty);
        let new = next_copy(layout);
        let meta = next_to(layout, &format!("{SWAP}-next.json"));
        let mut made = create_initial_copy(&self.spec.project, &new, &meta)?;
        // This is about the owner's project, and not about the copy.
        made.landing_started = self.old.landing_started.clone();
        made.landing_unsure = self.old.landing_unsure.clone();
        made.last_landing = self.old.last_landing.clone();
        // `ls` looks whether that has landed on its own branch.
        made.finished_review = self.next_note().finished_review;
        (self.after)(Step::Duplicated)?;
        let mut news = format!(
            "{} The agent had no work of its own, so it has a new copy now.",
            self.why()
        );
        if !holds.is_nothing() {
            let note = waiting(layout, &new, KEPT)?;
            let (kept, _) = checkpoint::prepare_keeping(layout, &note, holds.clone(), false)
                .map_err(|e| self.not_kept(e))?;
            news += &self.keeps(&kept);
        }
        if !admitted.is_empty() {
            let end = if holds.is_nothing() { " " } else { "\n" };
            news += &format!(
                "{end}The files that you had admitted went with the old one. Run `{}` again for:{}",
                here("sandyard admit"),
                names(admitted.keys().map(|name| name.as_bytes()), false)
            );
        }
        for line in delivery_advice(&look.deliveries) {
            news += &format!("\n{line}.");
        }
        if self.spec.resolve {
            news += &format!("\n{NOT_NEEDED}");
        }
        match lost
            .as_ref()
            .and_then(|lost| Some((lost, lost.way_back()?)))
        {
            // The owner hears it once, so the new copy knows nothing of that landing. This is at the
            // end, because it ends with a command.
            // The old copy still records the original commits. A rewrite that
            // kept their tree needs no recovery command for that copy.
            Some(_) if !holds.is_nothing() && checkpoint::tree_arrived(&self.old) => {}
            Some((lost, way)) => {
                news += &format!(
                    "\nThe new copy does not have {}.\nThis command in your project gives you a \
                     branch with them:\n  {way}",
                    lost.line()
                );
            }
            None => made.landed = self.old.landed.clone(),
        }
        self.exchange(&new, &made, FRESH, &news)
    }

    /// The owner has taken a landing away, and other commits with it, or has put others in its place. The
    /// agent has no other work. Then its landed commits, and only they, go onto the owner's present
    /// commit, in a duplicate of the copy. Returns whether that is done. Whatever is not certain or does
    /// not fit changes nothing, and the owner reads what they have always read.
    fn bring_back(&mut self, lost: Option<&Gone>) -> SandyardResult<bool> {
        // A full list can have forgotten a commit that Sandyard has made.
        if self.now.branch != self.old.branch || self.old.taken_over.len() >= MAX_TAKEN_OVER {
            return Ok(false);
        }
        let Some(gone) = land::taken_away(&self.old, &self.now.head_commit)? else {
            return Ok(false);
        };
        if gone.commits.len() > MAX_AGAIN {
            return Ok(false);
        }
        let words = format!("{} {}", gone.to, gone.commits.join(" "));
        let printed = self.fill(How::Again(&words));
        let numbers = printed.ok().and_then(|printed| {
            let numbers: Result<Vec<u32>, _> = printed.split_whitespace().map(str::parse).collect();
            <[u32; 3]>::try_from(numbers.ok()?).ok()
        });
        // Every commit has an answer, or nothing is done.
        let all = gone.commits.len() as u64;
        let Some([back, there, merges]) = numbers
            .map(|n| n.map(u64::from))
            .filter(|n| n[0] > 0 && n.iter().sum::<u64>() == all)
        else {
            let layout = &self.spec.layout;
            remove_unfinished(layout);
            // A start that was stopped does not go on in another way.
            crate::supervisor::check_start()?;
            return Ok(false);
        };
        let mut meta = self.next_note();
        let base = std::mem::replace(&mut meta.base_commit, self.now.head_commit.clone());
        // Only what the owner has made is remembered as theirs.
        for commit in [&gone.from, &base] {
            if *commit != gone.to {
                remember(&mut meta, commit.clone());
            }
        }
        // The old base has the landing too. From now on it hides which of its commits are the agent's.
        let first = gone.left.first && base == gone.to;
        meta.landed = Some(Landed { first, ..gone.left });
        let mut news = format!(
            "{} The agent's copy still has {} that had landed and that your branch does not have any \
             more, now with new numbers and on top of your present commit, so `{}` shows this work \
             again. If you do not want it, ask the agent to take it out of its branch.",
            self.why(),
            count(back, "commit", "commits"),
            here("sandyard diff")
        );
        if there > 0 {
            news += &format!(
                " Your branch has {} of the landing already.",
                count(there, "more commit", "more commits")
            );
        }
        if merges > 0 {
            news += &format!(
                " {} had nothing of its own and did not come back.",
                count(merges, "merge", "merges")
            );
        }
        if self.spec.resolve {
            news += &format!(" {NOT_NEEDED}");
        }
        if gone.others > 0 {
            news += &format!(
                "\n{} that your branch does not have any more did not come back.",
                count(gone.others, "other commit", "other commits")
            );
            if let Some(way) = lost.and_then(Gone::way_back) {
                news += &format!(
                    " This command in your project gives you a branch with everything as it was right \
                     after the landing:\n  {way}"
                );
            }
        }
        self.exchange(&self.duplicate(), &meta, MERGED, &news)?;
        Ok(true)
    }

    /// What the owner hears as soon as the old copy has changed places with the new one.
    fn keeps(&self, kept: &Kept) -> String {
        let holds = &kept.holds;
        let undo = kept.undo();
        let mut text = format!(" The old copy is kept, because it holds {}. ", holds.text());
        text += &match self.now.branch == self.old.branch {
            true => format!(
                "`{undo}` brings it back, but the next start on the rewritten branch puts a new copy \
                 in its place again."
            ),
            false => {
                let first = match land::is_in_another_worktree(&self.now.place, &self.old.branch) {
                    true => format!("{} ", land::IN_ANOTHER_WORKTREE),
                    false => String::new(),
                };
                format!(
                    "{first}To get it back, run `{}` and then `{undo}`.",
                    switch_to(&self.now.place, &self.old.branch, &self.old.base_commit)
                )
            }
        };
        text += " What the agent's copy holds by then is kept in the same way.";
        text
    }

    /// Without its note nobody could find the old copy again.
    fn not_kept(&self, mut e: Refusal) -> Refusal {
        let hint = e.hint.take().map_or(String::new(), |hint| hint + "\n");
        e.with_hint(format!(
            "{hint}Sandyard could not keep the old copy, so the agent did not get a new one. It is as \
             it was."
        ))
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
        let answer = self.offline(OfflinePlan::Read, copy, command, |reader| {
            offline::bounded(reader, MAX_LIST)
        })?;
        match answer.status_code {
            0 => Ok(answer.stdout),
            _ => Err(Refusal::new(
                RefusalKind::GitFailed,
                crate::report::said_by_git(&answer.stderr, 1000),
            )),
        }
    }

    /// The same question that `sandyard delete` asks.
    fn look(&self) -> SandyardResult<Look> {
        self.with_eye(|eye| eye.look(&mut { MAX_PLACES }))
    }

    fn with_eye<T>(&self, ask: impl FnOnce(Eye) -> SandyardResult<T>) -> SandyardResult<T> {
        let eye = |binary| Eye {
            layout: &self.spec.layout,
            limits: &self.spec.effective_rules.rules.limits,
            binary,
            scratch: self.scratch,
            time_limit: TIME,
            // The agent can have it already.
            also: Some(&self.now.head_commit),
            // A start has noted an earlier landing by now.
            landed: None,
        };
        #[cfg(test)]
        if tests::WITHOUT_WALLS.get() {
            return ask(eye(&crate::work::tests::no_walls()));
        }
        ask(eye(self.nono()?))
    }

    fn nono(&self) -> SandyardResult<&KeptNono> {
        if self.nono.get().is_none() {
            let _ = self.nono.set(KeptNono::at(&locate_nono()?));
        }
        Ok(self.nono.get().expect("it was just set"))
    }

    // ------------------------------------------------------------ the end, and the refusals

    /// Puts the new copy in the place of the old one. If that is not kept, it is deleted later. The
    /// owner hears it at once, because a later step of this start can still fail.
    fn exchange(
        &mut self,
        new: &Path,
        meta: &CopyMetadata,
        end: &str,
        news: &str,
    ) -> SandyardResult<()> {
        let layout = &self.spec.layout;
        let mut meta = meta.clone();
        if end == FRESH {
            // The old copy can have landed commits, and the new one gets them from the project. What the
            // agent has made since then would be in the way of a fresh copy. The other copies come from
            // the script, which waits itself.
            let late = &mut || {
                (self.tell)(
                    "Sandyard waits until the disk of your project has everything, before the agent gets \
                     a new copy. This takes longer while other programs write a lot.\n",
                );
            };
            land::before_copies_go(std::slice::from_ref(layout), None, late).map_err(|mut e| {
                e.message += " The agent's copy is as it was.";
                e
            })?;
            // The new note says so, and nobody waits for the same landing again.
            if let Some(landed) = &mut meta.landed {
                landed.on_disk = true;
            }
        }
        write_copy_metadata(&waiting(layout, new, end)?, &meta)?;
        exchange_copies(layout, new)?;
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
        let hint = if self.now.branch == self.old.branch {
            format!("{}\n{}", self.way_out(), new_yard())
        } else {
            let (old, now) = (&self.old.branch, &self.now.branch);
            let more = if !has_branch(&self.now.place, old) {
                format!(
                    "\nIf you have only renamed that branch, give it its old name back instead:\n  \
                     {}",
                    git_here(&format!(
                        "branch -m {} {}",
                        shell_word(now),
                        shell_word(old)
                    ))
                )
            } else if land::is_in_another_worktree(&self.now.place, old) {
                format!("\n{}", land::IN_ANOTHER_WORKTREE)
            } else {
                String::new()
            };
            format!(
                "To land that work, go back to its branch, and run `{}` and `{}` there:\n  \
                 {}{more}\n{}",
                here("sandyard diff"),
                here("sandyard land"),
                switch_to(&self.now.place, &self.old.branch, &self.old.base_commit),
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

/// The mode and the number of each file that a commit has, by its name.
type Committed = BTreeMap<Vec<u8>, (String, String)>;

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

fn in_git(place: &str) -> bool {
    place.starts_with(".git/")
}

// ------------------------------------------------------------------ what the owner reads

fn show(branch: &str) -> String {
    escape_untrusted(branch.as_bytes(), 300)
}

fn has_branch(place: &RecordedPlace, branch: &str) -> bool {
    let branch = format!("refs/heads/{branch}");
    let args = ["rev-parse", "-q", "--verify", &branch];
    let there = SafeGit::owner(place).args(args).run();
    there.is_ok_and(|there| there.status_code == 0)
}

/// The command that goes back to the branch of an old copy, also when that branch is gone.
fn switch_to(place: &RecordedPlace, old: &str, base: &str) -> String {
    match has_branch(place, old) {
        true => crate::printed::git_switch(old),
        false => git_here(&format!("switch -c {} {base}", shell_word(old))),
    }
}

/// How an old copy comes back while the owner is on the branch `present`. Goes on after "To get it back, ".
fn way_back(place: &RecordedPlace, present: &str, kept: &Kept) -> String {
    match kept.branch == present {
        true => format!("run `{}`", kept.undo()),
        false => format!(
            "run `{}` and then `{}`",
            switch_to(place, &kept.branch, &kept.base),
            kept.undo()
        ),
    }
}

/// `more` says that there are others that nobody has counted.
fn names<'a>(files: impl Iterator<Item = &'a [u8]>, more: bool) -> String {
    let files: Vec<_> = files.filter(|file| !file.is_empty()).collect();
    let mut text = String::new();
    for file in files.iter().take(MAX_SHOWN) {
        text += &format!("\n  {}", crate::report::quoted_name(file, 300));
    }
    let hidden = files.len().saturating_sub(MAX_SHOWN);
    text + &match (more, hidden) {
        (true, _) => "\n  and more".to_owned(),
        (false, 0) => String::new(),
        (false, hidden) => format!("\n  and {hidden} more"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn a_listed_name_is_quoted_and_has_no_run_of_spaces() {
        let name = format!("src/a{}Landed 3 commits", " ".repeat(200));
        assert_eq!(
            names(std::iter::once(name.as_bytes()), false),
            "\n  \"src/a \\…(199 more spaces)Landed 3 commits\""
        );
    }

    use super::*;
    use crate::folders::ensure_private_dir;
    use crate::ls::Moment;
    use crate::work::tests::Trap;
    use crate::yards::{self, YardLock};
    use std::{
        cell::Cell,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
        process::Command,
        sync::atomic::{AtomicBool, Ordering::SeqCst},
        time::Instant,
    };

    thread_local! {
        /// Git runs in the copy without an offline yard. Only for copies that a test has made.
        pub(super) static WITHOUT_WALLS: Cell<bool> = const { Cell::new(false) };
        /// The second in which the script makes its next commit. Each further one is a second later.
        static CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
        /// The disk gives an error for the names with this end when [`is_waiting`] asks.
        pub(crate) static BROKEN: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub(super) fn info(path: &Path) -> io::Result<fs::Metadata> {
        match BROKEN.get() {
            Some(end) if path.extension() == Some(OsStr::new(end)) => {
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
            _ => path.symlink_metadata(),
        }
    }

    /// A plan of [`Update::offline`] without the yard. The scripts have a folder of their own instead of
    /// `/tmp`, because no other test may see their files.
    pub(super) fn without_walls(
        plan: OfflinePlan,
        folder: &Path,
        mut command: Vec<std::ffi::OsString>,
        scratch: &Path,
        read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
    ) -> SandyardResult<SafeGitOutput> {
        let input = match plan {
            OfflinePlan::Read => return crate::work::tests::plainly(folder, &command, read),
            OfflinePlan::Duplicate(from) => {
                let from = from.path().join(".").into_os_string();
                command = vec!["/usr/bin/cp".into(), "-a".into(), from, folder.into()];
                std::process::Stdio::null()
            }
            OfflinePlan::Merge(input) => input.into(),
        };
        let own = scratch.join("tmp");
        let _ = fs::remove_dir_all(&own);
        fs::create_dir_all(&own).unwrap();
        for word in &mut command {
            if let Some(script) = word.to_str().filter(|word| word.contains("/tmp/")) {
                *word = script
                    .replace("/tmp/", &format!("{}/", own.display()))
                    .into();
            }
        }
        if let Some(second) = CLOCK.get() {
            let clock = own.join("clock");
            fs::write(&clock, second.to_string()).unwrap();
            let time = format!(
                "$(read -r n <'{0}'; echo $((n + 1)) >'{0}'; echo \"a <a@b> $n +0000\")",
                clock.display()
            );
            for word in &mut command {
                if let Some(script) = word.to_str() {
                    *word = script
                        .replace("$($git var GIT_COMMITTER_IDENT)", &time)
                        .into();
                }
            }
        }
        let _guard = yards::FORK_GUARD.read().unwrap();
        let mut run = Command::new(&command[0]);
        let run = run.args(&command[1..]).current_dir(folder).stdin(input);
        let output = run.output().unwrap();
        Ok(SafeGitOutput {
            status_code: output.status.code().unwrap(),
            stdout: read(&mut &output.stdout[..])?,
            stderr: output.stderr,
        })
    }

    #[test]
    fn generated_update_names_keep_one_line_each() {
        let mut inputs = crate::generated::Inputs::new();
        for i in 0..256 {
            let mut file = format!("file-{i}\n").into_bytes();
            file.extend(inputs.bytes());
            inputs.case(&file);
            let line = names(std::iter::once(file.as_slice()), false);
            assert!(line.starts_with(&format!("\n  \"file-{i}\\n")));
            crate::generated::plain(&line[1..]);
            assert_eq!(line[3..], crate::report::quoted_name(&file, 300));
        }
        for count in 0..=MAX_SHOWN + 4 {
            let mut files = vec![Vec::new()];
            let mut widths = Vec::new();
            for i in 0..count {
                let width = inputs.pick(&[20, 299, 300, 301, 320]);
                let mut name = format!("file-{i}\n").into_bytes();
                name.push(0xff);
                name.resize(width - 4, b'x');
                files.push(name);
                widths.push(width);
            }
            for more in [true, false] {
                inputs.case((&widths, more));
                let text = names(files.iter().map(Vec::as_slice), more);
                let mut lines = text.split('\n');
                assert_eq!(lines.next(), Some(""));
                for (i, &width) in widths.iter().take(MAX_SHOWN).enumerate() {
                    inputs.case((i, width, more));
                    let line = lines.next().unwrap();
                    crate::generated::plain(line);
                    let mut expected = format!(r"file-{i}\n\xff");
                    expected.push_str(&"x".repeat(width.min(300) - expected.len()));
                    if width > 300 {
                        expected += &format!("\\…({} more bytes)", width - 300);
                    }
                    assert_eq!(line[2..], format!("\"{expected}\""));
                }
                inputs.case((count, more));
                if more {
                    assert_eq!(lines.next(), Some("  and more"));
                } else if count > MAX_SHOWN {
                    assert_eq!(
                        lines.next().unwrap(),
                        format!("  and {} more", count - MAX_SHOWN)
                    );
                }
                assert_eq!(lines.next(), None);
            }
        }
    }

    pub(crate) fn git(dir: &Path, args: &[&str]) -> String {
        use crate::handover::fixtures::{git_program, test_git};
        let _guard = yards::FORK_GUARD.read().unwrap();
        let output = test_git::git_command_with(dir, &git_program())
            .args(["-c", "user.name=a", "-c", "user.email=a@b"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    /// Everything below a folder: rights, kind and content.
    pub(crate) fn tree(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        let mut all = BTreeMap::new();
        let mut open = vec![dir.to_owned()];
        while let Some(path) = open.pop() {
            let info = path.symlink_metadata().unwrap();
            if info.is_dir() {
                open.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            }
            let content = match info.is_file() {
                true => fs::read(&path).unwrap(),
                false => vec![],
            };
            let name = path.strip_prefix(dir).unwrap().to_owned();
            all.insert(name, (info.mode(), content));
        }
        all
    }

    /// How a start ends at a step.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum End {
        /// An error, after which the start still cleans up.
        Fail,
        /// Nothing runs any more, as after a kill.
        Kill,
    }

    pub(crate) struct Case {
        _folder: tempfile::TempDir,
        owner: PathBuf,
        pub(crate) spec: SupervisorStartSpec,
        pub(crate) lock: YardLock,
    }

    impl Case {
        /// The owner is on `main`, and a yard has a copy of it. Nothing runs.
        pub(crate) fn new() -> Self {
            WITHOUT_WALLS.set(true);
            let folder = tempfile::tempdir_in("target").unwrap();
            let root = folder.path().canonicalize().unwrap();
            let owner = root.join("owner");
            fs::create_dir(&owner).unwrap();
            git(&owner, &["init", "-q", "--template=", "-b", "main"]);
            fs::write(owner.join(".gitignore"), "build/\n*.log\n").unwrap();
            fs::write(owner.join("file"), "one\n").unwrap();
            git(&owner, &["add", "."]);
            let module = format!("160000,{},module", "1".repeat(40));
            git(&owner, &["update-index", "--add", "--cacheinfo", &module]);
            git(&owner, &["commit", "-qm", "First"]);
            git(&owner, &["commit", "-qm", "Second", "--allow-empty"]);
            let paths = SandyardPaths::with_base(&root);
            let project = yards::identify_project(&owner).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
            let run_id = RunId::new("run").unwrap();
            let spec = SupervisorStartSpec {
                access: Default::default(),
                read_only: vec![],
                env: vec![],
                project,
                layout,
                effective_rules: EffectiveRules {
                    rules: Default::default(),
                    preset: None,
                    checksum_sha256: String::new(),
                },
                preset: None,
                command: vec!["true".into()],
                mode: RunMode::Unattended,
                has_tty: false,
                resolve: false,
                resolve_command: "sandyard run --resolve".into(),
                place: Default::default(),
                live: false,
                socket_path: paths.run_socket_path(&run_id),
                run_id,
                paths,
            };
            Self {
                _folder: folder,
                owner,
                spec,
                lock,
            }
        }

        pub(crate) fn copy(&self) -> &Path {
            &self.spec.layout.copy_dir
        }

        pub(crate) fn store(&self) -> PathBuf {
            self.spec.layout.yard_dir.join("checkpoints")
        }

        pub(crate) fn keep_dir_unlocked(self) -> tempfile::TempDir {
            yards::tests::release(self.lock);
            self._folder
        }

        /// The names in a folder, or nothing if it is not there.
        pub(crate) fn names(dir: &Path) -> Vec<String> {
            let all = fs::read_dir(dir).into_iter().flatten();
            let names = all.map(|e| e.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<_> = names.collect();
            names.sort();
            names
        }

        /// Nothing unfinished lies in the yard.
        #[track_caller]
        fn is_tidy(&self) {
            let yard = Self::names(&self.spec.layout.yard_dir);
            let copies: Vec<_> = yard.iter().filter(|n| n.starts_with("copy-")).collect();
            assert_eq!(copies.len(), 2, "{yard:?}");
            let store = Self::names(&self.store());
            assert!(!store.iter().any(|name| name.starts_with('.')), "{store:?}");
        }

        /// A start of the agent as far as the copy goes. The first word is what the owner heard.
        fn start_until(&self, end: Option<(End, Step)>) -> (String, Option<Refusal>) {
            // Whoever takes the lock of the yard does this.
            finish_exchange(&self.spec.layout).unwrap();
            let scratch = self.owner.with_file_name("scratch");
            fs::create_dir_all(&scratch).unwrap();
            let mut news = String::new();
            let mut after = |step| match end {
                Some((End::Kill, at)) if at == step => resume_unwind(Box::new("killed")),
                Some((End::Fail, at)) if at == step => Err(crate::folders::refuse("planted")),
                _ => Ok(()),
            };
            let run = AssertUnwindSafe(|| {
                update_copy(&self.spec, &scratch, &mut after, &mut |text| news += text)
            });
            let result = catch_unwind(run);
            let refusal = match result {
                Ok(result) => result.err(),
                Err(_) => Some(crate::folders::refuse("killed")),
            };
            (news, refusal)
        }

        #[track_caller]
        pub(crate) fn start(&self) -> String {
            let (news, refusal) = self.start_until(None);
            assert_eq!(refusal, None, "{news}");
            assert_eq!(git(self.copy(), &["rev-parse", "HEAD"]), self.head());
            self.is_tidy();
            news
        }

        fn head(&self) -> String {
            git(&self.owner, &["rev-parse", "HEAD"])
        }

        pub(crate) fn change(&self, how: Change) {
            match how {
                Change::Branch(name) => git(&self.owner, &["switch", "-qC", name]),
                Change::Rewrite(text) => git(
                    &self.owner,
                    &["commit", "-q", "--allow-empty", "--amend", "-m", text],
                ),
            };
        }

        pub(crate) fn leave(&self, what: What) {
            let copy = self.copy();
            match what {
                What::Commit => {
                    git(
                        copy,
                        &["commit", "-q", "--allow-empty", "-m", "Thrown away"],
                    );
                    git(copy, &["reset", "-q", "--hard", "HEAD~1"]);
                }
                What::Ignored => {
                    fs::create_dir_all(copy.join("build/deep/empty")).unwrap();
                    fs::write(copy.join("build/deep/result"), "built").unwrap();
                }
                What::Empty => fs::create_dir_all(copy.join("plans/later")).unwrap(),
            }
        }

        /// A checkpoint of the owner, as the command makes it.
        pub(crate) fn save(&self, id: &str) {
            let store = self.store();
            ensure_private_dir(&store.join(id)).unwrap();
            fs::write(store.join(id).join("mine"), id).unwrap();
            let note = serde_json::json!({
                "seq": id.parse::<u64>().unwrap(),
                "copy": self.copy().file_name().unwrap().to_str().unwrap(),
                "meta": yards::read_copy_metadata(&self.spec.layout.copy_meta_file).unwrap(),
            });
            let file = store.join(format!("{id}.json"));
            fs::write(&file, note.to_string()).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn note(&self, id: &str) -> serde_json::Value {
            let file = self.store().join(format!("{id}.json"));
            serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
        }
    }

    /// You sync a commit on a side branch, the agent leaves only an ignored file, and you change the
    /// branch. The old copy keeps the commit. After `git branch -D` and `git gc` it is its last copy,
    /// so what `delete` asks before the yard goes refuses. The control: while your project still has
    /// the commit, the yard may go, and the answer names it.
    /// The same old copy, whose worktree you have removed with `git worktree remove`, or whose whole
    /// project you have deleted: nothing is asked about what you gave to it, so nothing stops the
    /// deletion. The question is asked while the worktree is there, and also when it was moved or its
    /// disk is not mounted, because its Git folder is still there.
    #[test]
    fn an_old_copy_asks_about_its_deliveries_unless_its_folder_is_gone() {
        use crate::delete::witness::Held;
        use std::time::{Duration, Instant};
        let cases = [
            "there",
            "worktree removed",
            "project removed",
            "empty folder in its place",
            "its .git moved away",
            "Git there and without an answer",
            "worktree moved",
            "its disk not mounted",
        ];
        for what in cases {
            let case = Case::new();
            let owner = case.owner.clone();
            // On a disk of its own, which can be away.
            let disk = owner.with_file_name("disk");
            fs::create_dir(&disk).unwrap();
            let linked = disk.join("linked");
            git(
                &owner,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    "side",
                    linked.to_str().unwrap(),
                ],
            );
            let tree = git(&owner, &["rev-parse", "HEAD^{tree}"]);
            let given = git(
                &owner,
                &["commit-tree", &tree, "-p", "HEAD", "-m", "delivered"],
            );
            git(&owner, &["branch", "topic", &given]);
            git(
                case.copy(),
                &["fetch", "-q", owner.to_str().unwrap(), &given],
            );
            let file = &case.spec.layout.copy_meta_file;
            let mut note = yards::read_copy_metadata(file).unwrap();
            note.offers.push(given.clone());
            yards::write_copy_metadata(file, &note).unwrap();
            case.leave(What::Ignored);
            case.change(Change::Branch("other"));
            case.start();
            // The old copy belongs to the linked worktree.
            let saved = case.store().join("000001.json");
            let mut old: serde_json::Value =
                serde_json::from_slice(&fs::read(&saved).unwrap()).unwrap();
            let place = crate::safe_git::record_place(&yards::identify_project(&linked).unwrap());
            old["meta"]["place"] = serde_json::to_value(place.unwrap()).unwrap();
            fs::write(&saved, old.to_string()).unwrap();
            match what {
                "worktree removed" => drop(git(
                    &owner,
                    &["worktree", "remove", "--force", linked.to_str().unwrap()],
                )),
                "project removed" => {
                    fs::remove_dir_all(&linked).unwrap();
                    fs::remove_dir_all(&owner).unwrap();
                }
                "empty folder in its place" => {
                    git(
                        &owner,
                        &["worktree", "remove", "--force", linked.to_str().unwrap()],
                    );
                    fs::create_dir(&linked).unwrap();
                }
                "its .git moved away" => {
                    fs::rename(linked.join(".git"), owner.join("away")).unwrap()
                }
                "Git there and without an answer" => {
                    fs::write(linked.join(".git"), "gitdir: /nonexistent/git\n").unwrap()
                }
                "worktree moved" => {
                    let there = owner.with_file_name("moved");
                    git(
                        &owner,
                        &[
                            "worktree",
                            "move",
                            linked.to_str().unwrap(),
                            there.to_str().unwrap(),
                        ],
                    );
                }
                "its disk not mounted" => fs::rename(&disk, owner.with_file_name("away")).unwrap(),
                _ => {}
            }
            let layout = &case.spec.layout;
            let saved = crate::checkpoint::checkpoint_summary(layout, &mut String::new());
            let saved = saved.unwrap().unwrap();
            assert_eq!(saved.may_be_work, 0, "{what}");
            let claims: Vec<_> = saved
                .held
                .into_iter()
                .filter(|c| c.commit == given)
                .collect();
            // Only a worktree with nothing at its place and no Git folder is gone. An empty folder can be
            // a disk that is not mounted now, and a moved worktree keeps its Git folder.
            let asked = !matches!(what, "worktree removed" | "project removed");
            assert_eq!(claims.len(), usize::from(asked), "{what}: {claims:?}");
            let mut held = Held::new(claims, Instant::now() + Duration::from_secs(60), false);
            let found = held.find();
            let answers = matches!(what, "there" | "worktree removed" | "project removed");
            assert_eq!(found.is_ok(), answers, "{what}: {found:?}");
        }
    }

    #[test]
    fn an_old_copy_with_the_last_copy_of_a_delivery_keeps_the_yard() {
        use crate::delete::witness::Held;
        use std::time::{Duration, Instant};
        for collected in [false, true] {
            let case = Case::new();
            let owner = &case.owner;
            let tree = git(owner, &["rev-parse", "HEAD^{tree}"]);
            let side = git(
                owner,
                &["commit-tree", &tree, "-p", "HEAD", "-m", "delivered"],
            );
            git(owner, &["branch", "topic", &side]);
            git(
                case.copy(),
                &["fetch", "-q", owner.to_str().unwrap(), &side],
            );
            let file = &case.spec.layout.copy_meta_file;
            let mut note = yards::read_copy_metadata(file).unwrap();
            note.offers.push(side.clone());
            yards::write_copy_metadata(file, &note).unwrap();
            case.leave(What::Ignored);
            case.change(Change::Branch("other"));
            case.start();
            git(owner, &["branch", "-D", "topic"]);
            if collected {
                git(owner, &["reflog", "expire", "--expire=now", "--all"]);
                git(owner, &["gc", "-q", "--prune=now"]);
                let mut asked = crate::handover::fixtures::test_git::git_command_with(
                    owner,
                    &crate::handover::fixtures::git_program(),
                );
                let asked = asked.args(["cat-file", "-e", &side]).output().unwrap();
                assert!(!asked.status.success(), "the control: gc kept it");
            }
            let layout = &case.spec.layout;
            let saved = crate::checkpoint::checkpoint_summary(layout, &mut String::new());
            let saved = saved.unwrap().unwrap();
            // The old copy counts as no work, as before: only the question below keeps the yard.
            assert_eq!(saved.may_be_work, 0);
            let claims: Vec<_> = saved
                .held
                .into_iter()
                .filter(|c| c.commit == side)
                .collect();
            assert_eq!(claims.len(), 1);
            let mut held = Held::new(claims, Instant::now() + Duration::from_secs(60), false);
            match collected {
                false => {
                    held.find().unwrap();
                    assert_eq!(held.gone.len(), 1);
                }
                true => {
                    let e = held.find().unwrap_err();
                    assert_eq!(e.kind, RefusalKind::UnlandedCommits, "{e:?}");
                    assert!(e.message.contains(&side), "{e:?}");
                }
            }
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Change {
        Branch(&'static str),
        Rewrite(&'static str),
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(crate) enum What {
        Commit,
        Ignored,
        Empty,
    }

    const CHANGES: [Change; 2] = [Change::Branch("other"), Change::Rewrite("Again")];
    const ALL: [What; 3] = [What::Commit, What::Ignored, What::Empty];

    /// Each of the three alone, with another branch and with a rewritten one. The control: without any of
    /// them nothing is kept, although the wall and an empty submodule have left empty folders.
    #[test]
    fn what_is_no_work_keeps_the_old_copy() {
        for change in CHANGES {
            for what in ALL.map(Some).into_iter().chain([None]) {
                let case = Case::new();
                for place in [".claude", ".git/hooks"] {
                    fs::create_dir_all(case.copy().join(place)).unwrap();
                }
                assert!(
                    case.copy()
                        .join("module")
                        .read_dir()
                        .unwrap()
                        .next()
                        .is_none()
                );
                what.into_iter().for_each(|what| case.leave(what));
                let old = tree(case.copy());
                case.change(change);
                let news = case.start();
                println!("{what:?} {change:?}: {news}");
                assert!(news.contains("so it has a new copy now."), "{news}");
                let Some(what) = what else {
                    assert!(!news.contains("kept"), "{news}");
                    assert!(!case.store().exists(), "{change:?}");
                    continue;
                };
                assert_eq!(Case::names(&case.store()), ["000001", "000001.json"]);
                assert_eq!(
                    tree(&case.store().join("000001")),
                    old,
                    "{what:?} {change:?}"
                );
                let holds = match what {
                    What::Commit => "1 commit that no branch names",
                    What::Ignored => "1 entry that Git ignores (\"build/\")",
                    What::Empty => "1 empty folder (\"plans/later\")",
                };
                let kept = format!("The old copy is kept, because it holds {holds}. ");
                assert!(news.contains(&kept), "{news}");
                let way = match change {
                    Change::Branch(_) => {
                        "run `git switch --no-overwrite-ignore main` and then `sandyard undo --checkpoint 000001`."
                    }
                    Change::Rewrite(_) => {
                        "`sandyard undo --checkpoint 000001` brings it back, but the next start on"
                    }
                };
                assert!(news.contains(way), "{news}");
                let present = " What the agent's copy holds by then is kept in the same way.";
                assert!(news.ends_with(present), "{news}");
                assert!(!news.contains("at most"), "{news}");
                assert_eq!(case.note("000001")["meta"]["branch"], "main");
            }
        }
    }

    /// Real work still refuses, whatever else is there, and nothing moves.
    #[test]
    fn a_copy_with_work_is_refused_and_not_kept() {
        for change in CHANGES {
            let case = Case::new();
            ALL.into_iter().for_each(|what| case.leave(what));
            fs::write(case.copy().join("new"), "work").unwrap();
            let old = tree(case.copy());
            case.change(change);
            let (news, refusal) = case.start_until(None);
            assert_eq!(refusal.unwrap().kind, RefusalKind::UnlandedCommits);
            assert_eq!(news, "");
            // Git may refresh its index, which is no change of the agent's.
            let index = Path::new(".git/index");
            let without = |mut all: BTreeMap<_, _>| all.remove(index).map(|_| all);
            assert_eq!(without(tree(case.copy())), without(old));
            assert!(!case.store().exists());
            case.is_tidy();
        }
    }

    /// Three changes in a row, beside two checkpoints of the owner. The third old copy takes the place of
    /// the first, and the start before has said so.
    #[test]
    fn two_old_copies_stay_and_the_owner_hears_which_one_goes_next() {
        let case = Case::new();
        case.save("000001");
        case.save("000002");
        let store = case.store();
        let owners: Vec<_> = ["000001", "000002"].map(|id| tree(&store.join(id))).into();
        case.leave(What::Ignored);
        case.change(Change::Branch("b"));
        let news = case.start();
        assert!(!news.contains("at most"), "{news}");
        case.leave(What::Empty);
        case.change(Change::Branch("c"));
        let news = case.start();
        let next = "Sandyard keeps at most 2 old copies that hold no work, so the next one takes the place of the one \
                    from the branch \"main\", with 1 entry that Git ignores (\"build/\"). To get that \
                    one back first, run `git switch --no-overwrite-ignore main` and then `sandyard undo --checkpoint 000003`.";
        assert!(news.ends_with(next), "{news}");
        fs::create_dir_all(case.copy().join("ideas")).unwrap();
        case.change(Change::Rewrite("Again"));
        let news = case.start();
        let gone = "The oldest one goes now: from the branch \"main\", with 1 entry that Git ignores \
                    (\"build/\"). Sandyard keeps";
        assert!(news.contains(gone), "{news}");
        assert!(
            news.ends_with(
                "from the branch \"b\", with 1 empty folder (\"plans/later\"). To get that one back \
                 first, run `git switch --no-overwrite-ignore b` and then `sandyard undo --checkpoint 000004`."
            ),
            "{news}"
        );
        let left = ["000001", "000002", "000004", "000005"];
        let left: Vec<_> = left
            .iter()
            .flat_map(|id| [id.to_string(), format!("{id}.json")])
            .collect();
        assert_eq!(Case::names(&store), left);
        let now: Vec<_> = ["000001", "000002"].map(|id| tree(&store.join(id))).into();
        assert_eq!(now, owners);
        // Without anything to keep, the next change of branch changes nothing here.
        case.change(Change::Branch("d"));
        case.start();
        assert_eq!(Case::names(&store), left);
    }

    /// The owner may stand in another repository, so each command for Git names the project too.
    #[test]
    fn the_way_back_names_the_project_when_the_owner_has() {
        let case = Case::new();
        let named = Path::new("/the owner's project");
        let word = crate::escape::shell_name(named.as_os_str().as_encoded_bytes());
        assert_ne!(word, named.to_str().unwrap());
        let git_there = |words: &str| format!("`git -C {word} {words}`");
        crate::printed::in_project_path(named, || {
            case.leave(What::Ignored);
            case.change(Change::Branch("b"));
            let news = case.start();
            let way = format!(
                "To get it back, run {} and then `sandyard undo",
                git_there("switch --no-overwrite-ignore main")
            );
            assert!(news.contains(&way), "{news}");

            case.leave(What::Empty);
            case.change(Change::Branch("c"));
            let news = case.start();
            let way = format!(
                "To get that one back first, run {} and then `sandyard undo",
                git_there("switch --no-overwrite-ignore main")
            );
            assert!(news.contains(&way), "{news}");

            fs::write(case.copy().join("new"), "work").unwrap();
            case.change(Change::Branch("d"));
            // The lines for the shell, except for those of Sandyard and with the marks of the others.
            let commands = || {
                let hint = case.start_until(None).1.unwrap().hint.unwrap();
                let lines = hint.lines().filter_map(|line| line.strip_prefix("  "));
                let lines = lines.filter(|line| !line.starts_with("sandyard "));
                lines.map(|line| format!("`{line}`")).collect::<Vec<_>>()
            };
            assert_eq!(commands(), [git_there("switch --no-overwrite-ignore c")]);
            let base = case.meta().base_commit;
            git(&case.owner, &["branch", "-qD", "c"]);
            let gone = [
                format!("switch --no-overwrite-ignore -c c {base}"),
                "branch -m d c".to_owned(),
            ];
            assert_eq!(commands(), gone.map(|words| git_there(&words)));
        });
    }

    #[test]
    fn delivered_history_of_admissions_survives_recovery_after_the_swap() {
        let case = Case::new();
        let sum = hex(&Sha256::digest("beta"));
        fs::write(case.copy().join("sample.txt"), "beta").unwrap();
        case.write_admitted(&format!("{{\"sample.txt\":[\"{sum}\"]}}"));
        case.change(Change::Branch("next"));
        let (news, refusal) = case.start_until(Some((End::Kill, Step::Exchanged)));
        assert!(refusal.is_some() && news.contains("admitted"), "{news}");
        let layout = &case.spec.layout;
        finish_exchange(layout).unwrap();
        finish_exchange(layout).unwrap();
        assert!(read_admissions(layout).unwrap().is_empty());
        let old = crate::admit::for_warnings(layout).unwrap();
        assert_eq!(old.get("sample.txt"), Some(&vec![sum]));
    }

    /// A start ends at each step, once with an error and once as after a kill. The old copy is whole at
    /// one place, either as the agent's copy or as the kept one, and the next start goes on.
    #[test]
    fn an_old_copy_that_is_kept_survives_an_end_at_each_step() {
        for how in [End::Fail, End::Kill] {
            for step in [Step::Duplicated, Step::Exchanged, Step::Noted] {
                println!("{how:?} {step:?}");
                let case = Case::new();
                ALL.into_iter().for_each(|what| case.leave(what));
                case.save("000001");
                let old = tree(case.copy());
                case.change(Change::Branch("other"));
                let (news, refusal) = case.start_until(Some((how, step)));
                assert!(refusal.is_some());
                let exchanged = step != Step::Duplicated;
                assert_eq!(news.contains("The old copy is kept"), exchanged, "{news}");
                // Whoever comes next takes the lock.
                finish_exchange(&case.spec.layout).unwrap();
                let place = match exchanged {
                    true => case.store().join("000002"),
                    false => case.copy().to_owned(),
                };
                assert_eq!(tree(&place), old);
                assert_eq!(case.store().join("000002").exists(), exchanged);
                assert_eq!(case.store().join("000002.json").exists(), exchanged);
                case.start();
                assert_eq!(tree(&case.store().join("000002")), old);
                let both = ["000001", "000001.json", "000002", "000002.json"];
                assert_eq!(Case::names(&case.store()), both);
            }
        }
    }

    /// The same between the steps that no test of a whole run can reach.
    #[test]
    fn an_end_while_the_old_copy_moves_loses_nothing() {
        for moved in [false, true] {
            let case = Case::new();
            case.leave(What::Ignored);
            // The agent can take away its own right to write, and Linux asks for it at a move.
            fs::set_permissions(case.copy(), fs::Permissions::from_mode(0o500)).unwrap();
            case.change(Change::Branch("other"));
            case.start_until(Some((End::Kill, Step::Exchanged)));
            let layout = &case.spec.layout;
            let old = next_copy(layout);
            assert!(old.join("build/deep/result").exists());
            assert_eq!(Case::names(&case.store()), [""; 0]);
            if moved {
                fs::set_permissions(&old, fs::Permissions::from_mode(0o700)).unwrap();
                fs::rename(&old, case.store().join("000001")).unwrap();
            }
            finish_exchange(layout).unwrap();
            assert_eq!(Case::names(&case.store()), ["000001", "000001.json"]);
            let kept = case.store().join("000001/build/deep/result");
            assert_eq!(fs::read_to_string(kept).unwrap(), "built");
            case.start();
        }
        // While one is deleted: a name without its note, the note without its name, and half of it.
        for half in 0..3 {
            let case = Case::new();
            case.leave(What::Ignored);
            case.change(Change::Branch("other"));
            case.start();
            let store = case.store();
            fs::rename(store.join("000001"), store.join(".gone-000001")).unwrap();
            if half > 0 {
                fs::remove_file(store.join("000001.json")).unwrap();
            }
            if half > 1 {
                fs::remove_dir_all(store.join(".gone-000001/build")).unwrap();
            }
            finish_exchange(&case.spec.layout).unwrap();
            assert_eq!(Case::names(&store), [""; 0]);
        }
    }

    /// While the old copy cannot be kept, it stays the agent's copy. And after the exchange nothing is
    /// deleted before it has its place.
    #[test]
    fn without_a_place_for_the_old_copy_nothing_changes() {
        let case = Case::new();
        case.leave(What::Commit);
        let old = tree(case.copy());
        case.change(Change::Branch("other"));
        fs::write(case.store(), "in the way").unwrap();
        let (news, refusal) = case.start_until(None);
        let refusal = refusal.unwrap();
        assert_eq!(news, "");
        assert!(refusal.hint.unwrap().ends_with("It is as it was."));
        assert_eq!(tree(case.copy()), old);
        case.is_tidy();

        fs::remove_file(case.store()).unwrap();
        case.start_until(Some((End::Kill, Step::Exchanged)));
        fs::remove_dir(case.store()).unwrap();
        fs::write(case.store(), "in the way").unwrap();
        finish_exchange(&case.spec.layout).unwrap_err();
        assert_eq!(tree(&next_copy(&case.spec.layout)), old);
        fs::remove_file(case.store()).unwrap();
        finish_exchange(&case.spec.layout).unwrap();
        assert_eq!(tree(&case.store().join("000001")), old);
    }

    /// An error in the same start that has exchanged the copies does not clean the old one away.
    #[test]
    fn a_failed_move_leaves_the_old_copy_for_the_next_command() {
        let case = Case::new();
        case.leave(What::Commit);
        let old = tree(case.copy());
        case.change(Change::Branch("other"));
        let store = case.store();
        let scratch = case.owner.with_file_name("scratch");
        fs::create_dir_all(&scratch).unwrap();
        let mut after = |step| {
            if step == Step::Exchanged {
                fs::remove_dir(&store).unwrap();
                fs::write(&store, "in the way").unwrap();
            }
            Ok(())
        };
        update_copy(&case.spec, &scratch, &mut after, &mut |_| ()).unwrap_err();
        assert_eq!(tree(&next_copy(&case.spec.layout)), old);
        fs::remove_file(&store).unwrap();
        case.start();
        assert_eq!(tree(&store.join("000001")), old);
    }

    /// Neither does an error that hides whether the old copy waits for its place, or the new one for its note.
    #[test]
    fn a_start_that_cannot_see_whether_an_old_copy_waits_does_not_delete_it() {
        for end in [KEPT, FRESH] {
            let case = Case::new();
            case.leave(What::Commit);
            let old = tree(case.copy());
            case.change(Change::Branch("other"));
            let scratch = case.owner.with_file_name("scratch");
            fs::create_dir_all(&scratch).unwrap();
            let mut after = |step| {
                if step == Step::Exchanged {
                    BROKEN.set(Some(end));
                }
                Ok(())
            };
            let result = update_copy(&case.spec, &scratch, &mut after, &mut |_| ());
            BROKEN.set(None);
            let layout = &case.spec.layout;
            // The old copy gets its place before anybody looks for the note of the new one.
            let place = match end == KEPT {
                true => next_copy(layout),
                false => case.store().join("000001"),
            };
            assert!(place.exists(), "the old copy is gone: {result:?}");
            assert_eq!(tree(&place), old);
            let mark = waiting(layout, &layout.copy_dir, end).unwrap();
            assert!(mark.exists(), "{end} is gone: {result:?}");
            let refusal = result.unwrap_err();
            assert!(
                refusal.message.contains(&format!("{mark:?}"))
                    && refusal.message.contains("Input/output error"),
                "{refusal:?}"
            );
            let hint = refusal.hint.as_deref().expect("next step after disk error");
            assert!(
                hint.contains("Restore access") && hint.contains("run the command again"),
                "{hint}"
            );
            assert!(
                !hint.contains("delete") && !hint.contains("discard"),
                "{hint}"
            );
            case.start();
            assert_eq!(case.meta().branch, "other");
            assert_eq!(tree(&case.store().join("000001")), old);
            assert_eq!(Case::names(&case.store()), ["000001", "000001.json"]);
        }
    }

    /// The agent has changed an admitted file that Git ignores. Only with the list of the admitted files
    /// anybody can know that this is work, so without a clear answer nobody may delete it.
    #[test]
    fn a_list_of_admitted_files_that_nobody_can_read_leaves_the_work_unknown() {
        let case = Case::new();
        fs::write(case.copy().join("draft.log"), "of the agent\n").unwrap();
        let sum = hex(&Sha256::digest("of the owner\n"));
        let whole = format!("{{\"draft.log\":[\"{sum}\"]}}");
        case.write_admitted(&whole);
        assert_eq!(case.look().new, 1, "the control");
        for broken in ["", "{", "{\"draft.log\":[]}"] {
            case.write_admitted(broken);
            let refusal = case.try_look().unwrap_err();
            let what = "Cannot use the admission record ";
            assert!(refusal.message.starts_with(what), "{refusal:?}");
        }
        case.write_admitted(&whole);
        assert_eq!(case.look().new, 1);
        // Without a list nothing was admitted, as in most yards.
        fs::remove_file(case.copy().with_added_extension("admitted")).unwrap();
        let look = case.look();
        assert_eq!((look.new, look.ignored, look.has_work()), (0, 1, false));
    }

    // ------------------------------------------------------------ a landing that was taken away

    /// A commit with this file. Each has a time of its own, as in life. Returns its number.
    pub(crate) fn make(dir: &Path, name: &str, text: &str) -> String {
        thread_local!(static TIME: Cell<u64> = const { Cell::new(1_700_000_000) });
        TIME.set(TIME.get() + 60);
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        git(dir, &["add", "-f", "--", name]);
        let date = format!("--date={} +0100", TIME.get());
        git(dir, &["commit", "-q", &date, "-m", name]);
        git(dir, &["rev-parse", "HEAD"])
    }

    impl Case {
        /// The owner lands what the agent has, and Sandyard notes it with its own code.
        fn land(&self) -> String {
            let tip = git(self.copy(), &["rev-parse", "HEAD"]);
            git(
                &self.owner,
                &["fetch", "-q", self.copy().to_str().unwrap(), "main"],
            );
            git(&self.owner, &["merge", "-q", "--ff-only", &tip]);
            self.change_note(|note| {
                note.reviewed_commit = Some(tip.clone());
                note.reviewed_base = Some(note.base_commit.clone());
                note.reviewed_branch = Some(note.branch.clone());
            });
            let landed = land::finish_locked(&self.spec.layout, &self.lock).unwrap();
            assert_eq!(landed.unwrap().landed_commit, tip);
            tip
        }

        fn meta(&self) -> CopyMetadata {
            yards::read_copy_metadata(&self.spec.layout.copy_meta_file).unwrap()
        }

        fn change_note(&self, change: impl FnOnce(&mut CopyMetadata)) {
            let mut note = self.meta();
            change(&mut note);
            write_copy_metadata(&self.spec.layout.copy_meta_file, &note).unwrap();
        }

        /// The owner's branch goes back to this commit, and gets a new one there if it has a name.
        fn go_back(&self, to: &str, new: Option<&str>) {
            git(&self.owner, &["reset", "-q", "--hard", to]);
            new.map(|name| make(&self.owner, name, "new\n"));
        }

        /// What `delete` sees.
        fn look(&self) -> Look {
            self.try_look().unwrap()
        }

        fn try_look(&self) -> SandyardResult<Look> {
            let eye = Eye {
                layout: &self.spec.layout,
                limits: &self.spec.effective_rules.rules.limits,
                binary: &crate::work::tests::no_walls(),
                scratch: self.spec.layout.yard_dir.as_path(),
                time_limit: TIME,
                also: None,
                landed: None,
            };
            eye.look(&mut { MAX_PLACES })
        }

        /// Sandyard's list of the admitted files of the copy.
        fn write_admitted(&self, list: &str) {
            let file = self.copy().with_added_extension("admitted");
            fs::write(&file, list).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        /// What the agent's branch has on top of the owner's, the oldest first.
        fn on_top(&self) -> Vec<String> {
            let range = format!("{}..HEAD", self.head());
            let list = git(self.copy(), &["log", "--reverse", "--format=%s", &range]);
            list.lines().map(Into::into).collect()
        }

        /// The next start puts exactly these commits on top of the owner's branch, and nothing is lost.
        #[track_caller]
        fn comes_back(&self, expected: &[&str], others: u64) -> String {
            let owners = git(&self.owner, &["for-each-ref"]);
            let before = self.meta();
            let old = git(self.copy(), &["rev-parse", "main"]);
            self.leave(What::Ignored);
            self.leave(What::Empty);
            let (news, refusal) = self.start_until(None);
            assert_eq!(refusal, None);
            println!("{news}\n");
            assert_eq!(self.on_top(), expected, "{news}");
            let commits = count(expected.len() as u64, "commit", "commits");
            assert!(news.contains(&format!("still has {commits} that had landed")));
            let left = count(others, "other commit", "other commits");
            let left =
                format!("\n{left} that your branch does not have any more did not come back.");
            assert_eq!(news.contains(&left), others > 0, "{news}");
            assert_eq!(news.contains(" other commit"), others > 0, "{news}");
            self.is_tidy();
            // Nothing of the owner has moved, and the old copy is not put aside: all of it is here.
            assert_eq!(git(&self.owner, &["for-each-ref"]), owners);
            assert!(!self.store().exists());
            let copy = self.copy();
            assert!(copy.join("build/deep/result").exists());
            assert!(copy.join("plans/later").exists());
            assert_eq!(git(copy, &["status", "--porcelain"]), "");
            assert_eq!(git(copy, &["symbolic-ref", "HEAD"]), "refs/heads/main");
            assert_eq!(git(copy, &["rev-parse", "main@{1}"]), old);
            git(copy, &["merge-base", "--is-ancestor", &self.head(), "main"]);
            // New numbers, and the same author, time and message.
            let how = |range: &str| {
                let range = ["log", "--no-merges", "--format=%an %ae %ad %B", range, "--"];
                git(copy, &range)
            };
            let new = format!("{}..main", self.head());
            for line in how(&new).lines() {
                assert!(how(&old).lines().any(|old| old == line), "{line}");
            }
            let numbers = git(copy, &["rev-list", &new]);
            assert_eq!(
                git(copy, &["rev-list", "main", "--not", &old, &self.head()]),
                numbers
            );
            let meta = self.meta();
            assert_eq!(meta.base_commit, self.head());
            let landed = before.landed.unwrap();
            assert!(!meta.given.contains(&landed.to), "{meta:?}");
            let given = before.base_commit == landed.to || meta.given.contains(&before.base_commit);
            assert!(given, "{meta:?}");
            let from = git(&self.owner, &["rev-list", &landed.from, "--not", "HEAD"]);
            let given = from.is_empty() || meta.given.contains(&landed.from);
            assert!(given, "{meta:?}");
            assert_eq!(self.look().commits, expected.len() as u64);
            assert_eq!(meta.reviewed_commit, None);
            // The next start has nothing more to say.
            assert_eq!(self.start_until(None), (String::new(), None));
            news
        }

        /// The next start does what it has always done. Returns what the owner hears.
        #[track_caller]
        fn stays_away(&self) -> String {
            let landed = self.meta().landed.unwrap().to;
            let owners = git(&self.owner, &["for-each-ref"]);
            let news = self.start();
            println!("{news}\n");
            assert!(news.contains("so it has a new copy now."), "{news}");
            assert_eq!(self.on_top(), [""; 0]);
            assert_eq!(git(&self.owner, &["for-each-ref"]), owners);
            // The message and its command.
            assert!(news.contains("The new copy does not have "), "{news}");
            let (_, way) = news.split_once("a branch with them:\n  ").unwrap();
            git(&self.owner, &way.split(' ').skip(1).collect::<Vec<_>>());
            let branch = format!("taken-back-{}", &landed[..12]);
            assert_eq!(git(&self.owner, &["rev-parse", &branch]), landed);
            news
        }
    }

    /// A note with a commit that is no commit number was damaged. Nobody knows what it stood for, so no
    /// command goes on with it or writes a good one in its place. Every note here also has a landing
    /// that is done and not noted.
    #[test]
    fn a_broken_note_stops_every_command_and_stays_as_it_is() {
        type Break = fn(&mut CopyMetadata);
        let landed = |from: &str, to: &str| {
            let (from, to) = (from.into(), to.into());
            Some(Landed {
                from,
                to,
                first: true,
                on_disk: true,
            })
        };
        let breaks: [(&str, Break); 11] = [
            ("reviewed", |note| {
                note.reviewed_commit = Some("HEAD".into())
            }),
            ("shown base", |note| {
                note.reviewed_base = Some("HEAD".into())
            }),
            ("base", |note| {
                note.base_commit = "HEAD".into();
                note.reviewed_base = Some("HEAD".into());
            }),
            ("both ends", |note| {
                note.landed.as_mut().unwrap().from = "HEAD".into();
                note.landed.as_mut().unwrap().to = "HEAD".into();
            }),
            ("start", |note| {
                note.landed.as_mut().unwrap().from = "HEAD~1".into()
            }),
            ("end", |note| note.landed.as_mut().unwrap().to.truncate(39)),
            ("given", |note| note.given = vec!["HEAD".into()]),
            ("taken over", |note| note.taken_over = vec!["HEAD".into()]),
            ("told", |note| note.told = vec!["HEAD".into()]),
            ("offer", |note| note.offers = vec![String::new()]),
            ("started", |note| note.landing_started = Some("HEAD".into())),
        ];
        for (name, damage) in breaks
            .into_iter()
            .chain([("the control", (|_| ()) as Break)])
        {
            let case = Case::new();
            let base = case.head();
            let tip = make(case.copy(), "a1", "1\n");
            let from = case.copy().to_str().unwrap();
            git(&case.owner, &["fetch", "-q", from, "main"]);
            git(&case.owner, &["merge", "-q", "--ff-only", &tip]);
            make(&case.owner, "later", "1\n");
            case.change_note(|note| {
                note.reviewed_commit = Some(tip.clone());
                note.reviewed_base = Some(base.clone());
                note.reviewed_branch = Some(note.branch.clone());
                note.landed = landed(&base, &base);
                damage(note);
            });
            let note = case.meta();
            let layout = &case.spec.layout;
            if name == "the control" {
                let there = land::finish_locked(layout, &case.lock).unwrap();
                assert_eq!(there.unwrap().landed_commit, tip);
                assert_eq!(case.meta().landed, landed(&base, &tip));
                case.start();
                continue;
            }
            let is_refused = |refusal: Refusal| {
                assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{name}");
                let what = "The recorded commit of the copy is no commit number.";
                assert_eq!(refusal.message, what, "{name}");
                refusal.hint
            };
            is_refused(land::is_landed(&note).unwrap_err());
            let hint = is_refused(land::finish_locked(layout, &case.lock).unwrap_err());
            let way = format!(
                "for example from a backup. If you have no backup, deletion with `--force` loses \
                 all the work in the yard. {}",
                crate::printed::CHOOSE_AGAIN
            );
            assert!(hint.unwrap().ends_with(&way), "{name}");
            is_refused(case.start_until(None).1.unwrap());
            is_refused(case.try_look().unwrap_err());
            assert_eq!(case.meta(), note, "{name}");
        }
    }

    impl Case {
        /// What the offline service leaves for `diff`: a new folder with the agent's commits. Like the real
        /// one, it finds the owner's commits in the project.
        fn receive(&self) -> HandoverSummary {
            let repo = &self.spec.layout.review_repo_dir;
            if repo.exists() {
                fs::remove_dir_all(repo).unwrap();
            }
            ensure_private_dir(repo).unwrap();
            git(repo, &["init", "-q", "--bare", "--template="]);
            let objects = format!("{}\n", self.owner.join(".git/objects").display());
            fs::create_dir_all(repo.join("objects/info")).unwrap();
            fs::write(repo.join("objects/info/alternates"), objects).unwrap();
            let copy = self.copy().to_str().unwrap();
            git(repo, &["fetch", "-q", copy, "HEAD:refs/heads/review"]);
            let base = self.meta().base_commit;
            git(repo, &["update-ref", "refs/heads/base", &base]);
            HandoverSummary {
                review_repo_dir: repo.clone(),
                base_commit: base,
                head_commit: git(repo, &["rev-parse", "review"]),
                commit_count: 1,
                uncommitted_count: 0,
                more_uncommitted: false,
                left_behind: vec![],
                other_branch_count: 0,
                worktrees: Default::default(),
                left: Default::default(),
                given: vec![],
                admitted: Default::default(),
                unpacked_bytes: 4,
                folder_mark: crate::handover::mark_folder(repo).unwrap(),
            }
        }

        /// A `diff` that writes to `out`.
        fn diff_to(&self, out: &mut impl io::Write) -> SandyardResult<ReviewReport> {
            let note = &self.spec.layout.copy_meta_file;
            crate::report::show_and_record(note, &self.receive(), out)
        }

        fn diff(&self) {
            self.diff_to(&mut Vec::new()).unwrap();
        }

        /// The same number as `ls`, from plain Git: what the agent has and the owner's branch does not.
        fn plain(&self) -> Option<u64> {
            let count = ["rev-list", "--count", "HEAD", "--not", &self.head()];
            Some(git(self.copy(), &count).parse().unwrap())
        }

        /// The agent takes its last commit back, and nothing in its copy knows it any more.
        fn agent_drops_its_commit(&self) {
            git(self.copy(), &["reset", "-q", "--hard", "HEAD~"]);
            fs::remove_file(self.copy().join(".git/ORIG_HEAD")).unwrap();
            git(self.copy(), &["reflog", "expire", "--expire=now", "--all"]);
            git(self.copy(), &["prune", "--expire=now"]);
            assert!(!self.look().has_work());
        }
    }

    fn unlanded(case: &Case) -> Option<u64> {
        crate::ls::collect_yards(&case.spec.paths).unwrap().yards[0].unlanded_commits
    }

    /// The receiving repository still holds the last diff. Its tip landed on main only, and the agent has a
    /// new copy without work on another branch.
    fn landed_on_main() -> Case {
        let case = Case::new();
        git(&case.owner, &["branch", "other"]);
        let tip = make(case.copy(), "work", "new\n");
        assert_eq!(unlanded(&case), None);
        case.diff();
        assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
        assert_eq!(case.land(), tip);
        assert_eq!((unlanded(&case), case.plain()), (Some(0), Some(0)));

        git(&case.owner, &["switch", "-q", "other"]);
        case.start();
        assert_eq!(case.look().commits, 0);
        assert_eq!((unlanded(&case), case.plain()), (Some(0), Some(0)));
        case
    }

    /// The agent has the commit on the other branch too, the very same one.
    fn offer_again(case: &Case) {
        let repo = &case.spec.layout.review_repo_dir;
        git(
            case.copy(),
            &["fetch", "-q", repo.to_str().unwrap(), "review"],
        );
        git(case.copy(), &["merge", "-q", "--ff-only", "FETCH_HEAD"]);
        assert_eq!(case.look().commits, 1);
    }

    #[test]
    fn ls_does_not_count_after_a_merge_that_no_diff_has_shown() {
        let case = landed_on_main();
        let landed = case.meta().finished_review.unwrap();
        offer_again(&case);
        case.diff();
        let again = case.meta().finished_review.unwrap();
        assert_eq!(again.end, landed.end);
        assert_eq!(again.branch, "other");
        assert_ne!(again.mark, landed.mark);
        assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
        make(&case.owner, "owner", "new\n");
        assert_eq!(case.start_until(None).1, None);
        assert_eq!(case.meta().reviewed_commit, None);
        // One of them is the merge, which no `diff` has shown yet.
        assert_eq!(case.look().commits, 2);
        assert_eq!((unlanded(&case), case.plain()), (None, Some(2)));
    }

    /// Takes everything, and breaks only at the flush after the last line.
    struct BrokenFlush(bool);

    impl io::Write for BrokenFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 |= String::from_utf8_lossy(bytes).contains("End of the commits");
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            match self.0 {
                true => Err(io::ErrorKind::BrokenPipe.into()),
                false => Ok(()),
            }
        }
    }

    /// The folder and the note have the same commits then as after the `diff` before. Only the mark says
    /// that they do not belong together.
    #[test]
    fn ls_does_not_count_after_a_diff_that_could_not_write_the_review() {
        let failed = |case: &Case| {
            let before = case.meta();
            let mut out = BrokenFlush(false);
            let error = case.diff_to(&mut out).unwrap_err();
            assert_eq!(error.kind, RefusalKind::OutputFailed);
            assert!(out.0, "it failed before its last line");
            before
        };
        let case = landed_on_main();
        offer_again(&case);
        let before = failed(&case);
        assert_eq!(case.meta(), before);
        assert_eq!(unlanded(&case), None);

        let case = Case::new();
        make(case.copy(), "work", "new\n");
        case.diff();
        assert_eq!(unlanded(&case), Some(1));
        let before = failed(&case).finished_review.unwrap();
        assert_eq!(case.meta().finished_review.as_ref(), Some(&before));
        let repo = &case.spec.layout.review_repo_dir;
        let refs = git(repo, &["rev-parse", "base", "review"]);
        assert_eq!(refs, format!("{}\n{}", case.head(), before.end));
        assert_eq!(unlanded(&case), None);
        case.diff();
        assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
    }

    #[test]
    fn ls_does_not_count_while_a_landing_is_not_sure() {
        let case = landed_on_main();
        for (on_disk, unsure) in [(false, true), (false, false), (true, true)] {
            case.change_note(|note| {
                let landing = note.landed.as_mut().unwrap();
                landing.on_disk = on_disk;
                note.landing_unsure = unsure.then(|| landing.to.clone());
            });
            let expected = (!unsure).then_some(0);
            assert_eq!(unlanded(&case), expected, "{on_disk} {unsure}");
        }
    }

    /// Only a `diff` brings a new number.
    #[test]
    fn ls_does_not_count_after_work_that_no_diff_has_shown() {
        let case = landed_on_main();
        let before = case.meta();
        let new = make(case.copy(), "other", "work\n");
        assert_ne!(new, before.landed.as_ref().unwrap().to);
        assert_eq!(case.look().commits, 1);
        assert_eq!(case.meta(), before);
        assert_eq!((unlanded(&case), case.plain()), (None, Some(1)));
        case.diff();
        assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
    }

    /// The agent has no work of its own then, and nobody has landed what the last `diff` has shown.
    #[test]
    fn ls_does_not_count_when_a_new_copy_comes_after_a_review_that_waits() {
        for (change, is_old) in [
            (Change::Branch("other"), false),
            (Change::Rewrite("Again"), false),
            (Change::Branch("other"), true),
        ] {
            let case = Case::new();
            let shown = make(case.copy(), "work", "new\n");
            case.diff();
            assert_eq!(unlanded(&case), Some(1));
            if is_old {
                // What 0.5 has written.
                case.change_note(|note| note.finished_review = None);
            }
            case.agent_drops_its_commit();
            case.change(change);
            // The new copy also keeps what is known about the last landing, and that nothing is.
            let landing = is_old.then_some(crate::types::LastLanding::NotKnown(()));
            case.change_note(|note| note.last_landing = landing.clone());
            let news = case.start();
            assert!(news.contains("so it has a new copy now."), "{news}");
            assert_eq!(case.meta().last_landing, landing);
            assert_eq!(case.plain(), Some(0));
            assert_eq!(unlanded(&case), None, "{news}");
            // With this, it is also an obstacle for the next `diff` of another worktree.
            let waits = case.meta().finished_review.unwrap();
            assert_eq!((&*waits.branch, waits.end), ("main", shown));
        }
    }

    /// Two landings, and the owner takes both away. They wait for `land` again, both.
    #[test]
    fn ls_counts_landings_that_went_back() {
        let case = Case::new();
        let base = case.head();
        for name in ["a1", "a2"] {
            make(case.copy(), name, "1\n");
            case.diff();
            assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
            case.land();
            assert_eq!(unlanded(&case), Some(0));
        }
        case.go_back(&base, None);
        assert_eq!(case.start_until(None).1, None);
        assert_eq!((unlanded(&case), case.plain()), (Some(2), Some(2)));

        // With another commit of the owner there, they come back as new ones that no `diff` has shown.
        case.diff();
        case.land();
        case.go_back(&base, Some("owner"));
        assert_eq!(case.start_until(None).1, None);
        assert_eq!((unlanded(&case), case.plain()), (None, Some(2)));
        case.diff();
        assert_eq!((unlanded(&case), case.plain()), (Some(2), Some(2)));
    }

    #[test]
    fn ls_counts_the_whole_landing_after_a_partial_reset_a_review_and_a_squash() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "one", "1\n");
        let second = make(case.copy(), "two", "2\n");
        make(case.copy(), "three", "3\n");
        let tip = case.land();
        case.go_back(&second, None);

        // A fresh diff shows only the third commit and moves the review base.
        let layout = &case.spec.layout;
        let crate::handover::HandoverOutcome::Ready(summary) =
            crate::handover::handover_outcome_for_test(
                layout,
                &case.lock,
                &case.spec.effective_rules.rules.limits,
                &crate::work::tests::no_walls(),
            )
            .unwrap()
        else {
            panic!("the owner is still on the path to the agent's tip");
        };
        crate::report::show_and_record(&layout.copy_meta_file, &summary, &mut Vec::new()).unwrap();
        assert_eq!(case.meta().base_commit, second);
        assert_eq!(case.meta().landed.unwrap().to, tip);
        assert_eq!(unlanded(&case), Some(1));

        git(&case.owner, &["reset", "-q", "--soft", &base]);
        git(&case.owner, &["commit", "-qm", "squash"]);
        assert_eq!(
            git(&case.owner, &["rev-list", "--count", &tip, "--not", "HEAD"]),
            "3"
        );
        assert_eq!(unlanded(&case), Some(3));
        case.go_back(&format!("{base}~"), None);
        assert_eq!(unlanded(&case), None);
    }

    /// The new copy is there and its note is not, for example because the supervisor was killed.
    #[test]
    fn ls_does_not_count_while_the_note_of_the_copy_waits() {
        for new in [None, Some("owner")] {
            let case = Case::new();
            let base = case.head();
            make(case.copy(), "a1", "1\n");
            case.diff();
            case.land();
            case.go_back(&base, new);
            // Nobody has told Sandyard about it, and `ls` sees it all the same.
            assert_eq!(unlanded(&case), Some(1));
            let killed = case.start_until(Some((End::Kill, Step::Exchanged)));
            assert!(killed.1.is_some());
            assert_eq!((unlanded(&case), case.plain()), (None, Some(1)));

            // A start that fails here removes the note that waits. So the copy has only the old one, and the
            // number is right with either.
            let layout = &case.spec.layout;
            let waits = waiting(layout, &layout.copy_dir, MERGED).unwrap();
            let aside = layout.yard_dir.join("aside");
            fs::rename(&waits, &aside).unwrap();
            // With new numbers, no `diff` has shown them.
            let expected = new.is_none().then_some(1);
            assert_eq!(unlanded(&case), expected);

            fs::rename(&aside, &waits).unwrap();
            finish_exchange(layout).unwrap();
            assert_eq!((unlanded(&case), case.plain()), (expected, Some(1)));
        }
    }

    /// The owner has put another commit in the place of the landing, and the agent has an open file. So
    /// `--resolve` leaves its commits as they are.
    #[test]
    fn ls_counts_a_landing_that_is_gone_after_resolve() {
        let mut case = Case::new();
        let base = case.head();
        make(case.copy(), "work", "new\n");
        case.diff();
        case.land();
        fs::write(case.copy().join("open"), "work\n").unwrap();
        case.go_back(&base, Some("owner"));
        case.spec.resolve = true;
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        assert!(news.contains("nothing is merged"), "{news}");
        assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
    }

    /// The owner takes the landing back, `sync` brings that to the copy, and the agent merges it there. So the
    /// next start has nothing to do. Its old commits wait again, and the merge with them.
    #[test]
    fn ls_does_not_count_after_the_agent_has_merged_what_sync_brought() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "work", "new\n");
        case.diff();
        case.land();
        assert_eq!((unlanded(&case), case.plain()), (Some(0), Some(0)));
        case.go_back(&base, Some("owner"));
        let now = case.head();
        // What `sync` leaves behind.
        let owner = case.owner.to_str().unwrap();
        let brought = "main:refs/heads/yours/main";
        git(case.copy(), &["fetch", "-q", owner, brought]);
        case.change_note(|note| {
            note.offers.push(now.clone());
            note.invalidate_review();
        });
        git(case.copy(), &["merge", "-q", "--no-edit", "yours/main"]);
        assert_eq!((unlanded(&case), case.plain()), (None, Some(2)));
        let before = case.meta();
        assert_eq!(case.start_until(None), (String::new(), None));
        assert_eq!(case.meta(), before);
        assert_eq!((unlanded(&case), case.plain()), (None, Some(2)));
        case.diff();
        assert_eq!((unlanded(&case), case.plain()), (Some(2), Some(2)));
    }

    /// Two notes are read one after the other, and a `diff` or a `land` can come in between.
    #[test]
    fn ls_does_not_count_when_a_note_changes_meanwhile() {
        let case = Case::new();
        make(case.copy(), "work", "new\n");
        case.diff();
        let (paths, yard) = (&case.spec.paths, &case.spec.layout.yard_id);
        let count = |meanwhile: &dyn Fn()| {
            crate::ls::count_with(paths, yard, crate::ls::MAX_TOTAL_DURATION, &|now| {
                if now == Moment::Notes {
                    meanwhile();
                }
            })
        };
        assert_eq!(count(&|| ()), Some(1));
        let land = || {
            case.land();
        };
        assert_eq!(count(&land), None);
        assert_eq!(count(&|| ()), Some(0));
    }

    /// The two branches are read one after the other. Both can move in between, and then the two ends that
    /// `ls` has read were never there together.
    #[test]
    fn ls_does_not_count_when_a_branch_moves_meanwhile() {
        for moment in [Moment::Ends, Moment::Compared] {
            let case = Case::new();
            let base = case.head();
            let shown = make(case.copy(), "work", "new\n");
            case.diff();
            case.land();
            let (paths, yard) = (&case.spec.paths, &case.spec.layout.yard_id);
            let count = |change: &dyn Fn()| {
                crate::ls::count_with(paths, yard, crate::ls::MAX_TOTAL_DURATION, &|now| {
                    if now == moment {
                        change();
                    }
                })
            };
            // The control: nothing moves.
            assert_eq!((count(&|| ()), case.plain()), (Some(0), Some(0)));

            // The agent makes a commit, and only then the owner gets the landing back.
            case.go_back(&base, None);
            assert_eq!(count(&|| ()), Some(1));
            let both = || {
                make(case.copy(), "more", "new\n");
                git(&case.owner, &["merge", "-q", "--ff-only", &shown]);
            };
            assert_eq!(count(&both), None, "{moment:?}");
            assert_eq!((unlanded(&case), case.plain()), (None, Some(1)));

            // Only the owner's branch moves.
            git(case.copy(), &["reset", "-q", "--hard", &shown]);
            assert_eq!(count(&|| ()), Some(0));
            let expected = match moment {
                // Before it was read.
                Moment::Ends => Some(1),
                _ => None,
            };
            assert_eq!(count(&|| case.go_back(&base, None)), expected);
            assert_eq!((unlanded(&case), case.plain()), (Some(1), Some(1)));
        }
    }

    /// Each Git that reads the owner's settings gets them only after a while. All of them together have one
    /// end, and it is the earlier one of the question and of the whole listing.
    #[test]
    fn ls_gives_all_of_git_one_end() {
        const SLOW: Duration = Duration::from_millis(2400);
        let case = Case::new();
        make(case.copy(), "work", "new\n");
        case.diff();
        case.land();
        let (paths, yard) = (&case.spec.paths, &case.spec.layout.yard_id);
        let count = |limit| crate::ls::count_with(paths, yard, limit, &|_| ());
        let all = crate::ls::MAX_TOTAL_DURATION;
        assert_eq!(count(all), Some(0));

        let pipe = case.owner.with_file_name("settings");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: the name is a live string that ends with a zero.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let config = case.owner.join(".git/config");
        let honest = fs::read_to_string(&config).unwrap();
        let slow = format!("{honest}[include]\n\tpath = {}\n", pipe.display());
        fs::write(&config, slow).unwrap();
        let over = AtomicBool::new(false);
        let (question, listing) = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !over.load(SeqCst) {
                    let mut open = fs::File::options();
                    // It opens only while a Git waits for the settings, and closing it gives them.
                    if let Ok(settings) =
                        open.write(true).custom_flags(libc::O_NONBLOCK).open(&pipe)
                    {
                        std::thread::sleep(SLOW);
                        drop(settings);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            let timed = |limit| {
                let start = Instant::now();
                (count(limit), start.elapsed())
            };
            let times = (timed(all), timed(Duration::from_secs(1)));
            over.store(true, SeqCst);
            times
        });
        println!("{question:?} {listing:?}");
        assert_eq!((question.0, listing.0), (None, None));
        let secs = Duration::from_secs;
        assert!(
            question.1 >= secs(5) && question.1 < secs(7),
            "{question:?}"
        );
        assert!(listing.1 >= secs(1) && listing.1 < secs(3), "{listing:?}");

        fs::write(&config, honest).unwrap();
        assert_eq!(count(all), Some(0));
    }

    /// `undo` brings back a note that does not know what has landed since then. The branches do.
    #[test]
    fn ls_counts_after_undo_what_the_branches_have() {
        let case = Case::new();
        make(case.copy(), "work", "new\n");
        case.diff();
        let saved = case.meta();
        case.land();
        let note = checkpoint::restored_note(saved.clone(), case.meta());
        assert_eq!(note.base_commit, saved.base_commit);
        assert_eq!(note.finished_review, saved.finished_review);
        case.change_note(|now| *now = note);
        assert_eq!((unlanded(&case), case.plain()), (Some(0), Some(0)));
    }

    /// The control: only the landing is gone. That is the way of before, with the same numbers.
    #[test]
    fn a_landing_that_went_back_alone_keeps_its_commits() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "a1", "1\n");
        make(case.copy(), "a2", "2\n");
        let landed = case.land();
        case.go_back(&base, None);
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        assert!(news.starts_with("Your branch went back to an earlier commit."));
        assert_eq!(case.on_top(), ["a1", "a2"]);
        assert_eq!(git(case.copy(), &["rev-parse", "HEAD"]), landed);
    }

    #[test]
    fn a_commit_of_the_owner_before_the_landing_does_not_come_back() {
        let case = Case::new();
        let base = case.head();
        make(&case.owner, "before", "1\n");
        case.start();
        make(case.copy(), "a1", "1\n");
        make(case.copy(), "a2", "2\n");
        let landed = case.land();
        case.go_back(&base, None);
        let news = case.comes_back(&["a1", "a2"], 1);
        assert!(!case.copy().join("before").exists());
        let way = format!(" branch taken-back-{} {landed}", &landed[..12]);
        assert!(news.ends_with(&way), "{news}");
        // They can land again, and be taken away again.
        let landed = Landed {
            from: base.clone(),
            to: base.clone(),
            first: true,
            on_disk: true,
        };
        assert_eq!(case.meta().landed, Some(landed));
        case.land();
        case.go_back(&base, Some("other"));
        case.comes_back(&["a1", "a2"], 0);
    }

    #[test]
    fn a_commit_of_the_owner_after_the_landing_does_not_come_back() {
        for new in [None, Some("other")] {
            let case = Case::new();
            let base = case.head();
            make(case.copy(), "a1", "1\n");
            case.land();
            make(&case.owner, "after", "1\n");
            case.start();
            case.go_back(&base, new);
            case.comes_back(&["a1"], 1);
            assert!(!case.copy().join("after").exists());
            assert_eq!(case.copy().join("other").exists(), new.is_some());
            // The old base has the first landing, and the note does not know any more that it is the
            // agent's. So the second time nobody is sure.
            make(case.copy(), "a2", "2\n");
            case.land();
            case.go_back(&base, Some("third"));
            case.stays_away();
        }
    }

    /// The agent goes back to the old numbers of its commits, and works on there. They are its work, also
    /// when no reflog has the new ones. And a later landing of them is not taken for the owner's.
    #[test]
    fn the_old_numbers_stay_the_agents() {
        for after in [false, true] {
            let case = Case::new();
            let base = case.head();
            make(case.copy(), "a1", "1\n");
            let old = case.land();
            if after {
                make(&case.owner, "after", "1\n");
                case.start();
            }
            case.go_back(&base, Some("other"));
            case.comes_back(&["a1"], u64::from(after));
            // The copy still has the old one. `delete` knows it only when the old base has it too.
            assert_eq!(case.look().unnamed, u64::from(!after));
            let copy = case.copy();
            git(copy, &["reset", "-q", "--hard", &old]);
            git(copy, &["reflog", "expire", "--expire=now", "--all"]);
            if !after {
                assert_eq!(case.look().commits, 1);
                continue;
            }
            // The owner's branch gets the old one again, with a new one on top.
            git(copy, &["merge", "-q", "-m", "Both", &case.head()]);
            make(copy, "a2", "2\n");
            case.land();
            case.go_back(&base, Some("third"));
            let news = case.stays_away();
            assert!(!news.contains("other commit"), "{news}");
        }
    }

    /// An `undo` to a checkpoint from right after the landing brings the old copy back. The note of now
    /// says that nothing has landed, and must not hide that this copy has a landing.
    #[test]
    fn an_undo_after_a_landing_came_back_still_knows_the_landing() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "a1", "1\n");
        case.land();
        let (saved, old) = (case.meta(), case.owner.with_file_name("old"));
        let from = case.copy().join(".").into_os_string();
        let mut done = Command::new("/usr/bin/cp");
        let done = done.arg("-a").arg(from).arg(&old).status().unwrap();
        assert!(done.success());
        case.go_back(&base, Some("other"));
        case.comes_back(&["a1"], 0);
        let note = checkpoint::restored_note(saved.clone(), case.meta());
        assert_eq!(note.landed, saved.landed);
        fs::remove_dir_all(case.copy()).unwrap();
        fs::rename(&old, case.copy()).unwrap();
        case.change_note(|now| *now = note);
        case.comes_back(&["a1"], 0);
    }

    /// The agent has thrown away `yours/main`, after it had copied a commit from there. Then the copy
    /// cannot say any more what the owner's commit was like.
    #[test]
    fn a_commit_of_the_owner_that_the_copy_has_lost_is_not_overlooked() {
        for lost in [false, true] {
            let case = Case::new();
            let base = case.head();
            let owners = make(&case.owner, "owners", "1\n");
            let copy = case.copy();
            git(copy, &["fetch", "-q", case.owner.to_str().unwrap(), "main"]);
            case.change_note(|note| note.given = vec![owners.clone()]);
            case.go_back(&base, None);
            make(copy, "a1", "1\n");
            git(copy, &["cherry-pick", &owners]);
            if lost {
                fs::remove_file(copy.join(".git/FETCH_HEAD")).unwrap();
                git(copy, &["reflog", "expire", "--expire=now", "--all"]);
                git(copy, &["prune", "--expire=now"]);
            }
            let there = git(copy, &["rev-list", "--ignore-missing", "-1", &owners]);
            assert_eq!(there.is_empty(), lost, "the control");
            case.land();
            case.go_back(&base, Some("other"));
            case.stays_away();
        }
    }

    /// A start has merged a commit of the owner into the agent's work. The merge itself goes too.
    #[test]
    fn a_commit_that_a_start_has_merged_does_not_come_back() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "a1", "1\n");
        make(&case.owner, "merged", "1\n");
        let (_, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        make(case.copy(), "a2", "2\n");
        assert_eq!(case.on_top().len(), 3, "the control");
        case.land();
        case.go_back(&base, None);
        let news = case.comes_back(&["a1", "a2"], 1);
        let merge = " 1 merge had nothing of its own and did not come back.";
        assert!(news.contains(merge), "{news}");
        assert!(!case.copy().join("merged").exists());
    }

    /// The agent has merged it from `yours/main`, after the owner had taken it back. The landing has
    /// brought it to the owner once more, and only the note knows whose it is.
    #[test]
    fn a_commit_that_the_agent_has_merged_does_not_come_back() {
        let mut case = Case::new();
        let base = case.head();
        make(&case.owner, "file", "owner\n");
        fs::write(case.copy().join("file"), "open\n").unwrap();
        case.spec.resolve = true;
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        assert!(news.contains("`yours/main`"), "{news}");
        case.spec.resolve = false;
        case.go_back(&base, None);
        git(case.copy(), &["checkout", "-q", "file"]);
        make(case.copy(), "a1", "1\n");
        git(case.copy(), &["merge", "-q", "-m", "Both", "yours/main"]);
        assert_eq!(case.meta().given.len(), 1, "the control");
        case.land();
        case.go_back(&base, None);
        case.comes_back(&["a1"], 1);
        let file = fs::read_to_string(case.copy().join("file")).unwrap();
        assert_eq!(file, "one\n");
    }

    #[test]
    fn half_of_a_landing_comes_back_and_the_note_knows_the_other_half() {
        let case = Case::new();
        let first = make(case.copy(), "a1", "1\n");
        make(case.copy(), "a2", "2\n");
        case.land();
        let from = case.meta().landed.unwrap().from;
        case.go_back(&first, Some("other"));
        case.comes_back(&["a2"], 0);
        let left = Landed {
            from,
            to: first,
            first: true,
            on_disk: true,
        };
        assert_eq!(case.meta().landed, Some(left));
        // An earlier landing is before the next one now, and the note says so.
        case.land();
        assert!(!case.meta().landed.unwrap().first);
    }

    /// Commits of the agent with this content, all in the same second. The names are the messages.
    fn at_once(case: &Case, files: &[(&str, &str, &str)]) -> Vec<String> {
        let all = files.iter().map(|(message, name, text)| {
            fs::write(case.copy().join(name), text).unwrap();
            git(case.copy(), &["add", name]);
            let date = "--date=1600000000 +0000";
            git(case.copy(), &["commit", "-q", date, "-m", message]);
            git(case.copy(), &["rev-parse", "HEAD"])
        });
        all.collect()
    }

    const TWO: [(&str, &str, &str); 2] = [("a1", "a1", "1\n"), ("a2", "a2", "2\n")];

    /// An agent makes several commits in one second. When the owner keeps one of them, the others are
    /// not there because of that.
    #[test]
    fn commits_of_the_same_second_are_not_taken_for_each_other() {
        for (kept, others) in [(0, ["a2", "a3"]), (1, ["a1", "a3"])] {
            for before in [false, true] {
                let case = Case::new();
                let base = case.head();
                if before {
                    make(&case.owner, "before", "1\n");
                    case.start();
                }
                let made = at_once(&case, &TWO);
                make(case.copy(), "a3", "3\n");
                case.land();
                case.go_back(&base, Some("other"));
                git(&case.owner, &["cherry-pick", &made[kept]]);
                let news = case.comes_back(&others, u64::from(before));
                let has = " Your branch has 1 more commit of the landing already.";
                assert!(news.contains(has), "{news}");
            }
        }
    }

    /// Two commits that are the same in everything but their place. One that the owner has kept stands
    /// for one of them, and not for both.
    #[test]
    fn a_kept_commit_stands_for_one_and_not_for_its_twin() {
        let case = Case::new();
        let base = case.head();
        let twins = [("a", "a", "x\n"), ("a", "a", "x\nx\n")];
        make(case.copy(), "a", "");
        let from = at_once(&case, &twins);
        case.land();
        case.go_back(&base, Some("other"));
        git(
            &case.owner,
            &["cherry-pick", &format!("{}~", from[0]), &from[0]],
        );
        let news = case.comes_back(&["a"], 0);
        assert!(news.contains(" has 2 more commits of the"), "{news}");
        let text = fs::read_to_string(case.copy().join("a")).unwrap();
        assert_eq!(text, "x\nx\n");
    }

    /// Something on the owner's branch looks like a commit of the landing, and is not the same in
    /// everything. Then nobody can say what is there and what is gone.
    #[test]
    fn what_may_be_there_and_may_be_gone_changes_nothing() {
        type Owner = fn(&Case, &[String]);
        let cases: [(&str, Owner); 7] = [
            ("changed", |case, made| {
                git(&case.owner, &["cherry-pick", &made[0]]);
                fs::write(case.owner.join("a1"), "changed\n").unwrap();
                git(&case.owner, &["commit", "-qa", "--amend", "--no-edit"]);
            }),
            ("another message", |case, made| {
                git(&case.owner, &["cherry-pick", &made[0]]);
                case.change(Change::Rewrite("Mine now"));
            }),
            ("another commit of the same author and second", |case, _| {
                fs::write(case.owner.join("mine"), "1\n").unwrap();
                git(&case.owner, &["add", "mine"]);
                let date = "--date=1600000000 +0000";
                git(&case.owner, &["commit", "-q", date, "-m", "mine"]);
            }),
            ("kept and then reverted", |case, made| {
                git(&case.owner, &["cherry-pick", &made[0]]);
                git(&case.owner, &["revert", "--no-edit", "HEAD"]);
            }),
            ("the same change by the owner", |case, _| {
                make(&case.owner, "a1", "1\n");
            }),
            ("a part of a change, as a new commit", |case, _| {
                make(&case.owner, "a3", "3\n");
            }),
            (
                "all of it as one commit, and one is left out",
                |case, made| {
                    git(&case.owner, &["cherry-pick", "-n", &made[0], &made[1]]);
                    git(&case.owner, &["commit", "-qm", "Both"]);
                },
            ),
        ];
        for (name, owner) in cases {
            println!("{name}");
            let case = Case::new();
            let base = case.head();
            let made = at_once(&case, &TWO);
            fs::write(case.copy().join("extra"), "1\n").unwrap();
            git(case.copy(), &["add", "extra"]);
            make(case.copy(), "a3", "3\n");
            case.land();
            case.go_back(&base, Some("other"));
            owner(&case, &made);
            case.stays_away();
        }
    }

    /// An empty commit can hold a note. It comes back, and nobody says that it is there.
    #[test]
    fn an_empty_commit_comes_back_too() {
        for all in [&["a1", "note", "a2"][..], &["note"]] {
            let case = Case::new();
            let base = case.head();
            for name in all {
                if *name == "note" {
                    let date = "--date=1600000000 +0000";
                    let words = ["commit", "-q", "--allow-empty", date, "-m", name];
                    git(case.copy(), &words);
                } else {
                    make(case.copy(), name, "1\n");
                }
            }
            case.land();
            case.go_back(&base, Some("other"));
            let news = case.comes_back(all, 0);
            assert!(!news.contains("already"), "{news}");
        }
    }

    /// The agent's commit is the first after the owner's present one. Made again in the same second, it
    /// would have the same number, and count as no work.
    #[test]
    fn a_commit_in_the_same_place_gets_a_new_number() {
        let case = Case::new();
        let base = case.head();
        let copy = case.copy();
        make(copy, "a1", "1\n");
        let second = 1_800_000_000;
        let text = git(copy, &["cat-file", "commit", "HEAD"]);
        let (header, message) = text.split_once("\n\n").unwrap();
        let (header, _) = header.split_once("\ncommitter ").unwrap();
        let text = format!("{header}\ncommitter a <a@b> {second} +0000\n\n{message}\n");
        let file = case.owner.with_file_name("commit");
        fs::write(&file, text).unwrap();
        let file = file.to_str().unwrap();
        let old = git(copy, &["hash-object", "-t", "commit", "-w", file]);
        git(copy, &["reset", "-q", "--hard", &old]);
        make(&case.owner, "merged", "1\n");
        assert_eq!(case.start_until(None).1, None);
        case.land();
        case.go_back(&base, None);
        CLOCK.set(Some(second));
        case.start_until(None);
        CLOCK.set(None);
        assert_eq!(case.on_top(), ["a1"]);
        assert_eq!(git(copy, &["rev-parse", "main~"]), base);
        assert_ne!(git(copy, &["rev-parse", "main"]), old);
        assert_eq!(case.look().commits, 1);
        let made = git(copy, &["log", "-1", "--format=%ct"]);
        assert_eq!(made, (second + 1).to_string(), "the control");
    }

    /// Author, time zone, encoding and message stay to the last byte. A signature would be wrong.
    #[test]
    fn a_commit_that_comes_back_says_the_same() {
        let case = Case::new();
        let base = case.head();
        make(&case.owner, "before", "1\n");
        case.start();
        make(case.copy(), "a1", "1\n");
        let of = |commit: &str| git(case.copy(), &["cat-file", "commit", commit]);
        let old = of("HEAD");
        let (_, rest) = old.split_once("\nauthor ").unwrap();
        let (author, _) = rest.split_once('\n').unwrap();
        let tree = git(case.copy(), &["rev-parse", "HEAD^{tree}", "HEAD~"]);
        let (tree, parent) = tree.split_once('\n').unwrap();
        let message = "Eins\n\n  tree 1\nparent 2\n\ncommitter \\n %s $(false)\n\n\n-- \nEnd";
        let text = format!(
            "tree {tree}\nparent {parent}\nauthor {author}\ncommitter {author}\n\
             encoding ISO-8859-1\ngpgsig -----BEGIN\n author x <x> 1 +0000\n -----END\n\n{message}"
        );
        let file = case.owner.with_file_name("commit");
        fs::write(&file, text).unwrap();
        let file = file.to_str().unwrap();
        let made = git(case.copy(), &["hash-object", "-t", "commit", "-w", file]);
        git(case.copy(), &["reset", "-q", "--hard", &made]);
        case.land();
        case.go_back(&base, None);
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        assert!(news.contains("still has 1 commit"), "{news}");
        let new = of("main");
        let (header, said) = new.split_once("\n\n").unwrap();
        assert_eq!(said, message);
        let lines: Vec<_> = header.lines().collect();
        assert_eq!(
            lines[1..3],
            [&*format!("parent {base}"), &format!("author {author}")]
        );
        assert!(lines[3].starts_with("committer "), "{header}");
        assert_eq!(lines[4..], ["encoding ISO-8859-1"]);
    }

    /// The three cases in which everything stays as it was: a conflict, another branch, and new work.
    #[test]
    fn a_conflict_or_another_branch_changes_nothing() {
        let case = Case::new();
        let base = case.head();
        make(&case.owner, "before", "1\n");
        case.start();
        make(case.copy(), "before", "2\n");
        make(case.copy(), "a2", "2\n");
        case.land();
        case.go_back(&base, None);
        case.stays_away();

        let case = Case::new();
        let base = case.head();
        make(&case.owner, "before", "1\n");
        case.start();
        make(case.copy(), "a1", "1\n");
        case.land();
        case.go_back(&base, None);
        case.change(Change::Branch("other"));
        case.stays_away();
    }

    #[test]
    fn new_work_of_the_agent_still_refuses_the_start() {
        for committed in [false, true] {
            let case = Case::new();
            let base = case.head();
            make(&case.owner, "before", "1\n");
            case.start();
            make(case.copy(), "a1", "1\n");
            case.land();
            match committed {
                true => drop(make(case.copy(), "a2", "2\n")),
                false => fs::write(case.copy().join("a2"), "2\n").unwrap(),
            }
            case.go_back(&base, None);
            let old = (tree(case.copy()), case.meta());
            let (news, refusal) = case.start_until(None);
            let refusal = refusal.unwrap();
            assert_eq!(
                (news.as_str(), refusal.kind),
                ("", RefusalKind::UnlandedCommits)
            );
            assert!(refusal.hint.unwrap().contains("sandyard run --resolve"));
            let index = Path::new(".git/index");
            let now = (tree(case.copy()), case.meta());
            let without = |mut all: BTreeMap<_, _>| all.remove(index).map(|_| all);
            assert_eq!((without(now.0), now.1), (without(old.0), old.1));
            case.is_tidy();
            // The way of the message still works.
            let mut case = case;
            case.spec.resolve = true;
            let (news, refusal) = case.start_until(None);
            assert_eq!(refusal, None);
            assert!(news.contains("rebase --onto yours/main "), "{news}");
        }
    }

    /// `git switch` alone does not bring the owner back from these two.
    #[test]
    fn the_way_back_to_the_old_branch_works() {
        let case = Case::new();
        make(case.copy(), "a1", "1\n");
        let hint = |case: &Case| {
            let (_, refusal) = case.start_until(None);
            let refusal = refusal.unwrap();
            assert_eq!(refusal.kind, RefusalKind::UnlandedCommits);
            refusal.hint.unwrap()
        };
        let rename = "branch -m new main\n";
        case.change(Change::Branch("other"));
        let said = hint(&case);
        assert!(
            said.contains("switch --no-overwrite-ignore main\n"),
            "{said}"
        );
        assert!(
            !said.contains("worktree") && !said.contains(rename),
            "{said}"
        );
        let linked = case.owner.with_file_name("linked");
        let add = ["worktree", "add", "-q", linked.to_str().unwrap(), "main"];
        git(&case.owner, &add);
        let said = hint(&case);
        assert!(said.contains(land::IN_ANOTHER_WORKTREE), "{said}");
        git(&linked, &["switch", "-q", "--detach"]);
        git(&case.owner, &["switch", "-q", "main"]);
        assert_eq!(case.start_until(None).1, None);

        git(&case.owner, &["branch", "-m", "new"]);
        let said = hint(&case);
        assert!(said.contains(rename), "{said}");
        git(&case.owner, &["branch", "-m", "new", "main"]);
        assert_eq!(case.start_until(None).1, None);
    }

    /// Each history in which nobody can be sure whose a change is. `before` is gone in all of them.
    #[test]
    fn what_can_be_the_owners_stays_away() {
        type Agent = fn(&Case, &str);
        let cases: [(&str, Agent, bool); 10] = [
            ("the control", |_, _| (), true),
            (
                "a cherry-pick of the owner's commit",
                |case, owners| {
                    git(case.copy(), &["revert", "--no-edit", owners]);
                    git(case.copy(), &["cherry-pick", owners]);
                },
                false,
            ),
            (
                "an amend of a copy of it",
                |case, owners| {
                    git(case.copy(), &["revert", "--no-edit", owners]);
                    git(case.copy(), &["cherry-pick", owners]);
                    fs::write(case.copy().join("more"), "1").unwrap();
                    git(case.copy(), &["add", "more"]);
                    git(case.copy(), &["commit", "-q", "--amend", "-m", "Mine"]);
                },
                false,
            ),
            (
                "a merge with a change of its own",
                |case, _| {
                    let copy = case.copy();
                    git(copy, &["switch", "-qc", "side", "HEAD~"]);
                    make(copy, "side", "1\n");
                    git(copy, &["switch", "-q", "main"]);
                    git(copy, &["merge", "-q", "--no-commit", "--no-ff", "side"]);
                    fs::write(copy.join("side"), "2\n").unwrap();
                    git(copy, &["commit", "-qam", "Both"]);
                    git(copy, &["branch", "-qD", "side"]);
                },
                false,
            ),
            (
                "a protected file",
                |case, _| drop(make(case.copy(), ".mcp.json", "1\n")),
                false,
            ),
            (
                "an earlier landing",
                |case, _| {
                    case.land();
                    make(&case.owner, "between", "1\n");
                    case.start();
                    make(case.copy(), "a3", "3\n");
                },
                false,
            ),
            (
                "a note from before",
                |case, _| {
                    case.land();
                    case.change_note(|note| note.landed.as_mut().unwrap().first = false);
                    make(case.copy(), "a3", "3\n");
                },
                false,
            ),
            (
                "a commit of the owner that is delivered and not merged",
                |case, owners| case.change_note(|note| note.offers = vec![owners.into()]),
                false,
            ),
            (
                "a full note",
                |case, _| {
                    let many = vec![case.meta().base_commit; crate::handover::MAX_GIVEN];
                    case.change_note(|note| note.given = many);
                },
                false,
            ),
            (
                "a full list of the commits that Sandyard has made",
                |case, _| {
                    let many = (0..MAX_TAKEN_OVER).map(|n| format!("{n:040x}"));
                    case.change_note(|note| note.taken_over = many.collect());
                },
                false,
            ),
        ];
        for (name, agent, comes) in cases {
            println!("{name}");
            let case = Case::new();
            let base = case.head();
            let owners = make(&case.owner, "before", "1\n");
            case.start();
            make(case.copy(), "a1", "1\n");
            agent(&case, &owners);
            if name == "a full note" {
                // A landing forgets what is in the new base.
                let given = case.meta().given;
                case.land();
                case.change_note(|note| note.given = given);
            } else {
                case.land();
            }
            case.go_back(&base, None);
            match comes {
                true => drop(case.comes_back(&["a1"], 1)),
                false => drop(case.stays_away()),
            }
        }
    }

    /// The owner has only changed the landing itself. Nothing of it is gone.
    #[test]
    fn an_amend_or_a_squash_of_the_landing_brings_nothing_back() {
        for squash in [false, true] {
            let case = Case::new();
            make(case.copy(), "a1", "1\n");
            // One change takes another one back, so each alone is not on the branch any more.
            make(case.copy(), "a2", "2\n");
            git(case.copy(), &["rm", "-q", "a2"]);
            make(case.copy(), "a3", "3\n");
            case.land();
            if squash {
                git(&case.owner, &["reset", "-q", "--soft", "HEAD~3"]);
                git(&case.owner, &["commit", "-qm", "Both"]);
            } else {
                case.change(Change::Rewrite("Again"));
            }
            case.stays_away();
        }
    }

    /// Sandyard's own commit holds the owner's version of a protected file.
    #[test]
    fn the_commit_for_the_protected_files_does_not_come_back() {
        let mut case = Case::new();
        let base = case.head();
        make(&case.owner, ".mcp.json", "owner\n");
        make(&case.owner, "file", "owner\n");
        fs::write(case.copy().join("file"), "open\n").unwrap();
        case.spec.resolve = true;
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None);
        assert!(news.contains("Take over the protected files"), "{news}");
        case.spec.resolve = false;
        git(case.copy(), &["checkout", "-q", "file"]);
        make(case.copy(), "a1", "1\n");
        case.go_back(&base, None);
        assert_eq!(case.meta().taken_over.len(), 1);
        case.land();
        assert!(case.owner.join(".mcp.json").exists(), "the control");
        case.go_back(&base, Some("other"));
        case.comes_back(&["a1"], 1);
        assert!(!case.copy().join(".mcp.json").exists());
    }

    /// A file that Git ignores is in the way of the owner's present commit. It stays, in the old copy.
    #[test]
    fn an_ignored_file_is_never_overwritten() {
        let case = Case::new();
        let base = case.head();
        make(case.copy(), "a1", "1\n");
        case.land();
        fs::write(case.copy().join("mine.log"), "agent\n").unwrap();
        case.go_back(&base, Some("mine.log"));
        case.stays_away();
        let kept = case.store().join("000001/mine.log");
        assert_eq!(fs::read_to_string(kept).unwrap(), "agent\n");
    }

    /// A start opens these in the new copy or before it, and Git would wait at each.
    #[test]
    fn a_pipe_among_the_files_is_named_before_git_opens_it() {
        for change in [None, Some(CHANGES[0]), Some(CHANGES[1])] {
            for place in [".gitignore", ".gitattributes", ".mailmap", "new/.gitignore"] {
                let case = Case::new();
                case.leave(What::Ignored);
                match change {
                    Some(change) => case.change(change),
                    None => drop(make(&case.owner, "late", "new\n")),
                }
                let before = case.meta();
                let trap = Trap::at(case.copy().join(place));
                let (news, refusal) = case.start_until(None);
                let e = refusal.unwrap_or_else(|| panic!("{place} {change:?}: {news}"));
                assert!(!trap.remove(), "{place} {change:?}: {e:?}");
                let said = format!("{} {}", e.message, e.hint.unwrap_or_default());
                let words = format!("\"{place}\" is a pipe and no file");
                assert!(said.contains(&words), "{change:?}: {said}");
                if change.is_none() {
                    // The place in the copy, and not in a new one that is gone by now.
                    let way = shell_name(case.copy().join(place).as_os_str().as_bytes());
                    assert!(
                        said.contains(&format!("Look at {way} in the agent's copy")),
                        "{said}"
                    );
                    assert!(!said.contains("rm -- "), "{said}");
                }
                assert_eq!(case.meta().base_commit, before.base_commit);
                case.is_tidy();
                if place != ".gitignore" {
                    case.start();
                }
            }
        }
    }

    /// The look for pipes is over by then, so this one is hidden from it. The names of the commits come out
    /// without the file that can give other names to their authors.
    #[test]
    fn a_list_of_taken_back_commits_needs_no_mailmap() {
        let mut case = Case::new();
        let copy = case.copy().to_owned();
        // The agent has two commits of the owner, neither after the other, and the owner has none of them.
        git(&copy, &["switch", "-qc", "side"]);
        let one = make(&copy, "one", "1\n");
        git(&copy, &["switch", "-q", "main"]);
        let two = make(&copy, "two", "2\n");
        git(&copy, &["merge", "-q", "--no-edit", "side"]);
        case.change_note(|note| {
            note.base_commit = two.clone();
            note.given = vec![one.clone()];
        });
        make(&case.owner, "new", "new\n");
        case.spec.resolve = true;

        let scratch = case.owner.with_file_name("scratch");
        fs::create_dir_all(&scratch).unwrap();
        // The new copy moves to the place of the old one, so the trap has a name of its own.
        let trap = Trap::at(case.owner.with_file_name("trap"));
        let mailmap = next_to(&case.spec.layout, SWAP).join(".mailmap");
        let place = case.owner.with_file_name("trap");
        let mut after = |step| {
            if step == Step::Merged {
                fs::hard_link(&place, &mailmap).unwrap();
            }
            Ok(())
        };
        let mut news = String::new();
        update_copy(&case.spec, &scratch, &mut after, &mut |text| news += text).unwrap();
        assert!(copy.join(".mailmap").symlink_metadata().is_ok());
        assert!(news.contains("which you have taken back:"), "{news}");
        assert!(news.contains(&one) && news.contains(&two), "{news}");
        assert!(!trap.remove(), "{news}");
    }

    /// The walk over the files ends at a folder that is too deep. Git would go on to the pipe behind it.
    #[test]
    fn a_pipe_behind_a_folder_that_is_too_deep_holds_nobody_up() {
        let _alone = crate::work::tests::one_deep_test();
        let case = Case::new();
        fs::create_dir_all(case.copy().join("a/".repeat(crate::work::MAX_DEPTH + 2))).unwrap();
        let trap = Trap::at(case.copy().join("z/.gitignore"));
        let e = case.try_look().unwrap_err();
        assert!(!trap.remove(), "{e:?}");
        let words = ["The folders are too deep.", "is a pipe and no file"];
        assert!(words.iter().any(|w| e.message.contains(w)), "{e:?}");
        // The control: without the deep folder the same look goes through.
        fs::remove_dir_all(case.copy().join("a")).unwrap();
        case.try_look().unwrap();
    }

    /// The agent has left its branch, or taken the commits out of it. Then it has decided.
    #[test]
    fn an_agent_that_has_moved_away_does_not_get_them_back() {
        for script in [
            &["switch", "-qc", "own"][..],
            &["reset", "-q", "--hard", "HEAD~"],
        ] {
            let case = Case::new();
            let base = case.head();
            make(case.copy(), "a1", "1\n");
            case.land();
            git(case.copy(), script);
            case.go_back(&base, Some("other"));
            case.stays_away();
        }
    }

    /// A start that ends at any step leaves one whole copy, and the next one finishes.
    #[test]
    fn an_end_at_each_step_loses_no_landed_commit() {
        for step in [Step::Duplicated, Step::Merged, Step::Exchanged, Step::Noted] {
            let case = Case::new();
            let base = case.head();
            make(&case.owner, "before", "1\n");
            case.start();
            make(case.copy(), "a1", "1\n");
            case.land();
            case.go_back(&base, None);
            let (news, refusal) = case.start_until(Some((End::Kill, step)));
            assert!(refusal.is_some());
            let exchanged = matches!(step, Step::Exchanged | Step::Noted);
            assert_eq!(news.contains("still has 1 commit"), exchanged, "{step:?}");
            let (news, refusal) = case.start_until(None);
            assert_eq!(refusal, None);
            assert_eq!(news.contains("still has 1 commit"), !exchanged, "{step:?}");
            assert_eq!(case.on_top(), ["a1"], "{step:?}");
            assert_eq!(case.meta().base_commit, base);
            case.is_tidy();
        }
    }

    // ------------------------------------------------------------ the way back, with real commands

    /// A yard with a first copy of `owner`, under `root`.
    pub(crate) fn make_yard(
        root: &Path,
        owner: &Path,
    ) -> (SandyardPaths, ProjectIdentity, YardLayout, YardLock) {
        let paths = SandyardPaths::with_base(root);
        let project = yards::identify_project(owner).unwrap();
        let (stage, lock) = yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = yards::finalize_staging_yard(&stage).unwrap();
        create_initial_copy(&project, &layout.copy_dir, &layout.copy_meta_file).unwrap();
        (paths, project, layout, lock)
    }

    pub(crate) fn build_spec(
        paths: SandyardPaths,
        project: ProjectIdentity,
        layout: YardLayout,
        resolve: bool,
    ) -> SupervisorStartSpec {
        let run_id = RunId::new("run-1").unwrap();
        SupervisorStartSpec {
            access: Default::default(),
            read_only: vec![],
            env: vec![],
            project,
            layout,
            effective_rules: EffectiveRules {
                rules: Default::default(),
                preset: None,
                checksum_sha256: String::new(),
            },
            preset: None,
            command: vec!["true".into()],
            mode: RunMode::Unattended,
            has_tty: false,
            resolve,
            resolve_command: "sandyard run --resolve".into(),
            place: Default::default(),
            live: false,
            socket_path: paths.run_socket_path(&run_id),
            run_id,
            paths,
        }
    }

    /// `sandyard diff`, as the command records it.
    pub(crate) fn diff_and_record(layout: &YardLayout, lock: &YardLock) -> ReviewReport {
        let limits = YardLimits::default();
        let no_walls = crate::work::tests::no_walls();
        let outcome =
            crate::handover::handover_outcome_for_test(layout, lock, &limits, &no_walls).unwrap();
        let crate::handover::HandoverOutcome::Ready(handover) = outcome else {
            panic!("expected Ready handover, got {outcome:?}");
        };
        let mut out = Vec::new();
        crate::report::show_and_record(&layout.copy_meta_file, &handover, &mut out).unwrap()
    }

    /// A start as far as the copy goes, with what the owner hears.
    pub(crate) fn run_update(spec: &SupervisorStartSpec, scratch: &Path) -> SandyardResult<String> {
        finish_exchange(&spec.layout).unwrap();
        fs::create_dir_all(scratch).unwrap();
        let mut news = String::new();
        update_copy(spec, scratch, &mut |_| Ok(()), &mut |text| news += text)?;
        Ok(news)
    }

    /// Finding 6 (`src/land.rs:991-996`): taking back a second landing (`first: false`) to its base
    /// via `only_landed_is_gone` erases `first: false`, so re-landing sets `first: true` and breaks
    /// `taken_away` / `bring_back` on a later deeper reset/rebase.
    #[test]
    fn a_second_landing_taken_back_and_landed_again_is_no_first_one() {
        let case = Case::new();
        let owner: PathBuf = case.spec.project.worktree_root.clone();
        let paths = case.spec.paths.clone();
        let layout = case.spec.layout.clone();
        let scratch = owner.with_file_name("scratch");
        let b0 = git(&owner, &["rev-parse", "HEAD"]);

        // 1. Yard 1 commits A1, diffs, lands (first landing: B0..A1, first = true).
        fs::write(layout.copy_dir.join("a1.txt"), "one\n").unwrap();
        git(&layout.copy_dir, &["add", "a1.txt"]);
        git(&layout.copy_dir, &["commit", "-qm", "A1"]);
        diff_and_record(&layout, &case.lock);
        yards::tests::release(case.lock);
        land::run_land_command(&paths, Some(&owner), Some(&layout.yard_id)).unwrap();
        let a1 = git(&owner, &["rev-parse", "HEAD"]);

        // 2. Owner (or Yard 2) advances main to O1, then updates Yard 1.
        fs::write(owner.join("o1.txt"), "owner\n").unwrap();
        git(&owner, &["add", "o1.txt"]);
        git(&owner, &["commit", "-qm", "O1"]);
        let o1 = git(&owner, &["rev-parse", "HEAD"]);
        run_update(&case.spec, &scratch).unwrap();

        // 3. Yard 1 commits A2, diffs, lands (second landing: O1..A2, first = false).
        fs::write(layout.copy_dir.join("a2.txt"), "two\n").unwrap();
        git(&layout.copy_dir, &["add", "a2.txt"]);
        git(&layout.copy_dir, &["commit", "-qm", "A2"]);
        {
            let (_l, lock) =
                yards::lock_existing_yard(&paths, &case.spec.project, None, Some(&layout.yard_id))
                    .unwrap();
            diff_and_record(&layout, &lock);
        }
        land::run_land_command(&paths, Some(&owner), Some(&layout.yard_id)).unwrap();
        let meta_after_second = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        assert!(!meta_after_second.landed.as_ref().unwrap().first);

        // 4. Owner takes A2 back to O1 and runs Yard 1 (`keep_landed` calls `only_landed_is_gone`).
        git(&owner, &["reset", "-q", "--hard", &o1]);
        run_update(&case.spec, &scratch).unwrap();

        // 5. Owner re-diffs and re-lands A2.
        {
            let (_l, lock) =
                yards::lock_existing_yard(&paths, &case.spec.project, None, Some(&layout.yard_id))
                    .unwrap();
            diff_and_record(&layout, &lock);
        }
        land::run_land_command(&paths, Some(&owner), Some(&layout.yard_id)).unwrap();
        let meta_relanded = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();

        // 6. Owner resets deeper to B0 (losing Yard 1's earlier landing A1 as well as O1 and A2)
        // and runs Yard 1: should NOT replay only A2 via `bring_back` while dropping A1 as "other commits".
        git(&owner, &["reset", "-q", "--hard", &b0]);
        let taken = land::taken_away(&meta_relanded, &b0).unwrap();
        let news = run_update(&case.spec, &scratch);
        assert!(
            !meta_relanded.landed.as_ref().unwrap().first && taken.is_none(),
            "re-landing after taking back a second landing erased `first = false` (a1={a1}):\n\
             landed={:?}\ntaken_away={taken:?}\nupdate_news={news:?}",
            meta_relanded.landed
        );
    }

    /// A protected file is as Sandyard wrote it when it is what Git writes for its commit, with the
    /// attributes of that commit: not with those of the owner's folder now, which can have changed since,
    /// or have an edit that is not committed.
    #[test]
    fn protected_files_are_compared_with_the_attributes_of_their_commit() {
        // Enable WITHOUT_WALLS on this thread via Case::new().
        let _init_no_walls = Case::new();
        let mut failures = Vec::new();

        // Subcase A: 100% clean repo + clean copy, `.gitattributes` changes *.toml from eol=crlf to eol=lf.
        {
            let dir = tempfile::tempdir_in("target").unwrap();
            let root = dir.path().canonicalize().unwrap();
            let owner = root.join("owner");
            fs::create_dir(&owner).unwrap();
            git(&owner, &["init", "-q", "--template=", "-b", "main"]);
            fs::write(owner.join(".gitattributes"), "*.toml text eol=crlf\n").unwrap();
            fs::write(owner.join(".sandyard.toml"), "# settings\n").unwrap();
            git(&owner, &["add", "."]);
            git(&owner, &["commit", "-qm", "base with crlf"]);

            let (paths, project, layout, _lock) = make_yard(&root, &owner);
            // Copy checked out `.sandyard.toml` with CRLF; agent never touched it.
            assert_eq!(
                fs::read(layout.copy_dir.join(".sandyard.toml")).unwrap(),
                b"# settings\r\n"
            );

            // Owner switches `.gitattributes` to LF and commits. Both repos are 100% clean.
            fs::write(owner.join(".gitattributes"), "*.toml text eol=lf\n").unwrap();
            git(&owner, &["add", ".gitattributes"]);
            git(&owner, &["commit", "-qm", "switch to lf"]);
            assert_eq!(git(&owner, &["status", "--porcelain=v1"]), "");
            assert_eq!(git(&layout.copy_dir, &["status", "--porcelain=v1"]), "");

            let scratch = root.join("scratch");
            for resolve in [false, true] {
                let spec = build_spec(paths.clone(), project.clone(), layout.clone(), resolve);
                if let Err(err) = run_update(&spec, &scratch) {
                    failures.push(format!(
                        "Subcase A (clean .gitattributes change, resolve={resolve}): {err:?}"
                    ));
                }
            }
        }

        // Subcase B: owner commits `.mcp.json` under committed `eol=crlf`, then edits `.gitattributes`
        // locally (uncommitted) to `eol=lf`.
        {
            let dir = tempfile::tempdir_in("target").unwrap();
            let root = dir.path().canonicalize().unwrap();
            let owner = root.join("owner");
            fs::create_dir(&owner).unwrap();
            git(&owner, &["init", "-q", "--template=", "-b", "main"]);
            fs::write(owner.join(".gitattributes"), "*.json text eol=crlf\n").unwrap();
            fs::write(owner.join(".mcp.json"), "{\"v\":1}\n").unwrap();
            git(&owner, &["add", "."]);
            git(&owner, &["commit", "-qm", "base"]);

            let (paths, project, layout, _lock) = make_yard(&root, &owner);

            fs::write(owner.join(".mcp.json"), "{\"v\":2}\n").unwrap();
            git(&owner, &["add", ".mcp.json"]);
            git(&owner, &["commit", "-qm", "update mcp"]);
            // Uncommitted local edit to .gitattributes in owner's worktree:
            fs::write(owner.join(".gitattributes"), "*.json text eol=lf\n").unwrap();

            let scratch = root.join("scratch");
            let spec = build_spec(paths, project, layout, false);
            if let Err(err) = run_update(&spec, &scratch) {
                failures.push(format!(
                    "Subcase B (uncommitted .gitattributes edit, .mcp.json): {err:?}"
                ));
            }
        }

        assert!(
            failures.is_empty(),
            "protected-file checks failed across .gitattributes changes:\n{}",
            failures.join("\n")
        );
    }

    fn prepare_placeholders_for(case: &Case, preset: Option<&PresetSpec>) {
        let protected = crate::wall::protected_paths_for_run(preset).unwrap();
        let copy_dir = open_checked_dir(
            case.copy().parent().unwrap(),
            Path::new(case.copy().file_name().unwrap()),
        )
        .unwrap();
        let yard_home = open_checked_dir(
            case.spec.layout.yard_home.parent().unwrap(),
            Path::new(case.spec.layout.yard_home.file_name().unwrap()),
        )
        .unwrap();
        crate::wall::prepare_placeholders_with_git_route(&copy_dir, &yard_home, &protected, None)
            .unwrap();
    }

    #[test]
    fn omp_preset_placeholder_does_not_block_owner_adding_agents_md() {
        let mut case = Case::new();
        let omp = crate::presets::omp::preset().unwrap();
        prepare_placeholders_for(&case, Some(&omp));
        case.spec.preset = Some(omp);
        case.spec.effective_rules.preset = Some(PresetKind::Omp);
        assert_eq!(
            fs::metadata(case.copy().join("AGENTS.md")).unwrap().len(),
            0
        );
        assert_eq!(
            fs::metadata(case.copy().join(".mcp.json")).unwrap().len(),
            0
        );

        // Positive control: a base-protected placeholder (.mcp.json) merges cleanly.
        make(&case.owner, ".mcp.json", "{\"ok\":true}\n");
        case.start();
        assert_eq!(
            fs::read_to_string(case.copy().join(".mcp.json")).unwrap(),
            "{\"ok\":true}\n"
        );

        // Owner commits AGENTS.md (an OMP copy-protected path) and runs `sandyard run omp` again.
        make(&case.owner, "AGENTS.md", "# Project instructions\n");
        let (news, refusal) = case.start_until(None);
        assert_eq!(
            refusal, None,
            "OMP placeholder AGENTS.md must not block update_copy: news={news}"
        );
        assert_eq!(
            fs::read_to_string(case.copy().join("AGENTS.md")).unwrap(),
            "# Project instructions\n"
        );
    }

    #[test]
    fn preset_protected_paths_work_across_resolve_and_preset_switches() {
        // 1. `--resolve` with OMP restores and takes over OMP's copy-protected paths.
        let mut case = Case::new();
        let omp = crate::presets::omp::preset().unwrap();
        prepare_placeholders_for(&case, Some(&omp));
        case.spec.preset = Some(omp);
        case.spec.effective_rules.preset = Some(PresetKind::Omp);
        make(case.copy(), "file", "agent\n");
        make(&case.owner, "file", "owner\n");
        make(&case.owner, "AGENTS.md", "# Owner rules\n");
        case.spec.resolve = true;
        let (news, refusal) = case.start_until(None);
        assert_eq!(refusal, None, "{news}");
        assert!(
            news.contains("Take over the protected files of the project")
                && news.contains("AGENTS.md"),
            "{news}"
        );
        assert_eq!(
            fs::read_to_string(case.copy().join("AGENTS.md")).unwrap(),
            "# Owner rules\n"
        );

        // 2. A yard started earlier with OMP (including 0.8/0.9 yards, which also wrote
        // `/AGENTS.md` to `.git/info/exclude`) merges cleanly when next started with another
        // preset (`claude`) or with no preset.
        for next_preset in [Some(crate::presets::claude::preset().unwrap()), None] {
            let mut case = Case::new();
            let omp = crate::presets::omp::preset().unwrap();
            prepare_placeholders_for(&case, Some(&omp));
            case.spec.effective_rules.preset = next_preset.as_ref().map(|p| p.kind);
            case.spec.preset = next_preset;
            make(&case.owner, "AGENTS.md", "# Added later\n");
            case.start();
            assert_eq!(
                fs::read_to_string(case.copy().join("AGENTS.md")).unwrap(),
                "# Added later\n"
            );
        }
    }

    #[test]
    fn only_empty_placeholders_made_by_sandyard_are_cleaned_up() {
        let omp = crate::presets::omp::preset().unwrap();

        // 1-byte file at AGENTS.md stays (even if listed in `.git/info/exclude`).
        let mut one_byte = Case::new();
        prepare_placeholders_for(&one_byte, Some(&omp));
        fs::write(one_byte.copy().join("AGENTS.md"), "x").unwrap();
        one_byte.spec.preset = Some(omp.clone());
        make(&one_byte.owner, "AGENTS.md", "owner\n");
        let (_, err) = one_byte.start_until(None);
        assert_eq!(err.unwrap().kind, RefusalKind::UncommittedWork);
        assert_eq!(fs::read(one_byte.copy().join("AGENTS.md")).unwrap(), b"x");

        // A symlink at AGENTS.md (even pointing to a 0-byte target) stays.
        let mut link_case = Case::new();
        prepare_placeholders_for(&link_case, Some(&omp));
        fs::remove_file(link_case.copy().join("AGENTS.md")).unwrap();
        fs::write(link_case.copy().join("empty-target"), "").unwrap();
        std::os::unix::fs::symlink("empty-target", link_case.copy().join("AGENTS.md")).unwrap();
        link_case.spec.preset = Some(omp.clone());
        make(&link_case.owner, "AGENTS.md", "owner\n");
        let (_, err) = link_case.start_until(None);
        assert_eq!(err.unwrap().kind, RefusalKind::UncommittedWork);
        assert!(
            link_case
                .copy()
                .join("AGENTS.md")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // An empty untracked AGENTS.md created by an agent without Sandyard listing it stays.
        let mut agent_empty = Case::new();
        prepare_placeholders_for(&agent_empty, None);
        fs::write(agent_empty.copy().join("AGENTS.md"), "").unwrap();
        agent_empty.spec.preset = Some(omp.clone());
        make(&agent_empty.owner, "AGENTS.md", "owner\n");
        let (_, err) = agent_empty.start_until(None);
        assert_eq!(err.unwrap().kind, RefusalKind::UncommittedWork);
        assert!(agent_empty.copy().join("AGENTS.md").exists());

        // An empty file committed by the owner stays intact across an unrelated update.
        let mut committed_empty = Case::new();
        make(&committed_empty.owner, "AGENTS.md", "");
        committed_empty.start();
        prepare_placeholders_for(&committed_empty, Some(&omp));
        committed_empty.spec.preset = Some(omp.clone());
        make(&committed_empty.owner, "other.txt", "ok\n");
        committed_empty.start();
        assert_eq!(
            fs::read(committed_empty.copy().join("AGENTS.md")).unwrap(),
            b""
        );

        // An empty file committed by the agent stays intact when not locked by this run.
        let mut agent_committed_empty = Case::new();
        make(agent_committed_empty.copy(), "AGENTS.md", "");
        prepare_placeholders_for(&agent_committed_empty, Some(&omp));
        agent_committed_empty.spec.preset = Some(crate::presets::claude::preset().unwrap());
        make(&agent_committed_empty.owner, "other.txt", "ok\n");
        let (news, refusal) = agent_committed_empty.start_until(None);
        assert_eq!(refusal, None, "{news}");
        assert_eq!(
            fs::read(agent_committed_empty.copy().join("AGENTS.md")).unwrap(),
            b""
        );

        // Non-empty agent-committed AGENTS.md is caught by `check_protected` under OMP.
        let mut agent_committed = Case::new();
        make(agent_committed.copy(), "AGENTS.md", "agent-injected\n");
        agent_committed.spec.preset = Some(omp);
        make(&agent_committed.owner, "other.txt", "ok\n");
        let (_, err) = agent_committed.start_until(None);
        let err = err.expect("agent-committed AGENTS.md must not pass check_protected under OMP");
        assert!(err.message.contains("AGENTS.md"), "{err}");
    }

    #[test]
    fn uncommitted_conflict_with_special_filenames_reports_exact_names() {
        let case = Case::new();
        let tricky: [&[u8]; 5] = [
            b"note\n\tfake.txt",
            b"tab\there.txt",
            b"quote\"here.txt",
            b"-dash.txt",
            b"bad\xff.txt",
        ];
        let write_raw = |dir: &Path, name: &[u8], data: &[u8]| {
            fs::write(dir.join(OsStr::from_bytes(name)), data).unwrap();
        };
        let commit_raw = |dir: &Path, files: &[(&[u8], &[u8])], msg: &str| {
            for (name, data) in files {
                write_raw(dir, name, data);
            }
            git(dir, &["add", "-A"]);
            git(dir, &["commit", "-qm", msg]);
        };

        // 1. Tracked modified files with newline, tab, quote, leading dash, and non-UTF-8 bytes,
        // plus a clean file whose mtime changes without content changes.
        let v1: Vec<(&[u8], &[u8])> = tricky
            .iter()
            .map(|&n| (n, &b"v1\n"[..]))
            .chain(std::iter::once((&b"clean.txt"[..], &b"v1\n"[..])))
            .collect();
        commit_raw(&case.owner, &v1, "v1");
        case.start();

        for name in tricky {
            write_raw(case.copy(), name, b"agent\n");
        }
        // Touch clean.txt with identical bytes so `update-index --refresh` must exclude it.
        write_raw(case.copy(), b"clean.txt", b"v1\n");
        let v2: Vec<(&[u8], &[u8])> = tricky
            .iter()
            .map(|&n| (n, &b"v2\n"[..]))
            .chain(std::iter::once((&b"clean.txt"[..], &b"v2\n"[..])))
            .collect();
        commit_raw(&case.owner, &v2, "v2");

        let (_, err) = case.start_until(None);
        let err = err.expect("tracked special-name conflict must refuse");
        assert_eq!(err.kind, RefusalKind::UncommittedWork);
        for name in tricky {
            let expected = format!("\n  {}", crate::report::quoted_name(name, 300));
            assert!(
                err.message.contains(&expected),
                "missing {expected} in:\n{}",
                err.message
            );
        }
        assert!(
            !err.message.contains("\n  \"fake.txt\""),
            "fabricated separate filename:\n{}",
            err.message
        );
        assert!(
            !err.message.contains("\"clean.txt\""),
            "clean touched file falsely listed:\n{}",
            err.message
        );
        assert_eq!(
            err.message
                .lines()
                .filter(|l| l.starts_with("  \""))
                .count(),
            tricky.len(),
            "{}",
            err.message
        );

        // 2. Untracked colliding files with all five special name forms.
        let case2 = Case::new();
        for name in tricky {
            write_raw(case2.copy(), name, b"agent\n");
        }
        let added: Vec<(&[u8], &[u8])> = tricky.iter().map(|&n| (n, &b"owner\n"[..])).collect();
        commit_raw(&case2.owner, &added, "add");
        let (_, err2) = case2.start_until(None);
        let err2 = err2.expect("untracked special-name conflict must refuse");
        assert_eq!(err2.kind, RefusalKind::UncommittedWork);
        for name in tricky {
            let expected = format!("\n  {}", crate::report::quoted_name(name, 300));
            assert!(
                err2.message.contains(&expected),
                "missing {expected} in:\n{}",
                err2.message
            );
        }
        assert!(
            !err2.message.contains("\n  \"fake.txt\""),
            "fabricated separate filename:\n{}",
            err2.message
        );
        assert_eq!(
            err2.message
                .lines()
                .filter(|l| l.starts_with("  \""))
                .count(),
            tricky.len(),
            "{}",
            err2.message
        );
    }

    #[test]
    fn admit_refuses_only_what_this_yards_preset_protects() {
        let omp_only = ["AGENTS.md", "CLAUDE.md", "mcp.json", "opencode.json"];
        for preset in [
            None,
            Some(PresetKind::Claude),
            Some(PresetKind::Codex),
            Some(PresetKind::Omp),
        ] {
            for name in [
                "notes.txt",
                "AGENTS.md",
                "CLAUDE.md",
                "mcp.json",
                "opencode.json",
            ] {
                let case = Case::new();
                let Case {
                    _folder,
                    owner,
                    spec,
                    lock,
                } = case;
                yards::tests::release(lock);
                let id = spec.layout.yard_dir.join("identity");
                let text = fs::read_to_string(&id).unwrap();
                if let Some(p) = preset {
                    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
                    v["preset"] = serde_json::to_value(p).unwrap();
                    fs::write(&id, v.to_string()).unwrap();
                }
                assert_eq!(yards::preset_of(&spec.layout).unwrap(), preset, "{text}");
                fs::write(owner.join(name), "mine\n").unwrap();
                let res = crate::admit::run_admit_command(
                    &spec.paths,
                    &owner.join(name),
                    Some(&owner),
                    None,
                );
                let copy_file = spec.layout.copy_dir.join(name);
                if preset == Some(PresetKind::Omp) && omp_only.contains(&name) {
                    let err = res.expect_err(&format!("OMP yard must refuse {name}"));
                    assert_eq!(err.kind, RefusalKind::ProtectedPathOverlap, "{err}");
                    assert!(!copy_file.exists(), "OMP yard wrote {name} into copy");
                } else {
                    res.unwrap_or_else(|e| panic!("preset {preset:?} must admit {name}: {e}"));
                    assert_eq!(
                        fs::read_to_string(&copy_file).unwrap(),
                        "mine\n",
                        "preset {preset:?} did not copy {name}"
                    );
                }
            }
        }

        // A yard whose identity cannot be read (damaged JSON / unknown preset) fails closed
        // and admits nothing into the copy.
        let case = Case::new();
        let Case {
            _folder,
            owner,
            spec,
            lock,
        } = case;
        yards::tests::release(lock);
        fs::write(
            spec.layout.yard_dir.join("identity"),
            r#"{"project":"/x","preset":"unknown-preset"}"#,
        )
        .unwrap();
        fs::write(owner.join("notes.txt"), "mine\n").unwrap();
        let err = crate::admit::run_admit_command(
            &spec.paths,
            &owner.join("notes.txt"),
            Some(&owner),
            Some(&spec.layout.yard_id),
        )
        .expect_err("unreadable yard identity must refuse admit");
        assert!(
            !spec.layout.copy_dir.join("notes.txt").exists(),
            "unreadable yard identity must not write into copy: {err}"
        );
    }

    #[test]
    fn git_failure_for_another_reason_shows_real_error_without_blaming_agent() {
        let case = Case::new();
        make(&case.owner, "zdir/old", "1\n");
        case.start();
        assert!(git(case.copy(), &["status", "--porcelain"]).is_empty());

        let dir = case.copy().join("zdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        make(&case.owner, "a-new.txt", "a\n");
        make(&case.owner, "file", "two\n");
        make(&case.owner, "zdir/new", "z\n");
        let (_, err) = case.start_until(None);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let err = err.expect("unwritable folder in copy must fail merge");
        assert!(
            err.message
                .contains("Git could not merge your new commits into the copy."),
            "{err}"
        );
        assert!(
            err.message.contains("Permission denied") && err.message.contains("zdir/new"),
            "real Git error must be shown:\n{err}"
        );
        assert!(
            !err.message.contains("changed or made, and not committed"),
            "must not blame the agent:\n{err}"
        );
        assert!(
            !err.message.contains("a-new.txt") && !err.message.contains("\"file\""),
            "must not name partially written files:\n{err}"
        );

        // Positive control: once zdir is writable again, the same update succeeds cleanly.
        let (_, ok) = case.start_until(None);
        assert!(ok.is_none(), "expected merge to succeed: {ok:?}");
        assert_eq!(
            fs::read_to_string(case.copy().join("zdir/new")).unwrap(),
            "z\n"
        );
        assert_eq!(
            fs::read_to_string(case.copy().join("a-new.txt")).unwrap(),
            "a\n"
        );
    }
}
