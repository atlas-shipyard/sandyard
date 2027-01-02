//! Whether the owner's branches and tags still hold what the look has counted as theirs, when a yard
//! loses its name. For `delete`, `prune --yes` and `run --rm` alike.
//!
//! **The look says what it has counted.** It gives out every commit that it took for one of the owner's
//! because a branch or a tag had it: a landing, the reviewed commits that the owner's branch has without
//! a note, and what the owner has given or delivered. Nothing here decides that again.
//!
//! **The long part is outside the lock of all yards.** With the lock of the yard, and as much time as
//! the look has, [`find`] names for each commit one branch or tag that holds it, with the commit that it
//! points to: first the branch of the copy, then any other. One branch or tag has one value: when the
//! search sees it at another commit for a second claim, it has moved. Under the lock of all yards
//! [`Found::compare`] only asks whether each of these still points to that same commit, once for each
//! repository and within one time for all. That does not grow with the size of the project. After a
//! change the search begins again, at most twice.
//!
//! **A delivery that no branch or tag holds** goes with the yard only while the owner's repository
//! still has the commit itself. Otherwise the yard has the last copy, and stays.
//!
//! **One gap stays.** Nobody locks the owner's Git, so a change between the comparison and the rename
//! is not seen.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::safe_git::SafeGit;
use crate::types::{CopyMetadata, RecordedPlace, Refusal, RefusalKind, SandyardResult};

/// The search begins so many times in all.
pub(crate) const TRIES: usize = 3;
/// All questions under the lock of all yards together. Another command waits 2 s for that lock.
pub(crate) const COMPARE_TIME: Duration = Duration::from_millis(1500);
const FORMAT: &str = "--format=%(objectname):%(refname)";
/// Only [`in_time`] says this.
const LATE: &str = "The time for this question is up.";

/// The commits of one copy that its look has counted as the owner's, because a branch or a tag had them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Owned {
    /// Landed from the copy, also without a note.
    pub(crate) landed: Vec<String>,
    /// Given to the copy or delivered with `sync`.
    pub(crate) delivered: Vec<String>,
    /// The copy did not say which of the deliveries it has. One of them can be the last copy.
    #[serde(default)]
    pub(crate) unknown: bool,
    /// Those of `delivered` that the look has named already, because no branch or tag held them.
    #[serde(default)]
    pub(crate) named: Vec<String>,
}

/// One commit that a branch or a tag of the owner must still hold.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Claim {
    pub(crate) place: RecordedPlace,
    /// The branch of the copy, which is asked first.
    pub(crate) branch: String,
    pub(crate) commit: String,
    pub(crate) landed: bool,
    /// Delivered with `sync`, and not only given.
    pub(crate) offered: bool,
    /// The look has named it already.
    pub(crate) named: bool,
}

impl Claim {
    /// What the look at the copy with this note has counted. Refuses what is no commit number.
    pub(crate) fn all(meta: &CopyMetadata, owned: &Owned) -> SandyardResult<Vec<Self>> {
        if owned.unknown {
            return Err(Refusal::with_code(
                RefusalKind::UnlandedCommits,
                "work-unknown",
                "Git did not say which of the commits that you had given to this yard are in its \
                 copy, and one of them can be its last copy. Nothing was deleted.",
            ));
        }
        let one = |commit: &String, landed| {
            if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Refusal::new(
                    RefusalKind::GitFailed,
                    "The look named no commit number. Nothing was deleted.",
                ));
            }
            Ok(Self {
                place: meta.place.clone(),
                branch: meta.branch.clone(),
                commit: commit.clone(),
                landed,
                offered: meta.offers.contains(commit),
                named: owned.named.contains(commit),
            })
        };
        let landed = owned.landed.iter().map(|commit| one(commit, true));
        let delivered = owned.delivered.iter().map(|commit| one(commit, false));
        landed.chain(delivered).collect()
    }
}

/// What a yard that goes needs: the commits, and the time for the search.
pub(crate) struct Held {
    pub(crate) claims: Vec<Claim>,
    pub(crate) until: Instant,
    /// What a `delete` lets go: deliveries that the owner's repository still has.
    pub(crate) gone: Vec<Claim>,
    /// Whether a delivery that has gone keeps the yard, as for `prune` and `run --rm`.
    pub(crate) keeps_deliveries: bool,
    /// After a refusal of [`Self::find`]: the claims that made it, by their place in `claims`.
    pub(crate) blocked: Vec<usize>,
}

impl Held {
    pub(crate) fn new(claims: Vec<Claim>, until: Instant, keeps_deliveries: bool) -> Self {
        Self {
            claims,
            until,
            gone: vec![],
            keeps_deliveries,
            blocked: vec![],
        }
    }

    /// The search outside the lock of all yards. Refuses when a landing has gone, a delivery that
    /// keeps the yard, or the last copy of a delivery, and when the search took too long.
    pub(crate) fn find(&mut self) -> SandyardResult<Found> {
        self.blocked.clear();
        let found = match find_indexed(&self.claims, self.until) {
            Ok(found) => found,
            Err((blocked, e)) => {
                self.blocked = blocked;
                return Err(e);
            }
        };
        #[cfg(test)]
        AFTER_FINDING.with_borrow_mut(|work| work.iter_mut().for_each(|work| work()));
        let landed: Vec<_> = found.gone.iter().filter(|(c, _)| c.landed).collect();
        let mut mark = |claim: &Claim| {
            for (i, c) in self.claims.iter().enumerate() {
                if c == claim && !self.blocked.contains(&i) {
                    self.blocked.push(i);
                }
            }
        };
        for (claim, _) in &landed {
            mark(claim);
        }
        let mut first_last_copy = None;
        for (claim, there) in &found.gone {
            if let Err(e) = last_copy(claim, there) {
                mark(claim);
                first_last_copy = first_last_copy.or(Some(e));
            }
        }
        if self.keeps_deliveries {
            for (claim, _) in &found.gone {
                mark(claim);
            }
        }
        if !landed.is_empty() {
            let commits = short(landed.iter().map(|(c, _)| c));
            return Err(Refusal::new(
                RefusalKind::UnlandedCommits,
                format!(
                    "Your branches and tags lost commits that had landed from this yard while \
                     Sandyard looked for work in it: {commits}. Nothing was deleted."
                ),
            ));
        }
        if let Some(e) = first_last_copy {
            return Err(e);
        }
        if self.keeps_deliveries && !found.gone.is_empty() {
            let commits = short(found.gone.iter().map(|(c, _)| c));
            return Err(Refusal::new(
                RefusalKind::UnlandedCommits,
                format!(
                    "Your branches and tags lost commits that you had given to this yard while \
                     Sandyard looked for work in it: {commits}. Nothing was deleted."
                ),
            ));
        }
        for (claim, _) in &found.gone {
            if !self.gone.contains(claim) {
                self.gone.push(claim.clone());
            }
        }
        Ok(found)
    }
}

fn short<'a>(claims: impl Iterator<Item = &'a Claim>) -> String {
    let short: Vec<_> = claims.map(|c| &c.commit[..12]).collect();
    short.join(", ")
}

/// Whether the owner's repository still has a delivery that no branch or tag holds. Refuses when it
/// does not, or when nobody knows: then the yard can have the last copy.
fn last_copy(claim: &Claim, there: &Result<bool, Refusal>) -> SandyardResult<()> {
    let commit = &claim.commit;
    let message = match there {
        Ok(true) => return Ok(()),
        Ok(false) => format!(
            "The yard can hold the last copy of the commit {commit}, which you had given to it: no \
             branch or tag of yours has it any more, and your project does not have it either. \
             Nothing was deleted."
        ),
        Err(e) => format!(
            "No branch or tag of yours has the commit {commit} any more, which you had given to \
             this yard, and Sandyard cannot tell whether your project still has it: {} Nothing \
             was deleted.",
            crate::delete::reason(e)
        ),
    };
    let hint = "Sandyard has no command yet that takes such a commit out of a yard. If you do not need \
                it any more, delete the yard all the same.";
    Err(Refusal::new(RefusalKind::UnlandedCommits, message).with_hint(hint))
}

/// Branches and tags by their full names, with what they point to.
type Refs = BTreeMap<Vec<u8>, Vec<u8>>;

/// The branches and tags that hold the commits, with what each pointed to.
#[derive(Debug, Default)]
pub(crate) struct Found {
    /// By the common Git folder: the place to ask there, and its branches and tags.
    witnesses: BTreeMap<PathBuf, (RecordedPlace, Refs)>,
    /// What no branch and no tag holds any more, with whether the owner's repository still has it.
    gone: Vec<(Claim, Result<bool, Refusal>)>,
    /// One branch or tag had two values in this search.
    pub(crate) moved: bool,
}

/// What the comparison under the lock of all yards says.
#[derive(Debug)]
pub(crate) enum Answer {
    Same,
    /// A branch or tag points elsewhere now.
    Moved,
    /// Git did not answer in time in this folder of the owner.
    Late(PathBuf),
    /// Git or Sandyard refused, with its own reason.
    Refused(Refusal),
}

#[cfg(test)]
thread_local! {
    /// Runs after the search for each claim.
    pub(crate) static AFTER_CLAIM: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Runs after each search, before the lock of all yards.
    pub(crate) static AFTER_FINDING: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// How many searches have begun.
    pub(crate) static SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many branches and tags, and how many repositories, the last comparison has read.
    pub(crate) static COMPARED: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// The check for every Git of one step, which ends it when the time is up.
fn in_time(until: Instant) -> impl Fn() -> SandyardResult<()> {
    move || match Instant::now() < until {
        true => Ok(()),
        false => Err(Refusal::new(RefusalKind::GitFailed, LATE)),
    }
}

fn is_late(e: &Refusal) -> bool {
    e.message == LATE
}

/// The same Git for every question: it ends at `until`, by [`in_time`], and not by its own limit.
fn git<'a>(
    place: &'a RecordedPlace,
    until: Instant,
    check: &'a dyn Fn() -> SandyardResult<()>,
) -> SafeGit<'a> {
    let limit = until.saturating_duration_since(Instant::now()) + Duration::from_secs(1);
    SafeGit::owner(place).time_limit(limit).check(check)
}

/// Each branch or tag with what it points to, of those that `patterns` name and that hold `contains`.
/// `None` when Git answers that it cannot, for example because it does not have the commit.
fn refs(
    git: SafeGit,
    patterns: &[&OsStr],
    contains: Option<&str>,
    count: bool,
) -> SandyardResult<Option<Refs>> {
    let contains = contains.map(|commit| format!("--contains={commit}"));
    let git = git.args(["for-each-ref", FORMAT]);
    let git = git.args(count.then_some("--count=1")).args(contains);
    let answer = git.args(["--"]).args(patterns).run()?;
    if answer.status_code != 0 {
        return Ok(None);
    }
    let lines = answer
        .stdout
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty());
    let mut all = BTreeMap::new();
    for line in lines {
        let Some(at) = line.iter().position(|b| *b == b':') else {
            return Ok(None);
        };
        all.insert(line[at + 1..].to_vec(), line[..at].to_vec());
    }
    Ok(Some(all))
}

/// Whether the owner's repository has the commit. Only the end of the time is no answer.
fn has(git: SafeGit, commit: &str) -> SandyardResult<Result<bool, Refusal>> {
    let name = format!("{commit}^{{commit}}");
    match git.args(["rev-parse", "-q", "--verify", &name]).run() {
        Ok(answer) if answer.status_code == 0 => Ok(Ok(true)),
        Ok(answer) if answer.status_code == 1 => Ok(Ok(false)),
        Ok(answer) => Ok(Err(Refusal::new(
            RefusalKind::GitFailed,
            format!(
                "Git answered with status {}: {}",
                answer.status_code,
                escape_untrusted(answer.stderr.trim_ascii(), 300)
            ),
        ))),
        Err(e) if is_late(&e) => Err(e),
        Err(e) => Ok(Err(e)),
    }
}

/// Step one: one witness for each commit, outside the lock of all yards.
#[cfg(test)]
pub(crate) fn find(claims: &[Claim], until: Instant) -> SandyardResult<Found> {
    find_indexed(claims, until).map_err(|(_, e)| e)
}

fn find_indexed(claims: &[Claim], until: Instant) -> Result<Found, (Vec<usize>, Refusal)> {
    #[cfg(test)]
    SEARCHES.set(SEARCHES.get() + 1);
    let check = in_time(until);
    let mut found = Found::default();
    let mut gone = vec![];
    let mut failed_idxs = vec![];
    let mut first_err = None;
    for (idx, claim) in claims.iter().enumerate() {
        let own = OsString::from(format!("refs/heads/{}", claim.branch)).into_vec();
        let ask = || git(&claim.place, until, &check);
        let mine = match refs(
            ask(),
            &[OsStr::from_bytes(&own)],
            Some(&claim.commit),
            false,
        ) {
            Ok(mine) => mine,
            Err(e) if is_late(&e) => return Err((vec![idx], failed(claim)(e))),
            Err(e) => {
                failed_idxs.push(idx);
                first_err = first_err.or(Some(failed(claim)(e)));
                continue;
            }
        };
        let witness = match mine.and_then(|mut all| all.remove_entry(&own)) {
            Some(witness) => Some(witness),
            None => {
                let others = [OsStr::new("refs/heads"), OsStr::new("refs/tags")];
                let any = match refs(ask(), &others, Some(&claim.commit), true) {
                    Ok(any) => any,
                    Err(e) if is_late(&e) => return Err((vec![idx], failed(claim)(e))),
                    Err(e) => {
                        failed_idxs.push(idx);
                        first_err = first_err.or(Some(failed(claim)(e)));
                        continue;
                    }
                };
                any.and_then(|all| all.into_iter().next())
            }
        };
        let Some((name, points)) = witness else {
            gone.push((idx, claim));
            continue;
        };
        let common = claim.place.common_dir.clone();
        let (_, all) =
            (found.witnesses.entry(common)).or_insert_with(|| (claim.place.clone(), Refs::new()));
        match all.get(&name) {
            Some(was) if *was != points => {
                // A move only asks for another search. It hides no claim that has failed already.
                if let Some(err) = first_err {
                    return Err((failed_idxs, err));
                }
                found.moved = true;
                return Ok(found);
            }
            _ => all.insert(name, points),
        };
        #[cfg(test)]
        AFTER_CLAIM.with_borrow_mut(|work| work.iter_mut().for_each(|work| work()));
    }
    for (idx, claim) in gone {
        let there = has(git(&claim.place, until, &check), &claim.commit)
            .map_err(|e| (vec![idx], failed(claim)(e)))?;
        if first_err.is_some() && (claim.landed || last_copy(claim, &there).is_err()) {
            failed_idxs.push(idx);
        }
        found.gone.push((claim.clone(), there));
    }
    if let Some(err) = first_err {
        return Err((failed_idxs, err));
    }
    Ok(found)
}

/// The end of the time, or the refusal of Git or Sandyard with its own kind and advice.
fn failed(claim: &Claim) -> impl Fn(Refusal) -> Refusal + '_ {
    move |mut e| match is_late(&e) {
        true => too_long(claim),
        false => {
            e.message = format!("{} Nothing was deleted.", e.message.trim_end());
            e
        }
    }
}

fn too_long(claim: &Claim) -> Refusal {
    let what = match claim.landed {
        true => "which has landed from this yard",
        false => "which you have given to this yard",
    };
    Refusal::new(
        RefusalKind::GitFailed,
        format!(
            "Git did not say in time which of your branches or tags holds the commit {}, {what}. \
             Nothing was deleted.",
            &claim.commit[..12]
        ),
    )
    .with_hint(
        "Try again when the computer is less busy. `git gc` in your project can make this faster. \
         No other yard waits for this search.",
    )
}

impl Found {
    /// Step two, under the lock of all yards: each repository once, and all of it within
    /// [`COMPARE_TIME`].
    pub(crate) fn compare(&self) -> Answer {
        let until = Instant::now() + COMPARE_TIME;
        let check = in_time(until);
        #[cfg(test)]
        COMPARED.set((
            self.witnesses.values().map(|(_, all)| all.len()).sum(),
            self.witnesses.len(),
        ));
        let late = |place: &RecordedPlace, e: Refusal| match is_late(&e) {
            true => Answer::Late(place.worktree.clone()),
            false => Answer::Refused(e),
        };
        for (place, witnesses) in self.witnesses.values() {
            let names: Vec<_> = witnesses.keys().map(|n| OsStr::from_bytes(n)).collect();
            match refs(git(place, until, &check), &names, None, false) {
                Ok(Some(now)) if witnesses.iter().all(|(n, was)| now.get(n) == Some(was)) => {}
                Ok(_) => return Answer::Moved,
                Err(e) => return late(place, e),
            }
        }
        for (claim, _) in &self.gone {
            match has(git(&claim.place, until, &check), &claim.commit) {
                Ok(there) => match last_copy(claim, &there) {
                    Ok(()) => {}
                    Err(e) => return Answer::Refused(e),
                },
                Err(e) => return late(&claim.place, e),
            }
        }
        Answer::Same
    }
}
