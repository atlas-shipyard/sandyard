//! Export inside both walls, then import only checked objects into a fresh bare repository.
use crate::{
    folders,
    nono::KeptNono,
    offline::{self, invalid},
    printed::here,
    safe_git::{self, Input, SafeGit},
    service,
    types::*,
    work::Eye,
    yards::{self, YardLock},
};

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_BUNDLE: u64 = 256 << 20;
/// `index-pack` adds older files of the owner on which the bundle builds.
const MAX_PACK: u64 = 512 << 20;
const MAX_TREE: u64 = 1 << 30;

/// Writes the bundle into a file without a name, so nothing of it stays when Sandyard is stopped.
fn save(dir: &Path, bundle: impl Read, limit: u64) -> SandyardResult<File> {
    let path = dir.join("commits.bundle");
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(invalid)?;
    fs::remove_file(&path).map_err(invalid)?;
    if std::io::copy(&mut bundle.take(limit + 1), &mut file).map_err(invalid)? > limit {
        return Err(
            invalid("The agent's commits need more than 256 MiB for the handover.")
                .with_hint("Ask the agent to leave large files out of its commits, also out of the earlier ones."),
        );
    }
    file.rewind().map_err(invalid)?;
    Ok(file)
}

fn oid(id: &[u8]) -> SandyardResult<String> {
    if id.len() != 40 || !id.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid("Invalid commit number."));
    }
    String::from_utf8(id.to_vec()).map_err(invalid)
}

fn header(file: &mut File, branch: &str) -> SandyardResult<String> {
    let mut input = BufReader::new((&mut *file).take(65536));
    let mut length = 0;
    let mut tip = None;
    let mut line = vec![];
    loop {
        line.clear();
        length += input.read_until(b'\n', &mut line).map_err(invalid)?;
        if line.pop() != Some(b'\n') {
            return Err(invalid("Incomplete or oversized bundle header."));
        }
        if line.contains(&0) {
            return Err(invalid("NUL in bundle header."));
        }
        if length == line.len() + 1 {
            if line != safe_git::BUNDLE_V2 {
                return Err(invalid("Expected a version 2 bundle."));
            }
        } else if line.is_empty() {
            break;
        } else if let Some(rest) = line.strip_prefix(b"-") {
            if tip.is_some() {
                return Err(invalid("Bundle prerequisite follows the branch."));
            }
            oid(rest.split(|&b| b == b' ').next().unwrap())?;
        } else {
            if tip.is_some() {
                return Err(invalid("Bundle contains multiple branches."));
            }
            let mut parts = line.splitn(2, |&b| b == b' ');
            tip = Some(oid(parts.next().unwrap())?);
            if parts.next() != Some(branch.as_bytes()) {
                return Err(invalid("Unexpected bundle branch."));
            }
        }
    }
    file.seek(SeekFrom::Start(length as u64)).map_err(invalid)?;
    tip.ok_or_else(|| invalid("Bundle has no branch."))
}

fn rewritten(base: &str) -> Refusal {
    invalid(
        "The agent's branch does not have a commit that is already in your project. The agent has \
         rewritten it, or it works on a branch that never got it.",
    )
    .with_hint(format!(
        "Ask the agent to bring its work together with that commit:\n  git merge {base}"
    ))
}

/// So many earlier places of the owner's branch are remembered.
pub(crate) const MAX_GIVEN: usize = 50;

/// The copy has got this commit of the owner, beside the base.
pub(crate) fn remember(meta: &mut CopyMetadata, commit: String) {
    remember_given(meta, commit);
    let base = &meta.base_commit;
    let place = &meta.place;
    // What the base has needs no place here. If the owner's Git does not know a commit any more, it
    // stays.
    let is_in_base = |commit: &String| {
        let more = [
            "rev-list",
            "--count",
            "--max-count=1",
            commit,
            "--not",
            base,
            "--",
        ];
        let more = SafeGit::owner(place).args(more).run();
        more.is_ok_and(|more| more.status_code == 0 && more.stdout == b"0\n")
    };
    meta.given.retain(|commit| !is_in_base(commit));
    limit_given(meta);
}

fn remember_given(meta: &mut CopyMetadata, commit: String) {
    meta.given.retain(|known| *known != commit);
    meta.given.push(commit);
}

// Open offers go first: every handover puts them back into `given`, so dropping one loses
// nothing, while dropping another entry would forget it for good. Only when no entry is an offer
// is the oldest dropped.
pub(crate) fn limit_given(meta: &mut CopyMetadata) {
    while meta.given.len() > MAX_GIVEN {
        let drop = meta
            .given
            .iter()
            .position(|commit| meta.offers.contains(commit))
            .unwrap_or(0);
        meta.given.remove(drop);
    }
}

/// The agent's work continues this commit of the owner now.
pub(crate) fn move_base(meta: &mut CopyMetadata, new: &str) {
    let old = std::mem::replace(&mut meta.base_commit, new.into());
    remember(meta, old);
}

fn number(value: &[u8]) -> SandyardResult<u64> {
    std::str::from_utf8(value.trim_ascii())
        .map_err(invalid)?
        .parse()
        .map_err(invalid)
}

/// Where the owner's branch ends now.
fn owner_tip(meta: &CopyMetadata) -> SandyardResult<String> {
    let branch = format!("refs/heads/{}", meta.branch);
    let found = SafeGit::owner(&meta.place)
        .args(["rev-parse", "-q", "--verify", &branch])
        .run()?;
    if found.status_code != 0 {
        let name = crate::escape::escape_untrusted(meta.branch.as_bytes(), 300);
        let message =
            format!("Your branch \"{name}\" is gone, and the agent's work belongs to it.");
        return Err(Refusal::new(RefusalKind::BranchMoved, message)
            .with_hint("Start the yard again. It says how to go on."));
    }
    oid(found.stdout.trim_ascii())
}

fn not_merged() -> Refusal {
    Refusal::new(
        RefusalKind::BranchMoved,
        "Your branch has moved since the agent started, and the agent's work does not have your \
         present commit yet.",
    )
    .with_hint(format!(
        "Start the yard again with the same command as before, and with `--resolve`:\n  {} ...\n\
         The start says whether the agent has to merge something. Then run `{}` again.",
        here("sandyard run --resolve"),
        here("sandyard diff")
    ))
}

/// Git reads each line as one path, so a line break would name a second folder.
fn alternates(objects: &Path) -> SandyardResult<Vec<u8>> {
    let path = objects.as_os_str().as_encoded_bytes();
    if !objects.is_absolute() || path.contains(&b'\n') || path.contains(&b'\r') {
        return Err(invalid("Cannot borrow objects from this project path.")
            .with_hint("Use an absolute project path without line breaks."));
    }
    Ok([path, b"\n"].concat())
}

/// Use the recorded common directory even for linked worktrees. A review also reads the older
/// commits from the owner's project, and Git deletes those after a rewrite. Which commit of the owner
/// the agent's work continues is decided after the import, see [`settle`].
fn borrow(repo: &Path, meta: &CopyMetadata) -> SandyardResult<()> {
    let common = &meta.place.common_dir;
    let line = alternates(&common.join("objects"))?;
    folders::open_checked_dir(common, Path::new("objects"))?;
    fs::write(repo.join("objects/info/alternates"), line).map_err(invalid)?;
    if common.join("shallow").try_exists().map_err(invalid)? {
        let shallow = folders::open_checked_file(common, Path::new("shallow"), true)?;
        fs::copy(shallow.fd_path(), repo.join("shallow")).map_err(invalid)?;
    }
    Ok(())
}

/// Limit offline questions at startup only.
pub(crate) const MAX_OFFERS: usize = 8;

fn priority(owner: &str, offers: &[String], base: &str) -> Vec<String> {
    let mut order = vec![owner.to_owned()];
    order.extend(offers.iter().rev().cloned());
    order.push(base.to_owned());
    let mut seen = HashSet::new();
    order.retain(|c| seen.insert(c.clone()));
    order
}

/// The commits of the owner that may become the base, in the order in which they are tried: where
/// the owner's branch ends now, the offers from the newest to the oldest, and the recorded base. Only
/// those that the owner's Git still has as commits: the receiving repository borrows their objects.
pub(crate) fn candidates(meta: &CopyMetadata, owner_tip: &str) -> SandyardResult<Vec<String>> {
    let mut found = vec![];
    for name in priority(owner_tip, &meta.offers, &meta.base_commit) {
        let commit = oid(name.as_bytes())?;
        let kind = format!("{commit}^{{commit}}");
        let there = SafeGit::owner(&meta.place)
            .args(["rev-parse", "-q", "--verify", &kind])
            .run()?;
        match there.status_code {
            0 if there.stdout.trim_ascii() == commit.as_bytes() => found.push(commit),
            0 => {
                return Err(invalid(
                    "Git names another commit for a number of your branch.",
                ));
            }
            _ => (),
        }
    }
    Ok(found)
}

/// What the agent's work continues, by checks in a repository that Sandyard trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settled {
    /// The newest commit of the owner that the agent's history has as it is.
    pub(crate) base: String,
    /// Closed offers outside the base. A later merge could bring them back.
    pub(crate) discarded: Vec<String>,
    /// The offers that stay open, in the order of delivery.
    pub(crate) offers: Vec<String>,
}

/// The one rule for `diff`, the report after a run and a start. `has(of, commit)` says whether
/// `commit` is `of` or one of its ancestors, and is false for a commit that is not there.
///
/// The commits of `order` are tried one after the other, see [`candidates`]. A commit counts only if
/// the agent's history `tip` has that very commit, never because both share an ancestor. An offer
/// that lies behind the recorded base counts only when the agent has given up the base too. The
/// owner's present commit always counts as it is, unless a start detects a rollback. The list of offers is
/// written before the transfer, so it can name commits that never arrived: it is only a list of
/// questions here. Offers that the chosen commit has, and those delivered before it, are done.
/// Each pair `(of, commit)` is asked at most once, with the answer remembered for this call.
pub(crate) fn settle<'a>(
    order: &'a [String],
    owner_tip: &'a str,
    recorded: &'a str,
    offers_in: &'a [String],
    tip: &'a str,
    has: &mut dyn FnMut(&str, &str) -> SandyardResult<bool>,
) -> SandyardResult<Option<Settled>> {
    let mut cache: HashMap<(&'a str, &'a str), bool> = HashMap::new();
    let mut ask = |of: &'a str, commit: &'a str| -> SandyardResult<bool> {
        if let Some(&answer) = cache.get(&(of, commit)) {
            return Ok(answer);
        }
        let answer = has(of, commit)?;
        cache.insert((of, commit), answer);
        Ok(answer)
    };
    for commit in order {
        if !ask(tip, commit)? {
            continue;
        }
        let is_offer = commit != owner_tip && commit != recorded;
        if is_offer && ask(recorded, commit)? && ask(tip, recorded)? {
            continue;
        }
        let mut inside = Vec::with_capacity(offers_in.len());
        for offer in offers_in {
            inside.push(ask(commit, offer)?);
        }
        let last = inside.iter().rposition(|is| *is);
        let mut discarded = vec![];
        let mut offers = vec![];
        for (at, offer) in offers_in.iter().enumerate() {
            if inside[at] {
                continue;
            }
            if last.is_some_and(|last| at < last) || ask(tip, offer)? {
                discarded.push(offer.clone());
            } else {
                offers.push(offer.clone());
            }
        }
        return Ok(Some(Settled {
            base: commit.clone(),
            discarded,
            offers,
        }));
    }
    Ok(None)
}

/// Whether `commit` is `of` or one of its ancestors in the receiving repository. A commit that is
/// not there is no ancestor: the import has brought every object of the agent's history that the
/// owner does not have.
fn is_ancestor(repo: &Path, commit: &str, of: &str) -> SandyardResult<bool> {
    if commit == of {
        return Ok(true);
    }
    let answer = SafeGit::own(repo)
        .args(["merge-base", "--is-ancestor", commit, of])
        .run()?;
    match answer.status_code {
        0 => return Ok(true),
        1 => return Ok(false),
        _ => (),
    }
    for id in [commit, of] {
        let kind = format!("{id}^{{commit}}");
        let there = SafeGit::own(repo).args(["cat-file", "-e", &kind]).run()?;
        if there.status_code != 0 {
            return Ok(false);
        }
    }
    Err(safe_git::failed("merge-base", &answer))
}

/// What the copy says about the history to hand over. It is only a hint: the checks outside must
/// find the same.
pub(crate) struct Hint {
    /// `refs/heads/BRANCH` or `HEAD`.
    pub(crate) source: String,
    pub(crate) tip: String,
    exclude: Vec<String>,
}

/// Asks the Git of the copy which history goes on from the owner's commits: the agent's branch, or
/// `HEAD` when the branch does not continue the same commit. Delivery refs and other branches do
/// not count. `ask` returns what Git prints, and nothing when `rev-parse -q` finds no commit.
///
/// HEAD may stand on the recorded base, but standing on a different owner commit does not integrate it.
pub(crate) fn choose_in_copy(
    branch: &str,
    meta: &CopyMetadata,
    order: &[String],
    ask: &mut dyn FnMut(&[&str]) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<Option<Hint>> {
    let commit = |ask: &mut dyn FnMut(&[&str]) -> SandyardResult<Vec<u8>>, name: &str| {
        let id = ask(&["rev-parse", "-q", "--verify", name])?;
        SandyardResult::Ok(match id.is_empty() {
            true => None,
            false => Some(oid(id.trim_ascii())?),
        })
    };
    let (named, head) = (commit(ask, branch)?, commit(ask, "HEAD")?);
    let head = head.filter(|id| {
        named.is_none()
            || (Some(id) != named.as_ref()
                && (id == &meta.base_commit
                    || (!order.contains(id)
                        && !meta.offers.contains(id)
                        && !meta.given.contains(id))))
    });
    if order.is_empty() {
        return Ok(None);
    }
    let mut query = |options: &[&str], end: &[&str]| {
        let mut args = vec!["rev-list", "--ignore-missing"];
        args.extend(options);
        args.extend(order.iter().map(String::as_str));
        args.extend(end);
        let ids = ask(&args)?;
        ids.split(|b| *b == b'\n')
            .filter(|id| !id.is_empty())
            .map(oid)
            .collect::<SandyardResult<HashSet<_>>>()
    };
    let present = query(&["--no-walk"], &["--"])?;
    let mut hints = vec![];
    for (source, tip) in [(branch, named), ("HEAD", head)] {
        let Some(tip) = tip else { continue };
        let missing = query(&[], &["--not", &tip, "--"])?;
        let exclude = order
            .iter()
            .filter(|id| present.contains(*id) && !missing.contains(*id))
            .cloned()
            .collect();
        hints.push(Hint {
            source: source.into(),
            tip,
            exclude,
        });
    }
    // Prefer work beyond a candidate to a branch parked exactly on it.
    Ok(hints
        .into_iter()
        .filter(|h| !h.exclude.is_empty())
        .min_by_key(|h| {
            let base = &h.exclude[0];
            (order.iter().position(|id| id == base), &h.tip == base)
        }))
}

// When no delivery is pending we can refuse before exporting anything.
fn review_order<'a>(meta: &CopyMetadata, tip: &str, order: &'a [String]) -> &'a [String] {
    if meta.offers.is_empty() {
        order
            .first()
            .filter(|id| *id == tip)
            .map_or(&[], std::slice::from_ref)
    } else {
        order
    }
}

// Retain at most one line for each candidate, even for a long or repeated history.
pub(crate) fn matching_history(order: &[String], pipe: &mut dyn Read) -> SandyardResult<Vec<u8>> {
    let mut wanted: HashSet<_> = order.iter().map(String::as_bytes).collect();
    let mut reader = BufReader::new(pipe);
    let mut row = [0; 41];
    let mut found = vec![];
    while !reader.fill_buf().map_err(invalid)?.is_empty() {
        reader.read_exact(&mut row).map_err(invalid)?;
        if row[40] != b'\n' {
            return Err(invalid("Invalid commit number."));
        }
        if wanted.remove(&row[..40]) {
            found.extend_from_slice(&row);
        }
    }
    Ok(found)
}

type Number = [u8; 20];

fn raw(id: &[u8]) -> SandyardResult<Number> {
    let id = oid(id)?;
    let mut raw = [0; 20];
    for (byte, two) in raw.iter_mut().zip(id.as_bytes().chunks(2)) {
        *byte = std::str::from_utf8(two)
            .ok()
            .and_then(|two| u8::from_str_radix(two, 16).ok())
            .ok_or_else(|| invalid("Invalid object number."))?;
    }
    Ok(raw)
}

/// The objects of the received pack, in the order of their numbers.
#[derive(Debug)]
struct Arrived {
    numbers: Vec<Number>,
    /// Those that the agent did not send. The pack may say "like that object, with this change",
    /// and then `--fix-thin` copies that object from the owner's project to the end of the pack.
    copied: HashSet<Number>,
}

/// The first twelve characters of the commit that Git names in its bad date line, or nothing when
/// that line does not name one by at least forty characters that are all 0-9 or a-f.
fn bad_date_commit(reason: &str) -> Option<String> {
    let line = reason
        .lines()
        .find(|line| line.contains("badDate") || line.contains("badTimezone"))?;
    let after = line.split_once("object ")?.1;
    let end = after.find(|c: char| c == ':' || c.is_whitespace())?;
    let number = &after[..end];
    let whole = number.len() >= 40
        && number
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    whole.then(|| number[..12].to_string())
}

fn index_pack(
    repo: &Path,
    mut file: File,
    max_sent: u64,
    max_written: u64,
) -> SandyardResult<Arrived> {
    // "PACK", the version, and how many objects the agent sent.
    let mut start = [0; 12];
    let place = file.stream_position().map_err(invalid)?;
    file.read_exact_at(&mut start, place).map_err(invalid)?;
    let sent = u32::from_be_bytes([start[8], start[9], start[10], start[11]]) as usize;
    let answer = SafeGit::own(repo)
        .setting("core.bigFileThreshold", "16m")
        .setting("pack.threads", "2")
        .args([
            "index-pack",
            "--stdin",
            "--fix-thin",
            "--strict",
            &format!("--max-input-size={max_sent}"),
        ])
        .input(Input::File(file))
        .max_file(max_written)
        .run()?;
    if answer.status_code != 0 {
        let reason = String::from_utf8_lossy(&answer.stderr);
        return Err(if reason.contains("File too large") {
            invalid("The agent's commits and the older files on which they build need more than 512 MiB.")
                .with_hint("Ask the agent to put its changes in fewer commits, and to leave large files out.")
        } else if ["badDate", "badTimezone"]
            .iter()
            .any(|r| reason.contains(r))
        {
            let named = match bad_date_commit(&reason) {
                Some(id) => format!("The new commit {id} has an author line with a malformed date. `git cherry-pick` takes it over from an old commit."),
                None => "A new commit has an author line with a malformed date. `git cherry-pick` takes it over from an old commit.".to_string(),
            };
            invalid(named).with_hint(
                "Ask the agent to run `git commit --amend --reset-author` on that commit.",
            )
        } else {
            safe_git::failed("index-pack", &answer)
        });
    }
    let name = answer.stdout.trim_ascii().strip_prefix(b"pack\t");
    let name = oid(name.unwrap_or_default())?;
    let index = File::open(repo.join(format!("objects/pack/pack-{name}.idx"))).map_err(invalid)?;
    let (mut numbers, mut places) = (vec![], vec![]);
    let list = SafeGit::own(repo)
        .args(["show-index"])
        .input(Input::File(index));
    each(b'\n', list, |line| {
        let mut words = line.split(|&b| b == b' ');
        places.push(number(words.next().unwrap_or_default())?);
        numbers.push(raw(words.next().unwrap_or_default())?);
        Ok(())
    })?;
    let mut copied = HashSet::new();
    if places.len() > sent {
        let mut order = places.clone();
        let first = *order.select_nth_unstable(sent).1;
        let all = numbers.iter().zip(&places);
        copied.extend(all.filter(|(_, at)| **at >= first).map(|(id, _)| *id));
    }
    Ok(Arrived { numbers, copied })
}

/// The longest record of an answer, with its end mark and with what Git writes before a path
/// (up to 55 bytes in `ls-tree`). Only a path can make a record longer, and Git can write a commit
/// with such a path without a file of that name.
const LONGEST_RECORD: u64 = 65536;

/// Reads each record of a long answer, and refuses one that is longer than [`LONGEST_RECORD`].
fn each(
    end: u8,
    git: SafeGit,
    mut read: impl FnMut(&[u8]) -> SandyardResult<()>,
) -> SandyardResult<()> {
    git.stream(|pipe| {
        let mut input = BufReader::new(pipe);
        let mut record = vec![];
        loop {
            record.clear();
            let mut piece = (&mut input).take(LONGEST_RECORD);
            if piece.read_until(end, &mut record).map_err(invalid)? == 0 {
                return Ok(());
            }
            if record.pop() != Some(end) {
                // One byte was taken away, and the answer went on.
                if record.len() as u64 + 1 == LONGEST_RECORD {
                    return Err(invalid(TOO_LONG).with_hint(
                        "Rename or remove the file with that path, and try again. If it is in the \
                         agent's copy, ask the agent to do it, also in its earlier commits.",
                    ));
                }
                return Err(invalid("Incomplete answer from Git."));
            }
            read(&record)?;
        }
    })
}

const TOO_LONG: &str =
    "A path in the commits has about 65,536 bytes or more, which Sandyard does not read.";

/// The receiving repository can read every object of the owner, also those of other branches. A
/// commit names objects only by their numbers, so the agent could name one that it never had, and
/// a private file would become part of its work. So each object that the new commits reach must
/// have arrived, or belong to the history of the base. The same counts for copied objects.
///
/// Only candidates verified as ancestors in this repository may supply missing objects.
fn check_objects(repo: &Path, arrived: Arrived, bases: &[String], tip: &str) -> SandyardResult<()> {
    let mut open = arrived.copied;
    // The bases, and every older commit of their history that a new commit continues.
    let mut known = (bases.join("\n") + "\n").into_bytes();
    let objects = || SafeGit::own(repo).args(["rev-list", "--objects", "--no-object-names"]);
    each(
        b'\n',
        objects()
            .args(["--boundary", tip, "--not"])
            .args(bases)
            .args(["--"]),
        |line| {
            if let Some(commit) = line.strip_prefix(b"-") {
                known.extend_from_slice(oid(commit)?.as_bytes());
                known.push(b'\n');
            } else {
                let id = raw(line)?;
                if arrived.numbers.binary_search(&id).is_err() {
                    open.insert(id);
                }
            }
            Ok(())
        },
    )?;
    // Nearly always the files of these commits are enough. The whole history can take minutes.
    let near = objects()
        .args(["--no-walk", "--stdin"])
        .input(Input::Bytes(known));
    for list in [near, objects().args(bases).args(["--"])] {
        if open.is_empty() {
            return Ok(());
        }
        each(b'\n', list, |line| {
            open.remove(&raw(line)?);
            Ok(())
        })?;
    }
    let Some(first) = open.iter().min() else {
        return Ok(());
    };
    let id: String = first.iter().map(|b| format!("{b:02x}")).collect();
    Err(invalid(format!(
        "The agent's work names something from outside its copy: object {id} did not arrive with the commits and is not in the history of your branch."
    ))
    .with_hint("Ordinary Git commands do not make such commits. Look at what the agent did in its copy."))
}

/// Compares every new commit with the base, and returns how many there are and the size of the
/// files that the last one adds or changes. A comparison with the commit before it would miss a
/// sum, because the agent also chooses the parents.
fn check_commits(repo: &Path, base: &str, tip: &str, limit: u64) -> SandyardResult<(usize, u64)> {
    // A file in the place of a submodule, or of a folder above it, deletes the owner's work in the
    // submodule when they check that commit out.
    let mut places = HashSet::new();
    let files = SafeGit::own(repo).args(["ls-tree", "-r", "-z", "--full-tree", base]);
    each(0, files, |entry| {
        if entry.starts_with(b"160000 ")
            && let Some(at) = entry.iter().position(|&b| b == b'\t')
        {
            let path = &entry[at + 1..];
            let ends = (0..path.len()).filter(|&i| path[i] == b'/');
            places.extend(ends.map(|end| path[..end].to_vec()));
            places.insert(path.to_vec());
        }
        Ok(())
    })?;
    let mut commits = vec![];
    let list = SafeGit::own(repo).args(["rev-list", tip, "--not", base, "--"]);
    each(b'\n', list, |id| {
        commits.push(oid(id)?);
        Ok(())
    })?;
    // For Git, a second number in the line is the parent of the first.
    let pairs: String = commits.iter().map(|id| format!("{id} {base}\n")).collect();

    let mut sums = vec![0u64; commits.len()];
    let mut sizes = HashMap::new();
    let mut count = |open: &mut Vec<(usize, String)>| {
        let new = |id: &&String| !sizes.contains_key(*id);
        let ids: Vec<_> = open.iter().map(|(_, id)| id).filter(new).cloned().collect();
        if !ids.is_empty() {
            let answer = SafeGit::own(repo)
                .args(["cat-file", "--batch-check=%(objectsize)"])
                .input(Input::Bytes((ids.join("\n") + "\n").into_bytes()))
                .read()?;
            for (id, size) in ids.into_iter().zip(answer.split(|&b| b == b'\n')) {
                sizes.insert(id, number(size)?);
            }
        }
        for (at, id) in open.drain(..) {
            let size = sizes
                .get(&id)
                .ok_or_else(|| invalid("Missing file size."))?;
            sums[at] = sums[at].saturating_add(*size);
            if sums[at] >= limit {
                return Err(invalid(format!(
                    "Up to the commit {}, the agent's work adds or changes at least 1 GiB of files.",
                    commits[at]
                ))
                .with_hint("Ask the agent to leave large files out of its commits, also out of the earlier ones."));
            }
        }
        Ok(())
    };
    let mut open = vec![];
    let mut at = 0;
    let mut change: Option<(bool, bool, String)> = None;
    let diff = SafeGit::own(repo)
        .args(["diff-tree", "--stdin", "-r", "-z", "--raw"])
        .args(["--no-renames", "--no-abbrev"])
        .input(Input::Bytes(pairs.into_bytes()));
    each(0, diff, |record| {
        // One record with the kinds and numbers, and one with the name.
        if let Some((submodule, file, id)) = change.take() {
            if submodule && commits[at] == tip {
                return Err(
                    invalid("The agent's work adds, deletes or changes a submodule.").with_hint(
                        "Ask the agent to bring every submodule back to its state in your project.",
                    ),
                );
            }
            if file && places.contains(record) {
                return Err(invalid(format!(
                    "The commit {} puts a file in the place of a submodule.",
                    commits[at]
                ))
                .with_hint("Ask the agent to make its commits again without that step."));
            }
            if file {
                open.push((at, id));
                if open.len() == 4096 {
                    count(&mut open)?;
                }
            }
        } else if let Some(record) = record.strip_prefix(b":") {
            let words: Vec<_> = record.split(|&b| b == b' ').collect();
            let [was, is, _, id, _] = words[..] else {
                return Err(invalid("Invalid changed file record."));
            };
            let submodule = was == b"160000" || is == b"160000";
            let file = !matches!(is, b"000000" | b"160000");
            change = Some((submodule, file, oid(id)?));
        } else {
            // The next commit that differs from the base.
            let next = commits[at..].iter().position(|id| id.as_bytes() == record);
            at += next.ok_or_else(|| invalid("Invalid changed file record."))?;
        }
        Ok(())
    })?;
    count(&mut open)?;
    let last = commits.iter().position(|id| id == tip);
    Ok((commits.len(), last.map_or(0, |at| sums[at])))
}

/// What arrives from the offline yard.
enum Import<'a> {
    /// The file, the name of the branch in it, and the commit that the offline yard chose.
    Bundle(File, &'a str, &'a str),
    /// The agent's history ends at this commit of the owner, so there is nothing to send.
    At(&'a str),
}

/// The refusal when no commit of the owner qualifies as the base.
fn no_base(meta: &CopyMetadata, owner_tip: &str) -> Refusal {
    match owner_tip == meta.base_commit {
        true => rewritten(&meta.base_commit),
        false => not_merged(),
    }
}

fn receive(
    repo: &Path,
    meta: &CopyMetadata,
    owner_tip: &str,
    order: &[String],
    import: Import<'_>,
    limit: u64,
) -> SandyardResult<(HandoverSummary, Settled, CopyMetadata)> {
    oid(meta.base_commit.as_bytes())?;
    let git = |args: &[&str]| SafeGit::own(repo).args(args).read();
    git(&["init", "-q", "--bare", "--template="])?;
    borrow(repo, meta)?;
    let (tip, arrived) = match import {
        Import::Bundle(mut file, branch, selected) => {
            let tip = header(&mut file, branch)?;
            if tip != selected {
                return Err(invalid(
                    "The exported commit does not match the selected branch.",
                ));
            }
            (tip, Some(index_pack(repo, file, MAX_BUNDLE, MAX_PACK)?))
        }
        Import::At(commit) => (commit.into(), None),
    };
    if git(&["cat-file", "-t", &tip])? != b"commit\n" {
        return Err(invalid("Branch does not name a commit."));
    }
    let mut has = |of: &str, commit: &str| is_ancestor(repo, commit, of);
    let settled = settle(
        order,
        owner_tip,
        &meta.base_commit,
        &meta.offers,
        &tip,
        &mut has,
    )?;
    let settled = settled.ok_or_else(|| no_base(meta, owner_tip))?;
    let mut note = meta.clone();
    if settled.base != meta.base_commit {
        move_base(&mut note, &settled.base);
        note.invalidate_review();
    }
    note.offers = settled.offers.clone();
    // Both lists exclude ancestors of the chosen base. An open delivery can
    // return as a cherry-pick even if the agent never merged it.
    for offer in &settled.discarded {
        remember_given(&mut note, offer.clone());
    }
    for offer in &settled.offers {
        if settled.base == owner_tip || !has(owner_tip, offer)? {
            remember_given(&mut note, offer.clone());
        }
    }
    let base = &settled.base;
    let (mut count, mut bytes) = (0, 0);
    if let Some(arrived) = arrived {
        let mut bases = vec![];
        for id in order {
            if has(&tip, id)? {
                bases.push(id.clone());
            }
        }
        check_objects(repo, arrived, &bases, &tip)?;
        (count, bytes) = check_commits(repo, base, &tip, limit)?;
    }
    git(&["update-ref", "refs/heads/base", base])?;
    git(&["update-ref", "refs/heads/review", &tip])?;
    let summary = HandoverSummary {
        review_repo_dir: repo.into(),
        base_commit: base.clone(),
        head_commit: tip,
        commit_count: count,
        uncommitted_count: 0,
        more_uncommitted: false,
        left_behind: vec![],
        other_branch_count: 0,
        worktrees: Worktrees::default(),
        left: LeftFiles::default(),
        given: note.given.clone(),
        admitted: BTreeMap::new(),
        unpacked_bytes: bytes,
    };
    // The report needs every offer. Only the persisted history is capped.
    limit_given(&mut note);
    Ok((summary, settled, note))
}

// Keep a verified intermediate base even if the current tip is still missing.
fn finish(
    file: &Path,
    meta: &CopyMetadata,
    note: &CopyMetadata,
    tip: &str,
    for_review: bool,
) -> SandyardResult<()> {
    if for_review {
        write_if_unchanged(file, meta, note)?;
    }
    if note.base_commit != tip {
        return Err(not_merged());
    }
    Ok(())
}

/// Writes the note only if nobody has changed it since `read`. A sync records its offer in the same
/// note, and an old value must not come back over it.
pub(crate) fn write_if_unchanged(
    file: &Path,
    read: &CopyMetadata,
    note: &CopyMetadata,
) -> SandyardResult<()> {
    if yards::read_copy_metadata(file)? != *read {
        return Err(Refusal::new(
            RefusalKind::BranchMoved,
            format!(
                "The note of the copy has changed while Sandyard read the agent's work, so nothing \
                 is noted. Run `{}` again.",
                here("sandyard diff")
            ),
        ));
    }
    if read == note {
        return Ok(());
    }
    yards::write_copy_metadata(file, note)
}

/// So many names are shown, and so many places are asked whether a branch has their commits too.
const MAX_SHOWN: usize = 20;
const MAX_ASKED: usize = 60;

/// What the Git of a copy answers. `sandyard delete` finds the places with commits with it too.
#[derive(Default)]
pub(crate) struct Inventory {
    /// The folder for the bundle, and the bundle.
    stage: PathBuf,
    bundle: Option<File>,
    pub(crate) names: Vec<Left>,
    pub(crate) extra: usize,
    worktrees: Worktrees,
}

/// Commits of the agent that may stay behind.
pub(crate) struct Left {
    /// Escaped.
    pub(crate) name: String,
    pub(crate) commit: String,
    /// What has no name of its own counts only if no branch has it.
    pub(crate) unless_on_branch: bool,
}

impl Inventory {
    /// A branch cannot have a name with a space. One called "(stash)" is shown like a stash.
    fn record(&mut self, name: &[u8], commit: String, unless_on_branch: bool) {
        if self.names.len() < MAX_ASKED {
            self.names.push(Left {
                name: crate::escape::escape_untrusted(name, 180),
                commit,
                unless_on_branch,
            })
        } else {
            self.extra += 1;
        }
    }

    /// The further worktrees, and the commits of those without a branch. The first one is the copy
    /// itself.
    fn worktrees(&mut self, list: impl BufRead) -> SandyardResult<()> {
        let (mut path, mut commit, mut first) = (vec![], vec![], true);
        for line in list.split(0) {
            let line = line.map_err(invalid)?;
            if let Some(rest) = line.strip_prefix(b"worktree ") {
                path = rest.into();
                if !first {
                    self.worktrees.add(&path);
                }
            } else if let Some(rest) = line.strip_prefix(b"HEAD ") {
                commit = rest.into();
            } else if line == b"detached" {
                // The path counts only in the yard, and can be long.
                let folder = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
                let name = [&b"(worktree "[..], folder, b")"].concat();
                let commit = oid(&commit)?;
                if first {
                    let name = "(detached HEAD)".into();
                    self.names.insert(
                        0,
                        Left {
                            name,
                            commit,
                            unless_on_branch: false,
                        },
                    );
                } else {
                    self.record(&name, commit, true);
                }
            } else if line.is_empty() {
                first = false;
            }
        }
        Ok(())
    }

    pub(crate) fn read(&mut self, command: &str, pipe: &mut dyn Read) -> SandyardResult<Vec<u8>> {
        let mut reader = BufReader::new(pipe);
        match command {
            "bundle" => self.bundle = Some(save(&self.stage, reader, MAX_BUNDLE)?),
            "for-each-ref" => {
                let mut row = Vec::new();
                loop {
                    row.clear();
                    if (&mut reader)
                        .take(65536)
                        .read_until(b'\n', &mut row)
                        .map_err(invalid)?
                        == 0
                    {
                        break;
                    }
                    if row.pop() != Some(b'\n') || row.get(40) != Some(&b' ') {
                        return Err(invalid("Invalid branch record in the agent's copy."));
                    }
                    let id = oid(&row[..40])?;
                    let name = &row[41..];
                    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
                        self.record(branch, id, false);
                    } else if let Some(tag) = name.strip_prefix(b"refs/tags/") {
                        self.record(&[b"(tag ", tag, b")"].concat(), id, true);
                    } else if name == b"refs/stash" {
                        self.record(b"(stash)", id, true);
                    } else {
                        self.record(&[b"(", name, b")"].concat(), id, true);
                    }
                }
            }
            "worktree" => {
                self.worktrees((&mut reader).take(1 << 20))?;
                let rest = std::io::copy(&mut reader, &mut std::io::sink()).map_err(invalid)?;
                self.extra += usize::from(rest > 0);
            }
            _ => return offline::bounded(reader, 65536),
        }
        Ok(vec![])
    }
}

/// The number for [`HandoverSummary::uncommitted_count`], and whether there are more.
fn capped(files: u64) -> (usize, bool) {
    (files.min(10_000) as usize, files > 10_000)
}

fn copy_error(output: &SafeGitOutput) -> Refusal {
    let reason = crate::escape::escape_untrusted(output.stderr.trim_ascii(), 600);
    invalid(format!(
        "The offline yard could not export the agent's work (status {}): {reason}",
        output.status_code
    ))
    .with_hint("Run `sandyard check` to check the walls, then ask the agent to check its copy.")
}

/// Deletion and handover share this cleanup. Only the holder of this yard's
/// lock can know that the previous service has finished using the directory.
pub fn cleanup_handover(layout: &YardLayout, lock: &YardLock) -> SandyardResult<()> {
    if lock.lock_path() != layout.yard_dir.join(".lock") {
        return Err(invalid("Wrong yard lock."));
    }
    let stage = layout
        .review_repo_dir
        .with_file_name(format!(".handover-{}", layout.yard_id));
    if !matches!(stage.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        folders::remove_dir_no_follow(&stage)?
    }
    Ok(())
}

/// Puts a finished folder at its final name in one step. What stood there has the other name then.
pub(crate) fn publish(stage: &Path, target: &Path) -> SandyardResult<()> {
    use std::{ffi::CString, os::fd::AsRawFd};
    let dir = folders::anchor(
        target
            .parent()
            .ok_or_else(|| invalid("Missing review folder."))?,
    )?;
    let name = |path: &Path| {
        CString::new(path.file_name().unwrap_or_default().as_encoded_bytes()).map_err(invalid)
    };
    let (from, to) = (name(stage)?, name(target)?);
    let fd = dir.as_raw_fd();
    let flags = if target.try_exists().map_err(invalid)? {
        libc::RENAME_EXCHANGE
    } else {
        libc::RENAME_NOREPLACE
    };
    // SAFETY: both names are live C strings relative to the same pinned parent.
    if unsafe { libc::renameat2(fd, from.as_ptr(), fd, to.as_ptr(), flags) } != 0 {
        return Err(invalid(std::io::Error::last_os_error()));
    }
    Ok(())
}

/// What the checked commits are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// `diff` shows them. They take the place of the last review.
    Review,
    /// Somebody only looks at what `diff` would show. It refuses where `diff` does.
    Look,
    /// The same, also when the owner's branch has gone on without the agent, for example because
    /// another yard has landed.
    LookAnyway,
}

/// Commits that have passed every check.
pub(crate) struct Checked {
    /// Its folder has the base as `refs/heads/base` and the last commit as `refs/heads/review`.
    pub(crate) handover: HandoverSummary,
    /// The agent's work has the present commit of the owner's branch. Without that, `diff` and
    /// `land` refuse it.
    pub(crate) up_to_date: bool,
}

/// For the offline role. Keep the same lock until publication and cleanup.
///
/// The note gets what the checks outside have found, see [`settle`], but only if nobody has changed it
/// in the meantime. A sync writes the same note, so every sync of the run must have ended before this
/// begins.
pub(crate) fn handover_locked(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
) -> SandyardResult<HandoverSummary> {
    service::verify_active_cgroup_limits(limits)?;
    Ok(hand_over(layout, lock, limits, binary, Purpose::Review)?.handover)
}

/// Gives the checked commits to `work`, in a folder of its own that is gone afterwards, also when
/// `work` fails. The last review, its repository and its note stay as they are.
///
/// If this process ends in the middle, whoever waits for the service removes the folder, and so does
/// the next holder of the lock.
pub(crate) fn with_checked_commits<T>(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    behind_is_fine: bool,
    work: impl FnOnce(&Checked) -> SandyardResult<T>,
) -> SandyardResult<T> {
    service::verify_active_cgroup_limits(limits)?;
    lend(layout, lock, limits, binary, behind_is_fine, work)
}

pub(crate) fn lend<T>(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    behind_is_fine: bool,
    work: impl FnOnce(&Checked) -> SandyardResult<T>,
) -> SandyardResult<T> {
    let purpose = match behind_is_fine {
        true => Purpose::LookAnyway,
        false => Purpose::Look,
    };
    // After an error it has cleaned up already.
    let checked = hand_over(layout, lock, limits, binary, purpose)?;
    let done = work(&checked);
    cleanup_handover(layout, lock)?;
    done
}

/// One command of Git in the copy, inside both walls.
fn in_the_copy(
    layout: &YardLayout,
    limits: &YardLimits,
    binary: &KeptNono,
    stage: &Path,
    args: &[&str],
    read: impl FnOnce(&mut dyn Read) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<SafeGitOutput> {
    // Not in the program: tests with real Git in a copy that they have made themselves.
    #[cfg(test)]
    if binary.path() == Path::new(crate::work::tests::NO_WALLS) {
        return crate::work::tests::without_walls(&layout.copy_dir, args, read);
    }
    offline::run(
        OfflineYardSpec {
            plan: OfflinePlan::Read,
            work_dir: folders::open_checked_dir(
                &layout.yard_dir,
                Path::new(layout.copy_dir.file_name().unwrap()),
            )?,
            command: safe_git::offline_command(args),
            limits: limits.clone(),
            // As long as the whole service.
            time_limit: Duration::from_secs(limits.runtime_limit_secs),
        },
        &*binary.for_a_wall()?,
        stage,
        read,
    )
}

/// Unless it is for a review, the commits are only in the unfinished folder, which [`lend`] removes
/// under the same lock.
fn hand_over(
    layout: &YardLayout,
    lock: &YardLock,
    limits: &YardLimits,
    binary: &KeptNono,
    purpose: Purpose,
) -> SandyardResult<Checked> {
    let for_review = purpose == Purpose::Review;
    cleanup_handover(layout, lock)?;
    let admitted = match crate::admit::read_admissions(layout) {
        Ok(admitted) => admitted,
        Err(e) if for_review => return Err(e),
        Err(_) => BTreeMap::new(),
    };
    let meta = yards::read_copy_metadata(&layout.copy_meta_file)?;
    let tip = owner_tip(&meta)?;
    let order = candidates(&meta, &tip)?;
    let target = &layout.review_repo_dir;
    let parent = target
        .parent()
        .ok_or_else(|| invalid("Missing reviews folder."))?;
    folders::ensure_private_dir(parent)?;
    let stage = parent.join(format!(".handover-{}", layout.yard_id));
    folders::ensure_private_dir(&stage)?;
    let work = || {
        let run = |args: &[&str], inventory: &mut Inventory| {
            let result = in_the_copy(layout, limits, binary, &stage, args, |reader| match args {
                ["rev-list", "--ignore-missing", ..] => matching_history(&order, reader),
                _ => inventory.read(args[0], reader),
            })?;
            if result.status_code != 0 {
                if result.status_code == 1
                    && args.starts_with(&["rev-parse", "-q"])
                    && result.stderr.is_empty()
                {
                    return Ok(vec![]);
                }
                return Err(copy_error(&result));
            }
            Ok(result.stdout)
        };
        let branch = format!("refs/heads/{}", meta.branch);
        let mut inventory = Inventory {
            stage: stage.clone(),
            ..Default::default()
        };
        // The copy selects a history to export. Only the checks outside can establish its base.
        let mut ask = |args: &[&str]| run(args, &mut inventory);
        let behind_is_fine = purpose == Purpose::LookAnyway;
        let wanted = match behind_is_fine {
            true => &order,
            false => review_order(&meta, &tip, &order),
        };
        let hint = choose_in_copy(&branch, &meta, wanted, &mut ask)?;
        let hint = hint.ok_or_else(|| match behind_is_fine {
            true => rewritten(&meta.base_commit),
            false => no_base(&meta, &tip),
        })?;
        let selected = hint.tip;
        // Branches first, so that they do not go missing behind a long list of other places.
        ask(&[
            "for-each-ref",
            &format!("--no-merged={selected}"),
            "--format=%(objectname) %(refname)",
            "refs/heads/",
            "refs/stash",
            "refs/tags/",
        ])?;
        ask(&["worktree", "list", "--porcelain", "-z"])?;
        let import = if order.contains(&selected) {
            Import::At(&selected)
        } else {
            // Leave out only histories that do not contain the agent's tip.
            let mut words = vec!["bundle", "create", "-q", "--version=2", "-", &hint.source];
            words.extend(["--not", "--ignore-missing"]);
            words.extend(hint.exclude.iter().map(String::as_str));
            run(&words, &mut inventory)?;
            let file = inventory.bundle.take();
            let file = file.ok_or_else(|| invalid("The bundle is missing."))?;
            Import::Bundle(file, &hint.source, &selected)
        };
        let received = receive(&stage, &meta, &tip, &order, import, MAX_TREE);
        let (mut summary, _, note) = received.map_err(|mut e| {
            if e.kind == RefusalKind::GitFailed {
                e.hint =
                    Some("Ask the agent to check the commits in its copy and try again.".into());
            }
            e
        })?;
        summary.admitted = admitted;
        // The same look as before a deletion. If it gives no clear answer, the commits can be read all
        // the same, and the report says that nobody knows what else is there.
        let eye = Eye {
            layout,
            limits,
            binary,
            scratch: &stage,
            // As long as the whole service.
            time_limit: Duration::from_secs(limits.runtime_limit_secs),
            also: None,
            landed: None,
        };
        match eye.uncommitted() {
            Ok(look) => {
                (summary.uncommitted_count, summary.more_uncommitted) =
                    capped(look.changed + look.new);
                summary.left = look.left();
            }
            Err(e) => {
                summary.more_uncommitted = true;
                summary.left.unknown = Some(crate::delete::reason(&e));
            }
        }
        summary.other_branch_count = inventory.extra;
        summary.worktrees = std::mem::take(&mut inventory.worktrees);
        summary.worktrees.complete(folders::open_checked_dir(
            &layout.yard_dir,
            Path::new(layout.copy_dir.file_name().unwrap()),
        )?)?;
        for left in std::mem::take(&mut inventory.names) {
            if summary.left_behind.len() == MAX_SHOWN {
                summary.other_branch_count += 1;
                continue;
            }
            let mut count = vec!["rev-list", "--count", "--ignore-missing", &left.commit];
            count.extend(["--not", &selected]);
            // What the owner's branch was at an earlier start is no work of the agent.
            count.extend(note.given.iter().map(|commit| &**commit));
            if left.unless_on_branch {
                count.push("--branches");
            }
            let count = number(&run(&count, &mut inventory)?)?;
            if count > 0 {
                summary.left_behind.push((left.name, count));
            }
        }
        let up_to_date = note.base_commit == tip;
        if !behind_is_fine {
            finish(&layout.copy_meta_file, &meta, &note, &tip, for_review)?;
        }
        if for_review {
            summary.review_repo_dir = target.clone();
            publish(&stage, target)?;
        }
        Ok(Checked {
            handover: summary,
            up_to_date,
        })
    };
    let result = work();
    if !for_review && result.is_ok() {
        return result;
    }
    // Publication is final. A failed cleanup is retried under the next lock.
    if let Err(e) = cleanup_handover(layout, lock) {
        if result.is_err() {
            return Err(e);
        }
        // Nobody may hear it any more, and `eprintln!` would panic.
        let _ = writeln!(
            io::stderr(),
            "Sandyard could not remove everything of the previous review. The next `sandyard diff` tries it again."
        );
    }
    result
}

/// Terminal entry point. The receiving service acquires the lock and loads current metadata.
pub fn export_and_import_bundle(
    paths: &SandyardPaths,
    layout: &YardLayout,
    meta: &CopyMetadata,
) -> SandyardResult<HandoverSummary> {
    offline::start(paths, &layout.yard_id, &meta.place.worktree)
}

#[cfg(test)]
#[path = "../tests/helpers_git/mod.rs"]
pub(crate) mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;

    /// The checks of `diff` for a bundle of `main`, or for an agent without commits of its own.
    fn receive(
        repo: &Path,
        meta: &CopyMetadata,
        bundle: Option<(File, &str, &str)>,
        limit: u64,
    ) -> SandyardResult<HandoverSummary> {
        let tip = owner_tip(meta)?;
        let order = candidates(meta, &tip)?;
        let import = match bundle {
            Some((file, branch, selected)) => Import::Bundle(file, branch, selected),
            None => Import::At(&meta.base_commit),
        };
        let (summary, _, note) = super::receive(repo, meta, &tip, &order, import, limit)?;
        finish(repo, meta, &note, &tip, false)?;
        Ok(summary)
    }

    /// The base, the discarded and the open offers.
    type Chosen = Option<(String, Vec<String>, Vec<String>)>;

    /// A history of named commits, each with its parents.
    struct Graph(BTreeMap<&'static str, Vec<&'static str>>);

    impl Graph {
        fn new(edges: &[(&'static str, &[&'static str])]) -> Self {
            Self(edges.iter().map(|(c, p)| (*c, p.to_vec())).collect())
        }
        /// Whether `commit` is `of` or one of its ancestors.
        fn has(&self, of: &str, commit: &str) -> bool {
            let mut open = vec![of];
            while let Some(next) = open.pop() {
                if next == commit {
                    return true;
                }
                open.extend(self.0.get(next).into_iter().flatten());
            }
            false
        }
        /// The rule with the owner at `owner`, the base `base`, these offers and the agent at `tip`.
        /// Returns the base, the discarded and the open offers, and every question that was asked.
        fn settle(
            &self,
            owner: &str,
            base: &str,
            offers: &[&str],
            tip: &str,
        ) -> (Chosen, Vec<(String, String)>) {
            let offers = strings(offers);
            let order = priority(owner, &offers, base);
            let mut asked = vec![];
            let mut has = |of: &str, commit: &str| {
                asked.push((of.to_string(), commit.to_string()));
                Ok(self.has(of, commit))
            };
            let settled = settle(&order, owner, base, &offers, tip, &mut has).unwrap();
            let settled = settled.map(|s| (s.base, s.discarded, s.offers));
            (settled, asked)
        }
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn one_rule_chooses_the_base_from_proof_of_ancestry() {
        // B is the recorded base. O1 and O2 are offers on top of it, O1x an amend of O1, and R a
        // commit of the owner behind B. The agent's own commits begin with A.
        let g = Graph::new(&[
            ("R", &[]),
            ("B", &["R"]),
            ("O1", &["B"]),
            ("O2", &["O1"]),
            ("O1x", &["B"]),
            ("T3", &["R"]),
            ("A", &["B"]),
            ("A1", &["A", "O1"]),
            ("A2", &["A", "O2"]),
            ("Arebase", &["O1"]),
            ("Aboth", &["A1", "O1x"]),
            ("Aback", &["R"]),
            ("Aold", &["A", "O1x"]),
        ]);
        let base = |s: &(Chosen, _)| s.0.clone();
        let chosen =
            |b: &str, d: &[&str], o: &[&str]| Some((b.to_string(), strings(d), strings(o)));
        // Without offers the owner's present commit counts when the agent has it, as before.
        assert_eq!(base(&g.settle("B", "B", &[], "A")), chosen("B", &[], &[]));
        assert_eq!(
            base(&g.settle("O1", "B", &[], "A1")),
            chosen("O1", &[], &[])
        );
        assert_eq!(base(&g.settle("O1", "B", &[], "A")), chosen("B", &[], &[]));
        // A merge and a rebase onto the delivered commit.
        for tip in ["A1", "Arebase"] {
            assert_eq!(
                base(&g.settle("O1", "B", &["O1"], tip)),
                chosen("O1", &[], &[])
            );
        }
        // Two offers, and only the earlier one is merged: it stays the base, the later one is open.
        assert_eq!(
            base(&g.settle("O2", "B", &["O1", "O2"], "A1")),
            chosen("O1", &[], &["O2"])
        );
        assert_eq!(
            base(&g.settle("O2", "B", &["O1", "O2"], "A2")),
            chosen("O2", &[], &[])
        );
        // The list names commits that never arrived: no proof, no base.
        assert_eq!(
            base(&g.settle("O2", "B", &["O1", "O2"], "A")),
            chosen("B", &[], &["O1", "O2"])
        );
        // The owner has amended O1. The agent with only the old one: not the replacement, and a
        // shared ancestor proves nothing.
        let amended = ["O1", "O1x"];
        assert_eq!(
            base(&g.settle("O1x", "B", &amended, "A1")),
            chosen("O1", &[], &["O1x"])
        );
        assert_eq!(
            base(&g.settle("O1x", "B", &amended, "A")),
            chosen("B", &[], &amended)
        );
        // With the replacement too, the old one is discarded work that the review names.
        assert_eq!(
            base(&g.settle("O1x", "B", &amended, "Aboth")),
            chosen("O1x", &["O1"], &[])
        );
        // Only the replacement: the old offer is done.
        assert_eq!(
            base(&g.settle("O1x", "B", &amended, "Aold")),
            chosen("O1x", &["O1"], &[])
        );
        // The owner went back behind the base, delivered that, and went on. The old base is still in
        // the agent's history, so R does not count, however much it is an ancestor. The merged
        // offer before it does.
        let back = ["O1", "R"];
        assert_eq!(
            base(&g.settle("T3", "B", &back, "A1")),
            chosen("O1", &[], &[])
        );
        assert_eq!(
            base(&g.settle("T3", "B", &["R"], "A1")),
            chosen("B", &[], &[])
        );
        // The agent has followed: B is gone from its history.
        assert_eq!(
            base(&g.settle("T3", "B", &back, "Aback")),
            chosen("R", &["O1"], &[])
        );
        // The owner's present commit counts as it is, also behind the base during review.
        assert_eq!(base(&g.settle("R", "B", &[], "A")), chosen("R", &[], &[]));
        // The owner took back a delivered commit that the agent has merged. The review names it.
        assert_eq!(
            base(&g.settle("B", "B", &["O1"], "A1")),
            chosen("B", &["O1"], &[])
        );
        // The agent has rewritten its history without the base.
        assert_eq!(base(&g.settle("B", "B", &[], "T3")), None);
        assert_eq!(base(&g.settle("O1", "B", &["O1"], "T3")), None);
    }

    #[test]
    fn the_agent_is_never_asked_about_the_owners_commits() {
        // Each question names a commit of the agent's history, or two commits of the owner.
        let g = Graph::new(&[("B", &[]), ("O1", &["B"]), ("O2", &["O1"]), ("A", &["O1"])]);
        let (_, asked) = g.settle("O2", "B", &["O1", "O2"], "A");
        let owners = ["B", "O1", "O2"];
        for (of, commit) in &asked {
            assert!(owners.contains(&&**commit), "{asked:?}");
            assert!(of == "A" || owners.contains(&&**of), "{asked:?}");
        }
        assert!(asked.contains(&("A".into(), "O2".into())), "{asked:?}");
        let mut seen = HashSet::new();
        for pair in &asked {
            assert!(seen.insert(pair), "{asked:?}");
        }
    }

    /// The whole handover without a yard: the copy's Git answers directly, the export leaves out
    /// the owner's commits, and the checks outside decide. Returns what they found and the next note.
    fn hand_over(w: &Work, meta: &CopyMetadata) -> SandyardResult<(Settled, CopyMetadata, String)> {
        let tip = owner_tip(meta)?;
        let order = candidates(meta, &tip)?;
        let mut ask = |args: &[&str]| {
            let out = w.p.plain(&w.p.agent).args(args).output().unwrap();
            let nothing = out.status.code() == Some(1) && out.stderr.is_empty();
            match out.status.success() {
                true if matches!(args, ["rev-list", "--ignore-missing", ..]) => {
                    matching_history(&order, &mut out.stdout.as_slice())
                }
                true => Ok(out.stdout),
                false if nothing && args.starts_with(&["rev-parse", "-q"]) => Ok(vec![]),
                false => Err(invalid(String::from_utf8_lossy(&out.stderr).into_owned())),
            }
        };
        let branch = format!("refs/heads/{}", meta.branch);
        let hint = choose_in_copy(&branch, meta, review_order(meta, &tip, &order), &mut ask)?;
        let hint = hint.ok_or_else(|| no_base(meta, &tip))?;
        let chosen = hint.tip;
        let file = w.file();
        let _ = fs::remove_file(&file);
        let import = if order.contains(&chosen) {
            Import::At(&chosen)
        } else {
            let mut words = vec!["bundle", "create", "-q", "--version=2"];
            words.extend([
                file.to_str().unwrap(),
                &hint.source,
                "--not",
                "--ignore-missing",
            ]);
            words.extend(hint.exclude.iter().map(String::as_str));
            w.agent(&words);
            Import::Bundle(File::open(&file).unwrap(), &hint.source, &chosen)
        };
        let dir = tempfile::tempdir_in(&w.p.root).unwrap();
        let (summary, settled, note) =
            super::receive(dir.path(), meta, &tip, &order, import, MAX_TREE)?;
        let report = crate::report::build_review_report(&summary, &meta.branch)?;
        Ok((settled, note, crate::report::format_review_report(&report)))
    }

    #[test]
    fn fifty_offers_take_one_walk_of_the_branch_for_selection_and_export() {
        let w = Work::new();
        let mut order: Vec<_> = (1..=50).map(|i| format!("{i:040x}")).collect();
        order.push(w.meta.base_commit.clone());
        let mut calls = 0;
        let hint = choose_in_copy("main", &w.meta, &order, &mut |args| {
            calls += 1;
            Ok(w.p.plain(&w.p.agent).args(args).output().unwrap().stdout)
        })
        .unwrap()
        .unwrap();
        assert_eq!(hint.exclude, [w.meta.base_commit]);
        assert_eq!(calls, 4);
    }

    #[test]
    fn a_renamed_branch_at_the_recorded_base_has_no_new_commits() {
        let w = Work::new();
        w.agent(&["reset", "-q", "--hard", &w.meta.base_commit]);
        w.agent(&["branch", "-m", "renamed"]);
        let (settled, note, _) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(settled.base, w.meta.base_commit);
        assert_eq!(note, w.meta);
    }

    #[test]
    fn standing_on_the_delivery_does_not_integrate_it() {
        let mut w = Work::new();
        let base = w.meta.base_commit.clone();
        w.agent(&["reset", "-q", "--hard", &base]);
        w.owner(&["commit", "-q", "--allow-empty", "-m", "owner"]);
        let tip = w.p.head(&w.p.owner);
        w.agent(&[
            "fetch",
            "-q",
            "../owner",
            "main:refs/heads/yours/main",
            "main:refs/sandyard/yours/main",
        ]);
        w.agent(&["switch", "-q", "yours/main"]);
        assert_eq!(
            hand_over(&w, &w.meta).unwrap_err().kind,
            RefusalKind::BranchMoved
        );
        w.meta.offers.push(tip.clone());
        w.agent(&["switch", "-q", "--detach", "refs/sandyard/yours/main"]);
        let (_, note, _) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(note.base_commit, base);
        assert_eq!(
            finish(&w.file(), &w.meta, &note, &tip, false)
                .unwrap_err()
                .kind,
            RefusalKind::BranchMoved
        );
        w.agent(&["switch", "-q", "main"]);
        w.agent(&["merge", "-q", "--ff-only", &tip]);
        w.agent(&["branch", "-m", "renamed"]);
        assert_eq!(hand_over(&w, &w.meta).unwrap().1.base_commit, tip);
    }

    #[test]
    fn an_intermediate_commit_can_be_exported_before_and_after_rollback() {
        let mut w = Work::new();
        let base = w.meta.base_commit.clone();
        w.owner(&["commit", "-q", "--allow-empty", "-m", "middle"]);
        let middle = w.p.head(&w.p.owner);
        w.owner(&["commit", "-q", "--allow-empty", "-m", "end"]);
        let tip = w.p.head(&w.p.owner);
        w.meta.offers.push(tip.clone());
        w.agent(&["fetch", "-q", "../owner", "main:refs/sandyard/yours/main"]);
        w.agent(&["reset", "-q", "--hard", &middle]);
        let (_, note, _) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(
            finish(&w.file(), &w.meta, &note, &tip, false)
                .unwrap_err()
                .kind,
            RefusalKind::BranchMoved
        );
        w.owner(&["reset", "-q", "--hard", &base]);
        assert_eq!(hand_over(&w, &w.meta).unwrap().1.base_commit, base);
    }

    #[test]
    fn review_skips_pruned_commits() {
        let mut w = Work::new();
        let base = w.meta.base_commit.clone();
        w.owner(&["commit", "-q", "--allow-empty", "-m", "prune"]);
        let old = w.p.head(&w.p.owner);
        w.meta.offers.push(old.clone());
        w.owner(&["reset", "-q", "--hard", &base]);
        assert_eq!(candidates(&w.meta, &base).unwrap(), [base.clone(), old]);
        w.owner(&["reflog", "expire", "--expire=now", "--all"]);
        w.owner(&["prune", "--expire=now"]);
        assert_eq!(candidates(&w.meta, &base).unwrap(), [base]);
    }

    #[test]
    fn a_delivered_commit_counts_only_when_the_agents_history_has_it() {
        let mut w = Work::new();
        let base = w.meta.base_commit.clone();
        let mine = w.p.head(&w.p.agent);
        let me = ["-c", "user.name=A", "-c", "user.email=a@example.invalid"];
        let agent = |w: &Work, words: &[&str]| w.agent(&[&me[..], words].concat());
        w.p.write("offered.txt", "1\n");
        w.p.commit(&w.p.owner, "offered");
        let first = w.p.head(&w.p.owner);
        w.meta.offers = vec![first.clone()];
        w.meta.reviewed_commit = Some(mine.clone());
        // The import has put the delivery into the copy. The agent has not merged it, and points the
        // delivery ref and its HEAD at the owner's commit.
        agent(
            &w,
            &["fetch", "-q", "../owner", "+main:refs/sandyard/yours/main"],
        );
        for forged in ["true", "detach"] {
            if forged == "detach" {
                agent(
                    &w,
                    &["switch", "-q", "--detach", "refs/sandyard/yours/main"],
                );
            }
            let (settled, note, _) = hand_over(&w, &w.meta).unwrap();
            assert_eq!(settled.base, base, "{forged}");
            assert_eq!(
                (note.base_commit, note.offers),
                (base.clone(), vec![first.clone()])
            );
            assert_eq!(note.reviewed_commit, Some(mine.clone()));
        }
        agent(&w, &["switch", "-q", "main"]);
        // A merge, and a rebase onto the delivered commit.
        let saved = w.p.head(&w.p.agent);
        for way in ["merge", "rebase"] {
            agent(&w, &["reset", "-q", "--hard", &saved]);
            match way {
                "merge" => agent(
                    &w,
                    &["merge", "-q", "--no-edit", "refs/sandyard/yours/main"],
                ),
                _ => agent(&w, &["rebase", "-q", "refs/sandyard/yours/main"]),
            };
            let (settled, note, _) = hand_over(&w, &w.meta).unwrap();
            assert_eq!(settled.base, first, "{way}");
            assert_eq!(note.base_commit, first);
            assert!(note.offers.is_empty() && note.given.is_empty(), "{note:?}");
            assert_eq!(note.reviewed_commit, None);
        }
        // A second offer that the agent has not merged: the first one stays the base, and only the
        // second stays open.
        w.p.write("second.txt", "2\n");
        w.p.commit(&w.p.owner, "second");
        let second = w.p.head(&w.p.owner);
        w.meta.offers.push(second.clone());
        // The startup limit does not apply to review.
        let mut many = w.meta.clone();
        many.offers
            .extend((1..=MAX_OFFERS).map(|i| format!("{i:040x}")));
        assert_eq!(hand_over(&w, &many).unwrap().0.base, first);
        let (settled, note, _) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(settled.base, first);
        assert_eq!(
            (note.base_commit, note.offers),
            (first.clone(), vec![second.clone()])
        );
        // The owner amends the second commit after its delivery, and the agent merges both.
        agent(
            &w,
            &["fetch", "-q", "../owner", "+main:refs/sandyard/yours/main"],
        );
        agent(
            &w,
            &["merge", "-q", "--no-edit", "refs/sandyard/yours/main"],
        );
        w.owner(&["commit", "-q", "--amend", "-m", "second, amended"]);
        let amended = w.p.head(&w.p.owner);
        w.meta.offers.push(amended.clone());
        agent(
            &w,
            &["fetch", "-q", "../owner", "+main:refs/sandyard/yours/main"],
        );
        let only_old = hand_over(&w, &w.meta).unwrap().0;
        // Not the replacement: the agent's history has only the old commit.
        assert_eq!(only_old.base, second);
        agent(
            &w,
            &[
                "merge",
                "-q",
                "--no-edit",
                "-X",
                "ours",
                "refs/sandyard/yours/main",
            ],
        );
        let (settled, note, _) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(
            (settled.base, settled.discarded),
            (amended.clone(), vec![second.clone()])
        );
        assert_eq!(note.base_commit, amended);
        assert!(note.given.contains(&second), "{note:?}");
        assert!(note.offers.is_empty(), "{note:?}");
        // The agent rewrites its history without any of them.
        let root = agent(
            &w,
            &["commit-tree", &format!("{base}^{{tree}}"), "-m", "alone"],
        );
        agent(&w, &["update-ref", "refs/heads/main", &root]);
        let refusal = hand_over(&w, &w.meta).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::BranchMoved, "{refusal:?}");
    }

    #[test]
    fn copied_or_parked_history_warns_even_while_the_offer_stays_open() {
        let mut w = Work::new();
        let mine = w.p.head(&w.p.agent);
        w.p.write("key.txt", "marker");
        w.p.commit(&w.p.owner, "withdrawn");
        let old = w.p.head(&w.p.owner);
        w.owner(&["commit", "-q", "--allow-empty", "-m", "delivery"]);
        w.meta.offers.push(w.p.head(&w.p.owner));
        w.agent(&["fetch", "-q", "../owner", "main:refs/sandyard/yours/main"]);
        w.owner(&["reset", "-q", "--hard", &w.meta.base_commit]);
        w.agent(&["switch", "-q", "--detach", &old]);
        w.agent(&["update-ref", "refs/heads/main", &w.meta.base_commit]);
        let (_, note, parked) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(note.offers, w.meta.offers);
        w.meta.offers = vec![old.clone()];
        w.meta
            .offers
            .extend((1..=MAX_GIVEN).map(|i| format!("{i:040x}")));
        w.agent(&["update-ref", "refs/heads/main", &mine]);
        w.agent(&["switch", "-q", "main"]);
        let me = ["-c", "user.name=A", "-c", "user.email=a@example.invalid"];
        w.agent(&[&me[..], &["cherry-pick", &old]].concat());
        let (_, note, copied) = hand_over(&w, &w.meta).unwrap();
        assert_eq!(note.offers, w.meta.offers);
        assert!(parked.contains(&format!("{old} withdrawn")) && copied.contains("withdrawn"));
        let warns = |s: &str| s.contains("would bring them back");
        assert_eq!((warns(&parked), warns(&copied)), (true, true));
    }

    #[test]
    fn taken_back_commit_survives_open_offers_in_given_on_repeat() {
        let mut w = Work::new();
        w.p.write("key.txt", "marker");
        w.p.commit(&w.p.owner, "withdrawn");
        let old = w.p.head(&w.p.owner);
        w.agent(&["fetch", "-q", "../owner", "main:refs/sandyard/yours/main"]);
        w.owner(&["reset", "-q", "--hard", &w.meta.base_commit]);
        w.meta.given = vec![old.clone()];
        w.meta
            .offers
            .extend((1..=MAX_GIVEN).map(|i| format!("{i:040x}")));
        let me = ["-c", "user.name=A", "-c", "user.email=a@example.invalid"];
        w.agent(&[&me[..], &["cherry-pick", &old]].concat());
        let warns = |s: &str| s.contains("would bring them back");
        let (_, note, first) = hand_over(&w, &w.meta).unwrap();
        assert!(warns(&first), "{first}");
        assert!(note.given.len() <= MAX_GIVEN, "{note:?}");
        assert!(note.given.contains(&old), "{note:?}");
        let (_, note, second) = hand_over(&w, &note).unwrap();
        assert!(warns(&second), "{second}");
        assert!(note.given.len() <= MAX_GIVEN, "{note:?}");
        assert!(note.given.contains(&old), "{note:?}");
    }

    #[test]
    fn limit_given_drops_open_offers_before_the_oldest_other_entry() {
        let w = Work::new();
        let entry = |i: usize| format!("{i:040x}");
        let many = |n: usize| (0..n).map(entry).collect::<Vec<_>>();
        let mut meta = w.meta.clone();

        // Exactly MAX_GIVEN entries: nothing is dropped, even with offers among them.
        meta.given = many(MAX_GIVEN);
        meta.offers = vec![entry(1), entry(49)];
        limit_given(&mut meta);
        assert_eq!(meta.given, many(MAX_GIVEN));

        // One over the limit with two entries in `offers`: only the first of those, in
        // `given` order, goes, not the oldest entry.
        meta.given = many(MAX_GIVEN + 1);
        meta.offers = vec![entry(10), entry(1)];
        limit_given(&mut meta);
        let mut expected = many(MAX_GIVEN + 1);
        expected.remove(1);
        assert_eq!(meta.given, expected);

        // More over the limit than there are entries in `offers`: those go first, then the
        // oldest remaining entries. The order of what stays does not change.
        meta.given = many(MAX_GIVEN + 3);
        meta.offers = vec![entry(2), entry(4)];
        limit_given(&mut meta);
        let mut expected = many(MAX_GIVEN + 3);
        for at in [4, 2, 0] {
            expected.remove(at);
        }
        assert_eq!(meta.given, expected);

        // No entry in `offers`: the oldest entries go.
        meta.given = many(MAX_GIVEN + 2);
        meta.offers.clear();
        limit_given(&mut meta);
        assert_eq!(
            meta.given,
            (2..MAX_GIVEN + 2).map(entry).collect::<Vec<_>>()
        );
    }

    #[test]
    fn only_heads_with_agent_work_outrank_the_base() {
        let mut w = Work::new();
        let head = w.p.head(&w.p.agent);
        let order = [w.meta.base_commit.clone()];
        w.agent(&["switch", "-q", "--detach"]);
        w.agent(&["update-ref", "refs/heads/main", &order[0]]);
        let pick = |m: &CopyMetadata| {
            choose_in_copy("main", m, &order, &mut |args| {
                Ok(w.p.plain(&w.p.agent).args(args).output().unwrap().stdout)
            })
            .unwrap()
            .unwrap()
            .tip
        };
        assert_eq!(pick(&w.meta), head);
        w.meta.given.push(head.clone());
        assert_eq!(pick(&w.meta), order[0]);
        w.meta.offers = std::mem::take(&mut w.meta.given);
        assert_eq!(pick(&w.meta), order[0]);
    }

    #[test]
    fn a_note_is_written_only_as_it_was_read() {
        let w = Work::new();
        let dir = w.p.root.join("note");
        folders::ensure_private_dir(&dir).unwrap();
        let file = dir.join("copy.json");
        yards::write_copy_metadata(&file, &w.meta).unwrap();
        let read = yards::read_copy_metadata(&file).unwrap();
        let mut note = read.clone();
        note.given.push("1".repeat(40));
        // A sync records its offer in the meantime.
        let mut synced = read.clone();
        synced.offers.push("2".repeat(40));
        yards::write_copy_metadata(&file, &synced).unwrap();
        let refusal = write_if_unchanged(&file, &read, &note).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::BranchMoved);
        assert_eq!(yards::read_copy_metadata(&file).unwrap(), synced);
        finish(&file, &read, &note, &read.base_commit, false).unwrap();
        assert_eq!(yards::read_copy_metadata(&file).unwrap(), synced);
        // The control: without the sync the note is written.
        yards::write_copy_metadata(&file, &read).unwrap();
        finish(&file, &read, &note, &read.base_commit, true).unwrap();
        assert_eq!(yards::read_copy_metadata(&file).unwrap(), note);
    }

    #[test]
    fn header_checks_each_field() {
        let tmp = tempfile::tempdir_in("target").unwrap();
        let path = tmp.path().join("bundle");
        let version = std::str::from_utf8(safe_git::BUNDLE_V2).unwrap();
        let id = "1".repeat(40);
        let read = |version: &str, extra: &str, branch: &str| {
            fs::write(
                &path,
                format!("{version}\n-{id} old{extra}\n{id} {branch}\n\nPACK"),
            )
            .unwrap();
            header(&mut File::open(&path).unwrap(), "HEAD")
        };
        assert_eq!(read(version, "", "HEAD").unwrap(), id);
        assert_eq!(
            read("wrong", "", "HEAD").unwrap_err().message,
            "Expected a version 2 bundle."
        );
        assert_eq!(
            read(version, "", &format!("HEAD\n-{id} late"))
                .unwrap_err()
                .message,
            "Bundle prerequisite follows the branch."
        );
        assert_eq!(
            read(version, "\0", "HEAD").unwrap_err().message,
            "NUL in bundle header."
        );
        assert_eq!(
            read(version, "", "else").unwrap_err().message,
            "Unexpected bundle branch."
        );
    }

    #[test]
    fn bounded_inventory_and_offline_settings() {
        assert_eq!(capped(10_000), (10_000, false));
        assert_eq!(capped(10_100), (10_000, true));
        let mut list = Inventory::default();
        let refs = format!("{} refs/heads/feature\x1b\n", "1".repeat(40)).repeat(500);
        list.read("for-each-ref", &mut refs.as_bytes()).unwrap();
        assert_eq!((list.names.len(), list.extra), (60, 440));
        assert_eq!(list.names[0].name, "feature\\x1b");
        let words = safe_git::offline_command(&["status"]);
        assert!(words.iter().any(|w| w == "GIT_GRAFT_FILE=/dev/null/grafts"));
        for expected in ["core.hooksPath=/dev/null", "core.fsmonitor=false"] {
            assert!(words.windows(2).any(|w| w[0] == "-c" && w[1] == expected));
        }
    }

    #[test]
    fn publication_exchanges_before_cleanup() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let root = dir.path().canonicalize().unwrap();
        let stage = root.join("incoming");
        let target = root.join("old");
        fs::create_dir(&stage).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(stage.join("new"), "ready").unwrap();
        fs::write(target.join("old"), "previous").unwrap();
        publish(&stage, &target).unwrap();
        assert!(target.join("new").is_file() && stage.join("old").is_file());
    }

    #[test]
    fn borrowing_works_for_worktrees_shallow_and_shared_repositories() {
        let tmp = tempfile::tempdir_in("target").unwrap();
        let p = fixtures::TrapProject::harmless(tmp.path());
        // A legacy author timezone fails strict validation. Only the new
        // objects must be validated when a thin pack borrows this commit.
        let tree = p.must(&p.owner, &["rev-parse", "HEAD^{tree}"]);
        let raw = format!(
            "tree {tree}\nparent {}\nauthor Old <a@example.invalid> 1234567890 +000\ncommitter Old <a@example.invalid> 1234567890 +0000\n\nlegacy\n",
            p.head(&p.owner)
        );
        let legacy = p.object(&p.owner, "commit", raw.as_bytes());
        assert_eq!(p.object(&p.agent, "commit", raw.as_bytes()), legacy);
        p.must(&p.owner, &["update-ref", "refs/heads/main", &legacy]);
        let control = p
            .plain(&p.owner)
            .args(["fsck", "--strict"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&control.stderr).contains("badTimezone"),
            "{control:?}"
        );
        let fresh = p.must(
            &p.agent,
            &["commit-tree", "HEAD^{tree}", "-p", &legacy, "-m", "fresh"],
        );
        p.must(&p.agent, &["update-ref", "refs/heads/main", &fresh]);
        p.must(
            &p.owner,
            &["worktree", "add", "-q", "-b", "linked", "../linked"],
        );
        p.must(&p.root, &["clone", "-q", "--shared", "owner", "shared"]);
        p.must(
            &p.root,
            &["clone", "-q", "--no-local", "--depth=1", "owner", "shallow"],
        );
        for name in ["linked", "shallow", "shared"] {
            let owner = p.root.join(name);
            let id = yards::identify_project(&owner).unwrap();
            let base = p.head(&owner);
            let dest = owner.join("export.bundle");
            p.must(
                &p.agent,
                &[
                    "bundle",
                    "create",
                    "-q",
                    "--version=2",
                    dest.to_str().unwrap(),
                    &format!("{base}..main"),
                ],
            );
            let meta = CopyMetadata {
                offers: Vec::new(),
                review: None,
                branch: if name == "linked" { "linked" } else { "main" }.into(),
                base_commit: base.clone(),
                place: safe_git::record_place(&id).unwrap(),
                reviewed_commit: None,
                reviewed_base: None,
                reviewed_branch: None,
                places_left_behind: 0,
                landing_started: None,
                landing_unsure: None,
                landed: None,
                given: vec![],
                taken_over: vec![],
                told: vec![],
                uncommitted_excluded: vec![],
                secret_warnings: vec![],
                has_submodules: true,
                has_git_lfs: false,
                neutral_author: false,
            };
            let dir = tempfile::tempdir_in(&p.root).unwrap();
            let file = || File::open(&dest).unwrap();
            let actual = receive(
                dir.path(),
                &meta,
                Some((file(), "refs/heads/main", &p.head(&p.agent))),
                MAX_TREE,
            )
            .unwrap();
            assert_eq!(actual.head_commit, p.head(&p.agent));
            let alt = dir.path().join("objects/info/alternates");
            assert_eq!(
                fs::read_to_string(&alt).unwrap().trim_end(),
                meta.place.common_dir.join("objects").to_str().unwrap()
            );
            assert_eq!(dir.path().join("shallow").exists(), name == "shallow");
            assert!(
                SafeGit::own(dir.path())
                    .args(["cat-file", "-e", &base])
                    .run()
                    .unwrap()
                    .status_code
                    == 0
            );
            if name == "shared" {
                let mut pack = file();
                header(&mut pack, "refs/heads/main").unwrap();
                let err = index_pack(dir.path(), pack, 32, MAX_PACK).unwrap_err();
                assert!(err.message.contains("maximum allowed size"), "{err:?}");
            }
            fs::remove_file(alt).unwrap();
            assert_eq!(
                SafeGit::own(dir.path())
                    .args(["cat-file", "-e", &base])
                    .run()
                    .unwrap()
                    .status_code,
                1
            );
            p.must(&owner, &["commit", "-qm", "moved", "--allow-empty"]);
            let again = tempfile::tempdir_in(&p.root).unwrap();
            let import = (file(), "refs/heads/main", &*p.head(&p.agent));
            let err = receive(again.path(), &meta, Some(import), MAX_TREE).unwrap_err();
            assert_eq!(err.kind, RefusalKind::BranchMoved);
            assert!(err.hint.unwrap().contains("Start the yard"));
        }
    }

    #[test]
    fn receive_rejects_untrusted_history() {
        let w = Work::new();
        let (p, meta, base) = (&w.p, &w.meta, w.meta.base_commit.clone());
        let repo = &p.agent;
        let git = |args: &[&str]| p.must(repo, args);
        let tip = p.head(repo);
        let check = |refs: &[&str], limit| {
            let dir = tempfile::tempdir_in(&p.root).unwrap();
            w.bundle(refs);
            assert!(fs::metadata(w.file()).unwrap().len() < 100_000);
            let tip = p.head(repo);
            let import = (File::open(w.file()).unwrap(), "refs/heads/main", &*tip);
            receive(dir.path(), meta, Some(import), limit)
        };
        let range = format!("{base}..main");
        let unchanged = tempfile::tempdir_in(&p.root).unwrap();
        let empty = receive(unchanged.path(), meta, None, MAX_TREE).unwrap();
        assert_eq!(empty.head_commit, base);
        assert_eq!(empty.commit_count, 0);
        let normal = check(&[&range], MAX_TREE).unwrap();
        assert_eq!(normal.head_commit, tip);
        assert_eq!(normal.commit_count, 1);
        let refused = |refs: &[&str], limit, reason: &str| {
            let err = check(refs, limit).unwrap_err();
            assert!(err.message.contains(reason), "{err:?}");
        };
        git(&["branch", "second"]);
        refused(&["main", "second"], MAX_TREE, "multiple branches");
        let original = git(&["rev-parse", "HEAD^{tree}"]);
        let unrelated = git(&["commit-tree", &original, "-m", "independent"]);
        let point = |id: &str| {
            git(&["update-ref", "refs/heads/main", id]);
        };
        point(&unrelated);
        refused(&["main"], MAX_TREE, "has rewritten it");
        let commit = |tree: &str, parent: &str| {
            let next = git(&["commit-tree", tree, "-p", parent, "-m", "trial"]);
            point(&next);
            next
        };
        let entry = |mode: &str, name: &str, object: &str| {
            let mut raw = format!("{mode} {name}\0").into_bytes();
            raw.extend(
                (0..40)
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&object[i..i + 2], 16).unwrap()),
            );
            raw
        };
        let blob = p.object(repo, "blob", b"x");
        let invalid = p.object(repo, "tree", &entry("100644", ".git", &blob));
        commit(&invalid, &base);
        refused(&[&range], MAX_TREE, "hasDotgit");
        let sub = git(&["rev-parse", &format!("{base}:sub")]);
        let link = entry("160000", "sub", &sub);
        for entries in [
            [entry("160000", "added", &base), link.clone()].concat(),
            entry("160000", "sub", &base),
            entry("100644", "plain", &blob),
        ] {
            let tree = p.object(repo, "tree", &entries);
            let bad = commit(&tree, &base);
            assert_ne!(git(&["ls-tree", &bad]), git(&["ls-tree", &base]));
            refused(&[&range], MAX_TREE, "changes a submodule");
        }
        // Reuse the same 1 MiB blob. No checkout, just a few KiB of packed data.
        let zeros = p.object(repo, "blob", &vec![0; 1 << 20]);
        let mut entries = link;
        for i in 0..1025 {
            entries.extend(entry("100644", &format!("z{i:04}"), &zeros));
        }
        let large = p.object(repo, "tree", &entries);
        let middle = commit(&large, &base);
        entries.extend(entry("100644", "zz-line", &blob));
        let one_more = commit(&p.object(repo, "tree", &entries), &middle);
        assert_eq!(
            check_commits(&repo.join(".git"), &middle, &one_more, MAX_TREE).unwrap(),
            (1, 1)
        );
        point(&middle);
        let reason = format!("Up to the commit {middle}, the agent's work adds");
        refused(&[&range], MAX_TREE, &reason);
        commit(&original, &middle);
        refused(&[&range], MAX_TREE, &reason);
        let accepted = check(&[&range], MAX_TREE * 2).unwrap();
        assert_eq!(accepted.commit_count, 2);
        // The large files are gone again, and nothing but the agent's first commit is left.
        assert_eq!(accepted.unpacked_bytes, normal.unpacked_bytes);
    }

    /// The trap project with a bundle of the agent's branch `main`.
    struct Work {
        p: fixtures::TrapProject,
        meta: CopyMetadata,
        _tmp: tempfile::TempDir,
    }

    impl Work {
        fn new() -> Self {
            let tmp = tempfile::tempdir_in("target").unwrap();
            let p = fixtures::TrapProject::harmless(tmp.path());
            let project = yards::identify_project(&p.owner).unwrap();
            let meta = CopyMetadata {
                offers: Vec::new(),
                review: None,
                branch: "main".into(),
                base_commit: p.head(&p.owner),
                place: safe_git::record_place(&project).unwrap(),
                reviewed_commit: None,
                reviewed_base: None,
                reviewed_branch: None,
                places_left_behind: 0,
                landing_started: None,
                landing_unsure: None,
                landed: None,
                given: vec![],
                taken_over: vec![],
                told: vec![],
                uncommitted_excluded: vec![],
                secret_warnings: vec![],
                has_submodules: true,
                has_git_lfs: false,
                neutral_author: false,
            };
            Self { p, meta, _tmp: tmp }
        }
        fn owner(&self, args: &[&str]) -> String {
            self.p.must(&self.p.owner, args)
        }
        fn agent(&self, args: &[&str]) -> String {
            self.p.must(&self.p.agent, args)
        }
        fn tree(&self, repo: &Path, lines: &str) -> String {
            self.feed(repo, &["mktree"], lines, "tree");
            fs::read_to_string(self.p.root.join("tree"))
                .unwrap()
                .trim()
                .into()
        }
        /// Runs Git with a text as its input and adds the answer to a file.
        fn feed(&self, repo: &Path, args: &[&str], text: &str, to: &str) {
            let (input, to) = (self.p.root.join("input"), self.p.root.join(to));
            fs::write(&input, text).unwrap();
            let _ = (to.ends_with("tree")).then(|| fs::remove_file(&to));
            let to = File::options().create(true).append(true).open(to).unwrap();
            let mut git = self.p.plain(repo);
            let git = git.args(args).stdin(File::open(input).unwrap()).stdout(to);
            assert!(git.status().unwrap().success(), "{args:?}");
        }
        /// A commit of the agent, which becomes its branch.
        fn commit(&self, tree: &str, parents: &[&str]) -> String {
            let mut args = vec!["commit-tree", tree, "-m", "work"];
            args.extend(parents.iter().flat_map(|p| ["-p", *p]));
            let id = self.agent(&args);
            self.agent(&["update-ref", "refs/heads/main", &id]);
            id
        }
        fn file(&self) -> PathBuf {
            self.p.root.join("commits.bundle")
        }
        fn bundle(&self, refs: &[&str]) {
            let file = self.file();
            let create = [
                "bundle",
                "create",
                "-q",
                "--version=2",
                file.to_str().unwrap(),
            ];
            self.agent(&[&create, refs].concat());
        }
        /// A bundle that the agent wrote itself, with any pack.
        fn own_bundle(&self, repo: &Path, tip: &str, without: &[&str]) {
            let base = &self.meta.base_commit;
            let version = std::str::from_utf8(safe_git::BUNDLE_V2).unwrap();
            let start = format!("{version}\n-{base} base\n{tip} refs/heads/main\n\n");
            fs::write(self.file(), start).unwrap();
            let mut wish = format!("{tip}\n^{base}\n");
            for id in without {
                wish += &format!("^{id}\n");
            }
            // With "--shallow", Git also takes differences from commits that are no parents.
            let args = "pack-objects -q --revs --thin --shallow --window=50 --stdout";
            let args: Vec<_> = args.split(' ').collect();
            self.feed(repo, &args, &wish, "commits.bundle");
        }
        fn receive(&self, tip: &str) -> (tempfile::TempDir, SandyardResult<HandoverSummary>) {
            let dir = tempfile::tempdir_in(&self.p.root).unwrap();
            let file = File::open(self.file()).unwrap();
            let bundle = Some((file, "refs/heads/main", tip));
            let answer = receive(dir.path(), &self.meta, bundle, MAX_TREE);
            (dir, answer)
        }
        fn handed_over(&self, tip: &str) -> SandyardResult<HandoverSummary> {
            self.bundle(&[&format!("{}..main", self.meta.base_commit)]);
            self.receive(tip).1
        }
        fn loose(&self, id: &str) -> std::path::PathBuf {
            let objects = self.p.agent.join(".git/objects");
            objects.join(&id[..2]).join(&id[2..])
        }
    }

    #[test]
    fn an_object_from_outside_the_copy_is_refused() {
        let w = Work::new();
        let base = &w.meta.base_commit;
        // The owner has a second branch that the agent never gets.
        w.owner(&["switch", "-q", "-c", "private"]);
        fs::create_dir(w.p.owner.join("folder")).unwrap();
        w.p.write("folder/private.txt", "PRIVATE");
        w.p.commit(&w.p.owner, "private work");
        let commit = w.p.head(&w.p.owner);
        let folder = w.owner(&["rev-parse", "HEAD:folder"]);
        let file = w.owner(&["rev-parse", "HEAD:folder/private.txt"]);
        w.owner(&["switch", "-q", "main"]);
        let tree = w.agent(&["rev-parse", &format!("{base}^{{tree}}")]);
        let files = w.agent(&["ls-tree", &tree]) + "\n";
        let with = |entry: String| w.tree(&w.p.agent, &format!("{files}{entry}\n"));

        let other_file = w.p.object(&w.p.agent, "blob", b"anything");
        let other_folder = w.tree(&w.p.agent, &format!("100644 blob {other_file}\tx\n"));
        let other_commit = w.agent(&["commit-tree", &tree, "-m", "other"]);
        for (kind, id, other) in [
            ("blob", &file, &other_file),
            ("tree", &folder, &other_folder),
            ("commit", &commit, &other_commit),
        ] {
            assert!(!w.loose(id).exists());
            // The agent knows only the number, and puts another object there.
            fs::create_dir_all(w.loose(id).parent().unwrap()).unwrap();
            fs::copy(w.loose(other), w.loose(id)).unwrap();
            let tip = match kind {
                "blob" => w.commit(&with(format!("100644 blob {id}\tz")), &[base]),
                "tree" => w.commit(&with(format!("040000 tree {id}\tz")), &[base]),
                _ => w.commit(&tree, &[base, id]),
            };
            w.bundle(&[&format!("{base}..main")]);
            let (repo, answer) = w.receive(&tip);
            let refusal = answer.unwrap_err();
            assert!(
                refusal.message.contains("from outside its copy"),
                "{kind}: {refusal:?}"
            );
            if kind == "blob" {
                let mut meta = w.meta.clone();
                meta.offers.push(commit.clone());
                let dir = tempfile::tempdir_in(&w.p.root).unwrap();
                let bundle = Some((
                    File::open(w.file()).unwrap(),
                    "refs/heads/main",
                    tip.as_str(),
                ));
                let err = receive(dir.path(), &meta, bundle, MAX_TREE).unwrap_err();
                assert!(err.message.contains("from outside its copy"), "{err:?}");
            }
            // Without this check, Git finds the owner's object there.
            let shown = SafeGit::own(repo.path())
                .args(["cat-file", "-p", id])
                .read()
                .unwrap();
            let text = String::from_utf8_lossy(&shown);
            let secret = ["PRIVATE", "private.txt", "private work"];
            assert!(secret.iter().any(|s| text.contains(s)), "{kind}: {text}");
            fs::remove_file(w.loose(id)).unwrap();
        }

        // The same file is accepted when it arrives in the bundle.
        assert_eq!(w.p.object(&w.p.agent, "blob", b"PRIVATE"), file);
        let tip = w.commit(&with(format!("100644 blob {file}\tz")), &[base]);
        assert_eq!(w.handed_over(&tip).unwrap().unpacked_bytes, 7);
    }

    #[test]
    fn a_pack_cannot_borrow_a_private_object_and_may_borrow_old_ones() {
        let mut w = Work::new();
        let long = |end: &str| {
            let lines =
                (0..2000u64).map(|i| format!("{:x}\n", i.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            lines.collect::<String>() + end
        };
        // An old file of the owner that the newest commit does not have any more.
        w.p.write("old.txt", &long("old\n"));
        w.p.commit(&w.p.owner, "with the old file");
        let old = w.owner(&["rev-parse", "HEAD:old.txt"]);
        w.owner(&["rm", "-q", "old.txt"]);
        w.p.commit(&w.p.owner, "without it");
        w.meta.base_commit = w.p.head(&w.p.owner);
        let base = w.meta.base_commit.clone();
        w.owner(&["switch", "-q", "-c", "private"]);
        w.p.write("z.txt", &long("private\n"));
        w.p.commit(&w.p.owner, "private work");
        let (private, secret) = (w.p.head(&w.p.owner), w.owner(&["rev-parse", "HEAD:z.txt"]));
        w.owner(&["switch", "-q", "main"]);

        // This pack leaves out the old file. It belongs to the history of the base.
        let files = w.owner(&["ls-tree", &base]) + "\n";
        let tree = w.tree(&w.p.owner, &format!("{files}100644 blob {old}\told.txt\n"));
        let tip = w.owner(&["commit-tree", &tree, "-p", &base, "-m", "brought back"]);
        w.own_bundle(&w.p.owner, &tip, &[&old]);
        let (_repo, answer) = w.receive(&tip);
        assert_eq!(answer.unwrap().unpacked_bytes, long("old\n").len() as u64);

        // This one holds a file only as a difference from the private file. Git then copies the
        // private file into the received pack, and it looks as if it had arrived.
        let like =
            w.p.object(&w.p.owner, "blob", long("private\nand more\n").as_bytes());
        let tree = w.tree(&w.p.owner, &format!("{files}100644 blob {like}\tz.txt\n"));
        let tip = w.owner(&["commit-tree", &tree, "-p", &base, "-m", "a difference"]);
        w.own_bundle(&w.p.owner, &tip, &[&private]);
        let (repo, answer) = w.receive(&tip);
        fs::remove_file(repo.path().join("objects/info/alternates")).unwrap();
        let copied = SafeGit::own(repo.path())
            .args(["cat-file", "-e", &secret])
            .run()
            .unwrap();
        assert_eq!(copied.status_code, 0, "the pack should hold a copy");
        let refusal = answer.unwrap_err();
        // The pack can need the folder of the private commit too. The lower number is named.
        let folder = w.owner(&["rev-parse", "private^{tree}"]);
        let named = [secret, folder]
            .iter()
            .any(|id| refusal.message.contains(id));
        assert!(named, "{refusal:?}");
        assert!(
            refusal.message.contains("from outside its copy"),
            "{refusal:?}"
        );
    }

    #[test]
    fn the_last_commit_is_compared_with_the_base() {
        let mut w = Work::new();
        let base = w.meta.base_commit.clone();
        let refused = |w: &Work, tip: &str, reason: &str| {
            let refusal = w.handed_over(tip).unwrap_err();
            assert!(refusal.message.contains(reason), "{refusal:?}");
        };
        let files = w.agent(&["ls-tree", &base]) + "\n";

        // The merge does not differ from its first parent, which the agent made without a base.
        let blob = w.p.object(&w.p.agent, "blob", b"x");
        let replaced = w.tree(&w.p.agent, &format!("100644 blob {blob}\tsub\n"));
        let root = w.commit(&replaced, &[]);
        let tip = w.commit(&replaced, &[&root, &base]);
        assert_eq!(w.agent(&["diff", "--name-only", &root, &tip]), "");
        refused(
            &w,
            &tip,
            "The agent's work adds, deletes or changes a submodule.",
        );

        // Each commit is below the limit, and all of them are not.
        let part = w.p.object(&w.p.agent, "blob", &vec![0; 1 << 20]);
        let names = (0..600).map(|i| format!("100644 blob {part}\t{i}\n"));
        let part = w.tree(&w.p.agent, &names.collect::<String>());
        let one = w.tree(&w.p.agent, &format!("{files}040000 tree {part}\tz1\n"));
        let first = w.commit(&one, &[&base]);
        let size = 600 << 20;
        assert_eq!(w.handed_over(&first).unwrap().unpacked_bytes, size);
        let moved = w.tree(&w.p.agent, &format!("{files}040000 tree {part}\tz2\n"));
        let tip = w.commit(&moved, &[&first]);
        assert_eq!(w.handed_over(&tip).unwrap().unpacked_bytes, size);
        let both = format!("{files}040000 tree {part}\tz1\n040000 tree {part}\tz2\n");
        let tip = w.commit(&w.tree(&w.p.agent, &both), &[&first]);
        refused(&w, &tip, "the agent's work adds or changes at least 1 GiB");

        // The owner moves the submodule, and the copy gets that in a merge.
        let honest = format!("{files}100644 blob {blob}\tz\n");
        let mine = w.commit(&w.tree(&w.p.agent, &honest), &[&base]);
        let entry = format!("160000,{},sub", "1".repeat(40));
        w.owner(&["update-index", "--cacheinfo", &entry]);
        w.owner(&["commit", "-q", "-m", "move the submodule"]);
        w.meta.base_commit = w.p.head(&w.p.owner);
        let base = w.meta.base_commit.clone();
        w.agent(&["fetch", "-q", "../owner", "main"]);
        let files = w.agent(&["ls-tree", &base]) + "\n";
        let merged = w.tree(&w.p.agent, &format!("{files}100644 blob {blob}\tz\n"));
        let tip = w.commit(&merged, &[&mine, &base]);
        let entries = w.agent(&["diff-tree", "-r", &mine, &tip]);
        assert!(entries.contains("160000"), "{entries}");
        let summary = w.handed_over(&tip).unwrap();
        assert_eq!((summary.commit_count, summary.unpacked_bytes), (2, 1));
        let back = w.tree(&w.p.agent, &honest);
        let tip = w.commit(&back, &[&tip]);
        refused(
            &w,
            &tip,
            "The agent's work adds, deletes or changes a submodule.",
        );
    }

    #[test]
    fn only_the_selected_commit_is_received() {
        let w = Work::new();
        let tip = w.p.head(&w.p.agent);
        assert_eq!(w.handed_over(&tip).unwrap().head_commit, tip);
        let refusal = w.handed_over(&w.meta.base_commit).unwrap_err();
        let expected = "The exported commit does not match the selected branch.";
        assert_eq!(refusal.message, expected);
    }

    /// The base must be where the owner's branch ends, whatever the yard has said about it.
    #[test]
    fn the_base_is_always_the_end_of_the_owners_branch() {
        let w = Work::new();
        let refusal = |reason: &str, step: &str| {
            let refusal = w.handed_over(&w.p.head(&w.p.agent)).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::BranchMoved);
            assert!(refusal.message.contains(reason), "{refusal:?}");
            assert!(refusal.hint.unwrap().contains(step));
        };
        w.handed_over(&w.p.head(&w.p.agent)).unwrap();
        w.owner(&["commit", "-q", "--allow-empty", "-m", "newer"]);
        refusal("has moved", "\n  sandyard run --resolve ...\n");
        w.owner(&["reset", "-q", "--soft", "HEAD~1"]);
        w.owner(&["commit", "-q", "--amend", "-m", "rewritten"]);
        refusal("has moved", "\n  sandyard run --resolve ...\n");
        w.owner(&["branch", "-q", "-m", "else"]);
        refusal("Your branch \"main\" is gone", "Start the yard again");
    }

    /// Text that Git cannot make much smaller.
    fn noise(seed: u64, lines: usize) -> String {
        let mut x = seed;
        let line = |_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            format!("{x:016x}\n")
        };
        (0..lines).map(line).collect()
    }

    #[test]
    fn a_bundle_is_stopped_while_it_arrives() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let empty = || fs::read_dir(dir.path()).unwrap().next().is_none();
        let mut file = save(dir.path(), &b"12345"[..], 5).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "12345");
        assert!(empty(), "the file should have no name");
        // This source never ends, so only the limit does.
        let refusal = save(dir.path(), std::io::repeat(0), 1 << 20).unwrap_err();
        assert!(refusal.message.contains("more than 256 MiB"), "{refusal:?}");
        assert!(empty());
    }

    #[test]
    fn copies_of_older_files_count_for_the_limit_of_the_pack() {
        let mut w = Work::new();
        let mut versions = vec![];
        for i in 0..6 {
            w.p.write("big.txt", &noise(i, 10_000));
            w.p.commit(&w.p.owner, "a version");
            versions.push(w.p.head(&w.p.owner));
        }
        w.owner(&["rm", "-q", "big.txt"]);
        w.p.commit(&w.p.owner, "without it");
        w.meta.base_commit = w.p.head(&w.p.owner);
        let base = &w.meta.base_commit;
        let files = w.owner(&["ls-tree", base]);
        // Each commit has the file of an older commit again, with a small difference.
        let mut tip = base.clone();
        for i in 0..6 {
            let text = noise(i, 10_000) + "more\n";
            let id = w.p.object(&w.p.owner, "blob", text.as_bytes());
            let files = format!("{files}\n100644 blob {id}\tbig.txt\n");
            let tree = w.tree(&w.p.owner, &files);
            tip = w.owner(&["commit-tree", &tree, "-p", &tip, "-m", "a small difference"]);
        }
        let versions: Vec<_> = versions.iter().map(String::as_str).collect();
        w.own_bundle(&w.p.owner, &tip, &versions);
        assert!(fs::metadata(w.file()).unwrap().len() < 10_000);
        let import = |limit| {
            let dir = tempfile::tempdir_in(&w.p.root).unwrap();
            SafeGit::own(dir.path())
                .args(["init", "-q", "--bare", "--template="])
                .read()
                .unwrap();
            borrow(dir.path(), &w.meta).unwrap();
            let mut file = File::open(w.file()).unwrap();
            header(&mut file, "refs/heads/main").unwrap();
            index_pack(dir.path(), file, 10_000, limit)
        };
        // The six files, and the folder of the base.
        assert_eq!(import(MAX_PACK).unwrap().copied.len(), 7);
        // An error of Git, and not the end by a signal.
        let refusal = import(200_000).unwrap_err();
        assert!(refusal.message.contains("more than 512 MiB"), "{refusal:?}");
    }

    #[test]
    fn a_chain_of_commits_is_compared_with_the_base() {
        let w = Work::new();
        let base = &w.meta.base_commit;
        let files = w.agent(&["ls-tree", base]) + "\n";
        let blob = w.p.object(&w.p.agent, "blob", &[7; 100]);
        let names = (0..6).map(|i| format!("100644 blob {blob}\t{i}\n"));
        let part = w.tree(&w.p.agent, &names.collect::<String>());
        // Ten commits with 600 new bytes each, and an eleventh that removes them all.
        let (mut all, mut last, mut sixth) = (files.clone(), base.clone(), String::new());
        for i in 0..10 {
            all += &format!("040000 tree {part}\tz{i}\n");
            last = w.commit(&w.tree(&w.p.agent, &all), &[&last]);
            if i == 5 {
                sixth = last.clone();
            }
        }
        let tip = w.commit(&format!("{base}^{{tree}}"), &[&last]);
        let check = |limit| check_commits(&w.p.agent.join(".git"), base, &tip, limit);
        assert_eq!(check(6001).unwrap(), (11, 0));
        for limit in [6000, 3601] {
            let refusal = check(limit).unwrap_err();
            assert!(refusal.message.contains("at least 1 GiB"), "{refusal:?}");
        }
        // Here the seventh is the first that is too large, and the sixth is not.
        assert!(check_commits(&w.p.agent.join(".git"), base, &sixth, 3601).is_ok());

        // More files than Sandyard asks for at once, all of them new.
        let text: String = (0..5000).map(|i| format!("{i:04}\n")).collect();
        let dir = w.p.agent.join("many");
        fs::create_dir(&dir).unwrap();
        for (i, line) in text.lines().enumerate() {
            fs::write(dir.join(i.to_string()), line).unwrap();
        }
        w.agent(&["add", "many"]);
        let tree = w.agent(&["write-tree", "--prefix=many/"]);
        let tip = w.commit(
            &w.tree(&w.p.agent, &format!("{files}040000 tree {tree}\tmany\n")),
            &[base],
        );
        let (_, bytes) = check_commits(&w.p.agent.join(".git"), base, &tip, MAX_TREE).unwrap();
        assert_eq!(bytes, 20_000);
    }

    #[test]
    fn no_commit_puts_a_file_in_the_place_of_a_submodule() {
        let mut w = Work::new();
        // A second submodule in a folder, and the owner's work in both.
        let sub = w.p.owner.join("sub");
        fs::create_dir(w.p.owner.join("libs")).unwrap();
        w.owner(&["clone", "-q", "./sub", "libs/vendor"]);
        w.p.commit(&w.p.owner, "a second submodule");
        w.meta.base_commit = w.p.head(&w.p.owner);
        let base = w.meta.base_commit.clone();
        w.agent(&["fetch", "-q", "../owner", "main"]);
        let files = w.agent(&["ls-tree", &base]) + "\n";
        let whole = format!("{base}^{{tree}}");
        let blob = w.p.object(&w.p.agent, "blob", b"x");
        let without = |name: &str| {
            let other = files.lines().filter(|l| !l.ends_with(&format!("\t{name}")));
            other.map(|l| format!("{l}\n")).collect::<String>()
        };
        // One commit with this tree, and the next one puts everything back.
        let handed_over = |tree: &str| {
            let middle = w.commit(&w.tree(&w.p.agent, tree), &[&base]);
            let tip = w.commit(&whole, &[&middle]);
            (middle, w.handed_over(&tip))
        };
        for (place, mode, work) in [
            ("sub", "100644", sub.join("work")),
            ("sub", "120000", sub.join("work")),
            ("libs", "100644", w.p.owner.join("libs/vendor/work")),
        ] {
            let tree = without(place) + &format!("{mode} blob {blob}\t{place}\n");
            let (middle, answer) = handed_over(&tree);
            let refusal = answer.unwrap_err();
            let expected = format!("The commit {middle} puts a file in the place of a submodule.");
            assert_eq!(refusal.message, expected);
            // What Git does at a checkout of such a commit.
            if mode == "100644" {
                fs::write(&work, "of the owner").unwrap();
                w.owner(&["fetch", "-q", "../agent", "main"]);
                w.owner(&["checkout", "-q", &middle]);
                assert!(!work.exists());
                w.owner(&["checkout", "-q", "main"]);
            }
        }
        // Without a submodule, or with another number, nothing of the owner is deleted.
        let moved = format!("160000 commit {}\tsub\n", "1".repeat(40));
        for tree in [without("sub"), without("sub") + &moved, without("libs")] {
            assert_eq!(handed_over(&tree).1.unwrap().unpacked_bytes, 0);
        }
    }

    #[test]
    fn a_malformed_date_can_be_repaired() {
        let mut w = Work::new();
        w.p.write("old.txt", "old\n");
        w.owner(&["add", "old.txt"]);
        let tree = w.owner(&["write-tree"]);
        let old = format!(
            "tree {tree}\nparent {}\nauthor Old <a@example.invalid> 1234567890 +051800\n\
             committer Old <a@example.invalid> 1234567890 +0000\n\nold\n",
            w.meta.base_commit
        );
        let old = w.p.object(&w.p.owner, "commit", old.as_bytes());
        w.owner(&["reset", "-q", "--hard", &old]);
        w.owner(&["rm", "-q", "old.txt"]);
        w.p.commit(&w.p.owner, "without it");
        w.meta.base_commit = w.p.head(&w.p.owner);
        w.agent(&["fetch", "-q", "../owner", "main"]);
        w.agent(&["reset", "-q", "--hard", &w.meta.base_commit]);
        w.agent(&["cherry-pick", &old]);
        let tip = w.p.head(&w.p.agent);
        let refusal = w.handed_over(&tip).unwrap_err();
        assert!(refusal.message.contains("malformed date"), "{refusal:?}");
        // The message names the agent's commit by the first twelve characters of its number.
        assert!(refusal.message.contains(&tip[..12]), "{refusal:?}");
        let advice = refusal.hint.unwrap();
        let step: Vec<_> = advice.split('`').nth(1).unwrap().split(' ').collect();
        w.agent(&[&step[1..], &["--no-edit"]].concat());
        assert_eq!(
            w.handed_over(&w.p.head(&w.p.agent)).unwrap().commit_count,
            1
        );
    }

    #[test]
    fn no_usable_number_names_no_commit() {
        // No bad date line at all.
        assert_eq!(
            bad_date_commit("fatal: refusing to create malformed object"),
            None
        );
        // A line with a number that is too short.
        let short = format!("error: object {}: badDate: bad time", "7".repeat(39));
        assert_eq!(bad_date_commit(&short), None);
        // A line with a number that has another sign in it.
        let other = format!("error: object {}z: badTimezone: bad zone", "7".repeat(39));
        assert_eq!(bad_date_commit(&other), None);
    }

    #[test]
    fn a_tag_is_no_commit_and_half_an_answer_is_none() {
        let w = Work::new();
        w.agent(&["tag", "-a", "-m", "kept", "kept"]);
        let tag = w.agent(&["rev-parse", "kept"]);
        w.own_bundle(&w.p.agent, &tag, &[]);
        let refusal = w.receive(&tag).1.unwrap_err();
        assert_eq!(refusal.message, "Branch does not name a commit.");
        // The longest record that is read, with its end, and one that is one byte longer.
        let longest = format!("a\\n%0{}d\\n", LONGEST_RECORD - 1);
        let longer = format!("a\\n%0{LONGEST_RECORD}d\\n");
        for (text, wrong) in [
            ("a\\nb\\n", None),
            (&*longest, None),
            ("a\\nb", Some("Incomplete answer from Git.")),
            (&*longer, Some(TOO_LONG)),
        ] {
            let git = SafeGit::own(&w.p.root)
                .setting("alias.trial", format!("!printf '{text}' 0 #"))
                .args(["trial"]);
            let mut read = vec![];
            let answer = each(b'\n', git, |line| {
                read.push(line.len());
                Ok(())
            });
            let refusal = answer.err();
            assert_eq!(refusal.as_ref().map(|e| &*e.message), wrong);
            // A new name today does not take the path out of a commit that is there already.
            let hint = refusal.and_then(|e| e.hint).unwrap_or_default();
            let earlier = "ask the agent to do it, also in its earlier commits.";
            assert_eq!(hint.ends_with(earlier), wrong == Some(TOO_LONG), "{hint}");
            let second = (text == longest).then_some(LONGEST_RECORD as usize - 1);
            let whole = [vec![1], vec![second.unwrap_or(1)]].concat();
            assert_eq!(read, whole[..if wrong.is_none() { 2 } else { 1 }]);
        }
    }

    #[test]
    fn a_line_break_names_no_second_store() {
        let w = Work::new();
        let store = w.p.owner.join(".git/objects");
        let path = [b"/nothing\n", store.as_os_str().as_encoded_bytes()].concat();
        let repo = w.p.root.join("empty.git");
        let own = |args: &[&str]| SafeGit::own(&repo).args(args).run().unwrap().status_code;
        fs::create_dir(&repo).unwrap();
        assert_eq!(own(&["init", "-q", "--bare", "--template="]), 0);
        let there = ["cat-file", "-e", &*w.meta.base_commit];
        assert_eq!(own(&there), 1);
        // Git itself reads two folders.
        let file = repo.join("objects/info/alternates");
        fs::write(&file, [&path[..], b"\n"].concat()).unwrap();
        assert_eq!(own(&there), 0);
        for bad in [&path[..], b"/a\r", b"a"] {
            use std::os::unix::ffi::OsStrExt;
            let path = Path::new(std::ffi::OsStr::from_bytes(bad));
            let refusal = alternates(path).unwrap_err();
            assert!(refusal.message.contains("Cannot borrow"), "{refusal:?}");
        }
        assert_eq!(alternates(Path::new("/a b")).unwrap(), b"/a b\n");
    }

    #[test]
    fn cleanup_needs_the_lock_of_the_same_yard() {
        let w = Work::new();
        let project = yards::identify_project(&w.p.owner).unwrap();
        let paths = SandyardPaths::with_base(&w.p.root);
        let yard = |name: &str| {
            let id = YardId::new(name).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &project, None, Some(&id)).unwrap();
            (yards::finalize_staging_yard(&stage).unwrap(), lock)
        };
        let ((layout, lock), (_, other)) = (yard("yard-1"), yard("yard-2"));
        let stage = format!(".handover-{}", layout.yard_id);
        let stage = layout.review_repo_dir.with_file_name(stage);
        fs::create_dir_all(&stage).unwrap();
        let refusal = cleanup_handover(&layout, &other).unwrap_err();
        assert_eq!(refusal.message, "Wrong yard lock.");
        assert!(stage.exists());
        cleanup_handover(&layout, &lock).unwrap();
        assert!(!stage.exists());
    }

    #[test]
    fn only_places_without_a_branch_are_taken_from_the_worktrees() {
        let mut list = Inventory::default();
        let id = "1".repeat(40);
        let text = format!(
            "worktree /work/shop\0HEAD {id}\0detached\0\0worktree /a\x1b\0HEAD {id}\0branch refs/heads/x\0\0\
             worktree /b\x1b\0HEAD {id}\0detached\0prunable gone\0\0"
        );
        list.read("worktree", &mut text.as_bytes()).unwrap();
        let names: Vec<_> = list
            .names
            .iter()
            .map(|l| (&*l.name, l.unless_on_branch))
            .collect();
        assert_eq!(
            names,
            [("(detached HEAD)", false), ("(worktree b\\x1b)", true)]
        );
        assert_eq!(list.extra, 0);
        // The paths of both, because files that are not committed can be there.
        assert_eq!(list.worktrees.names, ["/a\\x1b", "/b\\x1b"]);
        let long = text.repeat((1 << 20) / text.len() + 1);
        list.read("worktree", &mut long.as_bytes()).unwrap();
        assert!(list.names.len() <= 1 + MAX_ASKED + 1);
        assert!(list.extra > 1000);
    }
}
