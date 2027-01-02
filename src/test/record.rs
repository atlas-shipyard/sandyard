//! What the last test of a copy was, for the review. One small file beside the note of the copy,
//! outside the yard: only the launcher of a test writes it, while it still holds the lock of the yard.
//!
//! The worst mistake would be to show a good end that no test had. So the file says "not known" before the
//! test starts, and only its own end changes that. It counts for one commit and one base, while the yard is
//! in the state of the test, see [`Facts::outdated`]. Everything else is "not tested". It is never a review:
//! `land` asks only what `diff` has shown.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

use super::copy::{Amount, LeftOut, TestCopy};
use super::from_base::Named;
use super::report::{FromBaseCounts, TestEnd, TestReport, end_words, quoted};
use super::worth::{Worth, WorthCounts, warning};
use crate::escape::{escape_already_escaped, shell_word};
use crate::folders::{anchor, error, pinned, private, refuse};
use crate::report::{PER_KIND, Shown};
use crate::siblings::{Facts, Why, beside};
use crate::task::report::LimitKind;
use crate::types::{
    MemoryCause, Refusal, RefusalKind, RunId, SandyardResult, Timestamp, YardLayout,
};
use crate::yards::{self, YardLock};

/// The end of the name of the file, after the name of the folder of the copy.
pub(crate) const NOTE: &str = "tested";
const VERSION_ONE: u32 = 1;
const VERSION: u32 = 2;
/// The command and the names are cut before they are written.
const MAX_BYTES: u64 = 256 << 10;
/// So many letters of the command are kept. A longer one says how much is missing.
const MAX_COMMAND: usize = 400;
/// The same for a name of `--from-base`, see [`FromBase::paths`](super::from_base::FromBase::paths).
const MAX_NAME: usize = 180;

/// Debug-only hook in the middle of each write, when half of the file is there. The word is `begin` before
/// the test and `end` after it, so a test can kill the launcher there.
#[doc(hidden)]
#[cfg(debug_assertions)]
pub static HALF_WRITTEN: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredLeftOut {
    changed: u64,
    new: u64,
}

impl From<LeftOut> for StoredLeftOut {
    fn from(value: LeftOut) -> Self {
        Self {
            changed: value.changed,
            new: value.new,
        }
    }
}

impl From<StoredLeftOut> for LeftOut {
    fn from(value: StoredLeftOut) -> Self {
        Self {
            changed: value.changed,
            new: value.new,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAmount {
    files: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFromBaseCounts {
    back: u64,
    replaced: u64,
    same: u64,
    gone: u64,
    packages: StoredAmount,
}

impl StoredFromBaseCounts {
    // Each distinct path covers at least one file in the base, and none overlap.
    fn covers(self, paths: u64) -> bool {
        self.back
            .checked_add(self.replaced)
            .and_then(|n| n.checked_add(self.same))
            .is_some_and(|total| total >= paths)
    }
}

impl From<FromBaseCounts> for StoredFromBaseCounts {
    fn from(value: FromBaseCounts) -> Self {
        Self {
            back: value.back,
            replaced: value.replaced,
            same: value.same,
            gone: value.gone,
            packages: StoredAmount {
                files: value.packages.files,
                bytes: value.packages.bytes,
            },
        }
    }
}

impl From<StoredFromBaseCounts> for FromBaseCounts {
    fn from(value: StoredFromBaseCounts) -> Self {
        Self {
            back: value.back,
            replaced: value.replaced,
            same: value.same,
            gone: value.gone,
            packages: Amount {
                files: value.packages.files,
                bytes: value.packages.bytes,
            },
        }
    }
}

/// Reads an optional field while keeping key absence distinct from an explicit `null`.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    field: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(field).map(Some)
}

/// One test, as the launcher saw it from outside. The agent has chosen nothing in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    version: u32,
    /// The state of the yard, the same as the note about changed files has.
    facts: Facts,
    commit: String,
    base: String,
    run: RunId,
    /// The words of the caller as for a shell, safe to show and cut.
    command: String,
    /// What the caller took from the base commit, by their own names. Nothing without `--from-base`.
    from_base: Option<Named>,
    end: TestEnd,
    limit: Option<LimitKind>,
    memory_cause: Option<MemoryCause>,
    exit_code: Option<i32>,
    signal: Option<i32>,
    started_at: Option<Timestamp>,
    ended_at: Option<Timestamp>,
    /// Uncommitted files left out of the clean duplicate. Absent in version 1; present in version 2.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    left_out: Option<Option<StoredLeftOut>>,
    /// Counts from `--from-base` without file names. Absent in version 1; present in version 2.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    from_base_counts: Option<Option<StoredFromBaseCounts>>,
    /// Count-only summary of what the test result is worth. Absent in version 1; present in version 2.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    worth: Option<Option<WorthCounts>>,
}

impl Record {
    /// Whether a test can have left exactly this. If one part is wrong, nobody knows which one, so nothing of
    /// a damaged record is shown.
    fn fits_together(&self) -> bool {
        let end = (self.end, self.exit_code, self.signal);
        let is_known_end = is_known_end(end, self.limit, self.memory_cause);
        let has_its_names = self.from_base.as_ref().is_none_or(|from| {
            (1..=super::from_base::MAX_PATHS as u64).contains(&from.count)
                && from.names.len() as u64 == from.count.min(PER_KIND as u64)
                && from.names.iter().all(|name| is_as_shown(name, MAX_NAME))
        });
        let has_its_counts = match self.version {
            VERSION_ONE => {
                self.left_out.is_none() && self.from_base_counts.is_none() && self.worth.is_none()
            }
            VERSION => {
                let left_out = matches!(self.left_out, Some(Some(_)));
                let from_base_counts = match (&self.from_base, self.from_base_counts) {
                    (Some(paths), Some(Some(counts))) => counts.covers(paths.count),
                    (None, Some(None)) => true,
                    _ => false,
                };
                let worth = matches!(self.worth, Some(Some(worth)) if worth.fits_together());
                left_out && from_base_counts && worth
            }
            _ => false,
        };
        let is_commit = |id: &str| crate::sync::is_commit_id(id.as_bytes());
        is_known_end
            && has_its_names
            && has_its_counts
            && is_as_shown(&self.command, MAX_COMMAND)
            && is_commit(&self.commit)
            && is_commit(&self.base)
            && self.facts.continues(&self.base)
    }
}

/// Whether a test can have ended with this code or signal, limit and cause together.
fn is_known_end(
    end: (TestEnd, Option<i32>, Option<i32>),
    limit: Option<LimitKind>,
    memory_cause: Option<MemoryCause>,
) -> bool {
    let is_known_end = match end {
        (TestEnd::ExitedZero, code, signal) => (code, signal) == (Some(0), None),
        // The log alone cannot always tell a code from a signal. Then there is neither of them.
        (TestEnd::CommandFailed, None, None) => true,
        (TestEnd::CommandFailed, Some(code), None) => (1..=255).contains(&code),
        // The command can have ended by itself before the limit, a stop or a fault counted.
        (TestEnd::Limit, Some(code), None) => {
            limit == Some(LimitKind::Log) && (0..=255).contains(&code)
        }
        (
            TestEnd::CommandFailed | TestEnd::Limit | TestEnd::Stopped | TestEnd::NotKnown,
            None,
            Some(signal),
        ) => (1..=64).contains(&signal),
        (_, code, signal) => (code, signal) == (None, None),
    };
    let has_its_limit = match limit {
        Some(LimitKind::Memory) => end.0 == TestEnd::Limit && memory_cause.is_some(),
        Some(_) => end.0 == TestEnd::Limit && memory_cause.is_none(),
        None => end.0 != TestEnd::Limit && memory_cause.is_none(),
    };
    is_known_end && has_its_limit
}

/// Whether this text went through the escaping, which cut it after so many letters.
fn is_as_shown(text: &str, most: usize) -> bool {
    let kept = match text.rsplit_once("\\…(") {
        Some((begin, rest)) if rest.ends_with(" more bytes)") => {
            let bytes = rest.strip_suffix(" more bytes)").unwrap();
            let canonical = bytes.starts_with(|c: char| ('1'..='9').contains(&c))
                && bytes.bytes().all(|b| b.is_ascii_digit())
                && bytes.parse::<u64>().is_ok();
            let escaped_literal = begin.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1;
            if canonical && (!escaped_literal || begin.chars().count() == most) {
                begin
            } else if escaped_literal && text.chars().count() <= most {
                text
            } else {
                return false;
            }
        }
        _ => text,
    };
    !text.is_empty() && kept.chars().count() <= most && Shown::again(text).as_str() == text
}

/// A test that is about to run. It keeps the lock of the yard until its end is written down. The supervisor
/// has the same lock too, so without this launcher the yard stays taken as long as the test needs it.
pub(crate) struct Pending {
    layout: YardLayout,
    record: Record,
    _lock: OwnedFd,
}

/// Puts this test in the place of the last one, with an end that is not known. The caller holds `lock`, and
/// has seen that the yard is as it was for `copy`.
///
/// If the disk is full, the record of the last test only goes. If that is not possible either, the test must
/// not start: the review would show the earlier one for it.
pub(crate) fn begin(
    layout: &YardLayout,
    lock: &YardLock,
    copy: &TestCopy,
    worth: &Worth,
    run: &RunId,
    command: &[String],
) -> SandyardResult<Pending> {
    let pending = Pending {
        layout: layout.clone(),
        record: Record {
            version: VERSION,
            facts: copy.facts.clone(),
            commit: copy.commit.clone(),
            base: copy.base.clone(),
            run: run.clone(),
            command: shown_command(command),
            from_base: copy.from_base.as_ref().map(|from| Named {
                count: from.paths.len() as u64,
                names: from.paths.iter().take(PER_KIND).cloned().collect(),
            }),
            end: TestEnd::NotKnown,
            limit: None,
            memory_cause: None,
            exit_code: None,
            signal: None,
            started_at: None,
            ended_at: None,
            left_out: Some(Some(copy.left_out.into())),
            from_base_counts: Some(
                copy.from_base
                    .as_ref()
                    .map(|from| FromBaseCounts::from(from).into()),
            ),
            worth: Some(Some(worth.counts())),
        },
        _lock: lock.again()?,
    };
    if pending.write("begin").is_err() {
        remove(layout).map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!(
                    "The record of the last test of this yard cannot be replaced: {} Nothing has started.",
                    e.message
                ),
            )
            .with_hint("Check the disk of Sandyard's folder, for example for free space.")
        })?;
    }
    Ok(pending)
}

impl Pending {
    /// The service could not start. Remove the pending number under the lock.
    /// The previous test has already been replaced and cannot reappear.
    pub(crate) fn cancel(self) -> SandyardResult<()> {
        remove(&self.layout)
    }

    /// Writes down how the test has ended and lets the yard go. A sync error after
    /// the rename can leave the new end visible without confirming it on disk.
    pub(crate) fn end(mut self, report: &TestReport) -> SandyardResult<()> {
        let record = &mut self.record;
        record.end = report.end;
        record.limit = report.limit;
        record.memory_cause = report.memory_cause;
        record.exit_code = report.exit_code.filter(|_| report.end != TestEnd::NotKnown);
        record.signal = report.signal;
        record.started_at = report.started_at;
        record.ended_at = report.ended_at;
        self.write("end")
    }

    fn write(&self, step: &str) -> SandyardResult<()> {
        let yard = anchor(&self.layout.yard_dir)?;
        private(&yard)?;
        let bytes = serde_json::to_vec(&self.record).map_err(refuse)?;
        let name = beside(&self.layout, NOTE)?;
        yards::replace(&yard, Path::new(&name), |file| {
            let (first, second) = bytes.split_at(bytes.len() / 2);
            file.write_all(first)?;
            #[cfg(debug_assertions)]
            if let Some(hook) = HALF_WRITTEN.get() {
                hook(step);
            }
            let _ = step;
            file.write_all(second)
        })
    }
}

fn remove(layout: &YardLayout) -> SandyardResult<()> {
    let yard = anchor(&layout.yard_dir)?;
    match fs::remove_file(pinned(&yard).join(beside(layout, NOTE)?)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        gone => gone.map_err(error)?,
    }
    File::open(pinned(&yard))
        .and_then(|yard| yard.sync_all())
        .map_err(error)
}

/// Each word as the caller's shell takes it, so the ends of the words stay visible.
fn shown_command(command: &[String]) -> String {
    let words: Vec<_> = command.iter().map(|word| shell_word(word)).collect();
    // No word has a line break or an unseen letter any more. This also cuts.
    escape_already_escaped(&words.join(" "), MAX_COMMAND)
}

/// The last test of a copy, for whoever shows its work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Last {
    /// There was one, and it says nothing about this commit now. The words end in a full
    /// stop, or say what to do now.
    NotTested(&'static str),
    Tested(Box<Record>),
}

/// What is recorded about a test of exactly this commit, continuing exactly this base. `now` is the state of
/// the yard that belongs to them, or nothing if nobody could read it. Without a record there is no answer,
/// and nothing is shown.
pub(crate) fn last(
    layout: &YardLayout,
    now: Option<&Facts>,
    commit: &str,
    base: &str,
) -> Option<Last> {
    let not_tested = |why| Some(Last::NotTested(why));
    let record = match read(layout) {
        Ok(record) => record?,
        Err(_) => return not_tested("the record of the last test cannot be read."),
    };
    let unclear = "the state of the yard cannot be read.";
    let Some(now) = now else {
        return not_tested(unclear);
    };
    let has_moved = record.facts.only_the_base_differs(now);
    not_tested(match record.facts.outdated(now) {
        Some(Why::LandedSince) => {
            "commits have landed from this yard, so the last test no longer counts."
        }
        Some(Why::LandingOpen) => "a landing from this yard is unfinished.",
        Some(Why::CannotBeRead) => unclear,
        Some(_) if !has_moved => "the yard was used or changed after the last test.",
        _ if record.commit != commit => "the last test was about another commit.",
        // The work is the same and continues a newer commit of the owner. Only `diff` notes that. Until then
        // each test is about the old one, so another test alone would not help.
        _ if !now.continues(base) => {
            "the last test was made on another base. Run `sandyard diff`, and then `sandyard test` again."
        }
        _ if has_moved || record.base != base => {
            "the last test was made on another base. Run `sandyard test` again."
        }
        _ => return Some(Last::Tested(Box::new(record))),
    })
}

/// Nothing if there is no such file. A file that is damaged or from a later version is an error.
pub(crate) fn read(layout: &YardLayout) -> SandyardResult<Option<Record>> {
    let yard = anchor(&layout.yard_dir)?;
    let Some(file) = yards::optional(&yard, &beside(layout, NOTE)?)? else {
        return Ok(None);
    };
    yards::regular(&file)?;
    let mut bytes = vec![];
    File::open(pinned(&file))
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(error)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(refuse("The file is too large."));
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(refuse)?;
    match record.version {
        VERSION_ONE | VERSION if record.fits_together() => Ok(Some(record)),
        VERSION_ONE | VERSION => Err(refuse("The parts of the file do not fit together.")),
        _ => Err(refuse("The file has another version.")),
    }
}

fn shown(names: &[String]) -> Vec<String> {
    let names = names.iter().map(|name| Shown::again(name));
    names.map(|name| name.as_str().to_owned()).collect()
}

impl Last {
    /// The lines for a person. The command and the warning always stand beside the end.
    pub(crate) fn text(&self) -> String {
        let record = match self {
            Self::NotTested(why) => return format!("Last test\n  Not tested: {why}\n"),
            Self::Tested(record) => record,
        };
        let end = end_words(
            record.end,
            record.limit,
            record.memory_cause,
            record.exit_code,
            record.signal,
        );
        let time = record
            .ended_at
            .map_or("not known".into(), Timestamp::to_rfc3339);
        let mut out = format!(
            "Last test\n  command  {}\n  end      {end}\n  time     {time}\n  run      {}\n",
            Shown::again(&record.command),
            record.run
        );
        if let Some(from) = &record.from_base {
            let names = shown(&from.names);
            out += &format!("  From your base commit: {}\n", quoted(&names, from.count));
        }
        out + &format!("  {}\n", warning(record.from_base.is_some()))
    }

    /// The first `most` files that came from the owner's base commit, and how many there were.
    pub(crate) fn names_from_base(&self, most: usize) -> Option<(Vec<String>, u64)> {
        let Self::Tested(record) = self else {
            return None;
        };
        let from = record.from_base.as_ref()?;
        let names = &from.names[..from.names.len().min(most)];
        Some((shown(names), from.count))
    }

    /// The same for `--json`, or nothing (`null`) if it does not count. Only `diff` gives the command.
    pub(crate) fn facts(&self, with_command: bool) -> Option<LastTest> {
        let Self::Tested(record) = self else {
            return None;
        };
        Some(LastTest {
            run: record.run.clone(),
            command: with_command.then(|| Shown::again(&record.command).as_str().to_owned()),
            end: record.end,
            limit: record.limit,
            memory_cause: record.memory_cause,
            exit_code: record.exit_code,
            signal: record.signal,
            started_at: record.started_at,
            ended_at: record.ended_at,
            from_base: record.from_base.is_some(),
            warning: warning(record.from_base.is_some()),
            left_out: record.left_out.flatten().map(LeftOut::from),
            from_base_counts: record.from_base_counts.flatten().map(FromBaseCounts::from),
            worth: record.worth.flatten(),
        })
    }
}

/// The last test in `sandyard diff --json` and `sandyard result --json`. The agent has chosen nothing in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastTest {
    pub run: RunId,
    /// The words of the caller, escaped and cut. Only in `diff`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub end: TestEnd,
    pub limit: Option<LimitKind>,
    pub memory_cause: Option<MemoryCause>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub started_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    /// Some files came from the owner's base commit.
    pub from_base: bool,
    /// The sentence of the report of a test, always there.
    pub warning: String,
    /// Uncommitted files left out of the clean duplicate, or `None` for an older record without counts.
    pub left_out: Option<LeftOut>,
    /// Counts from `--from-base`, or `None` without `--from-base` or for an older record without counts.
    pub from_base_counts: Option<FromBaseCounts>,
    /// Count-only summary of what the test result is worth, or `None` for an older record without counts.
    pub worth: Option<WorthCounts>,
}

impl LastTest {
    /// The same question as for a [`Record`], about facts that are kept without the command.
    pub(crate) fn fits_together(&self) -> bool {
        let end = (self.end, self.exit_code, self.signal);
        // An older record has none of the counts.
        let has_counts = self.worth.is_some();
        is_known_end(end, self.limit, self.memory_cause)
            && self.command.is_none()
            && self.warning == warning(self.from_base)
            && self.left_out.is_some() == has_counts
            && self.from_base_counts.is_some() == (has_counts && self.from_base)
            // The short record omits the paths, but `--from-base` needs at least one.
            && self.from_base_counts.is_none_or(|counts| StoredFromBaseCounts::from(counts).covers(1))
            && self.worth.is_none_or(|worth| worth.fits_together())
    }
}

/// Reads a field that is there, so that `null` stays different from no field.
pub(crate) fn there<'de, D: Deserializer<'de>>(
    field: D,
) -> Result<Option<Option<LastTest>>, D::Error> {
    Option::deserialize(field).map(Some)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::handover::fixtures::TrapProject;
    use crate::result::tests::Case;
    use crate::test::copy::{Hidden, LeftOut};
    use crate::test::from_base::FromBase;
    use crate::test::report::format_human_report;
    use crate::test::worth::WARNING;
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn copy(case: &Case) -> TestCopy {
        copy_of(&case.git, &case.layout)
    }

    fn copy_of(git: &TrapProject, layout: &YardLayout) -> TestCopy {
        TestCopy {
            commit: git.head(&layout.copy_dir),
            base: git.head(&git.owner),
            commits: 1,
            commits_elsewhere: 0,
            changed_ignores: Some(0),
            left_out: LeftOut::default(),
            ignored: Default::default(),
            hidden: Hidden::default(),
            packages: vec![],
            skipped: vec![],
            from_base: None,
            facts: Facts::of(layout).unwrap(),
        }
    }

    fn worth_of(copy: &TestCopy) -> Worth {
        Worth::new(copy, Some(&BTreeSet::new())).unwrap()
    }

    fn pending(case: &Case, words: &[&str]) -> SandyardResult<Pending> {
        let words: Vec<_> = words.iter().map(|word| word.to_string()).collect();
        let run = RunId::new("test-1").unwrap();
        let copy = copy(case);
        let worth = worth_of(&copy);
        begin(&case.layout, &case.lock, &copy, &worth, &run, &words)
    }

    fn ended(end: TestEnd, exit_code: Option<i32>) -> TestReport {
        TestReport {
            end,
            exit_code,
            ended_at: Some(Timestamp::from_unix_ms(9_000)),
            ..TestReport::not_started(None, None)
        }
    }

    /// A test of one of several yards, which ended with this exit code. These files came from the base.
    pub(crate) fn of_yard(
        git: &TrapProject,
        (layout, lock): (&YardLayout, &YardLock),
        words: &[&str],
        code: i32,
        from_base: &[&str],
    ) {
        let mut copy = copy_of(git, layout);
        let files: Vec<_> = from_base.iter().map(|file| file.to_string()).collect();
        copy.from_base = (!files.is_empty()).then(|| same_files(files));
        let words: Vec<_> = words.iter().map(|word| word.to_string()).collect();
        let run = RunId::new("test-1").unwrap();
        let pending = begin(layout, lock, &copy, &worth_of(&copy), &run, &words).unwrap();
        let end = match code {
            0 => TestEnd::ExitedZero,
            _ => TestEnd::CommandFailed,
        };
        pending.end(&ended(end, Some(code))).unwrap();
    }

    /// A test of what the copy has now, which ended with exit code 0.
    pub(crate) fn good(case: &Case) {
        let pending = pending(case, &["make", "test"]).unwrap();
        pending.end(&ended(TestEnd::ExitedZero, Some(0))).unwrap();
    }

    /// The same, and it ended with exit code 1.
    pub(crate) fn failed(case: &Case) {
        let pending = pending(case, &["make", "test"]).unwrap();
        pending
            .end(&ended(TestEnd::CommandFailed, Some(1)))
            .unwrap();
    }

    fn now(case: &Case) -> Option<Last> {
        let TestCopy { commit, base, .. } = copy(case);
        let facts = Facts::of(&case.layout).unwrap();
        last(&case.layout, Some(&facts), &commit, &base)
    }

    pub(crate) fn file(case: &Case) -> std::path::PathBuf {
        case.layout.copy_dir.with_extension(NOTE)
    }

    #[test]
    fn it_counts_for_its_own_commit_base_and_state_and_for_nothing_else() {
        let case = Case::new();
        assert_eq!(now(&case), None);
        good(&case);
        let text = now(&case).unwrap().text();
        assert_eq!(
            text,
            format!(
                "Last test\n  command  make test\n  end      the command ended with exit code 0\n  \
                 time     1970-01-01T00:00:09.000Z\n  run      test-1\n  {WARNING}\n"
            )
        );
        let TestCopy {
            commit,
            base,
            facts,
            ..
        } = copy(&case);
        let why = |now: Option<&Facts>, commit: &str, base: &str| match last(
            &case.layout,
            now,
            commit,
            base,
        ) {
            Some(Last::NotTested(why)) => why,
            other => panic!("{other:?}"),
        };
        let other = "f".repeat(40);
        assert!(why(Some(&facts), &other, &base).contains("another commit"));
        let moved = "the last test was made on another base. Run `sandyard test` again.";
        assert_eq!(
            why(Some(&facts), &commit, &other),
            "the last test was made on another base. Run `sandyard diff`, and then `sandyard test` again."
        );
        assert!(why(Some(&facts), &other, &other).contains("another commit"));
        assert!(why(None, &commit, &base).contains("cannot be read"));

        // Each fact counts, also one that a later version of the note about changed files gets.
        let plain = serde_json::to_value(&facts).unwrap();
        let mut changed = 0;
        for (name, value) in [
            ("last_run", "run-9".into()),
            ("uncertain", "killed".into()),
            ("lock_text", "x".into()),
            ("lock_changed", serde_json::json!([1, 1])),
            ("copy_number", 1.into()),
            ("copy_birth", serde_json::json!([1, 1])),
            ("copy_birth", Value::Null),
            ("base_commit", other.clone().into()),
            (
                "landed",
                serde_json::json!({"from": base, "to": other, "first": true, "on_disk": true}),
            ),
            ("is_landing_open", true.into()),
            (
                "admitted",
                serde_json::json!({"checksum": "", "number": 1, "changed": [1, 1]}),
            ),
        ] {
            let mut state = plain.clone();
            assert_ne!(state[name], value, "{name}");
            state[name] = value;
            let state: Facts = serde_json::from_value(state).unwrap();
            // `diff` has noted the new base.
            let base = if name == "base_commit" { &other } else { &base };
            let words = why(Some(&state), &commit, base);
            // Whether a landing began before the test or after it, nobody has noted.
            assert!(!words.contains("since"), "{name}: {words}");
            if name == "is_landing_open" {
                assert_eq!(words, "a landing from this yard is unfinished.");
            }
            // Only a new base alone has a way out in its sentence.
            assert_eq!(words == moved, name == "base_commit", "{name}: {words}");
            changed += 1;
        }
        let names = plain.as_object().unwrap().len();
        assert_eq!(changed, names + 1, "{plain}");
        // The control: it still counts for the first ones.
        assert!(now(&case).unwrap().facts(true).is_some());
    }

    fn same_files(paths: Vec<String>) -> FromBase {
        FromBase {
            same: Named {
                count: paths.len() as u64,
                names: paths.clone(),
            },
            paths,
            ..Default::default()
        }
    }

    #[test]
    fn the_short_record_requires_a_positive_from_base_total_without_overflow() {
        let case = Case::new();
        good(&case);
        let mut test = now(&case).unwrap().facts(false).unwrap();
        assert!(test.fits_together());
        test.from_base = true;
        test.warning = warning(true);
        let fits = |(back, replaced, same)| {
            test.from_base_counts = Some(FromBaseCounts {
                back,
                replaced,
                same,
                gone: 1,
                packages: Amount::default(),
            });
            test.fits_together()
        };
        let cases = [
            (1, 0, 0),
            (0, 1, 0),
            (0, 0, 1),
            (0, 0, 0),
            (u64::MAX, 2, 0),
            (1, 1, u64::MAX),
        ];
        assert_eq!(cases.map(fits), [true, true, true, false, false, false]);
    }

    #[test]
    fn a_record_whose_parts_do_not_fit_together_is_not_shown() {
        let case = Case::new();
        let mut copy = copy(&case);
        let paths = (0..25).map(|n| format!("tests/{n}")).collect();
        copy.from_base = Some(same_files(paths));
        let run = RunId::new("test-1").unwrap();
        let worth = worth_of(&copy);
        let test = begin(
            &case.layout,
            &case.lock,
            &copy,
            &worth,
            &run,
            &["false".into()],
        );
        let failed = ended(TestEnd::CommandFailed, Some(1));
        test.unwrap().end(&failed).unwrap();
        let whole: Value = serde_json::from_slice(&fs::read(file(&case)).unwrap()).unwrap();
        let with = |changes: &[(&str, Value)]| {
            let mut record = whole.clone();
            for (name, value) in changes {
                *record.pointer_mut(name).expect(name) = value.clone();
            }
            fs::write(file(&case), record.to_string()).unwrap();
            now(&case).unwrap()
        };
        let names = |count: usize| -> Value { vec!["x"; count].into() };
        let (long, hash) = ("x".repeat(240_000), "f".repeat(40));
        let damaged: &[&[(&str, Value)]] = &[
            // One digit, or one word, makes a failure look good.
            &[("/exit_code", 0.into())],
            &[("/end", "exited-zero".into())],
            &[("/end", "exited-zero".into()), ("/exit_code", Value::Null)],
            &[("/exit_code", 256.into())],
            &[("/exit_code", (-1).into())],
            &[("/signal", 9.into())],
            &[("/signal", 0.into()), ("/exit_code", Value::Null)],
            &[("/signal", 65.into()), ("/exit_code", Value::Null)],
            &[("/end", "stopped".into())],
            &[("/end", "not-known".into())],
            &[("/end", "not-started".into())],
            &[
                ("/end", "not-started".into()),
                ("/exit_code", Value::Null),
                ("/signal", 9.into()),
            ],
            &[("/end", "limit".into()), ("/exit_code", Value::Null)],
            &[("/end", "limit".into()), ("/limit", "time".into())],
            &[("/limit", "time".into())],
            &[("/memory_cause", "own-limit".into())],
            &[
                ("/end", "limit".into()),
                ("/exit_code", Value::Null),
                ("/limit", "memory".into()),
            ],
            &[
                ("/end", "limit".into()),
                ("/exit_code", Value::Null),
                ("/limit", "disk".into()),
                ("/memory_cause", "own-limit".into()),
            ],
            &[("/command", "".into())],
            &[("/command", long.clone().into())],
            &[("/command", format!("{long}\\…(9 more bytes)").into())],
            &[(
                "/command",
                format!("x\\…({}1 more bytes)", "0".repeat(200_000)).into(),
            )],
            &[("/command", "x\\…(01 more bytes)".into())],
            &[("/command", "x\\…(0 more bytes)".into())],
            &[("/command", "x\\…(+1 more bytes)".into())],
            &[(
                "/command",
                format!("{}\\…(01 more bytes)", "x".repeat(MAX_COMMAND - 1) + "\\").into(),
            )],
            &[("/command", "false\n  end      good".into())],
            &[("/command", "\u{1b}[2J".into())],
            &[("/commit", "".into())],
            &[("/base", "HEAD".into())],
            &[("/base", hash.into())],
            &[("/from_base/count", 0.into())],
            &[("/from_base/count", 3.into())],
            &[("/from_base/count", 1001.into())],
            &[("/from_base/count", 1025.into())],
            &[("/from_base/names", names(0))],
            &[("/from_base/names", names(25))],
            &[("/from_base/names/3", "".into())],
            &[("/from_base/names/3", "a\nb".into())],
            &[("/from_base/names/3", long.into())],
            &[(
                "/from_base/names/3",
                format!("a\\…({}1 more bytes)", "0".repeat(500)).into(),
            )],
            &[("/left_out", Value::Null)],
            &[("/worth", Value::Null)],
            &[("/from_base_counts", Value::Null)],
            &[("/from_base", Value::Null)],
            &[("/worth/test_files", Value::Null)],
            &[("/worth/build_files", Value::Null)],
            &[("/worth/changed_ignores", Value::Null)],
            &[("/left_out/changed", (-1).into())],
            &[("/from_base_counts/back", (-1).into())],
            &[("/from_base_counts/same", 24.into())],
            &[("/from_base_counts/back", u64::MAX.into())],
            &[("/worth/commits", (-1).into())],
            &[("/version", 1.into())],
        ];
        for changes in damaged {
            let last = with(changes);
            let text = "Last test\n  Not tested: the record of the last test cannot be read.\n";
            assert_eq!(last.text(), text, "{changes:?}");
            assert_eq!(last.facts(true), None, "{changes:?}");
        }
        // Removing any count key from version 2 or adding unknown fields inside count objects fails closed.
        for key in ["left_out", "from_base_counts", "worth"] {
            let mut missing = whole.clone();
            missing.as_object_mut().unwrap().remove(key).unwrap();
            fs::write(file(&case), missing.to_string()).unwrap();
            assert_eq!(now(&case).unwrap().facts(true), None, "missing {key}");
        }
        for ptr in [
            "/left_out",
            "/from_base_counts",
            "/from_base_counts/packages",
            "/worth",
        ] {
            let mut extra = whole.clone();
            extra
                .pointer_mut(ptr)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("names".into(), serde_json::json!(["planted"]));
            fs::write(file(&case), extra.to_string()).unwrap();
            assert_eq!(now(&case).unwrap().facts(true), None, "extra at {ptr}");
        }
        // The control: everything that a test can leave is shown, also a long command that was cut.
        let cut = shown_command(&["x".repeat(5000)]);
        let good: &[&[(&str, Value)]] = &[
            &[],
            &[("/exit_code", 255.into())],
            &[("/end", "exited-zero".into()), ("/exit_code", 0.into())],
            &[("/exit_code", Value::Null), ("/signal", 64.into())],
            &[("/exit_code", Value::Null)],
            &[("/end", "limit".into()), ("/limit", "log".into())],
            &[
                ("/end", "limit".into()),
                ("/limit", "memory".into()),
                ("/memory_cause", "own-limit".into()),
                ("/exit_code", Value::Null),
                ("/signal", 9.into()),
            ],
            &[("/command", cut.into())],
            &[(
                "/command",
                shown_command(&["a\"\\\n\u{202e}".into()]).into(),
            )],
            &[
                ("/from_base/count", 1000.into()),
                ("/from_base_counts/back", 974.into()),
                ("/from_base_counts/replaced", 1.into()),
            ],
            &[("/from_base/names/3", "a \\\"b\\\"".into())],
            &[(
                "/from_base/names/3",
                format!("{}\\…(1 more bytes)", "a".repeat(MAX_NAME)).into(),
            )],
            &[
                ("/from_base", Value::Null),
                ("/from_base_counts", Value::Null),
            ],
            &[
                ("/worth/test_files", Value::Null),
                ("/worth/build_files", Value::Null),
                ("/worth/changed_ignores", Value::Null),
            ],
        ];
        for changes in good {
            assert!(with(changes).facts(true).is_some(), "{changes:?}");
        }
        // Version 1 records (without count fields) still read and show null counts, never 0.
        // Any count key on a version 1 record (even null) is damaged.
        for with_from_base in [false, true] {
            let mut v1 = whole.clone();
            let obj = v1.as_object_mut().unwrap();
            obj.insert("version".into(), 1.into());
            obj.remove("left_out").unwrap();
            obj.remove("from_base_counts").unwrap();
            obj.remove("worth").unwrap();
            if !with_from_base {
                obj.insert("from_base".into(), Value::Null);
            }
            fs::write(file(&case), v1.to_string()).unwrap();
            let last = now(&case).unwrap();
            let facts = last.facts(true).expect("version 1 record must still read");
            assert!(last.facts(false).unwrap().fits_together());
            assert_eq!(facts.end, TestEnd::CommandFailed);
            assert_eq!(facts.exit_code, Some(1));
            assert_eq!(facts.from_base, with_from_base);
            assert_eq!(facts.left_out, None);
            assert_eq!(facts.from_base_counts, None);
            assert_eq!(facts.worth, None);
            let json = serde_json::to_value(&facts).unwrap();
            assert!(json["left_out"].is_null(), "{json}");
            assert!(json["from_base_counts"].is_null(), "{json}");
            assert!(json["worth"].is_null(), "{json}");

            for (key, value) in [
                ("left_out", Value::Null),
                ("left_out", whole["left_out"].clone()),
                ("from_base_counts", Value::Null),
                ("from_base_counts", whole["from_base_counts"].clone()),
                ("worth", Value::Null),
                ("worth", whole["worth"].clone()),
            ] {
                let mut bad_v1 = v1.clone();
                bad_v1.as_object_mut().unwrap().insert(key.into(), value);
                fs::write(file(&case), bad_v1.to_string()).unwrap();
                assert_eq!(
                    now(&case).unwrap().facts(true),
                    None,
                    "v1 with {key} must be rejected"
                );
            }
        }
        // A real command whose 400th displayed character is a backslash (390 x's in
        // `printf $'...x\n'`, plus neighbouring lengths 389..=392) must round-trip through
        // `begin`, `end`, and `last`.
        for count in [389, 390, 391, 392] {
            let arg = format!("{}\n", "x".repeat(count));
            let test = pending(&case, &["printf", &arg]).unwrap();
            test.end(&ended(TestEnd::ExitedZero, Some(0))).unwrap();
            let last = now(&case).unwrap();
            let facts = last.facts(true).unwrap_or_else(|| {
                panic!("count {count} rejected: {}", last.text());
            });
            assert_eq!(facts.end, TestEnd::ExitedZero, "count {count}");
            assert_eq!(facts.exit_code, Some(0), "count {count}");
        }
    }

    #[test]
    fn no_part_of_a_record_is_a_record() {
        let case = Case::new();
        good(&case);
        let whole = fs::read(file(&case)).unwrap();
        for bytes in 0..whole.len() {
            fs::write(file(&case), &whole[..bytes]).unwrap();
            let last = now(&case).unwrap();
            assert!(last.text().contains("Not tested: "), "{bytes}: {last:?}");
            assert_eq!(last.facts(true), None, "{bytes}");
        }
        let change = |name: &str, value: Value| {
            let mut all: Value = serde_json::from_slice(&whole).unwrap();
            all[name] = value;
            fs::write(file(&case), all.to_string()).unwrap();
            now(&case).unwrap().facts(true).is_some()
        };
        assert!(!change("version", 0.into()));
        assert!(!change("version", 1.into()));
        assert!(!change("version", 3.into()));
        assert!(!change("more", 1.into()));
        assert!(!change("end", "passed".into()));
        assert!(!change("command", "x".repeat(300 << 10).into()));
        assert!(change("version", VERSION.into()));
        // It is a private file of the owner and no link.
        fs::rename(file(&case), case.layout.yard_dir.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("elsewhere", file(&case)).unwrap();
        assert_eq!(now(&case).unwrap().facts(true), None);
    }

    #[test]
    fn until_the_end_is_written_nobody_knows_it_and_the_yard_is_taken() {
        let case = Case::new();
        good(&case);
        let test = pending(&case, &["make", "test"]).unwrap();
        let facts = now(&case).unwrap().facts(true).unwrap();
        assert_eq!((facts.end, facts.exit_code), (TestEnd::NotKnown, None));
        let text = now(&case).unwrap().text();
        assert!(text.contains("  end      the outcome is not known\n"));
        assert!(text.contains("  time     not known\n"), "{text}");
        assert!(!text.contains("exit code 0"), "{text}");
        let Case { lock, layout, .. } = case;
        drop(lock);
        let is_free = || {
            let lock = File::open(layout.yard_dir.join(".lock")).unwrap();
            lock.try_lock().is_ok()
        };
        assert!(!is_free());
        test.end(&ended(TestEnd::CommandFailed, Some(1))).unwrap();
        // A program that another test starts can still have it for a moment.
        let begin = std::time::Instant::now();
        while !is_free() {
            assert!(begin.elapsed().as_secs() < 20);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn a_disk_that_takes_nothing_leaves_no_earlier_end() {
        let case = Case::new();
        good(&case);
        // The place of the half file is taken, so nothing can be written.
        let name = file(&case).file_name().unwrap().to_owned();
        let half = format!(".{}.new", name.to_str().unwrap());
        let half = case.layout.yard_dir.join(half);
        fs::create_dir(&half).unwrap();
        let test = pending(&case, &["true"]).unwrap();
        assert_eq!(now(&case), None);
        assert!(
            test.end(&ended(TestEnd::CommandFailed, Some(1))).is_err(),
            "the caller says that it is not saved"
        );
        assert_eq!(now(&case), None);
        // If the earlier one does not even go, no test starts.
        fs::create_dir(file(&case)).unwrap();
        let refusal = pending(&case, &["true"]).err().unwrap();
        assert!(refusal.message.contains("Nothing has started."));
        // The control: with room it works.
        fs::remove_dir(&half).unwrap();
        fs::remove_dir(file(&case)).unwrap();
        good(&case);
        assert!(now(&case).unwrap().facts(true).is_some());
    }

    #[test]
    fn a_command_cannot_pass_for_a_line_of_sandyard() {
        let shown = |words: &[&str]| {
            let words: Vec<_> = words.iter().map(|word| word.to_string()).collect();
            shown_command(&words)
        };
        assert_eq!(shown(&["make", "test"]), "make test");
        assert_eq!(shown(&["make test"]), "'make test'");
        assert_eq!(shown(&["", "a'b"]), "'' 'a'\\''b'");
        assert_eq!(shown(&["\u{1b}[2J\n"]), "$'\\x1b[2J\\n'");
        assert_eq!(shown(&["\u{202e}"]), "$'\\xe2\\x80\\xae'");
        assert!(shown(&[&"x".repeat(5000)]).ends_with("\\…(4600 more bytes)"));

        let case = Case::new();
        let words = ["\u{202e}\n  end  well\r", &" ".repeat(300), "\"\\"];
        let test = pending(&case, &words).unwrap();
        test.end(&ended(TestEnd::CommandFailed, Some(1))).unwrap();
        let last = now(&case).unwrap();
        let text = last.text();
        assert_eq!(text.lines().count(), 6, "{text}");
        assert!(text.contains("\\…(299 more spaces)"), "{text}");
        assert!(!text.contains(['\r', '\u{202e}']), "{text}");
        let command = last.facts(true).unwrap().command.unwrap();
        assert_eq!(command, shown(&words));
        assert_eq!(last.facts(false).unwrap().command, None);
    }

    #[test]
    fn every_end_has_the_warning_and_fits_the_schemas() {
        let of = |schema: &str, place: &str| {
            let schema: Value = serde_json::from_str(schema).unwrap();
            jsonschema::validator_for(schema.pointer(place).unwrap()).unwrap()
        };
        let diff = of(
            include_str!("../../docs/schema/diff.json"),
            "/properties/last_test",
        );
        let result = of(
            include_str!("../../docs/schema/result.json"),
            "/properties/data/properties/last_test",
        );
        let case = Case::new();
        for (end, limit, exit_code, signal, words) in [
            (TestEnd::ExitedZero, None, Some(0), None, "exit code 0"),
            (TestEnd::CommandFailed, None, Some(7), None, "exit code 7"),
            (TestEnd::CommandFailed, None, None, Some(9), "signal 9"),
            (TestEnd::NotStarted, None, None, None, "did not start"),
            (TestEnd::Stopped, None, None, None, "stopped"),
            (
                TestEnd::Limit,
                Some(LimitKind::Memory),
                None,
                None,
                "(the yard's own memory limit)",
            ),
            (TestEnd::NotKnown, None, None, None, "not known"),
        ] {
            for named in [false, true] {
                let mut copy = copy(&case);
                let paths = (0..25).map(|n| format!("tests/{n}\\n"));
                copy.from_base = named.then(|| same_files(paths.collect()));
                let run = RunId::new("test-1").unwrap();
                let worth = worth_of(&copy);
                let test = begin(
                    &case.layout,
                    &case.lock,
                    &copy,
                    &worth,
                    &run,
                    &["true".into()],
                );
                let report = TestReport {
                    limit,
                    signal,
                    memory_cause: limit.map(|_| MemoryCause::OwnLimit),
                    ..ended(end, exit_code)
                };
                test.unwrap().end(&report).unwrap();
                let last = now(&case).unwrap();
                let text = last.text();
                assert!(text.contains(words), "{text}");
                assert!(text.contains("  command  true\n"), "{text}");
                assert!(text.ends_with(&format!("  {}\n", warning(named))), "{text}");
                // The report of the test names them in the same way, and with the same number.
                let told = |text: &str, start: &str, end: &str| {
                    let (_, names) = text.split_once(start)?;
                    names.lines().next()?.strip_suffix(end).map(str::to_owned)
                };
                let names = told(&text, "  From your base commit: ", "");
                assert_eq!(names.is_some(), named, "{text}");
                if let Some(names) = &names {
                    assert!(names.ends_with("\"tests/19\\n\", and 5 more"), "{names}");
                }
                let from = copy.from_base.as_ref();
                let first = format_human_report(&report, from, &[], &[], 0, None);
                assert_eq!(
                    told(&first, "From your base commit (", "):"),
                    names,
                    "{first}"
                );
                for (schema, with_command) in [(&diff, true), (&result, false)] {
                    let facts = serde_json::to_value(last.facts(with_command)).unwrap();
                    assert!(schema.is_valid(&facts), "{facts}");
                    assert_eq!(facts["warning"], warning(named));
                    assert_eq!(facts["from_base"], named);
                    assert_eq!(facts["from_base_counts"].is_object(), named, "{facts}");
                    assert!(facts["left_out"].is_object(), "{facts}");
                    assert!(facts["worth"].is_object(), "{facts}");
                    // The two are not the same: only `diff` gives the command, and it has to.
                    let other = serde_json::to_value(last.facts(!with_command)).unwrap();
                    assert!(!schema.is_valid(&other), "{other}");
                    assert!(schema.is_valid(&Value::Null));
                }
            }
        }

        // Schema drift checks on the count fields of `last_test` in both `diff.json` and `result.json`,
        // plus validation of version 1 null counts and lost-base null fields.
        let mut copy = copy(&case);
        copy.from_base = Some(same_files(vec!["tests".into()]));
        let run = RunId::new("test-1").unwrap();
        let worth = worth_of(&copy);
        let test = begin(
            &case.layout,
            &case.lock,
            &copy,
            &worth,
            &run,
            &["true".into()],
        )
        .unwrap();
        test.end(&ended(TestEnd::ExitedZero, Some(0))).unwrap();
        let last = now(&case).unwrap();
        for (schema, with_command) in [(&diff, true), (&result, false)] {
            let valid = serde_json::to_value(last.facts(with_command)).unwrap();
            assert!(schema.is_valid(&valid), "{valid}");

            // Version 1 null counts validate.
            let mut v1_facts = valid.clone();
            v1_facts["left_out"] = Value::Null;
            v1_facts["from_base_counts"] = Value::Null;
            v1_facts["worth"] = Value::Null;
            assert!(schema.is_valid(&v1_facts), "{v1_facts}");

            // Lost-base null fields inside `worth` validate.
            let mut lost_base = valid.clone();
            lost_base["worth"]["test_files"] = Value::Null;
            lost_base["worth"]["build_files"] = Value::Null;
            lost_base["worth"]["changed_ignores"] = Value::Null;
            assert!(schema.is_valid(&lost_base), "{lost_base}");

            // Removing or retyping any top-level count field fails.
            for key in ["left_out", "from_base_counts", "worth"] {
                let mut removed = valid.clone();
                removed.as_object_mut().unwrap().remove(key).unwrap();
                assert!(!schema.is_valid(&removed), "removed {key}");
                let mut retyped = valid.clone();
                retyped[key] = serde_json::json!(0);
                assert!(!schema.is_valid(&retyped), "retyped {key}");
            }
            // Removing, retyping, or adding a name/extra key in any nested count object fails.
            for (ptr, keys) in [
                ("/left_out", &["changed", "new"][..]),
                (
                    "/from_base_counts",
                    &["back", "replaced", "same", "gone", "packages"][..],
                ),
                ("/from_base_counts/packages", &["files", "bytes"][..]),
                (
                    "/worth",
                    &[
                        "commits",
                        "commits_elsewhere",
                        "test_files",
                        "build_files",
                        "changed_ignores",
                        "uncommitted_in_test",
                        "hidden_folders",
                    ][..],
                ),
            ] {
                let mut extra = valid.clone();
                extra
                    .pointer_mut(ptr)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert("names".into(), serde_json::json!(["planted"]));
                assert!(!schema.is_valid(&extra), "extra at {ptr}");
                for key in keys {
                    let mut removed = valid.clone();
                    removed
                        .pointer_mut(ptr)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(*key)
                        .unwrap();
                    assert!(!schema.is_valid(&removed), "removed {ptr}/{key}");
                    let mut retyped = valid.clone();
                    retyped.pointer_mut(ptr).unwrap()[*key] = serde_json::json!("bad");
                    assert!(!schema.is_valid(&retyped), "retyped {ptr}/{key}");
                }
            }
        }
    }

    #[test]
    fn counts_match_test_report_never_store_agent_names_and_survive_before_end() {
        use crate::task::report::VerifiedLogFacts;
        use crate::test::report::assemble_test_report;
        use crate::types::{EndReason, NonoAuditStatus, RunEnd, RunOutcome, YardId};

        let case = Case::new();
        let mut copy = copy(&case);
        copy.commits = 2;
        copy.commits_elsewhere = 3;
        copy.changed_ignores = Some(1);
        copy.left_out = LeftOut { changed: 4, new: 5 };
        copy.ignored = Amount {
            files: 6,
            bytes: 4096,
        };
        copy.hidden = Hidden {
            folders: 1,
            amount: Amount {
                files: 7,
                bytes: 8192,
            },
            names: vec!["planted_hidden_venv".into()],
        };
        copy.from_base = Some(FromBase {
            paths: vec!["tests".into()],
            back: Named {
                count: 1,
                names: vec!["tests/planted_back_name".into()],
            },
            replaced: Named {
                count: 2,
                names: vec!["tests/planted_replaced_name".into()],
            },
            same: Named {
                count: 3,
                names: vec!["tests/planted_same_name".into()],
            },
            gone: Named {
                count: 4,
                names: vec!["tests/planted_gone_name".into()],
            },
            packages: Amount {
                files: 5,
                bytes: 16_384,
            },
        });
        let changed: BTreeSet<PathBuf> = [
            PathBuf::from("src/planted_name_test.rs"),
            PathBuf::from("Makefile"),
            PathBuf::from(".gitignore"),
        ]
        .into_iter()
        .collect();
        let worth = Worth::new(&copy, Some(&changed)).unwrap();
        assert_eq!(worth.counts().test_files, Some(1));
        let run = RunId::new("test-counts-1").unwrap();

        // Counts are written before the test starts, with `end: not-known` and no agent names.
        let pending = begin(
            &case.layout,
            &case.lock,
            &copy,
            &worth,
            &run,
            &["true".into()],
        )
        .unwrap();
        let raw_before = fs::read_to_string(file(&case)).unwrap();
        for forbidden in [
            "planted_hidden_venv",
            "planted_back_name",
            "planted_replaced_name",
            "planted_same_name",
            "planted_gone_name",
            "planted_name_test",
            "Makefile",
            ".gitignore",
        ] {
            assert!(
                !raw_before.contains(forbidden),
                "agent name leaked into record: {forbidden}: {raw_before}"
            );
        }
        let outcome = Ok(RunOutcome::Finished(RunEnd {
            reason: EndReason::CommandExited,
            memory_cause: None,
            memory_held: None,
            memory_unwritten: None,
            exit_code: Some(0),
            signal: None,
            nono_audit: NonoAuditStatus::Intact,
            log_path: None,
            blocked_hints: Vec::new(),
        }));
        let report = assemble_test_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(run.clone()),
            Some(&copy),
            Some(worth),
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
        );
        let report_json = serde_json::to_value(&report).unwrap();

        let before_facts = serde_json::to_value(now(&case).unwrap().facts(false).unwrap()).unwrap();
        assert_eq!(before_facts["end"], "not-known");
        assert_eq!(before_facts["left_out"], report_json["left_out"]);
        assert_eq!(before_facts["from_base_counts"], report_json["from_base"]);
        assert_eq!(before_facts["worth"], report_json["worth"]);

        // After `end`, the counts stay identical to `TestReport` in both diff and result JSON.
        pending.end(&report).unwrap();
        let last = now(&case).unwrap();
        for with_command in [true, false] {
            let facts = serde_json::to_value(last.facts(with_command).unwrap()).unwrap();
            assert_eq!(facts["end"], "exited-zero");
            assert_eq!(facts["from_base"], true);
            assert_eq!(facts["left_out"], report_json["left_out"]);
            assert_eq!(facts["from_base_counts"], report_json["from_base"]);
            assert_eq!(facts["worth"], report_json["worth"]);
            assert!(!facts.to_string().contains("planted_"), "{facts}");
        }

        // Without `--from-base`, `from_base_counts` is `null`, never zeros.
        copy.from_base = None;
        let worth = Worth::new(&copy, Some(&changed)).unwrap();
        let pending = begin(
            &case.layout,
            &case.lock,
            &copy,
            &worth,
            &run,
            &["true".into()],
        )
        .unwrap();
        let report = assemble_test_report(
            Some(YardId::new("yard-1").unwrap()),
            Some(run),
            Some(&copy),
            Some(worth),
            &outcome,
            false,
            false,
            &VerifiedLogFacts::default(),
        );
        pending.end(&report).unwrap();
        let facts = serde_json::to_value(now(&case).unwrap().facts(false).unwrap()).unwrap();
        assert_eq!(facts["from_base"], false);
        assert!(facts["from_base_counts"].is_null(), "{facts}");
        assert_eq!(
            facts["left_out"],
            serde_json::to_value(&report).unwrap()["left_out"]
        );
        assert_eq!(
            facts["worth"],
            serde_json::to_value(&report).unwrap()["worth"]
        );
    }

    #[test]
    fn not_known_after_a_command_exit_is_still_readable() {
        use crate::task::report::VerifiedLogFacts;
        use crate::test::report::assemble_test_report;
        use crate::test::worth::Worth;
        use crate::types::{EndReason, NonoAuditStatus, RunEnd, RunOutcome, YardId};
        use std::collections::BTreeSet;

        let case = Case::new();
        let copy = copy(&case);
        for reason in [EndReason::NonoRecordBroken, EndReason::SupervisorError] {
            for exit_code in [None, Some(0), Some(7)] {
                let run = RunId::new("test-1").unwrap();
                let outcome = Ok(RunOutcome::Finished(RunEnd {
                    reason,
                    memory_cause: None,
                    memory_held: None,
                    memory_unwritten: None,
                    exit_code,
                    signal: None,
                    nono_audit: NonoAuditStatus::Intact,
                    log_path: None,
                    blocked_hints: Vec::new(),
                }));
                let worth = Worth::new(&copy, Some(&BTreeSet::new())).unwrap();
                let test = begin(
                    &case.layout,
                    &case.lock,
                    &copy,
                    &worth,
                    &run,
                    &["true".into()],
                )
                .unwrap();
                let report = assemble_test_report(
                    Some(YardId::new("yard-1").unwrap()),
                    Some(run.clone()),
                    Some(&copy),
                    Some(worth),
                    &outcome,
                    false,
                    false,
                    &VerifiedLogFacts::default(),
                );
                assert_eq!(report.end, TestEnd::NotKnown, "{reason:?} {exit_code:?}");
                assert_eq!(report.exit_code, exit_code, "{reason:?} {exit_code:?}");

                test.end(&report).unwrap();

                let last = now(&case).unwrap();
                let text = last.text();
                assert!(
                    text.contains("  end      the outcome is not known\n"),
                    "{reason:?} {exit_code:?}: {text}"
                );
                assert!(
                    !text.contains("cannot be read"),
                    "{reason:?} {exit_code:?}: {text}"
                );
                let facts = last.facts(true).unwrap_or_else(|| {
                    panic!("{reason:?} {exit_code:?}: record was refused as unreadable")
                });
                assert_eq!(facts.end, TestEnd::NotKnown);
                assert_eq!(facts.exit_code, None);
                assert_eq!(facts.command.as_deref(), Some("true"));
            }
        }
    }
}
