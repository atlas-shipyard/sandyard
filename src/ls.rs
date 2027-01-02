//! `sandyard ls`: lists every yard on this computer, as a table or as versioned JSON.
//!
//! Plain `ls` never starts a yard, never executes anything inside a yard, never holds up another
//! command, and never runs Git in a yard's copy. Of a folder without a final name it asks for a
//! moment, with a shared lock, whether somebody works on it. For the unlanded commits it reads the end of
//! the agent's branch from the files of the copy, asks Git in the owner's project for the end of the
//! owner's branch, and counts in the receiving repository, with [`SafeGit::own`].

pub(crate) mod waiting;

/// Only the integration test executable installs this clock, pause and write fault.
#[doc(hidden)]
#[cfg(debug_assertions)]
pub static WAITING_STEP: std::sync::OnceLock<fn(&str) -> bool> = std::sync::OnceLock::new();

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::escape::{escape_already_escaped, escape_untrusted};
use crate::folders::{
    at, child, error, open_checked_file, optional_anchor, pinned, private, refuse,
};
use crate::handover::folder_mark;
use crate::publish::{PublishedPort, read_published_ports};
use crate::safe_git::SafeGit;
use crate::service::{manager, unit_name_for_run};
use crate::types::{
    CopyMetadata, LogEvent, PresetKind, Refusal, RefusalKind, RunId, SandyardPaths, SandyardResult,
    Timestamp, YardId,
};
use crate::update::waits_for_its_copy;
use crate::yards::{
    Unnamed, first_start_goes_on, names, optional, read_copy_metadata, regular, resolved, unnamed,
};

/// Maximum bytes read from a yard's `identity` file (matches `yards.rs`).
const MAX_IDENTITY_BYTES: u64 = 65_536;
/// Maximum bytes read from a yard's `.lock` file (matches `supervisor.rs`).
const MAX_LOCK_BYTES: u64 = 200;
/// Maximum bytes read from the first line of a run's log file to find its start timestamp.
const MAX_LOG_HEADER_BYTES: u64 = 65_536;
/// Maximum directory depth when walking a yard for disk usage.
const MAX_WALK_DEPTH: usize = 512;
/// Maximum directory entries inspected per yard when computing disk usage.
const MAX_WALK_ENTRIES: usize = 250_000;
/// Maximum wall-clock time spent walking one yard for disk usage.
const MAX_WALK_DURATION: Duration = Duration::from_secs(2);
/// Maximum wall-clock time spent across all yards in one `sandyard ls` invocation.
pub(crate) const MAX_TOTAL_DURATION: Duration = Duration::from_secs(15);
/// So long all of Git together may take for one question about unlanded commits.
const GIT_TIME: Duration = Duration::from_secs(5);
/// The most that is read of a file with the ends of branches in a copy, which belongs to the agent.
const MAX_PACKED_REFS: u64 = 4 << 20;
/// Check the wall-clock deadline every N entries to avoid syscall overhead per file.
const WALK_TIME_CHECK_STRIDE: usize = 256;
/// Maximum characters shown per untrusted cell in the plain-text table (JSON keeps full values).
const MAX_CELL_CHARS: usize = 200;

/// What the table says about a run whose waiting program is dead.
const NOBODY_WAITS: &str = "running, but nobody waits for it";

/// The kind of a yard. Ordinary yards share the host kernel inside Bubblewrap and nono.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum YardKind {
    Ordinary,
}

impl YardKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
        }
    }
}

/// Current state of a yard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum YardState {
    Running,
    Stopped,
    Stale,
    Broken,
    Unknown,
    /// The first start of the yard was cut off before the yard had its name, for example by a
    /// crash. `sandyard delete --yard NAME` takes it.
    Interrupted,
    /// The first start of the yard goes on. The yard gets its name when its command starts.
    Starting,
}

impl YardState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Stale => "stale",
            Self::Broken => "broken",
            Self::Unknown => "unknown",
            Self::Interrupted => "interrupted",
            Self::Starting => "starting",
        }
    }
}

/// One yard entry reported by `sandyard ls` and `sandyard ls --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YardEntry {
    pub yard: YardId,
    pub project: Option<String>,
    pub worktree: Option<String>,
    pub worktrees: Vec<String>,
    /// True when [`path_for_json`] had to escape a project path that is not UTF-8.
    #[serde(skip)]
    pub project_made_safe: bool,
    /// True when [`path_for_json`] had to escape a worktree path that is not UTF-8.
    #[serde(skip)]
    pub worktree_made_safe: bool,
    /// Parallel to [`Self::worktrees`]: true when that path was escaped from bytes that are not UTF-8.
    #[serde(skip)]
    pub worktrees_made_safe: Vec<bool>,
    pub kind: YardKind,
    pub agent: Option<PresetKind>,
    pub state: YardState,
    pub reason: Option<String>,
    pub run: Option<RunId>,
    /// The program that started `run` with `sandyard task` is dead, and the run goes on.
    #[serde(default)]
    pub nobody_waits: bool,
    pub started_at: Option<Timestamp>,
    pub memory_bytes: Option<u64>,
    pub memory_guaranteed_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub ports: Option<Vec<PublishedPort>>,
    pub unlanded_commits: Option<u64>,
    pub blocked_connections: Option<u64>,
    pub blocked_connections_more: bool,
    pub disk_bytes: Option<u64>,
    pub disk_bytes_more: bool,
}

/// Complete list payload emitted by `sandyard ls --json` (wrapped with `schema_version` by
/// [`crate::json`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsOutput {
    pub yards: Vec<YardEntry>,
    /// Estimated number of additional yards with default limits that fit right now, based on
    /// guaranteed parts of living yards and available host memory. `None` when not known.
    pub more_yards_fit: Option<u64>,
}

/// Copy of the `identity` file layout written by `yards.rs`.
#[derive(Debug, Deserialize)]
struct YardIdentity {
    #[allow(dead_code)]
    project_id: String,
    preset: Option<PresetKind>,
    project: String,
}

struct CopyRecord {
    /// `copy-KEY`.
    name: String,
    worktree: String,
    worktree_made_safe: bool,
    meta: CopyMetadata,
}

#[derive(Debug, PartialEq, Eq)]
enum RunStatus {
    Stopped,
    Running {
        run_id: RunId,
        started_at: Timestamp,
        memory_bytes: Option<u64>,
        memory_guaranteed_bytes: Option<u64>,
        memory_limit_bytes: Option<u64>,
    },
    Stale {
        run_id: RunId,
        started_at: Option<Timestamp>,
        memory_bytes: Option<u64>,
        memory_guaranteed_bytes: Option<u64>,
        memory_limit_bytes: Option<u64>,
        reason: String,
    },
}

enum UnlandedResult {
    Known(u64),
    Unknown,
    Unsafe(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CountMode {
    /// Allocated blocks, as `sandyard ls` has always counted.
    Blocks,
    /// The apparent length of regular files only, as `sandyard prune` counts.
    Apparent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskUsage {
    pub(crate) bytes: u64,
    pub(crate) more: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LsLimits {
    pub(crate) max_walk_depth: usize,
    pub(crate) max_walk_entries: usize,
    pub(crate) max_walk_duration: Duration,
    pub(crate) max_total_duration: Duration,
}

impl LsLimits {
    pub(crate) const fn standard() -> Self {
        Self {
            max_walk_depth: MAX_WALK_DEPTH,
            max_walk_entries: MAX_WALK_ENTRIES,
            max_walk_duration: MAX_WALK_DURATION,
            max_total_duration: MAX_TOTAL_DURATION,
        }
    }
}

pub(crate) struct WalkBudget {
    max_depth: usize,
    max_entries: usize,
    deadline: Instant,
    entries_seen: usize,
    truncated: bool,
}

impl WalkBudget {
    pub(crate) fn from_limits(limits: LsLimits, now: Instant, overall_deadline: Instant) -> Self {
        let walk_deadline = now
            .checked_add(limits.max_walk_duration)
            .map_or(overall_deadline, |d| d.min(overall_deadline));
        Self {
            max_depth: limits.max_walk_depth,
            max_entries: limits.max_walk_entries,
            deadline: walk_deadline,
            entries_seen: 0,
            truncated: false,
        }
    }

    pub(crate) fn limit_exhausted(&self) -> bool {
        self.entries_seen >= self.max_entries || Instant::now() >= self.deadline
    }

    fn record_entry(&mut self) -> bool {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen > self.max_entries
            || (self.entries_seen.is_multiple_of(WALK_TIME_CHECK_STRIDE)
                && Instant::now() >= self.deadline)
        {
            self.truncated = true;
            return false;
        }
        true
    }
}

/// Lists every yard, as a table or, with `json`, as data from [`crate::json`].
pub fn run_ls_command(paths: &SandyardPaths, json: bool) -> SandyardResult<()> {
    let mut out = io::stdout().lock();
    let services = query_all_services();
    write_list(paths, json, &services, &mut out, &mut io::stderr())
}

/// Writes `sandyard ls` output to `out`, either as a table or as one JSON line via [`crate::json`].
pub fn write_ls(paths: &SandyardPaths, json: bool, out: &mut impl Write) -> SandyardResult<()> {
    write_list(paths, json, &query_all_services(), out, &mut io::sink())
}

/// The same with the answer of systemd. Without one, `notes` hears why, and what to do.
fn write_list(
    paths: &SandyardPaths,
    json: bool,
    services: &SandyardResult<HashMap<String, ServiceInfo>>,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> SandyardResult<()> {
    let limits = LsLimits::standard();
    let list = collect_yards_among(paths, limits, services, &mut Instant::now)?;
    if json {
        crate::json::write_line(out, &list)
    } else {
        if let Err(refusal) = services
            && !list.yards.is_empty()
        {
            let hint = refusal.hint.as_deref().unwrap_or_default();
            // Nobody may hear it any more.
            let _ = writeln!(
                notes,
                "The list lacks what only systemd knows, such as the memory of a yard. {}\n{hint}",
                refusal.message
            );
        }
        let text = format_table(&list);
        match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
            written => written.map_err(|e| {
                Refusal::new(
                    RefusalKind::OutputFailed,
                    format!("Could not write the list of yards: {e}."),
                )
            }),
        }
    }
}

/// Reads every yard on this computer without holding up a command or executing code in any yard.
///
/// Problems with an individual yard (unsafe permissions, missing or corrupt metadata, unreachable
/// user systemd for a leftover lock) produce a `broken` entry for that yard instead of hiding the
/// rest of the list. Unsafe yard folders are never followed or read through. If the overall time
/// limit is reached before every yard has been inspected, the remaining yards receive an `unknown`
/// entry with a short reason and listing ends.
pub fn collect_yards(paths: &SandyardPaths) -> SandyardResult<LsOutput> {
    collect_yards_with_clock(paths, LsLimits::standard(), &mut Instant::now)
}

fn collect_yards_with_clock(
    paths: &SandyardPaths,
    limits: LsLimits,
    now: &mut dyn FnMut() -> Instant,
) -> SandyardResult<LsOutput> {
    collect_yards_among(paths, limits, &query_all_services(), now)
}

fn collect_yards_among(
    paths: &SandyardPaths,
    limits: LsLimits,
    services: &SandyardResult<HashMap<String, ServiceInfo>>,
    now: &mut dyn FnMut() -> Instant,
) -> SandyardResult<LsOutput> {
    let paths = resolved(paths)?;
    let Some(yards_root) = optional_anchor(&paths.yards_dir)? else {
        let more_yards_fit = compute_more_yards_fit(&paths, services.as_ref().ok());
        return Ok(LsOutput {
            yards: Vec::new(),
            more_yards_fit,
        });
    };
    private(&yards_root).map_err(at(&paths.yards_dir))?;
    let more_yards_fit = compute_more_yards_fit(&paths, services.as_ref().ok());
    let overall_deadline = now() + limits.max_total_duration;

    let reviews_root = match optional_anchor(&paths.reviews_dir)? {
        Some(dir) => {
            private(&dir).map_err(at(&paths.reviews_dir))?;
            Some(dir)
        }
        None => None,
    };

    let mut yards = Vec::new();
    let all = names(&yards_root).map_err(at(&paths.yards_dir))?;
    for name in &all {
        // The first copy of a yard has a temporary name until its command starts.
        let first = name
            .strip_prefix(".tmp-")
            .filter(|id| !all.iter().any(|other| other == id));
        let Ok(yard_id) = YardId::new(first.unwrap_or(name)) else {
            continue;
        };
        let current = now();
        if first.is_some() {
            yards.extend(collect_first_start(
                &paths,
                &yards_root,
                name,
                yard_id,
                limits,
                current,
                overall_deadline,
            ));
            continue;
        }
        if current >= overall_deadline {
            yards.push(unknown_timed_out_yard(yard_id));
            continue;
        }
        if let Some(entry) = collect_one_yard(
            &paths,
            &yards_root,
            reviews_root.as_ref(),
            services,
            yard_id,
            limits,
            overall_deadline,
        ) {
            yards.push(entry);
        }
    }

    Ok(LsOutput {
        yards,
        more_yards_fit,
    })
}

fn collect_one_yard(
    paths: &SandyardPaths,
    yards_root: &File,
    reviews_root: Option<&File>,
    services: &SandyardResult<HashMap<String, ServiceInfo>>,
    yard_id: YardId,
    limits: LsLimits,
    overall_deadline: Instant,
) -> Option<YardEntry> {
    let yard_path = paths.yard_dir(&yard_id);
    let yard_dir = match child(yards_root, Path::new(yard_id.as_str())) {
        Ok(dir) => dir,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => return Some(broken_unsafe_yard(yard_id, error(e).message)),
    };
    if let Err(e) = private(&yard_dir) {
        return Some(broken_unsafe_yard(yard_id, e.message));
    }

    let mut problems: Vec<String> = Vec::new();

    let (project, project_made_safe, agent) = match read_identity(&yard_dir) {
        Ok(Some(identity)) => {
            let (root, made_safe) = project_root(&identity.project);
            (Some(root), made_safe, identity.preset)
        }
        Ok(None) => {
            problems.push("missing identity file".to_owned());
            (None, false, None)
        }
        Err(e) => {
            problems.push(format!("identity: {}", e.message));
            (None, false, None)
        }
    };

    let mut copies = read_copies(&yard_dir, &yard_path);
    problems.append(&mut copies.problems);

    let status = match inspect_run(
        paths,
        &yard_dir,
        &yard_path,
        &yard_id,
        services,
        overall_deadline,
    ) {
        Ok(status) => status,
        // Nothing is known about it, as about the yards after it.
        Err(e) if e.message == CHECK_TIMED_OUT => {
            return Some(YardEntry {
                reason: Some(e.message),
                ..unknown_timed_out_yard(yard_id)
            });
        }
        Err(e) => {
            problems.push(e.message);
            RunStatus::Stopped
        }
    };

    let active_run = match &status {
        RunStatus::Running { run_id, .. } | RunStatus::Stale { run_id, .. } => Some(run_id),
        RunStatus::Stopped => None,
    };
    let primary = crate::yards::history(&yard_dir)
        .ok()
        .and_then(|history| copy_of_run(&copies.records, &history, active_run));
    let (worktree, worktrees, worktree_made_safe, worktrees_made_safe) =
        summarize_worktrees(&copies.records, primary);
    let (blocked_connections, blocked_connections_more) = count_blocked_connections(
        paths,
        &yard_dir,
        &yard_id,
        active_run,
        matches!(status, RunStatus::Running { .. }),
        overall_deadline,
    );

    let review_repo_dir = paths.review_repo_dir(&yard_id);
    let questions = Questions {
        received: &review_repo_dir,
        deadline: overall_deadline,
        meanwhile: &|_| (),
    };
    let (unlanded_commits, review_dir_safe) = match count_unlanded_commits(
        reviews_root,
        &questions,
        &yard_id,
        &yard_dir,
        &copies,
        || read_copies(&yard_dir, &yard_path),
    ) {
        UnlandedResult::Known(count) => (Some(count), true),
        UnlandedResult::Unknown => (None, true),
        UnlandedResult::Unsafe(msg) => {
            problems.push(format!("review repository: {msg}"));
            (None, false)
        }
    };

    let mut disk = compute_disk_bytes_with_limits(
        &yard_dir,
        if review_dir_safe { reviews_root } else { None },
        &yard_id,
        limits,
        // What Git has needed before is not counted.
        Instant::now(),
        overall_deadline,
        CountMode::Blocks,
    );
    if !review_dir_safe {
        disk.more = true;
    }

    // Decided from the `RunStatus` before it is consumed below: a yard whose
    // run is up keeps its port list even when it also has a problem.
    let ports = ls_ports(paths, &status, problems.is_empty());
    let (state, reason, run, started_at, memory_bytes, memory_guaranteed_bytes, memory_limit_bytes) =
        match status {
            RunStatus::Running {
                run_id,
                started_at,
                memory_bytes,
                memory_guaranteed_bytes,
                memory_limit_bytes,
            } => {
                if problems.is_empty() {
                    (
                        YardState::Running,
                        None,
                        Some(run_id),
                        Some(started_at),
                        memory_bytes,
                        memory_guaranteed_bytes,
                        memory_limit_bytes,
                    )
                } else {
                    (
                        YardState::Broken,
                        Some(join_problems(&problems)),
                        Some(run_id),
                        Some(started_at),
                        memory_bytes,
                        memory_guaranteed_bytes,
                        memory_limit_bytes,
                    )
                }
            }
            RunStatus::Stale {
                run_id,
                started_at,
                memory_bytes,
                memory_guaranteed_bytes,
                memory_limit_bytes,
                reason: stale_reason,
            } => {
                if problems.is_empty() {
                    (
                        YardState::Stale,
                        Some(stale_reason),
                        Some(run_id),
                        started_at,
                        memory_bytes,
                        memory_guaranteed_bytes,
                        memory_limit_bytes,
                    )
                } else {
                    problems.push(stale_reason);
                    (
                        YardState::Broken,
                        Some(join_problems(&problems)),
                        Some(run_id),
                        started_at,
                        memory_bytes,
                        memory_guaranteed_bytes,
                        memory_limit_bytes,
                    )
                }
            }
            RunStatus::Stopped => {
                if problems.is_empty() {
                    (YardState::Stopped, None, None, None, None, None, None)
                } else {
                    (
                        YardState::Broken,
                        Some(join_problems(&problems)),
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                }
            }
        };

    let nobody_waits = run.as_ref().is_some_and(|run| nobody_waits(paths, run));
    Some(YardEntry {
        yard: yard_id,
        project,
        worktree,
        worktrees,
        project_made_safe,
        worktree_made_safe,
        worktrees_made_safe,
        kind: YardKind::Ordinary,
        agent,
        state,
        reason,
        run,
        nobody_waits,
        started_at,
        memory_bytes,
        memory_guaranteed_bytes,
        memory_limit_bytes,
        ports,
        unlanded_commits,
        blocked_connections,
        blocked_connections_more,
        disk_bytes: Some(disk.bytes),
        disk_bytes_more: disk.more,
    })
}

const INTERRUPTED_MAY_HAVE_RUN: &str = "its first start was cut off, and its command may have run";
// A deletion that stopped after the rename leaves the same folder.
const INTERRUPTED_BEFORE_OR_DELETE: &str =
    "its first start was cut off before its command ran, or its deletion stopped half-way";

/// A first copy under its temporary name `name`. Its start goes on or was cut off. A yard that a
/// command deletes is not shown, and neither is a folder without a `.lock`, whose start may just
/// begin. Its folder is never followed when it is not private.
fn collect_first_start(
    paths: &SandyardPaths,
    yards_root: &File,
    name: &str,
    yard_id: YardId,
    limits: LsLimits,
    started_yard: Instant,
    overall_deadline: Instant,
) -> Option<YardEntry> {
    let dir = child(yards_root, Path::new(name)).ok()?;
    private(&dir).ok()?;
    optional(&dir, ".lock").ok()??;
    let (state, reason) = match (unnamed(&dir).ok()?, optional(&dir, crate::yards::ENTERED)) {
        (Unnamed::Removal, _) => return None,
        (Unnamed::FirstStart, _) => {
            let reason = format!("its {}", first_start_goes_on(&dir));
            (YardState::Starting, reason)
        }
        (Unnamed::Rest, Ok(Some(_))) => {
            (YardState::Interrupted, INTERRUPTED_MAY_HAVE_RUN.to_owned())
        }
        (Unnamed::Rest, _) => (
            YardState::Interrupted,
            INTERRUPTED_BEFORE_OR_DELETE.to_owned(),
        ),
    };
    // Nobody else can stop this one, so only here a first start already shows its run.
    let run = (state == YardState::Starting)
        .then(|| run_in_the_lock(&dir))
        .flatten()
        .filter(|run| nobody_waits(paths, run));
    if started_yard >= overall_deadline {
        return Some(unknown_timed_out_yard(yard_id));
    }
    let (project, project_made_safe, agent) = match read_identity(&dir) {
        Ok(Some(identity)) => {
            let (root, made_safe) = project_root(&identity.project);
            (Some(root), made_safe, identity.preset)
        }
        _ => (None, false, None),
    };
    let disk = compute_disk_bytes_with_limits(
        &dir,
        None,
        &yard_id,
        limits,
        started_yard,
        overall_deadline,
        CountMode::Blocks,
    );
    Some(YardEntry {
        yard: yard_id,
        project,
        worktree: None,
        worktrees: Vec::new(),
        project_made_safe,
        worktree_made_safe: false,
        worktrees_made_safe: Vec::new(),
        kind: YardKind::Ordinary,
        agent,
        state,
        reason: Some(reason),
        nobody_waits: run.is_some(),
        run,
        started_at: None,
        memory_bytes: None,
        memory_guaranteed_bytes: None,
        memory_limit_bytes: None,
        ports: None,
        unlanded_commits: None,
        blocked_connections: None,
        blocked_connections_more: false,
        disk_bytes: Some(disk.bytes),
        disk_bytes_more: disk.more,
    })
}

/// The run that has written its name into the lock file of this yard.
fn run_in_the_lock(yard_dir: &File) -> Option<RunId> {
    let lock = optional(yard_dir, ".lock").ok()??;
    regular(&lock).ok()?;
    let mut name = String::new();
    let file = File::open(pinned(&lock)).ok()?;
    file.take(MAX_LOCK_BYTES).read_to_string(&mut name).ok()?;
    RunId::new(name).ok()
}

/// Whether the supervisor of this run has marked that the program is dead that waited for it.
fn nobody_waits(paths: &SandyardPaths, run: &RunId) -> bool {
    let mark = || {
        let dir = optional_anchor(&paths.runtime_dir).ok()??;
        private(&dir).ok()?;
        let mark = paths.run_alone_path(run);
        regular(&optional(&dir, mark.file_name()?.to_str()?).ok()??).ok()
    };
    mark().is_some()
}

/// The `ports` value for one yard, decided in one place from its `RunStatus`.
///
/// A run that is up shows the list of its run, also when the yard has a
/// problem; `None` ("not known") when the list cannot be read or is not
/// there. Only a stopped yard with no problems may say `Some(vec![])`: when
/// anything else is wrong (stale, or stopped with problems) nothing runs and
/// the state of the run may not be known, so the value is `None`.
fn ls_ports(
    paths: &SandyardPaths,
    status: &RunStatus,
    problems_empty: bool,
) -> Option<Vec<PublishedPort>> {
    match status {
        RunStatus::Running { run_id, .. } => read_published_ports(paths, run_id),
        RunStatus::Stopped if problems_empty => Some(Vec::new()),
        _ => None,
    }
}

fn broken_unsafe_yard(yard: YardId, reason: String) -> YardEntry {
    let reason = if reason.trim().is_empty() {
        "unsafe yard directory".to_owned()
    } else {
        reason
    };
    YardEntry {
        yard,
        project: None,
        worktree: None,
        worktrees: Vec::new(),
        project_made_safe: false,
        worktree_made_safe: false,
        worktrees_made_safe: Vec::new(),
        kind: YardKind::Ordinary,
        agent: None,
        state: YardState::Broken,
        reason: Some(reason),
        run: None,
        nobody_waits: false,
        started_at: None,
        memory_bytes: None,
        memory_guaranteed_bytes: None,
        memory_limit_bytes: None,
        ports: None,
        unlanded_commits: None,
        blocked_connections: None,
        blocked_connections_more: false,
        disk_bytes: None,
        disk_bytes_more: false,
    }
}

fn unknown_timed_out_yard(yard: YardId) -> YardEntry {
    YardEntry {
        yard,
        project: None,
        worktree: None,
        worktrees: Vec::new(),
        project_made_safe: false,
        worktree_made_safe: false,
        worktrees_made_safe: Vec::new(),
        kind: YardKind::Ordinary,
        agent: None,
        state: YardState::Unknown,
        reason: Some("overall time limit reached before this yard was inspected".to_owned()),
        run: None,
        nobody_waits: false,
        started_at: None,
        memory_bytes: None,
        memory_guaranteed_bytes: None,
        memory_limit_bytes: None,
        ports: None,
        unlanded_commits: None,
        blocked_connections: None,
        blocked_connections_more: false,
        disk_bytes: None,
        disk_bytes_more: false,
    }
}

fn join_problems(problems: &[String]) -> String {
    let joined: Vec<&str> = problems
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect();
    if joined.is_empty() {
        "unreadable yard".to_owned()
    } else {
        joined.join("; ")
    }
}

fn read_identity(yard_dir: &File) -> SandyardResult<Option<YardIdentity>> {
    let info = match child(yard_dir, Path::new("identity")) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    regular(&info)?;
    let file = File::open(pinned(&info)).map_err(error)?;
    let identity: YardIdentity =
        serde_json::from_reader(file.take(MAX_IDENTITY_BYTES)).map_err(refuse)?;
    if identity.project.is_empty() || project_root(&identity.project).0.is_empty() {
        return Err(refuse("empty project path"));
    }
    Ok(Some(identity))
}

fn project_root(common_dir: &str) -> (String, bool) {
    let path = Path::new(common_dir);
    if path.file_name() == Some(OsStr::new(".git"))
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        return path_for_json(parent);
    }
    (common_dir.to_owned(), false)
}

/// Converts a filesystem path into a JSON-safe UTF-8 string. Valid UTF-8 paths stay exact (the
/// JSON writer still escapes control/unseen characters on the wire); non-UTF-8 paths fall back to
/// [`escape_untrusted`]. The flag is true when that fallback ran, so the table can show the same
/// text without escaping it a second time.
fn path_for_json(path: &Path) -> (String, bool) {
    match path.to_str() {
        Some(valid) => (valid.to_owned(), false),
        None => (
            escape_untrusted(path.as_os_str().as_bytes(), usize::MAX),
            true,
        ),
    }
}

/// The notes of the copies of one yard.
struct Copies {
    records: Vec<CopyRecord>,
    problems: Vec<String>,
    /// Each copy has a note here, and it is the right one for the copy that is there now. Otherwise nobody
    /// can say what waits in this yard.
    is_whole: bool,
}

impl Copies {
    fn are_as_in(&self, other: &Self) -> bool {
        let notes = |copies: &Self| -> Vec<_> {
            let notes = copies.records.iter();
            notes.map(|c| (c.name.clone(), c.meta.clone())).collect()
        };
        self.is_whole && other.is_whole && notes(self) == notes(other)
    }
}

/// The last run of every copy of every yard, whose output `ls --waiting` names. Otherwise why nobody knows
/// which output is named: a yard or the note of a copy cannot be read, or a copy does not have its note.
pub(crate) fn last_runs_of_copies(
    paths: &SandyardPaths,
) -> Result<std::collections::HashSet<RunId>, String> {
    let mut runs = std::collections::HashSet::new();
    let paths = resolved(paths).map_err(|e| e.message)?;
    let shown = |path: &Path| crate::types::escape_control_chars(&path.to_string_lossy(), false);
    let Some(root) = optional_anchor(&paths.yards_dir).map_err(|e| e.message)? else {
        return Ok(runs);
    };
    for name in names(&root).map_err(|e| format!("{}: {}", shown(&paths.yards_dir), e.message))? {
        // As the list itself: a yard that is being made has an active run, whose output stays anyway.
        if name.starts_with('.') || YardId::new(name.as_str()).is_err() {
            continue;
        }
        let path = paths.yards_dir.join(&name);
        let dir = match child(&root, Path::new(&name)) {
            Ok(dir) => dir,
            // Gone meanwhile, with its copies.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {}", shown(&path), error(e).message)),
        };
        let copies = read_copies(&dir, &path);
        if let Some(problem) = copies.problems.first() {
            return Err(format!("{}/{problem}", shown(&path)));
        }
        if !copies.is_whole {
            return Err(format!(
                "{}: the list of copies is incomplete",
                shown(&path)
            ));
        }
        runs.extend(
            copies
                .records
                .into_iter()
                .filter_map(|copy| copy.meta.last_run),
        );
    }
    Ok(runs)
}

fn read_copies(yard_dir: &File, yard_path: &Path) -> Copies {
    let mut records = Vec::new();
    let mut problems = Vec::new();
    let entry_names = match names(yard_dir) {
        Ok(entry_names) => entry_names,
        Err(e) => {
            problems.push(format!("cannot list yard folder: {}", e.message));
            return Copies {
                records,
                problems,
                is_whole: false,
            };
        }
    };
    let unsettled = entry_names.iter().any(|name| waits_for_its_copy(name));
    let folders: Vec<String> = (entry_names.iter())
        .filter(|name| name.starts_with("copy-") && !name.contains('.'))
        .cloned()
        .collect();
    for name in entry_names {
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if !stem.starts_with("copy-") || stem.contains('.') {
            continue;
        }
        let meta_path = yard_path.join(&name);
        match child(yard_dir, Path::new(&name)) {
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                problems.push(format!("{name}: {}", error(e).message));
                continue;
            }
        }
        let meta = match read_copy_metadata(&meta_path) {
            Ok(meta) => meta,
            Err(_) if meta_path.symlink_metadata().is_err() => continue,
            Err(e) => {
                problems.push(format!("{name}: {}", e.message));
                continue;
            }
        };
        let (worktree, worktree_made_safe) = path_for_json(&meta.place.worktree);
        if worktree.is_empty() {
            problems.push(format!("{name}: empty worktree path"));
            continue;
        }
        records.push(CopyRecord {
            name: stem.to_owned(),
            worktree,
            worktree_made_safe,
            meta,
        });
    }
    let has_note = |folder: &String| records.iter().any(|copy| copy.name == *folder);
    let is_whole = problems.is_empty() && !unsettled && folders.iter().all(has_note);
    Copies {
        records,
        problems,
        is_whole,
    }
}

/// Like `result`, follow the name written at the start. A refusal can leave the only
/// existing copy in a different worktree, or leave an older run in the right copy's note.
fn copy_of_run<'a>(
    copies: &'a [CopyRecord],
    history: &crate::yards::History,
    active: Option<&RunId>,
) -> Option<&'a CopyRecord> {
    let last = history.last_run();
    if history.may_lack_a_run || (active.is_some() && active != last) {
        return None;
    }
    let Some(run) = last else {
        // A yard from before runs were recorded.
        return match copies {
            [only] => Some(only),
            _ => None,
        };
    };
    let name = crate::yards::last_run_copy(history)?;
    // A conflicting note makes the path uncertain.
    if copies
        .iter()
        .any(|c| c.name != name && c.meta.last_run.as_ref() == Some(run))
    {
        return None;
    }
    copies.iter().find(|c| c.name == name)
}

fn summarize_worktrees(
    copies: &[CopyRecord],
    primary: Option<&CopyRecord>,
) -> (Option<String>, Vec<String>, bool, Vec<bool>) {
    let all: BTreeSet<&str> = copies.iter().map(|c| c.worktree.as_str()).collect();
    let worktrees: Vec<String> = all.iter().map(|s| (*s).to_owned()).collect();
    let worktrees_made_safe: Vec<bool> = all
        .iter()
        .map(|wt| {
            copies
                .iter()
                .any(|c| c.worktree == *wt && c.worktree_made_safe)
        })
        .collect();
    let worktree = primary.map(|c| c.worktree.clone());
    let worktree_made_safe = primary.is_some_and(|c| c.worktree_made_safe);
    (worktree, worktrees, worktree_made_safe, worktrees_made_safe)
}

/// Why [`inspect_run`] has stopped at the overall time limit.
const CHECK_TIMED_OUT: &str = "overall time limit reached while checking service";

fn inspect_run(
    paths: &SandyardPaths,
    yard_dir: &File,
    yard_path: &Path,
    yard_id: &YardId,
    services: &SandyardResult<HashMap<String, ServiceInfo>>,
    overall_deadline: Instant,
) -> SandyardResult<RunStatus> {
    let Some(lock) = optional(yard_dir, ".lock").map_err(at(yard_path))? else {
        return Ok(RunStatus::Stopped);
    };
    let lock_meta = regular(&lock).map_err(at(&yard_path.join(".lock")))?;
    let mut raw = Vec::new();
    File::open(pinned(&lock))
        .and_then(|file| file.take(MAX_LOCK_BYTES).read_to_end(&mut raw))
        .map_err(error)
        .map_err(at(&yard_path.join(".lock")))?;
    let Ok(name) = String::from_utf8(raw) else {
        return Ok(RunStatus::Stopped);
    };
    let Ok(run_id) = RunId::new(name) else {
        return Ok(RunStatus::Stopped);
    };

    // Reuse `supervisor::running` as the single decision for whether a run holds this yard.
    if let Some(active_run) = crate::supervisor::running(yard_path)? {
        let unit = unit_name_for_run(&active_run);
        let log_start = start_time_from_log(paths, &active_run, yard_id);
        let service = if Instant::now() >= overall_deadline {
            None
        } else {
            match services {
                Ok(map) => map.get(&unit).cloned(),
                Err(_) if log_start.is_some() => None,
                Err(e) => return Err(e.clone()),
            }
        };
        let started_at = log_start
            .or_else(|| service.as_ref().and_then(|s| s.started_at))
            .or_else(|| timestamp_from_system_time(lock_meta.modified().ok()));
        let Some(started_at) = started_at else {
            return Ok(RunStatus::Stopped);
        };
        let memory_bytes = service
            .as_ref()
            .and_then(|s| read_cgroup_memory(&unit, &s.control_group, s.main_pid));
        let memory_guaranteed_bytes = service.as_ref().and_then(|s| s.memory_guaranteed_bytes);
        let memory_limit_bytes = service.as_ref().and_then(|s| s.memory_limit_bytes);
        return Ok(RunStatus::Running {
            run_id: active_run,
            started_at,
            memory_bytes,
            memory_guaranteed_bytes,
            memory_limit_bytes,
        });
    }

    if Instant::now() >= overall_deadline {
        return Err(refuse(CHECK_TIMED_OUT));
    }

    // `supervisor::running` says no run holds `.lock`. Check whether the named systemd unit is
    // still active anyway (a stale service whose process no longer holds the yard lock).
    let unit = unit_name_for_run(&run_id);
    let map = match services {
        Ok(map) => map,
        Err(e) => return Err(e.clone()),
    };
    let Some(service) = map.get(&unit) else {
        return Ok(RunStatus::Stopped);
    };
    let status = classify_non_running_service(paths, yard_id, &run_id, &unit, service);
    // The list is from before the first yard, and this one may have ended since. Without an answer
    // of systemd it stays stale.
    if matches!(status, RunStatus::Stale { .. }) {
        match query_one_service(&unit) {
            Ok(Some(now)) if now.is_active() => {}
            Ok(_) => return Ok(RunStatus::Stopped),
            Err(_) => {}
        }
    }
    Ok(status)
}

/// The same question as [`query_all_services`] for one service, now. `None` when systemd does not
/// know it.
fn query_one_service(unit: &str) -> SandyardResult<Option<ServiceInfo>> {
    #[cfg(test)]
    if let Some(answer) = tests::LIVE_SERVICE.with_borrow(Clone::clone) {
        return answer;
    }
    let reply = manager(
        "/usr/bin/systemctl",
        &["show", "--timestamp=unix", "-p", SERVICE_PROPERTIES, unit],
    )?;
    Ok(parse_service_info(&reply))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceInfo {
    id: String,
    slice: String,
    load_state: String,
    active_state: String,
    job: String,
    main_pid: u32,
    control_group: String,
    started_at: Option<Timestamp>,
    memory_guaranteed_bytes: Option<u64>,
    memory_limit_bytes: Option<u64>,
}

impl ServiceInfo {
    fn is_active(&self) -> bool {
        self.load_state == "loaded" && !matches!(self.active_state.as_str(), "inactive" | "failed")
    }
}

const SERVICE_PROPERTIES: &str = "Id,Slice,LoadState,ActiveState,Job,MainPID,ControlGroup,ActiveEnterTimestamp,InactiveExitTimestamp,MemoryMax,MemoryLow";

/// Lists all `sandyard-*.service` units in one non-blocking systemd query, without taking the
/// start lock.
fn query_all_services() -> SandyardResult<HashMap<String, ServiceInfo>> {
    let reply = manager(
        "/usr/bin/systemctl",
        &[
            "show",
            "--all",
            "--timestamp=unix",
            "-p",
            SERVICE_PROPERTIES,
            "sandyard-*.service",
        ],
    )?;
    Ok(parse_all_services(&reply))
}

fn parse_all_services(reply: &str) -> HashMap<String, ServiceInfo> {
    let mut map = HashMap::new();
    for record in reply.trim().split("\n\n").filter(|s| !s.is_empty()) {
        if let Some(info) = parse_service_info(record)
            && !info.id.is_empty()
        {
            map.insert(info.id.clone(), info);
        }
    }
    map
}

fn classify_non_running_service(
    paths: &SandyardPaths,
    yard_id: &YardId,
    run_id: &RunId,
    unit: &str,
    service: &ServiceInfo,
) -> RunStatus {
    if !service.is_active() {
        return RunStatus::Stopped;
    }
    let started_at = start_time_from_log(paths, run_id, yard_id).or(service.started_at);
    let memory_bytes = read_cgroup_memory(unit, &service.control_group, service.main_pid);
    RunStatus::Stale {
        run_id: run_id.clone(),
        started_at,
        memory_bytes,
        memory_guaranteed_bytes: service.memory_guaranteed_bytes,
        memory_limit_bytes: service.memory_limit_bytes,
        reason: format!(
            "stale service ({}) does not hold the yard lock; stop with `sandyard stop --run {}`",
            service.active_state,
            run_id.as_str(),
        ),
    }
}

fn parse_service_info(reply: &str) -> Option<ServiceInfo> {
    let field = |key: &str| reply.lines().find_map(|l| l.strip_prefix(key));
    let id = field("Id=").unwrap_or_default().trim().to_owned();
    let slice = field("Slice=").unwrap_or_default().trim().to_owned();
    let load_state = field("LoadState=")?.to_owned();
    let active_state = field("ActiveState=")?.to_owned();
    let job = field("Job=").unwrap_or_default().trim().to_owned();
    let main_pid = field("MainPID=")?.trim().parse::<u32>().ok()?;
    let control_group = field("ControlGroup=").unwrap_or_default().trim().to_owned();
    let started_at = field("ActiveEnterTimestamp=")
        .and_then(parse_unix_timestamp)
        .or_else(|| field("InactiveExitTimestamp=").and_then(parse_unix_timestamp));
    let memory_limit_bytes = field("MemoryMax=")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|limit| *limit > 0);
    // Same rule as `budget::occupied`: a yard without a valid guaranteed part (e.g. started by
    // 0.4) counts with its full limit.
    let memory_guaranteed_bytes = memory_limit_bytes.map(|most| {
        field("MemoryLow=")
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|part| (1..=most).contains(part))
            .unwrap_or(most)
    });
    Some(ServiceInfo {
        id,
        slice,
        load_state,
        active_state,
        job,
        main_pid,
        control_group,
        started_at,
        memory_guaranteed_bytes,
        memory_limit_bytes,
    })
}

/// Estimates how many more yards with default limits fit right now, without holding the start
/// lock. Returns `None` if user systemd, rules, host capacity, or a living yard's limit cannot be
/// determined.
fn compute_more_yards_fit(
    paths: &SandyardPaths,
    services: Option<&HashMap<String, ServiceInfo>>,
) -> Option<u64> {
    let services = services?;
    let rules = crate::rules::load_rules_of_the_files(paths, None).ok()?;
    let shared = crate::budget::limits(&rules).ok()?;
    let free = crate::memory::Free::now().ok()?;
    let dir = crate::service::slice_dir().ok()?;
    more_yards_fit_in(&dir, services, &rules.limits, &shared, &free)
}

fn more_yards_fit_in(
    dir: &Path,
    services: &HashMap<String, ServiceInfo>,
    default_limits: &crate::types::YardLimits,
    shared: &crate::types::SharedLimits,
    free: &crate::memory::Free,
) -> Option<u64> {
    // A held group keeps its part, as a start counts it. Only those that a start counts are known.
    let ended =
        |s: &&ServiceInfo| matches!(&*s.active_state, "failed" | "inactive") && s.job.is_empty();
    let counted = services
        .values()
        .filter(|s| s.slice == crate::budget::SLICE && !ended(s));
    let counted: HashSet<_> = counted.map(|s| s.id.as_str()).collect();
    // A start can create a missing slice. It cannot change a running slice's memory
    // limit to match an edit of the rules, even if the new limit would leave room.
    if !counted.is_empty() || dir.try_exists().ok()? {
        crate::budget::verify_memory(dir, shared).ok()?;
    }
    let (held, groups) = crate::budget::held_beside(dir, &counted);
    let used = crate::budget::yard_count(&counted) + groups;
    let places = crate::memory::MOST_YARDS.saturating_sub(used);
    let fit = more_yards_fit_from(services.values(), held, default_limits, shared, free)?;
    Some(fit.min(places as u64))
}

fn more_yards_fit_from<'a>(
    services: impl IntoIterator<Item = &'a ServiceInfo>,
    held: u64,
    default_limits: &crate::types::YardLimits,
    shared: &crate::types::SharedLimits,
    free: &crate::memory::Free,
) -> Option<u64> {
    let part = shared.part_of(default_limits.memory_bytes);
    if part == 0 {
        return None;
    }
    let mut taken = held;
    for svc in services {
        if svc.slice != crate::budget::SLICE {
            continue;
        }
        if matches!(svc.active_state.as_str(), "failed" | "inactive") && svc.job.is_empty() {
            continue;
        }
        if svc.id.starts_with(crate::budget::PROBE) {
            continue;
        }
        let guaranteed = svc.memory_guaranteed_bytes?;
        taken = taken.checked_add(guaranteed)?;
    }
    let by_slice = shared.max_memory_bytes.saturating_sub(taken) / part;
    // Each start looks at what those before it leave.
    let by_computer = match free.usable.checked_sub(free.for_a_start(part)) {
        Some(more) => 1 + more / part,
        None => 0,
    };
    Some(by_slice.min(by_computer))
}

/// Counts blocked connections from the log of `active_run` (if running/stale) or the yard's last
/// recorded run (if stopped), deduplicated in the same way as `sandyard result`. The second answer
/// is also that of `result`, but the log of a run that goes on needs no last line.
fn count_blocked_connections(
    paths: &SandyardPaths,
    yard_dir: &File,
    yard_id: &YardId,
    active_run: Option<&RunId>,
    is_running: bool,
    overall_deadline: Instant,
) -> (Option<u64>, bool) {
    if Instant::now() >= overall_deadline {
        return (None, false);
    }
    let owned_last;
    let run = match active_run {
        Some(run) => run,
        None => {
            let Ok(history) = crate::yards::history(yard_dir) else {
                return (None, false);
            };
            let Some(last) = history.last_run().filter(|_| !history.may_lack_a_run) else {
                return (None, false);
            };
            owned_last = last.clone();
            &owned_last
        }
    };
    let path = paths.run_log_path(run);
    let Ok(log) = crate::log::read_run_log(&path) else {
        return (None, false);
    };
    match log.events.first() {
        Some(LogEvent::Start { run_id, yard, .. }) if run_id == run && yard == yard_id => {}
        _ => return (None, false),
    }
    let count = crate::result::blocked_connections(&log.events);
    let has_end = |event: &LogEvent| matches!(event, LogEvent::End { .. });
    let more = match is_running && !log.events.iter().any(has_end) {
        true => !log.problems.is_empty() || crate::result::has_missing_events_notice(&log.events),
        false => crate::result::may_lack_connections(&log),
    };
    (Some(count), more)
}

fn parse_unix_timestamp(raw: &str) -> Option<Timestamp> {
    let secs = raw.trim().strip_prefix('@')?.parse::<u64>().ok()?;
    if secs == 0 {
        return None;
    }
    secs.checked_mul(1_000).map(Timestamp::from_unix_ms)
}

fn timestamp_from_system_time(time: Option<SystemTime>) -> Option<Timestamp> {
    let duration = time?.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_millis())
        .ok()
        .map(Timestamp::from_unix_ms)
}

fn start_time_from_log(
    paths: &SandyardPaths,
    run_id: &RunId,
    yard_id: &YardId,
) -> Option<Timestamp> {
    let (yard, time, _, is_test) = logged_start(paths, run_id, MAX_LOG_HEADER_BYTES)?;
    (!is_test && yard == *yard_id).then_some(time)
}

fn logged_start(
    paths: &SandyardPaths,
    run_id: &RunId,
    limit: u64,
) -> Option<(YardId, Timestamp, Option<crate::types::WorktreeId>, bool)> {
    let name = format!("{}.jsonl", run_id.as_str());
    let checked = open_checked_file(&paths.logs_dir, Path::new(&name), true).ok()?;
    let file = File::open(checked.fd_path()).ok()?;
    let mut bytes = Vec::new();
    io::BufReader::new(file.take(limit))
        .read_until(b'\n', &mut bytes)
        .ok()?;
    let line = bytes.strip_suffix(b"\n")?;
    let is_test = crate::log::is_of_a_test(line);
    let event: LogEvent = serde_json::from_slice(line).ok()?;
    match event {
        LogEvent::Start {
            time,
            run_id: log_run,
            yard: log_yard,
            worktree_id,
            ..
        } if log_run == *run_id => Some((log_yard, time, worktree_id, is_test)),
        _ => None,
    }
}

fn read_cgroup_memory(unit: &str, control_group: &str, main_pid: u32) -> Option<u64> {
    let proc_group;
    let group = if !control_group.is_empty() {
        control_group
    } else {
        if main_pid == 0 {
            return None;
        }
        proc_group = fs::read_to_string(format!("/proc/{main_pid}/cgroup"))
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("0::"))?
            .to_owned();
        &proc_group
    };
    let cgroup_dir = validated_cgroup_dir(group, unit)?;
    crate::memory::held_in_group(&cgroup_dir)
}

fn validated_cgroup_dir(group: &str, unit: &str) -> Option<PathBuf> {
    // systemd names the unit, /proc names its supervisor subgroup.
    let group = group.strip_suffix("/main").unwrap_or(group);
    let relative = Path::new(group).strip_prefix("/").ok()?;
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    if relative.file_name() != Some(OsStr::new(unit)) {
        return None;
    }
    Some(Path::new("/sys/fs/cgroup").join(relative))
}

/// Counts the commits of the agent that the owner's branch does not have, in the receiving repository
/// ONLY, see [`Questions::count`]. Never executes Git in a yard's copy.
///
/// Everything that is not proven is `Unknown`: before the first `diff`, after one that failed at its end,
/// after work that none has shown, when a landing is not sure, and when Git cannot read something.
fn count_unlanded_commits(
    reviews_root: Option<&File>,
    git: &Questions,
    yard_id: &YardId,
    yard_dir: &File,
    copies: &Copies,
    read_again: impl FnOnce() -> Copies,
) -> UnlandedResult {
    let Some(reviews_root) = reviews_root else {
        return UnlandedResult::Unknown;
    };
    let review_dir = match child(reviews_root, Path::new(yard_id.as_str())) {
        Ok(dir) => dir,
        Err(e) if e.kind() == ErrorKind::NotFound => return UnlandedResult::Unknown,
        Err(e) => return UnlandedResult::Unsafe(error(e).message),
    };
    if let Err(e) = private(&review_dir) {
        return UnlandedResult::Unsafe(e.message);
    }
    let count = || {
        if !copies.is_whole {
            return None;
        }
        let mark = folder_mark(&review_dir)?;
        let count = git.count(&mark, yard_dir, &copies.records)?;
        // A `diff`, a `land` or a start can have come in between, also between two notes. No mark ever comes
        // back.
        let now = child(reviews_root, Path::new(yard_id.as_str())).ok()?;
        let is_same = folder_mark(&now)? == mark && copies.are_as_in(&read_again());
        is_same.then_some(count)
    };
    count().map_or(UnlandedResult::Unknown, UnlandedResult::Known)
}

/// The number of one yard, with this time for all of it, and with something that happens meanwhile.
#[cfg(test)]
pub(crate) fn count_with(
    paths: &SandyardPaths,
    yard: &YardId,
    limit: Duration,
    meanwhile: &dyn Fn(Moment),
) -> Option<u64> {
    let yard_path = paths.yard_dir(yard);
    let yard_dir = crate::folders::anchor(&yard_path).unwrap();
    let reviews_root = crate::folders::anchor(&paths.reviews_dir).unwrap();
    let git = Questions {
        received: &paths.review_repo_dir(yard),
        deadline: Instant::now() + limit,
        meanwhile,
    };
    let copies = read_copies(&yard_dir, &yard_path);
    meanwhile(Moment::Notes);
    let again = || read_copies(&yard_dir, &yard_path);
    match count_unlanded_commits(Some(&reviews_root), &git, yard, &yard_dir, &copies, again) {
        UnlandedResult::Known(count) => Some(count),
        _ => None,
    }
}

/// Between two looks at a yard, where somebody can change it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Moment {
    /// The notes of the copies are read.
    #[cfg(test)]
    Notes,
    /// The ends of the agent's branches are read, and none of the owner's.
    Ends,
    /// All ends are compared, and none is read again.
    Compared,
}

/// What `ls` asks Git about one yard.
struct Questions<'a> {
    /// The receiving repository. It borrows the objects of the owner's project.
    received: &'a Path,
    /// The end of the whole listing.
    deadline: Instant,
    /// Only a test does something here.
    meanwhile: &'a dyn Fn(Moment),
}

impl Questions<'_> {
    /// How many commits of the agent the owner's branch does not have, as it is at this moment. There is a
    /// number only when all of it is proven now, because a note can be about something that has changed:
    ///
    /// - The folder with this mark is from the last finished `diff` of exactly one of the copies.
    /// - A copy counts as 0 when the owner's branch has the end of the agent's branch and everything that
    ///   its note names as shown.
    /// - At most one copy has more, and then its `diff` has shown exactly that end.
    /// - No branch has moved until all of them were compared.
    fn count(&self, mark: &str, yard_dir: &File, copies: &[CopyRecord]) -> Option<u64> {
        // What the notes alone can say comes first, because it needs no Git.
        let is_open =
            |meta: &CopyMetadata| meta.landing_started.is_some() || meta.landing_unsure.is_some();
        let shown_by = |copy: &&CopyRecord| {
            let shown = copy.meta.finished_review.as_ref();
            shown.is_some_and(|shown| shown.mark == mark)
        };
        let mut marked = copies.iter().filter(shown_by);
        let last = marked.next()?;
        if marked.next().is_some()
            || last.meta.finished_review.as_ref()?.copy != last.name
            || copies.iter().any(|copy| is_open(&copy.meta))
        {
            return None;
        }

        let read_ends = || -> Option<Vec<String>> {
            let ends = copies.iter().map(|copy| end_of_copy(yard_dir, copy));
            ends.collect()
        };
        let agents = read_ends()?;
        (self.meanwhile)(Moment::Ends);
        let (mut all, mut owners) = (0, Vec::new());
        for (copy, end) in copies.iter().zip(&agents) {
            let meta = &copy.meta;
            // Each belongs into the owner's branch for which it was shown.
            let mut waits = BTreeMap::from([(&*meta.branch, BTreeSet::from([&**end]))]);
            if let Some(shown) = &meta.finished_review {
                waits.entry(&shown.branch).or_default().insert(&shown.end);
            }
            // An older Sandyard has written only this.
            if let Some(reviewed) = &meta.reviewed_commit {
                let branch = meta.reviewed_branch.as_ref().unwrap_or(&meta.branch);
                waits.entry(branch).or_default().insert(reviewed);
            }
            let reviewed = std::ptr::eq(copy, last)
                && waits.len() == 1
                && waits.values().all(|ends| ends.len() == 1);
            for (branch, ends) in waits {
                let there = self.end_of_owner(meta, branch)?;
                if !reviewed {
                    if self.missing(&ends, &there)? != 0 {
                        return None;
                    }
                } else if end != &there {
                    // Taking back a landing can leave reviewed work. Going
                    // further back would count the owner's own commits too.
                    let base = match &meta.landed {
                        Some(last) if last.to == meta.base_commit => &last.from,
                        _ => &meta.base_commit,
                    };
                    // A diff after a partial reset can put the review base
                    // inside this landing. Even if the owner then squashes
                    // those commits, we still know where the landing began.
                    let reviewed_landing = || {
                        meta.landed.as_ref().is_some_and(|last| {
                            last.to == *end
                                && self.includes(end, &meta.base_commit)
                                && self.includes(&meta.base_commit, &last.from)
                                && self.includes(&there, &last.from)
                        })
                    };
                    // Check before walking a possibly long range after a reset.
                    // Even if a shallow history hides the base, the owner's
                    // branch can still prove zero by containing the end.
                    if self.includes(&there, base) || reviewed_landing() {
                        all = self.missing(&ends, &there)?;
                    } else if !self.includes(&there, end) {
                        return None;
                    }
                }
                owners.push((meta, branch, there));
            }
        }
        (self.meanwhile)(Moment::Compared);
        let stays = |(meta, branch, there): &(&CopyMetadata, &str, String)| {
            self.end_of_owner(meta, branch).as_ref() == Some(there)
        };
        let is_same = read_ends()? == agents && owners.iter().all(stays);
        (is_same && Instant::now() < self.deadline).then_some(all)
    }

    fn end_of_owner(&self, meta: &CopyMetadata, branch: &str) -> Option<String> {
        let name = format!("refs/heads/{branch}^{{commit}}");
        let args = ["rev-parse", "-q", "--verify", &name];
        self.answer(SafeGit::owner(&meta.place).args(args))
            .filter(|end| is_oid(end))
    }

    fn includes(&self, tip: &str, commit: &str) -> bool {
        let args = ["merge-base", "--is-ancestor", commit, tip];
        tip == commit
            || is_oid(commit)
                && self
                    .answer(SafeGit::own(self.received).args(args))
                    .is_some()
    }

    /// How many commits these ends have that this commit does not have.
    fn missing(&self, ends: &BTreeSet<&str>, there: &str) -> Option<u64> {
        if ends.iter().all(|end| *end == there) {
            return Some(0);
        }
        if !ends.iter().all(|end| is_oid(end)) {
            return None;
        }
        let count = SafeGit::own(self.received)
            .args(["rev-list", "--count"])
            .args(ends)
            .args(["--not", there, "--"]);
        self.answer(count)?.parse().ok()
    }

    fn answer(&self, git: SafeGit) -> Option<String> {
        let answer = self.reply(git)?;
        let text = String::from_utf8(answer.stdout).ok()?;
        (answer.status_code == 0).then(|| text.trim().to_owned())
    }

    fn reply(&self, git: SafeGit) -> Option<crate::types::SafeGitOutput> {
        // Git runs several times for one question, so each of them gets the same end and not the same time.
        // The time limit still ends each of them when `ls` itself stands still, for example after Ctrl-Z.
        let end = self.deadline.min(Instant::now() + GIT_TIME);
        let in_time = || match Instant::now() < end {
            true => Ok(()),
            false => Err(Refusal::new(RefusalKind::GitFailed, "Git took too long.")),
        };
        git.time_limit(GIT_TIME).check(&in_time).run().ok()
    }
}

/// Where the branch of this copy ends, if the agent works on that branch. Everything here belongs to the
/// agent, so no Git runs on it. Whatever does not look as usual is not known.
fn end_of_copy(yard_dir: &File, copy: &CopyRecord) -> Option<String> {
    let folder = child(yard_dir, Path::new(&copy.name)).ok()?;
    let git = child(&folder, Path::new(".git")).ok()?;
    let read = |name: &str, limit: u64| -> io::Result<String> {
        let file = child(&git, Path::new(name))?;
        // A pipe would hold `ls` up.
        if !file.metadata()?.is_file() {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut text = String::new();
        let file = File::open(pinned(&file))?;
        match file.take(limit + 1).read_to_string(&mut text)? as u64 > limit {
            true => Err(ErrorKind::InvalidData.into()),
            false => Ok(text),
        }
    };
    let branch = format!("refs/heads/{}", copy.meta.branch);
    // Git takes away only these spaces, and others can belong to the name of another branch.
    if read("HEAD", 4096).ok()?.trim_ascii_end() != format!("ref: {branch}") {
        return None;
    }
    let end = match read(&branch, 4096) {
        Ok(end) => end.trim_ascii_end().to_owned(),
        // Git has put it together with the others.
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let all = read("packed-refs", MAX_PACKED_REFS).ok()?;
            let mut lines = all.lines().filter_map(|line| line.split_once(' '));
            lines.find(|(_, name)| *name == branch)?.0.to_owned()
        }
        Err(_) => return None,
    };
    is_oid(&end).then_some(end)
}

fn is_oid(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Computes allocated disk bytes for the yard directory and (if present and safe) its receiving
/// repository, without following symlinks, without double-counting hard-linked inodes, and within
/// a bounded entry/depth/time budget. Any entry that cannot be counted for any reason sets `more`.
pub(crate) fn compute_disk_bytes_with_limits(
    yard_dir: &File,
    reviews_root: Option<&File>,
    yard_id: &YardId,
    limits: LsLimits,
    now: Instant,
    overall_deadline: Instant,
    mode: CountMode,
) -> DiskUsage {
    let mut seen = HashSet::new();
    let mut budget = WalkBudget::from_limits(limits, now, overall_deadline);
    let mut total = dir_disk_bytes_with_budget(yard_dir, &mut seen, &mut budget, mode);
    if let Some(reviews_root) = reviews_root {
        match child(reviews_root, Path::new(yard_id.as_str())) {
            Ok(review_dir) => {
                if private(&review_dir).is_err() || budget.limit_exhausted() {
                    budget.truncated = true;
                } else {
                    total = total.saturating_add(dir_disk_bytes_with_budget(
                        &review_dir,
                        &mut seen,
                        &mut budget,
                        mode,
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                budget.truncated = true;
            }
        }
    }
    DiskUsage {
        bytes: total,
        more: budget.truncated,
    }
}

pub(crate) fn dir_disk_bytes_with_budget(
    root: &File,
    seen: &mut HashSet<(u64, u64)>,
    budget: &mut WalkBudget,
    mode: CountMode,
) -> u64 {
    let mut total = match root.metadata() {
        Ok(m) => match mode {
            CountMode::Blocks => m.blocks().saturating_mul(512),
            // A folder has no apparent length of its own.
            CountMode::Apparent => 0,
        },
        Err(_) => {
            budget.truncated = true;
            0
        }
    };
    let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    while let Some((rel, depth)) = stack.pop() {
        if budget.limit_exhausted() {
            budget.truncated = true;
            break;
        }
        let opened;
        let dir = if rel.as_os_str().is_empty() {
            root
        } else {
            let Ok(next) = child(root, &rel) else {
                budget.truncated = true;
                continue;
            };
            opened = next;
            &opened
        };
        let Ok(entries) = fs::read_dir(pinned(dir)) else {
            budget.truncated = true;
            continue;
        };
        for entry in entries {
            if !budget.record_entry() {
                return total;
            }
            let Ok(entry) = entry else {
                budget.truncated = true;
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                budget.truncated = true;
                continue;
            };
            if meta.nlink() > 1 && !meta.is_dir() && !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            total = total.saturating_add(match mode {
                CountMode::Blocks => meta.blocks().saturating_mul(512),
                CountMode::Apparent if meta.is_file() => meta.len(),
                CountMode::Apparent => 0,
            });
            if meta.is_dir() {
                if depth < budget.max_depth {
                    let next = if rel.as_os_str().is_empty() {
                        PathBuf::from(entry.file_name())
                    } else {
                        rel.join(entry.file_name())
                    };
                    stack.push((next, depth + 1));
                } else {
                    budget.truncated = true;
                }
            }
        }
    }
    total
}

/// Formats `output` as a human-readable table with every untrusted text escaped and capped.
pub fn format_table(output: &LsOutput) -> String {
    if output.yards.is_empty() {
        return "No yards. A yard is made by the first `sandyard run` in a Git project, for example `sandyard run claude` or `sandyard run -- COMMAND`.\n".to_owned();
    }
    let show_reason = output
        .yards
        .iter()
        .any(|entry| entry.reason.is_some() || entry.nobody_waits);
    // Without the column every yard with a run has no open port, so a list that is not known
    // brings it in as well.
    let show_ports = output.yards.iter().any(|entry| match &entry.ports {
        Some(ports) => !ports.is_empty(),
        None => entry.run.is_some(),
    });
    // Without the column every listed yard is known to have zero blocked connections from a
    // complete log; any positive count, incomplete log, or unknown count brings it in.
    let show_blocked = output
        .yards
        .iter()
        .any(|entry| match entry.blocked_connections {
            Some(n) => n > 0 || entry.blocked_connections_more,
            None => true,
        });
    // Without the column every yard's worktree is the same path as its project.
    let show_worktree = output
        .yards
        .iter()
        .any(|entry| entry.worktrees.len() > 1 || entry.worktree != entry.project);
    let mut headers: Vec<String> = ["YARD", "STATE", "KIND", "AGENT", "RUN", "STARTED", "MEMORY"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    if show_ports {
        headers.push("PORTS".to_owned());
    }
    headers.push("UNLANDED".to_owned());
    if show_blocked {
        headers.push("BLOCKED".to_owned());
    }
    headers.extend(["DISK", "PROJECT"].into_iter().map(str::to_owned));
    if show_worktree {
        headers.push("WORKTREE".to_owned());
    }
    if show_reason {
        headers.push("REASON".to_owned());
    }

    let mut rows: Vec<Vec<String>> = Vec::with_capacity(output.yards.len());
    for entry in &output.yards {
        let disk_cell = match entry.disk_bytes {
            Some(bytes) if entry.disk_bytes_more => {
                format!(">={}", format_bytes_lower_bound(bytes))
            }
            Some(bytes) => format_bytes(bytes),
            None => "-".to_owned(),
        };
        let blocked_cell = match entry.blocked_connections {
            Some(n) if entry.blocked_connections_more => format!(">={n}"),
            Some(n) => n.to_string(),
            None => "-".to_owned(),
        };
        let mut row = vec![
            entry.yard.as_str().to_owned(),
            entry.state.as_str().to_owned(),
            entry.kind.as_str().to_owned(),
            entry.agent.map_or("none", PresetKind::as_str).to_owned(),
            entry
                .run
                .as_ref()
                .map_or_else(|| "-".to_owned(), |id| id.as_str().to_owned()),
            entry
                .started_at
                .map_or_else(|| "-".to_owned(), |ts| ts.to_rfc3339()),
            format_memory_cell(entry),
        ];
        if show_ports {
            row.push(format_ports_cell(entry));
        }
        row.push(
            entry
                .unlanded_commits
                .map_or_else(|| "-".to_owned(), |n| n.to_string()),
        );
        if show_blocked {
            row.push(blocked_cell);
        }
        row.push(disk_cell);
        row.push(entry.project.as_deref().map_or_else(
            || "-".to_owned(),
            |text| shown_path(text, entry.project_made_safe),
        ));
        if show_worktree {
            row.push(format_worktrees_cell(entry));
        }
        if show_reason {
            let reason = entry.reason.as_deref().map(shown_reason);
            let alone = entry.nobody_waits.then(|| NOBODY_WAITS.to_owned());
            let all: Vec<_> = alone.into_iter().chain(reason).collect();
            row.push(match all.is_empty() {
                true => "-".to_owned(),
                false => all.join("; "),
            });
        }
        rows.push(row);
    }

    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(display_width(cell));
        }
    }

    let mut out = String::new();
    write_row(&mut out, &headers, &widths);
    for row in &rows {
        write_row(&mut out, row, &widths);
    }
    if let Some(fit) = output.more_yards_fit {
        let starting = output
            .yards
            .iter()
            .filter(|entry| entry.state == YardState::Starting)
            .count();
        out.push_str(&format_fit_line(fit, starting));
    } else {
        out.push_str("Sandyard cannot estimate how many more yards fit.\n");
    }
    out
}

fn format_fit_line(fit: u64, starting: usize) -> String {
    let lead = if fit == 1 {
        "1 more yard fits".to_owned()
    } else {
        format!("{fit} more yards fit")
    };
    let starting_note = match starting {
        0 => String::new(),
        1 => "; 1 yard is starting".to_owned(),
        n => format!("; {n} yards are starting"),
    };
    format!("{lead} (estimate, with default limits{starting_note}).\n")
}

fn escape_cell(text: &str) -> String {
    escape_untrusted(text.as_bytes(), MAX_CELL_CHARS)
}

/// A reason can already hold an escaped path or quote. Cap it and hide every unseen sign that
/// remains, without doubling a backslash.
fn shown_reason(text: &str) -> String {
    escape_already_escaped(text, MAX_CELL_CHARS)
}

/// A path that JSON already holds as escaped text is shown the same way. A raw UTF-8 path is
/// escaped here for the first time.
fn shown_path(text: &str, made_safe: bool) -> String {
    if made_safe {
        escape_already_escaped(text, MAX_CELL_CHARS)
    } else {
        escape_cell(text)
    }
}

/// Formats held memory, adding compact guaranteed and limit values (`held/guar/limit`) when known.
fn format_memory_cell(entry: &YardEntry) -> String {
    let Some(held) = entry.memory_bytes else {
        return "-".to_owned();
    };
    let held_text = format_bytes(held);
    if entry.memory_guaranteed_bytes.is_none() && entry.memory_limit_bytes.is_none() {
        return held_text;
    }
    let guar = entry
        .memory_guaranteed_bytes
        .map_or_else(|| "-".to_owned(), format_bytes_compact);
    let limit = entry
        .memory_limit_bytes
        .map_or_else(|| "-".to_owned(), format_bytes_compact);
    format!("{held_text}/{guar}/{limit}")
}

/// Compact binary byte count for guaranteed and limit parts (`256M`, `3G`, `1.5G`).
fn format_bytes_compact(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes}B")
    } else if bytes < MIB {
        if bytes.is_multiple_of(KIB) {
            format!("{}K", bytes / KIB)
        } else {
            format!("{:.1}K", bytes as f64 / KIB as f64)
        }
    } else if bytes < GIB {
        if bytes.is_multiple_of(MIB) {
            format!("{}M", bytes / MIB)
        } else {
            format!("{:.1}M", bytes as f64 / MIB as f64)
        }
    } else if bytes.is_multiple_of(GIB) {
        format!("{}G", bytes / GIB)
    } else {
        format!("{:.1}G", bytes as f64 / GIB as f64)
    }
}

fn format_ports_cell(entry: &YardEntry) -> String {
    match &entry.ports {
        Some(ports) if !ports.is_empty() => ports
            .iter()
            .map(|port| format!("{}:{}", port.host_port, port.yard_port))
            .collect::<Vec<_>>()
            .join(", "),
        Some(_) => "-".to_owned(),
        None => "?".to_owned(),
    }
}

fn format_worktrees_cell(entry: &YardEntry) -> String {
    if entry.worktrees.is_empty() {
        return entry.worktree.as_deref().map_or_else(
            || "-".to_owned(),
            |text| shown_path(text, entry.worktree_made_safe),
        );
    }
    let mut out = String::new();
    let mut used = 0usize;
    for (idx, wt) in entry.worktrees.iter().enumerate() {
        let sep = if idx == 0 { "" } else { ", " };
        let remaining = MAX_CELL_CHARS.saturating_sub(used + sep.len());
        if idx > 0 && remaining < 16 {
            let rest = entry.worktrees.len() - idx;
            out.push_str(&format!(", … (+{rest} more)"));
            break;
        }
        out.push_str(sep);
        let made_safe = entry.worktrees_made_safe.get(idx).copied().unwrap_or(false);
        let piece = if made_safe {
            escape_already_escaped(wt, remaining.max(1))
        } else {
            escape_untrusted(wt.as_bytes(), remaining.max(1))
        };
        used += sep.len() + piece.chars().count();
        out.push_str(&piece);
    }
    out
}

fn write_row(out: &mut String, row: &[String], widths: &[usize]) {
    for (idx, (cell, &width)) in row.iter().zip(widths.iter()).enumerate() {
        out.push_str(cell);
        if idx + 1 < row.len() {
            let pad = width.saturating_sub(display_width(cell)) + 2;
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out.push('\n');
}

fn display_width(text: &str) -> usize {
    text.chars().map(char_display_width).sum()
}

fn char_display_width(ch: char) -> usize {
    let c = ch as u32;
    if c < 0x20 || (0x7f..=0x9f).contains(&c) {
        return 0;
    }
    if c < 0x7f {
        return 1;
    }
    if matches!(
        c,
        0x0300..=0x036f
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x20d0..=0x20ff
            | 0xfe20..=0xfe2f
    ) {
        return 0;
    }
    if matches!(
        c,
        0x1100..=0x115f
            | 0x2329..=0x232a
            | 0x2e80..=0x303e
            | 0x3041..=0x33ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0xa4cf
            | 0xa960..=0xa97f
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe6f
            | 0xff00..=0xff60
            | 0xffe0..=0xffe6
            | 0x1f300..=0x1faff
            | 0x20000..=0x3fffd
    ) {
        return 2;
    }
    1
}

/// Formats a byte count using binary units (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        one_decimal(bytes, KIB, "KiB", MIB, "MiB")
    } else if bytes < GIB {
        one_decimal(bytes, MIB, "MiB", GIB, "GiB")
    } else {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    }
}

/// Formats a byte count rounded down to one decimal place in binary units (`B`, `KiB`, `MiB`,
/// `GiB`) so a partial total never prints higher than `bytes`.
pub fn format_bytes_lower_bound(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        floor_one_decimal(bytes, KIB, "KiB")
    } else if bytes < GIB {
        floor_one_decimal(bytes, MIB, "MiB")
    } else {
        floor_one_decimal(bytes, GIB, "GiB")
    }
}

/// One decimal rounded down so the printed value never exceeds `bytes`.
fn floor_one_decimal(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = (u128::from(bytes) * 10) / u128::from(unit);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

/// One decimal, and the next unit when that rounding would print 1024.0 of this one.
fn one_decimal(bytes: u64, unit: u64, name: &str, next: u64, next_name: &str) -> String {
    let shown = format!("{:.1}", bytes as f64 / unit as f64);
    if shown == "1024.0" {
        format!("{:.1} {next_name}", bytes as f64 / next as f64)
    } else {
        format!("{shown} {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folders::ensure_private_dir;

    thread_local! {
        /// What systemd says about one service now, in the place of `systemctl`.
        pub(super) static LIVE_SERVICE: std::cell::RefCell<Option<SandyardResult<Option<ServiceInfo>>>> =
            const { std::cell::RefCell::new(None) };
    }
    use crate::json::{SCHEMA_VERSION, VERSION_FIELD, to_line};
    use crate::types::{RecordedPlace, escape_control_chars};
    use crate::yards::write_copy_metadata;
    use serde_json::{Value, json};
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const LS_SCHEMA: &str = include_str!("../docs/schema/ls.json");

    fn schema_validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(LS_SCHEMA).unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    #[test]
    fn generated_yard_paths_survive_json_and_fit_the_table() {
        use crate::generated::{Inputs, checked_json, plain};

        let mut inputs = Inputs::new();
        let validator = schema_validator();
        for _ in 0..192 {
            let mut output = golden_fixture();
            let entry = &mut output.yards[0];
            let path = format!("/project/{}", inputs.text());
            entry.project = Some(path.clone());
            entry.started_at = Some(inputs.time());
            entry.disk_bytes = Some(inputs.number());
            inputs.case((&path, entry.started_at, entry.disk_bytes));
            let wire = to_line(&output).unwrap();
            let data = checked_json(&validator, &wire);
            assert_eq!(data["yards"][0]["project"], path);
            assert_eq!(serde_json::from_value::<LsOutput>(data).unwrap(), output);
            let table = format_table(&output);
            for line in table.split('\n') {
                plain(line);
            }
            assert_eq!(table.lines().count(), output.yards.len() + 2);
            assert!(table.lines().nth(1).unwrap().contains(&escape_cell(&path)));

            let mut arbitrary = vec![b'/', 0xff];
            arbitrary.extend(inputs.bytes());
            inputs.case(&arbitrary);
            let (safe, already) = path_for_json(Path::new(OsStr::from_bytes(&arbitrary)));
            assert!(already);
            assert!(safe.starts_with(r"/\xff"));
            let entry = &mut output.yards[0];
            entry.project = Some(safe.clone());
            entry.project_made_safe = already;
            let table = format_table(&output);
            let row = table.lines().nth(1).unwrap();
            plain(row);
            assert!(row.contains(&escape_already_escaped(&safe, 200)));

            let width = inputs.pick(&[5, 199, 200, 201, 240]);
            let mut raw = vec![b'/', 0xff];
            raw.resize(width - 3, b'x');
            inputs.case((r"/\xff", "x", width - 5));
            let (escaped, already) = path_for_json(Path::new(OsStr::from_bytes(&raw)));
            assert!(already);
            assert_eq!(escaped, format!(r"/\xff{}", "x".repeat(width - 5)));
            let entry = &mut output.yards[0];
            entry.project = Some(escaped);
            entry.project_made_safe = already;
            let mut expected = format!(r"/\xff{}", "x".repeat(width.min(200) - 5));
            if width > 200 {
                expected += &format!("\\…({} more bytes)", width - 200);
            }
            let table = format_table(&output);
            assert!(
                table.lines().nth(1).unwrap().contains(&expected),
                "{table:?}"
            );

            let first = format!("/{}", "x".repeat(182 + inputs.below(17)));
            let rest = 1 + inputs.below(5);
            inputs.case((first.len(), rest));
            let entry = &mut output.yards[0];
            entry.worktrees = vec![first.clone()];
            entry.worktrees.resize(rest + 1, "/other".into());
            assert_eq!(
                format_worktrees_cell(entry),
                format!("{first}, … (+{rest} more)")
            );
        }
    }

    #[test]
    fn generated_table_cells_align_by_columns() {
        let mut inputs = crate::generated::Inputs::new();
        for _ in 0..512 {
            let mut pieces = Vec::new();
            for _ in 0..inputs.below(64) {
                pieces.push(inputs.pick(&[
                    ("a", 1_usize),
                    ("é", 1),
                    ("e\u{301}", 1),
                    ("界", 2),
                    ("🦀", 2),
                    ("한", 2),
                ]));
            }
            inputs.compare("columns", &pieces, |parts| {
                let name: String = parts.iter().map(|&(letters, _)| letters).collect();
                let columns: usize = parts.iter().map(|&(_, width)| width).sum();
                let mut row = String::new();
                write_row(&mut row, &[name.clone(), "end".into()], &[128, 3]);
                (row, format!("{name}{}end\n", " ".repeat(130 - columns)))
            });
        }
    }

    fn golden_fixture() -> LsOutput {
        LsOutput {
            yards: vec![
                YardEntry {
                    yard: YardId::new("yard-1").unwrap(),
                    project: Some("/projects/alpha".into()),
                    worktree: Some("/projects/alpha".into()),
                    worktrees: vec!["/projects/alpha".into()],
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Running,
                    reason: None,
                    run: Some(RunId::new("run-1").unwrap()),
                    nobody_waits: false,
                    started_at: Some(Timestamp::parse_rfc3339("2026-12-15T01:02:03.456Z").unwrap()),
                    memory_bytes: Some(20 * 1024 * 1024),
                    memory_guaranteed_bytes: Some(768 * 1024 * 1024),
                    memory_limit_bytes: Some(3 * 1024 * 1024 * 1024),
                    ports: Some(vec![PublishedPort {
                        host_port: 8080,
                        yard_port: 3000,
                    }]),
                    unlanded_commits: Some(2),
                    blocked_connections: Some(3),
                    blocked_connections_more: false,
                    disk_bytes: Some(512 * 1024),
                    disk_bytes_more: false,
                },
                YardEntry {
                    yard: YardId::new("claude-1").unwrap(),
                    project: Some("/projects/beta".into()),
                    worktree: Some("/projects/beta-wt".into()),
                    worktrees: vec!["/projects/beta".into(), "/projects/beta-wt".into()],
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: Some(PresetKind::Claude),
                    state: YardState::Stopped,
                    reason: None,
                    run: None,
                    nobody_waits: false,
                    started_at: None,
                    memory_bytes: None,
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: Some(vec![]),
                    unlanded_commits: None,
                    blocked_connections: Some(0),
                    blocked_connections_more: false,
                    disk_bytes: Some(4096),
                    disk_bytes_more: false,
                },
                YardEntry {
                    yard: YardId::new("stale-1").unwrap(),
                    project: Some("/projects/gamma".into()),
                    worktree: Some("/projects/gamma".into()),
                    worktrees: vec!["/projects/gamma".into()],
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Stale,
                    reason: Some(
                        "stale service (active) does not hold the yard lock; stop with `sandyard stop --run run-9`"
                            .into(),
                    ),
                    run: Some(RunId::new("run-9").unwrap()),
                    nobody_waits: false,
                    started_at: Some(Timestamp::parse_rfc3339("2026-12-15T00:10:00.000Z").unwrap()),
                    memory_bytes: Some(8 * 1024 * 1024),
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: None,
                    unlanded_commits: Some(0),
                    blocked_connections: Some(1),
                    blocked_connections_more: true,
                    disk_bytes: Some(8192),
                    disk_bytes_more: true,
                },
                YardEntry {
                    yard: YardId::new("broken-1").unwrap(),
                    project: None,
                    worktree: None,
                    worktrees: Vec::new(),
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Broken,
                    reason: Some("expected private directory (0700)".into()),
                    run: None,
                    nobody_waits: false,
                    started_at: None,
                    memory_bytes: None,
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: None,
                    unlanded_commits: None,
                    blocked_connections: None,
                    blocked_connections_more: false,
                    disk_bytes: None,
                    disk_bytes_more: false,
                },
                YardEntry {
                    yard: YardId::new("unknown-1").unwrap(),
                    project: None,
                    worktree: None,
                    worktrees: Vec::new(),
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Unknown,
                    reason: Some(
                        "overall time limit reached before this yard was inspected".into(),
                    ),
                    run: None,
                    nobody_waits: false,
                    started_at: None,
                    memory_bytes: None,
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: None,
                    unlanded_commits: None,
                    blocked_connections: None,
                    blocked_connections_more: false,
                    disk_bytes: None,
                    disk_bytes_more: false,
                },
            ],
            more_yards_fit: Some(2),
        }
    }

    #[test]
    fn golden_fixture_matches_schema_and_exact_json() {
        let validator = schema_validator();
        let line = to_line(&golden_fixture()).unwrap();
        assert_eq!(line.matches('\n').count(), 1);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
        assert!(
            validator.is_valid(&value),
            "schema rejected golden fixture: {:?}",
            validator.iter_errors(&value).collect::<Vec<_>>()
        );

        let expected = concat!(
            r#"{"schema_version":1,"more_yards_fit":2,"yards":["#,
            r#"{"agent":null,"blocked_connections":3,"blocked_connections_more":false,"disk_bytes":524288,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":20971520,"memory_guaranteed_bytes":805306368,"memory_limit_bytes":3221225472,"nobody_waits":false,"#,
            r#""ports":[{"host_port":8080,"yard_port":3000}],"project":"/projects/alpha","reason":null,"run":"run-1","started_at":"2026-12-15T01:02:03.456Z","#,
            r#""state":"running","unlanded_commits":2,"worktree":"/projects/alpha","#,
            r#""worktrees":["/projects/alpha"],"yard":"yard-1"},"#,
            r#"{"agent":"claude","blocked_connections":0,"blocked_connections_more":false,"disk_bytes":4096,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
            r#""ports":[],"project":"/projects/beta","reason":null,"run":null,"started_at":null,"#,
            r#""state":"stopped","unlanded_commits":null,"worktree":"/projects/beta-wt","#,
            r#""worktrees":["/projects/beta","/projects/beta-wt"],"yard":"claude-1"},"#,
            r#"{"agent":null,"blocked_connections":1,"blocked_connections_more":true,"disk_bytes":8192,"disk_bytes_more":true,"kind":"ordinary","memory_bytes":8388608,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
            r#""ports":null,"project":"/projects/gamma","reason":"stale service (active) does not hold the yard lock; stop with `sandyard stop --run run-9`","#,
            r#""run":"run-9","started_at":"2026-12-15T00:10:00.000Z","state":"stale","unlanded_commits":0,"#,
            r#""worktree":"/projects/gamma","worktrees":["/projects/gamma"],"yard":"stale-1"},"#,
            r#"{"agent":null,"blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
            r#""ports":null,"project":null,"reason":"expected private directory (0700)","run":null,"started_at":null,"#,
            r#""state":"broken","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"broken-1"},"#,
            r#"{"agent":null,"blocked_connections":null,"blocked_connections_more":false,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"memory_guaranteed_bytes":null,"memory_limit_bytes":null,"nobody_waits":false,"#,
            r#""ports":null,"project":null,"reason":"overall time limit reached before this yard was inspected","run":null,"started_at":null,"#,
            r#""state":"unknown","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"unknown-1"}]}"#,
            "\n"
        );
        assert_eq!(line, expected);
    }

    fn ports_entry(yard: &str, state: YardState, ports: Option<Vec<PublishedPort>>) -> YardEntry {
        YardEntry {
            yard: YardId::new(yard).unwrap(),
            project: Some("/projects/one".into()),
            worktree: None,
            worktrees: Vec::new(),
            project_made_safe: false,
            worktree_made_safe: false,
            worktrees_made_safe: Vec::new(),
            kind: YardKind::Ordinary,
            agent: None,
            state,
            reason: None,
            run: matches!(state, YardState::Running | YardState::Stale)
                .then(|| RunId::new("run-1").unwrap()),
            nobody_waits: false,
            started_at: None,
            memory_bytes: None,
            memory_guaranteed_bytes: None,
            memory_limit_bytes: None,
            ports,
            unlanded_commits: None,
            blocked_connections: None,
            blocked_connections_more: false,
            disk_bytes: Some(0),
            disk_bytes_more: false,
        }
    }

    #[test]
    fn table_shows_no_ports_column_when_no_yard_has_a_port() {
        let output = LsOutput {
            yards: vec![
                ports_entry("running-1", YardState::Running, Some(vec![])),
                ports_entry("stopped-1", YardState::Stopped, Some(vec![])),
                // No run is known here, and the state says already that the yard is not.
                ports_entry("broken-1", YardState::Broken, None),
            ],
            more_yards_fit: None,
        };
        let table = format_table(&output);
        assert!(!table.contains("PORTS"), "{table}");
    }

    #[test]
    fn table_never_hides_or_names_none_for_a_list_that_is_not_known() {
        let cell = |table: &str, yard: &str| {
            let at = table.lines().next().unwrap().find("PORTS").expect(table);
            let row = table.lines().find(|line| line.starts_with(yard)).unwrap();
            row[at..].split_whitespace().next().unwrap().to_owned()
        };
        // One running yard whose list is not known, and no open port anywhere.
        let mut yards = vec![
            ports_entry("running-1", YardState::Running, None),
            ports_entry("stopped-1", YardState::Stopped, Some(vec![])),
            ports_entry("broken-1", YardState::Broken, None),
            ports_entry("unknown-1", YardState::Unknown, None),
        ];
        for first in [None, Some(vec![])] {
            yards[0].ports = first.clone();
            // The second time another yard brings the column in.
            if first.is_some() {
                let port = PublishedPort {
                    host_port: 8080,
                    yard_port: 3000,
                };
                yards.push(ports_entry(
                    "running-2",
                    YardState::Running,
                    Some(vec![port]),
                ));
            }
            let output = LsOutput {
                yards: yards.clone(),
                more_yards_fit: None,
            };
            let table = format_table(&output);
            let known = if first.is_some() { "-" } else { "?" };
            assert_eq!(cell(&table, "running-1"), known, "{table}");
            assert_eq!(cell(&table, "stopped-1"), "-", "{table}");
            assert_eq!(cell(&table, "broken-1"), "?", "{table}");
            assert_eq!(cell(&table, "unknown-1"), "?", "{table}");
        }
    }

    #[test]
    fn table_shows_ports_column_with_two_ports_on_one_yard() {
        let output = LsOutput {
            yards: vec![
                ports_entry(
                    "running-1",
                    YardState::Running,
                    Some(vec![
                        PublishedPort {
                            host_port: 8080,
                            yard_port: 3000,
                        },
                        PublishedPort {
                            host_port: 8081,
                            yard_port: 3001,
                        },
                    ]),
                ),
                ports_entry("stopped-1", YardState::Stopped, Some(vec![])),
            ],
            more_yards_fit: None,
        };
        let table = format_table(&output);
        let header = table.lines().next().unwrap();
        assert!(
            header.find("MEMORY").unwrap() < header.find("PORTS").unwrap()
                && header.find("PORTS").unwrap() < header.find("UNLANDED").unwrap(),
            "{header}"
        );
        assert!(table.contains("8080:3000, 8081:3001"), "{table}");
    }

    #[test]
    fn table_shows_question_mark_for_stale_yard_beside_one_with_a_port() {
        let output = LsOutput {
            yards: vec![
                ports_entry("stale-1", YardState::Stale, None),
                ports_entry(
                    "running-known",
                    YardState::Running,
                    Some(vec![PublishedPort {
                        host_port: 8080,
                        yard_port: 3000,
                    }]),
                ),
            ],
            more_yards_fit: None,
        };
        let table = format_table(&output);
        assert!(table.contains("PORTS"), "{table}");
        let stale_row = table
            .lines()
            .find(|line| line.starts_with("stale-1"))
            .unwrap();
        assert!(
            stale_row.split_whitespace().any(|cell| cell == "?"),
            "{stale_row}"
        );
    }

    #[test]
    fn table_shows_question_mark_for_running_yard_with_unknown_ports_beside_one_with_a_port() {
        let output = LsOutput {
            yards: vec![
                ports_entry("running-unknown", YardState::Running, None),
                ports_entry(
                    "running-known",
                    YardState::Running,
                    Some(vec![PublishedPort {
                        host_port: 8080,
                        yard_port: 3000,
                    }]),
                ),
            ],
            more_yards_fit: None,
        };
        let table = format_table(&output);
        assert!(table.contains("PORTS"), "{table}");
        assert!(table.contains("8080:3000"), "{table}");
        let unknown_row = table
            .lines()
            .find(|line| line.starts_with("running-unknown"))
            .unwrap();
        assert!(
            unknown_row.split_whitespace().any(|cell| cell == "?"),
            "{unknown_row}"
        );
    }

    #[test]
    fn ls_ports_reads_run_list_and_reflects_rewritten_empty_list() {
        // The ls side of the Unpublish write: a rewritten (empty) list shows as
        // empty, and a missing file shows as not known. The supervisor-side
        // write itself is covered by `f85` in tests/ports.rs.
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let run_id = RunId::new("run-1").unwrap();
        let run_dir = paths.runtime_dir.join(run_id.as_str());
        crate::folders::ensure_private_dir(&run_dir).unwrap();

        let one = vec![PublishedPort {
            host_port: 8080,
            yard_port: 3000,
        }];
        crate::publish::write_published_ports(&run_dir, &one).unwrap();
        let running = RunStatus::Running {
            run_id: run_id.clone(),
            started_at: Timestamp::from_unix_ms(1_765_760_400_000),
            memory_bytes: None,
            memory_guaranteed_bytes: None,
            memory_limit_bytes: None,
        };
        assert_eq!(ls_ports(&paths, &running, true), Some(one.clone()));
        // A problem (for example an unreadable `identity`) does not hide
        // the list of a run that is up.
        assert_eq!(ls_ports(&paths, &running, false), Some(one));

        crate::publish::write_published_ports(&run_dir, &[]).unwrap();
        assert_eq!(ls_ports(&paths, &running, true), Some(Vec::new()));

        fs::remove_file(run_dir.join(crate::publish::PORTS_FILE)).unwrap();
        assert_eq!(ls_ports(&paths, &running, true), None);
    }

    #[test]
    fn ls_ports_stopped_yard_with_a_problem_is_not_known() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        assert_eq!(ls_ports(&paths, &RunStatus::Stopped, false), None);
        assert_eq!(
            ls_ports(&paths, &RunStatus::Stopped, true),
            Some(Vec::new())
        );
    }

    /// F90: removing or retyping any field without bumping `schema_version` must fail validation.
    #[test]
    fn schema_rejects_removed_or_retyped_fields_and_wrong_version() {
        let validator = schema_validator();
        let base: Value = serde_json::from_str(&to_line(&golden_fixture()).unwrap()).unwrap();
        assert!(validator.is_valid(&base));

        let mut missing_version = base.clone();
        missing_version
            .as_object_mut()
            .unwrap()
            .remove(VERSION_FIELD);
        assert!(!validator.is_valid(&missing_version));

        let mut wrong_version = base.clone();
        wrong_version[VERSION_FIELD] = json!(SCHEMA_VERSION + 1);
        assert!(!validator.is_valid(&wrong_version));

        let mut missing_yards = base.clone();
        missing_yards.as_object_mut().unwrap().remove("yards");
        assert!(!validator.is_valid(&missing_yards));

        let mut extra_top = base.clone();
        extra_top["extra"] = json!(true);
        assert!(!validator.is_valid(&extra_top));

        let fields = [
            ("yard", json!(123)),
            ("project", json!(false)),
            ("worktree", json!(42)),
            ("worktrees", json!("not-an-array")),
            ("kind", json!("unknown-kind")),
            ("agent", json!("unknown-agent")),
            ("state", json!("paused")),
            ("reason", json!(123)),
            ("run", json!(99)),
            ("started_at", json!("not-a-timestamp")),
            ("memory_bytes", json!("20MiB")),
            ("ports", json!("8080:3000")),
            ("unlanded_commits", json!("2")),
            ("disk_bytes", json!(-1)),
            ("disk_bytes_more", json!("yes")),
        ];
        for (field, wrong_type) in fields {
            let mut removed = base.clone();
            removed["yards"][0].as_object_mut().unwrap().remove(field);
            assert!(
                !validator.is_valid(&removed),
                "schema should reject missing field {field}"
            );

            let mut retyped = base.clone();
            retyped["yards"][0][field] = wrong_type;
            assert!(
                !validator.is_valid(&retyped),
                "schema should reject retyped field {field}"
            );
        }

        let mut extra_entry_field = base.clone();
        extra_entry_field["yards"][0]["unexpected"] = json!(1);
        assert!(!validator.is_valid(&extra_entry_field));
    }

    #[test]
    fn schema_enforces_cross_field_rules() {
        let validator = schema_validator();
        let base: Value = serde_json::from_str(&to_line(&golden_fixture()).unwrap()).unwrap();

        // Running with unreadable cgroup memory (`memory_bytes: null`) MUST remain valid.
        let mut running_no_mem = base.clone();
        running_no_mem["yards"][0]["memory_bytes"] = Value::Null;
        assert!(validator.is_valid(&running_no_mem));

        // Running with missing run, started_at, project, disk_bytes, or non-null reason fails.
        for (field, bad) in [
            ("run", Value::Null),
            ("started_at", Value::Null),
            ("project", Value::Null),
            ("disk_bytes", Value::Null),
            ("reason", json!("unexpected")),
        ] {
            let mut mutated = base.clone();
            mutated["yards"][0][field] = bad;
            assert!(
                !validator.is_valid(&mutated),
                "running yard with invalid {field} should be rejected"
            );
        }

        // Running may carry a ports list or `null` (not known), but never a bad entry.
        let mut running_ports_null = base.clone();
        running_ports_null["yards"][0]["ports"] = Value::Null;
        assert!(validator.is_valid(&running_ports_null));
        for bad_port in [
            json!({"host_port": 0, "yard_port": 3000}),
            json!({"host_port": 8080, "yard_port": 70000}),
            json!({"host_port": 8080}),
            json!({"host_port": 8080, "yard_port": 3000, "extra": 1}),
        ] {
            let mut mutated = base.clone();
            mutated["yards"][0]["ports"] = json!([bad_port]);
            assert!(
                !validator.is_valid(&mutated),
                "running yard with invalid port entry {bad_port} should be rejected"
            );
        }
        // Stopped must carry an empty ports array; stale and unknown must carry `null`.
        let mut stopped_ports_null = base.clone();
        stopped_ports_null["yards"][1]["ports"] = Value::Null;
        assert!(
            !validator.is_valid(&stopped_ports_null),
            "stopped yard with null ports should be rejected"
        );
        let mut stale_ports_array = base.clone();
        stale_ports_array["yards"][2]["ports"] = json!([]);
        assert!(
            !validator.is_valid(&stale_ports_array),
            "stale yard with array ports should be rejected"
        );

        // Stopped with non-null run, started_at, memory_bytes, reason, or null project/disk fails.
        for (field, bad) in [
            ("run", json!("run-1")),
            ("started_at", json!("2026-12-15T01:02:03.456Z")),
            ("memory_bytes", json!(4096)),
            ("reason", json!("why")),
            ("project", Value::Null),
            ("disk_bytes", Value::Null),
        ] {
            let mut mutated = base.clone();
            mutated["yards"][1][field] = bad;
            assert!(
                !validator.is_valid(&mutated),
                "stopped yard with invalid {field} should be rejected"
            );
        }

        // Stale without run or reason fails.
        for field in ["run", "reason", "project", "disk_bytes"] {
            let mut mutated = base.clone();
            mutated["yards"][2][field] = Value::Null;
            assert!(
                !validator.is_valid(&mutated),
                "stale yard with null {field} should be rejected"
            );
        }

        // Broken with a run (its run is up, but the yard has a problem) may
        // carry one port or `null`; broken without a run must carry `null`.
        let mut broken_with_run_port = base.clone();
        broken_with_run_port["yards"][0]["state"] = json!("broken");
        broken_with_run_port["yards"][0]["reason"] = json!("identity unreadable");
        broken_with_run_port["yards"][0]["ports"] = json!([{"host_port": 8080, "yard_port": 3000}]);
        assert!(
            validator.is_valid(&broken_with_run_port),
            "broken yard with a run and one port should be accepted"
        );
        let mut broken_with_run_null = base.clone();
        broken_with_run_null["yards"][0]["state"] = json!("broken");
        broken_with_run_null["yards"][0]["reason"] = json!("identity unreadable");
        broken_with_run_null["yards"][0]["ports"] = Value::Null;
        assert!(
            validator.is_valid(&broken_with_run_null),
            "broken yard with a run and null ports should be accepted"
        );

        // Broken without reason fails; broken with disk_bytes: null and disk_bytes_more: true fails.
        let mut broken_no_reason = base.clone();
        broken_no_reason["yards"][3]["reason"] = Value::Null;
        assert!(!validator.is_valid(&broken_no_reason));

        let mut null_disk_more = base.clone();
        null_disk_more["yards"][3]["disk_bytes_more"] = json!(true);
        assert!(!validator.is_valid(&null_disk_more));

        // Broken with run: null cannot carry started_at or memory_bytes.
        let mut broken_mem_no_run = base.clone();
        broken_mem_no_run["yards"][3]["memory_bytes"] = json!(1024);
        assert!(!validator.is_valid(&broken_mem_no_run));

        // Unknown without reason, or with run/started_at/memory_bytes fails.
        for (field, bad) in [
            ("reason", Value::Null),
            ("run", json!("run-1")),
            ("started_at", json!("2026-12-15T01:02:03.456Z")),
            ("memory_bytes", json!(4096)),
        ] {
            let mut mutated = base.clone();
            mutated["yards"][4][field] = bad;
            assert!(
                !validator.is_valid(&mutated),
                "unknown yard with invalid {field} should be rejected"
            );
        }

        // A first start in a second worktree may stop before it has a copy.
        let mut wt_null_with_list = base.clone();
        wt_null_with_list["yards"][0]["worktree"] = Value::Null;
        assert!(validator.is_valid(&wt_null_with_list));

        // With several worktrees, `ls` may not know which one the last run used.
        assert_eq!(base["yards"][1]["worktrees"].as_array().unwrap().len(), 2);
        let mut wt_null_with_two = base.clone();
        wt_null_with_two["yards"][1]["worktree"] = Value::Null;
        assert!(validator.is_valid(&wt_null_with_two));

        let mut wt_set_with_empty = base.clone();
        wt_set_with_empty["yards"][3]["worktree"] = json!("/projects/ghost");
        assert!(!validator.is_valid(&wt_set_with_empty));
    }

    fn scratch_dir() -> tempfile::TempDir {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        tempfile::tempdir_in(target).unwrap()
    }

    fn write_valid_yard(
        paths: &SandyardPaths,
        name: &str,
        project: &str,
        worktree: Option<&str>,
        lock_contents: &str,
    ) -> PathBuf {
        let id = YardId::new(name).unwrap();
        let yard_dir = paths.yard_dir(&id);
        ensure_private_dir(&yard_dir).unwrap();
        ensure_private_dir(&yard_dir.join("home")).unwrap();

        let lock_path = yard_dir.join(".lock");
        fs::write(&lock_path, lock_contents).unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

        let identity_path = yard_dir.join("identity");
        fs::write(
            &identity_path,
            serde_json::to_string(&json!({
                "project_id": format!("pid-{name}"),
                "preset": null,
                "project": format!("{project}/.git"),
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

        if let Some(wt) = worktree {
            let meta = CopyMetadata {
                offers: Vec::new(),
                review: None,
                branch: "main".into(),
                base_commit: "1111111111111111111111111111111111111111".into(),
                place: RecordedPlace {
                    worktree: PathBuf::from(wt),
                    git_dir: PathBuf::from(format!("{project}/.git")),
                    common_dir: PathBuf::from(format!("{project}/.git")),
                },
                reviewed_commit: None,
                reviewed_base: None,
                reviewed_branch: None,
                places_left_behind: 0,
                landing_started: None,
                landing_unsure: None,
                landed: None,
                given: Vec::new(),
                taken_over: Vec::new(),
                told: Vec::new(),
                finished_review: None,
                uncommitted_excluded: Vec::new(),
                secret_warnings: Vec::new(),
                has_submodules: false,
                has_git_lfs: false,
                neutral_author: false,
                last_run: None,
                last_landing: None,
            };
            write_copy_metadata(&yard_dir.join("copy-main.json"), &meta).unwrap();
        }
        yard_dir
    }

    #[test]
    fn empty_yards_dir_outputs_clean_table_and_valid_json() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let mut table = Vec::new();
        write_ls(&paths, false, &mut table).unwrap();
        assert_eq!(
            String::from_utf8(table).unwrap(),
            "No yards. A yard is made by the first `sandyard run` in a Git project, for example `sandyard run claude` or `sandyard run -- COMMAND`.\n"
        );

        let mut data = Vec::new();
        write_ls(&paths, true, &mut data).unwrap();
        let line = String::from_utf8(data).unwrap();
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed[VERSION_FIELD], SCHEMA_VERSION);
        assert_eq!(parsed["yards"], json!([]));
        assert!(parsed.get("more_yards_fit").is_some());
        assert!(schema_validator().is_valid(&parsed));
    }

    #[test]
    fn table_escapes_control_codes_and_shows_every_field() {
        let mut fixture = golden_fixture();
        fixture.yards[0].project = Some("/projects/\x1b[31mred\u{202e}".into());
        fixture.yards[0].worktree = Some("/wt/\nline".into());
        fixture.yards[0].worktrees = vec!["/wt/\nline".into()];
        fixture.yards[3].reason = Some("bad \x1b]0;title\x07\u{202e}folder".into());

        let table = format_table(&fixture);
        for line in table.lines() {
            assert_eq!(
                escape_control_chars(line, false),
                line,
                "unescaped control char in {line:?}"
            );
        }
        assert!(table.contains("YARD"));
        assert!(table.contains("REASON"));
        assert!(table.contains("yard-1"));
        assert!(table.contains("running"));
        assert!(table.contains("ordinary"));
        assert!(table.contains("run-1"));
        assert!(table.contains("2026-12-15T01:02:03.456Z"));
        assert!(table.contains("20.0 MiB"));
        assert!(table.contains("512.0 KiB"));
        assert!(table.contains(">=8.0 KiB"));
        assert!(table.contains("claude-1"));
        assert!(table.contains("stopped"));
        assert!(table.contains("stale-1"));
        assert!(table.contains("broken-1"));
        let cell = |yard: &str, header: &str| {
            let at = table.lines().next().unwrap().find(header).unwrap();
            table.lines().find(|line| line.starts_with(yard)).unwrap()[at..]
                .split_whitespace()
                .next()
                .unwrap()
        };
        assert_eq!(cell("claude-1", "AGENT"), "claude", "{table}");
        assert_eq!(cell("stale-1", "STATE"), "stale", "{table}");
        assert_eq!(cell("broken-1", "STATE"), "broken", "{table}");
        assert!(table.contains(r"\x1b[31mred\u{202e}"));
        assert!(table.contains(r"/wt/\nline"));
        assert!(table.contains(r"bad \x1b]0;title\x07\u{202e}folder"));
    }

    /// A worktree path that is no text is escaped once for JSON, and the table shows that same
    /// form. A reason that already holds an escaped path is not escaped again.
    #[test]
    fn a_path_that_is_no_text_is_escaped_once_in_the_table_and_in_json() {
        let raw = std::ffi::OsString::from_vec(b"/tmp/bad\xff".to_vec());
        let path = PathBuf::from(raw);
        let (stored, made_safe) = path_for_json(&path);
        assert!(made_safe);
        assert_eq!(stored, r"/tmp/bad\xff");

        let mut fixture = golden_fixture();
        fixture.yards.truncate(1);
        fixture.yards[0].worktree = Some(stored.clone());
        fixture.yards[0].worktrees = vec![stored.clone()];
        fixture.yards[0].worktree_made_safe = true;
        fixture.yards[0].worktrees_made_safe = vec![true];
        fixture.yards[0].reason = Some(format!("cannot read {stored}"));
        fixture.yards[0].state = YardState::Broken;

        let table = format_table(&fixture);
        assert!(table.contains(r"/tmp/bad\xff"), "{table}");
        assert!(!table.contains(r"/tmp/bad\\xff"), "{table}");
        assert!(!table.as_bytes().contains(&0xff), "{table}");

        let line = to_line(&fixture).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["yards"][0]["worktree"], stored, "{line}");
        assert_eq!(value["yards"][0]["worktrees"][0], stored, "{line}");
        assert_eq!(
            value["yards"][0]["reason"],
            format!("cannot read {stored}"),
            "{line}"
        );
    }

    /// A worktree with a line break, an escape, a right-to-left mark and a byte that is no text
    /// is escaped once in the table and in JSON.
    #[test]
    fn a_worktree_with_a_break_escape_mark_and_odd_byte_is_escaped_once() {
        let raw_bytes = b"/wt/n\n\x1b\xe2\x80\xae\xff";
        let path = PathBuf::from(std::ffi::OsString::from_vec(raw_bytes.to_vec()));
        let (stored, made_safe) = path_for_json(&path);
        assert!(made_safe);
        assert_eq!(stored, "/wt/n\\n\\x1b\\u{202e}\\xff");

        let mut fixture = golden_fixture();
        fixture.yards.truncate(1);
        fixture.yards[0].project = Some(stored.clone());
        fixture.yards[0].project_made_safe = true;
        fixture.yards[0].worktree = Some(stored.clone());
        fixture.yards[0].worktrees = vec![stored.clone()];
        fixture.yards[0].worktree_made_safe = true;
        fixture.yards[0].worktrees_made_safe = vec![true];
        fixture.yards[0].reason = Some(stored.clone());
        fixture.yards[0].state = YardState::Broken;

        let table = format_table(&fixture);
        assert!(table.contains(&stored), "{table}");
        assert!(!table.contains(r"\\n"), "{table}");
        assert!(!table.contains(r"\\x1b"), "{table}");
        assert!(!table.contains(r"\\u{202e}"), "{table}");
        assert!(!table.contains(r"\\xff"), "{table}");
        assert!(!table.as_bytes().contains(&0xff), "{table}");
        for line in table.lines() {
            assert!(!line.contains('\x1b'), "{line:?}");
            assert!(!line.contains('\u{202e}'), "{line:?}");
            assert_eq!(escape_control_chars(line, false), line, "{line:?}");
        }

        let json = to_line(&fixture).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["yards"][0]["project"], stored, "{json}");
        assert_eq!(value["yards"][0]["worktree"], stored, "{json}");
        assert_eq!(value["yards"][0]["worktrees"][0], stored, "{json}");
        assert_eq!(value["yards"][0]["reason"], stored, "{json}");
        assert!(!json.contains('\x1b'), "{json}");
        assert!(!json.contains('\u{202e}'), "{json}");
        assert_eq!(json.matches('\n').count(), 1, "{json}");
        assert!(!json.as_bytes().contains(&0xff), "{json}");
    }

    #[test]
    fn table_cuts_long_names_and_aligns_wide_characters() {
        let long_name = format!("/projects/{}", "a".repeat(5_000));
        let mut fixture = golden_fixture();
        fixture.yards.truncate(2);
        fixture.yards[0].project = Some(long_name.clone());
        fixture.yards[0].worktree = Some(long_name.clone());
        fixture.yards[0].worktrees = vec![long_name.clone()];
        fixture.yards[1].project = Some("/projects/漢字".into());
        fixture.yards[1].worktree = Some("/wt/😀".into());
        fixture.yards[1].worktrees = vec!["/wt/😀".into()];

        // JSON keeps the full 5,000-character name untouched.
        let json_line = to_line(&fixture).unwrap();
        let parsed: LsOutput = serde_json::from_str(&json_line).unwrap();
        assert_eq!(parsed.yards[0].project.as_deref(), Some(long_name.as_str()));
        assert_eq!(
            parsed.yards[0].worktree.as_deref(),
            Some(long_name.as_str())
        );

        // Table cuts long cells so rows stay compact.
        let table = format_table(&fixture);
        assert!(
            table.len() < 2_500,
            "table was not bounded for 5000-char name: {} bytes",
            table.len()
        );
        assert!(table.contains(r"\…("), "{table}");

        // Wide CJK characters are counted as display width 2 so WORKTREE aligns across rows.
        let wide_only = LsOutput {
            yards: vec![
                YardEntry {
                    yard: YardId::new("w1").unwrap(),
                    project: Some("漢字".into()),
                    worktree: Some("wt1".into()),
                    worktrees: vec!["wt1".into()],
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Stopped,
                    reason: None,
                    run: None,
                    nobody_waits: false,
                    started_at: None,
                    memory_bytes: None,
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: Some(vec![]),
                    unlanded_commits: None,
                    blocked_connections: None,
                    blocked_connections_more: false,
                    disk_bytes: Some(0),
                    disk_bytes_more: false,
                },
                YardEntry {
                    yard: YardId::new("w2").unwrap(),
                    project: Some("abcd".into()),
                    worktree: Some("wt2".into()),
                    worktrees: vec!["wt2".into()],
                    project_made_safe: false,
                    worktree_made_safe: false,
                    worktrees_made_safe: Vec::new(),
                    kind: YardKind::Ordinary,
                    agent: None,
                    state: YardState::Stopped,
                    reason: None,
                    run: None,
                    nobody_waits: false,
                    started_at: None,
                    memory_bytes: None,
                    memory_guaranteed_bytes: None,
                    memory_limit_bytes: None,
                    ports: Some(vec![]),
                    unlanded_commits: None,
                    blocked_connections: None,
                    blocked_connections_more: false,
                    disk_bytes: Some(0),
                    disk_bytes_more: false,
                },
            ],
            more_yards_fit: None,
        };
        let aligned = format_table(&wide_only);
        let lines: Vec<&str> = aligned.lines().collect();
        let col1 = display_width(lines[1].split("wt1").next().unwrap());
        let col2 = display_width(lines[2].split("wt2").next().unwrap());
        assert_eq!(col1, col2, "wide characters misaligned:\n{aligned}");
    }

    #[test]
    fn disk_usage_ignores_symlinks_and_deduplicates_hard_links() {
        let dir = scratch_dir();
        let outside = dir.path().join("outside-big");
        fs::write(&outside, vec![b'x'; 2 * 1024 * 1024]).unwrap();

        let yard = dir.path().join("yard");
        let checked = ensure_private_dir(&yard).unwrap();
        let data = yard.join("data.bin");
        fs::write(&data, vec![b'a'; 128 * 1024]).unwrap();
        fs::hard_link(&data, yard.join("link1.bin")).unwrap();
        fs::hard_link(&data, yard.join("link2.bin")).unwrap();
        symlink(&outside, yard.join("escape-file")).unwrap();
        symlink(dir.path(), yard.join("escape-dir")).unwrap();

        let root = File::from(checked.into_fd());
        let now = Instant::now();
        let mut budget =
            WalkBudget::from_limits(LsLimits::standard(), now, now + MAX_TOTAL_DURATION);
        let bytes =
            dir_disk_bytes_with_budget(&root, &mut HashSet::new(), &mut budget, CountMode::Blocks);
        assert!(!budget.truncated);
        assert!(bytes >= 128 * 1024, "expected >= 128 KiB, got {bytes}");
        assert!(
            bytes < 256 * 1024,
            "hard links or symlinks inflated disk usage: {bytes}"
        );
    }

    #[test]
    fn disk_usage_stops_at_entry_depth_and_time_limits_with_more_flag() {
        let dir = scratch_dir();
        let yard = dir.path().join("yard");
        let checked = ensure_private_dir(&yard).unwrap();
        for i in 0..10 {
            fs::write(yard.join(format!("f{i}.bin")), vec![b'z'; 8192]).unwrap();
        }
        let deep = yard.join("a/b/c");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("leaf.bin"), vec![b'y'; 8192]).unwrap();

        let root = File::from(checked.into_fd());

        // Entry limit hit.
        let mut entry_budget = WalkBudget {
            max_depth: MAX_WALK_DEPTH,
            max_entries: 3,
            deadline: Instant::now() + Duration::from_secs(10),
            entries_seen: 0,
            truncated: false,
        };
        let partial = dir_disk_bytes_with_budget(
            &root,
            &mut HashSet::new(),
            &mut entry_budget,
            CountMode::Blocks,
        );
        assert!(entry_budget.truncated);
        assert!(partial > 0);

        // Depth limit hit.
        let mut depth_budget = WalkBudget {
            max_depth: 1,
            max_entries: MAX_WALK_ENTRIES,
            deadline: Instant::now() + Duration::from_secs(10),
            entries_seen: 0,
            truncated: false,
        };
        let _ = dir_disk_bytes_with_budget(
            &root,
            &mut HashSet::new(),
            &mut depth_budget,
            CountMode::Blocks,
        );
        assert!(depth_budget.truncated);

        // Time limit hit.
        let mut time_budget = WalkBudget {
            max_depth: MAX_WALK_DEPTH,
            max_entries: MAX_WALK_ENTRIES,
            deadline: Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now),
            entries_seen: 0,
            truncated: false,
        };
        let _ = dir_disk_bytes_with_budget(
            &root,
            &mut HashSet::new(),
            &mut time_budget,
            CountMode::Blocks,
        );
        assert!(time_budget.truncated);

        // Full walk fits comfortably within standard budget.
        let now = Instant::now();
        let mut full_budget =
            WalkBudget::from_limits(LsLimits::standard(), now, now + MAX_TOTAL_DURATION);
        let full = dir_disk_bytes_with_budget(
            &root,
            &mut HashSet::new(),
            &mut full_budget,
            CountMode::Blocks,
        );
        assert!(!full_budget.truncated);
        assert!(
            full > partial,
            "full={full} should exceed partial={partial}"
        );
    }

    #[test]
    fn walk_limits_are_bounded() {
        let limits = std::hint::black_box(LsLimits::standard());
        assert_eq!(limits.max_walk_depth, 512);
        assert_eq!(limits.max_walk_entries, 250_000);
        assert_eq!(limits.max_walk_duration, Duration::from_secs(2));
        assert_eq!(limits.max_total_duration, Duration::from_secs(15));
    }

    #[test]
    fn collect_wires_walk_caps_to_disk_bytes_more_in_json_and_table() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();

        let yard_dir = write_valid_yard(
            &paths,
            "yard-capped",
            "/projects/capped",
            Some("/projects/capped"),
            "",
        );
        for i in 0..10 {
            fs::write(yard_dir.join(format!("f{i}.bin")), vec![b'a'; 8192]).unwrap();
        }
        let deep = yard_dir.join("a/b/c");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("leaf.bin"), vec![b'b'; 8192]).unwrap();

        // Standard limits: full walk completes with disk_bytes_more == false.
        let full = collect_yards(&paths).unwrap();
        assert_eq!(full.yards.len(), 1);
        assert!(!full.yards[0].disk_bytes_more);
        let full_table = format_table(&full);
        assert!(!full_table.contains('>'), "{full_table}");

        let cases = [
            (
                "entry cap",
                LsLimits {
                    max_walk_entries: 3,
                    ..LsLimits::standard()
                },
            ),
            (
                "depth cap",
                LsLimits {
                    max_walk_depth: 1,
                    ..LsLimits::standard()
                },
            ),
            (
                "duration cap",
                LsLimits {
                    max_walk_duration: Duration::ZERO,
                    ..LsLimits::standard()
                },
            ),
        ];

        for (label, limits) in cases {
            let list = collect_yards_with_clock(&paths, limits, &mut Instant::now).unwrap();
            assert_eq!(list.yards.len(), 1, "{label}");
            let entry = &list.yards[0];
            assert!(
                entry.disk_bytes_more,
                "{label} must set disk_bytes_more=true"
            );
            assert!(entry.disk_bytes.is_some(), "{label}");

            let line = to_line(&list).unwrap();
            let value: Value = serde_json::from_str(&line).unwrap();
            assert!(
                schema_validator().is_valid(&value),
                "{label} failed schema: {:?}",
                schema_validator().iter_errors(&value).collect::<Vec<_>>()
            );
            assert_eq!(value["yards"][0]["disk_bytes_more"], json!(true), "{label}");

            let table = format_table(&list);
            assert!(
                table.contains(">="),
                "{label} must show '>=' prefix in table:\n{table}"
            );
        }
    }

    #[test]
    fn disk_usage_sets_more_when_path_exceeds_path_max_or_dir_is_unreadable() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();

        // 1. Nested path longer than Linux PATH_MAX (4096 bytes): 30 folders of 200 'd's.
        let deep_yard = write_valid_yard(
            &paths,
            "deep-yard",
            "/projects/deep",
            Some("/projects/deep"),
            "",
        );
        let seg = "d".repeat(200);
        let mut cur = File::open(&deep_yard).unwrap();
        for _ in 0..30 {
            let next_path = pinned(&cur).join(&seg);
            fs::create_dir(&next_path).unwrap();
            cur = child(&cur, Path::new(&seg)).unwrap();
        }
        fs::write(pinned(&cur).join("big.bin"), vec![b'x'; 256 * 1024]).unwrap();

        let list = collect_yards(&paths).unwrap();
        let entry = list
            .yards
            .iter()
            .find(|y| y.yard.as_str() == "deep-yard")
            .unwrap();
        assert!(
            entry.disk_bytes_more,
            "ENAMETOOLONG (>4096-byte path) must set disk_bytes_more=true"
        );
        let table = format_table(&list);
        assert!(table.contains('>'), "{table}");

        // 2. Unreadable (mode 0000) subdirectory inside a yard also sets disk_bytes_more=true.
        let locked_yard = write_valid_yard(
            &paths,
            "locked-sub",
            "/projects/locked",
            Some("/projects/locked"),
            "",
        );
        let secret_sub = locked_yard.join("no-read");
        fs::create_dir(&secret_sub).unwrap();
        fs::write(secret_sub.join("inside.bin"), vec![b'z'; 16 * 1024]).unwrap();
        fs::set_permissions(&secret_sub, fs::Permissions::from_mode(0o000)).unwrap();

        let list2 = collect_yards(&paths).unwrap();
        // Restore permissions immediately so tempdir cleanup succeeds.
        fs::set_permissions(&secret_sub, fs::Permissions::from_mode(0o700)).unwrap();

        let locked_entry = list2
            .yards
            .iter()
            .find(|y| y.yard.as_str() == "locked-sub")
            .unwrap();
        assert!(
            locked_entry.disk_bytes_more,
            "unreadable subdirectory must set disk_bytes_more=true"
        );
    }

    #[test]
    fn a_list_without_an_answer_of_systemd_says_why() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        let silent = Err(refuse("User systemd is unavailable.").with_hint("Set the folder."));
        let known = Ok(HashMap::new());
        let list = |json, services: &_| {
            let (mut out, mut notes) = (Vec::new(), Vec::new());
            write_list(&paths, json, services, &mut out, &mut notes).unwrap();
            let [out, notes] = [out, notes].map(|text| String::from_utf8(text).unwrap());
            (out, notes)
        };
        // Without a yard nothing is missing in the list.
        assert_eq!(list(false, &silent).1, "");
        write_valid_yard(&paths, "one", "/projects/one", Some("/projects/one"), "");
        let (table, notes) = list(false, &silent);
        assert_eq!(
            notes,
            "The list lacks what only systemd knows, such as the memory of a yard. User systemd is \
             unavailable.\nSet the folder.\n"
        );
        // The list itself is the same, and so is what a program reads.
        assert!(table.contains("one"), "{table}");
        assert_eq!(list(false, &known).1, "");
        assert_eq!(list(true, &silent).1, "");
    }

    #[test]
    fn overall_time_limit_marks_remaining_yards_unknown() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();

        write_valid_yard(
            &paths,
            "a-first",
            "/projects/first",
            Some("/projects/first"),
            "",
        );
        // Give b-second and c-third leftover `.lock` names to prove they are NOT inspected
        // (and systemd is never invoked for them) once the overall deadline expires.
        write_valid_yard(
            &paths,
            "b-second",
            "/projects/second",
            Some("/projects/second"),
            "run-never-checked-b",
        );
        write_valid_yard(
            &paths,
            "c-third",
            "/projects/third",
            Some("/projects/third"),
            "run-never-checked-c",
        );

        let base = Instant::now();
        let mut calls = 0usize;
        let mut fake_clock = || {
            calls += 1;
            // Call 1 computes overall_deadline; call 2 checks a-first (within budget);
            // call 3+ checks b-second and c-third (past MAX_TOTAL_DURATION).
            if calls <= 2 {
                base
            } else {
                base + MAX_TOTAL_DURATION + Duration::from_secs(1)
            }
        };

        let list = collect_yards_with_clock(&paths, LsLimits::standard(), &mut fake_clock).unwrap();
        assert_eq!(list.yards.len(), 3);

        let first = &list.yards[0];
        assert_eq!(first.yard.as_str(), "a-first");
        assert_eq!(first.state, YardState::Stopped);
        assert_eq!(first.reason, None);

        for name in ["b-second", "c-third"] {
            let entry = list.yards.iter().find(|y| y.yard.as_str() == name).unwrap();
            assert_eq!(entry.state, YardState::Unknown);
            assert_eq!(entry.project, None);
            assert_eq!(entry.run, None);
            assert_eq!(entry.disk_bytes, None);
            assert!(!entry.disk_bytes_more);
            assert!(
                entry.reason.as_deref().unwrap().contains("time limit"),
                "{entry:?}"
            );
        }

        let line = to_line(&list).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(
            schema_validator().is_valid(&value),
            "timed-out list failed schema: {:?}",
            schema_validator().iter_errors(&value).collect::<Vec<_>>()
        );

        let table = format_table(&list);
        assert!(table.contains("REASON"), "{table}");
        assert!(table.contains("unknown"), "{table}");
        assert!(table.contains("time limit"), "{table}");
    }

    /// The time of the whole list is over before the first copies are looked at. They are then not
    /// known, and a yard that is being deleted still does not show.
    #[test]
    fn a_removal_does_not_show_when_the_time_is_over() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();
        for name in ["cut-off", "going-away"] {
            write_valid_yard(&paths, name, "/projects/first", None, "");
            let yard = paths.yards_dir.join(name);
            fs::rename(yard, paths.yards_dir.join(format!(".tmp-{name}"))).unwrap();
        }
        let gone = paths.yards_dir.join(".tmp-going-away");
        let held = [&gone, &gone.join(".lock")].map(|path| File::open(path).unwrap());
        held.iter().for_each(|file| file.lock().unwrap());
        let base = Instant::now();
        let mut calls = 0;
        let mut late = || {
            calls += 1;
            base + (MAX_TOTAL_DURATION + Duration::from_secs(1)) * u32::from(calls > 1)
        };
        let list = collect_yards_with_clock(&paths, LsLimits::standard(), &mut late).unwrap();
        let shown: Vec<_> = (list.yards.iter())
            .map(|yard| (yard.yard.as_str(), yard.state))
            .collect();
        assert_eq!(shown, [("cut-off", YardState::Unknown)]);
    }

    #[test]
    fn parses_service_info_classifies_stale_and_validates_cgroup_paths() {
        let reply = "\
LoadState=loaded\n\
ActiveState=active\n\
MainPID=4242\n\
ControlGroup=/user.slice/user-1000.slice/user@1000.service/sandyard.slice/sandyard-run-1.service\n\
ActiveEnterTimestamp=@1797296523\n";
        let info = parse_service_info(reply).unwrap();
        assert_eq!(info.load_state, "loaded");
        assert_eq!(info.active_state, "active");
        assert_eq!(info.main_pid, 4242);
        assert!(info.is_active());
        assert_eq!(
            info.started_at,
            Some(Timestamp::from_unix_ms(1_797_296_523_000))
        );

        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_id = YardId::new("yard-1").unwrap();
        let run_id = RunId::new("run-1").unwrap();
        let stale = classify_non_running_service(
            &paths,
            &yard_id,
            &run_id,
            "sandyard-run-1.service",
            &info,
        );
        match stale {
            RunStatus::Stale {
                run_id: r,
                started_at,
                reason,
                ..
            } => {
                assert_eq!(r, run_id);
                assert_eq!(started_at, info.started_at);
                assert!(reason.contains("stale service"), "{reason}");
                assert!(reason.contains("run-1"), "{reason}");
            }
            other => panic!("expected Stale, got {other:?}"),
        }

        let inactive = parse_service_info(
            "LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlGroup=\nActiveEnterTimestamp=@0\n",
        )
        .unwrap();
        assert!(!inactive.is_active());
        assert_eq!(
            classify_non_running_service(
                &paths,
                &yard_id,
                &run_id,
                "sandyard-run-1.service",
                &inactive
            ),
            RunStatus::Stopped
        );

        assert_eq!(
            validated_cgroup_dir(&info.control_group, "sandyard-run-1.service"),
            Some(PathBuf::from(
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/sandyard.slice/sandyard-run-1.service"
            ))
        );
        assert_eq!(
            validated_cgroup_dir(
                &format!("{}/main", info.control_group),
                "sandyard-run-1.service"
            ),
            validated_cgroup_dir(&info.control_group, "sandyard-run-1.service")
        );
        assert_eq!(
            validated_cgroup_dir("/other.service/main", "sandyard-run-1.service"),
            None
        );
        assert_eq!(
            validated_cgroup_dir("/../etc/sandyard-run-1.service", "sandyard-run-1.service"),
            None
        );
        assert_eq!(
            validated_cgroup_dir("/user.slice/other.service", "sandyard-run-1.service"),
            None
        );
    }

    #[test]
    fn collect_skips_staging_dirs_and_reads_stopped_yard_without_systemd() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yards_root = ensure_private_dir(&paths.yards_dir).unwrap();
        drop(yards_root);

        // Staging directory must be ignored.
        ensure_private_dir(&paths.yards_dir.join(".tmp-yard-9")).unwrap();

        let id = YardId::new("yard-1").unwrap();
        let yard_dir = paths.yard_dir(&id);
        ensure_private_dir(&yard_dir).unwrap();
        ensure_private_dir(&yard_dir.join("home")).unwrap();

        let lock_path = yard_dir.join(".lock");
        fs::write(&lock_path, "").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

        let identity_path = yard_dir.join("identity");
        fs::write(
            &identity_path,
            r#"{"project_id":"pid","preset":"codex","project":"/tmp/proj/.git"}"#,
        )
        .unwrap();
        fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

        let meta = CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".into(),
            base_commit: "1111111111111111111111111111111111111111".into(),
            place: RecordedPlace {
                worktree: PathBuf::from("/tmp/proj-wt"),
                git_dir: PathBuf::from("/tmp/proj/.git/worktrees/proj-wt"),
                common_dir: PathBuf::from("/tmp/proj/.git"),
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: Vec::new(),
            taken_over: Vec::new(),
            told: Vec::new(),
            finished_review: None,
            uncommitted_excluded: Vec::new(),
            secret_warnings: Vec::new(),
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
            last_run: None,
            last_landing: None,
        };
        write_copy_metadata(&yard_dir.join("copy-wt1.json"), &meta).unwrap();

        let list = collect_yards(&paths).unwrap();
        assert_eq!(list.yards.len(), 1);
        let entry = &list.yards[0];
        assert_eq!(entry.yard, id);
        assert_eq!(entry.project.as_deref(), Some("/tmp/proj"));
        assert_eq!(entry.worktree.as_deref(), Some("/tmp/proj-wt"));
        assert_eq!(entry.worktrees, vec!["/tmp/proj-wt"]);
        assert_eq!(entry.kind, YardKind::Ordinary);
        assert_eq!(entry.agent, Some(PresetKind::Codex));
        assert_eq!(entry.state, YardState::Stopped);
        assert_eq!(entry.reason, None);
        assert_eq!(entry.run, None);
        assert_eq!(entry.started_at, None);
        assert_eq!(entry.memory_bytes, None);
        assert_eq!(entry.unlanded_commits, None);
        assert!(entry.disk_bytes.unwrap() > 0);
        assert!(!entry.disk_bytes_more);
    }

    #[test]
    fn collect_isolates_broken_yards_and_never_reads_unsafe_folders() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        ensure_private_dir(&paths.yards_dir).unwrap();

        // 1. Healthy yard before the broken ones.
        write_valid_yard(
            &paths,
            "a-good",
            "/projects/good-a",
            Some("/projects/good-a"),
            "",
        );

        // 2. Corrupt copy-*.json in an otherwise valid yard.
        let corrupt_dir = write_valid_yard(
            &paths,
            "b-corrupt-copy",
            "/projects/corrupt",
            Some("/projects/corrupt"),
            "",
        );
        let bad_copy = corrupt_dir.join("copy-a.json");
        fs::write(&bad_copy, "{trunc").unwrap();
        fs::set_permissions(&bad_copy, fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Unsafe yard folder (mode 0755) containing a planted marker identity that must NEVER be read.
        let unsafe_dir = write_valid_yard(
            &paths,
            "c-unsafe-mode",
            "/projects/SECRET_0755_MARKER",
            Some("/projects/SECRET_0755_MARKER"),
            "",
        );
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // 4. Symlink yard entry pointing to a valid folder with a planted marker that must NEVER be followed.
        let target = dir.path().join("symlink-target");
        ensure_private_dir(&target).unwrap();
        fs::write(
            target.join("identity"),
            r#"{"project_id":"p","preset":null,"project":"/projects/SECRET_SYMLINK_MARKER/.git"}"#,
        )
        .unwrap();
        fs::set_permissions(target.join("identity"), fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, paths.yards_dir.join("d-symlink")).unwrap();

        // 5. Half-deleted yard without identity, still holding 128 KiB on disk.
        let no_id_dir = paths.yards_dir.join("e-no-identity");
        ensure_private_dir(&no_id_dir).unwrap();
        fs::write(no_id_dir.join("leftover.bin"), vec![b'q'; 128 * 1024]).unwrap();

        // 6. Healthy yard after all the broken ones.
        write_valid_yard(
            &paths,
            "z-good",
            "/projects/good-z",
            Some("/projects/good-z"),
            "",
        );

        let list = collect_yards(&paths).unwrap();
        let line = to_line(&list).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(
            schema_validator().is_valid(&value),
            "broken list failed schema: {:?}",
            schema_validator().iter_errors(&value).collect::<Vec<_>>()
        );
        assert!(!line.contains("SECRET_0755_MARKER"));
        assert!(!line.contains("SECRET_SYMLINK_MARKER"));

        assert_eq!(list.yards.len(), 6);
        let by_name = |name: &str| list.yards.iter().find(|y| y.yard.as_str() == name).unwrap();

        assert_eq!(by_name("a-good").state, YardState::Stopped);
        assert_eq!(by_name("z-good").state, YardState::Stopped);

        let corrupt = by_name("b-corrupt-copy");
        assert_eq!(corrupt.state, YardState::Broken);
        assert_eq!(corrupt.project.as_deref(), Some("/projects/corrupt"));
        assert!(corrupt.reason.as_deref().unwrap().contains("copy-a.json"));
        assert!(corrupt.disk_bytes.unwrap() > 0);

        let unsafe_mode = by_name("c-unsafe-mode");
        assert_eq!(unsafe_mode.state, YardState::Broken);
        assert_eq!(unsafe_mode.project, None);
        assert_eq!(unsafe_mode.disk_bytes, None);
        assert!(!unsafe_mode.disk_bytes_more);
        assert!(unsafe_mode.reason.as_deref().unwrap().contains("0700"));

        let sym = by_name("d-symlink");
        assert_eq!(sym.state, YardState::Broken);
        assert_eq!(sym.project, None);
        assert_eq!(sym.disk_bytes, None);
        assert!(sym.reason.is_some());

        let no_id = by_name("e-no-identity");
        assert_eq!(no_id.state, YardState::Broken);
        assert_eq!(no_id.project, None);
        assert!(no_id.reason.as_deref().unwrap().contains("identity"));
        assert!(no_id.disk_bytes.unwrap() >= 128 * 1024);
    }

    #[test]
    fn format_bytes_uses_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
        // 1 MiB minus 1 byte is still below 1 MiB, so it must not print as 1024.0 KiB.
        assert_ne!(format_bytes(1024 * 1024 - 1), "1024.0 KiB");
        assert_eq!(format_bytes(1024 * 1024 - 1), "1.0 MiB");
        assert_ne!(format_bytes(1024 * 1024 * 1024 - 1), "1024.0 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 - 1), "1.0 GiB");
    }

    #[test]
    fn partial_disk_totals_round_down_inclusively_and_keep_raw_json_bytes() {
        let gib_plus_64_mib = (1_u64 << 30) + (64_u64 << 20);
        assert_eq!(format_bytes(gib_plus_64_mib), "1.1 GiB");
        assert_eq!(format_bytes_lower_bound(gib_plus_64_mib), "1.0 GiB");
        assert_eq!(format_bytes_lower_bound(8192), "8.0 KiB");
        assert_eq!(format_bytes_lower_bound(1024 * 1024 - 1), "1023.9 KiB");
        assert_eq!(format_bytes_lower_bound(0), "0 B");

        let mut partial = ports_entry("partial-1", YardState::Stopped, Some(vec![]));
        partial.disk_bytes = Some(gib_plus_64_mib);
        partial.disk_bytes_more = true;
        let mut exact = ports_entry("exact-1", YardState::Stopped, Some(vec![]));
        exact.disk_bytes = Some(gib_plus_64_mib);
        exact.disk_bytes_more = false;
        let mut equal = ports_entry("equal-1", YardState::Stopped, Some(vec![]));
        equal.disk_bytes = Some(8192);
        equal.disk_bytes_more = true;
        let output = LsOutput {
            yards: vec![partial, exact, equal],
            more_yards_fit: None,
        };

        let table = format_table(&output);
        let row = |name: &str| table.lines().find(|line| line.starts_with(name)).unwrap();
        assert!(row("partial-1").contains(">=1.0 GiB"), "{table}");
        assert!(!row("partial-1").contains("1.1 GiB"), "{table}");
        assert!(row("exact-1").contains("1.1 GiB"), "{table}");
        assert!(!row("exact-1").contains(">="), "{table}");
        assert!(row("equal-1").contains(">=8.0 KiB"), "{table}");

        let line = to_line(&output).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["yards"][0]["disk_bytes"], json!(gib_plus_64_mib));
        assert_eq!(value["yards"][0]["disk_bytes_more"], json!(true));
        assert_eq!(value["yards"][1]["disk_bytes"], json!(gib_plus_64_mib));
        assert_eq!(value["yards"][1]["disk_bytes_more"], json!(false));
    }

    const UNSEEN_SIGNS: [char; 6] = [
        '\u{200d}', // joins
        '\u{2800}', // Braille blank
        '\u{a0}',   // looks like a space
        '\u{ad}',   // soft hyphen
        '\u{3164}', // filler
        '\u{fe0f}', // variation selector
    ];

    fn assert_no_unseen(text: &str) {
        for sign in UNSEEN_SIGNS {
            assert!(
                !text.contains(sign),
                "leaked U+{:04X} in {text:?}",
                sign as u32
            );
        }
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
    }

    /// A corrupt `copy-*.json` whose name holds an unseen sign. The table hides the sign; JSON
    /// keeps the raw file name, as it did before this change of the table.
    #[test]
    fn a_copy_name_with_an_unseen_sign_is_hidden_in_the_table_and_kept_in_json() {
        for sign in UNSEEN_SIGNS {
            let dir = scratch_dir();
            let paths = SandyardPaths::with_base(dir.path());
            let yard_dir = write_valid_yard(
                &paths,
                "broken-copy",
                "/projects/copy",
                Some("/projects/copy"),
                "",
            );
            let file = format!("copy-bad{sign}.json");
            fs::write(yard_dir.join(&file), "{trunc").unwrap();
            fs::set_permissions(yard_dir.join(&file), fs::Permissions::from_mode(0o600)).unwrap();

            let list = collect_yards(&paths).unwrap();
            let entry = list
                .yards
                .iter()
                .find(|yard| yard.yard.as_str() == "broken-copy")
                .unwrap();
            let reason = entry.reason.as_deref().unwrap();
            assert!(reason.contains(&file), "{reason}");

            let table = format_table(&list);
            assert_no_unseen(&table);
            let escaped = format!("\\u{{{:x}}}", sign as u32);
            assert!(table.contains(&escaped), "{table}");
            let shown = shown_reason(reason);
            let body = shown.split("\\…(").next().unwrap();
            assert!(body.chars().count() <= MAX_CELL_CHARS, "{shown}");

            let json = to_line(&list).unwrap();
            let value: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value["yards"][0]["reason"], reason, "{json}");
            assert!(json.contains(&file), "JSON lost the raw copy name: {json}");
        }
    }

    #[test]
    fn a_reason_of_escape_bytes_stays_within_the_cell() {
        for raw in ["\u{1b}".repeat(120), "\u{e0041}".repeat(200)] {
            let shown = shown_reason(&raw);
            let body = shown.split("\\…(").next().unwrap();
            assert!(
                body.chars().count() <= MAX_CELL_CHARS,
                "{} chars in {shown}",
                body.chars().count()
            );
            assert!(shown.contains("\\…("), "{shown}");
            assert_no_unseen(&shown);
        }

        let mut fixture = golden_fixture();
        fixture.yards.truncate(1);
        fixture.yards[0].reason = Some("\u{1b}".repeat(120));
        fixture.yards[0].state = YardState::Broken;
        let table = format_table(&fixture);
        assert!(!table.contains('\u{1b}'), "{table}");
        let reason_at = table.lines().next().unwrap().find("REASON").unwrap();
        let cell = table.lines().nth(1).unwrap()[reason_at..].trim_end();
        let body = cell.split("\\…(").next().unwrap();
        assert!(body.chars().count() <= MAX_CELL_CHARS, "{cell}");
    }

    /// JSON of a worktree with a line break, an escape and a right-to-left mark keeps the raw
    /// UTF-8 path. A path that is no text is stored escaped, as before this pull request.
    #[test]
    fn json_of_a_worktree_with_a_break_escape_mark_and_odd_byte_is_unchanged() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_dir =
            write_valid_yard(&paths, "odd-wt", "/projects/odd", Some("/projects/odd"), "");
        let raw_utf8 = "/wt/n\n\u{1b}\u{202e}";
        let meta = CopyMetadata {
            offers: Vec::new(),
            review: None,
            branch: "main".into(),
            base_commit: "1111111111111111111111111111111111111111".into(),
            place: RecordedPlace {
                worktree: PathBuf::from(raw_utf8),
                git_dir: PathBuf::from("/projects/odd/.git"),
                common_dir: PathBuf::from("/projects/odd/.git"),
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            landing_unsure: None,
            landed: None,
            given: Vec::new(),
            taken_over: Vec::new(),
            told: Vec::new(),
            finished_review: None,
            uncommitted_excluded: Vec::new(),
            secret_warnings: Vec::new(),
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
            last_run: None,
            last_landing: None,
        };
        write_copy_metadata(&yard_dir.join("copy-main.json"), &meta).unwrap();

        let list = collect_yards(&paths).unwrap();
        assert_eq!(list.yards[0].worktree.as_deref(), Some(raw_utf8));
        assert_eq!(list.yards[0].worktrees, vec![raw_utf8.to_owned()]);
        assert!(!list.yards[0].worktree_made_safe);

        let table = format_table(&list);
        assert!(table.contains(r"/wt/n\n\x1b\u{202e}"), "{table}");
        for line in table.lines() {
            assert!(!line.contains('\u{1b}'), "{line:?}");
            assert!(!line.contains('\u{202e}'), "{line:?}");
        }

        let json = to_line(&list).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["yards"][0]["worktree"], raw_utf8, "{json}");
        assert_eq!(value["yards"][0]["worktrees"][0], raw_utf8, "{json}");
        assert!(
            json.contains(r#""worktree":"/wt/n\n\u001b\u202e""#),
            "{json}"
        );
        assert!(!json.contains('\u{1b}'), "{json}");
        assert!(!json.contains('\u{202e}'), "{json}");
        assert_eq!(json.matches('\n').count(), 1, "{json}");

        let raw_bytes = b"/wt/n\n\x1b\xe2\x80\xae\xff";
        let path = PathBuf::from(std::ffi::OsString::from_vec(raw_bytes.to_vec()));
        let (stored, made_safe) = path_for_json(&path);
        assert!(made_safe);
        assert_eq!(stored, "/wt/n\\n\\x1b\\u{202e}\\xff");
        let mut fixture = golden_fixture();
        fixture.yards.truncate(1);
        fixture.yards[0].worktree = Some(stored.clone());
        fixture.yards[0].worktrees = vec![stored.clone()];
        fixture.yards[0].worktree_made_safe = true;
        fixture.yards[0].worktrees_made_safe = vec![true];
        let json = to_line(&fixture).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["yards"][0]["worktree"], stored, "{json}");
        assert!(
            json.contains(r#""worktree":"/wt/n\\n\\x1b\\u{202e}\\xff""#),
            "{json}"
        );
        assert!(!json.as_bytes().contains(&0xff), "{json}");
        let table = format_table(&fixture);
        assert!(table.contains(&stored), "{table}");
        assert!(!table.contains(r"\\xff"), "{table}");
    }

    #[test]
    fn table_and_json_hide_each_unseen_sign_in_project_and_worktree() {
        for sign in UNSEEN_SIGNS.into_iter().chain(['\n', '\u{1b}', '\u{202e}']) {
            let mut fixture = golden_fixture();
            fixture.yards.truncate(1);
            let project = format!("/projects/a{sign}b");
            let worktree = format!("/wt/a{sign}b");
            fixture.yards[0].project = Some(project.clone());
            fixture.yards[0].worktree = Some(worktree.clone());
            fixture.yards[0].worktrees = vec![worktree.clone()];

            let table = format_table(&fixture);
            for line in table.lines() {
                assert!(
                    !line.contains(sign),
                    "leaked U+{:04X} in {line}",
                    sign as u32
                );
            }

            let json = to_line(&fixture).unwrap();
            let value: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value["yards"][0]["project"], project, "{json}");
            assert_eq!(value["yards"][0]["worktree"], worktree, "{json}");
            assert!(!json.contains('\u{1b}'), "{json}");
            assert_eq!(json.matches('\n').count(), 1, "{json}");
        }
    }

    #[test]
    fn a_changed_memory_limit_gives_no_estimate_until_the_slice_matches() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(crate::budget::SLICE);
        let shared = crate::types::SharedLimits {
            slice_name: crate::budget::SLICE.into(),
            max_memory_bytes: 8 << 30,
            cpu_quota_percent: None,
        };
        let defaults = crate::types::YardLimits {
            memory_bytes: 3 << 30,
            ..Default::default()
        };
        let free = crate::memory::Free {
            available: 12 << 30,
            usable: 12 << 30,
            needs: 1 << 30,
        };
        let service = parse_service_info(
            "Id=sandyard-r1.service\nSlice=sandyard.slice\nLoadState=loaded\n\
             ActiveState=active\nMainPID=7\nMemoryLow=1073741824\nMemoryMax=1073741824\n",
        )
        .unwrap();
        let services = HashMap::from([(service.id.clone(), service)]);
        let fit = |active| more_yards_fit_in(&dir, active, &defaults, &shared, &free);
        let empty = HashMap::new();
        assert_eq!(fit(&empty), Some(10));
        assert_eq!(fit(&services), None);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("memory.swap.max"), "0\n").unwrap();
        fs::write(dir.join("memory.max"), "1073741824\n").unwrap();
        assert_eq!(fit(&services), None);
        assert_eq!(fit(&empty), None);
        fs::write(dir.join("memory.max"), "8589934592\n").unwrap();
        assert_eq!(fit(&services), Some(9));
        fs::remove_file(dir.join("memory.max")).unwrap();
        assert_eq!(fit(&services), None);
    }

    #[test]
    fn the_table_says_when_the_number_of_further_yards_is_unknown() {
        let mut output = golden_fixture();
        output.more_yards_fit = None;
        let table = format_table(&output);
        assert_eq!(
            table.lines().last(),
            Some("Sandyard cannot estimate how many more yards fit.")
        );
    }

    #[test]
    fn the_estimate_counts_free_places_in_the_watch() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(crate::budget::SLICE);
        let shared = crate::types::SharedLimits {
            slice_name: crate::budget::SLICE.into(),
            max_memory_bytes: 64 << 30,
            cpu_quota_percent: None,
        };
        let defaults = crate::types::YardLimits {
            memory_bytes: 3 << 30,
            ..Default::default()
        };
        let free = crate::memory::Free {
            available: 96 << 30,
            usable: 96 << 30,
            needs: 1 << 30,
        };
        let fit = |active: &HashMap<String, ServiceInfo>| {
            more_yards_fit_in(&dir, active, &defaults, &shared, &free)
        };
        let mut services = HashMap::new();
        assert_eq!(fit(&services), Some(64));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("memory.max"), shared.max_memory_bytes.to_string()).unwrap();
        fs::write(dir.join("memory.swap.max"), "0\n").unwrap();
        let service = |name: &str| {
            parse_service_info(&format!(
                "Id=sandyard-{name}.service\nSlice=sandyard.slice\nLoadState=loaded\n\
                 ActiveState=active\nMainPID=7\nMemoryLow=805306368\nMemoryMax=3221225472\n"
            ))
            .unwrap()
        };
        for i in 0..63 {
            let yard = service(&i.to_string());
            services.insert(yard.id.clone(), yard);
        }
        let probe = service("probe:1-2");
        services.insert(probe.id.clone(), probe);
        assert_eq!(fit(&services), Some(1));
        let next = service("next");
        let held = dir.join(&next.id);
        fs::create_dir(&held).unwrap();
        fs::write(held.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(held.join("memory.max"), "3221225472\n").unwrap();
        assert_eq!(fit(&services), Some(0));
        services.remove("sandyard-0.service");
        services.insert(next.id.clone(), next);
        assert_eq!(fit(&services), Some(1));
        for i in 63..65 {
            let mut pending = service(&i.to_string());
            pending.active_state = "inactive".into();
            pending.job = "7".into();
            services.insert(pending.id.clone(), pending);
            assert_eq!(fit(&services), Some(0));
        }
    }

    #[test]
    fn more_yards_fit_counts_guaranteed_parts_and_available_memory() {
        let mib = 1024 * 1024u64;
        let shared = crate::types::SharedLimits {
            slice_name: crate::budget::SLICE.into(),
            max_memory_bytes: 7680 * mib,
            cpu_quota_percent: Some(400),
        };
        let defaults = crate::types::YardLimits {
            memory_bytes: 6144 * mib,
            ..Default::default()
        };
        let svc =
            |id: &str, slice: &str, active: &str, low: Option<u64>, max: Option<u64>| ServiceInfo {
                id: id.into(),
                slice: slice.into(),
                load_state: "loaded".into(),
                active_state: active.into(),
                job: String::new(),
                main_pid: 1,
                control_group: String::new(),
                started_at: None,
                memory_guaranteed_bytes: low,
                memory_limit_bytes: max,
            };

        // Linux sees 15 GiB.
        let free = |available: u64| crate::memory::Free {
            available: available * mib,
            usable: available * mib,
            needs: 960 * mib,
        };
        // 0 living yards -> 10 fit on 7680 MiB slice with 12 GiB available.
        assert_eq!(
            more_yards_fit_from([], 0, &defaults, &shared, &free(12 * 1024)),
            Some(10)
        );
        // 10 yards each with 768 MiB guaranteed -> 0 fit.
        let ten: Vec<_> = (0..10)
            .map(|i| {
                svc(
                    &format!("sandyard-r{i}.service"),
                    crate::budget::SLICE,
                    "active",
                    Some(768 * mib),
                    Some(3072 * mib),
                )
            })
            .collect();
        assert_eq!(
            more_yards_fit_from(&ten, 0, &defaults, &shared, &free(10 * 1024)),
            Some(0)
        );
        // After 2 have ended (8 living, 2 failed with no job) -> 2 fit.
        let mut eight = ten.clone();
        eight[8].active_state = "failed".into();
        eight[9].active_state = "inactive".into();
        assert_eq!(
            more_yards_fit_from(&eight, 0, &defaults, &shared, &free(10 * 1024)),
            Some(2)
        );
        // A yard of which a program still waits, for example for a disk, keeps its part.
        assert_eq!(
            more_yards_fit_from(&eight, 768 * mib, &defaults, &shared, &free(10 * 1024)),
            Some(1)
        );
        // Available host memory limits the count when smaller than slice room.
        // The last one still leaves to the computer what the watch wants for it, here 960 MiB.
        for (available, fit) in [(959, 0), (960, 1), (1727, 1), (1728, 2), (7872, 10)] {
            assert_eq!(
                more_yards_fit_from([], 0, &defaults, &shared, &free(available)),
                Some(fit),
                "{available}"
            );
        }
        assert_eq!(
            more_yards_fit_from(&eight[..2], 0, &defaults, &shared, &free(1800)),
            Some(2)
        );
        // Probe units and services outside sandyard.slice take no room.
        let probe_and_other = [
            svc(
                &format!("{}1-2.service", crate::budget::PROBE),
                crate::budget::SLICE,
                "active",
                None,
                None,
            ),
            svc("sandyard-stale.service", "app.slice", "active", None, None),
        ];
        assert_eq!(
            more_yards_fit_from(&probe_and_other, 0, &defaults, &shared, &free(10 * 1024)),
            Some(10)
        );
        // A living non-probe unit in sandyard.slice with no limit makes fit unknown (None).
        let unbounded = [svc(
            "sandyard-bad.service",
            crate::budget::SLICE,
            "active",
            None,
            None,
        )];
        assert_eq!(
            more_yards_fit_from(&unbounded, 0, &defaults, &shared, &free(10 * 1024)),
            None
        );

        assert_eq!(
            format_fit_line(2, 0),
            "2 more yards fit (estimate, with default limits).\n"
        );
        assert_eq!(
            format_fit_line(1, 1),
            "1 more yard fits (estimate, with default limits; 1 yard is starting).\n"
        );
        assert_eq!(
            format_fit_line(0, 2),
            "0 more yards fit (estimate, with default limits; 2 yards are starting).\n"
        );
    }

    /// The run names its copy even before it updates that copy's note. The times of the notes
    /// say nothing. Here the note of the other copy is always the newer one.
    #[test]
    fn ls_names_the_worktree_of_the_run_and_not_of_the_newest_note() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let project = crate::types::ProjectIdentity {
            project_id: "p1".into(),
            grant_id: String::new(),
            project_name: "p".into(),
            git_common_dir: dir.path().join("p/.git"),
            worktree_root: dir.path().join("p"),
            worktree_id: "w1".into(),
            invoked_in_subdir: None,
        };
        let (stage, lock) = crate::yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = crate::yards::finalize_staging_yard(&stage).unwrap();
        let file = |copy: &str| layout.yard_dir.join(format!("{copy}.json"));
        for (copy, worktree) in [("copy-w1", "/w/one"), ("copy-w2", "/w/two")] {
            let note: CopyMetadata = serde_json::from_value(json!({
                "branch": "main",
                "base_commit": "1111111111111111111111111111111111111111",
                "place": {"worktree": worktree, "git_dir": "/p/.git", "common_dir": "/p/.git"},
                "reviewed_commit": null, "reviewed_base": null, "reviewed_branch": null,
                "uncommitted_excluded": [], "secret_warnings": [],
                "has_submodules": false, "has_git_lfs": false, "neutral_author": false,
            }))
            .unwrap();
            write_copy_metadata(&file(copy), &note).unwrap();
        }
        let validator = schema_validator();
        let listed = || {
            let list = collect_yards(&paths).unwrap();
            let wire: Value = serde_json::from_str(&to_line(&list).unwrap()).unwrap();
            assert!(validator.is_valid(&wire), "{wire}");
            let entry = &list.yards[0];
            (entry.worktree.clone(), entry.worktrees.clone())
        };
        let both = vec!["/w/one".to_owned(), "/w/two".to_owned()];
        assert_eq!(listed(), (None, both.clone()), "no note names a run");
        for (n, copy, worktree) in [
            (1, "copy-w1", "/w/one"),
            (2, "copy-w2", "/w/two"),
            (3, "copy-w1", "/w/one"),
        ] {
            let run = RunId::new(format!("run-{n}")).unwrap();
            let from = crate::types::ProjectIdentity {
                worktree_id: copy.strip_prefix("copy-").unwrap().into(),
                worktree_root: worktree.into(),
                ..project.clone()
            };
            crate::yards::begin_run(&layout.yard_dir, &lock, &run, &from).unwrap();
            let used = (Some(worktree.to_owned()), both.clone());
            assert_eq!(listed(), used, "before noting run {n}");
            crate::yards::note_copy(&layout.yard_dir, &lock, copy).unwrap();
            let older = SystemTime::now() - Duration::from_secs(60);
            let note = File::options().write(true).open(file(copy)).unwrap();
            note.set_modified(older).unwrap();
            assert_eq!(listed(), used, "run {n}");
            crate::yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
            assert_eq!(listed(), used, "run {n} has ended");
        }
        let mut other = crate::yards::read_copy_metadata(&file("copy-w2")).unwrap();
        other.last_run = Some(RunId::new("run-3").unwrap());
        write_copy_metadata(&file("copy-w2"), &other).unwrap();
        assert_eq!(listed(), (None, both.clone()), "two notes name the run");
        other.last_run = Some(RunId::new("run-2").unwrap());
        write_copy_metadata(&file("copy-w2"), &other).unwrap();
        let one = (Some("/w/one".to_owned()), both.clone());
        assert_eq!(listed(), one, "the control");
        // In 0.5 the record stopped naming the copy once the note was written.
        // Even a note naming this run cannot settle that ambiguity for `result`.
        let file = layout.yard_dir.join(crate::yards::RECORD);
        let saved = fs::read(&file).unwrap();
        let mut older: Value = serde_json::from_slice(&saved).unwrap();
        older["pending_copy"] = Value::Null;
        fs::write(&file, serde_json::to_vec(&older).unwrap()).unwrap();
        assert_eq!(listed(), (None, both.clone()), "an older record");
        fs::write(&file, saved).unwrap();
        assert_eq!(listed(), one, "the record is back");
        // The lock changed after the last stop, so a later run may have left no record.
        fs::write(layout.yard_dir.join(".lock"), "later").unwrap();
        let folder = File::open(&layout.yard_dir).unwrap();
        assert!(crate::yards::history(&folder).unwrap().may_lack_a_run);
        assert_eq!(listed(), (None, both), "a run may lack");
    }

    #[test]
    fn blocked_connections_in_ls_reads_logs_deduplicates_and_marks_incomplete() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_id = YardId::new("yard-1").unwrap();
        let project = crate::types::ProjectIdentity {
            project_id: "p1".into(),
            grant_id: String::new(),
            project_name: "p".into(),
            git_common_dir: dir.path().join("p/.git"),
            worktree_root: dir.path().join("p"),
            worktree_id: "w1".into(),
            invoked_in_subdir: None,
        };
        let (stage, lock) = crate::yards::acquire_yard(&paths, &project, None, None).unwrap();
        let layout = crate::yards::finalize_staging_yard(&stage).unwrap();
        let run = RunId::new("run-blocked").unwrap();
        crate::yards::begin_run(&layout.yard_dir, &lock, &run, &project).unwrap();
        let mut log = crate::log::open_run_log(&paths, &run).unwrap();
        crate::log::record_event(
            &mut log,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                run_id: run.clone(),
                yard: yard_id.clone(),
                preset: None,
                version: "0.5.0".into(),
                allowed_servers: vec![],
                limits: crate::types::YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                rules_checksum: "0".into(),
            },
        )
        .unwrap();
        for (source, host, rule) in [
            (crate::types::EventSource::Nono, "one.example", "nono"),
            (
                crate::types::EventSource::Filter,
                "two.example",
                "not-on-list",
            ),
            // Duplicate of the filter refusal from nono: must count once.
            (crate::types::EventSource::Nono, "TWO.example.", "nono"),
            (
                crate::types::EventSource::Nono,
                "three.example\x1b[2J",
                "nono",
            ),
        ] {
            crate::log::record_event(
                &mut log,
                LogEvent::Connection {
                    time: Timestamp::from_unix_ms(2_000),
                    source,
                    host: host.into(),
                    port: 443,
                    decision: crate::types::ConnectionDecision::Blocked,
                    rule: rule.into(),
                    address: None,
                    bytes_sent: 0,
                    bytes_received: 0,
                    count: 1,
                },
            )
            .unwrap();
        }
        let yard_dir = crate::folders::anchor(&layout.yard_dir).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        // Active run: 3 unique blocked connections, complete so far.
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, Some(&run), true, deadline),
            (Some(3), false)
        );
        // The same log when nothing runs any more: its supervisor could not write the end.
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, Some(&run), false, deadline),
            (Some(3), true)
        );
        // Stopped run with LogLimitExceeded: still 3, marked incomplete (`more = true`).
        crate::log::record_event(
            &mut log,
            LogEvent::End {
                time: Timestamp::from_unix_ms(3_000),
                reason: crate::types::EndReason::LogLimitExceeded,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: None,
                nono_audit: crate::types::NonoAuditStatus::Intact,
            },
        )
        .unwrap();
        drop(log);
        crate::yards::end_run(&layout.yard_dir, &lock, &run).unwrap();
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, None, false, deadline),
            (Some(3), true)
        );
        // A later run could not be recorded, so these are not the connections of the last one.
        let marker = layout.yard_dir.join(crate::yards::RECORD_NEW);
        fs::write(&marker, "partial").unwrap();
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, None, false, deadline),
            (None, false)
        );
        // The same when not even that file could be made. The clock of the file system goes in steps.
        fs::remove_file(&marker).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        fs::write(layout.yard_dir.join(".lock"), "run-2").unwrap();
        fs::write(layout.yard_dir.join(".lock"), "").unwrap();
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, None, false, deadline),
            (None, false)
        );
    }

    #[test]
    fn count_blocked_connections_ignores_other_yards_log() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_a = YardId::new("yard-a").unwrap();
        let yard_b = YardId::new("yard-b").unwrap();
        let yard_dir_path = paths.yards_dir.join(yard_a.as_str());
        crate::folders::ensure_private_dir(&yard_dir_path).unwrap();
        let run_b = RunId::new("run-of-b").unwrap();
        let mut log = crate::log::open_run_log(&paths, &run_b).unwrap();
        crate::log::record_event(
            &mut log,
            LogEvent::Start {
                time: Timestamp::from_unix_ms(1_000),
                version: "0.5.0".into(),
                run_id: run_b.clone(),
                yard: yard_b.clone(),
                preset: None,
                limits: crate::types::YardLimits::default(),
                worktree_id: None,
                shared_cpu_quota_percent: None,
                allowed_servers: Vec::new(),
                rules_checksum: "0".repeat(64),
            },
        )
        .unwrap();
        for host in ["a.example", "b.example", "c.example"] {
            crate::log::record_event(
                &mut log,
                LogEvent::Connection {
                    time: Timestamp::from_unix_ms(2_000),
                    source: crate::types::EventSource::Filter,
                    host: host.into(),
                    port: 443,
                    decision: crate::types::ConnectionDecision::Blocked,
                    rule: "not-on-list".into(),
                    address: None,
                    bytes_sent: 0,
                    bytes_received: 0,
                    count: 1,
                },
            )
            .unwrap();
        }
        drop(log);
        let yard_dir = crate::folders::anchor(&yard_dir_path).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        // Asking for `yard-a` with `run-of-b` (whose Start names `yard-b`) must refuse.
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_a, Some(&run_b), true, deadline),
            (None, false)
        );
        // Positive control: the owning yard `yard-b` reads the exact same log cleanly.
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_b, Some(&run_b), true, deadline),
            (Some(3), false)
        );
    }

    #[test]
    fn count_blocked_connections_marks_cut_logs_with_more() {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let yard_id = YardId::new("yard-cut").unwrap();
        let yard_dir_path = paths.yards_dir.join(yard_id.as_str());
        crate::folders::ensure_private_dir(&yard_dir_path).unwrap();
        let yard_dir = crate::folders::anchor(&yard_dir_path).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);

        let write_base = |run_name: &str| {
            let run = RunId::new(run_name).unwrap();
            let mut log = crate::log::open_run_log(&paths, &run).unwrap();
            crate::log::record_event(
                &mut log,
                LogEvent::Start {
                    time: Timestamp::from_unix_ms(1_000),
                    version: "0.5.0".into(),
                    run_id: run.clone(),
                    yard: yard_id.clone(),
                    preset: None,
                    limits: crate::types::YardLimits::default(),
                    worktree_id: None,
                    shared_cpu_quota_percent: None,
                    allowed_servers: Vec::new(),
                    rules_checksum: "0".repeat(64),
                },
            )
            .unwrap();
            for host in ["one.example", "two.example"] {
                crate::log::record_event(
                    &mut log,
                    LogEvent::Connection {
                        time: Timestamp::from_unix_ms(2_000),
                        source: crate::types::EventSource::Filter,
                        host: host.into(),
                        port: 443,
                        decision: crate::types::ConnectionDecision::Blocked,
                        rule: "not-on-list".into(),
                        address: None,
                        bytes_sent: 0,
                        bytes_received: 0,
                        count: 1,
                    },
                )
                .unwrap();
            }
            (run, log)
        };

        // Positive control: intact log -> (Some(2), false).
        let (run_ok, log_ok) = write_base("run-intact");
        drop(log_ok);
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, Some(&run_ok), true, deadline),
            (Some(2), false)
        );

        // Cut trailing JSON line (`!log.problems.is_empty()`) -> (Some(2), true).
        let (run_cut, log_cut) = write_base("run-cut-line");
        drop(log_cut);
        std::fs::OpenOptions::new()
            .append(true)
            .open(paths.run_log_path(&run_cut))
            .unwrap()
            .write_all(b"{\"event\":\"connection\",\"host\":\"cut")
            .unwrap();
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, Some(&run_cut), true, deadline),
            (Some(2), true)
        );

        // Truncated nono audit on End -> (Some(2), true).
        let (run_nono, mut log_nono) = write_base("run-nono-trunc");
        crate::log::record_event(
            &mut log_nono,
            LogEvent::End {
                time: Timestamp::from_unix_ms(3_000),
                reason: crate::types::EndReason::CommandExited,
                memory_cause: None,
                memory_unwritten: None,
                exit_code: Some(0),
                nono_audit: crate::types::NonoAuditStatus::Truncated {
                    detail: "cut".into(),
                },
            },
        )
        .unwrap();
        drop(log_nono);
        assert_eq!(
            count_blocked_connections(&paths, &yard_dir, &yard_id, Some(&run_nono), true, deadline),
            (Some(2), true)
        );
    }

    #[test]
    fn ls_table_with_ten_yards_stays_within_pre_m6_width() {
        let yards: Vec<YardEntry> = (1..=10)
            .map(|i| YardEntry {
                yard: YardId::new(format!("yard-{i}")).unwrap(),
                project: Some("/projects/my-shop1".to_owned()),
                worktree: Some("/projects/my-shop1".to_owned()),
                worktrees: vec!["/projects/my-shop1".to_owned()],
                project_made_safe: false,
                worktree_made_safe: false,
                worktrees_made_safe: vec![false],
                kind: YardKind::Ordinary,
                agent: None,
                state: YardState::Running,
                reason: None,
                run: Some(RunId::new(format!("20261223T150000-123-deadbe{i:02}")).unwrap()),
                nobody_waits: false,
                started_at: Some(Timestamp::from_unix_ms(1_766_502_000_000)),
                memory_bytes: Some(120 * 1024 * 1024),
                memory_guaranteed_bytes: Some(256 * 1024 * 1024),
                memory_limit_bytes: Some(512 * 1024 * 1024),
                ports: Some(Vec::new()),
                unlanded_commits: Some(u64::from(i == 1)),
                blocked_connections: Some(if i == 1 { 3 } else { 0 }),
                blocked_connections_more: false,
                disk_bytes: Some(12 * 1024 * 1024),
                disk_bytes_more: false,
            })
            .collect();
        let table = format_table(&LsOutput {
            yards,
            more_yards_fit: Some(0),
        });
        let max_width = table
            .lines()
            .map(display_width)
            .max()
            .expect("table has lines");
        // Pre-M6 width for this same 10-yard table (with WORKTREE shown and without
        // guaranteed/limit/blocked) was 160 columns.
        assert!(
            max_width <= 160,
            "ten-yard ls table was {max_width} columns wide (expected <= 160):\n{table}"
        );
        assert!(table.contains("120.0 MiB/256M/512M"), "{table}");
        assert!(table.contains("BLOCKED"), "{table}");
        assert!(
            table.contains("0 more yards fit (estimate, with default limits)."),
            "{table}"
        );
    }

    #[test]
    fn table_shows_blocked_column_when_count_is_unknown() {
        let make = |name: &str, blocked: Option<u64>, more: bool| YardEntry {
            yard: YardId::new(name).unwrap(),
            project: Some("/projects/app".to_owned()),
            worktree: Some("/projects/app".to_owned()),
            worktrees: vec!["/projects/app".to_owned()],
            project_made_safe: false,
            worktree_made_safe: false,
            worktrees_made_safe: vec![false],
            kind: YardKind::Ordinary,
            agent: None,
            state: YardState::Running,
            reason: None,
            run: Some(RunId::new(format!("run-{name}")).unwrap()),
            nobody_waits: false,
            started_at: Some(Timestamp::from_unix_ms(1_766_502_000_000)),
            memory_bytes: Some(16 * 1024 * 1024),
            memory_guaranteed_bytes: Some(256 * 1024 * 1024),
            memory_limit_bytes: Some(512 * 1024 * 1024),
            ports: Some(Vec::new()),
            unlanded_commits: Some(0),
            blocked_connections: blocked,
            blocked_connections_more: more,
            disk_bytes: Some(4096),
            disk_bytes_more: false,
        };

        // Positive control: every yard known to have 0 blocked connections -> column hidden.
        let all_known_zero = format_table(&LsOutput {
            yards: vec![
                make("yard-1", Some(0), false),
                make("yard-2", Some(0), false),
            ],
            more_yards_fit: None,
        });
        assert!(!all_known_zero.contains("BLOCKED"), "{all_known_zero}");

        // Unknown count (`None`) on a running yard -> column MUST be shown (never hidden).
        let with_unknown = format_table(&LsOutput {
            yards: vec![make("yard-1", Some(0), false), make("yard-2", None, false)],
            more_yards_fit: None,
        });
        assert!(with_unknown.contains("BLOCKED"), "{with_unknown}");
        let at = with_unknown
            .lines()
            .next()
            .unwrap()
            .find("BLOCKED")
            .unwrap();
        let row2 = with_unknown
            .lines()
            .find(|line| line.starts_with("yard-2"))
            .unwrap();
        assert_eq!(
            row2[at..].split_whitespace().next(),
            Some("-"),
            "{with_unknown}"
        );

        // Incomplete log with 0 seen (`>=0`) -> column MUST be shown.
        let with_more = format_table(&LsOutput {
            yards: vec![make("yard-1", Some(0), true)],
            more_yards_fit: None,
        });
        assert!(with_more.contains("BLOCKED"), "{with_more}");
        assert!(with_more.contains(">=0"), "{with_more}");
    }

    /// The list of the services is taken once, before the first yard. A yard whose service ends while
    /// `ls` looks at the yards before it is no stale service. The control: a service that is still
    /// active is stale, and so is one that systemd cannot tell about now.
    #[test]
    fn yard_that_ended_after_service_snapshot_is_not_reported_stale() {
        let case = crate::result::tests::Case::new();
        let run = RunId::new("run-ended-during-ls").unwrap();
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run, &case.project).unwrap();
        crate::yards::tests::release(case.lock);
        // After a kill, `.lock` still holds the name of the run, while nobody holds the lock.
        fs::write(case.layout.yard_dir.join(".lock"), run.as_str()).unwrap();

        let unit = unit_name_for_run(&run);
        let active = ServiceInfo {
            id: unit.clone(),
            slice: crate::budget::SLICE.to_owned(),
            load_state: "loaded".to_owned(),
            active_state: "active".to_owned(),
            job: String::new(),
            main_pid: 999_999,
            control_group: String::new(),
            started_at: Some(Timestamp::from_unix_ms(1_766_502_000_000)),
            memory_guaranteed_bytes: Some(256 * 1024 * 1024),
            memory_limit_bytes: Some(512 * 1024 * 1024),
        };
        let services = Ok(HashMap::from([(unit, active.clone())]));
        let ended = ServiceInfo {
            active_state: "inactive".to_owned(),
            main_pid: 0,
            ..active.clone()
        };
        let gone = ServiceInfo {
            load_state: "not-found".to_owned(),
            ..ended.clone()
        };
        let unavailable = Err(refuse("systemd does not answer"));
        for (now, state) in [
            (Ok(Some(active)), YardState::Stale),
            (unavailable, YardState::Stale),
            (Ok(Some(ended)), YardState::Stopped),
            (Ok(Some(gone)), YardState::Stopped),
            (Ok(None), YardState::Stopped),
        ] {
            LIVE_SERVICE.set(Some(now.clone()));
            let out = collect_yards_among(
                &case.paths,
                LsLimits::standard(),
                &services,
                &mut Instant::now,
            );
            LIVE_SERVICE.set(None);
            let out = out.unwrap();
            assert_eq!(out.yards.len(), 1);
            let entry = &out.yards[0];
            assert_eq!(
                entry.state, state,
                "{now:?}: {:?}, {:?}",
                entry.reason, entry.ports
            );
            if state == YardState::Stopped {
                assert_eq!(
                    (&entry.reason, &entry.ports),
                    (&None, &Some(vec![])),
                    "{now:?}"
                );
            }
        }
    }

    #[test]
    fn a_yard_whose_check_runs_out_of_time_is_unknown_and_not_broken() {
        let case = crate::result::tests::Case::new();
        let run = RunId::new("run-stopped-timeout").unwrap();
        crate::yards::begin_run(&case.layout.yard_dir, &case.lock, &run, &case.project).unwrap();
        crate::yards::tests::release(case.lock);
        // An unlocked `.lock` carrying the previous run name (left after OOM/SIGKILL or read
        // before `clear_run()`) causes `inspect_run` to check `overall_deadline` at line 1062.
        fs::write(case.layout.yard_dir.join(".lock"), run.as_str()).unwrap();

        // First call sets `overall_deadline` in the past relative to real `Instant::now()`;
        // second call stays just before `overall_deadline` so the loop enters `collect_one_yard`
        // and crosses `overall_deadline` inside `inspect_run`.
        let base = Instant::now();
        let mut ticks = [
            base - Duration::from_secs(5),
            base - Duration::from_secs(6),
            base,
        ]
        .into_iter();
        let limits = LsLimits {
            max_total_duration: Duration::from_secs(1),
            ..LsLimits::standard()
        };
        let out = collect_yards_among(&case.paths, limits, &Ok(HashMap::new()), &mut || {
            ticks.next().unwrap_or_else(Instant::now)
        })
        .unwrap();
        assert_eq!(out.yards.len(), 1);
        let entry = &out.yards[0];
        assert_eq!(
            entry.state,
            YardState::Unknown,
            "healthy stopped yard timed out inside inspect_run was marked {:?}: {:?}",
            entry.state,
            entry.reason
        );
        let reason = "overall time limit reached while checking service";
        assert_eq!(entry.reason.as_deref(), Some(reason));
        // The control: with time left, the same yard is stopped.
        let out = collect_yards_among(
            &case.paths,
            LsLimits::standard(),
            &Ok(HashMap::new()),
            &mut Instant::now,
        );
        assert_eq!(out.unwrap().yards[0].state, YardState::Stopped);
    }

    /// When the note of a copy cannot be read, the clean-up of old outputs tells the caller to look at
    /// `sandyard ls`. So `ls` names that yard as broken, with the note and why. The control: a readable note.
    #[test]
    fn ls_names_the_yard_whose_note_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let case = crate::result::tests::Case::new();
        crate::yards::tests::release(case.lock);
        let list = || {
            let out = collect_yards_among(
                &case.paths,
                LsLimits::standard(),
                &Ok(HashMap::new()),
                &mut Instant::now,
            );
            out.unwrap().yards.remove(0)
        };
        assert_eq!(list().state, YardState::Stopped, "the control");
        let note = &case.layout.copy_meta_file;
        fs::set_permissions(note, fs::Permissions::from_mode(0o000)).unwrap();
        let entry = list();
        fs::set_permissions(note, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(entry.state, YardState::Broken);
        let reason = entry.reason.unwrap();
        let name = note.file_name().unwrap().to_str().unwrap();
        assert!(reason.contains(name), "{reason}");
    }
}
