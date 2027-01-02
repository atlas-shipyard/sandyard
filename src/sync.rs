//! Delivery of committed owner history to running yards.
//!
//! [`prepare_owner_offer`] prepares one offer at a time, verifies the running project, worktree,
//! Git folders, and pinned branch, exports a single-branch v2 bundle through [`SafeGit::owner`],
//! verifies connectedness and exact reachable object count in an isolated bare repository, records
//! any shallow boundary and offered OID separately from `base_commit`, and returns an immutable
//! [`OfferIdentity`] paired with a fixed-length reader over the unlinked bundle.
//!
//! [`run_sync`] is the owner's side: it asks the supervisor of the running yard over `RUN.sock` and
//! shows how the delivery goes. It never reads or sends a commit itself.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt, fs::FileExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, TryLockError, atomic::AtomicU64, atomic::Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::copy::{COMMITTED_SECRETS_TITLE, new_secrets, remove_leftovers};
use crate::escape::escape_untrusted;
use crate::folders::{
    at, ensure_private_dir, error, open_checked_dir, open_checked_file, remove_dir_no_follow,
};
use crate::land;
use crate::ls::format_bytes;
use crate::printed::{git_here, here, here_for, start_again};
use crate::reserve::check_disk_above_reserve;
use crate::safe_git::{self, Input, SafeGit};
use crate::supervisor::{finish_cleanup, running};
use crate::terminal::{SyncCall, SyncFault, SyncLimits, SyncNews, SyncOffer};
use crate::types::*;
use crate::yards;

pub const MAX_OFFER_BUNDLE_BYTES: u64 = 256 << 20;
pub const MAX_SHALLOW_BOUNDARY: usize = 1_000;
pub const DELIVERY_REF_PREFIX: &str = "refs/sandyard/yours/";

/// Below the folder of the yard, and only while a delivery is prepared.
pub(crate) const SCRATCH_DIR: &str = "sync";

const BUNDLE_HEADER_LIMIT: u64 = 64 * 1024;
const MIN_PACK_BYTES: u64 = 32;
const MAX_SHALLOW_FILE_BYTES: u64 = 4 << 20;
const BUNDLE_TIME_LIMIT: Duration = Duration::from_secs(30 * 60);
const MAX_SHOWN: usize = 300;

/// Letters of a commit that the owner sees.
const SHORT_COMMIT: usize = 12;
/// The most lines of secret names that go into an offer.
const MAX_OFFER_SECRETS: usize = 20;
/// The most bytes of secret names that go into an offer, well below `LONGEST_NEWS`.
const MAX_OFFER_SECRETS_BYTES: usize = 8 * 1024;

// One supervisor process serves one run, with one transfer at a time. This comparison is
// for warnings only. The durable list of offers still includes every attempt.
struct Retry {
    run: RunId,
    copy: PathBuf,
    // The previous tip, followed by each distinct tip that may have replaced it.
    tips: Vec<String>,
}

static SYNC_ACTIVE: Mutex<Option<Retry>> = Mutex::new(None);
static NEXT_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// `sandyard sync`: asks the supervisor of the running yard to deliver the commits of the branch.
///
/// This side only names the project, the worktree and the branch of the folder where it runs. The
/// supervisor checks them against the run, reads the commits itself and sends them to the yard.
pub fn run_sync(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
) -> SandyardResult<i32> {
    let news = |text: &str| {
        let _ = writeln!(io::stderr(), "{text}");
    };
    let end = sync_with(paths, project, yard, &running, &news)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{end}")
        .and_then(|()| out.flush())
        .map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("The yard answered, but its report could not be written: {e}.\n{end}"),
            )
        })?;
    Ok(0)
}

/// `runs` says which run works in the folder of a yard. The tests have an answer of their own.
fn sync_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yard: Option<&YardId>,
    runs: &dyn Fn(&Path) -> SandyardResult<Option<RunId>>,
    news: &dyn Fn(&str),
) -> SandyardResult<String> {
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let (layout, folder) = yards::find_open_yard(paths, &project, None, yard)?;
    let Some(run) = runs(&layout.yard_dir)? else {
        // A start takes the yard a moment before its service has it, and a second start would then
        // make another yard with a second agent.
        if yards::is_in_use(&layout.yard_dir)? {
            return Err(refuse(
                RefusalKind::YardStopped,
                format!(
                    "The yard {} is in use: it is just starting or stopping, or another command \
                     works on it. Nothing was delivered.",
                    layout.yard_id
                ),
                format!("Run `{}` again in a moment.", here("sandyard sync")),
            ));
        }
        return Err(stopped(format!(
            "The yard {} does not run, so nothing was delivered.",
            layout.yard_id
        )));
    };
    // A new yard can have the same name. From here on the socket belongs to this run alone.
    yards::check_same_yard(paths, &layout.yard_id, &folder)?;
    drop(folder);
    let branch = current_branch(&project)?;
    news(&format!(
        "Asking the yard {} to take the commits of your branch \"{}\".",
        layout.yard_id,
        escape_untrusted(branch.as_bytes(), MAX_SHOWN)
    ));
    let delivery = Delivery {
        socket_path: &paths.run_socket_path(&run),
        run: &run,
        yard: &layout.yard_id,
        project,
        branch,
        limits: SyncLimits::OWNER,
        still_runs: &|| runs(&layout.yard_dir).map(|now| now.as_ref() == Some(&run)),
    };
    deliver(delivery, news)
}

/// What the owner's side asks for, and from which run.
pub struct Delivery<'a> {
    pub socket_path: &'a Path,
    pub run: &'a RunId,
    pub yard: &'a YardId,
    pub project: ProjectIdentity,
    pub branch: String,
    pub limits: SyncLimits,
    /// Asked when the connection ends early.
    pub still_runs: &'a dyn Fn() -> SandyardResult<bool>,
}

/// One delivery from the owner's side. `news` gets what the owner reads while it goes on, and the
/// text that comes back is its end. It says only that the yard reports the delivery. Every other
/// end is a refusal: failed, with the reason, or unknown.
pub fn deliver(delivery: Delivery<'_>, news: &dyn Fn(&str)) -> SandyardResult<String> {
    let Delivery {
        socket_path,
        run,
        yard,
        project,
        branch,
        limits,
        still_runs,
    } = delivery;
    let refused = |refusal: Refusal| match refusal.kind {
        // The yard says so also while it starts, and then nobody has to start it.
        RefusalKind::YardStopped => not_running(still_runs),
        _ => with_next_step(refusal),
    };
    let mut call =
        SyncCall::open(socket_path, run, project, branch.clone(), limits).map_err(refused)?;
    let mut step = Step::Asked;
    loop {
        match call.next_news() {
            Ok(SyncNews::Accepted { .. }) => {
                step = Step::Accepted;
                news("The yard has the request. Checking your commits.");
            }
            Ok(SyncNews::Working) => (),
            Ok(SyncNews::Offered { offer }) => {
                step = Step::Offered;
                if let Some(how) = offer.rewrite {
                    news(&rewrite_warning(
                        how,
                        &offer.branch,
                        &offer.previous_commit,
                        &offer.tip_commit,
                    ));
                }
                if !offer.secrets.is_empty() {
                    news(&format!(
                        "{COMMITTED_SECRETS_TITLE}\n  {}",
                        offer.secrets.join("\n  ")
                    ));
                }
                news(&format!(
                    "Sending your commits up to {} to the yard ({}).",
                    &offer.tip_commit[..SHORT_COMMIT],
                    format_bytes(offer.bundle_bytes)
                ));
            }
            Ok(SyncNews::Ended { tip_commit, reply }) => {
                return match reply.status {
                    DeliveryStatus::Reported => Ok(format!(
                        "The yard reports the delivery of {} to `{}`. Nobody outside has checked \
                         that. Ask the agent to merge it: once it has, `{}` after the run shows \
                         the agent's work on top of these commits.",
                        &tip_commit[..SHORT_COMMIT],
                        shown_ref(&branch),
                        here("sandyard diff")
                    )),
                    // A failure comes as a refusal, and `SyncCall` lets no other one through.
                    DeliveryStatus::Failed | DeliveryStatus::Unknown => {
                        Err(unknown(&branch, "The yard did not confirm the delivery."))
                    }
                };
            }
            // From the offer on, a stop says nothing about what the yard has already done.
            Err(SyncFault::Refused(refusal))
                if step != Step::Offered || refusal.kind != RefusalKind::YardStopped =>
            {
                return Err(refused(refusal));
            }
            Err(fault) => return Err(no_more_news(fault, step, &branch, yard, still_runs)),
        }
    }
}

/// What the owner's side has seen of a delivery.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    Asked,
    Accepted,
    Offered,
}

/// The end of a delivery that nobody has told. Before the offer nothing goes to the yard, and the
/// supervisor cancels the delivery when this connection closes. From the offer on, and after an
/// answer that makes no sense, nobody here knows what the yard has done.
fn no_more_news(
    fault: SyncFault,
    step: Step,
    branch: &str,
    yard: &YardId,
    still_runs: &dyn Fn() -> SandyardResult<bool>,
) -> Refusal {
    let again = format!("Run `{}` again.", here("sandyard sync"));
    match fault {
        SyncFault::Nonsense => unknown(
            branch,
            "The answer of the yard does not fit this delivery, so nothing more was read.",
        ),
        SyncFault::Silent if step != Step::Offered => refuse(
            RefusalKind::SyncFailed,
            "The yard did not answer in time, so the delivery was cancelled.",
            again,
        ),
        SyncFault::Silent => unknown(branch, "The yard did not answer in time."),
        _ => {
            let has_stopped = matches!(still_runs(), Ok(false));
            match step {
                Step::Offered if has_stopped => {
                    let text = "The yard stopped before it confirmed the delivery.";
                    unknown(branch, text).with_hint(start_and_take())
                }
                Step::Offered => unknown(
                    branch,
                    "The connection to the yard ended before the delivery was confirmed.",
                ),
                _ if has_stopped => not_running(still_runs),
                Step::Accepted => refuse(
                    RefusalKind::SyncFailed,
                    "The yard ended the connection before your commits were sent. Nothing was \
                     delivered.",
                    again,
                ),
                // A closed connection does not tell us why the yard did not answer.
                Step::Asked => refuse(
                    RefusalKind::SyncFailed,
                    "The yard gave no answer, so nothing was delivered. It may be stopping or \
                     may not understand `sandyard sync`.",
                    format!(
                        "Run `{}` again in a moment. Only if the yard still gives no answer, \
                         end this run with `{}`. {}",
                        here("sandyard sync"),
                        here_for("sandyard stop", yard),
                        start_and_take()
                    ),
                ),
            }
        }
    }
}

/// A yard that takes no request has stopped, or it is at one of the two ends of its run.
fn not_running(still_runs: &dyn Fn() -> SandyardResult<bool>) -> Refusal {
    if matches!(still_runs(), Ok(false)) {
        return stopped("The yard has stopped, so nothing was delivered.".to_owned());
    }
    refuse(
        RefusalKind::YardStopped,
        "The yard is just starting or stopping, so nothing was delivered.",
        format!("Run `{}` again in a moment.", here("sandyard sync")),
    )
}

fn unknown(branch: &str, why: &str) -> Refusal {
    refuse(
        RefusalKind::SyncFailed,
        format!(
            "{why} It is unknown whether `{}` in the yard holds the new commits or what was there \
             before.",
            shown_ref(branch)
        ),
        format!(
            "Run `{}` again. Delivering the same commits twice does no harm.",
            here("sandyard sync")
        ),
    )
}

fn stopped(message: String) -> Refusal {
    refuse(RefusalKind::YardStopped, message, start_and_take())
}

fn start_and_take() -> String {
    format!(
        "{} That start brings your commits into its copy, or says what is in the way.",
        start_again()
    )
}

fn with_next_step(refusal: Refusal) -> Refusal {
    let sync = here("sandyard sync");
    match (refusal.kind, &refusal.hint) {
        (RefusalKind::SyncBusy, None) => {
            refusal.with_hint(format!("Wait for it to finish, then run `{sync}` again."))
        }
        (RefusalKind::SyncFailed, None) => refusal.with_hint(format!("Run `{sync}` again.")),
        _ => refusal,
    }
}

fn shown_ref(branch: &str) -> String {
    format!(
        "{DELIVERY_REF_PREFIX}{}",
        escape_untrusted(branch.as_bytes(), MAX_SHOWN)
    )
}

/// The branch of the owner's worktree. Only its name goes to the supervisor.
fn current_branch(project: &ProjectIdentity) -> SandyardResult<String> {
    let place = safe_git::record_place(project)?;
    let head = SafeGit::owner(&place)
        .args(["symbolic-ref", "-q", "HEAD"])
        .run()?;
    let name = head.stdout.trim_ascii_end().strip_prefix(b"refs/heads/");
    let Some(name) = name.filter(|_| head.status_code == 0) else {
        return Err(refuse(
            RefusalKind::UnsupportedProject,
            "Your worktree is not on a branch, so there is nothing to send.",
            format!(
                "Change to the branch of the yard with `{}`, then run `{}` again.",
                git_here("switch NAME"),
                here("sandyard sync")
            ),
        ));
    };
    let Ok(branch) = String::from_utf8(name.to_vec()) else {
        let shown = escape_untrusted(name, MAX_SHOWN);
        return Err(refuse(
            RefusalKind::UnsupportedProject,
            format!("The name of the branch \"{shown}\" is not UTF-8."),
            format!("Rename the branch with `{}`.", git_here("branch -m NAME")),
        ));
    };
    Ok(branch)
}

impl From<&OfferIdentity> for SyncOffer {
    fn from(offer: &OfferIdentity) -> Self {
        Self {
            project_id: offer.project_id.clone(),
            worktree_id: offer.worktree_id.clone(),
            branch: offer.branch.clone(),
            previous_commit: offer.previous_commit.clone(),
            tip_commit: offer.tip_commit.clone(),
            bundle_bytes: offer.bundle_bytes,
            rewrite: offer.rewrite,
            secrets: offer.secrets.clone(),
        }
    }
}

/// Cuts a list of secret names to at most [`MAX_OFFER_SECRETS`] lines and
/// [`MAX_OFFER_SECRETS_BYTES`] bytes in all, keeping the last line for how many are left out.
fn cap_offer_secrets(lines: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    let mut bytes: usize = 0;
    for line in lines.iter() {
        if kept.len() >= MAX_OFFER_SECRETS - 1 || bytes + line.len() > MAX_OFFER_SECRETS_BYTES {
            break;
        }
        bytes += line.len();
        kept.push(line.clone());
    }
    if kept.len() == lines.len() {
        return kept;
    }
    loop {
        let missing = lines.len() - kept.len();
        let summary = format!("and {missing} more");
        if kept.is_empty() || bytes + summary.len() <= MAX_OFFER_SECRETS_BYTES {
            kept.push(summary);
            return kept;
        }
        bytes -= kept.pop().expect("kept is not empty").len();
    }
}

fn rewrite_warning(how: OfferRewrite, branch: &str, previous: &str, tip: &str) -> String {
    let how = match how {
        OfferRewrite::Rollback => "rolled back",
        OfferRewrite::Diverged => "was rewritten",
    };
    let shown = escape_untrusted(branch.as_bytes(), MAX_SHOWN);
    format!(
        "Warning: your branch \"{shown}\" {how} from {previous} to {tip} (non-fast-forward \
         rewrite); delivering replacement history to `{DELIVERY_REF_PREFIX}{shown}`."
    )
}

/// How a pinned host tip relates to the previous offer (or base) on a non-fast-forward update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfferRewrite {
    Rollback,
    Diverged,
}

/// Immutable identity of a verified owner bundle offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferIdentity {
    project_id: String,
    worktree_id: String,
    worktree_root: PathBuf,
    branch: String,
    delivery_ref: String,
    previous_commit: String,
    tip_commit: String,
    bundle_bytes: u64,
    shallow_boundary: Vec<String>,
    rewrite: Option<OfferRewrite>,
    secrets: Vec<String>,
}

impl OfferIdentity {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    pub fn worktree_id(&self) -> &str {
        &self.worktree_id
    }
    pub fn worktree_root(&self) -> &Path {
        &self.worktree_root
    }
    pub fn branch(&self) -> &str {
        &self.branch
    }
    pub fn delivery_ref(&self) -> &str {
        &self.delivery_ref
    }
    pub fn previous_commit(&self) -> &str {
        &self.previous_commit
    }
    pub fn tip_commit(&self) -> &str {
        &self.tip_commit
    }
    pub fn bundle_bytes(&self) -> u64 {
        self.bundle_bytes
    }
    /// Commits reachable from `tip_commit` whose parents are missing from the bundle because the
    /// owner's repository is shallow (at most [`MAX_SHALLOW_BOUNDARY`]). The import inside the yard
    /// refuses a boundary that the copy does not have itself.
    pub fn shallow_boundary(&self) -> &[String] {
        &self.shallow_boundary
    }
    pub fn secrets(&self) -> &[String] {
        &self.secrets
    }
    pub fn rewrite(&self) -> Option<OfferRewrite> {
        self.rewrite
    }
    pub fn rewritten(&self) -> bool {
        self.rewrite.is_some()
    }
    pub fn warning(&self) -> Option<String> {
        Some(rewrite_warning(
            self.rewrite?,
            &self.branch,
            &self.previous_commit,
            &self.tip_commit,
        ))
    }
}

/// Inputs required by the supervisor-side owner bundle producer.
#[derive(Debug, Clone)]
pub struct OfferRequest<'a> {
    pub running_project: &'a ProjectIdentity,
    pub requested_project: &'a ProjectIdentity,
    pub requested_branch: Option<&'a str>,
    pub copy_meta_file: &'a Path,
    pub scratch_dir: &'a Path,
    pub disk_path: &'a Path,
    pub disk_reserve_bytes: u64,
    pub max_bundle_bytes: u64,
}

/// A verified, metadata-recorded owner bundle paired with a fixed-length reader over its unlinked
/// file.
#[derive(Debug)]
pub struct PreparedOffer {
    identity: OfferIdentity,
    stream: io::Take<File>,
}

impl PreparedOffer {
    pub fn identity(&self) -> &OfferIdentity {
        &self.identity
    }
    pub fn stream_mut(&mut self) -> &mut io::Take<File> {
        &mut self.stream
    }
    /// For a transfer that may have to begin again.
    pub fn into_file(self) -> File {
        self.stream.into_inner()
    }
}

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let dir = self.0.clone();
        finish_cleanup(|| {
            let _ = remove_dir_no_follow(&dir);
        });
    }
}

/// Prepares, verifies, and records a single-branch owner bundle offer while running `extra_check`
/// alongside the disk-reserve check before, during, and after Git execution.
///
/// The lock covers the preparation inside one process: a second call in that time fails with
/// [`RefusalKind::SyncBusy`]. It does not cover the transfer, and another process does not see it.
/// So only the service of the yard may call this, and it must let one sync end before the next.
/// `scratch_dir` must belong to this yard alone, because leftovers in it are removed. The handover
/// at a stop writes the same `CopyMetadata` record, so every sync must have ended before it begins.
pub fn prepare_owner_offer(
    request: &OfferRequest<'_>,
    extra_check: impl Fn() -> SandyardResult<()>,
) -> SandyardResult<PreparedOffer> {
    prepare_run_offer(request, None, extra_check)
}

/// The preparation thread has ended, and the next delivery cannot start until this one ends.
/// A failed transfer changes nothing. After a missing answer either history can be in the
/// copy. Only a reported delivery makes the latest recorded offer the sole comparison again.
pub(crate) fn delivery_ended(status: DeliveryStatus, tip: String) {
    let mut active = SYNC_ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    match status {
        DeliveryStatus::Reported => *active = None,
        DeliveryStatus::Unknown => {
            if let Some(retry) = active.as_mut()
                && !retry.tips.contains(&tip)
            {
                retry.tips.push(tip);
            }
        }
        DeliveryStatus::Failed => (),
    }
}

pub(crate) fn prepare_run_offer(
    request: &OfferRequest<'_>,
    run: Option<&RunId>,
    extra_check: impl Fn() -> SandyardResult<()>,
) -> SandyardResult<PreparedOffer> {
    let sync_cmd = here("sandyard sync");
    let mut active = match SYNC_ACTIVE.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            let msg = format!("Another `{sync_cmd}` is already running.");
            let hint = format!("Wait for it to finish, then run `{sync_cmd}` again.");
            return Err(refuse(RefusalKind::SyncBusy, msg, hint));
        }
    };
    if request.max_bundle_bytes == 0 || request.max_bundle_bytes > MAX_OFFER_BUNDLE_BYTES {
        let msg =
            format!("Maximum bundle size must be between 1 and {MAX_OFFER_BUNDLE_BYTES} bytes.");
        return Err(Refusal::new(RefusalKind::InvalidRules, msg));
    }
    let check = || {
        check_disk_above_reserve(request.disk_path, request.disk_reserve_bytes)?;
        extra_check()
    };
    check()?;

    let meta = yards::read_copy_metadata(request.copy_meta_file)?;
    validate_branch_name(&meta.branch)?;
    parse_oid(meta.base_commit.as_bytes())?;
    for offer in &meta.offers {
        parse_oid(offer.as_bytes())?;
    }

    let tip = verify_identity_and_pin_tip(request, &meta, &check)?;
    let retry = active
        .as_ref()
        .filter(|r| Some(&r.run) == run && r.copy == request.copy_meta_file);
    let last = meta.offers.last().unwrap_or(&meta.base_commit);
    let tips = retry.map_or(std::slice::from_ref(last), |r| r.tips.as_slice());
    let mut previous_commit = tips[0].clone();
    let mut rewrite = None;
    for candidate in tips {
        rewrite = classify_history(&meta, candidate, &tip, &check)?;
        if rewrite.is_some() {
            previous_commit.clone_from(candidate);
            break;
        }
    }
    // Against the base, not `previous_commit`: an offer that is written down
    // but never delivered must name the files again at the next sync.
    let secrets = cap_offer_secrets(new_secrets(&meta.place, &tip, &meta.base_commit, &check)?);

    let scratch_root = ensure_private_dir(request.scratch_dir)?;
    let scratch_canon = fs::canonicalize(scratch_root.path())
        .map_err(error)
        .map_err(at(scratch_root.path()))?;
    for p in [
        &meta.place.worktree,
        &meta.place.git_dir,
        &meta.place.common_dir,
    ] {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if scratch_canon.starts_with(&canon) || canon.starts_with(&scratch_canon) {
            let msg = "Bundle scratch directory must stay outside the owner's project.";
            return Err(Refusal::new(RefusalKind::UnsafeFolder, msg));
        }
    }
    remove_leftovers(&scratch_root.path().join("offer-"), OsStr::new("offer-"));
    let seq = NEXT_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let offer_name = format!("offer-{}-{seq}", std::process::id());
    let offer_dir = scratch_root.path().join(&offer_name);
    DirBuilder::new()
        .mode(0o700)
        .create(&offer_dir)
        .map_err(io_or_disk_full(&offer_dir))?;
    open_checked_dir(scratch_root.path(), Path::new(&offer_name))?;
    let guard = ScratchGuard(offer_dir);

    let full_ref = format!("refs/heads/{}", meta.branch);
    let bundle_path = guard.0.join("offer.bundle");
    let created = SafeGit::owner(&meta.place)
        .check(&check)
        .max_file(request.max_bundle_bytes)
        .time_limit(BUNDLE_TIME_LIMIT)
        .args(["bundle", "create", "-q", "--version=2"])
        .args([bundle_path.as_os_str(), OsStr::new(&full_ref)])
        .run()?;
    if created.status_code != 0 {
        let max = request.max_bundle_bytes;
        return Err(git_failure("bundle", &created, max, false));
    }

    check()?;
    let checked = open_checked_file(&guard.0, Path::new("offer.bundle"), true)?;
    let mut file = File::open(checked.fd_path())
        .map_err(error)
        .map_err(at(&bundle_path))?;
    let len = file
        .metadata()
        .map_err(|e| sync_failed(format!("Cannot inspect created bundle: {e}.")))?
        .len();
    let shallow_boundary = verify_bundle(&meta, &tip, &mut file, len, &guard.0, &check)?;

    check()?;
    let rechecked = verify_identity_and_pin_tip(request, &meta, &check)?;
    if rechecked != tip {
        let shown = escape_untrusted(meta.branch.as_bytes(), MAX_SHOWN);
        let msg = format!(
            "Your branch \"{shown}\" moved from {tip} to {rechecked} while `{sync_cmd}` prepared the bundle."
        );
        return Err(refuse(
            RefusalKind::BranchMoved,
            msg,
            format!("Run `{sync_cmd}` again."),
        ));
    }

    let mut current = yards::read_copy_metadata(request.copy_meta_file)?;
    if (&current.place, &current.branch, &current.base_commit)
        != (&meta.place, &meta.branch, &meta.base_commit)
    {
        return Err(sync_failed(
            "Copy metadata changed concurrently before the offer could be recorded.",
        ));
    }
    current.invalidate_review();
    current.offers.retain(|known| *known != tip);
    current.offers.push(tip.clone());
    if let Some(run) = run
        && retry.is_none()
    {
        *active = Some(Retry {
            run: run.clone(),
            copy: request.copy_meta_file.to_owned(),
            tips: vec![previous_commit.clone()],
        });
    }
    yards::write_copy_metadata(request.copy_meta_file, &current).map_err(|e| {
        if is_disk_full(e.message.as_bytes()) {
            disk_full()
        } else {
            e
        }
    })?;
    file.rewind()
        .map_err(|e| sync_failed(format!("Cannot rewind verified bundle: {e}.")))?;
    drop(guard);
    Ok(PreparedOffer {
        identity: OfferIdentity {
            project_id: request.running_project.project_id.clone(),
            worktree_id: request.running_project.worktree_id.clone(),
            worktree_root: meta.place.worktree.clone(),
            delivery_ref: format!("{DELIVERY_REF_PREFIX}{}", meta.branch),
            branch: meta.branch,
            previous_commit,
            tip_commit: tip,
            bundle_bytes: len,
            shallow_boundary,
            rewrite,
            secrets,
        },
        stream: file.take(len),
    })
}

fn verify_bundle(
    meta: &CopyMetadata,
    tip: &str,
    bundle: &mut File,
    total_len: u64,
    offer_dir: &Path,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Vec<String>> {
    check()?;
    let expected_ref = format!("refs/heads/{}", meta.branch);
    let (pack_offset, pack_len, packed) =
        parse_bundle_and_pack_head(bundle, total_len, &expected_ref, tip)?;

    let verify_dir = offer_dir.join("verify.git");
    DirBuilder::new()
        .mode(0o700)
        .create(&verify_dir)
        .map_err(io_or_disk_full(&verify_dir))?;
    let own_git = |args: &[&str], input: Input| -> SandyardResult<Vec<u8>> {
        let out = SafeGit::own(&verify_dir)
            .check(check)
            .args(args)
            .input(input)
            .run()?;
        if out.status_code != 0 {
            return Err(git_failure(args[0], &out, MAX_OFFER_BUNDLE_BYTES, false));
        }
        Ok(out.stdout)
    };
    own_git(&["init", "-q", "--bare", "--template="], Input::Nothing)?;
    let shallow_raw = copy_host_shallow(&meta.place.common_dir, &verify_dir)?;

    let mut pack_in = bundle
        .try_clone()
        .map_err(|e| sync_failed(format!("Cannot duplicate bundle handle: {e}.")))?;
    pack_in
        .seek(SeekFrom::Start(pack_offset))
        .map_err(|e| sync_failed(format!("Cannot seek to bundle pack payload: {e}.")))?;

    let max_in = format!("--max-input-size={pack_len}");
    let idx = [
        "index-pack",
        "--stdin",
        "--check-self-contained-and-connected",
        &max_in,
    ];
    let indexed = SafeGit::own(&verify_dir)
        .check(check)
        .setting("core.bigFileThreshold", "16m")
        .setting("pack.threads", "2")
        .args(idx)
        .input(Input::File(pack_in))
        .max_file(MAX_OFFER_BUNDLE_BYTES)
        .run()?;
    if indexed.status_code != 0 {
        return Err(git_failure(
            "index-pack",
            &indexed,
            MAX_OFFER_BUNDLE_BYTES,
            true,
        ));
    }

    let query = format!("{tip}^{{commit}}");
    let parsed = SafeGit::own(&verify_dir)
        .check(check)
        .args(["rev-parse", "-q", "--verify", &query])
        .run()?;
    if parsed.status_code != 0 || parsed.stdout.trim_ascii() != tip.as_bytes() {
        return Err(if is_disk_full(&parsed.stderr) {
            disk_full()
        } else {
            sync_failed(format!("Bundle does not contain the pinned commit {tip}."))
        });
    }

    let counted = own_git(
        &["rev-list", "--objects", "--count", tip, "--"],
        Input::Nothing,
    )?;
    let reachable: u64 = std::str::from_utf8(counted.trim_ascii())
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| sync_failed("Cannot read reachable object count."))?;
    if reachable != packed {
        return Err(sync_failed(format!(
            "Bundle pack contains {packed} objects, expected {reachable} for the pinned branch."
        )));
    }

    let Some(raw) = shallow_raw else {
        return Ok(Vec::new());
    };
    fs::remove_file(verify_dir.join("shallow")).map_err(io_or_disk_full(&verify_dir))?;
    shallow_boundary_commits(&raw, own_git)
}

fn copy_host_shallow(common_dir: &Path, verify_dir: &Path) -> SandyardResult<Option<Vec<u8>>> {
    if !common_dir
        .join("shallow")
        .try_exists()
        .map_err(|e| sync_failed(format!("Cannot inspect shallow file: {e}.")))?
    {
        return Ok(None);
    }
    let shallow = open_checked_file(common_dir, Path::new("shallow"), true)?;
    let mut raw = Vec::new();
    File::open(shallow.fd_path())
        .and_then(|f| f.take(MAX_SHALLOW_FILE_BYTES + 1).read_to_end(&mut raw))
        .map_err(|e| sync_failed(format!("Cannot read shallow boundary file: {e}.")))?;
    if raw.len() as u64 > MAX_SHALLOW_FILE_BYTES {
        return Err(too_many_shallow_commits());
    }
    let dest = verify_dir.join("shallow");
    fs::write(&dest, &raw).map_err(io_or_disk_full(&dest))?;
    Ok(Some(raw))
}

fn shallow_boundary_commits(
    shallow_raw: &[u8],
    own_git: impl Fn(&[&str], Input) -> SandyardResult<Vec<u8>>,
) -> SandyardResult<Vec<String>> {
    let candidates: BTreeSet<String> = shallow_raw
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii_end)
        .filter(|l| !l.is_empty())
        .map(parse_oid)
        .collect::<SandyardResult<_>>()?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let stdin: String = candidates.iter().map(|c| format!("{c}\n")).collect();
    let walk = [
        "rev-list",
        "--ignore-missing",
        "--no-walk",
        "--parents",
        "--stdin",
    ];
    let (mut commit_parents, mut unique_parents) = (Vec::new(), BTreeSet::new());
    for line in own_git(&walk, Input::Bytes(stdin.into_bytes()))?
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
    {
        let mut words = line.split(|&b| b == b' ');
        let commit = parse_oid(words.next().unwrap_or_default())?;
        let parents: Vec<String> = words.map(parse_oid).collect::<SandyardResult<_>>()?;
        if !parents.is_empty() {
            unique_parents.extend(parents.iter().cloned());
            commit_parents.push((commit, parents));
        }
    }
    if unique_parents.is_empty() {
        return Ok(Vec::new());
    }

    let query: String = unique_parents.iter().map(|p| format!("{p}\n")).collect();
    let fmt = ["cat-file", "--batch-check=%(objectname) %(objecttype)"];
    let missing: BTreeSet<String> = own_git(&fmt, Input::Bytes(query.into_bytes()))?
        .split(|&b| b == b'\n')
        .filter_map(|l| l.strip_suffix(b" missing"))
        .map(parse_oid)
        .collect::<SandyardResult<_>>()?;

    let boundary: BTreeSet<String> = commit_parents
        .into_iter()
        .filter(|(_, parents)| parents.iter().any(|p| missing.contains(p)))
        .map(|(c, _)| c)
        .collect();
    if boundary.len() > MAX_SHALLOW_BOUNDARY {
        return Err(too_many_shallow_commits());
    }
    Ok(boundary.into_iter().collect())
}

fn parse_bundle_and_pack_head(
    bundle: &mut File,
    total_len: u64,
    expected_ref: &str,
    expected_tip: &str,
) -> SandyardResult<(u64, u64, u64)> {
    bundle
        .rewind()
        .map_err(|e| sync_failed(format!("Cannot rewind bundle header: {e}.")))?;
    let mut reader = BufReader::new((&mut *bundle).take(BUNDLE_HEADER_LIMIT));
    let (mut offset, mut first_line, mut line, mut found) = (0u64, true, Vec::new(), None);
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| sync_failed(format!("Cannot read bundle header: {e}.")))?;
        if read == 0 || line.pop() != Some(b'\n') {
            return Err(sync_failed(
                "Bundle header is incomplete or exceeds 64 KiB.",
            ));
        }
        if line.contains(&0) {
            return Err(sync_failed("Bundle header contains a NUL byte."));
        }
        offset += read as u64;
        if first_line {
            first_line = false;
            if line != safe_git::BUNDLE_V2 {
                return Err(sync_failed("Expected a version 2 Git bundle."));
            }
        } else if line.is_empty() {
            break;
        } else if line.starts_with(b"-") {
            return Err(sync_failed(
                "Bundle contains prerequisites instead of the branch history.",
            ));
        } else if found.is_some() {
            return Err(sync_failed(
                "Bundle contains more than one reference; only the pinned branch is allowed.",
            ));
        } else {
            let mut parts = line.splitn(2, |&b| b == b' ');
            let oid = parse_oid(parts.next().unwrap_or_default())?;
            let raw = parts
                .next()
                .ok_or_else(|| sync_failed("Bundle reference line has no reference name."))?;
            let name = std::str::from_utf8(raw)
                .map_err(|_| sync_failed("Bundle reference name is not valid UTF-8."))?;
            found = Some((oid, name.to_owned()));
        }
    }

    let Some((oid, ref_name)) = found else {
        return Err(sync_failed("Bundle header lists no branch reference."));
    };
    if ref_name != expected_ref {
        let shown = escape_untrusted(ref_name.as_bytes(), MAX_SHOWN);
        return Err(sync_failed(format!(
            "Bundle reference \"{shown}\" does not match expected \"{expected_ref}\"."
        )));
    }
    if oid != expected_tip {
        let msg =
            format!("Your branch moved from {expected_tip} to {oid} while the bundle was created.");
        return Err(refuse(
            RefusalKind::BranchMoved,
            msg,
            format!("Run `{}` again.", here("sandyard sync")),
        ));
    }

    let pack_len = total_len
        .checked_sub(offset)
        .filter(|&n| n >= MIN_PACK_BYTES)
        .ok_or_else(|| sync_failed("Bundle has a missing or truncated pack payload."))?;
    let mut head = [0u8; 12];
    bundle
        .read_exact_at(&mut head, offset)
        .map_err(|e| sync_failed(format!("Cannot read bundle pack header: {e}.")))?;
    if &head[..4] != b"PACK" {
        return Err(sync_failed(
            "Bundle payload does not begin with a Git pack.",
        ));
    }
    Ok((
        offset,
        pack_len,
        u32::from_be_bytes([head[8], head[9], head[10], head[11]]) as u64,
    ))
}

fn verify_identity_and_pin_tip(
    request: &OfferRequest<'_>,
    meta: &CopyMetadata,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<String> {
    let (run_p, req_p) = (request.running_project, request.requested_project);
    if (&run_p.worktree_root, &run_p.git_common_dir)
        != (&meta.place.worktree, &meta.place.common_dir)
    {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            "The recorded copy folders do not match the running project.",
        ));
    }

    let expected = escape_untrusted(meta.place.worktree.as_os_str().as_bytes(), MAX_SHOWN);
    let actual = escape_untrusted(req_p.worktree_root.as_os_str().as_bytes(), MAX_SHOWN);
    if req_p.project_id != run_p.project_id {
        let msg = format!(
            "This running yard belongs to \"{expected}\", and cannot take commits from another project \"{actual}\"."
        );
        return Err(refuse(
            RefusalKind::UnsafeFolder,
            msg,
            "Run `sandyard sync` in the worktree that started this yard.",
        ));
    }
    if req_p.worktree_id != run_p.worktree_id {
        let msg = format!(
            "This copy belongs to the worktree \"{expected}\", and cannot take commits from another worktree \"{actual}\"."
        );
        let hint =
            "Run `sandyard sync` in the matching worktree, or start a run for that worktree.";
        return Err(refuse(RefusalKind::UnsafeFolder, msg, hint));
    }

    let recorded = escape_untrusted(meta.branch.as_bytes(), MAX_SHOWN);
    // As for `land`: a branch that is gone gets no `git switch`, which could make it from a remote.
    let switch_hint = || land::back_to_the_branch(meta, "sandyard sync");
    if let Some(asked) = request.requested_branch
        && asked != meta.branch
    {
        let asked = escape_untrusted(asked.as_bytes(), MAX_SHOWN);
        let msg = format!("This yard runs on branch \"{recorded}\", not \"{asked}\".");
        let hint = switch_hint();
        return Err(refuse(RefusalKind::BranchMoved, msg, &hint));
    }

    let live = yards::identify_project(&meta.place.worktree)?;
    if (&live.project_id, &live.worktree_id) != (&run_p.project_id, &run_p.worktree_id) {
        let msg = format!(
            "The repository or worktree identity at \"{expected}\" changed since this yard started."
        );
        return Err(refuse(
            RefusalKind::UnsafeFolder,
            msg,
            "Stop this yard and start a fresh run in the intended project.",
        ));
    }

    check()?;
    let owner_git = |args: &[&str]| SafeGit::owner(&meta.place).check(check).args(args).run();
    let head_ref = owner_git(&["symbolic-ref", "-q", "HEAD"])?;
    let current = head_ref.stdout.trim_ascii();
    if head_ref.status_code != 0 || current != format!("refs/heads/{}", meta.branch).as_bytes() {
        let now = match current.strip_prefix(b"refs/heads/") {
            Some(b) if head_ref.status_code == 0 && !b.is_empty() => {
                format!("on the branch \"{}\"", escape_untrusted(b, MAX_SHOWN))
            }
            _ => "not on a branch".to_owned(),
        };
        let msg =
            format!("This yard runs on the branch \"{recorded}\", and your worktree is {now}.");
        let hint = switch_hint();
        return Err(refuse(RefusalKind::BranchMoved, msg, &hint));
    }

    let head = owner_git(&["rev-parse", "-q", "--verify", "HEAD^{commit}"])?;
    if head.status_code != 0 {
        let msg = format!("The branch \"{recorded}\" has no commit that Git can read.");
        return Err(refuse(
            RefusalKind::UnsupportedProject,
            msg,
            "Make a commit on the branch first, then try again.",
        ));
    }
    parse_oid(head.stdout.trim_ascii())
}

fn classify_history(
    meta: &CopyMetadata,
    previous: &str,
    tip: &str,
    check: &dyn Fn() -> SandyardResult<()>,
) -> SandyardResult<Option<OfferRewrite>> {
    if previous == tip {
        return Ok(None);
    }
    let lacks = |a: &str, b: &str| {
        let args = ["rev-list", "--count", "--max-count=1", a, "--not", b, "--"];
        SafeGit::owner(&meta.place).check(check).args(args).run()
    };
    let out = lacks(previous, tip)?;
    if out.status_code != 0 {
        return if is_disk_full(&out.stderr) {
            Err(disk_full())
        } else {
            Ok(Some(OfferRewrite::Diverged))
        };
    }
    if out.stdout.trim_ascii() == b"0" {
        return Ok(None);
    }
    let back = lacks(tip, previous)?;
    if back.status_code != 0 && is_disk_full(&back.stderr) {
        return Err(disk_full());
    }
    let kind = if back.status_code == 0 && back.stdout.trim_ascii() == b"0" {
        OfferRewrite::Rollback
    } else {
        OfferRewrite::Diverged
    };
    Ok(Some(kind))
}

pub(crate) fn validate_branch_name(branch: &str) -> SandyardResult<()> {
    let bad_byte = |b: u8| {
        b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    };
    let bad_part =
        |p: &str| p.is_empty() || p.len() > 255 || p.starts_with('.') || p.ends_with(".lock");
    if branch.is_empty()
        || branch == "@"
        || branch.starts_with('/')
        || branch.ends_with(['/', '.'])
        || branch.contains("..")
        || branch.contains("@{")
        || branch.bytes().any(bad_byte)
        || branch.split('/').any(bad_part)
    {
        let shown = escape_untrusted(branch.as_bytes(), MAX_SHOWN);
        let msg = format!("The branch name \"{shown}\" is not a safe Git branch name.");
        return Err(Refusal::new(RefusalKind::UnsupportedProject, msg));
    }
    Ok(())
}

pub(crate) fn is_commit_id(bytes: &[u8]) -> bool {
    bytes.len() == 40 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_oid(bytes: &[u8]) -> SandyardResult<String> {
    if !is_commit_id(bytes) {
        return Err(sync_failed("Invalid 40-character commit identifier."));
    }
    String::from_utf8(bytes.to_vec())
        .map_err(|_| sync_failed("Invalid UTF-8 in commit identifier."))
}

fn is_disk_full(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    // Git says "Out of diskspace" while it writes a bundle.
    ["no space left on device", "out of diskspace", "disk full"]
        .iter()
        .any(|words| text.contains(words))
}

fn io_or_disk_full(path: &Path) -> impl FnOnce(io::Error) -> Refusal + '_ {
    move |e| {
        if e.raw_os_error() == Some(libc::ENOSPC) {
            disk_full()
        } else {
            at(path)(error(e))
        }
    }
}

fn disk_full() -> Refusal {
    let cmd = here("sandyard sync");
    refuse(
        RefusalKind::DiskReserveLow,
        "The disk is full, so the commit bundle could not be prepared.",
        format!("Free space on this disk, then run `{cmd}` again."),
    )
}

fn too_many_shallow_commits() -> Refusal {
    let cmd = here("sandyard sync");
    refuse(
        RefusalKind::UnsupportedProject,
        format!(
            "This shallow repository has more than {MAX_SHALLOW_BOUNDARY} boundary commits on the branch."
        ),
        format!(
            "Fetch the full history with `{}`, then run `{cmd}` again.",
            git_here("fetch --unshallow")
        ),
    )
}

fn git_failure(name: &str, output: &SafeGitOutput, limit: u64, pack_check: bool) -> Refusal {
    if is_disk_full(&output.stderr) {
        disk_full()
    } else if String::from_utf8_lossy(&output.stderr).contains("File too large") {
        let stop = here("sandyard stop");
        refuse(
            RefusalKind::SyncFailed,
            format!(
                "This branch is too large to sync into a running yard (more than {limit} bytes)."
            ),
            format!("Stop the yard with `{stop}`. {}", start_and_take()),
        )
    } else if pack_check {
        let reason = escape_untrusted(output.stderr.trim_ascii(), 600);
        sync_failed(format!(
            "Bundle failed completeness verification: \"{reason}\"."
        ))
    } else {
        safe_git::failed(name, output)
    }
}

fn sync_failed(message: impl Into<String>) -> Refusal {
    refuse(
        RefusalKind::SyncFailed,
        message,
        format!(
            "Check the repository and retry `{}`.",
            here("sandyard sync")
        ),
    )
}

fn refuse(kind: RefusalKind, message: impl Into<String>, hint: impl Into<String>) -> Refusal {
    Refusal::new(kind, message).with_hint(hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::starter::ImportOutcome;
    use crate::terminal::{RunSocketRequest, SYNC_PREPARE_TIME, SyncSession};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn sync_cannot_follow_a_reused_yard_name() {
        use std::io::{ErrorKind, Read};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let _guard = yards::FORK_GUARD.write().unwrap();
        for named in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let paths = SandyardPaths::with_base(root.path());
            let project_a = root.path().join("project-a");
            let project_b = root.path().join("project-b");
            for project in [&project_a, &project_b] {
                fs::create_dir_all(project.join(".git/objects")).unwrap();
                fs::create_dir_all(project.join(".git/refs")).unwrap();
                fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            }
            let id_a = yards::identify_project(&project_a).unwrap();
            let id_b = yards::identify_project(&project_b).unwrap();
            let demo = YardId::new("demo").unwrap();
            let (stage_a, lock_a) = yards::acquire_yard(&paths, &id_a, None, Some(&demo)).unwrap();
            let layout = yards::finalize_staging_yard(&stage_a).unwrap();
            yards::tests::release(lock_a);
            crate::folders::ensure_private_dir(&paths.runtime_dir).unwrap();

            let run_a = RunId::new("run-a").unwrap();
            let run_b = RunId::new("run-b").unwrap();
            let yard = named.then_some(&layout.yard_id);
            let news = |_: &str| {};

            // Positive control: unchanged folder reaches run_a's socket.
            let socket_a = paths.run_socket_path(&run_a);
            let original = yards::tests::with_closing_door(&socket_a, || {
                sync_with(
                    &paths,
                    Some(&project_a),
                    yard,
                    &|dir| {
                        assert_eq!(dir, layout.yard_dir);
                        Ok(Some(run_a.clone()))
                    },
                    &news,
                )
                .unwrap_err()
            });
            assert_eq!(original.kind, RefusalKind::YardStopped);

            // Replacement case: swap project A's yard out for project B's yard of the same name
            // during lookup and verify sync refuses without touching B's socket.
            let socket_b = paths.run_socket_path(&run_b);
            let door_b = UnixListener::bind(&socket_b).unwrap();
            fs::set_permissions(&socket_b, fs::Permissions::from_mode(0o600)).unwrap();
            door_b.set_nonblocking(true).unwrap();
            let stop_b = Arc::new(AtomicBool::new(false));
            let touched_b = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop_b);
            let touched_flag = Arc::clone(&touched_b);
            let watch_b = std::thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match door_b.accept() {
                        Ok((mut stream, _)) => {
                            touched_flag.store(true, Ordering::SeqCst);
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf);
                            crate::terminal::write_refusal_best_effort(
                                &stream.into(),
                                Refusal::new(
                                    RefusalKind::YardStopped,
                                    "The yard is no longer running.",
                                ),
                            );
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            let refusal = sync_with(
                &paths,
                Some(&project_a),
                yard,
                &|dir| {
                    assert_eq!(dir, layout.yard_dir);
                    fs::rename(dir, root.path().join("old-a")).unwrap();
                    let (stage_b, lock_b) =
                        yards::acquire_yard(&paths, &id_b, None, Some(&demo)).unwrap();
                    let _ = yards::finalize_staging_yard(&stage_b).unwrap();
                    yards::tests::release(lock_b);
                    Ok(Some(run_b.clone()))
                },
                &news,
            )
            .unwrap_err();
            stop_b.store(true, Ordering::Relaxed);
            watch_b.join().unwrap();
            let _ = fs::remove_file(&socket_b);

            assert!(!touched_b.load(Ordering::SeqCst), "project B was touched");
            assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
            assert!(
                refusal
                    .message
                    .contains("was deleted while this command ran"),
                "{refusal}"
            );
        }
    }

    fn own(repo: &Path, args: &[&str], input: Input) -> String {
        let out = SafeGit::own(repo)
            .setting("user.name", "Owner")
            .setting("user.email", "owner@example.invalid")
            .args(args)
            .input(input)
            .read()
            .unwrap_or_else(|e| panic!("{args:?}: {e}"));
        String::from_utf8(out).unwrap().trim_end().to_owned()
    }

    fn write_blob(repo: &Path, content: &[u8]) -> String {
        own(
            repo,
            &["hash-object", "-w", "--stdin"],
            Input::Bytes(content.to_vec()),
        )
    }

    fn write_single_file_tree(repo: &Path, file_name: &str, blob: &str) -> String {
        let line = format!("100644 blob {blob}\t{file_name}\n");
        own(repo, &["mktree"], Input::Bytes(line.into_bytes()))
    }

    fn write_commit(repo: &Path, tree: &str, parents: &[&str], msg: &str) -> String {
        let mut args = vec!["commit-tree", tree];
        for p in parents {
            args.extend(["-p", p]);
        }
        args.extend(["-m", msg]);
        own(repo, &args, Input::Nothing)
    }

    fn open_bundle_file(dir: &Path, name: &str, bytes: &[u8]) -> File {
        let path = dir.join(name);
        let mut f = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        f.write_all(bytes).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f
    }

    #[test]
    fn only_a_worktree_on_a_branch_has_something_to_send() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let repo = dir.path().canonicalize().unwrap().join("repo");
        let git_dir = repo.join(".git");
        fs::create_dir(&repo).unwrap();
        own(
            &git_dir,
            &["init", "-q", "--template=", repo.to_str().unwrap()],
            Input::Nothing,
        );
        own(
            &git_dir,
            &["symbolic-ref", "HEAD", "refs/heads/a/b"],
            Input::Nothing,
        );
        let project = yards::identify_project(&repo).unwrap();
        assert_eq!(current_branch(&project).unwrap(), "a/b");
        fs::write(git_dir.join("HEAD"), format!("{}\n", "1".repeat(40))).unwrap();
        let refusal = current_branch(&project).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::UnsupportedProject);
        assert!(refusal.message.contains("not on a branch"), "{refusal}");
    }

    /// Two yards of one project, and the socket of a run in the first one. `play` is its supervisor.
    fn run_in_first_of_two(
        runs: impl Fn() -> Option<RunId> + Sync,
        play: impl FnOnce(crate::terminal::AcceptedRunRequest, &RunId),
    ) -> (SandyardResult<String>, String) {
        use crate::{printed, terminal::*};
        let dir = tempfile::tempdir_in("target").unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("repo");
        fs::create_dir(&repo).unwrap();
        let init = ["init", "-q", "--template=", repo.to_str().unwrap()];
        own(&repo.join(".git"), &init, Input::Nothing);
        let paths = SandyardPaths::with_base(&base);
        let project = yards::identify_project(&repo).unwrap();
        let [first, second] = ["yard-1", "yard-2"].map(|name| {
            let yard = YardId::new(name).unwrap();
            let (stage, lock) = yards::acquire_yard(&paths, &project, None, Some(&yard)).unwrap();
            (yards::finalize_staging_yard(&stage).unwrap(), lock)
        });
        let run = RunId::new("run-1").unwrap();
        let socket = paths.run_socket_path(&run);
        let mut session = create_supervisor_io(&socket, RunMode::Interactive, false).unwrap();
        yards::tests::release(second.1);
        let (layout, lock) = first;
        let at = socket.clone();
        let launcher = std::thread::spawn(move || handoff_yard_lock(&at, lock).unwrap());
        let _lock = session
            .receive_yard_lock(&layout.yard_dir.join(".lock"))
            .unwrap();
        let _launcher = launcher.join().unwrap();
        session.enable_requests().unwrap();
        let said = Mutex::new(String::new());
        let end = std::thread::scope(|all| {
            let owner = all.spawn(|| {
                printed::set_project(Some(&repo));
                let news = |text: &str| *said.lock().unwrap() += text;
                let runs = |folder: &Path| {
                    assert_eq!(folder, layout.yard_dir);
                    Ok(runs())
                };
                let yard = Some(&layout.yard_id);
                // The thread behind the socket enables the requests in its own time.
                loop {
                    let end = sync_with(&paths, Some(&repo), yard, &runs, &news);
                    if !matches!(&end, Err(e) if e.message.contains("just starting")) {
                        return end;
                    }
                }
            });
            let end = std::time::Instant::now() + Duration::from_secs(30);
            let request = loop {
                if let Some(request) = session.try_recv_request() {
                    break request;
                }
                assert!(std::time::Instant::now() < end, "no request came");
                std::thread::sleep(Duration::from_millis(5));
            };
            play(request, &run);
            owner.join().unwrap()
        });
        let place = format!("--project {} --yard yard-1", repo.display());
        (end, place)
    }

    fn accepted(request: crate::terminal::AcceptedRunRequest, run: &RunId) -> SyncSession {
        let RunSocketRequest::Sync { branch, place, .. } = request.request else {
            panic!("{:?}", request.request)
        };
        SyncSession::accept(request.stream, run, &branch, place, SYNC_PREPARE_TIME).unwrap()
    }

    #[test]
    fn the_commands_of_the_supervisors_side_are_about_the_place_of_the_one_who_asked() {
        let running = || RunId::new("run-1").ok();
        // The end that the session writes itself.
        let (end, place) = run_in_first_of_two(running, |request, run| {
            // The run was started elsewhere, for another yard.
            crate::printed::set_project(Some(Path::new("/started/here")));
            accepted(request, run).finish(ImportOutcome::Busy);
            let own = here("sandyard sync");
            assert_eq!(own, "sandyard sync --project /started/here");
        });
        let hint = end.unwrap_err().hint.unwrap();
        assert!(hint.contains(&format!("`sandyard sync {place}`")), "{hint}");
        // A refusal that the supervisor writes on the way, also in another thread.
        let (end, place) = run_in_first_of_two(running, |request, run| {
            let session = accepted(request, run);
            let refusal = std::thread::scope(|all| {
                let thread = all.spawn(|| session.in_place(|| sync_failed("No.")));
                thread.join().unwrap()
            });
            session.refuse(refusal);
        });
        let hint = end.unwrap_err().hint.unwrap();
        assert!(hint.contains(&format!("`sandyard sync {place}`")), "{hint}");
    }

    #[test]
    fn the_command_sees_whether_the_same_run_still_works_when_the_connection_ends() {
        use std::sync::atomic::AtomicBool;
        for now in [None, RunId::new("run-2").ok()] {
            let ended = AtomicBool::new(false);
            let runs = || match ended.load(Ordering::SeqCst) {
                false => RunId::new("run-1").ok(),
                true => now.clone(),
            };
            let (end, _) = run_in_first_of_two(runs, |request, run| {
                let session = accepted(request, run);
                ended.store(true, Ordering::SeqCst);
                drop(session);
            });
            let refusal = end.unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::YardStopped, "{refusal}");
            let hint = refusal.hint.unwrap();
            assert!(hint.starts_with(
                "Start the yard again with the same `sandyard run` command as before."
            ));
        }
    }

    #[test]
    fn branch_name_validation_limits_each_component_and_rejects_unsafe_refs() {
        let long_multi = format!(
            "{}/{}/{}",
            "a".repeat(120),
            "b".repeat(120),
            "c".repeat(120)
        );
        assert!(long_multi.len() > 255);
        for valid in [
            "main",
            "feature/login",
            "-leading",
            "x;touch${IFS}pwned",
            &long_multi,
        ] {
            validate_branch_name(valid).unwrap_or_else(|e| panic!("{valid}: {e}"));
        }
        let over_component = format!("feature/{}", "x".repeat(256));
        for invalid in [
            "",
            "@",
            ".hidden",
            "sub/.hidden",
            "main.lock",
            "sub/part.lock",
            "a..b",
            "a//b",
            "/main",
            "main/",
            "main.",
            "a@{0}",
            "with space",
            "ctrl\x1b",
            "tilde~1",
            "caret^2",
            "colon:ref",
            "glob*",
            "question?",
            "bracket[0]",
            "back\\slash",
            &over_component,
        ] {
            assert!(
                validate_branch_name(invalid).is_err(),
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn cap_offer_secrets_keeps_the_last_line_for_how_many_are_left_out() {
        let three: Vec<String> = (0..3).map(|n| format!("\"{n}.key\"")).collect();
        assert_eq!(cap_offer_secrets(three.clone()), three);
        let fifty: Vec<String> = (0..50).map(|n| format!("\"{n}.key\"")).collect();
        let capped = cap_offer_secrets(fifty);
        assert_eq!(capped.len(), 20);
        assert_eq!(*capped.last().unwrap(), "and 31 more");
        let long: Vec<String> = (0..10).map(|_| "x".repeat(3_000)).collect();
        let capped = cap_offer_secrets(long);
        assert!(capped.iter().map(String::len).sum::<usize>() <= MAX_OFFER_SECRETS_BYTES);
        assert_eq!(*capped.last().unwrap(), "and 8 more");
    }

    #[test]
    fn rewrite_warnings_escape_control_codes() {
        let base = OfferIdentity {
            project_id: "p".into(),
            worktree_id: "w".into(),
            worktree_root: "/repo".into(),
            branch: "main\x1b[2J".into(),
            delivery_ref: "refs/sandyard/yours/main".into(),
            previous_commit: "1".repeat(40),
            tip_commit: "2".repeat(40),
            bundle_bytes: 10,
            shallow_boundary: Vec::new(),
            rewrite: Some(OfferRewrite::Rollback),
            secrets: vec!["\".env\"".to_owned()],
        };
        let offer = SyncOffer {
            project_id: "p".into(),
            worktree_id: "w".into(),
            branch: "main\x1b[2J".into(),
            previous_commit: "1".repeat(40),
            tip_commit: "2".repeat(40),
            bundle_bytes: 10,
            rewrite: Some(OfferRewrite::Rollback),
            secrets: vec!["\".env\"".to_owned()],
        };
        assert_eq!(SyncOffer::from(&base), offer);
        let w1 = base.warning().unwrap();
        let w2 = OfferIdentity {
            rewrite: Some(OfferRewrite::Diverged),
            ..base
        }
        .warning()
        .unwrap();
        assert!(!w1.contains('\x1b') && w1.contains("rolled back") && w1.contains("replacement"));
        assert!(!w2.contains('\x1b') && w2.contains("rewritten") && w2.contains("replacement"));
    }

    #[test]
    fn disk_full_and_size_limit_classifiers_name_the_real_cause() {
        let enospc = SafeGitOutput {
            status_code: 128,
            stdout: Vec::new(),
            stderr: b"fatal: write error: No space left on device\n".to_vec(),
        };
        let no_bundle = SafeGitOutput {
            status_code: 128,
            stdout: Vec::new(),
            stderr: b"fatal: sha1 file '<stdout>' write error. Out of diskspace\n".to_vec(),
        };
        for refusal in [
            git_failure("bundle", &enospc, 4096, false),
            git_failure("bundle", &no_bundle, 4096, false),
            git_failure("index-pack", &enospc, 4096, true),
            io_or_disk_full(Path::new("/tmp/x"))(io::Error::from_raw_os_error(libc::ENOSPC)),
        ] {
            assert_eq!(refusal.kind, RefusalKind::DiskReserveLow);
            assert!(refusal.message.contains("disk is full"), "{refusal}");
            assert!(
                !refusal.message.contains("verification"),
                "must not blame the bundle on full disk: {refusal}"
            );
        }

        let too_big = SafeGitOutput {
            status_code: 128,
            stdout: Vec::new(),
            stderr: b"fatal: write error: File too large\n".to_vec(),
        };
        for pack_check in [false, true] {
            let refusal = git_failure("bundle", &too_big, 4096, pack_check);
            assert_eq!(refusal.kind, RefusalKind::SyncFailed);
            assert!(refusal.message.contains("too large to sync"), "{refusal}");
            let hint = refusal.hint.unwrap();
            assert!(
                hint.contains("`sandyard stop`") && hint.contains("Start the yard again"),
                "{hint}"
            );
        }
    }

    #[test]
    fn verify_bundle_rejects_prerequisites_extra_refs_extra_objects_and_missing_parents() {
        let tmp = tempfile::tempdir_in("target").unwrap();
        let abs_tmp = fs::canonicalize(tmp.path()).unwrap();
        let repo = abs_tmp.join("repo.git");
        fs::create_dir_all(&repo).unwrap();
        own(
            &repo,
            &["init", "-q", "--bare", "--template="],
            Input::Nothing,
        );

        let b1 = write_blob(&repo, b"one\n");
        let t1 = write_single_file_tree(&repo, "a.txt", &b1);
        let first = write_commit(&repo, &t1, &[], "first");

        let b_priv = write_blob(&repo, b"PRIVATE_BRANCH_SECRET\n");
        let t_priv = write_single_file_tree(&repo, "secret.txt", &b_priv);
        let private_tip = write_commit(&repo, &t_priv, &[&first], "private");
        own(
            &repo,
            &["update-ref", "refs/heads/private", &private_tip],
            Input::Nothing,
        );

        let b2 = write_blob(&repo, b"two\n");
        let t2 = write_single_file_tree(&repo, "a.txt", &b2);
        let tip = write_commit(&repo, &t2, &[&first], "second");
        own(
            &repo,
            &["update-ref", "refs/heads/main", &tip],
            Input::Nothing,
        );

        let scratch = abs_tmp.join("scratch");
        ensure_private_dir(&scratch).unwrap();
        let run_verify = |bytes: &[u8], branch: &str, expected_tip: &str, common: &Path| {
            let seq = NEXT_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
            let offer_dir = scratch.join(format!("offer-test-{seq}"));
            fs::create_dir_all(&offer_dir).unwrap();
            let guard = ScratchGuard(offer_dir);
            let mut f = open_bundle_file(&abs_tmp, "candidate.bundle", bytes);
            let meta = CopyMetadata {
                offers: Vec::new(),
                review: None,
                branch: branch.into(),
                base_commit: first.clone(),
                place: RecordedPlace {
                    worktree: abs_tmp.clone(),
                    git_dir: common.to_path_buf(),
                    common_dir: common.to_path_buf(),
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
            verify_bundle(
                &meta,
                expected_tip,
                &mut f,
                bytes.len() as u64,
                &guard.0,
                &|| Ok(()),
            )
        };

        // Baseline valid single-branch bundle passes with empty shallow boundary.
        let valid_path = abs_tmp.join("valid.bundle");
        own(
            &repo,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                valid_path.to_str().unwrap(),
                "refs/heads/main",
            ],
            Input::Nothing,
        );
        let valid = fs::read(&valid_path).unwrap();
        assert!(run_verify(&valid, "main", &tip, &repo).unwrap().is_empty());

        // 1. Pack smuggling `private_tip` objects behind a single-ref `main` header is refused
        // because packed object count exceeds `rev-list --objects --count TIP`!
        let multi_path = abs_tmp.join("multi.bundle");
        own(
            &repo,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                multi_path.to_str().unwrap(),
                "refs/heads/main",
                "refs/heads/private",
            ],
            Input::Nothing,
        );
        let multi_bytes = fs::read(&multi_path).unwrap();
        let multi_pack_offset = multi_bytes.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
        let smuggled = [
            safe_git::BUNDLE_V2,
            format!("\n{tip} refs/heads/main\n\n").as_bytes(),
            &multi_bytes[multi_pack_offset..],
        ]
        .concat();
        let err = run_verify(&smuggled, "main", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("objects, expected"), "{err}");

        // 2. Prerequisite (`-<oid>`) refused.
        let prereq_path = abs_tmp.join("prereq.bundle");
        let range = format!("{first}..refs/heads/main");
        own(
            &repo,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                prereq_path.to_str().unwrap(),
                &range,
            ],
            Input::Nothing,
        );
        let err = run_verify(&fs::read(&prereq_path).unwrap(), "main", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("prerequisites"), "{err}");

        // 3. Multiple references refused.
        let err = run_verify(&multi_bytes, "main", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("more than one reference"), "{err}");

        // 4. Capability `@` line refused.
        let nl = valid.iter().position(|&b| b == b'\n').unwrap() + 1;
        let mut with_cap = Vec::new();
        with_cap.extend_from_slice(&valid[..nl]);
        with_cap.extend_from_slice(b"@object-format=sha1\n");
        with_cap.extend_from_slice(&valid[nl..]);
        let err = run_verify(&with_cap, "main", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);

        // 5. Wrong branch name refused.
        let err = run_verify(&valid, "other", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("does not match expected"), "{err}");

        // 6. Header OID != pinned tip -> `BranchMoved`.
        let err = run_verify(&valid, "main", &first, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::BranchMoved);

        // 7. Forged header claiming an OID absent from the pack (or a blob OID) refused.
        let missing_oid = "1".repeat(40);
        let mut forged = valid.clone();
        forged[nl..nl + 40].copy_from_slice(missing_oid.as_bytes());
        let err = run_verify(&forged, "main", &missing_oid, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(
            err.message.contains("does not contain the pinned commit"),
            "{err}"
        );

        let mut blob_hdr = valid.clone();
        blob_hdr[nl..nl + 40].copy_from_slice(b2.as_bytes());
        let err = run_verify(&blob_hdr, "main", &b2, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(
            err.message.contains("does not contain the pinned commit"),
            "{err}"
        );

        // 8. Missing parent commit without shallow file refused by `--check-self-contained-and-connected`.
        let shallow_repo = abs_tmp.join("shallow.git");
        fs::create_dir_all(&shallow_repo).unwrap();
        own(
            &shallow_repo,
            &["init", "-q", "--bare", "--template="],
            Input::Nothing,
        );
        assert_eq!(write_blob(&shallow_repo, b"two\n"), b2);
        assert_eq!(write_single_file_tree(&shallow_repo, "a.txt", &b2), t2);
        let raw_tip = SafeGit::own(&repo)
            .args(["cat-file", "commit", &tip])
            .read()
            .unwrap();
        assert_eq!(
            own(
                &shallow_repo,
                &["hash-object", "-t", "commit", "-w", "--stdin"],
                Input::Bytes(raw_tip),
            ),
            tip
        );
        fs::write(shallow_repo.join("shallow"), format!("{tip}\n")).unwrap();
        own(
            &shallow_repo,
            &["update-ref", "refs/heads/main", &tip],
            Input::Nothing,
        );
        let shallow_bundle = abs_tmp.join("shallow.bundle");
        own(
            &shallow_repo,
            &[
                "bundle",
                "create",
                "-q",
                "--version=2",
                shallow_bundle.to_str().unwrap(),
                "refs/heads/main",
            ],
            Input::Nothing,
        );
        let shallow_bytes = fs::read(&shallow_bundle).unwrap();
        let err = run_verify(&shallow_bytes, "main", &tip, &repo).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
        assert!(err.message.contains("completeness verification"), "{err}");

        // With the shallow repository's own `shallow` file, verification succeeds and returns
        // `[tip]` as the exact missing-parent shallow boundary!
        let boundary = run_verify(&shallow_bytes, "main", &tip, &shallow_repo).unwrap();
        assert_eq!(boundary, std::slice::from_ref(&tip));

        // Malformed line in `shallow` is refused.
        let bad_shallow = abs_tmp.join("bad-shallow.git");
        fs::create_dir_all(&bad_shallow).unwrap();
        fs::write(bad_shallow.join("shallow"), "--not-an-oid\n").unwrap();
        let err = run_verify(&valid, "main", &tip, &bad_shallow).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SyncFailed);
    }

    /// [`prepare_owner_offer`] lets one preparation run in a process at a time, and refuses the next
    /// one as busy. The tests that call it take turns.
    static ONE_OFFER: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// After a rename of the yard's branch, `git switch` back to its old name would make a new branch
    /// from the remote one of that name, with its old commits, and the next `sync` would deliver them.
    /// So the advice prints no command, as `land` does, and names the commit where the yard last saw
    /// the branch.
    #[test]
    fn a_branch_that_is_gone_gets_no_bare_switch_back() {
        use crate::update::tests::git;
        let dir = tempfile::tempdir_in("target").unwrap();
        let root = dir.path().canonicalize().unwrap();
        let origin = root.join("origin.git");
        git(
            &root,
            &[
                "init",
                "-q",
                "--bare",
                "--template=",
                origin.to_str().unwrap(),
            ],
        );

        let seed = root.join("seed");
        fs::create_dir(&seed).unwrap();
        git(&seed, &["init", "-q", "--template=", "-b", "feat"]);
        fs::write(seed.join("app.txt"), "stale remote\n").unwrap();
        git(&seed, &["add", "."]);
        git(&seed, &["commit", "-qm", "remote commit"]);
        let stale_remote_oid = git(&seed, &["rev-parse", "HEAD"]);
        git(&seed, &["push", "-q", origin.to_str().unwrap(), "feat"]);

        let owner = root.join("owner");
        git(
            &root,
            &[
                "clone",
                "-q",
                "-b",
                "feat",
                origin.to_str().unwrap(),
                owner.to_str().unwrap(),
            ],
        );
        fs::write(owner.join("app.txt"), "owner local work\n").unwrap();
        git(&owner, &["add", "."]);
        git(&owner, &["commit", "-qm", "local commit"]);
        let local_oid = git(&owner, &["rev-parse", "HEAD"]);
        assert_ne!(local_oid, stale_remote_oid);

        let (_paths, running_project, layout, _lock) =
            crate::update::tests::make_yard(&root, &owner);

        // Owner renames branch `feat` -> `feat-v2` and keeps working.
        git(&owner, &["branch", "-m", "feat", "feat-v2"]);
        fs::write(owner.join("app.txt"), "owner renamed branch work\n").unwrap();
        git(&owner, &["add", "."]);
        git(&owner, &["commit", "-qm", "renamed work"]);

        // Prove the real-world harm: running bare `git switch --no-overwrite-ignore feat` silently
        // creates a brand-new local branch `feat` at the stale `origin/feat` commit!
        let probe = root.join("dwim-probe");
        git(
            &root,
            &[
                "clone",
                "-q",
                "-b",
                "feat",
                origin.to_str().unwrap(),
                probe.to_str().unwrap(),
            ],
        );
        git(&probe, &["branch", "-m", "feat", "feat-v2"]);
        git(&probe, &["switch", "--no-overwrite-ignore", "feat"]);
        assert_eq!(git(&probe, &["rev-parse", "HEAD"]), stale_remote_oid);

        let scratch = root.join("sync-scratch");
        let mut bad_hints = Vec::new();
        for (label, requested_branch) in [
            (
                "requested_branch=Some(feat-v2) [line 1068]",
                Some("feat-v2"),
            ),
            ("requested_branch=None [line 1097]", None),
        ] {
            let req = OfferRequest {
                running_project: &running_project,
                requested_project: &running_project,
                requested_branch,
                copy_meta_file: &layout.copy_meta_file,
                scratch_dir: &scratch,
                disk_path: &root,
                disk_reserve_bytes: 1024,
                max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
            };
            let turn = ONE_OFFER.lock().unwrap_or_else(|p| p.into_inner());
            let err = prepare_owner_offer(&req, || Ok(())).unwrap_err();
            drop(turn);
            assert_eq!(err.kind, RefusalKind::BranchMoved, "{label}: {err:?}");
            let hint = err.hint.as_deref().unwrap_or("");
            if hint.contains(&crate::printed::git_here("")) || !hint.contains(&local_oid) {
                bad_hints.push(format!("{label}: msg={:?} hint={:?}", err.message, hint));
            }
        }

        assert!(
            bad_hints.is_empty(),
            "sync printed a command for a gone branch, or not its last commit:\n{}",
            bad_hints.join("\n")
        );
    }

    /// The way back to the yard's branch. When it is gone, nothing is printed that makes or renames a
    /// branch: which branch is the right one, only the person knows. The words name the branch, the
    /// saved base of the yard and the rename back. A tag `refs/heads/NAME` does not count as the branch.
    /// When it is there, the printed command works as it stands, moves no branch, and does not make
    /// the branch from a remote one when it has gone meanwhile. A name that Git does not take in the
    /// command, such as `-` or `-fix`, gets only the sentence.
    #[test]
    fn the_way_back_to_a_branch_makes_and_renames_no_branch() {
        use crate::update::tests::git;
        type Step<'a> = &'a dyn Fn(&Path, &str);
        let away: Step = &|o, _| drop(git(o, &["switch", "-q", "-c", "other"]));
        let renamed: Step = &|o, b| drop(git(o, &["branch", "-m", "--", b, "archive"]));
        let remade: Step = &|o, b| {
            // The reader's case: a new branch of the same name, and then the old one is gone again.
            git(o, &["branch", "-m", "--", b, "archive"]);
            git(o, &["switch", "-q", "-c", "new-feat"]);
            git(o, &["update-ref", &format!("refs/heads/{b}"), "HEAD"]);
            git(o, &["switch", "-q", "archive"]);
            git(o, &["update-ref", "-d", &format!("refs/heads/{b}")]);
        };
        let deleted: Step = &|o, b| {
            git(o, &["switch", "-q", "-c", "other"]);
            git(o, &["update-ref", "-d", &format!("refs/heads/{b}")]);
        };
        let tagged: Step = &|o, b| {
            git(o, &["switch", "-q", "-c", "other"]);
            git(
                o,
                &["update-ref", &format!("refs/tags/refs/heads/{b}"), "HEAD"],
            );
            git(o, &["update-ref", "-d", &format!("refs/heads/{b}")]);
        };
        let cases: [(&str, Step, bool); 5] = [
            ("on another branch", away, true),
            ("renamed", renamed, false),
            ("renamed, made again and gone", remade, false),
            ("deleted", deleted, false),
            ("deleted, with a tag of its full name", tagged, false),
        ];
        for branch in ["feat", "-fix", "-", "summer's"] {
            for (what, step, there) in cases {
                let what = format!("{branch}, {what}");
                let dir = tempfile::tempdir_in("target").unwrap();
                let root = dir.path().canonicalize().unwrap();
                let owner = root.join("owner");
                fs::create_dir(&owner).unwrap();
                git(&owner, &["init", "-q", "--template=", "-b", "main"]);
                git(&owner, &["commit", "-q", "--allow-empty", "-m", "base"]);
                let full = format!("refs/heads/{branch}");
                git(&owner, &["update-ref", &full, "HEAD"]);
                git(&owner, &["symbolic-ref", "HEAD", &full]);
                let base = git(&owner, &["rev-parse", "HEAD"]);
                let (_paths, project, layout, _lock) =
                    crate::update::tests::make_yard(&root, &owner);
                step(&owner, branch);
                let refs = || {
                    git(
                        &owner,
                        &["for-each-ref", "--format=%(refname) %(objectname)"],
                    )
                };
                let before = refs();
                let scratch = root.join("sync-scratch");
                let req = OfferRequest {
                    running_project: &project,
                    requested_project: &project,
                    requested_branch: None,
                    copy_meta_file: &layout.copy_meta_file,
                    scratch_dir: &scratch,
                    disk_path: &root,
                    disk_reserve_bytes: 1024,
                    max_bundle_bytes: MAX_OFFER_BUNDLE_BYTES,
                };
                let turn = ONE_OFFER.lock().unwrap_or_else(|p| p.into_inner());
                let e = prepare_owner_offer(&req, || Ok(())).unwrap_err();
                drop(turn);
                assert_eq!(e.kind, RefusalKind::BranchMoved, "{what}: {e:?}");
                let hint = e.hint.unwrap_or_default();
                let commands: Vec<_> = hint.split('`').skip(1).step_by(2).collect();
                let commands: Vec<_> = commands
                    .into_iter()
                    .filter(|c| c.contains(&crate::printed::git_here("")))
                    .collect();
                assert!(!hint.contains("update-ref"), "{what}: {hint}");
                if !there {
                    assert!(commands.is_empty(), "{what}: {hint}");
                    let saved = format!("The saved base of the yard on it is the commit {base}.");
                    assert!(hint.contains(&saved), "{what}: {hint}");
                    assert!(hint.contains("rename it back"), "{what}: {hint}");
                    continue;
                }
                if branch.starts_with('-') {
                    assert!(commands.is_empty(), "{what}: {hint}");
                    assert!(hint.contains("Go back to the branch"), "{what}: {hint}");
                    continue;
                }
                assert_eq!(commands.len(), 1, "{what}: {hint}");
                let run = |command: &str| {
                    let mut shell = std::process::Command::new("/bin/sh");
                    shell.current_dir(&owner).env_clear().envs([
                        ("PATH", "/usr/bin:/bin"),
                        ("HOME", "/nonexistent"),
                        ("GIT_CONFIG_GLOBAL", "/dev/null"),
                        ("GIT_CONFIG_NOSYSTEM", "1"),
                    ]);
                    shell.args(["-c", command]).output().unwrap()
                };
                let out = run(commands[0]);
                assert!(out.status.success(), "{what}: {}: {out:?}", commands[0]);
                assert_eq!(git(&owner, &["symbolic-ref", "HEAD"]), full, "{what}");
                assert_eq!(refs(), before, "{what}: a branch moved");
                // The branch goes meanwhile, and a remote one has its name: the command makes none.
                git(&owner, &["switch", "-q", "other"]);
                git(&owner, &["update-ref", "-d", &full]);
                let remote = format!("refs/remotes/origin/{branch}");
                git(
                    &owner,
                    &["remote", "add", "origin", owner.to_str().unwrap()],
                );
                git(&owner, &["update-ref", &remote, "HEAD"]);
                let out = run(commands[0]);
                assert!(!out.status.success(), "{what}: {out:?}");
                let made = git(&owner, &["for-each-ref", &full]);
                assert_eq!(made, "", "{what}: the command made the branch");
            }
        }
    }
}
