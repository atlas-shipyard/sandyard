//! The import of the owner's commits inside the yard.
//!
//! The starter passes the bundle on to a process of its own, which has the walls, the user and the
//! limits of the agent, an empty environment, and one connection to the starter. It has nothing
//! that the agent does not have. So the agent can stop it, change its files and lie about the
//! result, and the supervisor never takes "delivered" for more than a report.
//!
//! What the process must not do is harm an agent that only works at the same time:
//! - It never starts Git in the copy. So no hook, no setting and no program of the copy runs. Git
//!   checks the pack in a folder of its own in the temporary space of the yard.
//! - It opens every folder below the copy once, without following a link, works relative to these
//!   open folders, and compares them with the paths again before and after the one step that counts.
//! - Until the supervisor has said "go", the pack and its index have no name in the copy. The
//!   system removes them when the process dies, whatever kills it.
//! - After "go" it takes the lock that Git itself uses for this ref, looks at everything again,
//!   gives the pack its names together with a `.keep` file that holds `git gc` off, and renames the
//!   lock to the ref. That rename publishes the new tip. Before it, every failure takes back exactly
//!   the files that this process made. A journal lets the next import do that after a sudden death.
//!
//! After a sudden death in that short step, the lock of the ref and, in a shallow copy,
//! `.git/shallow.lock` stay until the next delivery begins and takes them back. Until then
//! `git gc` refuses to run in a shallow copy. Every other Git command that needs one of the two
//! locks refuses too.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::escape::escape_untrusted;
use crate::folders::{anchor, child, mkdir, pinned, remove_dir_no_follow};
use crate::frames::MAX_FRAME_DATA;
use crate::printed::{git_here, here};
use crate::safe_git::{BUNDLE_V2, SafeGit};
use crate::sync::{
    DELIVERY_REF_PREFIX, MAX_OFFER_BUNDLE_BYTES, MAX_SHALLOW_BOUNDARY, OfferIdentity,
    validate_branch_name,
};
use crate::terminal::{check, wait, watch};
use crate::types::{
    DeliveryStatus, INSIDE_COPY_DIR, Refusal, RefusalKind, SafeGitOutput, SandyardResult,
};

/// Follows `internal-starter --` when the starter starts this process.
pub(super) const INTERNAL_IMPORT_FLAG: &str = "--sandyard-internal-import";

/// Worker to supervisor: everything is checked, and only the go-ahead is missing.
pub(super) const READY: u8 = b'R';
/// Supervisor to worker: publish now.
pub(super) const GO: u8 = b'G';

const SCRATCH_PREFIX: &str = "sandyard-import-";
/// Below `.git`, only while files of an import have names there.
const JOURNAL: &str = "sandyard-import";
const PACKS: &str = "objects/pack";
const SHALLOW_LOCK: &str = "shallow.lock";
const GIT_TIME_LIMIT: Duration = Duration::from_secs(10 * 60);
const MAX_REF_BYTES: u64 = 4096;
const MAX_SHALLOW_BYTES: u64 = 4 << 20;
const MAX_PACKED_REFS_BYTES: u64 = 256 << 20;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const PACK_HEADER: u64 = 12;

// What crosses the link
// ---------------------------------------------------------------------------

/// What the supervisor tells the yard about one delivery. All of it is the supervisor's word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    /// The copy as the yard sees it.
    pub copy_dir: PathBuf,
    /// Temporary space that ends with the yard.
    pub scratch_root: PathBuf,
    pub branch: String,
    pub tip: String,
    pub bundle_bytes: u64,
    pub shallow_boundary: Vec<String>,
}

impl ImportRequest {
    pub fn new(offer: &OfferIdentity) -> Self {
        Self {
            copy_dir: INSIDE_COPY_DIR.into(),
            scratch_root: "/tmp".into(),
            branch: offer.branch().to_owned(),
            tip: offer.tip_commit().to_owned(),
            bundle_bytes: offer.bundle_bytes(),
            shallow_boundary: offer.shallow_boundary().to_vec(),
        }
    }

    fn validate(&self) -> SandyardResult<()> {
        validate_branch_name(&self.branch)?;
        if !self.copy_dir.is_absolute()
            || !self.scratch_root.is_absolute()
            || !is_commit_id(self.tip.as_bytes())
            || !(1..=MAX_OFFER_BUNDLE_BYTES).contains(&self.bundle_bytes)
            || self.shallow_boundary.len() > MAX_SHALLOW_BOUNDARY
            || !self
                .shallow_boundary
                .iter()
                .all(|c| is_commit_id(c.as_bytes()))
        {
            return Err(invalid("The delivery has an invalid description."));
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> SandyardResult<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|e| invalid(format!("The delivery cannot be described: {e}.")))?;
        if bytes.len() > MAX_FRAME_DATA {
            return Err(invalid("The description of the delivery is too long."));
        }
        Ok(bytes)
    }
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::SyncFailed, message)
}

fn is_commit_id(bytes: &[u8]) -> bool {
    bytes.len() == 40 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// How the new tip relates to what the delivery ref of the copy held before. The yard looks at the
/// copy for that, and not at the list of offers, which can name commits that never arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveredOver {
    Nothing,
    SameTip,
    /// The tip that was there is an ancestor of the new one.
    Ancestor,
    /// The tip that was there is not part of the new history.
    OtherHistory,
}

/// How a delivery ended. Only a fixed code comes from the yard, never a text, a path or a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The starter reports that the ref is published. Nobody outside has checked it.
    Reported(DeliveredOver),
    /// Another Git command holds a lock, or changed the ref or its folders meanwhile.
    Busy,
    /// A link, a symbolic ref, a file in the way, or another format of the refs.
    UnsafePlace,
    /// The copy does not have the boundary of the owner's shallow repository.
    MissingBoundary,
    DiskFull,
    TemporarySpaceFull,
    /// The bundle did not arrive as it was sent.
    DamagedBundle,
    /// `.git/sandyard-import` is there, and no import has written it.
    ForeignJournal,
    /// The process of the last delivery has not ended yet. The starter says this, before the
    /// transfer.
    PreviousEnding,
    /// The yard could not import, and reports that nothing was published.
    Failed,
    /// The supervisor gave up before it said "go".
    Cancelled,
    TimedOut,
    /// The run or the import process ended before "go".
    Lost,
    /// The answer after "go" is missing or makes no sense.
    Unknown,
}

const CODES: [(u8, ImportOutcome); 12] = [
    (b'n', ImportOutcome::Reported(DeliveredOver::Nothing)),
    (b'=', ImportOutcome::Reported(DeliveredOver::SameTip)),
    (b'a', ImportOutcome::Reported(DeliveredOver::Ancestor)),
    (b'o', ImportOutcome::Reported(DeliveredOver::OtherHistory)),
    (b'b', ImportOutcome::Busy),
    (b'p', ImportOutcome::UnsafePlace),
    (b's', ImportOutcome::MissingBoundary),
    (b'd', ImportOutcome::DiskFull),
    (b't', ImportOutcome::TemporarySpaceFull),
    (b'x', ImportOutcome::DamagedBundle),
    (b'j', ImportOutcome::ForeignJournal),
    (b'f', ImportOutcome::Failed),
];
const UNKNOWN: u8 = b'?';

impl ImportOutcome {
    /// `None` for a byte that no import process sends.
    pub(super) fn from_code(code: u8) -> Option<Self> {
        if code == UNKNOWN {
            return Some(Self::Unknown);
        }
        CODES.iter().find(|(c, _)| *c == code).map(|(_, o)| *o)
    }

    fn code(self) -> u8 {
        let known = CODES.iter().find(|(_, o)| *o == self);
        known.map_or(b'f', |(code, _)| *code)
    }

    pub fn status(self) -> DeliveryStatus {
        match self {
            Self::Reported(_) => DeliveryStatus::Reported,
            Self::Unknown => DeliveryStatus::Unknown,
            _ => DeliveryStatus::Failed,
        }
    }

    /// What the owner reads when the delivery was not reported as complete.
    pub fn refusal(self, branch: &str) -> Option<Refusal> {
        let sync = here("sandyard sync");
        let shown = format!(
            "{DELIVERY_REF_PREFIX}{}",
            escape_untrusted(branch.as_bytes(), 300)
        );
        let again = format!("Run `{sync}` again.");
        let (kind, message, hint) = match self {
            Self::Reported(_) => return None,
            Self::Busy => (
                RefusalKind::SyncBusy,
                format!(
                    "Another Git command in the yard is using `{shown}`, so nothing was delivered."
                ),
                format!(
                    "Run `{sync}` again in a moment. If it stays busy, ask the agent to look for a \
                     `.lock` file of a Git command that has ended."
                ),
            ),
            Self::UnsafePlace => (
                RefusalKind::SyncFailed,
                format!(
                    "The place of `{shown}` in the yard's copy is not an ordinary Git ref: there is \
                     a link, a symbolic ref, another file or another format of refs. Nothing was \
                     delivered."
                ),
                format!("Ask the agent to restore it, then run `{sync}` again."),
            ),
            Self::MissingBoundary => (
                RefusalKind::UnsupportedProject,
                "Your repository is shallow, and its history now begins at a commit where the \
                 history of the yard's copy does not begin. Nothing was delivered."
                    .to_owned(),
                format!(
                    "Fetch the full history with `{}`, then run `{sync}` again.",
                    git_here("fetch --unshallow")
                ),
            ),
            Self::DiskFull => (
                RefusalKind::DiskReserveLow,
                "The disk is full, so the commits could not be stored in the yard's copy. Nothing \
                 was delivered."
                    .to_owned(),
                format!("Free space on this disk, then run `{sync}` again."),
            ),
            Self::TemporarySpaceFull => (
                RefusalKind::SyncFailed,
                "The temporary space of the yard is full, so the commits could not be checked \
                 there. Nothing was delivered."
                    .to_owned(),
                format!("Ask the agent to empty `/tmp` in the yard, then run `{sync}` again."),
            ),
            Self::DamagedBundle => (
                RefusalKind::SyncFailed,
                "The commits did not arrive complete in the yard. Nothing was delivered."
                    .to_owned(),
                again,
            ),
            Self::ForeignJournal => (
                RefusalKind::SyncFailed,
                format!(
                    "The yard's copy has a file `.git/{JOURNAL}` that cannot be read, or that no \
                     delivery of commits has written. Nothing was delivered."
                ),
                format!(
                    "Ask the agent to make `.git/{JOURNAL}` in the copy readable for itself, or to \
                     move it away if it made the file. Then run `{sync}` again."
                ),
            ),
            Self::PreviousEnding => (
                RefusalKind::SyncBusy,
                "The last delivery to this yard is still ending, so nothing was delivered."
                    .to_owned(),
                format!("Run `{sync}` again in a few seconds."),
            ),
            Self::Failed => (
                RefusalKind::SyncFailed,
                "The yard could not import the commits. Nothing was delivered.".to_owned(),
                again,
            ),
            Self::Cancelled => (
                RefusalKind::SyncFailed,
                "The delivery was cancelled before it took effect.".to_owned(),
                again,
            ),
            Self::TimedOut => (
                RefusalKind::SyncFailed,
                "The yard did not take the commits in time. Nothing was delivered.".to_owned(),
                again,
            ),
            Self::Lost => (
                RefusalKind::SyncFailed,
                "The yard or its import ended before the delivery took effect.".to_owned(),
                format!("Run `{sync}` again. If the yard has stopped: {START_AGAIN}"),
            ),
            Self::Unknown => (
                RefusalKind::SyncFailed,
                format!(
                    "The yard did not confirm the delivery. `{shown}` may hold the new commits or \
                     the ones from before."
                ),
                format!(
                    "Run `{sync}` again. Delivering the same commits twice does no harm. If the yard \
                     has stopped: {START_AGAIN}"
                ),
            ),
        };
        Some(Refusal::new(kind, message).with_hint(hint))
    }
}

// The process
// ---------------------------------------------------------------------------

type Step<T> = Result<T, ImportOutcome>;

/// Reads one delivery from the connection on descriptor 0 and answers with one code.
pub(super) fn run_import_process() -> SandyardResult<i32> {
    // SAFETY: `PR_SET_DUMPABLE` takes plain integer arguments and dereferences no pointers.
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })
        .map_err(|e| invalid(format!("Cannot close the memory of the import: {e}.")))?;
    // SAFETY: the caller has checked that 0 is a connection. Nothing else here uses it.
    let mut socket = unsafe { UnixStream::from_raw_fd(0) };
    let outcome = import(&mut socket);
    let code = match outcome {
        Ok(over) => ImportOutcome::Reported(over).code(),
        Err(ImportOutcome::Unknown) => UNKNOWN,
        Err(failure) => failure.code(),
    };
    // The starter may be gone, and then nobody needs the answer.
    let _ = socket.write_all(&[code]);
    Ok(0)
}

fn import(socket: &mut UnixStream) -> Step<DeliveredOver> {
    let request = read_request(socket)?;
    let copy = CopyFolders::open(&request.copy_dir)?;
    copy.clear_leftovers()?;
    copy.check_boundary(&request.shallow_boundary)?;
    let target = Target::new(&request.branch);
    let before = copy.current(&target)?;

    let pack = receive_pack(socket, &request, &copy)?;
    let scratch = Scratch::new(&request.scratch_root)?;
    let cancelled = || match hung_up(socket) {
        true => Err(invalid("The delivery was cancelled.")),
        false => Ok(()),
    };
    let checked = scratch.check_pack(&request, &pack, &cancelled, before.as_deref())?;
    let index = copy.nameless(&copy.packs, 0o444)?;
    copy_all(checked.index, &index)?;
    drop(scratch);

    socket.write_all(&[READY]).map_err(|_| LOST)?;
    let mut go = [0u8];
    socket.read_exact(&mut go).map_err(|_| LOST)?;
    if go != [GO] {
        return Err(ImportOutcome::Failed);
    }
    copy.publish(&target, &request, before.as_deref(), &pack, &index, &|| {
        hung_up(socket)
    })?;
    Ok(checked.over)
}

/// The next step when the yard has stopped.
pub(super) const START_AGAIN: &str = "Start the yard again with the same `sandyard run` command as \
    before. The start brings your commits into its copy, or says what is in the way.";

/// The supervisor has let go, so this answer only ends the process.
const LOST: ImportOutcome = ImportOutcome::Failed;

fn read_request(socket: &mut UnixStream) -> Step<ImportRequest> {
    let mut length = [0u8; 4];
    socket.read_exact(&mut length).map_err(|_| LOST)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME_DATA {
        return Err(ImportOutcome::Failed);
    }
    let mut bytes = vec![0u8; length];
    socket.read_exact(&mut bytes).map_err(|_| LOST)?;
    let request: ImportRequest =
        serde_json::from_slice(&bytes).map_err(|_| ImportOutcome::Failed)?;
    request.validate().map_err(|_| ImportOutcome::Failed)?;
    Ok(request)
}

/// Nothing may come between the end of the bundle and "go", so anything to read is the end.
fn hung_up(socket: &UnixStream) -> bool {
    let mut files = [watch(Some(&socket.as_fd()), libc::POLLIN | libc::POLLRDHUP)];
    wait(&mut files, Some(Duration::ZERO), None).is_err() || files[0].revents != 0
}

/// Takes exactly the announced bytes: the one line of the header that the offer allows, and a pack.
fn receive_pack(
    socket: &mut UnixStream,
    request: &ImportRequest,
    copy: &CopyFolders,
) -> Step<File> {
    let mut expected = BUNDLE_V2.to_vec();
    expected.extend(format!("\n{} refs/heads/{}\n\n", request.tip, request.branch).bytes());
    let pack_bytes = request
        .bundle_bytes
        .checked_sub(expected.len() as u64)
        .filter(|&n| n > PACK_HEADER)
        .ok_or(ImportOutcome::DamagedBundle)?;
    let mut header = vec![0u8; expected.len()];
    socket.read_exact(&mut header).map_err(|_| LOST)?;
    if header != expected {
        return Err(ImportOutcome::DamagedBundle);
    }
    let mut pack = copy.nameless(&copy.packs, 0o444)?;
    let mut left = pack_bytes;
    let mut buffer = vec![0u8; MAX_FRAME_DATA];
    while left > 0 {
        let want = left.min(buffer.len() as u64) as usize;
        let got = match socket.read(&mut buffer[..want]) {
            Ok(0) => return Err(LOST),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(LOST),
        };
        pack.write_all(&buffer[..got]).map_err(on_disk)?;
        left -= got as u64;
    }
    // A full disk shows here at the latest, and not after the go-ahead.
    pack.sync_all().map_err(on_disk)?;
    Ok(pack)
}

fn copy_all(mut from: File, mut to: &File) -> Step<()> {
    io::copy(&mut from, &mut to).map_err(on_disk)?;
    to.sync_all().map_err(on_disk)
}

/// Errors of steps in the copy.
fn on_disk(e: io::Error) -> ImportOutcome {
    match e.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => ImportOutcome::DiskFull,
        Some(libc::ELOOP | libc::ENOTDIR | libc::EXDEV | libc::EISDIR | libc::ENOTEMPTY) => {
            ImportOutcome::UnsafePlace
        }
        // A folder went away, or somebody was faster with the same name.
        Some(libc::ENOENT | libc::EEXIST | libc::EAGAIN) => ImportOutcome::Busy,
        _ => ImportOutcome::Failed,
    }
}

// The check outside the copy
// ---------------------------------------------------------------------------

/// A bare repository in the temporary space. It holds only a link to the open pack. The agent can
/// write there as everywhere in the yard. What Git runs because of that has the agent's rights.
struct Scratch {
    path: PathBuf,
    dir: File,
}

struct CheckedPack {
    index: File,
    over: DeliveredOver,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = remove_dir_no_follow(&self.path);
    }
}

impl Scratch {
    fn new(root: &Path) -> Step<Self> {
        let full = in_scratch;
        remove_old_scratch(root);
        let path = root.join(format!("{SCRATCH_PREFIX}{}", random_name()?));
        DirBuilder::new().mode(0o700).create(&path).map_err(full)?;
        let opened = anchor(root)
            .map_err(|_| ImportOutcome::Failed)
            .and_then(|root| child(&root, Path::new(path.file_name().unwrap())).map_err(full));
        let scratch = match opened {
            Ok(dir) => Self { path, dir },
            Err(failure) => {
                let _ = fs::remove_dir(&path);
                return Err(failure);
            }
        };
        for folder in ["refs", "objects", PACKS] {
            mkdir(&scratch.dir, Path::new(folder)).map_err(full)?;
        }
        scratch.write("HEAD", "ref: refs/heads/none\n")?;
        Ok(scratch)
    }

    /// Never through a link that somebody has put there.
    fn write(&self, name: &str, text: &str) -> Step<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(pinned(&self.dir).join(name))
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(in_scratch)
    }

    /// Proves that the pack holds the tip, its whole history up to the boundary, and nothing else.
    fn check_pack(
        &self,
        request: &ImportRequest,
        pack: &File,
        cancelled: &dyn Fn() -> SandyardResult<()>,
        before: Option<&str>,
    ) -> Step<CheckedPack> {
        let mut head = [0u8; PACK_HEADER as usize];
        pack.read_exact_at(&mut head, 0)
            .map_err(|_| ImportOutcome::DamagedBundle)?;
        if &head[..4] != b"PACK" {
            return Err(ImportOutcome::DamagedBundle);
        }
        let packed = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);

        let boundary: String = request
            .shallow_boundary
            .iter()
            .map(|c| format!("{c}\n"))
            .collect();
        let here = pinned(&self.dir);
        if !boundary.is_empty() {
            self.write("shallow", &boundary)?;
        }
        // Git opens the pack through the same open file, also while it has no name.
        let readable = File::open(pinned(pack)).map_err(|_| ImportOutcome::Failed)?;
        for file in [&self.dir, &readable] {
            stay_open(file).map_err(|_| ImportOutcome::Failed)?;
        }
        let named = here.join(PACKS).join("pack-offer.pack");
        std::os::unix::fs::symlink(pinned(&readable), &named).map_err(in_scratch)?;

        let git = |args: &[&OsStr]| -> Step<SafeGitOutput> {
            SafeGit::own(&here)
                .check(cancelled)
                .setting("core.bigFileThreshold", "16m")
                .setting("pack.threads", "1")
                .time_limit(GIT_TIME_LIMIT)
                .args(args)
                .run()
                .map_err(|_| ImportOutcome::Failed)
        };
        let words = |args: &[&str]| {
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            git(&args)
        };
        let must = |out: SafeGitOutput| match out.status_code {
            0 => Ok(out.stdout),
            _ if no_space(&out.stderr) => Err(ImportOutcome::TemporarySpaceFull),
            _ => Err(ImportOutcome::DamagedBundle),
        };
        must(git(&[
            OsStr::new("index-pack"),
            OsStr::new("--no-rev-index"),
            OsStr::new("--check-self-contained-and-connected"),
            named.as_os_str(),
        ])?)?;
        let counted = must(words(&[
            "rev-list",
            "--objects",
            "--count",
            &request.tip,
            "--",
        ])?)?;
        if counted.trim_ascii() != packed.to_string().as_bytes() {
            return Err(ImportOutcome::DamagedBundle);
        }
        let over = match before {
            None => DeliveredOver::Nothing,
            Some(old) if old == request.tip => DeliveredOver::SameTip,
            Some(old) => {
                // The pack has the whole history, so a commit that Git does not find here is not
                // part of it.
                let only_old = ["rev-list", "--count", "--max-count=1", old, "--not"];
                let out = words(&[&only_old[..], &[&request.tip, "--"]].concat())?;
                match (out.status_code, out.stdout.trim_ascii()) {
                    (0, b"0") => DeliveredOver::Ancestor,
                    _ => DeliveredOver::OtherHistory,
                }
            }
        };
        let index = child(&self.dir, &Path::new(PACKS).join("pack-offer.idx"))
            .and_then(|f| regular(&f))
            .map_err(in_scratch)?;
        Ok(CheckedPack { index, over })
    }
}

/// Only one import runs in a yard, so a folder with the exact name of one is from a killed one.
/// Everything else with a similar name belongs to the agent.
fn remove_old_scratch(root: &Path) {
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let random = name.as_bytes().strip_prefix(SCRATCH_PREFIX.as_bytes());
        // The type of the entry itself, so a link to a folder does not count.
        if random.is_some_and(is_commit_id) && entry.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = remove_dir_no_follow(&entry.path());
        }
    }
}

fn in_scratch(e: io::Error) -> ImportOutcome {
    match e.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => ImportOutcome::TemporarySpaceFull,
        _ => ImportOutcome::Failed,
    }
}

fn no_space(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    text.contains("no space left on device") || text.contains("out of diskspace")
}

/// Lets the programs that this process starts use the open file, through `/proc/self/fd`.
fn stay_open(file: &File) -> io::Result<()> {
    // SAFETY: `F_SETFD` takes a plain integer on an open descriptor.
    check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) }).map(drop)
}

/// Opens a file for reading that was found without following a link. Anything but a regular file
/// could hold the process up.
fn regular(found: &File) -> io::Result<File> {
    if !found.metadata()?.is_file() {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    File::open(pinned(found))
}

/// 40 hex digits, as many as a commit has.
fn random_name() -> Step<String> {
    let mut random = [0u8; 20];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| ImportOutcome::Failed)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

// The copy
// ---------------------------------------------------------------------------

/// The delivery ref of one branch, as a folder below `.git` and a file in it.
struct Target {
    full: String,
    folder: PathBuf,
    leaf: String,
}

impl Target {
    fn new(branch: &str) -> Self {
        let full = format!("{DELIVERY_REF_PREFIX}{branch}");
        let (folder, leaf) = full.rsplit_once('/').expect("the prefix has a slash");
        let (folder, leaf) = (PathBuf::from(folder), leaf.to_owned());
        Self { full, folder, leaf }
    }

    fn lock(&self) -> PathBuf {
        format!("{}.lock", self.full).into()
    }
}

/// A file that this process made, with what identifies it: nobody else's file has both numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Made {
    /// Below `.git`.
    path: PathBuf,
    inode: u64,
    born: u128,
}

impl Made {
    fn new(path: PathBuf, file: &File) -> Step<Self> {
        let (inode, born) = identity(&file.metadata().map_err(on_disk)?);
        Ok(Self { path, inode, born })
    }

    /// The journal lies in a folder of the agent, so only these places count in it.
    fn is_expected(&self) -> bool {
        // `Path` compares part by part and knows nothing about `..`, so that comes first. An
        // absolute path has an empty first part.
        let path = self.path.as_os_str().as_bytes();
        let ordinary = path
            .split(|&b| b == b'/')
            .all(|part| !matches!(part, b"" | b"." | b".."));
        let known =
            self.path == Path::new(SHALLOW_LOCK) || self.is_ref_lock() || self.is_in_packs();
        ordinary && known
    }

    fn is_ref_lock(&self) -> bool {
        self.path.starts_with(DELIVERY_REF_PREFIX)
            && self.path.as_os_str().as_bytes().ends_with(b".lock")
    }

    fn is_in_packs(&self) -> bool {
        self.path.parent() == Some(Path::new(PACKS))
    }

    /// What the published ref needs.
    fn is_content(&self) -> bool {
        self.is_in_packs() && self.path.extension() != Some(OsStr::new("keep"))
    }

    fn name(&self) -> &Path {
        Path::new(self.path.file_name().unwrap_or_default())
    }

    fn folder(&self, git: &File) -> Option<File> {
        match self.path.parent() {
            Some(folder) if folder != Path::new("") => child(git, folder).ok(),
            _ => git.try_clone().ok(),
        }
    }

    /// Whether this very file still has its name in the folder.
    fn is_in(&self, folder: &File) -> bool {
        child(folder, self.name())
            .and_then(|found| found.metadata())
            .is_ok_and(|m| identity(&m) == (self.inode, self.born))
    }

    fn remove_from(&self, folder: &File) {
        if self.is_in(folder) {
            let _ = fs::remove_file(pinned(folder).join(self.name()));
        }
    }
}

/// The number of a file, which a later file can get again, and the time when it was made.
fn identity(m: &Metadata) -> (u64, u128) {
    let born = m.created().ok();
    let born = born.and_then(|time| time.duration_since(UNIX_EPOCH).ok());
    (m.ino(), born.map_or(0, |time| time.as_nanos()))
}

fn same_folder(a: &File, b: &File) -> bool {
    let place = |f: &File| f.metadata().map(|m| (m.dev(), m.ino())).ok();
    place(a).is_some() && place(a) == place(b)
}

/// Only the original, idle copy still has the file numbers in the journal. Let the offline
/// merge remove these locks from its duplicate. Leave every pack for Git, even an unused one.
pub(crate) fn import_locks(copy: &File) -> Vec<PathBuf> {
    let Ok(git) = child(copy, Path::new(".git")) else {
        return vec![];
    };
    let Ok(Some(made)) = CopyFolders::journal(&git) else {
        return vec![];
    };
    made.into_iter()
        .filter(|file| !file.is_content())
        .filter(|file| file.folder(&git).is_some_and(|dir| file.is_in(&dir)))
        .map(|file| Path::new(".git").join(file.path))
        .collect()
}

/// The folders of the copy, opened once and without following a link.
struct CopyFolders {
    path: PathBuf,
    git: File,
    packs: File,
}

impl CopyFolders {
    fn open(copy: &Path) -> Step<Self> {
        let git = Self::git_folder(copy)?;
        // Git keeps its refs there instead of in files when the copy was converted.
        match child(&git, Path::new("reftable")) {
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            _ => return Err(ImportOutcome::UnsafePlace),
        }
        let (packs, _) = open_folders(&git, Path::new(PACKS))?;
        Ok(Self {
            path: copy.to_owned(),
            git,
            packs,
        })
    }

    fn git_folder(copy: &Path) -> Step<File> {
        // In a yard it is a mount of its own, so that nobody renames it. Only this step may go into
        // another mount.
        anchor(&copy.join(".git")).map_err(|_| ImportOutcome::UnsafePlace)
    }

    /// A new file in `folder` without a name. It goes away with the last open handle.
    fn nameless(&self, folder: &File, mode: u32) -> Step<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_TMPFILE)
            .mode(mode)
            .open(pinned(folder))
            .map_err(|e| match e.raw_os_error() {
                // Git removes the empty folder of a ref when it packs the ref. Every other step in
                // a removed folder says `ENOENT`, but this one says `EPERM` on ext4.
                Some(libc::EPERM) if folder.metadata().is_ok_and(|m| m.nlink() == 0) => {
                    ImportOutcome::Busy
                }
                _ => on_disk(e),
            })
    }

    fn small_file(&self, folder: &File, mode: u32, text: &str) -> Step<File> {
        let mut file = self.nameless(folder, mode)?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(on_disk)?;
        Ok(file)
    }

    /// The commit that the ref names now, loose or packed.
    fn current(&self, target: &Target) -> Step<Option<String>> {
        let mut folder = Some(self.git.try_clone().map_err(on_disk)?);
        for part in &target.folder {
            let Some(parent) = folder else { break };
            folder = found(child(&parent, Path::new(part)))?;
            if let Some(found) = &folder
                && !found.metadata().map_err(on_disk)?.is_dir()
            {
                return Err(ImportOutcome::UnsafePlace);
            }
        }
        // Git writes the packed list before it removes a loose file. So this order misses nothing.
        if let Some(folder) = folder
            && let Some(loose) = found(child(&folder, Path::new(&target.leaf)))?
        {
            let mut text = Vec::new();
            regular(&loose)
                .and_then(|f| f.take(MAX_REF_BYTES).read_to_end(&mut text))
                .map_err(on_disk)?;
            // This also refuses `ref: refs/heads/...`.
            let id = text.trim_ascii_end();
            return match is_commit_id(id) {
                true => Ok(Some(String::from_utf8_lossy(id).into_owned())),
                false => Err(ImportOutcome::UnsafePlace),
            };
        }
        self.packed(target)
    }

    fn packed(&self, target: &Target) -> Step<Option<String>> {
        let Some(list) = found(child(&self.git, Path::new("packed-refs")))? else {
            return Ok(None);
        };
        let list = regular(&list).map_err(on_disk)?;
        let (mut value, full) = (None, target.full.as_bytes());
        let below = |long: &[u8], short: &[u8]| {
            long.strip_prefix(short)
                .is_some_and(|rest| rest.first() == Some(&b'/'))
        };
        for line in BufReader::new(list.take(MAX_PACKED_REFS_BYTES)).split(b'\n') {
            let line = line.map_err(on_disk)?;
            if line.len() < 42 || matches!(line[0], b'#' | b'^') {
                continue;
            }
            let (id, name) = (&line[..40], &line[41..]);
            if name == full {
                if !is_commit_id(id) {
                    return Err(ImportOutcome::UnsafePlace);
                }
                value = Some(String::from_utf8_lossy(id).into_owned());
            } else if below(name, full) || below(full, name) {
                // Git allows no ref below another one.
                return Err(ImportOutcome::UnsafePlace);
            }
        }
        Ok(value)
    }

    /// Without its parents, a commit is only whole for Git in the copy when the copy's own list
    /// says that history begins there.
    fn check_boundary(&self, boundary: &[String]) -> Step<()> {
        if boundary.is_empty() {
            return Ok(());
        }
        let Some(list) = found(child(&self.git, Path::new("shallow")))? else {
            return Err(ImportOutcome::MissingBoundary);
        };
        let mut text = Vec::new();
        regular(&list)
            .and_then(|f| f.take(MAX_SHALLOW_BYTES).read_to_end(&mut text))
            .map_err(on_disk)?;
        let known: std::collections::HashSet<&[u8]> = text
            .split(|&b| b == b'\n')
            .map(<[u8]>::trim_ascii)
            .collect();
        match boundary.iter().all(|c| known.contains(c.as_bytes())) {
            true => Ok(()),
            false => Err(ImportOutcome::MissingBoundary),
        }
    }

    fn journal(git: &File) -> Step<Option<Vec<Made>>> {
        // Something that no import has written is not ours to delete.
        let foreign = |_| ImportOutcome::ForeignJournal;
        let journal = match child(git, Path::new(JOURNAL)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            journal => journal.map_err(foreign)?,
        };
        let mut text = Vec::new();
        regular(&journal)
            .and_then(|f| f.take(MAX_JOURNAL_BYTES).read_to_end(&mut text))
            .map_err(foreign)?;
        let made: Vec<Made> =
            serde_json::from_slice(&text).map_err(|_| ImportOutcome::ForeignJournal)?;
        if !made.iter().all(Made::is_expected) {
            return Err(ImportOutcome::ForeignJournal);
        }
        Ok(Some(made))
    }

    /// Removes what an import left behind that died between its first name and its end.
    fn clear_leftovers(&self) -> Step<()> {
        let Some(made) = Self::journal(&self.git)? else {
            return Ok(());
        };
        // While the lock has its name, the rename has not happened. Without the lock it may have,
        // and then the ref needs the pack. An unused pack does no harm: `git gc` removes it.
        let in_place: Vec<_> = made
            .iter()
            .filter_map(|file| Some((file, file.folder(&self.git)?)))
            .filter(|(file, folder)| file.is_in(folder))
            .collect();
        let unpublished = in_place.iter().any(|(file, _)| file.is_ref_lock());
        for (file, folder) in in_place.iter().rev() {
            if unpublished || !file.is_content() {
                file.remove_from(folder);
            }
        }
        fs::remove_file(pinned(&self.git).join(JOURNAL)).map_err(on_disk)
    }

    /// Whether the paths of the copy still lead to the opened Git folder and packs.
    fn still_there(&self) -> bool {
        Self::git_folder(&self.path).is_ok_and(|git| {
            same_folder(&git, &self.git)
                && child(&git, Path::new(PACKS)).is_ok_and(|now| same_folder(&now, &self.packs))
        })
    }

    /// The steps after the go-ahead.
    fn publish(
        &self,
        target: &Target,
        request: &ImportRequest,
        before: Option<&str>,
        pack: &File,
        index: &File,
        hung_up: &dyn Fn() -> bool,
    ) -> Step<()> {
        if before == Some(request.tip.as_str()) {
            // The ref holds this commit, so Git keeps its history, and the new pack with the same
            // content goes away without a name.
            let same = self.current(target)?.as_deref() == before && self.still_there();
            return match same && !hung_up() {
                true => Ok(()),
                false => Err(ImportOutcome::Busy),
            };
        }
        let (refs, new_folders) = open_folders(&self.git, &target.folder)?;
        let result = self.publish_in(&refs, target, request, before, pack, index, hung_up);
        if result.is_err() {
            // Only the empty ones go.
            for folder in new_folders.iter().rev() {
                let _ = fs::remove_dir(pinned(&self.git).join(folder));
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_in(
        &self,
        refs: &File,
        target: &Target,
        request: &ImportRequest,
        before: Option<&str>,
        pack: &File,
        index: &File,
        hung_up: &dyn Fn() -> bool,
    ) -> Step<()> {
        let lock = self.small_file(refs, 0o644, &format!("{}\n", request.tip))?;
        let keep = self.small_file(&self.packs, 0o600, "sandyard import\n")?;
        let shallow_lock = match request.shallow_boundary.is_empty() {
            true => None,
            false => Some(self.small_file(&self.git, 0o600, "")?),
        };
        let name = format!("{PACKS}/pack-{}", random_name()?);
        // Git finds a pack through its index, so the index comes last.
        let mut files: Vec<(PathBuf, &File, &File)> = Vec::new();
        if let Some(file) = &shallow_lock {
            files.push((SHALLOW_LOCK.into(), &self.git, file));
        }
        files.push((target.lock(), refs, &lock));
        files.push((format!("{name}.keep").into(), &self.packs, &keep));
        files.push((format!("{name}.pack").into(), &self.packs, pack));
        files.push((format!("{name}.idx").into(), &self.packs, index));
        let made = files
            .iter()
            .map(|(path, _, file)| Made::new(path.clone(), file))
            .collect::<Step<Vec<_>>>()?;

        let text = serde_json::to_string(&made).map_err(|_| ImportOutcome::Failed)?;
        let journal = self.small_file(&self.git, 0o600, &text)?;
        let journal_made = Made::new(JOURNAL.into(), &journal)?;
        give_name(&journal, &self.git, OsStr::new(JOURNAL)).map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => ImportOutcome::ForeignJournal,
            _ => on_disk(e),
        })?;

        let lock_name = target.lock();
        let lock_name = lock_name.file_name().expect("a file name");
        let before_the_rename = || -> Step<()> {
            // The journal has to be there before anything that it names.
            sync_folder(&self.git)?;
            let (contents, locks): (Vec<_>, Vec<_>) =
                files.iter().partition(|(path, ..)| path.starts_with(PACKS));
            for (path, folder, file) in locks {
                give_name(file, folder, path.file_name().expect("a file name")).map_err(on_disk)?;
            }
            // Git respects the locks from here on, so what is true now stays true.
            if self.current(target)?.as_deref() != before {
                return Err(ImportOutcome::Busy);
            }
            self.check_boundary(&request.shallow_boundary)?;
            let in_place = || {
                self.still_there()
                    && child(&self.git, &target.folder).is_ok_and(|now| same_folder(&now, refs))
            };
            if !in_place() {
                return Err(ImportOutcome::Busy);
            }
            for (path, folder, file) in contents {
                give_name(file, folder, path.file_name().expect("a file name")).map_err(on_disk)?;
            }
            sync_folder(&self.packs)?;
            if !in_place() {
                return Err(ImportOutcome::Busy);
            }
            if hung_up() {
                return Err(LOST);
            }
            let folder = pinned(refs);
            fs::rename(folder.join(lock_name), folder.join(&target.leaf)).map_err(on_disk)
        };
        let renamed = before_the_rename();
        // Before the journal goes: without it, nobody would take back a lock that a power cut
        // brings back.
        let synced = renamed.is_ok() && sync_folder(refs).is_ok();
        // In the opened folders, because a path can lead elsewhere by now.
        for (file, (_, folder, _)) in made.iter().zip(&files).rev() {
            if renamed.is_err() || !file.is_content() {
                file.remove_from(folder);
            }
        }
        journal_made.remove_from(&self.git);
        renamed?;

        // From here on nothing can be taken back, only reported. The ref may already be in Git's
        // packed list, and its folder gone.
        let published = synced
            && self.still_there()
            && self
                .current(target)
                .is_ok_and(|now| now.as_deref() == Some(request.tip.as_str()));
        match published {
            true => Ok(()),
            false => Err(ImportOutcome::Unknown),
        }
    }
}

/// Nothing there is an answer, everything else that is wrong is a failure.
fn found(result: io::Result<File>) -> Step<Option<File>> {
    match result {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(on_disk(e)),
    }
}

/// Goes down from `.git` without following a link, and makes what is missing. Returns the last
/// folder, and the paths of the new ones.
fn open_folders(git: &File, path: &Path) -> Step<(File, Vec<PathBuf>)> {
    let mut folder = git.try_clone().map_err(on_disk)?;
    let (mut new, mut so_far) = (Vec::new(), PathBuf::new());
    for part in path {
        let part = Path::new(part);
        so_far.push(part);
        let next = match found(child(&folder, part))? {
            Some(next) => next,
            None => {
                match fs::create_dir(pinned(&folder).join(part)) {
                    Ok(()) => new.push(so_far.clone()),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(on_disk(e)),
                }
                child(&folder, part).map_err(on_disk)?
            }
        };
        if !next.metadata().map_err(on_disk)?.is_dir() {
            return Err(ImportOutcome::UnsafePlace);
        }
        folder = next;
    }
    Ok((folder, new))
}

/// Gives a nameless file its name, and fails when the name is taken.
fn give_name(file: &File, folder: &File, name: &OsStr) -> io::Result<()> {
    let c_text = |bytes: &[u8]| std::ffi::CString::new(bytes).map_err(io::Error::from);
    let from = c_text(pinned(file).as_os_str().as_bytes())?;
    let name = c_text(name.as_bytes())?;
    // SAFETY: both texts end with a zero byte and live through the call, and `folder` is open.
    check(unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            from.as_ptr(),
            folder.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    })
    .map(drop)
}

fn sync_folder(folder: &File) -> Step<()> {
    File::open(pinned(folder))
        .and_then(|f| f.sync_all())
        .map_err(on_disk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_that_git_has_just_removed_is_busy_and_no_failure() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let base = dir.path().canonicalize().unwrap();
        fs::create_dir_all(base.join(".git/refs/sandyard/yours")).unwrap();
        let copy = CopyFolders::open(&base).unwrap();
        let refs = child(&copy.git, Path::new("refs/sandyard/yours")).unwrap();
        copy.small_file(&refs, 0o644, "tip").unwrap();
        fs::remove_dir(pinned(&copy.git).join("refs/sandyard/yours")).unwrap();
        // Not every file system refuses a file without a name there. Giving it a name fails
        // everywhere.
        let written = copy.small_file(&refs, 0o644, "tip");
        let end = written
            .and_then(|file| give_name(&file, &refs, OsStr::new("main.lock")).map_err(on_disk));
        assert_eq!(end, Err(ImportOutcome::Busy));
    }

    #[test]
    fn an_unknown_end_names_the_next_step_for_a_stopped_yard_too() {
        let outcomes = [
            ImportOutcome::Reported(DeliveredOver::Nothing),
            ImportOutcome::Reported(DeliveredOver::SameTip),
            ImportOutcome::Reported(DeliveredOver::Ancestor),
            ImportOutcome::Reported(DeliveredOver::OtherHistory),
            ImportOutcome::Busy,
            ImportOutcome::UnsafePlace,
            ImportOutcome::MissingBoundary,
            ImportOutcome::DiskFull,
            ImportOutcome::TemporarySpaceFull,
            ImportOutcome::DamagedBundle,
            ImportOutcome::ForeignJournal,
            ImportOutcome::PreviousEnding,
            ImportOutcome::Failed,
            ImportOutcome::Cancelled,
            ImportOutcome::TimedOut,
            ImportOutcome::Lost,
            ImportOutcome::Unknown,
        ];
        let stopped = format!("If the yard has stopped: {START_AGAIN}");
        for outcome in outcomes {
            let hint = outcome.refusal("main").and_then(|refusal| refusal.hint);
            match outcome {
                ImportOutcome::Lost | ImportOutcome::Unknown => {
                    assert!(
                        hint.as_deref().unwrap().contains(&stopped),
                        "{outcome:?}: {hint:?}"
                    );
                }
                _ => {
                    assert!(
                        hint.as_deref().is_none_or(|hint| !hint.contains(&stopped)),
                        "{outcome:?}: {hint:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn missing_boundary_hint_names_the_project_when_set() {
        let plain = crate::printed::without_project(|| {
            ImportOutcome::MissingBoundary.refusal("main").unwrap().hint
        });
        let plain = plain.unwrap();
        assert!(plain.contains("`git fetch --unshallow`"), "{plain}");
        let other = Path::new("/tmp/other project");
        let named = crate::printed::in_project_path(other, || {
            ImportOutcome::MissingBoundary.refusal("main").unwrap().hint
        });
        let named = named.unwrap();
        let expected = "`git -C '/tmp/other project' fetch --unshallow`";
        assert!(named.contains(expected), "{named}");
    }

    #[test]
    fn a_scratch_file_is_never_written_through_a_link() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "mine").unwrap();
        let scratch = Scratch::new(&dir.path().canonicalize().unwrap()).unwrap();
        for name in ["HEAD", "shallow"] {
            let file = scratch.path.join(name);
            let _ = fs::remove_file(&file);
            std::os::unix::fs::symlink(&outside, &file).unwrap();
            assert_eq!(scratch.write(name, "new"), Err(ImportOutcome::Failed));
            assert_eq!(fs::read(&outside).unwrap(), b"mine");
            fs::remove_file(&file).unwrap();
            scratch.write(name, "new").unwrap();
            assert_eq!(fs::read(&file).unwrap(), b"new");
        }
    }
}
