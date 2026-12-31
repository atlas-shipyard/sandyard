//! nono 0.83.0: the checked program, Sandyard's own profile, the command line and the record.
//!
//! Sandyard never downloads nono. Nothing but the pinned file starts: every function here that
//! starts nono takes the open file that was measured, and not a path.

use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::de::IgnoredAny;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::doorway::programs_dir;
use crate::filter::{REQUEST_TIMEOUT, TOO_MANY, UNCLEAR_REQUEST};
use crate::folders::{
    anchor, at, child, ensure_private_dir, only_ours, pinned, refuse, remove_dir_no_follow, trusted,
};
use crate::nono_words::{AFTER_PROFILE, BEFORE_PROFILE, PROGRAM, TO_THE_FILTER};
use crate::routes::is_route_name;
use crate::rules::validate_server_target;
use crate::socket_wall::{SocketWall, WhyBlocked};
use crate::types::{
    CheckedFile, ConnectionDecision, EffectiveRules, EventSource, LogEvent, NonoAuditStatus,
    Refusal, RefusalKind, SandyardResult, Timestamp,
};

pub const NONO_REQUIRED_VERSION: &str = "0.83.0";
pub const NONO_X86_64_ARCHIVE_NAME: &str = "nono-v0.83.0-x86_64-unknown-linux-gnu.tar.gz";
pub const NONO_AARCH64_ARCHIVE_NAME: &str = "nono-v0.83.0-aarch64-unknown-linux-gnu.tar.gz";
/// The checksum of the x86-64 program, not of the archive.
pub const NONO_X86_64_BINARY_SHA256: &str =
    "1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3";
/// The checksum of the Arm64 program, not of the archive.
/// Verified from nolabs-ai/nono release v0.83.0 (`nono-v0.83.0-aarch64-unknown-linux-gnu.tar.gz`,
/// archive SHA-256 `32916356a4c3a4d73a0ebe49586fddab0e8bd9d09652add359785ea02da5bed2`).
pub const NONO_AARCH64_BINARY_SHA256: &str =
    "60bcd7192048e11ea586064e3d2c7cb224a1502b3c99387849ec5b4ab0963b20";

#[cfg(target_arch = "aarch64")]
pub const NONO_ARCHIVE_NAME: &str = NONO_AARCH64_ARCHIVE_NAME;
#[cfg(target_arch = "x86_64")]
pub const NONO_ARCHIVE_NAME: &str = NONO_X86_64_ARCHIVE_NAME;
/// The checksum of the program, not of the archive.
#[cfg(target_arch = "aarch64")]
pub const NONO_BINARY_SHA256: &str = NONO_AARCH64_BINARY_SHA256;
/// The checksum of the program, not of the archive.
#[cfg(target_arch = "x86_64")]
pub const NONO_BINARY_SHA256: &str =
    "1a4f3d08b981bf3bf201559161d68a84a1929e9e7697e598b1a934227ba0b4b3";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("Sandyard pins nono only for x86_64 and aarch64");

/// Returns `(archive_name, binary_sha256)` for the pinned `nono` release on `arch`.
pub fn nono_pin_for(arch: &str) -> Option<(&'static str, &'static str)> {
    match arch {
        "x86_64" => Some((NONO_X86_64_ARCHIVE_NAME, NONO_X86_64_BINARY_SHA256)),
        "aarch64" => Some((NONO_AARCH64_ARCHIVE_NAME, NONO_AARCH64_BINARY_SHA256)),
        _ => None,
    }
}
const PROGRAM_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
/// A profile is a few KiB. The check reads no more than this of it again.
const PROFILE_LIMIT_BYTES: u64 = 1024 * 1024;

/// nono's own folders in a yard. The command can neither read nor write them.
pub const NONO_HOME: &str = "/run/nono-home";
pub const NONO_STATE: &str = "/run/nono-state";
/// Holds the starter and the list of what was blocked. The command can read all of it, so the
/// profile and nono itself lie elsewhere below `/run`.
pub const FOR_THE_COMMAND: &str = "/run/sandyard";

/// The yard ends when the record reaches this size.
pub const NONO_RECORD_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const AUDIT: &str = "nono/audit";
const RECORD: &str = "audit-events.ndjson";

/// How long the check of the record may take.
const SECONDS: &str = if cfg!(test) { "1" } else { "10" };

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

/// Finds nono and checks it. The launcher and the service must find the same file, and the service
/// knows nothing of the owner's `PATH`. So only these places count: the installed one, then the
/// one beside Sandyard's other programs, then the one of the system.
pub fn locate_and_verify_nono() -> SandyardResult<CheckedFile> {
    locate_verified_nono(&places()?)
}

/// The same place, for a service that checks the file itself before it uses it.
pub(crate) fn locate_nono() -> SandyardResult<PathBuf> {
    let places = places()?;
    first_existing(&places)
        .cloned()
        .ok_or_else(|| not_installed(&places))
}

fn places() -> SandyardResult<Vec<PathBuf>> {
    let beside = programs_dir()?.join("nono");
    let mut places = vec![PROGRAM[0].into(), beside, "/usr/bin/nono".into()];
    places.dedup();
    Ok(places)
}

/// The first place that has a file counts, right or wrong.
pub(crate) fn first_existing(places: &[PathBuf]) -> Option<&PathBuf> {
    places
        .iter()
        .find(|path| !matches!(path.symlink_metadata(), Err(e) if not_there(&e)))
}

/// The first place that has a file counts, right or wrong.
pub fn locate_verified_nono(places: &[PathBuf]) -> SandyardResult<CheckedFile> {
    match first_existing(places) {
        Some(path) => verify_nono_binary(path),
        None => Err(not_installed(places)),
    }
}

fn not_installed(places: &[PathBuf]) -> Refusal {
    let names: Vec<_> = places
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    wrong(format!(
        "nono is not installed. It must be one of these files: {}.",
        names.join(", ")
    ))
}

/// Opens the file once, measures it and returns the open file.
///
/// A yard does not always run this open file. The one that `sandyard setup` installs on Ubuntu runs
/// by its path in the `/usr` of the yard, because the AppArmor rule names that path and allows no
/// mount over it. And bubblewrap finds the name of an open file and mounts that name.
pub fn verify_nono_binary(path: &Path) -> SandyardResult<CheckedFile> {
    verify_nono_binary_for(path, std::env::consts::ARCH)
}

/// Verifies `path` against the pinned `nono` binary checksum for `arch`.
pub fn verify_nono_binary_for(path: &Path, arch: &str) -> SandyardResult<CheckedFile> {
    let Some((archive, expected_sha256)) = nono_pin_for(arch) else {
        return Err(Refusal::new(
            RefusalKind::NonoVerificationFailed,
            format!("Sandyard has no pinned nono {NONO_REQUIRED_VERSION} for {arch}."),
        ));
    };
    verify_pinned_binary(path, expected_sha256, PROGRAM_LIMIT_BYTES).map_err(|e| {
        let reason = e.message;
        wrong_for(
            format!("{path:?} is not nono {NONO_REQUIRED_VERSION}: {reason}."),
            archive,
            expected_sha256,
        )
    })
}

/// A file changed less than this before its check can change again with the same time.
const TOO_RECENT: Duration = Duration::from_secs(2);

/// What a file has when nobody has written to it or exchanged it. The second time is the one of the
/// entry, which programs cannot choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    size: u64,
    written: (i64, i64),
    entry: (i64, i64),
}

impl Stamp {
    fn of(m: &fs::Metadata) -> Self {
        Self {
            file: (m.dev(), m.ino()),
            size: m.len(),
            written: (m.mtime(), m.mtime_nsec()),
            entry: (m.ctime(), m.ctime_nsec()),
        }
    }

    /// Checks everything but the checksum. Nothing when that fails.
    fn at(path: &Path) -> Option<Self> {
        open_program(path, PROGRAM_LIMIT_BYTES)
            .ok()
            .map(|(_, m)| Self::of(&m))
    }

    /// A clock before 1970 counts as zero, and no time is before that. A time of zero is none: not
    /// every file system keeps both.
    fn is_settled(&self, now: SystemTime) -> bool {
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let before = now.saturating_sub(TOO_RECENT);
        let before = (before.as_secs() as i64, i64::from(before.subsec_nanos()));
        [self.written, self.entry]
            .iter()
            .all(|time| (0, 0) < *time && *time < before)
    }
}

/// Whether the kernel of this computer itself sets the time of the last change on this file system,
/// in steps of a second or less. Others can take it from a server or from a program, or have none.
fn keeps_times(kind: libc::__fsword_t) -> bool {
    // The first one also stands for ext2 and ext3.
    matches!(
        kind,
        libc::EXT4_SUPER_MAGIC
            | libc::BTRFS_SUPER_MAGIC
            | libc::XFS_SUPER_MAGIC
            | libc::F2FS_SUPER_MAGIC
            | libc::TMPFS_MAGIC
    )
}

fn kind_of_file_system(file: &impl AsRawFd) -> io::Result<libc::__fsword_t> {
    // SAFETY: zeros are a valid value of this plain structure of numbers.
    let mut found: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open, and the kernel writes only into this structure.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &raw mut found) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(found.f_type)
}

/// One moment on the clock that files get their times from, and on one that nobody can set.
#[derive(Debug, Clone, Copy)]
struct Moment {
    clock: SystemTime,
    since: Instant,
}

impl Moment {
    fn now() -> Self {
        Self {
            clock: SystemTime::now(),
            since: Instant::now(),
        }
    }

    /// Whether the clock was set back since then. One second is for a clock that is only corrected.
    /// Only a clock that is more than [`TOO_RECENT`] back can give a file its old time again.
    fn is_ahead_of_the_clock(&self) -> bool {
        self.clock + self.since.elapsed() > SystemTime::now() + Duration::from_secs(1)
    }
}

/// nono for all walls of one offline service. The checksum is computed before the first wall, and
/// again before a later one only if the file at the path is not certainly the same as then. The kept
/// file stays open, so no other file can get its number.
///
/// This does not notice a change between the comparison and the start of the wall, like every check
/// before it, or one that keeps all values of [`Stamp`], for example with a clock that was set back
/// and forth between two walls.
#[derive(Debug)]
pub struct KeptNono {
    path: PathBuf,
    kept: RefCell<Option<Kept>>,
}

#[derive(Debug)]
struct Kept {
    file: Rc<CheckedFile>,
    stamp: Stamp,
    /// Whether the same values later mean the same file.
    can_compare: bool,
    checked: Moment,
}

impl KeptNono {
    /// Checks nothing yet.
    pub fn at(path: &Path) -> Self {
        Self {
            path: path.into(),
            kept: RefCell::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Right before each wall.
    pub fn for_a_wall(&self) -> SandyardResult<Rc<CheckedFile>> {
        #[cfg(debug_assertions)]
        hold_for_a_test();
        self.checked_with(verify_nono_binary)
    }

    fn checked_with(
        &self,
        check: impl FnMut(&Path) -> SandyardResult<CheckedFile>,
    ) -> SandyardResult<Rc<CheckedFile>> {
        let mut kept = self.kept.borrow_mut();
        if let Some(kept) = &*kept
            && kept.can_compare
            && !kept.checked.is_ahead_of_the_clock()
            && Stamp::at(&self.path) == Some(kept.stamp)
        {
            return Ok(kept.file.clone());
        }
        // After an error nothing is kept.
        *kept = None;
        let new = check_unchanged(&self.path, check)?;
        Ok(kept.insert(new).file.clone())
    }
}

/// A debug build waits here before one of its checks, so a test can change something meanwhile. A
/// test asks for it with `hold check NUMBER`. The check at the beginning of a service has number 1.
#[cfg(debug_assertions)]
fn hold_for_a_test() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed) + 1;
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let plan = fs::read_to_string(home.join("fail")).unwrap_or_default();
    if plan != format!("hold check {number}") {
        return;
    }
    let _ = fs::write(home.join("held"), "");
    let end = SystemTime::now() + Duration::from_secs(20);
    while !home.join("release").exists() && SystemTime::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The values are those of the file whose checksum was computed only if they were the same before
/// and after it.
fn check_unchanged(
    path: &Path,
    mut check: impl FnMut(&Path) -> SandyardResult<CheckedFile>,
) -> SandyardResult<Kept> {
    for _ in 0..2 {
        let checked_at = Moment::now();
        let before = Stamp::at(path);
        let checked = check(path);
        if before != Stamp::at(path) {
            continue;
        }
        let file = checked?;
        let opened = fs::metadata(file.fd_path()).map_err(refuse)?;
        if let Some(stamp) = before.filter(|stamp| *stamp == Stamp::of(&opened)) {
            let known = kind_of_file_system(&file.raw_fd()).is_ok_and(keeps_times);
            return Ok(Kept {
                file: Rc::new(file),
                stamp,
                can_compare: known && stamp.is_settled(checked_at.clock),
                checked: checked_at,
            });
        }
    }
    Err(wrong(format!(
        "{path:?} has changed twice while Sandyard checked it."
    )))
}

/// Opens `path` without following symlinks, checks ownership/permissions and size, hashes it,
/// verifies `expected_sha256`, and returns the open `CheckedFile` descriptor.
pub(crate) fn verify_pinned_binary(
    path: &Path,
    expected_sha256: &str,
    limit_bytes: u64,
) -> SandyardResult<CheckedFile> {
    let program = open_pinned_binary(path, limit_bytes)?;
    check_pinned_sum(&program, expected_sha256, limit_bytes)?;
    Ok(program)
}

/// The first half of [`verify_pinned_binary`]. **Nothing is known about the bytes yet**: whoever
/// uses the file must also have the answer of [`check_pinned_sum`] about this same open file.
pub(crate) fn open_pinned_binary(path: &Path, limit_bytes: u64) -> SandyardResult<CheckedFile> {
    let (file, m) = open_program(path, limit_bytes)?;
    let (dev, ino, links, size) = (m.dev(), m.ino(), m.nlink(), m.len());
    Ok(CheckedFile::from_verified(
        file.into(),
        path.into(),
        dev,
        ino,
        links,
        size,
    ))
}

/// The second half: reads the open file, and never its path. It begins at the first byte wherever
/// another handle of the same file stands, so it can be asked again.
pub(crate) fn check_pinned_sum(
    program: &CheckedFile,
    expected_sha256: &str,
    limit_bytes: u64,
) -> SandyardResult<()> {
    let file = File::from(program.as_fd().try_clone_to_owned().map_err(refuse)?);
    let mut hash = Sha256::new();
    // Larger chunks avoid thousands of read syscalls on 76 MiB binaries.
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0;
    while done < limit_bytes {
        let most = usize::try_from(limit_bytes - done).map_or(buf.len(), |n| n.min(buf.len()));
        let n = file.read_at(&mut buf[..most], done).map_err(refuse)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        done += n as u64;
    }
    let sum = format!("{:x}", hash.finalize());
    if sum != expected_sha256 {
        return Err(refuse(format!("its checksum is {sum}")));
    }
    Ok(())
}

/// Opens an ordinary file that only the owner or the system can write, and reads nothing.
fn open_program(path: &Path, limit_bytes: u64) -> SandyardResult<(File, fs::Metadata)> {
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    // A link is refused here. Nothing is read before the kind of the file is known.
    let found = child(&dir, Path::new(path.file_name().unwrap_or_default()))
        .map_err(|e| refuse(format!("it is a link or cannot be opened ({e})")))?;
    let m = found.metadata().map_err(refuse)?;
    if !m.is_file() || m.len() > limit_bytes {
        return Err(refuse("it is no ordinary file, or too large"));
    }
    if !only_ours(&m, None) {
        return Err(refuse("others can write to it"));
    }
    let file = File::open(pinned(&found)).map_err(refuse)?;
    Ok((file, m))
}

/// Where nono is in a yard. The Ubuntu rule names the installed place, which every yard sees
/// below `/usr`. Any other file is mounted at the second place.
pub fn place_in_yard(nono: &CheckedFile) -> &'static str {
    let installed = nono.path() == Path::new(PROGRAM[0]);
    PROGRAM[usize::from(!installed)]
}

// ---------------------------------------------------------------------------
// The profile and the start
// ---------------------------------------------------------------------------

/// Who checks the names of servers in a yard. Only a yard started with `--live` gets
/// [`NameCheck::FilterAlone`]; every other way to write a profile names one of the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCheck {
    /// No network at all.
    Offline,
    /// nono checks the same list as the filter, so every name passes two checks. Every yard that
    /// was not started with `--live`.
    Listed,
    /// nono's list is open and Sandyard's filter alone decides, so that `allow` works while the
    /// yard runs. Only a yard started with `--live`.
    FilterAlone,
}

impl NameCheck {
    /// The kind of a yard that is not offline.
    pub fn of_run(live: bool) -> Self {
        if live {
            Self::FilterAlone
        } else {
            Self::Listed
        }
    }
}

/// The profile. It names every protection, also where nono has the same default.
///
/// `shown` are the places of the folders of `--read-only` in the yard, which are read and nothing
/// else.
///
/// `routes` are the route names of the run (below `sandyard.internal`). nono sends plain HTTP to
/// a listed name on as `CONNECT name:80`, so a route needs its name on nono's list in a yard
/// without `--live`. Routes are fixed at the start, so this needs no live change.
///
/// `wall` decides whether nono looks at the names of socket files. Only a yard with a starter can
/// leave that to the layer of the starter.
fn profile(
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
    routes: &[String],
    shown: &[PathBuf],
    wall: SocketWall,
) -> SandyardResult<Value> {
    if check == NameCheck::Offline && wall.is_own_only() {
        return Err(refuse("an offline yard has no starter for its sockets"));
    }
    let mut names = Vec::new();
    for server in &rules.rules.allowed_servers {
        // nono gives names with a star or a leading dot a wider meaning.
        names.push(validate_server_target(&server.to_string())?.host);
    }
    for route in routes {
        let name = validate_server_target(route)?.host;
        if !is_route_name(&name) || name != *route {
            return Err(refuse("a route of the run has no route name"));
        }
        names.push(name);
    }
    names.sort();
    names.dedup();
    let network = match check {
        NameCheck::Offline => json!({ "block": true }),
        // Behind another proxy, nono takes an empty list as "every name". That is wanted only
        // here, where the filter checks every name alone.
        NameCheck::FilterAlone => json!({ "allow_domain": [] }),
        NameCheck::Listed if names.is_empty() => {
            json!({ "allow_domain": [], "deny_domain": ["*"] })
        }
        NameCheck::Listed => json!({ "allow_domain": names }),
    };
    let mut read = vec!["/usr", FOR_THE_COMMAND, crate::conda::INSIDE_PIXI_DIR];
    for dir in rules.rules.tool_dirs.iter().chain(shown) {
        read.push(
            dir.to_str()
                .ok_or_else(|| refuse("a tool folder has no plain name"))
                .map_err(at(dir))?,
        );
    }
    Ok(json!({
        "meta": { "name": "sandyard", "version": "1" },
        "filesystem": {
            "allow": ["/home/yard", "/work", "/tmp", "/dev/shm"],
            "read": read,
            "deny": [NONO_HOME, NONO_STATE],
        },
        "environment": { "allow_vars": allow_vars },
        "network": network,
        "linux": {
            "af_unix_mediation": socket_files(wall),
            "isolate": { "network": true, "ipc": true, "uts": true, "mounts": false, "loopback": true },
        },
    }))
}

/// What nono does with the names of socket files.
fn socket_files(wall: SocketWall) -> &'static str {
    match wall {
        SocketWall::Blocked(_) => "pathname",
        SocketWall::OwnOnly => "off",
    }
}

/// Writes the profile of an ordinary yard (`offline` false) or of an offline one, as a new file
/// that only the owner can read. An existing name is refused, also when it is a link. nono checks
/// every name here: it never gets an open list from this function.
pub fn write_profile(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    offline: bool,
) -> SandyardResult<()> {
    let check = if offline {
        NameCheck::Offline
    } else {
        NameCheck::Listed
    };
    write_profile_for(path, rules, allow_vars, check)
}

/// The same for each kind of yard. The file is read again afterwards, and its network part must
/// be the one of `check`: an open list in any yard but one with [`NameCheck::FilterAlone`] is an
/// error, whatever wrote it. nono refuses every socket file here.
pub fn write_profile_for(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
) -> SandyardResult<()> {
    let wall = SocketWall::Blocked(WhyBlocked::NoStarter);
    write_profile_with_routes(path, rules, allow_vars, check, &[], &[], wall)
}

/// [`write_profile_for`] for a run with routes, whose names go onto nono's list as well, and with
/// folders of `--read-only`, whose places in the yard go onto its list of what can be read. `wall`
/// must be the one that the starter gets as well.
pub fn write_profile_with_routes(
    path: &Path,
    rules: &EffectiveRules,
    allow_vars: &[String],
    check: NameCheck,
    routes: &[String],
    shown: &[PathBuf],
    wall: SocketWall,
) -> SandyardResult<()> {
    let text = profile(rules, allow_vars, check, routes, shown, wall)?.to_string();
    let dir = anchor(&trusted(path.parent().unwrap_or(path))?)?;
    let name = path.file_name().unwrap_or_default();
    new_file(&pinned(&dir).join(name))
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(refuse)
        .map_err(at(path))?;
    let mut written = Vec::new();
    // A link is refused here as well.
    child(&dir, Path::new(name))
        .and_then(|found| File::open(pinned(&found)))
        .and_then(|file| file.take(PROFILE_LIMIT_BYTES).read_to_end(&mut written))
        .map_err(refuse)
        .map_err(at(path))?;
    check_written_profile(&written, check, wall).map_err(at(path))
}

/// Whether the network part of a written profile is the one of `check`. nono passes every name
/// through when `allow_domain` is empty or missing and nothing is denied, so this accepts an
/// open list only for [`NameCheck::FilterAlone`], and nothing else there. nono must also refuse
/// every socket file, unless `wall` leaves them to the starter.
pub fn check_written_profile(
    written: &[u8],
    check: NameCheck,
    wall: SocketWall,
) -> SandyardResult<()> {
    let wrong = |what: &str| {
        Err(Refusal::new(
            RefusalKind::InternalError,
            format!("The profile for nono that was written {what}. The yard does not start."),
        ))
    };
    let Ok(profile) = serde_json::from_slice::<Value>(written) else {
        return wrong("cannot be read again");
    };
    // An offline yard has no starter, so nobody but nono could refuse them there.
    let left_alone = check == NameCheck::Offline && wall.is_own_only();
    if left_alone || profile["linux"]["af_unix_mediation"] != socket_files(wall) {
        return wrong("does not treat socket files as this start decided");
    }
    let Some(network) = profile.get("network").and_then(Value::as_object) else {
        return wrong("has no network part");
    };
    let domains = |key: &str| network.get(key).and_then(Value::as_array);
    // Each name in the plain form that the rules give, so that nono reads no star, no leading
    // dot and no empty name with a wider meaning.
    let plain = |name: &str| validate_server_target(name).is_ok_and(|server| server.host == name);
    let names = |list: &Vec<Value>| list.iter().all(|name| name.as_str().is_some_and(plain));
    let fits = match check {
        NameCheck::Offline => {
            network.len() == 1 && network.get("block") == Some(&Value::Bool(true))
        }
        NameCheck::FilterAlone => {
            network.len() == 1 && domains("allow_domain").is_some_and(Vec::is_empty)
        }
        NameCheck::Listed => match (domains("allow_domain"), domains("deny_domain")) {
            (Some(allow), None) => network.len() == 1 && !allow.is_empty() && names(allow),
            (Some(allow), Some(deny)) => {
                network.len() == 2 && allow.is_empty() && deny == &[Value::from("*")]
            }
            _ => false,
        },
    };
    match (fits, check) {
        (true, _) => Ok(()),
        (false, NameCheck::Listed) => wrong("would let nono pass names that are not on the list"),
        (false, NameCheck::FilterAlone) => wrong("is not the one of a `--live` yard"),
        (false, NameCheck::Offline) => wrong("would let an offline yard reach the network"),
    }
}

fn new_file(path: &Path) -> io::Result<File> {
    let mut new = File::options();
    let file = new.write(true).create_new(true).mode(0o600).open(path)?;
    // The umask can take rights away.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// The words after the program. Whatever `command` holds stands behind `--`, where nono reads
/// no options.
pub fn build_nono_args(profile: &Path, offline: bool, command: &[OsString]) -> Vec<OsString> {
    let [proxy @ .., end] = TO_THE_FILTER;
    let mut args: Vec<OsString> = BEFORE_PROFILE.map(Into::into).into();
    args.push(profile.into());
    args.extend(AFTER_PROFILE.map(Into::into));
    if !offline {
        args.extend(proxy.map(Into::into));
    }
    args.push(end.into());
    args.extend_from_slice(command);
    args
}

/// The variables of nono itself in a yard. The starter sets `HOME` and `TMPDIR` again for the
/// command.
pub fn nono_environment() -> [(&'static str, &'static str); 3] {
    own_places(NONO_HOME, NONO_STATE, "/tmp")
}

fn own_places<T>(home: T, state: T, tmp: T) -> [(&'static str, T); 3] {
    [("HOME", home), ("XDG_STATE_HOME", state), ("TMPDIR", tmp)]
}

/// Runs nono outside a yard for a short time, without input or any other variable. Its own
/// files go into `dir`, which belongs to this run alone.
fn run(nono: &CheckedFile, dir: &Path, args: &[OsString]) -> SandyardResult<Output> {
    let places = ["home", "state", "tmp"].map(|name| dir.join(name));
    for place in &places {
        ensure_private_dir(place)?;
    }
    let [home, state, tmp] = places;
    use std::os::unix::process::CommandExt;
    let fd = nono.raw_fd();
    let program = format!("/proc/self/fd/{fd}");
    let mut command = Command::new("/usr/bin/timeout");
    // SAFETY: only async-signal-safe fcntl runs after fork. The checked file
    // stays open through spawn and only the child's descriptor flags change.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
        .args(["--kill-after=1", SECONDS])
        .env_clear()
        .envs(own_places(home, state, tmp));
    let mut words = vec![OsStr::new(&program)];
    words.extend(args.iter().map(OsString::as_os_str));
    crate::timeout::program(&mut command, &words);
    command
        .current_dir("/")
        // `output` passes no input on.
        .output()
        .map_err(refuse)
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// nono's record of one run, read from outside the yard.
///
/// It also holds the arguments of the command, and the path and query of plain requests. Only
/// the name, the port, the time and the decision of a connection leave this type. The name is
/// text from the agent, so it can be anything.
///
/// Call [`drain`](Self::drain) at least every 100 milliseconds while the yard runs, then
/// [`finish`](Self::finish) when nono has ended, and [`verify`](Self::verify) at the end.
#[derive(Debug)]
pub struct NonoRecord {
    state: File,
    open: Option<(OsString, File)>,
    read: u64,
    rest: Vec<u8>,
    events: Vec<LogEvent>,
}

impl NonoRecord {
    /// `state` is the open folder [`NONO_STATE`] of the yard. It stays readable after the end.
    pub fn new(state: OwnedFd) -> Self {
        Self {
            state: state.into(),
            open: None,
            read: 0,
            rest: Vec::new(),
            events: Vec::new(),
        }
    }

    /// The connections since the last call. It does not wait. Every error must end the yard, and
    /// [`left_over`](Self::left_over) then has the connections before it.
    pub fn drain(&mut self) -> SandyardResult<Vec<LogEvent>> {
        // The search goes on after the first record, because a second one is an error.
        let found = self.find()?;
        if self.open.is_none() {
            self.open = found;
        }
        let Some((_, file)) = &self.open else {
            return Ok(Vec::new());
        };
        if file.metadata().map_err(broken)?.len() < self.read {
            return Err(broken("it became shorter"));
        }
        let left = NONO_RECORD_LIMIT_BYTES - self.read;
        let new = file.take(left).read_to_end(&mut self.rest);
        self.read += new.map_err(broken)? as u64;
        let end = self.rest.iter().rposition(|&b| b == b'\n');
        let rest = self.rest.split_off(end.map_or(0, |end| end + 1));
        let lines = std::mem::replace(&mut self.rest, rest);
        for line in lines.split_inclusive(|&b| b == b'\n') {
            self.events.extend(event(line)?);
        }
        if self.read == NONO_RECORD_LIMIT_BYTES {
            let reason = "nono's record is full, so later blocked names may be missing.";
            return Err(Refusal::new(RefusalKind::LogLimitExceeded, reason));
        }
        Ok(self.left_over())
    }

    /// The last connections. Call it once, after nono has ended.
    pub fn finish(&mut self) -> SandyardResult<Vec<LogEvent>> {
        let events = self.drain()?;
        if !self.rest.is_empty() {
            self.events = events;
            return Err(broken("its last line has no end"));
        }
        Ok(events)
    }

    /// The connections that were read before [`drain`](Self::drain) or [`finish`](Self::finish)
    /// failed. They belong into the log too: a killed yard leaves a half line.
    pub fn left_over(&mut self) -> Vec<LogEvent> {
        std::mem::take(&mut self.events)
    }

    /// Lets nono check the chain of its record. nono needs a folder with a path, so it gets a
    /// copy in `run_dir`, the private folder of this run in memory. The copy is deleted at once.
    pub fn verify(&self, nono: &CheckedFile, run_dir: &Path) -> NonoAuditStatus {
        let dir = run_dir.join("nono-record");
        let code = self.verify_copy(nono, &dir);
        let deleted = remove_dir_no_follow(&dir);
        let detail = match code.and_then(|code| deleted.map(|()| code)) {
            Ok(Some(0)) => return NonoAuditStatus::Intact,
            Ok(Some(1)) => {
                let detail = "nono says that its record was changed.".to_owned();
                return NonoAuditStatus::Tampered { detail };
            }
            Ok(_) => "nono did not finish the check.".to_owned(),
            Err(e) => e.message,
        };
        NonoAuditStatus::Unavailable { detail }
    }

    fn verify_copy(&self, nono: &CheckedFile, dir: &Path) -> SandyardResult<Option<i32>> {
        let (session, _) = self.open.as_ref().ok_or_else(|| broken("there is none"))?;
        let copy = dir.join("state").join(AUDIT);
        ensure_private_dir(&copy.join(session))?;
        let mut left = NONO_RECORD_LIMIT_BYTES;
        for name in ["ledger.ndjson", "session.json", RECORD] {
            let name = match name {
                "ledger.ndjson" => PathBuf::from(name),
                _ => Path::new(session).join(name),
            };
            // nono writes the first two at its end, so a killed yard has none.
            let from = self.file(&name).map_err(broken)?;
            let mut text = Vec::new();
            left -= from.take(left).read_to_end(&mut text).map_err(broken)? as u64;
            if left == 0 {
                return Err(broken("it is too large to be checked"));
            }
            // For nono, a file that a killed yard left empty or cut is the same as a changed one.
            let mut values = serde_json::Deserializer::from_slice(&text).into_iter::<IgnoredAny>();
            if text.is_empty() || values.any(|value| value.is_err_and(|e| e.is_eof())) {
                return Err(broken("nono did not finish it"));
            }
            let mut to = new_file(&copy.join(&name)).map_err(broken)?;
            to.write_all(&text).map_err(broken)?;
        }
        let mut args = ["audit", "verify", "--silent", "--"]
            .map(OsString::from)
            .to_vec();
        args.push(session.clone());
        Ok(run(nono, dir, &args)?.status.code())
    }

    /// nono makes one folder with a name of its own for each run.
    fn find(&self) -> SandyardResult<Option<(OsString, File)>> {
        let names = child(&self.state, Path::new(AUDIT)).and_then(|dir| fs::read_dir(pinned(&dir)));
        let mut found = None;
        for entry in match names {
            Err(e) if not_there(&e) => return Ok(None),
            names => names.map_err(broken)?,
        } {
            let session = entry.map_err(broken)?.file_name();
            match self.file(&Path::new(&session).join(RECORD)) {
                Err(e) if not_there(&e) => (),
                Ok(_) if found.is_some() => return Err(broken("there are two")),
                file => found = Some((session, file.map_err(broken)?)),
            }
        }
        Ok(found)
    }

    /// Opens a file of the record, never through a link.
    fn file(&self, name: &Path) -> io::Result<File> {
        let file = child(&self.state, &Path::new(AUDIT).join(name))?;
        if !file.metadata()?.is_file() {
            return Err(ErrorKind::InvalidData.into());
        }
        File::open(pinned(&file))
    }
}

/// For `https://TOKEN@name/`, some clients ask for `TOKEN@name`, and nono records all of it. What
/// stands before the name can be a secret, so nothing but the name may leave this module. No name
/// of a server has one of these signs.
fn without_sign_in(target: &str) -> &str {
    let ends = ["@", "%40"].map(|sign| target.rfind(sign).map(|at| at + sign.len()));
    &target[ends.into_iter().flatten().max().unwrap_or(0)..]
}

/// The rule for a deny whose `denial_category` is `authentication_failed`. nono writes that
/// down when the first request comes without the sign-in of its proxy; the program asks again
/// with it, so no server has been refused yet.
pub(crate) const NO_SIGN_IN_RULE: &str = "no-sign-in";
/// No refusal at all: the connection to a route of the run was open and ended too early.
///
/// nono has only the word `deny` for each request that it could not bring to its end. Its category
/// `upstream_connect_failed` is also the one of a request that never reached the route.
pub(crate) const ROUTE_ENDED_RULE: &str = "route-connection-ended";
/// Every other refusal of nono: the name is not on its list, or nono does not say why.
pub(crate) const NONO_RULE: &str = "nono";

/// The answer of Sandyard's filter, when nono let a connection pass and wrote only down that the
/// filter has refused it. For a tunnel nono has a category. For a plain request it has only the one
/// of every failed connection. The reason names the server and the answer in both.
///
/// `None` for every refusal of nono itself, and for a filter that did not answer.
fn answer_of_the_filter(event: &Value) -> Option<u16> {
    if event["decision"].as_str() != Some("deny") {
        return None;
    }
    let category = event["denial_category"].as_str()?;
    if !["external_proxy_rejected", "upstream_connect_failed"].contains(&category) {
        return None;
    }
    let (target, port) = (event["target"].as_str()?, &event["port"]);
    let before = format!(" rejected CONNECT to {target}:{port} with status ");
    let (_, status) = event["reason"].as_str()?.split_once(&before)?;
    status
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Whether nono had its way to a route of the run, and the connection ended before the whole request
/// or answer was through. Either the route or the program in the yard has ended it.
///
/// nono begins the reason with these words only when it writes to a connection that is open: the
/// request to the route, or the answer to the program. Before that, when the filter is gone, refuses
/// or does not answer, the reason names the "external proxy" or the server that it did not reach.
fn route_connection_ended(event: &Value) -> bool {
    let is = |name: &str, word: &str| event[name].as_str() == Some(word);
    is("decision", "deny")
        && is("denial_category", "upstream_connect_failed")
        && event["target"].as_str().is_some_and(is_route_name)
        && event["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("I/O error: "))
}

/// One line of the record. Lines without a port are no connections that the owner could allow:
/// refused local sockets, their summary, and a plain request that the filter has logged already.
///
/// The filter writes a line of its own before it refuses a connection, so the one of nono would be
/// the second. Where the filter did not know the server yet, only nono can name it. Then this gives
/// the refusal of the filter with the name, and the supervisor leaves out the line without one.
fn event(line: &[u8]) -> SandyardResult<Option<LogEvent>> {
    let line: Value = serde_json::from_slice(line).map_err(|_| broken("a line is damaged"))?;
    let kind = line["event"]["type"].as_str();
    let event = &line["event"]["event"];
    if kind.ok_or_else(|| broken("a line is damaged"))? != "network" || event["port"].is_null() {
        return Ok(None);
    }
    let is_route = || is_route_name(event["target"].as_str().unwrap_or_default());
    let of_the_filter = match answer_of_the_filter(event) {
        Some(403) => return Ok(None),
        Some(503) if is_route() => return Ok(None),
        Some(503) => Some(TOO_MANY),
        Some(408) => Some(REQUEST_TIMEOUT),
        Some(400) => Some(UNCLEAR_REQUEST),
        _ => None,
    };
    let read = || {
        let decision = match event["decision"].as_str()? {
            "allow" => ConnectionDecision::Allowed,
            "deny" => ConnectionDecision::Blocked,
            _ => return None,
        };
        let is_sign_in = decision == ConnectionDecision::Blocked
            && event["denial_category"].as_str() == Some("authentication_failed");
        let (source, rule) = match of_the_filter {
            Some(rule) => (EventSource::Filter, rule),
            None if is_sign_in => (EventSource::Nono, NO_SIGN_IN_RULE),
            None if route_connection_ended(event) => (EventSource::Nono, ROUTE_ENDED_RULE),
            None => (EventSource::Nono, NONO_RULE),
        };
        Some(LogEvent::Connection {
            time: Timestamp::from_unix_ms(event["timestamp_unix_ms"].as_u64()?),
            source,
            host: without_sign_in(event["target"].as_str()?).to_owned(),
            port: event["port"].as_u64()?.try_into().ok()?,
            decision,
            rule: rule.to_owned(),
            address: None,
            bytes_sent: 0,
            bytes_received: 0,
            count: 1,
        })
    };
    read()
        .map(Some)
        .ok_or_else(|| broken("a connection is incomplete"))
}

// ---------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------

pub use crate::nono_words::PROBE_COMMAND;

/// For a checked nono that ran in a yard and did not do its work. No step of the owner changes that.
pub(crate) const NO_KNOWN_REPAIR: &str =
    "No repair of this is known. Report the problem with what nono said.";

/// Passes only when [`PROBE_COMMAND`] ran, showed the name, and was refused the folder.
pub fn judge_probe(output: &Output) -> SandyardResult<()> {
    let shown = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    let refusal = "ls: cannot open directory '/': Permission denied";
    let refused = errors.lines().count() == 1 && errors.trim().ends_with(refusal);
    if output.status.code() != Some(2) || shown.trim() != PROBE_COMMAND[1] || !refused {
        let said: String = errors.escape_debug().take(400).collect();
        return Err(Refusal::new(
            RefusalKind::NonoVerificationFailed,
            format!("nono did not protect a test folder. It said: {said}"),
        )
        .with_hint(NO_KNOWN_REPAIR));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn not_there(e: &io::Error) -> bool {
    [ErrorKind::NotFound, ErrorKind::NotADirectory].contains(&e.kind())
}

fn wrong(reason: impl Into<String>) -> Refusal {
    wrong_for(reason, NONO_ARCHIVE_NAME, NONO_BINARY_SHA256)
}

fn wrong_for(reason: impl Into<String>, archive: &str, sha256: &str) -> Refusal {
    Refusal::new(RefusalKind::NonoVerificationFailed, reason).with_hint(format!(
        "Install Sandyard again, or get {archive} \
         from nolabs-ai/nono on GitHub and put nono (SHA-256 {sha256}) in the same \
         folder as sandyard or in /usr/bin."
    ))
}

fn broken(reason: impl std::fmt::Display) -> Refusal {
    let reason = format!("nono's record cannot be read: {reason}.");
    Refusal::new(RefusalKind::NonoVerificationFailed, reason)
        .with_hint("The list of blocked names may be incomplete.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wall of every system where the layer of Landlock is not used.
    const TODAY: SocketWall = SocketWall::Blocked(WhyBlocked::NotTried);
    use std::io::Write;
    use std::process::Stdio;

    /// The open file of a program whose path now belongs to another one, which does nothing.
    fn exchanged(program: &str, path: &str) -> CheckedFile {
        let file = File::open(program).unwrap().into();
        CheckedFile::from_verified(file, path.into(), 0, 0, 1, 0)
    }

    /// A program of this test, started later through its open file. The system's `sleep` and
    /// `env` are one file with many names here, and that file refuses any other name.
    fn stand_in(dir: &Path, name: &str, text: &str) -> CheckedFile {
        let path = dir.join(name);
        // A child writes the program, so sibling test threads that fork never inherit an open
        // write descriptor to its inode (`ETXTBSY`).
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "cat > \"$1\" && chmod 0755 \"$1\"",
                "_",
                path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        exchanged(path.to_str().unwrap(), "/usr/bin/true")
    }

    #[test]
    fn a_read_only_folder_is_read_and_nothing_more() {
        let shown = [PathBuf::from("/var/ro/lib")];
        let whole = profile(&listing(&[]), &[], NameCheck::Listed, &[], &shown, TODAY).unwrap();
        let files = &whole["filesystem"];
        assert_eq!(
            files["read"],
            json!([
                "/usr",
                FOR_THE_COMMAND,
                crate::conda::INSIDE_PIXI_DIR,
                "/var/ro/lib"
            ])
        );
        let written = files["allow"].as_array().unwrap();
        assert!(
            written
                .iter()
                .all(|path| !path.as_str().unwrap().starts_with("/var"))
        );
    }

    #[test]
    fn the_checksum_is_the_one_of_the_open_file_from_its_first_byte() {
        let place = Place::new();
        let sum = format!("{:x}", Sha256::digest("right"));
        let program = open_pinned_binary(&place.path, 100).unwrap();
        // Another handle of the same open file has read to the end.
        let mut read = String::new();
        let mut same = File::from(program.as_fd().try_clone_to_owned().unwrap());
        same.read_to_string(&mut read).unwrap();
        assert_eq!(read, "right");
        check_pinned_sum(&program, &sum, 100).unwrap();
        // Another file at the path is not the one that was opened.
        place.put("wrong");
        check_pinned_sum(&program, &sum, 100).unwrap();
        let refused = verify_pinned_binary(&place.path, &sum, 100).unwrap_err();
        assert!(refused.message.starts_with("its checksum is"), "{refused}");
        // Bytes above the limit are not read.
        let refused = check_pinned_sum(&program, &sum, 3).unwrap_err();
        let start = format!("{:x}", Sha256::digest("rig"));
        assert_eq!(refused.message, format!("its checksum is {start}"));
    }

    /// A file in the place of nono, with its own checksum.
    struct Place {
        _dir: tempfile::TempDir,
        path: PathBuf,
        /// How often the checksum was computed.
        times: std::cell::Cell<u32>,
    }

    impl Place {
        fn new() -> Self {
            fs::create_dir_all("target/tmp").unwrap();
            let dir = tempfile::tempdir_in("target/tmp").unwrap();
            let path = dir.path().canonicalize().unwrap().join("nono");
            let place = Self {
                _dir: dir,
                path,
                times: Default::default(),
            };
            place.put("right");
            place
        }

        /// Another file with this content takes the place.
        fn put(&self, text: &str) {
            let new = self.path.with_extension("new");
            fs::write(&new, text).unwrap();
            fs::rename(new, &self.path).unwrap();
        }

        /// The clock of files goes on in steps of a few milliseconds.
        fn later(&self) {
            std::thread::sleep(Duration::from_millis(30));
        }

        fn check(&self, path: &Path) -> SandyardResult<CheckedFile> {
            self.times.set(self.times.get() + 1);
            verify_pinned_binary(path, &format!("{:x}", Sha256::digest("right")), 100)
        }

        /// The number of the file for a wall, or why there is none.
        fn ask(&self, kept: &KeptNono) -> Result<u64, String> {
            let file = kept.checked_with(|path| self.check(path));
            file.map(|file| file.ino()).map_err(|e| e.message)
        }

        fn number(&self) -> u64 {
            fs::metadata(&self.path).unwrap().ino()
        }

        /// One that has been checked, as if the file had been there for a long time.
        fn settled(&self) -> KeptNono {
            let kept = KeptNono::at(&self.path);
            assert_eq!(self.ask(&kept), Ok(self.number()));
            kept.kept.borrow_mut().as_mut().unwrap().can_compare = true;
            self.times.set(0);
            kept
        }
    }

    #[test]
    fn the_checksum_is_computed_again_only_after_a_change() {
        let place = Place::new();
        let kept = place.settled();
        for _ in 0..3 {
            assert_eq!(place.ask(&kept), Ok(place.number()));
        }
        assert_eq!(place.times.get(), 0);

        // The same nono installed again takes the place of the old one.
        let old = place.number();
        place.put("right");
        assert_ne!(place.number(), old);
        assert_eq!(place.ask(&kept), Ok(place.number()));
        assert_eq!(place.times.get(), 1);

        // Exchanged by its path.
        let kept = place.settled();
        place.put("wrong");
        assert!(place.ask(&kept).unwrap_err().contains("its checksum is"));
        // Nothing is kept after that, and the right one counts again.
        assert!(place.ask(&kept).unwrap_err().contains("its checksum is"));
        assert_eq!(place.times.get(), 2);
        place.put("right");
        assert_eq!(place.ask(&kept), Ok(place.number()));

        // Overwritten in place, as long as before, and with the old time of its content.
        let kept = place.settled();
        let (number, before) = (place.number(), fs::metadata(&place.path).unwrap());
        place.later();
        fs::write(&place.path, "wrong").unwrap();
        let file = File::options().write(true).open(&place.path).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        assert_eq!(place.number(), number);
        assert!(place.ask(&kept).unwrap_err().contains("its checksum is"));
        assert_eq!(place.times.get(), 1);

        // Everything but the checksum is looked at each time.
        place.put("right");
        let kept = place.settled();
        let folder = place.path.parent().unwrap();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o777)).unwrap();
        let reason = place.ask(&kept).unwrap_err();
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            reason.contains("others can write to the folder"),
            "{reason}"
        );
    }

    #[test]
    fn a_file_that_was_changed_a_moment_ago_is_measured_each_time() {
        let place = Place::new();
        let kept = KeptNono::at(&place.path);
        for times in 1..4 {
            assert_eq!(place.ask(&kept), Ok(place.number()));
            assert_eq!(place.times.get(), times);
        }
        let stamp = Stamp::at(&place.path).unwrap();
        let at = |time: (i64, i64)| UNIX_EPOCH + Duration::new(time.0 as u64, time.1 as u32);
        let changed = at(stamp.entry);
        assert!(!stamp.is_settled(changed));
        assert!(!stamp.is_settled(changed + TOO_RECENT));
        assert!(stamp.is_settled(changed + TOO_RECENT + Duration::from_millis(1)));
        // A clock that was set back, and a content from the future.
        assert!(!stamp.is_settled(changed - Duration::from_secs(60)));
        let later = (stamp.written.0 + 60, 0);
        let written = Stamp {
            written: later,
            ..stamp
        };
        assert!(!written.is_settled(changed + Duration::from_secs(10)));
    }

    #[test]
    fn a_time_of_zero_or_a_clock_before_1970_settles_nothing() {
        let place = Place::new();
        let stamp = Stamp::at(&place.path).unwrap();
        let far = SystemTime::now() + Duration::from_secs(1000);
        assert!(stamp.is_settled(far));
        let zero = (0, 0);
        assert!(
            !Stamp {
                entry: zero,
                ..stamp
            }
            .is_settled(far)
        );
        assert!(
            !Stamp {
                written: zero,
                ..stamp
            }
            .is_settled(far)
        );

        let clock = UNIX_EPOCH - Duration::from_secs(50);
        assert!(!stamp.is_settled(clock));
        let old = Stamp {
            written: (-100, 0),
            entry: (-100, 0),
            ..stamp
        };
        assert!(!old.is_settled(clock));
    }

    #[test]
    fn a_clock_that_went_back_makes_the_checksum_count_again() {
        let place = Place::new();
        let kept = place.settled();
        assert_eq!(place.ask(&kept), Ok(place.number()));
        assert_eq!(place.times.get(), 0);
        // As if the clock had been three seconds later at the check.
        let back = Duration::from_secs(3);
        kept.kept.borrow_mut().as_mut().unwrap().checked.clock += back;
        assert_eq!(place.ask(&kept), Ok(place.number()));
        assert_eq!(place.times.get(), 1);
    }

    #[test]
    fn only_a_known_file_system_counts_for_the_comparison() {
        for (kind, known) in [
            (0xef53, true),      // ext2, ext3, ext4
            (0x9123_683e, true), // btrfs
            (0x5846_5342, true), // xfs
            (0xf2f5_2010, true), // f2fs
            (0x0102_1994, true), // tmpfs
            (0, false),
            (0x4d44, false),      // vfat
            (0x2011_bab0, false), // exfat
            (0x6573_5546, false), // fuse
            (0x6969, false),      // nfs
            (0xff53_4d42, false), // cifs
            (0x0102_1997, false), // 9p
            (0x794c_7630, false), // overlay
        ] {
            assert_eq!(keeps_times(kind), known, "{kind:#x}");
        }

        // The same steps for a file of the kernel, and for one below `target`, once both are old
        // enough. The open file keeps the times of the first one.
        let place = Place::new();
        let version = Path::new("/proc/version");
        let open = [
            File::open(version).unwrap(),
            File::open(&place.path).unwrap(),
        ];
        let sum = format!("{:x}", Sha256::digest(fs::read(version).unwrap()));
        let end = Instant::now() + Duration::from_secs(10);
        for path in [version, &place.path] {
            while !Stamp::at(path).unwrap().is_settled(SystemTime::now()) {
                assert!(Instant::now() < end, "{path:?}");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let (times, kept) = (std::cell::Cell::new(0), KeptNono::at(version));
        for _ in 0..3 {
            let check = |path: &Path| {
                times.set(times.get() + 1);
                verify_pinned_binary(path, &sum, 4096)
            };
            kept.checked_with(check).unwrap();
        }
        assert_eq!(times.get(), 3);
        let kept = KeptNono::at(&place.path);
        for _ in 0..3 {
            assert_eq!(place.ask(&kept), Ok(place.number()));
        }
        let known = keeps_times(kind_of_file_system(&open[1]).unwrap());
        assert_eq!(place.times.get(), if known { 1 } else { 3 });
    }

    #[test]
    fn a_change_during_the_check_repeats_it_once() {
        let place = Place::new();
        let changes = |most: u32, text: &'static str| {
            let place = &place;
            move |path: &Path| {
                let checked = place.check(path);
                if place.times.get() <= most {
                    place.put(text);
                }
                checked
            }
        };
        let kept = KeptNono::at(&place.path);
        let file = kept.checked_with(changes(1, "right")).unwrap();
        assert_eq!((file.ino(), place.times.get()), (place.number(), 2));

        place.times.set(0);
        let e = KeptNono::at(&place.path).checked_with(changes(1, "wrong"));
        let e = e.unwrap_err();
        assert!(e.message.contains("its checksum is"), "{}", e.message);
        assert_eq!(place.times.get(), 2);

        // The wrong file is gone again.
        place.times.set(0);
        let file = KeptNono::at(&place.path).checked_with(changes(1, "right"));
        assert_eq!(file.unwrap().ino(), place.number());
        assert_eq!(place.times.get(), 2);

        place.put("right");
        place.times.set(0);
        let e = KeptNono::at(&place.path).checked_with(changes(9, "right"));
        let e = e.unwrap_err();
        assert_eq!(e.kind, RefusalKind::NonoVerificationFailed);
        assert!(e.message.contains("has changed twice"), "{}", e.message);
        assert_eq!(place.times.get(), 2);
    }

    #[test]
    fn a_program_that_hangs_is_stopped() {
        crate::secrets::make_process_non_dumpable().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sleep = stand_in(dir.path(), "hang", "#!/bin/sh\nexec /usr/bin/sleep 30\n");
        let output = run(&sleep, dir.path(), &["30".into()]).unwrap();
        assert_eq!(output.status.code(), Some(124));
    }

    /// The probe and the check of the record both start nono like this.
    #[test]
    fn the_open_file_starts_without_input_or_other_variables() {
        // This test starts itself again, with an input and a variable that could be passed on.
        const INNER: &str = "SANDYARD_TEST_INNER";
        if std::env::var_os(INNER).is_none() {
            let (input, mut more) = io::pipe().unwrap();
            more.write_all(b"planted").unwrap();
            drop(more);
            let name = "nono::tests::the_open_file_starts_without_input_or_other_variables";
            let again = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env(INNER, "1")
                .stdin(input)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&again.stdout);
            assert!(
                said.contains("1 passed") && again.status.success(),
                "{said}"
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let env = stand_in(
            dir.path(),
            "show",
            "#!/bin/sh\n\
             if [ \"$1\" = --null ]; then\n\
             /usr/bin/cat /proc/$$/environ\n\
             exit\n\
             fi\n\
             exec /usr/bin/cat\n",
        );
        let says = |word: &str| {
            let output = run(&env, dir.path(), &[word.into()]).unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let place = |name| dir.path().join(name).display().to_string();
        let [home, state, tmp] = ["home", "state", "tmp"].map(place);
        let expected = format!("HOME={home}\0TMPDIR={tmp}\0XDG_STATE_HOME={state}\0");
        let values = says("--null");
        // Only the names may appear when this fails: the values could be real secrets.
        let names = values.split_terminator('\0');
        let names: Vec<_> = names.map(|v| v.split('=').next().unwrap()).collect();
        assert!(
            values == expected,
            "another value, or another name: {names:?}"
        );
        assert_eq!(says("/usr/bin/cat"), "");
        // The extra step for a non-UTF-8 session must leave the same environment.
        use std::os::unix::ffi::OsStringExt;
        let odd = OsString::from_vec(b"x\xff".to_vec());
        let output = run(&env, dir.path(), &["--null".into(), odd]).unwrap();
        assert!(output.status.success());
        assert!(output.stdout == expected.as_bytes());
    }

    fn listing(servers: &[&str]) -> EffectiveRules {
        let mut rules = EffectiveRules {
            rules: Default::default(),
            preset: None,
            checksum_sha256: String::new(),
        };
        for server in servers {
            let server = validate_server_target(server).unwrap();
            rules.rules.allowed_servers.push(server);
        }
        rules
    }

    /// The network part of the profile that is really on the disk.
    fn written(dir: &Path, name: &str, servers: &[&str], check: NameCheck) -> Value {
        let path = dir.join(name);
        write_profile_for(&path, &listing(servers), &[], check).unwrap();
        let profile: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        profile["network"].clone()
    }

    /// The trap of `--live`: behind another proxy, nono takes an empty list as "every name". Only
    /// the kind of a `--live` yard may have it.
    #[test]
    fn only_a_live_yard_gets_an_open_list() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let dir = dir.path();
        let names = ["b.test", "a.test:8443", "a.test"];
        let listed = json!({ "allow_domain": ["a.test", "b.test"] });
        let nobody = json!({ "allow_domain": [], "deny_domain": ["*"] });
        let open = json!({ "allow_domain": [] });
        let offline = json!({ "block": true });
        assert_eq!(written(dir, "1", &names, NameCheck::Listed), listed);
        assert_eq!(written(dir, "2", &[], NameCheck::Listed), nobody);
        assert_eq!(written(dir, "3", &names, NameCheck::FilterAlone), open);
        assert_eq!(written(dir, "4", &[], NameCheck::FilterAlone), open);
        assert_eq!(written(dir, "5", &names, NameCheck::Offline), offline);
        // The function of every other caller never names the open kind.
        for (name, offline) in [("6", false), ("7", true)] {
            let path = dir.join(name);
            write_profile(&path, &listing(&[]), &[], offline).unwrap();
            let text = fs::read(&path).unwrap();
            let kind = if offline {
                NameCheck::Offline
            } else {
                NameCheck::Listed
            };
            check_written_profile(&text, kind, TODAY).unwrap();
            assert!(check_written_profile(&text, NameCheck::FilterAlone, TODAY).is_err());
        }
        assert_eq!(NameCheck::of_run(true), NameCheck::FilterAlone);
        assert_eq!(NameCheck::of_run(false), NameCheck::Listed);
    }

    /// The routes of a run are on nono's list beside its servers, so that nono sends plain HTTP
    /// to them on to the filter. A live yard keeps its open list, and an offline one its block.
    #[test]
    fn the_routes_of_a_run_are_on_the_list_of_nono() {
        let rules = listing(&["shop.example"]);
        let routes = [
            "git.sandyard.internal".to_owned(),
            "pulls.sandyard.internal".to_owned(),
        ];
        let network =
            |check| profile(&rules, &[], check, &routes, &[], TODAY).unwrap()["network"].clone();
        let listed = json!({
            "allow_domain": ["git.sandyard.internal", "pulls.sandyard.internal", "shop.example"]
        });
        assert_eq!(network(NameCheck::Listed), listed);
        assert_eq!(
            network(NameCheck::FilterAlone),
            json!({ "allow_domain": [] })
        );
        assert_eq!(network(NameCheck::Offline), json!({ "block": true }));
        // Routes alone are a list too, and never the open one.
        let only = profile(&listing(&[]), &[], NameCheck::Listed, &routes, &[], TODAY).unwrap();
        let text = only.to_string().into_bytes();
        check_written_profile(&text, NameCheck::Listed, TODAY).unwrap();
        // Only route names, written as the plan writes them.
        for wrong in [
            "shop.example",
            "GIT.sandyard.internal",
            "*.sandyard.internal",
            "",
        ] {
            let routes = [wrong.to_owned()];
            assert!(
                profile(&rules, &[], NameCheck::Listed, &routes, &[], TODAY).is_err(),
                "{wrong}"
            );
        }
    }

    /// F5 and F12: a `--live` yard loses only nono's check on names. Its walls around files, the
    /// variables, the local sockets and the isolation are those of every other yard.
    #[test]
    fn a_live_profile_differs_only_in_its_names() {
        let mut rules = listing(&["a.test"]);
        rules.rules.tool_dirs = vec!["/opt/tools".into()];
        let vars = ["PATH".to_owned(), "HOME".to_owned()];
        let of = |check| {
            let mut whole = profile(&rules, &vars, check, &[], &[], TODAY).unwrap();
            let network = whole.as_object_mut().unwrap().remove("network").unwrap();
            (whole, network)
        };
        let (listed, listed_names) = of(NameCheck::Listed);
        let (live, live_names) = of(NameCheck::FilterAlone);
        assert_eq!(listed, live);
        assert_ne!(listed_names, live_names);
        assert_eq!(live["linux"]["af_unix_mediation"], "pathname");
        assert_eq!(live["filesystem"]["deny"], json!([NONO_HOME, NONO_STATE]));
    }

    /// Every system without the layer of Landlock keeps its profile, byte for byte. With the layer
    /// one word differs and nothing else, and an offline yard never gets it.
    #[test]
    fn only_a_start_with_the_layer_changes_the_word_about_sockets() {
        let mut rules = listing(&["a.test"]);
        rules.rules.tool_dirs = vec!["/opt/tools".into()];
        let vars = ["PATH".to_owned()];
        let shown = ["/var/ro/lib".into()];
        let of = |check, wall| {
            profile(&rules, &vars, check, &[], &shown, wall).map(|profile| profile.to_string())
        };
        let today = concat!(
            r#"{"environment":{"allow_vars":["PATH"]},"filesystem":{"allow":["/home/yard","/work","#,
            r#""/tmp","/dev/shm"],"deny":["/run/nono-home","/run/nono-state"],"read":["/usr","#,
            r#""/run/sandyard","/run/pixi","/opt/tools","/var/ro/lib"]},"linux":{"#,
            r#""af_unix_mediation":"pathname","isolate":{"ipc":true,"loopback":true,"#,
            r#""mounts":false,"network":true,"uts":true}},"meta":{"name":"sandyard","#,
            r#""version":"1"},"network":{"allow_domain":["a.test"]}}"#,
        );
        for why in [
            WhyBlocked::NoStarter,
            WhyBlocked::Agent,
            WhyBlocked::NotTried,
            WhyBlocked::NoRight,
            WhyBlocked::NotHeld,
        ] {
            assert_eq!(
                of(NameCheck::Listed, SocketWall::Blocked(why)).unwrap(),
                today
            );
        }
        let word = |mode| format!(r#""af_unix_mediation":"{mode}""#);
        for check in [NameCheck::Listed, NameCheck::FilterAlone] {
            let (blocked, own) = (
                of(check, TODAY).unwrap(),
                of(check, SocketWall::OwnOnly).unwrap(),
            );
            assert_eq!(own, blocked.replace(&word("pathname"), &word("off")));
            assert_ne!(own, blocked);
            // The file must fit the decision, whichever of the two is wrong.
            let fits = |text: &str, wall| check_written_profile(text.as_bytes(), check, wall);
            fits(&blocked, TODAY).unwrap();
            fits(&own, SocketWall::OwnOnly).unwrap();
            for (text, wall) in [
                (own.clone(), TODAY),
                (blocked.clone(), SocketWall::OwnOnly),
                (blocked.replace(&word("pathname"), &word("abstract")), TODAY),
                (blocked.replace("af_unix_mediation", "other"), TODAY),
                (
                    own.replace("af_unix_mediation", "other"),
                    SocketWall::OwnOnly,
                ),
            ] {
                let e = fits(&text, wall).unwrap_err();
                assert!(e.message.contains("socket files"), "{e}");
            }
        }
        assert!(of(NameCheck::Offline, TODAY).is_ok());
        assert!(of(NameCheck::Offline, SocketWall::OwnOnly).is_err());
        let offline = of(NameCheck::Offline, TODAY).unwrap();
        let open = offline.replace(&word("pathname"), &word("off"));
        for (text, wall) in [(&offline, TODAY), (&open, SocketWall::OwnOnly)] {
            let fits = check_written_profile(text.as_bytes(), NameCheck::Offline, wall);
            assert_eq!(fits.is_ok(), wall == TODAY, "{text}");
        }
    }

    /// The check after writing refuses every network part that does not fit the kind, so that a
    /// mistake in [`profile`] cannot open nono's list in an ordinary yard.
    #[test]
    fn a_written_profile_must_fit_its_kind() {
        let with = |network: Value| {
            json!({ "network": network, "linux": { "af_unix_mediation": "pathname" } })
                .to_string()
                .into_bytes()
        };
        let open = with(json!({ "allow_domain": [] }));
        let missing = with(json!({}));
        let only_deny = with(json!({ "deny_domain": ["*"] }));
        let narrow_deny = with(json!({ "allow_domain": [], "deny_domain": ["x.test"] }));
        let wider = with(json!({ "allow_domain": ["a.test"], "deny_domain": ["*"] }));
        let nobody = with(json!({ "allow_domain": [], "deny_domain": ["*"] }));
        let listed = with(json!({ "allow_domain": ["a.test"] }));
        let blocked = with(json!({ "block": true }));
        let both = with(json!({ "block": true, "allow_domain": [] }));
        // Names that nono reads more widely than the rules allow, or that are no names.
        let star = with(json!({ "allow_domain": ["a.test", "*"] }));
        let empty = with(json!({ "allow_domain": [""] }));
        let dot = with(json!({ "allow_domain": [".a.test"] }));
        let suffix = with(json!({ "allow_domain": ["*.a.test"] }));
        let upper = with(json!({ "allow_domain": ["A.test"] }));
        let port = with(json!({ "allow_domain": ["a.test:443"] }));
        let number = with(json!({ "allow_domain": [1] }));
        let fits = |text: &[u8], check| check_written_profile(text, check, TODAY).is_ok();
        use NameCheck::*;
        for wrong in [
            &open,
            &missing,
            &only_deny,
            &narrow_deny,
            &wider,
            &blocked,
            &both,
            &star,
            &empty,
            &dot,
            &suffix,
            &upper,
            &port,
            &number,
        ] {
            assert!(!fits(wrong, Listed), "{}", String::from_utf8_lossy(wrong));
        }
        assert!(fits(&nobody, Listed) && fits(&listed, Listed));
        assert!(fits(&open, FilterAlone));
        for wrong in [&missing, &nobody, &listed, &blocked, &both] {
            assert!(
                !fits(wrong, FilterAlone),
                "{}",
                String::from_utf8_lossy(wrong)
            );
        }
        assert!(fits(&blocked, Offline));
        for wrong in [&open, &nobody, &listed, &both] {
            assert!(!fits(wrong, Offline), "{}", String::from_utf8_lossy(wrong));
        }
        assert!(!fits(b"not json", Listed));
        let e = check_written_profile(&open, Listed, TODAY).unwrap_err();
        assert!(e.message.contains("not on the list"), "{e}");
    }

    #[test]
    fn the_installed_program_keeps_its_place_in_a_yard() {
        let installed = exchanged("/usr/bin/true", PROGRAM[0]);
        assert_eq!(place_in_yard(&installed), PROGRAM[0]);
    }
}
