//! One lock between the upgrade of the stores and everything that uses them.
//!
//! `<data>/upgrade/lock` is held shared by every start, every command for keys or pushing, and
//! every route helper. `<data>/upgrade/state` says `0.3` once the stores have their new form. Only
//! the first command on an older store takes the lock alone, makes sure that nothing older still
//! works, and runs [`MOVES`]. The program from before knows nothing of this lock, so the upgrade
//! looks for its yards, services and processes.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::folders::{
    at, child, ensure_private_dir, error, euid, optional_anchor, pinned, private, refuse,
};
use crate::types::{Refusal, RefusalKind, SandyardPaths, SandyardResult};
use crate::yards::{optional, regular, resolved};

/// How long a command waits for the lock, and for all that has just started. An upgrade takes less.
const WAIT: Duration = Duration::from_secs(10);
/// How long each process that has just started may take until it has the lock file open.
const JUST_STARTED: Duration = Duration::from_secs(2);
const CURRENT: &str = "0.3\n";
const MOVING: &str = "migrating\n";

/// The first argument of every helper, see `cli::parse_and_dispatch`.
const ROLES: [&str; 7] = [
    "internal-supervisor",
    "internal-cleanup",
    "internal-filter",
    "internal-route",
    "internal-starter",
    "internal-offline",
    "internal-rule-check",
];

/// What brings an older store into the form of this version, in this order. Nothing else in the
/// program moves an old store. Each one runs while nothing else uses the stores. It can be stopped
/// at any point, and then runs again from its beginning. It must never call [`before`] or
/// [`require`]: it would wait for itself.
const MOVES: &[fn(&SandyardPaths) -> SandyardResult<()>] = &[
    crate::push::apps::move_app_store,
    #[cfg(any(test, debug_assertions))]
    test_move,
];

/// Stays in the middle of the upgrade for as long as a test wants.
#[cfg(any(test, debug_assertions))]
fn test_move(paths: &SandyardPaths) -> SandyardResult<()> {
    while paths.config_file.with_file_name("test-move").exists() {
        sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Launch,
    Credentials,
    /// Changes nothing, so it makes nothing on a computer without any data of Sandyard.
    Read,
    RouteHelper,
}

/// The stores have the form of this version, and no upgrade begins while this exists.
#[derive(Debug)]
pub struct Guard {
    lock: File,
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Closing is not enough: a child that was started at this moment still has the open file.
        let _ = self.lock.unlock();
    }
}

impl Guard {
    /// Takes the lock, or returns false if another one holds it.
    fn try_take(&self, alone: bool) -> SandyardResult<bool> {
        let taken = match alone {
            true => self.lock.try_lock(),
            false => self.lock.try_lock_shared(),
        };
        match taken {
            Ok(()) => Ok(true),
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(e)) => Err(error(e)),
        }
    }

    /// A moment, or the refusal once the time is over.
    fn wait(&self, end: Instant) -> SandyardResult<()> {
        if Instant::now() >= end {
            let holder = holder(&self.lock).unwrap_or("another program".to_owned());
            return Err(blocked(
                format!("The stores of Sandyard are in use by {holder}."),
                "Wait until it has ended, and try again.",
            ));
        }
        sleep(Duration::from_millis(20));
        Ok(())
    }
}

fn blocked(message: impl Into<String>, next_step: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::UpgradeBlocked, message).with_hint(next_step)
}

/// Check storage for a preview. Unlike a read command this must never start
/// or resume an upgrade. Keep the guard until all store reads are finished.
pub fn inspect(paths: &SandyardPaths) -> SandyardResult<Option<Guard>> {
    let place = resolved(paths)?.yards_dir.with_file_name("upgrade");
    let empty = || {
        if Old::find(paths)?.any() {
            return Err(not_upgraded());
        }
        Ok(None)
    };
    let Some(dir) = optional_anchor(&place)? else {
        return empty();
    };
    private(&dir).map_err(at(&place))?;
    let guard = if let Some(entry) = optional(&dir, "lock").map_err(at(&place))? {
        let guard = Guard {
            lock: checked_lock(entry).map_err(at(&place.join("lock")))?,
        };
        if !guard.try_take(false)? {
            return Err(blocked(
                "The stores are being upgraded.",
                "Wait until the upgrade has ended and try again.",
            ));
        }
        Some(guard)
    } else {
        // An unlocked state can explain a refusal, but cannot authorize a read.
        None
    };
    match read_state(&dir, &place)?.as_deref() {
        Some(CURRENT) if guard.is_some() => Ok(guard),
        Some(MOVING) => Err(blocked(
            "An upgrade of the stores was interrupted.",
            "Start the agent again to finish the upgrade.",
        )),
        None => empty(),
        Some(_) => Err(not_upgraded()),
    }
}

/// `None` only for [`Operation::Read`] on a computer without any data of Sandyard.
pub fn before(paths: &SandyardPaths, operation: Operation) -> SandyardResult<Option<Guard>> {
    // Only this folder must be in order here. The stores check the way to them when they are used.
    let place = paths.yards_dir.with_file_name("upgrade");
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let dir = match open.open(&place).map(Some) {
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        dir => dir.map_err(error).map_err(at(&place))?,
    };
    let dir = match dir {
        Some(dir) => dir,
        None if operation == Operation::RouteHelper => return Err(not_upgraded()),
        None if operation == Operation::Read && !Old::find(paths)?.any() => return Ok(None),
        None => {
            let place = resolved(paths)?.yards_dir.with_file_name("upgrade");
            ensure_private_dir(&place)?.into_fd().into()
        }
    };
    private(&dir).map_err(at(&place))?;
    let guard = Guard {
        lock: open_lock(&dir).map_err(at(&place.join("lock")))?,
    };
    let end = Instant::now() + WAIT;
    loop {
        while !guard.try_take(false)? {
            guard.wait(end)?;
        }
        if read_state(&dir, &place)?.as_deref() == Some(CURRENT) {
            return Ok(Some(guard));
        }
        // The start before it has done the upgrade.
        if operation == Operation::RouteHelper {
            return Err(not_upgraded());
        }
        // Two that both keep their shared lock would wait for each other.
        guard.lock.unlock().map_err(error)?;
        guard.wait(end)?;
        if guard.try_take(true)? {
            // Another one may have been first.
            let state = read_state(&dir, &place)?;
            if state.as_deref() != Some(CURRENT) {
                upgrade(paths, &guard, state.is_some(), end, |text| {
                    write_state(&dir, &place, text)
                })?;
            }
        }
    }
}

/// Only for the one that has the lock alone.
fn upgrade(
    paths: &SandyardPaths,
    guard: &Guard,
    was_stopped: bool,
    end: Instant,
    write: impl Fn(&str) -> SandyardResult<()>,
) -> SandyardResult<()> {
    let old = Old::find(paths)?;
    // A new store does not ask what is open: a key that an older command still stores there has the
    // old form, and no project can use it before it is granted.
    if was_stopped || old.any() {
        old.is_at_rest(&guard.lock, end)?;
        write(MOVING)?;
        // Before the moves, so that no end in between can take it away.
        old.tell();
        for step in MOVES {
            step(paths)?;
        }
    }
    write(CURRENT)
}

/// For a command that writes. Shared beside shared never waits, so it may be called again by a
/// command that has a guard.
pub fn require(paths: &SandyardPaths) -> SandyardResult<Guard> {
    before(paths, Operation::Credentials)?.ok_or_else(not_upgraded)
}

fn not_upgraded() -> Refusal {
    blocked(
        "The stores of Sandyard do not have the form of this version yet.",
        "Start the agent again. Its start finishes the upgrade.",
    )
}

fn open_lock(dir: &File) -> SandyardResult<File> {
    if optional(dir, "lock")?.is_none() {
        let mut new = OpenOptions::new();
        new.write(true).create_new(true).mode(0o600);
        match new.open(pinned(dir).join("lock")) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(error(e)),
            _ => {}
        }
    }
    checked_lock(child(dir, Path::new("lock")).map_err(error)?)
}

fn checked_lock(entry: File) -> SandyardResult<File> {
    regular(&entry)?;
    File::open(pinned(&entry)).map_err(error)
}

fn read_state(dir: &File, place: &Path) -> SandyardResult<Option<String>> {
    let path = place.join("state");
    let Some(entry) = optional(dir, "state").map_err(at(&path))? else {
        return Ok(None);
    };
    regular(&entry).map_err(at(&path))?;
    let mut bytes = Vec::new();
    File::open(pinned(&entry))
        .and_then(|file| file.take(64).read_to_end(&mut bytes))
        .map_err(error)
        .map_err(at(&path))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match text.as_str() {
        CURRENT | MOVING => Ok(Some(text)),
        "" => Err(blocked(
            format!("The file {path:?} is empty, so the state of the stores is unknown."),
            "Delete this file and try again. Sandyard then looks at the stores once more.",
        )),
        _ => Err(blocked(
            format!("The stores have the form {:?}, see {path:?}.", text.trim()),
            "A newer Sandyard was here. Use that one.",
        )),
    }
}

fn write_state(dir: &File, place: &Path, text: &str) -> SandyardResult<()> {
    let (new, file) = (pinned(dir).join(".state"), pinned(dir).join("state"));
    let write = || {
        match fs::remove_file(&new) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut options = OpenOptions::new();
        let mut out = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        out.write_all(text.as_bytes())?;
        out.sync_all()?;
        fs::rename(&new, &file)?;
        File::open(pinned(dir))?.sync_all()
    };
    write().map_err(|e: io::Error| {
        let next_step = match e.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
                "Make some room on this disk, and try again.".to_owned()
            }
            _ => format!("Make sure that you can write to {place:?}, and try again."),
        };
        blocked(
            format!("Could not write the state of the stores: {e}."),
            next_step,
        )
    })
}

/// What an older version has left.
struct Old {
    yards_dir: std::path::PathBuf,
    yards: Vec<OsString>,
    has_key: bool,
    has_app: bool,
    /// Anything else for pushing, and secrets that nothing names.
    has_rest: bool,
}

impl Old {
    fn find(paths: &SandyardPaths) -> SandyardResult<Self> {
        let yards_dir = resolved(paths)?.yards_dir;
        let names = |path: &Path, only_folders: bool| {
            let Some(dir) = optional_anchor(path)? else {
                return Ok(Vec::new());
            };
            let list = || -> io::Result<Vec<OsString>> {
                let mut names = Vec::new();
                for entry in fs::read_dir(pinned(&dir))? {
                    let entry = entry?;
                    if !only_folders || entry.file_type()?.is_dir() {
                        names.push(entry.file_name());
                    }
                }
                Ok(names)
            };
            list().map_err(error).map_err(at(path))
        };
        let push = names(&yards_dir.with_file_name("push"), false)?;
        Ok(Self {
            // A file or a link there is no yard.
            yards: names(&yards_dir, true)?,
            has_key: !names(&yards_dir.with_file_name("keys"), false)?.is_empty(),
            has_app: push.iter().any(|name| name == "app.json"),
            has_rest: !push.is_empty()
                || !names(&yards_dir.with_file_name("secrets"), false)?.is_empty(),
            yards_dir,
        })
    }

    fn any(&self) -> bool {
        self.has_key || self.has_rest || !self.yards.is_empty()
    }

    fn tell(&self) {
        let mut text = String::new();
        if self.has_key {
            text += "\
sandyard: upgraded: a stored key now works only in the projects that you grant it to.
  See your keys:    sandyard key ls
  Grant a key:      sandyard key grant <NAME> --project <DIR>
  Remove a key:     sandyard key rm <NAME>
";
        }
        if self.has_app {
            text += "\
sandyard: upgraded: a GitHub App now pushes only for the projects that you grant it to.
  Grant the App:    sandyard push grant --app-id <ID> --project <DIR>
";
        }
        if !text.is_empty() {
            text += "Do not start an older sandyard any more. It does not know the grants.\n";
            let _ = io::stderr().write_all(text.as_bytes());
        }
    }

    /// Refuses while anything from before this version works, and when that cannot be found out.
    fn is_at_rest(&self, lock: &File, end: Instant) -> SandyardResult<()> {
        for yard in &self.yards {
            let path = self.yards_dir.join(yard);
            if is_locked(&path).map_err(at(&path))? {
                return Err(blocked(
                    format!("The yard {:?} is in use.", yard.to_string_lossy()),
                    "Stop its run with `sandyard stop`, or wait until the command that uses it has \
                     ended, and try again.",
                ));
            }
        }
        if let Some(unit) = running_service()? {
            return Err(blocked(
                format!("The service {unit:?} of a yard runs or starts."),
                "Stop the run with `sandyard stop`, and try again.",
            ));
        }
        let mut seen = HashMap::new();
        while let Some((process, name)) = other_process(lock)? {
            let now = Instant::now();
            if now >= end || now >= *seen.entry(process).or_insert(now) + JUST_STARTED {
                return Err(blocked(
                    format!("Another Sandyard is open: {name}, process {process}."),
                    format!(
                        "Stop its yard with `sandyard stop`, or end the command in its terminal. \
                         If it stays, `kill {process}` ends it. Then try again."
                    ),
                ));
            }
            sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}

fn is_locked(yard: &Path) -> SandyardResult<bool> {
    // It may have been deleted since.
    let Some(dir) = optional_anchor(yard)? else {
        return Ok(false);
    };
    let Some(entry) = optional(&dir, ".lock")? else {
        return Ok(false);
    };
    if !entry.metadata().map_err(error)?.is_file() {
        return Err(refuse("the lock of the yard is not an ordinary file"));
    }
    let lock = File::open(pinned(&entry)).map_err(error)?;
    match lock.try_lock() {
        Ok(()) => lock.unlock().map(|()| false).map_err(error),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(error(e)),
    }
}

fn running_service() -> SandyardResult<Option<String>> {
    let unknown = |why: &str| {
        blocked(
            format!("Could not ask systemd whether a yard of an older version runs. {why}"),
            "Log in as this user, not with `su` or `sudo`, and run this command there once. Only \
             this one upgrade needs it.",
        )
    };
    let properties = "Id,LoadState,ActiveState,Job";
    let question = ["show", "--all", "-p", properties, "sandyard-*.service"];
    let reply = crate::service::manager("/usr/bin/systemctl", &question)
        .map_err(|refusal| unknown(&refusal.message))?;
    for unit in reply.split("\n\n").filter(|unit| !unit.trim().is_empty()) {
        let field = |name: &str| {
            let value = unit.lines().find_map(|line| line.strip_prefix(name));
            value.ok_or_else(|| unknown("Its answer is not complete."))
        };
        let (id, load) = (field("Id=")?, field("LoadState=")?);
        let (active, job) = (field("ActiveState=")?, field("Job=")?);
        let ended = matches!(active, "inactive" | "failed") && job.is_empty();
        // `sandyard check` makes a service with nothing in it.
        let is_probe = id.starts_with(crate::budget::PROBE);
        if load != "not-found" && !ended && !is_probe {
            return Ok(Some(id.to_owned()));
        }
    }
    Ok(None)
}

/// A Sandyard program of this user, with its number, that does not have the lock file open. One
/// that has it open is of this version and waits for us.
fn other_process(lock: &File) -> SandyardResult<Option<(u32, String)>> {
    let unknown = |e: io::Error| {
        blocked(
            format!("Could not look for programs of an older version in /proc: {e}."),
            "Run this command outside any sandbox or container once.",
        )
    };
    let ours = lock.metadata().map_err(error)?;
    for entry in fs::read_dir("/proc").map_err(unknown)? {
        let name = entry.map_err(unknown)?.file_name();
        let Some(process) = name.to_str().and_then(|name| name.parse().ok()) else {
            continue;
        };
        if process == std::process::id() {
            continue;
        }
        match sandyard_name(process) {
            Ok(Some(name)) if !has_open(process, &ours) => return Ok(Some((process, name))),
            Ok(_) => {}
            // It has just ended.
            Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {}
            Err(e) => return Err(unknown(e)),
        }
    }
    Ok(None)
}

/// What to call this process of this user if it is a Sandyard program. Its `exe` is not asked,
/// because some helpers and commands hide it.
fn sandyard_name(process: u32) -> io::Result<Option<String>> {
    let read = |file: &str| fs::read(format!("/proc/{process}/{file}"));
    let status = String::from_utf8_lossy(&read("status")?).into_owned();
    let field = |name: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(name));
        value.unwrap_or_default().trim()
    };
    let is_ours = field("Uid:")
        .split_whitespace()
        .any(|id| id == euid().to_string());
    if !is_ours || field("State:").starts_with('Z') {
        return Ok(None);
    }
    let line = String::from_utf8_lossy(&read("cmdline")?).into_owned();
    let mut words = line.split('\0');
    let program = words.next().unwrap_or_default().rsplit('/').next();
    // Also a copy with the version in its name.
    let is_named = |name: &str| {
        name.strip_prefix("sandyard").is_some_and(|rest| {
            let version = rest.trim_start_matches(['-', '_', '.', 'v']);
            matches!(rest, "" | "-wall") || version.starts_with(|c: char| c.is_ascii_digit())
        })
    };
    let is_role = |word: &&str| ROLES.contains(word);
    if !is_named(field("Name:"))
        && !program.is_some_and(is_named)
        && !words.clone().next().as_ref().is_some_and(is_role)
    {
        return Ok(None);
    }
    // Only its first plain words, such as `sandyard key add`.
    let plain = |word: &&str| {
        word.starts_with(|c: char| c.is_ascii_lowercase())
            && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    };
    let words: Vec<_> = words.take(2).take_while(plain).collect();
    Ok(Some(format!("`sandyard {}`", words.join(" "))))
}

/// False also when it hides its files: whoever takes the lock here does that first.
fn has_open(process: u32, file: &fs::Metadata) -> bool {
    let Ok(open) = fs::read_dir(format!("/proc/{process}/fd")) else {
        return false;
    };
    open.flatten()
        .filter_map(|entry| fs::metadata(entry.path()).ok())
        .any(|other| (other.dev(), other.ino()) == (file.dev(), file.ino()))
}

/// Who has taken the lock, if that can be known.
fn holder(lock: &File) -> Option<String> {
    let inode = format!(":{}", lock.metadata().ok()?.ino());
    let locks = fs::read_to_string("/proc/locks").ok()?;
    // `1: FLOCK  ADVISORY  WRITE 12345 00:25:67890 0 EOF`
    let process = locks.lines().find_map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        let ours = words.get(1) == Some(&"FLOCK") && words.get(5)?.ends_with(&inode);
        ours.then(|| words[4].parse::<u32>().ok())?
    })?;
    let name = match sandyard_name(process).ok()? {
        Some(name) => name,
        None => format!(
            "{:?}",
            fs::read_to_string(format!("/proc/{process}/comm"))
                .ok()?
                .trim()
        ),
    };
    Some(format!("{name}, process {process}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_with_the_open_file_does_not_keep_the_lock() {
        let dir = tempfile::tempdir_in("target").unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        let guard = require(&paths).unwrap();
        // What a child has that was started at this moment.
        let inherited = guard.lock.try_clone().unwrap();
        let other = File::open(dir.path().join("share/sandyard/upgrade/lock")).unwrap();
        assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
        drop(guard);
        other.try_lock().unwrap();
        drop(inherited);
    }
}
