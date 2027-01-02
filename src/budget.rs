//! Admission and kernel readback for the per-owner transient slice.
//! The lock spans enumeration and StartTransientUnit. There is no reservation
//! file to outlive a killed launcher or supervisor.
use crate::terminal::asked_to_end;
use crate::{
    memory::{Free, MOST_YARDS},
    rules::MIN_MEMORY_BYTES,
    service::manager,
    types::{
        ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind, Rules, SandyardResult,
        SharedLimits,
    },
};
use std::{
    collections::HashSet,
    fs::{self, File, TryLockError},
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(crate) const SLICE: &str = "sandyard.slice";
/// Yards give way to the desktop when processors are busy, and still use everything when it is idle.
pub(crate) const CPU_WEIGHT: u64 = 20;
/// The services of the check begin with this. No run can have a colon in its name.
pub(crate) const PROBE: &str = "sandyard-probe:";
/// The slice has the limits of its first service until its last one ends.
pub(crate) const OTHER_LIMITS: &str = "Stop the running yards, and check [shared] in your rules.";
const CTL: &str = "/usr/bin/systemctl";
/// How long a small service of a start stays in the slice when nobody ends it, because the start was
/// killed.
const HOLDER_SECONDS: u64 = 10;
/// How long a start waits until the slice has settled. After many quick starts, systemd waits some
/// seconds before it removes an empty slice, and one with other limits is in the way until then. So is
/// one that only the service of a killed start holds, until that service ends by itself.
/// This is less than [`WAIT`], so one start that waits here does not stop the next one.
const SETTLE: Duration = Duration::from_secs(HOLDER_SECONDS + 2);
/// How long a start waits for the others. One start holds the lock for a fraction of a second, and
/// for some seconds when systemd is slow. Several can be in front, and nobody keeps their order.
const WAIT: Duration = Duration::from_secs(30);
/// After this time the owner reads what the start waits for.
const QUIET: Duration = Duration::from_secs(3);

fn failed(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::LimitsNotEnforced, message)
}
fn io(e: std::io::Error) -> Refusal {
    failed(format!("Cannot check the shared slice. {e}"))
}

pub(crate) fn host_memory() -> SandyardResult<u64> {
    fs::read_to_string("/proc/meminfo")
        .map_err(io)?
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().strip_suffix(" kB"))
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(|v| v.checked_mul(1024))
        .ok_or_else(|| failed("Cannot determine host memory."))
}

/// Whether the slice may have a processor limit above those of the yards. The one place that decides it.
///
/// Before Linux 6.18, a program that wakes while the slice is at its limit can wait for tens of seconds,
/// although its own yard may go on. When it holds the journal of the file system at that moment, every
/// write of the computer waits for it. 6.18 repaired this (fcd394866e3d), and since then a program at a
/// limit stops only on its way out of the kernel (e1fad12dcb66). Without a limit above the yards it
/// cannot happen, so a version that nobody can read counts as an old one.
fn slice_may_have_a_cpu_limit(release: &str) -> bool {
    fn number(text: &str) -> Option<(u32, &str)> {
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        let (number, rest) = text.split_at(digits);
        Some((number.parse().ok()?, rest))
    }
    let version = || {
        let (major, rest) = number(release)?;
        let (minor, rest) = number(rest.strip_prefix('.')?)?;
        // The rest is a patch level or a suffix, as in 6.12.57+deb13-amd64, 6.18-rc3 or 7.0.0-48-generic.
        let ends = rest.trim_end().is_empty() || rest.starts_with(['.', '-', '+']);
        ends.then_some((major, minor))
    };
    version().is_some_and(|version| version >= (6, 18))
}

/// What `uname -r` says.
pub(crate) fn release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default()
}

fn processors() -> SandyardResult<u32> {
    let count = fs::read_to_string("/proc/stat")
        .map_err(io)?
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    Ok(count as u32)
}

/// The smallest `cpus` of one yard, in percent, that is expected to hold up the disk for less than a
/// second. `None` where every number is harmless.
pub(crate) fn harmless_yard_cpu() -> SandyardResult<Option<u32>> {
    Ok(harmless_on(&release(), processors()?))
}

/// Before Linux 6.18, a yard at its limit stops wherever it is, also with the journal of the file system
/// in its hands. It can owe one tick for each processor by then: 4 ms on a kernel with 250 ticks in a
/// second, and only 1 ms on the 6.8 of Ubuntu 24.04. Its limit pays that back: 4 ms x processors /
/// `cpus`. So it takes up to a second when `cpus` is 0.004 x processors. This follows from the source of
/// the kernel, and nobody has measured it.
fn harmless_on(release: &str, processors: u32) -> Option<u32> {
    let old = !slice_may_have_a_cpu_limit(release);
    old.then(|| processors.saturating_mul(2) / 5 + 1)
}

/// The file of the owner's own that gives the slice a processor limit. The files of systemd come in the
/// order in which they count, and `CPUQuota=` without a number takes back what an earlier one says.
/// Sandyard writes only that into such a file, so a number is always the owner's.
fn own_cpu_limit(drop_ins: &str) -> Option<&str> {
    let mut found = None;
    let left = leftover();
    for file in drop_ins.split_whitespace() {
        if is_own_leftover(file, &left) {
            continue;
        }
        let Ok(text) = fs::read_to_string(file) else {
            // Nobody knows what it says, and no limit of the owner goes away without a word.
            found = Some(file);
            continue;
        };
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=')
                && key.trim() == "CPUQuota"
            {
                found = (!value.trim().is_empty()).then_some(file);
            }
        }
    }
    found
}

pub(crate) fn limits(rules: &Rules) -> SandyardResult<SharedLimits> {
    limits_on(&release(), rules)
}

pub(crate) fn limits_on(release: &str, rules: &Rules) -> SandyardResult<SharedLimits> {
    limits_for(release, host_memory()?, processors()?, rules)
}

fn limits_for(
    release: &str,
    memory: u64,
    cpus: u32,
    rules: &Rules,
) -> SandyardResult<SharedLimits> {
    let mut limits = SharedLimits::from_host_capacity(
        memory,
        cpus,
        rules.shared_memory_limit_bytes,
        rules.shared_cpu_quota_percent,
    )?;
    if limits.max_memory_bytes < MIN_MEMORY_BYTES {
        return Err(crate::rules::too_little_host_memory(memory));
    }
    if !slice_may_have_a_cpu_limit(release) {
        limits.cpu_quota_percent = None;
    }
    Ok(limits)
}

pub(crate) struct Admission {
    create: bool,
    /// Ends before the lock. Its service may be the last one in the slice after a failed start.
    _holder: Option<Holder>,
    _lock: File,
}

#[cfg(test)]
const HOLDERS: &str = "sandyard-probe:hold-*";

/// The slice ends with its last service, and no yard asks the starts before it ends. When that
/// happens between the last look and the start of the next yard, systemd makes a new slice without
/// limits, and the supervisor refuses the yard. So a small service keeps the slice until then.
struct Holder(String);

impl Holder {
    fn new() -> SandyardResult<Self> {
        let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        let number = format!("{}-{}", std::process::id(), since.as_nanos());
        let unit = format!("{PROBE}hold-{number}.service");
        let args = [
            "--quiet",
            "--collect",
            &format!("--slice={SLICE}"),
            &format!("--unit={unit}"),
            "--property=MemoryMax=16M",
            "--property=TasksMax=4",
            // When the launcher is killed, it ends by itself.
            "/usr/bin/sleep",
            &HOLDER_SECONDS.to_string(),
        ];
        manager("/usr/bin/systemd-run", &args)?;
        Ok(Self(unit))
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = manager(CTL, &["stop", &self.0]);
    }
}

fn field<'a>(record: &'a str, key: &str) -> SandyardResult<&'a str> {
    record
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .ok_or_else(|| failed(format!("Missing systemd field {key}")))
}

const MIB: u64 = 1024 * 1024;

/// Only what helps with these numbers. A yard may have [`MIN_MEMORY_BYTES`] or more.
fn room_hint(used: u64, requested: u64, cap: u64) -> String {
    let free = cap.saturating_sub(used);
    let at_most = |bytes: u64| {
        let mib = bytes / MIB;
        format!("this one at most {mib} MiB, with `--memory {mib}M`")
    };
    let end = format!(
        "End running yards until {} MiB are free",
        requested.div_ceil(MIB)
    );
    match (requested <= cap, free >= MIN_MEMORY_BYTES) {
        (true, true) => format!("{end}, or give {}.", at_most(free)),
        (true, false) => format!("{end}."),
        (false, true) => format!("Give {}.", at_most(free)),
        (false, false) if cap >= MIN_MEMORY_BYTES => {
            format!("End the running yards, and give {}.", at_most(cap))
        }
        (false, false) => format!(
            "A yard needs at least {} MiB. Set a higher `memory` below `[shared]` in your rules.",
            MIN_MEMORY_BYTES / MIB
        ),
    }
}

/// Each yard needs a place in the watch and its guaranteed memory. Only probes request zero.
fn capacity(taken: &Taken, requested: u64, l: &SharedLimits) -> SandyardResult<()> {
    if requested != 0 && taken.groups >= MOST_YARDS {
        let message = format!(
            "{} yards are running or still held by Linux. The limit is {MOST_YARDS} yards.",
            taken.groups
        );
        return Err(Refusal::new(RefusalKind::SharedLimitExceeded, message)
            .with_hint("At least one yard must end before another can start."));
    }
    let (used, cap) = (taken.bytes, l.max_memory_bytes);
    if used.checked_add(requested).is_none_or(|sum| sum > cap) {
        let mut message = format!(
            "All yards together may use {} MiB of memory. Running yards have {} MiB of it \
             guaranteed, and this yard needs {} MiB.",
            cap / MIB,
            used.div_ceil(MIB),
            requested.div_ceil(MIB)
        );
        message += &taken.names();
        if taken.older {
            message += " A yard that an earlier version of Sandyard started counts with all the \
                        memory that it may use, until it ends.";
        }
        let mut hint = room_hint(used, requested, cap);
        hint += &without_option(cap.saturating_sub(used), requested, 0, l);
        return Err(Refusal::new(RefusalKind::SharedLimitExceeded, message).with_hint(hint));
    }
    Ok(())
}

/// Nobody can guarantee memory that programs outside the yards have. And below the line of the watch a new
/// yard could be the reason why another one ends, see [`Free`].
fn computer_has(
    free: &Free,
    taken: &Taken,
    requested: u64,
    l: &SharedLimits,
) -> SandyardResult<()> {
    let needs = free.for_a_start(requested);
    // A probe asks for no place.
    if requested == 0 || free.usable >= needs {
        return Ok(());
    }
    let mut hint = "Close programs that use much memory".to_owned();
    let mut message = if free.available < needs {
        format!(
            "This computer has only {} MiB of memory available",
            free.available / MIB
        )
    } else {
        hint = "Try again when the disk has written more. Or close programs that use much memory"
            .to_owned();
        format!(
            "This computer has {} MiB of memory available, but {} MiB of it are files that the disk \
             still has to write",
            free.available / MIB,
            (free.available - free.usable).div_ceil(MIB)
        )
    };
    message += &if needs > requested {
        format!(
            ", and a start needs {} MiB. With less, Sandyard may soon have to end a yard.",
            needs.div_ceil(MIB)
        )
    } else {
        format!(", and this yard needs {} MiB.", needs.div_ceil(MIB))
    };
    if taken.bytes > 0 {
        message += &format!(
            " Running yards have {} MiB guaranteed.",
            taken.bytes.div_ceil(MIB)
        );
        hint += ", or end a running yard";
    }
    message += &taken.names();
    hint += ".";
    hint += &without_option(free.usable, requested, free.needs, l);
    Err(Refusal::new(RefusalKind::SharedLimitExceeded, message).with_hint(hint))
}

/// For a yard that asks for its whole limit, when its part alone would fit into `room`. Every start needs
/// at least `least`.
fn without_option(room: u64, requested: u64, least: u64, l: &SharedLimits) -> String {
    let part = l.part_of(requested).max(least);
    if part < requested && part <= room {
        format!(
            " Without `--guarantee-memory` it needs only {} MiB.",
            part.div_ceil(MIB)
        )
    } else {
        String::new()
    }
}

/// Nobody starts a service in the slice while this is held.
pub(crate) fn hold_starts() -> SandyardResult<File> {
    hold_starts_unless(|| Ok(()))
}

/// The same, but an error of `stop` ends the wait.
fn hold_starts_unless(stop: impl Fn() -> SandyardResult<()>) -> SandyardResult<File> {
    // HOME, the workspace, and even the spelling of XDG_RUNTIME_DIR may
    // differ between launchers. Lock one stable inode for the user manager.
    let uid = fs::metadata("/proc/self").map_err(io)?.uid();
    let lock = open_lock(Path::new(&format!("/run/user/{uid}/systemd")))?;
    wait_for_starts(&lock, WAIT, QUIET, stop, || {
        // Nobody may hear it any more, and `eprintln!` would panic.
        let _ = writeln!(
            std::io::stderr(),
            "Sandyard waits for another start or check to finish, for up to {} seconds.",
            WAIT.as_secs()
        );
    })?;
    Ok(lock)
}

/// The folder is there while the systemd of the user runs.
fn open_lock(folder: &Path) -> SandyardResult<File> {
    File::open(folder).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => io(e).with_hint(
            "The systemd of your user does not run. Log in directly as this user, for example at \
             the desktop or with SSH, and not with `su` or `sudo`.",
        ),
        _ => io(e),
    })
}

/// A start that is stopped with Ctrl+Z keeps its lock. The others must say so, and not wait too.
fn wait_for_starts(
    lock: &File,
    limit: Duration,
    quiet: Duration,
    stop: impl Fn() -> SandyardResult<()>,
    tell: impl FnOnce(),
) -> SandyardResult<()> {
    let begin = Instant::now();
    let (end, mut tell) = (begin + limit, Some(tell));
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(io(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < end => {
                stop()?;
                if begin.elapsed() >= quiet
                    && let Some(tell) = tell.take()
                {
                    tell();
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(failed(format!(
                    "Another start or check of Sandyard has not finished within {} seconds, so \
                     the shared limit cannot be checked.",
                    limit.as_secs()
                ))
                .with_hint(
                    "Was it stopped with Ctrl+Z? Go on with it with `fg` in its terminal, or end \
                     it. Then try again.",
                ));
            }
        }
    }
}

pub(crate) fn reserve_shared_slot(requested: u64, l: &SharedLimits) -> SandyardResult<Admission> {
    let lock = hold_starts_unless(asked_to_end)?;
    let look = || asked_to_end().and_then(|()| inspect(requested, l));
    let (create, holder) = settle(SETTLE, look, Holder::new)?;
    Ok(Admission {
        create,
        _holder: holder,
        _lock: lock,
    })
}

/// Looks until the slice has settled, and says whether it must be created. One that is there gets
/// a holder, and then a look that has the last word. The last yard can end between any two steps.
// A service stopping on its own does not take the admission lock.
// Never reuse a partial snapshot if systemd collects it during readback.
fn settle<H>(
    limit: Duration,
    mut look: impl FnMut() -> SandyardResult<Option<bool>>,
    mut hold: impl FnMut() -> SandyardResult<H>,
) -> SandyardResult<(bool, Option<H>)> {
    let end = Instant::now() + limit;
    let mut holder = None;
    loop {
        let late = Instant::now() >= end;
        match look() {
            // The last look came before the holder, so it needs one more.
            Ok(Some(false)) if holder.is_none() => match hold() {
                Ok(new) => {
                    holder = Some(new);
                    continue;
                }
                Err(e) if Instant::now() >= end => return Err(e),
                // systemd starts nothing in a slice that it is ending at this moment.
                Err(_) => (),
            },
            Ok(Some(create)) => return Ok((create, holder)),
            // The holder itself can be what is in the way: it may stand in a new slice without limits.
            Ok(None) => holder = None,
            // The slice has ended before the holder was in it, and now it stands in a new one
            // without limits. Without the holder that one can be replaced.
            Err(_) if holder.is_some() && !late => holder = None,
            Err(e) => return Err(e),
        }
        if late {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(failed(
        "Another yard is just ending, or another program is in the slice of Sandyard. Try again in a \
         moment.",
    ))
}

/// Whether a start fits beside the groups in the slice that nobody listed. `None`: look again.
fn room_beside_held(
    dir: &Path,
    entries: fs::ReadDir,
    names: &HashSet<&str>,
    taken: &Taken,
    requested: u64,
    l: &SharedLimits,
) -> SandyardResult<Option<()>> {
    let mut held = Taken::default();
    for entry in entries {
        let entry = entry.map_err(io)?;
        let name = entry.file_name();
        let name = name.to_str().unwrap_or("");
        if !entry.file_type().map_err(io)?.is_dir() || names.contains(name) {
            continue;
        }
        // A yard whose service has ended, while Linux still holds a program of it, for example
        // one that waits for a disk. Its group stays until the program goes, which can take
        // until the next restart. It keeps what it was guaranteed, and nobody waits for it.
        match guaranteed_of_held(&dir.join(name), name) {
            Some(part) => held.bytes = held.bytes.saturating_add(part),
            None => return Ok(None),
        }
        let yard = crate::service::yard_of_unit(name);
        let yard = yard.map_or_else(|| name.to_owned(), |yard| yard.to_string());
        let yard = format!("{yard} (a program of it still waits)");
        held.yards.push(yard);
    }
    if !held.yards.is_empty() {
        held.groups = taken.groups + held.yards.len();
        held.bytes = held.bytes.saturating_add(taken.bytes);
        held.yards.extend(taken.yards.iter().cloned());
        capacity(&held, requested, l)?;
    }
    Ok(Some(()))
}

/// Bytes and places held beside the services in `names`, as a start counts them
/// in [`room_beside_held`]. For a look only: what cannot be read counts nothing.
pub(crate) fn held_beside(dir: &Path, names: &HashSet<&str>) -> (u64, usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let held = entries.flatten().filter_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        let unknown = !names.contains(name.as_str());
        unknown.then(|| guaranteed_of_held(&entry.path(), &name))?
    });
    held.fold((0_u64, 0), |(bytes, groups), part| {
        (bytes.saturating_add(part), groups + 1)
    })
}

/// The same for this user, beside the services that a start counts.
pub(crate) fn held_now() -> SandyardResult<u64> {
    let services = list_services()?;
    let (names, _) = occupied(&services)?;
    Ok(crate::service::slice_dir().map_or(0, |dir| held_beside(&dir, &names).0))
}

/// What a group of a yard that is held still has of the shared limit, or `None` when it is no such
/// group. See [`crate::service::has_programs`]. As for a listed yard in `occupied`: a part that is
/// no plain part of its limit counts as all of it, and without a limit it is no yard.
fn guaranteed_of_held(group: &Path, name: &str) -> Option<u64> {
    let is_yard = name.starts_with("sandyard-") && !name.starts_with(PROBE);
    if !is_yard || !name.ends_with(".service") || !crate::service::has_programs(group) {
        return None;
    }
    let number = |file| {
        let text = fs::read_to_string(group.join(file)).ok()?;
        text.trim().parse::<u64>().ok()
    };
    let most = number("memory.max")?;
    let low = number("memory.low").filter(|low| (1..=most).contains(low));
    Some(low.unwrap_or(most))
}

/// What the yards in the slice are guaranteed.
#[derive(Debug, Default, PartialEq)]
struct Taken {
    bytes: u64,
    /// Each group needs a place, even when the name of the yard is unknown.
    groups: usize,
    /// The names of the yards whose record can be read, in order.
    yards: Vec<String>,
    /// One of them has no guaranteed part, because an earlier version started it.
    older: bool,
    /// One of them has one, so its supervisor watches the memory of all.
    watched: bool,
    /// A yard has failed, and nobody has acknowledged it yet. Its cleanup may still be to come.
    ended: bool,
}

impl Taken {
    fn names(&self) -> String {
        match self.yards.as_slice() {
            [] => String::new(),
            yards => format!(" Running: {}.", yards.join(", ")),
        }
    }
}

pub(crate) fn yard_count(names: &HashSet<&str>) -> usize {
    names.iter().filter(|name| !name.starts_with(PROBE)).count()
}

/// The services in the slice, and the memory that its yards reserve. A probe is in the slice and
/// reserves nothing. Otherwise a check could take the last place of a yard.
fn occupied(services: &str) -> SandyardResult<(HashSet<&str>, Taken)> {
    let mut names = HashSet::new();
    let mut taken = Taken::default();
    for record in services.trim().split("\n\n").filter(|s| !s.is_empty()) {
        if field(record, "Slice=")? != SLICE {
            continue;
        }
        let state = field(record, "ActiveState=")?;
        if matches!(state, "failed" | "inactive") && field(record, "Job=")?.is_empty() {
            // Until its cleanup, its order can be the only note of why it ended.
            taken.ended |= state == "failed" && !field(record, "Id=")?.starts_with(PROBE);
            continue;
        }
        let name = field(record, "Id=")?;
        names.insert(name);
        if name.starts_with(PROBE) {
            continue;
        }
        let most = field(record, "MemoryMax=")?
            .parse::<u64>()
            .map_err(|_| failed("Missing yard memory limit."))?;
        // Whatever is no plain part of the limit counts as all of it: too much refuses a start, and
        // too little would break what another yard was guaranteed.
        let part = field(record, "MemoryLow=")?.parse::<u64>();
        let part = part.ok().filter(|part| (1..=most).contains(part));
        taken.older |= part.is_none();
        taken.watched |= part.is_some();
        taken.bytes = taken
            .bytes
            .checked_add(part.unwrap_or(most))
            .ok_or_else(|| failed("Invalid sum of yard limits."))?;
        taken
            .yards
            .extend(crate::service::yard_of_unit(name).map(|yard| yard.to_string()));
    }
    taken.groups = yard_count(&names);
    taken.yards.sort();
    Ok((names, taken))
}

/// The memory that the running yards have guaranteed, and what all together may have. It waits for the lock
/// of all starts, so no start is half done, and it reserves nothing.
pub(crate) fn in_use(rules: &Rules) -> SandyardResult<(u64, u64)> {
    let limits = limits(rules)?;
    let _lock = hold_starts_unless(asked_to_end)?;
    let services = list_services()?;
    let (names, taken) = occupied(&services)?;
    let held = crate::service::slice_dir().map_or(0, |dir| held_beside(&dir, &names).0);
    Ok((taken.bytes.saturating_add(held), limits.max_memory_bytes))
}

/// The services in the slice that are yards, of every home of this user. It waits for the starts too.
pub(crate) fn running() -> SandyardResult<Vec<String>> {
    let _lock = hold_starts_unless(asked_to_end)?;
    let services = list_services()?;
    let (names, _) = occupied(&services)?;
    let yards = names.into_iter().filter(|name| !name.starts_with(PROBE));
    let mut yards: Vec<_> = yards.map(str::to_owned).collect();
    yards.sort();
    Ok(yards)
}

fn list_services() -> SandyardResult<String> {
    manager(
        CTL,
        &[
            "show",
            "--all",
            "-p",
            "Id,Slice,MemoryMax,MemoryLow,ActiveState,Job",
            "sandyard-*.service",
        ],
    )
}

fn own_limit_refused(file: &str) -> Refusal {
    failed(format!(
        "Your file {file} gives all yards together a processor limit. Before Linux 6.18, such a limit \
         can hold up everything that writes to the disk for many seconds."
    ))
    .with_hint(
        "Take CPUQuota out of this file, run `systemctl --user daemon-reload`, and start again.",
    )
}

/// Whether nothing but the short services of starts and checks is in the slice, for example the holder of
/// a start that was killed. They end by themselves, so nobody has to stop a yard for them.
fn only_probes(names: &HashSet<&str>) -> bool {
    !names.is_empty() && names.iter().all(|name| name.starts_with(PROBE))
}

/// Whether the slice must be created. `None` means: look again.
fn inspect(requested: u64, l: &SharedLimits) -> SandyardResult<Option<bool>> {
    let services = list_services()?;
    let (names, taken) = occupied(&services)?;
    capacity(&taken, requested, l)?;
    computer_has(&Free::now()?, &taken, requested, l)?;
    crate::memory::prepare(taken.watched, taken.ended)?;
    let state = manager(
        CTL,
        &[
            "show",
            SLICE,
            "-p",
            "ActiveState,Transient,FragmentPath,ControlGroup,DropInPaths,StopWhenUnneeded,InvocationID",
        ],
    )?;
    let transient = field(&state, "Transient=")? == "yes";
    let drop_ins = field(&state, "DropInPaths=")?;
    if l.cpu_quota_percent.is_none()
        && let Some(file) = own_cpu_limit(drop_ins)
    {
        return Err(own_limit_refused(file));
    }
    let active = field(&state, "ActiveState=")?;
    let group = field(&state, "ControlGroup=")?;
    if active == "active" {
        let group = group
            .strip_prefix('/')
            .ok_or_else(|| failed("Missing shared cgroup."))?;
        let dir = Path::new("/sys/fs/cgroup").join(group);
        if !dir.ends_with(SLICE) {
            return Err(failed("Unexpected shared cgroup."));
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if room_beside_held(&dir, entries, &names, &taken, requested, l)?.is_none() {
            return Ok(None);
        }
        if transient {
            // An empty one can stay for up to ten seconds, because systemd removes it only so many
            // times in that time. With the right limits, a holder can go into it at once.
            // A slice created by an earlier version of Sandyard lacks `CPUWeight=20`, and can have a
            // limit that this Linux should not have. Change the live transient slice, and read it back
            // before joining.
            let id = field(&state, "InvocationID=")?;
            if let Err(e) = check_or_correct(&dir, l, || correct_slice(l, id)) {
                // Between the first look and this one, the slice can have ended, and another one can
                // have come. Then what was read says nothing about the next start.
                if names.is_empty() || !dir.try_exists().map_err(io)? {
                    return Ok(None);
                }
                let now = manager(CTL, &["show", SLICE, "-p", "InvocationID"])?;
                if field(&now, "InvocationID=")? != id {
                    return Ok(None);
                }
                return Err(e.with_hint(OTHER_LIMITS));
            }
        } else {
            // Older launches left an implicit slice, and a holder makes one when the slice ends just
            // before it. Only retire an empty, generated unit. Never stop a configured slice or a
            // live yard.
            let is_generated = field(&state, "FragmentPath=")?.is_empty()
                && (drop_ins.is_empty() || is_own_leftover(drop_ins, &leftover()));
            if is_generated && only_probes(&names) {
                return Ok(None);
            }
            if !names.is_empty()
                || !is_generated
                || !fs::read_to_string(dir.join("cgroup.events"))
                    .map_err(io)?
                    .lines()
                    .any(|v| v == "populated 0")
            {
                return Err(failed(
                    "Cannot replace a busy or configured sandyard.slice.",
                )
                .with_hint(format!(
                    "Stop the running yards. If it then fails again, remove your own settings for \
                     sandyard.slice from systemd{}{drop_ins}. Then run \
                     `systemctl --user daemon-reload`.",
                    if drop_ins.is_empty() { "" } else { ": " }
                )));
            }
            // A file that an earlier Sandyard left can stay. It refuses nothing, and with only this one
            // step, a start that is killed here leaves nothing half done.
            manager(CTL, &["stop", SLICE])?;
        }
    } else if active != "inactive" || !names.is_empty() {
        return Ok(None);
    }
    if transient && field(&state, "StopWhenUnneeded=")? != "yes" {
        return Err(failed("Expected an automatically collected slice."));
    }
    Ok(Some(!transient))
}

impl Admission {
    // The first service and slice are one manager transaction. The slice
    // disappears when its final dependent service stops, even after SIGKILL.
    pub(crate) fn append_slice(&self, args: &mut Vec<String>, l: &SharedLimits) {
        if self.create {
            args.extend(
                [
                    "1",
                    SLICE,
                    "5",
                    "StopWhenUnneeded",
                    "b",
                    "true",
                    "MemoryMax",
                    "t",
                    &l.max_memory_bytes.to_string(),
                    "MemorySwapMax",
                    "t",
                    "0",
                    "CPUQuotaPerSecUSec",
                    "t",
                    &quota_usec(l).to_string(),
                    "CPUWeight",
                    "t",
                    &CPU_WEIGHT.to_string(),
                ]
                .map(String::from),
            );
        } else {
            args.push("0".into());
        }
    }
}

/// `CPUQuotaPerSecUSec` of the slice. The largest number is how systemd writes "no limit".
fn quota_usec(l: &SharedLimits) -> u64 {
    l.cpu_quota_percent
        .map_or(u64::MAX, |percent| u64::from(percent) * 10_000)
}

/// Changes what [`check_or_correct`] lets a start change while yards run. The limit is then the one
/// that the slice has already, or none.
fn correct_slice(l: &SharedLimits, id: &str) -> SandyardResult<()> {
    let unit = unit_by_invocation(id)?;
    let (quota, weight) = (quota_usec(l).to_string(), CPU_WEIGHT.to_string());
    manager("/usr/bin/busctl", &correction(&unit, &quota, &weight))?;
    Ok(())
}

/// The name on the bus for one life of a unit, from its start to its end. The usual call takes the name
/// of the unit, and when the slice has just ended, it keeps the settings in a file for every later one.
/// With this name, systemd refuses then and keeps nothing.
fn unit_by_invocation(id: &str) -> SandyardResult<String> {
    let whole = id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());
    let Some(first) = id.bytes().next().filter(|_| whole) else {
        return Err(failed("Missing invocation of the shared slice."));
    };
    // The bus takes no digit at the beginning of a name.
    let begin = match first {
        b'0'..=b'9' => format!("_{first:02x}"),
        _ => char::from(first).to_string(),
    };
    Ok(format!(
        "/org/freedesktop/systemd1/unit/{begin}{}",
        &id[1..]
    ))
}

/// Where a Sandyard before this repair could leave its weight, until the last logout.
fn leftover() -> String {
    let user = crate::folders::euid();
    format!("/run/user/{user}/systemd/user.control/{SLICE}.d/50-CPUWeight.conf")
}

/// Whether the only file for the slice is that one. It says what every slice of Sandyard gets anyway.
/// systemd still names it when somebody has removed it, and then it says nothing at all.
fn is_own_leftover(drop_ins: &str, place: &str) -> bool {
    drop_ins == place
        && match fs::read_to_string(place) {
            Ok(text) => says_only_our_weight(&text),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
}

fn says_only_our_weight(text: &str) -> bool {
    let lines = text.lines().map(str::trim);
    let said: Vec<_> = lines
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    said == ["[Slice]", &format!("CPUWeight={CPU_WEIGHT}")]
}

fn correction<'a>(unit: &'a str, quota: &'a str, weight: &'a str) -> [&'a str; 14] {
    [
        "call",
        "org.freedesktop.systemd1",
        unit,
        "org.freedesktop.systemd1.Unit",
        "SetProperties",
        "ba(sv)",
        "true",
        "2",
        "CPUQuotaPerSecUSec",
        "t",
        quota,
        "CPUWeight",
        "t",
        weight,
    ]
}

/// A processor limit of a group above the slice, such as one that an administrator has given to the
/// whole user, as its name and its percent. It has the same danger, and Sandyard cannot take it off.
fn limit_above(slice: &Path) -> Option<(String, u64)> {
    slice.ancestors().skip(1).find_map(|group| {
        let cpu = fs::read_to_string(group.join("cpu.max")).ok()?;
        let (quota, period) = cpu.trim().split_once(' ')?;
        let (quota, period) = (quota.parse::<u64>().ok()?, period.parse::<u64>().ok()?);
        let name = group.file_name()?.to_string_lossy();
        let percent = quota.saturating_mul(100).checked_div(period)?;
        Some((
            crate::escape::escape_untrusted(name.as_bytes(), 100),
            percent,
        ))
    })
}

/// What `sandyard check` says when the slice is right. `missing` is from [`crate::memory::missing_numbers`]:
/// the limits hold without these numbers.
fn verified(has_cpu_limit: bool, above: Option<&(String, u64)>, missing: Option<&str>) -> String {
    let Some(missing) = missing else {
        return verified_limits(has_cpu_limit, above);
    };
    let limits = match (has_cpu_limit, above) {
        (false, Some((name, percent))) => format!(
            "Verified memory, swap and CPU weight. On Linux before 6.18 all yards together get no CPU limit. \
             The {percent}% limit on {name} can delay disk writes."
        ),
        _ => verified_limits(has_cpu_limit, above),
    };
    // Both forms of check show 300 characters. Keep the consequence, the
    // first missing readings and the limits. The journal has the full list.
    let mut warning = missing;
    let mut more = "";
    while warning.len() + more.len() + limits.len() >= 300
        && let Some((shorter, _)) = warning.rsplit_once(", ")
    {
        warning = shorter;
        more = " and more.";
    }
    format!("{warning}{more} {limits}")
}

fn verified_limits(has_cpu_limit: bool, above: Option<&(String, u64)>) -> String {
    if has_cpu_limit {
        return "Verified memory, swap and CPU limits in the parent of a live yard service.".into();
    }
    let mut text =
        "Verified memory and swap limits and the CPU weight in the parent of a live yard \
                    service. On Linux before 6.18 all yards together get no CPU limit."
            .to_owned();
    if let Some((name, percent)) = above {
        text += &format!(
            " But {name} above them has one of {percent}%. This can hold up everything that writes \
             to the disk for many seconds."
        );
    }
    text
}

fn read_slice_file(dir: &Path, key: &str) -> SandyardResult<String> {
    fs::read_to_string(dir.join(key)).map_err(|e| {
        let missing = e.kind() == std::io::ErrorKind::NotFound;
        let refusal = failed(format!("Cannot read {key} in the shared slice. {e}"));
        if matches!(key, "cpu.max" | "cpu.weight") && missing {
            refusal.with_hint(crate::service::controller_hint("cpu"))
        } else {
            refusal
        }
    })
}

pub(crate) fn verify_memory(dir: &Path, l: &SharedLimits) -> SandyardResult<()> {
    if !dir.ends_with(SLICE) {
        return Err(failed("Yard is outside sandyard.slice."));
    }
    // SAFETY: sysconf takes a constant selector and no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(failed("Unknown page size."));
    }
    let page = page as u64;
    let memory = l.max_memory_bytes / page * page;
    if memory == 0
        || read_slice_file(dir, "memory.max")?.trim() != memory.to_string()
        || read_slice_file(dir, "memory.swap.max")?.trim() != "0"
    {
        return Err(failed(format!(
            "Shared memory.max must be {memory} bytes with swap disabled."
        ))
        .with_hint(OTHER_LIMITS));
    }
    Ok(())
}

fn verify_cpu_limit(dir: &Path, l: &SharedLimits) -> SandyardResult<()> {
    let cpu = read_slice_file(dir, "cpu.max")?;
    let Some(percent) = l.cpu_quota_percent else {
        // The second word is the period.
        return match cpu.split_whitespace().next() {
            Some("max") => Ok(()),
            _ => {
                Err(failed("Shared cpu.max must be max on Linux before 6.18.")
                    .with_hint(OTHER_LIMITS))
            }
        };
    };
    let mut fields = cpu.split_whitespace().map(str::parse::<u64>);
    if !matches!((fields.next(),fields.next(),fields.next()),(Some(Ok(q)),Some(Ok(p)),None) if q>0 && p>0 && u128::from(q)*100==u128::from(p)*u128::from(percent))
    {
        return Err(failed(format!("Shared cpu.max must be {percent}%.")).with_hint(OTHER_LIMITS));
    }
    Ok(())
}

fn verify_weight(dir: &Path) -> SandyardResult<()> {
    if read_slice_file(dir, "cpu.weight")?.trim() != CPU_WEIGHT.to_string() {
        return Err(
            failed(format!("Shared cpu.weight must be {CPU_WEIGHT}.")).with_hint(OTHER_LIMITS)
        );
    }
    Ok(())
}

/// Checks an existing transient slice. When its limits are the right ones, `correct` changes two things
/// that an earlier version of Sandyard has left, and the kernel is asked again: another `cpu.weight`
/// (such as the default 100), and a processor limit on a Linux that should have none.
fn check_or_correct(
    dir: &Path,
    l: &SharedLimits,
    correct: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<()> {
    verify_memory(dir, l)?;
    let cpu = verify_cpu_limit(dir, l);
    if l.cpu_quota_percent.is_some() {
        // Another number comes from other rules, and the running yards count on it.
        cpu?;
    } else if cpu.is_err() {
        correct()?;
        return verify(dir, l);
    }
    if verify_weight(dir).is_ok() {
        return Ok(());
    }
    correct()?;
    verify(dir, l)
}

pub(crate) fn verify(dir: &Path, l: &SharedLimits) -> SandyardResult<()> {
    verify_memory(dir, l)?;
    verify_cpu_limit(dir, l)?;
    verify_weight(dir)
}

/// The probe of the shared limit, seen from the group of one service in the slice. `rules` are those
/// of the owner, because the slice of a running yard has their limits.
pub(crate) struct SliceProbe<'a> {
    rules: &'a Rules,
    /// What `check` says when the slice is right.
    said: std::cell::RefCell<String>,
}

impl<'a> SliceProbe<'a> {
    pub(crate) fn new(rules: &'a Rules) -> Self {
        Self {
            rules,
            said: Default::default(),
        }
    }

    pub(crate) fn look(&self, group: &Path) -> SandyardResult<()> {
        let slice = group.parent().ok_or_else(|| failed("No parent slice."))?;
        let mut limits = limits(self.rules)?;
        // With this, a debug test shows that a start really makes this look.
        limits.max_memory_bytes +=
            u64::from(crate::check::planted(ProbeKind::SharedLimit, "differs")) << 20;
        verify(slice, &limits)?;
        let has_cpu_limit = limits.cpu_quota_percent.is_some();
        let missing = crate::memory::missing_numbers(slice, Path::new("/proc/meminfo"));
        *self.said.borrow_mut() = verified(
            has_cpu_limit,
            limit_above(slice).as_ref(),
            missing.as_deref(),
        );
        Ok(())
    }

    pub(crate) fn report(&self, looked: SandyardResult<()>) -> ProbeReport {
        ProbeReport {
            kind: ProbeKind::SharedLimit,
            status: match looked {
                Ok(()) => ProbeStatus::Pass {
                    detail: self.said.take(),
                },
                Err(e) => ProbeStatus::Fail {
                    reason: e.message,
                    hint: e.hint,
                },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::YardLimits;

    #[test]
    fn parent_must_have_all_three_limits() {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let dir = root.path().join(SLICE);
        fs::create_dir(&dir).unwrap();
        let limits = SharedLimits::from_host_capacity(192 << 20, 2, None, None).unwrap();
        let values = [
            ("memory.max", "100663296", "max"),
            ("memory.swap.max", "0", "max"),
            ("cpu.max", "100000 100000", "max 100000"),
            ("cpu.weight", "20", "100"),
        ];
        for (file, good, _) in values {
            fs::write(dir.join(file), good).unwrap();
        }
        verify(&dir, &limits).unwrap();
        for (file, good, bad) in values {
            fs::write(dir.join(file), bad).unwrap();
            let e = verify(&dir, &limits).unwrap_err();
            assert_eq!(e.kind, RefusalKind::LimitsNotEnforced);
            assert!(
                e.message.contains(match file {
                    "cpu.max" => "cpu.max",
                    "cpu.weight" => "cpu.weight",
                    _ => "memory.max",
                }),
                "{e}"
            );
            assert_eq!(e.hint.as_deref(), Some(OTHER_LIMITS), "{file}");
            fs::write(dir.join(file), good).unwrap();
        }
        // Another share of the processors, more or less, and none.
        for bad in ["200000 100000", "50000 100000", "0 100000", "0 0"] {
            fs::write(dir.join("cpu.max"), bad).unwrap();
            let e = verify(&dir, &limits).unwrap_err();
            assert_eq!(e.message, "Shared cpu.max must be 100%.", "{bad}");
            assert_eq!(e.hint.as_deref(), Some(OTHER_LIMITS), "{bad}");
        }
        fs::write(dir.join("cpu.max"), "100000 100000").unwrap();
        for bad in ["100", "50", "1", "0", "max"] {
            fs::write(dir.join("cpu.weight"), bad).unwrap();
            let e = verify(&dir, &limits).unwrap_err();
            assert_eq!(e.message, "Shared cpu.weight must be 20.", "{bad}");
            assert_eq!(e.hint.as_deref(), Some(OTHER_LIMITS), "{bad}");
        }
        fs::write(dir.join("cpu.weight"), "20").unwrap();
        for missing in ["cpu.max", "cpu.weight"] {
            let good = fs::read_to_string(dir.join(missing)).unwrap();
            fs::remove_file(dir.join(missing)).unwrap();
            let err = verify(&dir, &limits).unwrap_err();
            assert!(
                err.message.contains(&format!("Cannot read {missing}")),
                "{err}"
            );
            let hint = err.hint.as_deref().unwrap_or("");
            assert!(
                hint.contains("the cpu controller")
                    && hint.contains("DisableControllers,DelegateControllers")
                    && hint.contains("Save your work"),
                "{missing}: {hint}"
            );
            fs::write(dir.join(missing), good).unwrap();
        }
        assert_eq!(
            verify(root.path(), &limits).unwrap_err().message,
            "Yard is outside sandyard.slice."
        );
        root.close().unwrap();
    }

    #[test]
    fn only_linux_from_6_18_on_gets_a_processor_limit_above_the_yards() {
        for old in [
            "6.8.0-163-generic",
            "6.12.57+deb13-amd64",
            "6.17.0-14-generic",
            "6.17.13",
            "6.6.166",
            "5.18.0",
            "4.19",
            // Nobody knows what these are.
            "",
            "\n",
            "6",
            "6.",
            "6.x",
            "7",
            "six.18",
            "v6.18",
            " 6.18",
            "-6.18",
            "+7.0",
            "6.18x",
            "6.18 0",
            "99999999999.0",
            "6.99999999999",
        ] {
            assert!(!slice_may_have_a_cpu_limit(old), "{old:?}");
        }
        for new in [
            "6.18",
            "6.18\n",
            "6.18-rc3",
            "6.18.0",
            "6.18.4-arch1-1",
            "6.19.2+deb14-amd64",
            "6.100.1",
            "7.0.0-48-generic\n",
            "7.0.0",
            "10.2",
        ] {
            assert!(slice_may_have_a_cpu_limit(new), "{new:?}");
        }
        let limit = |release, percent| {
            let rules = Rules {
                shared_cpu_quota_percent: percent,
                ..Rules::default()
            };
            limits_on(release, &rules).unwrap().cpu_quota_percent
        };
        assert_eq!(limit("6.17.0", None), None);
        assert_eq!(limit("6.17.0", Some(70)), None);
        assert_eq!(limit("6.18.0", Some(70)), Some(70));
        assert!(limit("6.18.0", None).unwrap() >= 50);
    }

    #[test]
    fn the_harmless_cpus_of_a_yard_grow_with_the_processors() {
        for (processors, percent) in [(1, 1), (2, 1), (8, 4), (16, 7), (64, 26), (374, 150)] {
            assert_eq!(harmless_on("6.8.0-163-generic", processors), Some(percent));
            assert_eq!(harmless_on("", processors), Some(percent));
            assert_eq!(harmless_on("7.0.0-48-generic", processors), None);
        }
        let here = processors().unwrap();
        // SAFETY: takes a plain number.
        assert_eq!(i64::from(here), unsafe {
            libc::sysconf(libc::_SC_NPROCESSORS_ONLN)
        });
        assert_eq!(harmless_yard_cpu().unwrap(), harmless_on(&release(), here));
    }

    #[test]
    fn a_processor_limit_in_a_file_of_the_owner_is_found_and_named() {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let file = |name: &str, text: &str| {
            let path = root.path().join(name);
            fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let limit = file("10-own.conf", "[Slice]\nCPUQuota=200%\n");
        let spaced = file("20-own.conf", "[Slice]\n CPUQuota = 50%\n");
        let taken = file("50-CPUQuota.conf", "[Slice]\nCPUQuota=\n");
        let other = file(
            "60-other.conf",
            "[Slice]\n#CPUQuota=1%\nCPUQuotaPeriodSec=10ms\nCPUWeight=20\n",
        );
        let missing = format!("{}/70-gone.conf", root.path().display());
        for (files, found) in [
            (vec![], None),
            (vec![&other, &taken], None),
            (vec![&limit], Some(&limit)),
            (vec![&limit, &other], Some(&limit)),
            (vec![&limit, &spaced], Some(&spaced)),
            (vec![&limit, &taken, &other], None),
            (vec![&taken, &spaced], Some(&spaced)),
            (vec![&other, &missing], Some(&missing)),
        ] {
            let files: Vec<_> = files.into_iter().map(String::as_str).collect();
            assert_eq!(own_cpu_limit(&files.join(" ")), found.map(String::as_str));
        }
        // Whether it is still there or not, this one never had a processor limit.
        assert_eq!(own_cpu_limit(&leftover()), None);
        let e = own_limit_refused(&limit);
        assert_eq!(e.kind, RefusalKind::LimitsNotEnforced);
        assert!(e.message.contains(&limit), "{e}");
        assert!(
            e.message.contains("everything that writes to the disk"),
            "{e}"
        );
    }

    #[test]
    fn a_running_slice_gets_the_right_limit_and_the_weight() {
        let mut limits = SharedLimits::from_host_capacity(192 << 20, 2, None, None).unwrap();
        for (percent, usec) in [(None, "18446744073709551615"), (Some(100), "1000000")] {
            limits.cpu_quota_percent = percent;
            let quota = quota_usec(&limits).to_string();
            let args = correction("/unit", &quota, "20");
            assert_eq!(args[2], "/unit");
            // The number of the settings, and then all of them.
            assert_eq!(args[6..8], ["true", "2"]);
            assert_eq!(args[8..11], ["CPUQuotaPerSecUSec", "t", usec]);
            assert_eq!(args[11..], ["CPUWeight", "t", "20"]);
        }
        // The two forms that systemd 255 and 259 have taken in a machine.
        for (id, name) in [
            (
                "517d9a686a8b4064850c61aab7f2d935",
                "_3517d9a686a8b4064850c61aab7f2d935",
            ),
            (
                "aec81cbfffad4c2aabc73a795019eae8",
                "aec81cbfffad4c2aabc73a795019eae8",
            ),
        ] {
            let path = format!("/org/freedesktop/systemd1/unit/{name}");
            assert_eq!(unit_by_invocation(id).unwrap(), path);
        }
        for bad in ["", "517d9a68", "sandyard_2eslice", &"5_".repeat(16)] {
            assert!(unit_by_invocation(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_file_that_sandyard_itself_left_is_no_setting_of_the_user() {
        let left = "# This is a drop-in unit file extension, created via \"systemctl set-property\"\n\
                    # or an equivalent operation. Do not edit.\n[Slice]\nCPUWeight=20\n";
        assert!(says_only_our_weight(left));
        for others in [
            "",
            "[Slice]\n",
            "[Slice]\nCPUWeight=50\n",
            "[Slice]\nCPUWeight=20\nCPUQuota=50%\n",
            "[Slice]\nMemoryMax=1G\nCPUWeight=20\n",
        ] {
            assert!(!says_only_our_weight(others), "{others}");
        }
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let file = root.path().join("50-CPUWeight.conf");
        let place = file.to_str().unwrap();
        // A start or the user has removed it, and systemd names it until it reads its files again.
        assert!(is_own_leftover(place, place));
        fs::write(&file, left).unwrap();
        assert!(is_own_leftover(place, place));
        // Another place or a second file is somebody else's, whatever they say.
        assert!(!is_own_leftover(place, &leftover()));
        assert!(!is_own_leftover(&format!("{place} {place}"), place));
        assert!(!is_own_leftover("", place));
        fs::write(&file, "[Slice]\nCPUWeight=50\n").unwrap();
        assert!(!is_own_leftover(place, place));
        // Nobody knows what it says.
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(!is_own_leftover(place, place));
    }

    #[test]
    fn missing_pressure_and_a_parent_cpu_limit_fit_both_check_outputs() {
        let root = tempfile::tempdir().unwrap();
        let session = root.path().join("user@1000.service");
        let slice = session.join(SLICE);
        fs::create_dir_all(&slice).unwrap();
        let computer = root.path().join("meminfo");
        fs::write(&computer, "MemTotal: 9 kB\nDirty: 0 kB\nWriteback: 0 kB\nActive(file): 0 kB\nInactive(file): 0 kB\n").unwrap();
        for group in [&slice, &session] {
            fs::write(group.join("memory.stat"), "pgscan 0\n").unwrap();
        }
        let warning = crate::memory::missing_numbers(&slice, &computer).unwrap();
        let above = ("user-1000.slice".to_owned(), 250);
        let detail = verified(false, Some(&above), Some(&warning));
        let report = crate::types::CheckReport {
            probes: vec![ProbeReport {
                kind: ProbeKind::SharedLimit,
                status: ProbeStatus::Pass { detail },
            }],
        };
        let (plain, advice) = crate::check::explanation(&report.probes[0]);
        assert_eq!(advice, None);
        let json = crate::json_commands::check_data(
            &report,
            crate::socket_wall::SocketWall::OwnOnly,
            None,
        );
        assert_eq!(json["checks"][0]["detail"], plain);
        assert!(plain.starts_with(&warning), "{plain}");
        for words in [
            "act too late or end another yard",
            "memory.pressure of sandyard.slice",
            "memory.pressure of user@1000.service",
            "user-1000.slice",
            "250%",
            "disk writes",
        ] {
            assert!(plain.contains(words), "{plain}");
        }
        assert!(!plain.contains("more bytes"), "{plain}");
        fs::write(&computer, "").unwrap();
        let all = crate::memory::missing_numbers(&slice, &computer).unwrap();
        let short = verified(false, Some(&above), Some(&all));
        assert!(
            short.len() <= 300 && short.contains(" and more."),
            "{short}"
        );
        assert!(
            short.contains("act too late or end another yard") && short.contains("250%"),
            "{short}"
        );
        assert!(all.contains("Inactive(file) in /proc/meminfo"), "{all}");
    }

    #[test]
    fn a_processor_limit_above_the_slice_is_named_by_the_check_on_an_older_linux() {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let user = root.path().join("user-1000.slice");
        let service = user.join("user@1000.service");
        let slice = service.join(SLICE);
        fs::create_dir_all(&slice).unwrap();
        // The one of the slice itself is no matter here.
        fs::write(slice.join("cpu.max"), "100000 100000").unwrap();
        fs::write(service.join("cpu.max"), "max 100000\n").unwrap();
        assert_eq!(limit_above(&slice), None);
        fs::write(user.join("cpu.max"), "250000 100000\n").unwrap();
        let above = limit_above(&slice);
        assert_eq!(above, Some(("user-1000.slice".into(), 250)));

        let quiet = verified(false, None, None);
        assert!(
            quiet.ends_with("all yards together get no CPU limit."),
            "{quiet}"
        );
        let text = verified(false, above.as_ref(), None);
        assert!(text.starts_with(&quiet), "{text}");
        assert!(
            text.contains("But user-1000.slice above them has one of 250%"),
            "{text}"
        );
        assert!(
            text.contains("can hold up everything that writes"),
            "{text}"
        );
        assert_eq!(
            verified(true, above.as_ref(), None),
            verified(true, None, None)
        );
        // A number that the watch over the memory lacks is said on every Linux.
        for has_cpu_limit in [true, false] {
            let quiet = verified(has_cpu_limit, None, None);
            let text = verified(has_cpu_limit, None, Some("One is missing."));
            assert_eq!(text, format!("One is missing. {quiet}"));
        }
    }

    /// Limits as on a Linux before 6.18, and a folder like the group of the slice that fits them.
    fn slice_without_a_cpu_limit() -> (tempfile::TempDir, std::path::PathBuf, SharedLimits) {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let dir = root.path().join(SLICE);
        fs::create_dir(&dir).unwrap();
        for (file, text) in [
            ("memory.max", "100663296"),
            ("memory.swap.max", "0"),
            ("cpu.max", "max 100000"),
            ("cpu.weight", "20"),
        ] {
            fs::write(dir.join(file), text).unwrap();
        }
        let mut limits = SharedLimits::from_host_capacity(192 << 20, 2, None, None).unwrap();
        limits.cpu_quota_percent = None;
        (root, dir, limits)
    }

    #[test]
    fn a_slice_without_a_cpu_limit_must_have_none_in_the_kernel() {
        let (_root, dir, limits) = slice_without_a_cpu_limit();
        verify(&dir, &limits).unwrap();
        for bad in ["100000 100000", "800000 100000", "0 100000", ""] {
            fs::write(dir.join("cpu.max"), bad).unwrap();
            let e = verify(&dir, &limits).unwrap_err();
            assert_eq!(
                e.message, "Shared cpu.max must be max on Linux before 6.18.",
                "{bad}"
            );
        }
        fs::remove_file(dir.join("cpu.max")).unwrap();
        let e = verify(&dir, &limits).unwrap_err();
        assert!(e.message.contains("Cannot read cpu.max"), "{e}");
    }

    #[test]
    fn a_cpu_limit_of_an_earlier_version_is_taken_off_and_read_back() {
        let (_root, dir, limits) = slice_without_a_cpu_limit();
        let write = |file: &str, text: &str| fs::write(dir.join(file), text).unwrap();
        check_or_correct(&dir, &limits, || panic!("nothing is wrong")).unwrap();

        // With and without the weight of today.
        for weight in ["20", "100"] {
            write("cpu.max", "100000 100000");
            write("cpu.weight", weight);
            check_or_correct(&dir, &limits, || {
                write("cpu.max", "max 100000");
                write("cpu.weight", "20");
                Ok(())
            })
            .unwrap();
            verify(&dir, &limits).unwrap();
        }

        // systemd says yes, and the kernel still has it.
        write("cpu.max", "100000 100000");
        let e = check_or_correct(&dir, &limits, || Ok(())).unwrap_err();
        assert!(e.message.contains("cpu.max must be max"), "{e}");
        let e = check_or_correct(&dir, &limits, || Err(failed("cannot set"))).unwrap_err();
        assert_eq!(e.message, "cannot set");

        // Where a limit belongs, another one is the owner's, and nobody changes it.
        let new = SharedLimits {
            cpu_quota_percent: Some(100),
            ..limits.clone()
        };
        check_or_correct(&dir, &new, || panic!("nothing is wrong")).unwrap();
        for other in ["max 100000", "200000 100000"] {
            write("cpu.max", other);
            write("cpu.weight", "100");
            let e = check_or_correct(&dir, &new, || panic!("{other}")).unwrap_err();
            assert_eq!(e.message, "Shared cpu.max must be 100%.");
        }
        // Nor is anything changed when the memory has another limit.
        write("memory.max", "max");
        let e = check_or_correct(&dir, &limits, || panic!("memory")).unwrap_err();
        assert!(e.message.contains("memory.max"), "{e}");
    }

    #[test]
    fn slice_creation_sets_low_cpu_weight() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let lock = File::open(dir.path()).unwrap();
        let limits = SharedLimits::from_host_capacity(192 << 20, 2, None, None).unwrap();
        let admission = Admission {
            create: true,
            _holder: None,
            _lock: lock,
        };
        // The largest number is "no limit" for systemd.
        for (percent, usec) in [(Some(100), "1000000"), (None, "18446744073709551615")] {
            let limits = SharedLimits {
                cpu_quota_percent: percent,
                ..limits.clone()
            };
            let mut args = Vec::new();
            admission.append_slice(&mut args, &limits);
            assert_eq!(&args[..3], ["1", SLICE, "5"]);
            let has = |name: &str, value: &str| args.windows(3).any(|w| w == [name, "t", value]);
            assert!(has("CPUWeight", &CPU_WEIGHT.to_string()), "{args:?}");
            assert!(has("CPUQuotaPerSecUSec", usec), "{args:?}");
        }
    }

    #[test]
    fn existing_slice_with_default_weight_is_lowered_and_read_back() {
        use std::cell::Cell;
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let dir = root.path().join(SLICE);
        fs::create_dir(&dir).unwrap();
        let limits = SharedLimits::from_host_capacity(192 << 20, 2, None, None).unwrap();
        fs::write(dir.join("memory.max"), "100663296").unwrap();
        fs::write(dir.join("memory.swap.max"), "0").unwrap();
        fs::write(dir.join("cpu.max"), "100000 100000").unwrap();
        fs::write(dir.join("cpu.weight"), "20").unwrap();

        // Already 20: set_weight is not called.
        let calls = Cell::new(0u32);
        check_or_correct(&dir, &limits, || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.get(), 0);

        // Older slice with weight 100: lowered to 20 and read back.
        fs::write(dir.join("cpu.weight"), "100").unwrap();
        check_or_correct(&dir, &limits, || {
            calls.set(calls.get() + 1);
            fs::write(dir.join("cpu.weight"), "20").unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.get(), 1);

        // If setting succeeds but kernel still shows 100, readback refuses.
        fs::write(dir.join("cpu.weight"), "100").unwrap();
        let err = check_or_correct(&dir, &limits, || Ok(())).unwrap_err();
        assert_eq!(err.message, "Shared cpu.weight must be 20.");

        // If setting itself fails, the error is returned.
        let err = check_or_correct(&dir, &limits, || Err(failed("cannot set"))).unwrap_err();
        assert_eq!(err.message, "cannot set");

        // If a hard limit is wrong, weight is not touched.
        fs::write(dir.join("memory.max"), "max").unwrap();
        let touched = Cell::new(false);
        let err = check_or_correct(&dir, &limits, || {
            touched.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(!touched.get());
        assert!(err.message.contains("memory.max"), "{err}");
    }

    #[test]
    fn without_the_folder_of_systemd_the_advice_is_a_login() {
        let dir =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        open_lock(dir.path()).unwrap();
        let none = open_lock(&dir.path().join("systemd")).unwrap_err();
        assert!(none.message.contains("os error 2"), "{none}");
        assert_eq!(
            none.hint.as_deref(),
            Some(
                "The systemd of your user does not run. Log in directly as this user, for example \
                 at the desktop or with SSH, and not with `su` or `sudo`."
            )
        );
    }

    #[test]
    fn a_probe_is_in_the_slice_and_takes_no_place() {
        let record = |name: &str, slice: &str, state: &str| {
            format!(
                "Id={name}\nSlice={slice}\nMemoryMax=100\nMemoryLow=0\nActiveState={state}\nJob=\n"
            )
        };
        let probe = format!("{PROBE}1-2.service");
        let all = [
            record(&probe, SLICE, "active"),
            record("sandyard-probe-1-2.service", SLICE, "active"),
            record("sandyard-old.service", SLICE, "failed"),
            record("sandyard-other.service", "app.slice", "active"),
        ]
        .join("\n");
        let (names, taken) = occupied(&all).unwrap();
        let live = [&probe, "sandyard-probe-1-2.service"];
        assert_eq!((names, taken.bytes), (live.into(), 100));
        // A yard without a limit stops every start.
        let open = record("sandyard-run.service", SLICE, "active").replace("100", "infinity");
        assert!(occupied(&open).is_err());
    }

    /// A service has its memory until its last process is gone, and from its first job on.
    #[test]
    fn a_service_that_begins_or_ends_has_its_place() {
        let record = |state: &str, job: &str| {
            format!(
                "Id=sandyard-run.service\nSlice={SLICE}\nMemoryMax=100\nMemoryLow=0\nActiveState={state}\n\
                 Job={job}\n"
            )
        };
        for (state, job, place) in [
            ("active", "", 100),
            ("activating", "7", 100),
            ("deactivating", "", 100),
            ("deactivating", "7", 100),
            ("inactive", "7", 100),
            ("inactive", "", 0),
            ("failed", "", 0),
        ] {
            let used = occupied(&record(state, job)).unwrap().1.bytes;
            assert_eq!(used, place, "{state} {job}");
        }
    }

    /// A yard whose cleanup was cut off has failed. It needs no place, but its order is still read.
    #[test]
    fn a_failed_yard_keeps_the_orders_but_no_place() {
        let record = |name: &str, state: &str| {
            format!(
                "Id={name}\nSlice={SLICE}\nMemoryMax=100\nMemoryLow=10\nActiveState={state}\nJob=\n"
            )
        };
        let (_, taken) = occupied(&record("sandyard-run.service", "failed")).unwrap();
        assert_eq!((taken.ended, taken.watched, taken.bytes), (true, false, 0));
        // The controls: a probe that failed, a yard that was collected, and one that runs.
        let probe = format!("{PROBE}1-2.service");
        for (name, state) in [(&*probe, "failed"), ("sandyard-run.service", "inactive")] {
            assert!(
                !occupied(&record(name, state)).unwrap().1.ended,
                "{name} {state}"
            );
        }
        let (_, taken) = occupied(&record("sandyard-run.service", "active")).unwrap();
        assert_eq!((taken.ended, taken.watched, taken.bytes), (false, true, 10));
    }

    /// A yard whose service has failed while Linux still holds a program of it, for example one that
    /// waits for a dead disk. Every other start goes on, and the held yard keeps its part.
    #[test]
    fn a_held_group_in_the_slice_stops_no_start() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            println!(
                "SKIPPED budget::tests::a_held_group_in_the_slice_stops_no_start: it starts a service"
            );
            return;
        }
        /// Ends the program and resets its service also when an assertion fails.
        struct Unit(String, std::cell::Cell<Option<String>>);
        impl Drop for Unit {
            fn drop(&mut self) {
                if let Some(pid) = self.1.take() {
                    let _ = std::process::Command::new("/usr/bin/kill")
                        .args(["-KILL", &pid])
                        .status();
                }
                let _ = manager(CTL, &["stop", &self.0]);
                let _ = manager(CTL, &["reset-failed", &self.0]);
            }
        }
        let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        let since = since.as_nanos();
        let unit = Unit(
            format!("sandyard-held-{}-{since}.service", std::process::id()),
            Default::default(),
        );
        let limits = limits(&Rules::default()).unwrap();
        let look = |probe: &Path, _: &YardLimits| {
            let slice = probe.parent().unwrap();
            // systemd ends nothing of this service, so its program stays after the end.
            let words = [
                "--quiet",
                &format!("--unit={}", unit.0),
                &format!("--slice={SLICE}"),
                "--property=KillMode=none",
                "--property=MemoryMax=96M",
                "--property=MemoryLow=8M",
                "/usr/bin/sh",
                "-c",
                "/usr/bin/sleep 60 & exit 3",
            ];
            manager("/usr/bin/systemd-run", &words)?;
            let group = slice.join(&unit.0);
            let began = Instant::now();
            while manager(CTL, &["show", "-p", "ActiveState", "--value", &unit.0])?.trim()
                != "failed"
            {
                assert!(began.elapsed() < Duration::from_secs(10), "it did not fail");
                thread::sleep(Duration::from_millis(20));
            }
            let pid = fs::read_to_string(group.join("cgroup.procs")).map_err(io)?;
            unit.1.set(Some(pid.trim().to_owned()));
            assert!(crate::service::has_programs(&group));
            assert_eq!(guaranteed_of_held(&group, &unit.0), Some(8 << 20));
            let began = Instant::now();
            drop(reserve_shared_slot(0, &limits)?);
            assert!(began.elapsed() < SETTLE / 2, "{:?}", began.elapsed());
            // It keeps its part: with every other group of the slice as known, a start that would
            // need all of the limit is refused, and names the held yard. The control: 8 MiB less.
            let others: Vec<String> = fs::read_dir(slice)
                .map_err(io)?
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| *name != unit.0)
                .collect();
            let known = others.iter().map(String::as_str).collect();
            let room = |requested| {
                let entries = fs::read_dir(slice).map_err(io)?;
                let none = Taken::default();
                room_beside_held(slice, entries, &known, &none, requested, &limits)
            };
            let all = limits.max_memory_bytes;
            let refusal = room(all - (8 << 20) + 1).unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::SharedLimitExceeded, "{refusal}");
            assert!(refusal.message.contains(&unit.0), "{refusal}");
            assert_eq!(room(all - (8 << 20))?, Some(()));
            Ok(())
        };
        crate::service::probe_service(ProbeKind::SharedLimit, &Rules::default(), look).unwrap();
    }

    /// A group that nobody listed counts as in `occupied`: a part above its limit counts as all of
    /// it, and a group without a limit is no yard.
    #[test]
    fn a_held_group_counts_as_a_listed_yard() {
        let dir = tempfile::tempdir().unwrap();
        let group = dir.path().join("sandyard-run.service");
        fs::create_dir(&group).unwrap();
        fs::write(group.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        for (low, most, part) in [
            ("8388608", "100663296", Some(8 << 20)),
            ("0", "100663296", Some(96 << 20)),
            ("200000000", "100663296", Some(96 << 20)),
            ("8388608", "max", None),
        ] {
            fs::write(group.join("memory.low"), low).unwrap();
            fs::write(group.join("memory.max"), most).unwrap();
            let found = guaranteed_of_held(&group, "sandyard-run.service");
            assert_eq!(found, part, "{low} {most}");
        }
    }

    /// A look at the room counts a held group as a start does, and not a listed one twice.
    #[test]
    fn a_look_at_the_room_counts_a_held_group() {
        let dir = tempfile::tempdir().unwrap();
        let group = dir.path().join("sandyard-run.service");
        fs::create_dir(&group).unwrap();
        fs::write(group.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(group.join("memory.low"), "805306368").unwrap();
        fs::write(group.join("memory.max"), "3221225472").unwrap();
        assert_eq!(held_beside(dir.path(), &HashSet::new()), (768 << 20, 1));
        let listed = HashSet::from(["sandyard-run.service"]);
        assert_eq!(held_beside(dir.path(), &listed), (0, 0));
        // The control: its program has gone.
        fs::write(group.join("cgroup.events"), "populated 0\n").unwrap();
        assert_eq!(held_beside(dir.path(), &HashSet::new()), (0, 0));
    }

    /// The last yard can end at any moment, also between the look at its slice and the next start.
    #[test]
    fn a_slice_that_a_yard_joins_cannot_end_before() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            println!(
                "SKIPPED budget::tests::a_slice_that_a_yard_joins_cannot_end_before: it starts a service"
            );
            return;
        }
        let limits = limits(&Rules::default()).unwrap();
        let holders = || {
            let found = manager(CTL, &["list-units", "--plain", "--no-legend", HOLDERS]).unwrap();
            let own = format!("-{}-", std::process::id());
            found.lines().filter(|line| line.contains(&own)).count()
        };
        let look = |group: &Path, _: &YardLimits| {
            // The probe keeps the slice alive here. A yard could end now.
            let admission = reserve_shared_slot(0, &limits)?;
            assert!(!admission.create);
            assert_eq!(holders(), 1, "nothing holds the slice");
            verify(group.parent().unwrap(), &limits)?;
            drop(admission);
            assert_eq!(holders(), 0);
            Ok(())
        };
        crate::service::probe_service(ProbeKind::SharedLimit, &Rules::default(), look).unwrap();
    }

    #[test]
    fn only_services_that_end_by_themselves_are_waited_for() {
        let probe = format!("{PROBE}hold-1-2.service");
        let yard = "sandyard-run-1.service";
        for (names, expected) in [
            (&[][..], false),
            (&[&*probe], true),
            (&[yard], false),
            (&[&*probe, yard], false),
        ] {
            let names = names.iter().copied().collect();
            assert_eq!(only_probes(&names), expected, "{names:?}");
        }
    }

    /// What a start does when the last yard ends between its steps. The test takes the place of
    /// systemd, so it decides when that happens.
    #[test]
    fn a_slice_that_ends_between_the_look_and_the_holder_is_looked_at_again() {
        use std::cell::{Cell, RefCell};
        // Each step says what it is and counts the holders that are there.
        let steps = |limit, looks: &[SandyardResult<Option<bool>>], holds: &[bool]| {
            let (alive, said) = (Cell::new(0), RefCell::new(Vec::new()));
            struct Held<'a>(&'a Cell<u32>);
            impl Drop for Held<'_> {
                fn drop(&mut self) {
                    self.0.set(self.0.get() - 1);
                }
            }
            let (mut looks, mut holds) = (looks.iter().cloned(), holds.iter());
            let result = settle(
                limit,
                || {
                    said.borrow_mut().push(format!("look {}", alive.get()));
                    looks.next().expect("one look too many")
                },
                || {
                    said.borrow_mut().push("hold".to_owned());
                    if !holds.next().expect("one holder too many") {
                        return Err(failed("the slice has a stop job"));
                    }
                    alive.set(alive.get() + 1);
                    Ok(Held(&alive))
                },
            );
            let result = result.map(|(create, holder)| (create, holder.is_some()));
            (result, said.into_inner().join(", "))
        };
        let (there, gone) = (Ok(Some(false)), Ok(Some(true)));
        let long = Duration::from_secs(60);

        // The control: nothing ends, and the look after the holder has the last word.
        let all = [there.clone(), there.clone()];
        let (result, said) = steps(long, &all, &[true]);
        assert_eq!(result.unwrap(), (false, true));
        assert_eq!(said, "look 0, hold, look 1");
        // systemd is ending the slice when the holder comes. Then the slice is gone.
        let all = [there.clone(), Ok(None), gone.clone()];
        let (result, said) = steps(long, &all, &[false]);
        assert_eq!(result.unwrap(), (true, false));
        assert_eq!(said, "look 0, hold, look 0, look 0");
        // The slice was gone, and the holder stands in a new one without limits. The holder
        // leaves it before the next look.
        let all = [there.clone(), Err(failed("no limits")), gone.clone()];
        let (result, said) = steps(long, &all, &[true]);
        assert_eq!(result.unwrap(), (true, false));
        assert_eq!(said, "look 0, hold, look 1, look 0");

        // The same when the look only says that a short service is in such a slice.
        let all = [there.clone(), Ok(None), gone.clone()];
        let (result, said) = steps(long, &all, &[true]);
        assert_eq!(result.unwrap(), (true, false));
        assert_eq!(said, "look 0, hold, look 1, look 0");

        // Whatever does not pass in time is refused, with its own reason.
        let none = Duration::ZERO;
        let all = [there.clone(), Err(failed("no limits"))];
        for (looks, holds, reason) in [
            (&all[..1], false, "the slice has a stop job"),
            (&all[..], true, "no limits"),
            (&[Ok(None)], true, "Another yard is just ending"),
        ] {
            let refusal = steps(none, looks, &[holds]).0.unwrap_err();
            assert!(refusal.message.starts_with(reason), "{refusal}");
        }
        // Limits that are wrong without a holder are no accident, so nobody waits for others.
        let (result, said) = steps(long, &all[1..], &[]);
        assert_eq!(
            (result.unwrap_err().message, &*said),
            ("no limits".into(), "look 0")
        );
    }

    /// A launcher that Ctrl+Z has stopped keeps the lock, and nobody can see that from outside.
    #[test]
    fn a_stopped_start_does_not_stop_the_others_for_ever() {
        let file =
            tempfile::NamedTempFile::new_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target"))
                .unwrap();
        let lock = File::open(file.path()).unwrap();
        let told = std::cell::Cell::new(0);
        let wait = |ms| {
            let quiet = Duration::from_millis(300);
            wait_for_starts(
                &lock,
                Duration::from_millis(ms),
                quiet,
                || Ok(()),
                || {
                    told.set(told.get() + 1);
                },
            )
        };
        // The control: nobody holds it.
        wait(0).unwrap();
        assert_eq!(told.get(), 0);
        lock.unlock().unwrap();
        let guard = crate::yards::FORK_GUARD.read().unwrap();
        let mut holder = std::process::Command::new("/usr/bin/flock")
            .args([
                "--no-fork",
                file.path().to_str().unwrap(),
                "/usr/bin/sleep",
                "20",
            ])
            .spawn()
            .unwrap();
        drop(guard);
        let pid = holder.id() as i32;
        let state = || {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            stat.rsplit(") ").next().unwrap().chars().next().unwrap()
        };
        let end = Instant::now() + Duration::from_secs(10);
        while lock.try_lock().is_ok() {
            lock.unlock().unwrap();
            assert!(Instant::now() < end, "nobody took the lock");
            thread::sleep(Duration::from_millis(5));
        }
        // SAFETY: takes plain numbers, and the child is not collected yet. Ctrl+Z does the same.
        let sent = unsafe { libc::kill(pid, libc::SIGSTOP) };
        while state() != 'T' && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        let began = Instant::now();
        let refusal = wait(1_000);
        let (took, state) = (began.elapsed(), state());
        // A failed test must not leave a stopped process behind, so it ends before all questions.
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!((sent, state, told.get()), (0, 'T', 1));
        assert!((1..4).contains(&took.as_secs()), "{took:?}");
        let refusal = refusal.unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced);
        assert!(
            refusal.message.contains("not finished within 1 seconds"),
            "{refusal}"
        );
        assert!(refusal.hint.unwrap().contains("Ctrl+Z"));
        wait(5_000).unwrap();
    }

    fn shared(max_memory_bytes: u64) -> SharedLimits {
        SharedLimits {
            slice_name: SLICE.into(),
            max_memory_bytes,
            cpu_quota_percent: Some(100),
        }
    }

    fn fits(used: u64, requested: u64, cap: u64) -> SandyardResult<()> {
        let taken = Taken {
            bytes: used,
            ..Taken::default()
        };
        capacity(&taken, requested, &shared(cap))
    }

    /// Services as systemd shows them, each with its limit and its guaranteed part in MiB.
    fn services(yards: &[(u64, &str)]) -> String {
        let one = |(i, (most, low)): (usize, &(u64, &str))| {
            let low = low
                .parse::<u64>()
                .map_or((*low).to_owned(), |low| (low * MIB).to_string());
            let most = most * MIB;
            format!(
                "Id=sandyard-run-{i}.service\nSlice={SLICE}\nMemoryMax={most}\nMemoryLow={low}\n\
                 ActiveState=active\nJob=\n"
            )
        };
        let all: Vec<_> = yards.iter().enumerate().map(one).collect();
        all.join("\n")
    }

    fn no_place(refusal: Refusal, groups: usize) {
        assert_eq!(refusal.kind, RefusalKind::SharedLimitExceeded);
        assert_eq!(
            refusal.message,
            format!("{groups} yards are running or still held by Linux. The limit is 64 yards.")
        );
        assert_eq!(
            refusal.hint.as_deref(),
            Some("At least one yard must end before another can start.")
        );
    }

    #[test]
    fn every_start_needs_a_place_in_the_watch_except_a_probe() {
        let limits = shared(64 << 30);
        let part = limits.part_of(3 << 30);
        assert_eq!(part, 768 * MIB);
        for n in [63, 64, 65] {
            let all = services(&vec![(3072, "768"); n]);
            let (_, taken) = occupied(&all).unwrap();
            assert!(taken.bytes + part < limits.max_memory_bytes);
            capacity(&taken, 0, &limits).unwrap();
            if n == 63 {
                capacity(&taken, part, &limits).unwrap();
            } else {
                no_place(capacity(&taken, part, &limits).unwrap_err(), n);
            }
        }
    }

    #[test]
    fn a_pending_start_and_an_older_yard_each_take_a_place() {
        let limits = shared(64 << 30);
        let all = services(&[(3072, "768"); 63]);
        let probe = format!("Id={PROBE}hold-7.service\nSlice={SLICE}\nActiveState=active\n");
        let beside = format!("{all}\n{probe}");
        let (_, taken) = occupied(&beside).unwrap();
        capacity(&taken, 768 * MIB, &limits).unwrap();
        for (low, state, job) in [("0", "active", ""), ("805306368", "inactive", "7")] {
            let next = format!(
                "{beside}\nId=sandyard-new.service\nSlice={SLICE}\nMemoryMax=3221225472\n\
                 MemoryLow={low}\nActiveState={state}\nJob={job}\n"
            );
            let (_, taken) = occupied(&next).unwrap();
            capacity(&taken, 0, &limits).unwrap();
            no_place(capacity(&taken, 768 * MIB, &limits).unwrap_err(), 64);
        }
    }

    #[test]
    fn a_held_group_takes_the_last_place_only_once_and_gives_it_back() {
        let limits = shared(64 << 30);
        let all = services(&[(3072, "768"); 63]);
        let (names, taken) = occupied(&all).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let look = || {
            let entries = fs::read_dir(dir.path()).unwrap();
            room_beside_held(dir.path(), entries, &names, &taken, 768 * MIB, &limits)
        };
        let listed = dir.path().join("sandyard-run-0.service");
        fs::create_dir(&listed).unwrap();
        fs::write(listed.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(listed.join("memory.max"), "3221225472\n").unwrap();
        fs::write(listed.join("memory.low"), "805306368\n").unwrap();
        assert_eq!(look().unwrap(), Some(()));
        let held = dir.path().join("sandyard-held.service");
        fs::rename(&listed, &held).unwrap();
        no_place(look().unwrap_err(), 64);
        // Its last program leaves before systemd removes the group. Repeat the look.
        fs::write(held.join("cgroup.events"), "populated 0\n").unwrap();
        assert_eq!(look().unwrap(), None);
        fs::remove_dir_all(&held).unwrap();
        assert_eq!(look().unwrap(), Some(()));
    }

    /// Linux sees 15 GiB. Only one yard could be guaranteed its whole usual limit.
    #[test]
    fn ten_guaranteed_parts_fit_and_an_eleventh_does_not() {
        let l = SharedLimits::from_host_capacity(15 << 30, 8, None, None).unwrap();
        let usual = crate::types::usual_memory_bytes(15 << 30, None);
        let part = l.part_of(usual);
        assert_eq!(usual, 6 << 30);
        assert_eq!(l.part_of(3 << 30), part);
        assert_eq!((l.max_memory_bytes / MIB, part / MIB), (7680, 768));
        for running in 0..12 {
            let all = services(&vec![(usual / MIB, "768"); running]);
            let (_, taken) = occupied(&all).unwrap();
            assert_eq!((taken.bytes, taken.older), (running as u64 * part, false));
            assert_eq!(
                capacity(&taken, part, &l).is_ok(),
                running < 10,
                "{running}"
            );
        }
        let (_, taken) = occupied(&services(&[(usual / MIB, "768"); 10])).unwrap();
        let refusal = capacity(&taken, part, &l).unwrap_err();
        assert_eq!(
            refusal.message,
            "All yards together may use 7680 MiB of memory. Running yards have 7680 MiB of it \
             guaranteed, and this yard needs 768 MiB."
        );
        assert_eq!(
            refusal.hint.unwrap(),
            "End running yards until 768 MiB are free."
        );
    }

    /// Never above the limit of the yard, never above 768 MiB, and all parts fit together.
    #[test]
    fn the_guaranteed_part_has_three_bounds() {
        for (all, own, part) in [
            (7680, 6144, 768),
            (12288, 6144, 768),
            (7680, 3072, 768),
            (12288, 3072, 768),
            (3968, 3072, 396),
            (7680, 512, 512),
            (1024, 3072, 102),
        ] {
            let l = shared(all * MIB);
            assert_eq!(l.part_of(own * MIB) / MIB, part, "{all} {own}");
            assert!(l.part_of(own * MIB) * 10 <= l.max_memory_bytes);
        }
    }

    /// One yard with its whole limit takes the place of four, and the refusal says how to get in.
    #[test]
    fn a_whole_guarantee_takes_its_whole_limit() {
        let l = shared(7680 * MIB);
        let yards = |others: usize| {
            let mut all = vec![(3072, "3072")];
            all.resize(1 + others, (3072, "768"));
            occupied(&services(&all)).unwrap().1
        };
        capacity(&yards(5), 768 * MIB, &l).unwrap();
        assert!(capacity(&yards(6), 768 * MIB, &l).is_err());
        assert!(!yards(6).older);
        let refusal = capacity(&yards(5), 3072 * MIB, &l).unwrap_err();
        let hint = refusal.hint.unwrap();
        assert!(
            hint.ends_with(" Without `--guarantee-memory` it needs only 768 MiB."),
            "{hint}"
        );
        // It would not fit without the option either, so nobody hears of it.
        let refusal = capacity(&yards(6), 3072 * MIB, &l).unwrap_err();
        assert!(!refusal.hint.unwrap().contains("--guarantee-memory"));
    }

    /// 0.4 wrote no guaranteed part. Nobody may take memory that such a yard was promised.
    #[test]
    fn a_yard_of_an_earlier_version_counts_with_all_its_memory() {
        let l = shared(7680 * MIB);
        for low in ["0", "infinity", "[not set]", "", "4096"] {
            let all = services(&[(3072, low), (3072, "768")]);
            let (_, taken) = occupied(&all).unwrap();
            assert_eq!((taken.bytes / MIB, taken.older), (3840, true), "{low}");
        }
        let (_, taken) = occupied(&services(&[(3072, "0"); 2])).unwrap();
        capacity(&taken, 768 * MIB, &l).unwrap();
        let (_, taken) = occupied(&services(&[(3584, "0"); 2])).unwrap();
        let refusal = capacity(&taken, 768 * MIB, &l).unwrap_err();
        assert!(
            refusal.message.ends_with(
                " A yard that an earlier version of Sandyard started counts with all the memory \
                 that it may use, until it ends."
            ),
            "{refusal}"
        );
    }

    #[test]
    fn the_refusal_names_the_running_yards() {
        let taken = Taken {
            bytes: 7680 * MIB,
            yards: vec!["yard-1".into(), "yard-2".into()],
            ..Taken::default()
        };
        let refusal = capacity(&taken, 768 * MIB, &shared(7680 * MIB)).unwrap_err();
        assert!(
            refusal.message.ends_with("Running: yard-1, yard-2."),
            "{refusal}"
        );
    }

    /// The memory of a computer where Linux sees so many GiB, and what is free and not written yet, in MiB.
    fn free(gib: u64, available: u64, unwritten: u64) -> Free {
        let text = format!(
            "MemTotal: {} kB\nMemAvailable: {} kB\nActive(file): 0 kB\nInactive(file): {} kB\n\
             Dirty: {} kB\nWriteback: 0 kB\n",
            gib << 20,
            available << 10,
            available << 10,
            unwritten << 10
        );
        Free::of(text.as_bytes()).unwrap()
    }

    #[test]
    fn a_yard_needs_its_part_on_the_computer_too() {
        let (none, l) = (Taken::default(), shared(7680 * MIB));
        // Here the part is more than the line of the watch.
        computer_has(&free(8, 768, 0), &none, 768 * MIB, &l).unwrap();
        let refusal = computer_has(&free(8, 767, 0), &none, 768 * MIB, &l).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::SharedLimitExceeded);
        assert_eq!(
            refusal.message,
            "This computer has only 767 MiB of memory available, and this yard needs 768 MiB."
        );
        assert_eq!(
            refusal.hint.unwrap(),
            "Close programs that use much memory."
        );
        // Yards run, and this one asks for its whole limit.
        let two = Taken {
            bytes: 1536 * MIB,
            yards: vec!["yard-1".into(), "yard-2".into()],
            ..Taken::default()
        };
        let refusal = computer_has(&free(8, 800, 0), &two, 3072 * MIB, &l).unwrap_err();
        assert_eq!(
            refusal.message,
            "This computer has only 800 MiB of memory available, and this yard needs 3072 MiB. \
             Running yards have 1536 MiB guaranteed. Running: yard-1, yard-2."
        );
        assert_eq!(
            refusal.hint.unwrap(),
            "Close programs that use much memory, or end a running yard. \
             Without `--guarantee-memory` it needs only 768 MiB."
        );
        // It would not fit without the option either: here for its part, and there for the watch.
        for free in [free(8, 700, 0), free(16, 800, 0)] {
            let refusal = computer_has(&free, &two, 3072 * MIB, &l).unwrap_err();
            assert!(!refusal.hint.unwrap().contains("--guarantee-memory"));
        }
        // A probe asks for no place, so a full computer is no missing protection.
        computer_has(&free(16, 0, 0), &none, 0, &l).unwrap();
        let now = Free::now().unwrap();
        assert!(now.available > 0 && now.usable <= now.available);
    }

    /// With less than its line, the watch can end a yard as soon as programs wait for memory, and a start
    /// can make them wait. So no yard starts below that line.
    #[test]
    fn a_start_needs_as_much_as_the_watch_leaves_to_the_computer() {
        let none = Taken::default();
        for (gib, part, line) in [
            (2, 102, 512),
            (4, 204, 512),
            (8, 409, 512),
            (12, 614, 768),
            (15, 768, 960),
            (16, 768, 1024),
            (64, 768, 1024),
        ] {
            let l = SharedLimits::from_host_capacity(gib << 30, 8, None, None).unwrap();
            let asked = l.part_of(crate::types::usual_memory_bytes(gib << 30, None));
            assert_eq!(asked / MIB, part, "{gib}");
            computer_has(&free(gib, line, 0), &none, asked, &l).unwrap();
            let refusal = computer_has(&free(gib, line - 1, 0), &none, asked, &l).unwrap_err();
            assert_eq!(
                refusal.message,
                format!(
                    "This computer has only {} MiB of memory available, and a start needs {line} MiB. \
                     With less, Sandyard may soon have to end a yard.",
                    line - 1
                )
            );
            assert_eq!(
                refusal.hint.unwrap(),
                "Close programs that use much memory."
            );
            // Nine yards that hold all that they are guaranteed leave room for the tenth.
            let rest = (gib << 10) - 9 * part - line;
            assert!(rest >= (gib << 10) / 4, "{gib} {rest}");
        }
    }

    /// A slow disk can hold more than the programs. Then the numbers of the owner's own tools would
    /// contradict the refusal, so it says why.
    #[test]
    fn a_start_does_not_count_files_that_the_disk_still_has_to_write() {
        let l = shared(8192 * MIB);
        let one = Taken {
            bytes: 768 * MIB,
            yards: vec!["yard-1".into()],
            ..Taken::default()
        };
        computer_has(&free(16, 1500, 476), &one, 768 * MIB, &l).unwrap();
        let refusal = computer_has(&free(16, 1500, 477), &one, 768 * MIB, &l).unwrap_err();
        assert_eq!(
            refusal.message,
            "This computer has 1500 MiB of memory available, but 477 MiB of it are files that the disk \
             still has to write, and a start needs 1024 MiB. With less, Sandyard may soon have to end a \
             yard. Running yards have 768 MiB guaranteed. Running: yard-1."
        );
        assert_eq!(
            refusal.hint.unwrap(),
            "Try again when the disk has written more. Or close programs that use much memory, or end a \
             running yard."
        );
    }

    #[test]
    fn exact_fit_and_overflow() {
        fits(4, 6, 10).unwrap();
        for (used, want, cap) in [(4, 7, 10), (u64::MAX, 1, u64::MAX)] {
            assert_eq!(
                fits(used, want, cap).unwrap_err().kind,
                RefusalKind::SharedLimitExceeded
            );
        }
        let mib = 1024 * 1024;
        let refusal = fits(4096 * mib, 3072 * mib, 6144 * mib).unwrap_err();
        assert!(refusal.message.contains("may use 6144 MiB"), "{refusal}");
        assert!(refusal.message.contains("have 4096 MiB"), "{refusal}");
        assert!(refusal.message.contains("needs 3072 MiB"), "{refusal}");
    }

    /// Whoever follows the hint must get a yard.
    #[test]
    fn the_hint_is_true_for_the_numbers_at_hand() {
        let hint = |used: u64, want: u64, cap: u64| {
            let refusal = fits(used * MIB, want * MIB, cap * MIB).unwrap_err();
            let hint = refusal.hint.unwrap();
            // What follows is for a yard that asks for its whole limit, see the test above.
            let hint = hint.split(" Without").next().unwrap().to_owned();
            if let Some((_, rest)) = hint.split_once("--memory ") {
                let size = crate::cli::parse_byte_size(rest.split('`').next().unwrap()).unwrap();
                assert!((MIN_MEMORY_BYTES..want * MIB).contains(&size), "{hint}");
                let used = if hint.starts_with("End the") { 0 } else { used };
                fits(used * MIB, size, cap * MIB).unwrap();
            }
            hint
        };
        // A computer with 8 GB, a yard with the default, and one more with `--memory 1G`.
        assert_eq!(
            hint(3072, 1024, 3968),
            "End running yards until 1024 MiB are free, or give this one at most 896 MiB, with \
             `--memory 896M`."
        );
        // No size that a yard may have fits beside the others.
        for used in [3713, 3968, 5000] {
            assert_eq!(
                hint(used, 1024, 3968),
                "End running yards until 1024 MiB are free."
            );
        }
        // It would not fit alone either, so the end of the others is not enough.
        for used in [0, 1024] {
            let free = 3968 - used;
            assert_eq!(
                hint(used, 4096, 3968),
                format!("Give this one at most {free} MiB, with `--memory {free}M`.")
            );
        }
        assert_eq!(
            hint(3900, 4096, 3968),
            "End the running yards, and give this one at most 3968 MiB, with `--memory 3968M`."
        );
        let tiny = hint(0, 256, 200);
        assert!(tiny.contains("at least 256 MiB") && tiny.contains("[shared]"));
    }

    /// The first and third rows of the table in `docs/settings.md`: 24 GiB admit 16 yards and
    /// refuse the 17th; 7.75 GiB admit 10 and refuse the 11th.
    #[test]
    fn sixteen_parts_fit_with_24_gib_and_a_seventeenth_does_not() {
        let l = SharedLimits::from_host_capacity(24 << 30, 8, None, None).unwrap();
        let usual = crate::types::usual_memory_bytes(24 << 30, None);
        let part = l.part_of(usual);
        assert_eq!(l.part_of(3 << 30), part);
        assert_eq!((l.max_memory_bytes / MIB, part / MIB), (12288, 768));
        for running in 0..19 {
            let all = services(&vec![(usual / MIB, "768"); running]);
            let (_, taken) = occupied(&all).unwrap();
            assert_eq!(
                capacity(&taken, part, &l).is_ok(),
                running < 16,
                "{running}"
            );
        }
        // The first row: Linux sees 7.75 GiB.
        let l = SharedLimits::from_host_capacity(7936 << 20, 8, None, None).unwrap();
        let part = l.part_of(3 << 30);
        assert_eq!((l.max_memory_bytes / MIB, part / MIB), (3968, 396));
        for running in 0..12 {
            let all = services(&vec![(3072, "396"); running]);
            let (_, taken) = occupied(&all).unwrap();
            assert_eq!(
                capacity(&taken, part, &l).is_ok(),
                running < 10,
                "{running}"
            );
        }
    }

    #[test]
    fn shared_limits_refuse_computer_with_less_than_one_yard_of_shared_memory() {
        let mut rules = Rules::default();
        rules.limits.memory_bytes = MIN_MEMORY_BYTES;
        // Positive control: a 1 GiB host allows a 512 MiB shared limit.
        let ok = limits_for("6.18.0", 1024 << 20, 2, &rules).unwrap();
        assert_eq!(ok.max_memory_bytes, 512 << 20);

        // On a 480 MiB host, even passing `--memory 256M` must refuse plainly instead of
        // letting `run`/`test` silently cap the yard down to 240 MiB below MIN_MEMORY_BYTES.
        let err = limits_for("6.18.0", 480 << 20, 2, &rules).unwrap_err();
        assert_eq!(err.kind, RefusalKind::SharedLimitExceeded, "{err:?}");
        assert!(
            err.message.contains("480 MiB")
                && err.message.contains("240 MiB")
                && err.message.contains("256 MiB"),
            "{err}"
        );
        // `most_of_one_yard` still never raises a limit above what the computer can give.
        assert_eq!(crate::types::most_of_one_yard(240 << 20), 240 << 20);
    }
}
