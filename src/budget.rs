//! Admission and kernel readback for the per-owner transient slice.
//! The lock spans enumeration and StartTransientUnit. There is no reservation
//! file to outlive a killed launcher or supervisor.
use crate::{
    service::manager,
    types::{
        ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind, Rules, SandyardResult,
        SharedLimits, YardLimits,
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
/// The services of the check begin with this. No run can have a colon in its name.
pub(crate) const PROBE: &str = "sandyard-probe:";
/// The slice has the limits of its first service until its last one ends.
pub(crate) const OTHER_LIMITS: &str = "Stop the running yards, and check [shared] in your rules.";
const CTL: &str = "/usr/bin/systemctl";
/// How long a start waits until the slice has settled. After many quick starts, systemd waits some
/// seconds before it removes an empty slice, and one with other limits is in the way until then.
/// This is less than [`WAIT`], so one start that waits here does not stop the next one.
const SETTLE: Duration = Duration::from_secs(6);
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

pub(crate) fn limits(rules: &Rules) -> SandyardResult<SharedLimits> {
    let memory = fs::read_to_string("/proc/meminfo")
        .map_err(io)?
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().strip_suffix(" kB"))
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(|v| v.checked_mul(1024))
        .ok_or_else(|| failed("Cannot determine host memory."))?;
    let cpus = fs::read_to_string("/proc/stat")
        .map_err(io)?
        .lines()
        .filter(|l| {
            l.strip_prefix("cpu")
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    SharedLimits::from_host_capacity(
        memory,
        cpus as u32,
        rules.shared_memory_limit_bytes,
        rules.shared_cpu_quota_percent,
    )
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
            "10",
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

fn capacity(used: u64, requested: u64, cap: u64) -> SandyardResult<()> {
    if used.checked_add(requested).is_none_or(|sum| sum > cap) {
        const MIB: u64 = 1024 * 1024;
        return Err(Refusal::new(
            RefusalKind::SharedLimitExceeded,
            format!(
                "All yards together may use {} MiB of memory. Running yards have {} MiB of it, and this yard needs {} MiB.",
                cap / MIB,
                used.div_ceil(MIB),
                requested.div_ceil(MIB)
            ),
        )
        .with_hint("End another yard, or give this one less memory, for example with --memory 1G."));
    }
    Ok(())
}

/// Nobody starts a service in the slice while this is held.
pub(crate) fn hold_starts() -> SandyardResult<File> {
    // HOME, the workspace, and even the spelling of XDG_RUNTIME_DIR may
    // differ between launchers. Lock one stable inode for the user manager.
    let uid = fs::metadata("/proc/self").map_err(io)?.uid();
    let lock = File::open(format!("/run/user/{uid}/systemd")).map_err(io)?;
    wait_for_starts(&lock, WAIT, QUIET, || {
        // Nobody may hear it any more, and `eprintln!` would panic.
        let _ = writeln!(
            std::io::stderr(),
            "Sandyard waits for another start or check to finish, for up to {} seconds.",
            WAIT.as_secs()
        );
    })?;
    Ok(lock)
}

/// A start that is stopped with Ctrl+Z keeps its lock. The others must say so, and not wait too.
fn wait_for_starts(
    lock: &File,
    limit: Duration,
    quiet: Duration,
    tell: impl FnOnce(),
) -> SandyardResult<()> {
    let begin = Instant::now();
    let (end, mut tell) = (begin + limit, Some(tell));
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(io(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < end => {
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
    let lock = hold_starts()?;
    let (create, holder) = settle(SETTLE, || inspect(requested, l), Holder::new)?;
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
            Ok(None) => (),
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

/// The services in the slice, and the memory that its yards reserve. A probe is in the slice and
/// reserves nothing. Otherwise a check could take the last place of a yard.
fn occupied(services: &str) -> SandyardResult<(HashSet<&str>, u64)> {
    let mut names = HashSet::new();
    let mut used = 0u64;
    for record in services.trim().split("\n\n").filter(|s| !s.is_empty()) {
        if field(record, "Slice=")? != SLICE {
            continue;
        }
        if matches!(field(record, "ActiveState=")?, "failed" | "inactive")
            && field(record, "Job=")?.is_empty()
        {
            continue;
        }
        let name = field(record, "Id=")?;
        names.insert(name);
        if name.starts_with(PROBE) {
            continue;
        }
        let bytes = field(record, "MemoryMax=")?
            .parse::<u64>()
            .map_err(|_| failed("Missing yard memory limit."))?;
        used = used
            .checked_add(bytes)
            .ok_or_else(|| failed("Invalid sum of yard limits."))?;
    }
    Ok((names, used))
}

/// Whether the slice must be created. `None` means: look again.
fn inspect(requested: u64, l: &SharedLimits) -> SandyardResult<Option<bool>> {
    let services = manager(
        CTL,
        &[
            "show",
            "--all",
            "-p",
            "Id,Slice,MemoryMax,ActiveState,Job",
            "sandyard-*.service",
        ],
    )?;
    let (names, used) = occupied(&services)?;
    capacity(used, requested, l.max_memory_bytes)?;
    let state = manager(
        CTL,
        &[
            "show",
            SLICE,
            "-p",
            "ActiveState,Transient,FragmentPath,ControlGroup,DropInPaths,StopWhenUnneeded",
        ],
    )?;
    let transient = field(&state, "Transient=")? == "yes";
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
        for entry in entries {
            let entry = entry.map_err(io)?;
            if entry.file_type().map_err(io)?.is_dir()
                && !names.contains(entry.file_name().to_str().unwrap_or(""))
            {
                return Ok(None);
            }
        }
        if transient {
            // An empty one can stay for up to ten seconds, because systemd removes it only so many
            // times in that time. With the right limits, a holder can go into it at once.
            if let Err(e) = verify(&dir, l) {
                if names.is_empty() || !dir.try_exists().map_err(io)? {
                    return Ok(None);
                }
                return Err(e.with_hint(OTHER_LIMITS));
            }
        } else {
            // Older launches left an implicit slice. Only retire an empty,
            // generated unit. Never stop a configured slice or a live yard.
            if !names.is_empty()
                || !field(&state, "FragmentPath=")?.is_empty()
                || !field(&state, "DropInPaths=")?.is_empty()
                || !fs::read_to_string(dir.join("cgroup.events"))
                    .map_err(io)?
                    .lines()
                    .any(|v| v == "populated 0")
            {
                return Err(failed(
                    "Cannot replace a busy or configured sandyard.slice.",
                )
                .with_hint(
                    "Stop the running yards. If it then fails again, remove your own settings for \
                     sandyard.slice from systemd.",
                ));
            }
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
                    "4",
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
                    &(u64::from(l.cpu_quota_percent) * 10000).to_string(),
                ]
                .map(String::from),
            );
        } else {
            args.push("0".into());
        }
    }
}

pub(crate) fn verify(dir: &Path, l: &SharedLimits) -> SandyardResult<()> {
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
    let read = |key: &str| {
        fs::read_to_string(dir.join(key)).map_err(|e| {
            let missing = e.kind() == std::io::ErrorKind::NotFound;
            let refusal = failed(format!("Cannot read {key} in the shared slice. {e}"));
            if key == "cpu.max" && missing {
                refusal.with_hint(crate::service::controller_hint("cpu"))
            } else {
                refusal
            }
        })
    };
    if memory == 0
        || read("memory.max")?.trim() != memory.to_string()
        || read("memory.swap.max")?.trim() != "0"
    {
        return Err(failed(format!(
            "Shared memory.max must be {memory} bytes with swap disabled."
        )));
    }
    let cpu = read("cpu.max")?;
    let mut fields = cpu.split_whitespace().map(str::parse::<u64>);
    if !matches!((fields.next(),fields.next(),fields.next()),(Some(Ok(q)),Some(Ok(p)),None) if q>0 && p>0 && u128::from(q)*100==u128::from(p)*u128::from(l.cpu_quota_percent))
    {
        return Err(failed(format!(
            "Shared cpu.max must be {}%.",
            l.cpu_quota_percent
        )));
    }
    Ok(())
}

/// `rules` are those of the owner, because the slice of a running yard has their limits.
pub fn probe(rules: &Rules) -> ProbeReport {
    let look = |group: &Path, _: &YardLimits| {
        let slice = group.parent().ok_or_else(|| failed("No parent slice."))?;
        verify(slice, &limits(rules)?)
    };
    ProbeReport {
        kind: ProbeKind::SharedLimit,
        status: match crate::service::probe_service(rules, look) {
            Ok(()) => ProbeStatus::Pass {
                detail:
                    "Verified memory, swap and CPU limits in the parent of a live yard service."
                        .into(),
            },
            Err(e) => ProbeStatus::Fail {
                reason: e.message,
                hint: e.hint,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                e.message.contains(if file == "cpu.max" {
                    "cpu.max"
                } else {
                    "memory.max"
                }),
                "{e}"
            );
            fs::write(dir.join(file), good).unwrap();
        }
        // Another share of the processors, more or less, and none.
        for bad in ["200000 100000", "50000 100000", "0 100000", "0 0"] {
            fs::write(dir.join("cpu.max"), bad).unwrap();
            let e = verify(&dir, &limits).unwrap_err();
            assert_eq!(e.message, "Shared cpu.max must be 100%.", "{bad}");
        }
        fs::remove_file(dir.join("cpu.max")).unwrap();
        let err = verify(&dir, &limits).unwrap_err();
        assert!(err.message.contains("Cannot read cpu.max"), "{err}");
        let hint = err.hint.as_deref().unwrap_or("");
        assert!(
            hint.contains("the cpu controller")
                && hint.contains("DisableControllers,DelegateControllers")
                && hint.contains("Save your work"),
            "{hint}"
        );
        fs::write(dir.join("cpu.max"), "100000 100000").unwrap();
        assert_eq!(
            verify(root.path(), &limits).unwrap_err().message,
            "Yard is outside sandyard.slice."
        );
        root.close().unwrap();
    }

    #[test]
    fn a_probe_is_in_the_slice_and_takes_no_place() {
        let record = |name: &str, slice: &str, state: &str| {
            format!("Id={name}\nSlice={slice}\nMemoryMax=100\nActiveState={state}\nJob=\n")
        };
        let probe = format!("{PROBE}1-2.service");
        let all = [
            record(&probe, SLICE, "active"),
            record("sandyard-probe-1-2.service", SLICE, "active"),
            record("sandyard-old.service", SLICE, "failed"),
            record("sandyard-other.service", "app.slice", "active"),
        ]
        .join("\n");
        let (names, used) = occupied(&all).unwrap();
        let live = [&probe, "sandyard-probe-1-2.service"];
        assert_eq!((names, used), (live.into(), 100));
        // A yard without a limit stops every start.
        let open = record("sandyard-run.service", SLICE, "active").replace("100", "infinity");
        assert!(occupied(&open).is_err());
    }

    /// A service has its memory until its last process is gone, and from its first job on.
    #[test]
    fn a_service_that_begins_or_ends_has_its_place() {
        let record = |state: &str, job: &str| {
            format!(
                "Id=sandyard-run.service\nSlice={SLICE}\nMemoryMax=100\nActiveState={state}\n\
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
            let used = occupied(&record(state, job)).unwrap().1;
            assert_eq!(used, place, "{state} {job}");
        }
    }

    /// The last yard can end at any moment, also between the look at its slice and the next start.
    #[test]
    fn a_slice_that_a_yard_joins_cannot_end_before() {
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
        crate::service::probe_service(&Rules::default(), look).unwrap();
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
            wait_for_starts(&lock, Duration::from_millis(ms), quiet, || {
                told.set(told.get() + 1);
            })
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

    #[test]
    fn exact_fit_and_overflow() {
        capacity(4, 6, 10).unwrap();
        for (used, want, cap) in [(4, 7, 10), (u64::MAX, 1, u64::MAX)] {
            assert_eq!(
                capacity(used, want, cap).unwrap_err().kind,
                RefusalKind::SharedLimitExceeded
            );
        }
        let mib = 1024 * 1024;
        let refusal = capacity(4096 * mib, 3072 * mib, 6144 * mib).unwrap_err();
        assert!(refusal.message.contains("may use 6144 MiB"), "{refusal}");
        assert!(refusal.message.contains("have 4096 MiB"), "{refusal}");
        assert!(refusal.message.contains("needs 3072 MiB"), "{refusal}");
        assert!(refusal.hint.unwrap().contains("--memory 1G"));
    }
}
