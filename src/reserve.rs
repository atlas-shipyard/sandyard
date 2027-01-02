//! Free space available to this user, including the filesystem's inode budget.
//!
//! Two things get past the monitor. It looks four times a second, so one huge allocation between
//! two looks can win. And when the filesystem itself hangs, the question for its free space hangs
//! too: then nothing is reported, and the end of the run waits for the answer.

use crate::types::{
    ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind, SandyardResult, shown_bytes,
};
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};

// Keep entry space for logs and cleanup even when every new file is empty.
// Some filesystems (including btrfs) have no fixed inode pool.
pub(crate) const MAKE_ROOM: &str = "Free space on this disk. For a shortage of bytes you can also \
    lower disk_reserve under [limits] in ~/.config/sandyard/config.toml or in the rules of the \
    yard. For a shortage of file entries, remove unneeded files.";
pub(crate) const FREE_FILES: &str =
    "Free file entries on this disk by removing files you no longer need.";
pub(crate) const FREE_ENTRIES: u64 = 4096;
// Without a fixed pool the free count has no meaning. Keep that reading
// separate from a real zero on a disk with a fixed pool.
const NO_FIXED_LIMIT: u64 = u64::MAX;
const POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug)]
pub struct ReserveMonitor {
    pub path: PathBuf,
    pub reserve_bytes: u64,
    worker: Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>,
}

impl Drop for ReserveMonitor {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.worker.take() {
            drop(stop);
            let _ = worker.join();
        }
    }
}

/// Why the watching has ended. Its words come later, with [`Self::refusal`]: whoever stops a yard
/// must not ask for memory first, because that can wait until the disk has taken what the yard wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    Low {
        bytes: u64,
        entries: u64,
        reserve: u64,
    },
    /// With the number of the error.
    Unreadable(i32),
    NoReserve,
}

impl Trouble {
    pub fn refusal(self) -> Refusal {
        match self {
            Trouble::Low { bytes, entries: NO_FIXED_LIMIT, reserve } => Refusal::new(
                RefusalKind::DiskReserveLow,
                format!(
                    "The yard disk has {} MiB free. Keep at least {} MiB free.",
                    bytes >> 20,
                    reserve.div_ceil(1 << 20),
                ),
            ).with_hint(MAKE_ROOM),
            Trouble::Low {
                bytes,
                entries,
                reserve,
            } => Refusal::new(
                RefusalKind::DiskReserveLow,
                format!(
                    "The yard disk has {} MiB and {entries} free entries. Keep at least {} MiB and {FREE_ENTRIES} entries on disks with a fixed entry limit.",
                    bytes >> 20,
                    reserve.div_ceil(1 << 20),
                ),
            )
            .with_hint(if bytes < reserve {
                MAKE_ROOM
            } else {
                FREE_FILES
            }),
            Trouble::Unreadable(errno) => unavailable(io::Error::from_raw_os_error(errno)),
            Trouble::NoReserve => Refusal::new(
                RefusalKind::InvalidRules,
                "Disk reserve must be positive.",
            ),
        }
    }
}

pub type OnTrouble = Box<dyn FnOnce(Trouble) + Send>;

/// Whether the check of the disk failed because it measured too little room, and not because it
/// could not measure or the monitor did not answer. Only [`Trouble::Low`] gives these hints.
pub(crate) fn measured_low(probe: &ProbeReport) -> bool {
    matches!(
        &probe.status,
        ProbeStatus::Fail { hint: Some(hint), .. } if hint == MAKE_ROOM || hint == FREE_FILES
    )
}

fn unavailable(e: io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::LimitsNotEnforced,
        format!("Cannot monitor the yard filesystem. {e}"),
    )
}

fn open_disk(path: &Path) -> SandyardResult<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)
        .map_err(unavailable)
}

fn check(file: &File, reserve: u64) -> Result<(), Trouble> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: file remains open and stat is writable for one statvfs structure.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        let errno = io::Error::last_os_error().raw_os_error();
        return Err(Trouble::Unreadable(errno.unwrap_or_default()));
    }
    // SAFETY: fstatvfs succeeded and initialized the structure.
    let stat = unsafe { stat.assume_init() };
    enough(
        stat.f_bavail.saturating_mul(stat.f_frsize),
        reserve,
        stat.f_files,
        stat.f_favail,
    )
}

fn enough(bytes: u64, reserve: u64, entries: u64, free: u64) -> Result<(), Trouble> {
    if reserve == 0 {
        return Err(Trouble::NoReserve);
    }
    if bytes < reserve || (entries != 0 && free < FREE_ENTRIES) {
        return Err(Trouble::Low {
            bytes,
            entries: if entries == 0 { NO_FIXED_LIMIT } else { free },
            reserve,
        });
    }
    Ok(())
}

pub fn check_disk_above_reserve(path: &Path, reserve_bytes: u64) -> SandyardResult<()> {
    check(&open_disk(path)?, reserve_bytes).map_err(Trouble::refusal)
}

pub fn start_disk_monitor(
    path: &Path,
    reserve_bytes: u64,
    on_trouble: OnTrouble,
) -> SandyardResult<ReserveMonitor> {
    start_with_check(path, reserve_bytes, check, on_trouble)
}

fn start_with_check(
    path: &Path,
    reserve_bytes: u64,
    look: impl Fn(&File, u64) -> Result<(), Trouble> + Send + 'static,
    on_trouble: OnTrouble,
) -> SandyardResult<ReserveMonitor> {
    let file = open_disk(path)?;
    look(&file, reserve_bytes).map_err(Trouble::refusal)?;
    monitor(
        move || look(&file, reserve_bytes),
        path,
        reserve_bytes,
        POLL_INTERVAL,
        on_trouble,
    )
}

fn monitor(
    look: impl Fn() -> Result<(), Trouble> + Send + 'static,
    path: &Path,
    reserve_bytes: u64,
    interval: Duration,
    on_trouble: OnTrouble,
) -> SandyardResult<ReserveMonitor> {
    let (stop, rx) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("disk-reserve".into())
        .spawn(move || {
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                if let Err(trouble) = look() {
                    on_trouble(trouble);
                    break;
                }
            }
        })
        .map_err(unavailable)?;
    Ok(ReserveMonitor {
        path: path.into(),
        reserve_bytes,
        worker: Some((stop, worker)),
    })
}

/// What `check` adds where the disk of the yards cannot be looked at.
fn unseen(path: &Path) -> impl Fn(Refusal) -> Refusal + '_ {
    move |refusal| match refusal.hint {
        Some(_) => refusal,
        None => refusal.with_hint(format!(
            "Sandyard keeps its yards in {}. Check that you can open this folder, and that its \
             disk answers.",
            crate::types::shown_path(path)
        )),
    }
}

/// Whether the trial monitor said what it must. It looks at the disk every few milliseconds.
pub(crate) fn heard_low(heard: Result<Trouble, mpsc::RecvTimeoutError>) -> SandyardResult<()> {
    match heard {
        Ok(Trouble::Low { .. }) => Ok(()),
        Ok(other) => Err(other.refusal()),
        Err(_) => Err(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            "The disk monitor did not report low space.",
        )
        .with_hint("Try again when the computer and its disk are less busy.")),
    }
}

fn probe_monitor(path: &Path, reserve: u64) -> SandyardResult<()> {
    // Before the first run, the yard directory may not exist yet. Locate
    // the filesystem it would be created on without creating anything.
    let mut dir = path;
    while let Err(e) = dir.symlink_metadata() {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(unavailable(e));
        }
        dir = dir.parent().ok_or_else(|| unavailable(e))?;
    }
    let file = open_disk(dir)?;
    check(&file, reserve).map_err(Trouble::refusal)?;
    // Exercise a real poll and notification without consuming disk space.
    let (ring, heard) = mpsc::channel();
    let _worker = monitor(
        move || check(&file, u64::MAX),
        dir,
        u64::MAX,
        Duration::from_millis(5),
        Box::new(move |trouble| {
            let _ = ring.send(trouble);
        }),
    )?;
    heard_low(heard.recv_timeout(Duration::from_secs(2)))
}

pub fn probe(path: &Path, reserve_bytes: u64) -> ProbeReport {
    let result = probe_monitor(path, reserve_bytes).map_err(unseen(path));
    ProbeReport {
        kind: ProbeKind::DiskReserve,
        status: match result {
            Ok(()) => ProbeStatus::Pass {
                detail: format!(
                    "Disk has at least {} free. Verified the low-space refusal.",
                    shown_bytes(reserve_bytes)
                ),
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
    /// Both stop the yard, but the owner must not hear of a full disk when nobody could look.
    #[test]
    fn a_failed_look_is_not_low_space() {
        let answer = |trouble: Trouble| {
            let (ring, heard) = mpsc::channel();
            let looks = std::sync::atomic::AtomicU32::new(0);
            let look = move || match looks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
                0 => Ok(()),
                _ => Err(trouble),
            };
            let tell = Box::new(move |trouble| ring.send(trouble).unwrap());
            let _monitor = monitor(look, Path::new("."), 1, Duration::from_millis(1), tell);
            let heard = heard.recv_timeout(Duration::from_secs(5)).unwrap();
            heard.refusal()
        };
        let failed = answer(Trouble::Unreadable(libc::EIO));
        assert_eq!(failed.kind, RefusalKind::LimitsNotEnforced);
        assert!(failed.message.contains("os error 5"), "{failed}");
        let low = answer(enough(0, 1, 0, 0).unwrap_err());
        assert_eq!(low.kind, RefusalKind::DiskReserveLow);
    }

    #[test]
    fn a_disk_that_cannot_be_looked_at_is_not_called_full() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), "").unwrap();
        let status = |path: &Path, reserve| match probe(path, reserve).status {
            ProbeStatus::Fail { reason, hint } => (reason, hint.unwrap()),
            other => panic!("{other:?}"),
        };
        let (reason, hint) = status(&dir.path().join("file/yards"), 1);
        assert!(reason.starts_with("Cannot monitor"), "{reason}");
        assert!(hint.contains("that you can open this folder"), "{hint}");
        // The control: a full disk keeps its advice.
        let (_, hint) = status(dir.path(), u64::MAX);
        assert_eq!(hint, MAKE_ROOM);
    }

    #[test]
    fn a_silent_monitor_is_not_called_a_full_disk() {
        let (_ring, heard) = mpsc::channel::<Trouble>();
        let silent = heard_low(heard.recv_timeout(Duration::ZERO)).unwrap_err();
        assert_eq!(silent.message, "The disk monitor did not report low space.");
        let hint = silent.hint.unwrap();
        assert_eq!(
            hint,
            "Try again when the computer and its disk are less busy."
        );
    }

    #[test]
    fn entries_are_independent_of_bytes() {
        enough(10, 10, 8192, FREE_ENTRIES).unwrap();
        enough(10, 10, 0, 0).unwrap();
        let low = |entries| enough(9, 10, entries, 0).unwrap_err().refusal();
        let no_pool = low(0);
        assert_eq!(no_pool.kind, RefusalKind::DiskReserveLow);
        assert_eq!(no_pool.hint.as_deref(), Some(MAKE_ROOM));
        assert!(!no_pool.message.contains("free entries"), "{no_pool}");
        assert!(low(8192).message.contains("0 free entries"));
        for (bytes, free) in [(10 << 30, FREE_ENTRIES - 1), (9, FREE_ENTRIES)] {
            let trouble = enough(bytes, 10, 8192, free).unwrap_err();
            assert_eq!(trouble.refusal().kind, RefusalKind::DiskReserveLow);
            let hint = trouble.refusal().hint.unwrap();
            if free < FREE_ENTRIES {
                assert!(hint.contains("Free file entries"), "{hint}");
                assert!(!hint.contains("lower disk_reserve"), "{hint}");
            } else {
                assert_eq!(hint, MAKE_ROOM);
            }
        }
    }

    #[test]
    fn monitor_looks_four_times_a_second() {
        assert_eq!(POLL_INTERVAL, Duration::from_millis(250));
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        };
        use std::time::Instant;

        let began = Instant::now();
        let (ring, heard) = mpsc::channel();
        let calls = AtomicU32::new(0);
        let times = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&times);
        const LOOKS: u32 = 8;
        let look = move |_: &File, _: u64| {
            // The first call is the one of the start, before the monitor.
            let n = calls.fetch_add(1, Ordering::Relaxed);
            if n > 0 {
                recorded.lock().unwrap().push(began.elapsed());
            }
            if n < LOOKS {
                Ok(())
            } else {
                enough(0, 1, 0, 0)
            }
        };
        let tell = Box::new(move |trouble| {
            let _ = ring.send((began.elapsed(), trouble));
        });
        let _monitor = start_with_check(Path::new("."), 1, look, tell).unwrap();
        let (stopped, trouble) = heard.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(trouble, Trouble::Low { .. }));
        let times = times.lock().unwrap().clone();
        assert_eq!(times.len(), LOOKS as usize, "{times:?}");
        assert!(
            times[0] >= Duration::from_millis(180) && times[0] < Duration::from_secs(2),
            "first poll at {:?}",
            times[0]
        );
        // A busy computer can make some looks late, but hardly each of them.
        let gaps: Vec<_> = times.windows(2).map(|two| two[1] - two[0]).collect();
        assert!(
            gaps.iter().all(|gap| *gap >= Duration::from_millis(180)),
            "{gaps:?}"
        );
        assert!(
            gaps.iter().min().unwrap() < &Duration::from_millis(500),
            "{gaps:?}"
        );
        let told_after = stopped - times[times.len() - 1];
        assert!(told_after < Duration::from_secs(1), "{told_after:?}");
    }
}
