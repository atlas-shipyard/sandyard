//! Free space available to this user, including the filesystem's inode budget.
//!
//! Two things get past the monitor. It looks four times a second, so one huge allocation between
//! two looks can win. And when the filesystem itself hangs, the question for its free space hangs
//! too: then nothing is reported, and the end of the run waits for the answer.

use crate::types::{ProbeKind, ProbeReport, ProbeStatus, Refusal, RefusalKind, SandyardResult};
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
pub(crate) const MAKE_ROOM: &str = "Free space on this disk, or lower disk_reserve in your rules.";
const FREE_ENTRIES: u64 = 4096;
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

/// Hears why the watching has ended: [`RefusalKind::DiskReserveLow`], or another kind when the
/// free space could not be read.
pub type OnTrouble = Box<dyn FnOnce(&Refusal) + Send>;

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

fn check(file: &File, reserve: u64) -> SandyardResult<()> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: file remains open and stat is writable for one statvfs structure.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(unavailable(io::Error::last_os_error()));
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

fn enough(bytes: u64, reserve: u64, entries: u64, free: u64) -> SandyardResult<()> {
    if reserve == 0 {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Disk reserve must be positive.",
        ));
    }
    if bytes < reserve || (entries != 0 && free < FREE_ENTRIES) {
        return Err(Refusal::new(
            RefusalKind::DiskReserveLow,
            format!(
                "The yard disk has {} MiB and {free} free entries. Keep at least {} MiB and {FREE_ENTRIES} entries on disks with a fixed entry limit.",
                bytes >> 20,
                reserve.div_ceil(1 << 20),
            ),
        )
        .with_hint(MAKE_ROOM));
    }
    Ok(())
}

pub fn check_disk_above_reserve(path: &Path, reserve_bytes: u64) -> SandyardResult<()> {
    check(&open_disk(path)?, reserve_bytes)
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
    look: impl Fn(&File, u64) -> SandyardResult<()> + Send + 'static,
    on_trouble: OnTrouble,
) -> SandyardResult<ReserveMonitor> {
    let file = open_disk(path)?;
    look(&file, reserve_bytes)?;
    monitor(
        move || look(&file, reserve_bytes),
        path,
        reserve_bytes,
        POLL_INTERVAL,
        on_trouble,
    )
}

fn monitor(
    look: impl Fn() -> SandyardResult<()> + Send + 'static,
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
                    on_trouble(&trouble);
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
    check(&file, reserve)?;
    // Exercise a real poll and notification without consuming disk space.
    let (ring, heard) = mpsc::channel();
    let _worker = monitor(
        move || check(&file, u64::MAX),
        dir,
        u64::MAX,
        Duration::from_millis(5),
        Box::new(move |trouble| {
            let _ = ring.send(trouble.clone());
        }),
    )?;
    match heard.recv_timeout(Duration::from_secs(2)) {
        Ok(trouble) if trouble.kind == RefusalKind::DiskReserveLow => Ok(()),
        Ok(other) => Err(other),
        Err(_) => Err(Refusal::new(
            RefusalKind::LimitsNotEnforced,
            "The disk monitor did not report low space.",
        )),
    }
}

pub fn probe(path: &Path, reserve_bytes: u64) -> ProbeReport {
    let result = probe_monitor(path, reserve_bytes);
    ProbeReport {
        kind: ProbeKind::DiskReserve,
        status: match result {
            Ok(()) => ProbeStatus::Pass {
                detail: format!(
                    "Disk has at least {} MiB free. Verified the low-space refusal.",
                    reserve_bytes.div_ceil(1 << 20)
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
        let answer = |e: fn() -> Refusal| {
            let (ring, heard) = mpsc::channel();
            let looks = std::sync::atomic::AtomicU32::new(0);
            let look = move || match looks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
                0 => Ok(()),
                _ => Err(e()),
            };
            let tell = Box::new(move |trouble: &Refusal| ring.send(trouble.clone()).unwrap());
            let _monitor = monitor(look, Path::new("."), 1, Duration::from_millis(1), tell);
            heard.recv_timeout(Duration::from_secs(5)).unwrap()
        };
        let failed = answer(|| unavailable(io::Error::from_raw_os_error(libc::EIO)));
        assert_eq!(failed.kind, RefusalKind::LimitsNotEnforced);
        assert!(failed.message.contains("os error 5"), "{failed}");
        let low = answer(|| enough(0, 1, 0, 0).unwrap_err());
        assert_eq!(low.kind, RefusalKind::DiskReserveLow);
    }

    #[test]
    fn entries_are_independent_of_bytes() {
        enough(10, 10, 8192, FREE_ENTRIES).unwrap();
        enough(10, 10, 0, 0).unwrap();
        assert_eq!(
            enough(10, 10, 8192, FREE_ENTRIES - 1).unwrap_err().kind,
            RefusalKind::DiskReserveLow
        );
        assert_eq!(
            enough(9, 10, 8192, FREE_ENTRIES).unwrap_err().kind,
            RefusalKind::DiskReserveLow
        );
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
        let look = move |_: &File, _: u64| match calls.fetch_add(1, Ordering::Relaxed) {
            0 => Ok(()),
            1 => {
                recorded.lock().unwrap().push(began.elapsed());
                Ok(())
            }
            _ => {
                recorded.lock().unwrap().push(began.elapsed());
                enough(0, 1, 0, 0)
            }
        };
        let tell = Box::new(move |trouble: &Refusal| {
            let _ = ring.send((began.elapsed(), trouble.clone()));
        });
        let _monitor = start_with_check(Path::new("."), 1, look, tell).unwrap();
        let (stopped, trouble) = heard.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(trouble.kind, RefusalKind::DiskReserveLow);
        let times = times.lock().unwrap().clone();
        assert_eq!(times.len(), 2, "{times:?}");
        assert!(
            times[0] >= Duration::from_millis(180) && times[0] < Duration::from_millis(750),
            "first poll at {:?}",
            times[0]
        );
        assert!(
            stopped >= Duration::from_millis(400) && stopped < Duration::from_millis(1200),
            "second poll reported at {stopped:?}"
        );
    }
}
