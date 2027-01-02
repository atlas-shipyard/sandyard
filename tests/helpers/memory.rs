//! A computer that lacks memory, for the tests in the throwaway machine.
use super::terminal::Guard;
use std::{
    fs,
    process::Command,
    sync::mpsc::{RecvTimeoutError, channel},
    thread,
    time::{Duration, Instant},
};

const SOON: Duration = Duration::from_secs(60);

fn kib(text: &str, key: &str) -> u64 {
    let line = text.lines().find_map(|line| line.strip_prefix(key));
    let number = line.unwrap().trim().strip_suffix(" kB").unwrap();
    number.parse().unwrap()
}

/// Linux's available memory and the part usable for a start, both in MiB.
/// Like `memory::Free::of`, discount unwritten pages only up to the size of the file cache.
pub fn free_mib() -> (u64, u64) {
    let text = fs::read_to_string("/proc/meminfo").unwrap();
    let available = kib(&text, "MemAvailable:");
    let unwritten = kib(&text, "Dirty:") + kib(&text, "Writeback:");
    let files = kib(&text, "Active(file):") + kib(&text, "Inactive(file):");
    let usable = available.saturating_sub(unwritten.min(files));
    (available / 1024, usable / 1024)
}

/// Reaping a holder does not tell us how much memory the next start will see.
/// Allow 256 MiB for other activity, less than the 1024 MiB margin in the budget test.
#[track_caller]
pub fn wait_for_memory(before: u64) {
    let end = Instant::now() + SOON;
    loop {
        let (_, now) = free_mib();
        if now >= before.saturating_sub(256) {
            return;
        }
        assert!(
            Instant::now() < end,
            "usable memory did not return in {SOON:?} ({before} MiB before, {now} MiB now)"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// The disk gets everything that earlier tests have written, because the kernel cannot take that room back
/// before. Yards that work already would stand still during this.
pub fn everything_is_written() {
    assert!(Command::new("/usr/bin/sync").status().unwrap().success());
}

/// A program outside of all yards that leaves so much memory to the computer.
///
/// It has no swap. After many other tests the kernel moves it there and keeps its file cache, that room
/// counts as free again, and memory does not run short for minutes. Without swap and without
/// [`everything_is_written`], the kernel can end this program instead.
pub fn outside_leaves(mib: u64) -> Guard {
    const TAKES: &str = r#"
import mmap, sys, time
have = []
while True:
    lines = dict(line.split(":") for line in open("/proc/meminfo"))
    if int(lines["MemAvailable"].split()[0]) >> 10 <= int(sys.argv[1]) + 8:
        time.sleep(0.05)
        continue
    have.append(mmap.mmap(-1, 8 << 20, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
    have[-1].write(bytes([1]) * (8 << 20))
"#;
    // `systemd-run` becomes the program, so the guard ends it.
    let mut python = Command::new("/usr/bin/systemd-run");
    python.args(["--user", "--scope", "--quiet", "--collect"]);
    python.args(["--property=MemorySwapMax=0", "--", "/usr/bin/python3"]);
    python.args(["-c", TAKES, &mib.to_string()]);
    let mut program = Guard(python.spawn().unwrap());
    let end = Instant::now() + SOON;
    loop {
        let text = fs::read_to_string("/proc/meminfo").unwrap();
        let of = |key: &str| kib(&text, key) / 1024;
        if of("MemAvailable:") <= mib + 16 {
            return program;
        }
        let ended = program.0.try_wait().unwrap();
        assert!(ended.is_none(), "the program outside has ended: {ended:?}");
        let names = [
            "MemAvailable:",
            "MemFree:",
            "SwapFree:",
            "Dirty:",
            "Writeback:",
        ];
        let left = names.map(|name| format!("{name} {} MiB", of(name)));
        assert!(Instant::now() < end, "still too much memory: {left:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Waits until the available memory has stayed below this for a whole second. What earlier tests had comes
/// back late, and [`outside_leaves`] takes it then. Returns the last number, in MiB.
#[track_caller]
pub fn stays_below(mib: u64, outside: &mut Guard) -> u64 {
    let end = Instant::now() + SOON;
    let mut since = Instant::now();
    loop {
        let (now, _) = free_mib();
        if now >= mib {
            since = Instant::now();
        } else if since.elapsed() >= Duration::from_secs(1) {
            return now;
        }
        let ended = outside.0.try_wait().unwrap();
        assert!(ended.is_none(), "the program outside has ended: {ended:?}");
        assert!(
            Instant::now() < end,
            "available memory did not stay below {mib} MiB in {SOON:?} ({now} MiB now)"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Does this, and says how much memory was available at most meanwhile, in MiB. It looks about once in a
/// millisecond.
pub fn most_available<T>(during: impl FnOnce() -> T) -> (T, u64) {
    let (works, ended) = channel::<()>();
    thread::scope(|scope| {
        let looks = scope.spawn(move || {
            let mut most = 0;
            loop {
                // The last look comes after the end.
                let last = ended.recv_timeout(Duration::from_millis(1));
                most = most.max(free_mib().0);
                if last == Err(RecvTimeoutError::Disconnected) {
                    return most;
                }
            }
        });
        // It also goes when `during` panics, and then the looks end.
        let works = works;
        let done = during();
        drop(works);
        (done, looks.join().unwrap())
    })
}
