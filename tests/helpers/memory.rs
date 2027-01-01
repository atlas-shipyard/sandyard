//! A computer that lacks memory, for the tests in the throwaway machine.
use super::terminal::Guard;
use std::{
    fs,
    process::Command,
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
        std::thread::sleep(Duration::from_millis(50));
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
        std::thread::sleep(Duration::from_millis(10));
    }
}
