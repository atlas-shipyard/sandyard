//! The pretend agents of `prove --ten`: what each one works on, second by second, and the program that
//! plays it in a yard.
//!
//! **Measured, and not softened.** `curves.txt` has the memory of real agents and builds. A pretend agent
//! holds real memory by these numbers, at the measured speed, and lets processors work where a build did.
//! It writes almost nothing to the disk and asks nobody for anything.
//!
//! **The timetable.** An agent holds the memory of a long session all the time. A small task or a piece of
//! a large build comes on top of it, and waits until the sum of all ten leaves room. Ten large builds
//! at the same moment are not in here. Nobody promises them.
//!
//! **It obeys, and does not outlive.** `prove` writes its order into one small file in the home of the
//! yard, again and again. A pretend agent that has read no new one for [`ALONE_MS`] ends by itself.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::attempts_life::OwnFolder;
use crate::memory::monotonic_ms;
use crate::types::{INSIDE_YARD_HOME, Timestamp};

pub(super) const YARDS: usize = 10;
/// How long the ten work. The longest small task needs 144 seconds, and the agents do not begin at the same
/// moment. With less, that task would be cut off.
pub(super) const PLAY_SECONDS: usize = 160;
/// What a yard needs beside the memory that its program holds. Measured with the ten of `prove --ten` on Ubuntu
/// 24.04 and 26.04, at shared limits from 1600 to 7950 MiB: 16 to 17.3 MiB for each of the ten on average, and up
/// to 20 MiB for the greedy one with its page tables. It was 45 MiB while each yard kept a copy of nono. With too
/// small a number, the ten can pass the hard limit, and with too large a one, the greedy yard stops before the line.
pub(super) const ITSELF_MIB: u64 = 17;
/// The plan of their work counts each yard with the older, larger size. So the ten stay further below the line
/// than planned, and a computer gets the same tasks as before.
const PLANNED_ITSELF_MIB: u64 = 45;
/// The agent of a measured small task was a short one. A long session holds so much more. Measured.
const LONG_SESSION_MIB: u64 = 60;
/// The sum of all ten stays below this part of the line at which Sandyard acts, in percent.
const ROOM_PERCENT: u64 = 85;
/// How many programs a build keeps busy. An ordinary build uses at least so many.
const BUSY: usize = 2;
/// Without a new order for so long, nobody steers any more.
const ALONE_MS: u64 = 10_000;
/// A pretend agent reports so often, because one that is ended says no last word.
const REPORTS: Duration = Duration::from_millis(500);
/// The looks of a pretend agent.
const PACE: Duration = Duration::from_millis(50);
/// The order lies here in the home of the yard.
pub(super) const ORDER: &str = "prove-order";
/// In the copy of the project: what is in a commit, and what is not.
const COMMITTED: &str = "work.txt";
pub(super) const LOOSE: &str = "loose.txt";

const CURVES: &str = include_str!("curves.txt");
const SMALL: [&str; 3] = ["python", "typescript", "rust"];
/// Half of the yards play the curves of the one agent, and half those of the other.
const AGENTS: [&str; 2] = ["claude", "codex"];
const LARGE: &str = "big-build";

/// One second: the memory in MiB, and whether a build works.
pub(super) type Second = (u64, bool);

/// The numbers of this curve, one for each second. The names are in our own file, see the test.
fn curve(name: &str) -> Vec<Second> {
    let line = CURVES.lines().find_map(|line| {
        let (first, rest) = line.split_once(' ')?;
        (first == name).then_some(rest)
    });
    let mut words = line.unwrap_or_default().split(' ');
    let step = words.next().and_then(|step| step.parse().ok()).unwrap_or(1);
    let second = |word: &str| {
        let number = word.strip_suffix('b');
        let mib = number.unwrap_or(word).parse().unwrap_or(0);
        (mib, number.is_some())
    };
    words
        .flat_map(|word| std::iter::repeat_n(second(word), step))
        .collect()
}

#[derive(Debug, PartialEq)]
pub(super) struct Timetable {
    /// For each yard, what its program holds in each second.
    pub tapes: Vec<Vec<Second>>,
    /// The highest sum of all ten, with what the yards need themselves.
    pub highest_mib: u64,
    pub small_tasks: usize,
    pub large_pieces: usize,
}

/// Plans the work of ten yards for a computer on which Sandyard acts at `line_mib`.
pub(super) fn timetable(line_mib: u64) -> Timetable {
    let most = line_mib * ROOM_PERCENT / 100;
    let mut tapes: Vec<Vec<Second>> = Vec::new();
    for yard in 0..YARDS {
        let session = curve(&format!("{}-session", AGENTS[yard % 2]));
        // Everybody is somewhere else in the long session.
        let begin = yard * 271;
        let part = session.iter().cycle().skip(begin).take(PLAY_SECONDS);
        tapes.push(part.copied().collect());
    }
    let mut sums: Vec<u64> = (0..PLAY_SECONDS)
        .map(|s| {
            tapes
                .iter()
                .map(|tape| tape[s].0 + PLANNED_ITSELF_MIB)
                .sum()
        })
        .collect();
    let mut place = |yard: usize, task: &[Second], more: u64, at: usize| {
        let seconds = at..at + task.len();
        let has_room = seconds.end <= PLAY_SECONDS
            && (sums[seconds.clone()].iter().zip(task)).all(|(sum, s)| sum + s.0 + more <= most);
        if has_room {
            for (second, (mib, builds)) in seconds.zip(task) {
                sums[second] += mib + more;
                tapes[yard][second].0 += mib + more;
                tapes[yard][second].1 |= builds;
            }
        }
        has_room
    };
    // The large one comes first, so that no small task takes its room.
    let mut free_at: Vec<usize> = (0..YARDS).collect();
    let large = curve(LARGE);
    let mut large_pieces = 0;
    if place(0, &large, 0, 10) {
        large_pieces = 1;
        free_at[0] = 10 + large.len();
    }
    let mut small_tasks = 0;
    for at in (0..PLAY_SECONDS).step_by(5) {
        for k in 0..YARDS {
            let yard = (k + at / 5) % YARDS;
            if at < free_at[yard] {
                continue;
            }
            let task = curve(&format!("{}-{}", AGENTS[yard % 2], SMALL[yard % 3]));
            if place(yard, &task, LONG_SESSION_MIB, at) {
                small_tasks += 1;
                // An agent rests a little between two tasks.
                free_at[yard] = at + task.len() + 25;
            }
        }
    }
    Timetable {
        highest_mib: sums.iter().copied().max().unwrap_or(0),
        tapes,
        small_tasks,
        large_pieces,
    }
}

// ---------------------------------------------------------------------------
// In the yard
// ---------------------------------------------------------------------------

/// What the program of a yard gets with its command.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Script {
    /// The word that its files hold.
    pub word: String,
    pub tape: Vec<Second>,
}

/// What a pretend agent shall do now. The moments are those of `CLOCK_MONOTONIC`, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(super) enum Order {
    /// Holds what an agent holds that has nothing to do yet.
    Wait,
    /// Plays the tape. Its first second begins at `from`.
    Play { from: u64 },
    /// Holds so much.
    Hold { mib: u64 },
    /// Holds `mib` at the moment `from`, and `each_second` more after each second, up to `most`.
    Grow {
        from: u64,
        mib: u64,
        each_second: u64,
        most: u64,
    },
    /// Finishes the work and ends.
    Finish,
}

/// The order, and when it was written.
#[derive(Debug, Serialize, Deserialize)]
struct Written {
    at: u64,
    order: Order,
}

/// Writes the order into the home of a yard. A reader sees the old or the new one, never a half.
pub(super) fn write_order(home: &Path, order: Order) -> io::Result<()> {
    let written = Written {
        at: monotonic_ms(),
        order,
    };
    let new = home.join(format!("{ORDER}.new"));
    fs::write(&new, serde_json::to_vec(&written)?)?;
    fs::rename(new, home.join(ORDER))
}

/// What a pretend agent says again and again, and once more when it has finished.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(super) struct Report {
    /// When it said this, by the clock that also dates the log of a run, in milliseconds.
    at: u64,
    /// The longest time in which none of its programs did anything, so far.
    stood_still_ms: u64,
    pub has_finished: bool,
}

impl Report {
    fn say(still: &AtomicU64, has_finished: bool) -> io::Result<()> {
        let report = Self {
            at: Timestamp::now().unix_ms(),
            stood_still_ms: still.load(Ordering::Relaxed),
            has_finished,
        };
        writeln!(io::stdout(), "{}", serde_json::to_string(&report)?)
    }

    /// The last one in what a yard has said. A yard that was ended can leave half a line after it.
    pub(super) fn last_in(said: &str) -> Option<Self> {
        let mut lines = said.lines().rev();
        lines.find_map(|line| serde_json::from_str(line).ok())
    }

    /// The longest time in which this yard did nothing. When it was ended, `ended` says when. It can have
    /// stood still until then, so the time after its last word counts too.
    pub(super) fn still(&self, ended: Option<u64>) -> Option<Duration> {
        let silent = match self.has_finished {
            true => 0,
            false => ended?.saturating_sub(self.at),
        };
        Some(Duration::from_millis(self.stood_still_ms.max(silent)))
    }
}

/// How much the program shall hold at `now`, and whether a build works.
fn wanted(order: Order, tape: &[Second], now: u64) -> Second {
    let first = tape.first().map_or(0, |second| second.0);
    match order {
        Order::Wait => (first, false),
        Order::Play { from } => {
            let second = now.saturating_sub(from) / 1000;
            let second = tape.get(second as usize).or(tape.last());
            second.copied().unwrap_or_default()
        }
        Order::Hold { mib } => (mib, false),
        Order::Grow {
            from,
            mib,
            each_second,
            most,
        } => {
            let more = now.saturating_sub(from) * each_second / 1000;
            (most.min(mib + more), false)
        }
        Order::Finish => (0, false),
    }
}

/// The program of a yard.
pub(super) fn role(text: &str) -> io::Result<()> {
    let script: Script = serde_json::from_str(text)?;
    let copy = OwnFolder::of_the_yard()?;
    commit(&copy, &script.word, "Begin")?;
    let builds = Arc::new(AtomicBool::new(false));
    for _ in 0..BUSY {
        let builds = Arc::clone(&builds);
        thread::Builder::new().spawn(move || work_while(&builds))?;
    }
    let still = Arc::new(AtomicU64::new(0));
    let longest = Arc::clone(&still);
    thread::Builder::new().spawn(move || watch_the_clock(&longest))?;
    let home = Path::new(INSIDE_YARD_HOME);
    let (mut order, mut written) = (Order::Wait, monotonic_ms());
    let mut held = Held::default();
    let mut said: Option<Instant> = None;
    loop {
        let read = fs::read(home.join(ORDER)).ok();
        if let Some(new) = read.and_then(|text| serde_json::from_slice::<Written>(&text).ok()) {
            (order, written) = (new.order, new.at);
        }
        let now = monotonic_ms();
        if now.saturating_sub(written) > ALONE_MS {
            return Err(io::Error::other("nobody steers this program any more"));
        }
        let (mib, is_build) = wanted(order, &script.tape, now);
        builds.store(is_build, Ordering::Relaxed);
        held.set(mib)?;
        if order == Order::Finish {
            break;
        }
        if said.is_none_or(|said| said.elapsed() >= REPORTS) {
            Report::say(&still, false)?;
            said = Some(Instant::now());
        }
        sleep(PACE);
    }
    commit(&copy, &script.word, "End")?;
    Report::say(&still, true)
}

/// A commit, and a file that is in none.
fn commit(copy: &OwnFolder, word: &str, title: &str) -> io::Result<()> {
    fs::write(COMMITTED, format!("{title}\n{word}\n"))?;
    copy.commit(&[COMMITTED], title)?;
    fs::write(LOOSE, word)
}

/// Uses a processor as long as a build works.
fn work_while(builds: &AtomicBool) {
    let mut number = 1_u64;
    loop {
        if !builds.load(Ordering::Relaxed) {
            sleep(PACE);
            continue;
        }
        for _ in 0..1_000_000 {
            number = std::hint::black_box(number.wrapping_mul(31).wrapping_add(7));
        }
    }
}

/// Notes the longest time between two looks. It touches no file, so a slow disk does not count.
fn watch_the_clock(longest: &AtomicU64) {
    let mut before = Instant::now();
    loop {
        sleep(PACE);
        let now = Instant::now();
        longest.fetch_max((now - before).as_millis() as u64, Ordering::Relaxed);
        before = now;
    }
}

const MIB: usize = 1 << 20;

/// Memory that is really used, in pieces of one MiB. Each one goes back to the system at once.
#[derive(Default)]
struct Held(Vec<*mut libc::c_void>);

impl Held {
    fn set(&mut self, mib: u64) -> io::Result<()> {
        while self.0.len() as u64 > mib {
            // SAFETY: this piece is ours, has this size, and nobody uses it after this.
            self.0.pop().map(|at| unsafe { libc::munmap(at, MIB) });
        }
        while (self.0.len() as u64) < mib {
            let (rights, kind) = (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            );
            // SAFETY: asks for a new piece at a free place.
            let at = unsafe { libc::mmap(std::ptr::null_mut(), MIB, rights, kind, -1, 0) };
            if at == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            self.0.push(at);
            // Numbers that nobody can press together, so also a compressed swap would not hide them.
            let mut number = at as u64 | 1;
            // SAFETY: the piece is ours alone and has so many numbers of 8 bytes. Its place is even.
            let numbers = unsafe { std::slice::from_raw_parts_mut(at.cast::<u64>(), MIB / 8) };
            for place in numbers {
                number ^= number << 13;
                number ^= number >> 7;
                number ^= number << 17;
                *place = number;
            }
        }
        Ok(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.set(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: [&str; 9] = [
        "claude-session",
        "claude-python",
        "claude-typescript",
        "claude-rust",
        "codex-session",
        "codex-python",
        "codex-typescript",
        "codex-rust",
        LARGE,
    ];

    #[test]
    fn every_number_of_the_curves_can_be_read() {
        let lines = CURVES.lines().filter(|line| !line.starts_with('#'));
        let names: Vec<_> = lines.clone().filter_map(|l| l.split(' ').next()).collect();
        assert_eq!(names, NAMES);
        for line in lines {
            for word in line.split(' ').skip(1) {
                let number = word.strip_suffix('b').unwrap_or(word);
                assert!(number.parse::<u64>().is_ok_and(|n| n > 0), "{word:?}");
            }
        }
        // The highest one of each as it was measured.
        let highest = |name| curve(name).iter().map(|s| s.0).max().unwrap();
        assert_eq!(
            NAMES.map(highest),
            [97, 34, 532, 764, 86, 43, 543, 773, 2143]
        );
        assert_eq!(curve("claude-session").len(), 2690);
        assert_eq!(curve("claude-rust").len(), 144);
        assert!(curve("claude-rust")[90].1 && !curve("claude-rust")[0].1);
    }

    /// The lines of computers with 4, 8, 12, 16 and 24 GB, in MiB.
    const LINES: [u64; 5] = [1700, 3500, 5200, 6950, 11059];

    #[test]
    fn the_ten_never_come_near_the_line_and_use_the_room_that_there_is() {
        let mut most = 0;
        for line in LINES {
            let plan = timetable(line);
            assert_eq!(plan.tapes.len(), YARDS);
            let sums: Vec<u64> = (0..PLAY_SECONDS)
                .map(|s| {
                    plan.tapes
                        .iter()
                        .map(|tape| tape[s].0 + PLANNED_ITSELF_MIB)
                        .sum()
                })
                .collect();
            assert_eq!(sums.iter().max(), Some(&plan.highest_mib));
            assert!(plan.highest_mib <= line * 85 / 100, "{line}: {plan:?}");
            assert!(plan.small_tasks >= most, "{line}: {}", plan.small_tasks);
            most = plan.small_tasks;
        }
        // On a small computer the large piece has no room, and from 16 GB on each task is there in full.
        assert_eq!(
            LINES.map(|line| timetable(line).large_pieces),
            [0, 0, 1, 1, 1]
        );
        for line in &LINES[3..] {
            for (yard, tape) in timetable(*line).tapes.iter().enumerate() {
                let name = format!("{}-{}", AGENTS[yard % 2], SMALL[yard % 3]);
                let highest = curve(&name).iter().map(|s| s.0).max().unwrap();
                let top = tape.iter().map(|s| s.0).max().unwrap();
                let is_there = top >= highest + LONG_SESSION_MIB;
                assert!(is_there, "{line}: yard {yard} never works on {name}: {top}");
            }
        }
    }

    #[test]
    fn an_order_says_how_much_to_hold_at_each_moment() {
        let tape = [(40, false), (300, true), (50, false)];
        let play = Order::Play { from: 5_000 };
        for (now, expected) in [
            (0, tape[0]),
            (5_999, tape[0]),
            (6_000, tape[1]),
            (7_000, tape[2]),
            (99_000, tape[2]),
        ] {
            assert_eq!(wanted(play, &tape, now), expected, "{now}");
        }
        let grow = Order::Grow {
            from: 1_000,
            mib: 500,
            each_second: 100,
            most: 900,
        };
        let holds = [500, 1_000, 1_500, 3_000, 5_000, 60_000].map(|now| wanted(grow, &tape, now).0);
        assert_eq!(holds, [500, 500, 550, 700, 900, 900]);
        assert_eq!(wanted(Order::Hold { mib: 7 }, &tape, 9), (7, false));
        assert_eq!(wanted(Order::Wait, &tape, 9), (40, false));
    }

    #[test]
    fn a_yard_that_was_ended_has_said_how_long_it_did_nothing() {
        let line = |at, stood_still_ms, has_finished| {
            let report = Report {
                at,
                stood_still_ms,
                has_finished,
            };
            serde_json::to_string(&report).unwrap() + "\n"
        };
        let still = |said: &str, ended| Report::last_in(said).and_then(|r| r.still(ended));
        let ms = |ms| Some(Duration::from_millis(ms));
        let early = line(1_000, 80, false) + &line(9_000, 7_000, false);
        // The end came while it worked again, or while it still did nothing.
        assert_eq!(still(&early, Some(9_300)), ms(7_000));
        assert_eq!(still(&early, Some(29_000)), ms(20_000));
        assert_eq!(
            still(&(early.clone() + "{\"at\":9"), Some(9_300)),
            ms(7_000)
        );
        // Nobody knows when it ended, or it never said anything.
        assert_eq!(still(&early, None), None);
        assert_eq!(still("{\"at\":9", Some(9_300)), None);
        // The time after the last word of one that has finished is no work any more.
        let whole = early + &line(9_500, 7_000, true);
        assert_eq!(still(&whole, Some(60_000)), ms(7_000));
        assert!(Report::last_in(&whole).unwrap().has_finished);
    }

    #[test]
    fn what_is_held_is_really_used_and_comes_back() {
        let used = || {
            let text = fs::read_to_string("/proc/self/smaps_rollup").unwrap();
            let line = text.lines().find_map(|l| l.strip_prefix("Rss:")).unwrap();
            line.trim()
                .strip_suffix(" kB")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                / 1024
        };
        // Other tests in this process take and give memory too, so there is much between the numbers.
        let (before, mut held) = (used(), Held::default());
        held.set(600).unwrap();
        let with = used();
        assert!(with >= before + 400, "{before} {with}");
        held.set(10).unwrap();
        assert_eq!(held.0.len(), 10);
        let after = used();
        assert!(after + 400 <= with, "{with} {after}");
    }

    #[test]
    fn an_order_arrives_whole() {
        let home = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR").to_owned() + "/target").unwrap();
        for order in [Order::Wait, Order::Hold { mib: 3 }, Order::Finish] {
            let before = monotonic_ms();
            write_order(home.path(), order).unwrap();
            let text = fs::read(home.path().join(ORDER)).unwrap();
            let written: Written = serde_json::from_slice(&text).unwrap();
            assert_eq!(written.order, order);
            assert!((before..=monotonic_ms()).contains(&written.at));
            assert!(!home.path().join("prove-order.new").exists());
        }
    }
}
