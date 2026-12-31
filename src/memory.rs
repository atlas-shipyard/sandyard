//! The yards watch their memory together, and end one of them before the kernel must choose.
//!
//! Every supervisor looks ten times a second. When memory runs short, one yard above its
//! guaranteed part is named in a small file that all supervisors share. No yard within its part is
//! chosen for the memory of others, and when it is not certain which yard is the right one, nobody is:
//! then the shared limit of the kernel decides, as without this watch.
//!
//! The watch also knows the memory guard of the system, `systemd-oomd`. When the programs of the
//! user wait too long for memory, that guard ends one group of them after the other until one end
//! succeeds, and with Linux before 6.9 and systemd before 256 it takes an end that has succeeded for
//! a failure. So one yard could cost the whole desktop. When it is the yards that need the memory, the
//! watch ends one well before the guard would act, also within its part, and another one only when that
//! did not help. In doubt it rather ends one yard too many than none.
//!
//! The rule of that choice: of the yards whose own programs waited for memory during at least a fifth of
//! the last second, the one ends in which Linux has searched the most pages since the programs wait too
//! long. When no yard waited that much and the guard is about to act, the searched pages alone choose, once
//! until the programs no longer wait too long, and only while the yards together still wait.
//!
//! What gets past it: memory that is taken faster than anybody looks, and a moment in which all
//! supervisors stand still.

use crate::service::Guarding;
use crate::types::{MemoryCause, MemoryHeld, Refusal, RefusalKind, SandyardResult, line_of};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    ptr::NonNull,
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const MIB: u64 = 1 << 20;
const LOOK: Duration = Duration::from_millis(100);
/// Somebody acts above [`line_of`] the limit of all yards, and when the computer has less than this
/// available.
const COMPUTER_NEEDS: u64 = 512 * MIB;
/// It is stuck when it has less than this part of its memory, without the files that are not written yet,
/// while all programs of the user waited for so much of the last second, in percent, and both for so
/// long without a break. Measured with ten yards on 16 GB: waits of up to 1.9 seconds passed by
/// themselves, and the guard of the system acted 25 seconds after these two seconds at the earliest.
const STUCK_PART: u64 = 16;
const STUCK_NEEDS: std::ops::RangeInclusive<u64> = COMPUTER_NEEDS..=1024 * MIB;
const STUCK_PERCENT: f64 = 20.0;
const STUCK_MS: u64 = 2_000;
/// Who grew by so much in [`GROWTH_MS`] counts as growing.
const GROWTH: u64 = 64 * MIB;
const GROWTH_MS: u64 = 2_000;
/// The kernel takes back the names of files that were read, but a yard can hold them by keeping
/// files open. So only this much of them does not count.
const NAMES: u64 = 128 * MIB;
/// The chosen yard acts at once. After this time everybody else does it too.
const OTHERS_MS: u64 = 500;
/// A slow supervisor that knows the guard can need two looks 1.9 seconds apart after
/// naming a yard. Give it time before those that know no guard let the order expire.
const NO_GUARD_MS: u64 = 5_000;
/// After a pause another supervisor may have to see the order for the first time and
/// wait for the chosen yard. Allow two more looks for the supervisors to wake up apart.
const GUARD_GRACE_MS: u64 = OTHERS_MS + 200;
/// The kernel has just ended a yard at the shared limit. For so long its memory may still come back.
const KERNEL_MS: u64 = 500;
/// A program can hang in the kernel, so that even a kill does not end it.
const HANGS_MS: u64 = 2_000;
/// Numbers that are older decide nothing.
const FRESH_MS: u64 = 200;
/// After a longer pause between two looks, nobody knows any more who grew.
const PAUSE_MS: u64 = 500;
/// So often memory must still be short after a yard has ended, and so often the computer must lack
/// memory before anybody acts.
const MORE_LOOKS: u8 = 2;
pub(crate) const MOST_YARDS: usize = 64;
/// The guard looks at an average of ten seconds.
const AVERAGE_MS: f64 = 10_000.0;
/// The kernel works out that average only every two seconds.
const STANDS_MS: u64 = 2_000;
/// The kernel also counts the time of waiting itself, and that number is new at each look. Over so
/// long it says how much the programs wait now.
const LATELY_MS: u64 = 1_000;
/// Whose programs wait for less than so much of that time ends for the guard only as the last step, in percent.
/// Measured: a healthy yard that wrote many files waited up to 9.3, and a loaded one at its end at
/// least 31.9.
const WAITS_PERCENT: f64 = 20.0;
/// When all programs of the user together, or of all yards, wait for less than this, it is over.
const STILL_WAITS_PERCENT: f64 = 10.0;
/// While there is much memory, only every so many looks go through all yards.
const QUIET_LOOKS: u8 = 10;
/// So long after a yard was named, that number shows what its end has changed.
const SHOWS_MS: u64 = 2_000;
/// For so many yards there is time to end them one after the other. With more it would be too early.
const IN_TURN: u64 = 3;
const PAST: usize = 32;

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| problem(format!("Cannot {what}. {e}"))
}

fn problem(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::LimitsNotEnforced, message)
}

// ---------------------------------------------------------------------------
// The orders
// ---------------------------------------------------------------------------

/// The places are used in a ring, so the file is never full.
const PLACES: usize = 1024;
const BYTES: usize = PLACES * 8;

/// These numbers are in the file. A watcher from before `Killed` would take it for an empty place, but
/// none was ever released: 0.4 has no watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Somebody chose this yard. Nobody ends it before a second look. See [`Watch::duty`].
    Named = 1,
    /// The second look found it above its part too, and memory still short. It ends, and nothing
    /// takes that back.
    Taken = 2,
    /// It was within its part again, it had gone, memory was no longer short, or the
    /// order for the guard expired.
    Void = 3,
    /// It was taken, and another supervisor has killed the group. If the yard still lives after
    /// [`HANGS_MS`], it hangs, and everybody can read here that a new order would not help.
    Killed = 0,
}

/// Why a yard is to end. These numbers are in the file too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// The yards came near their shared limit.
    Yards = 0,
    /// The computer had too little available memory.
    Computer = 1,
    /// Programs waited too long for memory, and the guard of the system was about to act.
    Guard = 2,
    /// The same, but no yard waited enough itself. Then only the searched pages chose.
    LastStep = 3,
}

impl Why {
    /// Numbers that are older decide nothing. The guard of the system goes by whole seconds, and a slow
    /// look must not leave the end to it.
    fn fresh_ms(self) -> u64 {
        match self {
            Self::Yards | Self::Computer => FRESH_MS,
            Self::Guard | Self::LastStep => STANDS_MS,
        }
    }

    fn is_for_the_guard(self) -> bool {
        matches!(self, Self::Guard | Self::LastStep)
    }
}

/// One order. It fits into one number, so it is there as a whole or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Order {
    number: u64,
    why: Why,
    /// The end of the inode number of the group of the yard. No two living groups share it.
    yard: u32,
    state: State,
}

impl Order {
    fn word(self) -> u64 {
        self.number << 36 | (self.why as u64) << 34 | u64::from(self.yard) << 2 | self.state as u64
    }

    fn of(word: u64) -> Option<Self> {
        // The first order has the number 1, so an empty place is no order.
        if word == 0 {
            return None;
        }
        Some(Self {
            number: word >> 36,
            why: match (word >> 34) & 3 {
                0 => Why::Yards,
                1 => Why::Computer,
                2 => Why::Guard,
                _ => Why::LastStep,
            },
            yard: (word >> 2) as u32,
            state: match word & 3 {
                1 => State::Named,
                2 => State::Taken,
                3 => State::Void,
                _ => State::Killed,
            },
        })
    }

    fn cause(self) -> MemoryCause {
        match self.why {
            Why::Yards => MemoryCause::ForOtherYards,
            Why::Computer => MemoryCause::ForComputer,
            Why::Guard | Why::LastStep => MemoryCause::BeforeMemoryGuard,
        }
    }
}

/// The place for the next order, and what is in it now.
#[derive(Debug, Clone, Copy)]
struct Place {
    number: u64,
    was: u64,
}

/// The file with the orders, in the memory of this process.
#[derive(Debug)]
struct Orders(NonNull<AtomicU64>);

// SAFETY: the memory is shared by design, stays mapped until the drop, and is only used through
// atomic numbers.
unsafe impl Send for Orders {}

impl Drop for Orders {
    fn drop(&mut self) {
        // SAFETY: this is the whole mapping that `map` made, and nobody uses it any more.
        unsafe { libc::munmap(self.0.as_ptr().cast(), BYTES) };
    }
}

impl Orders {
    fn map(file: &File) -> io::Result<Self> {
        // SAFETY: a new shared mapping of an open file, at a place that the kernel chooses.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                file.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let orders = Self(NonNull::new(at.cast()).ok_or(io::ErrorKind::InvalidData)?);
        // SAFETY: the range is the mapping from above. A child of this process, which becomes a
        // part of the yard, does not get it.
        if unsafe { libc::madvise(at, BYTES, libc::MADV_DONTFORK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(orders)
    }

    fn places(&self) -> &[AtomicU64] {
        // SAFETY: the mapping has this size, a page is aligned, and all zero is a valid number.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr(), PLACES) }
    }

    /// The last order, and the place for the next one.
    fn last(&self) -> (Option<Order>, Place) {
        let last = self.all().max_by_key(|order| order.number);
        let number = last.map_or(1, |order| order.number + 1);
        let was = self.places()[number as usize % PLACES].load(SeqCst);
        (last, Place { number, was })
    }

    /// Only the first one who found this place gets it.
    fn name(&self, place: Place, yard: u32, why: Why) -> bool {
        let order = Order {
            number: place.number,
            why,
            yard,
            state: State::Named,
        };
        // Somebody may have written between the two looks of `last`.
        let older = Order::of(place.was).is_none_or(|old| old.number < place.number);
        older && self.change(place.number, place.was, order.word())
    }

    /// Only an order that was no more than named can change. Returns what it is now.
    fn settle(&self, order: Order, state: State) -> Option<State> {
        let named = Order {
            state: State::Named,
            ..order
        };
        let new = Order { state, ..order };
        if self.change(order.number, named.word(), new.word()) {
            return Some(state);
        }
        let now = Order::of(self.places()[order.number as usize % PLACES].load(SeqCst))?;
        (now.number == order.number).then_some(now.state)
    }

    fn change(&self, number: u64, was: u64, new: u64) -> bool {
        self.places()[number as usize % PLACES]
            .compare_exchange(was, new, SeqCst, SeqCst)
            .is_ok()
    }

    /// Says to everybody that the yard of this taken order got its kill. Only the kill that was
    /// written marks it, so a watcher that stops before the kill leaves the order to the others.
    fn killed(&self, order: Order) -> bool {
        let word = |state| Order { state, ..order }.word();
        // The target can have seen a later order while the write was in progress. A
        // successful kill still counts, but only for this exact order in the ring.
        self.change(order.number, word(State::Taken), word(State::Killed))
            || self.change(order.number, word(State::Void), word(State::Killed))
    }

    /// The cause of the latest taken (or killed) order for this yard, if any.
    #[cfg(test)]
    fn taken_cause(&self, yard: u32) -> Option<MemoryCause> {
        self.taken_cause_after(0, yard)
    }

    /// `before` is the number of the last order that is older than the yard. Such an order can be for an
    /// earlier group with the same number. A later group cannot have it soon: Linux gives the numbers in
    /// rising order and begins again only after two billion groups (`idr_alloc_cyclic` in
    /// `fs/kernfs/dir.c`, read for 6.8, 6.12, 6.17 and 7.0).
    #[cfg(test)]
    fn taken_cause_after(&self, before: u64, yard: u32) -> Option<MemoryCause> {
        let ends = |order: &Order| matches!(order.state, State::Taken | State::Killed);
        self.all()
            .filter(|order| order.yard == yard && order.number > before && ends(order))
            .max_by_key(|order| order.number)
            .map(Order::cause)
    }

    /// The cause of the latest order after `before` that a supervisor carried out on this yard, or
    /// else of the latest one that was taken. `true`: carried out. Whoever ends a group marks its
    /// order first, and a yard that outlives a taken order makes it void.
    fn ended_after(&self, before: u64, yard: u32) -> Option<(MemoryCause, bool)> {
        let ends = |order: &Order| matches!(order.state, State::Taken | State::Killed);
        self.all()
            .filter(|order| order.yard == yard && order.number > before && ends(order))
            .max_by_key(|order| (order.state == State::Killed, order.number))
            .map(|order| (order.cause(), order.state == State::Killed))
    }

    /// The yard of this taken order is still there, and nobody has ended it. Then the order
    /// explains no later end.
    fn outlived(&self, order: Order) {
        let word = |state| Order { state, ..order }.word();
        self.change(order.number, word(State::Taken), word(State::Void));
    }

    /// Also when it was killed after that.
    #[cfg(test)]
    fn has_taken(&self, yard: u32) -> bool {
        self.taken_cause(yard).is_some()
    }

    fn all(&self) -> impl Iterator<Item = Order> + '_ {
        let all = self.places().iter();
        all.filter_map(|place| Order::of(place.load(SeqCst)))
    }
}

/// All yards of this user share it, whatever `XDG_RUNTIME_DIR` says, as they share the slice.
pub(crate) fn orders_file() -> SandyardResult<PathBuf> {
    let uid = fs::metadata("/proc/self")
        .map_err(failed("find out who runs this"))?
        .uid();
    Ok(format!("/run/user/{uid}/sandyard-orders").into())
}

const ORDERS: &str = "open the file in which the yards agree who ends when memory runs short";

fn open_orders(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let (found, own) = (file.metadata()?, fs::metadata("/proc/self")?.uid());
    if !found.is_file()
        || found.uid() != own
        || found.mode() & 0o777 != 0o600
        || found.nlink() != 1
        || found.len() != BYTES as u64
    {
        return Err(io::Error::other("It is not the file that Sandyard made."));
    }
    Ok(file)
}

/// Makes the file with the orders. The caller holds the lock of all starts. `watched` says that
/// yards run or end that have the file already: a second one would let two yards end for one
/// shortage. Without them it is made anew, so no order is older than the yards that read it.
pub(crate) fn prepare(watched: bool, ended: bool) -> SandyardResult<()> {
    prepare_with(&orders_file()?, watched, ended)
}

/// `ended`: a yard has ended whose cleanup may still come, also one of another home. Its order can be
/// the only note of why it ended, so a file that is there stays.
fn prepare_with(path: &Path, watched: bool, ended: bool) -> SandyardResult<()> {
    prepare_at(path, watched || (ended && open_orders(path).is_ok()))
}

fn prepare_at(path: &Path, watched: bool) -> SandyardResult<()> {
    let old = open_orders(path);
    if watched {
        return old.map(drop).map_err(|e| {
            failed(ORDERS)(e)
                .with_hint("End all running yards. The next start makes this file again.")
        });
    }
    let new = path.with_extension("new");
    let make = || {
        match fs::remove_file(&new) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
        let mut options = File::options();
        options.read(true).write(true).create_new(true).mode(0o600);
        let file = options.open(&new)?;
        // Without this, a write into a full folder would end the supervisor.
        // SAFETY: takes an open file and plain numbers.
        match unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, BYTES as libc::off_t) } {
            0 => fs::rename(&new, path),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    };
    make().or_else(|e| {
        let _ = fs::remove_file(&new);
        // In a full folder the old one does it too.
        if old.is_ok() {
            return Ok(());
        }
        Err(failed(
            "make the file in which the yards agree who ends when memory runs short",
        )(e))
    })
}

type Ended = SandyardResult<Option<(MemoryCause, bool)>>;

/// Why the yards agreed to end the yard with this group, if they did, and whether a supervisor
/// carried it out. `look` is its `RUN.look`: an order from before the yard is for another one.
pub(crate) fn order_cause(group: &Path, look: &Path) -> Ended {
    order_cause_at(group, look, &orders_file()?)
}

fn order_cause_at(group: &Path, look: &Path, orders: &Path) -> Ended {
    let file = match open_orders(orders) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(failed(ORDERS))?,
    };
    let yard = fs::metadata(group).map_err(failed("look at the group of the yard"))?;
    let yard = yard.ino() as u32;
    let orders = Orders::map(&file).map_err(failed(ORDERS))?;
    // A yard of an earlier version has no such line.
    let before = yard_in_look(look).filter(|(of, _)| *of == yard);
    Ok(orders.ended_after(before.map_or(0, |(_, before)| before), yard))
}

/// The yard of a `RUN.look` and the number of the last order from before it.
fn yard_in_look(look: &Path) -> Option<(u32, u64)> {
    let (text, len) = read_look_file(look)?;
    // A yard of an earlier version has only the first line. Without its end, a line can miss digits.
    let text = std::str::from_utf8(&text[..len]).ok()?;
    let (yard, before) = text.strip_suffix('\n')?.lines().nth(1)?.split_once(' ')?;
    Some((yard.parse().ok()?, before.parse().ok()?))
}

/// The same after the group has gone, for a yard whose cleanup was cut off. `look` is its `RUN.look`.
pub(crate) fn order_cause_of_gone(look: &Path, orders: &Path) -> Option<(MemoryCause, bool)> {
    let (yard, before) = yard_in_look(look)?;
    let orders = Orders::map(&open_orders(orders).ok()?).ok()?;
    orders.ended_after(before, yard)
}

/// A look file, and an order after it that was taken for its yard, and perhaps carried out.
#[cfg(test)]
pub(crate) fn taken_order_for_a_test(look: &Path, orders: &Path, carried_out: bool) {
    prepare_at(orders, false).unwrap();
    let orders = Orders::map(&open_orders(orders).unwrap()).unwrap();
    let counters = parse_look(b"0 0 0 0\n").unwrap();
    create_look_file(look, counters, 7, 0).unwrap();
    assert!(orders.name(orders.last().1, 7, Why::Computer));
    let taken = orders.last().0.unwrap();
    orders.settle(taken, State::Taken);
    if carried_out {
        assert!(orders.killed(taken));
    }
}

// ---------------------------------------------------------------------------
// The `RUN.look` file: slice and yard local `oom` counters
// ---------------------------------------------------------------------------

/// Fixed byte length of the first line of `RUN.look`: four 20-digit unsigned integers separated by
/// spaces plus `\n`. The second line never changes: the inode number of the group of the yard, as in the
/// orders, and the number of the last order from before this yard. The third line is
/// [`format_unwritten`], and an earlier version does not write it.
const LOOK_BYTES: usize = 84;

/// Fixed byte length of the third line of `RUN.look`: two such integers.
const UNWRITTEN_BYTES: usize = 42;

/// What a run's watch last saw of the slice and own local `oom` counters, kept in `RUN.look`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SliceLook {
    pub(crate) slice_oom: u64,
    pub(crate) slice_changed_ms: Option<u64>,
    pub(crate) own_oom: u64,
    pub(crate) own_changed_ms: Option<u64>,
}

/// Monotonic clock in milliseconds, matching systemd's `*TimestampMonotonic` clock.
pub(crate) fn monotonic_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack `timespec` pointer for `CLOCK_MONOTONIC`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
}

fn format_look(look: SliceLook) -> [u8; LOOK_BYTES] {
    let mut buf = [b' '; LOOK_BYTES];
    let mut cursor = &mut buf[..];
    let _ = writeln!(
        cursor,
        "{:020} {:020} {:020} {:020}",
        look.slice_oom,
        look.slice_changed_ms.unwrap_or(0),
        look.own_oom,
        look.own_changed_ms.unwrap_or(0),
    );
    buf
}

/// The file data of the yard that was not on the disk yet at the last look, and when that was. Both are
/// zero unless it was more than half of the yard's own limit.
fn format_unwritten(bytes: u64, at_ms: u64) -> [u8; UNWRITTEN_BYTES] {
    let mut buf = [b' '; UNWRITTEN_BYTES];
    let mut cursor = &mut buf[..];
    let _ = writeln!(cursor, "{bytes:020} {at_ms:020}");
    buf
}

/// How much file data of a yard was not on the disk yet when it ended, if that was more than half of its
/// limit. `None` also when nobody knows: the file is from an earlier version or cannot be read, or its
/// watch had not looked for longer than `window_ms`.
pub(crate) fn unwritten_at_the_end(path: &Path, exit_ms: u64, window_ms: u64) -> Option<u64> {
    let (text, len) = read_look_file(path)?;
    let text = std::str::from_utf8(&text[..len]).ok()?;
    let (bytes, at_ms) = text.strip_suffix('\n')?.lines().nth(2)?.split_once(' ')?;
    let (bytes, at_ms) = (bytes.parse::<u64>().ok()?, at_ms.parse::<u64>().ok()?);
    (bytes > 0 && exit_ms.saturating_sub(at_ms) <= window_ms).then_some(bytes)
}

fn parse_look(text: &[u8]) -> Option<SliceLook> {
    let s = std::str::from_utf8(text).ok()?.lines().next()?;
    let mut parts = s.split_ascii_whitespace();
    let next = |parts: &mut std::str::SplitAsciiWhitespace<'_>| parts.next()?.parse::<u64>().ok();
    let slice_oom = next(&mut parts)?;
    let slice_ms = next(&mut parts)?;
    let own_oom = next(&mut parts)?;
    let own_ms = next(&mut parts)?;
    if parts.next().is_some() {
        return None;
    }
    Some(SliceLook {
        slice_oom,
        slice_changed_ms: (slice_ms > 0).then_some(slice_ms),
        own_oom,
        own_changed_ms: (own_ms > 0).then_some(own_ms),
    })
}

/// Opens and initializes `RUN.look` at the start of a run so later in-place updates need no new
/// disk blocks or heap allocation.
fn create_look_file(path: &Path, initial: SliceLook, yard: u32, before: u64) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    let own = fs::metadata("/proc/self")?.uid();
    if !meta.is_file() || meta.uid() != own || meta.nlink() != 1 {
        return Err(io::Error::other("It is not a private look file."));
    }
    let mut bytes = format_look(initial).to_vec();
    writeln!(bytes, "{yard} {before}")?;
    bytes.extend(format_unwritten(0, 0));
    file.write_all_at(&bytes, 0)?;
    file.set_len(bytes.len() as u64)?;
    Ok(file)
}

/// Reads `RUN.look` during cleanup. Returns `None` if absent, unsafe, or unreadable.
pub(crate) fn read_look(path: &Path) -> Option<SliceLook> {
    let (text, len) = read_look_file(path)?;
    parse_look(&text[..len])
}

fn read_look_file(path: &Path) -> Option<([u8; 256], usize)> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    let own = fs::metadata("/proc/self").ok()?.uid();
    if !meta.is_file() || meta.uid() != own || meta.nlink() != 1 || meta.len() > 256 {
        return None;
    }
    let mut buf = [0u8; 256];
    let n = file.read_at(&mut buf, 0).ok()?;
    Some((buf, n))
}

/// What the kernel cannot simply take back from one cgroup, by the same rule as the watch.
pub(crate) fn held_in_group(dir: &Path) -> Option<u64> {
    let mut text = [0u8; 8192];
    let has = number(read(&File::open(dir.join("memory.current")).ok()?, &mut text).ok()?)?;
    let part = File::open(dir.join("memory.low"))
        .ok()
        .and_then(|f| read(&f, &mut text).ok().and_then(number))
        .filter(|part| *part > 0);
    let stat_file = match File::open(dir.join("main/memory.stat")) {
        Ok(f) => f,
        Err(e) if is_gone(&e) => {
            if part.is_some() {
                return Some(0);
            }
            File::open(dir.join("memory.stat")).ok()?
        }
        Err(_) => return None,
    };
    let stat = read(&stat_file, &mut text).ok()?;
    let back = reclaimable(stat)?;
    Some(has.saturating_sub(back.min(has)))
}

fn reclaimable(stat: &[u8]) -> Option<u64> {
    let get = |key| entry(stat, key);
    // The kernel also puts memory on these lists that a program has marked as no longer needed,
    // and leaves it there when the program uses it again. So no more than the real files count,
    // and without the locked ones, which are on another list.
    let listed = get(b"active_file")?.checked_add(get(b"inactive_file")?)?;
    let locked = get(b"shmem")?.checked_add(get(b"unevictable")?)?;
    let files = listed.min(get(b"file")?.saturating_sub(locked));
    files.checked_add(get(b"slab_reclaimable")?.min(NAMES))
}

// ---------------------------------------------------------------------------
// The numbers
// ---------------------------------------------------------------------------

type Text = [u8; 8192];

/// Reads a file that is open already. Asks for no memory.
fn read<'t>(file: &File, text: &'t mut Text) -> io::Result<&'t [u8]> {
    let read = file.read_at(text, 0)?;
    if read == text.len() {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(&text[..read])
}

fn number(text: &[u8]) -> Option<u64> {
    std::str::from_utf8(text).ok()?.trim().parse().ok()
}

/// The number behind this word at the beginning of a line. The word must end there: since Linux 7.1
/// `pgscan_kswapd` stands before `pgscan`.
fn entry(text: &[u8], key: &[u8]) -> Option<u64> {
    let mut lines = text.split(|b| *b == b'\n');
    let rest = lines.find_map(|line| {
        let rest = line.strip_prefix(key)?;
        let rest = rest.strip_prefix(b":").unwrap_or(rest);
        rest.starts_with(b" ").then_some(rest)
    })?;
    number(rest.strip_suffix(b" kB").unwrap_or(rest))
}

fn open_at(dir: &impl AsRawFd, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: an open folder and a string with an end. The new number belongs to nobody else.
    unsafe {
        let fd = libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_fd(fd))
    }
}

/// The first read of a file asks for memory, and that can take seconds when this yard has none left. So
/// every file is read when it is opened, long before memory is short.
fn open_and_read(dir: &impl AsRawFd, name: &CStr, text: &mut Text) -> io::Result<File> {
    let file = open_at(dir, name, libc::O_RDONLY)?;
    read(&file, text)?;
    Ok(file)
}

/// One yard as it is at this look.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Yard {
    id: u32,
    held: u64,
    /// Nothing for a yard of an earlier version and for every other service.
    part: Option<u64>,
    /// By how much it grew in the time that is known.
    grown: u64,
    killed: bool,
    /// Through how many pages Linux has looked in it to find free memory, since the programs wait too
    /// long, or 0 when none of its programs lives. The guard of the system chooses by such a number too,
    /// and a program cannot make it smaller.
    searched: u64,
    /// Whether its programs themselves wait for memory. Linux also searches a lot in a yard that only
    /// reads many files, and finds free memory there at once. Nobody knows is a yes.
    waits: bool,
}

impl Yard {
    /// One that lives after a kill hangs in the kernel, and would only take the turn of another one.
    fn can_end(&self) -> bool {
        self.part.is_some_and(|part| self.held > part) && !self.killed
    }
}

/// The files of one service in the slice, opened once.
struct Group {
    id: u32,
    current: File,
    /// `memory.low` and the folder, until everything is known and open.
    starting: Option<(File, File)>,
    /// Of the subgroup with the programs, because the figures of the groups around it can be old.
    stat: File,
    is_inner: bool,
    part: Option<u64>,
    /// Not there when the kernel does not count how long programs wait.
    pressure: Option<File>,
    waited: Waited,
    /// `pgscan` when this was first read since the programs wait too long.
    searched_before: Option<u64>,
    /// Both only in a yard.
    events: Option<File>,
    kill: Option<File>,
    past: [(u64, u64); PAST],
    looks: usize,
    seen: bool,
}

impl Group {
    fn open(slice: &impl AsRawFd, name: &CStr, id: u32, text: &mut Text) -> io::Result<Self> {
        let dir = open_at(slice, name, libc::O_PATH | libc::O_DIRECTORY)?;
        let mut group = Self {
            id,
            current: open_and_read(&dir, c"memory.current", text)?,
            stat: open_and_read(&dir, c"memory.stat", text)?,
            is_inner: false,
            pressure: None,
            waited: Waited::default(),
            searched_before: None,
            starting: Some((open_at(&dir, c"memory.low", libc::O_RDONLY)?, dir)),
            part: None,
            events: None,
            kill: None,
            past: [(0, 0); PAST],
            looks: 0,
            seen: true,
        };
        group.complete(text)?;
        Ok(group)
    }

    /// A yard that is just starting has no part and no subgroup yet, or not all files in it. They
    /// come in the first moments, so every look tries again until all are there.
    fn complete(&mut self, text: &mut Text) -> io::Result<()> {
        let Some((low, dir)) = &self.starting else {
            return Ok(());
        };
        if self.part.is_none() {
            self.part = number(read(low, text)?).filter(|part| *part > 0);
        }
        if self.part.is_none() {
            return Ok(());
        }
        let not_yet = |file: io::Result<File>| match file {
            Err(e) if is_gone(&e) => Ok(None),
            file => file.map(Some),
        };
        if self.events.is_none() {
            self.events = not_yet(open_and_read(dir, c"main/cgroup.events", text))?;
        }
        if self.kill.is_none() {
            self.kill = not_yet(open_at(dir, c"main/cgroup.kill", libc::O_WRONLY))?;
        }
        if !self.is_inner
            && let Some(stat) = not_yet(open_and_read(dir, c"main/memory.stat", text))?
        {
            (self.stat, self.is_inner, self.searched_before) = (stat, true, None);
            self.pressure = open_and_read(dir, c"main/memory.pressure", text).ok();
        }
        if self.is_inner && self.events.is_some() && self.kill.is_some() {
            self.starting = None;
        }
        Ok(())
    }

    fn searched(&self, text: &mut Text) -> Option<u64> {
        let now = entry(read(&self.stat, text).ok()?, b"pgscan")?;
        // It is another file as soon as the yard has a group for its programs.
        Some(now.saturating_sub(self.searched_before?))
    }

    /// Whether some of its programs waited for memory in a good part of the last second. When all yards
    /// together wait too long, this is so for at least one of them, unless several wait strictly in turns.
    fn waits(&mut self, now: u64, text: &mut Text) -> bool {
        let read = self.pressure.as_ref();
        let Some((_, total)) = read.and_then(|file| waiting(file, "some ", text).ok()) else {
            return true;
        };
        let lately = self.waited.lately(now, total);
        self.waited.note(now, total);
        lately.is_none_or(|lately| lately >= WAITS_PERCENT)
    }

    /// What the group has, and how much of it the kernel can take back.
    fn numbers(&self, text: &mut Text) -> io::Result<(u64, u64)> {
        let wrong = || io::Error::from(io::ErrorKind::InvalidData);
        let has = number(read(&self.current, text)?).ok_or_else(wrong)?;
        if self.part.is_some() && !self.is_inner {
            // No program is in it yet, or none any more. What is left are files, and the figures
            // out here can be old.
            return Ok((has, has));
        }
        let stat = read(&self.stat, text)?;
        let back = reclaimable(stat).ok_or_else(wrong)?;
        Ok((has, back.min(has)))
    }

    /// Keeps what it holds now, and says by how much it grew.
    fn note(&mut self, now: u64, held: u64) -> u64 {
        let known = &self.past[..self.looks.min(PAST)];
        // The youngest one that is old enough, or the oldest one that there is.
        let old = known.iter().filter(|(at, _)| at + GROWTH_MS <= now);
        let base = old
            .max_by_key(|(at, _)| *at)
            .or_else(|| known.iter().min_by_key(|(at, _)| *at));
        let grown = held.saturating_sub(base.map_or(held, |(_, held)| *held));
        self.past[self.looks % PAST] = (now, held);
        self.looks += 1;
        grown
    }

    /// Whether a program lives in it. Nobody knows is a yes.
    fn lives(&self, text: &mut Text) -> bool {
        let Some(events) = &self.events else {
            // Without this file a yard has no group for its programs: they have all ended, and
            // systemd has already cleared up. Of anything else nobody knows it.
            return self.part.is_none();
        };
        match read(events, text) {
            Ok(events) => entry(events, b"populated") != Some(0),
            // The group has gone.
            Err(e) => e.raw_os_error() != Some(libc::ENODEV),
        }
    }
}

/// Whose turn it is, or nobody. `sure` says that everybody was seen for [`GROWTH_MS`].
fn choose(yards: &[Yard], sure: bool) -> Option<Yard> {
    let above = || yards.iter().filter(|yard| yard.can_end()).copied();
    let growing = above().filter(|yard| yard.grown >= GROWTH);
    growing
        .max_by_key(|yard| yard.held)
        .or_else(|| above().max_by_key(|yard| yard.held).filter(|_| sure))
}

/// The yards that can end before the guard of the system acts. A yard may be within its part here: it
/// does not end for another yard, but because the guard would end it too, and more with it.
fn searched_yards(yards: &[Yard]) -> impl Iterator<Item = &Yard> {
    let can_end = |yard: &&Yard| yard.part.is_some() && !yard.killed && yard.searched > 0;
    yards.iter().filter(can_end)
}

/// Whose turn it is before the guard of the system acts. One whose programs do not wait themselves comes
/// only when there is no other.
fn choose_searched(yards: &[Yard]) -> Option<&Yard> {
    searched_yards(yards).max_by_key(|yard| (yard.waits, yard.searched))
}

/// How many of those that wait themselves need much memory, but at most [`IN_TURN`]. With none of them
/// the watch waits until there is just time for one end.
fn needy(yards: &[Yard]) -> u64 {
    let waiting = || searched_yards(yards).filter(|yard| yard.waits);
    let most = waiting().map(|yard| yard.searched).max();
    let much = |yard: &&Yard| Some(yard.searched) >= most.map(|most| most / 10);
    (waiting().filter(much).count() as u64).min(IN_TURN)
}

/// The line `kind` of a file `memory.pressure`: how much of the last ten seconds all programs of the
/// group (`full`) or any of them (`some`) waited for memory, in percent, and for how many microseconds
/// they did so since the beginning.
fn waiting(file: &File, kind: &str, text: &mut Text) -> io::Result<(f64, u64)> {
    let wrong = || io::Error::from(io::ErrorKind::InvalidData);
    let text = std::str::from_utf8(read(file, text)?).map_err(|_| wrong())?;
    let full = text.lines().find_map(|line| line.strip_prefix(kind));
    let get = |key| {
        let words = full.into_iter().flat_map(|full| full.split(' '));
        words.filter_map(|word| word.strip_prefix(key)).next()
    };
    let average = get("avg10=").and_then(|n| n.parse().ok());
    let average = average.filter(|n| (0.0..=100.0).contains(n));
    let total = get("total=").and_then(|n| n.parse().ok());
    average.zip(total).ok_or_else(wrong)
}

/// How long programs have waited at the last looks, in microseconds, and the times of these.
#[derive(Default)]
struct Waited {
    past: [(u64, u64); PAST],
    looks: usize,
}

impl Waited {
    fn note(&mut self, now: u64, total: u64) {
        self.past[self.looks % PAST] = (now, total);
        self.looks += 1;
    }

    fn last(&self) -> Option<(u64, u64)> {
        (self.looks.checked_sub(1)).map(|last| self.past[last % PAST])
    }

    /// How much of the last second they waited, in percent. `None`: nobody knows yet.
    fn lately(&self, now: u64, total: u64) -> Option<f64> {
        let past = self.past[..self.looks.min(PAST)].iter();
        let (at, before) = past
            .filter(|(at, _)| at + LATELY_MS <= now)
            .max_by_key(|(at, _)| *at)?;
        // Microseconds in so many milliseconds.
        Some(total.saturating_sub(*before) as f64 / (now - at) as f64 / 10.0)
    }
}

/// Whether a yard must end before the guard of the system acts.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Near {
    /// The programs do not wait too long, or by now so little that the average falls by itself.
    No,
    /// They wait too long, but this watcher has not seen it for long enough.
    NotYet,
    Now,
}

/// A group around the yards that the guard of the system watches: when its programs wait for more
/// than `line` percent for `acts_ms` without a break, the guard ends something in it.
struct Guarded {
    group: PathBuf,
    pressure: File,
    stat: File,
    /// `pgscan` of the yards and of everything else in it, when it passed the line.
    searched_before: Option<(u64, u64)>,
    line: f64,
    acts_ms: u64,
    waits: f64,
    /// Since when it is above the line without a break.
    since: Option<u64>,
    waited: Waited,
    /// How much of the last second they waited, in percent. `None`: nobody knows yet.
    lately: Option<f64>,
}

impl Guarded {
    fn open(guard: &Guarding) -> io::Result<Self> {
        let stat = File::open(guard.group.join("memory.stat"))?;
        // See `open_and_read` why now.
        read(&stat, &mut [0; _])?;
        Ok(Self {
            group: guard.group.clone(),
            pressure: File::open(guard.group.join("memory.pressure"))?,
            stat,
            searched_before: None,
            line: guard.line,
            acts_ms: guard.acts_ms,
            waits: 0.0,
            since: None,
            waited: Waited::default(),
            lately: None,
        })
    }

    fn look(&mut self, now: u64, text: &mut Text) {
        let Ok((average, total)) = waiting(&self.pressure, "full ", text) else {
            // Without a number nobody knows, and then this ends nobody.
            (self.since, self.lately, self.waited) = (None, None, Waited::default());
            return;
        };
        // After a pause of this watcher. Whether all of its breaks at once would have let the average fall
        // to the line: then the time of the guard can have begun anew meanwhile.
        let fell = self.waited.last().is_some_and(|(at, before)| {
            let breaks = (now - at) as f64 - total.saturating_sub(before) as f64 / 1_000.0;
            now - at > STANDS_MS && self.waits * (-breaks / AVERAGE_MS).exp() <= self.line
        });
        self.lately = self.waited.lately(now, total);
        self.waits = average;
        if average <= self.line {
            self.since = None;
        } else if self.since.is_none() || fell {
            // Not anew after each pause of this watcher: the guard has not paused.
            (self.since, self.searched_before) = (Some(now), None);
        }
        self.waited.note(now, total);
    }

    /// `pgscan` of the yards, and of everything else in it.
    fn searched(&self, slice: &File, text: &mut Text) -> Option<(u64, u64)> {
        let all = entry(read(&self.stat, text).ok()?, b"pgscan")?;
        let yards = entry(read(slice, text).ok()?, b"pgscan")?;
        Some((yards, all.saturating_sub(yards)))
    }

    /// How long an average needs to fall from `from` percent to the line when the programs wait so
    /// much from now on. It falls by a fixed share of the distance in each second.
    fn falls(&self, from: f64, waits: f64) -> f64 {
        if waits >= self.line {
            return f64::INFINITY;
        }
        AVERAGE_MS * ((from - waits) / (self.line - waits)).ln()
    }

    /// `needy` yards have to end one after the other in time for the guard. All yards together waited for
    /// `yards` percent of the last second.
    fn near(&self, now: u64, needy: u64, yards: f64) -> Near {
        let Some(since) = self.since else {
            return Near::No;
        };
        let left = self.acts_ms.saturating_sub(now - since) as f64;
        // Not with the average of this moment, which still rises: all may wait all the time.
        let falls = self.falls(100.0, 0.0) + STANDS_MS as f64;
        let Some(lately) = (self.lately).filter(|_| left <= falls + (SHOWS_MS * needy) as f64)
        else {
            return Near::NotYet;
        };
        if needy == 0 && lately.min(yards) < STILL_WAITS_PERCENT {
            // Nobody waits any more, or nobody in a yard. An end now would not make the average fall sooner.
            return Near::No;
        }
        // When the time of the guard is over, it can act at any moment, and again after that.
        let left = if left > 0.0 { left } else { f64::INFINITY };
        if self.falls(self.waits, lately) + (STANDS_MS as f64) < left {
            return Near::No;
        }
        Near::Now
    }
}

/// A folder that can be read again and again without asking for memory.
struct Folder(NonNull<libc::DIR>);

// SAFETY: only the thread that has it uses it.
unsafe impl Send for Folder {}

impl Drop for Folder {
    fn drop(&mut self) {
        // SAFETY: it is open, and nobody uses it any more.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

impl AsRawFd for Folder {
    fn as_raw_fd(&self) -> i32 {
        // SAFETY: it is open.
        unsafe { libc::dirfd(self.0.as_ptr()) }
    }
}

impl Folder {
    fn open(path: &Path) -> io::Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: a string with an end.
        let dir = unsafe { libc::opendir(path.as_ptr()) };
        NonNull::new(dir)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }

    /// Calls `each` with the name and the end of the inode number of every folder in it.
    fn each(&mut self, mut each: impl FnMut(&Self, &CStr, u32)) -> io::Result<()> {
        // SAFETY: the folder is open, and only this thread uses it. An entry is valid until the
        // next one is read, and its name has an end.
        unsafe {
            libc::rewinddir(self.0.as_ptr());
            loop {
                *libc::__errno_location() = 0;
                let found = libc::readdir(self.0.as_ptr());
                if found.is_null() {
                    let e = io::Error::last_os_error();
                    return if e.raw_os_error() == Some(0) {
                        Ok(())
                    } else {
                        Err(e)
                    };
                }
                let name = CStr::from_ptr((*found).d_name.as_ptr());
                if (*found).d_type == libc::DT_DIR && !matches!(name.to_bytes(), b"." | b"..") {
                    each(self, name, (*found).d_ino as u32);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The watch
// ---------------------------------------------------------------------------

/// Where a test can hold or end this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Look,
    /// Memory is short, and nobody is chosen.
    Short,
    /// A yard is chosen, and nothing is written.
    Chosen,
    Named,
    /// Before the second look at a named yard.
    Second,
    Taken,
    /// The kill is not written yet, and the order is not marked.
    Kill,
}

/// Says whether to go on with this look. The product always does.
type At = Box<dyn FnMut(Step) -> bool + Send>;

/// A debug build reads what a test has planned: `off`, or `stop`, `kill` or `sleep` and a step.
/// Only the first supervisor that comes to the step does it, and it leaves its number behind. A
/// release build ignores the file.
#[cfg(debug_assertions)]
fn at_step(settings: &Path) -> At {
    let plan = settings.with_file_name("test-memory");
    let hit = settings.with_file_name("test-memory-hit");
    Box::new(move |step| {
        let Ok(plan) = fs::read_to_string(&plan) else {
            return true;
        };
        let signal = match plan.split_once(' ') {
            None => return plan != "off",
            Some((_, planned)) if planned != format!("{step:?}") => return true,
            Some(("stop", _)) => libc::SIGSTOP,
            Some(("kill", _)) => libc::SIGKILL,
            Some(_) => 0,
        };
        let own = std::process::id();
        let new = hit.with_extension(own.to_string());
        let first = fs::write(&new, own.to_string()).and_then(|()| fs::hard_link(&new, &hit));
        let _ = fs::remove_file(new);
        if first.is_ok() && signal != 0 {
            // To this thread, so that it does not go on. With `kill` another thread takes the
            // signal, and this one still ends its yard before the process stands still.
            // SAFETY: stops or ends this process only.
            unsafe { libc::raise(signal) };
        } else if first.is_ok() {
            thread::sleep(Duration::from_millis(300));
        }
        true
    })
}

#[cfg(not(debug_assertions))]
fn at_step(_: &Path) -> At {
    Box::new(|_| true)
}

/// The last order as this watcher knows it.
#[derive(Clone, Copy)]
struct Known {
    number: u64,
    /// When this watcher first saw the order.
    since: u64,
    /// The first pause that would leave less than GUARD_GRACE_MS before expiry.
    resumed: Option<u64>,
    /// It was there after a pause of this watcher or at its first look, so it can be from another
    /// shortage.
    of_unknown_age: bool,
    /// When it saw first that the yard ends, or when it ended the yard itself.
    ends_since: Option<u64>,
    /// The supervisor of the yard did not look in time, so this one took the order.
    for_another: bool,
    killed: bool,
}

/// What a watcher has to do about the last order at this look.
#[derive(Debug, PartialEq)]
enum Duty {
    /// It is somebody else's turn, or the yard is ending. No new order.
    Wait,
    /// Look again whether the yard must end, and take the order or make it void.
    SecondLook,
    /// Make it void without a look.
    Refuse,
    /// End this yard.
    End,
    /// See that the yard of somebody else ends.
    SeeItEnd,
    /// Nothing. A new order may come.
    Over,
}

/// What one look found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Memory {
    Enough,
    /// The yards have room and only the computer looks short, for the first time.
    OneLow,
    /// It is short by the numbers of this look, but this watcher has not looked for long enough to
    /// choose a yard. An order of somebody who has still holds.
    Unsure,
    Short(Why),
    /// Enough by the numbers for `Short`, but the computer is stuck. `true`: for long enough.
    Stuck(bool),
}

/// The kernel ended a yard at the shared limit at some time after the look `before` and until the
/// look `seen`. At the first look nobody knows whether it did, and there is no look before.
#[derive(Clone, Copy)]
struct KernelActed {
    before: Option<u64>,
    seen: u64,
}

impl KernelActed {
    fn is_recent(self, now: u64) -> bool {
        now - self.seen < KERNEL_MS
    }

    /// Whether this order can be from before it. Whoever names a yard has waited [`KERNEL_MS`]
    /// first, so an order that comes later than that is for a new shortage.
    fn is_after(self, order: Known) -> bool {
        order.since <= self.before.map_or(self.seen, |before| before + KERNEL_MS)
    }
}

struct Watch {
    slice: Folder,
    current: File,
    /// How often the kernel met the limit of all yards.
    events: File,
    /// How often the kernel met this yard's own limit, if readable.
    own_events: Option<File>,
    /// `RUN.look`. Its first line is written in place only when either local `oom` counter moves.
    look_file: Option<File>,
    look_state: SliceLook,
    /// Where its third line begins, and whether that one names file data now.
    unwritten_at: u64,
    is_unwritten: bool,
    /// `memory.max` of the own yard, if it has one.
    own_limit: Option<u64>,
    /// What all yards together had at this look, with their files.
    all_have: u64,
    computer: File,
    /// How long all programs of the user waited for memory, and since when the computer is stuck. This
    /// is also known without a guard of the system.
    session: Option<File>,
    session_waited: Waited,
    stuck_since: Option<u64>,
    limit: u64,
    own: u32,
    /// What the own yard held at the last look that read all yards.
    own_held: Option<u64>,
    orders: Orders,
    /// The last order from before this watch, as in the second line of the look file.
    before: u64,
    groups: Box<[Option<Group>; MOST_YARDS]>,
    known: Option<Known>,
    /// The last order that ended a yard, and when this watcher saw it first.
    last_end: Option<(u64, u64)>,
    /// How many yards must end in time for the guard of the system. See [`needy`].
    needy: u64,
    /// The last order, when the programs last did not wait too long. See [`Watch::had_last_step`].
    calm: u64,
    /// How long all programs of all yards waited, and how much of the last second, in percent.
    yards_waited: Waited,
    yards_lately: f64,
    /// How much of the last ten seconds all programs of all yards waited, and the groups around them
    /// that the guard of the system watches. Without such a guard there are none.
    pressure: Option<File>,
    stat: Option<File>,
    guarded: Vec<Guarded>,
    /// Since when every group was looked at without a pause.
    began: Option<u64>,
    last_look: Option<u64>,
    /// So many more looks must find too little memory.
    more_looks: u8,
    quiet_looks: u8,
    computer_low: u8,
    /// The last number in `events`.
    kernel: Option<u64>,
    kernel_acted: Option<KernelActed>,
    text: Box<Text>,
    clock: Box<dyn Fn() -> u64 + Send>,
    mono: Box<dyn Fn() -> u64 + Send>,
    at: At,
}

impl Watch {
    fn new(
        slice: &Path,
        own: &Path,
        computer: &Path,
        orders: &File,
        look_path: Option<&Path>,
        clock: Box<dyn Fn() -> u64 + Send>,
    ) -> io::Result<Self> {
        let mut text = Box::new([0; _]);
        let limit = read(&File::open(slice.join("memory.max"))?, &mut text).map(number)?;
        let events = File::open(slice.join("memory.events.local"))?;
        let initial_slice_oom = read(&events, &mut text)
            .ok()
            .and_then(|raw| entry(raw, b"oom"))
            .unwrap_or(0);
        let own_events = File::open(own.join("memory.events.local")).ok();
        let initial_own_oom = own_events
            .as_ref()
            .and_then(|file| {
                read(file, &mut text)
                    .ok()
                    .and_then(|raw| entry(raw, b"oom"))
            })
            .unwrap_or(0);
        let look_state = SliceLook {
            slice_oom: initial_slice_oom,
            slice_changed_ms: None,
            own_oom: initial_own_oom,
            own_changed_ms: None,
        };
        let own_limit = File::open(own.join("memory.max")).ok();
        let own_limit = own_limit.and_then(|file| read(&file, &mut text).ok().and_then(number));
        let own = fs::metadata(own)?.ino() as u32;
        let orders = Orders::map(orders)?;
        let before = orders.last().0.map_or(0, |order| order.number);
        let look_file = look_path
            .map(|path| create_look_file(path, look_state, own, before))
            .transpose()?;
        let unwritten_at = match &look_file {
            Some(file) => file.metadata()?.len() - UNWRITTEN_BYTES as u64,
            None => 0,
        };
        let open = |group: &Path, name| {
            let file = File::open(group.join(name)).ok()?;
            read(&file, &mut [0; _]).ok().map(|_| file)
        };
        let assumed = crate::service::assumed_guard(slice);
        Ok(Self {
            current: File::open(slice.join("memory.current"))?,
            events,
            own_events,
            look_file,
            look_state,
            unwritten_at,
            is_unwritten: false,
            own_limit,
            all_have: u64::MAX,
            slice: Folder::open(slice)?,
            computer: File::open(computer)?,
            session: (assumed.as_ref()).and_then(|user| open(&user.group, "memory.pressure")),
            session_waited: Waited::default(),
            stuck_since: None,
            limit: limit.ok_or(io::ErrorKind::InvalidData)?,
            own,
            own_held: None,
            orders,
            before,
            groups: Box::new([const { None }; _]),
            known: None,
            last_end: None,
            needy: 0,
            pressure: open(slice, "memory.pressure"),
            stat: open(slice, "memory.stat"),
            // Until the guard has answered, and when it never does.
            guarded: (assumed.iter())
                .filter_map(|guard| Guarded::open(guard).ok())
                .collect(),
            began: None,
            last_look: None,
            // An order from before this yard is of an earlier shortage. The file can be kept long.
            calm: before,
            yards_waited: Waited::default(),
            yards_lately: 0.0,
            more_looks: 0,
            quiet_looks: 0,
            computer_low: 0,
            kernel: None,
            kernel_acted: None,
            text,
            clock,
            mono: Box::new(monotonic_ms),
            at: Box::new(|_| true),
        })
    }

    /// If the last average was already above the new line, the guard can have counted
    /// some of this time. Keep the earlier start so the watch does not act too late.
    fn learn(&mut self, guards: &[Guarding]) {
        let mut known = std::mem::take(&mut self.guarded);
        let learned = guards.iter().filter_map(|guard| {
            let Some(place) = known.iter().position(|known| known.group == guard.group) else {
                return Guarded::open(guard).ok();
            };
            let mut same = known.swap_remove(place);
            if guard.line > same.line && same.waits <= guard.line {
                // The next look dates the crossing and counts pages from that same moment.
                same.since = None;
                same.searched_before = None;
            }
            (same.line, same.acts_ms) = (guard.line, guard.acts_ms);
            Some(same)
        });
        self.guarded = learned.collect();
    }

    /// What the own yard held at the last look, beside the limit of all yards together.
    fn own_held(&self) -> Option<MemoryHeld> {
        self.own_held.map(|held_bytes| MemoryHeld {
            held_bytes,
            shared_bytes: self.limit,
        })
    }

    /// Returns the cause if this yard has to end.
    fn look(&mut self) -> Option<MemoryCause> {
        // The place comes first. Whoever decides on numbers that are old by now finds it taken.
        let (last, place) = self.orders.last();
        let now = (self.clock)();
        let paused = self.last_look.is_none_or(|last| now - last > PAUSE_MS);
        if paused {
            self.forget();
            // Who always looks this rarely would never see that half a second has gone by. That must
            // not leave the end to the guard of the system.
            if last.is_none_or(|order| !order.why.is_for_the_guard()) {
                self.known = None;
            } else if self.guarded.is_empty()
                && let Some(known) = &mut self.known
                && last.is_some_and(|order| {
                    order.state == State::Named && order.number == known.number
                })
                && now - known.since > NO_GUARD_MS - GUARD_GRACE_MS
            {
                // The whole computer may have paused, or just this watcher. Give the others
                // time to confirm the order once, even if every look here is slow.
                known.resumed.get_or_insert(now);
            }
        }
        self.look_at_the_guard(now);
        if self.guarded.iter().all(|guarded| guarded.since.is_none()) {
            self.calm = last.map_or(0, |order| order.number);
        }
        let mut yards = [NOBODY; MOST_YARDS];
        let memory = self.memory(now, &mut yards);
        if memory.is_ok() {
            self.last_look = Some(now);
        }
        let memory = memory.ok();
        let own = yards.iter().find(|yard| yard.id == self.own);
        self.own_held = memory.and(own).map(|yard| yard.held);
        self.note_unwritten();
        self.needy = needy(&yards);
        let duty = last.map_or(Duty::Over, |order| {
            if self.known.is_none_or(|known| known.number != order.number) {
                // This supervisor is still here. It can have slept through an entire order
                // for its yard, including the last chance to void it in see_it_end.
                for old in self.orders.all() {
                    if old.yard == self.own
                        && old.state == State::Taken
                        && old.number > self.before
                        && old.number < order.number
                    {
                        self.orders.outlived(old);
                    }
                }
                self.known = Some(Known {
                    number: order.number,
                    since: now,
                    resumed: None,
                    of_unknown_age: paused,
                    ends_since: None,
                    for_another: false,
                    killed: false,
                });
                // The yard can be gone already, and its memory is not back yet.
                self.more_looks = MORE_LOOKS;
            }
            let is_new = self
                .last_end
                .is_none_or(|(number, _)| number != order.number);
            if matches!(order.state, State::Taken | State::Killed) && is_new {
                self.last_end = Some((order.number, now));
            }
            self.carry_out(order, now, memory)
        });
        match (duty, memory) {
            (Duty::End, _) => return Some(last.map_or(MemoryCause::ForOtherYards, Order::cause)),
            (Duty::Over, None) => (),
            (Duty::Over, Some(memory)) => {
                // This wait is not for the guard of the system, which goes by its own time.
                let waits = self.more_looks > 0;
                if waits {
                    // What an end gave back must show first.
                    self.stuck_since = None;
                }
                self.more_looks = self.more_looks.saturating_sub(1);
                let memory = if waits { Memory::Enough } else { memory };
                self.decide(now, place, &mut yards, memory);
            }
            _ => self.more_looks = MORE_LOOKS,
        }
        None
    }

    fn look_at_the_guard(&mut self, now: u64) {
        for guarded in &mut self.guarded {
            guarded.look(now, &mut self.text);
            if guarded.since.is_some()
                && guarded.searched_before.is_none()
                && let Some(slice) = &self.stat
            {
                guarded.searched_before = guarded.searched(slice, &mut self.text);
            }
        }
        if !self.guarded.is_empty() && self.pressure.is_none() {
            self.pressure = open_and_read(&self.slice, c"memory.pressure", &mut self.text).ok();
        }
        if !self.guarded.is_empty()
            && let Some(slice) = &self.pressure
            && let Ok((_, total)) = waiting(slice, "full ", &mut self.text)
        {
            self.yards_lately = self.yards_waited.lately(now, total).unwrap_or(0.0);
            self.yards_waited.note(now, total);
        }
        // The yards are counted from the same moment.
        if (self.guarded.iter()).any(|guarded| guarded.since == Some(now)) {
            for group in self.groups.iter_mut().flatten() {
                group.searched_before = None;
            }
        }
    }

    fn note_oom_counters(&mut self, slice_oom: u64, own_oom: Option<u64>) {
        let mut changed = false;
        let now_mono = (self.mono)().max(1);
        if slice_oom > self.look_state.slice_oom {
            self.look_state.slice_oom = slice_oom;
            self.look_state.slice_changed_ms = Some(now_mono);
            changed = true;
        }
        if let Some(own_oom) = own_oom
            && own_oom > self.look_state.own_oom
        {
            self.look_state.own_oom = own_oom;
            self.look_state.own_changed_ms = Some(now_mono);
            changed = true;
        }
        if changed && let Some(file) = &self.look_file {
            let bytes = format_look(self.look_state);
            let _ = file.write_all_at(&bytes, 0);
        }
    }

    /// Notes how much file data of the own yard is not on the disk yet, when that is more than half of its
    /// limit. Linux can end a yard at its own limit for such data alone, and only this look still knows
    /// it afterwards. What cannot be read counts as nothing, so nobody hears a guess.
    ///
    /// A quiet yard costs nothing here: no yard has more than all yards together, and that number is
    /// known. The long file is read only when the yard itself has more than half of its limit.
    fn note_unwritten(&mut self) {
        let (Some(file), Some(limit)) = (&self.look_file, self.own_limit) else {
            return;
        };
        let text = &mut self.text;
        let mut groups = self.groups.iter().flatten();
        let group = match self.all_have > limit / 2 {
            true => groups.find(|group| group.id == self.own),
            false => None,
        };
        let unwritten = group.and_then(|group| {
            let has = number(read(&group.current, text).ok()?).filter(|has| *has > limit / 2)?;
            let stat = read(&group.stat, text).ok()?;
            let waits = entry(stat, b"file_dirty")?.checked_add(entry(stat, b"file_writeback")?)?;
            // A page that is being written can have been changed again. Then it is in both numbers.
            Some(waits.min(has)).filter(|waits| *waits > limit / 2)
        });
        if unwritten.is_some() || self.is_unwritten {
            let at = unwritten.map_or(0, |_| (self.mono)());
            let line = format_unwritten(unwritten.unwrap_or(0), at);
            let _ = file.write_all_at(&line, self.unwritten_at);
        }
        self.is_unwritten = unwritten.is_some();
    }

    fn forget(&mut self) {
        self.began = None;
        self.stuck_since = None;
        for group in self.groups.iter_mut().flatten() {
            group.looks = 0;
        }
    }

    /// Reads everything, and keeps what the yards hold. Far below the line it reads three
    /// numbers.
    fn memory(&mut self, now: u64, yards: &mut [Yard; MOST_YARDS]) -> io::Result<Memory> {
        let wrong = || io::Error::from(io::ErrorKind::InvalidData);
        self.all_have = u64::MAX;
        let all = number(read(&self.current, &mut self.text)?).ok_or_else(wrong)?;
        self.all_have = all;
        let kernel = read(&self.events, &mut self.text)?;
        let kernel = entry(kernel, b"oom").ok_or_else(wrong)?;
        let own_oom = self.own_events.as_ref().and_then(|file| {
            read(file, &mut self.text)
                .ok()
                .and_then(|raw| entry(raw, b"oom"))
        });
        self.note_oom_counters(kernel, own_oom);
        if self.kernel.replace(kernel) != Some(kernel) {
            self.kernel_acted = Some(KernelActed {
                before: self.last_look,
                seen: now,
            });
        }
        let computer = read(&self.computer, &mut self.text)?;
        let Free {
            available,
            usable,
            needs,
        } = Free::of(computer).ok_or_else(wrong)?;
        let session_waits = self.session_waits(now);
        let waits = self.guarded.iter().any(|guarded| guarded.since.is_some());
        if all < self.limit / 2 && usable > 4 * COMPUTER_NEEDS && !waits {
            // Once a second all the same, so that all files are open before memory is short.
            if self.quiet_looks == 0 {
                let _ = self.yards(now, yards);
            }
            self.quiet_looks = (self.quiet_looks + 1) % QUIET_LOOKS;
            self.forget();
            self.computer_low = 0;
            return Ok(Memory::Enough);
        }
        self.stuck_since =
            (usable < needs && session_waits).then(|| self.stuck_since.unwrap_or(now));
        self.computer_low = match available < COMPUTER_NEEDS {
            true => (self.computer_low + 1).min(MORE_LOOKS),
            false => 0,
        };
        // Not all of the slice without the files of the yards: it also has the files that ended
        // yards have read. No group shows those, and the kernel takes them back when it needs room.
        let held = self.yards(now, yards)?;
        let recent = self.kernel_acted.is_some_and(|acted| acted.is_recent(now));
        let above = held > line_of(self.limit);
        Ok(match above || self.computer_low == MORE_LOOKS {
            true if !recent && above => Memory::Short(Why::Yards),
            true if !recent => Memory::Short(Why::Computer),
            false if self.computer_low == 0 => match self.stuck_since {
                Some(since) => Memory::Stuck(!recent && now - since >= STUCK_MS),
                None => Memory::Enough,
            },
            false => Memory::OneLow,
            true => Memory::Unsure,
        })
    }

    /// Whether all programs of the user waited for memory in a good part of the last second. Nobody
    /// knows is a no.
    fn session_waits(&mut self, now: u64) -> bool {
        let read = self.session.as_ref();
        let read = read.and_then(|file| waiting(file, "full ", &mut self.text).ok());
        let Some((_, total)) = read else {
            self.session_waited = Waited::default();
            return false;
        };
        let lately = self.session_waited.lately(now, total);
        self.session_waited.note(now, total);
        lately.is_some_and(|lately| lately >= STUCK_PERCENT)
    }

    /// Looks at every service in the slice. Returns how much all of them hold together.
    fn yards(&mut self, now: u64, yards: &mut [Yard; MOST_YARDS]) -> io::Result<u64> {
        let (groups, text) = (&mut self.groups, &mut self.text);
        for group in groups.iter_mut().flatten() {
            group.seen = false;
        }
        let waits_too_long = self.guarded.iter().any(|guarded| guarded.since.is_some());
        let mut problem = None;
        // Whoever comes later begins with nothing.
        let everybody_known = self.began.is_some();
        self.slice.each(|slice, name, id| {
            // A probe of `check` or the holder of a start is no yard, as in `budget::occupied`.
            if name.to_bytes().starts_with(crate::budget::PROBE.as_bytes()) {
                return;
            }
            if let Some(group) = groups.iter_mut().flatten().find(|group| group.id == id) {
                group.seen = true;
                return;
            }
            match Group::open(slice, name, id, text) {
                Ok(mut group) => {
                    if everybody_known {
                        group.note(now, 0);
                    }
                    match groups.iter_mut().find(|place| place.is_none()) {
                        Some(place) => *place = Some(group),
                        None => problem = Some(io::ErrorKind::StorageFull.into()),
                    }
                }
                // It has just ended.
                Err(e) if is_gone(&e) => (),
                Err(e) => problem = Some(e),
            }
        })?;
        let mut held = 0;
        for (place, yard) in groups.iter_mut().zip(yards) {
            if place.as_ref().is_some_and(|group| !group.seen) {
                *place = None;
            }
            let Some(group) = place else { continue };
            match group.complete(text).and_then(|()| group.numbers(text)) {
                Ok((has, can_go)) => {
                    held += has - can_go;
                    if waits_too_long && group.searched_before.is_none() {
                        let stat = read(&group.stat, text).ok();
                        group.searched_before = stat.and_then(|stat| entry(stat, b"pgscan"));
                    }
                    *yard = Yard {
                        id: group.id,
                        held: has - can_go,
                        part: group.part,
                        grown: group.note(now, has - can_go),
                        killed: false,
                        searched: match waits_too_long && group.lives(text) {
                            true => group.searched(text).unwrap_or(0),
                            false => 0,
                        },
                        waits: group.waits(now, text),
                    };
                }
                Err(e) if is_gone(&e) => *place = None,
                Err(e) => problem = Some(e),
            }
        }
        if let Some(problem) = problem {
            return Err(problem);
        }
        self.began.get_or_insert(now);
        Ok(held)
    }

    fn decide(&mut self, now: u64, place: Place, yards: &mut [Yard], memory: Memory) {
        let short = match memory {
            Memory::Short(why) => Some(why),
            Memory::Stuck(true) => Some(Why::Computer),
            Memory::Stuck(false) | Memory::OneLow | Memory::Unsure | Memory::Enough => None,
        };
        let near = self.guard_is_near(now);
        if short.is_none() && near != Some(Near::Now) {
            return;
        }
        (self.at)(Step::Short);
        let sure = self.began.is_some_and(|began| began + GROWTH_MS <= now);
        for order in self.orders.all().filter(|o| o.state == State::Killed) {
            let mut yards = yards.iter_mut();
            if let Some(yard) = yards.find(|yard| yard.id == order.yard) {
                yard.killed = true;
            }
        }
        let above = short.and_then(|why| Some((choose(yards, sure)?, why)));
        let waiting = || {
            // One end first gets the time to show what it has changed.
            let shown = (self.last_end).is_none_or(|(_, end)| now - end >= SHOWS_MS);
            let yard = choose_searched(yards)?;
            let why = match yard.waits {
                true => Why::Guard,
                false if self.had_last_step() => return None,
                false => Why::LastStep,
            };
            (near == Some(Near::Now) && shown).then_some((*yard, why))
        };
        let Some((yard, why)) = above.or_else(waiting) else {
            return;
        };
        (self.at)(Step::Chosen);
        if (self.clock)() - now <= why.fresh_ms() && self.orders.name(place, yard.id, why) {
            (self.at)(Step::Named);
        }
    }

    /// Whether the last step has ended a yard since the programs wait too long. Then it ends no second
    /// one: a yard that hangs after its end can be what still waits, or something else. The price: when
    /// several yards wait strictly in turns, a second end could have helped, and the guard can be first.
    fn had_last_step(&self) -> bool {
        self.orders.all().any(|order| {
            order.why == Why::LastStep
                && order.number > self.calm
                && matches!(order.state, State::Taken | State::Killed)
        })
    }

    /// Whether the guard of the system is about to act because the yards wait. `None`: nobody knows.
    fn guard_is_near(&mut self, now: u64) -> Option<Near> {
        if self.guarded.is_empty() {
            return None;
        }
        let (yards, _) = waiting(self.pressure.as_ref()?, "full ", &mut self.text).ok()?;
        let mut found = Near::No;
        for guarded in &self.guarded {
            // The two numbers are not from the same moment, so they can differ a little.
            if yards < guarded.line * 0.9 {
                continue;
            }
            let near = guarded.near(now, self.needy, self.yards_lately);
            if near != Near::No {
                // All yards together count: several can share what they bring about. When Linux searches
                // more outside, a program there takes the memory, and no end of a yard would help.
                let before = guarded.searched_before?;
                let after = guarded.searched(self.stat.as_ref()?, &mut self.text)?;
                if after.0.saturating_sub(before.0) <= after.1.saturating_sub(before.1) {
                    continue;
                }
            }
            match near {
                Near::Now => return Some(near),
                Near::NotYet => found = near,
                Near::No => (),
            }
        }
        Some(found)
    }

    /// How this watcher acts on an order. For guard orders, [`Watch::look`] records a
    /// pause of this watcher and [`Watch::carry_out`] checks expiry on the second look.
    ///
    /// | Order | The supervisor of the yard | Every other one |
    /// | --- | --- | --- |
    /// | named for the yards or computer | looks again at once | looks again after [`OTHERS_MS`] |
    /// | the same, of unknown age | makes it void at once | makes it void after [`OTHERS_MS`] |
    /// | named for a guard this watcher knows, even of unknown age | looks again at once | looks again after [`OTHERS_MS`] |
    /// | named for a guard this watcher does not know | makes it void after [`NO_GUARD_MS`], allowing [`GUARD_GRACE_MS`] from the first pause near or past expiry | the same |
    /// | taken | ends the yard | sees that it ends |
    /// | taken, seen late | sees that it ends | the same |
    /// | killed | sees that it ends | the same |
    /// | void | nothing, a new order may come | the same |
    fn duty(order: Order, known: Known, mine: bool, now: u64) -> Duty {
        match order.state {
            State::Void => Duty::Over,
            State::Named if !mine && now - known.since < OTHERS_MS => Duty::Wait,
            // The second look for the guard asks again for everything. And a supervisor that stands still
            // again and again would refuse each end until it is too late.
            State::Named if order.why.is_for_the_guard() => Duty::SecondLook,
            State::Named if known.of_unknown_age => Duty::Refuse,
            State::Named => Duty::SecondLook,
            State::Taken if mine && now - known.since < HANGS_MS && !known.of_unknown_age => {
                Duty::End
            }
            State::Taken | State::Killed => Duty::SeeItEnd,
        }
    }

    /// Does what [`Watch::duty`] says, and returns what is left to do. `memory` is what this look
    /// found, if it could read everything.
    fn carry_out(&mut self, order: Order, now: u64, memory: Option<Memory>) -> Duty {
        let Some(mut known) = self.known else {
            return Duty::Over;
        };
        let mine = order.yard == self.own;
        let mut duty = Self::duty(order, known, mine, now);
        if duty == Duty::SecondLook {
            (self.at)(Step::Second);
            let must_end = self.must_end(order, now, memory);
            // The only supervisor that knew the guard may have left or learned there is none.
            let expired = order.why.is_for_the_guard()
                && self.guarded.is_empty()
                && now - known.since >= NO_GUARD_MS
                && known.resumed.is_none_or(|at| now - at >= GUARD_GRACE_MS);
            if must_end.is_none() && !expired {
                // The next one who looks may know it.
                return Duty::Wait;
            }
            duty = Duty::Refuse;
            if must_end == Some(true) {
                let state = self.orders.settle(order, State::Taken);
                // The place can have been used again meanwhile.
                let state = state.unwrap_or(State::Void);
                if state == State::Taken {
                    (self.at)(Step::Taken);
                    known.for_another = !mine;
                    // It is from this look.
                    known.of_unknown_age = false;
                    self.known = Some(known);
                }
                // With the time of this moment, as this process may have stood still.
                duty = Self::duty(Order { state, ..order }, known, mine, (self.clock)());
            }
        }
        match duty {
            Duty::Refuse => {
                // When somebody took it at this moment, the next look sees that.
                self.orders.settle(order, State::Void);
                Duty::Over
            }
            Duty::SeeItEnd => self.see_it_end(order, now, memory),
            duty => duty,
        }
    }

    fn group(&mut self, yard: u32) -> io::Result<Option<(&Group, &mut Text)>> {
        if !self.groups.iter().flatten().any(|group| group.id == yard) {
            let text = &mut self.text;
            let mut found = Ok(None);
            self.slice.each(|slice, name, id| {
                if id == yard {
                    found = Group::open(slice, name, id, text).map(Some);
                }
            })?;
            let group = match found {
                Err(e) if is_gone(&e) => None,
                found => found?,
            };
            let Some(group) = group else { return Ok(None) };
            let place = self.groups.iter_mut().find(|place| place.is_none());
            *place.ok_or(io::ErrorKind::StorageFull)? = Some(group);
        }
        let group = self.groups.iter().flatten().find(|group| group.id == yard);
        Ok(group.map(|group| (group, &mut *self.text)))
    }

    /// Whether memory is still short and the yard still above its part. For an end before the guard of
    /// the system the part does not count. `None`: nobody knows, also when
    /// this process stood still since the beginning of its look.
    fn must_end(&mut self, order: Order, now: u64, memory: Option<Memory>) -> Option<bool> {
        let guard = order.why.is_for_the_guard();
        if guard {
            match self.guard_is_near(now)? {
                Near::No => return Some(false),
                // Somebody has seen it for longer.
                Near::NotYet => return None,
                Near::Now => (),
            }
        } else {
            match memory? {
                // A first low reading of the computer cannot confirm an order for the
                // yards when they have given memory back. A lasting shortage gets a new order.
                Memory::Stuck(_) | Memory::OneLow if order.why == Why::Yards => return Some(false),
                Memory::Enough => return Some(false),
                Memory::Stuck(_) | Memory::OneLow | Memory::Unsure | Memory::Short(_) => (),
            }
        }
        let known = self.known?;
        let kernel = self.kernel_acted.filter(|acted| acted.is_recent(now));
        if kernel.is_some_and(|acted| acted.is_after(known)) {
            // Perhaps that end was enough.
            return Some(false);
        }
        let Some((group, text)) = self.group(order.yard).ok()? else {
            return Some(false);
        };
        if guard {
            let must_end = group.part.is_some() && group.lives(text);
            return ((self.clock)() - now <= order.why.fresh_ms()).then_some(must_end);
        }
        let must_end = match group.numbers(text) {
            Ok((has, back)) => group.part.is_some_and(|part| has - back > part),
            Err(e) if is_gone(&e) => false,
            Err(_) => return None,
        };
        if must_end && memory? == Memory::Stuck(false) {
            // This watcher has not seen it for long enough. Another one may know.
            return None;
        }
        ((self.clock)() - now <= FRESH_MS).then_some(must_end)
    }

    /// The yard ends itself. When it does not, and memory is still short, this ends its group from
    /// outside, or its own supervisor ends it as for [`Duty::End`]. Twice does no harm. After
    /// [`HANGS_MS`] the order is over, and never ends the yard any more. If the yard still lives
    /// then, a new order can name it, but not after a kill.
    fn see_it_end(&mut self, order: Order, look: u64, memory: Option<Memory>) -> Duty {
        let yard = order.yard;
        // Not the time of this look: this process may have stood still since then.
        let now = (self.clock)();
        let Some(mut known) = self.known else {
            return Duty::Over;
        };
        let lives = match self.group(yard) {
            Ok(None) => false,
            Err(_) => true,
            Ok(Some((group, text))) => group.lives(text),
        };
        if order.state == State::Killed && !known.killed {
            // Somebody else did it since the last look. The time begins anew.
            (known.killed, known.ends_since) = (true, None);
        }
        let mut ends_since = *known.ends_since.get_or_insert(now);
        let must_end = lives
            && now - ends_since < HANGS_MS
            && (known.for_another || now - ends_since >= OTHERS_MS)
            && !known.of_unknown_age
            && !known.killed
            && self.must_end(order, look, memory) == Some(true);
        if must_end && yard == self.own {
            // Its own supervisor ends the yard itself, as for an order that it sees in time, and
            // never through the kill of the group.
            self.known = Some(known);
            return Duty::End;
        }
        if must_end {
            (self.at)(Step::Kill);
        }
        // Whoever writes the kill is in another group, see above.
        if must_end
            && let Ok(Some((group, _))) = self.group(yard)
            && let Some(kill) = &group.kill
            && kill.write_at(b"1", 0).is_ok()
        {
            let _ = self.orders.killed(order);
            ends_since = (self.clock)();
            (known.killed, known.ends_since) = (true, Some(ends_since));
        }
        self.known = Some(known);
        if lives && now.saturating_sub(ends_since) < HANGS_MS {
            return Duty::Wait;
        }
        // Its own yard has outlived it, and nobody has ended it. Its supervisor would not be here
        // after it ended the yard itself.
        if lives && order.yard == self.own && !known.killed {
            self.orders.outlived(order);
        }
        Duty::Over
    }
}

const NOBODY: Yard = Yard {
    id: 0,
    held: 0,
    part: None,
    grown: 0,
    killed: false,
    searched: 0,
    waits: true,
};

fn entry_kib(text: &[u8], key: &[u8]) -> Option<u64> {
    entry(text, key)?.checked_mul(1024)
}

/// The memory of the computer that nobody has. The watch and every start go by the same numbers: a yard
/// that begins below the line of the watch could end another one, or itself.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Free {
    /// `MemAvailable`, with the file cache that the kernel can take back.
    pub(crate) available: u64,
    /// The same without the files that the disk does not have yet.
    pub(crate) usable: u64,
    /// With less than this usable, the watch ends a yard as soon as the programs of the user wait.
    pub(crate) needs: u64,
}

impl Free {
    pub(crate) fn now() -> SandyardResult<Self> {
        let text = fs::read("/proc/meminfo").map_err(failed("read the memory of this computer"))?;
        Self::of(&text)
            .ok_or_else(|| problem("Cannot determine the available memory of this computer."))
    }

    /// From the text of `/proc/meminfo`.
    pub(crate) fn of(text: &[u8]) -> Option<Self> {
        let available = entry_kib(text, b"MemAvailable")?;
        // Nobody can use the memory of a file before the disk has its data, and a slow one takes long.
        // Pages on their way to the swap are in the same numbers, but were never available.
        let kib = |key: &[u8]| entry_kib(text, key).unwrap_or(0);
        let unwritten = kib(b"Dirty").saturating_add(kib(b"Writeback"));
        let files = kib(b"Active(file)").saturating_add(kib(b"Inactive(file)"));
        Some(Self {
            available,
            usable: available.saturating_sub(unwritten.min(files)),
            needs: (kib(b"MemTotal") / STUCK_PART).clamp(*STUCK_NEEDS.start(), *STUCK_NEEDS.end()),
        })
    }

    /// A sentence for a refusal that says how much is usable. The owner's own tools show more when the
    /// disk is slow, so it says why, if that is the reason.
    pub(crate) fn not_written_yet(&self, needs: u64) -> String {
        if self.usable >= needs || self.available < needs {
            return String::new();
        }
        format!(
            " Another {} MiB are files that the disk still has to write, and they do not count yet.",
            (self.available - self.usable).div_ceil(MIB)
        )
    }

    /// What must be usable for a yard with this guaranteed part.
    pub(crate) fn for_a_start(&self, part: u64) -> u64 {
        part.max(self.needs)
    }
}

fn is_gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV))
}

/// Ends with the drop.
#[derive(Debug)]
pub struct MemoryWatch(Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>);

#[cfg(test)]
impl MemoryWatch {
    /// Looks at nothing.
    pub(crate) fn stand_in() -> Self {
        Self(None)
    }
}

impl Drop for MemoryWatch {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.0.take() {
            drop(stop);
            let _ = worker.join();
        }
    }
}

/// Looks until the drop, or until this yard has to end. `own` is the group of the service of this
/// yard, `look_path` is `RUN.look` in the runtime folder, and `settings` the file of the owner,
/// for tests. `on_end` must ask for no memory and wait for nothing.
pub(crate) fn start(
    own: &Path,
    look_path: &Path,
    settings: &Path,
    on_end: Box<dyn FnOnce(MemoryCause, Option<MemoryHeld>) + Send>,
) -> SandyardResult<MemoryWatch> {
    let slice = own
        .parent()
        .ok_or_else(|| problem("The yard has no shared group."))?;
    let orders = open_orders(&orders_file()?).map_err(failed(ORDERS))?;
    let began = Instant::now();
    let clock = Box::new(move || began.elapsed().as_millis() as u64);
    let mut watch = Watch::new(
        slice,
        own,
        Path::new("/proc/meminfo"),
        &orders,
        Some(look_path),
        clock,
    )
    .map_err(failed("watch the memory of all yards"))?;
    if let Some(words) = missing_numbers(slice, Path::new("/proc/meminfo")) {
        write_to_journal(&format!("<12>sandyard: {words}"));
    }
    watch.at = at_step(settings);
    let (slice, settings) = (slice.to_owned(), settings.to_owned());
    let ask = move || match planned_guard(&settings, &slice) {
        Some(guard) => Ok(vec![guard]),
        None => crate::service::guarded_groups(&slice),
    };
    let guard = ask_for_the_guard(ask, Duration::from_secs(3), write_to_journal)
        .map_err(failed("watch the memory of all yards"))?;
    spawn(watch, Some(guard), on_end)
}

/// A debug build believes a test that a guard watches the shared slice, with this limit in percent.
/// So a test needs no guard, which could end the programs of the machine.
#[cfg(debug_assertions)]
fn planned_guard(settings: &Path, slice: &Path) -> Option<Guarding> {
    let line = fs::read_to_string(settings.with_file_name("test-guard")).ok()?;
    Some(Guarding {
        group: slice.to_owned(),
        line: line.trim().parse().ok()?,
        acts_ms: 20_000,
    })
}

#[cfg(not(debug_assertions))]
fn planned_guard(_: &Path, _: &Path) -> Option<Guarding> {
    None
}

/// The numbers that this Linux does not tell, although the watch goes by them. It works without each of
/// them, because no answer ends no yard, and so nobody would hear that a part of it is blind. `computer` is
/// `/proc/meminfo`.
pub(crate) fn missing_numbers(slice: &Path, computer: &Path) -> Option<String> {
    let mut text: Box<Text> = Box::new([0; _]);
    let mut missing = Vec::new();
    let session = crate::service::assumed_guard(slice);
    let session = session.as_ref().map(|guard| &*guard.group);
    for group in [Some(slice), session].into_iter().flatten() {
        let name = group.file_name().unwrap_or_default().to_string_lossy();
        let pressure = File::open(group.join("memory.pressure"));
        if pressure
            .and_then(|file| waiting(&file, "full ", &mut text))
            .is_err()
        {
            missing.push(format!("memory.pressure of {name}"));
        }
        let stat = File::open(group.join("memory.stat"));
        let searched = stat.and_then(|file| Ok(entry(read(&file, &mut text)?, b"pgscan")));
        if !matches!(searched, Ok(Some(_))) {
            missing.push(format!("pgscan in memory.stat of {name}"));
        }
    }
    let computer = fs::read(computer).unwrap_or_default();
    for key in [
        "MemTotal",
        "Dirty",
        "Writeback",
        "Active(file)",
        "Inactive(file)",
    ] {
        if entry_kib(&computer, key.as_bytes()).is_none() {
            missing.push(format!("{key} in /proc/meminfo"));
        }
    }
    (!missing.is_empty()).then(|| {
        format!(
            "The memory watch can act too late or end another yard. Linux omits {}.",
            missing.join(", ")
        )
    })
}

/// Asks beside the watch, so that a start does not wait for the answer. When nobody can say what the
/// guard does, the watch goes on with what it assumes, and this says so in the journal.
fn ask_for_the_guard(
    ask: impl Fn() -> SandyardResult<Vec<Guarding>> + Send + 'static,
    again: Duration,
    note: impl Fn(&str) + Send + 'static,
) -> io::Result<mpsc::Receiver<Vec<Guarding>>> {
    let (tell, answer) = mpsc::channel();
    let ask = move || {
        let mut found = ask();
        for _ in 0..2 {
            if found.is_err() {
                thread::sleep(again);
                found = ask();
            }
        }
        match found {
            Ok(guards) => _ = tell.send(guards),
            Err(e) => note(&format!(
                "<12>sandyard: Cannot read the settings of systemd-oomd ({}). This yard assumes that it \
                 acts after 20 seconds above 50 %.",
                e.message
            )),
        }
    };
    thread::Builder::new().name("guard".into()).spawn(ask)?;
    Ok(answer)
}

fn write_to_journal(line: &str) {
    let journal = std::os::unix::net::UnixDatagram::unbound();
    let _ = journal.and_then(|journal| {
        journal.set_nonblocking(true)?;
        journal.send_to(line.as_bytes(), "/dev/log")
    });
}

fn spawn(
    mut watch: Watch,
    guard: Option<mpsc::Receiver<Vec<Guarding>>>,
    on_end: Box<dyn FnOnce(MemoryCause, Option<MemoryHeld>) + Send>,
) -> SandyardResult<MemoryWatch> {
    let (stop, rx) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("memory".into())
        .spawn(move || {
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(LOOK) {
                if let Some(guards) = guard.as_ref().and_then(|answer| answer.try_recv().ok()) {
                    watch.learn(&guards);
                }
                if (watch.at)(Step::Look)
                    && let Some(cause) = watch.look()
                {
                    on_end(cause, watch.own_held());
                    break;
                }
            }
        })
        .map_err(failed("watch the memory of all yards"))?;
    Ok(MemoryWatch(Some((stop, worker))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, Mutex, MutexGuard};

    const WALL: u64 = 7680;
    const PART: u64 = 768;

    // Each watcher opens files for every yard. One four-yard simulation can run
    // beside one larger one, leaving room for the smaller tests in this process.
    static FOUR_YARDS: Mutex<()> = Mutex::new(());
    static MANY_YARDS: Mutex<()> = Mutex::new(());

    /// Ordinary files that look like the slice, and a clock that only the test moves. Nothing here
    /// uses much memory, and nothing is ended.
    struct Slice {
        dir: tempfile::TempDir,
        clock: Arc<AtomicU64>,
        /// Files of ended yards, in MiB. Only the slice counts them.
        left: AtomicU64,
        _files: Option<MutexGuard<'static, ()>>,
    }

    /// Without cutting the file to nothing first. After that ext4 writes to the disk at once.
    fn put(path: &Path, text: &str) {
        let mut file = File::options();
        let file = file.write(true).create(true).truncate(false);
        let file = file.open(path).unwrap();
        file.write_all_at(text.as_bytes(), 0).unwrap();
        file.set_len(text.len() as u64).unwrap();
    }

    impl Slice {
        fn new() -> Self {
            Self::below("yards")
        }

        /// In a folder whose name begins so.
        fn below(name: &str) -> Self {
            let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
            let mut dir = tempfile::Builder::new();
            let dir = dir.prefix(name).tempdir_in(target).unwrap();
            fs::create_dir(dir.path().join("slice")).unwrap();
            let slice = Self {
                dir,
                clock: Arc::new(AtomicU64::new(10_000)),
                left: AtomicU64::new(0),
                _files: None,
            };
            slice.write("slice/memory.max", &(WALL * MIB).to_string());
            slice.kernel_acted(0);
            slice.computer(8_000);
            prepare_at(&slice.path("orders"), false).unwrap();
            slice
        }

        /// `parts` yards with the same memory.
        fn with(parts: usize, held: u64) -> Self {
            Self::new().and(parts, held)
        }

        fn and(self, parts: usize, held: u64) -> Self {
            let mut slice = self;
            slice._files = match parts {
                0..=3 => None,
                4 => Some(FOUR_YARDS.lock().unwrap_or_else(|e| e.into_inner())),
                _ => Some(MANY_YARDS.lock().unwrap_or_else(|e| e.into_inner())),
            };
            for i in 0..parts {
                slice.yard(i, &(PART * MIB).to_string(), held);
            }
            slice
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn write(&self, name: &str, text: &str) {
            put(&self.path(name), text);
        }

        fn kernel_acted(&self, times: u64) {
            let text = format!("low 0\nhigh 0\nmax 9\noom {times}\noom_kill 0\n");
            self.write("slice/memory.events.local", &text);
        }

        fn computer(&self, available: u64) {
            let text = format!(
                "MemTotal:  16000000 kB\nMemAvailable:  {} kB\n",
                available * 1024
            );
            self.write("meminfo", &text);
        }

        fn yard(&self, i: usize, low: &str, held: u64) {
            let unit = self.unit(i);
            fs::create_dir_all(unit.join("main")).unwrap();
            fs::write(unit.join("memory.low"), format!("{low}\n")).unwrap();
            fs::write(unit.join("main/cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
            fs::write(unit.join("main/cgroup.kill"), "").unwrap();
            // Old figures, as the kernel can have them out here.
            let old = "pgscan 0\nfile 0\nshmem 0\nunevictable 0\nactive_file 0\ninactive_file 0\nslab_reclaimable 0\n";
            fs::write(unit.join("memory.stat"), old).unwrap();
            self.holds(i, held, 0, 0);
        }

        fn unit(&self, i: usize) -> PathBuf {
            self.path(&format!("slice/sandyard-{i}.service"))
        }

        /// All in MiB. The slice has the sum, as in the kernel.
        fn holds(&self, i: usize, held: u64, files: u64, names: u64) {
            self.figures(i, held, files, names);
            self.sum();
        }

        fn figures(&self, i: usize, held: u64, files: u64, names: u64) {
            let unit = self.unit(i);
            let all = (held + files + names) * MIB;
            put(&unit.join("memory.current"), &format!("{all}\n"));
            let stat = format!(
                "anon 7\nfile {}\nfile_mapped 3\nshmem 0\nunevictable 0\nactive_file {}\ninactive_file {}\n\
                 slab_reclaimable {}\nslab_unreclaimable 9\nworkingset_refault_file 5\npgscan_kswapd 0\npgscan 0\n",
                files * MIB,
                files * MIB / 2,
                files * MIB / 2,
                names * MIB
            );
            put(&unit.join("main/memory.stat"), &stat);
        }

        fn sum(&self) {
            let mut all = self.left.load(SeqCst) * MIB;
            for unit in fs::read_dir(self.path("slice")).unwrap() {
                let file = unit.unwrap().path().join("memory.current");
                all += fs::read_to_string(file).map_or(0, |n| n.trim().parse::<u64>().unwrap());
            }
            // At the limit the kernel takes files back.
            let all = all.min(WALL * MIB);
            self.write("slice/memory.current", &format!("{all}\n"));
        }

        fn has_ended(&self, i: usize) {
            fs::write(self.unit(i).join("main/cgroup.events"), "populated 0\n").unwrap();
            self.holds(i, 0, 0, 0);
        }

        fn killed(&self, i: usize) -> bool {
            fs::read(self.unit(i).join("main/cgroup.kill")).unwrap() == b"1"
        }

        fn id(&self, i: usize) -> u32 {
            fs::metadata(self.unit(i)).unwrap().ino() as u32
        }

        fn watch(&self, i: usize) -> Watch {
            let clock = Arc::clone(&self.clock);
            Watch::new(
                &self.path("slice"),
                &self.unit(i),
                &self.path("meminfo"),
                &open_orders(&self.path("orders")).unwrap(),
                None,
                Box::new(move || clock.load(SeqCst)),
            )
            .unwrap()
        }

        fn wait(&self, ms: u64) {
            let now = self.clock.fetch_add(ms, SeqCst);
            assert!(
                now < 1_000_000,
                "this test waits for something that never comes"
            );
        }

        /// Everybody looks once in every 100 ms. Returns who was told to end.
        fn looks(&self, watches: &mut [Watch], times: usize) -> Vec<u32> {
            let mut ends = Vec::new();
            for _ in 0..times {
                self.wait(100);
                for watch in watches.iter_mut() {
                    if watch.look().is_some() && !ends.contains(&watch.own) {
                        ends.push(watch.own);
                    }
                }
            }
            ends
        }

        /// All orders in turn.
        fn orders(&self) -> Vec<(u32, State)> {
            let orders = Orders::map(&open_orders(&self.path("orders")).unwrap()).unwrap();
            let all = orders.places().iter();
            let mut all: Vec<_> = all.filter_map(|o| Order::of(o.load(SeqCst))).collect();
            all.sort_by_key(|order| order.number);
            all.iter().map(|order| (order.yard, order.state)).collect()
        }
    }

    fn yard(id: u32, held: u64, part: Option<u64>, grown: u64) -> Yard {
        Yard {
            id,
            held: held * MIB,
            part: part.map(|part| part * MIB),
            grown: grown * MIB,
            killed: false,
            searched: 0,
            waits: true,
        }
    }

    #[test]
    fn a_word_that_only_begins_like_the_wanted_one_does_not_count() {
        let new_order = b"pgscan_kswapd 3\npgscan_direct 4\npgscan 7\npgsteal 5\n";
        assert_eq!(entry(new_order, b"pgscan"), Some(7));
        assert_eq!(entry(b"pgscan 7\npgscan_kswapd 3\n", b"pgscan"), Some(7));
        assert_eq!(entry(b"pgscan_kswapd 3\n", b"pgscan"), None);
        let computer = b"MemAvailableToo: 1 kB\nMemAvailable:   5 kB\n";
        assert_eq!(entry_kib(computer, b"MemAvailable"), Some(5 * 1024));
    }

    /// `memory.stat` as each of these versions of Linux has written it. A new one that has another order
    /// or lacks a word shows up as soon as its file is added.
    #[test]
    fn every_number_is_found_in_the_files_of_each_linux() {
        for (linux, stat) in [
            ("6.8", include_str!("../tests/kernel/memory.stat-6.8.txt")),
            ("6.12", include_str!("../tests/kernel/memory.stat-6.12.txt")),
            ("7.0", include_str!("../tests/kernel/memory.stat-7.0.txt")),
            ("7.3", include_str!("../tests/kernel/memory.stat-7.3.txt")),
        ] {
            for word in [
                "active_file",
                "inactive_file",
                "shmem",
                "unevictable",
                "file",
                "slab_reclaimable",
                "pgscan",
            ] {
                let lines = stat.lines().filter_map(|line| line.split_once(' '));
                let there: Vec<u64> = lines
                    .filter(|(name, _)| *name == word)
                    .map(|(_, n)| n.parse().unwrap())
                    .collect();
                assert_eq!(there.len(), 1, "{linux}: {word}");
                let found = entry(stat.as_bytes(), word.as_bytes());
                assert_eq!(found, Some(there[0]), "{linux}: {word}");
            }
            // The programs were short of memory, so the right line is not just a zero like others.
            assert!(entry(stat.as_bytes(), b"pgscan") > Some(0), "{linux}");
            assert!(reclaimable(stat.as_bytes()).is_some(), "{linux}");
        }
    }

    #[test]
    fn the_largest_one_that_grows_is_chosen_and_never_one_within_its_part() {
        let part = Some(PART);
        let chosen = |yards: &[Yard], sure| choose(yards, sure).map(|yard| yard.id);
        // Two builds that stand still are larger than the one that grows.
        let builds = [
            yard(1, 2207, part, 0),
            yard(2, 2207, part, 0),
            yard(3, 1450, part, 200),
        ];
        assert_eq!(chosen(&builds, true), Some(3));
        // A small one grows fast, and a large one leaks. The largest stands still.
        let leak = [
            yard(1, 2450, part, 0),
            yard(2, 2245, part, 64),
            yard(3, 1190, part, 600),
        ];
        assert_eq!(chosen(&leak, true), Some(2));
        // Nobody grows enough.
        let still = [yard(1, 2450, part, 63), yard(2, 2500, part, 10)];
        assert_eq!(chosen(&still, true), Some(2));
        // Somebody grew already, so that is known. That nobody grew is not.
        assert_eq!(chosen(&leak, false), Some(2));
        assert_eq!(chosen(&still, false), None);
        // The one that grows is within its part, and so is one with all of its limit guaranteed.
        let within = [
            yard(1, 768, part, 700),
            yard(2, 2900, Some(3072), 700),
            yard(3, 3000, None, 700),
        ];
        assert_eq!(chosen(&within, true), None);
        let one = [within[0], within[1], within[2], yard(4, 769, part, 0)];
        assert_eq!(chosen(&one, true), Some(4));
        // One that was chosen and does not end.
        let mut hangs = builds;
        hangs[2].killed = true;
        assert!(matches!(chosen(&hangs, true), Some(1 | 2)));
    }

    /// A probe of `check` has the guaranteed part of a yard, so that `check` can see that systemd sets
    /// it. It is no yard, and it is never chosen.
    #[test]
    fn a_probe_with_a_part_is_never_chosen() {
        let names = [
            ("sandyard-probe:1-2.service", false),
            ("sandyard-x.service", true),
        ];
        for (name, chosen) in names {
            let slice = Slice::with(2, 200);
            slice.yard(2, &(PART * MIB).to_string(), 6800);
            let unit = slice.path(&format!("slice/{name}"));
            fs::rename(slice.unit(2), &unit).unwrap();
            let id = fs::metadata(&unit).unwrap().ino() as u32;
            let mut all = [slice.watch(0), slice.watch(1)];
            slice.looks(&mut all, 40);
            let orders = slice.orders();
            assert_eq!(
                orders.iter().any(|(yard, _)| *yard == id),
                chosen,
                "{name}: {orders:?}"
            );
            assert_eq!(orders.is_empty(), !chosen, "{name}: {orders:?}");
        }
    }

    /// A kept file can hold a last step of an earlier shortage, also one of an earlier run. It does
    /// not hold back the last step of a yard that begins now.
    #[test]
    fn an_old_last_step_does_not_hold_back_the_next_one() {
        let slice = Slice::with(2, 500);
        let orders = Orders::map(&open_orders(&slice.path("orders")).unwrap()).unwrap();
        let last_step = || {
            assert!(orders.name(orders.last().1, slice.id(1), Why::LastStep));
            orders.settle(orders.last().0.unwrap(), State::Taken);
        };
        last_step();
        let watch = slice.watch(0);
        assert!(!watch.had_last_step());
        // The control: one that comes after its start.
        last_step();
        assert!(watch.had_last_step());
    }

    /// Together ten parts are more than the line. Nobody ends for that.
    #[test]
    fn ten_yards_within_their_parts_are_left_alone() {
        let slice = Slice::with(10, 767);
        // Five of them watch, because of the open files.
        let mut all: Vec<_> = (0..10).step_by(2).map(|i| slice.watch(i)).collect();
        assert!(slice.looks(&mut all, 40).is_empty());
        assert_eq!(slice.orders(), []);
        // The control: one of them goes above, and exactly that one ends.
        slice.holds(6, 900, 0, 0);
        assert_eq!(slice.looks(&mut all, 2), [slice.id(6)]);
        assert_eq!(slice.orders(), [(slice.id(6), State::Taken)]);
    }

    #[test]
    fn only_the_next_page_is_above_ninety_percent() {
        let slice = Slice::with(3, 2304);
        let mut own = [slice.watch(1)];
        assert!(slice.looks(&mut own, 30).is_empty());
        assert_eq!(slice.orders(), []);
        let more = 2304 * MIB + 4096;
        put(&slice.unit(1).join("memory.current"), &more.to_string());
        slice.sum();
        assert_eq!(slice.looks(&mut own, 2), [slice.id(1)]);
    }

    /// Its own limit is just below the line, so it ends there, and the reason speaks of its own limit.
    #[test]
    fn a_yard_that_is_alone_never_reaches_the_line() {
        let most = crate::types::most_of_one_yard(WALL * MIB) / MIB;
        assert_eq!(most, 6911);
        let slice = Slice::with(1, 100);
        let mut all = [slice.watch(0)];
        for held in (100..most).step_by(100).chain([most; 30]) {
            slice.holds(0, held, 0, 0);
            assert!(slice.looks(&mut all, 1).is_empty(), "{held}");
        }
        assert_eq!(slice.orders(), []);
        // The control: a yard that could have all of the shared limit ends for others that are not there.
        slice.holds(0, 6913, 0, 0);
        assert_eq!(slice.looks(&mut all, 2), [slice.id(0)]);
    }

    #[test]
    fn one_large_build_fits_but_two_can_cross_the_line_with_eight_waiting_yards() {
        let slice = Slice::with(10, 130);
        let mut watches = [slice.watch(0), slice.watch(1)];
        slice.holds(0, 3615, 0, 0);
        assert!(slice.looks(&mut watches, 10).is_empty());
        // As the second build grows, the sum passes 6912 MiB before it reaches 7680.
        slice.holds(1, 2400, 0, 0);
        assert_eq!(slice.looks(&mut watches, 2), [slice.id(1)]);
    }

    #[test]
    fn far_below_the_line_nobody_is_chosen() {
        let slice = Slice::with(3, 2200);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        assert!(slice.looks(&mut all, 40).is_empty());
        assert_eq!(slice.orders(), []);
        // The control.
        slice.holds(1, 2600, 0, 0);
        assert_eq!(slice.looks(&mut all, 2), [slice.id(1)]);
    }

    #[test]
    fn the_one_that_grows_ends_and_not_the_one_that_stands_still() {
        let slice = Slice::with(3, 2207);
        slice.holds(2, 1900, 0, 0);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        for held in (1900..3000).step_by(10) {
            slice.holds(2, held, 0, 0);
            let ends = slice.looks(&mut all, 1);
            if !ends.is_empty() {
                assert_eq!(ends, [slice.id(2)]);
                // The line is at 6912, and the order is carried out one look later at most.
                assert!((2499..2530).contains(&held), "{held}");
                return;
            }
        }
        panic!("nobody ended");
    }

    /// Without growth the largest is chosen, but only by somebody who has looked long enough.
    #[test]
    fn a_new_watcher_waits_until_it_knows_who_grew() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 20);
        assert_eq!(slice.orders(), []);
        slice.looks(&mut all, 1);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);

        // The same after a pause: what was before it says nothing about the last two seconds.
        let slice = Slice::with(3, 2200);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 30);
        (0..3).for_each(|i| slice.holds(i, 2400, 0, 0));
        slice.wait(5_000);
        slice.looks(&mut all, 20);
        assert_eq!(slice.orders(), []);
        slice.looks(&mut all, 1);
        assert_eq!(slice.orders().len(), 1);
    }

    #[test]
    fn a_yard_that_has_just_begun_grew_from_nothing() {
        let slice = Slice::with(2, 2400);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 30);
        slice.yard(2, &(PART * MIB).to_string(), 2300);
        slice.looks(&mut all, 1);
        assert_eq!(slice.orders(), [(slice.id(2), State::Named)]);
    }

    /// It stood still between its last look and the writing, and somebody else was faster.
    #[test]
    fn an_order_from_old_numbers_fails() {
        let slice = Slice::with(3, 2600);
        let mut all = [slice.watch(0), slice.watch(1)];
        slice.looks(&mut all, 6);
        let (_, place) = all[0].orders.last();
        let now = slice.clock.load(SeqCst);
        let mut yards = [NOBODY; MOST_YARDS];
        assert_eq!(
            all[0].memory(now, &mut yards).unwrap(),
            Memory::Short(Why::Yards)
        );
        slice.holds(2, 2700, 0, 0);
        slice.looks(&mut all[1..], 1);
        let one = [(slice.id(2), State::Named)];
        assert_eq!(slice.orders(), one);
        yards.iter_mut().for_each(|yard| yard.grown = GROWTH);
        // Even with a clock that has not moved.
        slice.clock.store(now, SeqCst);
        all[0].decide(now, place, &mut yards, Memory::Short(Why::Yards));
        assert_eq!(slice.orders(), one);
        // It stands still for a moment after its choice, and nobody was faster.
        let (_, place) = all[0].orders.last();
        let clock = Arc::clone(&slice.clock);
        all[0].at = Box::new(move |step| {
            clock.fetch_add(u64::from(step == Step::Chosen) * (FRESH_MS + 1), SeqCst);
            true
        });
        all[0].decide(now, place, &mut yards, Memory::Short(Why::Yards));
        assert_eq!(slice.orders(), one);
        all[0].at = Box::new(|_| true);
        // The control: the same numbers in time, and the right place.
        slice.clock.store(now, SeqCst);
        all[0].decide(now, place, &mut yards, Memory::Short(Why::Yards));
        assert_eq!(slice.orders().len(), 2);
    }

    #[test]
    fn a_yard_that_is_small_again_at_the_second_look_goes_on() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        slice.looks(&mut all[..1], 21);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        slice.holds(1, 700, 0, 0);
        assert!(slice.looks(&mut all, 30).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        assert!((0..3).all(|i| !slice.killed(i)));
        // Later it grows again. The old order does not count any more, and a new one comes.
        slice.holds(1, 2500, 0, 0);
        assert_eq!(slice.looks(&mut all, 2), [slice.id(1)]);
        assert_eq!(slice.orders().len(), 2);
    }

    /// The supervisor of the chosen yard stands still, so it does not look here at all.
    #[test]
    fn others_end_the_yard_after_half_a_second_and_not_before() {
        for ended_itself in [false, true] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let mut all = [slice.watch(0), slice.watch(2)];
            slice.looks(&mut all, 21);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            slice.looks(&mut all, 4);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            assert!(!slice.killed(1));
            if ended_itself {
                // Its programs have ended, and its supervisor writes the log.
                assert_eq!(
                    slice
                        .watch(1)
                        .orders
                        .settle(all[0].orders.last().0.unwrap(), State::Taken),
                    Some(State::Taken)
                );
                slice.holds(1, 40, 0, 0);
            }
            slice.looks(&mut all, 2);
            let state = if ended_itself {
                State::Taken
            } else {
                State::Killed
            };
            assert_eq!(slice.orders(), [(slice.id(1), state)]);
            assert_eq!(slice.killed(1), !ended_itself);
            assert!(!slice.killed(0) && !slice.killed(2));
        }
    }

    /// The memory of a yard comes back step by step, so the next one is chosen only later.
    #[test]
    fn the_next_order_waits_for_the_end_and_two_more_looks() {
        // A single look with enough memory in between does not make the wait shorter.
        for enough_once in [false, true] {
            let slice = Slice::with(4, 2200);
            slice.holds(1, 2700, 0, 0);
            slice.holds(2, 2600, 0, 0);
            let mut all: Vec<_> = (0..4).map(|i| slice.watch(i)).collect();
            assert_eq!(slice.looks(&mut all, 22), [slice.id(1)]);
            let mut all = [slice.watch(0), slice.watch(3)];
            // Longer than it takes to know everybody.
            slice.looks(&mut all, 19);
            assert_eq!(slice.orders().len(), 1);
            slice.has_ended(1);
            slice.holds(3, if enough_once { 1000 } else { 2200 }, 0, 0);
            slice.looks(&mut all, 1);
            slice.holds(3, 2200, 0, 0);
            slice.looks(&mut all, 1);
            assert_eq!(slice.orders().len(), 1);
            slice.looks(&mut all, 1);
            assert_eq!(slice.orders()[1..], [(slice.id(2), State::Named)]);
        }
    }

    /// The programs of a yard can be gone in a few milliseconds, so nobody has seen it ending. Its
    /// memory is not back yet.
    #[test]
    fn the_next_order_waits_also_when_nobody_saw_the_end() {
        let slice = Slice::with(4, 2200);
        slice.holds(1, 2700, 0, 0);
        slice.holds(2, 2600, 0, 0);
        let mut all: Vec<_> = [0, 1, 3].map(|i| slice.watch(i)).into();
        slice.looks(&mut all[..], 20);
        assert_eq!(slice.orders(), []);
        slice.looks(&mut all[1..2], 1);
        assert_eq!(slice.looks(&mut all[1..2], 1), [slice.id(1)]);
        slice.has_ended(1);
        assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
        let mut others = [all.remove(0), all.pop().unwrap()];
        slice.looks(&mut others, 2);
        assert_eq!(slice.orders().len(), 1);
        slice.looks(&mut others, 1);
        assert_eq!(slice.orders()[1..], [(slice.id(2), State::Named)]);
    }

    /// The watch that ends its own yard knows what that yard held, for the words of the end.
    #[test]
    fn the_watch_that_ends_its_yard_knows_what_it_held() {
        let slice = Slice::with(4, 2200);
        slice.holds(1, 2700, 0, 0);
        slice.holds(2, 2600, 0, 0);
        let mut all: Vec<_> = [0, 1, 3].map(|i| slice.watch(i)).into();
        slice.looks(&mut all[..], 20);
        slice.looks(&mut all[1..2], 1);
        assert_eq!(slice.looks(&mut all[1..2], 1), [slice.id(1)]);
        let held = all[1].own_held().unwrap();
        assert_eq!(held.held_bytes, 2700 * MIB);
        assert_eq!(held.shared_bytes, WALL * MIB);
        // The control: another watch knows what its own yard held.
        assert_eq!(all[0].own_held().unwrap().held_bytes, 2200 * MIB);
    }

    /// Its supervisor took the order late, so it gets its time from then on.
    #[test]
    fn others_leave_a_yard_the_time_to_end_itself() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all = [slice.watch(0), slice.watch(2)];
        slice.looks(&mut all, 25);
        let named = all[0].orders.last().0.unwrap();
        assert_eq!(named.state, State::Named);
        all[0].orders.settle(named, State::Taken).unwrap();
        slice.looks(&mut all, 5);
        assert!(!slice.killed(1));
        slice.looks(&mut all[..1], 1);
        assert!(slice.killed(1));
        // Its own supervisor says why it ended, also when another one was faster.
        assert!(all[0].orders.has_taken(slice.id(1)));
        // The kill gets its two seconds too, and nobody repeats it.
        let killed = slice.clock.load(SeqCst);
        fs::write(slice.unit(1).join("main/cgroup.kill"), "").unwrap();
        while slice.orders().len() == 1 {
            slice.looks(&mut all, 1);
        }
        assert!(slice.clock.load(SeqCst) - killed >= HANGS_MS);
        assert!(!slice.killed(1));
    }

    /// The supervisor of a yard that sees its order late ends the yard itself, and never writes
    /// the kill of its group. The control: another supervisor writes it in the same moment.
    #[test]
    fn a_supervisor_that_sees_its_order_late_does_not_kill_its_own_group() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all = [slice.watch(0), slice.watch(2)];
        slice.looks(&mut all, 25);
        let named = all[0].orders.last().0.unwrap();
        assert_eq!(named.state, State::Named);
        all[0].orders.settle(named, State::Taken).unwrap();
        let taken = all[0].orders.last().0.unwrap();
        assert_eq!(taken.state, State::Taken);
        let (own, other) = (slice.watch(1), slice.watch(2));
        for (mut watch, duty, killed) in [(own, Duty::End, false), (other, Duty::Wait, true)] {
            let now = (watch.clock)();
            // It saw the order first two seconds ago, and the yard ending half a second ago.
            watch.known = Some(Known {
                number: taken.number,
                since: now - HANGS_MS,
                resumed: None,
                of_unknown_age: false,
                ends_since: Some(now - OTHERS_MS),
                for_another: false,
                killed: false,
            });
            let short = Some(Memory::Short(Why::Yards));
            assert_eq!(watch.see_it_end(taken, now, short), duty);
            assert_eq!(slice.killed(1), killed);
        }
        assert_eq!(slice.orders(), [(slice.id(1), State::Killed)]);
    }

    /// systemd takes the group of the programs away, and the service lives on for a moment.
    #[test]
    fn a_yard_whose_programs_have_gone_does_not_let_the_others_wait() {
        let slice = Slice::with(4, 2400);
        slice.holds(1, 2600, 0, 0);
        let mut all = [slice.watch(0), slice.watch(2)];
        slice.looks(&mut all, 30);
        assert!(slice.killed(1));
        assert_eq!(slice.orders().len(), 1);
        slice.holds(1, 100, 0, 0);
        slice.holds(3, 3200, 0, 0);
        fs::rename(slice.unit(1).join("main"), slice.path("gone")).unwrap();
        // The files of a group that has gone give an error, so it is opened again.
        for watch in &mut all {
            watch.groups.iter_mut().for_each(|place| {
                place.take_if(|group| group.id == slice.id(1));
            });
        }
        slice.looks(&mut all, 5);
        assert_eq!(slice.orders()[1..], [(slice.id(3), State::Named)]);
    }

    /// It took the order and then stood still for long, so it does not know any more what for.
    #[test]
    fn a_kill_that_comes_too_late_is_left_out_and_the_yard_is_named_again() {
        let slice = Slice::with(4, 2000);
        slice.holds(1, 2600, 0, 0);
        slice.holds(2, 2500, 0, 0);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 21);
        let clock = Arc::clone(&slice.clock);
        let mut once = true;
        all[0].at = Box::new(move |step| {
            if step == Step::Taken && std::mem::take(&mut once) {
                clock.fetch_add(3_000, SeqCst);
            }
            true
        });
        slice.looks(&mut all, 6);
        assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
        // The yard gets its two seconds from here on.
        slice.looks(&mut all, 20);
        assert!(slice.orders().len() == 1 && !slice.killed(1));
        slice.looks(&mut all, 12);
        assert_eq!(slice.orders()[1], (slice.id(1), State::Killed));
        assert!(slice.killed(1) && !slice.killed(2));
    }

    /// The same for the yard itself: it took the order and stood still before it ended.
    #[test]
    fn a_yard_that_wakes_up_late_does_not_end_for_an_old_order() {
        for late in [false, true] {
            let slice = Slice::with(3, 2000);
            slice.holds(1, 3000, 0, 0);
            let mut all = [slice.watch(1)];
            slice.looks(&mut all, 21);
            let clock = Arc::clone(&slice.clock);
            let mut ms = if late { 3_000 } else { 0 };
            all[0].at = Box::new(move |step| {
                if step == Step::Taken {
                    clock.fetch_add(std::mem::take(&mut ms), SeqCst);
                }
                true
            });
            let ends = slice.looks(&mut all, 1);
            assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
            assert_eq!(ends.is_empty(), late);
            if late {
                assert!(slice.looks(&mut all, 20).is_empty());
                // It has a new order when memory is still short.
                assert_eq!(slice.looks(&mut all, 5), [slice.id(1)]);
                assert_eq!(slice.orders().len(), 2);
                // It has outlived the first order, which explains no later end.
                assert_eq!(slice.orders()[0], (slice.id(1), State::Void));
            }
        }
    }

    /// systemd makes the group first, then its part and the subgroup, and the supervisor switches
    /// on the figures in there.
    #[test]
    fn a_yard_that_is_just_starting_is_known_whole_a_moment_later() {
        let slice = Slice::with(3, 2100);
        slice.yard(3, "0", 0);
        let (unit, main) = (slice.unit(3), slice.unit(3).join("main"));
        let aside = slice.path("aside");
        fs::rename(&main, &aside).unwrap();
        let mut all = [slice.watch(0)];
        let group = |all: &[Watch; 1]| {
            let mut groups = all[0].groups.iter().flatten();
            let group = groups.find(|group| group.id == slice.id(3)).unwrap();
            (
                group.part,
                group.is_inner,
                group.events.is_some(),
                group.kill.is_some(),
            )
        };
        slice.looks(&mut all, 1);
        assert_eq!(group(&all), (None, false, false, false));
        fs::write(unit.join("memory.low"), (PART * MIB).to_string()).unwrap();
        slice.looks(&mut all, 1);
        assert_eq!(group(&all), (Some(PART * MIB), false, false, false));
        fs::rename(&aside, &main).unwrap();
        let stat = fs::read(main.join("memory.stat")).unwrap();
        fs::remove_file(main.join("memory.stat")).unwrap();
        slice.looks(&mut all, 1);
        assert_eq!(group(&all), (Some(PART * MIB), false, true, true));
        fs::write(main.join("memory.stat"), stat).unwrap();
        slice.looks(&mut all, 1);
        assert_eq!(group(&all), (Some(PART * MIB), true, true, true));
        // Nothing stays open that is not needed any more.
        assert!(
            all[0]
                .groups
                .iter()
                .flatten()
                .all(|group| group.starting.is_none())
        );
        // It can be chosen, and others can end it.
        slice.holds(3, 1500, 0, 0);
        slice.looks(&mut all, 8);
        assert_eq!(slice.orders(), [(slice.id(3), State::Killed)]);
        assert!(slice.killed(3));
    }

    #[test]
    fn a_yard_that_hangs_is_never_chosen_again() {
        let slice = Slice::with(4, 2400);
        slice.holds(1, 2900, 0, 0);
        slice.holds(2, 2700, 0, 0);
        let mut all = [slice.watch(0)];
        while slice.orders().len() < 2 {
            slice.looks(&mut all, 1);
        }
        slice.looks(&mut all, 6);
        slice.has_ended(2);
        slice.looks(&mut all, 4);
        let chosen: Vec<_> = slice.orders().iter().map(|(yard, _)| *yard).collect();
        assert_eq!(chosen[..2], [slice.id(1), slice.id(2)]);
        assert!(chosen.len() == 3 && chosen[2] != slice.id(1), "{chosen:?}");
    }

    /// Whoever begins later did not see the kill, and reads of it in the file.
    #[test]
    fn a_yard_that_hangs_is_known_to_those_who_come_later() {
        let slice = Slice::with(4, 2400);
        slice.holds(1, 2900, 0, 0);
        slice.holds(2, 2700, 0, 0);
        let mut all = vec![slice.watch(0)];
        while !slice.killed(1) {
            slice.looks(&mut all, 1);
        }
        assert_eq!(slice.orders(), [(slice.id(1), State::Killed)]);
        // The one who ended it has gone.
        all = vec![slice.watch(3)];
        while slice.orders().len() == 1 {
            slice.looks(&mut all, 1);
        }
        assert_eq!(slice.orders()[1], (slice.id(2), State::Named));
    }

    /// It cannot know whether the kernel has just ended a yard, so it does not choose one.
    #[test]
    fn who_begins_just_after_the_kernel_acted_names_nobody() {
        let slice = Slice::with(3, 1400);
        let mut all = [slice.watch(0)];
        slice.kernel_acted(1);
        slice.looks(&mut all, 1);
        slice.holds(1, 5500, 0, 0);
        slice.looks(&mut all, 4);
        assert_eq!(slice.orders(), []);
        slice.looks(&mut all, 1);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
    }

    /// The older watcher knows that the kernel did nothing, so the new one can rely on the name.
    #[test]
    fn a_new_yard_that_grows_at_once_ends_without_a_delay() {
        for computer in [false, true] {
            let slice = Slice::with(3, 1400);
            let mut all = vec![slice.watch(0)];
            slice.looks(&mut all, 25);
            slice.yard(3, &(PART * MIB).to_string(), 20);
            all.push(slice.watch(3));
            slice.looks(&mut all, 1);
            if computer {
                slice.holds(3, 1400, 0, 0);
                slice.computer(400);
                // The new one stands still when this is seen first.
                slice.looks(&mut all[..1], 2);
            } else {
                slice.holds(3, 3000, 0, 0);
                slice.looks(&mut all[..1], 1);
            }
            assert_eq!(slice.orders(), [(slice.id(3), State::Named)]);
            assert_eq!(slice.looks(&mut all, 1), [slice.id(3)]);
            assert_eq!(slice.orders(), [(slice.id(3), State::Taken)]);
        }
    }

    /// Its yard was named before its first look, and nobody knows for which shortage.
    #[test]
    fn a_new_watcher_does_not_end_its_yard_for_an_old_name() {
        let slice = Slice::with(3, 2200);
        slice.holds(1, 2600, 0, 0);
        slice.looks(&mut [slice.watch(0)], 21);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        let mut own = [slice.watch(1)];
        assert!(slice.looks(&mut own, 1).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
    }

    /// It may be for a yard that is gone, whose number this yard has now.
    #[test]
    fn a_new_watcher_does_not_end_its_yard_for_an_order_that_was_taken_before() {
        let slice = Slice::with(3, 2200);
        slice.holds(1, 2600, 0, 0);
        slice.looks(&mut [slice.watch(0)], 21);
        let own = slice.watch(1);
        let named = own.orders.last().0.unwrap();
        own.orders.settle(named, State::Taken).unwrap();
        assert!(slice.looks(&mut [own], 19).is_empty());
        // A new watcher of another yard does not kill it either.
        slice.looks(&mut [slice.watch(2)], 19);
        assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
        assert!(!slice.killed(1));
    }

    #[test]
    fn a_yard_that_hangs_makes_the_others_wait_for_two_seconds() {
        let slice = Slice::with(4, 2000);
        slice.holds(1, 2600, 0, 0);
        slice.holds(2, 2500, 0, 0);
        let mut all = [slice.watch(0), slice.watch(3)];
        slice.looks(&mut all, 21);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        let named = slice.clock.load(SeqCst);
        while slice.orders().len() == 1 {
            slice.looks(&mut all, 1);
        }
        let waited = slice.clock.load(SeqCst) - named;
        // Half a second for its supervisor, then the kill, and two seconds from there.
        let end = OTHERS_MS + HANGS_MS;
        assert!((end..end + 500).contains(&waited), "{waited}");
        assert!(slice.killed(1));
        // It is still the largest, and it is not chosen twice.
        assert_eq!(slice.orders()[1], (slice.id(2), State::Named));
    }

    #[test]
    fn a_yard_of_an_earlier_version_counts_and_is_never_chosen() {
        let slice = Slice::with(2, 1500);
        slice.yard(2, "0", 3000);
        slice.yard(3, "0", 1200);
        let mut all = [slice.watch(0), slice.watch(1)];
        let ends = slice.looks(&mut all, 23);
        assert_eq!(ends.len(), 1);
        assert!([slice.id(0), slice.id(1)].contains(&ends[0]));
    }

    #[test]
    fn what_the_kernel_takes_back_does_not_count() {
        // Files and names, but of the names only a part. Then all of them are held.
        for (files, names, orders) in [(1500, 0, 0), (0, NAMES / MIB, 0), (0, 1500, 1)] {
            let slice = Slice::with(3, 2200);
            (0..3).for_each(|i| slice.holds(i, 2200, files, names));
            let mut all = [slice.watch(0)];
            slice.looks(&mut all, 25);
            assert_eq!(slice.orders().len(), orders, "{files} {names}");
        }
    }

    /// The kernel takes them back before anybody has to end.
    #[test]
    fn files_of_yards_that_have_ended_end_nobody() {
        let slice = Slice::with(3, 700);
        slice.holds(1, 900, 0, 0);
        slice.left.store(6_000, SeqCst);
        slice.sum();
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        assert!(slice.looks(&mut all, 40).is_empty());
        assert_eq!(slice.orders(), []);
        // The control: now the living ones hold too much.
        slice.holds(1, 5_600, 0, 0);
        assert_eq!(slice.looks(&mut all, 2), [slice.id(1)]);
    }

    /// Its programs have gone, and systemd still clears up. Only files are left in its group.
    #[test]
    fn a_yard_without_programs_holds_nothing() {
        for ended in [false, true] {
            let slice = Slice::with(4, 1200);
            slice.holds(2, 1200, 2400, 0);
            slice.holds(3, 2400, 0, 0);
            let mut all = [slice.watch(0), slice.watch(1)];
            // The control: it lives, and its files do not count.
            assert!(slice.looks(&mut all, 30).is_empty());
            assert_eq!(slice.orders(), []);
            if ended {
                fs::remove_dir_all(slice.unit(2).join("main")).unwrap();
                // The kernel no longer answers whoever has the old files open. So all open it anew.
                all = [slice.watch(0), slice.watch(1)];
            }
            slice.looks(&mut all, 30);
            assert_eq!(slice.orders(), []);
        }
    }

    /// `MADV_FREE` puts memory on the list of the files, and it stays there when it is used again.
    /// Memory in files without a name is no file on a disk. And a locked file is on no list of files.
    #[test]
    fn a_program_cannot_hide_its_memory_among_the_files() {
        for (file, shmem, locked) in [(100, 0, 0), (2100, 2000, 0), (2100, 0, 2000)] {
            let slice = Slice::with(3, 2200);
            let mib = |n: u64| n * MIB;
            let stat = format!(
                "file {}\nshmem {}\nunevictable {}\nactive_file {}\ninactive_file {}\n\
                 slab_reclaimable 0\n",
                mib(file),
                mib(shmem),
                mib(locked),
                mib(50),
                mib(2450)
            );
            slice.holds(1, 2700, 0, 0);
            fs::write(slice.unit(1).join("main/memory.stat"), stat).unwrap();
            let mut all = [slice.watch(0), slice.watch(1)];
            assert_eq!(slice.looks(&mut all, 23), [slice.id(1)]);
        }
    }

    #[test]
    fn one_low_reading_does_not_confirm_an_order_for_the_other_yards() {
        for recovers in [true, false] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let mut own = [slice.watch(1)];
            assert!(slice.looks(&mut own, 21).is_empty());
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);

            // The chosen yard still holds more than its part, but the slice has room again.
            slice.holds(2, 100, 0, 0);
            slice.computer(511);
            assert!(slice.looks(&mut own, 1).is_empty());
            assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
            if recovers {
                slice.computer(512);
                assert!(slice.looks(&mut own, 10).is_empty());
                assert_eq!(slice.orders().len(), 1);
            } else {
                // A lasting shortage gets its own order for the computer.
                assert_eq!(slice.looks(&mut own, 5), [slice.id(1)]);
                assert_eq!(
                    own[0].orders.taken_cause(slice.id(1)),
                    Some(MemoryCause::ForComputer)
                );
            }
        }
    }

    #[test]
    fn an_order_is_void_when_memory_is_no_longer_short() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        slice.looks(&mut all[..1], 21);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        slice.holds(2, 100, 0, 0);
        assert!(slice.looks(&mut all, 10).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        assert!(!slice.killed(1));
    }

    /// The kernel was faster. The memory of the yard that it ended still comes back.
    #[test]
    fn after_the_kernel_nobody_else_ends_for_the_same_shortage() {
        // Before anybody is named, and between the name and the second look.
        for named in [false, true] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
            slice.looks(&mut all, 20);
            slice.looks(&mut all[..1], usize::from(named));
            let before = slice.orders().len();
            assert_eq!(before, usize::from(named));
            slice.kernel_acted(1);
            assert!(slice.looks(&mut all, 5).is_empty(), "{named}");
            assert_eq!(slice.orders().len(), before);
            // The control: it was not enough.
            slice.looks(&mut all, 5);
            assert_eq!(slice.orders().len(), before + 1);
        }
    }

    /// It stood still during its second look. So it does not know, and the next look decides.
    #[test]
    fn who_does_not_know_leaves_the_order_as_it_is() {
        let slice = Slice::with(3, 2000);
        slice.holds(1, 3000, 0, 0);
        let mut all = [slice.watch(1)];
        let clock = Arc::clone(&slice.clock);
        let mut ms = 300;
        all[0].at = Box::new(move |step| {
            if step == Step::Second {
                clock.fetch_add(std::mem::take(&mut ms), SeqCst);
            }
            true
        });
        slice.looks(&mut all, 21);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        assert!(slice.looks(&mut all, 1).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        assert_eq!(slice.looks(&mut all, 1), [slice.id(1)]);
    }

    /// Its supervisor ends the yard for itself, and that takes long. The others help only as long as
    /// memory is short, and never later. So a new shortage has an order of its own.
    #[test]
    fn a_taken_order_is_carried_out_soon_or_never() {
        for (held, other) in [(760, 4200), (2500, 100)] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let mut all = [slice.watch(0), slice.watch(2)];
            slice.looks(&mut all, 21);
            let named = all[0].orders.last().0.unwrap();
            all[0].orders.settle(named, State::Taken).unwrap();
            slice.holds(1, held, 0, 0);
            slice.holds(2, other, 0, 0);
            slice.looks(&mut all, 10);
            slice.holds(2, 100, 0, 0);
            slice.looks(&mut all, 20);
            assert!(!slice.killed(1));
            // Another one grows and is the one to end. The first one stands still above its part.
            let before = slice.orders().len();
            slice.holds(1, 800, 0, 0);
            slice.holds(0, 700, 0, 0);
            slice.holds(2, 3000, 0, 0);
            slice.looks(&mut all, 30);
            slice.holds(2, 6500, 0, 0);
            assert_eq!(slice.looks(&mut all, 2), [slice.id(2)]);
            assert!(!slice.killed(1));
            slice.has_ended(2);
            // And later the first one, whose supervisor still stands still.
            let after = slice.orders().len();
            assert!(after > before);
            slice.holds(0, 3100, 0, 0);
            slice.looks(&mut all[..1], 5);
            slice.holds(1, 6500, 0, 0);
            slice.looks(&mut all[..1], 10);
            assert_eq!(slice.orders()[after..], [(slice.id(1), State::Killed)]);
            assert!(slice.killed(1));
        }
    }

    /// Everybody stood still after somebody was named. Then it can be for a shortage that is over,
    /// and somebody else is the one to end now.
    #[test]
    fn a_name_of_unknown_age_ends_nobody() {
        for early in [false, true] {
            let slice = Slice::with(3, 2200);
            slice.holds(1, 2600, 0, 0);
            let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
            slice.looks(&mut all, 20);
            slice.looks(&mut all[..1], 1);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            // The control: all of them have looked just before.
            slice.wait(if early { 0 } else { 60_000 });
            let ends = slice.looks(&mut all, 7);
            let first = slice.orders()[0].1;
            if early {
                assert_eq!((ends, first), (vec![slice.id(1)], State::Killed));
            } else {
                assert_eq!((ends, first), (vec![], State::Void));
            }
        }
    }

    /// It stood still between its look and the name, and the kernel was faster.
    #[test]
    fn a_name_that_comes_late_after_an_end_by_the_kernel_is_taken_back() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all = [slice.watch(1)];
        slice.looks(&mut all, 15);
        slice.kernel_acted(1);
        slice.looks(&mut all, 1);
        let (_, place) = all[0].orders.last();
        assert!(all[0].orders.name(place, slice.id(1), Why::Yards));
        assert!(slice.looks(&mut all, 1).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
    }

    /// Its supervisor sees late that the kernel ended another yard. The others knew it and waited,
    /// so their order is a new one.
    #[test]
    fn who_stood_still_over_an_end_by_the_kernel_takes_no_later_order_back() {
        // For less than a pause, and for more.
        for still in [4, 12] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let mut all = [slice.watch(0), slice.watch(1)];
            slice.looks(&mut all, 19);
            slice.kernel_acted(1);
            slice.holds(1, 2000, 0, 0);
            slice.looks(&mut all[..1], still);
            slice.looks(&mut all, 1);
            slice.holds(1, 2500, 0, 0);
            assert_eq!(slice.looks(&mut all, 1), [slice.id(1)]);
            assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
        }
    }

    /// A long story of many yards that comes from one number. Yards grow, shrink and hang, their
    /// supervisors stand still or die, the kernel is faster, and the computer runs short. What the
    /// watchers do is checked after each look, by the numbers of the story and not by theirs.
    struct Story {
        slice: Slice,
        name: String,
        random: u64,
        now: u64,
        yards: Vec<Actor>,
        watches: Vec<Option<Watch>>,
        computer: u64,
        kernel: (u64, u64),
        /// When each order was named, and when it was taken.
        named: Vec<u64>,
        taken: Vec<(usize, u64)>,
        /// Since when somebody should end, and nobody does.
        waiting: u64,
    }

    #[derive(Debug, Default)]
    struct Actor {
        id: u32,
        held: i64,
        /// In each look.
        rate: i64,
        /// What it held at each look, from its beginning on.
        past: Vec<i64>,
        still_until: u64,
        /// The last look of its supervisor, and the first one since it began or stood still.
        looked: Option<u64>,
        awake_since: u64,
        ends: Option<u64>,
        gone: Option<u64>,
        killed: Option<u64>,
        hangs: bool,
    }

    impl Actor {
        /// Also one that has just gone, as its memory is still there. That ends nobody.
        fn is_above(&self) -> bool {
            self.held > PART as i64
        }

        fn grew(&self, since: std::ops::RangeInclusive<usize>, all: bool) -> bool {
            // Before its first look it had nothing.
            let past = |ago: usize| {
                self.past
                    .len()
                    .checked_sub(ago + 1)
                    .map_or(0, |i| self.past[i])
            };
            let mut grew = since.map(|ago| self.held - past(ago) >= (GROWTH / MIB) as i64);
            if all {
                grew.all(|grew| grew)
            } else {
                grew.any(|grew| grew)
            }
        }
    }

    impl Story {
        fn new(number: u64) -> Self {
            let slice = Slice::new();
            let now = slice.clock.load(SeqCst);
            let mut story = Self {
                slice,
                name: format!("story {number}"),
                random: number.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
                now,
                yards: vec![],
                watches: vec![],
                computer: 8_000,
                kernel: (0, 0),
                named: vec![],
                taken: vec![],
                waiting: now,
            };
            for _ in 0..3 + story.below(4) {
                story.begins();
            }
            story
        }

        fn below(&mut self, n: u64) -> u64 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            self.random % n
        }

        fn begins(&mut self) {
            let i = self.yards.len();
            self.slice.yard(i, &(PART * MIB).to_string(), 0);
            // Half of them begin small and take a lot at once.
            let (held, rate) = match self.below(2) {
                0 => (20, 200 + self.below(400) as i64),
                _ => (self.below(1_600) as i64, 0),
            };
            self.yards.push(Actor {
                id: self.slice.id(i),
                held,
                rate,
                ..Actor::default()
            });
            self.watches.push(Some(self.slice.watch(i)));
        }

        fn sum(&self) -> i64 {
            self.yards.iter().map(|yard| yard.held).sum()
        }

        fn is_short(&self) -> bool {
            self.sum() > 6912 || self.computer < 512
        }

        /// What happens between two looks.
        fn world(&mut self) {
            for i in 0..self.yards.len() {
                let (kind, mib, ms) = (self.below(500), self.below(300) as i64, self.below(3_000));
                let now = self.now;
                let yard = &mut self.yards[i];
                if let Some(gone) = yard.gone {
                    // Its memory comes back a moment later, and then its group goes.
                    if gone + 200 == now {
                        yard.held = 0;
                    } else if gone + 500 == now {
                        // Kept, as ext4 gives its number to the next one. A group gets a new one.
                        let gone = self.slice.path(&format!("gone-{i}"));
                        fs::rename(self.slice.unit(i), gone).unwrap();
                    }
                    continue;
                }
                if yard.ends.is_some_and(|at| at <= now) {
                    yard.gone = Some(now);
                    self.slice.left.fetch_add(mib as u64 * 10, SeqCst);
                    self.watches[i] = None;
                    let events = self.slice.unit(i).join("main/cgroup.events");
                    fs::write(events, "populated 0\n").unwrap();
                    continue;
                }
                match kind {
                    0..12 => yard.rate = mib / 6,
                    12..24 => yard.rate = 0,
                    24..28 => yard.rate = -mib,
                    28..30 => yard.held += mib * 6,
                    30..34 => yard.still_until = now + ms,
                    // Its supervisor dies, and systemd ends the rest.
                    34 if yard.ends.is_none() => yard.ends = Some(now + ms / 6),
                    _ => (),
                }
                yard.held = (yard.held + yard.rate).clamp(20, 3_072);
            }
            let living = self.yards.iter().filter(|yard| yard.gone.is_none()).count();
            match self.below(400) {
                0..2 => self.computer = 400,
                2..12 => self.computer = 8_000,
                // Never more than seven, because of the open files.
                12..20 if living < 7 => self.begins(),
                // Nobody gets a processor.
                20 => {
                    let until = self.now + self.below(4_000);
                    self.yards.iter_mut().for_each(|y| y.still_until = until);
                }
                _ => (),
            }
            if self.sum() >= WALL as i64 {
                let living = self.yards.iter_mut().filter(|yard| yard.gone.is_none());
                if let Some(most) = living.max_by_key(|yard| yard.held) {
                    (most.rate, most.hangs) = (0, false);
                    most.ends = Some(self.now + 100);
                }
                // The others wait for memory until then.
                self.yards.iter_mut().for_each(|y| y.rate = y.rate.min(0));
                self.kernel = (self.kernel.0 + 1, self.now);
                self.slice.kernel_acted(self.kernel.0);
            }
            self.slice.computer(self.computer);
            for (i, yard) in self.yards.iter_mut().enumerate() {
                // Most stand still, and writing is what takes the time here.
                let same = yard.past.last() == Some(&yard.held);
                yard.past.push(yard.held);
                if !same && yard.gone.is_none_or(|gone| gone + 500 > self.now) {
                    self.slice.figures(i, yard.held as u64, 0, 0);
                }
            }
            self.slice.sum();
        }

        fn look(&mut self) {
            self.now += 100;
            self.slice.wait(100);
            self.world();
            let mut awake = false;
            for i in 0..self.yards.len() {
                let before = self.slice.orders();
                let Some(watch) = &mut self.watches[i] else {
                    continue;
                };
                if self.yards[i].still_until > self.now {
                    continue;
                }
                awake = true;
                let looked = self.yards[i].looked.replace(self.now);
                if looked.is_none_or(|last| self.now - last > PAUSE_MS) {
                    self.yards[i].awake_since = self.now;
                }
                let ends = watch.look().is_some();
                let at = format!("{}, {} ms, watcher {i}", self.name, self.now);
                self.orders_are_right(&at, &before, self.yards[i].awake_since);
                self.ends_are_right(&at, ends.then_some(i));
                if ends {
                    self.watches[i] = None;
                    let at = self.now + self.below(1_500);
                    let yard = &mut self.yards[i];
                    yard.rate = 0;
                    yard.ends = yard.ends.or(Some(at));
                }
            }
            // One ends while memory stays short. Whatever is under way begins the time anew.
            let quiet = |yard: &Actor| {
                yard.still_until + PAUSE_MS < self.now
                    && match (yard.ends, yard.killed) {
                        (None, _) => true,
                        (_, Some(killed)) if yard.hangs => killed + HANGS_MS < self.now,
                        _ => yard.gone.is_some_and(|gone| gone + 500 < self.now),
                    }
            };
            let someone = self.yards.iter().any(|yard| yard.is_above() && !yard.hangs);
            if !(self.is_short() && someone && awake && self.yards.iter().all(quiet)) {
                self.waiting = self.now;
            }
            let waits = self.now - self.waiting;
            assert!(waits < 4_000, "{}, {} ms: nobody ends", self.name, self.now);
        }

        /// One watcher has looked, and has looked without a pause since `awake_since`.
        fn orders_are_right(&mut self, at: &str, before: &[(u32, State)], awake_since: u64) {
            let after = self.slice.orders();
            let of = |id: u32| self.yards.iter().position(|yard| yard.id == id).unwrap();
            assert!(after.len() <= before.len() + 1, "{at}");
            for (n, (id, state)) in after.iter().enumerate() {
                let i = of(*id);
                let yard = &self.yards[i];
                match before.get(n) {
                    Some(was) if *was == (*id, *state) => continue,
                    Some(was) if *was == (*id, State::Taken) => {
                        assert_eq!(*state, State::Killed, "{at}");
                        assert!(self.slice.killed(i), "{at}: {i} got no kill");
                    }
                    Some(was) => {
                        // Only the last one changes, and only once.
                        assert_eq!(*was, (*id, State::Named), "{at}");
                        assert_eq!(n + 1, before.len(), "{at}");
                        let killed = *state == State::Killed;
                        assert!(!killed || self.slice.killed(i), "{at}: {i} got no kill");
                        if *state == State::Void {
                            // It is taken back for a reason, and not because one watcher knows less.
                            let kernel = self.named[n] <= self.kernel.1;
                            let old = self.named[n] <= awake_since;
                            assert!(
                                old || kernel || !self.is_short() || !yard.is_above(),
                                "{at}: takes back that {i} ends"
                            );
                        } else {
                            assert!(self.is_short(), "{at}: {i} ends, memory is back");
                            assert!(yard.is_above(), "{at}: {i} ends within its part");
                            let age = self.now - self.named[n];
                            assert!(age <= OTHERS_MS + 2 * PAUSE_MS, "{at}: {age} ms old");
                            self.taken.push((i, self.now));
                        }
                    }
                    None => {
                        assert_eq!(*state, State::Named, "{at}");
                        assert!(
                            self.is_short() && yard.is_above(),
                            "{at}: names {i} {yard:?} {} {}",
                            self.sum(),
                            self.computer
                        );
                        assert!(
                            self.now - self.kernel.1 >= KERNEL_MS,
                            "{at}: the kernel acted"
                        );
                        // Not for the shortage of the one before.
                        assert!(yard.killed.is_none(), "{at}: names {i} again");
                        if let Some((last, since)) = self.taken.last() {
                            let last = &self.yards[*last];
                            let over = last.gone.is_some() && last.held == 0;
                            let since = &last.killed.unwrap_or(*since);
                            assert!(
                                over || self.now - since >= HANGS_MS,
                                "{at}: too early {last:?} {since}"
                            );
                        }
                        // One that grew. Without such a one, the largest.
                        let others = || {
                            self.yards
                                .iter()
                                .filter(|y| y.is_above() && y.killed.is_none())
                        };
                        let largest = others().all(|other| other.held <= yard.held);
                        let grows = others().any(|other| other.grew(20..=25, true));
                        let right = yard.grew(0..=25, false) || largest && !grows;
                        assert!(right, "{at}: {i} is the wrong one");
                        self.named.push(self.now);
                    }
                }
            }
        }

        fn ends_are_right(&mut self, at: &str, own: Option<usize>) {
            for i in 0..self.yards.len() {
                let hangs = self.below(8) == 0;
                let ms = self.below(600);
                let short = self.is_short();
                let taken = self.taken.iter().rfind(|(yard, _)| *yard == i);
                let yard = &mut self.yards[i];
                if own == Some(i) {
                    let since = taken.map(|(_, since)| self.now - since);
                    assert!(
                        since.is_some_and(|ms| ms <= HANGS_MS),
                        "{at}: {i} ends, {since:?}"
                    );
                }
                let is_there = yard.gone.is_none_or(|gone| gone + 500 > self.now);
                if yard.killed.is_none() && is_there && self.slice.killed(i) {
                    let since = taken.map(|(_, since)| self.now - since);
                    assert!(
                        since.is_some_and(|ms| ms <= HANGS_MS + PAUSE_MS),
                        "{at}: {i} {since:?}"
                    );
                    assert!(
                        short && yard.is_above() && yard.gone.is_none(),
                        "{at}: kills {i} without need"
                    );
                    yard.killed = Some(self.now);
                    yard.rate = 0;
                    yard.hangs = hangs;
                    yard.ends = match yard.ends {
                        _ if hangs => Some(self.now + 60_000),
                        ends => ends.or(Some(self.now + ms)),
                    };
                }
            }
        }
    }

    #[test]
    fn in_a_random_story_exactly_the_right_ones_end() {
        const STORIES: std::ops::Range<u64> = 0..100;
        let mut counts = [0; 5];
        // One after the other: every watcher of a story has files of every yard open, and the other
        // tests in this process need some too.
        for number in STORIES {
            // A story starts with few yards and can grow to seven.
            let _files = MANY_YARDS.lock().unwrap_or_else(|e| e.into_inner());
            let mut story = Story::new(number);
            (0..200).for_each(|_| story.look());
            let void = |(_, state): &&(u32, State)| *state == State::Void;
            let killed = |yard: &&Actor| yard.killed.is_some();
            let hangs = |yard: &&Actor| yard.hangs;
            let found = [
                story.taken.len(),
                story.slice.orders().iter().filter(void).count(),
                story.yards.iter().filter(killed).count(),
                story.yards.iter().filter(hangs).count(),
                story.kernel.0 as usize,
            ];
            counts.iter_mut().zip(found).for_each(|(sum, n)| *sum += n);
        }
        println!("taken, void, killed, hanging, the kernel first: {counts:?}");
        // Otherwise the stories say nothing.
        assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
    }

    /// A program outside has the memory. Then a yard above its part ends, and no other one.
    /// It is known then who grows, so nobody has to wait for that first.
    #[test]
    fn a_computer_that_soon_has_no_memory_is_looked_at_in_time() {
        let slice = Slice::with(3, 1200);
        slice.computer(1_800);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 25);
        slice.computer(400);
        slice.looks(&mut all, 3);
        assert_eq!(slice.orders().len(), 1);
    }

    #[test]
    fn a_computer_without_memory_ends_only_a_yard_above_its_part() {
        for (held, orders) in [(700, 0), (800, 1)] {
            let slice = Slice::with(2, 700);
            slice.holds(1, held, 0, 0);
            let mut all = [slice.watch(0)];
            slice.computer(512);
            slice.looks(&mut all, 25);
            assert_eq!(slice.orders(), []);
            // One look alone can be a moment only.
            slice.computer(511);
            slice.looks(&mut all, 1);
            assert_eq!(slice.orders(), []);
            slice.looks(&mut all, 1);
            assert_eq!(slice.orders().len(), orders);
        }
    }

    /// The programs of the user and the memory of the computer, for the rule of [`STUCK_NEEDS`]. The guard
    /// of the system sees no average here, so it is never near.
    struct Stuck {
        slice: Slice,
        /// What counts as available, and `Dirty` and `Writeback`, in MiB.
        computer: [u64; 3],
        /// `MemTotal` and all file cache. As a rule almost all that is available is file cache.
        all: u64,
        files: Option<u64>,
        /// So much of the time all programs of the user wait, in percent.
        waits: u64,
        total: u64,
    }

    impl Stuck {
        /// Of four yards the first and the second are above their parts, and the first is larger. All
        /// together hold less than half of what they may.
        fn new() -> Self {
            let slice = Slice::below("user@").and(4, 700);
            slice.holds(1, 900, 0, 0);
            slice.holds(0, 1400, 0, 0);
            let (computer, waits, total) = ([8_000, 0, 0], 0, 9);
            let stuck = Self {
                slice,
                computer,
                all: 16 * 1024,
                files: None,
                waits,
                total,
            };
            stuck.write();
            stuck
        }

        fn write(&self) {
            let [available, dirty, writeback] = self.computer.map(|n| n * 1024);
            let half = self.files.map_or(available + 60 * 1024, |n| n * 1024) / 2;
            let text = format!(
                "MemTotal:  {} kB\nMemAvailable:  {available} kB\nActive:  9 kB\nInactive:  9 kB\n\
                 Active(file):  {half} kB\nInactive(file):  {half} kB\nDirty:  {dirty} kB\n\
                 Writeback:  {writeback} kB\nWritebackTmp:  7 kB\n",
                self.all * 1024
            );
            self.slice.write("meminfo", &text);
            let text = format!(
                "some avg10=99.00 avg60=9.00 avg300=1.00 total=7\nfull avg10=0.00 avg60=1.00 avg300=0.00 total={}\n",
                self.total
            );
            self.slice.write("memory.pressure", &text);
        }

        /// So many looks of everybody, one in every 100 ms. Returns who was told to end, and at which look.
        /// Such a yard ends at once.
        fn looks(&mut self, watches: &mut Vec<Watch>, times: u64) -> Vec<(u32, MemoryCause, u64)> {
            let mut ends = Vec::new();
            for n in 1..=times {
                self.total += self.waits * 1_000;
                self.write();
                self.slice.wait(100);
                watches.retain_mut(|watch| {
                    let Some(cause) = watch.look() else {
                        return true;
                    };
                    ends.push((watch.own, cause, n));
                    let yard = (0..4).find(|i| self.slice.id(*i) == watch.own);
                    self.slice.has_ended(yard.unwrap());
                    false
                });
            }
            ends
        }
    }

    #[test]
    fn a_number_that_linux_does_not_tell_is_named() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let root = tempfile::tempdir_in(target).unwrap();
        let session = root.path().join("user@1000.service");
        let slice = session.join("sandyard.slice");
        fs::create_dir_all(&slice).unwrap();
        let computer = root.path().join("meminfo");
        let all = "MemTotal: 9 kB\nMemAvailable: 9 kB\nActive(file): 0 kB\nInactive(file): 0 kB\n\
                   Dirty: 0 kB\nWriteback: 0 kB\n";
        let waits = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
                     full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let whole = [
            (slice.join("memory.pressure"), waits),
            (slice.join("memory.stat"), "file 1\npgscan 0\n"),
            (session.join("memory.pressure"), waits),
            (session.join("memory.stat"), "file 1\npgscan 0\n"),
            (computer.clone(), all),
        ];
        for (file, text) in &whole {
            fs::write(file, text).unwrap();
        }
        // The control: everything is there, also when it is zero.
        assert_eq!(missing_numbers(&slice, &computer), None);
        for (place, text, named) in [
            (0, "", "memory.pressure of sandyard.slice"),
            // A word that only begins like it is another number.
            (
                1,
                "pgscan_kswapd 5\n",
                "pgscan in memory.stat of sandyard.slice",
            ),
            (2, "", "memory.pressure of user@1000.service"),
            (3, "file 1\n", "pgscan in memory.stat of user@1000.service"),
            (
                4,
                "MemTotal: 9 kB\nMemAvailable: 9 kB\nActive(file): 0 kB\nInactive(file): 0 kB\n",
                "Dirty in /proc/meminfo, Writeback in /proc/meminfo",
            ),
        ] {
            let (file, before) = &whole[place];
            fs::write(file, text).unwrap();
            let words = missing_numbers(&slice, &computer).unwrap();
            assert_eq!(
                words,
                format!(
                    "The memory watch can act too late or end another yard. Linux omits {named}."
                )
            );
            fs::write(file, before).unwrap();
        }
        fs::remove_file(&whole[0].0).unwrap();
        assert!(missing_numbers(&slice, &computer).is_some());
    }

    #[test]
    fn data_that_is_not_written_yet_is_no_memory_while_the_programs_wait() {
        for (computer, waits, ends) in [
            // In this one the watch would look away, if it did not know what is not written.
            ([4_000, 3_500, 0], 80, 1),
            ([2_000, 0, 1_500], 80, 1),
            ([2_000, 600, 600], 80, 1),
            ([600, 3_000, 0], 21, 1),
            ([1_023, 0, 0], 80, 1),
            // Enough is left, or the programs do not wait much.
            ([1_024, 0, 0], 80, 0),
            ([4_000, 2_976, 0], 80, 0),
            ([2_000, 600, 600], 19, 0),
            ([600, 3_000, 0], 0, 0),
        ] {
            let mut stuck = Stuck::new();
            let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
            assert_eq!(stuck.looks(&mut all, 30), []);
            (stuck.computer, stuck.waits) = (computer, waits);
            let who: Vec<_> = (stuck.looks(&mut all, 40).iter())
                .map(|end| (end.0, end.1))
                .collect();
            let wanted = [(stuck.slice.id(0), MemoryCause::ForComputer)];
            assert_eq!(who, wanted[..ends], "{computer:?} {waits}");
        }
    }

    /// The line is a sixteenth of the memory, but no less than the old line and at most 1 GiB.
    #[test]
    fn a_small_computer_is_stuck_later() {
        for (gib, line) in [(4, 512), (8, 512), (12, 768), (16, 1024), (64, 1024)] {
            for (usable, count) in [(line - 1, 1), (line, 0)] {
                let mut stuck = Stuck::new();
                stuck.all = gib * 1024;
                let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
                (stuck.computer, stuck.waits) = ([2_000, 2_000 - usable, 0], 100);
                assert_eq!(stuck.looks(&mut all, 40).len(), count, "{gib} {usable}");
            }
        }
    }

    /// The numbers of a trial. Most of what is not written there are pages on their way to the swap. The
    /// first end gives back enough, but the programs still wait, and the disk still has much to do.
    #[test]
    fn what_an_end_gave_back_counts_although_the_disk_is_still_busy() {
        let mut stuck = Stuck::new();
        let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
        (stuck.computer, stuck.files, stuck.waits) = ([803, 100, 2_700], Some(870), 100);
        let ends = stuck.looks(&mut all, 32);
        assert_eq!(ends.len(), 1, "{ends:?}");
        stuck.computer[0] = 2_200;
        assert_eq!(stuck.looks(&mut all, 100), []);
        assert_eq!(stuck.slice.orders().len(), 1);
        // Something else takes it.
        stuck.computer[0] = 1_800;
        assert_eq!(stuck.looks(&mut all, 40).len(), 1);
    }

    /// The shortage of an old rule is over at the second look. That the programs wait keeps the order only
    /// when the time of the new rule is over too, and never one for the other yards.
    #[test]
    fn a_stuck_computer_keeps_no_order_of_the_old_rules() {
        for (above, available) in [(true, 8_000), (false, 500)] {
            let mut stuck = Stuck::new();
            let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
            // The programs wait all the time, but at first there is enough memory.
            stuck.waits = 30;
            assert_eq!(stuck.looks(&mut all, 30), []);
            stuck.computer[0] = available;
            assert_eq!(stuck.looks(&mut all, 3), []);
            // It grows, so nobody waits to see who does.
            stuck
                .slice
                .holds(0, if above { 3_000 } else { 1_500 }, 0, 0);
            if above {
                stuck.slice.holds(1, 2_800, 0, 0);
            }
            while stuck.slice.orders().is_empty() {
                assert_eq!(stuck.looks(&mut all, 1), []);
            }
            stuck.slice.holds(1, 900, 0, 0);
            stuck.computer[0] = 900;
            assert_eq!(stuck.looks(&mut all, 10), [], "{above}");
            if !above {
                stuck.computer[0] = 1_100;
                assert_eq!(stuck.looks(&mut all, 1), []);
            }
            let orders = stuck.slice.orders();
            assert_eq!(orders, [(stuck.slice.id(0), State::Void)], "{above}");
        }
    }

    /// Such an order is over at once when its yard has ended or is within its part again. It must not
    /// hold up the next one.
    #[test]
    fn an_order_for_a_yard_that_gave_back_does_not_wait_for_a_stuck_computer() {
        for gone in [true, false] {
            let mut stuck = Stuck::new();
            let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
            stuck.waits = 30;
            assert_eq!(stuck.looks(&mut all, 30), []);
            stuck.computer[0] = 500;
            assert_eq!(stuck.looks(&mut all, 3), []);
            stuck.slice.holds(0, 1_500, 0, 0);
            while stuck.slice.orders().is_empty() {
                assert_eq!(stuck.looks(&mut all, 1), []);
            }
            stuck.computer[0] = 900;
            if gone {
                stuck.slice.has_ended(0);
                all.remove(0);
            } else {
                stuck.slice.holds(0, 600, 0, 0);
            }
            assert_eq!(stuck.looks(&mut all, 6), [], "{gone}");
            let orders = stuck.slice.orders();
            assert_eq!(orders, [(stuck.slice.id(0), State::Void)], "{gone}");
            let ends = stuck.looks(&mut all, 22);
            assert_eq!(ends.len(), 1, "{gone}: {ends:?}");
            assert_eq!(ends[0].0, stuck.slice.id(1), "{gone}");
        }
    }

    /// All yards are within their parts, and the computer is stuck for long. Then one yard goes above.
    fn stuck_for_long() -> (Stuck, Vec<Watch>) {
        let mut stuck = Stuck::new();
        stuck.slice.holds(0, 700, 0, 0);
        stuck.slice.holds(1, 700, 0, 0);
        (stuck.computer, stuck.waits) = ([2_000, 3_000, 0], 100);
        let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
        assert_eq!(stuck.looks(&mut all, 40), []);
        (stuck, all)
    }

    #[test]
    fn a_computer_that_is_stuck_for_long_keeps_no_order_for_the_other_yards() {
        let (mut stuck, mut all) = stuck_for_long();
        stuck.slice.holds(0, 3_000, 0, 0);
        stuck.slice.holds(1, 2_800, 0, 0);
        assert_eq!(stuck.looks(&mut all, 1), []);
        let id = stuck.slice.id(0);
        assert_eq!(stuck.slice.orders(), [(id, State::Named)]);
        stuck.slice.holds(1, 700, 0, 0);
        assert_eq!(stuck.looks(&mut all, 1), []);
        assert_eq!(stuck.slice.orders(), [(id, State::Void)]);
        // The new rule ends it, after its own time and with its own cause.
        let ends = stuck.looks(&mut all, 30);
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!((ends[0].0, ends[0].1), (id, MemoryCause::ForComputer));
        assert!(ends[0].2 > 20, "{ends:?}");
    }

    #[test]
    fn a_stuck_computer_waits_for_what_an_end_by_the_kernel_gives_back() {
        for kernel in [true, false] {
            let (mut stuck, mut all) = stuck_for_long();
            stuck.slice.holds(0, 1_500, 0, 0);
            stuck.slice.kernel_acted(kernel.into());
            assert_eq!(stuck.looks(&mut all, 1), []);
            assert_eq!(stuck.slice.orders().is_empty(), kernel);
            assert_eq!(stuck.looks(&mut all, 10).len(), 1);
        }
    }

    /// A yard within its part never ends for this.
    #[test]
    fn a_stuck_computer_ends_no_yard_within_its_part() {
        let mut stuck = Stuck::new();
        stuck.slice.holds(0, 700, 0, 0);
        stuck.slice.holds(1, 700, 0, 0);
        let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
        (stuck.computer, stuck.waits) = ([1_000, 3_000, 0], 100);
        assert_eq!(stuck.looks(&mut all, 100), []);
        assert_eq!(stuck.slice.orders(), []);
    }

    /// Somebody copies a large file to a slow disk, and the programs wait for a moment.
    #[test]
    fn a_short_wait_for_a_slow_disk_ends_nobody() {
        let mut stuck = Stuck::new();
        let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
        assert_eq!(stuck.looks(&mut all, 30), []);
        stuck.waits = 100;
        // Each break begins the time anew: enough memory for one look, also so much that the watch looks
        // away, and a second with little waiting. That one yard grows does not make it shorter.
        for (enough, held) in [(2_000, 1_400), (4_000, 1_400), (2_000, 1_500)] {
            stuck.computer = [2_000, 1_500, 0];
            assert_eq!(stuck.looks(&mut all, 10), []);
            stuck.slice.holds(0, held, 0, 0);
            assert_eq!(stuck.looks(&mut all, 10), []);
            stuck.computer = [enough, 900, 0];
            assert_eq!(stuck.looks(&mut all, 1), []);
        }
        stuck.computer = [2_000, 1_500, 0];
        assert_eq!(stuck.looks(&mut all, 11), []);
        stuck.waits = 0;
        assert_eq!(stuck.looks(&mut all, 11), []);
        assert_eq!(stuck.slice.orders(), []);
        stuck.waits = 100;
        // It has waited for a fifth of the last second after two looks. Two seconds later somebody names
        // the yard, and its own next look ends it.
        let ends = stuck.looks(&mut all, 30);
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0].2, 23, "{ends:?}");
    }

    /// All supervisors stood still. What came before says nothing about now.
    #[test]
    fn a_pause_begins_the_time_of_a_stuck_computer_anew() {
        let mut stuck = Stuck::new();
        let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
        assert_eq!(stuck.looks(&mut all, 30), []);
        (stuck.computer, stuck.waits) = ([2_000, 1_500, 0], 100);
        assert_eq!(stuck.looks(&mut all, 10), []);
        stuck.slice.wait(2_500);
        stuck.total += 2_500_000;
        // One yard grows at once, so nobody waits to see who does.
        assert_eq!(stuck.looks(&mut all, 5), []);
        stuck.slice.holds(0, 1_500, 0, 0);
        assert_eq!(stuck.looks(&mut all, 15), []);
        assert_eq!(stuck.looks(&mut all, 5).len(), 1);
    }

    /// The largest yard has just started and has not seen it for long enough, so the others end it.
    #[test]
    fn a_yard_that_looks_for_a_shorter_time_is_ended_by_the_others() {
        let mut stuck = Stuck::new();
        let mut all: Vec<_> = (1..4).map(|i| stuck.slice.watch(i)).collect();
        assert_eq!(stuck.looks(&mut all, 30), []);
        (stuck.computer, stuck.waits) = ([2_000, 1_500, 0], 100);
        assert_eq!(stuck.looks(&mut all, 8), []);
        all.push(stuck.slice.watch(0));
        assert_eq!(stuck.looks(&mut all, 20), []);
        let wanted = (stuck.slice.id(0), State::Killed);
        assert_eq!(stuck.slice.orders(), [wanted]);
    }

    /// The data is still not written after the end, so only the waiting says whether it has helped. It is
    /// the waiting of a whole second.
    #[test]
    fn after_an_end_the_next_yard_ends_only_when_the_programs_still_wait() {
        for (then, count) in [(0, 1), (100, 2)] {
            let mut stuck = Stuck::new();
            let mut all: Vec<_> = (0..4).map(|i| stuck.slice.watch(i)).collect();
            (stuck.computer, stuck.waits) = ([2_000, 3_000, 0], 100);
            let first = stuck.looks(&mut all, 32);
            assert_eq!(first.len(), 1, "{first:?}");
            assert_eq!(first[0].0, stuck.slice.id(0));
            stuck.waits = then;
            assert_eq!(stuck.looks(&mut all, 20), []);
            stuck.looks(&mut all, 30);
            let orders = stuck.slice.orders();
            assert_eq!(orders.len(), count, "{then}: {orders:?}");
        }
    }

    #[test]
    fn a_number_that_cannot_be_read_chooses_nobody() {
        let slice = Slice::with(3, 2600);
        let stat = slice.unit(2).join("main/memory.stat");
        let good = fs::read(&stat).unwrap();
        fs::write(&stat, "anon 1\n").unwrap();
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 40);
        assert_eq!(slice.orders(), []);
        // The control.
        fs::write(&stat, good).unwrap();
        slice.looks(&mut all, 22);
        assert_eq!(slice.orders().len(), 1);
    }

    /// After half a second without numbers nobody knows any more who grew.
    #[test]
    fn a_time_without_numbers_is_a_pause() {
        let slice = Slice::with(3, 2200);
        let mut all = [slice.watch(0)];
        slice.looks(&mut all, 30);
        let stat = slice.unit(2).join("main/memory.stat");
        fs::write(&stat, "anon 1\n").unwrap();
        slice.looks(&mut all, 10);
        (0..3).for_each(|i| slice.holds(i, 2400, 0, 0));
        slice.looks(&mut all, 20);
        assert_eq!(slice.orders(), []);
        slice.looks(&mut all, 1);
        assert_eq!(slice.orders().len(), 1);
    }

    /// Ten at once, with yards that are nearly equal, so each has somebody else in mind.
    #[test]
    fn of_ten_that_write_at_once_exactly_one_succeeds() {
        let slice = Slice::new();
        let file = open_orders(&slice.path("orders")).unwrap();
        let all: Vec<_> = (0..10).map(|_| Orders::map(&file).unwrap()).collect();
        let barrier = Arc::new(Barrier::new(10));
        const ROUNDS: usize = 3 * PLACES;
        let threads: Vec<_> = (0..10)
            .zip(all)
            .map(|(yard, orders)| {
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let round = |_| {
                        let (_, place) = orders.last();
                        // Everybody has found the place, and nobody has written.
                        barrier.wait();
                        let won = orders.name(place, yard, Why::Yards);
                        barrier.wait();
                        won
                    };
                    (0..ROUNDS).map(round).collect::<Vec<_>>()
                })
            })
            .collect();
        let won: Vec<_> = threads.into_iter().map(|one| one.join().unwrap()).collect();
        for round in 0..ROUNDS {
            assert_eq!(won.iter().filter(|won| won[round]).count(), 1, "{round}");
        }
    }

    #[test]
    fn an_order_changes_only_once_and_the_ring_goes_on() {
        let slice = Slice::new();
        let file = open_orders(&slice.path("orders")).unwrap();
        let (one, two) = (Orders::map(&file).unwrap(), Orders::map(&file).unwrap());
        let (none, first) = one.last();
        assert_eq!(none, None);
        assert!(one.name(first, 7, Why::Yards));
        let order = two.last().0.unwrap();
        assert_eq!(
            (order.number, order.yard, order.state),
            (1, 7, State::Named)
        );
        // Another one wrote this number after the look for the last one, and before the look at
        // the place.
        let was = order.word();
        assert!(!two.name(Place { was, ..first }, 8, Why::Yards));
        assert_eq!(two.settle(order, State::Void), Some(State::Void));
        assert_eq!(one.settle(order, State::Taken), Some(State::Void));
        assert!(!one.has_taken(7));
        for _ in 0..2 * PLACES {
            assert!(two.name(two.last().1, u32::MAX, Why::Yards));
        }
        // Whoever stood still for a whole round finds another number in the place.
        assert!(!one.name(first, 7, Why::Yards));
        assert_eq!(one.settle(order, State::Taken), None);
        let last = one.last().0.unwrap();
        assert_eq!(one.settle(last, State::Taken), Some(State::Taken));
        assert_eq!(two.settle(last, State::Void), Some(State::Taken));
        assert!(two.has_taken(u32::MAX) && !two.has_taken(7));
    }

    #[test]
    fn the_file_stays_while_an_ended_yard_may_still_read_it() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let path = dir.path().join("orders");
        prepare_with(&path, false, true).unwrap();
        let ino = || fs::metadata(&path).unwrap().ino();
        let first = ino();
        let old = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert!(old.name(old.last().1, 7, Why::Yards));
        old.settle(old.last().0.unwrap(), State::Taken);
        prepare_with(&path, false, true).unwrap();
        assert_eq!(ino(), first);
        let kept = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert_eq!(kept.taken_cause(7), Some(MemoryCause::ForOtherYards));
        // A file that is not the one Sandyard made is made anew.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        prepare_with(&path, false, true).unwrap();
        assert_ne!(ino(), first);
        let new = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert_eq!(new.last().0, None);
        // The control: without such a yard the order goes.
        assert!(new.name(new.last().1, 7, Why::Yards));
        prepare_with(&path, false, false).unwrap();
        let new = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert_eq!(new.last().0, None);
    }

    #[test]
    fn the_file_is_new_for_the_first_yard_and_never_beside_running_ones() {
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = tempfile::tempdir_in(target).unwrap();
        let path = dir.path().join("orders");
        let refusal = prepare_at(&path, true).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced);
        assert!(refusal.hint.unwrap().contains("End all running yards"));
        assert!(!path.exists());
        prepare_at(&path, false).unwrap();
        let ino = || fs::metadata(&path).unwrap().ino();
        let first = ino();
        // Its room is there, so a full folder cannot stop an order.
        assert!(fs::metadata(&path).unwrap().blocks() * 512 >= BYTES as u64);
        let old = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert!(old.name(old.last().1, 7, Why::Yards));
        prepare_at(&path, true).unwrap();
        assert_eq!(ino(), first);
        // Nobody has it, so an old order ends nobody who comes later.
        prepare_at(&path, false).unwrap();
        let new = Orders::map(&open_orders(&path).unwrap()).unwrap();
        assert_eq!(new.last().0, None);
        // No room for a new one: a folder in its place that cannot go away.
        let place = path.with_extension("new");
        fs::create_dir(&place).unwrap();
        prepare_at(&path, false).unwrap();
        fs::remove_dir(&place).unwrap();
        // Another file, which others could write, or a link to a good one.
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o666);
        prepare_at(&path, true).unwrap_err();
        mode(0o600);
        prepare_at(&path, true).unwrap();
        fs::rename(&path, dir.path().join("other")).unwrap();
        std::os::unix::fs::symlink("other", &path).unwrap();
        prepare_at(&path, true).unwrap_err();
        prepare_at(&path, false).unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert!(dir.path().join("other").exists());
    }

    #[test]
    fn the_watching_thread_looks_about_ten_times_a_second() {
        use std::sync::atomic::AtomicBool;
        // Plain files of a slice whose yards stay within their parts while the computer is low on
        // memory, so every look reads the files and reaches `Step::Short`, and nobody ends.
        let slice = Slice::with(2, 700);
        slice.computer(511);
        let began = Instant::now();
        let clock = Box::new(move || began.elapsed().as_millis() as u64);
        let mut watch = Watch::new(
            &slice.path("slice"),
            &slice.unit(0),
            &slice.path("meminfo"),
            &open_orders(&slice.path("orders")).unwrap(),
            None,
            clock,
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let saw_short = Arc::new(AtomicBool::new(false));
        let saw_short_thread = Arc::clone(&saw_short);
        watch.at = Box::new(move |step| {
            match step {
                Step::Look => {
                    let _ = tx.send(Instant::now());
                }
                Step::Short => saw_short_thread.store(true, SeqCst),
                _ => (),
            }
            true
        });
        let guard = spawn(watch, None, Box::new(|_, _| ())).unwrap();
        // Start after the first look so thread startup does not skew the cadence. The total lower
        // bound proves the loop waits on `LOOK`; checking the shortest of 8 gaps (< 400 ms) stays
        // steady under heavy host load while catching a loop that looks twice a second (500 ms).
        let first = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let mut prev = first;
        let mut shortest = Duration::MAX;
        for _ in 0..8 {
            let next = rx.recv_timeout(Duration::from_secs(30)).unwrap();
            shortest = shortest.min(next.duration_since(prev));
            prev = next;
        }
        drop(guard);
        let took = prev.duration_since(first);
        assert!(
            saw_short.load(SeqCst),
            "the watching thread did not read the files through a shortage"
        );
        assert!(
            took >= Duration::from_millis(750),
            "8 intervals took {took:?}"
        );
        assert!(
            shortest < Duration::from_millis(400),
            "shortest of 8 intervals was {shortest:?}"
        );
        assert!(
            include_str!("../docs/limits.md")
                .contains("faster than the yards look at it (ten times a second)")
        );
        assert_eq!(LOOK, Duration::from_millis(100));
    }

    /// The files `memory.pressure` as the kernel writes them, about every two seconds. Of four yards,
    /// number 0 needs nothing.
    struct Waiting<'a> {
        slice: &'a Slice,
        /// How much the programs wait: of all yards together, and of the group that the guard watches.
        now: [f64; 2],
        /// The same after one end, after two and so on. After that nobody waits.
        rest: &'a [f64],
        /// So long a yard lives after it was told to end, in milliseconds.
        dies: u64,
        /// This yard never ends, whatever anybody does.
        hangs: Option<usize>,
        ended: Vec<(u32, u64)>,
        gone: Vec<usize>,
        /// The supervisor of yard number 1 stands still at these looks.
        stands_still: Looks,
        /// Pages that Linux searches in each look: in the yards 1, 2 and 3, and outside.
        searches: [u64; 4],
        searched: [u64; 4],
        /// The programs of the yards 1, 2 and 3 wait for so much of the time in which all yards wait.
        own: [f64; 3],
        own_total: [u64; 3],
        average: [f64; 2],
        /// How long all of them waited, in microseconds.
        total: [u64; 2],
        /// The kernel works out the average so much later than after two seconds, in milliseconds.
        late: &'a [u64],
        updated: u64,
        updates: usize,
        guard: Guarding,
        /// Since when the guard sees too much, and whether it has acted.
        since: Option<u64>,
        guard_acted: bool,
    }

    /// Whether something happens at this look.
    type Looks = fn(u64) -> bool;

    const LINE: f64 = 50.0;

    impl<'a> Waiting<'a> {
        /// The loaded yard is number 1.
        fn new(slice: &'a Slice, yards: f64, user: f64) -> Self {
            let mut waiting = Self {
                slice,
                now: [yards, user],
                rest: &[],
                dies: 0,
                hangs: None,
                ended: Vec::new(),
                gone: Vec::new(),
                stands_still: |_| false,
                searches: [900, 0, 0, 0],
                // What was before does not count.
                searched: [5, 70_000, 9, 900_000],
                own: [1.0; 3],
                own_total: [3, 40_000_000, 7],
                average: [0.0; 2],
                total: [70, 900],
                late: &[0],
                updated: slice.clock.load(SeqCst),
                updates: 0,
                guard: Guarding {
                    group: slice.dir.path().to_owned(),
                    line: LINE,
                    acts_ms: 20_000,
                },
                since: None,
                guard_acted: false,
            };
            waiting.write();
            waiting
        }

        fn write(&mut self) {
            for (file, average, total) in [
                ("slice/memory.pressure", self.average[0], self.total[0]),
                ("memory.pressure", self.average[1], self.total[1]),
            ] {
                let text = format!(
                    "some avg10=99.00 avg60=9.00 avg300=1.00 total=7\nfull avg10={average:.2} avg60=1.00 avg300=0.00 total={total}\n"
                );
                self.slice.write(file, &text);
            }
            for i in 1..4 {
                let file = self.slice.unit(i).join("main/memory.stat");
                let stat = fs::read_to_string(&file).unwrap();
                let (rest, _) = stat.split_once("pgscan ").unwrap();
                put(&file, &format!("{rest}pgscan {}\n", self.searched[i - 1]));
                // Only the first line counts here, and only the end of it.
                let text = format!(
                    "some avg10=99.00 avg60=9.00 avg300=1.00 total={}\nfull avg10=99.00 avg60=1.00 avg300=0.00 total=7\n",
                    self.own_total[i - 1]
                );
                put(&file.with_file_name("memory.pressure"), &text);
            }
            let stat = |n| format!("anon 1\npgscan_kswapd 0\npgscan {n}\npgsteal 3\n");
            let yards: u64 = self.searched[..3].iter().sum();
            self.slice.write("slice/memory.stat", &stat(yards));
            self.slice
                .write("memory.stat", &stat(yards + self.searched[3]));
        }

        fn watches(&self) -> Vec<Watch> {
            let watch = |i| {
                let mut watch = self.slice.watch(i);
                watch.guarded = vec![Guarded::open(&self.guard).unwrap()];
                watch
            };
            (0..4).map(watch).collect()
        }

        /// So many milliseconds go by without a look of anybody.
        fn wait(&mut self, ms: u64) {
            self.slice.wait(ms);
            for (i, (searched, more)) in self.searched.iter_mut().zip(self.searches).enumerate() {
                if !self.gone.contains(&(i + 1)) {
                    *searched += more * ms / 100;
                }
            }
            for (total, now) in self.total.iter_mut().zip(self.now) {
                *total += (now * 10.0) as u64 * ms;
            }
            for (total, share) in self.own_total.iter_mut().zip(self.own) {
                *total += (share * self.now[0] * 10.0) as u64 * ms;
            }
            let now = self.slice.clock.load(SeqCst);
            let after = now - self.updated;
            if after >= STANDS_MS + self.late[self.updates % self.late.len()] {
                (self.updated, self.updates) = (now, self.updates + 1);
                let left = (-(after as f64) / AVERAGE_MS).exp();
                for (average, now) in self.average.iter_mut().zip(self.now) {
                    *average = *average * left + now * (1.0 - left);
                }
            }
            self.write();
            for i in 0..4 {
                let id = self.slice.id(i);
                let told = self.ended.iter().find(|(yard, _)| *yard == id);
                let dead = told.is_some_and(|(_, at)| at + self.dies <= now);
                let hangs = self.hangs == Some(i);
                if (dead || self.slice.killed(i)) && !hangs && !self.gone.contains(&i) {
                    self.gone.push(i);
                    self.slice.has_ended(i);
                    let rest = self.rest.get(self.gone.len() - 1).copied();
                    self.now = [rest.unwrap_or(0.0); 2];
                }
            }
            self.since = match self.average[1] > self.guard.line {
                true => self.since.or(Some(now)),
                false => None,
            };
            self.guard_acted |= self
                .since
                .is_some_and(|since| now - since >= self.guard.acts_ms);
        }

        /// So many looks. Returns who was told to end, why, and after how many looks.
        fn looks(&mut self, watches: &mut [Watch], times: u64) -> Vec<(u32, MemoryCause, u64)> {
            let mut ends = Vec::new();
            for n in 0..times {
                self.wait(100);
                for (i, watch) in watches.iter_mut().enumerate() {
                    let ended = self.ended.iter().any(|(yard, _)| *yard == watch.own);
                    if ended || self.gone.contains(&i) || i == 1 && (self.stands_still)(n) {
                        continue;
                    }
                    if let Some(cause) = watch.look() {
                        ends.push((watch.own, cause, n));
                        self.ended.push((watch.own, self.slice.clock.load(SeqCst)));
                    }
                }
            }
            ends
        }
    }

    #[test]
    fn exactly_the_yard_that_needs_most_ends_before_the_guard_acts() {
        for share in [52.0, 55.0, 60.0, 70.0, 80.0, 92.0, 100.0] {
            // All are within their parts.
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, share, share);
            waiting.late = &[250, 0, 300, 100];
            let mut all = waiting.watches();
            let ends = waiting.looks(&mut all, 500);
            let [(yard, cause, _)] = ends[..] else {
                panic!("{share}: {ends:?}");
            };
            assert_eq!(yard, slice.id(1), "{share}");
            assert_eq!(cause, MemoryCause::BeforeMemoryGuard);
            assert!(!waiting.guard_acted, "{share}: {ends:?}");
            assert_eq!(slice.orders(), [(slice.id(1), State::Taken)], "{share}");
        }
    }

    #[test]
    fn nobody_ends_while_the_guard_would_not_act() {
        // How much they wait, for how many looks, and how much after that.
        for (share, times, then) in [
            (52.0, 350, 0.0),
            (70.0, 200, 0.0),
            (92.0, 150, 0.0),
            (100.0, 140, 0.0),
            // When a yard would end the average is still above the line, and falls by itself.
            (60.0, 250, 35.0),
            (66.0, 210, 30.0),
            (75.0, 180, 25.0),
            (49.0, 500, 0.0),
        ] {
            for late in [&[0][..], &[250, 0, 300, 100]] {
                let slice = Slice::with(4, 700);
                let mut waiting = Waiting::new(&slice, share, share);
                waiting.late = late;
                let mut all = waiting.watches();
                let mut ends = waiting.looks(&mut all, times);
                waiting.now = [then; 2];
                ends.extend(waiting.looks(&mut all, 200));
                assert_eq!(ends, [], "{share} for {times} looks");
                assert_eq!(slice.orders(), []);
                assert!(!waiting.guard_acted, "{share} for {times} looks");
            }
        }
    }

    /// In a real build the programs wait too long only for a moment. So nobody ends sooner than the
    /// time of the guard asks for, which its owner can set.
    #[test]
    fn the_time_and_the_limit_of_the_guard_say_when_a_yard_ends() {
        for (acts_ms, line, needy, after) in [
            (20_000, 50.0, 1, 90),
            (20_000, 50.0, 2, 70),
            (20_000, 50.0, 3, 50),
            (30_000, 60.0, 1, 209),
            (4_000, 50.0, 1, 9),
        ] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 90.0, 90.0);
            (waiting.guard.acts_ms, waiting.guard.line) = (acts_ms, line);
            waiting.average = [90.0; 2];
            waiting.searches[..needy].copy_from_slice(&[900, 899, 898][..needy]);
            let mut all = waiting.watches();
            let ends = waiting.looks(&mut all, 250);
            assert_eq!(ends.len(), 1, "{acts_ms} {needy}: {ends:?}");
            assert_eq!(ends[0].0, slice.id(1));
            let took = ends[0].2;
            assert!(
                (after..after + 4).contains(&took),
                "{acts_ms} {needy}: {took}"
            );
            assert_eq!(waiting.guard_acted, acts_ms == 4_000, "{acts_ms} {needy}");
        }
    }

    /// A new supervisor starts every 200 ms while the average is already high.
    /// Distinguish a late decision from an average that takes too long to fall.
    #[test]
    fn short_guard_deadlines_during_successive_starts() {
        for acts_ms in [500, 1_500, 4_000, 8_000] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 90.0, 90.0);
            waiting.guard.acts_ms = acts_ms;
            waiting.average = [90.0; 2];
            let mut all = Vec::new();
            let mut ends = Vec::new();
            for tick in 0..100 {
                if tick < 8 && tick % 2 == 0 {
                    let mut next = slice.watch(all.len());
                    next.learn(std::slice::from_ref(&waiting.guard));
                    all.push(next);
                }
                for (id, cause, _) in waiting.looks(&mut all, 1) {
                    let elapsed = slice.clock.load(SeqCst) - waiting.since.unwrap();
                    ends.push((id, cause, elapsed, waiting.guard_acted));
                }
            }
            // The first watcher needs a second of history. The target began 200 ms later.
            let cause = MemoryCause::BeforeMemoryGuard;
            assert_eq!(
                ends,
                [(slice.id(1), cause, 1_200, acts_ms == 500)],
                "{acts_ms}"
            );
            assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
            assert_eq!(waiting.gone, [1]);
            assert_eq!(waiting.guard_acted, acts_ms < 8_000, "{acts_ms}");
        }
    }

    #[test]
    fn no_yard_ends_when_other_programs_wait_or_no_guard_is_there() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 30.0, 95.0);
        let mut all = waiting.watches();
        assert_eq!(waiting.looks(&mut all, 400), []);
        assert!(waiting.guard_acted, "the test makes the guard act");
        drop(all);

        let mut waiting = Waiting::new(&slice, 95.0, 95.0);
        let mut all: Vec<_> = (0..4).map(|i| slice.watch(i)).collect();
        assert_eq!(waiting.looks(&mut all, 400), []);
        assert_eq!(slice.orders(), []);
    }

    /// A program outside takes the memory of the computer. Then the programs in the yards wait too, but
    /// the end of a yard would not help, and the guard of the system ends that program.
    #[test]
    fn no_yard_ends_when_linux_searches_more_outside_the_yards() {
        for (searches, ends) in [
            ([900, 0, 0, 0], 1),
            ([900, 300, 0, 800], 1),
            // Together they search more.
            ([900, 850, 0, 1000], 1),
            ([900, 850, 0, 1900], 0),
            ([0, 0, 0, 900], 0),
            ([0, 0, 0, 0], 0),
        ] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 80.0, 80.0);
            waiting.searches = searches;
            let mut all = waiting.watches();
            assert_eq!(waiting.looks(&mut all, 400).len(), ends, "{searches:?}");
            assert_eq!(slice.orders().len(), ends, "{searches:?}");
            assert_eq!(waiting.guard_acted, ends == 0, "{searches:?}");
        }
    }

    /// All supervisors stand still, as they also need memory. The guard and the kernel count on.
    #[test]
    fn a_pause_of_all_supervisors_costs_no_time() {
        for meanwhile in [100.0, 90.0, 55.0, 30.0, 0.0] {
            for (begins, pause) in [(40, 2_600), (40, 5_000), (88, 2_600), (60, 5_000)] {
                let what = format!("{meanwhile} {begins} {pause}");
                let slice = Slice::with(4, 700);
                let mut waiting = Waiting::new(&slice, 90.0, 90.0);
                waiting.average = [90.0; 2];
                let mut all = waiting.watches();
                assert_eq!(waiting.looks(&mut all, begins), [], "{what}");
                waiting.now = [meanwhile; 2];
                waiting.wait(pause);
                let ends = waiting.looks(&mut all, 1);
                // With 30 percent so late the average would only just fall in time.
                if meanwhile == 0.0 || meanwhile == 30.0 && begins < 88 {
                    assert_eq!(ends, [], "{what}: they did not wait much");
                }
                waiting.now = if ends.is_empty() {
                    [90.0; 2]
                } else {
                    waiting.now
                };
                let more = waiting.looks(&mut all, 200);
                assert_eq!(ends.len() + more.len(), 1, "{what}: {ends:?} {more:?}");
                assert!(!waiting.guard_acted, "{what}");
            }
        }
    }

    /// The supervisor of the chosen yard has not seen how long they wait, or it looks too rarely. It
    /// must not refuse what the others know, and alone it still has to do it itself.
    #[test]
    fn a_supervisor_that_stands_still_or_begins_late_does_not_hold_the_end_up() {
        let mut cases: Vec<(Looks, bool)> = vec![
            (|n| n < 60, false),
            (|n| n % 6 != 5, true),
            (|n| n % 7 != 0, true),
            (|n| n % 8 != 3, true),
            (|n| n % 12 != 7, true),
        ];
        // One pause of 2.1 and one of 4 seconds, wherever it begins.
        cases.extend(
            [
                (|n| (10..31).contains(&n)) as Looks,
                |n| (40..61).contains(&n),
                |n| (70..91).contains(&n),
                |n| (85..106).contains(&n),
                |n| (60..100).contains(&n),
            ]
            .map(|pause| (pause, true)),
        );
        for (i, (stands_still, alone)) in cases.into_iter().enumerate() {
            for alone in [false, true].into_iter().filter(|one| alone || !one) {
                let slice = Slice::with(4, 700);
                let mut waiting = Waiting::new(&slice, 100.0, 100.0);
                (waiting.average, waiting.stands_still) = ([90.0; 2], stands_still);
                let mut all = waiting.watches();
                if alone {
                    // The supervisors of the others have died.
                    (all[0].guarded, all[2].guarded, all[3].guarded) = (vec![], vec![], vec![]);
                    waiting.stands_still = stands_still;
                }
                waiting.looks(&mut all, 250);
                let orders = slice.orders();
                assert_eq!(orders.len(), 1, "{i} {alone}: {orders:?}");
                assert_eq!(orders[0].0, slice.id(1), "{i} {alone}");
                assert_ne!(orders[0].1, State::Void, "{i} {alone}");
                assert!(!waiting.guard_acted, "{i} {alone}");
            }
        }
    }

    /// One supervisor stands still while the programs stop waiting and begin again. The time of the guard
    /// began anew with them, so nobody has to end.
    #[test]
    fn a_break_during_a_pause_does_not_count() {
        let pauses: [(Looks, _); 4] = [
            (|n| (119..240).contains(&n), [120, 80, 90]),
            (|n| (149..240).contains(&n), [150, 80, 80]),
            // Also when it stood still long before and after the break.
            (|n| (100..300).contains(&n), [140, 80, 90]),
            (|n| n < 5 || (60..290).contains(&n), [130, 90, 120]),
        ];
        for (i, (stands_still, [waits, breaks, again])) in pauses.into_iter().enumerate() {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            let mut all = waiting.watches();
            let mut n = 0;
            for (share, times) in [(100.0, waits), (0.0, breaks), (100.0, again), (0.0, 200)] {
                waiting.now = [share; 2];
                for _ in 0..times {
                    waiting.stands_still = if stands_still(n) { |_| true } else { |_| false };
                    assert_eq!(waiting.looks(&mut all, 1), [], "{i}: look {n}");
                    n += 1;
                }
            }
            assert_eq!(slice.orders(), [], "{i}");
            assert!(!waiting.guard_acted, "{i}");
        }
    }

    #[test]
    fn a_higher_pressure_line_counts_only_time_above_that_line() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        let mut watch = waiting.watches().remove(1);
        waiting.average = [55.0; 2];
        waiting.write();
        let start = slice.clock.load(SeqCst);
        watch.look_at_the_guard(start);
        assert_eq!(watch.guarded[0].since, Some(start));
        slice.wait(12_000);
        let now = slice.clock.load(SeqCst);
        waiting.total = [12_000_000; 2];
        waiting.write();
        watch.look_at_the_guard(now);
        assert_eq!(watch.guarded[0].since, Some(start));

        // Just as the answer comes, the average rises above the new line too.
        let higher = Guarding {
            line: 60.0,
            ..waiting.guard.clone()
        };
        waiting.average = [65.0; 2];
        waiting.searched[0] += 100;
        waiting.write();
        watch.learn(std::slice::from_ref(&higher));
        watch.look_at_the_guard(now);
        assert_eq!(watch.guarded[0].since, Some(now));
        assert_eq!(watch.guarded[0].near(now, 1, 100.0), Near::NotYet);
        let pages = watch.guarded[0].searched_before.unwrap();
        assert_eq!(pages.0, waiting.searched.iter().take(3).sum::<u64>());

        // The same answer leaves the clock and the start of the page count alone.
        slice.wait(100);
        waiting.searched[0] += 100;
        waiting.write();
        watch.learn(&[higher]);
        watch.look_at_the_guard(now + 100);
        assert_eq!(watch.guarded[0].since, Some(now));
        assert_eq!(watch.guarded[0].searched_before, Some(pages));
    }

    /// All supervisors start with the assumed 50% line. By the time the guard answers,
    /// its own clock has already been running for six seconds.
    #[test]
    fn a_late_answer_above_the_assumed_line_keeps_time_the_guard_has_counted() {
        let slice = Slice::below("user@7.service").and(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.guard.line = 60.0;
        waiting.guard.acts_ms = 30_000;
        let mut all: Vec<_> = (0..4).map(|i| slice.watch(i)).collect();
        assert_eq!(waiting.looks(&mut all, 160), []);
        assert_eq!(slice.clock.load(SeqCst) - waiting.since.unwrap(), 6_000);
        for watch in &mut all {
            assert_eq!(watch.guarded[0].line, LINE);
            assert!(watch.guarded[0].waits > waiting.guard.line);
            watch.learn(std::slice::from_ref(&waiting.guard));
        }
        // Keep looking past the deadline. The average needs time to fall after the end.
        let ends = waiting.looks(&mut all, 300);
        assert!(!waiting.guard_acted, "{ends:?}");
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0].0, slice.id(1));
        assert_eq!(ends[0].1, MemoryCause::BeforeMemoryGuard);
        assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
    }

    /// Nobody can say what the guard does, or not yet.
    #[test]
    fn without_an_answer_of_the_guard_the_strictest_settings_count_from_the_first_look() {
        {
            let slice = Slice::below("user@7.service").and(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            let mut all: Vec<_> = (0..4).map(|i| slice.watch(i)).collect();
            let ends = waiting.looks(&mut all, 300);
            assert_eq!(ends.len(), 1, "{ends:?}");
            assert!(!waiting.guard_acted);
        }

        // The answer comes while they wait: that there is none, a longer time, or the same.
        for (answer, after) in [
            (None, 0),
            (Some((50.0, 30_000)), 265),
            (Some((50.0, 20_000)), 165),
        ] {
            let slice = Slice::below("user@7.service").and(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            let mut all: Vec<_> = (0..4).map(|i| slice.watch(i)).collect();
            assert_eq!(waiting.looks(&mut all, 140), []);
            let guards = answer.map(|(line, acts_ms)| Guarding {
                line,
                acts_ms,
                ..waiting.guard.clone()
            });
            for watch in &mut all {
                watch.learn(guards.as_slice());
            }
            let ends = waiting.looks(&mut all, 200);
            match (guards, &ends[..]) {
                (None, []) => (),
                (Some(_), [end]) => assert!(
                    (after..after + 8).contains(&(end.2 + 140)),
                    "{after}: {ends:?}"
                ),
                wrong => panic!("{wrong:?}"),
            }
        }
    }

    #[test]
    fn who_gets_no_answer_of_the_guard_asks_again_and_says_so_once() {
        for answers in [1, 3, 4] {
            let (asked, noted) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let (count, notes) = (Arc::clone(&asked), Arc::clone(&noted));
            let ask = move || match count.fetch_add(1, SeqCst) + 1 {
                n if n < answers => Err(problem("No answer.")),
                _ => Ok(Vec::new()),
            };
            let note = move |line: &str| {
                assert!(line.contains("(No answer.)"), "{line}");
                notes.fetch_add(1, SeqCst);
            };
            let answer = ask_for_the_guard(ask, Duration::ZERO, note).unwrap();
            // Without an answer the other side is gone, and the watch keeps what it assumes.
            assert_eq!(answer.recv().ok(), (answers < 4).then(Vec::new));
            assert_eq!(asked.load(SeqCst), answers.min(3));
            while Arc::strong_count(&noted) > 1 {
                thread::yield_now();
            }
            assert_eq!(noted.load(SeqCst), u64::from(answers == 4));
        }
    }

    #[test]
    fn a_failed_first_pressure_read_does_not_leave_an_order_open() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        let file = slice.path("slice/memory.pressure");
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        let mut all = waiting.watches();
        assert!(all.iter().all(|watch| watch.pressure.is_none()));
        fs::remove_dir(&file).unwrap();
        waiting.write();

        // Only the new watcher looks until it names a yard. Then it goes away.
        let mut other = waiting.watches();
        for _ in 0..200 {
            assert_eq!(waiting.looks(&mut other[..1], 1), []);
            if !slice.orders().is_empty() {
                break;
            }
        }
        drop(other);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        waiting.now = [0.0; 2];
        waiting.average = [0.0; 2];
        assert_eq!(waiting.looks(&mut all, 12), []);
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        assert!(waiting.gone.is_empty());
    }

    #[test]
    fn a_number_of_the_guard_that_cannot_be_read_ends_nobody() {
        for file in [
            "memory.stat",
            "memory.pressure",
            "slice/memory.stat",
            "slice/memory.pressure",
        ] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 80.0, 80.0);
            let mut all = waiting.watches();
            let other = File::open(slice.path("meminfo")).unwrap();
            for watch in &mut all {
                let other = other.try_clone().unwrap();
                match file {
                    "memory.stat" => watch.guarded[0].stat = other,
                    "memory.pressure" => watch.guarded[0].pressure = other,
                    "slice/memory.stat" => watch.stat = Some(other),
                    _ => watch.pressure = Some(other),
                }
            }
            assert_eq!(waiting.looks(&mut all, 400), [], "{file}");
            assert_eq!(slice.orders(), [], "{file}");
        }
    }

    /// Without the number of one yard nobody can say that it does not wait.
    #[test]
    fn a_yard_whose_own_number_cannot_be_read_can_still_end() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 80.0, 80.0);
        waiting.own = [0.0; 3];
        let mut all = waiting.watches();
        assert_eq!(waiting.looks(&mut all, 185), []);
        for watch in &mut all {
            let other = File::open(slice.path("meminfo")).unwrap();
            let mut groups = watch.groups.iter_mut().flatten();
            groups
                .find(|group| group.id == slice.id(1))
                .unwrap()
                .pressure = Some(other);
        }
        let ends = waiting.looks(&mut all, 300);
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0].0, slice.id(1));
        assert!(!waiting.guard_acted);
    }

    /// Several builds at once, and each of them alone would be enough for the guard.
    #[test]
    fn two_or_three_loaded_yards_end_in_time() {
        for (loaded, rest) in [
            (
                2,
                [[52.0; 2], [60.0; 2], [75.0; 2], [100.0; 2]].map(|rest| rest[..1].to_vec()),
            ),
            (
                3,
                [[52.0; 2], [60.0; 2], [75.0; 2], [100.0; 2]].map(|rest| rest.to_vec()),
            ),
        ] {
            for rest in &rest {
                for share in [60.0, 75.0, 100.0] {
                    for (dies, begins) in [(0, 0.0), (500, 0.0), (1_000, 0.0), (1_000, share)] {
                        let what = format!("{loaded} {share} {rest:?} {dies} {begins}");
                        let slice = Slice::with(4, 700);
                        let mut waiting = Waiting::new(&slice, share, share);
                        (waiting.rest, waiting.dies) = (rest, dies);
                        waiting.average = [begins; 2];
                        waiting.searches = [900, 850, if loaded == 3 { 300 } else { 0 }, 100];
                        let mut all = waiting.watches();
                        let ends = waiting.looks(&mut all, 400);
                        assert!(!waiting.guard_acted, "{what}: {ends:?}");
                        assert_eq!(ends.len(), loaded, "{what}: {ends:?}");
                        assert_eq!(slice.orders().len(), loaded, "{what}");
                        assert!(!slice.killed(0) && ends.iter().all(|end| end.0 != slice.id(0)));
                    }
                }
            }
        }
    }

    #[test]
    fn a_second_yard_ends_only_when_the_first_end_did_not_help() {
        for (still, count) in [(0.0, 1), (10.0, 1), (25.0, 1), (60.0, 2), (100.0, 2)] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 75.0, 75.0);
            let rest = [still];
            (waiting.rest, waiting.searches) = (&rest, [900, 850, 0, 1500]);
            let mut all = waiting.watches();
            let ends = waiting.looks(&mut all, 400);
            assert_eq!(ends.len(), count, "{still}: {ends:?}");
            assert_eq!(ends[0].0, slice.id(1), "{still}");
            assert_eq!(slice.orders().len(), count, "{still}");
            assert!(!waiting.guard_acted, "{still}: {ends:?}");
            if let [first, second] = ends[..] {
                assert!(second.2 - first.2 >= SHOWS_MS / 100, "{ends:?}");
            }
        }
    }

    /// Linux searches most in a yard that only reads many files. Its programs hardly wait, so it is not
    /// the cause, and the loaded yard has its whole time.
    #[test]
    fn a_yard_that_only_reads_many_files_does_not_end() {
        for (own, ended) in [([1.0, 0.05, 0.0], 1), ([0.05, 1.0, 1.0], 2)] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            waiting.average = [90.0; 2];
            (waiting.searches, waiting.own) = ([900, 5_000, 0, 0], own);
            if ended == 2 {
                waiting.searches = [5_000, 900, 0, 0];
            }
            let mut all = waiting.watches();
            let ends = waiting.looks(&mut all, 400);
            let [(yard, _, look)] = ends[..] else {
                panic!("{own:?}: {ends:?}");
            };
            assert_eq!(yard, slice.id(ended), "{own:?}");
            assert!((90..94).contains(&look), "{own:?}: {look}");
            assert_eq!(slice.orders().len(), 1, "{own:?}");
            assert!(!waiting.guard_acted, "{own:?}");
        }
    }

    /// After the first end the second yard no longer waits itself, although Linux has searched it. What
    /// still waits then is outside the yards, also when the time for the last step comes.
    #[test]
    fn a_second_yard_that_waited_only_because_of_the_first_one_stays() {
        for (own, yards, count) in [(0.0, 0.0, 1), (1.0, 40.0, 2)] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            waiting.average = [90.0; 2];
            (waiting.rest, waiting.searches) = (&[40.0], [900, 100, 0, 0]);
            let mut all = waiting.watches();
            let mut ends = waiting.looks(&mut all, 75);
            assert_eq!(ends.len(), 1, "{ends:?}");
            waiting.own[1] = own;
            waiting.now = [yards, 40.0];
            // The rest ends by itself.
            ends.extend(waiting.looks(&mut all, 35));
            waiting.now = [0.0; 2];
            ends.extend(waiting.looks(&mut all, 200));
            assert_eq!(ends.len(), count, "{own}: {ends:?}");
            assert_eq!(slice.orders().len(), count, "{own}");
        }
    }

    /// They wait in turns, each for less than a fifth of the time. An end too many is better than the
    /// end of the desktop, but it comes as late as it can.
    #[test]
    fn when_no_yard_waits_enough_itself_the_searched_pages_alone_choose() {
        for (own, ended, looks) in [([0.19; 3], 2, 110..114), ([0.21, 0.19, 0.19], 1, 90..94)] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            waiting.average = [90.0; 2];
            (waiting.searches, waiting.own) = ([300, 900, 600, 0], own);
            let mut all = waiting.watches();
            let ends = waiting.looks(&mut all, 400);
            let [(yard, cause, look)] = ends[..] else {
                panic!("{own:?}: {ends:?}");
            };
            assert_eq!(yard, slice.id(ended), "{own:?}");
            assert_eq!(cause, MemoryCause::BeforeMemoryGuard);
            assert!(looks.contains(&look), "{own:?}: {look}");
            assert!(!waiting.guard_acted, "{own:?}");
        }
    }

    /// No yard waits itself. The numbers are how much the yards and all programs of the user wait from
    /// then on.
    #[test]
    fn the_last_step_needs_yards_and_programs_that_still_wait() {
        for (now, count) in [
            ([11.0, 11.0], 1),
            ([9.0, 9.0], 0),
            ([9.0, 60.0], 0),
            ([11.0, 60.0], 1),
        ] {
            let slice = Slice::with(4, 700);
            let mut waiting = Waiting::new(&slice, 100.0, 100.0);
            waiting.average = [90.0; 2];
            (waiting.searches, waiting.own) = ([300, 900, 600, 0], [0.0; 3]);
            let mut all = waiting.watches();
            assert_eq!(waiting.looks(&mut all, 100), []);
            waiting.now = now;
            let ends = waiting.looks(&mut all, 30);
            assert_eq!(ends.len(), count, "{now:?}: {ends:?}");
            assert!(!waiting.guard_acted, "{now:?}");
        }
    }

    /// The programs wait on after its end, so it was not the only cause. Nobody knows whether another
    /// end would help.
    #[test]
    fn the_last_step_ends_only_one_yard_until_the_programs_no_longer_wait_too_long() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        (waiting.searches, waiting.own) = ([300, 900, 600, 0], [0.0; 3]);
        waiting.rest = &[20.0, 20.0, 20.0];
        let mut all = waiting.watches();
        let first = waiting.looks(&mut all, 300);
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].0, slice.id(2));
        assert!(!waiting.guard_acted);
        // The average has fallen below the line. This is the next time.
        waiting.now = [100.0; 2];
        let second = waiting.looks(&mut all, 250);
        assert_eq!(second.len(), 1, "{second:?}");
        assert_eq!(second[0].0, slice.id(3));
        assert!(!waiting.guard_acted);
    }

    /// The programs waited less for a moment, so the second look refused it. No yard has ended then, and
    /// the last step must still be there when they wait again.
    #[test]
    fn a_last_step_that_was_refused_does_not_count() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        (waiting.searches, waiting.own) = ([300, 900, 600, 0], [0.0; 3]);
        let mut all = waiting.watches();
        // The supervisor of the chosen yard stands still, so others have the second look and end it.
        let others = &mut all[..2];
        assert_eq!(waiting.looks(others, 100), []);
        // Only just enough for the last step.
        waiting.now = [11.0; 2];
        while slice.orders().is_empty() {
            assert_eq!(waiting.looks(others, 1), []);
            assert!(!waiting.guard_acted, "nobody was named");
        }
        assert_eq!(slice.orders(), [(slice.id(2), State::Named)]);
        waiting.now = [0.0; 2];
        assert_eq!(waiting.looks(others, 12), []);
        assert_eq!(slice.orders(), [(slice.id(2), State::Void)]);
        waiting.now = [100.0; 2];
        assert_eq!(waiting.looks(others, 20), []);
        // One of the others has ended it.
        let orders = [State::Void, State::Killed].map(|state| (slice.id(2), state));
        assert_eq!(slice.orders(), orders);
        assert!(slice.killed(2));
        assert!(!waiting.guard_acted);
    }

    /// It waits on after its end, and nothing can end it. That must not cost all others.
    #[test]
    fn a_yard_that_hangs_takes_at_most_one_other_with_it() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        (waiting.searches, waiting.own) = ([900, 30, 20, 0], [1.0, 0.0, 0.0]);
        waiting.hangs = Some(1);
        waiting.rest = &[100.0; 3];
        let mut all = waiting.watches();
        let ends = waiting.looks(&mut all, 400);
        let who: Vec<_> = ends.iter().map(|end| end.0).collect();
        assert_eq!(who, [slice.id(1), slice.id(2)], "{ends:?}");
    }

    #[test]
    fn the_watch_can_choose_a_yard_with_every_place_taken_and_a_probe_beside_it() {
        for n in [63, 64] {
            let slice = Slice::with(n, 50);
            slice.write("slice/memory.max", &(64_u64 << 30).to_string());
            slice.holds(0, 1400, 0, 0);
            slice.yard(n, &(PART * MIB).to_string(), 2200);
            fs::rename(slice.unit(n), slice.path("slice/sandyard-probe:7.service")).unwrap();
            slice.computer(400);
            let mut own = [slice.watch(0)];
            assert_eq!(slice.looks(&mut own, 40), [slice.id(0)], "{n}");
            assert_eq!(slice.orders(), [(slice.id(0), State::Taken)]);
        }
    }

    #[test]
    fn overlapping_large_fixtures_leave_half_the_file_limit_free() {
        let mut peak = 0;
        for (yards, watchers) in [(10, 5), (7, 7)] {
            let large = Slice::with(yards, 700);
            let mut all: Vec<_> = (0..watchers).map(|i| large.watch(i)).collect();
            large.looks(&mut all, 1);
            let four = Slice::with(4, 700);
            let mut waiting = Waiting::new(&four, 0.0, 0.0);
            let mut others = waiting.watches();
            waiting.looks(&mut others, 1);

            // Both sets of files are open now. Count only these fixtures, even in a
            // parallel test run, and check that neither can overlap a second of its size.
            let open = fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| fs::read_link(entry.unwrap().path()).ok())
                .filter(|path| {
                    path.starts_with(large.dir.path()) || path.starts_with(four.dir.path())
                })
                .count();
            assert!(open >= 4 * (yards * watchers + 4 * 4), "{open}");
            peak = peak.max(open);
            assert!(FOUR_YARDS.try_lock().is_err());
            assert!(MANY_YARDS.try_lock().is_err());
        }
        println!("Peak open files of the two simulations: {peak}");
        assert!(peak < 512, "{peak}");
    }

    /// Not when memory is short already: the first read of a file asks for memory too.
    #[test]
    fn all_files_are_open_long_before_memory_is_short() {
        let slice = Slice::with(4, 100);
        let waiting = Waiting::new(&slice, 0.0, 0.0);
        let mut watch = waiting.watches().remove(2);
        let known = |watch: &Watch| {
            let groups = watch.groups.iter().flatten();
            groups.filter(|group| group.starting.is_none()).count()
        };
        assert_eq!(watch.look(), None);
        assert_eq!(known(&watch), 4);
        assert_eq!(
            watch
                .groups
                .iter()
                .flatten()
                .filter(|group| group.pressure.is_some())
                .count(),
            3
        );
        // Also of a yard that starts later, within a second.
        slice.yard(4, "805306368", 100);
        for _ in 0..QUIET_LOOKS {
            slice.wait(100);
            assert_eq!(watch.look(), None);
        }
        assert_eq!(known(&watch), 5);
        assert_eq!(slice.orders(), []);
    }

    /// A folder can be opened and not read. So a file that is only opened is found here, and not when
    /// memory is short.
    #[test]
    fn a_file_that_cannot_be_read_is_found_at_the_first_look() {
        let slice = Slice::with(4, 100);
        let waiting = Waiting::new(&slice, 0.0, 0.0);
        let events = slice.unit(2).join("main/cgroup.events");
        fs::remove_file(&events).unwrap();
        fs::create_dir(&events).unwrap();
        let mut watch = waiting.watches().remove(0);
        assert_eq!(watch.look(), None);
        let groups = watch.groups.iter().flatten();
        let complete = groups.filter(|group| group.starting.is_none()).count();
        assert_eq!(complete, 3);
    }

    /// Also when the time is so short that both would have to end at once.
    #[test]
    fn one_end_first_gets_the_time_to_help() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 75.0, 75.0);
        waiting.guard.acts_ms = 9_000;
        (waiting.average, waiting.searches) = ([75.0; 2], [900, 850, 0, 0]);
        let mut all = waiting.watches();
        let ends = waiting.looks(&mut all, 200);
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(slice.orders(), [(slice.id(1), State::Taken)]);
        assert!(!waiting.guard_acted);
    }

    /// Only the supervisor of a quiet yard knows the guard, and it looks every 0.6 seconds.
    #[test]
    fn one_slow_supervisor_ends_two_loaded_yards_in_time() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 90.0, 90.0);
        (waiting.rest, waiting.searches) = (&[90.0], [900, 850, 0, 0]);
        waiting.average = [90.0; 2];
        let mut all = waiting.watches();
        // An order of long ago, for another reason.
        let orders = &all[0].orders;
        assert!(orders.name(orders.last().1, slice.id(3), Why::Yards));
        orders.settle(orders.last().0.unwrap(), State::Void);
        for _ in 0..50 {
            waiting.wait(500);
            waiting.looks(&mut all[..1], 1);
        }
        assert!(slice.killed(1) && slice.killed(2));
        assert!(!slice.killed(0) && !slice.killed(3));
        assert!(!waiting.guard_acted);
    }

    #[test]
    fn a_yard_that_does_not_know_the_guard_is_ended_by_the_others() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 92.0, 92.0);
        let mut all = waiting.watches();
        all[1].guarded.clear();
        assert_eq!(waiting.looks(&mut all, 300), []);
        assert!(slice.killed(1) && !slice.killed(0) && !slice.killed(2));
        assert_eq!(slice.orders(), [(slice.id(1), State::Killed)]);
        assert_eq!(
            all[0].orders.taken_cause(slice.id(1)),
            Some(MemoryCause::BeforeMemoryGuard)
        );
        assert!(!waiting.guard_acted);
    }

    /// Only the fourth supervisor knows the guard. Just after it names yard 1, pressure
    /// subsides and the computer runs short of memory while yard 0 holds more than its part.
    fn open_guard_order(slice: &Slice, leaves: bool) -> (Waiting<'_>, Vec<Watch>) {
        let mut waiting = Waiting::new(slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        let mut all = waiting.watches();
        for watch in &mut all[..3] {
            watch.learn(&[]);
        }
        for _ in 0..120 {
            assert_eq!(waiting.looks(&mut all, 1), []);
            if !slice.orders().is_empty() {
                break;
            }
        }
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        assert_eq!(all[0].orders.last().0.unwrap().why, Why::Guard);
        if leaves {
            drop(all.pop().unwrap());
            slice.has_ended(3);
        }
        waiting.now = [0.0; 2];
        waiting.average = [0.0; 2];
        slice.holds(0, 1400, 0, 0);
        slice.computer(400);
        (waiting, all)
    }

    #[test]
    fn a_supervisor_that_knows_the_guard_can_still_check_the_guard_order() {
        for leaves in [false, true] {
            let slice = Slice::with(4, 700);
            let (mut waiting, mut all) = open_guard_order(&slice, leaves);
            let mut ends = waiting.looks(&mut all, 40);
            assert!(!slice.killed(1));
            if leaves {
                assert_eq!(ends, []);
                assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
                // A new yard gets an answer and can check the old order again.
                fs::rename(slice.unit(3), slice.path("ended-3")).unwrap();
                slice.yard(3, &(PART * MIB).to_string(), 700);
                let mut next = slice.watch(3);
                next.learn(std::slice::from_ref(&waiting.guard));
                all.push(next);
                ends.extend(waiting.looks(&mut all, 20));
            }
            assert_eq!(ends.len(), 1, "{leaves}: {ends:?}");
            let expected = (slice.id(0), MemoryCause::ForComputer);
            assert_eq!((ends[0].0, ends[0].1), expected);
            assert_eq!(
                slice.orders(),
                [(slice.id(1), State::Void), (slice.id(0), State::Taken)]
            );
        }
    }

    fn nobody_knows_the_guard(leaves: bool) {
        let slice = Slice::with(4, 700);
        let (mut waiting, mut all) = open_guard_order(&slice, leaves);
        if !leaves {
            all[3].learn(&[]);
        }
        // Everybody first sees the order on the next look, then waits five seconds.
        assert_eq!(waiting.looks(&mut all, 50), []);
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        assert_eq!(waiting.looks(&mut all, 1), []);
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        // Two more looks before a new order, then yard 0 confirms it for itself.
        assert_eq!(waiting.looks(&mut all, 2), []);
        assert_eq!(
            slice.orders(),
            [(slice.id(1), State::Void), (slice.id(0), State::Named)]
        );
        assert_eq!(
            waiting.looks(&mut all, 1),
            [(slice.id(0), MemoryCause::ForComputer, 0)]
        );
        assert_eq!(
            slice.orders(),
            [(slice.id(1), State::Void), (slice.id(0), State::Taken)]
        );
        assert!(!slice.killed(1));
    }

    #[test]
    fn the_guard_order_expires_when_the_last_informed_supervisor_leaves() {
        nobody_knows_the_guard(true);
    }

    #[test]
    fn the_guard_order_expires_when_the_last_supervisor_learns_there_is_no_guard() {
        nobody_knows_the_guard(false);
    }

    #[test]
    fn a_supervisor_that_knows_the_guard_does_not_expire_a_guard_order() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        waiting.guard.acts_ms = 30_000;
        let mut all = waiting.watches();
        assert_eq!(waiting.looks(&mut all, 2), []);
        // Another supervisor has seen the pressure for longer and names yard 1.
        let orders = &all[0].orders;
        assert!(orders.name(orders.last().1, slice.id(1), Why::Guard));
        assert_eq!(waiting.looks(&mut all, 52), []);
        let now = slice.clock.load(SeqCst);
        assert_eq!(all[1].guard_is_near(now), Some(Near::NotYet));
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        // Only a reading that shows the pressure has gone makes it void.
        waiting.average = [0.0; 2];
        assert_eq!(waiting.looks(&mut all, 1), []);
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        assert!(!slice.killed(1));
    }

    #[test]
    fn a_supervisor_without_a_guard_does_not_expire_an_order_for_the_computer() {
        let slice = Slice::with(2, 700);
        let mut watch = slice.watch(0);
        watch.learn(&[]);
        slice.holds(1, 1400, 0, 0);
        slice.computer(400);
        assert_eq!(watch.look(), None);
        let orders = &watch.orders;
        assert!(orders.name(orders.last().1, slice.id(1), Why::Computer));
        // Each second look takes too long to decide, but the watcher never pauses.
        let clock = Arc::clone(&slice.clock);
        watch.at = Box::new(move |step| {
            if step == Step::Second {
                clock.fetch_add(300, SeqCst);
            }
            true
        });
        assert!(slice.looks(std::slice::from_mut(&mut watch), 20).is_empty());
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        slice.computer(4000);
        assert_eq!(watch.look(), None);
        assert_eq!(slice.orders(), [(slice.id(1), State::Void)]);
        assert!(!slice.killed(1));
    }

    #[test]
    fn a_slow_supervisor_has_time_to_confirm_its_guard_order() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        waiting.searches = [0, 900, 0, 0];
        // Only yard 1 knows the guard. It needs two looks 1.9 seconds apart after naming yard 2.
        waiting.stands_still = |n| !n.is_multiple_of(19);
        let mut all = waiting.watches();
        for i in [0, 2, 3] {
            all[i].learn(&[]);
        }
        assert_eq!(waiting.looks(&mut all, 400), []);
        assert_eq!(slice.orders(), [(slice.id(2), State::Killed)]);
        assert_eq!(waiting.gone, [2]);
        assert!(!waiting.guard_acted);
    }

    #[test]
    fn a_guard_order_taken_during_the_last_look_stays_taken() {
        for taken in [false, true] {
            let slice = Slice::with(2, 700);
            let mut watch = slice.watch(0);
            watch.learn(&[]);
            let orders = Orders::map(&open_orders(&slice.path("orders")).unwrap()).unwrap();
            assert!(orders.name(orders.last().1, slice.id(1), Why::LastStep));
            assert_eq!(watch.look(), None);
            slice.wait(4_999);
            assert_eq!(watch.look(), None);
            // This watcher has just resumed. Even past five seconds the order stays
            // open for the others' half second plus two more looks.
            slice.wait(500);
            assert_eq!(watch.look(), None);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            slice.wait(199);
            assert_eq!(watch.look(), None);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            if taken {
                // Another supervisor takes it after we read Named and before we try to void it.
                watch.at = Box::new(move |step| {
                    if step == Step::Second {
                        let order = orders.last().0.unwrap();
                        assert_eq!(orders.settle(order, State::Taken), Some(State::Taken));
                    }
                    true
                });
            }
            slice.wait(1);
            assert_eq!(watch.look(), None);
            let expected = if taken { State::Taken } else { State::Void };
            assert_eq!(slice.orders(), [(slice.id(1), expected)]);
            assert!(!slice.killed(1));
        }
    }

    #[test]
    fn slow_looks_cannot_keep_a_dead_guard_order_open() {
        let slice = Slice::with(2, 700);
        let mut watch = slice.watch(0);
        watch.learn(&[]);
        for why in [Why::Guard, Why::LastStep] {
            let orders = &watch.orders;
            assert!(orders.name(orders.last().1, slice.id(1), why));
            assert_eq!(watch.look(), None);
            // Each look comes after a pause. Only the one at 4,800 ms needs extra
            // time, until 5,500 ms. At 5,400 ms a second pause must not renew it.
            for _ in 1..=9 {
                slice.wait(600);
                assert_eq!(watch.look(), None);
                assert_eq!(watch.orders.last().0.unwrap().state, State::Named);
            }
            slice.wait(600);
            assert_eq!(watch.look(), None);
            assert_eq!(watch.orders.last().0.unwrap().state, State::Void);
            assert!(!slice.killed(1));
        }
    }

    /// Two quiet yards finish normally while a third supervisor waits the half second
    /// for the chosen yard to act. Neither exit should restart its wait.
    #[test]
    fn two_normal_exits_during_the_half_second_leave_the_order_on_time() {
        let slice = Slice::with(4, 700);
        let mut waiting = Waiting::new(&slice, 100.0, 100.0);
        waiting.average = [90.0; 2];
        let mut all = waiting.watches();
        all[1].learn(&[]);
        for _ in 0..120 {
            assert_eq!(waiting.looks(&mut all, 1), []);
            if !slice.orders().is_empty() {
                break;
            }
        }
        assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
        // The issuer first sees the order on the next look.
        assert_eq!(waiting.looks(&mut all, 1), []);
        for i in [3, 2] {
            drop(all.pop().unwrap());
            slice.has_ended(i);
            assert_eq!(waiting.looks(&mut all, 2), []);
            assert_eq!(slice.orders(), [(slice.id(1), State::Named)]);
            assert!(!slice.killed(1));
        }
        assert_eq!(waiting.looks(&mut all, 1), []);
        assert!(slice.killed(1));
        assert_eq!(waiting.looks(&mut all, 150), []);
        assert_eq!(slice.orders(), [(slice.id(1), State::Killed)]);
        assert_eq!(waiting.gone, [1]);
        assert!(!waiting.guard_acted);
    }

    #[test]
    fn the_yards_that_need_much_memory_are_counted() {
        let searched = |id, searched| Yard {
            searched,
            ..yard(id, 700, Some(PART), 0)
        };
        let hangs = Yard {
            killed: true,
            ..searched(1, 1000)
        };
        // One of an earlier version.
        let old = Yard {
            part: None,
            ..searched(2, 1000)
        };
        let (much, less, little) = (searched(3, 1000), searched(4, 100), searched(5, 99));
        assert_eq!(needy(&[]), 0);
        assert_eq!(needy(&[searched(6, 0), hangs, old]), 0);
        assert_eq!(needy(&[much, little, hangs, old]), 1);
        assert_eq!(needy(&[much, less, little]), 2);
        assert_eq!(needy(&[much; 5]), IN_TURN);
        let ids: Vec<_> = searched_yards(&[hangs, old, little, searched(6, 0)])
            .map(|yard| yard.id)
            .collect();
        assert_eq!(ids, [5]);
    }

    #[test]
    fn an_order_in_one_number_loses_nothing() {
        for state in [State::Named, State::Taken, State::Void, State::Killed] {
            for why in [Why::Yards, Why::Computer, Why::Guard, Why::LastStep] {
                for (number, yard) in [(1, 0), (1 << 27, u32::MAX), ((1 << 28) - 1, 1)] {
                    let order = Order {
                        number,
                        why,
                        yard,
                        state,
                    };
                    assert_eq!(Order::of(order.word()), Some(order));
                }
            }
        }
        assert_eq!(Order::of(0), None);
    }

    #[test]
    fn order_cause_distinguishes_for_other_yards_and_for_computer() {
        // Shared-limit shortage -> ForOtherYards.
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        let mut cause = None;
        for _ in 0..30 {
            slice.wait(100);
            for watch in &mut all {
                if let Some(c) = watch.look() {
                    cause = Some((watch.own, c));
                }
            }
            if cause.is_some() {
                break;
            }
        }
        assert_eq!(cause, Some((slice.id(1), MemoryCause::ForOtherYards)));
        let orders = Orders::map(&open_orders(&slice.path("orders")).unwrap()).unwrap();
        assert_eq!(
            orders.taken_cause(slice.id(1)),
            Some(MemoryCause::ForOtherYards)
        );
        assert_eq!(orders.taken_cause(slice.id(0)), None);

        // Computer available-memory shortage -> ForComputer (slice well below 90%).
        let slice = Slice::with(3, 500);
        slice.holds(1, 1200, 0, 0);
        slice.computer(300);
        let mut all: Vec<_> = (0..3).map(|i| slice.watch(i)).collect();
        let mut cause = None;
        for _ in 0..30 {
            slice.wait(100);
            for watch in &mut all {
                if let Some(c) = watch.look() {
                    cause = Some((watch.own, c));
                }
            }
            if cause.is_some() {
                break;
            }
        }
        assert_eq!(cause, Some((slice.id(1), MemoryCause::ForComputer)));
        let orders = Orders::map(&open_orders(&slice.path("orders")).unwrap()).unwrap();
        assert_eq!(
            orders.taken_cause(slice.id(1)),
            Some(MemoryCause::ForComputer)
        );
        // Named or Void orders never report a taken cause.
        let (_, place) = orders.last();
        assert!(orders.name(place, slice.id(2), Why::Computer));
        assert_eq!(orders.taken_cause(slice.id(2)), None);
        let named = orders.last().0.unwrap();
        assert_eq!(orders.settle(named, State::Void), Some(State::Void));
        assert_eq!(orders.taken_cause(slice.id(2)), None);
    }

    /// A watch for `unit(0)` that writes the look file, as each supervisor does at its start.
    fn with_look(slice: &Slice, name: &str) -> PathBuf {
        let (look, orders) = (
            slice.path(name),
            open_orders(&slice.path("orders")).unwrap(),
        );
        let clock = Arc::clone(&slice.clock);
        let (all, own, computer) = (slice.path("slice"), slice.unit(0), slice.path("meminfo"));
        let clock = Box::new(move || clock.load(SeqCst));
        Watch::new(&all, &own, &computer, &orders, Some(&look), clock).unwrap();
        look
    }

    #[test]
    fn a_group_that_has_gone_still_has_its_order() {
        let slice = Slice::with(2, 500);
        let look = with_look(&slice, "run-1.look");
        let file = slice.path("orders");
        let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
        let cause = || order_cause_of_gone(&look, &file);
        let order = |yard, state| {
            assert!(orders.name(orders.last().1, slice.id(yard), Why::Computer));
            let order = orders.last().0.unwrap();
            assert_eq!(orders.settle(order, state), Some(state));
            order
        };
        assert_eq!(cause(), None);
        order(1, State::Taken);
        order(0, State::Named);
        order(0, State::Void);
        assert_eq!(cause(), None);
        let taken = order(0, State::Taken);
        assert_eq!(cause(), Some((MemoryCause::ForComputer, false)));
        assert!(orders.killed(taken));
        assert_eq!(cause(), Some((MemoryCause::ForComputer, true)));
        // The kernel's counters are written into the first line only, and file data into the third.
        let text = fs::read_to_string(&look).unwrap();
        let rest = format!("{} 0\n{:020} {:020}\n", slice.id(0), 0, 0);
        assert_eq!(text[LOOK_BYTES..], rest);

        // A line without its end can miss digits, and then an older order would count.
        let counters = read_look(&look).unwrap();
        fs::write(&look, text.trim_end()).unwrap();
        assert_eq!(cause(), None);
        assert_eq!(read_look(&look), Some(counters));

        // A yard of an earlier version has no second line. Then only its first one counts.
        fs::write(&look, &text[..LOOK_BYTES]).unwrap();
        assert_eq!(cause(), None);
        assert_eq!(read_look(&look), Some(counters));
    }

    #[test]
    fn a_superseded_order_cannot_explain_a_later_end() {
        for killed in [false, true] {
            let slice = Slice::with(2, 500);
            let file = slice.path("orders");
            let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
            // An earlier run with the same group number keeps its own evidence.
            let earlier = with_look(&slice, "earlier.look");
            assert!(orders.name(orders.last().1, slice.id(0), Why::Yards));
            let old = orders.last().0.unwrap();
            assert_eq!(orders.settle(old, State::Taken), Some(State::Taken));
            let look = with_look(&slice, "run-1.look");
            let mut own = slice.watch(0);
            assert!(orders.name(orders.last().1, slice.id(0), Why::Computer));
            let first = orders.last().0.unwrap();
            assert_eq!(orders.settle(first, State::Taken), Some(State::Taken));
            assert_eq!(own.look(), None);
            assert_eq!(
                order_cause_of_gone(&look, &file),
                Some((MemoryCause::ForComputer, false))
            );
            if killed {
                assert!(orders.killed(first));
            }
            // The target sleeps through the end of the first order and the start of another.
            slice.wait(HANGS_MS + OTHERS_MS);
            assert!(orders.name(orders.last().1, slice.id(1), Why::Yards));
            assert_eq!(own.look(), None);
            let expected = killed.then_some((MemoryCause::ForComputer, true));
            assert_eq!(order_cause_of_gone(&look, &file), expected);
            let cause = order_cause_at(&slice.unit(0), &look, &file).unwrap();
            assert_eq!(cause, expected);
            assert_eq!(orders.last().0.unwrap().state, State::Named);
            if !killed {
                assert_eq!(
                    order_cause_of_gone(&earlier, &file),
                    Some((MemoryCause::ForOtherYards, false))
                );
                // A kill in progress reports success after the target saw the newer order.
                assert!(orders.killed(first));
                assert_eq!(
                    order_cause_of_gone(&look, &file),
                    Some((MemoryCause::ForComputer, true))
                );
            }
        }
    }

    /// The cleanup asks for the order that ended the yard. One that was carried out comes first,
    /// also before a later one that was only taken. An order from before the yard explains nothing.
    #[test]
    fn order_cause_names_first_an_order_that_was_carried_out() {
        let slice = Slice::with(2, 500);
        let look = with_look(&slice, "run-1.look");
        let file = slice.path("orders");
        let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
        let cause = |look: &Path| order_cause_at(&slice.unit(0), look, &file).unwrap();
        let order = |why, carried_out| {
            assert!(orders.name(orders.last().1, slice.id(0), why));
            let order = orders.last().0.unwrap();
            assert_eq!(orders.settle(order, State::Taken), Some(State::Taken));
            if carried_out {
                assert!(orders.killed(order));
            }
        };
        let computer = Some((MemoryCause::ForComputer, true));
        assert_eq!(cause(&look), None);
        order(Why::Yards, false);
        assert_eq!(cause(&look), Some((MemoryCause::ForOtherYards, false)));
        order(Why::Computer, true);
        assert_eq!(cause(&look), computer);
        order(Why::Guard, false);
        assert_eq!(cause(&look), computer);
        // A new run of the same group, with the orders of the last run before it.
        let again = with_look(&slice, "run-2.look");
        assert_eq!(cause(&again), None);
        // A look file of an earlier version, or of another group, says nothing about the time.
        let text = fs::read_to_string(&look).unwrap();
        fs::write(&again, &text[..LOOK_BYTES]).unwrap();
        assert_eq!(cause(&again), computer);
        fs::write(
            &again,
            format!("{}{} 99\n", &text[..LOOK_BYTES], slice.id(1)),
        )
        .unwrap();
        assert_eq!(cause(&again), computer);
        // Without the file of orders nobody ended it.
        fs::remove_file(&file).unwrap();
        assert_eq!(cause(&look), None);
    }

    /// Only a kill that was written marks the order. One that cannot be written leaves it taken,
    /// and the order explains no later end.
    #[test]
    fn the_order_is_marked_only_when_the_kill_is_written() {
        for full in [false, true] {
            let slice = Slice::with(3, 2400);
            slice.holds(1, 2500, 0, 0);
            let kill = slice.unit(1).join("main/cgroup.kill");
            if full {
                fs::remove_file(&kill).unwrap();
                std::os::unix::fs::symlink("/dev/full", &kill).unwrap();
            }
            let mut all = [slice.watch(0), slice.watch(2)];
            let file = slice.path("orders");
            let marks = Arc::new(std::sync::Mutex::new(Vec::new()));
            for watch in &mut all {
                let (marks, file) = (Arc::clone(&marks), file.clone());
                watch.at = Box::new(move |step| {
                    if step == Step::Kill {
                        let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
                        let last = orders.last().0.map(|order| order.state);
                        marks.lock().unwrap().push(last);
                    }
                    true
                });
            }
            slice.looks(&mut all, 30);
            let state = if full { State::Taken } else { State::Killed };
            assert_eq!(slice.orders(), [(slice.id(1), state)]);
            let marks = marks.lock().unwrap();
            assert!(!marks.is_empty() && marks.iter().all(|m| *m == Some(State::Taken)));
            let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
            let carried_out = orders.ended_after(0, slice.id(1)).map(|(_, out)| out);
            assert_eq!(carried_out, Some(!full));
        }
    }

    /// A watcher can end at any moment, also right before it writes the kill. Then the yard is
    /// still there, and another watcher ends it.
    #[test]
    fn a_watcher_that_ends_before_the_kill_leaves_it_to_the_others() {
        let slice = Slice::with(3, 2400);
        slice.holds(1, 2500, 0, 0);
        let mut all = [slice.watch(0), slice.watch(2)];
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for watch in &mut all {
            let stopped = Arc::clone(&stopped);
            watch.at = Box::new(move |step| {
                if step == Step::Kill && !stopped.swap(true, SeqCst) {
                    panic!("this watcher ends right before the kill");
                }
                true
            });
        }
        let mut ended = None;
        for _ in 0..60 {
            slice.wait(100);
            for (i, watch) in all.iter_mut().enumerate() {
                if ended == Some(i) {
                    continue;
                }
                let look = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| watch.look()));
                if look.is_err() {
                    assert!(!slice.killed(1));
                    ended = Some(i);
                }
            }
            if slice.killed(1) {
                break;
            }
        }
        assert!(ended.is_some(), "nobody came to the kill");
        assert!(slice.killed(1), "nobody ended it: {:?}", slice.orders());
        assert_eq!(slice.orders(), [(slice.id(1), State::Killed)]);
    }

    #[test]
    fn an_order_for_an_earlier_group_with_the_same_number_is_not_for_this_one() {
        let slice = Slice::with(2, 500);
        let file = slice.path("orders");
        let orders = Orders::map(&open_orders(&file).unwrap()).unwrap();
        let taken = || {
            assert!(orders.name(orders.last().1, slice.id(0), Why::Computer));
            orders.settle(orders.last().0.unwrap(), State::Taken);
            assert!(orders.killed(orders.last().0.unwrap()));
        };
        let earlier = with_look(&slice, "run-1.look");
        // So many that the last number has two digits.
        (0..12).for_each(|_| taken());
        let look = with_look(&slice, "run-2.look");
        assert_eq!(
            order_cause_of_gone(&earlier, &file),
            Some((MemoryCause::ForComputer, true))
        );
        assert_eq!(order_cause_of_gone(&look, &file), None);
        taken();
        assert_eq!(
            order_cause_of_gone(&look, &file),
            Some((MemoryCause::ForComputer, true))
        );
    }

    #[test]
    fn look_file_updates_in_place_only_when_oom_counters_move() {
        let slice = Slice::with(2, 500);
        slice.kernel_acted(3);
        put(&slice.unit(0).join("memory.events.local"), "oom 1\n");
        let look_path = slice.path("run-1.look");
        let clock = Arc::clone(&slice.clock);
        let mono = Arc::new(AtomicU64::new(50_000));
        let mono_copy = Arc::clone(&mono);
        let mut watch = Watch::new(
            &slice.path("slice"),
            &slice.unit(0),
            &slice.path("meminfo"),
            &open_orders(&slice.path("orders")).unwrap(),
            Some(&look_path),
            Box::new(move || clock.load(SeqCst)),
        )
        .unwrap();
        watch.mono = Box::new(move || mono_copy.load(SeqCst));

        // Initial snapshot written at start.
        assert_eq!(
            read_look(&look_path),
            Some(SliceLook {
                slice_oom: 3,
                slice_changed_ms: None,
                own_oom: 1,
                own_changed_ms: None,
            })
        );
        let initial_bytes = fs::read(&look_path).unwrap();
        assert_eq!(initial_bytes[LOOK_BYTES - 1], b'\n');

        // Normal looks do not change the counters.
        slice.wait(100);
        mono.store(50_100, SeqCst);
        assert_eq!(watch.look(), None);
        assert_eq!(fs::read(&look_path).unwrap(), initial_bytes);

        // Slice oom moves -> updated in place with monotonic timestamp.
        slice.kernel_acted(4);
        slice.wait(100);
        mono.store(50_200, SeqCst);
        assert_eq!(watch.look(), None);
        assert_eq!(
            read_look(&look_path),
            Some(SliceLook {
                slice_oom: 4,
                slice_changed_ms: Some(50_200),
                own_oom: 1,
                own_changed_ms: None,
            })
        );

        // Own local oom moves (non-fatal in-yard hit) -> recorded separately.
        put(&slice.unit(0).join("memory.events.local"), "oom 2\n");
        slice.wait(100);
        mono.store(50_300, SeqCst);
        assert_eq!(watch.look(), None);
        assert_eq!(
            read_look(&look_path),
            Some(SliceLook {
                slice_oom: 4,
                slice_changed_ms: Some(50_200),
                own_oom: 2,
                own_changed_ms: Some(50_300),
            })
        );

        // Symlink in place of look file is refused by `read_look`.
        let link = slice.path("link.look");
        std::os::unix::fs::symlink(&look_path, &link).unwrap();
        assert_eq!(read_look(&link), None);
    }

    /// Linux can end a yard for file data that still waits for the disk. Every look notes it, also far
    /// below the limit of all yards, where the numbers of all yards are read once a second.
    #[test]
    fn every_look_notes_file_data_that_is_not_on_the_disk_yet() {
        let slice = Slice::with(2, 100);
        let unit = slice.unit(0);
        let start = |name: &str| {
            let look = slice.path(name);
            let (clock, mono) = (Arc::clone(&slice.clock), Arc::new(AtomicU64::new(50_000)));
            let mono_copy = Arc::clone(&mono);
            let mut watch = Watch::new(
                &slice.path("slice"),
                &unit,
                &slice.path("meminfo"),
                &open_orders(&slice.path("orders")).unwrap(),
                Some(&look),
                Box::new(move || clock.load(SeqCst)),
            )
            .unwrap();
            watch.mono = Box::new(move || mono_copy.load(SeqCst));
            (watch, look, mono)
        };
        // All in MiB: what the yard has, and which of it was changed or is being written.
        let has = |all: u64, dirty: u64, writeback: u64| {
            slice.holds(0, all, 0, 0);
            let (dirty, writeback) = (dirty * MIB, writeback * MIB);
            let text = fs::read_to_string(unit.join("main/memory.stat")).unwrap();
            let text = format!("{text}file_dirty {dirty}\nfile_writeback {writeback}\n");
            put(&unit.join("main/memory.stat"), &text);
        };
        put(&unit.join("memory.max"), &format!("{}\n", 512 * MIB));
        let (mut watch, look, mono) = start("run-1.look");
        // Only what this very look has noted counts with a window of nothing.
        let mut seen = |window_ms| {
            slice.wait(100);
            let now = mono.fetch_add(100, SeqCst) + 100;
            assert_eq!(watch.look(), None);
            unwritten_at_the_end(&look, now, window_ms)
        };
        assert_eq!(seen(0), None);
        for _ in 0..2 * QUIET_LOOKS {
            has(300, 200, 57);
            assert_eq!(seen(0), Some(257 * MIB));
        }
        for (all, dirty, writeback, noted) in [
            // Exactly the half is not more than the half.
            (500, 256, 0, None),
            (500, 256, 1, Some(257)),
            // Real memory, and only a little file data. The note of the look before must go.
            (510, 100, 100, None),
            // The same page can be in both numbers. It is still one page.
            (400, 390, 300, Some(400)),
            (200, 200, 0, None),
            (500, 0, 480, Some(480)),
        ] {
            has(all, dirty, writeback);
            let noted = noted.map(|mib: u64| mib * MIB);
            // No earlier look explains an end, however long ago it may have been.
            assert_eq!(seen(u64::MAX), noted, "{all} {dirty} {writeback}");
        }

        // A watch that has stood still for longer says nothing about the end.
        let last = mono.load(SeqCst);
        let at = |exit_ms| unwritten_at_the_end(&look, exit_ms, 2_000);
        assert_eq!(at(last + 2_000), Some(480 * MIB));
        assert_eq!(at(last + 2_001), None);
        // The other two lines are as before.
        assert_eq!(yard_in_look(&look), Some((slice.id(0), 0)));
        let counters = read_look(&look);
        assert!(counters.is_some());
        // A file of an earlier version ends after the second line. A line without its end can miss digits.
        let text = fs::read_to_string(&look).unwrap();
        let earlier = &text[..text.len() - UNWRITTEN_BYTES];
        for old in [text.trim_end(), earlier] {
            fs::write(&look, old).unwrap();
            assert_eq!(at(last), None, "{old:?}");
            assert_eq!(read_look(&look), counters);
        }
        assert_eq!(yard_in_look(&look), Some((slice.id(0), 0)));

        // What one look reads for the note. The last thing that was read stands in the buffer.
        put(&unit.join("memory.max"), &format!("{}\n", 512 * MIB));
        let (mut watch, _look, _) = start("run-4.look");
        for (own, other, read_last) in [
            // All yards together have too little for it: not one number more than without the note.
            (100, 100, "####"),
            (156, 100, "####"),
            // Only this yard has too little: one short number.
            (200, 3000, "2097"),
            (256, 3000, "2684"),
            // It has more than half of its limit.
            (257, 0, "anon"),
            (400, 3000, "anon"),
        ] {
            slice.holds(1, other, 0, 0);
            has(own, own, 0);
            slice.wait(100);
            assert_eq!(watch.look(), None);
            watch.text.fill(b'#');
            watch.note_unwritten();
            let last = std::str::from_utf8(&watch.text[..4]).unwrap();
            assert_eq!(last, read_last, "{own} {other}");
        }
        slice.holds(1, 100, 0, 0);

        // Without a limit of its own, or without the numbers, nobody knows.
        put(&unit.join("memory.max"), "max\n");
        let (mut watch, look, _) = start("run-2.look");
        slice.wait(100);
        assert_eq!(watch.look(), None);
        assert_eq!(unwritten_at_the_end(&look, 0, u64::MAX), None);
        put(&unit.join("memory.max"), &format!("{}\n", 512 * MIB));
        let (mut watch, look, _) = start("run-3.look");
        slice.holds(0, 500, 0, 0);
        slice.wait(100);
        assert_eq!(watch.look(), None);
        assert_eq!(unwritten_at_the_end(&look, 0, u64::MAX), None);
    }

    #[test]
    fn held_in_group_excludes_reclaimable_file_cache_like_the_watch() {
        let slice = Slice::with(1, 0);
        // 90 MiB held + 200 MiB reclaimable file cache + 10 MiB slab_reclaimable = 300 MiB total.
        slice.holds(0, 90, 200, 10);
        assert_eq!(held_in_group(&slice.unit(0)), Some(90 * MIB));
        // Positive control: raw memory.current includes the 200 MiB file cache + 10 MiB slab.
        let raw: u64 = fs::read_to_string(slice.unit(0).join("memory.current"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(raw, 300 * MIB);

        // Locked/shmem file pages cannot be reclaimed and stay in held memory.
        let stat = format!(
            "anon 0\nfile {}\nshmem {}\nunevictable 0\nactive_file {}\ninactive_file 0\nslab_reclaimable 0\n",
            200 * MIB,
            150 * MIB,
            200 * MIB
        );
        put(&slice.unit(0).join("main/memory.stat"), &stat);
        // Only 50 MiB of file is reclaimable (200 - 150 shmem), so held = 300 - 50 = 250 MiB.
        assert_eq!(held_in_group(&slice.unit(0)), Some(250 * MIB));

        // A yard with `memory.low > 0` whose `main/` is gone holds 0.
        fs::remove_dir_all(slice.unit(0).join("main")).unwrap();
        assert_eq!(held_in_group(&slice.unit(0)), Some(0));

        // A non-yard stale service (`memory.low == 0`, no `main/`) falls back to unit `memory.stat`.
        put(&slice.unit(0).join("memory.low"), "0\n");
        let unit_stat = format!(
            "file {}\nshmem 0\nunevictable 0\nactive_file {}\ninactive_file 0\nslab_reclaimable 0\n",
            40 * MIB,
            40 * MIB
        );
        put(&slice.unit(0).join("memory.stat"), &unit_stat);
        assert_eq!(held_in_group(&slice.unit(0)), Some(260 * MIB));
    }
}
