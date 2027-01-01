//! `prove --ten`: after the plain `prove`, ten pretend yards at the same time, on the computer of a user
//! who has other work open.
//!
//! **The user comes first.** It says what it takes and asks. It refuses without enough free memory and
//! disk, and while any other yard runs, because Sandyard could choose that one when memory runs short.
//! A look ten times a second ends all ten at once when another yard starts, when other programs need
//! the memory, or when Linux begins to use the swap.
//!
//! **The end.** Nine yards hold less than their guaranteed part, and one takes more and more until
//! Sandyard stops it at the line below the shared limit. Its program stops growing by itself before
//! that limit, so Linux never has to choose.
//!
//! `ten_play` is what works in the yards, and `ten_judge` says what the facts mean.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{JoinHandle, sleep};
use std::time::{Duration, Instant};

use super::attempts::PROCESSES;
use super::attempts_life::{Running, ready};
use super::ten_judge::{
    EACH_SECOND_MIB, End, Facts, GREEDY, Growth, Left, Line, Marks, Trouble, judge, name,
    not_tested,
};
use super::ten_play::{
    ITSELF_MIB, LOOSE, Order, PLAY_SECONDS, Report as Said, Script, Timetable, YARDS, timetable,
    write_order,
};
use super::{
    CHILD_TIME, MIB, PLACE, Place, Report, SOCKETS, START_TIME, SYSTEMCTL, collect, failed,
    is_run_number, is_written, kib_of, manager, own_places, planned, step_of, with_place,
};
use crate::budget;
use crate::escape::escape_untrusted;
use crate::folders;
use crate::log::{end_with_cause_of, read_run_log};
use crate::memory::{Free, held_in_group, monotonic_ms};
use crate::nono_words::STARTER;
use crate::terminal::{LateEnd, asked_to_end, end_if_asked};
use crate::types::{
    LINE_PERCENT, LogEvent, Refusal, RefusalKind, Rules, SandyardPaths, SandyardResult,
    most_of_one_yard,
};

/// Sandyard acts at [`LINE_PERCENT`] of the shared limit, and the greedy program stops growing at this part
/// of it, in percent.
const MOST_PERCENT: u64 = 96;
/// At the end, a yard holds this part of what it is guaranteed, in percent.
const QUIET_PERCENT: u64 = 75;
/// With a smaller guaranteed part, a yard has no room for itself and a program.
const LEAST_PART_MIB: u64 = 160;
/// What stays free beside the ten: this part of the memory, but within these limits.
const EXTRA_PART: u64 = 8;
const EXTRA_MIB: (u64, u64) = (1024, 2048);
/// Needed on the disk above the reserve of the settings.
const DISK: u64 = 2 << 30;
/// No yard comes near this limit, except the greedy one, which has the most that one yard can have.
const LIMIT_MIB: u64 = 3 * 1024;
/// No yard works longer, whatever happens to this command.
const TIME: &str = "10m";
/// So long the greedy yard can grow within that time, after the starts and the work of all.
const LONGEST_GROWTH: u64 = 300;
/// More than this in the swap, and it is over.
const SWAP_MIB: u64 = 64;
const GLANCE: Duration = Duration::from_millis(100);
/// Before the first yard, the marks show what is normal here.
const NORMAL: Duration = Duration::from_secs(3);
/// So long all hold still before one takes more.
const SETTLE: Duration = Duration::from_secs(3);
/// So long the nine must go on after the end of the greedy one, and so long Sandyard has for the stop.
const AFTER: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(10);
/// Orders are written again and again, because a pretend agent ends without a new one.
const REPEAT: Duration = Duration::from_millis(500);

const TITLE: &str = "Ten yards at once";
pub(super) const PRETEND: &str = "These were pretend agents, not real ones.";
const STEPS: [&str; 7] = [
    "Looking for room for ten yards",
    "Making a project and a home for them",
    "Starting ten yards with pretend agents",
    "Letting all ten work, for 160 seconds",
    "Letting one yard take more and more memory",
    "Ending the ten yards",
    "Removing everything again",
];

/// What the ten have shown.
pub(crate) struct Ten {
    pub(super) lines: Vec<Line>,
}

impl Ten {
    pub(super) const TITLE: &str = TITLE;

    fn untried(why: &str) -> Self {
        Self {
            lines: not_tested(why),
        }
    }
}

/// How much memory this plan takes on this computer, in MiB.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Sizes {
    limit: u64,
    line: u64,
    /// The highest sum at which the greedy program still grows.
    most: u64,
    /// What each yard holds at the end, with what it needs itself.
    quiet: u64,
    /// What must be free before, and what must stay free all the time.
    needs: u64,
    least: u64,
}

impl Sizes {
    /// `limit` is that of all yards, `part` the guaranteed one of a yard, `all` the computer's memory.
    fn of(limit: u64, part: u64, all: u64) -> SandyardResult<Self> {
        if part < LEAST_PART_MIB {
            return Err(refusal(format!(
                "Ten yards need at least {} MiB for all yards together, and here it is {limit} MiB.",
                LEAST_PART_MIB * YARDS as u64
            ))
            .with_hint("Plain `sandyard prove` needs less."));
        }
        let extra = (all / EXTRA_PART).clamp(EXTRA_MIB.0, EXTRA_MIB.1);
        let line = limit * LINE_PERCENT / 100;
        let sizes = Self {
            limit,
            line,
            most: limit * MOST_PERCENT / 100,
            quiet: part * QUIET_PERCENT / 100,
            needs: line + extra,
            least: extra * 5 / 8,
        };
        if sizes.growth_seconds() > LONGEST_GROWTH {
            return Err(refusal(format!(
                "All yards together may use {limit} MiB here, and one yard would need too long to \
                 fill that."
            ))
            .with_hint(
                "Set `[shared] memory` to 38 GiB or less for this try. Plain `sandyard prove` works \
                 with every size.",
            ));
        }
        Ok(sizes)
    }

    fn here(rules: &Rules) -> SandyardResult<Self> {
        let limits = budget::limits(rules)?;
        let limit = limits.max_memory_bytes;
        let all = kib_of(&meminfo()?, "MemTotal").unwrap_or(0) / 1024;
        Self::of(limit / MIB, limits.part_of(limit) / MIB, all)
    }

    /// The memory limit of the greedy yard. It is above all that the yard can take beside nine others.
    fn most_of_one(&self) -> u64 {
        most_of_one_yard(self.limit * MIB) / MIB
    }

    /// Each of the ten starts goes by the same numbers.
    fn room_in(&self, free: &Free) -> SandyardResult<()> {
        let usable = free.usable / MIB;
        if usable >= self.needs {
            return Ok(());
        }
        Err(refusal(format!(
            "Ten yards need {} MiB of free memory here, and this computer has {usable} MiB.{} They take \
             up to {} MiB, and the rest stays free for your other programs.",
            self.needs,
            free.not_written_yet(self.needs * MIB),
            self.line
        ))
        .with_hint("Close programs that you do not need now, or try again later."))
    }

    /// Whether the other programs of this computer need the memory now.
    fn shortage(&self, free: Option<u64>, swapped: u64) -> Option<Trouble> {
        if let Some(free_mib) = free.filter(|free| *free < self.least) {
            let least_mib = self.least;
            return Some(Trouble::Short {
                free_mib,
                least_mib,
            });
        }
        (swapped > SWAP_MIB).then_some(Trouble::Swap { mib: swapped })
    }

    /// How long the greedy program grows until the line.
    fn growth_seconds(&self) -> u64 {
        let before = self.quiet * YARDS as u64;
        self.line.saturating_sub(before).div_ceil(EACH_SECOND_MIB)
    }

    /// The last order of the greedy yard.
    fn grow(&self) -> Order {
        let others = self.quiet * (YARDS as u64 - 1);
        Order::Grow {
            from: monotonic_ms(),
            mib: self.quiet - ITSELF_MIB,
            each_second: EACH_SECOND_MIB,
            most: self.most.saturating_sub(others + ITSELF_MIB),
        }
    }
}

fn refusal(reason: String) -> Refusal {
    Refusal::new(RefusalKind::SharedLimitExceeded, reason)
}

fn meminfo() -> SandyardResult<String> {
    fs::read_to_string("/proc/meminfo").map_err(failed("read the free memory"))
}

/// Everything that must be true before the ten start. It changes nothing and reserves nothing.
fn look_for_room(rules: &Rules, home: &Path, session: &Path) -> SandyardResult<Sizes> {
    let sizes = Sizes::here(rules)?;
    let (base, runtime) = (home.join(PLACE), session.join(SOCKETS));
    for unit in budget::running()? {
        let run = run_of(&unit).unwrap_or(&unit);
        // What an earlier try has left goes before the ten start.
        if is_written(&base, &runtime, run) {
            continue;
        }
        let who = who_is(&unit);
        let reason = format!(
            "{who} is running. The ten yards need the room of all yards, and Sandyard could end \
             yours when memory runs short.",
        );
        let hint = format!(
            "End it with `sandyard stop --run {}`, or try again when it has ended.",
            escape_untrusted(run.as_bytes(), 100)
        );
        return Err(refusal(reason).with_hint(&hint));
    }
    // A yard whose program still waits, for example for a disk, keeps memory of all yards.
    if budget::held_now()? > 0 {
        let reason = "A program of an earlier yard still waits, for example for a disk or a network \
                      folder, and keeps memory of all yards. The ten yards need the room of all \
                      yards.";
        let hint = "Wait until it has ended, or restart the computer.";
        return Err(refusal(reason.into()).with_hint(hint));
    }
    sizes.room_in(&Free::now()?)?;
    let reserve = rules.disk_reserve_bytes.saturating_add(DISK);
    crate::reserve::check_disk_above_reserve(home, reserve).map_err(|mut e| {
        let more = DISK >> 30;
        e.message += &format!(" Ten yards need {more} GiB more than the reserve.");
        e
    })?;
    Ok(sizes)
}

/// The number of the run in the name of its service.
fn run_of(unit: &str) -> Option<&str> {
    unit.strip_prefix("sandyard-")?.strip_suffix(".service")
}

fn who_is(unit: &str) -> String {
    match crate::service::yard_of_unit(unit) {
        Some(yard) => format!("The yard {yard}"),
        None => "Another yard".into(),
    }
}

/// The plan, before the question.
fn plan(sizes: &Sizes, server: Option<&str>) -> String {
    let gib = |mib: u64| format!("{:.1} GiB", mib as f64 / 1024.0);
    // With the starts, the calm and the removal, as measured, to the nearest minute.
    let ten = (PLAY_SECONDS as u64 + sizes.growth_seconds() + 25 + 30) / 60;
    let whole = ten + 1;
    let network = match server {
        None => "No agent, no sign-in and no network is used.".into(),
        Some(server) => format!(
            "No agent and no sign-in is used. The plain part connects to {server}, and the ten use \
             no network."
        ),
    };
    format!(
        "This tries ten yards at once on this computer.\n\
         \n\
         First the plain `sandyard prove`, in about 1 minute. Then ten yards with pretend agents, \
         in about {ten} minutes. Together about {whole} minutes.\n\
         The ten hold real memory, as real agents did when we measured them, and use the processors. \
         At the end one yard takes {EACH_SECOND_MIB} MiB more each second, until Sandyard stops it \
         for the others.\n\
         They take up to {} of memory. {} more must be free, and stays free for your other \
         programs.\n\
         If another yard starts, or your programs need the memory, all ten end at once. As long as \
         they run, a new yard of yours can be refused for lack of room.\n\
         {network} Everything is removed at the end, also after Ctrl-C.\n",
        gib(sizes.line),
        gib(sizes.needs - sizes.line),
    )
}

/// Goes on only after a yes.
fn ask(text: &str, yes: bool) -> SandyardResult<()> {
    let mut err = io::stderr();
    let written = err.write_all(text.as_bytes());
    if yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() || !err.is_terminal() || written.is_err() {
        let reason = "`prove --ten` asks before it starts, and here is no terminal for the answer. \
                      Nothing was started.";
        return Err(Refusal::new(RefusalKind::InvalidCommand, reason)
            .with_hint("In a script, use `sandyard prove --ten --yes`."));
    }
    // SAFETY: takes a plain number. What was typed before the question is no answer to it.
    unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) };
    let _ = write!(err, "\nStart? Type \"yes\" to confirm: ");
    let _ = err.flush();
    let mut answer = String::new();
    let read = io::stdin().lock().read_line(&mut answer);
    match read.is_ok() && answer.trim() == "yes" {
        true => Ok(()),
        false => Err(Refusal::new(
            RefusalKind::ApprovalRequired,
            "Nothing was started.",
        )),
    }
}

/// The plain `prove`, and then the ten. A refusal means that nothing was tried.
pub(crate) fn collect_with_ten(
    paths: &SandyardPaths,
    version: &str,
    server: Option<&str>,
    yes: bool,
) -> SandyardResult<Report> {
    let rules = crate::rules::load_rules_of_the_files(paths, None)?;
    let (home, session) = own_places()?;
    let (home, session) = (folders::real_place(&home)?, folders::real_place(&session)?);
    let nothing = |mut e: Refusal| {
        e.message += " Nothing was started.";
        e
    };
    let sizes = look_for_room(&rules, &home, &session).map_err(nothing)?;
    ask(&plan(&sizes, server), yes)?;
    let mut report = match planned("ten alone") {
        // Only a test build can have this plan. The list then says that nothing of it was tried.
        true => super::untried(version)?,
        false => collect(paths, version, server)?,
    };
    let late = LateEnd::hold();
    let ten = try_ten(&rules, &home, &session);
    drop(late);
    end_if_asked();
    report.ten = Some(ten);
    Ok(report)
}

fn try_ten(rules: &Rules, home: &Path, session: &Path) -> Ten {
    let mut found: Option<(Facts, Ours)> = None;
    let done = with_place(&STEPS, |place| {
        // Again, because the plain try took its time.
        let sizes = look_for_room(rules, home, session)?;
        asked_to_end()?;
        step_of(&STEPS, 2);
        place.folders(rules)?;
        if planned("no watch") {
            fs::write(place.at("config/sandyard/test-memory"), "off")
                .map_err(failed("prepare the ten yards"))?;
        }
        place.reach_and_make_a_project()?;
        found = Some(run_ten(place, &sizes)?);
        Ok(())
    });
    match (found, done) {
        (Some((facts, ours)), done) => {
            // Only a test build can have this plan. The program ends by itself after some minutes.
            if planned("leave a program")
                && let Ok(this) = std::env::current_exe()
            {
                let mut stays = std::process::Command::new(this);
                stays.args(["internal-prove", "stay", &ours.word]);
                let _ = stays.stdout(std::process::Stdio::null()).spawn();
            }
            let left = what_is_left(done, &ours);
            Ten {
                lines: judge(&facts, &left),
            }
        }
        (None, Err(e)) => {
            let hint = e.hint.map(|hint| format!(" {hint}")).unwrap_or_default();
            Ten::untried(&format!("{}{hint}", e.message))
        }
        (None, Ok(())) => Ten::untried("The ten did not start."),
    }
}

/// How somebody can know later that something is from this try.
struct Ours {
    word: String,
    units: BTreeSet<String>,
}

/// Looks again after everything was removed. `removed` is what the removal itself has said.
fn what_is_left(removed: SandyardResult<()>, ours: &Ours) -> Left {
    if let Err(e) = removed {
        let hint = e.hint.map(|hint| format!(" {hint}")).unwrap_or_default();
        let text = format!("{}{hint}", e.message);
        return match e.kind {
            // Something that is not from us lies there, or a yard needs more time to end.
            RefusalKind::UnsafeFolder | RefusalKind::YardRunning => Left::Unknown(text),
            _ => Left::Something(text),
        };
    }
    let programs = programs_with(&ours.word);
    if let Some(program) = programs.first() {
        return Left::Something(format!("A program of this try still works: {program}."));
    }
    match budget::running() {
        Ok(units) => match units.iter().find(|unit| ours.units.contains(*unit)) {
            Some(unit) => Left::Something(format!("A yard of this try still works: {unit}.")),
            None => Left::Nothing,
        },
        Err(e) => Left::Unknown(e.message),
    }
}

/// The numbers of the programs that have the word of this try in their command.
fn programs_with(word: &str) -> Vec<u32> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    let numbers = entries.filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok());
    let has_it = |number: &u32| {
        let line = fs::read(format!("/proc/{number}/cmdline")).unwrap_or_default();
        line.windows(word.len()).any(|part| part == word.as_bytes())
    };
    numbers.filter(has_it).collect()
}

// ---------------------------------------------------------------------------
// The helpers beside the ten
// ---------------------------------------------------------------------------

/// A thread that does something small again and again. Dropping it ends it and waits for that.
struct Beside {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Beside {
    fn start(mut work: impl FnMut(&AtomicBool) + Send + 'static) -> SandyardResult<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&stop);
        let thread = std::thread::Builder::new().spawn(move || work(&seen));
        let thread = thread.map_err(failed("prepare the ten yards"))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Beside {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The marks since the last question, and when the last one was there.
struct Written {
    marks: Marks,
    last: Instant,
}

impl Written {
    fn new(last: Instant) -> Self {
        Self {
            marks: Marks::default(),
            last,
        }
    }

    fn add(&mut self, now: Instant) {
        self.marks.add((now - self.last).saturating_sub(GLANCE));
        self.last = now;
    }

    /// One mark can still be on its way. It counts already now if it is late.
    fn take(&mut self, now: Instant) -> Marks {
        let mut marks = std::mem::take(&mut self.marks);
        let late = now.saturating_duration_since(self.last);
        marks.add_if_late(late.saturating_sub(GLANCE));
        marks
    }
}

/// The marks of a program outside, one each tenth of a second.
struct Marker {
    written: Arc<Mutex<Written>>,
    _beside: Beside,
}

impl Marker {
    fn start(file: &Path) -> SandyardResult<Self> {
        let file = File::create(file).map_err(failed("write a mark"))?;
        let written = Arc::new(Mutex::new(Written::new(Instant::now())));
        let marks = Arc::clone(&written);
        let is_late = planned("late mark");
        let beside = Beside::start(move |stop| {
            let mut number = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                sleep(GLANCE);
                // Only a test build can have this plan. It comes when the ten work.
                if is_late && number == 300 {
                    sleep(Duration::from_millis(1500));
                }
                let _ = file.write_at(&number.to_le_bytes(), 0);
                if let Ok(mut marks) = marks.lock() {
                    marks.add(Instant::now());
                }
                number += 1;
            }
        })?;
        Ok(Self {
            written,
            _beside: beside,
        })
    }

    /// What it has written since the last question.
    fn take(&self) -> Marks {
        self.written
            .lock()
            .map(|mut written| written.take(Instant::now()))
            .unwrap_or_default()
    }
}

/// Tells each yard what to do.
struct Orders {
    now: Arc<Mutex<[Order; YARDS]>>,
    homes: Vec<PathBuf>,
    _beside: Beside,
}

impl Orders {
    fn start(homes: Vec<PathBuf>) -> SandyardResult<Self> {
        let now = Arc::new(Mutex::new([Order::Wait; YARDS]));
        let (read, places) = (Arc::clone(&now), homes.clone());
        let beside = Beside::start(move |stop| {
            while !stop.load(Ordering::Relaxed) {
                Self::write(&read, &places);
                sleep(REPEAT);
            }
        })?;
        Ok(Self {
            now,
            homes,
            _beside: beside,
        })
    }

    /// The lock is held meanwhile, so an old order never comes after a new one.
    fn write(now: &Mutex<[Order; YARDS]>, homes: &[PathBuf]) {
        if let Ok(orders) = now.lock() {
            for (home, order) in homes.iter().zip(*orders) {
                // A yard that is not there yet, or not any more, gets none.
                if home.is_dir() {
                    let _ = write_order(home, order);
                }
            }
        }
    }

    fn set(&self, order: impl Fn(usize) -> Order) {
        if let Ok(mut orders) = self.now.lock() {
            *orders = std::array::from_fn(order);
        }
        Self::write(&self.now, &self.homes);
    }
}

/// The launchers of the ten, as far as they were started. Dropping it asks all of them at the same time to
/// end, so that Ctrl-C does not wait for one after the other.
struct Yards(Vec<Running>);

impl Drop for Yards {
    fn drop(&mut self) {
        for running in &mut self.0 {
            if !running.has_ended() {
                // SAFETY: the child is not waited for yet, so this number is still its own.
                unsafe { libc::kill(running.child.id() as i32, libc::SIGTERM) };
            }
        }
    }
}

/// The look at the whole computer, ten times a second.
struct Glance<'a> {
    place: &'a Place,
    sizes: Sizes,
    /// The group of all yards. It is there once the first yard works.
    slice: Option<PathBuf>,
    units: BTreeSet<String>,
    /// What Linux had written to the swap before, in MiB.
    swapped: u64,
    /// Another yard that the last look has seen.
    stranger: Option<String>,
    highest: u64,
}

impl<'a> Glance<'a> {
    fn new(place: &'a Place, sizes: Sizes) -> Self {
        Self {
            place,
            sizes,
            slice: None,
            units: BTreeSet::new(),
            swapped: swapped_mib(&fs::read_to_string(VMSTAT).unwrap_or_default()),
            stranger: None,
            highest: 0,
        }
    }

    /// Finds the group of all yards, and notes this yard as ours.
    fn add(&mut self, run: &str) {
        self.units.insert(format!("sandyard-{run}.service"));
        if self.slice.is_none() {
            let words = ["show", "-p", "ControlGroup", "--value", budget::SLICE];
            let group = manager(SYSTEMCTL, &words).unwrap_or_default();
            let group = group.trim().trim_start_matches('/');
            if group.ends_with(budget::SLICE) {
                self.slice = Some(Path::new("/sys/fs/cgroup").join(group));
            }
        }
    }

    fn trouble(&mut self) -> Option<Trouble> {
        let read = |file| fs::read_to_string(file).unwrap_or_default();
        // A test of the ten must not hang on what other programs move to the swap. Only a test build can
        // have this plan, and the rule itself has a test of its own.
        let vmstat = match planned("no look at the swap") {
            true => String::new(),
            false => read(VMSTAT),
        };
        self.trouble_in(&read("/proc/meminfo"), &vmstat)
    }

    /// The same with these texts of Linux.
    fn trouble_in(&mut self, meminfo: &str, vmstat: &str) -> Option<Trouble> {
        let free = kib_of(meminfo, "MemAvailable").map(|kib| kib / 1024);
        let swapped = swapped_mib(vmstat).saturating_sub(self.swapped);
        if let Some(trouble) = self.sizes.shortage(free, swapped) {
            return Some(trouble);
        }
        if self.units.is_empty() {
            // The group comes with the first yard.
            return None;
        }
        let entries = self
            .slice
            .as_ref()
            .and_then(|slice| fs::read_dir(slice).ok());
        let Some(entries) = entries else {
            return Some(Trouble::Unseen);
        };
        let mut held = 0;
        let mut stranger = None;
        for entry in entries.flatten() {
            let unit = entry.file_name().to_string_lossy().into_owned();
            let Some(run) = run_of(&unit).filter(|run| is_run_number(run)) else {
                continue;
            };
            if !self.units.contains(&unit) {
                if !is_written(&self.place.base, &self.place.runtime, run) {
                    stranger = Some(unit);
                    continue;
                }
                self.units.insert(unit);
            }
            held += held_in_group(&entry.path()).unwrap_or(0) / MIB;
        }
        self.highest = self.highest.max(held);
        // Twice, so that a yard of ours that just ends is never taken for one of the user.
        let is_sure = stranger.is_some() && stranger == self.stranger;
        self.stranger.clone_from(&stranger);
        stranger.filter(|_| is_sure).map(|unit| {
            let who = crate::service::yard_of_unit(&unit).map(|yard| yard.to_string());
            Trouble::Foreign(who.unwrap_or(unit))
        })
    }
}

const VMSTAT: &str = "/proc/vmstat";

/// How much Linux has written to the swap since the start of the computer, in MiB.
fn swapped_mib(vmstat: &str) -> u64 {
    let mut lines = vmstat.lines();
    let pages = lines.find_map(|line| line.strip_prefix("pswpout ")?.trim().parse().ok());
    // SAFETY: takes a constant and no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.unwrap_or(0_u64) * page.max(0) as u64 / MIB
}

// ---------------------------------------------------------------------------
// The ten
// ---------------------------------------------------------------------------

/// One look at everything until `is_over` or something went wrong. `spared` may end.
fn watch(
    glance: &mut Glance,
    yards: &mut Yards,
    spared: Option<usize>,
    mut is_over: impl FnMut(&mut Yards) -> bool,
) -> SandyardResult<Option<Trouble>> {
    loop {
        asked_to_end()?;
        if let Some(trouble) = glance.trouble() {
            return Ok(Some(trouble));
        }
        for (yard, running) in yards.0.iter_mut().enumerate() {
            if Some(yard) != spared && running.has_ended() {
                let end = glance.place.end_of_run(running);
                return Ok(Some(Trouble::Ended { yard, end }));
            }
        }
        if is_over(yards) {
            return Ok(None);
        }
        sleep(GLANCE);
    }
}

fn wait_for(time: Duration) -> impl FnMut(&mut Yards) -> bool {
    let by = Instant::now() + time;
    move |_| Instant::now() >= by
}

fn run_ten(place: &Place, sizes: &Sizes) -> SandyardResult<(Facts, Ours)> {
    let plan = timetable(sizes.line);
    let marker = Marker::start(&place.at("life/mark"))?;
    let begin = Instant::now();
    while begin.elapsed() < NORMAL {
        asked_to_end()?;
        sleep(GLANCE);
    }
    let mut facts = Facts {
        limit_mib: sizes.limit,
        line_mib: sizes.line,
        worked: Duration::ZERO,
        highest_mib: 0,
        small_tasks: plan.small_tasks,
        large_pieces: plan.large_pieces,
        trouble: None,
        growth: None,
        still: [None; YARDS],
        finished: [false; YARDS],
        before: marker.take(),
        marks: Marks::default(),
    };
    step_of(&STEPS, 3);
    let homes = (0..YARDS).map(|yard| place.yards().join(name(yard)).join("home"));
    let orders = Orders::start(homes.collect())?;
    let mut yards = Yards(Vec::new());
    let mut glance = Glance::new(place, *sizes);
    facts.trouble = act(
        place,
        sizes,
        &plan,
        &orders,
        &mut yards,
        &mut glance,
        &mut facts,
    )?;
    // Also after trouble: this gives back all memory at once.
    orders.set(|_| Order::Finish);
    step_of(&STEPS, 6);
    for (yard, running) in yards.0.iter_mut().enumerate() {
        let ended = running.end(CHILD_TIME)?;
        if let Some(said) = Said::last_in(&ended.out) {
            facts.still[yard] = said.still(place.moment_of_the_end(running));
            facts.finished[yard] = said.has_finished;
        }
    }
    // The look needs one more yard. After any trouble nobody asks for it, and this computer may need the room.
    if facts.trouble.is_none()
        && let Some(growth) = &mut facts.growth
        && growth.ended.is_some()
    {
        let files = place.files_of_the_greedy();
        asked_to_end()?;
        growth.files = files.unwrap_or_else(|e| Err(e.message));
    }
    facts.marks = marker.take();
    let ours = Ours {
        word: place.word.clone(),
        units: glance.units,
    };
    Ok((facts, ours))
}

/// The start of all ten, their work, and the greedy yard at the end.
fn act(
    place: &Place,
    sizes: &Sizes,
    plan: &Timetable,
    orders: &Orders,
    yards: &mut Yards,
    glance: &mut Glance,
    facts: &mut Facts,
) -> SandyardResult<Option<Trouble>> {
    for (yard, tape) in plan.tapes.iter().enumerate() {
        let script = Script {
            word: place.word.clone(),
            tape: tape.clone(),
        };
        yards.0.push(place.start_one_of_ten(yard, &script, sizes)?);
        let why = |running: &Running| {
            let text = Running::read(&running.err);
            let begin = "sandyard: refused: ";
            let words = text.split_once(begin).map_or(&*text, |(_, words)| words);
            escape_untrusted(words.trim().replace('\n', " ").as_bytes(), 500)
        };
        let mut trouble = None;
        let run = yards.0[yard].until(START_TIME, |running| {
            trouble = glance.trouble();
            let run = ready(&Running::read(&running.err)).map(|(_, run)| run);
            let is_over = trouble.is_some() || run.is_some() || running.has_ended();
            Ok(is_over.then_some(run))
        })?;
        if trouble.is_some() {
            return Ok(trouble);
        }
        let Some(run) = run.flatten() else {
            let why = why(&yards.0[yard]);
            return Ok(Some(Trouble::NotStarted { yard, why }));
        };
        glance.add(&run);
    }
    step_of(&STEPS, 4);
    glance.highest = 0;
    let from = monotonic_ms();
    orders.set(|_| Order::Play { from });
    let begin = Instant::now();
    let time = match planned("short work") {
        true => 15,
        false => PLAY_SECONDS as u64,
    };
    let time = Duration::from_secs(time);
    let trouble = watch(glance, yards, None, wait_for(time))?;
    (facts.worked, facts.highest_mib) = (begin.elapsed(), glance.highest);
    if trouble.is_some() {
        return Ok(trouble);
    }

    step_of(&STEPS, 5);
    let mib = sizes.quiet - ITSELF_MIB;
    orders.set(|_| Order::Hold { mib });
    let trouble = watch(glance, yards, None, wait_for(SETTLE))?;
    if trouble.is_some() {
        return Ok(trouble);
    }
    glance.highest = 0;
    let grow = sizes.grow();
    let begin = Instant::now();
    orders.set(|yard| match yard {
        GREEDY => grow,
        _ => Order::Hold { mib },
    });
    let by = begin + Duration::from_secs(sizes.growth_seconds()) + PATIENCE;
    let mut after = None;
    let trouble = watch(glance, yards, Some(GREEDY), |yards| {
        if yards.0[GREEDY].has_ended() {
            after = Some(begin.elapsed());
        }
        after.is_some() || Instant::now() >= by
    })?;
    let mut growth = Growth {
        ended: after.map(|after| (after, place.end_of_run(&yards.0[GREEDY]))),
        highest_mib: glance.highest,
        files: Err("nobody has looked".into()),
    };
    let trouble = match trouble {
        // The others must go on after that.
        None if after.is_some() => watch(glance, yards, Some(GREEDY), wait_for(AFTER))?,
        other => other,
    };
    growth.highest_mib = growth.highest_mib.max(glance.highest);
    facts.growth = Some(growth);
    Ok(trouble)
}

impl Place {
    /// One of the ten, started as every user starts a yard.
    fn start_one_of_ten(
        &self,
        yard: usize,
        script: &Script,
        sizes: &Sizes,
    ) -> SandyardResult<Running> {
        let limit = match yard {
            GREEDY => sizes.most_of_one(),
            _ => sizes.most_of_one().min(LIMIT_MIB),
        };
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get().min(2));
        let script = serde_json::to_string(script);
        let script = script.map_err(|e| failed("prepare the ten yards")(e.into()))?;
        let mut command = self.command()?;
        command.args(["run", "--yard", &name(yard)]);
        command.args(["--memory", &format!("{limit}M"), "--cpus"]);
        command.args([&cpus.to_string(), "--time-limit", TIME]);
        command.args(["--max-processes", &PROCESSES.to_string(), "--"]);
        command.args([STARTER[0], "internal-prove", "ten", &script]);
        let mut running = self.start(command, &name(yard))?;
        // The ten wait only for each other, and that says nothing to the user.
        running.is_told = true;
        Ok(running)
    }

    /// What the log of the run of this launcher says.
    fn log_of(&self, running: &Running) -> Option<Vec<LogEvent>> {
        let (_, run) = ready(&Running::read(&running.err))?;
        let log = self.at("state/sandyard/logs").join(format!("{run}.jsonl"));
        Some(read_run_log(&log).ok()?.events)
    }

    /// Why it has ended.
    fn end_of_run(&self, running: &Running) -> End {
        end_with_cause_of(&self.log_of(running)?)
    }

    /// When it has ended, in milliseconds.
    fn moment_of_the_end(&self, running: &Running) -> Option<u64> {
        let events = self.log_of(running)?;
        events.iter().rev().find_map(|event| match event {
            LogEvent::End { time, .. } => Some(time.unix_ms()),
            _ => None,
        })
    }

    /// Whether the commit and the loose file of the greedy yard are there.
    fn files_of_the_greedy(&self) -> SandyardResult<Result<bool, String>> {
        let folder = self.yards().join(name(GREEDY));
        let entries = fs::read_dir(&folder).into_iter().flatten().flatten();
        let mut copies = entries.map(|entry| entry.path()).filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("copy-") && path.is_dir()
        });
        let loose = copies.next().map(|copy| copy.join(LOOSE));
        let loose = loose.and_then(|file| fs::read_to_string(file).ok());
        if loose.as_deref() != Some(&*self.word) {
            return Ok(Ok(false));
        }
        let mut command = self.command()?;
        command.args(["result", "--yard", &name(GREEDY), "--json"]);
        let ended = self.start(command, "result")?.end(CHILD_TIME)?;
        let value: serde_json::Value = serde_json::from_str(&ended.out).unwrap_or_default();
        Ok(match value["data"]["commits"].as_u64() {
            Some(commits) => Ok(commits >= 1),
            None => Err("`sandyard result` gave no answer".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The memory of a computer, its shared limit and the guaranteed part, as `budget` computes them.
    fn computer(all: u64) -> Sizes {
        let limit = (all / 2).min(12 * 1024);
        Sizes::of(limit, (limit / 10).min(768), all).unwrap()
    }

    #[test]
    fn the_sizes_leave_room_for_the_other_programs() {
        for (all, needs, least) in [
            (3_900, 2_779, 640),
            (7_900, 4_579, 640),
            (11_900, 6_842, 929),
            (15_900, 9_142, 1_241),
            (32_000, 13_107, 1_280),
        ] {
            let sizes = computer(all);
            assert_eq!((sizes.needs, sizes.least), (needs, least), "{all}");
            // Also when nobody stops the greedy yard, more is left than what ends everything, and
            // its program stays below the shared limit.
            assert!(sizes.needs - sizes.most > sizes.least, "{sizes:?}");
            assert!(sizes.most < sizes.limit && sizes.line < sizes.most);
            assert!(sizes.quiet > ITSELF_MIB);
            // It holds what the others leave, and grows for at most a minute.
            assert!((1..=60).contains(&sizes.growth_seconds()), "{sizes:?}");
            let Order::Grow { mib, most, .. } = sizes.grow() else {
                panic!("{sizes:?}");
            };
            assert_eq!(most + ITSELF_MIB + 9 * sizes.quiet, sizes.most);
            assert_eq!(mib + ITSELF_MIB, sizes.quiet);
            // Its own limit does not stop it first.
            assert!(sizes.most_of_one() > most + ITSELF_MIB, "{sizes:?}");
            let free = |available: u64, unwritten: u64| Free {
                available: available * MIB,
                usable: (available - unwritten) * MIB,
                needs: 512 * MIB,
            };
            sizes.room_in(&free(needs, 0)).unwrap();
            let refusal = sizes.room_in(&free(needs - 1, 0)).unwrap_err();
            let words = format!("{needs} MiB of free memory here");
            assert!(refusal.message.contains(&words), "{refusal}");
            assert!(!refusal.message.contains("the disk"), "{refusal}");
            // Files that the disk does not have yet do not count, as at each of the ten starts.
            sizes.room_in(&free(needs + 300, 300)).unwrap();
            let refusal = sizes.room_in(&free(needs + 299, 300)).unwrap_err();
            let words = format!(
                "this computer has {} MiB. Another 300 MiB are files that the disk still has to write",
                needs - 1
            );
            assert!(refusal.message.contains(&words), "{refusal}");
        }
        assert!(Sizes::of(1_599, 159, 15_900).is_err());
        Sizes::of(1_600, 160, 15_900).unwrap();
        // The setting of an owner can be so large that the yards would end before the line.
        let gib = |limit: u64| Sizes::of(limit * 1024, 768, 128 * 1024);
        assert!(gib(38).unwrap().growth_seconds() <= LONGEST_GROWTH);
        let refusal = gib(39).unwrap_err();
        assert!(refusal.message.contains("may use 39936 MiB"), "{refusal}");
    }

    /// Also when nobody stops the greedy yard, the ten together pass the line clearly and stay below the hard limit.
    #[test]
    fn the_greedy_yard_passes_the_line_and_stays_below_the_hard_limit() {
        // Measured: what each of the ten holds beside its program, in MiB. See `ITSELF_MIB`.
        for itself in [16, 18] {
            for limit in [1600, 1950, 3950, 7950] {
                let sizes = Sizes::of(limit, (limit / 10).min(768), 15_900).unwrap();
                let Order::Grow { most, .. } = sizes.grow() else {
                    panic!("{sizes:?}");
                };
                let quiet = sizes.quiet - ITSELF_MIB + itself;
                let all = 9 * quiet + most + itself;
                let what = format!("{all} MiB with {itself} MiB for each yard, {sizes:?}");
                assert!(all * 100 >= sizes.line * 103, "{what}");
                assert!(all < sizes.limit, "{what}");
            }
        }
    }

    #[test]
    fn a_look_sees_when_others_need_the_memory_and_when_it_sees_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let place = Place {
            base: folder.path().join("base"),
            runtime: folder.path().join("runtime"),
            word: "word".into(),
        };
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let vmstat = |mib: u64| format!("pswpin 9\npswpout {}\nx 1\n", mib * MIB / page);
        let meminfo = |mib: u64| format!("MemTotal: 9 kB\nMemAvailable:   {} kB\n", mib * 1024);
        let mut glance = Glance::new(&place, computer(15_900));
        glance.swapped = 1_000;
        assert_eq!(glance.trouble_in(&meminfo(1_241), &vmstat(1_064)), None);
        assert_eq!(
            glance.trouble_in(&meminfo(1_241), &vmstat(1_065)),
            Some(Trouble::Swap { mib: 65 })
        );
        assert_eq!(
            glance.trouble_in(&meminfo(1_240), &vmstat(1_000)),
            Some(Trouble::Short {
                free_mib: 1_240,
                least_mib: 1_241
            })
        );
        // With the first yard there must be a group of all yards.
        glance.units.insert("sandyard-1.service".into());
        let (free, swap) = (meminfo(9_000), vmstat(1_000));
        assert_eq!(glance.trouble_in(&free, &swap), Some(Trouble::Unseen));
        glance.slice = Some(folder.path().join("nothing"));
        assert_eq!(glance.trouble_in(&free, &swap), Some(Trouble::Unseen));
        glance.slice = Some(folder.path().into());
        assert_eq!(glance.trouble_in(&free, &swap), None);
        // The file of this computer has the line too.
        let text = fs::read_to_string(VMSTAT).unwrap();
        assert!(text.contains("\npswpout "), "{text}");
    }

    #[test]
    fn the_plan_says_the_memory_and_both_times() {
        let text = plan(&computer(15_900), None);
        for part in [
            "in about 1 minute.",
            "in about 3 minutes. Together about 4 minutes.",
            "up to 7.0 GiB of memory. 1.9 GiB more must be free",
            "until Sandyard stops it for the others",
            "all ten end at once",
            "no network is used",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        let text = plan(&computer(15_900), Some("example.com"));
        assert!(!text.contains("no network is used"), "{text}");
        assert!(
            text.contains("The plain part connects to example.com, and the ten use no network")
        );
    }

    #[test]
    fn a_program_that_is_left_is_found() {
        let word = format!("left-of-a-test-{}", std::process::id());
        assert!(programs_with(&word).is_empty());
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 60; true", &word])
            .spawn()
            .unwrap();
        let found = programs_with(&word);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(found, [child.id()]);
        assert!(programs_with(&word).is_empty());
    }

    #[test]
    fn a_marker_notes_how_late_it_was() {
        let folder = tempfile::tempdir().unwrap();
        let marker = Marker::start(&folder.path().join("mark")).unwrap();
        sleep(Duration::from_millis(450));
        let marks = marker.take();
        assert!((1..=4).contains(&marks.count), "{marks:?}");
        drop(marker);
        assert!(folder.path().join("mark").metadata().unwrap().len() > 0);
        // The last one may still be on its way when somebody asks.
        let begin = Instant::now();
        let mut written = Written::new(begin);
        written.add(begin + GLANCE);
        let late = Duration::from_millis(1_700);
        assert_eq!(written.take(begin + 2 * GLANCE).count, 1);
        assert_eq!(written.take(begin + 2 * GLANCE + late).longest, late);
    }

    #[test]
    fn the_last_order_goes_only_to_homes_that_are_there() {
        let folder = tempfile::tempdir().unwrap();
        let homes: Vec<_> = (0..YARDS).map(|i| folder.path().join(name(i))).collect();
        fs::create_dir(&homes[2]).unwrap();
        let orders = Orders::start(homes.clone()).unwrap();
        orders.set(|_| Order::Finish);
        drop(orders);
        let text = fs::read_to_string(homes[2].join("prove-order")).unwrap();
        assert!(text.contains("Finish"), "{text}");
        assert!(!homes[1].exists());
    }
}
