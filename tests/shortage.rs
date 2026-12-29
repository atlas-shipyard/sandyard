//! Real yards that want more memory than there is. Everything here fills memory or stops and kills
//! supervisors, so it runs only in the throwaway machine of the workflow.
#![cfg(debug_assertions)]
mod helpers;
use helpers::{
    failpoints::*,
    git::with_no_auto_maintenance_sh,
    memory::{everything_is_written, outside_leaves},
    owner::{Owner, end, property, unit},
    terminal::Guard,
};
use sandyard::types::*;
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

const MIB: u64 = 1 << 20;
const SOON: Duration = Duration::from_secs(60);

/// It commits one file, leaves another one without a commit, and then does what `~/want` says: the
/// memory in MiB, and how much more of it in each second. Half of it is in files that have no name,
/// which no list of processes shows. The other half it marks as no longer needed and uses it again,
/// so that the kernel lists it among the files. It writes a mark every 20 ms, with the time since the last one.
/// For `~/cache` it writes and reads a file, which then stays in memory as file cache.
const PROGRAM: &str = r#"
git config user.name a; git config user.email a@b
echo kept > committed.txt && git add committed.txt && git commit -qm kept && echo loose > loose.txt
exec /usr/bin/python3 -c '
import mmap, os, time
home, have, last = os.environ["HOME"], [], time.monotonic()
marks = open(home + "/marks", "a", buffering=1)
while not os.path.exists(home + "/done"):
    if os.path.exists(home + "/cache"):
        os.remove(home + "/cache")
        os.system("(head -c 330M /dev/zero > ~/files && sync ~/files && cat ~/files > /dev/null) &")
    try:
        want, rate = map(int, open(home + "/want").read().split())
    except (OSError, ValueError):
        want, rate = 0, 0
    for _ in range(min(max(0, want - len(have)), max(1, rate // 50))):
        kind = mmap.MAP_SHARED if len(have) % 2 else mmap.MAP_PRIVATE
        have.append(mmap.mmap(-1, 1 << 20, kind | mmap.MAP_ANONYMOUS))
        have[-1].write(bytes([1]) * (1 << 20))
        if kind == mmap.MAP_PRIVATE:
            have[-1].madvise(mmap.MADV_FREE)
            have[-1][:] = bytes([2]) * (1 << 20)
    while len(have) > want:
        have.pop().close()
    now = time.monotonic()
    marks.write(f"{(now - last) * 1000:.0f} {len(have)}\n")
    last = now
    time.sleep(0.02)
'"#;

/// All yards of this user share one slice, so these tests run one after the other.
fn alone() -> Option<(MutexGuard<'static, ()>, Yards)> {
    static ONE: Mutex<()> = Mutex::new(());
    if !may_flood() {
        return None;
    }
    let turn = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (owner, before) = (Owner::new()?, (0, 0));
    let all = vec![];
    Some((turn, Yards { all, owner, before }))
}

struct Yard {
    name: String,
    launcher: Guard,
    run: String,
    supervisor: i32,
    group: PathBuf,
}

/// Yards with a limit of 512 MiB each.
struct Yards {
    all: Vec<Yard>,
    owner: Owner,
    /// The last order, and how often the kernel met the shared limit, before all of this.
    before: (u64, u64),
}

impl Yards {
    /// Starts `many` yards. A tenth of `shared` MiB is the part of each.
    fn start(&mut self, shared: u64, many: usize) {
        let text = format!("[shared]\nmemory = \"{shared}MiB\"\n");
        self.owner.rules(&text);
        (0..many).for_each(|_| self.one_more());
        self.before = (last_order(), self.wall_hits());
    }

    fn one_more(&mut self) {
        let name = format!("yard-{}", self.all.len() + 1);
        let before = self.owner.runs();
        let mut run = self.owner.sandyard();
        run.args(["run", "--memory", "512M", "--max-processes", "128"]);
        run.args(["--cpus", "1", "--time-limit", "1200s", "--yard", &name]);
        run.args(["--", "/bin/sh", "-c", &with_no_auto_maintenance_sh(PROGRAM)]);
        run.stdin(Stdio::null());
        run.stdout(Stdio::null()).stderr(Stdio::piped());
        let launcher = Guard(run.spawn().unwrap());
        let marks = self.owner.home(&name).join("marks");
        until("the yard runs", SOON, || marks.exists());
        let mut runs = self.owner.runs().into_iter();
        let run = runs.find(|run| !before.contains(run)).unwrap();
        let its = |(_, line): &&(i32, String)| line.contains(" internal-supervisor");
        let supervisor = processes(&unit(&run)).iter().find(its).unwrap().0;
        let group = property(&unit(&run), "ControlGroup");
        self.all.push(Yard {
            name,
            launcher,
            run,
            supervisor,
            group: format!("/sys/fs/cgroup{group}").into(),
        });
    }

    /// What the kernel cannot take back from this yard, in MiB, worked out here once more.
    fn held(&self, i: usize) -> u64 {
        let group = &self.all[i].group;
        let read = |name: &str| fs::read_to_string(group.join(name)).unwrap_or_default();
        let all: u64 = read("memory.current").trim().parse().unwrap_or(0);
        let stat = read("main/memory.stat");
        let of = |key: &str| {
            let line = stat.lines().find_map(|line| line.strip_prefix(key));
            line.map_or(0, |n| n.trim().parse::<u64>().unwrap())
        };
        let files = of("active_file ") + of("inactive_file ");
        let files = files.min(of("file ").saturating_sub(of("shmem ") + of("unevictable ")));
        let back = files + of("slab_reclaimable ").min(128 * MIB);
        all.saturating_sub(back) / MIB
    }

    /// Lets the whole yard grow to this amount, with everything that is in it beside the program.
    fn grows(&self, i: usize, mib: u64, rate: u64) {
        let beside = self.held(i) - self.program_has(i);
        assert!(beside < mib, "a yard alone holds {beside} MiB");
        let home = self.owner.home(&self.all[i].name);
        fs::write(home.join("want.new"), format!("{} {rate}", mib - beside)).unwrap();
        fs::rename(home.join("want.new"), home.join("want")).unwrap();
    }

    fn holds(&self, i: usize, mib: u64) {
        self.grows(i, mib, 400);
        until("the yard holds it", SOON, || self.held(i) + 6 >= mib);
    }

    /// The file cache of this yard in MiB.
    fn cache(&self, i: usize) -> u64 {
        let stat = fs::read_to_string(self.all[i].group.join("main/memory.stat")).unwrap();
        let of = |key: &str| {
            let line = stat.lines().find_map(|line| line.strip_prefix(key));
            line.unwrap().trim().parse::<u64>().unwrap()
        };
        (of("file ") - of("shmem ")) / MIB
    }

    fn marks(&self, i: usize) -> Vec<(u64, u64)> {
        let home = self.owner.home(&self.all[i].name);
        let text = fs::read_to_string(home.join("marks")).unwrap();
        let whole = text.rsplit_once('\n').map_or("", |(whole, _)| whole);
        let number = |n: &str| n.parse::<u64>().unwrap();
        let line = |line: &str| {
            line.split_once(' ')
                .map(|(gap, has)| (number(gap), number(has)))
        };
        whole.lines().map(|text| line(text).unwrap()).collect()
    }

    fn program_has(&self, i: usize) -> u64 {
        self.marks(i).last().unwrap().1
    }

    /// Whether programs live in the yard, as the kernel says it.
    fn lives(&self, i: usize) -> bool {
        let events = self.all[i].group.join("main/cgroup.events");
        fs::read_to_string(events).is_ok_and(|text| text.contains("populated 1"))
    }

    fn ended(&self) -> Vec<usize> {
        (0..self.all.len()).filter(|i| !self.lives(*i)).collect()
    }

    fn until_it_ends(&self, i: usize) {
        let end = Instant::now() + SOON;
        while self.lives(i) {
            assert!(
                Instant::now() < end,
                "yard {i} lives on: {}",
                self.all_of(i)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What there is to know when a yard does not end.
    fn all_of(&self, i: usize) -> String {
        let read = |path: PathBuf| fs::read_to_string(path).unwrap_or_else(|e| e.to_string());
        let state = |pid: &str| {
            let of = |name: &str| read(format!("/proc/{pid}/{name}").into());
            let status = of("status");
            let mut lines = status.lines();
            let state = lines.find(|line| line.starts_with("State:")).unwrap_or("");
            format!("{pid} {} {state} in {}", of("comm").trim(), of("wchan"))
        };
        let supervisors: Vec<_> = self.all.iter().map(|yard| yard.supervisor).collect();
        let supervisors: Vec<_> = supervisors.iter().map(|p| state(&p.to_string())).collect();
        let group = &self.all[i].group;
        let programs = read(group.join("main/cgroup.procs"));
        let programs: Vec<_> = programs.lines().map(state).collect();
        let marks = self.marks(i);
        format!(
            "{}\nprogram has {:?}, {} marks\nprograms {programs:#?}\nsupervisors {supervisors:#?}\n\
             the kernel in the yard:\n{}in the slice:\n{}",
            self.shown(),
            marks.last(),
            marks.len(),
            read(group.join("main/memory.events")),
            read(self.slice().join("memory.events.local")),
        )
    }

    fn until_one_ends(&self) {
        until("a yard ends", SOON, || !self.ended().is_empty());
    }

    /// Exactly these have ended, also a while later, and the others write marks.
    fn only(&self, ended: &[usize]) {
        until("the right ones have ended", SOON, || self.ended() == ended);
        let all = 0..self.all.len();
        let others: Vec<_> = all.filter(|i| !ended.contains(i)).collect();
        let before: Vec<_> = others.iter().map(|i| self.marks(*i).len()).collect();
        std::thread::sleep(Duration::from_secs(4));
        assert_eq!(self.ended(), ended, "{}", self.shown());
        for (i, before) in others.iter().zip(before) {
            let marks = self.marks(*i);
            assert!(marks.len() > before + 20, "yard {i} stands still");
            let longest = marks.iter().map(|(gap, _)| *gap).max().unwrap();
            println!("yard {i}: {longest} ms without a mark at most");
            assert!(longest < 1_000, "yard {i}: {longest} ms");
        }
    }

    /// It ended for its memory, says so, and its work is there.
    fn ended_for_memory(&mut self, i: usize) {
        let words = self.ended_somehow(i);
        let said = "\nThe yard was ended because memory ran out.\n";
        assert!(words.contains(said), "{words}");
        let end = self.owner.end_in_log(&self.all[i].run).0;
        assert_eq!(end, EndReason::MemoryLimitExceeded);
    }

    fn ended_somehow(&mut self, i: usize) -> String {
        let yard = &mut self.all[i];
        let mut words = String::new();
        let mut errors = yard.launcher.0.stderr.take().unwrap();
        errors.read_to_string(&mut words).unwrap();
        let code = yard.launcher.end().code();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{words}");
        self.work_is_there(i);
        words
    }

    fn work_is_there(&self, i: usize) {
        let copy = self.copy(i);
        assert_eq!(
            fs::read_to_string(copy.join("loose.txt")).unwrap(),
            "loose\n"
        );
        assert_eq!(git(&copy, &["log", "-1", "--format=%s"]), "kept\n");
        assert_eq!(git(&copy, &["show", "HEAD:committed.txt"]), "kept\n");
        assert_eq!(git(&copy, &["status", "--porcelain"]), "?? loose.txt\n");
    }

    fn copy(&self, i: usize) -> PathBuf {
        let yards = self.owner.paths().yards_dir;
        let mut todo = vec![yards.join(&self.all[i].name)];
        while let Some(dir) = todo.pop() {
            if dir.join("loose.txt").exists() {
                return dir;
            }
            let all = fs::read_dir(dir).into_iter().flatten().flatten();
            todo.extend(
                all.filter(|e| e.file_type().unwrap().is_dir())
                    .map(|e| e.path()),
            );
        }
        panic!("the copy of yard {i} has gone")
    }

    /// Which yard's supervisor came first to the planned step.
    fn first(&self) -> usize {
        let file = self.settings("test-memory-hit");
        until("a supervisor comes to the step", SOON, || file.exists());
        let pid: i32 = fs::read_to_string(file).unwrap().parse().unwrap();
        let its = |yard: &Yard| yard.supervisor == pid;
        self.all.iter().position(its).unwrap()
    }

    fn settings(&self, name: &str) -> PathBuf {
        self.owner.paths().config_file.with_file_name(name)
    }

    fn plan(&self, plan: &str) {
        let _ = fs::remove_file(self.settings("test-memory-hit"));
        fs::write(self.settings("test-memory"), plan).unwrap();
    }

    fn slice(&self) -> PathBuf {
        self.all[0].group.parent().unwrap().to_owned()
    }

    /// How often the shared limit of the kernel had to end somebody.
    fn wall_hits(&self) -> u64 {
        let text = fs::read_to_string(self.slice().join("memory.events.local")).unwrap();
        let line = text.lines().find_map(|line| line.strip_prefix("oom "));
        line.unwrap().trim().parse().unwrap()
    }

    /// The kernel had nothing to do, and so many yards were ended by an order.
    fn by_orders(&self, ended: usize) {
        let orders = self.orders().into_iter();
        let taken = orders.filter(|(_, state)| ENDS.contains(state)).count();
        assert_eq!(taken, ended, "{}", self.shown());
        assert_eq!(self.wall_hits(), self.before.1, "{}", self.shown());
    }

    /// Since the start.
    fn orders(&self) -> Vec<(u32, u64)> {
        let all = orders().into_iter();
        let new = all.filter(|(number, ..)| *number > self.before.0);
        new.map(|(_, group, state)| (group, state)).collect()
    }

    fn shown(&self) -> String {
        let held: Vec<_> = (0..self.all.len()).map(|i| self.held(i)).collect();
        let (ended, orders) = (self.ended(), self.orders());
        format!("held {held:?}, ended {ended:?}, orders {orders:?}")
    }

    /// Ends the others in an orderly way.
    fn finish(mut self, ended: &[usize]) {
        for (i, yard) in self.all.iter().enumerate() {
            if !ended.contains(&i) {
                fs::write(self.owner.home(&yard.name).join("done"), "").unwrap();
            }
        }
        for i in 0..self.all.len() {
            if !ended.contains(&i) {
                let code = self.all[i].launcher.end().code();
                assert_eq!(code, Some(0), "yard {i}");
                self.work_is_there(i);
            }
        }
        self.owner.nothing_is_left();
    }
}

fn orders_file() -> PathBuf {
    let uid = fs::metadata("/proc/self").unwrap().uid();
    format!("/run/user/{uid}/sandyard-orders").into()
}

/// Taken, and taken and then killed by another supervisor.
const ENDS: [u64; 2] = [2, 0];

/// The orders in turn, each with its number, the group, and 1 for named, 2 for taken, 3 for void, or
/// 0 for killed.
/// This reads the file by itself.
fn orders() -> Vec<(u64, u32, u64)> {
    let bytes = fs::read(orders_file()).unwrap();
    let words = bytes.chunks(8);
    let words = words.map(|word| u64::from_ne_bytes(word.try_into().unwrap()));
    let words = words.filter(|word| *word != 0);
    let mut all: Vec<_> = words.map(|w| (w >> 34, (w >> 2) as u32, w & 3)).collect();
    all.sort_unstable();
    all
}

fn last_order() -> u64 {
    orders().last().map_or(0, |(number, ..)| *number)
}

/// Together ten parts are more than the line. Nobody ends for that. Then one goes above.
#[test]
fn ten_yards_keep_their_parts_and_only_the_one_above_ends() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(3000, 10);
    for i in 0..10 {
        yards.holds(i, 285);
    }
    println!("ten hold 95%: {}", yards.shown());
    yards.only(&[]);
    assert_eq!(yards.orders(), []);
    yards.grows(6, 440, 60);
    yards.until_one_ends();
    yards.only(&[6]);
    yards.by_orders(1);
    yards.ended_for_memory(6);
    yards.finish(&[6]);
}

/// The control of everything here: without the watch, the limit of the kernel decides.
#[test]
fn without_the_watch_the_kernel_ends_a_yard_at_the_limit() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 4);
    yards.plan("off");
    for (i, mib) in [(0, 90), (1, 90), (2, 440)] {
        yards.holds(i, mib);
    }
    yards.grows(3, 440, 60);
    yards.until_one_ends();
    println!("without the watch: {}", yards.shown());
    let ended = yards.ended();
    yards.only(&ended);
    assert_eq!((ended.len(), yards.orders().len()), (1, 0));
    assert!(yards.wall_hits() > yards.before.1);
    yards.ended_for_memory(ended[0]);
    yards.finish(&ended);
}

/// While it ends, another yard starts and goes above its part at once. Memory is no longer short
/// then, so it is left alone.
#[test]
fn the_yard_that_grows_ends_and_not_the_larger_ones_that_stand_still() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1500, 4);
    for (i, mib) in [(0, 130), (1, 440), (2, 440)] {
        yards.holds(i, mib);
    }
    std::thread::sleep(Duration::from_secs(3));
    yards.grows(3, 440, 60);
    until("an order", SOON, || !yards.orders().is_empty());
    yards.one_more();
    yards.holds(4, 210);
    yards.only(&[3]);
    yards.by_orders(1);
    yards.ended_for_memory(3);
    yards.finish(&[3]);
}

/// With its file cache the second yard has the most by far, and all of them together have more than
/// there is. The kernel takes the cache back, and nobody ends. Then memory is really short.
#[test]
fn file_cache_of_a_living_yard_is_taken_back_before_anybody_ends() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 4);
    yards.holds(0, 90);
    yards.holds(1, 150);
    fs::write(yards.owner.home(&yards.all[1].name).join("cache"), "").unwrap();
    until("the file is in memory", SOON, || yards.cache(1) >= 315);
    yards.holds(2, 280);
    let before = yards.cache(1);
    println!("before: {before} MiB of file cache, {}", yards.shown());
    assert!(before >= 300);
    yards.holds(3, 280);
    println!("after: {} MiB, {}", yards.cache(1), yards.shown());
    // 800 are held, below the line of 900. The rest of 1000 is all that the cache can have.
    assert!(yards.cache(1) <= 200);
    yards.only(&[]);
    assert_eq!(yards.orders(), []);
    yards.by_orders(0);
    yards.grows(3, 440, 60);
    yards.until_one_ends();
    yards.only(&[3]);
    yards.by_orders(1);
    yards.ended_for_memory(3);
    yards.finish(&[3]);
}

/// One end is enough here, so the second one goes on.
#[test]
fn of_two_greedy_yards_one_ends_when_that_is_enough() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 3);
    yards.holds(0, 90);
    yards.grows(1, 440, 60);
    yards.grows(2, 440, 60);
    yards.until_one_ends();
    let ended = yards.ended();
    yards.only(&ended);
    assert_eq!(ended.len(), 1);
    yards.by_orders(1);
    yards.ended_for_memory(ended[0]);
    yards.finish(&ended);
}

/// Here one end gives room for some seconds only. Those within their parts go on.
#[test]
fn of_two_greedy_yards_both_end_when_they_must() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 8);
    for i in 0..6 {
        yards.holds(i, 95);
    }
    yards.grows(6, 440, 60);
    yards.grows(7, 440, 60);
    yards.only(&[6, 7]);
    yards.by_orders(2);
    yards.ended_for_memory(6);
    yards.ended_for_memory(7);
    yards.finish(&[6, 7]);
}

/// A supervisor stands still or dies at each step. In every case the greedy yard ends, and nobody
/// else but the yard of a supervisor that was killed.
#[test]
fn a_supervisor_that_stops_or_dies_at_any_step_costs_no_other_yard() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 8);
    let mut ended = vec![];
    for order in ["stop", "kill"] {
        for step in ["Short", "Chosen", "Named", "Second", "Taken"] {
            for i in 0..yards.all.len() {
                if !ended.contains(&i) {
                    yards.holds(i, 95);
                }
            }
            yards.one_more();
            let greedy = yards.all.len() - 1;
            yards.before = (last_order(), yards.wall_hits());
            let plan = format!("{order} {step}");
            yards.plan(&plan);
            yards.grows(greedy, 440, 60);
            let first = yards.first();
            yards.until_it_ends(greedy);
            println!("{plan}: first came yard {first}, {}", yards.shown());
            if order == "stop" && first == greedy {
                // It stood still, so another supervisor has ended it.
                let killed = yards.orders().into_iter().filter(|(_, state)| *state == 0);
                assert_eq!(killed.count(), 1, "{plan}: {}", yards.all_of(greedy));
            }
            if first != greedy {
                if order == "stop" {
                    signal(yards.all[first].supervisor, libc::SIGCONT);
                } else {
                    ended.push(first);
                }
            }
            ended.push(greedy);
            ended.sort_unstable();
            yards.only(&ended);
            let taken = |(_, state): &(u32, u64)| ENDS.contains(state);
            if order == "kill" && first == greedy && !yards.orders().iter().any(taken) {
                // It died before anybody had agreed that it ends. When its programs live on for half
                // a second after a name was written, the others still agree to end it.
                assert_ne!(step, "Taken");
                yards.by_orders(0);
                yards.ended_somehow(greedy);
            } else {
                yards.by_orders(1);
                yards.ended_for_memory(greedy);
            }
            if order == "kill" && first != greedy {
                yards.ended_somehow(first);
                yards.one_more();
            }
        }
    }
    yards.finish(&ended);
}

/// Then nobody looks, and the limit of the kernel decides. By the time they wake up, memory is no
/// longer short.
#[test]
fn when_all_supervisors_stand_still_the_kernel_ends_one_yard() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 4);
    for (i, mib) in [(0, 90), (1, 90), (2, 440)] {
        yards.holds(i, mib);
    }
    for yard in &yards.all {
        signal(yard.supervisor, libc::SIGSTOP);
    }
    yards.grows(3, 440, 60);
    yards.until_one_ends();
    let ended = yards.ended();
    println!("all stood still: {}", yards.shown());
    for (i, yard) in yards.all.iter().enumerate() {
        if !ended.contains(&i) {
            signal(yard.supervisor, libc::SIGCONT);
        }
    }
    yards.only(&ended);
    assert_eq!((ended.len(), yards.orders().len()), (1, 0));
    assert!(yards.wall_hits() > yards.before.1);
    yards.ended_for_memory(ended[0]);
    yards.finish(&ended);
}

/// The yards have the page with the orders already, so a full folder changes nothing for them.
#[test]
fn a_full_runtime_folder_does_not_stop_the_watch() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 4);
    for (i, mib) in [(0, 90), (1, 90), (2, 440)] {
        yards.holds(i, mib);
    }
    std::thread::sleep(Duration::from_secs(3));
    let full = Filled::new();
    yards.grows(3, 440, 60);
    yards.until_one_ends();
    yards.only(&[3]);
    yards.by_orders(1);
    drop(full);
    yards.ended_for_memory(3);
    yards.finish(&[3]);
}

struct Filled(PathBuf);

impl Filled {
    fn new() -> Self {
        let full = Self(orders_file().with_file_name("sandyard-test-full"));
        let mut file = fs::File::create(&full.0).unwrap();
        let e = std::io::copy(&mut std::io::repeat(1), &mut file).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOSPC), "{e}");
        full
    }
}

impl Drop for Filled {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A program outside takes the memory of the computer. A yard within its part does not pay for it.
#[test]
fn when_the_computer_lacks_memory_only_a_yard_above_its_part_ends() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    everything_is_written();
    yards.start(3000, 3);
    for i in 0..3 {
        yards.holds(i, 285);
    }
    let outside = outside_leaves(400);
    yards.only(&[]);
    assert_eq!(yards.orders(), []);
    // The program outside gives nothing back, so there is less than before.
    yards.grows(1, 360, 60);
    yards.until_one_ends();
    yards.only(&[1]);
    yards.by_orders(1);
    drop(outside);
    yards.ended_for_memory(1);
    yards.finish(&[1]);
}

/// The files that an ended yard has read stay in the memory of all yards, until the kernel needs the
/// room. They are nobody's, so a yard above its part goes on.
#[test]
fn files_of_yards_that_have_ended_end_nobody() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 1);
    yards.holds(0, 300);
    let read = |name: &str| fs::read_to_string(yards.slice().join(name)).unwrap();
    let all = || read("memory.current").trim().parse::<u64>().unwrap() / MIB;
    for i in 0..8 {
        // The limit of a yard is also that of its files.
        let mut run = yards.owner.sandyard();
        run.args(["run", "--memory", "512M", "--yard", &format!("files-{i}")]);
        run.args(["--", "/bin/sh", "-c"]);
        run.arg("head -c 450M /dev/zero > ~/files && sync ~/files && cat ~/files >/dev/null");
        let (code, _, err) = end(&mut run);
        assert_eq!(code, Some(0), "{err}");
        println!("after {i}: all {} MiB, {}", all(), yards.shown());
        if all() > 950 {
            break;
        }
    }
    // Above the line of 900, and the one that lives holds less than a third of it.
    assert!(all() > 900, "{}", read("memory.stat"));
    let kinds = ["anon ", "file ", "shmem ", "kernel "];
    let stat = read("memory.stat");
    let ours = |line: &&str| kinds.iter().any(|kind| line.starts_with(kind));
    println!("{:?}", stat.lines().filter(ours).collect::<Vec<_>>());
    // This test asks who ends. While the others wrote so much, this yard once stood still for nine
    // seconds, so its marks begin anew here. The figures say what it waited for.
    let pressure = |name: &str| fs::read_to_string(yards.all[0].group.join(name)).unwrap();
    let longest = yards.marks(0).iter().map(|(gap, _)| *gap).max();
    println!("before: {longest:?} ms without a mark at most");
    println!(
        "disk: {}memory: {}",
        pressure("io.pressure"),
        pressure("memory.pressure")
    );
    let marks = yards.owner.home(&yards.all[0].name).join("marks");
    fs::write(marks, "").unwrap();
    until("the yard writes marks", SOON, || !yards.marks(0).is_empty());
    yards.only(&[]);
    assert_eq!(yards.orders(), []);
    yards.by_orders(0);
    assert!(all() > 900, "{}", read("memory.stat"));
    // The control: somebody watches.
    yards.plan("sleep Look");
    assert_eq!(yards.first(), 0);
    yards.finish(&[]);
}

/// Whoever could write the orders could end the yards of others.
#[test]
fn no_yard_reaches_the_orders() {
    let Some((_turn, mut yards)) = alone() else {
        return;
    };
    yards.start(1000, 1);
    let file = orders_file();
    let file = file.to_str().unwrap();
    let tries = |all: &str| {
        format!(
            "cat {file} >/dev/null && echo read
         true >>{file} && echo written
         grep -l sandyard-orders /proc/[0-9]*/maps | grep . && echo mapped
         ls -l /proc/[0-9]*/fd /proc/[0-9]*/map_files | grep sandyard-orders && echo open
         find {all} -name 'sandyard-orders*' | grep . && echo found
         echo over"
        )
    };
    // The control: outside, the owner can do all of it. Nobody searches the whole computer for it.
    let (_, out, _) = end(Command::new("/bin/sh").args(["-c", &tries("/run/user")]));
    for word in ["read", "written", "mapped", "open", "found", "over"] {
        assert!(out.lines().any(|line| line == word), "{word}: {out}");
    }
    let (code, out, err) = end(&mut yards.owner.script(&tries("/")));
    assert_eq!((code, &*out), (Some(0), "over\n"), "{err}");
    yards.finish(&[]);
}
