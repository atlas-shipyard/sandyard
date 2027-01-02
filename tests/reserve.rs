//! Observe disk use from outside a running service. Heavy cases need a disposable runner.
mod helpers;
use helpers::{
    failpoints::*,
    owner::{Owner, end},
};
use sandyard::{reserve::*, terminal, types::*};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::{Duration, Instant},
};

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        roles();
    }
    role
};

#[test]
fn a_real_filesystem_and_an_impossible_reserve() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path();
    assert!(probe(path, 1).is_passed());
    let future = path.join("sandyard/yards");
    assert!(probe(&future, 1).is_passed());
    assert!(!future.exists());
    check_disk_above_reserve(path, 1).unwrap();
    let refusal = check_disk_above_reserve(path, u64::MAX).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::DiskReserveLow);
    assert!(!probe(path, u64::MAX).is_passed());
    assert_eq!(
        check_disk_above_reserve(&path.join("missing"), 1)
            .unwrap_err()
            .kind,
        RefusalKind::LimitsNotEnforced
    );
    dir.close().unwrap();
}

struct Mounted(PathBuf);
impl Mounted {
    fn new(lab: &Lab) -> Self {
        Self::sized(lab.base.join("share"), &lab.base.join("disk.img"), 6 << 30)
    }

    fn sized(path: PathBuf, image: &Path, bytes: u64) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let owner = fs::metadata(&path).unwrap();
        fs::File::create_new(image).unwrap().set_len(bytes).unwrap();
        let opts = format!("root_owner={}:{}", owner.uid(), owner.gid());
        assert!(
            Command::new("mkfs.ext4")
                .args(["-q", "-m", "0", "-E", &opts])
                .arg(image)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("sudo")
                .args(["-n", "mount", "-o", "loop,nosuid,nodev"])
                .arg(image)
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        Self(path)
    }
}
impl Drop for Mounted {
    fn drop(&mut self) {
        let status = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.0)
            .status();
        if !status.is_ok_and(|s| s.success()) {
            eprintln!("Could not unmount the test image");
            if !std::thread::panicking() {
                panic!("image still mounted");
            }
        }
    }
}

fn available(path: &Path) -> u64 {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(path).unwrap();
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: the file is open and info has room for one result.
    assert_eq!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), info.as_mut_ptr()) },
        0
    );
    // SAFETY: the preceding successful call initialized info.
    let info = unsafe { info.assume_init() };
    info.f_bavail * info.f_frsize
}

/// How far below the reserve a yard may get. The monitor looks four times a second, so this
/// depends on the speed of the disk. A quarter of the default reserve must stay in any case.
const OVERRUN: u64 = DEFAULT_DISK_RESERVE_BYTES / 4 * 3;
/// From the crossing to the order that ends the writer, and to its last write: a quarter of a second
/// until the next look, and the rest for the end. The speed of the disk does not excuse a monitor
/// that is late.
const STOPPED: Duration = Duration::from_secs(3);
/// From the stop to the end of the launcher. An unfinished copy is removed, and the record of
/// the end is synced, which can wait until the disk has taken what the yard wrote. The disk gets
/// [`disk_time`] for that, and the rest may take this long.
const CLEARED: Duration = Duration::from_secs(30);
/// As much of that as may pass while nobody waits for the disk. A slow disk does not excuse a
/// Sandyard that hangs.
const IDLE: Duration = Duration::from_secs(3);
/// For a start, and then the disk gets [`disk_time`] for what the yard writes until the crossing.
const STARTED: Duration = Duration::from_secs(60);
/// Less than this is a note of Sandyard itself, and not the work of a writer.
const PIECE: u64 = 1 << 20;

/// What a very busy disk needs for so many bytes, at 5 MiB in a second.
fn disk_time(bytes: u64) -> Duration {
    Duration::from_secs(bytes / (5 << 20))
}

/// Watches the free space of a disk from outside.
struct Meter<'a> {
    path: &'a Path,
    reserve: u64,
    initial: u64,
    low: u64,
    crossed: Option<Instant>,
    /// When the last whole [`PIECE`] below the reserve was seen, and how much was free then.
    last: Option<(Instant, u64)>,
    /// Who ran in the yard at the crossing, until all of them have the order to end.
    writers: Vec<i32>,
    /// When one of them was last seen without that order.
    free: Option<Instant>,
    looked: Instant,
    /// How long somebody waited for the disk since [`Self::stopped`].
    waited: Duration,
}

impl<'a> Meter<'a> {
    fn new(path: &'a Path, reserve: u64) -> Self {
        let initial = available(path);
        assert!(initial > reserve);
        Self {
            path,
            reserve,
            initial,
            low: initial,
            crossed: None,
            last: None,
            writers: Vec::new(),
            free: None,
            looked: Instant::now(),
            waited: Duration::ZERO,
        }
    }

    fn look(&mut self, run: &Run) {
        let stopped = self.stopped();
        let before = std::mem::replace(&mut self.looked, Instant::now());
        let (free, now) = (available(self.path), Instant::now());
        self.low = self.low.min(free);
        if free < self.reserve {
            if self.crossed.is_none() {
                self.crossed = Some(now);
                self.writers = writers(run);
            }
            if self.last.is_none_or(|(_, last)| free + PIECE <= last) {
                self.last = Some((now, free));
            }
        }
        if !self.writers.is_empty() {
            let now = Instant::now();
            match self.writers.iter().all(|pid| must_end(*pid)) {
                true => self.writers.clear(),
                false => self.free = Some(now),
            }
        }
        let writing = self.writing();
        assert!(writing < STOPPED, "still writing after {writing:?}");
        if self.stopped() != stopped {
            self.waited = Duration::ZERO;
        } else if stopped.is_some() && waits_for_disk(run) {
            self.waited += self.looked - before;
        }
    }

    /// How long the end took so far while nobody waited for the disk.
    fn idle(&self) -> Duration {
        let clearing = self.stopped().map(|stopped| self.looked - stopped);
        clearing.unwrap_or_default().saturating_sub(self.waited)
    }

    fn written(&self) -> u64 {
        self.initial - self.low
    }

    fn below(&self) -> u64 {
        self.reserve.saturating_sub(self.low)
    }

    /// The last write, or the last look at a writer without an order if that came later. A writer
    /// that waits for the disk writes nothing for a while, and a late order must not hide in that.
    fn stopped(&self) -> Option<Instant> {
        self.last.map(|(last, _)| last).max(self.free)
    }

    /// How long the yard could go on below the reserve.
    fn writing(&self) -> Duration {
        let both = self.crossed.zip(self.stopped());
        both.map_or(Duration::ZERO, |(crossed, stopped)| stopped - crossed)
    }
}

/// Everybody in the service but the parts of Sandyard outside the yard.
fn writers(run: &Run) -> Vec<i32> {
    let ours = |line: &str| {
        let role = line.split(' ').nth(1);
        role.is_some_and(|word| word.starts_with("internal-"))
    };
    let all = run.processes().into_iter();
    all.filter(|(_, line)| !ours(line))
        .map(|(pid, _)| pid)
        .collect()
}

/// Whether anybody in the yard is more than a dead process that nobody has collected yet.
fn somebody_lives(run: &Run) -> bool {
    writers(run).into_iter().any(|pid| {
        let status = fs::read_to_string(format!("/proc/{pid}/status"));
        status.is_ok_and(|status| status.contains("\nVmSize:"))
    })
}

/// Whether the launcher or anybody in the service is in a sleep that only the kernel can end. When a
/// yard ends, that is a wait for the disk.
fn waits_for_disk(run: &Run) -> bool {
    let service = run.processes().into_iter().map(|(pid, _)| pid);
    service
        .chain([run.launcher.id() as i32])
        .any(uninterruptible)
}

fn uninterruptible(pid: i32) -> bool {
    let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    threads.flatten().any(|thread| {
        let stat = fs::read_to_string(thread.path().join("stat")).unwrap_or_default();
        // The name before it can have brackets and spaces too.
        let state = stat.rsplit_once(") ").map(|(_, rest)| rest);
        state.is_some_and(|state| state.starts_with('D'))
    })
}

/// Whether this process has ended or has the order to: a SIGKILL that waits. Behind a slow disk it
/// can still take a while to go, but it cannot start another write.
fn must_end(pid: i32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return true;
    };
    let value = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.map(str::trim)
    };
    let waits = ["SigPnd:", "ShdPnd:"].iter().any(|name| {
        let signals = value(name).and_then(|bits| u64::from_str_radix(bits, 16).ok());
        signals.is_some_and(|bits| bits & (1 << (libc::SIGKILL - 1)) != 0)
    });
    // On its way out a process has no memory any more, and is then a zombie for a moment.
    waits || value("VmSize:").is_none()
}

#[test]
fn a_process_must_end_only_after_the_order() {
    let mut child = Command::new("/usr/bin/sleep").arg("60").spawn().unwrap();
    let pid = child.id() as i32;
    let before = must_end(pid);
    child.kill().unwrap();
    // Not collected yet, so the number is still this child's.
    until("the order is seen", Duration::from_secs(5), || {
        must_end(pid)
    });
    child.wait().unwrap();
    assert!(!before, "a process without an order");
    assert!(must_end(pid));
}

#[test]
fn a_process_has_ended_only_when_none_of_its_threads_works() {
    // The first thread of the second one ends alone, with the system call for that.
    let half = format!(
        "import ctypes, threading, time
threading.Thread(target=time.sleep, args=(60,)).start()
ctypes.CDLL(None).syscall({}, 0)",
        libc::SYS_exit
    );
    for words in [
        &["/usr/bin/sleep", "60"][..],
        &["/usr/bin/python3", "-c", &half],
    ] {
        let mut child = Command::new(words[0]).args(&words[1..]).spawn().unwrap();
        let pid = child.id() as i32;
        let state = || {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            stat.rsplit_once(") ").unwrap().1.starts_with('Z')
        };
        let is_half = words.len() == 3;
        let there = Instant::now() + Duration::from_secs(20);
        while is_half && !state() && Instant::now() < there {
            std::thread::sleep(Duration::from_millis(5));
        }
        let (half_gone, before) = (state(), has_ended(pid));
        child.kill().unwrap();
        // Not collected yet, so the number is still this child's.
        until("the process has ended", Duration::from_secs(20), || {
            has_ended(pid)
        });
        child.wait().unwrap();
        assert_eq!(half_gone, is_half);
        assert!(!before, "{words:?} still works");
        assert!(has_ended(pid));
    }
}

/// Returns the most that was written at one time. `whole` is what the yard would write if nobody
/// stopped it.
fn measure(run: &mut Run, path: &Path, reserve: u64, which: &str, whole: u64) -> u64 {
    let began = Instant::now();
    let mut meter = Meter::new(path, reserve);
    while run.launcher.try_wait().unwrap().is_none() {
        meter.look(run);
        let (what, since, limit) = match meter.stopped() {
            None => {
                let limit = STARTED + disk_time(meter.initial - reserve);
                ("no crossing", began, limit)
            }
            Some(stopped) => {
                let limit = CLEARED + disk_time(meter.written());
                ("no end after the stop", stopped, limit)
            }
        };
        let took = since.elapsed();
        assert!(took < limit, "{which}: {what} in {took:?}\n{}", run.err());
        let idle = meter.idle();
        assert!(
            idle < IDLE,
            "{which}: no end after the stop, and {idle:?} of it without a wait for the disk\n{}",
            run.err()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // A copy can end so soon after the crossing that no look of this observer fell in between. The
    // reason of the end shows the crossing in any case, and the callers ask for it.
    let since = |start: Option<Instant>| start.map_or(Duration::ZERO, |start| start.elapsed());
    let elapsed = since(meter.crossed);
    let clearing = since(meter.stopped());
    let after = available(path);
    let (written, below, writing) = (meter.written(), meter.below(), meter.writing());
    let idle = meter.idle();
    println!(
        "{which}: reserve {reserve} bytes, {written} bytes written, at most {below} bytes below the reserve, {after} bytes left at launcher exit, {elapsed:?} after the crossing: {writing:?} of writing and {clearing:?} of clearing up, {idle:?} of it without a wait for the disk"
    );
    assert!(below < OVERRUN, "{which}: {below} bytes below the reserve");
    // Who has written everything stops without an order. Then nothing shows when the order came, and
    // a monitor that is late could hide in the time of the clearing up.
    assert!(
        written < whole || elapsed < STOPPED,
        "{which}: nothing was cut short, {elapsed:?}"
    );
    written
}

#[test]
fn fast_project_writer() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    // This test is about the monitor and not about the memory limit, so each piece is on the disk before
    // the next one. Otherwise the pieces wait in the memory of the yard, and on a busy disk the yard ends
    // because of that memory, before the monitor looks.
    let script = "while dd if=/dev/zero of=output bs=1M count=8 oflag=append conv=notrunc,fsync \
                  status=none; do :; done";
    let mut plan = lab.plan(script);
    let reserve = DEFAULT_DISK_RESERVE_BYTES;
    assert!(available(path) > reserve);
    // Control on the same filesystem, with a bounded amount of data.
    let control = path.join("control");
    assert!(
        Command::new("dd")
            .current_dir(path)
            .args([
                "if=/dev/zero",
                "of=control",
                "bs=1M",
                "count=64",
                "status=none"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::metadata(&control).unwrap().len(), 64 << 20);
    fs::remove_file(control).unwrap();
    plan.reserve = Some(u64::MAX);
    let mut refused = lab.start(&plan);
    assert_eq!(refused.refused().kind, RefusalKind::DiskReserveLow);
    assert!(lab.yards().is_empty());
    plan = lab.plan(script);
    // The yard must not end because of its time while a busy disk still takes the pieces.
    plan.seconds = 600;
    let mut writer = lab.start(&plan);
    measure(&mut writer, path, reserve, "project", u64::MAX);
    assert_eq!(writer.finished().reason, EndReason::DiskReserveLow);
    writer.nobody_works();
    let yard = lab.paths().yards_dir.join(&lab.yards()[0]);
    let copy = names(&yard)
        .into_iter()
        .find(|s| s.starts_with("copy-") && yard.join(s).is_dir())
        .unwrap();
    let output = yard.join(copy).join("output");
    assert!(fs::metadata(&output).unwrap().len() > 0);
    assert!(lab.run_files().is_empty());
    drop(mount);
    writer.vanishes(&[]);
    refused.vanishes(&[]);
}

/// The same with the installed program and the rules of the owner. The disk is small and the writer
/// takes a short break after each piece, so no speed of a disk decides here.
#[test]
fn the_program_stops_a_yard_before_the_disk_is_full() {
    if !may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    owner.rules("[limits]\ndisk_reserve = \"1GiB\"\n");
    let mount = Mounted::sized(
        owner.base.join("share"),
        &owner.base.join("disk.img"),
        1536 << 20,
    );
    let (path, reserve) = (&mount.0, 1 << 30);
    let before = available(path);
    assert!(before > reserve + (256 << 20), "{before}");
    let pieces = |count: u32| {
        format!(
            "for i in $(seq {count}); do dd if=/dev/zero of=output bs=1M count=8 oflag=append \
             conv=notrunc,fsync status=none || exit 1; sleep 0.05; done; echo all"
        )
    };

    // The control: outside, nobody stops the same program below the same reserve.
    let mut outside = Command::new("/bin/sh");
    let outside = outside.args(["-c", &pieces(80)]).current_dir(path);
    assert_eq!(outside.output().unwrap().stdout, b"all\n");
    assert!(available(path) < reserve);
    fs::remove_file(path.join("output")).unwrap();
    until(
        "the space is free again",
        std::time::Duration::from_secs(60),
        || available(path) > reserve + (256 << 20),
    );

    // The neighbour: a yard that writes little comes to its end.
    let run = |count| {
        let mut run = owner.sandyard();
        run.args(["run", "--memory", "512M", "--time-limit", "30m", "--"]);
        run.args(["/bin/sh", "-c", &pieces(count)]);
        run.stdin(std::process::Stdio::null());
        run.output().unwrap()
    };
    let small = run(2);
    assert_eq!(small.stdout, b"all\n", "{small:?}");
    let large = run(1000);
    assert!(large.stdout.is_empty(), "{large:?}");
    let last = owner.runs().pop().unwrap();
    assert_eq!(owner.end_in_log(&last).0, EndReason::DiskReserveLow);
    let left = available(path);
    println!("{left} bytes were left");
    assert!(left > reserve / 4, "{left}");
    owner.nothing_is_left();
    drop(mount);
}

/// Nothing can be written to this disk until it is thawed.
struct Frozen<'a>(Option<&'a Path>, String);
impl<'a> Frozen<'a> {
    /// The timer thaws the disk after `limit`, also when nobody is left of a test that was killed.
    /// Whoever writes to a frozen disk cannot be killed, and would stay until the next boot.
    fn new(path: &'a Path, limit: Duration) -> Self {
        let number = fs::metadata(path).unwrap().dev();
        let unit = format!("sandyard-test-thaw-{}-{number}", std::process::id());
        let mut timer = Command::new("sudo");
        timer
            .args(["-n", "systemd-run", "--quiet", "--collect"])
            .arg("--timer-property=AccuracySec=100ms")
            .arg(format!("--on-active={}", limit.as_secs()))
            .arg(format!("--unit={unit}"))
            .args(["/usr/sbin/fsfreeze", "--unfreeze"])
            .arg(path);
        assert!(timer.status().unwrap().success());
        let frozen = Self(Some(path), unit);
        assert!(Self::order("--freeze", path));
        frozen
    }

    fn order(what: &str, path: &Path) -> bool {
        let mut order = Command::new("sudo");
        order.args(["-n", "fsfreeze", what]).arg(path);
        order.status().is_ok_and(|status| status.success())
    }

    fn thaw(&mut self) {
        if let Some(path) = self.0.take() {
            assert!(Self::order("--unfreeze", path));
            self.forget_timer();
        }
    }

    /// Only after the thaw. If this fails, the timer finds a disk that is not frozen.
    fn forget_timer(&self) {
        let mut stop = Command::new("sudo");
        stop.args(["-n", "systemctl", "stop"]);
        let _ = stop.arg(format!("{}.timer", self.1)).status();
    }
}
impl Drop for Frozen<'_> {
    // Otherwise nobody could unmount it, also when the test has failed.
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            if !Self::order("--unfreeze", path) {
                eprintln!("Could not thaw the test image");
            }
            self.forget_timer();
        }
    }
}

#[test]
fn a_frozen_disk_thaws_without_its_test() {
    if !may_flood() {
        return;
    }
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().join("disk");
    fs::create_dir(&path).unwrap();
    let mount = Mounted::sized(path, &dir.path().join("disk.img"), 64 << 20);
    let limit = Duration::from_secs(5);
    let began = Instant::now();
    // As if the test had been killed: nobody but the timer thaws it.
    let frozen = std::mem::ManuallyDrop::new(Frozen::new(&mount.0, limit));
    let mut writer = Command::new("touch")
        .arg(mount.0.join("file"))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    // The control: it waits, and this is what the tests count as a wait for the disk.
    let waits = writer.try_wait().unwrap().is_none() && uninterruptible(writer.id() as i32);
    let ended = loop {
        if writer.try_wait().unwrap().is_some() {
            break true;
        }
        if began.elapsed() > limit * 4 {
            break false;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if !ended {
        drop(std::mem::ManuallyDrop::into_inner(frozen));
        writer.wait().unwrap();
    }
    assert!(waits, "nothing was frozen");
    assert!(ended, "the disk is still frozen");
    drop(mount);
    dir.close().unwrap();
}

/// Asks for a way into a yard, without waiting for the answer.
fn ask(way: impl FnOnce() -> SandyardResult<()> + Send + 'static) -> mpsc::Receiver<Refusal> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Err(refusal) = way() {
            let _ = tx.send(refusal);
        }
    });
    rx
}

/// The folder of the runs, on a disk of its own.
fn runtime_disk(lab: &Lab) -> Mounted {
    let runtime = lab.base.join("runtime");
    let links = ["bus", "systemd"].map(|name| (name, fs::read_link(runtime.join(name)).unwrap()));
    let disk = Mounted::sized(runtime.clone(), &lab.base.join("notes.img"), 64 << 20);
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    for (name, target) in links {
        symlink(target, runtime.join(name)).unwrap();
    }
    disk
}

/// The folder of the logs, on a disk of its own.
fn log_disk(lab: &Lab) -> Mounted {
    let logs = lab.paths().logs_dir;
    fs::create_dir_all(&logs).unwrap();
    for dir in [logs.parent().unwrap(), &logs] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let disk = Mounted::sized(logs.clone(), &lab.base.join("notes.img"), 64 << 20);
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
    disk
}

/// It waits for [`go`], and the pause bounds what a fast disk takes from a late stop.
const WAITS_AND_WRITES: &str = "echo started; until [ -e go ]; do sleep 0.05; done
    while dd if=/dev/zero of=output bs=1M count=8 oflag=append conv=notrunc,fsync status=none
    do sleep 0.02; done";

fn go(lab: &Lab) {
    let yard = lab.paths().yards_dir.join(&lab.yards()[0]);
    let copy = names(&yard)
        .into_iter()
        .find(|s| s.starts_with("copy-") && yard.join(s).is_dir())
        .unwrap();
    fs::write(yard.join(copy).join("go"), "").unwrap();
}

/// The supervisor has notes to write when a yard ends. A disk that does not take them must not
/// delay the stop of what fills the disk. So here the folder of the run stands still. And while the
/// notes wait, nobody may get into the yard that has ended: it would take the end from the launcher.
#[test]
fn notes_that_wait_for_a_disk_do_not_delay_the_stop() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let notes = runtime_disk(&lab);
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    let mut plan = lab.plan(WAITS_AND_WRITES);
    plan.seconds = 600;
    let reserve = available(path) - (128 << 20);
    plan.reserve = Some(reserve);
    let mut run = lab.start(&plan);
    run.says("started");
    // The guide of the yard is written at the start, and then only after a change.
    std::thread::sleep(Duration::from_secs(1));
    // Longer than this test looks at the frozen disk.
    let mut frozen = Frozen::new(&notes.0, Duration::from_secs(120));
    let mut meter = Meter::new(path, reserve);
    go(&lab);
    let began = Instant::now();
    let limit = STARTED + disk_time(meter.initial - reserve);
    let socket = lab.paths().run_socket_path(&RunId::new(&run.name).unwrap());
    let mut asked = Vec::new();
    // Long enough that a stop which waits for the notes is late.
    while meter
        .crossed
        .is_none_or(|at| at.elapsed() < STOPPED + Duration::from_secs(2))
    {
        meter.look(&run);
        assert!(began.elapsed() < limit, "no crossing\n{}", run.err());
        let since = meter.crossed.map(|at| at.elapsed());
        if asked.is_empty() && since > Some(Duration::from_secs(2)) {
            let (to_attach, to_exec) = (socket.clone(), socket.clone());
            let attach = ask(move || terminal::open_attach_session(&to_attach, false).map(drop));
            let exec = ask(move || {
                let command = ["true".to_owned()];
                let channel = terminal::open_exec_session(&to_exec, &command, false, false)?;
                terminal::run_exec_collect(channel, b"").map(drop)
            });
            asked = vec![("attach", attach), ("exec", exec)];
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // The control: the notes do wait, or this would show nothing.
    let waits = run.launcher.try_wait().unwrap().is_none();
    let answers: Vec<_> = asked
        .iter()
        .map(|(way, answer)| (*way, answer.try_recv().ok()))
        .collect();
    frozen.thaw();
    let (below, writing) = (meter.below(), meter.writing());
    println!("notes: at most {below} bytes below the reserve, {writing:?} of writing");
    assert!(waits, "the run ended without its notes\n{}", run.err());
    assert!(below < OVERRUN, "{below} bytes below the reserve");
    assert_eq!(answers.len(), 2);
    for (way, answer) in answers {
        let refusal = answer.unwrap_or_else(|| panic!("{way}: not refused"));
        assert_eq!(refusal.kind, RefusalKind::YardStopped, "{way}: {refusal}");
    }
    assert_eq!(run.finished().reason, EndReason::DiskReserveLow);
    run.nobody_works();
    assert!(lab.run_files().is_empty());
    drop(mount);
    drop(frozen);
    drop(notes);
    run.vanishes(&[]);
}

/// Looks until the crossing, and then until everybody in the yard has ended. The supervisor does
/// nothing meanwhile.
fn ends_alone(run: &Run, path: &Path, reserve: u64, go: impl FnOnce()) {
    let mut meter = Meter::new(path, reserve);
    go();
    let began = Instant::now();
    let limit = STARTED + disk_time(meter.initial - reserve);
    while meter.crossed.is_none() || somebody_lives(run) {
        // This fails when the order is late.
        meter.look(run);
        assert!(began.elapsed() < limit, "the yard goes on\n{}", run.err());
        std::thread::sleep(Duration::from_millis(5));
    }
    let (below, writing) = (meter.below(), meter.writing());
    println!("alone: at most {below} bytes below the reserve, {writing:?} of writing");
    assert!(below < OVERRUN, "{below} bytes below the reserve");
}

fn waits_long_for_disk(pid: i32) {
    until("the supervisor waits for the disk", STARTED, || {
        (0..20).all(|_| {
            std::thread::sleep(Duration::from_millis(10));
            uninterruptible(pid)
        })
    });
}

/// What the supervisor does when the disk of its notes stands still.
#[derive(Clone, Copy, PartialEq)]
enum Work {
    Log,
    Rules,
    Port,
}

/// The supervisor is at work for a yard that runs, and that work waits for a disk. The yard must
/// stop as fast as ever, and later the end must look the same.
fn the_yard_stops_while_the_supervisor_waits(work: Work) {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let notes = match work {
        Work::Port => runtime_disk(&lab),
        Work::Log | Work::Rules => log_disk(&lab),
    };
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    let mut plan = lab.plan(WAITS_AND_WRITES);
    plan.seconds = 600;
    plan.servers = vec!["shop.example".to_owned()];
    let reserve = available(path) - (128 << 20);
    plan.reserve = Some(reserve);
    let mut run = lab.start(&plan);
    run.says("started");
    // The guide of the yard is written at the start, and then only after a change.
    std::thread::sleep(Duration::from_secs(1));
    let supervisor = run.process("internal-supervisor");
    let mut frozen = Frozen::new(&notes.0, Duration::from_secs(120));
    assert!(!uninterruptible(supervisor));
    let socket = lab.paths().run_socket_path(&RunId::new(&run.name).unwrap());
    let to_exec = socket.clone();
    match work {
        Work::Log => drop(ask(move || {
            let command = ["true".to_owned()];
            let channel = terminal::open_exec_session(&to_exec, &command, false, false)?;
            terminal::run_exec_collect(channel, b"").map(drop)
        })),
        // The server is on no list any more, and that goes into the log.
        Work::Rules => {
            let rules = lab.paths().yards_dir.join(&lab.yards()[0]);
            let rules = rules.join("rules.toml");
            fs::write(&rules, "").unwrap();
            fs::set_permissions(rules, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Work::Port => {
            let (paths, project) = (lab.paths(), lab.base.join("project"));
            let spec = PublishSpec {
                host_port: None,
                yard_port: 3000,
            };
            drop(ask(move || {
                sandyard::publish::publish_port(&paths, spec, Some(&project), None).map(drop)
            }));
        }
    }
    waits_long_for_disk(supervisor);
    ends_alone(&run, path, reserve, || go(&lab));
    // The control: it has done nothing for this end.
    assert!(uninterruptible(supervisor));
    // Nobody gets into a yard that is gone. The thread at the door needs a moment to hear it.
    until("the door is closed", Duration::from_secs(5), || {
        terminal::open_attach_session(&socket, false)
            .is_err_and(|refusal| refusal.kind == RefusalKind::YardStopped)
    });
    frozen.thaw();
    let end = run.finished();
    assert_eq!(
        (end.reason, end.exit_code, end.signal),
        (EndReason::DiskReserveLow, None, None)
    );
    let events = run.events();
    let expected = |event: &LogEvent| match work {
        Work::Log => matches!(event, LogEvent::Exec { .. }),
        Work::Rules => matches!(event, LogEvent::ServerDenied { .. }),
        Work::Port => matches!(event, LogEvent::Published { .. }),
    };
    assert!(events.iter().any(expected), "{events:?}");
    let last = events.last().unwrap();
    assert!(
        matches!(
            last,
            LogEvent::End {
                reason: EndReason::DiskReserveLow,
                exit_code: None,
                ..
            }
        ),
        "{last:?}"
    );
    run.nobody_works();
    assert!(lab.run_files().is_empty());
    drop(mount);
    drop(frozen);
    drop(notes);
    run.vanishes(&[]);
}

#[test]
fn a_line_for_the_log_that_waits_does_not_delay_the_stop() {
    the_yard_stops_while_the_supervisor_waits(Work::Log);
}

#[test]
fn a_change_of_the_rules_that_waits_does_not_delay_the_stop() {
    the_yard_stops_while_the_supervisor_waits(Work::Rules);
}

#[test]
fn a_request_for_a_port_that_waits_does_not_delay_the_stop() {
    the_yard_stops_while_the_supervisor_waits(Work::Port);
}

/// The command runs, and the supervisor has not even heard yet that it does.
#[test]
fn the_yard_stops_from_its_first_moment_on() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    let mut plan = lab.plan(WAITS_AND_WRITES);
    let reserve = available(path) - (128 << 20);
    plan.reserve = Some(reserve);
    lab.fail("hold Started");
    let mut run = lab.start(&plan);
    lab.until_held();
    ends_alone(&run, path, reserve, || go(&lab));
    assert!(!lab.hold_ran_out());
    lab.release();
    assert_eq!(run.finished().reason, EndReason::DiskReserveLow);
    assert!(!lab.hold_ran_out());
    // The command has run, so its yard stays.
    assert_eq!(lab.yards().len(), 1);
    assert!(!lab.yards()[0].starts_with('.'));
    assert!(lab.run_files().is_empty());
    drop(mount);
    run.vanishes(&[]);
}

/// An ordinary end and a disk that gets full meet. The kill then finds a wall that has ended, and
/// what the supervisor has seen first stays the reason.
#[test]
fn the_kill_and_an_ordinary_end_meet_in_both_orders() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let notes = log_disk(&lab);
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    let filler = path.join("filler");
    let fill = || {
        let mut fill = Command::new("/usr/bin/fallocate");
        let done = fill.args(["-l", "256M"]).arg(&filler).status();
        assert!(done.unwrap().success());
        // The monitor looks four times a second.
        std::thread::sleep(Duration::from_secs(1));
    };
    let mut plan = lab.plan("echo started; until [ -e go ]; do sleep 0.05; done; rm go; exit 3");
    plan.reserve = Some(available(path) - (128 << 20));
    let ends = |run: &Run| {
        go(&lab);
        until("the command and its yard end", STARTED, || {
            !somebody_lives(run)
        });
    };

    // The supervisor sees the ordinary end first, and then waits with its notes.
    let mut first = lab.start(&plan);
    first.says("started");
    std::thread::sleep(Duration::from_secs(1));
    let mut frozen = Frozen::new(&notes.0, Duration::from_secs(120));
    ends(&first);
    waits_long_for_disk(first.process("internal-supervisor"));
    fill();
    frozen.thaw();
    let end = first.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::CommandExited, Some(3))
    );
    fs::remove_file(&filler).unwrap();

    // The disk is full before the supervisor has seen the end. As ever, the order to stop wins.
    plan.run = lab.plan("").run;
    plan.yard = Some(lab.yards()[0].clone());
    lab.fail("later AskWall");
    let mut second = lab.start(&plan);
    second.says("started");
    // The end of the command wakes the supervisor, and it is held before it looks at anything.
    lab.hold_from_now();
    ends(&second);
    lab.until_held();
    fill();
    assert!(!lab.hold_ran_out());
    lab.release();
    let end = second.finished();
    assert_eq!(
        (end.reason, end.exit_code),
        (EndReason::DiskReserveLow, None)
    );
    drop(mount);
    drop(frozen);
    drop(notes);
    first.vanishes(&[]);
    second.vanishes(&[]);
}

/// A normal program does not wait for the disk. Then the yard may end because of its memory first, and
/// enough space must stay free in both cases.
#[test]
fn fast_writer_never_fills_the_disk() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let mut plan = lab.plan("dd if=/dev/zero of=output bs=1M count=6144 status=none");
    plan.reserve = Some(DEFAULT_DISK_RESERVE_BYTES);
    let mut writer = lab.start(&plan);
    // The disk has no room for all of it.
    let reserve = DEFAULT_DISK_RESERVE_BYTES;
    measure(&mut writer, &mount.0, reserve, "fast", u64::MAX);
    let reason = writer.finished().reason;
    assert!(
        matches!(
            reason,
            EndReason::DiskReserveLow | EndReason::MemoryLimitExceeded
        ),
        "{reason:?}"
    );
    writer.nobody_works();
    drop(mount);
    writer.vanishes(&[]);
}

/// An update needs a second copy for a moment. If there is no room for it, the old one stays.
#[test]
fn an_update_that_does_not_fit_leaves_the_old_copy() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    // Less than the memory of the yard, because pages that wait for the disk count there too.
    const SIZE: u64 = 200 << 20;
    const ROOM: u64 = 100 << 20;
    let mut run = lab.start(&lab.plan("true"));
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    let yard = lab.paths().yards_dir.join(&lab.yards()[0]);
    let before = names(&yard);
    let copy = before.iter().find(|s| s.starts_with("copy-")).unwrap();
    let large = yard.join(copy).join("large");
    let mut file = fs::File::create_new(&large).unwrap();
    let random = fs::File::open("/dev/urandom").unwrap();
    std::io::copy(&mut random.take(SIZE), &mut file).unwrap();
    file.sync_all().unwrap();
    let number = file.metadata().unwrap().ino();
    drop(file);

    let project = lab.base.join("project");
    fs::write(project.join("file"), "two\n").unwrap();
    git(&project, &["commit", "-qam", "two"]);
    let free = available(path);
    let reserve = free - ROOM;
    let mut plan = lab.plan("cat file; stat -c %s large");
    plan.yard = Some(lab.yards()[0].clone());
    plan.reserve = Some(reserve);
    let mut run = lab.start(&plan);
    let written = measure(&mut run, path, reserve, "update", SIZE);
    assert!(written >= ROOM, "{written}");
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::DiskReserveLow, "{refusal}");
    let hint = refusal.hint.unwrap();
    assert!(hint.contains("The old one is as it was."), "{hint}");
    run.nobody_works();
    assert_eq!(names(&yard), before);
    let info = large.metadata().unwrap();
    assert_eq!((info.ino(), info.len()), (number, SIZE));
    assert!(available(path) > free - (32 << 20));

    // The control: with room for it, the same start works.
    plan = lab.plan("cat file; stat -c %s large");
    plan.yard = Some(lab.yards()[0].clone());
    plan.reserve = Some(1 << 30);
    let mut control = lab.start(&plan);
    assert_eq!(control.finished().exit_code, Some(0), "{}", control.err());
    assert_eq!(control.out(), format!("two\n{SIZE}\n"));
    // The disk of the test would count as a mount that is left.
    drop(mount);
    run.vanishes(&[]);
    control.vanishes(&[]);
}

#[test]
fn first_clone_is_removed_on_low_disk() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let path = &mount.0;

    // Reuse one blob in the tree. Only the checkout expands to four GiB. Git writes zeros as holes,
    // which take no space, so the blob is random.
    const FILE: u64 = 2 << 20;
    const FILES: u64 = 2048;
    let project = lab.base.join("project");
    let mut blob = Vec::new();
    let random = fs::File::open("/dev/urandom").unwrap();
    random.take(FILE).read_to_end(&mut blob).unwrap();
    fs::write(project.join("large"), blob).unwrap();
    git(&project, &["add", "large"]);
    let oid = git(&project, &["rev-parse", ":large"]);
    let mut index = helpers::git::git_command(&project)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut input = index.stdin.take().unwrap();
        for n in 1..FILES {
            writeln!(input, "100644 {}\tpart-{n}", oid.trim()).unwrap();
        }
    }
    assert!(index.wait().unwrap().success());
    git(&project, &["commit", "-qm", "large checkout"]);
    let tree = git(&project, &["ls-tree", "-lr", "HEAD"]);
    let size = FILE.to_string();
    let files = tree.lines().filter(|l| l.contains(&size)).count();
    assert_eq!(files as u64, FILES);
    // The control: a file that Git writes on this disk takes its whole size there.
    let control = path.join("control");
    fs::create_dir(&control).unwrap();
    let place = format!("--work-tree={}", control.display());
    git(&project, &[&place, "checkout", "HEAD", "--", "large"]);
    let blocks = fs::metadata(control.join("large")).unwrap().blocks();
    assert!(blocks * 512 >= FILE, "{blocks} blocks");
    fs::remove_dir_all(control).unwrap();
    let before = lab.yards();
    let mut plan = lab.plan("echo unexpected");
    plan.yard = Some("first-clone".into());
    // An eighth of the copy fits. The rest is there until the next look.
    let initial = available(path);
    let reserve = initial - (512 << 20);
    plan.reserve = Some(reserve);
    let mut clone = lab.start(&plan);
    let written = measure(&mut clone, path, reserve, "first clone", FILE * FILES);
    // The observer looks every 5 ms, so it can miss the last few megabytes.
    assert!(
        (448 << 20..FILE * FILES).contains(&written),
        "{written} bytes are no part of the copy"
    );
    assert_eq!(clone.refused().code, "disk-reserve-low");
    clone.nobody_works();
    assert!(clone.out().is_empty());
    assert_eq!(lab.yards(), before);
    // The half copy is gone, and its space is free again.
    assert!(available(path) > initial - (16 << 20));
    assert!(lab.run_files().is_empty());
    drop(mount);
    clone.vanishes(&[]);
}

/// The monitor looks four times a second. The command must not start below the reserve in
/// between, whatever step has used the space up.
#[test]
fn no_step_hands_a_full_disk_to_the_command() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let mount = Mounted::new(&lab);
    let path = &mount.0;
    let mut plan = lab.plan("echo started");
    plan.reserve = Some(available(path) - (512 << 20));
    let filler = path.join("filler");
    let mut runs = Vec::new();
    for step in ["Copy", "Folders", "Helper", "Filter", "Checked", "Record"] {
        lab.fail(&format!("fill {step}"));
        // Now and then the monitor is faster, and it refuses with another kind. That says nothing
        // about the look after the step, so then the same step comes once more.
        let mut tries = 0..5;
        loop {
            assert!(tries.next().is_some(), "{step}: only the monitor saw it");
            plan.run = lab.plan("").run;
            let mut run = lab.start(&plan);
            let refusal = run.refused();
            assert_eq!(refusal.code, "disk-reserve-low", "{step}: {refusal}");
            assert!(run.out().is_empty(), "{step}");
            assert!(lab.yards().is_empty() && lab.run_files().is_empty());
            assert_eq!(fs::metadata(&filler).unwrap().len(), 1 << 30);
            fs::remove_file(&filler).unwrap();
            runs.push(run);
            if refusal.kind == RefusalKind::DiskReserveLow {
                break;
            }
        }
    }
    // The control: with space, the same command starts.
    lab.fail("");
    plan.run = lab.plan("").run;
    let mut run = lab.start(&plan);
    assert_eq!(run.finished().reason, EndReason::CommandExited);
    assert_eq!(run.out(), "started\n");
    runs.push(run);
    drop(mount);
    for run in runs {
        run.vanishes(&[]);
    }
}

#[test]
fn temporary_space_returns_enospc() {
    if !may_flood() {
        return;
    }
    let Some(lab) = Lab::new() else { return };
    let script = r#"import errno,sys
try:
    with open(sys.argv[1], 'wb', buffering=0) as out:
        for _ in range(40): out.write(bytes(1024*1024))
except OSError as e:
    assert e.errno == errno.ENOSPC
    print('ENOSPC')
else:
    print('complete')"#;
    let out = Command::new("python3")
        .args(["-c", script])
        .arg(lab.base.join("outside"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"complete\n");
    let mut p = lab.plan("");
    p.command = ["/usr/bin/python3", "-c", script, "/dev/shm/filled"]
        .map(String::from)
        .into();
    let mut run = lab.start(&p);
    assert_eq!(run.finished().exit_code, Some(0), "{}", run.err());
    assert_eq!(run.out(), "ENOSPC\n");
    run.vanishes(&[]);
}

/// The installed program, with a yard that writes as much as it can.
#[test]
fn a_yard_that_writes_too_much_is_stopped() {
    if !may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    let mount = Mounted::new(&owner);
    let path = &mount.0;

    // Memory shown as a folder has room for 128 MiB, which is the default.
    let fill = r#"import errno, os, sys
for path in sys.argv[1:]:
    size = 0
    try:
        with open(path, 'wb', buffering=0) as out:
            for size in range(1, 201): out.write(bytes(1024*1024))
        print('complete')
    except OSError as e:
        print(errno.errorcode[e.errno], size)
    os.remove(path)"#;
    let outside = owner.base.join("filled");
    let mut control = Command::new("/usr/bin/python3");
    let (code, out, err) = end(control.args(["-c", fill]).arg(outside));
    assert_eq!((code, &*out), (Some(0), "complete\n"), "{err}");
    let words = [
        "--",
        "/usr/bin/python3",
        "-c",
        fill,
        "/dev/shm/filled",
        "/tmp/filled",
    ];
    let (code, out, err) = end(&mut owner.run(&words));
    assert_eq!(code, Some(0), "{err}");
    let sizes: Vec<u32> = out
        .lines()
        .map(|line| line.strip_prefix("ENOSPC ").unwrap().parse().unwrap())
        .collect();
    assert_eq!(sizes.len(), 2, "{out}");
    assert!(sizes.iter().all(|size| (64..=129).contains(size)), "{out}");

    // Each piece is on the disk before the next one, so the yard cannot end because of its memory.
    let piece =
        "dd if=/dev/zero of=output bs=1M count=8 oflag=append conv=notrunc,fsync status=none";
    // The control: far above the reserve, the same writer ends by itself.
    owner.rules("[limits]\ndisk_reserve = \"64MiB\"\n");
    let (code, _, err) = end(&mut owner.script(&format!("{piece}; {piece}; rm output")));
    assert_eq!(code, Some(0), "{err}");

    // The reserve begins in the middle of the sixteenth piece. If a piece ended just there, a few
    // blocks that are in use only for a moment could end the yard with the disk exactly at the reserve.
    let room = (124 << 20) + (512 << 10);
    let reserve = available(path) - room;
    owner.rules(&format!("[limits]\ndisk_reserve = \"{reserve}B\"\n"));
    // Nor does the yard end too early: fourteen pieces leave more than one piece of room, and the
    // monitor looks a few times before the end. After a fast stop below, the disk no longer shows it.
    let fourteen = format!(
        "i=0; while [ $i -lt 14 ]; do {piece} || exit 1; i=$((i+1)); done; sleep 1; rm output"
    );
    let (code, _, err) = end(&mut owner.script(&fourteen));
    assert_eq!(code, Some(0), "it ended before the reserve: {err}");
    let (code, _, err) = end(&mut owner.script(&format!("while {piece}; do :; done")));
    println!("{err}");
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let run = owner.runs().pop().unwrap();
    assert_eq!(owner.end_in_log(&run), (EndReason::DiskReserveLow, None));
    owner.nothing_is_left();
    // What it wrote is still there, so no space came back since the end.
    let left = available(path);
    println!("reserve {reserve} bytes, {left} bytes left");
    let copy = owner.paths().yards_dir.join("yard-1");
    let name = names(&copy)
        .into_iter()
        .find(|name| copy.join(name).join("output").exists());
    let written = fs::metadata(copy.join(name.unwrap()).join("output"))
        .unwrap()
        .len();
    assert!(written >= room / 2, "{written}");
    assert!(left < reserve, "it ended before the reserve: {left}");
    assert!(reserve - left < reserve / 4 * 3, "{left} bytes left");
    // The same yard starts again when there is room.
    owner.rules("[limits]\ndisk_reserve = \"64MiB\"\n");
    let (code, _, err) = end(&mut owner.script("rm output"));
    assert_eq!(code, Some(0), "{err}");
    owner.nothing_is_left();
    drop(mount);
}

#[test]
fn monitor_reports_low_space_four_times_a_second() {
    if !may_flood() {
        return;
    }
    use std::io::Write;

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mount_point = dir.path().join("disk");
    fs::create_dir(&mount_point).unwrap();
    let mount = Mounted::sized(mount_point, &dir.path().join("disk.img"), 128 << 20);
    let path = &mount.0;
    let initial = available(path);
    let reserve = initial - (4 << 20);

    // Control: while space stays above the reserve, the monitor does not report trouble.
    let (tx, rx) = mpsc::channel();
    let control = start_disk_monitor(
        path,
        reserve,
        Box::new(move |trouble| {
            let _ = tx.send(trouble);
        }),
    )
    .unwrap();
    assert_eq!(control.reserve_bytes, reserve);
    assert!(rx.recv_timeout(Duration::from_millis(350)).is_err());
    drop(control);

    // Once space drops below the reserve, the monitor must report it well under one second.
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    let monitor = start_disk_monitor(
        path,
        reserve,
        Box::new(move |trouble| {
            let _ = tx.send((Instant::now(), trouble.refusal()));
        }),
    )
    .unwrap();
    let mut fill = fs::File::create_new(path.join("fill")).unwrap();
    let chunk = vec![1u8; 1 << 20];
    for _ in 0..8 {
        fill.write_all(&chunk).unwrap();
    }
    drop(fill);
    assert!(available(path) < reserve);

    let (heard_at, trouble) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let elapsed = heard_at.duration_since(started);
    drop(monitor);
    drop(mount);
    dir.close().unwrap();

    assert_eq!(trouble.kind, RefusalKind::DiskReserveLow, "{trouble}");
    assert!(
        elapsed < Duration::from_millis(800),
        "expected monitor to report within 800 ms, took {elapsed:?}"
    );
}
