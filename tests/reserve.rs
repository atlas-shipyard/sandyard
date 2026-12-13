//! Observe disk use from outside a running service. Heavy cases need a disposable runner.
mod helpers;
use helpers::failpoints::*;
use sandyard::{reserve::*, types::*};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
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
/// A quarter of a second until the next look, and the rest for the end of the yard. The speed of
/// the disk does not excuse a monitor that is late.
const STOPPED: Duration = Duration::from_secs(3);

/// Returns the most that was written at one time.
fn measure(run: &mut Run, path: &Path, reserve: u64, which: &str) -> u64 {
    let began = Instant::now();
    let initial = available(path);
    let mut low = initial;
    assert!(low > reserve);
    let mut crossed = None;
    while run.launcher.try_wait().unwrap().is_none() {
        low = low.min(available(path));
        if low < reserve {
            crossed.get_or_insert_with(Instant::now);
        }
        assert!(began.elapsed() < Duration::from_secs(60), "{}", run.err());
        std::thread::sleep(Duration::from_millis(5));
    }
    // A copy can end so soon after the crossing that no look of this observer fell in between. The
    // reason of the end shows the crossing in any case, and the callers ask for it.
    let elapsed = crossed.map_or(Duration::ZERO, |crossed: Instant| crossed.elapsed());
    let after = available(path);
    let (written, below) = (initial - low, reserve.saturating_sub(low));
    println!(
        "{which}: reserve {reserve} bytes, {written} bytes written, at most {below} bytes below the reserve, {after} bytes left at launcher exit, {elapsed:?} after the crossing"
    );
    assert!(below < OVERRUN, "{which}: {below} bytes below the reserve");
    assert!(elapsed < STOPPED, "{which}: {elapsed:?}");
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
    let mut writer = lab.start(&plan);
    measure(&mut writer, path, reserve, "project");
    assert_eq!(writer.finished().reason, EndReason::DiskReserveLow);
    assert!(writer.processes().is_empty());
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
    measure(&mut writer, &mount.0, DEFAULT_DISK_RESERVE_BYTES, "fast");
    let reason = writer.finished().reason;
    assert!(
        matches!(
            reason,
            EndReason::DiskReserveLow | EndReason::MemoryLimitExceeded
        ),
        "{reason:?}"
    );
    assert!(writer.processes().is_empty());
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
    let written = measure(&mut run, path, reserve, "update");
    assert!(written >= ROOM, "{written}");
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::DiskReserveLow, "{refusal}");
    let hint = refusal.hint.unwrap();
    assert!(hint.contains("The old one is as it was."), "{hint}");
    assert!(run.processes().is_empty());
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
    let mut index = Command::new("/usr/bin/git")
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&project)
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
    let written = measure(&mut clone, path, reserve, "first clone");
    // The observer looks every 5 ms, so it can miss the last few megabytes.
    assert!(
        (448 << 20..FILE * FILES).contains(&written),
        "{written} bytes are no part of the copy"
    );
    assert_eq!(clone.refused().code, "disk-reserve-low");
    assert!(clone.processes().is_empty());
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

#[test]
fn monitor_reports_low_space_four_times_a_second() {
    if !may_flood() {
        return;
    }
    use std::io::Write;
    use std::sync::mpsc;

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
            let _ = tx.send(trouble.clone());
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
            let _ = tx.send((Instant::now(), trouble.clone()));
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
