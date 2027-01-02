//! Offline service concurrency queue and CPU weight for `sandyard.slice` and offline services.
mod helpers;

use helpers::{
    failpoints::{GONE, may_flood, names, until},
    owner::{Owner, end, property, shared_cpu_max},
    queue::WAIT_MESSAGE,
    terminal::{Guard, Window},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SOON: Duration = Duration::from_secs(90);

/// All yards and offline services of this user share `sandyard.slice` and the offline places, so
/// these tests run one at a time on the throwaway machine.
fn alone() -> Option<(MutexGuard<'static, ()>, Owner)> {
    static ONE: Mutex<()> = Mutex::new(());
    if !may_flood() {
        return None;
    }
    let turn = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let owner = Owner::new()?;
    Some((turn, owner))
}

fn ctl(args: &[&str]) -> String {
    let out = Command::new("/usr/bin/systemctl")
        .arg("--user")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn user_cgroup_root() -> PathBuf {
    let uid = fs::metadata("/proc/self").unwrap().uid();
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ))
}

/// Finds every live cgroup directory for `sandyard-offline-*.service` under `user@UID.service`.
fn live_offline_cgroups() -> Vec<PathBuf> {
    let mut found = Vec::new();
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("sandyard-offline-") && name.ends_with(".service") {
                out.push(path);
            } else if depth > 0 {
                walk(&path, depth - 1, out);
            }
        }
    }
    walk(&user_cgroup_root(), 3, &mut found);
    found
}

fn is_populated(dir: &Path) -> bool {
    fs::read_to_string(dir.join("cgroup.events")).is_ok_and(|s| s.contains("populated 1"))
}

fn cpu_usage_usec(dir: &Path) -> Option<u64> {
    let text = fs::read_to_string(dir.join("cpu.stat")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("usage_usec "))
        .and_then(|v| v.trim().parse().ok())
}

fn memory_peak_bytes(dir: &Path) -> Option<u64> {
    fs::read_to_string(dir.join("memory.peak"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// What the threads of Sandyard's own program in this service have read, without its children.
fn read_by_sandyard(dir: &Path) -> Option<u64> {
    let pids = fs::read_to_string(dir.join("cgroup.procs")).ok()?;
    let own = pids.lines().map(|pid| Path::new("/proc").join(pid));
    own.filter(|at| fs::read_to_string(at.join("comm")).is_ok_and(|name| name == "sandyard\n"))
        .filter_map(|at| {
            let threads = fs::read_dir(at.join("task")).ok()?.flatten();
            let read = threads.filter_map(|thread| {
                let text = fs::read_to_string(thread.path().join("io")).ok()?;
                let mut lines = text.lines();
                lines.find_map(|line| line.strip_prefix("rchar: ")?.parse::<u64>().ok())
            });
            Some(read.sum())
        })
        .max()
}

fn memory_current_bytes(dir: &Path) -> Option<u64> {
    fs::read_to_string(dir.join("memory.current"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

fn slice_gone() {
    until("empty slice collected", GONE, || {
        ctl(&["show", "sandyard.slice", "-p", "ActiveState", "--value"]) == "inactive"
    });
}

fn copy_of(owner: &Owner, yard: &str) -> PathBuf {
    let yard = owner.paths().yards_dir.join(yard);
    let note = names(&yard)
        .into_iter()
        .find(|name| name.starts_with("copy-") && name.ends_with(".json"))
        .unwrap();
    yard.join(note.strip_suffix(".json").unwrap())
}

/// Starts a yard that commits `files` files across 3 commits and waits for `~/done`.
fn start_committing_yard(owner: &Owner, name: &str, files: usize) -> (String, ChildGuard) {
    let script = format!(
        r#"set -e
for c in 1 2 3; do
    i=0
    while [ "$i" -lt {files} ]; do
        echo "yard {name} commit $c file $i" > "f-$c-$i.txt"
        i=$((i + 1))
    done
    git add -A
    git commit -qm "work $c"
done
echo ready > ~/started
while [ ! -e ~/done ]; do sleep 0.01; done
"#
    );
    let mut run = owner.run(&["--yard", name, "--", "/bin/sh", "-c", &script]);
    run.stdout(Stdio::piped()).stderr(Stdio::piped());
    let guard = ChildGuard::new(run.spawn().unwrap());
    until("yard committed and ready", SOON, || {
        owner.home(name).join("started").exists()
    });
    (name.to_owned(), guard)
}

/// Samples concurrent live `sandyard-offline-*.service` units every 50 ms until `stop` is set.
struct Sampler {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<(usize, usize, usize, u64)>>,
}

impl Sampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            let mut max_populated = 0usize;
            let mut max_dirs = 0usize;
            let mut peak_sum_bytes = 0u64;
            let mut seen: BTreeSet<String> = BTreeSet::new();
            while !flag.load(Ordering::Relaxed) {
                let dirs = live_offline_cgroups();
                let mut populated = 0usize;
                let mut sum_bytes = 0u64;
                for dir in &dirs {
                    if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
                        seen.insert(name.to_owned());
                    }
                    if is_populated(dir) {
                        populated += 1;
                        sum_bytes =
                            sum_bytes.saturating_add(memory_current_bytes(dir).unwrap_or(0));
                    }
                }
                max_populated = max_populated.max(populated);
                max_dirs = max_dirs.max(dirs.len());
                peak_sum_bytes = peak_sum_bytes.max(sum_bytes);
                thread::sleep(Duration::from_millis(50));
            }
            (max_populated, max_dirs, seen.len(), peak_sum_bytes)
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> (usize, usize, usize, u64) {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.take().unwrap().join().unwrap()
    }
}

/// Measures wall time, CPU time, and peak memory of one offline report on a stopped yard, and how
/// much Sandyard itself read for it.
fn measure_one_report(owner: &Owner, yard: &str) -> (u128, u64, u64, u64) {
    let mut cmd = owner.sandyard();
    cmd.args(["result", "--json", "--yard", yard])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let began = Instant::now();
    let child = cmd.spawn().unwrap();
    let unit_name = format!("sandyard-offline-{}.service", child.id());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let probe = thread::spawn(move || {
        let mut max_cpu = 0u64;
        let mut max_mem = 0u64;
        let mut max_read = 0u64;
        while !flag.load(Ordering::Relaxed) {
            for dir in live_offline_cgroups() {
                if dir.file_name().and_then(|n| n.to_str()) == Some(unit_name.as_str()) {
                    max_read = max_read.max(read_by_sandyard(&dir).unwrap_or(0));
                    if let Some(cpu) = cpu_usage_usec(&dir) {
                        max_cpu = max_cpu.max(cpu);
                    }
                    if let Some(mem) = memory_peak_bytes(&dir) {
                        max_mem = max_mem.max(mem);
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        (max_cpu, max_mem, max_read)
    });
    let out = child.wait_with_output().unwrap();
    let wall_ms = began.elapsed().as_millis();
    stop.store(true, Ordering::Relaxed);
    let (cpu_usec, mem_bytes, read_bytes) = probe.join().unwrap();
    assert!(
        out.status.success(),
        "measure report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (wall_ms, cpu_usec / 1000, mem_bytes, read_bytes)
}

/// Measures one report, then ends ten yards at the same moment while also running `sandyard diff`:
/// at most two offline services run at once across every 50 ms sample, and every report and `diff`
/// completes cleanly.
#[test]
fn ten_yards_ending_at_once_run_at_most_two_offline_services() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    owner.rules("[shared]\nmemory = \"2GiB\"\n");

    // Prepare an extra stopped yard for measuring a single report and for running `diff` while the
    // ten yards end.
    let (code, _, err) = end(&mut owner.run(&[
        "--yard",
        "extra",
        "--",
        "/bin/sh",
        "-c",
        "for i in 1 2 3 4 5 6 7 8 9 10; do echo x > f$i.txt; done && git add -A && git commit -qm extra-work",
    ]));
    assert_eq!(code, Some(0), "{err}");
    // A service keeps what it has measured of nono only for a file that has not changed for two
    // seconds, and else measures it again for each wall. Where setup installs no nono, the one in use
    // is a link that this test has just made, and a new link changes the time of the file.
    thread::sleep(Duration::from_secs(3));
    let (wall_ms, cpu_ms, mem_bytes, read_bytes) = measure_one_report(&owner, "extra");
    println!(
        "single offline report (10 files): wall={wall_ms} ms, cpu={cpu_ms} ms, memory.peak={:.1} MiB",
        mem_bytes as f64 / (1024.0 * 1024.0)
    );
    // A report starts nono for each command of Git, but its service measures the program only once.
    let nono = fs::metadata("target/nono/nono").unwrap().len();
    let times = read_bytes as f64 / nono as f64;
    println!("the service of this report read {times:.1} times the size of nono");
    assert!((1.0..2.0).contains(&times), "{times:.1} times");

    let yards: Vec<(String, ChildGuard)> = (1..=10)
        .map(|n| start_committing_yard(&owner, &format!("yard-{n}"), 10))
        .collect();

    let sampler = Sampler::start();
    // End all ten yards at the same moment, and run `sandyard diff` alongside them.
    for (name, _) in &yards {
        fs::write(owner.home(name).join("done"), "").unwrap();
    }
    let mut diff_cmd = owner.sandyard();
    diff_cmd
        .args(["diff", "--yard", "extra"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let diff_child = diff_cmd.spawn().unwrap();

    for (name, mut launcher) in yards {
        let out = launcher.0.take().unwrap().wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{name}: {err}");
        assert!(
            err.contains("sandyard diff"),
            "{name}: missing report: {err}"
        );
    }
    let diff_out = diff_child.wait_with_output().unwrap();
    let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
    let diff_stderr = String::from_utf8_lossy(&diff_out.stderr);
    assert_eq!(diff_out.status.code(), Some(0), "{diff_stderr}");
    assert!(diff_stdout.contains("extra-work"), "{diff_stdout}");

    let (max_populated, max_dirs, total_seen, peak_sum_bytes) = sampler.finish();
    println!(
        "with queue (10 ending yards + diff): max_populated={max_populated}, max_dirs={max_dirs}, total_seen={total_seen}, peak_sum_mem={:.1} MiB",
        peak_sum_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(
        max_populated >= 1,
        "sampler saw no offline service during 10-yard end"
    );
    assert!(
        max_populated <= 2,
        "expected at most 2 concurrent offline services, saw {max_populated} (dirs={max_dirs})"
    );
    owner.nothing_is_left();
    slice_gone();
}

/// Positive control and measurement: compares ten yards ending simultaneously with no line,
/// with two places, and with three places, printing peak concurrency, wall time until the last of
/// ten finishes, and peak combined memory.
#[test]
fn without_the_line_more_than_two_offline_services_run_at_once() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    owner.rules("[shared]\nmemory = \"2GiB\"\n");
    let switch = owner
        .paths()
        .config_file
        .with_file_name("test-offline-queue");

    let run_ten = |prefix: &str, setting: Option<&str>| {
        match setting {
            Some(val) => fs::write(&switch, val).unwrap(),
            None => {
                let _ = fs::remove_file(&switch);
            }
        }
        let yards: Vec<(String, ChildGuard)> = (1..=10)
            .map(|n| start_committing_yard(&owner, &format!("{prefix}-{n}"), 15))
            .collect();
        let sampler = Sampler::start();
        let triggered = Instant::now();
        for (name, _) in &yards {
            fs::write(owner.home(name).join("done"), "").unwrap();
        }
        for (name, mut launcher) in yards {
            let out = launcher.0.take().unwrap().wait_with_output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(0),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let last_ms = triggered.elapsed().as_millis();
        let (max_pop, max_dirs, seen, peak_bytes) = sampler.finish();
        (max_pop, max_dirs, seen, peak_bytes, last_ms)
    };

    let (off_pop, off_dirs, off_seen, off_bytes, off_ms) = run_ten("off", Some("off"));
    println!(
        "without queue (control, 10 ending yards): max_populated={off_pop}, max_dirs={off_dirs}, total_seen={off_seen}, last_ms={off_ms} ms, peak_sum_mem={:.1} MiB",
        off_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(
        off_pop > 2,
        "control failed: without the queue expected > 2 concurrent offline services, saw {off_pop} (dirs={off_dirs})"
    );

    let (two_pop, two_dirs, two_seen, two_bytes, two_ms) = run_ten("two", None);
    println!(
        "with queue (2 places, 10 ending yards): max_populated={two_pop}, max_dirs={two_dirs}, total_seen={two_seen}, last_ms={two_ms} ms, peak_sum_mem={:.1} MiB",
        two_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!((1..=2).contains(&two_pop), "expected 1..=2, saw {two_pop}");

    let (three_pop, three_dirs, three_seen, three_bytes, three_ms) = run_ten("three", Some("3"));
    println!(
        "with queue (3 places, 10 ending yards): max_populated={three_pop}, max_dirs={three_dirs}, total_seen={three_seen}, last_ms={three_ms} ms, peak_sum_mem={:.1} MiB",
        three_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(
        (1..=3).contains(&three_pop),
        "expected 1..=3, saw {three_pop}"
    );
    let _ = fs::remove_file(&switch);
    owner.nothing_is_left();
    slice_gone();
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn find_offline_cgroup(pid: u32) -> Option<PathBuf> {
    let target = format!("sandyard-offline-{pid}.service");
    live_offline_cgroups()
        .into_iter()
        .find(|dir| dir.file_name().and_then(|n| n.to_str()) == Some(target.as_str()))
}

fn spawn_redirected(cmd: &mut Command, out: &Path, err: &Path) -> ChildGuard {
    let child = cmd
        .stdin(Stdio::null())
        .stdout(File::create(out).unwrap())
        .stderr(File::create(err).unwrap())
        .spawn()
        .unwrap();
    ChildGuard::new(child)
}

/// Holding both places makes a third command wait with one sentence on stderr (never in `--json`
/// stdout). Killing a holder with SIGKILL frees its place immediately, and Ctrl-C ends a wait
/// cleanly with nothing left behind.
#[test]
fn killing_a_holder_frees_its_place_and_waiting_uses_stderr_only() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    // Prepare three stopped yards. The first two get a 40 GiB sparse hole so Git reads for minutes.
    for name in ["hold-1", "hold-2", "wait-3"] {
        let script = if name == "wait-3" {
            "echo ok > a.txt && git add a.txt && git commit -qm third"
        } else {
            "head -c 1048576 /dev/urandom > big && git add big && git commit -qm big"
        };
        let (code, _, err) = end(&mut owner.run(&["--yard", name, "--", "/bin/sh", "-c", script]));
        assert_eq!(code, Some(0), "{name}: {err}");
    }
    let big1 = copy_of(&owner, "hold-1").join("big");
    let big2 = copy_of(&owner, "hold-2").join("big");
    let sparse = (1u64 << 20) + (40u64 << 32);
    for path in [&big1, &big2] {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(sparse)
            .unwrap();
    }

    let start_holder = |name: &str, tag: &str| {
        let mut cmd = owner.sandyard();
        cmd.args(["result", "--yard", name]);
        let guard = spawn_redirected(
            &mut cmd,
            &owner.base.join(format!("{tag}.out")),
            &owner.base.join(format!("{tag}.err")),
        );
        let pid = guard.id();
        until("holder offline service is active", SOON, || {
            find_offline_cgroup(pid).is_some_and(|d| is_populated(&d))
        });
        guard
    };

    let mut h1 = start_holder("hold-1", "h1");
    let mut h2 = start_holder("hold-2", "h2");

    // Verify both live offline services keep their weight (20) and every existing limit intact.
    for pid in [h1.id(), h2.id()] {
        let dir = find_offline_cgroup(pid).unwrap();
        let read = |key: &str| fs::read_to_string(dir.join(key)).unwrap().trim().to_owned();
        assert_eq!(read("cpu.weight"), "20");
        assert_eq!(read("memory.max"), (2u64 << 30).to_string());
        assert_eq!(read("memory.swap.max"), "0");
        assert_eq!(read("pids.max"), "64");
        assert_eq!(read("memory.oom.group"), "1");
        assert_eq!(read("cpu.max"), "100000 100000");
    }

    // Third command waits, prints the one sentence on stderr after ~1s, and prints nothing on stdout.
    let w_out = owner.base.join("wait3.out");
    let w_err = owner.base.join("wait3.err");
    let mut wait3 = spawn_redirected(
        owner
            .sandyard()
            .args(["result", "--json", "--yard", "wait-3"]),
        &w_out,
        &w_err,
    );
    until("wait message on stderr", Duration::from_secs(10), || {
        fs::read_to_string(&w_err)
            .unwrap_or_default()
            .contains(WAIT_MESSAGE)
    });
    assert!(
        wait3.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "third command did not wait while both places were held"
    );
    assert!(
        find_offline_cgroup(wait3.id()).is_none(),
        "third command started an offline service while waiting"
    );
    assert_eq!(
        fs::read_to_string(&w_out).unwrap(),
        "",
        "stdout must stay empty while waiting"
    );

    // Kill holder 1 with SIGKILL: the kernel frees its place at once and wait-3 finishes cleanly.
    let dead_unit = format!("sandyard-offline-{}.service", h1.id());
    h1.kill_and_wait();
    let status = wait3.0.take().unwrap().wait().unwrap();
    assert_eq!(status.code(), Some(0));

    let stdout = fs::read_to_string(&w_out).unwrap();
    let stderr = fs::read_to_string(&w_err).unwrap();
    assert!(
        stdout.ends_with('\n') && stdout.lines().count() == 1,
        "{stdout}"
    );
    assert!(!stdout.contains(WAIT_MESSAGE), "{stdout}");
    let value: Value = serde_json::from_str(&stdout).unwrap();
    let schema = serde_json::from_str(include_str!("../docs/schema/result.json")).unwrap();
    let schema = jsonschema::validator_for(&schema).unwrap();
    assert!(schema.is_valid(&value), "{value}");
    assert_eq!(value["data"]["yard"], "wait-3");
    assert_eq!(value["data"]["commits"], 1);
    assert_eq!(stderr.matches(WAIT_MESSAGE).count(), 1, "{stderr}");

    until("killed holder service is gone", GONE, || {
        property(&dead_unit, "LoadState") == "not-found"
    });

    // Now test Ctrl-C while waiting on both `result --json` and `diff --json`.
    let mut h1_again = start_holder("hold-1", "h1b");
    for (tag, args) in [
        (
            "ctrlc-result",
            &["result", "--json", "--yard", "wait-3"][..],
        ),
        ("ctrlc-diff", &["diff", "--json", "--yard", "wait-3"][..]),
    ] {
        let out_path = owner.base.join(format!("{tag}.out"));
        let err_path = owner.base.join(format!("{tag}.err"));
        let mut waiting = spawn_redirected(owner.sandyard().args(args), &out_path, &err_path);
        until(
            "wait message before Ctrl-C",
            Duration::from_secs(10),
            || {
                fs::read_to_string(&err_path)
                    .unwrap_or_default()
                    .contains(WAIT_MESSAGE)
            },
        );
        assert!(find_offline_cgroup(waiting.id()).is_none());
        let pid = waiting.id();
        let sent_at = Instant::now();
        // SAFETY: `pid` is our live child process not yet reaped.
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGINT) }, 0);
        let status = waiting.0.take().unwrap().wait().unwrap();
        assert!(
            sent_at.elapsed() < Duration::from_secs(3),
            "{tag}: Ctrl-C took too long: {:?}",
            sent_at.elapsed()
        );
        assert_eq!(status.signal(), Some(libc::SIGINT), "{tag}: {status:?}");
        assert_eq!(
            fs::read_to_string(&out_path).unwrap(),
            "",
            "{tag}: stdout must stay empty after Ctrl-C"
        );
        assert!(
            find_offline_cgroup(pid).is_none(),
            "{tag}: offline service was started after Ctrl-C"
        );
        assert!(
            !owner.paths().reviews_dir.join(".handover-wait-3").exists(),
            "{tag}: leftover handover directory"
        );
    }

    let u1 = format!("sandyard-offline-{}.service", h1_again.id());
    let u2 = format!("sandyard-offline-{}.service", h2.id());
    h1_again.kill_and_wait();
    h2.kill_and_wait();
    for u in [u1, u2] {
        until("holder service cleaned up", GONE, || {
            property(&u, "LoadState") == "not-found"
        });
    }
    for path in [&big1, &big2] {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
    }
    owner.nothing_is_left();
    slice_gone();
}

/// Every file of a folder with its bytes, and every link with its target. Without the index of Git, which
/// Git writes anew when it looks.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let (mut all, mut folders) = (BTreeMap::new(), vec![root.to_owned()]);
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).unwrap() {
            let (path, kind) = entry.map(|e| (e.path(), e.file_type().unwrap())).unwrap();
            let bytes = match kind {
                kind if kind.is_dir() => {
                    folders.push(path);
                    continue;
                }
                kind if kind.is_symlink() => {
                    fs::read_link(&path).unwrap().into_os_string().into_vec()
                }
                _ => fs::read(&path).unwrap(),
            };
            all.insert(path.strip_prefix(root).unwrap().to_owned(), bytes);
        }
    }
    all.remove(Path::new(".git/index"));
    all
}

/// Ctrl-C once and twice in `checkpoint` and `undo`, while the service copies and while the command waits
/// for a place. The copy is whole afterwards, the next checkpoint works, and the command says only what it
/// knows. The service is a real one. A helper that does not end at the order to stop stands in for the
/// copying, so that no Ctrl-C comes too late.
#[test]
fn ctrl_c_in_checkpoint_and_undo_leaves_a_whole_copy() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    let script = "echo two > file && git add file && git commit -qm two && echo new > new";
    let (code, _, err) = end(&mut owner.run(&["--", "/bin/sh", "-c", script]));
    assert_eq!(code, Some(0), "{err}");
    let (yard, copy) = (
        owner.paths().yards_dir.join("yard-1"),
        copy_of(&owner, "yard-1"),
    );
    let kept = yard.join("checkpoints");
    let save = || {
        let (code, out, err) = end(owner.sandyard().arg("checkpoint"));
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(
            out.starts_with("Saved checkpoint ") && out.ends_with(" of yard yard-1.\n"),
            "{out}"
        );
    };
    save();
    // Something that a restored copy would not have.
    fs::write(copy.join("later"), "later").unwrap();
    let state = || (names(&yard), names(&kept), files(&copy));
    // Both places of the offline commands. No other test takes them meanwhile: see `alone`.
    let take_places = || {
        let uid = fs::metadata("/proc/self").unwrap().uid();
        [1, 2].map(|n| {
            let mut place = File::options();
            place.write(true).create(true).truncate(false).mode(0o600);
            let place = place
                .open(format!("/run/user/{uid}/sandyard-offline-{n}.lock"))
                .unwrap();
            until("a free place", GONE, || place.try_lock().is_ok());
            place
        })
    };

    let unconfirmed = [
        (
            "checkpoint",
            "Stopped. Sandyard could not confirm whether the checkpoint of yard yard-1 was saved.",
        ),
        (
            "undo",
            "Stopped. Sandyard could not confirm whether it restored the copy of yard yard-1. If the copy \
             is available, run `sandyard diff`, and run `sandyard prune` to look for kept copies.",
        ),
    ];
    let (fail, hanging) = (owner.base.join("fail"), owner.base.join("hanging"));
    for (command, sentence) in unconfirmed {
        for twice in [false, true] {
            let case = format!("{command}, twice: {twice}");

            // While the service works.
            let before = state();
            owner.fail("hang copy");
            let mut window = Window::new(24, 80);
            let mut asked = window.start(owner.sandyard().arg(command));
            let service = format!("sandyard-offline-{}.service", asked.0.id());
            until("the service copies", SOON, || hanging.exists());
            assert_ne!(state(), before, "{case}: it has begun");
            assert_eq!(property(&service, "ActiveState"), "active", "{case}");
            window.type_in("\x03");
            if twice {
                // The helper ignores the order, and systemd kills it only after two seconds.
                thread::sleep(Duration::from_millis(500));
                let early = asked.0.try_wait().unwrap();
                assert_eq!(early, None, "{case}: the first one has not waited");
                window.type_in("\x03");
            }
            assert_eq!(asked.end().signal(), Some(libc::SIGINT), "{case}");
            while window.look(50) {}
            let shown = window.shown();
            until("the service is forgotten", GONE, || {
                property(&service, "LoadState") == "not-found"
            });
            assert!(!shown.contains("Cleanup may be"), "{case}: {shown}");
            assert!(!shown.contains("could not delete"), "{case}: {shown}");
            assert_eq!(shown.contains(sentence), !twice, "{case}: {shown}");
            assert_eq!(files(&copy), before.2, "{case}");
            if twice {
                // The control: nobody has cleaned up, and the next checkpoint does.
                assert_ne!(state(), before, "{case}");
            } else {
                assert_eq!(state(), before, "{case}");
            }
            fs::remove_file(&fail).unwrap();
            fs::remove_file(&hanging).unwrap();
            save();
            assert_eq!(names(&yard), before.0, "{case}");
            let unfinished = names(&kept).into_iter().find(|name| name.starts_with('.'));
            assert_eq!(unfinished, None, "{case}");

            // While it waits for a place.
            let before = state();
            let places = take_places();
            let mut window = Window::new(24, 80);
            let mut asked = window.start(owner.sandyard().arg(command));
            let service = format!("sandyard-offline-{}.service", asked.0.id());
            until("it waits", SOON, || {
                window.look(50);
                window.shown().contains(WAIT_MESSAGE)
            });
            window.type_in(if twice { "\x03\x03" } else { "\x03" });
            assert_eq!(asked.end().signal(), Some(libc::SIGINT), "{case}, waiting");
            while window.look(50) {}
            let shown = window.shown();
            assert_eq!(property(&service, "LoadState"), "not-found", "{case}");
            assert!(
                !shown.contains("Cleanup may be"),
                "{case}, waiting: {shown}"
            );
            // Two that come together can count as one.
            if !twice {
                assert!(shown.contains(sentence), "{case}, waiting: {shown}");
            }
            assert_eq!(state(), before, "{case}, waiting");
            drop(places);
            save();
            assert_eq!(files(&copy), before.2, "{case}, waiting");
        }
    }

    // The controls: without a Ctrl-C the same `undo` restores the copy, and it is the last one saved.
    fs::remove_file(copy.join("later")).unwrap();
    let (code, out, err) = end(owner.sandyard().arg("undo"));
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("Restored checkpoint "), "{out}");
    assert_eq!(fs::read_to_string(copy.join("later")).unwrap(), "later");
    owner.nothing_is_left();
    slice_gone();
}

struct DesktopUnit(String);

impl Drop for DesktopUnit {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "stop", &self.0])
            .status();
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "reset-failed", &self.0])
            .status();
    }
}

/// `sandyard.slice` has `cpu.weight = 20`: with an idle desktop a single yard gets full CPU (not a
/// 20% hard cap), and under CPU contention a weight-100 desktop service gets decisively more CPU
/// than `sandyard.slice`.
#[test]
fn slice_steps_back_for_busy_desktop_and_uses_full_cpu_when_idle() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    // SAFETY: sysconf takes a constant selector and no pointers.
    let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as usize;
    assert!(cores >= 2, "expected at least 2 CPUs, found {cores}");
    let cpus_arg = cores.to_string();

    // Phase 1: single yard on an idle desktop is not slowed down by weight 20.
    let bench = "import time; t = time.monotonic(); s = sum(i * i for i in range(4_000_000)); print(f'{time.monotonic() - t:.4f} {s}')";
    let outside = Command::new("/usr/bin/python3")
        .args(["-I", "-c", bench])
        .output()
        .unwrap();
    assert!(outside.status.success());
    let outside_secs: f64 = String::from_utf8(outside.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let (code, out, err) = end(&mut owner.run(&[
        "--yard",
        "bench",
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        bench,
    ]));
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("[shared]"), "{err}");
    let inside_secs: f64 = out.split_whitespace().next().unwrap().parse().unwrap();
    println!("idle single-yard CPU bench: outside={outside_secs:.3}s, inside={inside_secs:.3}s");
    // A 20% hard cap would make `inside_secs` ~5x slower; with weight 20 on an idle desktop it
    // stays near 1x.
    assert!(
        inside_secs < (outside_secs * 2.0).max(outside_secs + 0.35),
        "idle yard was throttled: outside={outside_secs:.3}s, inside={inside_secs:.3}s"
    );

    // Phase 2: busy desktop (`app.slice`, weight 100) vs busy `sandyard.slice` (weight 20).
    let burn_yard = format!(
        r#"exec /usr/bin/python3 -I -c '
import os, subprocess, sys, time
home = os.environ["HOME"]
procs = [subprocess.Popen([sys.executable, "-I", "-c", "while True: pass"]) for _ in range({cores})]
open(home + "/burning", "w").close()
while not os.path.exists(home + "/done"):
    time.sleep(0.05)
for p in procs:
    p.kill()
for p in procs:
    p.wait()
'"#
    );
    let mut yard_cmd = owner.sandyard();
    yard_cmd
        .args([
            "run",
            "--memory",
            "512M",
            "--max-processes",
            "128",
            "--cpus",
            &cpus_arg,
            "--time-limit",
            "120s",
            "--yard",
            "busy",
            "--",
            "/bin/sh",
            "-c",
            &burn_yard,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut yard_guard = Guard(yard_cmd.spawn().unwrap());
    until("yard burning CPU", SOON, || {
        owner.home("busy").join("burning").exists()
    });

    let slice_rel = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    let slice_dir = PathBuf::from(format!("/sys/fs/cgroup{slice_rel}"));
    assert_eq!(
        fs::read_to_string(slice_dir.join("cpu.weight"))
            .unwrap()
            .trim(),
        "20"
    );

    // First verify that with an idle desktop, the yard saturates its full slice quota: half of the
    // processors, or all of them where the slice has no limit.
    let cpu_max = fs::read_to_string(slice_dir.join("cpu.max")).unwrap();
    assert_eq!(cpu_max.trim(), shared_cpu_max());
    let part = if cpu_max.starts_with("max") { 1 } else { 2 };
    let idle_before = cpu_usage_usec(&slice_dir).unwrap();
    let idle_wall = Instant::now();
    thread::sleep(Duration::from_millis(1200));
    let idle_delta = cpu_usage_usec(&slice_dir).unwrap() - idle_before;
    let idle_expected_usec = (idle_wall.elapsed().as_micros() as u64) * (cores as u64) / part;
    println!(
        "idle slice saturation: used={} ms of {} ms slice quota ({:.0}%)",
        idle_delta / 1000,
        idle_expected_usec / 1000,
        (idle_delta as f64 / idle_expected_usec as f64) * 100.0
    );
    assert!(
        idle_delta * 10 >= idle_expected_usec * 6,
        "idle yard did not get full slice CPU: {idle_delta} vs {idle_expected_usec}"
    );

    // Now start a CPU-heavy desktop service in `app.slice` (CPUWeight=100) competing on all cores.
    let desktop_unit = format!("desktop-bench-{}.service", std::process::id());
    let _desktop_guard = DesktopUnit(desktop_unit.clone());
    let burn_desktop = format!(
        "import subprocess, sys, time; \
         ps = [subprocess.Popen([sys.executable, '-I', '-c', 'while True: pass']) for _ in range({cores})]; \
         time.sleep(30)"
    );
    let started = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            "--quiet",
            "--collect",
            "--service-type=exec",
            &format!("--unit={desktop_unit}"),
            "-p",
            "CPUWeight=100",
            "-p",
            "KillMode=control-group",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            &burn_desktop,
        ])
        .status()
        .unwrap();
    assert!(started.success());
    let desktop_rel = ctl(&["show", &desktop_unit, "-p", "ControlGroup", "--value"]);
    let desktop_dir = PathBuf::from(format!("/sys/fs/cgroup{desktop_rel}"));
    until(
        "desktop service burning CPU",
        Duration::from_secs(10),
        || cpu_usage_usec(&desktop_dir).is_some_and(|u| u > 50_000),
    );

    thread::sleep(Duration::from_millis(300));
    let s0 = cpu_usage_usec(&slice_dir).unwrap();
    let d0 = cpu_usage_usec(&desktop_dir).unwrap();
    thread::sleep(Duration::from_secs(3));
    let s1 = cpu_usage_usec(&slice_dir).unwrap();
    let d1 = cpu_usage_usec(&desktop_dir).unwrap();

    drop(_desktop_guard);
    until("desktop test service gone", GONE, || {
        property(&desktop_unit, "LoadState") == "not-found"
    });
    fs::write(owner.home("busy").join("done"), "").unwrap();
    assert_eq!(yard_guard.end().code(), Some(0));

    let slice_ms = (s1 - s0) / 1000;
    let desktop_ms = (d1 - d0) / 1000;
    let ratio = desktop_ms as f64 / (slice_ms.max(1) as f64);
    println!(
        "contention (desktop weight=100 vs sandyard.slice weight=20): desktop={desktop_ms} ms, slice={slice_ms} ms, ratio={ratio:.2}x"
    );
    assert!(
        desktop_ms >= slice_ms * 2,
        "desktop did not beat sandyard.slice by weight: desktop={desktop_ms} ms, slice={slice_ms} ms"
    );

    owner.nothing_is_left();
    slice_gone();
}

/// Starts a simulated Sandyard 0.4 yard FIRST (creating a transient `sandyard.slice` with default
/// `cpu.weight = 100`, a processor limit and no `MemoryLow`). Both `sandyard check` and starting a new
/// yard must lower the slice's `cpu.weight` to 20, take the processor limit off before Linux 6.18, read
/// both back, and succeed; stopping the old yard leaves no drop-in behind.
#[test]
fn a_yard_of_an_earlier_version_started_first_gets_weight_20_and_passes_check() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    owner.rules("[shared]\nmemory = \"1GiB\"\n");
    // SAFETY: sysconf takes a constant selector and no pointers.
    let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as u64;
    let cpu_quota_usec = (cores * 100 / 2) * 10_000;
    let mem_bytes = 1u64 << 30;

    let start_legacy_first = |tag: &str| {
        slice_gone();
        let unit = format!("sandyard-04-{tag}-{}.service", std::process::id());
        let status = Command::new("/usr/bin/busctl")
            .args([
                "--user",
                "call",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "StartTransientUnit",
                "ssa(sv)a(sa(sv))",
                &unit,
                "fail",
                "5",
                "Slice",
                "s",
                "sandyard.slice",
                "CollectMode",
                "s",
                "inactive",
                "MemoryMax",
                "t",
                &(256u64 << 20).to_string(),
                "MemorySwapMax",
                "t",
                "0",
                "ExecStart",
                "a(sasb)",
                "1",
                "/usr/bin/sleep",
                "2",
                "/usr/bin/sleep",
                "600",
                "false",
                "1",
                "sandyard.slice",
                "4",
                "StopWhenUnneeded",
                "b",
                "true",
                "MemoryMax",
                "t",
                &mem_bytes.to_string(),
                "MemorySwapMax",
                "t",
                "0",
                "CPUQuotaPerSecUSec",
                "t",
                &cpu_quota_usec.to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "failed to start legacy 0.4 unit {unit}");
        let guard = DesktopUnit(unit);
        let rel = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
        let dir = PathBuf::from(format!("/sys/fs/cgroup{rel}"));
        assert_eq!(
            fs::read_to_string(dir.join("cpu.weight")).unwrap().trim(),
            "100",
            "control: legacy slice should start with default weight 100"
        );
        assert_eq!(
            fs::read_to_string(dir.join("cpu.max")).unwrap().trim(),
            format!("{} 100000", cores * 50_000),
            "control: legacy slice should start with a processor limit"
        );
        (guard, dir)
    };

    // 1. `sandyard check` succeeds alongside the older yard and lowers the slice weight to 20.
    let (legacy_check, slice_dir) = start_legacy_first("check");
    let (code, out, err) = end(owner.sandyard().arg("check"));
    assert_eq!(code, Some(0), "check failed beside 0.4 yard:\n{out}\n{err}");
    assert_eq!(
        fs::read_to_string(slice_dir.join("cpu.weight"))
            .unwrap()
            .trim(),
        "20"
    );
    assert_eq!(
        fs::read_to_string(slice_dir.join("cpu.max"))
            .unwrap()
            .trim(),
        shared_cpu_max()
    );
    assert_eq!(
        out.contains("before 6.18 all yards together get no CPU limit"),
        shared_cpu_max().starts_with("max"),
        "{out}"
    );
    drop(legacy_check);
    slice_gone();
    assert_eq!(
        ctl(&["show", "sandyard.slice", "-p", "DropInPaths", "--value"]),
        ""
    );

    // 2. Starting a new yard beside an older yard succeeds and lowers the slice weight to 20.
    // The owner has written the same processor limit down, and hears when it is not used.
    let (legacy_run, slice_dir) = start_legacy_first("run");
    let cpus = cores as f64 / 2.0;
    owner.rules(&format!("[shared]\nmemory = \"1GiB\"\ncpus = {cpus}\n"));
    let (code, out, err) =
        end(&mut owner.run(&["--yard", "beside-04", "--", "/bin/echo", "hello-05"]));
    assert_eq!(
        (code, out.as_str()),
        (Some(0), "hello-05\n"),
        "new yard failed beside 0.4 yard:\n{err}"
    );
    assert_eq!(
        err.contains("`cpus` under `[shared]` is not used"),
        shared_cpu_max().starts_with("max"),
        "{err}"
    );
    assert_eq!(
        fs::read_to_string(slice_dir.join("cpu.max"))
            .unwrap()
            .trim(),
        shared_cpu_max()
    );
    assert_eq!(
        fs::read_to_string(slice_dir.join("cpu.weight"))
            .unwrap()
            .trim(),
        "20"
    );
    drop(legacy_run);
    owner.nothing_is_left();
    slice_gone();
    assert_eq!(
        ctl(&["show", "sandyard.slice", "-p", "DropInPaths", "--value"]),
        ""
    );
}

/// The owner's own file for `sandyard.slice`, in the folder that systemd forgets at a restart.
struct OwnLimit(PathBuf);

impl OwnLimit {
    fn new(percent: u64) -> Self {
        // SAFETY: getuid takes nothing and cannot fail.
        let user = unsafe { libc::getuid() };
        let dir = PathBuf::from(format!("/run/user/{user}/systemd/user/sandyard.slice.d"));
        fs::create_dir_all(&dir).unwrap();
        let own = Self(dir.join("10-own.conf"));
        fs::write(&own.0, format!("[Slice]\nCPUQuota={percent}%\n")).unwrap();
        ctl(&["daemon-reload"]);
        own
    }
}

impl Drop for OwnLimit {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.parent().unwrap());
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "daemon-reload"])
            .status();
    }
}

/// Where the slice should have no processor limit, one of the owner's own is not taken off without a
/// word: nothing starts, and the refusal names the file. It is so with and without a running slice.
#[test]
fn a_processor_limit_in_a_file_of_the_owner_is_named_and_stays() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    slice_gone();
    // SAFETY: sysconf takes a constant selector and no pointers.
    let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } as u64;
    let own = OwnLimit::new(cores * 50);
    let old = shared_cpu_max().starts_with("max");
    let start = || {
        let (code, out, err) = end(&mut owner.run(&["--yard", "own", "--", "/bin/echo", "in"]));
        // From Linux 6.18 on, it is the limit that the slice gets anyway.
        assert_eq!(out, if old { "" } else { "in\n" }, "{err}");
        assert_eq!(code == Some(0), !old, "{err}");
        assert_eq!(err.contains(own.0.to_str().unwrap()), old, "{err}");
        // The check of the computer before a start is the one that refuses.
        assert_eq!(err.contains("refused: missing-protection"), old, "{err}");
    };
    start();
    slice_gone();

    let unit = format!("own-limit-{}.service", std::process::id());
    let running = DesktopUnit(unit.clone());
    let started = Command::new("/usr/bin/systemd-run")
        .args(["--user", "--quiet", "--collect", "--slice=sandyard.slice"])
        .args([&format!("--unit={unit}"), "/usr/bin/sleep", "600"])
        .status();
    assert!(started.unwrap().success());
    let rel = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    let limit = Path::new("/sys/fs/cgroup")
        .join(rel.trim_start_matches('/'))
        .join("cpu.max");
    let read = || fs::read_to_string(&limit).unwrap().trim().to_owned();
    let before = read();
    assert_eq!(before, format!("{} 100000", cores * 50_000));
    if old {
        start();
        assert_eq!(read(), before);
    }
    drop(running);
    // This test has made the slice, and not Sandyard, so it does not end by itself.
    ctl(&["stop", "sandyard.slice"]);
    drop(own);
    slice_gone();

    // The control: without the file, the same start works.
    let (code, out, err) = end(&mut owner.run(&["--yard", "own", "--", "/bin/echo", "in"]));
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    owner.nothing_is_left();
    slice_gone();
}

/// `internal-offline` reads back `cpu.weight` from its own cgroup and refuses to run if started
/// without `CPUWeight=20`.
#[test]
fn internal_offline_refuses_wrong_cpu_weight() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    let unit = format!("sandyard-offline-badw-{}.service", std::process::id());
    let _guard = DesktopUnit(unit.clone());
    let req = serde_json::json!({
        "job": "Result",
        "paths": owner.paths(),
        "yard": "yard-1",
        "project": owner.base.join("project"),
        "nono": "/usr/lib/sandyard/nono",
        "after": null,
        "token": null,
    });
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.args([
        "--user",
        "--wait",
        "--pipe",
        "--collect",
        "--service-type=exec",
        &format!("--unit={unit}"),
        "-p",
        "MemoryMax=2147483648",
        "-p",
        "MemorySwapMax=0",
        "-p",
        "OOMPolicy=kill",
        "-p",
        "KillMode=control-group",
        "-p",
        "TasksMax=64",
        "-p",
        "CPUQuota=100%",
        "-p",
        "CPUWeight=100",
        "-p",
        "RuntimeMaxSec=900",
        "--",
        env!("CARGO_BIN_EXE_sandyard"),
        "internal-offline",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{req}").unwrap();
        let out = child.wait_with_output().unwrap();
        drop(stdin);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "stderr={stderr}\nstdout={stdout}");
        assert!(
            stdout.contains("limits-not-enforced") && stdout.contains("cpu.weight expected 20"),
            "expected cpu.weight refusal, got stdout={stdout} stderr={stderr}"
        );
    }
    until("bad-weight unit gone", GONE, || {
        property(&unit, "LoadState") == "not-found"
    });
}

/// Two holders frozen with SIGSTOP cannot block another command forever, and `sandyard prune`
/// prints the waiting sentence at most once across multiple yards.
#[test]
fn stopped_holders_time_out_and_prune_warns_only_once() {
    let Some((_alone, owner)) = alone() else {
        return;
    };
    // Keep the two stopped holders in a separate `Owner` (sharing the same `/run/user/UID`
    // offline queue) so `prune` inspects only the five unlocked yards without hitting the
    // 5-second per-yard `WAIT_FOR_A_LOOK` lock retry on `stop-1` and `stop-2`.
    let Some(holders) = Owner::new() else {
        return;
    };
    for name in ["stop-1", "stop-2"] {
        let script = "head -c 1048576 /dev/urandom > big && git add big && git commit -qm big";
        let (code, _, err) =
            end(&mut holders.run(&["--yard", name, "--", "/bin/sh", "-c", script]));
        assert_eq!(code, Some(0), "{name}: {err}");
    }
    for name in ["prune-a", "prune-b", "prune-c", "prune-d", "prune-e"] {
        let script = "echo ok > f && git add f && git commit -qm ok";
        let (code, _, err) = end(&mut owner.run(&["--yard", name, "--", "/bin/sh", "-c", script]));
        assert_eq!(code, Some(0), "{name}: {err}");
    }
    let big1 = copy_of(&holders, "stop-1").join("big");
    let big2 = copy_of(&holders, "stop-2").join("big");
    let sparse = (1u64 << 20) + (40u64 << 32);
    for path in [&big1, &big2] {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(sparse)
            .unwrap();
    }

    let start_holder = |name: &str, tag: &str| {
        let mut cmd = holders.sandyard();
        cmd.args(["result", "--yard", name]);
        let guard = spawn_redirected(
            &mut cmd,
            &holders.base.join(format!("{tag}.out")),
            &holders.base.join(format!("{tag}.err")),
        );
        let pid = guard.id();
        until("holder offline service is active", SOON, || {
            find_offline_cgroup(pid).is_some_and(|d| is_populated(&d))
        });
        guard
    };

    let mut h1 = start_holder("stop-1", "sh1");
    let mut h2 = start_holder("stop-2", "sh2");

    // Freeze both holder processes with SIGSTOP (simulating Ctrl-Z).
    let state = |pid: u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit(") ").next().unwrap().chars().next().unwrap()
    };
    for pid in [h1.id(), h2.id()] {
        // SAFETY: `pid` is our live child process not yet reaped.
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
        until("holder stopped", Duration::from_secs(10), || {
            state(pid) == 'T'
        });
    }

    // Time admission to each offline service, separately from the five Git
    // inspections. On a small guest those can take longer than five queue waits.
    let switch = owner
        .paths()
        .config_file
        .with_file_name("test-offline-queue");
    fs::create_dir_all(switch.parent().unwrap()).unwrap();
    fs::write(&switch, "wait=2000 measure").unwrap();
    let prune_began = Instant::now();
    let (code, out, err) = end(owner.sandyard().args(["prune", "--json"]));
    let prune_elapsed = prune_began.elapsed();
    let _ = fs::remove_file(&switch);

    let u1 = format!("sandyard-offline-{}.service", h1.id());
    let u2 = format!("sandyard-offline-{}.service", h2.id());
    h1.kill_and_wait();
    h2.kill_and_wait();
    for u in [u1, u2] {
        until("stopped holder service gone", GONE, || {
            property(&u, "LoadState") == "not-found"
        });
    }
    for path in [&big1, &big2] {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
    }

    assert_eq!(code, Some(0), "prune failed: {err}\n{out}");
    let waits: Vec<_> = err
        .lines()
        .filter_map(|line| line.strip_prefix("offline queue ns: "))
        .map(|ns| Duration::from_nanos(ns.parse().unwrap()))
        .collect();
    eprintln!("prune took {prune_elapsed:?}, including queue waits {waits:?}");
    assert_eq!(waits.len(), 5, "{err}");
    assert!(waits[0] >= Duration::from_secs(2), "{waits:?}");
    assert!(
        waits.iter().sum::<Duration>() < Duration::from_secs(4),
        "prune waited more than once: {waits:?}"
    );
    let value: Value = serde_json::from_str(&out).unwrap();
    assert!(!out.contains(WAIT_MESSAGE), "{out}");
    assert_eq!(
        err.matches(WAIT_MESSAGE).count(),
        1,
        "prune must print wait notice at most once per command:\n{err}"
    );
    assert_eq!(
        value["data"]["yards"].as_array().unwrap().len(),
        5,
        "{value}"
    );
    holders.nothing_is_left();
    owner.nothing_is_left();
    slice_gone();
}
