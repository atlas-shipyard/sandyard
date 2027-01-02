//! The manager and kernel, observed from outside the yards.
mod helpers;
use helpers::{
    failpoints::*,
    memory::{
        everything_is_written, free_mib, most_available, outside_leaves, stays_below,
        wait_for_memory,
    },
    owner::{Owner, end, shared_cpu_max, unit},
    terminal::Guard,
};
use sandyard::types::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard},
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

fn ctl(args: &[&str]) -> String {
    let out = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// The probe `shared-limit`, as a start makes it.
fn shared_limit_probe(rules: &Rules) -> ProbeReport {
    let [_, shared] = sandyard::service::probe_limits_of_both(rules);
    shared
}

fn plan(lab: &Lab) -> Plan {
    let mut p = lab.plan("echo ready; sleep 90");
    p.shared = Some(1024 << 20);
    p
}

fn gone() {
    until("empty slice collected", GONE, || {
        ctl(&["show", "sandyard.slice", "-p", "ActiveState", "--value"]) == "inactive"
    });
    assert_eq!(
        ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]),
        ""
    );
}

/// All yards of this user share one slice and one lock, so these tests run one after the other,
/// and not beside the work of the owner.
fn turn() -> Option<MutexGuard<'static, ()>> {
    static ONE: Mutex<()> = Mutex::new(());
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        skipped("it changes what all yards of this user share, and runs on GitHub");
        return None;
    }
    Some(ONE.lock().unwrap_or_else(|e| e.into_inner()))
}

fn alone() -> Option<(MutexGuard<'static, ()>, Lab)> {
    Some((turn()?, Lab::new()?))
}

fn reason(report: ProbeReport) -> String {
    match report.status {
        ProbeStatus::Fail { reason, .. } => reason,
        other => panic!("{other:?}"),
    }
}

/// A start waits for the lock that this test holds, and for nothing else.
#[test]
fn no_service_starts_while_another_start_has_the_lock() {
    let Some((_alone, lab)) = alone() else { return };
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").unwrap();
    let place = Path::new(&runtime).join("systemd").canonicalize().unwrap();
    let lock = fs::File::open(&place).unwrap();
    lock.lock().unwrap();
    let mut late = lab.start(&plan(&lab));
    // Everything before the lock is done when the launcher has opened it.
    let files = PathBuf::from(format!("/proc/{}/fd", late.launcher.id()));
    until("the launcher at the lock", Duration::from_secs(30), || {
        let mut files = fs::read_dir(&files).into_iter().flatten().flatten();
        files.any(|file| fs::read_link(file.path()).is_ok_and(|to| to == place))
    });
    let began = Instant::now();
    while late.launcher.try_wait().unwrap().is_none() {
        assert!(!late.service_exists(), "it started without the lock");
        assert!(began.elapsed() < Duration::from_secs(40), "no limit");
        std::thread::sleep(Duration::from_millis(20));
    }
    // It gives up by itself, and says what to do.
    let waited = began.elapsed();
    assert!((29..35).contains(&waited.as_secs()), "{waited:?}");
    let refusal = late.end().1.unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced, "{refusal}");
    assert!(refusal.message.contains("has not finished"), "{refusal}");
    assert!(refusal.hint.unwrap().contains("Ctrl+Z"));
    late.vanishes(&[]);
    assert!(lab.run_files().is_empty() && lab.yards().is_empty());

    // One that has waited only for a moment starts.
    let mut next = lab.start(&plan(&lab));
    std::thread::sleep(Duration::from_secs(2));
    assert!(!next.service_exists() && next.launcher.try_wait().unwrap().is_none());
    lock.unlock().unwrap();
    next.says("ready");
    ctl(&["stop", &next.unit]);
    assert_eq!(next.finished().reason, EndReason::StoppedByOwner);
    next.vanishes(&[]);
    gone();
}

/// The slice can end and come back without limits after the launcher has looked at it. So the
/// supervisor must look again, from inside.
#[test]
fn the_supervisor_reads_the_shared_limit_back() {
    let Some((_alone, lab)) = alone() else { return };
    lab.fail("more shared memory");
    let mut short = lab.plan("echo started");
    short.shared = Some(1024 << 20);
    let mut run = lab.start(&short);
    let refusal = run.refused();
    assert_eq!(refusal.kind, RefusalKind::LimitsNotEnforced, "{refusal}");
    let expected = "Shared memory.max must be 1073741824 bytes";
    assert!(refusal.message.contains(expected), "{refusal}");
    assert!(run.out().is_empty());
    run.vanishes(&[]);
    assert!(lab.yards().is_empty());
    gone();
    // The control: only the changed limit made the difference.
    lab.fail("");
    let mut run = lab.start(&plan(&lab));
    run.says("ready");
    ctl(&["stop", &run.unit]);
    assert_eq!(run.finished().reason, EndReason::StoppedByOwner);
    run.vanishes(&[]);
    gone();
}

/// systemd removes a slice only 16 times in ten seconds, and then an empty one stays for a while. The
/// next start goes into it and does not wait.
#[test]
fn many_starts_in_a_row_do_not_wait_for_the_slice_to_end() {
    let Some((_alone, _lab)) = alone() else {
        return;
    };
    let show = |name: &str| ctl(&["show", "sandyard.slice", "-p", name, "--value"]);
    // As long as systemd knows a service of the slice, also a failed one, it goes on counting.
    let failed = format!("failed-{}.service", std::process::id());
    let started = Command::new("/usr/bin/systemd-run")
        .args(["--user", "--wait", "--slice=sandyard.slice", "--unit"])
        .args([&failed, "/usr/bin/false"])
        .status();
    assert_eq!(started.unwrap().code(), Some(1));
    let mut empty = 0;
    for number in 0..40 {
        let began = Instant::now();
        let report = shared_limit_probe(&Rules::default());
        let took = began.elapsed();
        let passed = matches!(report.status, ProbeStatus::Pass { .. });
        assert!(passed, "{number}, {empty} times empty: {report:?}");
        assert!(took < Duration::from_secs(2), "{number}: {took:?}");
        // Only a slice without any service can end. A quicker start would find the last one there.
        until("no service is left", GONE, || {
            let all = ["list-units", "--all", "--plain", "--no-legend"];
            ctl(&[&all[..], &["sandyard-*.service"]].concat()).is_empty()
        });
        std::thread::sleep(Duration::from_millis(50));
        empty += u32::from(show("ActiveState") == "active");
    }
    ctl(&["reset-failed", &failed]);
    println!("{empty} times the slice was still there and empty");
    assert!(empty > 0, "the control: systemd has always removed it");
    ctl(&["stop", "sandyard.slice"]);
}

/// Sandyard may replace only an empty slice that nobody has configured.
#[test]
fn a_slice_of_somebody_else_is_never_stopped() {
    let Some((_alone, _lab)) = alone() else {
        return;
    };
    let probe = || shared_limit_probe(&Rules::default());
    let state = |unit: &str| ctl(&["show", unit, "-p", "ActiveState", "--value"]);
    let busy = "Cannot replace a busy or configured sandyard.slice.";
    // The name of the first service is like one of a yard. The second one is unknown.
    for (name, expected) in [
        ("sandyard-foreign", busy),
        ("foreign", "Another yard is just ending, or another program"),
    ] {
        let unit = format!("{name}-{}.service", std::process::id());
        let started = Command::new("/usr/bin/systemd-run")
            .args(["--user", "--slice=sandyard.slice", "-p", "MemoryMax=96M"])
            .args(["--unit", &unit, "/usr/bin/sleep", "60"])
            .status();
        assert!(started.unwrap().success());
        let reason = reason(probe());
        let after = (state(&unit), state("sandyard.slice"));
        ctl(&["stop", &unit]);
        ctl(&["stop", "sandyard.slice"]);
        assert!(reason.starts_with(expected), "{name}: {reason}");
        assert_eq!(after, ("active".to_owned(), "active".to_owned()), "{name}");
    }
    // An empty slice with a setting of the owner.
    ctl(&["start", "sandyard.slice"]);
    ctl(&[
        "set-property",
        "--runtime",
        "sandyard.slice",
        "CPUWeight=50",
    ]);
    let reason = reason(probe());
    let after = state("sandyard.slice");
    ctl(&["revert", "sandyard.slice"]);
    assert_eq!((&reason[..], &after[..]), (busy, "active"));
    // The control: without the setting, the same slice is replaced.
    ctl(&["start", "sandyard.slice"]);
    let report = probe();
    assert!(report.is_passed(), "{report:?}");
    gone();
}

/// A start that was killed leaves a small service for some seconds. When the slice had just ended before,
/// that service stands in a new one without limits. The next start waits for it and refuses nothing.
#[test]
fn a_start_waits_for_what_a_killed_start_has_left_in_the_slice() {
    let Some((_alone, _lab)) = alone() else {
        return;
    };
    gone();
    let unit = format!("sandyard-probe:hold-{}-0.service", std::process::id());
    let started = Command::new("/usr/bin/systemd-run")
        .args(["--user", "--collect", "--slice=sandyard.slice"])
        .args(["-p", "MemoryMax=16M", "--unit", &unit])
        // As long as the service of a real start.
        .args(["/usr/bin/sleep", "10"])
        .status();
    assert!(started.unwrap().success());
    let shown = ctl(&["show", "sandyard.slice", "-p", "Transient,MemoryMax"]);
    let report = shared_limit_probe(&Rules::default());
    if !report.is_passed() {
        for unit in [&*unit, "sandyard.slice"] {
            let stop = ["--user", "stop", unit];
            let _ = Command::new("systemctl").args(stop).status();
        }
    }
    // The control: this really was a slice without limits.
    assert!(shown.contains("Transient=no"), "{shown}");
    assert!(shown.contains("MemoryMax=infinity"), "{shown}");
    assert!(report.is_passed(), "{report:?}");
    gone();
}

/// Where systemd keeps the settings that a program has made for the slice until the last logout.
fn kept_settings() -> PathBuf {
    // SAFETY: takes nothing and cannot fail.
    let user = unsafe { libc::getuid() };
    PathBuf::from(format!(
        "/run/user/{user}/systemd/user.control/sandyard.slice.d"
    ))
}

/// An earlier version could set the weight of a slice that had just ended. systemd then keeps a file
/// for every later slice, and together with a slice without limits it refused each start until the last
/// logout. Such a computer gets out of it by itself.
#[test]
fn a_file_that_an_earlier_version_left_does_not_stop_the_starts() {
    let Some((_alone, _lab)) = alone() else {
        return;
    };
    let file = kept_settings().join("50-CPUWeight.conf");
    // systemd still names a file that was removed, by the hand of the user or by a start that was
    // killed before it could stop the slice.
    for is_removed in [true, false] {
        gone();
        let set = Command::new("/usr/bin/busctl")
            .args(["--user", "call", "org.freedesktop.systemd1"])
            .args([
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
            ])
            .args(["SetUnitProperties", "sba(sv)", "sandyard.slice", "true"])
            .args(["1", "CPUWeight", "t", "20"])
            .status();
        assert!(set.unwrap().success());
        assert!(file.exists());
        ctl(&["start", "sandyard.slice"]);
        if is_removed {
            fs::remove_file(&file).unwrap();
        }
        let named = ctl(&["show", "sandyard.slice", "-p", "DropInPaths", "--value"]);
        let report = shared_limit_probe(&Rules::default());
        let is_there = file.exists();
        if !report.is_passed() {
            ctl(&["stop", "sandyard.slice"]);
        }
        ctl(&["revert", "sandyard.slice"]);
        ctl(&["daemon-reload"]);
        assert_eq!(named, file.to_str().unwrap());
        assert!(report.is_passed(), "removed: {is_removed}: {report:?}");
        // It may as well be the user's own.
        assert_eq!(is_there, !is_removed);
        gone();
    }
}

/// The slice ends after a start has read that its limits are right, and before it reads the weight.
/// Then the start looks again, and systemd keeps no settings for the slices that come later.
#[test]
fn a_slice_that_ends_while_a_start_looks_at_it_leaves_no_settings() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    gone();
    let script = "echo > ~/started; while [ ! -e ~/done ]; do sleep 0.05; done";
    let mut yard = owner.run(&["--yard", "ends", "--", "/bin/sh", "-c", script]);
    yard.stdout(Stdio::null()).stderr(Stdio::null());
    let mut yard = Guard(yard.spawn().unwrap());
    until("the yard runs", Duration::from_secs(60), || {
        owner.home("ends").join("started").exists()
    });
    let group = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    let file = |name: &str| format!("/sys/fs/cgroup{group}/{name}");
    let trace = owner.base.join("trace");
    let check = owner.sandyard();
    let mut slow = Command::new("/usr/bin/strace");
    slow.args(["-f", "-qq", "-o"]).arg(&trace);
    slow.args(["-P", &file("cpu.max"), "-P", &file("cpu.weight")]);
    // The first one is `cpu.max`, and the second one waits.
    slow.args([
        "-e",
        "trace=openat",
        "-e",
        "inject=openat:delay_enter=3s:when=2",
    ]);
    slow.arg(check.get_program()).arg("check");
    slow.env_clear();
    slow.envs(
        check
            .get_envs()
            .filter_map(|(name, value)| Some((name, value?))),
    );
    slow.stdout(Stdio::piped()).stderr(Stdio::piped());
    let slow = slow.spawn().unwrap();
    until("the limit is read", Duration::from_secs(60), || {
        fs::read_to_string(&trace).is_ok_and(|text| text.contains("/cpu.max\""))
    });
    fs::write(owner.home("ends").join("done"), "").unwrap();
    assert_eq!(yard.end().code(), Some(0));
    let out = slow.wait_with_output().unwrap();
    let trace = fs::read_to_string(&trace).unwrap();
    // The empty folder of an earlier test says nothing.
    let left = fs::read_dir(kept_settings()).is_ok_and(|mut files| files.next().is_some());
    if left {
        ctl(&["revert", "sandyard.slice"]);
    }
    assert!(trace.contains("ENOENT"), "the slice was not gone: {trace}");
    assert!(!left, "{trace}");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    owner.nothing_is_left();
    gone();
}

/// Two yards of the installed program are in one group of the kernel, which has the limit of the
/// owner. Each is guaranteed all of its own limit, and a third one finds no room in it.
#[test]
fn two_yards_share_one_limit_and_a_third_one_does_not_start() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\nmemory = \"1GiB\"\n");
    let yard = |name: &str, script: &str| {
        let words = [
            "--guarantee-memory",
            "--yard",
            name,
            "--",
            "/bin/sh",
            "-c",
            script,
        ];
        let mut run = owner.run(&words);
        run.stdout(Stdio::piped()).stderr(Stdio::piped());
        run
    };
    let waits = "echo > ~/started; while [ ! -e ~/done ]; do sleep 0.05; done";
    let [first, second] = ["yard-1", "yard-2"].map(|name| {
        let launcher = Guard(yard(name, waits).spawn().unwrap());
        until("the yard runs", Duration::from_secs(60), || {
            owner.home(name).join("started").exists()
        });
        (name, launcher)
    });
    assert_eq!(owner.runs().len(), 2);
    let parent = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    assert!(parent.ends_with("/sandyard.slice"), "{parent}");
    let dir = PathBuf::from(format!("/sys/fs/cgroup{parent}"));
    let value = |name: &str| {
        fs::read_to_string(dir.join(name))
            .unwrap()
            .trim()
            .to_owned()
    };
    assert_eq!(value("memory.max"), (1u64 << 30).to_string());
    assert_eq!(value("memory.swap.max"), "0");
    assert_eq!(value("cpu.weight"), "20");
    assert_eq!(value("cpu.max"), shared_cpu_max());
    for run in owner.runs() {
        // Each has its own limit, and no groups inside it that share the processors.
        assert_eq!(value(&format!("{}/cpu.max", unit(&run))), "150000 100000");
        let inside = value(&format!("{}/cgroup.subtree_control", unit(&run)));
        assert_eq!(inside, "memory", "{run}");
    }

    // Each has 512 MiB, so the limit is full.
    let third = || end(&mut yard("yard-3", "echo third"));
    let (code, out, err) = third();
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    let refused = "sandyard: refused: shared-limit-exceeded\n";
    assert!(err.contains(refused), "{err}");
    assert!(err.contains("Running yards have 1024 MiB"), "{err}");
    // A program that waits for its yard hears the same: nothing has started, and why.
    let mut task = owner.sandyard();
    task.args(["task", "--memory", "512M", "--time-limit", "60s"]);
    task.args(["--guarantee-memory", "--yard", "yard-3", "--", "/bin/echo"]);
    let (code, out, err) = end(task.stdin(Stdio::null()));
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["end"], "not-started", "{out}{err}");
    assert_eq!((code, &report["run"]), (Some(12), &serde_json::Value::Null));
    // The start can wait for the checks of another one first.
    let wait = "Sandyard waits for another start or check to finish, for up to 30 seconds.\n";
    let said = err.strip_prefix(wait).unwrap_or(&err);
    assert!(said.starts_with(refused), "{err}");

    let ends = |(name, mut launcher): (&str, Guard)| {
        fs::write(owner.home(name).join("done"), "").unwrap();
        assert_eq!(launcher.end().code(), Some(0), "{name}");
    };
    ends(first);
    // The control: with the room of the first one, the same yard starts.
    let (code, out, err) = third();
    assert_eq!((code, &*out), (Some(0), "third\n"), "{err}");
    ends(second);
    owner.nothing_is_left();
    gone();
}

const WAITS: &str = "echo > ~/started; while [ ! -e ~/done ]; do echo >> ~/marks; sleep 0.05; done";

/// A yard with 512 MiB as its limit. `more` stands before its name.
fn yard(owner: &Owner, name: &str, more: &[&str], script: &str) -> Command {
    let words = [more, &["--yard", name, "--", "/bin/sh", "-c", script]].concat();
    let mut run = owner.run(&words);
    run.stdout(Stdio::piped()).stderr(Stdio::piped());
    run
}

fn running(owner: &Owner, name: &str, more: &[&str]) -> (String, Guard) {
    let launcher = Guard(yard(owner, name, more, WAITS).spawn().unwrap());
    until("the yard runs", Duration::from_secs(60), || {
        owner.home(name).join("started").exists()
    });
    (name.to_owned(), launcher)
}

fn ends(owner: &Owner, (name, mut launcher): (String, Guard)) {
    fs::write(owner.home(&name).join("done"), "").unwrap();
    assert_eq!(launcher.end().code(), Some(0), "{name}");
    // systemd can need a moment more, and until then the yard has its place.
    let is_its = |run: &String| {
        let path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let log = sandyard::log::read_run_log(&path).unwrap();
        matches!(log.events.first(), Some(LogEvent::Start { yard, .. }) if yard.as_str() == name)
    };
    for run in owner.runs().iter().filter(|run| is_its(run)) {
        until("systemd has let go of the yard", GONE, || {
            ctl(&["show", &unit(run), "-p", "LoadState", "--value"]) == "not-found"
        });
    }
}

/// Stopped at the end, also of a test that fails.
struct Service(String);

impl Drop for Service {
    fn drop(&mut self) {
        // It may have ended before.
        let _ = Command::new("systemctl")
            .args(["--user", "stop", &self.0])
            .status();
    }
}

/// Deleted at the end, also of a test that fails.
struct Filled(PathBuf);

impl Filled {
    fn new(path: PathBuf, mib: usize) -> Self {
        let mut file = fs::File::create(&path).unwrap();
        let filled = Self(path);
        for _ in 0..mib {
            file.write_all(&[1; 1 << 20]).unwrap();
        }
        file.sync_all().unwrap();
        filled
    }
}

impl Drop for Filled {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The numbers of `file` of every running yard, as the kernel has them.
fn groups(owner: &Owner, file: &str) -> Vec<u64> {
    let runs = owner.runs();
    let read = |run: &String| {
        let group = ctl(&["show", &unit(run), "-p", "ControlGroup", "--value"]);
        let text = fs::read_to_string(format!("/sys/fs/cgroup{group}/{file}")).unwrap();
        text.trim().parse().unwrap()
    };
    runs.iter().map(read).collect()
}

/// The limits of ten yards are more than twice what all yards may use. Each is guaranteed a tenth,
/// so ten start. The eleventh does not, before anything of it runs, and the ten go on.
#[test]
fn ten_yards_have_a_guaranteed_part_and_an_eleventh_does_not_start() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\nmemory = \"2GiB\"\n");
    let part = (2u64 << 30) / 10;
    let mut ten: Vec<_> = (1..=10)
        .map(|n| running(&owner, &format!("yard-{n}"), &[]))
        .collect();
    assert_eq!(groups(&owner, "memory.low"), [part / 4096 * 4096; 10]);
    assert_eq!(groups(&owner, "memory.max"), [512 << 20; 10]);
    assert_eq!(groups(&owner, "main/memory.oom.group"), [1; 10]);

    let marks = || -> Vec<u64> {
        let of = |n| fs::metadata(owner.home(&format!("yard-{n}")).join("marks"));
        (1..=10).map(|n| of(n).unwrap().len()).collect()
    };
    let before = marks();
    let late = |more: &[&str]| end(&mut yard(&owner, "late", more, "echo > ~/started; echo in"));
    let (code, out, err) = late(&[]);
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    for words in [
        "sandyard: refused: shared-limit-exceeded\n",
        "All yards together may use 2048 MiB of memory.",
        "Running yards have 2048 MiB of it guaranteed, and this yard needs 205 MiB.",
        "Running: yard-1, yard-10, yard-2, yard-3, yard-4, yard-5, yard-6, yard-7, yard-8, yard-9.",
        "End running yards until 205 MiB are free.",
    ] {
        assert!(err.contains(words), "{words}\n{err}");
    }
    assert!(!err.contains("earlier version"), "{err}");
    assert!(!owner.home("late").join("started").exists());
    until("the ten go on", Duration::from_secs(5), || {
        marks().iter().zip(&before).all(|(now, was)| now > was)
    });

    // The control: with the place of one, the same yard starts. With its whole limit it does not.
    ends(&owner, ten.pop().unwrap());
    let (code, _, err) = late(&["--guarantee-memory"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{err}");
    let needs = "Without `--guarantee-memory` it needs only 205 MiB.";
    assert!(
        err.contains("this yard needs 512 MiB") && err.contains(needs),
        "{err}"
    );
    let (code, out, err) = late(&[]);
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    ten.into_iter().for_each(|one| ends(&owner, one));
    owner.nothing_is_left();
    gone();
}

/// A yard that 0.4 started has a limit and no guaranteed part. It was promised all of its limit, so it
/// counts with all of it, until it ends. This also shows what the systemd of this system says about
/// a part that nobody has set.
#[test]
fn a_yard_of_an_earlier_version_keeps_what_it_was_promised() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\nmemory = \"1GiB\"\n");
    // It holds the slice, which has the same limits in both versions.
    let new = running(&owner, "new", &[]);
    let begins = |name: &str, more: &[&str]| {
        let old = Service(format!("sandyard-{name}-{}.service", std::process::id()));
        let status = Command::new("/usr/bin/systemd-run")
            .args(["--user", "--collect", "--slice=sandyard.slice"])
            .args(["-p", "MemoryMax=850M"])
            .args(more)
            .args(["--unit", &old.0, "/usr/bin/sleep", "600"])
            .status();
        assert!(status.unwrap().success());
        old
    };
    let old = begins("0.4", &[]);
    println!("unset: {}", ctl(&["show", &old.0, "-p", "MemoryLow"]));
    let next = || end(&mut yard(&owner, "next", &[], "echo in"));
    let (code, out, err) = next();
    let state = ctl(&["show", &old.0, "-p", "ActiveState", "--value"]);
    drop(old);
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert_eq!(state, "active");
    assert!(
        err.contains("Running yards have 953 MiB of it guaranteed"),
        "{err}"
    );
    assert!(
        err.contains("A yard that an earlier version of Sandyard started counts with all"),
        "{err}"
    );
    // The control: with a guaranteed part, the same service leaves room.
    let later = begins("with-a-part", &["-p", "MemoryLow=100M"]);
    let (code, out, err) = next();
    drop(later);
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    ends(&owner, new);
    owner.nothing_is_left();
    gone();
}

/// Together the yards may want more than there is. No yard reaches its own limit here, only the
/// shared one is full. One yard ends as a whole and says why, and the others go on. Linux ends the
/// largest program: the greedy one has about 300 MiB by then, and the holder 180.
#[test]
fn when_the_shared_memory_runs_out_one_yard_ends_and_the_others_go_on() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    owner.rules("[shared]\nmemory = \"640MiB\"\n");
    // This is about the kernel, so the yards do not watch each other. See `tests/shortage.rs`.
    let settings = owner.paths().config_file;
    fs::write(settings.with_file_name("test-memory"), "off").unwrap();
    // It has its memory first, and then writes a mark again and again.
    let holds = "exec /usr/bin/python3 -c '
import os, time
x = [bytearray(b\"1\") * (1 << 20) for _ in range(180)]
home = os.environ[\"HOME\"]
open(home + \"/started\", \"w\").close()
while not os.path.exists(home + \"/done\"):
    open(home + \"/marks\", \"a\").write(\".\")
    time.sleep(0.05)
'";
    let grows =
        "/usr/bin/python3 -c 'x = [bytearray(b\"1\") * (1 << 20) for _ in range(420)]' && echo all";
    let greedy = || end(&mut yard(&owner, "greedy", &[], grows));
    // The control: alone, the same yard gets all that it wants.
    let (code, out, err) = greedy();
    assert_eq!((code, &*out), (Some(0), "all\n"), "{err}");

    let small = running(&owner, "small", &[]);
    let launcher = Guard(yard(&owner, "holder", &[], holds).spawn().unwrap());
    until("the holder has it", Duration::from_secs(60), || {
        owner.home("holder").join("started").exists()
    });
    let marks = |name: &str| {
        let file = owner.home(name).join("marks");
        fs::metadata(file).map_or(0, |m| m.len())
    };
    let (code, out, err) = greedy();
    let before = ["small", "holder"].map(marks);
    let slice = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    let events = format!("/sys/fs/cgroup{slice}/memory.events.local");
    let events = fs::read_to_string(events).unwrap();
    println!("the slice says: {}", events.replace('\n', ", "));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        err.contains("\nThe yard was ended because memory ran out.\n"),
        "{err}"
    );
    let count = |name: &str| {
        let line = events.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.trim().parse::<u64>().unwrap()
    };
    assert!(count("oom ") > 0, "it was its own limit: {events}");
    let ended = |run: &String| {
        let path = owner.paths().logs_dir.join(format!("{run}.jsonl"));
        let log = sandyard::log::read_run_log(&path).unwrap();
        matches!(
            log.events.last(),
            Some(LogEvent::End {
                reason: EndReason::MemoryLimitExceeded,
                ..
            })
        )
    };
    assert_eq!(owner.runs().iter().filter(|run| ended(run)).count(), 1);
    until("the others go on", Duration::from_secs(5), || {
        ["small", "holder"]
            .map(marks)
            .iter()
            .zip(before)
            .all(|(now, was)| *now > was)
    });
    ends(&owner, ("holder".to_owned(), launcher));
    ends(&owner, small);
    owner.nothing_is_left();
    gone();
}

/// The shared limit has room, but a program outside has the memory. File cache is no such program.
#[test]
fn a_yard_does_not_start_when_the_computer_lacks_its_part() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    owner.rules("[limits]\ndisk_reserve = \"1GiB\"\n[shared]\nmemory = \"100GiB\"\n");
    // One yard asks for all but a part of the free memory, so a small program is enough.
    // Flush dirty pages left by earlier work so `usable` and `available` agree, then size the
    // yard from `usable` (the same figure `Free::of` checks).
    everything_is_written();
    let (_, usable) = free_mib();
    // Other programs and the disk move some hundred MiB meanwhile, so each side has a whole GiB.
    let size = format!("{}M", usable - 1024);
    let start = || {
        let words = [
            "--memory",
            &size,
            "--guarantee-memory",
            "--",
            "/bin/echo",
            "in",
        ];
        let mut run = owner.sandyard();
        end(run.arg("run").args(words))
    };
    let (code, out, err) = start();
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    // Only now, so that the wait below is for the memory of the holder and not for that of the yard before.
    let (_, usable_before) = free_mib();
    let holder = Path::new("/dev/shm").join(format!("sandyard-test-{}", std::process::id()));
    let holder = Filled::new(holder, 2048);
    let refused = start();
    drop(holder);
    let (code, out, err) = refused;
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(
        err.contains("This computer has only") && err.contains("MiB of memory available"),
        "{err}"
    );
    // The control: the same amount as file cache, which the kernel can take back.
    wait_for_memory(usable_before);
    let (before, _) = free_mib();
    let cache = Filled::new(owner.base.join("cache"), 2048);
    everything_is_written();
    let (with_cache, _) = free_mib();
    println!("available: {before} MiB, with the cache {with_cache} MiB");
    let (code, out, err) = start();
    drop(cache);
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    owner.nothing_is_left();
    gone();
}

/// Programs outside leave more than the guaranteed part of a yard, but less than the watch wants for the
/// computer. A yard that started there could be the reason why another one ends.
#[test]
fn a_yard_does_not_start_where_the_watch_would_soon_end_one() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    // The part of each yard is 102 MiB.
    owner.rules("[shared]\nmemory = \"1GiB\"\n");
    let text = fs::read_to_string("/proc/meminfo").unwrap();
    let all = text.lines().find_map(|l| l.strip_prefix("MemTotal:"));
    let all = all.unwrap().trim().strip_suffix(" kB").unwrap();
    // A sixteenth, at least 512 MiB and at most 1 GiB, as in docs/settings.md.
    let line = all
        .parse::<u64>()
        .unwrap()
        .div_ceil(16 << 10)
        .clamp(512, 1024);
    let start = || end(&mut yard(&owner, "late", &[], "echo > ~/started; echo in"));
    everything_is_written();
    let (_, usable_before) = free_mib();
    // Free memory moves by itself, sometimes by some hundred MiB. So this is a quarter below the line, and
    // stays there for a while before the start. `a_start_needs_as_much_as_the_watch_leaves_to_the_computer`
    // in src/budget.rs tries the line itself.
    let leaves = line / 4 * 3;
    let mut outside = outside_leaves(leaves);
    let before = stays_below(leaves + 64, &mut outside);
    let ((code, out, err), most) = most_available(start);
    let holder = outside.0.try_wait().unwrap();
    drop(outside);
    // With `most` below the line, a start is a fault of Sandyard. With more, the computer did not keep still.
    let numbers = format!(
        "a start needs {line} MiB, available were {before} MiB before it and at most {most} MiB during it, \
         the end of the program outside: {holder:?}"
    );
    println!("{numbers}");
    let expected = (Some(REFUSAL_EXIT_CODE), "");
    assert_eq!((code, &*out), expected, "{numbers}\n{err}");
    assert!(err.contains("refused: shared-limit-exceeded"), "{err}");
    // Sandyard has read no more than there was.
    let (_, read) = err.split_once("This computer has ").expect(&err);
    let read = read.split(' ').find_map(|word| word.parse::<u64>().ok());
    assert!(read.unwrap() <= most + 32, "{numbers}\n{err}");
    let words =
        format!("a start needs {line} MiB. With less, Sandyard may soon have to end a yard.");
    assert!(err.contains(&words), "{words}\n{err}");
    assert!(err.contains("Close programs that use much memory"), "{err}");
    assert!(!owner.home("late").join("started").exists());
    // The control: with that memory back, the same yard starts.
    wait_for_memory(usable_before);
    let (code, out, err) = start();
    assert_eq!((code, &*out), (Some(0), "in\n"), "{err}");
    owner.nothing_is_left();
    gone();
}

#[test]
fn one_place_for_two_starts_and_recovery_after_death() {
    let Some((_alone, lab)) = alone() else { return };
    // Emulate a slice left by earlier releases in this disposable user manager.
    ctl(&["start", "sandyard.slice"]);
    let report = shared_limit_probe(&Rules::default());
    assert!(report.is_passed(), "{report:?}");
    gone();
    let mut first = lab.start(&plan(&lab));
    first.says("ready");
    let parent = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    assert!(parent.ends_with("/sandyard.slice"));
    let dir = PathBuf::from(format!("/sys/fs/cgroup{parent}"));
    assert_eq!(
        fs::read_to_string(dir.join("memory.max")).unwrap().trim(),
        "1073741824"
    );
    assert_eq!(
        fs::read_to_string(dir.join("memory.swap.max"))
            .unwrap()
            .trim(),
        "0"
    );
    let cpu = fs::read_to_string(dir.join("cpu.max")).unwrap();
    assert_eq!(cpu.trim(), shared_cpu_max());
    // A check that runs meanwhile takes no place from the next yard.
    let probe = format!("sandyard-probe:test-{}.service", std::process::id());
    let held = Command::new("/usr/bin/systemd-run")
        .args(["--user", "--slice=sandyard.slice", "-p", "MemoryMax=96M"])
        .args(["--unit", &probe, "/usr/bin/sleep", "600"])
        .status();
    assert!(held.unwrap().success());
    assert!(dir.join(&probe).is_dir());
    let mut a = lab.start(&plan(&lab));
    let mut b = lab.start(&plan(&lab));
    until("one refusal", Duration::from_secs(30), || {
        a.launcher.try_wait().unwrap().is_some() || b.launcher.try_wait().unwrap().is_some()
    });
    let (loser, winner) = if a.launcher.try_wait().unwrap().is_some() {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    let e = loser.end().1.unwrap_err();
    assert_eq!(e.kind, RefusalKind::SharedLimitExceeded, "{e}");
    assert!(e.message.contains("Running yards have 1024 MiB"), "{e}");
    loser.vanishes(&[]);
    winner.says("ready");
    assert!(dir.join(&first.unit).is_dir() && dir.join(&winner.unit).is_dir());
    ctl(&["stop", &probe]);
    // The limit is full now, and that is no missing protection. The check must know the limit of
    // the owner for that: with another one, the same slice is wrong.
    let check = || {
        let out = lab.sandyard().arg("check").output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        println!("{text}");
        let failed = text.lines().filter_map(|l| l.strip_suffix(": failed"));
        let failed: Vec<_> = failed.map(str::to_owned).collect();
        (out.status.code(), failed, text)
    };
    let (code, failed, text) = check();
    assert_eq!(code, Some(REFUSAL_EXIT_CODE));
    assert_eq!(failed, ["limits", "shared-limit"]);
    assert!(text.contains("Shared memory.max must be"), "{text}");
    let config = lab.paths().config_file;
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(config, "[shared]\nmemory = \"1GB\"\n").unwrap();
    let (code, failed, _) = check();
    assert_eq!((code, failed.len()), (Some(0), 0));
    assert!(
        !fs::read_to_string("/proc/self/cgroup")
            .unwrap()
            .contains(&parent)
    );
    let outside = Command::new("/bin/sh")
        .args(["-c", "echo ready; sleep 0.01"])
        .output()
        .unwrap();
    assert!(outside.status.success());
    assert_eq!(outside.stdout, b"ready\n");
    kill(first.process("internal-supervisor"));
    assert_eq!(first.finished().reason, EndReason::SupervisorError);
    first.vanishes(&[]);
    let mut replacement = lab.start(&plan(&lab));
    replacement.says("ready");
    for run in [winner, &mut replacement] {
        ctl(&["stop", &run.unit]);
        assert_eq!(run.finished().reason, EndReason::StoppedByOwner);
        run.vanishes(&[]);
    }
    gone();
    assert!(!dir.exists());
    assert!(lab.run_files().is_empty());
    println!("Concurrent admission, kernel limits and replacement after supervisor death passed.");
}

/// Holds 270 MiB until its input ends, or for ten minutes.
const HOLDS: &str = "
import select, sys
held = b'x' * (270 << 20)
print('ready', flush=True)
select.select([sys.stdin], [], [], 600)";

/// Starts it and waits until it holds its memory.
fn holding(command: &mut Command) -> Child {
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut said = String::new();
    let mut out = BufReader::new(child.stdout.as_mut().unwrap());
    out.read_line(&mut said).unwrap();
    assert_eq!(said, "ready\n");
    child
}

/// Three programs that need more memory together than all yards may have.
#[test]
fn the_program_keeps_all_yards_together_below_one_limit() {
    let Some(_alone) = turn() else { return };
    let Some(owner) = Owner::new() else { return };
    let limit = 800u64 << 20;
    owner.rules("[shared]\nmemory = \"800MiB\"\n");
    let python = ["/usr/bin/python3", "-I", "-c", HOLDS];

    // The control: outside, all three hold their memory at the same time.
    let mut outside: Vec<_> = (0..3)
        .map(|_| holding(Command::new(python[0]).args(&python[1..])))
        .collect();
    let held: u64 = outside
        .iter()
        .map(|child| {
            let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
            let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"));
            let number = line.unwrap().trim().strip_suffix(" kB").unwrap();
            number.parse::<u64>().unwrap() << 10
        })
        .sum();
    for child in &mut outside {
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
    assert!(held > limit, "{held}");

    let yard = |name: &str| {
        let mut run = owner.sandyard();
        run.args(["run", "--yard", name, "--memory", "400M", "--cpus", "0.5"]);
        // Without this, each yard is guaranteed only a tenth of the limit, and the third one starts too.
        run.arg("--guarantee-memory");
        run.args(["--max-processes", "128", "--time-limit", "10m", "--"]);
        run.args(python);
        run
    };
    // Two fit, and both do their work.
    let mut first = holding(&mut yard("one"));
    let mut second = holding(&mut yard("two"));
    let group = ctl(&["show", "sandyard.slice", "-p", "ControlGroup", "--value"]);
    let read = |name: &str| {
        let text = fs::read_to_string(format!("/sys/fs/cgroup{group}/{name}")).unwrap();
        text.trim().parse::<u64>().unwrap()
    };
    assert_eq!(read("memory.max"), limit);
    let (code, out, err) = end(yard("three").stdin(Stdio::null()));
    assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
    assert!(err.contains("refused: shared-limit-exceeded"), "{err}");
    assert!(read("memory.current") <= limit);

    // The place of the first one is free again.
    drop(first.stdin.take());
    assert!(first.wait().unwrap().success());
    let mut third = holding(&mut yard("three"));
    for child in [&mut second, &mut third] {
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }
    owner.nothing_is_left();
    gone();
}
