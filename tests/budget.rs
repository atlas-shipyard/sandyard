//! The manager and kernel, observed from outside the yards.
mod helpers;
use helpers::failpoints::*;
use sandyard::types::*;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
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
fn alone() -> Option<(MutexGuard<'static, ()>, Lab)> {
    static ONE: Mutex<()> = Mutex::new(());
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        skipped("it changes what all yards of this user share, and runs on GitHub");
        return None;
    }
    let guard = ONE.lock().unwrap_or_else(|e| e.into_inner());
    Some((guard, Lab::new()?))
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
        let report = sandyard::budget::probe(&Rules::default());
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
    let probe = || sandyard::budget::probe(&Rules::default());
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

#[test]
fn one_place_for_two_starts_and_recovery_after_death() {
    let Some((_alone, lab)) = alone() else { return };
    // Emulate a slice left by earlier releases in this disposable user manager.
    ctl(&["start", "sandyard.slice"]);
    let report = sandyard::budget::probe(&Rules::default());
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
    let numbers: Vec<u64> = cpu.split_whitespace().map(|v| v.parse().unwrap()).collect();
    let cores = fs::read_to_string("/proc/stat")
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("cpu"))
        .count()
        - 1;
    assert_eq!(numbers[0] * 2, numbers[1] * cores as u64);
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
