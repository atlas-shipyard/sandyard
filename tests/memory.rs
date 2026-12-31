//! Run with cargo test --release --test memory -- --ignored --nocapture on a quiet machine.
//! tests/release/measure.py takes the readings of an installed release in blocks and judges them.
mod helpers;

use helpers::owner::{Owner, property, unit};
use std::{
    env, fs,
    io::{BufRead, BufReader},
    path::Path,
    process::Stdio,
    thread::sleep,
    time::Duration,
};

const MIB: f64 = 1048576.0;
/// The idle yard of an earlier version, which still held nono's copy of itself. Not measured since.
const ARCH: f64 = 40.19;
/// Without that copy: the median of 20 idle yards of a release build, in test machines on
/// 31 December 2026.
const UBUNTU_2404: f64 = 8.76;
const UBUNTU_2604: f64 = 10.07;
/// For a system without a version before, in MiB.
const ABSOLUTE: f64 = 45.0;
const RUNS: usize = 20;
/// The limit for one idle yard of the debug build, in MiB. Without nono's copy of itself it showed
/// 14.4 to 21.1, with the copy about 42. A yard also counts what Linux reads from the disk for it: the
/// first yard of a debug build that nobody had read yet showed about 212, so it runs after other tests.
const IDLE: f64 = 24.0;
/// The files that a yard holds only in memory, in MiB. The copy alone would be 34.
const IN_MEMORY: f64 = 8.0;

fn median_mib(samples: &mut [u64]) -> f64 {
    assert!(!samples.is_empty() && samples.iter().all(|&n| n > 0));
    samples.sort_unstable();
    let n = samples.len();
    (samples[(n - 1) / 2] as f64 + samples[n / 2] as f64) / (2.0 * MIB)
}

fn within(samples: &mut [u64], limit: f64) -> bool {
    samples.len() == RUNS && median_mib(samples) <= limit
}

fn within_budget(samples: &mut [u64], baseline: f64) -> bool {
    within(samples, baseline + 10.0)
}

/// How many yards to measure, and what makes this run unjudged.
fn plan(trial: Option<&str>, runs: Option<&str>) -> Result<(usize, Option<String>), String> {
    match (trial, runs) {
        (None, None) => Ok((RUNS, None)),
        (Some("1"), None) => Ok((3, Some("SANDYARD_MEMORY_TRIAL=1".to_owned()))),
        (None, Some(text)) => match text.parse() {
            Ok(n) if (1..=RUNS).contains(&n) => Ok((n, Some(format!("SANDYARD_MEMORY_RUNS={n}")))),
            _ => Err(format!("SANDYARD_MEMORY_RUNS={text:?} is not 1 to {RUNS}")),
        },
        _ => Err("SANDYARD_MEMORY_TRIAL can only be 1, and without SANDYARD_MEMORY_RUNS".into()),
    }
}

#[test]
fn median_and_budget() {
    let mut samples = [49 << 20; RUNS];
    for i in (0..RUNS).step_by(2) {
        samples[i] = 52 << 20;
    }
    assert_eq!(median_mib(&mut samples), 50.5);
    assert!(within_budget(&mut samples, 40.61));
    assert!(!within_budget(&mut samples, ARCH));
    assert!(within_budget(&mut samples, 40.5));
    samples[10..].fill((52 << 20) + 1);
    assert!(!within_budget(&mut samples, 40.5));
    assert!(!within_budget(&mut samples[..3], 40.61));
    assert_eq!(median_mib(&mut [3, 1, 2]), 2.0 / MIB);
}

#[test]
fn absolute_limit_at_and_just_over_it() {
    let mut samples = [45 << 20; RUNS];
    assert!(within(&mut samples, ABSOLUTE));
    assert!(!within(&mut samples[1..], ABSOLUTE));
    // The median of an even number lies between the two middle readings.
    samples[10..].fill((45 << 20) + 1);
    assert!(!within(&mut samples, ABSOLUTE));
}

#[test]
fn only_a_whole_measurement_is_judged() {
    assert_eq!(plan(None, None), Ok((RUNS, None)));
    let (runs, unjudged) = plan(Some("1"), None).unwrap();
    assert_eq!((runs, unjudged.is_some()), (3, true));
    let (runs, unjudged) = plan(None, Some("4")).unwrap();
    assert_eq!((runs, unjudged.is_some()), (4, true));
    // Even all 20, because then measure.py judges them.
    assert!(plan(None, Some("20")).unwrap().1.is_some());
    for (trial, runs) in [
        (Some("0"), None),
        (Some("1"), Some("4")),
        (None, Some("0")),
        (None, Some("21")),
        (None, Some("")),
    ] {
        assert!(plan(trial, runs).is_err(), "{trial:?} {runs:?}");
    }
}

/// The memory of an idle yard after 30 seconds, and how much of it is files that lie only there.
fn idle(owner: &Owner) -> (u64, u64) {
    // The shell replaces itself with sleep. Let it finish normally even if sampling fails.
    let mut child = owner
        .script("echo ready; exec /bin/sleep 33")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    let runs = owner.runs();
    assert_eq!(runs.len(), 1);
    let group = property(&unit(&runs[0]), "ControlGroup");
    assert!(group.starts_with('/') && group.len() > 1);
    let path = Path::new("/sys/fs/cgroup").join(&group[1..]);
    sleep(Duration::from_secs(30));
    let reading = fs::read_to_string(path.join("memory.current"));
    let parts = fs::read_to_string(path.join("memory.stat"));
    let alive = child.try_wait().unwrap().is_none();
    let status = child.wait().unwrap();
    owner.nothing_is_left();
    assert!(alive && status.success(), "{status}");
    assert!(!path.try_exists().unwrap());
    let parts = parts.unwrap();
    let files = parts.lines().find_map(|line| line.strip_prefix("shmem "));
    (
        reading.unwrap().trim().parse().unwrap(),
        files.unwrap().parse().unwrap(),
    )
}

/// nono puts a whole copy of itself into `/tmp`, which is memory of the yard. The starter gives it
/// back before the command starts.
#[test]
fn an_idle_yard_holds_no_copy_of_nono() {
    let Some(owner) = Owner::new() else { return };
    let (all, files) = idle(&owner);
    println!("memory.current = {all} bytes, shmem = {files} bytes");
    let mib = |bytes: u64| bytes as f64 / MIB;
    assert!(mib(files) <= IN_MEMORY, "{:.1} MiB", mib(files));
    assert!(mib(all) <= IDLE, "{:.1} MiB", mib(all));
}

#[test]
#[ignore = "20 idle yards, or unjudged samples: three with SANDYARD_MEMORY_TRIAL=1, N with SANDYARD_MEMORY_RUNS=N"]
fn measure_memory() {
    let word = |name| env::var_os(name).map(|v| v.into_string().unwrap());
    let (runs, unjudged) = plan(
        word("SANDYARD_MEMORY_TRIAL").as_deref(),
        word("SANDYARD_MEMORY_RUNS").as_deref(),
    )
    .unwrap();
    let system = fs::read_to_string("/etc/os-release").unwrap();
    let field = |key: &str| {
        system
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .unwrap()
            .trim_matches('"')
    };
    let id = field("ID=");
    let (system, baseline) = match id {
        "arch" | "omarchy" => (id.to_owned(), Some(ARCH)),
        "ubuntu" => {
            let version = field("VERSION_ID=");
            let baseline = match version {
                "24.04" => UBUNTU_2404,
                "26.04" => UBUNTU_2604,
                _ => panic!("no baseline for {id} {version}"),
            };
            (format!("{id} {version}"), Some(baseline))
        }
        // No version before ran there, so it has no baseline and only the absolute limit.
        "debian" if field("VERSION_ID=") == "13" => ("debian 13".to_owned(), None),
        _ => panic!("no baseline for {id}"),
    };
    let mut samples = Vec::new();
    for i in 1..=runs {
        let owner = Owner::new().expect("yard environment unavailable");
        let (bytes, _) = idle(&owner);
        println!("{system} run {i} memory.current = {bytes} bytes");
        samples.push(bytes);
    }
    let median = median_mib(&mut samples);
    match baseline {
        Some(baseline) => println!(
            "{system} median {median:.3} MiB, baseline {baseline} MiB, change {:+.3} MiB",
            median - baseline
        ),
        None => println!("{system} median {median:.3} MiB, no baseline"),
    }
    match (unjudged, baseline) {
        (Some(why), _) => println!("{why} (unjudged)"),
        (None, Some(baseline)) => assert!(within_budget(&mut samples, baseline)),
        (None, None) => assert!(within(&mut samples, ABSOLUTE)),
    }
}
