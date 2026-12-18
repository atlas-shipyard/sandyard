//! Run with cargo test --release --test memory -- --ignored --nocapture on a quiet machine.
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
const ARCH: f64 = 40.19;
const UBUNTU: f64 = 40.61;
const RUNS: usize = 20;

fn median_mib(samples: &mut [u64]) -> f64 {
    assert!(!samples.is_empty() && samples.iter().all(|&n| n > 0));
    samples.sort_unstable();
    let n = samples.len();
    (samples[(n - 1) / 2] as f64 + samples[n / 2] as f64) / (2.0 * MIB)
}

fn within_budget(samples: &mut [u64], baseline: f64) -> bool {
    samples.len() == RUNS && median_mib(samples) <= baseline + 10.0
}

#[test]
fn median_and_budget() {
    let mut samples = [49 << 20; RUNS];
    for i in (0..RUNS).step_by(2) {
        samples[i] = 52 << 20;
    }
    assert_eq!(median_mib(&mut samples), 50.5);
    assert!(within_budget(&mut samples, UBUNTU));
    assert!(!within_budget(&mut samples, ARCH));
    assert!(within_budget(&mut samples, 40.5));
    samples[10..].fill((52 << 20) + 1);
    assert!(!within_budget(&mut samples, 40.5));
    assert!(!within_budget(&mut samples[..3], UBUNTU));
    assert_eq!(median_mib(&mut [3, 1, 2]), 2.0 / MIB);
}

fn sample() -> u64 {
    let owner = Owner::new().expect("yard environment unavailable");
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
    let alive = child.try_wait().unwrap().is_none();
    let status = child.wait().unwrap();
    owner.nothing_is_left();
    assert!(alive && status.success(), "{status}");
    assert!(!path.try_exists().unwrap());
    reading.unwrap().trim().parse().unwrap()
}

#[test]
#[ignore = "20 idle yards, or three unjudged samples with SANDYARD_MEMORY_TRIAL=1"]
fn measure_memory() {
    let short = match env::var_os("SANDYARD_MEMORY_TRIAL") {
        None => false,
        Some(v) => {
            assert_eq!(v, "1");
            true
        }
    };
    let system = fs::read_to_string("/etc/os-release").unwrap();
    let field = |key: &str| {
        system
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .unwrap()
            .trim_matches('"')
    };
    let id = field("ID=");
    let baseline = match id {
        "arch" | "omarchy" => ARCH,
        "ubuntu" if field("VERSION_ID=") == "24.04" => UBUNTU,
        _ => panic!("no baseline for {id}"),
    };
    let mut samples = Vec::new();
    for i in 1..=if short { 3 } else { RUNS } {
        let bytes = sample();
        println!("{id} run {i} memory.current = {bytes} bytes");
        samples.push(bytes);
    }
    let median = median_mib(&mut samples);
    println!(
        "{id} median {median:.3} MiB, baseline {baseline} MiB, change {:+.3} MiB",
        median - baseline
    );
    if short {
        println!("SANDYARD_MEMORY_TRIAL=1 (unjudged)");
    } else {
        assert!(within_budget(&mut samples, baseline));
    }
}
