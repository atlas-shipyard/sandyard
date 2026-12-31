//! Start time added by a yard: calculation tests and a measurement test.
//!
//! Requirement: Sandyard adds at most 0.4 s to a typical start (50th of 100) and at most 0.5 s to
//! 95 of 100 starts, not counting the first copy.

mod helpers;

use helpers::{
    failpoints::{self, git},
    owner::Owner,
};
use sandyard::types::{EndReason, REFUSAL_EXIT_CODE};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[used]
// SAFETY: `role` is a plain `extern "C" fn()` registered in `.init_array` so test-binary internal
// roles run before the Rust test harness spawns threads, matching the other `Owner`-based tests.
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        failpoints::roles();
    }
    role
};

const MIN_PAIRS: usize = 20;
const DEFAULT_PAIRS: usize = 100;
/// 0.4 seconds in nanoseconds (50th percentile limit).
const P50_LIMIT_NS: i128 = 400_000_000;
/// 0.5 seconds in nanoseconds (95th percentile limit).
const P95_LIMIT_NS: i128 = 500_000_000;
const NANOS_PER_SEC: i128 = 1_000_000_000;

const REFUSED: &str = "sandyard: refused: ";
const DATE_BIN: &str = "/usr/bin/date";
const DATE_FMT: &str = "+%s.%N";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Summary {
    count: usize,
    p50_ns: i128,
    p95_ns: i128,
    max_ns: i128,
}

/// 0-based index for `share` percent of `len` sorted elements, rounding the 1-based rank up.
fn percentile_index(len: usize, share: usize) -> usize {
    len.checked_mul(share)
        .expect("pair count overflow")
        .div_ceil(100)
        .saturating_sub(1)
}

/// Summarizes `(direct_ns, in_yard_ns)` pairs by computing signed `in_yard - direct` differences,
/// sorting them, and taking the 50th and 95th percentile shares (rounded up) plus the slowest.
fn summarize(pairs: &[(i128, i128)]) -> Result<Summary, String> {
    if pairs.len() < MIN_PAIRS {
        return Err(format!(
            "need at least {MIN_PAIRS} pairs to calculate start time, got {}",
            pairs.len()
        ));
    }
    let mut diffs: Vec<i128> = pairs
        .iter()
        .map(|&(direct_ns, yard_ns)| yard_ns - direct_ns)
        .collect();
    diffs.sort_unstable();
    let count = diffs.len();
    let p50_ns = diffs[percentile_index(count, 50)];
    let p95_ns = diffs[percentile_index(count, 95)];
    let max_ns = *diffs.last().expect("at least MIN_PAIRS pairs");
    Ok(Summary {
        count,
        p50_ns,
        p95_ns,
        max_ns,
    })
}

/// Summarizes `(direct_ns, in_yard_ns)` pairs and judges them against the 0.4 s (50th) and 0.5 s
/// (95th) limits.
fn judge(pairs: &[(i128, i128)]) -> Result<Summary, String> {
    let summary = summarize(pairs)?;
    let mut failures = Vec::new();
    if summary.p50_ns > P50_LIMIT_NS {
        failures.push(format!(
            "50th percentile {} exceeds limit {}",
            fmt_seconds(summary.p50_ns),
            fmt_seconds(P50_LIMIT_NS)
        ));
    }
    if summary.p95_ns > P95_LIMIT_NS {
        failures.push(format!(
            "95th percentile {} exceeds limit {}",
            fmt_seconds(summary.p95_ns),
            fmt_seconds(P95_LIMIT_NS)
        ));
    }
    if !failures.is_empty() {
        return Err(format!(
            "start time exceeds limit across {} pairs: {}",
            summary.count,
            failures.join("; ")
        ));
    }
    Ok(summary)
}

fn fmt_decimal_seconds(ns: i128) -> String {
    let sign = if ns < 0 { "-" } else { "" };
    let abs = ns.unsigned_abs();
    let secs = abs / (NANOS_PER_SEC as u128);
    let frac = abs % (NANOS_PER_SEC as u128);
    format!("{sign}{secs}.{frac:09}")
}

fn fmt_seconds(ns: i128) -> String {
    format!("{}s", fmt_decimal_seconds(ns))
}

fn realtime_ns() -> i128 {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH");
    i128::try_from(since_epoch.as_nanos()).expect("timestamp fits in i128")
}

fn parse_date_ns(stdout: &str) -> Result<i128, String> {
    let trimmed = stdout.trim();
    let (secs_str, nanos_str) = trimmed
        .split_once('.')
        .ok_or_else(|| format!("expected SEC.NNNNNNNNN timestamp, got {trimmed:?}"))?;
    if nanos_str.len() != 9 || !nanos_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected 9-digit nanoseconds, got {trimmed:?}"));
    }
    let secs: i128 = secs_str
        .parse()
        .map_err(|e| format!("invalid seconds in {trimmed:?}: {e}"))?;
    let nanos: i128 = nanos_str
        .parse()
        .map_err(|e| format!("invalid nanoseconds in {trimmed:?}: {e}"))?;
    if !(0..NANOS_PER_SEC).contains(&nanos) {
        return Err(format!("nanoseconds out of range in {trimmed:?}"));
    }
    secs.checked_mul(NANOS_PER_SEC)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| format!("timestamp overflow in {trimmed:?}"))
}

/// Validates a single measured command run (direct or in a yard) and returns the elapsed time from
/// `before_wall_ns` until the command read `CLOCK_REALTIME`. Any failure, refusal, missing yard
/// startup banner, or malformed timestamp is an immediate error.
fn check_run_output(
    kind: &str,
    code: Option<i32>,
    stdout: &str,
    stderr: &str,
    before_wall_ns: i128,
) -> Result<i128, String> {
    if code != Some(0) {
        return Err(format!(
            "{kind} run failed (exit code {code:?}); stdout={stdout:?}; stderr={stderr:?}"
        ));
    }
    if kind == "yard" {
        if stderr.contains(REFUSED) {
            return Err(format!("yard run was refused: {stderr}"));
        }
        if !stderr.contains("Yard ready:") {
            return Err(format!(
                "yard run exited 0 without starting a yard: stderr={stderr:?}"
            ));
        }
    }
    let cmd_wall_ns = parse_date_ns(stdout)
        .map_err(|e| format!("{kind} run produced invalid timestamp: {e}; stderr={stderr:?}"))?;
    Ok(cmd_wall_ns - before_wall_ns)
}

fn parse_pairs_env(val: Option<&str>) -> Result<usize, String> {
    let Some(raw) = val else {
        return Ok(DEFAULT_PAIRS);
    };
    let count: usize = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid SANDYARD_START_PAIRS={raw:?}: {e}"))?;
    if count < MIN_PAIRS {
        return Err(format!(
            "SANDYARD_START_PAIRS must be at least {MIN_PAIRS}, got {count}"
        ));
    }
    Ok(count)
}

fn parse_judge_env(val: Option<&str>) -> Result<bool, String> {
    let Some(raw) = val else {
        return Ok(true);
    };
    match raw.trim() {
        "yes" | "1" | "true" => Ok(true),
        "no" | "0" | "false" => Ok(false),
        other => Err(format!(
            "invalid SANDYARD_START_JUDGE={other:?} (expected yes/no)"
        )),
    }
}

fn output_tsv_path() -> PathBuf {
    if let Some(custom) = env::var_os("SANDYARD_START_TIMES")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("target/start-times.tsv")
}

#[derive(Debug, Clone, Copy)]
struct Row {
    pair: usize,
    direct_start_ns: i128,
    direct_whole_ns: i128,
    yard_start_ns: i128,
    yard_whole_ns: i128,
}

fn write_tsv(path: &Path, rows: &[Row]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
    }
    let mut file = fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    writeln!(file, "pair\tdirect_start\tdirect_whole\tstart\twhole_run")
        .map_err(|e| format!("write header to {}: {e}", path.display()))?;
    for row in rows {
        writeln!(
            file,
            "{}\t{}\t{}\t{}\t{}",
            row.pair,
            fmt_decimal_seconds(row.direct_start_ns),
            fmt_decimal_seconds(row.direct_whole_ns),
            fmt_decimal_seconds(row.yard_start_ns),
            fmt_decimal_seconds(row.yard_whole_ns),
        )
        .map_err(|e| format!("write pair {} to {}: {e}", row.pair, path.display()))?;
    }
    Ok(())
}

fn run_direct_once() -> (i128, i128) {
    let before_wall = realtime_ns();
    let before_mono = Instant::now();
    let out = Command::new(DATE_BIN)
        .arg(DATE_FMT)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("failed to launch {DATE_BIN}: {e}"));
    let whole_ns = i128::try_from(before_mono.elapsed().as_nanos()).expect("elapsed fits in i128");
    let stdout = String::from_utf8(out.stdout).expect("direct stdout is UTF-8");
    let stderr = String::from_utf8(out.stderr).expect("direct stderr is UTF-8");
    let start_ns = check_run_output("direct", out.status.code(), &stdout, &stderr, before_wall)
        .unwrap_or_else(|e| panic!("{e}"));
    (start_ns, whole_ns)
}

fn run_yard_once(owner: &Owner, extra_args: &[&str]) -> (i128, i128) {
    let mut args: Vec<&str> = Vec::with_capacity(extra_args.len() + 3);
    args.extend_from_slice(extra_args);
    args.extend_from_slice(&["--", DATE_BIN, DATE_FMT]);
    let before_wall = realtime_ns();
    let before_mono = Instant::now();
    let out = owner
        .run(&args)
        .output()
        .unwrap_or_else(|e| panic!("failed to launch sandyard: {e}"));
    let whole_ns = i128::try_from(before_mono.elapsed().as_nanos()).expect("elapsed fits in i128");
    let stdout = String::from_utf8(out.stdout).expect("yard stdout is UTF-8");
    let stderr = String::from_utf8(out.stderr).expect("yard stderr is UTF-8");
    let start_ns = check_run_output("yard", out.status.code(), &stdout, &stderr, before_wall)
        .unwrap_or_else(|e| panic!("{e}"));
    (start_ns, whole_ns)
}

fn prepare_small_project(owner: &Owner) {
    let project = owner.base.join("project");
    let src = project.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        project.join("README.md"),
        "# Small Project\n\nA small ordinary project for start-time measurement.\n",
    )
    .unwrap();
    fs::write(
        src.join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(
        src.join("main.rs"),
        "fn main() { println!(\"{}\", 2 + 2); }\n",
    )
    .unwrap();
    fs::write(project.join("notes.txt"), "sample data\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-q", "-m", "add small project files"]);
}

// ---------------------------------------------------------------------------
// Measurement test
// ---------------------------------------------------------------------------

/// A short release-build run for profiling. Never judge percentiles on this sample.
#[test]
#[ignore = "not in ci.yml: only by hand, three prepared starts for profiling"]
fn profile_starts() {
    let owner = Owner::new().expect("yard environment unavailable");
    prepare_small_project(&owner);
    run_yard_once(&owner, &[]);
    for _ in 0..3 {
        let before = realtime_ns();
        let (start, _) = run_yard_once(&owner, &["--yard", "yard-1"]);
        println!("Prepared start {before} to {} ns", before + start);
    }
    owner.nothing_is_left();
}

/// Measures the time Sandyard adds to a start (and to the whole run including the short report)
/// across `SANDYARD_START_PAIRS` (default 100) alternating pairs on an ordinary small project,
/// excluding the initial copy.
///
/// Uses `/usr/bin/date +%s.%N` on both sides so that both the time until the command begins
/// (`start`) and the full launch-to-exit time including teardown and the short report (`whole_run`)
/// are measured on the same run.
#[test]
#[ignore = "measures 100 yard starts; run explicitly with --ignored (or in ci.yml with SANDYARD_START_PAIRS=20 SANDYARD_START_JUDGE=no)"]
fn measure_start_time() {
    let pair_count = parse_pairs_env(env::var("SANDYARD_START_PAIRS").ok().as_deref())
        .unwrap_or_else(|e| panic!("{e}"));
    let should_judge = parse_judge_env(env::var("SANDYARD_START_JUDGE").ok().as_deref())
        .unwrap_or_else(|e| panic!("{e}"));
    let tsv_path = output_tsv_path();

    // When asked for by name, a missing tool or unavailable yard environment must fail, not skip.
    let owner =
        Owner::new().expect("yard environment is unavailable (missing SANDYARD_TEST_DOOR on CI?)");
    prepare_small_project(&owner);

    // One start before the measured pairs to make the first copy; not counted.
    let (warmup_start_ns, warmup_whole_ns) = run_yard_once(&owner, &[]);
    let yards: Vec<String> = owner
        .yards()
        .into_iter()
        .filter(|name| name != ".lock")
        .collect();
    assert_eq!(yards, ["yard-1"], "expected a single yard after warmup");
    owner.nothing_is_left();
    println!(
        "Warmup (first copy, not counted): start={} whole_run={}",
        fmt_seconds(warmup_start_ns),
        fmt_seconds(warmup_whole_ns)
    );

    let mut rows = Vec::with_capacity(pair_count);
    let mut start_pairs = Vec::with_capacity(pair_count);
    let mut whole_pairs = Vec::with_capacity(pair_count);

    for pair in 1..=pair_count {
        let before = realtime_ns();
        let (direct_start_ns, direct_whole_ns) = run_direct_once();
        let (yard_start_ns, yard_whole_ns) = run_yard_once(&owner, &["--yard", "yard-1"]);
        // Keep the time window alongside each result for comparison with host activity.
        let after = realtime_ns();
        let added = yard_start_ns - direct_start_ns;
        println!("pair {pair} from {before} to {after} added {added} ns");
        rows.push(Row {
            pair,
            direct_start_ns,
            direct_whole_ns,
            yard_start_ns,
            yard_whole_ns,
        });
        start_pairs.push((direct_start_ns, yard_start_ns));
        whole_pairs.push((direct_whole_ns, yard_whole_ns));
    }

    write_tsv(&tsv_path, &rows).unwrap_or_else(|e| panic!("{e}"));

    let start_summary = summarize(&start_pairs).unwrap_or_else(|e| panic!("{e}"));
    let whole_summary = summarize(&whole_pairs).unwrap_or_else(|e| panic!("{e}"));

    let direct_percentiles = |values: Vec<i128>| {
        let mut sorted = values;
        sorted.sort_unstable();
        (
            sorted[percentile_index(sorted.len(), 50)],
            sorted[percentile_index(sorted.len(), 95)],
            *sorted.last().unwrap(),
        )
    };
    let (direct_start_p50, direct_start_p95, direct_start_max) =
        direct_percentiles(rows.iter().map(|r| r.direct_start_ns).collect());
    let (direct_whole_p50, direct_whole_p95, direct_whole_max) =
        direct_percentiles(rows.iter().map(|r| r.direct_whole_ns).collect());

    println!(
        "Start-time measurement ({pair_count} pairs, table: {})",
        tsv_path.display()
    );
    if should_judge {
        println!(
            "Judging limits: enabled (50th <= {}, 95th <= {})",
            fmt_seconds(P50_LIMIT_NS),
            fmt_seconds(P95_LIMIT_NS)
        );
    } else {
        println!("Judging limits: disabled (SANDYARD_START_JUDGE=no)");
    }
    println!(
        "  direct start:      50th={}  95th={}  slowest={}",
        fmt_seconds(direct_start_p50),
        fmt_seconds(direct_start_p95),
        fmt_seconds(direct_start_max)
    );
    println!(
        "  direct whole:      50th={}  95th={}  slowest={}",
        fmt_seconds(direct_whole_p50),
        fmt_seconds(direct_whole_p95),
        fmt_seconds(direct_whole_max)
    );
    println!(
        "  start (added):     50th={}  95th={}  slowest={}",
        fmt_seconds(start_summary.p50_ns),
        fmt_seconds(start_summary.p95_ns),
        fmt_seconds(start_summary.max_ns)
    );
    println!(
        "  whole run (added): 50th={}  95th={}  slowest={}",
        fmt_seconds(whole_summary.p50_ns),
        fmt_seconds(whole_summary.p95_ns),
        fmt_seconds(whole_summary.max_ns)
    );

    // Verify cleanup and that every run reused yard-1 and exited 0.
    owner.nothing_is_left();
    let yards_after: Vec<String> = owner
        .yards()
        .into_iter()
        .filter(|name| name != ".lock")
        .collect();
    assert_eq!(
        yards_after,
        ["yard-1"],
        "all measured runs must reuse yard-1"
    );
    let runs = owner.runs();
    assert_eq!(runs.len(), pair_count + 1);
    for run in &runs {
        assert_eq!(owner.end_in_log(run), (EndReason::CommandExited, Some(0)));
    }

    if should_judge {
        judge(&start_pairs).unwrap_or_else(|e| panic!("{e}"));
    }
}

// ---------------------------------------------------------------------------
// Ordinary calculation tests (no yard)
// ---------------------------------------------------------------------------

const fn ms(millis: i128) -> i128 {
    millis * 1_000_000
}

fn pairs_from_diffs(diffs_ns: &[i128]) -> Vec<(i128, i128)> {
    let direct = ms(5);
    diffs_ns
        .iter()
        .map(|&diff| (direct, direct + diff))
        .collect()
}

#[test]
fn calculation_rejects_empty_and_fewer_than_twenty_pairs() {
    let empty_err = judge(&[]).unwrap_err();
    assert!(empty_err.contains("at least 20"), "{empty_err}");

    let one = pairs_from_diffs(&[ms(100)]);
    let one_err = judge(&one).unwrap_err();
    assert!(one_err.contains("got 1"), "{one_err}");

    let nineteen = pairs_from_diffs(&[ms(100); 19]);
    let nineteen_err = judge(&nineteen).unwrap_err();
    assert!(nineteen_err.contains("got 19"), "{nineteen_err}");

    let twenty = pairs_from_diffs(&[ms(100); 20]);
    let summary = judge(&twenty).unwrap();
    assert_eq!(summary.count, 20);
    assert_eq!(summary.p50_ns, ms(100));
    assert_eq!(summary.p95_ns, ms(100));
}

#[test]
fn calculation_passes_exactly_at_both_limits() {
    // 50 diffs at 0.4 s, 45 diffs at 0.5 s, 5 diffs above 0.5 s.
    let mut diffs = Vec::with_capacity(100);
    diffs.extend(std::iter::repeat_n(P50_LIMIT_NS, 50));
    diffs.extend(std::iter::repeat_n(P95_LIMIT_NS, 45));
    diffs.extend(std::iter::repeat_n(ms(900), 5));
    let pairs = pairs_from_diffs(&diffs);

    let summary = judge(&pairs).unwrap();
    assert_eq!(summary.count, 100);
    assert_eq!(summary.p50_ns, P50_LIMIT_NS);
    assert_eq!(summary.p95_ns, P95_LIMIT_NS);
    assert_eq!(summary.max_ns, ms(900));
}

#[test]
fn calculation_fails_a_hair_above_50th_limit() {
    let mut diffs = Vec::with_capacity(100);
    diffs.extend(std::iter::repeat_n(P50_LIMIT_NS, 49));
    diffs.push(P50_LIMIT_NS + 1); // 50th is 1 ns over 0.4 s
    diffs.extend(std::iter::repeat_n(P95_LIMIT_NS, 45));
    diffs.extend(std::iter::repeat_n(ms(800), 5));
    let pairs = pairs_from_diffs(&diffs);

    let err = judge(&pairs).unwrap_err();
    assert!(err.contains("50th percentile"), "{err}");
    assert!(!err.contains("95th percentile"), "{err}");
}

#[test]
fn calculation_fails_a_hair_above_95th_limit() {
    let mut diffs = Vec::with_capacity(100);
    diffs.extend(std::iter::repeat_n(P50_LIMIT_NS, 50));
    diffs.extend(std::iter::repeat_n(P95_LIMIT_NS, 44));
    diffs.push(P95_LIMIT_NS + 1); // 95th is 1 ns over 0.5 s
    diffs.extend(std::iter::repeat_n(ms(800), 5));
    let pairs = pairs_from_diffs(&diffs);

    let err = judge(&pairs).unwrap_err();
    assert!(err.contains("95th percentile"), "{err}");
    assert!(!err.contains("50th percentile"), "{err}");
}

#[test]
fn calculation_fails_when_both_limits_are_exceeded() {
    let diffs = vec![P95_LIMIT_NS + 1; 100];
    let err = judge(&pairs_from_diffs(&diffs)).unwrap_err();
    assert!(err.contains("50th percentile"), "{err}");
    assert!(err.contains("95th percentile"), "{err}");
}

#[test]
fn calculation_passes_with_one_very_slow_start_among_100() {
    let mut diffs = vec![ms(200); 99];
    diffs.push(ms(30_000)); // 30 s outlier
    let summary = judge(&pairs_from_diffs(&diffs)).unwrap();
    assert_eq!(summary.p50_ns, ms(200));
    assert_eq!(summary.p95_ns, ms(200));
    assert_eq!(summary.max_ns, ms(30_000));
}

#[test]
fn calculation_fails_with_six_slow_starts_among_100() {
    // 5 slow starts still pass; 6 slow starts push the 95th over 0.5 s and fail.
    let mut five_slow = vec![ms(200); 95];
    five_slow.extend(std::iter::repeat_n(ms(600), 5));
    assert!(judge(&pairs_from_diffs(&five_slow)).is_ok());

    let mut six_slow = vec![ms(200); 94];
    six_slow.extend(std::iter::repeat_n(ms(600), 6));
    let err = judge(&pairs_from_diffs(&six_slow)).unwrap_err();
    assert!(err.contains("95th percentile"), "{err}");
    assert!(!err.contains("50th percentile"), "{err}");
}

#[test]
fn calculation_sorts_unsorted_lists() {
    // Case 1: one slow start placed directly at the 50th slot (index 49) must still pass after sorting.
    let mut slow_at_p50 = vec![ms(150); 100];
    slow_at_p50[49] = ms(2_000);
    let summary = judge(&pairs_from_diffs(&slow_at_p50)).unwrap();
    assert_eq!(summary.p50_ns, ms(150));
    assert_eq!(summary.p95_ns, ms(150));
    assert_eq!(summary.max_ns, ms(2_000));

    // Case 2: one slow start placed directly at the 95th slot (index 94) must still pass after sorting.
    let mut slow_at_p95 = vec![ms(150); 100];
    slow_at_p95[94] = ms(2_000);
    let summary = judge(&pairs_from_diffs(&slow_at_p95)).unwrap();
    assert_eq!(summary.p50_ns, ms(150));
    assert_eq!(summary.p95_ns, ms(150));
    assert_eq!(summary.max_ns, ms(2_000));

    // Case 3: six slow starts placed at the very front (indices 0..6) must fail after sorting.
    let mut six_at_front = vec![ms(150); 100];
    for slot in &mut six_at_front[0..6] {
        *slot = ms(600);
    }
    let err = judge(&pairs_from_diffs(&six_at_front)).unwrap_err();
    assert!(err.contains("95th percentile"), "{err}");

    // Case 4: strictly descending 100..=1 ms yields exact 50 ms, 95 ms, 100 ms.
    let descending: Vec<i128> = (1..=100).rev().map(ms).collect();
    let summary = judge(&pairs_from_diffs(&descending)).unwrap();
    assert_eq!(summary.p50_ns, ms(50));
    assert_eq!(summary.p95_ns, ms(95));
    assert_eq!(summary.max_ns, ms(100));
}

#[test]
fn calculation_keeps_negative_differences() {
    // 50 negative differences (-50 ms) and 50 positive differences (+450 ms).
    // Negative differences stay negative instead of being clamped to zero.
    let mut pairs = Vec::with_capacity(100);
    for _ in 0..50 {
        pairs.push((ms(200), ms(150))); // -50 ms
    }
    for _ in 0..50 {
        pairs.push((ms(10), ms(460))); // +450 ms
    }
    let summary = judge(&pairs).unwrap();
    assert_eq!(summary.p50_ns, ms(-50));
    assert_eq!(summary.p95_ns, ms(450));
    assert_eq!(summary.max_ns, ms(450));
    assert_eq!(fmt_decimal_seconds(summary.p50_ns), "-0.050000000");
}

#[test]
fn calculation_rounds_shares_up_for_other_pair_counts() {
    // 20 pairs: 50% -> rank 10 (index 9), 95% -> rank 19 (index 18).
    let d20: Vec<i128> = (1..=20).rev().map(ms).collect();
    let s20 = judge(&pairs_from_diffs(&d20)).unwrap();
    assert_eq!(
        (s20.p50_ns, s20.p95_ns, s20.max_ns),
        (ms(10), ms(19), ms(20))
    );

    // 21 pairs: ceil(21*50/100) = 11 (index 10), ceil(21*95/100) = 20 (index 19).
    let d21: Vec<i128> = (1..=21).rev().map(ms).collect();
    let s21 = judge(&pairs_from_diffs(&d21)).unwrap();
    assert_eq!(
        (s21.p50_ns, s21.p95_ns, s21.max_ns),
        (ms(11), ms(20), ms(21))
    );

    // 25 pairs: ceil(25*50/100) = 13 (index 12), ceil(25*95/100) = 24 (index 23).
    let d25: Vec<i128> = (1..=25).rev().map(ms).collect();
    let s25 = judge(&pairs_from_diffs(&d25)).unwrap();
    assert_eq!(
        (s25.p50_ns, s25.p95_ns, s25.max_ns),
        (ms(13), ms(24), ms(25))
    );

    // For 20 pairs, 1 slow start passes (index 19), 2 slow starts fail (index 18 is 95th).
    let mut one_slow = vec![ms(100); 19];
    one_slow.push(ms(900));
    assert!(judge(&pairs_from_diffs(&one_slow)).is_ok());

    let mut two_slow = vec![ms(100); 18];
    two_slow.extend([ms(900), ms(900)]);
    let err = judge(&pairs_from_diffs(&two_slow)).unwrap_err();
    assert!(err.contains("95th percentile"), "{err}");
}

#[test]
fn failed_or_refused_run_is_rejected() {
    let before = 1_700_000_000 * NANOS_PER_SEC;
    let good_stdout = "1700000000.250000000\n";
    let good_yard_stderr = "Yard ready: project \"project\", no preset, yard yard-1\n";

    // Valid direct and yard runs succeed and return the elapsed nanoseconds.
    assert_eq!(
        check_run_output("direct", Some(0), good_stdout, "", before).unwrap(),
        ms(250)
    );
    assert_eq!(
        check_run_output("yard", Some(0), good_stdout, good_yard_stderr, before).unwrap(),
        ms(250)
    );

    // Non-zero exit code (even with valid timestamp on stdout) must fail immediately.
    let err = check_run_output("yard", Some(1), good_stdout, good_yard_stderr, before).unwrap_err();
    assert!(err.contains("failed"), "{err}");

    // Missing program (exit 127) must fail immediately.
    let err = check_run_output("yard", Some(127), "", "could not start", before).unwrap_err();
    assert!(err.contains("127"), "{err}");

    // Refused yard must fail immediately.
    let err = check_run_output(
        "yard",
        Some(REFUSAL_EXIT_CODE),
        "",
        "sandyard: refused: bwrap missing\n",
        before,
    )
    .unwrap_err();
    assert!(err.contains("failed"), "{err}");

    // Signal death (None) must fail immediately.
    assert!(check_run_output("direct", None, good_stdout, "", before).is_err());

    // Refusal text even with exit code 0 must fail immediately.
    let err = check_run_output(
        "yard",
        Some(0),
        good_stdout,
        "Yard ready: ...\nsandyard: refused: bad\n",
        before,
    )
    .unwrap_err();
    assert!(err.contains("refused"), "{err}");

    // Yard exiting 0 without "Yard ready:" must fail immediately.
    let err = check_run_output("yard", Some(0), good_stdout, "", before).unwrap_err();
    assert!(err.contains("without starting a yard"), "{err}");

    // Empty or malformed stdout must fail immediately.
    assert!(check_run_output("direct", Some(0), "", "", before).is_err());
    assert!(
        check_run_output(
            "yard",
            Some(0),
            "not-a-timestamp\n",
            good_yard_stderr,
            before
        )
        .is_err()
    );
}

#[test]
fn env_parsers_and_timestamp_parser_reject_invalid_values() {
    assert_eq!(parse_pairs_env(None).unwrap(), 100);
    assert_eq!(parse_pairs_env(Some("20")).unwrap(), 20);
    assert_eq!(parse_pairs_env(Some(" 50 ")).unwrap(), 50);
    assert!(parse_pairs_env(Some("19")).is_err());
    assert!(parse_pairs_env(Some("0")).is_err());
    assert!(parse_pairs_env(Some("abc")).is_err());

    assert!(parse_judge_env(None).unwrap());
    assert!(parse_judge_env(Some("yes")).unwrap());
    assert!(!parse_judge_env(Some("no")).unwrap());
    assert!(parse_judge_env(Some("maybe")).is_err());

    assert_eq!(
        parse_date_ns("1700000000.000000001\n").unwrap(),
        1_700_000_000 * NANOS_PER_SEC + 1
    );
    assert!(parse_date_ns("1700000000").is_err());
    assert!(parse_date_ns("1700000000.123").is_err());
    assert!(parse_date_ns("1700000000.abcdefghj").is_err());
}
