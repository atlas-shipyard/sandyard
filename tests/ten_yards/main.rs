//! Fast tests for the ten-yards player, marker, observer, and judges, and for the timetable and the
//! list of the runs.
//! Heavy controls (CPU saturation, full host memory) live in `controls.py` and run only on a
//! disposable test computer.

use std::{path::Path, process::Command, sync::Mutex};

#[test]
fn ten_yards_tools_pass_their_fast_tests() {
    passes("test_tools.py");
}

#[test]
fn ten_yards_runs_and_their_judge_pass_their_fast_tests() {
    passes("test_runs.py");
}

/// One after the other, because the tests of the marker measure times.
fn passes(name: &str) {
    static ONE: Mutex<()> = Mutex::new(());
    let _turn = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("ten_yards")
        .join(name);
    let out = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && said.contains("\nOK\n") && !said.contains("Ran 0 tests"),
        "{file:?}: {said}"
    );
}
