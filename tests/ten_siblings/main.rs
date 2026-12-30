//! Fast tests for the independent plain-Git judge of `tests/ten_siblings/`.
//! Real-yard planted cases (`planted.py`), 200-step plans (`plan.py`), five-fact controls, and
//! timing benchmarks (`bench.py`) run standalone against a built `sandyard` binary.

use std::{path::Path, process::Command};

#[test]
fn ten_siblings_judge_passes_its_fast_tests() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("ten_siblings")
        .join("test_judge.py");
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
