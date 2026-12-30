//! Fast tests for the Arm64 emulation runner, image checksum verification, and verdict judge.
//! The real emulated Ubuntu 24.04 Arm64 run lives in `tests/arm_emulation/run.py` and runs only
//! inside a disposable machine with `--throwaway-machine`.

use std::{path::Path, process::Command};

#[test]
fn arm_emulation_tools_and_judge_pass_their_fast_tests() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("arm_emulation")
        .join("test_emulation.py");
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
