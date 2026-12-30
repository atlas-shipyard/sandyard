//! Fast unit tests for the F190 start-load inventory, strace parser, and judge.
//! The live PC and emulated Arm64 runs live in `tests/next_start_loads/pc_suite.py` and
//! `tests/next_start_loads/arm64_run.py` and run only on throwaway machines.

use std::{io::Write, path::Path, process::Command};

#[test]
fn next_start_loads_inventory_and_judge_pass_their_fast_tests() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("next_start_loads")
        .join("test_next_start_loads.py");
    let out = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .env("TMPDIR", env!("CARGO_TARGET_TMPDIR"))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let skipped = stdout.trim().strip_prefix("SKIPPED strace: ");
    let expected = if skipped.is_some() {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "{file:?}: {stdout}{said}"
        );
        "\nOK (skipped=1)\n"
    } else {
        "\nOK\n"
    };
    assert!(
        out.status.success() && said.contains(expected) && !said.contains("Ran 0 tests"),
        "{file:?}: {stdout}{said}"
    );
    if let Some(reason) = skipped {
        let test = std::thread::current();
        let name = test.name().unwrap_or_default();
        let line = format!(
            "SKIPPED {name}, read syscall check: cannot run here: {reason}. \
             To run it: install strace and use a computer that permits tracing.\n"
        );
        std::io::stdout().write_all(line.as_bytes()).unwrap();
    }
}
