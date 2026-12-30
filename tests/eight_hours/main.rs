//! The fast tests of the eight-hour test and its tasks: they start no yard and need no network.
//! The rehearsal with yards is `rehearse.py`. The test itself is `run.py`, and only the owner starts it.

use std::{path::Path, process::Command};

fn passes(file: &str) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(file);
    // -B, because Python would otherwise leave its compiled files in the repository.
    let out = Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    // A file that finds no test also ends well, so the number of tests must be there.
    assert!(
        out.status.success() && said.contains("\nOK\n") && !said.contains("Ran 0 tests"),
        "{file:?}: {said}"
    );
}

#[test]
fn growth_is_measured_per_process_from_saved_samples() {
    passes("eight_hours/test_growth.py");
}

#[test]
fn the_judge_notices_every_failure() {
    passes("eight_hours/test_judge.py");
}

#[test]
fn only_a_home_of_the_test_is_changed_and_every_refusal_is_there() {
    passes("eight_hours/test_run.py");
}

#[test]
fn the_tasks_can_be_solved_and_nobody_can_fool_their_tests() {
    passes("real_work/test_tasks.py");
}
