//! Example receiver adapter (`check`, `run`, `outcome`) and batch-runner stand-in for
//! `sandyard task` (F175, F176, F178).
//!
//! Any external runner that drives `sandyard task` can follow this three-step shape:
//! 1. [`Harness::check`] verifies that `sandyard` is reachable and healthy before dispatching work.
//! 2. [`Harness::run`] spawns `sandyard task` in its own process group, pipes the task prompt to
//!    standard input, and returns a handle that can wait or stop the task (`SIGTERM`, then
//!    `SIGKILL` after 0.2 s, as a batch runner does).
//! 3. [`Harness::outcome`] reads standard output, validates that **exactly one** schema-valid JSON
//!    report arrived, verifies the exit code matches `end`, and returns the parsed [`TaskReport`].

use sandyard::task::report::{TaskEnd, TaskReport};
use serde_json::Value;
use std::fs::File;
use std::io::{Seek, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Example receiver adapter in the three-step `check` / `run` / `outcome` form.
pub struct Harness;

/// A running `sandyard task` started by [`Harness::run`].
pub struct RunningTask {
    child: Child,
    out: File,
    err: File,
}

/// Verified outcome collected by [`Harness::outcome`].
#[derive(Debug)]
pub struct TaskOutcome {
    pub status: ExitStatus,
    pub report: TaskReport,
    pub raw_stdout: String,
    pub raw_stderr: String,
}

/// Independent exit-code table pinned by the receiver stand-in (not imported from production).
pub fn pinned_exit_code(end: TaskEnd) -> i32 {
    match end {
        TaskEnd::WithCommits => 0,
        TaskEnd::WithoutCommits => 10,
        TaskEnd::CommandFailed => 11,
        TaskEnd::NotStarted => 12,
        TaskEnd::Stopped => 13,
        TaskEnd::Limit => 14,
        TaskEnd::NotKnown => 15,
    }
}

impl Harness {
    /// Step 1 (`check`): confirm the `sandyard` binary answers `--help` for `task`.
    pub fn check(mut command: Command) -> Result<(), String> {
        let out = command
            .args(["task", "--help"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("failed to run sandyard: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "sandyard task --help failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if !text.contains("--time-limit") {
            return Err(format!("sandyard task --help lacks --time-limit: {text}"));
        }
        Ok(())
    }

    /// Step 2 (`run`): start `sandyard task` in its own process group and feed `prompt` on stdin.
    pub fn run(mut command: Command, prompt: &[u8]) -> RunningTask {
        let out = tempfile::tempfile().unwrap();
        let err = tempfile::tempfile().unwrap();
        command.process_group(0);
        command.stdin(Stdio::piped());
        command.stdout(out.try_clone().unwrap());
        command.stderr(err.try_clone().unwrap());
        let mut child = command.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(prompt);
            // Closing stdin guarantees no automatic answer can ever be sent later.
        }
        RunningTask { child, out, err }
    }

    /// Step 3 (`outcome`): wait for the task to finish, assert that standard output contains
    /// **exactly one** JSON report matching `docs/schema/task.json`, assert the exit code matches
    /// `report.end.exit_code()`, and return the verified [`TaskOutcome`].
    pub fn outcome(mut task: RunningTask, patience: Duration) -> TaskOutcome {
        let limit = Instant::now() + patience;
        let status = loop {
            if let Some(status) = task.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < limit,
                "task did not finish in {patience:?}"
            );
            sleep(Duration::from_millis(20));
        };
        let raw_stdout = read_all(&mut task.out);
        let raw_stderr = read_all(&mut task.err);
        let report = parse_and_validate_single_report(&raw_stdout);
        assert_eq!(
            status.code(),
            Some(pinned_exit_code(report.end)),
            "exit code mismatch for {:?}: stdout={raw_stdout:?} stderr={raw_stderr:?}",
            report.end
        );
        TaskOutcome {
            status,
            report,
            raw_stdout,
            raw_stderr,
        }
    }
}

impl RunningTask {
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    /// Polite stop: `SIGTERM` to the task's process group, then collect the single report.
    pub fn stop_politely(self, patience: Duration) -> TaskOutcome {
        let pid = self.pid();
        // SAFETY: `self` owns the process group created by `process_group(0)` in `Harness::run`.
        assert_eq!(unsafe { libc::kill(-pid, libc::SIGTERM) }, 0);
        Harness::outcome(self, patience)
    }

    /// Batch-runner style stop: `SIGTERM` to the process group, followed 0.2 s later by `SIGKILL`
    /// if the waiting process has not already exited.
    pub fn stop_like_batch_runner(mut self, patience: Duration) -> (ExitStatus, String, String) {
        let pid = self.pid();
        // SAFETY: `self` owns the process group created by `process_group(0)` in `Harness::run`.
        assert_eq!(unsafe { libc::kill(-pid, libc::SIGTERM) }, 0);
        sleep(Duration::from_millis(200));
        if self.child.try_wait().unwrap().is_none() {
            // SAFETY: same owned process group.
            let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let limit = Instant::now() + patience;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < limit, "task did not exit after kill");
            sleep(Duration::from_millis(10));
        };
        let out = read_all(&mut self.out);
        let err = read_all(&mut self.err);
        (status, out, err)
    }
}

impl Drop for RunningTask {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_all(file: &mut File) -> String {
    file.rewind().unwrap();
    std::io::read_to_string(file).unwrap()
}

/// Validates that `stdout` is strictly one versioned JSON line conforming to `docs/schema/task.json`
/// and deserializes it as a [`TaskReport`].
pub fn parse_and_validate_single_report(stdout: &str) -> TaskReport {
    assert!(
        stdout.ends_with('\n'),
        "report must end with a newline: {stdout:?}"
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one JSON report line on stdout, got {}: {stdout:?}",
        lines.len()
    );
    let line = lines[0];
    assert!(
        line.starts_with("{\"schema_version\":1,"),
        "report must begin with schema_version 1: {line:?}"
    );
    assert!(
        line.is_ascii() && !line.bytes().any(|b| b < 0x20 || b == 0x7f),
        "report contains non-ASCII or control bytes: {line:?}"
    );
    let schema_json: Value =
        serde_json::from_str(include_str!("../../docs/schema/task.json")).unwrap();
    let validator = jsonschema::validator_for(&schema_json).unwrap();
    let value: Value = serde_json::from_str(line).unwrap();
    assert!(
        validator.is_valid(&value),
        "task report failed schema validation: {value}"
    );
    serde_json::from_value(value).unwrap()
}
