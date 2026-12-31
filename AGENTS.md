# AGENTS.md

This repository builds **Sandyard**, a Linux safety launcher for running autonomous coding agents in isolated workspaces ("yards"). Bugs in this codebase are security bugs.

These rules are for everybody who changes it, people and coding agents. In the code, "the owner" is the person who uses Sandyard on their computer.

## Hard Rules

- **An agent never merges: the maintainer merges, or somebody the maintainer has named for it.** Never push directly to `main`, and never change repository settings. Always work on a branch with a short clear name and open a pull request.
- **Never weaken a protection, default, or test without the maintainer's explicit approval.** Fail closed everywhere: an unbuilt or missing protection must refuse and must never look as if it protects.
- **Writer and checker are always different models.** The checking agent reads the diff, runs the checks and tests, and disables each protection once in a throwaway copy to verify that the corresponding test turns red.
- **Change only what your task needs.** If it also needs a new dependency or a change to a shared type, say so and ask first.
- **Keep `unsafe` minimal and justified.** Use `unsafe` only where Linux syscalls require it (`openat2`, namespaces, `SCM_RIGHTS`, `close_range`, `pidfd_open`, `prctl`, `flock`, `statvfs`, `syncfs`, `renameat2`, PTY/termios, interface enumeration). Every `unsafe` block must carry a `// SAFETY:` comment explaining why its invariants hold.
- **Keep dependencies minimal.** Every crate in `Cargo.toml` must have a clear reason in the pull request and must pass `cargo deny check`.
- **This repository is for the public.** Never put private text, names, file paths of a person's computer, links to private places, keys or sign-ins into commits, code, comments or documentation.

## Testing and Proof Rules

Every test for a security protection must prove the protection cannot pass by accident:

1. **Positive control outside the yard.** For every forbidden attempt tested inside a yard, run the same attempt outside the yard in the same test and assert that it succeeds.
2. **Check the exact refusal or failure reason.** Assert the specific error (for example, `EACCES` or `EROFS`), not merely that a command exited non-zero. A missing tool, timeout, skipped test, or unexpected error is a test failure.
3. **Verify red before green.** Switch the protection off once in a throwaway copy and verify that the test fails.
4. **Verify cleanup from outside.** Confirm that no leftover processes, open ports, mounts, systemd units, or temporary folders remain after a run stops or fails.

## Safety Rules on the Computer Where You Work

The tests start real yards, kill processes and fill small disks. Expect that other people and agents use the same computer:

- **Use only throwaway directories, planted markers, and fake credentials.** Never open, read, print, copy, or move real SSH keys, cloud credentials, browser profiles, or real sign-in files.
- **Use small resource limits in tests** (for example, 96 MiB memory, modest process counts, and short timeouts) so a runaway test cannot affect the host.
- **Never touch other processes.** Stop only processes you started, by their exact PID, and leave nothing running when you finish.
- **Never weaken host protections.** Do not disable Ubuntu's AppArmor user-namespace restriction, and do not ask for administrator rights.
- **Tests that change a computer run only on a throwaway machine.** This is every step of `.github/workflows/ci.yml` that uses `sudo`, and `tests/release/run.py`, which installs Sandyard and checks each requirement with the installed program. GitHub's runners are such machines.
- **Tests must not rely on the public internet** unless a task is an explicit interactive sign-in trial approved by the maintainer. Use local listeners and local test fixtures.

## Before Opening a Pull Request

Run all four checks locally and verify they pass before pushing:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo deny check
```

Tests that need something your computer does not have print `SKIPPED` with the reason. `ci.yml` runs them all and allows no such line where the test must run. On a machine with `GITHUB_ACTIONS` set, the tests with the installed walls in `tests/handover.rs`, `report.rs`, `land.rs` and `delete.rs` fail unless the step has the AppArmor rule (`SANDYARD_HANDOVER_TRIAL=1`) or says that a later step runs them (`SANDYARD_HANDOVER_LATER=1`).

In the pull request description, state in plain, whole sentences:
- What you changed.
- How to run the tests and what you observed.
- How the protection test turns red when the protection is turned off.
- What you could not test and what you are least sure about.

A coding agent ends each commit message with a `Co-Authored-By:` line that names its model.

## Repository Layout

All parts of Sandyard compile into a single Rust binary (`src/main.rs` + library crate `src/lib.rs`) that takes different internal roles (`internal-supervisor`, `internal-cleanup`, `internal-filter`, `internal-starter`). The one exception is the wall helper (`src/bin/sandyard-wall.rs`), a small program of its own, because on Ubuntu it alone gets a special permission. The files:

- `src/types.rs` — Shared data types exchanged across modules (rules, checked directory/file handles, log events, refusal reasons, run outcomes, probes, handover and report types).
- `src/cli.rs`, `src/run.rs`, `src/run/texts.rs`, `src/printed.rs` — Command-line parser, launcher entry points, and the messages with the commands they name.
- `src/rules.rs` — Global and per-yard TOML rule loading, validation, checksums, and `sandyard allow`.
- `src/yards.rs`, `src/folders.rs` — Project/worktree identification, yard locking, atomic staging, and `openat2`-checked directory/file handles.
- `src/nono.rs`, `src/nono_words.rs` — Pinned `nono` 0.83.0 binary SHA-256 verification, strict profile generation, and audit verification.
- `src/conda.rs` — Pinned `pixi` 0.87.0 binary SHA-256 verification and yard environment/PATH settings.
- `src/address.rs`, `src/filter.rs`, `src/doorway.rs` — Host address enumeration, SSRF/private IP refusal, CONNECT filter with plain-HTTP refusal, and private-network doorway handoff.
- `src/wall.rs`, `src/starter.rs`, `src/terminal.rs` — Bubblewrap outer wall, protected file mounts/placeholders, FD/env closing starter, and private PTY/pipe I/O.
- `src/service.rs`, `src/supervisor.rs`, `src/unattended.rs` — Transient systemd user service, cgroup limit verification, cleanup role, supervisor lifecycle, and unattended/linger handling.
- `src/budget.rs`, `src/reserve.rs` — Shared memory/CPU slice limit across yards and periodic disk-reserve safety stop.
- `src/check.rs`, `src/setup.rs` — System allowlist (`arch`, `omarchy`, `debian` 13, `ubuntu` 24.04 or 26.04), protection probes, and Ubuntu AppArmor setup.
- `src/log.rs`, `src/hints.rs`, `src/escape.rs` — JSONL audit log with flood deduplication, owner/agent block hints, and terminal control-code escaping.
- `src/safe_git.rs`, `src/copy.rs`, `src/update.rs`, `src/offline.rs`, `src/handover.rs`, `src/report.rs`, `src/land.rs`, `src/admit.rs`, `src/tools.rs`, `src/delete.rs`, `src/work.rs`, `src/siblings.rs` — Safe Git execution, isolated copy management, offline-yard bundle handover, security-first diff report, safe fast-forward landing, single-file admission, read-only tool directories, yard deletion, the search for work that is only in a copy, and the note of the files that each yard has changed, with the comparison of all yards of a project.
- `src/test.rs`, `src/test/` — The clean duplicate of the agent's last commit and the copies of its package folders, in which a test runs, its report, and the record of the last test that `diff`, `land` and `result` show. Each test has a folder of its own beside the folder of all yards, `SandyardPaths::test_dir`; `src/yards.rs` makes it and takes it away.
- `src/presets.rs`, `src/presets/claude.rs`, `src/presets/codex.rs`, `src/logins.rs` — Agent presets and pre-start GitHub login detection.
- `tests/` — Integration and escape tests.
- `packaging/` — Install/release scripts and AppArmor rule templates.
