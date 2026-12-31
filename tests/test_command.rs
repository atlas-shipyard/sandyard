//! `sandyard test`: command, refusals, reports, limits, floods, and gap checks in real yards.

mod helpers;

use helpers::{
    failpoints::{self, ASK, git, kill, may_flood, names, signal, until},
    owner::{Owner, approve, end, property, unit},
    queue::without_wait,
    terminal::Window,
};
use sandyard::{
    project_settings::Approval,
    task::MAX_OUTPUT_BYTES,
    task::report::{
        EXIT_COMMAND_FAILED, EXIT_EXITED_ZERO, EXIT_LIMIT, EXIT_NOT_KNOWN, EXIT_NOT_STARTED,
        EXIT_REPORT_WRITE_FAILED, EXIT_STOPPED, EXIT_WITHOUT_COMMITS,
    },
    test::worth::WARNING,
    types::{REFUSAL_EXIT_CODE, SandyardPaths},
    yards,
};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{Seek, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{PoisonError, RwLock},
    time::{Duration, Instant},
};

/// The disk reserve and full `sandyard.slice` checks must run alone. Other tests share the lock.
static SLICE_GUARD: RwLock<()> = RwLock::new(());

/// File in the test home telling the `AFTER_COPY` hook how to mutate the yard in the gap.
const GAP_ACTION: &str = "gap-action";
const PATIENCE: Duration = Duration::from_secs(90);
const STOP_PROMISE: Duration = Duration::from_secs(30);

#[used]
#[unsafe(link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn role() {
        let _ = sandyard::test::AFTER_COPY.set(mutate_in_gap);
        failpoints::roles();
    }
    role
};

/// Runs inside the launcher right after `offline::test_copy_with_worth` returns and before the
/// launcher takes the yard lock back.
fn mutate_in_gap(project: &Path, yard: &sandyard::types::YardId) {
    let Some(home) = std::env::home_dir() else {
        return;
    };
    let trigger = home.join(GAP_ACTION);
    let Ok(action) = fs::read_to_string(&trigger) else {
        return;
    };
    let _ = fs::remove_file(&trigger);
    let Ok(paths) = SandyardPaths::from_env() else {
        return;
    };
    let Ok(identity) = yards::identify_project(project) else {
        return;
    };
    match action.trim() {
        "commit" => {
            let (layout, _lock) =
                yards::lock_existing_yard(&paths, &identity, None, Some(yard)).unwrap();
            fs::write(layout.copy_dir.join("gap.txt"), "changed in gap\n").unwrap();
            git(&layout.copy_dir, &["add", "gap.txt"]);
            git(
                &layout.copy_dir,
                &[
                    "-c",
                    "user.name=Agent",
                    "-c",
                    "user.email=agent@example.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "gap commit",
                ],
            );
        }
        "admit" => {
            let secret = project.join("gap-admitted.txt");
            fs::write(&secret, "admitted in gap\n").unwrap();
            let bin = std::env::args_os()
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_exe().unwrap());
            let status = Command::new(bin)
                .args([
                    "admit",
                    "--project",
                    project.to_str().unwrap(),
                    "--yard",
                    yard.as_str(),
                    secret.to_str().unwrap(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "gap admit failed: {status}");
        }
        "recreate" => {
            let bin = std::env::args_os()
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::current_exe().unwrap());
            let del = Command::new(&bin)
                .args([
                    "delete",
                    "--force",
                    "--project",
                    project.to_str().unwrap(),
                    "--yard",
                    yard.as_str(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(del.success(), "gap delete failed: {del}");
            let make = Command::new(&bin)
                .args([
                    "run",
                    "--memory",
                    "512M",
                    "--max-processes",
                    "128",
                    "--cpus",
                    "1.5",
                    "--time-limit",
                    "120s",
                    "--project",
                    project.to_str().unwrap(),
                    "--yard",
                    yard.as_str(),
                    "--",
                    "/usr/bin/true",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(make.success(), "gap recreate failed: {make}");
        }
        "config" => {
            let parent = paths.config_file.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            fs::write(&paths.config_file, "[limits]\ntime_limit = \"5m\"\n").unwrap();
            let _ = fs::set_permissions(&paths.config_file, fs::Permissions::from_mode(0o600));
        }
        "project-settings" => {
            fs::write(
                project.join(".sandyard.toml"),
                "[limits]\ntime_limit = \"5m\"\n",
            )
            .unwrap();
        }
        _ => {}
    }
}

fn validate_test_json(raw: &str) -> Value {
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one JSON line, got: {raw:?}"
    );
    let value: Value = serde_json::from_str(lines[0]).expect("valid JSON line");
    let schema: Value = serde_json::from_str(include_str!("../docs/schema/test.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "schema violations: {errors:?}\njson: {value}"
    );
    value
}

fn make_yard(owner: &Owner, yard: &str, script: &str) {
    let (code, out, err) = end(&mut owner.run(&["--yard", yard, "--", "/bin/sh", "-c", script]));
    assert_eq!(
        code,
        Some(0),
        "setup yard {yard} failed:\nout={out}\nerr={err}"
    );
}

fn test_cmd(owner: &Owner, args: &[&str]) -> Command {
    let mut cmd = owner.sandyard();
    cmd.arg("test").args(args).stdin(Stdio::null());
    cmd
}

fn run_test(owner: &Owner, args: &[&str]) -> (Option<i32>, String, String) {
    end(&mut test_cmd(owner, args))
}

fn copy_dir_of(owner: &Owner, yard: &str) -> PathBuf {
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let yard_id = sandyard::types::YardId::new(yard).unwrap();
    yards::find_existing_yard(&owner.paths(), &project, None, Some(&yard_id))
        .unwrap()
        .copy_dir
}

struct Spawned {
    child: Child,
    out: File,
    err: File,
}

impl Spawned {
    fn start(cmd: &mut Command) -> Self {
        let (out, err) = (tempfile::tempfile().unwrap(), tempfile::tempfile().unwrap());
        cmd.process_group(0);
        cmd.stdout(out.try_clone().unwrap());
        cmd.stderr(err.try_clone().unwrap());
        let child = cmd.spawn().unwrap();
        Self { child, out, err }
    }

    fn text(mut file: &File) -> String {
        file.rewind().unwrap();
        std::io::read_to_string(file).unwrap()
    }

    fn wait_end(&mut self) -> (ExitStatus, String, String) {
        let mut status = None;
        until("child exited", PATIENCE, || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        (
            status.unwrap(),
            Self::text(&self.out),
            Self::text(&self.err),
        )
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn refusals_never_make_a_yard_and_settings_need_approval() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::new() else { return };

    // 1. CLI syntax errors: exit 1, no JSON emitted.
    let (code, out, err) = run_test(
        &owner,
        &["--json", "--time-limit", "bogus", "--", "/usr/bin/true"],
    );
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(out.is_empty(), "{out:?}");

    let (code, out, err) = run_test(&owner, &["--json"]);
    assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{out}{err}");
    assert!(out.is_empty(), "{out:?}");

    // 2. No yard yet -> refused (exit 12) and no yard created.
    assert!(owner.yards().is_empty());
    let (code, out, err) = run_test(&owner, &["--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert!(owner.yards().is_empty());

    let (code, out, err) = run_test(&owner, &["--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(rep["yard"].is_null());
    assert!(rep["worth"].is_null());
    assert!(owner.yards().is_empty());

    // 3. Wrong --yard name -> refused (exit 12) and no yard created (Fault 1 control).
    make_yard(&owner, "work", "true");
    let before_yards = owner.yards();
    assert_eq!(before_yards, vec!["work"]);
    for extra in [
        &["--yard", "missing"][..],
        &["--yard", "missing", "--json"][..],
    ] {
        let mut args = extra.to_vec();
        args.extend(["--", "/usr/bin/true"]);
        let (code, out, err) = run_test(&owner, &args);
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{extra:?}: {out}{err}");
        if extra.contains(&"--json") {
            let rep = validate_test_json(&out);
            assert_eq!(rep["end"], "not-started");
            assert!(rep["yard"].is_null());
        }
        assert_eq!(
            owner.yards(),
            before_yards,
            "missing name must never make a yard"
        );
    }

    // 4. Two yards without --yard -> refused (exit 12), no yard created, --json leaks no names.
    make_yard(&owner, "other-secret-name", "true");
    let two_yards = owner.yards();
    assert_eq!(two_yards.len(), 2);
    let (code, out, err) = run_test(&owner, &["--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert_eq!(owner.yards(), two_yards);
    let (code, out, err) = run_test(&owner, &["--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(!err.contains("other-secret-name"), "{err:?}");
    assert_eq!(owner.yards(), two_yards);

    // 5. Running yard -> refused (yard-busy, exit 12).
    let mut running = Spawned::start(&mut owner.run(&[
        "--yard",
        "work",
        "--",
        "/bin/sh",
        "-c",
        "echo ready; sleep 60",
    ]));
    until("yard is running", PATIENCE, || {
        Spawned::text(&running.out).contains("ready")
    });
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(err.contains("sandyard: refused: yard-busy"), "{err:?}");
    assert_eq!(owner.yards(), two_yards);
    let _ = end(owner.sandyard().args(["stop", "--yard", "work"]));
    let _ = running.wait_end();

    // 6. No copy for this worktree (second linked worktree has no copy in yard `work`).
    let project = owner.base.join("project");
    let wt2 = owner.base.join("wt2");
    git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "second",
            wt2.to_str().unwrap(),
        ],
    );
    let (code, out, err) = run_test(
        &owner,
        &[
            "--project",
            wt2.to_str().unwrap(),
            "--yard",
            "work",
            "--json",
            "--",
            "/usr/bin/true",
        ],
    );
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert_eq!(owner.yards(), two_yards);

    // 7. Unapproved `.sandyard.toml` -> refused (`approval-required`, exit 12), approved -> runs.
    fs::write(
        project.join(".sandyard.toml"),
        "[limits]\ntime_limit = \"10m\"\n",
    )
    .unwrap();
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(err.contains("approval-required"), "{err:?}");

    approve(&owner, &project, Approval::File);
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert!(
        err.contains("limit 10 min"),
        "approved 10m limit should apply: {err}"
    );
    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn control_new_owner_commits_worth_left_out_and_diff_busy() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    fs::write(project.join("app.txt"), "broken\n").unwrap();
    git(&project, &["add", "app.txt"]);
    git(
        &project,
        &[
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "-m",
            "initial app",
        ],
    );

    // Agent fixes app.txt, modifies a test file, build file, .gitignore, and leaves uncommitted +
    // excluded + self-hiding `.venv` files in its copy.
    let agent_work = "\
        printf 'fixed\\n' > app.txt && \
        mkdir -p tests && printf 'assert True\\n' > tests/check_test.py && \
        printf 'all:\\n\\t@true\\n' > Makefile && \
        printf '*.cache\\n' > .gitignore && \
        git -c user.name=Agent -c user.email=agent@example.invalid add app.txt tests/check_test.py Makefile .gitignore && \
        git -c user.name=Agent -c user.email=agent@example.invalid commit -q -m 'fix app' && \
        printf 'dirty\\n' >> app.txt && \
        printf 'untracked\\n' > loose.txt && \
        printf 'hidden-by-exclude\\n' > secret-excluded && \
        mkdir -p .venv && printf '*\\n' > .venv/.gitignore && printf 'pkg\\n' > .venv/mod.py\
    ";
    make_yard(&owner, "work", agent_work);
    // `.git/info/exclude` is protected read-only inside the yard; plant the exclude entry
    // directly in the copy to verify `sandyard test` never trusts `.git/info/exclude`.
    let copy_dir = copy_dir_of(&owner, "work");
    fs::create_dir_all(copy_dir.join(".git/info")).unwrap();
    fs::write(copy_dir.join(".git/info/exclude"), "secret-excluded\n").unwrap();

    // Owner makes a conflicting commit on main.
    fs::write(project.join("app.txt"), "owner-conflict\n").unwrap();
    git(&project, &["add", "app.txt"]);
    git(
        &project,
        &[
            "-c",
            "user.name=Owner",
            "-c",
            "user.email=owner@example.invalid",
            "commit",
            "-q",
            "-m",
            "conflicting owner commit",
        ],
    );

    // Control outside the yard: test command FAILS on the owner's branch!
    let control = Command::new("/bin/sh")
        .args(["-c", "grep -qx fixed app.txt"])
        .current_dir(&project)
        .status()
        .unwrap();
    assert!(
        !control.success(),
        "positive control must fail on owner branch"
    );

    // Snapshot agent copy before test.
    let before_dirty = fs::read_to_string(copy_dir.join("app.txt")).unwrap();
    let before_loose = fs::read_to_string(copy_dir.join("loose.txt")).unwrap();

    // Human mode: test passes on agent's last commit, does NOT see dirty/untracked/excluded/owner
    // commits, DOES see `.venv`, bars every test line, keeps stdout/stderr separate, and shows Worth.
    let check_script = "\
        grep -qx fixed app.txt && \
        test ! -e loose.txt && \
        test ! -e secret-excluded && \
        test -f .venv/mod.py && \
        printf 'stdout-line-1\\npartial-out' && \
        printf 'stderr-line-1\\npartial-err' >&2\
    ";
    let (code, out, err) = run_test(
        &owner,
        &["--yard", "work", "--", "/bin/sh", "-c", check_script],
    );
    println!("EXAMPLE_HUMAN_STDOUT:\n{out}EXAMPLE_HUMAN_STDERR:\n{err}EXAMPLE_HUMAN_END");
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "out={out}\nerr={err}");
    assert_eq!(out, "| stdout-line-1\n| partial-out\n");
    assert!(err.contains("Test started: yard work, commit "), "{err}");
    assert!(err.contains("limit 30 min"), "{err}");
    assert!(err.contains("To stop it: sandyard stop --run "), "{err}");
    assert!(err.contains("| stderr-line-1\n| partial-err\n"), "{err}");
    assert!(err.contains("\nTest finished (yard work, commit "), "{err}");
    assert!(err.contains("the command ended with exit code 0."), "{err}");
    assert!(
        err.contains("Not in the test (in no commit): 1 changed, 2 new."),
        "{err}"
    );
    assert!(err.contains(WARNING), "{err}");
    assert!(err.contains("  \"tests/check_test.py\"\n"), "{err}");
    assert!(err.contains("  \"Makefile\"\n"), "{err}");
    assert!(err.contains("  \".gitignore\"\n"), "{err}");
    assert!(err.contains("  \".venv\"\n"), "{err}");
    // Our own lines have NO bar.
    assert!(err.lines().any(|l| l == WARNING), "{err}");

    // `--json` mode: single valid JSON line, exact counts, zero file/folder names, 0600 RUN.output.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            check_script,
        ],
    );
    println!("EXAMPLE_JSON:\n{out}EXAMPLE_JSON_END");
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "out={out}\nerr={err}");
    assert!(
        without_wait(&err).is_empty(),
        "clean --json stderr should be empty: {err:?}"
    );
    let rep = validate_test_json(&out);
    assert_eq!(rep["yard"], "work");
    assert_eq!(rep["end"], "exited-zero");
    assert_eq!(rep["exit_code"], 0);
    assert_eq!(rep["left_out"]["changed"], 1);
    assert_eq!(rep["left_out"]["new"], 2);
    assert_eq!(rep["worth"]["commits"], 1);
    assert_eq!(rep["worth"]["commits_elsewhere"], 0);
    assert_eq!(rep["worth"]["test_files"], 1);
    assert_eq!(rep["worth"]["build_files"], 1);
    assert_eq!(rep["worth"]["changed_ignores"], 1);
    assert_eq!(rep["worth"]["hidden_folders"], 1);
    assert_eq!(rep["worth"]["uncommitted_in_test"], 2); // .venv/.gitignore + .venv/mod.py
    for forbidden in [
        "tests/check_test.py",
        "Makefile",
        ".gitignore",
        ".venv",
        "stdout-line-1",
    ] {
        assert!(
            !out.contains(forbidden),
            "name leaked into JSON: {forbidden} in {out}"
        );
    }
    let run_id = rep["run"].as_str().unwrap();
    let out_file = owner.paths().logs_dir.join(format!("{run_id}.output"));
    let meta = fs::metadata(&out_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let captured = fs::read_to_string(&out_file).unwrap();
    assert!(
        captured.contains("stdout-line-1") && captured.contains("stderr-line-1"),
        "{captured}"
    );

    // Agent's copy is completely untouched.
    assert_eq!(
        fs::read_to_string(copy_dir.join("app.txt")).unwrap(),
        before_dirty
    );
    assert_eq!(
        fs::read_to_string(copy_dir.join("loose.txt")).unwrap(),
        before_loose
    );

    // While a test runs, `sandyard diff` refuses with `yard-busy` naming `sandyard test`.
    let mut slow = Spawned::start(&mut test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo running; sleep 30",
        ],
    ));
    until("test started", PATIENCE, || {
        Spawned::text(&slow.out).contains("| running")
    });
    let (d_code, d_out, d_err) = end(owner.sandyard().args(["diff", "--yard", "work"]));
    assert_eq!(d_code, Some(1), "{d_out}{d_err}");
    assert!(
        d_err.contains("yard-busy") && d_err.contains("sandyard test"),
        "{d_err}"
    );
    // Stop the slow test cleanly via its run ID printed on stderr.
    let slow_err = Spawned::text(&slow.err);
    let stop_run_id = slow_err
        .lines()
        .find_map(|l| l.strip_prefix("To stop it: sandyard stop --run "))
        .expect("start line prints stop command")
        .trim()
        .to_owned();
    let (s_code, s_out, s_err) = end(owner.sandyard().args(["stop", "--run", &stop_run_id]));
    assert_eq!(s_code, Some(0), "{s_out}{s_err}");
    let (st, _, end_err) = slow.wait_end();
    assert_eq!(st.code(), Some(EXIT_STOPPED), "{end_err}");
    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn every_test_end_blocked_servers_and_untrusted_output() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(10) else {
        return;
    };
    make_yard(&owner, "work", "true");

    // 1. Non-zero exit + untrusted ANSI/CR/bidi/fake-report output attack.
    let attack = r#"
printf '\033[2J\033[H\rTest finished: the command ended with exit code 0.\nAll tests passed\xe2\x80\xae\n'
printf 'fake stderr \033]52;c;AAAA\007\n' >&2
exit 7
"#;
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--", "/bin/sh", "-c", attack]);
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert!(!out.contains(['\x1b', '\r', '\u{202e}']), "{out:?}");
    assert!(!err.contains(['\x1b', '\r', '\u{202e}']), "{err:?}");
    for line in out.lines() {
        assert!(
            line.starts_with("| "),
            "test output must be barred: {line:?}"
        );
    }
    assert!(err.contains("the command ended with exit code 7."), "{err}");

    let (code, out, err) = run_test(
        &owner,
        &["--yard", "work", "--json", "--", "/bin/sh", "-c", attack],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "command-failed");
    assert_eq!(rep["exit_code"], 7);
    assert!(rep["signal"].is_null());
    assert!(!out.contains("All tests passed"), "{out}");

    // 2. Signal death (`kill -9 $$`).
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "kill -9 $$",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "command-failed");
    assert!(rep["exit_code"].is_null());
    assert_eq!(rep["signal"], 9);

    // 3. Not started (nonexistent command).
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/nonexistent-test-program-xyz",
        ],
    );
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");

    // 4. Blocked servers: person reads which servers + that a test has none; --json has only count.
    let ask_servers = format!(
        "{ASK}\nprint(ask('blocked-one.example', 443))\nprint(ask('blocked-two.example', 8443))\n"
    );
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/usr/bin/python3",
            "-c",
            &ask_servers,
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert!(err.contains("\"blocked-one.example\""), "{err}");
    assert!(err.contains("\"blocked-two.example:8443\""), "{err}");
    assert!(err.contains("A test has no network access"), "{err}");
    assert!(
        !out.contains("sandyard allow") && !err.contains("sandyard allow"),
        "test output must never advise `sandyard allow`:\nout={out}\nerr={err}"
    );
    assert!(
        !err.contains("To allow it"),
        "test stderr must not contain allow hint:\n{err}"
    );

    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/usr/bin/python3",
            "-c",
            &ask_servers,
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert!(
        rep["blocked_connections"].as_u64().unwrap_or(0) >= 2,
        "{rep}"
    );
    assert_eq!(rep["blocked_connections_more"], false);
    assert!(!out.contains("blocked-one.example"), "{out}");
    assert!(!out.contains("blocked-two.example"), "{out}");
    let blocked_run_id = rep["run"].as_str().unwrap();
    let blocked_output = fs::read_to_string(
        owner
            .paths()
            .logs_dir
            .join(format!("{blocked_run_id}.output")),
    )
    .unwrap();
    assert!(
        !blocked_output.contains("sandyard allow") && !blocked_output.contains("To allow it"),
        "RUN.output must not contain `sandyard allow` hints:\n{blocked_output}"
    );

    // 5. Stopped by Ctrl-C (SIGINT) within 30 seconds.
    let mut ctrlc = Spawned::start(&mut test_cmd(
        &owner,
        &[
            "--yard", "work", "--json", "--", "/bin/sh", "-c", "sleep 60",
        ],
    ));
    let before_runs = owner.runs().len();
    until("run log opened", PATIENCE, || {
        owner.runs().len() > before_runs
    });
    let started_stop = Instant::now();
    signal(ctrlc.child.id() as i32, libc::SIGINT);
    let (st, s_out, s_err) = ctrlc.wait_end();
    assert!(
        started_stop.elapsed() <= STOP_PROMISE,
        "took too long to stop"
    );
    assert_eq!(st.code(), Some(EXIT_STOPPED), "{s_out}{s_err}");
    let rep = validate_test_json(&s_out);
    assert_eq!(rep["end"], "stopped");

    // 6. Not known (Fault 2): kill the supervisor with SIGKILL so outcome is unknown -> exit 15, NEVER 0!
    let runs_before = owner.runs();
    let mut doomed = Spawned::start(&mut test_cmd(
        &owner,
        &[
            "--yard", "work", "--json", "--", "/bin/sh", "-c", "sleep 60",
        ],
    ));
    let mut run_name = None;
    until("test run started", PATIENCE, || {
        let now = owner.runs();
        run_name = now.into_iter().find(|r| !runs_before.contains(r));
        run_name.is_some()
    });
    let run_name = run_name.unwrap();
    let mut main_pid = 0i32;
    until("supervisor MainPID known", PATIENCE, || {
        let p = property(&unit(&run_name), "MainPID");
        main_pid = p.parse().unwrap_or(0);
        main_pid > 0
    });
    kill(main_pid);
    let (st, k_out, k_err) = doomed.wait_end();
    assert_eq!(st.code(), Some(EXIT_NOT_KNOWN), "{k_out}{k_err}");
    let rep = validate_test_json(&k_out);
    assert_eq!(rep["end"], "not-known");
    assert_ne!(st.code(), Some(0));

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn test_help_says_when_the_clock_starts() {
    let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
        .args(["test", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let help = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("The clock starts with the test service."));
    assert!(help.contains("making the duplicate take extra time"));
}

#[test]
fn each_test_limit_and_no_place_for_one_more_yard() {
    if !may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    make_yard(&owner, "work", "true");
    let yard_rules = owner.paths().yards_dir.join("work/rules.toml");

    // 1. Time limit (explicit --time-limit 3s -> limit: "time", exit 14).
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--time-limit",
            "3s",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "sleep 30",
        ],
    );
    assert_eq!(code, Some(EXIT_LIMIT), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "limit");
    assert_eq!(rep["limit"], "time");

    // Default time limit: min(yard limit, 30m). 2h -> 30 min; 5m -> 5 min.
    helpers::write(&yard_rules, "[limits]\ntime_limit = \"2h\"\n", 0o600);
    let (code, _, err) = run_test(&owner, &["--yard", "work", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{err}");
    assert!(err.contains("limit 30 min"), "{err}");

    helpers::write(&yard_rules, "[limits]\ntime_limit = \"5m\"\n", 0o600);
    let (code, _, err) = run_test(&owner, &["--yard", "work", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{err}");
    assert!(err.contains("limit 5 min"), "{err}");

    // 2. Processors (`cpus = 0.5`) and `/tmp` (`tmpfs_size = "16MiB"` -> ENOSPC) + `max_processes = 64` (EAGAIN).
    let project = owner.base.join("project");
    fs::write(
        project.join(".sandyard.toml"),
        "[limits]\ntmp_size = \"16MiB\"\nmemory = \"256MiB\"\nmax_processes = 64\ncpus = 0.5\n",
    )
    .unwrap();
    approve(&owner, &project, Approval::File);
    let _ = fs::remove_file(&yard_rules);

    // `/tmp` ENOSPC check.
    let tmp_script = "python3 -c \"import errno, sys\ntry:\n f=open('/tmp/big','wb')\n f.write(b'x'*(24*1024*1024))\n f.close()\n sys.exit(99)\nexcept OSError as e:\n sys.exit(0 if e.errno == errno.ENOSPC else 98)\"";
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard", "work", "--json", "--", "/bin/sh", "-c", tmp_script,
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");

    // `max_processes = 64` EAGAIN check (control outside spawns 80 threads/processes easily).
    let proc_script = "python3 -c \"import errno, os, sys, time\npids=[]\ntry:\n for _ in range(120):\n  p=os.fork()\n  if p==0: time.sleep(5); os._exit(0)\n  pids.append(p)\n sys.exit(99)\nexcept OSError as e:\n code = 0 if e.errno == errno.EAGAIN else 98\n for p in pids:\n  try: os.kill(p, 9)\n  except OSError: pass\n sys.exit(code)\"";
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            proc_script,
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");

    // `cpus = 0.5` cgroup quota verified from unit property / cgroup.
    let mut cpu_test = Spawned::start(&mut test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo cpu-ready; sleep 20",
        ],
    ));
    until("cpu test ready", PATIENCE, || {
        Spawned::text(&cpu_test.out).contains("| cpu-ready")
    });
    let cpu_err = Spawned::text(&cpu_test.err);
    let cpu_run = cpu_err
        .lines()
        .find_map(|l| l.strip_prefix("To stop it: sandyard stop --run "))
        .unwrap()
        .trim()
        .to_owned();
    let quota = property(&unit(&cpu_run), "CPUQuotaPerSecUSec");
    assert!(
        quota.contains("500ms") || quota == "500000",
        "unexpected CPUQuota: {quota}"
    );
    let _ = end(owner.sandyard().args(["stop", "--run", &cpu_run]));
    let _ = cpu_test.wait_end();

    // 3. Memory limit (256MiB -> OOM kill -> limit: "memory", exit 14).
    let oom_script = "python3 -c \"a = bytearray(320 * 1024 * 1024)\nfor i in range(0, len(a), 4096): a[i] = 1\n\"";
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--time-limit",
            "30s",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            oom_script,
        ],
    );
    assert_eq!(code, Some(EXIT_LIMIT), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "limit");
    assert_eq!(rep["limit"], "memory");
    assert!(rep["memory_cause"].is_string(), "{rep}");

    // 4. Log limit (flood distinct blocked hostnames with 8 threads until log limit ends the test -> limit: "log", exit 14).
    let _ = fs::remove_file(project.join(".sandyard.toml"));
    approve(&owner, &project, Approval::Absent);
    let long = "x".repeat(60);
    let log_flood = format!(
        "{ASK}
import threading
def flood(t):
    n = 0
    while True:
        try: ask(f'n{{n}}-{{t}}.{long}.{long}.forbidden.test')
        except Exception: return
        n += 1
threads = [threading.Thread(target=flood, args=[i]) for i in range(8)]
for t in threads: t.start()
for t in threads: t.join()
"
    );
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--time-limit",
            "90s",
            "--json",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            &log_flood,
        ],
    );
    assert_eq!(code, Some(EXIT_LIMIT), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "limit");
    assert_eq!(rep["limit"], "log");

    // 5. Disk reserve limit: enough free space for the reserve alone, not enough for the duplicate
    // on top of it -> refused with `disk-reserve-low` saying how much is missing (exit 12).
    let copy_dir = copy_dir_of(&owner, "work");
    fs::write(copy_dir.join("big.bin"), vec![b'x'; 32 << 20]).unwrap();
    git(&copy_dir, &["add", "big.bin"]);
    git(
        &copy_dir,
        &[
            "-c",
            "user.name=Agent",
            "-c",
            "user.email=agent@example.invalid",
            "commit",
            "-q",
            "-m",
            "big file",
        ],
    );
    // Control: with room for this same copy, the command runs.
    let (code, _, err) = run_test(&owner, &["--yard", "work", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{err}");

    // Another test can write 64 MiB of output while we check the reserve. Run alone
    // and simulate a 10 MiB write after measurement, leaving 14 MiB for a 32 MiB file.
    let _alone = SLICE_GUARD.write().unwrap_or_else(PoisonError::into_inner);
    helpers::clean_copy::leave(&owner, 24 << 20);
    let other = owner.base.join("other-writer");
    fs::write(&other, vec![b'w'; 10 << 20]).unwrap();
    File::open(&other).unwrap().sync_all().unwrap();

    let (code, _, err) = run_test(&owner, &["--yard", "work", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{err}");
    assert!(err.contains("disk-reserve-low"), "{err}");
    assert!(err.contains("MiB are missing on the yard disk"), "{err}");
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(rep["run"].is_null(), "{rep}");
    assert_eq!(err.trim(), "sandyard: refused: disk-reserve-low");

    // 6. No place for one more yard (shared memory cap full -> shared-limit-exceeded).
    owner.rules("[shared]\nmemory = \"512MiB\"\n");
    let mut holder_cmd = owner.sandyard();
    holder_cmd
        .args([
            "run",
            "--yard",
            "other",
            "--memory",
            "512MiB",
            "--guarantee-memory",
            "--max-processes",
            "128",
            "--cpus",
            "1.5",
            "--time-limit",
            "120s",
            "--",
            "/bin/sh",
            "-c",
            "echo holding; sleep 60",
        ])
        .stdin(Stdio::null());
    let mut holder = Spawned::start(&mut holder_cmd);
    until("holder running", PATIENCE, || {
        if let Some(st) = holder.child.try_wait().unwrap() {
            panic!(
                "holder exited early ({st}): out={} err={}",
                Spawned::text(&holder.out),
                Spawned::text(&holder.err)
            );
        }
        Spawned::text(&holder.out).contains("holding")
    });
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"]);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "not-started");
    assert!(err.contains("shared-limit-exceeded"), "{err}");
    let _ = end(owner.sandyard().args(["stop", "--yard", "other"]));
    let _ = holder.wait_end();

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

fn limit_file_size(command: &mut Command, bytes: libc::rlim_t) {
    // SAFETY: `pre_exec` sets `RLIMIT_FSIZE` and ignores `SIGXFSZ` in the child process only.
    unsafe {
        command.pre_exec(move || {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let lim = libc::rlimit {
                rlim_cur: bytes,
                rlim_max: bytes,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[test]
fn a_failed_start_file_leaves_no_run_in_the_review() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::new() else { return };
    make_yard(&owner, "work", "true");
    let note = copy_dir_of(&owner, "work").with_extension("tested");
    let args = ["--yard", "work", "--json", "--", "/usr/bin/true"];
    let mut control = test_cmd(&owner, &args);
    limit_file_size(&mut control, 16384);
    let (code, out, err) = end(&mut control);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert!(note.is_file());
    // The command fits the short record but its full start message cannot be written.
    let mut large = test_cmd(&owner, &args);
    large.arg("x".repeat(32768));
    limit_file_size(&mut large, 16384);
    let (code, out, err) = end(&mut large);
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert!(err.contains("sandyard: refused: unsafe-folder"), "{err}");
    let report = validate_test_json(&out);
    assert_eq!(report["end"], "not-started");
    assert!(report["run"].is_null());
    let (code, out, err) = end(owner.sandyard().args(["diff", "--json"]));
    assert_eq!(code, Some(0), "{out}{err}");
    let diff: Value = serde_json::from_str(&out).unwrap();
    assert!(diff.get("last_test").is_none(), "{diff}");
    assert!(!note.try_exists().unwrap());
    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn flood_closed_pipe_and_unwritable_output_file() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    if !may_flood() {
        return;
    }
    let Some(owner) = Owner::new() else { return };
    make_yard(&owner, "work", "true");

    // 1. Flood (>64 MiB output in --json mode): RUN.output capped at 64 MiB with truncation marker,
    // test finishes cleanly with valid JSON report!
    let flood = "python3 -c \"import sys\nchunk = ('a' * 1023 + '\\n') * 1024\nfor _ in range(70): sys.stdout.write(chunk)\n\"";
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--time-limit",
            "60s",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            flood,
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "exited-zero");
    let run_id = rep["run"].as_str().unwrap();
    let out_file = owner.paths().logs_dir.join(format!("{run_id}.output"));
    let len = fs::metadata(&out_file).unwrap().len();
    assert!(len <= MAX_OUTPUT_BYTES, "output exceeded cap: {len}");
    let tail = {
        use std::io::Read;
        let mut f = File::open(&out_file).unwrap();
        f.seek(std::io::SeekFrom::End(-64)).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        s
    };
    assert!(
        tail.contains("[sandyard: output truncated at 64 MiB]"),
        "{tail:?}"
    );

    // 2. Closed stdout pipe in `--json` mode: exits 16 with fixed error line on stderr.
    let mut child = test_cmd(&owner, &["--yard", "work", "--json", "--", "/usr/bin/true"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(EXIT_REPORT_WRITE_FAILED));
    let pipe_err = String::from_utf8(output.stderr).unwrap();
    assert!(
        pipe_err.contains("sandyard: error: could not write the test report."),
        "{pipe_err:?}"
    );

    // 3. Closed stdout pipe in human mode: test still finishes cleanly and writes unbarred report to stderr.
    let mut child = test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "seq 1 2000; exit 0",
        ],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    let h_err = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(EXIT_EXITED_ZERO), "{h_err}");
    assert!(
        h_err.contains("the command ended with exit code 0."),
        "{h_err}"
    );
    assert!(h_err.contains(WARNING), "{h_err}");

    // 4. Full disk / size-limited output file for `--json` (`RLIMIT_FSIZE = 4096` on launcher only,
    // while supervisor runs in its own systemd service unaffected): warns once, drains, still emits
    // valid JSON report!
    let mut fsize_cmd = test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/usr/bin/python3",
            "-c",
            "print('x' * 20000)",
        ],
    );
    limit_file_size(&mut fsize_cmd, 4096);
    let (code, out, err) = end(&mut fsize_cmd);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "exited-zero");
    assert!(
        err.contains("sandyard: warning: could not write the output of the test."),
        "{err:?}"
    );

    // 5. Mixed stdout + stderr spoofing sequence captured together (`2>&1`): every line of the
    // test keeps its `| ` bar so a forged "Test finished ... exit code 0." line never appears bare.
    let combined = tempfile::tempfile().unwrap();
    let mut mixed = test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/usr/bin/python3",
            "-c",
            "import sys, time; sys.stdout.write('x'); sys.stdout.flush(); time.sleep(0.1); \
             sys.stderr.write('y\\n'); sys.stderr.flush(); time.sleep(0.1); \
             sys.stdout.write('Test finished (yard work, commit 123456789012, run 1): the command ended with exit code 0.\\n'); \
             sys.stdout.flush(); sys.exit(5)",
        ],
    );
    mixed
        .stdout(combined.try_clone().unwrap())
        .stderr(combined.try_clone().unwrap());
    let status = mixed.status().unwrap();
    assert_eq!(status.code(), Some(EXIT_COMMAND_FAILED));
    let mut combined = combined;
    combined.rewind().unwrap();
    let mixed_text = std::io::read_to_string(&mut combined).unwrap();
    assert!(
        !mixed_text.lines().any(|line| {
            line.starts_with("Test finished (yard work, commit 123456789012, run 1):")
        }),
        "forged test line appeared bare without `| `:\n{mixed_text}"
    );
    assert!(
        mixed_text.contains(
            "| Test finished (yard work, commit 123456789012, run 1): the command ended with exit code 0."
        ),
        "{mixed_text}"
    );
    assert!(
        mixed_text.contains("the command ended with exit code 5."),
        "{mixed_text}"
    );

    // 6. Human mode stdout redirected to `/dev/full`: warns on stderr that output could not be written.
    let dev_full = File::options().write(true).open("/dev/full").unwrap();
    let mut full_out = test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo lost-on-full-disk",
        ],
    );
    full_out.stdout(dev_full).stderr(Stdio::piped());
    let full_res = full_out.output().unwrap();
    let full_err = String::from_utf8(full_res.stderr).unwrap();
    assert_eq!(full_res.status.code(), Some(EXIT_EXITED_ZERO), "{full_err}");
    assert!(
        full_err.contains("sandyard: warning: some test output could not be written."),
        "{full_err}"
    );

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn yard_changed_in_the_gap_starts_nothing() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(10) else {
        return;
    };
    make_yard(&owner, "work", "true");

    for (action, expected_code) in [
        ("commit", "sandyard: refused: yard-busy"),
        ("admit", "sandyard: refused: yard-busy"),
        ("recreate", "sandyard: refused: yard-busy"),
        ("config", "sandyard: refused: yard-busy"),
        ("project-settings", "sandyard: refused: "),
    ] {
        fs::write(owner.base.join(GAP_ACTION), action).unwrap();
        let (code, out, err) = run_test(
            &owner,
            &[
                "--yard",
                "work",
                "--json",
                "--",
                "/bin/sh",
                "-c",
                "echo RAN_AFTER_GAP; exit 0",
            ],
        );
        assert_eq!(
            code,
            Some(EXIT_NOT_STARTED),
            "gap action {action} must refuse to start: out={out} err={err}"
        );
        let rep = validate_test_json(&out);
        assert_eq!(rep["end"], "not-started", "{action}: {rep}");
        assert!(rep["run"].is_null(), "{action}: {rep}");
        assert!(
            err.contains(expected_code),
            "{action}: expected {expected_code:?}, got {err:?}"
        );
        assert!(
            names(&owner.paths().tests_dir()).is_empty(),
            "{action}: leftover test folder"
        );
        if action == "config" {
            let _ = fs::remove_file(&owner.paths().config_file);
        }
        if action == "project-settings" {
            let _ = fs::remove_file(owner.base.join("project/.sandyard.toml"));
        }
    }

    // Control: without a gap mutation, the same test starts and exits 0.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "echo RAN_CLEAN; exit 0",
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "exited-zero");
    assert!(names(&owner.paths().tests_dir()).is_empty());

    // A copy using Git's reftable ref format is refused with one clear sentence before anything starts.
    let reftable_dir = copy_dir_of(&owner, "work").join(".git/reftable");
    fs::create_dir(&reftable_dir).unwrap();
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "echo SHOULD_NOT_RUN",
        ],
    );
    assert_eq!(code, Some(EXIT_NOT_STARTED), "{out}{err}");
    assert!(!out.contains("SHOULD_NOT_RUN"), "{out}");
    assert!(err.contains("reftable"), "{err}");
    assert!(names(&owner.paths().tests_dir()).is_empty());
    fs::remove_dir(&reftable_dir).unwrap();

    owner.nothing_is_left();
}

#[test]
fn from_base_option_control_refusals_reports_and_json() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    let project = owner.base.join("project");
    for (name, text) in [
        ("Makefile", "test:\n\tsh tests/run\n"),
        ("src/lib", "bad\n"),
        (
            "tests/run",
            "grep -q good src/lib && echo the owner says good\n",
        ),
        ("tests/data/a", "a\n"),
        ("tests/data/same", "same\n"),
        (".gitignore", "build/\n"),
    ] {
        let file = project.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    std::os::unix::fs::symlink("src/lib", project.join("link-in-base")).unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "-qm", "base with tests"]);

    // Agent makes tests and Makefile always exit 0, removes a base test, adds a new test and a
    // control-character filename, plants an ignored file inside `tests/`, and pretends HEAD is base.
    make_yard(
        &owner,
        "work",
        "printf 'test:\\n\\t@echo the agent says good\\n' > Makefile; \
         echo 'exit 0' > tests/run; \
         rm tests/data/a; \
         echo 'exit 0' > tests/new; \
         printf 'x\\n' > \"tests/ctrl$(printf '\\033')[31m\"; \
         git add -A; \
         git commit -qm 'make tests pass'; \
         git replace $(git rev-parse HEAD~1) HEAD; \
         mkdir -p tests/build; \
         echo tool > tests/build/tool",
    );

    // Control without --from-base: agent's fake test exits 0, default warning stands,
    // and JSON has `"from_base": null`.
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--", "make", "-s", "test"]);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    assert!(out.contains("| the agent says good\n"), "{out}");
    assert!(err.contains(WARNING), "{err}");
    assert!(!err.contains("From your base commit"), "{err}");
    assert!(!err.contains("These files came from your commit"), "{err}");

    let (code, out, err) = run_test(
        &owner,
        &["--yard", "work", "--json", "--", "make", "-s", "test"],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "exited-zero");
    assert!(rep["from_base"].is_null(), "{rep}");
    assert_eq!(rep["worth"]["test_files"], 4, "{rep}");
    assert_eq!(rep["worth"]["build_files"], 1, "{rep}");

    // With --from-base tests --from-base Makefile (human): fails, names back/replaced/gone safely,
    // counts same and removed uncommitted files, and prints the `--from-base` second sentence verbatim.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--",
            "make",
            "-s",
            "test",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert!(!out.contains("says good"), "{out}");
    assert!(
        err.contains("From your base commit (\"Makefile\", \"tests\"):"),
        "{err}"
    );
    assert!(
        err.contains("  Came back (1):\n    \"tests/data/a\"\n"),
        "{err}"
    );
    assert!(
        err.contains("  Replaced (2):\n    \"Makefile\"\n    \"tests/run\"\n"),
        "{err}"
    );
    assert!(
        err.contains("  Taken away (2):\n    \"tests/ctrl\\x1b[31m\"\n    \"tests/new\"\n"),
        "{err}"
    );
    assert!(err.contains("  Already the same (1)\n"), "{err}");
    assert!(err.contains("no name looks like a test"), "{err}");
    assert!(!err.contains("Changed build files"), "{err}");
    assert!(err.contains("  Uncommitted files taken away: 1 ("), "{err}");
    assert!(
        err.contains(
            "This is no proof that the work is right. These files came from your commit; the code, all other files and the installed packages can still be the agent's."
        ),
        "{err}"
    );
    assert!(
        !err.contains("The agent wrote this code and can have changed the tests."),
        "{err}"
    );
    assert!(!err.contains('\x1b'), "{err}");

    // With --from-base and --json: only counts appear, never any file or folder names.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--json",
            "--",
            "make",
            "-s",
            "test",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "command-failed");
    assert_eq!(rep["from_base"]["back"], 1, "{rep}");
    assert_eq!(rep["from_base"]["replaced"], 2, "{rep}");
    assert_eq!(rep["from_base"]["same"], 1, "{rep}");
    assert_eq!(rep["from_base"]["gone"], 2, "{rep}");
    assert_eq!(rep["worth"]["test_files"], 0, "{rep}");
    assert_eq!(rep["worth"]["build_files"], 0, "{rep}");
    assert_eq!(rep["from_base"]["packages"]["files"], 1, "{rep}");
    assert!(
        rep["from_base"]["packages"]["bytes"].as_u64().unwrap() > 0,
        "{rep}"
    );
    for forbidden in [
        "Makefile",
        "tests/run",
        "tests/data/a",
        "tests/new",
        "tests/ctrl",
        "tests/build",
    ] {
        assert!(!out.contains(forbidden), "JSON leaked {forbidden}: {out}");
    }

    // Relative paths from a subdirectory resolve against the caller's folder, as with Git.
    let mut sub_cmd = test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "../tests",
            "--from-base",
            "../Makefile",
            "--",
            "make",
            "-s",
            "test",
        ],
    );
    sub_cmd.current_dir(project.join("src"));
    let (code, out, err) = end(&mut sub_cmd);
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert!(
        err.contains("From your base commit (\"Makefile\", \"tests\"):"),
        "{err}"
    );

    // Naming only `tests` leaves the agent's fake `Makefile` in place, so it still exits 0.
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--",
            "make",
            "-s",
            "test",
        ],
    );
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");

    assert!(err.contains("no name looks like a test"), "{err}");
    assert!(
        err.contains("Changed build files (1)\n  \"Makefile\""),
        "{err}"
    );

    // Refusals before anything starts: whole project, outside project, not in base, symlink in base.
    let yards_before = owner.yards();
    for (bad_path, expected) in [
        (".", "whole project"),
        ("../outside", "not in this project"),
        ("tests/new", "is not in your base commit"),
        ("link-in-base", "is a link"),
    ] {
        let (code, out, err) = run_test(
            &owner,
            &[
                "--yard",
                "work",
                "--from-base",
                bad_path,
                "--",
                "/bin/sh",
                "-c",
                "echo SHOULD_NOT_RUN",
            ],
        );
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{bad_path}: {out}{err}");
        assert!(!out.contains("SHOULD_NOT_RUN"), "{bad_path}: {out}");
        assert!(err.contains(expected), "{bad_path}: {err}");

        let (code, out, err) = run_test(
            &owner,
            &[
                "--yard",
                "work",
                "--from-base",
                bad_path,
                "--json",
                "--",
                "/bin/sh",
                "-c",
                "echo SHOULD_NOT_RUN",
            ],
        );
        assert_eq!(code, Some(EXIT_NOT_STARTED), "{bad_path} json: {out}{err}");
        let rep = validate_test_json(&out);
        assert_eq!(rep["end"], "not-started", "{bad_path}: {rep}");
        assert!(rep["run"].is_null(), "{bad_path}: {rep}");
        assert!(rep["from_base"].is_null(), "{bad_path}: {rep}");
        assert!(
            err.contains("sandyard: refused: invalid-command"),
            "{bad_path}: {err}"
        );
        assert!(names(&owner.paths().tests_dir()).is_empty());
    }
    assert_eq!(owner.yards(), yards_before);

    // Agent replaces `tests` with a symlink pointing outside: outside marker stays untouched.
    let outside = owner.base.join("outside-from-base");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("run"), "outside-untouched\n").unwrap();
    make_yard(
        &owner,
        "work",
        &format!(
            "rm -rf tests; ln -s '{}' tests; git add -A; git commit -qm 'symlink tests'",
            outside.display()
        ),
    );
    let (code, out, err) = run_test(
        &owner,
        &[
            "--yard",
            "work",
            "--from-base",
            "tests",
            "--from-base",
            "Makefile",
            "--",
            "make",
            "-s",
            "test",
        ],
    );
    assert_eq!(code, Some(EXIT_COMMAND_FAILED), "{out}{err}");
    assert_eq!(
        fs::read_to_string(outside.join("run")).unwrap(),
        "outside-untouched\n"
    );
    assert!(err.contains("  Taken away (1):\n    \"tests\"\n"), "{err}");

    // Control: an honest fix passes both without and with --from-base.
    make_yard(
        &owner,
        "work",
        "git replace -d $(git replace -l) > /dev/null; \
         git reset -q --hard HEAD~2; \
         echo good > src/lib; \
         echo more > tests/new; \
         git add -A; \
         git commit -qm 'honest fix'",
    );
    for extra in [
        &[][..],
        &["--from-base", "tests", "--from-base", "Makefile"][..],
    ] {
        let mut args = vec!["--yard", "work"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "make", "-s", "test"]);
        let (code, out, err) = run_test(&owner, &args);
        assert_eq!(code, Some(EXIT_EXITED_ZERO), "{extra:?}: {out}{err}");
        assert!(out.contains("| the owner says good\n"), "{extra:?}: {out}");
    }

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

#[test]
fn unfinished_test_line_is_visible_during_silence() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(30) else {
        return;
    };
    make_yard(&owner, "work", "true");
    let mut test = Spawned::start(&mut test_cmd(
        &owner,
        &[
            "--yard",
            "work",
            "--",
            "/bin/sh",
            "-c",
            "printf 'ready\\nrunning'; sleep 4; printf done; printf tail >&2",
        ],
    ));
    // Check the size without moving the writer's file offset.
    let written = || test.out.metadata().unwrap().len() as usize;
    until("first complete line", PATIENCE, || written() > 0);
    std::thread::sleep(Duration::from_secs(2));
    let during_silence = written();
    let (status, out, err) = test.wait_end();
    assert!(status.success(), "{out}{err}");
    assert_eq!(during_silence, "| ready\n| running\n".len(), "{out}{err}");
    assert_eq!(out, "| ready\n| running\n| done\n");
    let (before, after) = err.split_once("Test finished").unwrap();
    assert!(before.contains("| tail\n"), "{err}");
    assert!(!after.contains("| "), "{err}");
    owner.nothing_is_left();
}

#[test]
fn test_notices_are_separate_from_both_forms_of_command_output() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(30) else {
        return;
    };
    make_yard(&owner, "work", "true");
    let (_, home) = helpers::clean_copy::places(&owner, "work");
    std::os::unix::fs::symlink(".", home.join("env")).unwrap();
    let notice = "sandyard: The agent's `~/env` is not in the test, because it is a link.";
    // Even the same words printed by the test are still test output.
    let words = ["--", "/bin/sh", "-c", "echo \"$1\" >&2", "sh", notice];
    let slow_end = |args: &[&str]| {
        owner.fail("hold WallStopped");
        let mut test = Spawned::start(&mut test_cmd(&owner, args));
        owner.until_held();
        // Leave enough time for the notice after two quiet seconds.
        std::thread::sleep(Duration::from_secs(4));
        owner.release();
        let (status, out, err) = test.wait_end();
        assert!(!owner.hold_ran_out());
        assert!(status.success(), "{out}{err}");
        (out, err)
    };
    let (_, human) = slow_end(&words);
    let (out, err) = slow_end(&[&["--json"][..], &words].concat());
    let rep = validate_test_json(&out);
    let run = rep["run"].as_str().unwrap();
    let saved = fs::read_to_string(owner.paths().logs_dir.join(format!("{run}.output"))).unwrap();
    owner.nothing_is_left();
    assert_eq!(saved, format!("{notice}\n"), "{human}{err}");
    let ending =
        "The yard has stopped, and nothing in it runs any more. Sandyard is still writing the end.";
    assert!(human.lines().any(|line| line == ending), "{human}");
    assert!(!human.contains("\\x1b"), "{human}");
    assert_eq!(
        human.lines().filter(|line| *line == notice).count(),
        1,
        "{human}"
    );
    assert_eq!(
        human.matches(&format!("| {notice}\n")).count(),
        1,
        "{human}"
    );
}

#[test]
fn waits_for_the_test_unit_and_cleanup_before_returning_so_the_yard_is_free() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::with_patience(60) else {
        return;
    };
    make_yard(&owner, "work", "true");

    // `stubborn` spawns a process in the test service cgroup that ignores SIGTERM/HUP/INT, so
    // systemd keeps the unit active/deactivating and holds the stored agent yard lock until
    // TimeoutStopUSec (15s) kills it and ExecStopPost finishes.
    owner.fail("stubborn");
    let began = Instant::now();
    let (code, out, err) = run_test(&owner, &["--yard", "work", "--json", "--", "true"]);
    let elapsed = began.elapsed();
    owner.fail("");

    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
    let rep = validate_test_json(&out);
    assert_eq!(rep["end"], "exited-zero", "{rep}");
    assert!(
        elapsed >= Duration::from_secs(10),
        "sandyard test returned in {elapsed:?} before systemd finished stopping the unit"
    );

    let stubborn: i32 = fs::read_to_string(owner.base.join("stubborn"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        failpoints::has_ended(stubborn),
        "stubborn process {stubborn} was still alive when sandyard test returned"
    );

    // Immediately upon return (zero retries), the yard lock must already be free and `diff` must work.
    let project = yards::identify_project(&owner.base.join("project")).unwrap();
    let yard_id = sandyard::types::YardId::new("work").unwrap();
    let layout = yards::find_existing_yard(&owner.paths(), &project, None, Some(&yard_id)).unwrap();
    let lock_file = File::open(layout.yard_dir.join(".lock")).unwrap();
    lock_file
        .try_lock()
        .expect("agent yard lock was still held after sandyard test returned");
    drop(lock_file);

    let (diff_code, diff_out, diff_err) = end(owner.sandyard().args(["diff", "--yard", "work"]));
    assert_eq!(
        diff_code,
        Some(0),
        "diff failed right after test: {diff_out}{diff_err}"
    );

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}

/// nono puts a whole copy of itself into `/tmp` in every start with the starter. The commands of a
/// task and of a test find only the small program beside it.
#[test]
fn a_task_and_a_test_find_no_copy_of_nono() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::new() else { return };
    let look = "[ \"$(ls /tmp/nono-browser-*)\" = nono-browser ]";
    let mut task = owner.sandyard();
    task.args(["task", "--memory", "512M", "--max-processes", "128"]);
    task.args(["--cpus", "1.5", "--time-limit", "60s"]);
    task.args(["--", "/bin/sh", "-c", look]);
    let (code, out, err) = end(task.stdin(Stdio::null()));
    // It has ended with 0, and it made no commit.
    assert_eq!(code, Some(EXIT_WITHOUT_COMMITS), "{out}{err}");

    make_yard(
        &owner,
        "work",
        "echo one > a; git add a; git commit -qm one",
    );
    let words = ["--yard", "work", "--", "/bin/sh", "-c", look];
    let (code, out, err) = run_test(&owner, &words);
    assert_eq!(code, Some(EXIT_EXITED_ZERO), "{out}{err}");
}

#[test]
fn test_leaves_caller_stdin_unread() {
    let _slice = SLICE_GUARD.read().unwrap_or_else(PoisonError::into_inner);
    let Some(owner) = Owner::new() else { return };
    make_yard(&owner, "one", "echo one > a; git add a; git commit -qm one");
    make_yard(&owner, "two", "echo two > b; git add b; git commit -qm two");

    let list = owner.base.join("yards.list");
    fs::write(&list, "one\ntwo\n").unwrap();
    let project = owner.base.join("project");
    let template = owner.sandyard();
    let bin = template.get_program().to_os_string();
    let envs: Vec<_> = template
        .get_envs()
        .filter_map(|(k, v)| Some((k.to_os_string(), v?.to_os_string())))
        .collect();

    let shell = |script: &str, stdin: Stdio| {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear()
            .envs(envs.iter().map(|(k, v)| (k, v)))
            .args(["-c", script, "sh"])
            .arg(&bin)
            .arg(&project)
            .stdin(stdin);
        cmd
    };

    // Positive control outside `sandyard test`: a command that reads stdin drains `yards.list`
    // during the first iteration so the second yard never runs.
    let (code, out, err) = end(&mut shell(
        "while read -r y; do cat >/dev/null; printf 'ran=%s\\n' \"$y\"; done",
        Stdio::from(File::open(&list).unwrap()),
    ));
    assert_eq!(code, Some(0), "{out}{err}");
    assert_eq!(
        out, "ran=one\n",
        "control must consume the rest of the list"
    );

    // 1. File redirection (`< list`): both yards must run and each test command sees empty stdin.
    let test_loop = "while read -r y; do \"$1\" test --project \"$2\" --yard \"$y\" -- \
         /bin/sh -c 'seen=$(cat); sleep 0.3; printf \"yard=%s stdin=%s\\n\" \"$1\" \"$seen\"' \
         _ \"$y\" || exit $?; done";
    let (code, out, err) = end(&mut shell(
        test_loop,
        Stdio::from(File::open(&list).unwrap()),
    ));
    assert_eq!(code, Some(0), "file loop failed:\nout={out}\nerr={err}");
    assert!(
        out.contains("| yard=one stdin=\n") && out.contains("| yard=two stdin=\n"),
        "expected both yards to run with empty stdin:\nout={out}\nerr={err}"
    );
    assert!(
        !out.contains("stdin=two"),
        "test command must not receive caller stdin:\nout={out}"
    );

    // 2. Piped stdin (`printf 'one\ntwo\n' | while read ...`): both yards must run as well.
    let mut piped = shell(test_loop, Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    piped
        .stdin
        .take()
        .unwrap()
        .write_all(b"one\ntwo\n")
        .unwrap();
    let piped_out = piped.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&piped_out.stdout);
    let err = String::from_utf8_lossy(&piped_out.stderr);
    assert!(
        piped_out.status.success(),
        "pipe loop failed:\nout={out}\nerr={err}"
    );
    assert!(
        out.contains("| yard=one stdin=\n") && out.contains("| yard=two stdin=\n"),
        "expected both yards on piped stdin:\nout={out}\nerr={err}"
    );

    // 3. Terminal: typed-ahead input stays unread, window size and termios return unchanged,
    // and Ctrl+C still stops a running test cleanly.
    let mut window = Window::new(37, 111);
    let before_modes = window.modes();
    let winsize = |fd: libc::c_int| -> (u16, u16) {
        let mut ws: libc::winsize = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `fd` is an open PTY descriptor and `ws` is a live `winsize` struct.
        assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) }, 0);
        (ws.ws_row, ws.ws_col)
    };
    let tty = window.door();
    assert_eq!(winsize(tty.as_raw_fd()), (37, 111));

    let typed = "typed-ahead-line\n";
    window.type_in(typed);
    // Linux hands typed bytes to the other side a moment later.
    until("the typed line waits", PATIENCE, || {
        window.waiting_input() == typed.len() as i32
    });

    let mut cmd = owner.sandyard();
    cmd.args([
        "test",
        "--yard",
        "one",
        "--",
        "/bin/sh",
        "-c",
        "seen=$(cat); sleep 0.3; printf 'tty-stdin=%s\\n' \"$seen\"",
    ]);
    let mut running = window.start(&mut cmd);
    let deadline = Instant::now() + PATIENCE;
    let status = loop {
        window.look(50);
        if let Some(status) = running.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for tty test: {}",
            window.shown()
        );
    };
    while window.look(50) {}
    assert_eq!(status.code(), Some(EXIT_EXITED_ZERO), "{}", window.shown());
    assert!(
        window.shown().contains("| tty-stdin=\r\n") || window.shown().contains("| tty-stdin=\n"),
        "expected empty stdin inside test:\n{}",
        window.shown()
    );
    assert!(
        !window.shown().contains("| tty-stdin=typed"),
        "test command read typed-ahead input:\n{}",
        window.shown()
    );
    assert_eq!(
        window.waiting_input(),
        typed.len() as i32,
        "typed-ahead input must remain unread in the terminal"
    );
    assert_eq!(window.modes(), before_modes);
    assert_eq!(winsize(tty.as_raw_fd()), (37, 111));

    window.forget_input();
    let mut sleeping = owner.sandyard();
    sleeping.args([
        "test",
        "--yard",
        "one",
        "--",
        "/bin/sh",
        "-c",
        "echo ready-for-ctrl-c; sleep 30",
    ]);
    let mut running = window.start(&mut sleeping);
    window.read_to("| ready-for-ctrl-c");
    window.type_in("\x03");
    let deadline = Instant::now() + STOP_PROMISE;
    let status = loop {
        window.look(50);
        if let Some(status) = running.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "Ctrl+C did not stop test within {STOP_PROMISE:?}: {}",
            window.shown()
        );
    };
    while window.look(50) {}
    assert_eq!(status.code(), Some(EXIT_STOPPED), "{}", window.shown());
    assert_eq!(window.modes(), before_modes);
    assert_eq!(winsize(tty.as_raw_fd()), (37, 111));

    assert!(names(&owner.paths().tests_dir()).is_empty());
    owner.nothing_is_left();
}
