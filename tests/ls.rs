//! `sandyard ls` and `sandyard ls --json`: F47, F90 (for `ls`), broken/stale yard isolation,
//! hostile-name escaping/truncation, and the rule that Git never runs in a yard's copy.

mod helpers;

use helpers::{
    failpoints::{git, until},
    owner::{Owner, end, wait},
};
use sandyard::{
    folders::ensure_private_dir,
    json::{SCHEMA_VERSION, VERSION_FIELD},
    log::read_run_log,
    ls::{LsOutput, YardEntry, YardKind, YardState, format_bytes},
    types::{
        CopyMetadata, LogEvent, RecordedPlace, RunId, SandyardPaths, YardId, escape_control_chars,
    },
    yards::write_copy_metadata,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const LS_SCHEMA: &str = include_str!("../docs/schema/ls.json");
const PATIENCE: Duration = Duration::from_secs(60);

fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(LS_SCHEMA).unwrap();
    jsonschema::validator_for(&schema).unwrap()
}

fn validate_ls_json(raw: &str) -> (Value, LsOutput) {
    assert_eq!(
        raw.matches('\n').count(),
        1,
        "expected one JSON line: {raw:?}"
    );
    let trimmed = raw.trim_end_matches('\n');
    assert_eq!(
        escape_control_chars(trimmed, false),
        trimmed,
        "unescaped control character in JSON wire output: {trimmed:?}"
    );
    let value: Value = serde_json::from_str(trimmed).unwrap();
    let v = validator();
    assert!(
        v.is_valid(&value),
        "ls --json failed schema validation: {:?}\n{value}",
        v.iter_errors(&value).collect::<Vec<_>>()
    );
    assert_eq!(value[VERSION_FIELD], SCHEMA_VERSION);
    let parsed: LsOutput = serde_json::from_value(value.clone()).unwrap();
    (value, parsed)
}

fn sandyard_in(base: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base)
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"));
    cmd
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--template=", "-b", "main"]);
    git(dir, &["config", "user.name", "Owner"]);
    git(dir, &["config", "user.email", "owner@example.invalid"]);
    fs::write(dir.join("file.txt"), "initial\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-q", "-m", "initial"]);
}

fn make_yard_fixture(
    paths: &SandyardPaths,
    name: &str,
    project: &str,
    worktree: Option<&str>,
    lock_contents: &str,
) -> PathBuf {
    let id = YardId::new(name).unwrap();
    let yard_dir = paths.yard_dir(&id);
    ensure_private_dir(&paths.yards_dir).unwrap();
    ensure_private_dir(&yard_dir).unwrap();
    ensure_private_dir(&yard_dir.join("home")).unwrap();

    let lock_path = yard_dir.join(".lock");
    fs::write(&lock_path, lock_contents).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    let identity_path = yard_dir.join("identity");
    fs::write(
        &identity_path,
        serde_json::to_string(&json!({
            "project_id": format!("proj-{name}"),
            "preset": null,
            "project": format!("{project}/.git"),
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

    if let Some(wt) = worktree {
        let meta = CopyMetadata {
            branch: "main".into(),
            base_commit: "1111111111111111111111111111111111111111".into(),
            place: RecordedPlace {
                worktree: PathBuf::from(wt),
                git_dir: PathBuf::from(format!("{project}/.git")),
                common_dir: PathBuf::from(format!("{project}/.git")),
            },
            reviewed_commit: None,
            reviewed_base: None,
            reviewed_branch: None,
            places_left_behind: 0,
            landing_started: None,
            given: Vec::new(),
            taken_over: Vec::new(),
            told: Vec::new(),
            uncommitted_excluded: Vec::new(),
            secret_warnings: Vec::new(),
            has_submodules: false,
            has_git_lfs: false,
            neutral_author: false,
        };
        write_copy_metadata(&yard_dir.join("copy-main.json"), &meta).unwrap();
    }

    yard_dir
}

/// Trap test: `sandyard ls` must NEVER run Git in a yard's copy, must count unlanded commits
/// in the receiving repository only, and must report unknown (`null` / `-`) before the first diff
/// or when Git fails on the receiving repository.
#[test]
fn ls_never_runs_git_in_yard_copy_and_counts_only_in_receiving_repo() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let project = base.join("project");
    init_repo(&project);
    let base_oid = git(&project, &["rev-parse", "HEAD"]).trim().to_owned();

    let id = YardId::new("yard-1").unwrap();
    let yard_dir = paths.yard_dir(&id);
    ensure_private_dir(&paths.yards_dir).unwrap();
    ensure_private_dir(&yard_dir).unwrap();
    ensure_private_dir(&yard_dir.join("home")).unwrap();

    let lock_path = yard_dir.join(".lock");
    fs::write(&lock_path, "").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    let identity_path = yard_dir.join("identity");
    fs::write(
        &identity_path,
        serde_json::to_string(&json!({
            "project_id": "proj-1",
            "preset": null,
            "project": project.join(".git").to_string_lossy(),
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&identity_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Clone into the yard's copy and make THREE commits there.
    let copy_dir = yard_dir.join("copy-main");
    git(
        &base,
        &[
            "clone",
            "-q",
            project.to_str().unwrap(),
            copy_dir.to_str().unwrap(),
        ],
    );
    git(&copy_dir, &["config", "user.name", "Agent"]);
    git(
        &copy_dir,
        &["config", "user.email", "agent@example.invalid"],
    );
    for n in 1..=3 {
        fs::write(copy_dir.join(format!("c{n}.txt")), format!("commit {n}\n")).unwrap();
        git(&copy_dir, &["add", "."]);
        git(&copy_dir, &["commit", "-q", "-m", &format!("commit {n}")]);
    }
    let commit2_oid = git(&copy_dir, &["rev-parse", "HEAD~1"]).trim().to_owned();

    let meta_path = yard_dir.join("copy-main.json");
    let mut meta = CopyMetadata {
        branch: "main".into(),
        base_commit: base_oid.clone(),
        place: RecordedPlace {
            worktree: project.clone(),
            git_dir: project.join(".git"),
            common_dir: project.join(".git"),
        },
        reviewed_commit: None,
        reviewed_base: None,
        reviewed_branch: None,
        places_left_behind: 0,
        landing_started: None,
        given: Vec::new(),
        taken_over: Vec::new(),
        told: Vec::new(),
        uncommitted_excluded: Vec::new(),
        secret_warnings: Vec::new(),
        has_submodules: false,
        has_git_lfs: false,
        neutral_author: false,
    };
    write_copy_metadata(&meta_path, &meta).unwrap();

    // Plant a Git core.fsmonitor trap inside the yard's copy.
    let trap_marker = base.join("git-ran-in-copy");
    let trap_script = base.join("trap-fsmonitor.sh");
    fs::write(
        &trap_script,
        format!("#!/bin/sh\ntouch '{}'\n", trap_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&trap_script, fs::Permissions::from_mode(0o755)).unwrap();
    git(
        &copy_dir,
        &["config", "core.fsmonitor", trap_script.to_str().unwrap()],
    );

    // Positive control: running Git in the copy DOES trigger the trap.
    let _ = Command::new("/usr/bin/git")
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&copy_dir)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        trap_marker.exists(),
        "positive control failed: running git in copy did not trigger core.fsmonitor"
    );
    fs::remove_file(&trap_marker).unwrap();

    // Before the first `diff` (no receiving repo yet): unlanded_commits must be unknown (null / -),
    // NOT 0, and the copy-Git trap must not fire.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, before_diff) = validate_ls_json(&json_out);
    assert_eq!(before_diff.yards[0].unlanded_commits, None);

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let row = row_for(&table_out, "yard-1");
    assert!(
        !row.split_whitespace().any(|w| w == "0"),
        "before diff, table should show '-' instead of 0: {row}"
    );

    // Populate the receiving repo with only the first TWO commits (leaving commit 3 only in copy).
    ensure_private_dir(&paths.reviews_dir).unwrap();
    let review_dir = paths.review_repo_dir(&id);
    ensure_private_dir(&review_dir).unwrap();
    git(&review_dir, &["init", "-q", "--bare", "--template="]);
    fs::write(
        review_dir.join("objects/info/alternates"),
        format!("{}\n", project.join(".git/objects").display()),
    )
    .unwrap();
    git(
        &review_dir,
        &["fetch", "-q", copy_dir.to_str().unwrap(), &commit2_oid],
    );
    git(&review_dir, &["update-ref", "refs/heads/base", &base_oid]);
    git(
        &review_dir,
        &["update-ref", "refs/heads/review", &commit2_oid],
    );
    meta.reviewed_commit = Some(commit2_oid.clone());
    meta.reviewed_base = Some(base_oid.clone());
    meta.reviewed_branch = Some("main".into());
    write_copy_metadata(&meta_path, &meta).unwrap();

    // Now run `sandyard ls --json` and `sandyard ls`: trap must NOT fire, and count must be 2
    // (from receiving repo), NOT 3 (from copy).
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        !trap_marker.exists(),
        "sandyard ls --json executed Git inside the yard copy!"
    );
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 1);
    assert_eq!(list.yards[0].unlanded_commits, Some(2));
    assert_eq!(
        list.yards[0].project.as_deref(),
        Some(project.to_string_lossy().as_ref())
    );
    assert_eq!(
        list.yards[0].worktree.as_deref(),
        Some(project.to_string_lossy().as_ref())
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        !trap_marker.exists(),
        "sandyard ls executed Git inside the yard copy!"
    );
    assert!(table_out.contains("yard-1"), "{table_out}");
    assert!(table_out.contains(" 2 "), "{table_out}");

    // Simulate landing: meta.base_commit advances to commit2_oid while receiving repo remains on
    // disk. Unlanded commits must now drop to Some(0).
    meta.base_commit = commit2_oid;
    meta.invalidate_review();
    write_copy_metadata(&meta_path, &meta).unwrap();

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards[0].unlanded_commits, Some(0));

    // Corrupt the receiving repository so Git fails: unlanded_commits must become unknown (None),
    // NOT 0.
    fs::write(review_dir.join("refs/heads/review"), "not-a-commit\n").unwrap();
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!trap_marker.exists());
    let (_, corrupted) = validate_ls_json(&json_out);
    assert_eq!(corrupted.yards[0].unlanded_commits, None);
}

/// F90: empty CLI run + golden fixture schema validation, field-removal/retyping rejection, and
/// cross-field invariant rejection.
#[test]
fn ls_json_validates_against_committed_schema_and_golden_fixture() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();

    let (code, out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(out, "No yards.\n");

    let (code, out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&out);
    assert!(list.yards.is_empty());

    // Golden fixture with running, stopped, stale, and broken yards validates against schema.
    let golden: Value = serde_json::from_str(concat!(
        r#"{"schema_version":1,"yards":["#,
        r#"{"agent":null,"disk_bytes":40960,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":16777216,"#,
        r#""project":"/projects/one","reason":null,"run":"run-1","started_at":"2026-12-15T01:00:00.000Z","#,
        r#""state":"running","unlanded_commits":1,"worktree":"/projects/one","#,
        r#""worktrees":["/projects/one"],"yard":"yard-1"},"#,
        r#"{"agent":"claude","disk_bytes":24576,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"#,
        r#""project":"/projects/two","reason":null,"run":null,"started_at":null,"#,
        r#""state":"stopped","unlanded_commits":null,"worktree":"/projects/two-wt","#,
        r#""worktrees":["/projects/two-wt"],"yard":"claude-1"},"#,
        r#"{"agent":null,"disk_bytes":16384,"disk_bytes_more":true,"kind":"ordinary","memory_bytes":4194304,"#,
        r#""project":"/projects/three","reason":"stale service (active) does not hold the yard lock; stop with `sandyard stop --run run-9`","#,
        r#""run":"run-9","started_at":"2026-12-15T01:00:00.000Z","state":"stale","unlanded_commits":0,"#,
        r#""worktree":"/projects/three","worktrees":["/projects/three"],"yard":"stale-1"},"#,
        r#"{"agent":null,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"#,
        r#""project":null,"reason":"expected private directory (0700)","run":null,"started_at":null,"#,
        r#""state":"broken","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"broken-1"},"#,
        r#"{"agent":null,"disk_bytes":null,"disk_bytes_more":false,"kind":"ordinary","memory_bytes":null,"#,
        r#""project":null,"reason":"overall time limit reached before this yard was inspected","run":null,"started_at":null,"#,
        r#""state":"unknown","unlanded_commits":null,"worktree":null,"worktrees":[],"yard":"unknown-1"}]}"#
    ))
    .unwrap();
    let v = validator();
    assert!(
        v.is_valid(&golden),
        "golden fixture failed: {:?}",
        v.iter_errors(&golden).collect::<Vec<_>>()
    );

    // Removing or retyping a field without bumping schema_version must fail.
    let mut missing = golden.clone();
    missing["yards"][0]
        .as_object_mut()
        .unwrap()
        .remove("worktree");
    assert!(!v.is_valid(&missing));

    let mut retyped = golden.clone();
    retyped["yards"][0]["unlanded_commits"] = json!("1");
    assert!(!v.is_valid(&retyped));

    let mut wrong_version = golden.clone();
    wrong_version[VERSION_FIELD] = json!(SCHEMA_VERSION + 1);
    assert!(!v.is_valid(&wrong_version));

    // Cross-field rules reject semantically impossible combinations.
    let mut running_without_run = golden.clone();
    running_without_run["yards"][0]["run"] = Value::Null;
    assert!(!v.is_valid(&running_without_run));

    let mut stopped_with_mem = golden.clone();
    stopped_with_mem["yards"][1]["memory_bytes"] = json!(1024);
    assert!(!v.is_valid(&stopped_with_mem));

    let mut wt_mismatch = golden.clone();
    wt_mismatch["yards"][0]["worktree"] = Value::Null;
    assert!(!v.is_valid(&wt_mismatch));

    let mut unknown_without_reason = golden.clone();
    unknown_without_reason["yards"][4]["reason"] = Value::Null;
    assert!(!v.is_valid(&unknown_without_reason));
}

/// CLI test for should-change 1: a nested path longer than 4096 bytes (`ENAMETOOLONG`) below a
/// yard root must never silently undercount — `ls --json` sets `disk_bytes_more: true` and `ls`
/// prefixes the disk column with `>`.
#[test]
fn ls_marks_disk_bytes_more_when_path_exceeds_path_max_through_binary() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let yard_dir = make_yard_fixture(
        &paths,
        "deep-yard",
        "/projects/deep",
        Some("/projects/deep"),
        "",
    );
    let seg = "d".repeat(200);
    let mut cur = fs::File::open(&yard_dir).unwrap();
    for _ in 0..30 {
        let fd_path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&cur));
        let next = Path::new(&fd_path).join(&seg);
        fs::create_dir(&next).unwrap();
        cur = fs::File::open(&next).unwrap();
    }
    let deepest_fd = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&cur));
    fs::write(
        Path::new(&deepest_fd).join("payload.bin"),
        vec![b'x'; 256 * 1024],
    )
    .unwrap();

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let entry = find_entry(&list, "deep-yard");
    assert_eq!(entry.state, YardState::Stopped);
    assert!(
        entry.disk_bytes_more,
        "ENAMETOOLONG path must set disk_bytes_more=true in ls --json: {entry:?}"
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let row = row_for(&table_out, "deep-yard");
    assert!(
        row.contains('>'),
        "ENAMETOOLONG path must prefix disk size with '>' in table: {row}"
    );
}

/// Must-change cases via the real CLI binary: one broken yard (corrupt `copy-*.json`, mode 0755,
/// symlink yard, missing `identity`, unreachable user systemd with leftover `.lock`) must NEVER
/// break the rest of the list, and unsafe folders must never be read through.
#[test]
fn ls_isolates_broken_yards_and_never_reads_unsafe_folders() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    // Healthy yards flanking the broken ones.
    make_yard_fixture(
        &paths,
        "a-good",
        "/projects/good-a",
        Some("/projects/good-a"),
        "",
    );
    make_yard_fixture(
        &paths,
        "z-good",
        "/projects/good-z",
        Some("/projects/good-z"),
        "",
    );

    // 1. Corrupt `copy-a.json`.
    let corrupt_dir = make_yard_fixture(
        &paths,
        "b-corrupt-copy",
        "/projects/corrupt-copy",
        Some("/projects/corrupt-copy"),
        "",
    );
    let bad_copy = corrupt_dir.join("copy-a.json");
    fs::write(&bad_copy, "{trunc").unwrap();
    fs::set_permissions(&bad_copy, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Mode 0755 yard folder holding a planted marker in identity that must NEVER be read.
    let unsafe_dir = make_yard_fixture(
        &paths,
        "c-unsafe-mode",
        "/projects/SECRET_0755_DO_NOT_READ",
        Some("/projects/SECRET_0755_DO_NOT_READ"),
        "",
    );
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // 3. Yard folder without `identity` (half-deleted) still holding 128 KiB on disk.
    let no_id_dir = paths.yards_dir.join("d-no-identity");
    ensure_private_dir(&no_id_dir).unwrap();
    fs::write(no_id_dir.join("leftover.bin"), vec![b'd'; 128 * 1024]).unwrap();

    // 4. Left-behind `.lock` with a run name while user systemd is unreachable in `sandyard_in`.
    make_yard_fixture(
        &paths,
        "e-unreachable-systemd",
        "/projects/leftover-lock",
        Some("/projects/leftover-lock"),
        "run-leftover",
    );

    // 5. Symlink yard pointing outside with a planted marker that must NEVER be followed.
    let symlink_target = base.join("outside-yard");
    ensure_private_dir(&symlink_target).unwrap();
    fs::write(
        symlink_target.join("identity"),
        r#"{"project_id":"p","preset":null,"project":"/projects/SECRET_SYMLINK_DO_NOT_READ/.git"}"#,
    )
    .unwrap();
    fs::set_permissions(
        symlink_target.join("identity"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    symlink(&symlink_target, paths.yards_dir.join("f-symlink-yard")).unwrap();

    // Run `sandyard ls --json` and verify exit 0, valid schema, and every yard present.
    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        !json_out.contains("SECRET_0755_DO_NOT_READ"),
        "ls --json read through mode 0755 yard folder!"
    );
    assert!(
        !json_out.contains("SECRET_SYMLINK_DO_NOT_READ"),
        "ls --json followed symlink yard!"
    );
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 7, "{list:?}");

    let a_good = find_entry(&list, "a-good");
    assert_eq!(a_good.state, YardState::Stopped);
    assert_eq!(a_good.reason, None);
    assert_eq!(a_good.project.as_deref(), Some("/projects/good-a"));

    let z_good = find_entry(&list, "z-good");
    assert_eq!(z_good.state, YardState::Stopped);
    assert_eq!(z_good.reason, None);
    assert_eq!(z_good.project.as_deref(), Some("/projects/good-z"));

    let b_corrupt = find_entry(&list, "b-corrupt-copy");
    assert_eq!(b_corrupt.state, YardState::Broken);
    assert_eq!(b_corrupt.project.as_deref(), Some("/projects/corrupt-copy"));
    assert!(b_corrupt.reason.as_deref().unwrap().contains("copy-a.json"));
    assert!(b_corrupt.disk_bytes.unwrap() > 0);

    let c_unsafe = find_entry(&list, "c-unsafe-mode");
    assert_eq!(c_unsafe.state, YardState::Broken);
    assert_eq!(c_unsafe.project, None);
    assert_eq!(c_unsafe.disk_bytes, None);
    assert!(!c_unsafe.disk_bytes_more);
    assert!(c_unsafe.reason.as_deref().unwrap().contains("0700"));

    let d_no_id = find_entry(&list, "d-no-identity");
    assert_eq!(d_no_id.state, YardState::Broken);
    assert_eq!(d_no_id.project, None);
    assert!(d_no_id.reason.as_deref().unwrap().contains("identity"));
    assert!(d_no_id.disk_bytes.unwrap() >= 128 * 1024);

    let e_systemd = find_entry(&list, "e-unreachable-systemd");
    assert_eq!(e_systemd.state, YardState::Broken);
    assert_eq!(
        e_systemd.project.as_deref(),
        Some("/projects/leftover-lock")
    );
    assert!(e_systemd.reason.as_deref().unwrap().contains("systemd"));
    assert!(e_systemd.disk_bytes.unwrap() > 0);

    let f_sym = find_entry(&list, "f-symlink-yard");
    assert_eq!(f_sym.state, YardState::Broken);
    assert_eq!(f_sym.project, None);
    assert_eq!(f_sym.disk_bytes, None);
    assert!(f_sym.reason.is_some());

    // Run plain `sandyard ls` and verify exit 0, REASON column, escaped reasons, and no secret leak.
    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!table_out.contains("SECRET_0755_DO_NOT_READ"));
    assert!(!table_out.contains("SECRET_SYMLINK_DO_NOT_READ"));
    assert!(table_out.starts_with("YARD"), "{table_out}");
    assert!(table_out.lines().next().unwrap().contains("REASON"));
    assert_eq!(table_out.lines().count(), 8, "{table_out}");
    assert!(row_for(&table_out, "a-good").contains("stopped"));
    assert!(row_for(&table_out, "z-good").contains("stopped"));
    assert!(row_for(&table_out, "b-corrupt-copy").contains("broken"));
    assert!(row_for(&table_out, "c-unsafe-mode").contains("broken"));
    assert!(row_for(&table_out, "d-no-identity").contains("broken"));
    assert!(row_for(&table_out, "e-unreachable-systemd").contains("broken"));
    assert!(row_for(&table_out, "f-symlink-yard").contains("broken"));
}

/// Hostile names (control codes, OSC/CSI, bidi overrides, and 5,000-character paths) through the
/// real CLI binary: table has zero control/unseen bytes and stays compact; JSON keeps full paths
/// and escapes control/unseen code points on the wire.
#[test]
fn ls_escapes_hostile_names_and_cuts_long_names_through_binary() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let paths = SandyardPaths::with_base(&base);

    let hostile_project = format!(
        "/projects/\x1b]0;pwn\x07\x1b[2J\u{009b}31m\u{202e}\u{2066}\r\t\n{}",
        "x".repeat(5_000)
    );
    let hostile_wt = format!("/worktrees/\x1b[31m\u{202e}{}", "y".repeat(5_000));
    make_yard_fixture(
        &paths,
        "yard-hostile",
        &hostile_project,
        Some(&hostile_wt),
        "",
    );
    make_yard_fixture(
        &paths,
        "yard-normal",
        "/projects/ok",
        Some("/projects/ok"),
        "",
    );

    let (code, table_out, err) = end(sandyard_in(&base).arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(
        table_out.len() < 2_500,
        "5000-char name inflated table output to {} bytes",
        table_out.len()
    );
    assert!(table_out.contains(r"\…("), "{table_out}");
    for b in table_out.bytes() {
        assert!(
            b == b'\n' || (0x20..0x7f).contains(&b) || b >= 0x80,
            "control byte 0x{b:02x} leaked into table output"
        );
    }
    for line in table_out.lines() {
        assert_eq!(
            escape_control_chars(line, false),
            line,
            "unescaped control/bidi char in table line: {line:?}"
        );
    }

    let (code, json_out, err) = end(sandyard_in(&base).args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let hostile = find_entry(&list, "yard-hostile");
    assert_eq!(hostile.project.as_deref(), Some(hostile_project.as_str()));
    assert_eq!(hostile.worktree.as_deref(), Some(hostile_wt.as_str()));
}

fn spawn_memory_holder(owner: &Owner, project: &Path, yard: Option<&str>, mib: usize) -> Child {
    let script = format!(
        "import os, time\n\
         buf = bytearray({mib} * 1024 * 1024)\n\
         for i in range(0, len(buf), 4096): buf[i] = 1\n\
         open(os.environ['HOME'] + '/ready', 'w').write(str(len(buf)))\n\
         while True: time.sleep(1)\n"
    );
    let mut cmd = owner.sandyard();
    cmd.args([
        "run",
        "--unattended",
        "--memory",
        "256M",
        "--max-processes",
        "64",
        "--cpus",
        "1.5",
        "--time-limit",
        "120s",
        "--project",
        project.to_str().unwrap(),
    ]);
    if let Some(yard) = yard {
        cmd.args(["--yard", yard]);
    }
    cmd.args(["--", "/usr/bin/python3", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd.spawn().unwrap()
}

fn find_entry<'a>(list: &'a LsOutput, yard: &str) -> &'a YardEntry {
    list.yards
        .iter()
        .find(|entry| entry.yard.as_str() == yard)
        .unwrap_or_else(|| panic!("missing yard {yard} in {list:?}"))
}

fn row_for<'a>(table: &'a str, yard: &str) -> &'a str {
    table
        .lines()
        .find(|line| line.starts_with(&format!("{yard} ")) || *line == yard)
        .unwrap_or_else(|| panic!("missing row for {yard} in:\n{table}"))
}

fn assert_row_matches_entry(table: &str, entry: &YardEntry) {
    let row = row_for(table, entry.yard.as_str());
    assert!(row.contains(entry.state.as_str()), "{row}");
    assert!(row.contains(entry.kind.as_str()), "{row}");
    assert!(
        row.contains(entry.agent.map_or("none", |a| a.as_str())),
        "{row}"
    );
    if let Some(run) = &entry.run {
        assert!(row.contains(run.as_str()), "{row}");
    }
    if let Some(ts) = entry.started_at {
        assert!(row.contains(&ts.to_rfc3339()), "{row}");
    }
    if let Some(mem) = entry.memory_bytes {
        assert!(row.contains(&format_bytes(mem)), "{row}");
    }
    if let Some(disk) = entry.disk_bytes {
        assert!(row.contains(&format_bytes(disk)), "{row}");
    }
    if let Some(project) = &entry.project {
        assert!(row.contains(project), "{row}");
    }
    if let Some(wt) = &entry.worktree {
        assert!(row.contains(wt), "{row}");
    }
    let columns: Vec<&str> = row.split_whitespace().collect();
    let expected_unlanded = entry
        .unlanded_commits
        .map_or_else(|| "-".to_owned(), |n| n.to_string());
    assert!(
        columns.contains(&expected_unlanded.as_str()),
        "unlanded value {expected_unlanded} missing from {row}"
    );
}

fn wait_for_ready(child: &mut Child, ready_file: &Path, label: &str) {
    until(label, PATIENCE, || {
        if ready_file.exists() {
            return true;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("{label} exited early with {status}: {err}");
        }
        false
    });
}

/// F47 + F90 end-to-end: two running yards (one with an unlanded commit and allocated memory, one
/// in a linked worktree) plus a stopped third yard in a second project; then stop, land, and delete.
#[test]
fn f47_lists_two_running_yards_and_one_stopped_yard_across_two_projects_and_drops_deleted_yard() {
    let Some(owner) = Owner::new() else { return };

    let project1 = owner.base.join("project");
    let wt2 = owner.base.join("project-wt2");
    git(
        &project1,
        &["worktree", "add", "-q", "-b", "wt2", wt2.to_str().unwrap()],
    );
    let project2 = owner.base.join("project-two");
    init_repo(&project2);

    // 1. Create yard-1 in project1 with one unlanded commit, then run `sandyard diff` so the
    //    receiving repository holds it.
    let commit_script = "\
        echo work > work.txt && \
        git add work.txt && \
        git -c user.name=Agent -c user.email=agent@example.invalid commit -qm 'agent work'";
    let (code, _, err) = end(&mut owner.script(commit_script));
    assert_eq!(code, Some(0), "commit run failed: {err}");
    owner.nothing_is_left();

    let (code, diff_out, err) = end(owner.sandyard().args(["diff", "--yard", "yard-1"]));
    assert_eq!((code, err.as_str()), (Some(0), ""), "{diff_out}");
    assert!(diff_out.contains("agent work"), "{diff_out}");

    // 2. Create a stopped yard (yard-2) in project2.
    let (code, _, err) = end(&mut owner.run(&[
        "--project",
        project2.to_str().unwrap(),
        "--",
        "/usr/bin/true",
    ]));
    assert_eq!(code, Some(0), "project2 run failed: {err}");
    owner.nothing_is_left();

    // 3. Start yard-1 (project1, 1 unlanded commit, allocating 24 MiB) and a second running yard
    //    in project1's linked worktree wt2 (allocating 12 MiB).
    let mut child1 = spawn_memory_holder(&owner, &project1, Some("yard-1"), 24);
    wait_for_ready(
        &mut child1,
        &owner.home("yard-1").join("ready"),
        "yard-1 ready",
    );

    let mut child3 = spawn_memory_holder(&owner, &wt2, None, 12);
    wait_for_ready(
        &mut child3,
        &owner.home("yard-3").join("ready"),
        "yard-3 ready",
    );

    // 4. Inspect both `sandyard ls --json` and plain `sandyard ls`.
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    assert_eq!(list.yards.len(), 3, "{list:?}");

    let y1 = find_entry(&list, "yard-1");
    assert_eq!(
        y1.project.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(
        y1.worktree.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(y1.worktrees, vec![project1.to_string_lossy().into_owned()]);
    assert_eq!(y1.kind, YardKind::Ordinary);
    assert_eq!(y1.agent, None);
    assert_eq!(y1.state, YardState::Running);
    assert_eq!(y1.reason, None);
    let run1 = y1.run.as_ref().expect("yard-1 must report run name");
    let started1 = y1.started_at.expect("yard-1 must report start time");
    let mem1 = y1.memory_bytes.expect("yard-1 must report memory");
    assert!(
        mem1 >= 16 * 1024 * 1024,
        "expected yard-1 memory >= 16 MiB, got {mem1}"
    );
    assert_eq!(y1.unlanded_commits, Some(1));
    assert!(y1.disk_bytes.unwrap() > 0);

    // Cross-check yard-1's start time against its run log's Start event.
    let log1 = read_run_log(&owner.paths().run_log_path(run1)).unwrap();
    let logged_start = log1.events.iter().find_map(|event| match event {
        LogEvent::Start { time, .. } => Some(*time),
        _ => None,
    });
    assert_eq!(logged_start, Some(started1));

    let y2 = find_entry(&list, "yard-2");
    assert_eq!(
        y2.project.as_deref(),
        Some(project2.to_string_lossy().as_ref())
    );
    assert_eq!(
        y2.worktree.as_deref(),
        Some(project2.to_string_lossy().as_ref())
    );
    assert_eq!(y2.kind, YardKind::Ordinary);
    assert_eq!(y2.agent, None);
    assert_eq!(y2.state, YardState::Stopped);
    assert_eq!(y2.reason, None);
    assert_eq!(y2.run, None);
    assert_eq!(y2.started_at, None);
    assert_eq!(y2.memory_bytes, None);
    assert_eq!(y2.unlanded_commits, None);
    assert!(y2.disk_bytes.unwrap() > 0);

    let y3 = find_entry(&list, "yard-3");
    assert_eq!(
        y3.project.as_deref(),
        Some(project1.to_string_lossy().as_ref())
    );
    assert_eq!(y3.worktree.as_deref(), Some(wt2.to_string_lossy().as_ref()));
    assert_eq!(y3.worktrees, vec![wt2.to_string_lossy().into_owned()]);
    assert_eq!(y3.kind, YardKind::Ordinary);
    assert_eq!(y3.agent, None);
    assert_eq!(y3.state, YardState::Running);
    assert_eq!(y3.reason, None);
    assert!(y3.run.is_some());
    assert_ne!(y3.run, y1.run);
    assert!(y3.started_at.is_some());
    let mem3 = y3.memory_bytes.expect("yard-3 must report memory");
    assert!(
        mem3 >= 8 * 1024 * 1024,
        "expected yard-3 memory >= 8 MiB, got {mem3}"
    );
    assert_eq!(y3.unlanded_commits, None);
    assert!(y3.disk_bytes.unwrap() > 0);

    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(table_out.starts_with("YARD"), "{table_out}");
    assert_eq!(table_out.lines().count(), 4, "{table_out}");
    for (entry, is_running) in [(y1, true), (y2, false), (y3, true)] {
        let row = row_for(&table_out, entry.yard.as_str());
        assert!(row.contains(entry.state.as_str()), "{row}");
        assert!(row.contains("ordinary"), "{row}");
        assert!(row.contains("none"), "{row}");
        assert!(row.contains(entry.project.as_deref().unwrap()), "{row}");
        assert!(row.contains(entry.worktree.as_deref().unwrap()), "{row}");
        assert!(
            row.contains(&format_bytes(entry.disk_bytes.unwrap())),
            "{row}"
        );
        let expected_unlanded = entry
            .unlanded_commits
            .map_or_else(|| "-".to_owned(), |n| n.to_string());
        assert!(
            row.split_whitespace().any(|w| w == expected_unlanded),
            "unlanded value {expected_unlanded} missing from {row}"
        );
        if is_running {
            assert!(row.contains(entry.run.as_ref().unwrap().as_str()), "{row}");
            assert!(
                row.contains(&entry.started_at.unwrap().to_rfc3339()),
                "{row}"
            );
            assert!(row.contains("MiB"), "expected non-zero MiB memory in {row}");
        } else {
            assert_row_matches_entry(&table_out, entry);
        }
    }

    // 5. Stop both running yards and verify they transition to stopped cleanly.
    let (code, _, err) = end(owner.sandyard().args(["stop", "--yard", "yard-1"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (code, _, err) = end(owner.sandyard().args([
        "stop",
        "--project",
        wt2.to_str().unwrap(),
        "--yard",
        "yard-3",
    ]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let _ = wait(child1);
    let _ = wait(child3);
    owner.nothing_is_left();

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_stop) = validate_ls_json(&json_out);
    for yard_name in ["yard-1", "yard-2", "yard-3"] {
        let entry = find_entry(&after_stop, yard_name);
        assert_eq!(entry.state, YardState::Stopped);
        assert_eq!(entry.reason, None);
        assert_eq!(entry.run, None);
        assert_eq!(entry.started_at, None);
        assert_eq!(entry.memory_bytes, None);
    }
    assert_eq!(find_entry(&after_stop, "yard-1").unlanded_commits, Some(1));

    // 6. Land yard-1's commit and confirm unlanded_commits drops to Some(0).
    let (code, _, err) = end(owner.sandyard().args(["land", "--yard", "yard-1"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_land) = validate_ls_json(&json_out);
    assert_eq!(find_entry(&after_land, "yard-1").unlanded_commits, Some(0));

    // 7. Delete yard-2 and confirm it disappears from both plain and JSON output.
    let (code, _, err) = end(owner.sandyard().args([
        "delete",
        "--project",
        project2.to_str().unwrap(),
        "--yard",
        "yard-2",
    ]));
    assert_eq!((code, err.as_str()), (Some(0), ""));

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_delete) = validate_ls_json(&json_out);
    let names: Vec<&str> = after_delete.yards.iter().map(|y| y.yard.as_str()).collect();
    assert_eq!(names, vec!["yard-1", "yard-3"]);

    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(!table_out.contains("yard-2"), "{table_out}");
    assert!(table_out.contains("yard-1"), "{table_out}");
    assert!(table_out.contains("yard-3"), "{table_out}");
    assert_eq!(table_out.lines().count(), 3, "{table_out}");

    owner.nothing_is_left();
}

/// Drop guard that always stops and resets a transient systemd unit created for a stale-service test.
struct StaleUnitGuard {
    unit: String,
}

impl Drop for StaleUnitGuard {
    fn drop(&mut self) {
        for order in ["stop", "reset-failed"] {
            let _ = Command::new("/usr/bin/systemctl")
                .args(["--user", order, &self.unit])
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Real stale-service test (runs with user systemd in the Ubuntu VM): an active `sandyard-<run>`
/// service whose main process does NOT hold the yard's `.lock` file must be reported as `stale`
/// with its run name, reason, and live cgroup memory, rather than plainly `stopped`.
#[test]
fn f47_reports_stale_service_with_memory_and_reason() {
    let Some(owner) = Owner::new() else { return };

    // Create a stopped yard `yard-1`.
    let (code, _, err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(code, Some(0), "initial run failed: {err}");
    owner.nothing_is_left();

    let run_name = format!("stale-ls-{}", std::process::id());
    let unit_name = format!("sandyard-{run_name}.service");
    let _guard = StaleUnitGuard {
        unit: unit_name.clone(),
    };
    let ready_file = owner.base.join("stale-ready");
    let script = format!(
        "import time\n\
         buf = bytearray(12 * 1024 * 1024)\n\
         for i in range(0, len(buf), 4096): buf[i] = 1\n\
         open({:?}, 'w').write('ok')\n\
         while True: time.sleep(1)\n",
        ready_file.to_str().unwrap()
    );
    let started = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            &format!("--unit={unit_name}"),
            "--property=MemoryAccounting=yes",
            "--property=RuntimeMaxSec=60s",
            "--",
            "/usr/bin/python3",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    assert!(
        started.status.success(),
        "systemd-run failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    until("stale unit allocated memory", PATIENCE, || {
        ready_file.exists()
    });

    // Point `yard-1/.lock` at the active unit that does NOT hold `.lock` open.
    let lock_path = owner
        .paths()
        .yard_dir(&YardId::new("yard-1").unwrap())
        .join(".lock");
    fs::write(&lock_path, &run_name).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

    // `sandyard ls --json` must report `stale`, NOT `stopped`, with run name, reason, and memory.
    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, list) = validate_ls_json(&json_out);
    let y1 = find_entry(&list, "yard-1");
    assert_eq!(y1.state, YardState::Stale);
    assert_eq!(y1.run, Some(RunId::new(&run_name).unwrap()));
    assert!(
        y1.reason.as_deref().unwrap().contains("stale service"),
        "{y1:?}"
    );
    assert!(y1.reason.as_deref().unwrap().contains(&run_name), "{y1:?}");
    let mem = y1
        .memory_bytes
        .expect("stale service must report live cgroup memory");
    assert!(
        mem >= 8 * 1024 * 1024,
        "expected stale service memory >= 8 MiB, got {mem}"
    );

    // Plain table shows `stale`, the run name, memory, and the REASON column.
    let (code, table_out, err) = end(owner.sandyard().arg("ls"));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(table_out.lines().next().unwrap().contains("REASON"));
    let row = row_for(&table_out, "yard-1");
    assert!(row.contains("stale"), "{row}");
    assert!(row.contains(&run_name), "{row}");
    assert!(row.contains("MiB"), "{row}");

    // Stop the stale unit with `sandyard stop --run <run_name>` and verify yard-1 returns to stopped.
    let (code, _, err) = end(owner.sandyard().args(["stop", "--run", &run_name]));
    assert_eq!((code, err.as_str()), (Some(0), ""));

    let (code, json_out, err) = end(owner.sandyard().args(["ls", "--json"]));
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (_, after_stop) = validate_ls_json(&json_out);
    let y1_after = find_entry(&after_stop, "yard-1");
    assert_eq!(y1_after.state, YardState::Stopped);
    assert_eq!(y1_after.run, None);
    assert_eq!(y1_after.memory_bytes, None);
    assert_eq!(y1_after.reason, None);

    owner.nothing_is_left();
}
