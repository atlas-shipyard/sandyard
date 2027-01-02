//! A preview is a read of the configuration. Compare it with what really starts.

mod helpers;

use helpers::{
    failpoints::git,
    owner::{Owner, approve, end, shared_cpu_max, wait, words},
};
use sandyard::{
    keys::{run_key_add_scoped_with, run_key_add_with},
    log::read_run_log,
    project_settings::{Approval, SETTINGS_FILE_NAME, approvals_dir_path},
    types::{GrantedProject, KeyBinding, LogEvent, PresetKind},
    yards::{acquire_yard, identify_project},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Cursor, Read, Seek},
    net::TcpStream,
    os::unix::ffi::OsStrExt,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Owner hard-links the same programs into each fixture. A concurrent link or unlink
// changes the inode's change time even in the other fixture. Hold this through Owner::drop
// so the snapshot still checks every file and directory in the throwaway home.
static FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");
const MARK: &str = "marker-private";
const RAW: &[&str] = &["--", "/bin/sh", "-c", "echo ENTERED"];

// Change times move only every few milliseconds on some filesystems, so a write made just
// before the first snapshot can share its change time with the write after it. Wait out
// such a tick before snapshotting.
const SNAPSHOT_SETTLE: Duration = Duration::from_millis(20);

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    linked: bool,
    ino: u64,
    mode: u32,
    len: u64,
    time: (i64, i64),
    content: Vec<u8>,
}

// Include the change time, mode and inode so that a transient entry, a rewrite of the same bytes
// or a replacement counts, and hash the bytes of each regular file and the target of each link,
// so that a rewrite of the same length in the same tick still counts. For regular files with
// more than one name (such as the shared programs linked into `bin`), use mtime in place of
// ctime so a hard link added or removed beside the test does not move the stamp. Never follow
// links, in particular the links to the session bus.
fn snapshot(base: &Path) -> BTreeMap<PathBuf, SnapshotEntry> {
    let mut found = BTreeMap::new();
    let mut todo = vec![base.to_owned()];
    while let Some(path) = todo.pop() {
        let m = path.symlink_metadata().unwrap();
        let content = if m.is_file() {
            format!("{:x}", Sha256::digest(fs::read(&path).unwrap())).into_bytes()
        } else if m.file_type().is_symlink() {
            let mut target = b"link:".to_vec();
            target.extend_from_slice(fs::read_link(&path).unwrap().as_os_str().as_bytes());
            target
        } else {
            Vec::new()
        };
        if m.is_dir() {
            todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
        let linked = m.is_file() && m.nlink() > 1;
        let time = if linked {
            (m.mtime(), m.mtime_nsec())
        } else {
            (m.ctime(), m.ctime_nsec())
        };
        found.insert(
            path,
            SnapshotEntry {
                linked,
                ino: m.ino(),
                mode: m.mode(),
                len: m.len(),
                time,
                content,
            },
        );
    }
    found
}

fn code(err: &str) -> &str {
    err.lines()
        .find_map(|l| l.strip_prefix("sandyard: refused: "))
        .unwrap_or_else(|| panic!("{err}"))
}

#[track_caller]
fn preview(base: &Path, command: &mut Command, refused: Option<&str>) -> String {
    std::thread::sleep(SNAPSHOT_SETTLE);
    let before = snapshot(base);
    let (status, out, err) = end(command);
    assert_eq!(before, snapshot(base), "{err}");
    for secret in [
        MARK,
        "sk-ant-api03-",
        "sandyard-key-",
        "PRIVATE KEY",
        "ENTERED",
    ] {
        assert!(
            !out.contains(secret) && !err.contains(secret),
            "{out} {err}"
        );
    }
    if let Some(reason) = refused {
        assert_eq!((status, &*out), (Some(1), ""), "{err}");
        assert_eq!(code(&err), reason, "{err}");
        err
    } else {
        assert_eq!((status, &*err), (Some(0), ""), "{err}");
        assert!(out.starts_with("Preview of "), "{out}");
        assert!(out.contains("Pending at start: port binding, sign-in, executable, protections, capacity and live service checks."));
        out
    }
}

fn guaranteed(preview: &str) -> Option<u64> {
    let line = preview
        .lines()
        .find_map(|l| l.strip_prefix("Guaranteed memory: "))?;
    Some(line.strip_suffix(" MiB").unwrap().parse().unwrap())
}

#[test]
fn empty_storage_and_malformed_arguments() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path();
    let project = &base.join("project");
    fs::create_dir(project).unwrap();
    git(project, &["init", "-q", "--template=", "-b", "main"]);
    git(
        project,
        &[
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "first",
        ],
    );
    let run = |args: &[&str]| {
        let mut cmd = Command::new(PROGRAM);
        cmd.env_clear()
            .env("HOME", base)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(project)
            .arg("run")
            .args(args);
        cmd
    };
    let mut command = run(&[
        "--rm",
        "--dry-run",
        "-e",
        "MODE=marker-private",
        "--",
        "marker-private",
    ]);
    let text = traced_preview(base, &mut command, None, true);
    assert!(
        text.contains("new yard yard-1") && text.contains("Supplied and route variables: MODE\n")
    );
    let usual = sandyard::types::shown_bytes(sandyard::types::YardLimits::default().memory_bytes);
    let line = format!("Yard limits: {usual} of memory,");
    assert!(text.contains(&line), "{text}");
    assert!(!text.contains("You asked for"), "{text}");
    assert!(text.contains("128 MiB of temporary space"), "{text}");
    assert!(
        !text.contains("134217728 bytes of temporary space"),
        "{text}"
    );
    assert!(text.contains("Shared limits: "), "{text}");
    assert!(!text.contains("bytes of memory"), "{text}");
    assert!(text.contains("Disk reserve: 5 GiB\n"), "{text}");
    assert!(guaranteed(&text).unwrap() <= 768, "{text}");
    // The whole limit is guaranteed with the option, and then no line tells of a part.
    let mut command = run(&["--dry-run", "--guarantee-memory", "--", "true"]);
    let text = traced_preview(base, &mut command, None, true);
    assert!(text.contains(&line), "{text}");
    assert_eq!(guaranteed(&text), None, "{text}");
    // Only before Linux 6.18, and then the number still holds.
    let mut command = run(&["--dry-run", "--cpus", "0.1", "--", "true"]);
    let text = traced_preview(base, &mut command, None, true);
    // SAFETY: takes a plain number. With up to 24 processors, 0.1 is enough.
    let cores = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    let said = shared_cpu_max().starts_with("max") && cores > 24;
    assert_eq!(text.contains("`cpus` of 0.1 is so small"), said, "{text}");
    assert!(text.contains(" processes, 10% CPU, "), "{text}");
    let mut command = run(&["--dry-run", "--memory", "32G", "--", "true"]);
    let text = traced_preview(base, &mut command, None, true);
    let shared = text
        .lines()
        .find_map(|s| s.strip_prefix("Shared limits: "))
        .unwrap()
        .split_once(" of memory,")
        .unwrap()
        .0;
    // One yard alone gets a little less than 90% of it.
    let yard = text
        .lines()
        .find_map(|s| s.strip_prefix("Yard limits: "))
        .unwrap()
        .split_once(" of memory,")
        .unwrap()
        .0;
    assert_ne!(yard, shared, "{text}");
    assert!(
        text.contains(&format!(
            "You asked for 32 GiB of memory. This yard gets {yard}, because all yards together may use {shared} (`memory` under `[shared]`), and Sandyard ends a yard when they need more than 90% of it."
        )),
        "{text}"
    );
    // A request to guarantee a specific amount must never silently get less.
    let mut command = run(&[
        "--dry-run",
        "--memory",
        "32G",
        "--guarantee-memory",
        "--",
        "true",
    ]);
    let err = preview(base, &mut command, Some("shared-limit-exceeded"));
    assert!(err.contains("exceeds the shared limit"), "{err}");
    let mut command = run(&["--dry-run", "--memory", "262145KiB", "--", "true"]);
    let text = traced_preview(base, &mut command, None, true);
    assert!(
        text.contains("Yard limits: 262145 KiB of memory,"),
        "{text}"
    );
    assert!(!text.contains("256 MiB of memory"), "{text}");
    for words in [
        &["--cpus", MARK, "--dry-run"][..],
        &["--dry-run", "-p", MARK],
        &["--dry-run", "--json", MARK],
        &["--dry-run", "-e", MARK, "--", "true"],
        &["--dry-run", "--skip-key", MARK, "--", "true"],
        &["--dry-run", "--yard", "marker-private/", "--", "true"],
        &["--dry-run=marker-private"],
        &["--dry-run", "--rm", "--yard", MARK],
    ] {
        let mut command = run(words);
        traced_preview(base, &mut command, Some("invalid-command"), false);
    }
    let mut command = run(&["--dry-run", "--memory", MARK]);
    traced_preview(base, &mut command, Some("invalid-rules"), false);
    // Substrings matching model refusal phrasing inside unrelated malformed arguments must never
    // bypass dry-run refusal scrubbing and echo the caller's argument.
    let mut command = run(&[
        "--dry-run",
        "--memory",
        &format!("{MARK} cannot use `--model-server`"),
    ]);
    traced_preview(base, &mut command, Some("invalid-rules"), false);
    for words in [
        [
            "--dry-run",
            "-p",
            &format!("{MARK} reserved for model server"),
        ],
        [
            "--dry-run",
            "-p",
            &format!("{MARK} lists more than one model"),
        ],
    ] {
        let mut command = run(&words);
        traced_preview(base, &mut command, Some("invalid-command"), false);
    }
    // A command's argument cannot suppress the normal diagnostic.
    let (status, _, err) = end(&mut run(&["-p", MARK, "--", "echo", "--dry-run"]));
    assert_eq!(status, Some(1));
    assert!(err.contains(MARK), "{err}");
}

#[test]
fn previews_reject_limits_that_cannot_be_enforced() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path();
    let project = base.join("project");
    fs::create_dir(&project).unwrap();
    git(&project, &["init", "-q", "--template=", "-b", "main"]);
    git(
        &project,
        &[
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "first",
        ],
    );
    for (flag, bound, suffix) in [
        ("--max-processes", 4_194_304, ""),
        (
            "--time-limit",
            u64::MAX / 1_000_000 - sandyard::service::END_ROOM_SECS,
            "s",
        ),
    ] {
        for n in [bound, bound + 1] {
            let mut run = Command::new(PROGRAM);
            run.env_clear()
                .env("HOME", base)
                .env("PATH", "/usr/bin:/bin")
                .current_dir(&project)
                .args([
                    "run",
                    "--dry-run",
                    flag,
                    &format!("{n}{suffix}"),
                    "--",
                    "true",
                ]);
            let text = preview(base, &mut run, (n > bound).then_some("invalid-rules"));
            if n > bound {
                assert!(text.contains(&bound.to_string()), "{text}");
            }
        }
    }
}

#[test]
fn preview_rejects_a_git_folder_that_cannot_supply_objects_at_handover() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path();
    for name in ["ordinary", "line\nbreak", "line\rbreak"] {
        let project = base.join(name);
        fs::create_dir(&project).unwrap();
        git(&project, &["init", "-q", "--template=", "-b", "main"]);
        git(
            &project,
            &[
                "-c",
                "user.name=Tester",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "first",
            ],
        );
        let mut run = Command::new(PROGRAM);
        run.env_clear()
            .env("HOME", base)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(project)
            .args(["run", "--dry-run", "--", "true"]);
        let expected = (name != "ordinary").then_some("unsupported-project");
        let text = preview(base, &mut run, expected);
        if expected.is_some() {
            assert!(text.contains("without line breaks"), "{text}");
        }
    }
}

#[test]
fn preview_refuses_without_a_branch_or_a_commit() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path();
    let project = &base.join("project");
    fs::create_dir(project).unwrap();
    let run = |args: &[&str]| {
        let mut cmd = Command::new(PROGRAM);
        cmd.env_clear()
            .env("HOME", base)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(project)
            .arg("run")
            .args(args);
        cmd
    };
    git(project, &["init", "-q", "--template=", "-b", "main"]);
    let err = traced_preview(
        base,
        &mut run(&["--dry-run", "--", "true"]),
        Some("unsupported-project"),
        true,
    );
    assert!(
        err.contains("The branch \"main\" has no commit that Git can read."),
        "{err}"
    );
    git(
        project,
        &[
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "first",
        ],
    );
    git(project, &["checkout", "-q", "--detach"]);
    let err = traced_preview(
        base,
        &mut run(&["--dry-run", "--", "true"]),
        Some("unsupported-project"),
        true,
    );
    assert!(
        err.contains(
            "The project is not on a branch, so there is nothing to land the work on later."
        ),
        "{err}"
    );
    // A start refuses bad limits before it looks at the branch.
    let err = traced_preview(
        base,
        &mut run(&["--dry-run", "--memory", MARK, "--", "true"]),
        Some("invalid-rules"),
        false,
    );
    assert!(!err.contains("not on a branch"), "{err}");
}

fn key(owner: &Owner, host: &str, project: Option<PathBuf>) {
    let binding = KeyBinding {
        name: "shop".into(),
        host: host.into(),
        port: 443,
        header: "x-api-key".into(),
        methods: vec!["POST".into()],
        paths: vec!["/v1/".into()],
    };
    let mut input = Cursor::new("marker-private-fake-key-0123456789\n");
    let paths = owner.paths();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    if let Some(project) = project {
        run_key_add_scoped_with(
            &paths,
            &binding,
            &[project],
            false,
            &mut input,
            &mut out,
            &mut err,
            None,
            None,
        )
        .unwrap();
    } else {
        run_key_add_with(
            &paths, &binding, false, &mut input, &mut out, &mut err, None,
        )
        .unwrap();
    }
}

fn success(cmd: &mut Command) -> (String, String) {
    let (status, out, err) = end(cmd);
    assert_eq!(status, Some(0), "{out}\n{err}");
    (out, err)
}

fn refusal(cmd: &mut Command, expected: &str) -> String {
    let (status, out, err) = end(cmd);
    assert_eq!((status, &*out), (Some(1), ""), "{err}");
    assert_eq!(code(&err), expected, "{err}");
    err
}

#[track_caller]
fn one_password_refusal(owner: &Owner, err: &str) {
    assert!(err.contains("1Password") && err.contains("OP_"), "{err}");
    assert!(
        err.contains("sign-in") && err.contains("Leave out"),
        "{err}"
    );
    assert!(
        !err.contains(MARK) && !err.contains("Give the value"),
        "{err}"
    );
    assert!(owner.runs().is_empty() && owner.yards().is_empty());
    owner.nothing_is_left();
}

#[test]
fn one_password_names_stop_the_start_and_the_preview() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    for argument in [
        "OP_A=marker-private",
        "OP_VAULT=marker-private",
        "op_A=marker-private",
        "OP_CONNECT_HOST=marker-private",
        "OP_A",
    ] {
        let run = |options: &[&str]| {
            let mut cmd = owner.run(options);
            cmd.env("OP_A", MARK).args(["-e", argument]).args(RAW);
            cmd
        };
        let shown = traced_preview(
            &owner.base,
            &mut run(&["--dry-run"]),
            Some("invalid-command"),
            false,
        );
        one_password_refusal(&owner, &shown);
        let err = refusal(&mut run(&[]), "invalid-command");
        one_password_refusal(&owner, &err);
        let name = argument.split('=').next().unwrap();
        assert!(err.contains(&format!("The variable {name} ")), "{err}");
    }
    let args = ["-e", "OPX_A=plain", "-e", "OPTIONS=other"];
    let plan = traced_preview(
        &owner.base,
        owner.run(&["--dry-run"]).args(args).args(RAW),
        None,
        true,
    );
    assert!(plan.contains("Supplied and route variables: OPX_A, OPTIONS\n"));
    let read = ["--", "/bin/sh", "-c", r#"echo "$OPX_A" "$OPTIONS""#];
    assert_eq!(success(owner.run(&args).args(read)).0, "plain other\n");
    owner.nothing_is_left();
}

fn earlier_approval(owner: &Owner, project: &Path, settings: &str) {
    let store = approvals_dir_path(&owner.paths()).unwrap();
    let grant = GrantedProject::from_identity(&identify_project(project).unwrap()).unwrap();
    let dir = store.join(&grant.id);
    sandyard::folders::ensure_private_dir(&dir).unwrap();
    let digest = format!("{:x}", Sha256::digest(settings));
    let index = json!({
        "schema_version": 1,
        "project": grant,
        "versions": [{"digest": digest, "approved_at": "2026-12-18T12:00:00.000Z"}],
        "absent": false,
    });
    helpers::write(&dir.join("index.json"), index.to_string(), 0o600);
    helpers::write(&dir.join(format!("{digest}.bytes")), settings, 0o600);
    let (listed, _) = success(owner.sandyard().args(["approve", "--list"]));
    assert!(
        listed.contains(&digest) && !listed.contains("DAMAGED"),
        "{listed}"
    );
}

#[test]
fn one_password_names_in_earlier_approvals_are_checked_again() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let file = project.join(SETTINGS_FILE_NAME);
    let settings = "[env]\nOP_VAULT = 'marker-private'\n";
    fs::write(&file, settings).unwrap();
    let store = approvals_dir_path(&owner.paths()).unwrap();
    let err = refusal(owner.sandyard().arg("approve"), "invalid-rules");
    one_password_refusal(&owner, &err);
    assert!(err.contains("In .sandyard.toml, env.OP_VAULT"), "{err}");
    assert!(!store.exists());

    // A version approved when OP_VAULT was allowed. Both the index and the stored bytes
    // must match the file, so that only the check of its variables can stop the run.
    earlier_approval(&owner, &project, settings);
    let shown = traced_preview(
        &owner.base,
        owner.run(&["--dry-run"]).args(RAW),
        Some("invalid-rules"),
        false,
    );
    one_password_refusal(&owner, &shown);
    assert!(shown.contains(SETTINGS_FILE_NAME), "{shown}");
    let err = refusal(&mut owner.run(RAW), "invalid-rules");
    one_password_refusal(&owner, &err);
    assert!(err.contains("In .sandyard.toml, env.OP_VAULT"), "{err}");

    fs::write(file, settings.replace("OP_VAULT", "OPX_A")).unwrap();
    approve(&owner, &project, Approval::File);
    let mut run = owner.script(r#"echo "$OPX_A""#);
    assert_eq!(success(&mut run).0, format!("{MARK}\n"));
    owner.nothing_is_left();
}

/// A name after `--` reaches the key command even with a leading dash. Check how far that
/// command read by keeping a second handle to the same open file.
#[test]
fn a_key_name_is_checked_before_the_key_is_read() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let file = owner.base.join("input");
    fs::write(&file, "marker-private-fake-key-0123456789\n").unwrap();
    let input = fs::File::open(file).unwrap();
    let add = |name: &str| {
        let mut cmd = owner.sandyard();
        cmd.args(["key", "add", "--project", ".", "--host", "shop.example"])
            .args(["--header", "x-api-key", "--path", "/v1/", "--", name])
            .stdin(input.try_clone().unwrap());
        cmd
    };
    let err = refusal(&mut add("-b"), "invalid-rules");
    assert!(err.contains("does not begin with a dash: -b"), "{err}");
    assert!(err.contains("Take another name."), "{err}");
    assert_eq!((&input).stream_position().unwrap(), 0);
    success(&mut add("a-b"));
    assert_eq!(
        (&input).stream_position().unwrap(),
        input.metadata().unwrap().len()
    );
    owner.rules("allowed_servers = ['shop.example']\n");
    let plan = traced_preview(&owner.base, owner.run(&["--dry-run"]).args(RAW), None, true);
    assert!(
        plan.contains("Key route: a-b -> shop.example:443"),
        "{plan}"
    );
    assert!(owner.runs().is_empty() && owner.yards().is_empty());
    owner.nothing_is_left();
}

/// Just below the minimum even rounding to a whole percent would give 10%. Check what a
/// real start records at the boundary, without the usual test fixture's `--cpus` override.
#[test]
fn the_smallest_cpu_limit_works_on_the_command_line_and_in_files() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let run = |options: &[&str]| {
        let mut cmd = owner.sandyard();
        cmd.args(["run", "--memory", "512M", "--max-processes", "128"])
            .args(["--time-limit", "120s"])
            .args(options)
            .args(RAW)
            .stdin(Stdio::null());
        cmd
    };
    let refused = |cmd: &mut Command, source: &str| {
        let err = refusal(cmd, "invalid-rules");
        let why = "The smallest number of processors is 0.1, and 0.0999 is less.";
        assert!(err.contains(&format!("{source}{why}")), "{err}");
        assert!(owner.runs().is_empty() && owner.yards().is_empty());
        owner.nothing_is_left();
        err
    };
    let accepted = |options: &[&str]| {
        let (out, _) = success(&mut run(options));
        assert_eq!(out, "ENTERED\n");
        let LogEvent::Start { limits, .. } = &events(&owner)[0] else {
            panic!("missing start");
        };
        assert_eq!(limits.cpu_quota_percent, 10);
        owner.nothing_is_left();
    };
    let preview_cpu = |options: &[&str], source: &str| {
        let args = [&["--dry-run"][..], options].concat();
        let text = traced_preview(&owner.base, &mut run(&args), Some("invalid-rules"), false);
        assert!(
            text.contains("at least 0.1") && text.contains(source),
            "{text}"
        );
        assert!(!text.contains("0.0999") && !text.contains("-0.5"), "{text}");
        assert!(!text.contains(owner.base.to_str().unwrap()));
    };
    for value in ["0", "-0.5"] {
        preview_cpu(&["--cpus", value], "--cpus");
        for table in ["limits", "shared"] {
            owner.rules(&format!("[{table}]\ncpus = {value}\n"));
            preview_cpu(&[], "config.toml");
        }
        owner.rules("");
    }
    let low = ["--cpus", "0.0999"];
    preview_cpu(&low, "--cpus");
    let err = refused(&mut run(&low), "");
    assert!(err.contains("Give at least 0.1 processors."), "{err}");
    for table in ["limits", "shared"] {
        owner.rules(&format!("[{table}]\ncpus = 0.0999\n"));
        preview_cpu(&[], "config.toml");
        let err = refused(&mut run(&[]), &format!("\"{table}.cpus\": "));
        let file = owner.paths().config_file;
        let fix = format!("Correct {}, then run the command again.", file.display());
        assert!(err.contains(&fix), "{err}");
    }
    owner.rules("");
    let project = owner.base.join("project");
    let file = project.join(SETTINGS_FILE_NAME);
    for value in ["0", "-0.5"] {
        let settings = format!("[limits]\ncpus = {value}\n");
        fs::write(&file, &settings).unwrap();
        earlier_approval(&owner, &project, &settings);
        preview_cpu(&[], SETTINGS_FILE_NAME);
        fs::remove_file(&file).unwrap();
        success(owner.sandyard().arg("approve").arg("--revoke-all"));
    }
    let settings = "[limits]\ncpus = 0.0999\n";
    fs::write(&file, settings).unwrap();
    let source = "In .sandyard.toml, limits.cpus: ";
    let fix = "Set limits.cpus to at least 0.1 in .sandyard.toml, then run `sandyard approve`.";
    let err = refused(owner.sandyard().arg("approve"), source);
    assert!(err.contains(fix), "{err}");
    earlier_approval(&owner, &project, settings);
    preview_cpu(&[], SETTINGS_FILE_NAME);
    let err = refused(&mut run(&[]), source);
    assert!(err.contains(fix), "{err}");
    fs::remove_file(&file).unwrap();
    success(owner.sandyard().arg("approve").arg("--revoke-all"));

    accepted(&["--cpus", "0.1"]);
    owner.rules("[limits]\ncpus = 0.1\n");
    accepted(&[]);
    owner.rules("");
    fs::write(file, "[limits]\ncpus = 0.1\n").unwrap();
    approve(&owner, &project, Approval::File);
    accepted(&[]);

    let yard_rules = owner.paths().yards_dir.join("yard-1/rules.toml");
    for value in ["0", "-0.5"] {
        let settings = format!("[limits]\ncpus = {value}\n");
        helpers::write(&yard_rules, settings, 0o600);
        preview_cpu(&[], "rules.toml");
    }
    helpers::write(&yard_rules, settings, 0o600);
    preview_cpu(&[], "rules.toml");
    let err = refusal(&mut run(&[]), "invalid-rules");
    assert!(
        err.contains(&format!("Correct {}", yard_rules.display())),
        "{err}"
    );
    helpers::write(&yard_rules, "[limits]\ncpus = 0.1\n", 0o600);
    accepted(&[]);
}

#[test]
fn configuration_refusals_match_and_binding_waits() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    // Every refusal here is before the account lookup in `resolve`.
    let same = |words: &[&str], reason: &str| {
        traced_preview(
            &owner.base,
            owner.run(&["--dry-run"]).args(words),
            Some(reason),
            false,
        );
        let err = refusal(&mut owner.run(words), reason);
        owner.nothing_is_left();
        err
    };
    let file = project.join(SETTINGS_FILE_NAME);
    fs::write(&file, "[env]\nMODE = 'marker-private'\n").unwrap();
    same(RAW, "approval-required");
    // The bytes are approved. Only reaching them through a link must change the answer.
    approve(&owner, &project, Approval::File);
    let outside = owner.base.join("marker-private.toml");
    fs::rename(&file, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &file).unwrap();
    let link = ".sandyard.toml must be a regular file, not a symbolic link.";
    let shown = traced_preview(
        &owner.base,
        owner.run(&["--dry-run"]).args(RAW),
        Some("unsafe-folder"),
        false,
    );
    assert!(shown.contains(link), "{shown}");
    let err = refusal(&mut owner.run(RAW), "unsafe-folder");
    assert!(err.contains(link), "{err}");
    assert!(owner.runs().is_empty() && owner.yards().is_empty());
    owner.nothing_is_left();
    fs::remove_file(&file).unwrap();
    fs::rename(&outside, &file).unwrap();
    let plan = traced_preview(&owner.base, owner.run(&["--dry-run"]).args(RAW), None, true);
    assert!(
        plan.contains("Supplied and route variables: MODE\n"),
        "{plan}"
    );
    owner.rules("allowed_servers = ['marker-private/']\n");
    same(RAW, "invalid-rules");
    owner.rules("[limits]\ntmp_size = '0M'\n");
    same(RAW, "invalid-rules");
    owner.rules("");
    let held = helpers::servers::bind_non_ephemeral_loopback_excluding(&[]);
    let port = held.local_addr().unwrap().port();
    let fixed = format!("{port}:3000");
    let args = ["-p", &fixed, "--", "echo", "ENTERED"];
    let text = traced_preview(
        &owner.base,
        owner.run(&["--dry-run"]).args(args),
        None,
        true,
    );
    assert!(text.contains(&format!(
        "Host port {port} -> yard port 3000 (binding pending)"
    )));
    let err = refusal(&mut owner.run(&args), "invalid-command");
    assert!(
        err.contains(&format!("127.0.0.1:{port}")) && err.contains("os error 98"),
        "{err}"
    );
    drop(held);
    // Another program can take the number as soon as it is let go. Then the start is tried with
    // another one.
    let mut spec = fixed.clone();
    for tries_left in (0..3).rev() {
        let (status, out, err) = end(&mut owner.run(&["-p", &spec, "--", "echo", "ENTERED"]));
        let busy = err.contains("Could not listen on") && err.contains("os error 98");
        if busy && tries_left > 0 {
            let next = helpers::servers::bind_non_ephemeral_loopback_excluding(&[port]);
            spec = format!("{}:3000", next.local_addr().unwrap().port());
            continue;
        }
        assert_eq!((status, &*out), (Some(0), "ENTERED\n"), "{err}");
        break;
    }
    success(owner.sandyard().args(["deny", "api.anthropic.com"]));
    same(&["claude"], "invalid-rules");
    key(&owner, "api.anthropic.com", None);
    same(&["claude"], "key-unassigned");
}

fn events(owner: &Owner) -> Vec<LogEvent> {
    let run = owner.runs().pop().unwrap();
    let log = read_run_log(&owner.paths().logs_dir.join(format!("{run}.jsonl"))).unwrap();
    assert!(log.problems.is_empty());
    log.events
}

#[test]
fn a_start_reads_grants_and_approvals_again() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let file = project.join(SETTINGS_FILE_NAME);
    let settings = "allowed_servers = ['shop.example']\n[env]\nMODE = 'marker-private'\n";
    fs::write(&file, settings).unwrap();
    approve(&owner, &project, Approval::File);
    let plan = || traced_preview(&owner.base, owner.run(&["--dry-run"]).args(RAW), None, true);
    let first = plan();
    assert!(
        first.contains("Direct servers: shop.example:443\n") && first.contains("Key routes: none")
    );
    key(&owner, "shop.example", Some(project.clone()));
    let (out, err) = success(&mut owner.run(RAW));
    assert_eq!(out, "ENTERED\n");
    assert!(err.contains("MODE=marker-private"));
    assert!(
        events(&owner)
            .iter()
            .any(|e| matches!(e, LogEvent::Access {routes, ..} if routes == &["shop"]))
    );
    let next = plan();
    assert!(next.contains("Key route: shop -> shop.example:443"));
    fs::write(&file, settings.replace("private", "privatX")).unwrap();
    let runs = owner.runs();
    let err = refusal(&mut owner.run(RAW), "approval-required");
    assert!(err.contains("marker-privatX"), "{err}");
    assert_eq!(owner.runs(), runs);
    // The approval check is in `Asked::read`, before the account lookup.
    let err = traced_preview(
        &owner.base,
        owner.run(&["--dry-run"]).args(RAW),
        Some("approval-required"),
        false,
    );
    assert!(!err.contains("marker-privatX"));
    owner.nothing_is_left();
}

// strace writes down these calls of every process and thread, with their arguments. What is not
// known to only look is a fault, so no kind of writing has to be listed here.
const WATCHED: &str = "trace=%file,%network,%process,fchmod,fchown,ftruncate,fallocate,fsetxattr,\
    fremovexattr,copy_file_range,io_uring_setup,kill,tkill,tgkill,pidfd_send_signal";
const LOOKS: &[&str] = &[
    "access",
    "clone",
    "clone3",
    "exit",
    "exit_group",
    "faccessat",
    "faccessat2",
    "fork",
    "getcwd",
    "lstat",
    "newfstatat",
    "readlink",
    "readlinkat",
    "stat",
    "statfs",
    "statx",
    "vfork",
    "wait4",
    "waitid",
    "chdir",
    "fchdir",
];
/// The question for the home of this account.
const LOOKUP: [&str; 2] = ["/usr/bin/timeout", "/usr/bin/getent"];
/// Git, which a preview starts to see the branch and the commit.
const GIT: &str = "/usr/bin/git";

fn traced(cmd: &Command, log: &Path) -> Command {
    let mut trace = Command::new("/usr/bin/strace");
    trace
        .env_clear()
        .envs(
            cmd.get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .args(["-f", "-y", "-qq", "-s", "4096", "-e", "signal=none"])
        .args(["-e", WATCHED, "-o"])
        .arg(log)
        .arg(cmd.get_program())
        .args(cmd.get_args());
    if let Some(folder) = cmd.get_current_dir() {
        trace.current_dir(folder);
    }
    trace
}

/// The programs that were started, in this order, and every call that does more than look.
/// What the two programs of `LOOKUP` do themselves does not count.
fn programs_and_faults(trace: &str) -> (Vec<String>, Vec<String>) {
    let calls: Vec<(&str, &str, &str)> = trace
        .lines()
        .filter_map(|line| {
            let (pid, call) = line.split_once(' ')?;
            // The second half of a call that another one interrupted starts with `<... `.
            let (name, arguments) = call.trim_start().split_once('(')?;
            let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
            name.chars().all(is_name).then_some((pid, name, arguments))
        })
        .collect();
    let path = |arguments: &str| arguments.split('"').nth(1).unwrap_or_default().to_owned();
    let starts = |name: &str| name.starts_with("execve");
    let git_timeout = |arguments: &str| path(arguments) == LOOKUP[0] && arguments.contains(GIT);
    let (mut programs, mut faults, mut in_lookup, mut git_groups) =
        (vec![], vec![], vec![], vec![]);
    for (pid, name, arguments) in &calls {
        if starts(name) {
            let started = path(arguments);
            programs.push(started.clone());
            // Only after this process has become timeout or getent. A later exec of Git is checked.
            if started == LOOKUP[0] || started == LOOKUP[1] {
                if !in_lookup.contains(pid) {
                    in_lookup.push(*pid);
                }
            } else {
                in_lookup.retain(|held| held != pid);
            }
            if git_timeout(arguments) && !git_groups.contains(pid) {
                git_groups.push(*pid);
            }
            continue;
        }
        let writes = ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"];
        let only_reads = name.starts_with("open")
            && (!writes.iter().any(|flag| arguments.contains(flag))
                || path(arguments) == "/dev/null");
        if !(LOOKS.contains(name) || only_reads || in_lookup.contains(pid)) {
            faults.push(format!("{name}({arguments}"));
        }
    }
    // After Git ends, Sandyard kills the group of that timeout child, and no other group.
    faults.retain(|fault| {
        let Some(rest) = fault.strip_prefix("kill(-") else {
            return true;
        };
        let Some((group, signal)) = rest.split_once(',') else {
            return true;
        };
        !(signal.contains("SIGKILL") && git_groups.iter().any(|pid| *pid == group.trim()))
    });
    (programs, faults)
}

/// `closed` is a folder that the preview does not open.
#[track_caller]
fn traced_preview_beside(
    closed: Option<&Path>,
    base: &Path,
    cmd: &mut Command,
    refused: Option<&str>,
    expect_lookup: bool,
) -> String {
    // Outside of `base`, whose entries are compared.
    let log = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let text = preview(base, &mut traced(cmd, log.path()), refused);
    let trace = String::from_utf8_lossy(&fs::read(log.path()).unwrap()).into_owned();
    let (programs, faults) = programs_and_faults(&trace);
    assert_eq!(faults, [""; 0]);
    if expect_lookup {
        assert_eq!(programs[0], cmd.get_program().to_str().unwrap());
        for program in &programs[1..] {
            assert!(
                program == LOOKUP[0] || program == LOOKUP[1] || program == GIT,
                "{programs:?}"
            );
        }
        assert!(programs.iter().any(|program| program == LOOKUP[1]));
    } else {
        assert_eq!(programs, [cmd.get_program().to_str().unwrap()]);
    }
    if let Some(closed) = closed {
        // strace adds its path to every open file.
        assert!(
            !trace.contains(&format!("<{}", closed.display())),
            "{trace}"
        );
    }
    text
}

#[track_caller]
fn traced_preview(
    base: &Path,
    cmd: &mut Command,
    refused: Option<&str>,
    expect_lookup: bool,
) -> String {
    traced_preview_beside(None, base, cmd, refused, expect_lookup)
}

/// Each of these must be a fault, otherwise the other tests prove nothing.
#[test]
fn the_trace_sees_every_kind_of_writing_and_every_program() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let log = tempfile::NamedTempFile::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut control = Command::new("/usr/bin/python3");
    control
        .current_dir(dir.path())
        .args(["-I", "-c", CONTROL])
        .env("PATH", "/usr/bin:/bin");
    success(&mut traced(&control, log.path()));
    let trace = fs::read_to_string(log.path()).unwrap();
    let (programs, faults) = programs_and_faults(&trace);
    assert_eq!(programs, ["/usr/bin/python3", "/usr/bin/true"]);
    // Arm64 has only the newer calls. Two of them have a name of their own, and `unlinkat` removes
    // files and folders, so there its arguments say which one it was.
    let (chmod, fchmod, unlink, rmdir) = if cfg!(target_arch = "aarch64") {
        (
            "fchmodat(",
            "fchmod(",
            "\"moved\", 0)",
            "\"folder\", AT_REMOVEDIR)",
        )
    } else {
        ("chmod", "fchmod", "unlink", "rmdir")
    };
    for wanted in [
        "\"thread\", O_WRONLY|O_CREAT",
        "\"child\", O_WRONLY|O_CREAT",
        "\"both\", O_RDWR",
        "mkdir",
        "rename",
        "link",
        "symlink",
        chmod,
        fchmod,
        "truncate",
        "ftruncate",
        "utime",
        "setxattr",
        unlink,
        rmdir,
        "bind(",
        "listen(",
        "connect(",
        "kill(",
    ] {
        let is_seen = |fault: &String| match wanted.starts_with('"') {
            true => fault.contains(wanted),
            false => fault.starts_with(wanted),
        };
        assert!(faults.iter().any(is_seen), "{wanted}: {faults:#?}");
    }
    assert!(trace.contains(&format!("<{}/folder", dir.path().display())));
}

/// Git is checked like every other program. A write or a network call of Git is a fault, and the
/// kill of a group is allowed only for the timeout that started that Git.
#[test]
fn git_writes_and_other_group_kills_are_faults() {
    let git_write = "\
10 execve(\"/usr/bin/timeout\", [\"/usr/bin/timeout\", \"--kill-after=5\", \"300\", \"/usr/bin/git\"], 0x0) = 0
11 execve(\"/usr/bin/git\", [\"/usr/bin/git\", \"config\"], 0x0) = 0
11 openat(AT_FDCWD, \"lock\", O_WRONLY|O_CREAT, 0666) = 3
10 kill(-10, SIGKILL) = 0
1 kill(-99, SIGKILL) = 0
";
    let (_, faults) = programs_and_faults(git_write);
    assert!(
        faults
            .iter()
            .any(|fault| fault.contains("O_WRONLY|O_CREAT")),
        "{faults:#?}"
    );
    assert!(
        faults.iter().any(|fault| fault.starts_with("kill(-99")),
        "{faults:#?}"
    );
    assert!(
        !faults.iter().any(|fault| fault.starts_with("kill(-10")),
        "{faults:#?}"
    );
    let git_network = "\
11 execve(\"/usr/bin/git\", [\"/usr/bin/git\", \"config\"], 0x0) = 0
11 socket(AF_UNIX, SOCK_STREAM, 0) = 3
";
    let (_, faults) = programs_and_faults(git_network);
    assert!(
        faults.iter().any(|fault| fault.starts_with("socket(")),
        "{faults:#?}"
    );
    let before_exec = "\
12 chdir(\"/tmp\") = 0
12 socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, [3, 4]) = 0
12 execve(\"/usr/bin/timeout\", [\"/usr/bin/timeout\", \"5\", \"/usr/bin/getent\"], 0x0) = 0
";
    let (_, faults) = programs_and_faults(before_exec);
    assert!(
        faults.iter().any(|fault| fault.starts_with("socketpair(")),
        "{faults:#?}"
    );
}

const CONTROL: &str = r#"
import os, signal, socket, subprocess, threading
def thread(): open('thread', 'w').close()
t = threading.Thread(target=thread); t.start(); t.join()
if not os.fork():
    open('child', 'w').close()
    os._exit(0)
os.wait()
os.mkdir('folder')
os.listdir('folder')
with open('thread', 'r+') as f: os.ftruncate(f.fileno(), 1); os.fchmod(f.fileno(), 0o600)
os.close(os.open('both', os.O_RDWR | os.O_CREAT))
os.truncate('thread', 0); os.chmod('thread', 0o600); os.utime('thread')
try: os.setxattr('thread', 'user.a', b'')
except OSError: pass
os.link('thread', 'hard'); os.symlink('thread', 'soft'); os.rename('hard', 'moved')
os.unlink('moved'); os.rmdir('folder')
s = socket.create_server(('127.0.0.1', 0))
socket.create_connection(s.getsockname()).close()
os.kill(os.getpid(), 0)
subprocess.run(['/usr/bin/true'], check=True)
"#;

#[test]
fn preview_leaves_recovery_login_and_services_alone() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let paths = owner.paths();
    let agent = owner.program("tools/claude", "#!/bin/sh\necho ENTERED\n");
    owner.rules(&format!("tool_dirs = [{:?}]\n", agent.parent().unwrap()));
    let identity = identify_project(&project).unwrap();
    let (yard, lock) = acquire_yard(&paths, &identity, Some(PresetKind::Claude), None).unwrap();
    let yard = sandyard::yards::finalize_staging_yard(&yard).unwrap();
    drop(lock);
    // Even a metadata-only login check would reject a directory in place of the sign-in.
    fs::create_dir_all(yard.yard_home.join(".claude/.credentials.json")).unwrap();
    let (stage, lock) = acquire_yard(&paths, &identity, None, None).unwrap();
    let unfinished = stage.staging_dir.unwrap();
    fs::write(unfinished.join("entered"), "waiting").unwrap();
    drop(lock);
    let plan = |args: &[&str], reason, expect_lookup: bool| {
        traced_preview_beside(
            Some(&yard.yard_home),
            &owner.base,
            owner
                .sandyard()
                .args(["run", "--dry-run", "-p", "3000"])
                .args(args),
            reason,
            expect_lookup,
        )
    };
    let text = plan(&["--yard", "claude-1", "claude"], None, true);
    assert!(text.contains("existing yard claude-1") && text.contains("Recovery at start"));
    assert!(plan(&["--rm", "claude"], None, true).contains("new yard claude-2"));
    // `--skip-key` with an unknown name is refused while the rules are loaded,
    // before the account lookup.
    plan(
        &["--rm", "--skip-key", MARK, "claude"],
        Some("invalid-command"),
        false,
    );
    plan(
        &["--yard", "claude-1", "--skip-key", MARK, "claude"],
        Some("invalid-command"),
        false,
    );
    let state = paths.yards_dir.with_file_name("upgrade").join("state");
    let current = fs::read(&state).unwrap();
    fs::write(&state, "migrating\n").unwrap();
    assert!(plan(&["--rm", "claude"], Some("upgrade-blocked"), false).contains("interrupted"));
    fs::write(state, current).unwrap();
    let err = refusal(
        &mut owner.run(&["--yard", "claude-1", "claude"]),
        "unsafe-folder",
    );
    assert!(
        err.contains(".credentials.json") && err.contains("is not an ordinary file"),
        "{err}"
    );
    assert!(!unfinished.exists());
    owner.nothing_is_left();
}

// The rule check for a push grant must run only at launch. Give the real starter a loopback
// stand-in, a fresh signing key and a test certificate. No repository is contacted.
const GITHUB: &str = r#"
from http.server import BaseHTTPRequestHandler, HTTPServer
import json, ssl, subprocess, sys, threading, time
from pathlib import Path
def openssl(args):
    subprocess.run(['openssl', *args.split()], check=True, stderr=subprocess.PIPE)
openssl('req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=TestCA -keyout ca.key -out ca.pem')
openssl('req -new -newkey rsa:2048 -nodes -subj /CN=api.github.com -keyout server.key -out server.csr')
Path('ext').write_text('subjectAltName=DNS:api.github.com,DNS:github.com\n')
openssl('x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.pem')
openssl('genrsa -out app.pem 2048')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def reply(self, status, data):
        with open('requests','a') as out: print(self.path, file=out)
        body = json.dumps(data).encode() if data else b''
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        assert self.path == '/app/installations/8/access_tokens'
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.reply(201, dict(token='marker-private-token', repository_selection='selected',
            expires_at=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(time.time()+3600)),
            permissions=dict(request['permissions'],metadata='read'), repositories=[dict(id=7,name='repo')]))
    def do_DELETE(self):
        self.reply(204,None)
    def do_GET(self):
        path = self.path.split('?')[0].removeprefix('/repos/owner/repo')
        self.reply(200, {
            '':dict(id=7,full_name='owner/repo',default_branch='main',fork=False),
            '/installation':dict(id=8,app_id=9),
            '/rulesets':[dict(id=42,target='branch')],
            '/rulesets/42':dict(id=42,name='main',target='branch',enforcement='active',
                current_user_can_bypass='never',conditions=dict(ref_name=dict(include=['~DEFAULT_BRANCH'],exclude=[])),
                rules=[dict(type='update')]),
            '/rules/branches/main':[dict(type='update',ruleset_id=42)]
        }[path])

server = HTTPServer(('127.0.0.1',0),Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('server.pem','server.key')
server.socket = ctx.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
print(server.server_port,flush=True)
sys.stdin.read()
server.shutdown()
server.server_close()
"#;

struct Github(std::process::Child);

impl Drop for Github {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let result = self.0.wait();
        if !std::thread::panicking() {
            assert!(result.unwrap().success());
        }
    }
}

fn pushing(owner: &Owner, project: &Path) -> Github {
    use sandyard::push::github::{ProjectPushConfig, store_app_for_test};
    use std::os::unix::fs::DirBuilderExt;
    let server = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-I", "-c", GITHUB])
        .current_dir(&owner.base)
        .stdout(Stdio::piped())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut github = Github(server);
    let mut port = String::new();
    BufReader::new(github.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port.trim().parse().unwrap();
    let paths = owner.paths();
    let ca = owner.base.join("ca.pem");
    fs::write(
        paths.config_file.with_file_name("test-github"),
        format!("127.0.0.1:{port} {}\n", ca.display()),
    )
    .unwrap();
    let id = identify_project(project).unwrap();
    let pem = fs::read(owner.base.join("app.pem")).unwrap();
    store_app_for_test(
        &paths,
        9,
        Some(&pem),
        None,
        &[(&id.project_id, &id.grant_id)],
    )
    .unwrap();
    let config = ProjectPushConfig {
        project_id: id.project_id.clone(),
        repository: "owner/repo".into(),
        repository_id: 7,
        installation_id: 8,
        app_id: 9,
        all_yards: true,
        enabled_yards: Default::default(),
        disabled_yards: Default::default(),
    };
    let dir = paths.yards_dir.with_file_name("push").join("projects");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    helpers::write(
        &dir.join(format!("{}.json", id.project_id)),
        serde_json::to_vec(&config).unwrap(),
        0o600,
    );
    github
}

// Both the stand-in agent and the raw command return their guide and serve one request on
// each port. Reading the guide first tells the test that the servers are listening.
const JOB: &str = r#"
import socket,sys
assert '--dry-run' in sys.argv
servers = [socket.create_server(('127.0.0.1', p)) for p in (3000,3001)]
print(open('/run/sandyard/yard.json').read().strip(), flush=True)
for s in servers:
    s.settimeout(20)
    with s.accept()[0] as c:
        c.sendall(str(s.getsockname()[1]).encode())
"#;

/// A yard shows the folders of `tool_dirs` too, so a preview must not say that it shows none.
#[test]
fn a_preview_names_the_tool_folders() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let dry_run = || {
        let mut command = owner.run(&[]);
        command.args(["--dry-run", "--", "/usr/bin/true"]);
        preview(&owner.base, &mut command, None)
    };
    let none = dry_run();
    assert!(none.contains("\nRead-only folders: none\n"), "{none}");
    let tool = owner.program("tools/a-tool", "#!/bin/sh\n");
    let folder = tool.parent().unwrap();
    owner.rules(&format!("tool_dirs = [{folder:?}]\n"));
    let text = dry_run();
    let line = format!("\nTool folder, read-only: {folder:?}\n");
    assert!(text.contains(&line), "{text}");
    assert!(!text.contains("Read-only folders: none"), "{text}");
}

#[test]
fn live_preset_and_raw_command_match_their_starts() {
    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let project = owner.base.join("project");
    let tree = owner.base.join("linked");
    git(
        &project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "linked",
            tree.to_str().unwrap(),
        ],
    );
    let tool = owner.program("tools/claude", &format!("#!/usr/bin/python3 -I\n{JOB}"));
    owner.rules(&format!("tool_dirs = [{:?}]\n", tool.parent().unwrap()));
    let docs = owner.base.join("manual");
    fs::create_dir(&docs).unwrap();
    let settings = "preset = 'claude'\nlive = true\nallowed_servers = ['blocked.example','direct.example:8443','api.anthropic.com']\n\
        publish = ['9999']\n[env]\nMODE = 'marker-private'\n[limits]\nmemory = '384MiB'\n";
    fs::write(tree.join(SETTINGS_FILE_NAME), settings).unwrap();
    let approval = approve(&owner, &tree, Approval::File);
    let digest = approval
        .lines()
        .find_map(|l| l.strip_prefix("SHA-256: "))
        .unwrap();
    success(owner.sandyard().args(["deny", "blocked.example"]));
    key(&owner, "api.anthropic.com", Some(project.clone()));
    let _github = pushing(&owner, &project);
    let requests = owner.base.join("requests");
    for live in [true, false] {
        let preset = live.then_some(PresetKind::Claude);
        let identity = identify_project(&tree).unwrap();
        let (layout, lock) = acquire_yard(&owner.paths(), &identity, preset, None).unwrap();
        helpers::write(
            &layout.yard_rules_file,
            "allowed_servers = ['yard.example']\n",
            0o600,
        );
        let yard = sandyard::yards::finalize_staging_yard(&layout).unwrap();
        drop(lock);

        let free = helpers::servers::bind_non_ephemeral_loopback_excluding(&[3000, 3001]);
        let fixed = free.local_addr().unwrap().port();
        let mapping = format!("{fixed}:3000");
        let run = |dry: bool| {
            let mut cmd = owner.run(&[]);
            cmd.current_dir(&tree);
            if dry {
                cmd.arg("--dry-run");
            }
            cmd.arg("--read-only").arg(&docs).args([
                "-e",
                "TYPED=marker-private-typed",
                "-p",
                &mapping,
                "-p",
                "3001",
            ]);
            if live {
                cmd.args(["claude", "--"]);
            } else {
                cmd.args(["--no-live", "--", "/usr/bin/python3", "-I", "-c", JOB]);
            }
            cmd.args(["--dry-run", "marker-private-argument"]);
            cmd
        };
        let text = traced_preview(&owner.base, &mut run(true), None, true);
        assert!(!requests.exists());
        drop(free);
        let mut child = run(false)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        if line.is_empty() {
            panic!("no guide: {}", words(wait(child)).2);
        }
        let guide: Value = serde_json::from_str(&line).unwrap();
        let auto = u16::try_from(guide["ports"][1]["host_port"].as_u64().unwrap()).unwrap();
        assert_ne!(auto, fixed);
        for (host, inside) in [(fixed, "3000"), (auto, "3001")] {
            let mut socket = TcpStream::connect(("127.0.0.1", host)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut answer = [0; 4];
            socket.read_exact(&mut answer).unwrap();
            assert_eq!(answer, inside.as_bytes());
        }
        let (status, _, message) = words(wait(child));
        assert_eq!(status, Some(0), "{message}");
        owner.nothing_is_left();
        assert!(
            fs::read_to_string(&requests)
                .unwrap()
                .contains("rules/branches/main")
        );
        fs::remove_file(&requests).unwrap();
        // A program that a part of the yard has just started holds its listeners until it runs.
        let closed_by = Instant::now() + Duration::from_secs(2);
        for port in [fixed, auto] {
            loop {
                match TcpStream::connect(("127.0.0.1", port)) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                    other => assert!(Instant::now() < closed_by, "{port} is open: {other:?}"),
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let warning = if live {
            "only Sandyard's filter checks the names"
        } else {
            "Both nono and Sandyard's filter check each name"
        };
        assert!(text.contains(warning) && message.contains(warning));
        assert!(
            message.contains("MODE=marker-private")
                && message.contains("TYPED=marker-private-typed")
        );
        assert!(text.contains("Push: on\nPull requests: on\n"));
        assert_eq!(guide["push"], true);
        assert_eq!(guide["pull_requests"], true);
        assert_eq!(guide["read_only_folders"], json!(["/var/ro/manual"]));
        assert!(text.contains(&format!(
            "Read-only: {:?} -> \"{}\"",
            docs,
            guide["read_only_folders"][0].as_str().unwrap()
        )));
        assert!(text.contains(&format!("existing yard {}.", yard.yard_id)));
        let records = events(&owner);
        let LogEvent::Start {
            preset: started,
            allowed_servers,
            limits,
            shared_cpu_quota_percent,
            ..
        } = &records[0]
        else {
            panic!()
        };
        assert_eq!(*started, preset);
        assert!(text.contains(&format!(
            "Agent: {}\n",
            started.map_or("raw command", |p| p.as_str())
        )));
        let servers = allowed_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        assert!(servers.contains("yard.example:443") && servers.contains("direct.example:8443"));
        assert!(
            text.contains(&format!("Direct servers: {servers}\n")),
            "{text}"
        );
        assert_eq!(guide["servers"], json!(allowed_servers));
        assert_eq!(limits.memory_bytes, 512 << 20);
        let without = shared_cpu_max().starts_with("max");
        assert_eq!(shared_cpu_quota_percent.is_none(), without);
        assert_eq!(
            text.contains(" of memory, no CPU limit\n"),
            without,
            "{text}"
        );
        let cpu = shared_cpu_quota_percent.map_or(limits.cpu_quota_percent, |shared| {
            limits.cpu_quota_percent.min(shared)
        });
        assert!(text.contains(&format!(
            "Yard limits: {} of memory, {} processes, {}% CPU, {}, {} of temporary space\n",
            sandyard::types::shown_bytes(limits.memory_bytes),
            limits.max_processes,
            cpu,
            sandyard::types::duration(limits.runtime_limit_secs),
            sandyard::types::shown_bytes(limits.tmpfs_size_bytes)
        )));
        let denied: Vec<_> = records
            .iter()
            .filter_map(|e| match e {
                LogEvent::ServerDenied { host, port, .. } => Some(format!("{host}:{port}")),
                _ => None,
            })
            .collect();
        assert_eq!(denied, ["blocked.example:443"]);
        assert!(text.contains(&format!(
            "Excluded by owner denial: {} (project).",
            denied[0]
        )));
        let access = records
            .iter()
            .find(|e| matches!(e, LogEvent::Access { .. }))
            .unwrap();
        let LogEvent::Access {
            live: actual,
            variables,
            routes,
            ports,
            settings,
            ..
        } = access
        else {
            unreachable!()
        };
        assert_eq!(*actual, live);
        assert!(text.contains(if live { "Live: on\n" } else { "Live: off\n" }));
        assert_eq!(settings.as_deref(), Some(digest));
        assert!(text.contains(&format!("Approved settings: {digest}\n")));
        assert_eq!(guide["variables"], json!(variables));
        assert!(
            text.contains(&format!(
                "Supplied and route variables: {}\n",
                variables.join(", ")
            )),
            "{text}"
        );
        assert_eq!(guide["routes"], json!(["shop"]));
        assert_eq!(routes.len(), 3);
        for route in ["shop", "push", "pulls"] {
            assert!(routes.iter().any(|r| r == route));
        }
        assert!(text.contains("Key route: shop -> api.anthropic.com:443\n"));
        assert_eq!(ports.len(), 2);
        assert_eq!((ports[0].host_port, ports[0].yard_port), (fixed, 3000));
        assert_eq!((ports[1].host_port, ports[1].yard_port), (auto, 3001));
        let mappings: Vec<_> = text
            .lines()
            .filter(|l| l.starts_with("Host port "))
            .collect();
        assert_eq!(
            mappings,
            [
                format!("Host port {fixed} -> yard port 3000 (binding pending)"),
                "Host port automatic -> yard port 3001 (binding pending)".into()
            ]
        );
        for p in ports {
            assert!(
                message.contains(&format!(
                    "Published: 127.0.0.1:{} -> port {} of yard",
                    p.host_port, p.yard_port
                )),
                "{message}"
            );
        }
    }
}

/// F200 end-to-end: `check`, `check --json`, side-effect-free `--dry-run` (ordinary and `--live`),
/// real start text, `yard.{txt,json}` before and after a live refresh, and actual socket bind
/// behavior inside the yard must all agree on both allowed and blocked systems.
#[test]
fn preview_start_and_guide_agree_with_real_socket_behavior_and_refresh() {
    use sandyard::socket_wall::{BLOCKED_HELP, ONLY_START_CONFIRMS, SOCKETS_BLOCKED, SOCKETS_WORK};

    const LIVE_BLOCKED: &str = "it still keeps its walls around files, programs and local \
        sockets, and its record.";
    const LIVE_OWN: &str = "it still keeps its walls around files and programs, and its \
        record, while the starter's Landlock layer keeps outside sockets out.";
    const ORDINARY: &str = "Both nono and Sandyard's filter check each name, and nono reads its \
        list only at the start, so `allow` works from the next start.";

    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let own = helpers::needs::own_sockets();
    let expected_summary = if own { SOCKETS_WORK } else { SOCKETS_BLOCKED };
    let unexpected_summary = if own { SOCKETS_BLOCKED } else { SOCKETS_WORK };

    // 1. `check` (plain text and JSON): reports socket_files apart from required checks and never
    // fails solely because socket files are blocked.
    let (code, check_txt, check_err) = end(owner.sandyard().arg("check"));
    assert_eq!(code, Some(0), "{check_txt}{check_err}");
    assert!(
        check_txt.contains(&format!("socket-files: {expected_summary}\n")),
        "{check_txt}"
    );
    assert!(!check_txt.contains(unexpected_summary), "{check_txt}");
    assert_eq!(check_txt.contains(BLOCKED_HELP), !own, "{check_txt}");

    let (code, check_json_raw, check_json_err) = end(owner.sandyard().args(["check", "--json"]));
    assert_eq!(code, Some(0), "{check_json_raw}{check_json_err}");
    let check_json: Value = serde_json::from_str(&check_json_raw).unwrap();
    let sf = &check_json["data"]["socket_files"];
    assert_eq!(sf["allowed"], json!(own), "{check_json}");
    assert_eq!(sf["summary"], json!(expected_summary), "{check_json}");
    assert_eq!(sf["help"].is_null(), own, "{check_json}");

    // 2. Side-effect-free preview (ordinary and --live): same status + "Only the start can confirm
    // this." + matching --live wording.
    for live in [false, true] {
        let args: &[&str] = if live {
            &["--dry-run", "--live", "--", "/usr/bin/true"]
        } else {
            &["--dry-run", "--", "/usr/bin/true"]
        };
        let text = traced_preview(&owner.base, &mut owner.run(args), None, true);
        assert!(
            text.contains(&format!("Socket files: {expected_summary}.")),
            "{text}"
        );
        assert!(text.contains(ONLY_START_CONFIRMS), "{text}");
        assert!(!text.contains(unexpected_summary), "{text}");
        assert_eq!(text.contains(BLOCKED_HELP), !own, "{text}");
        if live {
            let want_live = if own { LIVE_OWN } else { LIVE_BLOCKED };
            let unwant_live = if own { LIVE_BLOCKED } else { LIVE_OWN };
            assert!(text.contains(want_live), "{text}");
            assert!(!text.contains(unwant_live), "{text}");
        } else {
            assert!(text.contains(ORDINARY), "{text}");
        }
    }

    // 3. Real --live yard: verify start text, yard.{txt,json} before refresh, yard.{txt,json}
    // after a live `sandyard allow` refresh, and real AF_UNIX bind behavior.
    const SOCKET_AND_GUIDE: &str = r#"
import errno, json, os, socket, time
def read_guide():
    j = json.loads(open('/run/sandyard/yard.json').read())
    t = open('/run/sandyard/yard.txt').read()
    return {'json': j, 'txt': t}
first = read_guide()
print(json.dumps({'phase': 'before', 'guide': first}), flush=True)
end = time.monotonic() + 20
second = first
while time.monotonic() < end:
    cur = read_guide()
    if cur['json']['generation'] > first['json']['generation'] and any(
        s['host'] == 'refresh.example' for s in cur['json']['servers']
    ):
        second = cur
        break
    time.sleep(0.05)
try:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind('/tmp/s8-real.sock')
        os.unlink('/tmp/s8-real.sock')
        bind = 'ok'
    finally:
        s.close()
except OSError as e:
    bind = errno.errorcode[e.errno]
print(json.dumps({'phase': 'after', 'guide': second, 'bind': bind}), flush=True)
"#;
    let mut child = owner
        .run(&[
            "--live",
            "--",
            "/usr/bin/python3",
            "-I",
            "-c",
            SOCKET_AND_GUIDE,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut first_line = String::new();
    out.read_line(&mut first_line).unwrap();
    let first: Value = serde_json::from_str(&first_line)
        .unwrap_or_else(|e| panic!("before guide: {e}: {first_line:?}"));
    assert_eq!(first["phase"], "before");

    // Trigger a real LiveGuide::refresh while the yard runs.
    let (allow_code, allow_out, allow_err) =
        end(owner.sandyard().args(["allow", "refresh.example"]));
    assert_eq!(allow_code, Some(0), "{allow_out}{allow_err}");

    let mut second_line = String::new();
    out.read_line(&mut second_line).unwrap();
    let second: Value = serde_json::from_str(&second_line)
        .unwrap_or_else(|e| panic!("after guide: {e}: {second_line:?}"));
    assert_eq!(second["phase"], "after");
    let (status, _, start_err) = words(wait(child));
    assert_eq!(status, Some(0), "{start_err}");

    // Verify real --live start text (one short line, never dumps BLOCKED_HELP or preview suffix).
    let expected_start_line = if own {
        "Socket files: Socket files work in yards here (only sockets made inside this yard)."
    } else {
        "Socket files: They are blocked here (only Arch with a tried kernel allows them). \
         `sandyard check` shows what helps."
    };
    assert!(start_err.contains(expected_start_line), "{start_err}");
    assert!(!start_err.contains(unexpected_summary), "{start_err}");
    assert!(!start_err.contains(ONLY_START_CONFIRMS), "{start_err}");
    assert!(!start_err.contains(BLOCKED_HELP), "{start_err}");
    let want_live = if own { LIVE_OWN } else { LIVE_BLOCKED };
    let unwant_live = if own { LIVE_BLOCKED } else { LIVE_OWN };
    assert!(start_err.contains(want_live), "{start_err}");
    assert!(!start_err.contains(unwant_live), "{start_err}");

    // Verify yard.{txt,json} both before and after refresh.
    let g1 = first["guide"]["json"]["generation"].as_u64().unwrap();
    let g2 = second["guide"]["json"]["generation"].as_u64().unwrap();
    assert!(g2 > g1, "refresh did not advance generation: {g1} -> {g2}");
    let yard_schema: Value =
        serde_json::from_str(include_str!("../docs/schema/yard.json")).unwrap();
    let validator = jsonschema::validator_for(&yard_schema).unwrap();
    for (phase, entry) in [("before", &first["guide"]), ("after", &second["guide"])] {
        let j = &entry["json"];
        let txt = entry["txt"].as_str().unwrap();
        validator.validate(j).unwrap();
        assert_eq!(j["socket_files"], json!(own), "{phase}: {j}");
        assert!(txt.contains(expected_summary), "{phase}: {txt}");
        assert!(!txt.contains(unexpected_summary), "{phase}: {txt}");
        let workarounds = j["workarounds"].as_str().unwrap();
        if own {
            assert!(!txt.contains("node --import tsx"), "{phase}: {txt}");
            assert!(
                !workarounds.contains("BLACK_NUM_WORKERS=1"),
                "{phase}: {workarounds}"
            );
            assert!(
                !workarounds.contains("node --import tsx"),
                "{phase}: {workarounds}"
            );
        } else {
            assert!(txt.contains("node --import tsx"), "{phase}: {txt}");
            assert!(
                workarounds.contains("BLACK_NUM_WORKERS=1"),
                "{phase}: {workarounds}"
            );
        }
    }

    // Verify actual socket bind behavior matches what check, preview, start, and guide said.
    let expected_bind = if own { "ok" } else { "EACCES" };
    assert_eq!(second["bind"], json!(expected_bind), "{second}");

    // 4. Ordinary (non-live) real start text matches too.
    let (ord_code, _, ord_err) = end(&mut owner.run(&["--", "/usr/bin/true"]));
    assert_eq!(ord_code, Some(0), "{ord_err}");
    assert!(ord_err.contains(ORDINARY), "{ord_err}");
    assert!(ord_err.contains(expected_start_line), "{ord_err}");
    assert!(!ord_err.contains(ONLY_START_CONFIRMS), "{ord_err}");
    assert!(!ord_err.contains(BLOCKED_HELP), "{ord_err}");
    owner.nothing_is_left();
}

/// OMP beside Claude across preview, start text, `yard.{txt,json}`, and real socket bind:
/// OMP always reports sockets blocked because of the agent (even on Arch), while Claude reports
/// what the system allows.
#[test]
fn omp_and_claude_preview_start_and_guide_agree_with_real_socket_behavior() {
    use sandyard::socket_wall::{BLOCKED_HELP, ONLY_START_CONFIRMS, SOCKETS_BLOCKED, SOCKETS_WORK};

    let _guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(owner) = Owner::new() else { return };
    let own = helpers::needs::own_sockets();

    // 1. Side-effect-free preview: OMP beside Claude.
    let omp_preview = traced_preview(
        &owner.base,
        &mut owner.run(&["--dry-run", "omp"]),
        None,
        true,
    );
    assert!(
        omp_preview.contains(&format!("Socket files: {SOCKETS_BLOCKED}."))
            && omp_preview.contains("This yard runs OMP")
            && omp_preview.contains(ONLY_START_CONFIRMS)
            && omp_preview.contains(BLOCKED_HELP),
        "{omp_preview}"
    );
    assert!(!omp_preview.contains(SOCKETS_WORK), "{omp_preview}");

    let claude_preview = traced_preview(
        &owner.base,
        &mut owner.run(&["--dry-run", "claude"]),
        None,
        true,
    );
    let claude_summary = if own { SOCKETS_WORK } else { SOCKETS_BLOCKED };
    assert!(
        claude_preview.contains(&format!("Socket files: {claude_summary}."))
            && claude_preview.contains(ONLY_START_CONFIRMS)
            && !claude_preview.contains("This yard runs OMP"),
        "{claude_preview}"
    );
    assert_eq!(
        claude_preview.contains(BLOCKED_HELP),
        !own,
        "{claude_preview}"
    );

    // 2. Real starts: stand-in OMP beside stand-in Claude in `tool_dirs`.
    const AGENT_PROBE: &str = r#"#!/usr/bin/python3 -I
import errno, json, os, socket
j = json.loads(open('/run/sandyard/yard.json').read())
t = open('/run/sandyard/yard.txt').read()
try:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind('/tmp/s8-agent.sock')
        os.unlink('/tmp/s8-agent.sock')
        bind = 'ok'
    finally:
        s.close()
except OSError as e:
    bind = errno.errorcode[e.errno]
print(json.dumps({'json': j, 'txt': t, 'bind': bind}))
"#;
    let omp_bin = owner.program("tools/omp", AGENT_PROBE);
    let _claude_bin = owner.program("tools/claude", AGENT_PROBE);
    owner.rules(&format!("tool_dirs = [{:?}]\n", omp_bin.parent().unwrap()));
    key(
        &owner,
        "api.anthropic.com",
        Some(owner.base.join("project")),
    );

    let (omp_code, omp_out, omp_err) = end(&mut owner.run(&["--yard", "omp-y", "omp"]));
    assert_eq!(omp_code, Some(0), "{omp_out}{omp_err}");
    assert_eq!(omp_err.matches("Socket files:").count(), 1, "{omp_err}");
    assert!(
        omp_err.contains(
            "Socket files: They are blocked here (OMP keeps the strict socket filter on every \
             system). See \"A package that needs a local socket\" in the Common problems page of \
             Sandyard's documentation."
        ) && !omp_err.contains("sandyard check")
            && !omp_err.contains(BLOCKED_HELP)
            && !omp_err.contains(ONLY_START_CONFIRMS),
        "{omp_err}"
    );
    let omp_seen: Value = serde_json::from_str(&omp_out).unwrap();
    assert_eq!(omp_seen["bind"], json!("EACCES"), "{omp_seen}");
    assert_eq!(omp_seen["json"]["socket_files"], json!(false), "{omp_seen}");
    assert!(
        omp_seen["txt"]
            .as_str()
            .unwrap()
            .contains("this yard runs OMP")
            && omp_seen["json"]["restrictions"]
                .as_str()
                .unwrap()
                .contains("blocked for OMP on every system")
            && omp_seen["json"]["workarounds"]
                .as_str()
                .unwrap()
                .contains("this yard runs OMP"),
        "{omp_seen}"
    );

    let (claude_code, claude_out, claude_err) =
        end(&mut owner.run(&["--yard", "claude-y", "claude"]));
    assert_eq!(claude_code, Some(0), "{claude_out}{claude_err}");
    assert_eq!(
        claude_err.matches("Socket files:").count(),
        1,
        "{claude_err}"
    );
    let claude_start_line = if own {
        "Socket files: Socket files work in yards here (only sockets made inside this yard)."
    } else {
        "Socket files: They are blocked here (only Arch with a tried kernel allows them). \
         `sandyard check` shows what helps."
    };
    assert!(
        claude_err.contains(claude_start_line)
            && !claude_err.contains("OMP")
            && !claude_err.contains(BLOCKED_HELP)
            && !claude_err.contains(ONLY_START_CONFIRMS),
        "{claude_err}"
    );
    let claude_seen: Value = serde_json::from_str(&claude_out).unwrap();
    assert_eq!(
        claude_seen["bind"],
        json!(if own { "ok" } else { "EACCES" }),
        "{claude_seen}"
    );
    assert_eq!(
        claude_seen["json"]["socket_files"],
        json!(own),
        "{claude_seen}"
    );
    assert!(
        !claude_seen["txt"].as_str().unwrap().contains("OMP")
            && !claude_seen["json"]["workarounds"]
                .as_str()
                .unwrap()
                .contains("OMP"),
        "{claude_seen}"
    );
    owner.nothing_is_left();
}

#[test]
fn snapshot_ignores_sibling_hard_links_and_catches_real_changes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = helpers::scratch();
    let shared = dir.path().join("shared");
    fs::write(&shared, "one\n").unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();

    let base = dir.path().join("base");
    let bin = base.join("bin");
    let sub = base.join("sub");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    let tool = bin.join("tool");
    fs::hard_link(&shared, &tool).unwrap();
    let solo = base.join("solo");
    fs::write(&solo, "solo\n").unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();

    let ctime_of = |p: &Path| {
        let m = p.symlink_metadata().unwrap();
        (m.ctime(), m.ctime_nsec())
    };

    std::thread::sleep(SNAPSHOT_SETTLE);
    let before = snapshot(&base);
    let before_ctime = ctime_of(&tool);
    let extra = dir.path().join("extra");
    std::thread::sleep(SNAPSHOT_SETTLE);
    fs::hard_link(&shared, &extra).unwrap();
    assert_ne!(
        ctime_of(&tool),
        before_ctime,
        "control: sibling hard link must advance ctime"
    );
    assert_eq!(snapshot(&base), before);
    fs::remove_file(&extra).unwrap();
    assert_eq!(snapshot(&base), before);

    // Same-length overwrite of the linked file still turns it red.
    fs::write(&tool, "two\n").unwrap();
    assert_ne!(snapshot(&base), before);

    // Mode change on the linked file still turns it red.
    let before = snapshot(&base);
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Single-link files and directories still check ctime.
    let before = snapshot(&base);
    std::thread::sleep(SNAPSHOT_SETTLE);
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&solo, fs::Permissions::from_mode(0o600)).unwrap();
    assert_ne!(snapshot(&base), before);

    let before = snapshot(&base);
    std::thread::sleep(SNAPSHOT_SETTLE);
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(snapshot(&base), before);

    // Hard-linking a previously single-link file still turns it red.
    let before = snapshot(&base);
    fs::hard_link(&solo, dir.path().join("solo-alias")).unwrap();
    assert_ne!(snapshot(&base), before);
}
