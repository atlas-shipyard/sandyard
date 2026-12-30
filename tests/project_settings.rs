//! Integration tests for `.sandyard.toml` capture, validation, storage, and approval.

mod helpers;

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, Cursor, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};

use helpers::git::git_command;
use helpers::kept::{LETTER, kept};
use helpers::owner::{Owner, end};
use helpers::terminal::Window;
use sandyard::cli::run_with_args;
use sandyard::keys::run_key_add_with;
use sandyard::project_settings::{
    Approval, SETTINGS_FILE_NAME, approvals_dir_path, capture, capture_with_after_read,
    parse_settings, run_approve_with, run_approve_with_after_read,
    run_approve_with_fail_index_write, run_revoke_with_fail_index_write,
};
use sandyard::types::{
    AllowedServer, GrantedProject, KeyBinding, PresetKind, ProjectIdentity, ProjectSettings,
    PublishSpec, REFUSAL_EXIT_CODE, RefusalKind, SandyardPaths,
};
use sandyard::yards::{identify_project, identify_project_with_git_stat};

fn scratch_dir() -> tempfile::TempDir {
    fs::create_dir_all("target").unwrap();
    tempfile::tempdir_in(fs::canonicalize("target").unwrap()).unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-qb", "main"]);
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    git(dir, &["add", "."]);
    git(
        dir,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "init",
        ],
    );
}

fn add_worktree(repo: &Path, dest: &Path, branch: &str) {
    git(
        repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            branch,
            dest.to_str().unwrap(),
        ],
    );
}

fn clone_repo(src: &Path, dest: &Path) {
    let parent = dest.parent().unwrap();
    fs::create_dir_all(parent).unwrap();
    git(
        parent,
        &["clone", "-q", src.to_str().unwrap(), dest.to_str().unwrap()],
    );
}

fn write_settings(root: &Path, bytes: &[u8]) {
    fs::write(root.join(SETTINGS_FILE_NAME), bytes).unwrap();
}

fn id_of(repo: &Path) -> ProjectIdentity {
    identify_project(repo).unwrap()
}

fn grant_of(repo: &Path) -> GrantedProject {
    GrantedProject::from_identity(&id_of(repo)).unwrap()
}

fn approve_interactive(
    paths: &SandyardPaths,
    project: &Path,
    action: Approval,
    reply: &str,
) -> (Result<i32, sandyard::types::Refusal>, String) {
    let mut stdin = Cursor::new(reply.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let res = run_approve_with(paths, Some(project), action, true, &mut stdin, &mut stdout);
    (res, String::from_utf8(stdout).unwrap())
}

fn add_test_key(paths: &SandyardPaths, name: &str, host: &str, port: u16, secret: &str) {
    let binding = KeyBinding {
        name: name.to_owned(),
        host: host.to_owned(),
        port,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    let mut input = Cursor::new(format!("{secret}\n").into_bytes());
    let no_creds = Path::new("/nonexistent/systemd-creds");
    run_key_add_with(
        paths,
        &binding,
        false,
        &mut input,
        &mut io::sink(),
        &mut io::sink(),
        Some(no_creds),
    )
    .unwrap();
}

fn plant_approval_record(
    paths: &SandyardPaths,
    grant: &GrantedProject,
    raw_bytes: &[u8],
) -> PathBuf {
    let store = approvals_dir_path(paths).unwrap();
    let share_sandyard = store.parent().unwrap();
    fs::create_dir_all(share_sandyard).unwrap();
    fs::set_permissions(share_sandyard, Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&store).unwrap();
    fs::set_permissions(&store, Permissions::from_mode(0o700)).unwrap();
    let proj_dir = store.join(&grant.id);
    fs::create_dir_all(&proj_dir).unwrap();
    fs::set_permissions(&proj_dir, Permissions::from_mode(0o700)).unwrap();
    let digest = sha256(raw_bytes);
    let blob = proj_dir.join(format!("{digest}.bytes"));
    fs::write(&blob, raw_bytes).unwrap();
    fs::set_permissions(&blob, Permissions::from_mode(0o600)).unwrap();
    let index = proj_dir.join("index.json");
    let json = serde_json::json!({
        "schema_version": 1,
        "project": grant,
        "versions": [{
            "digest": digest,
            "approved_at": "2026-12-18T12:00:00.000Z"
        }],
        "absent": false
    });
    fs::write(&index, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    fs::set_permissions(&index, Permissions::from_mode(0o600)).unwrap();
    proj_dir
}

fn sandyard_cmd(paths: &SandyardPaths) -> Command {
    let base = paths
        .yards_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandyard"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base.join("home"))
        .env("XDG_CONFIG_HOME", base.join("config"))
        .env("XDG_DATA_HOME", base.join("share"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_RUNTIME_DIR", base.join("runtime"));
    cmd
}

/// A `BufRead` that runs a side-effect callback right before returning the confirmation line.
struct HookedStdin {
    hook: Option<Box<dyn FnOnce()>>,
    inner: Cursor<Vec<u8>>,
}

impl HookedStdin {
    fn new(reply: &str, hook: impl FnOnce() + 'static) -> Self {
        Self {
            hook: Some(Box::new(hook)),
            inner: Cursor::new(reply.as_bytes().to_vec()),
        }
    }
}

impl Read for HookedStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(hook) = self.hook.take() {
            hook();
        }
        self.inner.read(buf)
    }
}

impl BufRead for HookedStdin {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(hook) = self.hook.take() {
            hook();
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn approve_cli_option_conflicts_and_help_text() {
    for args in [
        "approve --list --absent",
        "approve --revoke-all --revoke abc",
        "approve --revoke abc --list",
        "approve --absent --revoke-all",
        "approve --absent --revoke abc",
        "approve --list --revoke-all",
    ] {
        let dir = scratch_dir();
        let paths = SandyardPaths::with_base(dir.path());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = run_with_args(
            std::iter::once("sandyard").chain(args.split_whitespace()),
            &paths,
            &mut out,
            &mut err,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(status, REFUSAL_EXIT_CODE, "{args}: {text}");
        assert!(
            text.starts_with("sandyard: refused: invalid-command\n")
                && text.contains("cannot be used with"),
            "{args}: {text}"
        );
    }
    let dir = scratch_dir();
    let paths = SandyardPaths::with_base(dir.path());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_with_args(["sandyard", "approve", "--all"], &paths, &mut out, &mut err);
    assert_eq!(status, REFUSAL_EXIT_CODE);

    for help_args in [&["--help"][..], &["approve", "--help"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_sandyard"))
            .args(help_args)
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        for line in text.lines() {
            if line.trim_start().starts_with("approve ") || help_args.first() == Some(&"approve") {
                assert!(
                    !line.contains("not built yet"),
                    "stale help line in {help_args:?}: {line}"
                );
            }
        }
    }
}

#[test]
fn repeating_absent_agrees_with_the_list_after_the_last_version_is_revoked() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let bytes = b"live = true\n";
    write_settings(&repo, bytes);
    let approve = |action| {
        let (res, out) = approve_interactive(&paths, &repo, action, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
        out
    };
    approve(Approval::File);
    fs::remove_file(repo.join(SETTINGS_FILE_NAME)).unwrap();
    let first = approve(Approval::Absent);
    assert!(first.contains("Approved running without"), "{first}");
    approve(Approval::Revoke(sha256(bytes)));
    assert!(approve(Approval::List).contains("Absence: approved"));
    assert_eq!(approve(Approval::Absent), first);
    assert!(approve(Approval::List).contains("Absence: approved"));
}

#[test]
fn missing_file_without_approvals_creates_nothing() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let store = approvals_dir_path(&paths).unwrap();

    assert_eq!(capture(&paths, &project).unwrap(), None);
    assert!(!store.exists());

    let (res, out) = approve_interactive(&paths, &repo, Approval::List, "");
    assert_eq!(res.unwrap(), 0);
    assert!(out.contains("No approved project settings"), "{out}");
    assert!(!store.exists());

    let (res, out) = approve_interactive(&paths, &repo, Approval::Absent, "");
    assert_eq!(res.unwrap(), 0);
    assert!(out.contains("already allowed"), "{out}");
    assert!(!store.exists());

    // `--revoke-all --project DIR` with no approvals refuses and names DIR.
    let err = approve_interactive(&paths, &repo, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidCommand);
    assert!(err.message.contains("No approvals found"), "{err}");
    assert!(err.message.contains(repo.to_str().unwrap()), "{err}");
    assert!(!store.exists());
}

#[test]
fn non_interactive_stdout_redirect_and_declined_approval_save_nothing() {
    let tmp = scratch_dir();
    let base = tmp.path().join("xdg");
    let paths = SandyardPaths::with_base(&base);
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    write_settings(&repo, b"live = false\n");
    let store = approvals_dir_path(&paths).unwrap();

    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let err = run_approve_with(
        &paths,
        Some(&repo),
        Approval::File,
        false,
        &mut stdin,
        &mut stdout,
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidCommand);
    assert!(err.message.contains("interactive terminal"), "{err}");
    assert!(!store.exists());

    let mut cmd = sandyard_cmd(&paths);
    let out = cmd
        .args(["approve", "--project", repo.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("interactive terminal"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!store.exists());

    // Real PTY on stdin with stdout redirected to a file must refuse.
    let log_file = tmp.path().join("redirected-stdout.log");
    let pty_stdout_script = r#"
import os, pty, subprocess, sys
bin_path, repo, base, log_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
master, slave = pty.openpty()
env = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.path.join(base, "home"),
    "XDG_CONFIG_HOME": os.path.join(base, "config"),
    "XDG_DATA_HOME": os.path.join(base, "share"),
    "XDG_STATE_HOME": os.path.join(base, "state"),
    "XDG_RUNTIME_DIR": os.path.join(base, "runtime"),
}
with open(log_path, "wb") as out_f:
    proc = subprocess.Popen(
        [bin_path, "approve", "--project", repo],
        stdin=slave, stdout=out_f, stderr=subprocess.PIPE, env=env, close_fds=True,
    )
    os.close(slave)
    _, stderr = proc.communicate(timeout=10)
os.close(master)
sys.stderr.buffer.write(stderr)
sys.exit(proc.returncode)
"#;
    let out = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-I", "-c", pty_stdout_script])
        .arg(env!("CARGO_BIN_EXE_sandyard"))
        .arg(&repo)
        .arg(&base)
        .arg(&log_file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("interactive terminal"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!store.exists());

    for reply in ["", "\n", "n\n", "no\n", "y\n", "YES\n", "yes please\n"] {
        let (res, preview) = approve_interactive(&paths, &repo, Approval::File, reply);
        let err = res.unwrap_err();
        assert_eq!(err.kind, RefusalKind::ApprovalRequired, "reply={reply:?}");
        assert!(preview.contains("Approve these settings?"), "{preview}");
        assert!(!store.exists(), "reply={reply:?}");
    }

    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );
}

#[test]
fn pty_type_ahead_before_prompt_is_discarded() {
    let tmp = scratch_dir();
    let base = tmp.path().join("xdg");
    let paths = SandyardPaths::with_base(&base);
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let raw = b"allowed_servers = [\"typeahead.example\"]\n";
    write_settings(&repo, raw);

    let script = r#"
import os, pty, select, subprocess, sys, time

bin_path, repo, base, after_reply = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
master, slave = pty.openpty()
os.write(master, b"yes\n")
env = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.path.join(base, "home"),
    "XDG_CONFIG_HOME": os.path.join(base, "config"),
    "XDG_DATA_HOME": os.path.join(base, "share"),
    "XDG_STATE_HOME": os.path.join(base, "state"),
    "XDG_RUNTIME_DIR": os.path.join(base, "runtime"),
}
proc = subprocess.Popen(
    [bin_path, "approve", "--project", repo],
    stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
)
os.close(slave)
buf = b""
saw_prompt = False
deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not saw_prompt and b"Approve these settings?" in buf:
            saw_prompt = True
            time.sleep(0.35)
            assert proc.poll() is None, f"pre-typed yes approved unseen bytes! output={buf!r}"
            os.write(master, after_reply.encode() + b"\n")
    elif proc.poll() is not None:
        break
os.close(master)
code = proc.wait(timeout=10)
sys.stdout.buffer.write(buf)
assert saw_prompt, f"prompt never appeared: {buf!r}"
sys.exit(code)
"#;

    let out = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-I", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sandyard"))
        .arg(&repo)
        .arg(&base)
        .arg("no")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(REFUSAL_EXIT_CODE),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );

    let out = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-I", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sandyard"))
        .arg(&repo)
        .arg(&base)
        .arg("yes")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        capture(&paths, &project).unwrap().unwrap().digest,
        sha256(raw)
    );
}

#[test]
fn preview_escapes_contents_and_env_values_explains_effects_and_diffs_against_latest() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let grant = grant_of(&repo);

    let secret_one = format!("fake-marker-{}-one", "a1b2c3d4");
    let secret_two = format!("fake-marker-{}-two", "e5f60718");
    add_test_key(&paths, "shop", "shop.example", 443, &secret_one);
    add_test_key(&paths, "anthropic", "api.anthropic.com", 443, &secret_two);
    add_test_key(&paths, "unrelated", "other.example", 443, "unrelated-val");

    let raw = concat!(
        "# comment with tab\tand bidi \u{202e} and zwsp \u{200b} and nel \u{85} and csi \u{9b}\r\n",
        "preset = \"claude\"\n",
        "allowed_servers = [\"shop.example\", \"pkg.example:8443\"]\n",
        "live = true\n",
        "publish = [\"4000:80\", \"3000\"]\n",
        "\n",
        "[limits]\n",
        "memory = \"512MiB\"\n",
        "max_processes = 128\n",
        "cpus = 1.5\n",
        "time_limit = \"2h\"\n",
        "tmp_size = \"64MiB\"\n",
        "\n",
        "[env]\n",
        "APP_MODE = \"dev\"\n",
        "BIDI_VAL = \"ab\u{202e}cd\"\n",
        "TRAILING_SPACES = \"hi  \"\n",
    );
    write_settings(&repo, raw.as_bytes());
    let expected_digest = sha256(raw.as_bytes());

    let (res, out) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0);

    assert!(out.contains(&expected_digest), "{out}");
    assert!(out.contains("preset = \"claude\""), "{out}");
    assert!(!out.contains(r#"preset = \"claude\""#), "{out}");

    assert!(!out.contains('\r'), "raw CR leaked: {out:?}");
    assert!(!out.contains('\t'), "raw TAB leaked: {out:?}");
    assert!(!out.contains('\x1b'), "raw ESC leaked: {out:?}");
    assert!(!out.contains('\u{85}'), "raw NEL leaked: {out:?}");
    assert!(!out.contains('\u{9b}'), "raw CSI leaked: {out:?}");
    assert!(!out.contains('\u{202e}'), "raw RLO leaked: {out:?}");
    assert!(!out.contains('\u{200b}'), "raw ZWSP leaked: {out:?}");
    assert!(out.contains(r"\t"), "{out}");
    assert!(out.contains(r"\r"), "{out}");
    assert!(out.contains(r"\u{85}"), "{out}");
    assert!(out.contains(r"\u{9b}"), "{out}");
    assert!(out.contains(r"\u{202e}"), "{out}");
    assert!(out.contains(r"\u{200b}"), "{out}");

    assert!(out.contains("APP_MODE = \"dev\""), "{out}");
    assert!(out.contains("BIDI_VAL = \"ab\\u{202e}cd\""), "{out}");
    assert!(out.contains("TRAILING_SPACES = \"hi  \""), "{out}");

    assert!(out.contains("Default preset: claude"), "{out}");
    assert!(out.contains("Preset servers (claude):"), "{out}");
    assert!(out.contains("api.anthropic.com:443"), "{out}");

    assert!(out.contains("pkg.example:8443"), "{out}");
    assert!(out.contains("shop.example:443"), "{out}");
    assert!(out.contains("drops the second hostname check"), "{out}");
    assert!(out.contains("host port 4000 -> yard port 80"), "{out}");
    assert!(
        out.contains("automatic host port -> yard port 3000"),
        "{out}"
    );
    assert!(out.contains("loopback"), "{out}");
    assert!(out.contains("memory 512 MiB"), "{out}");
    assert!(out.contains("max_processes 128"), "{out}");
    assert!(out.contains("cpus 1.5"), "{out}");
    assert!(out.contains("time_limit 2h"), "{out}");
    assert!(out.contains("tmp_size 64 MiB"), "{out}");

    assert!(out.contains("shop (shop.example:443)"), "{out}");
    assert!(out.contains("anthropic (api.anthropic.com:443)"), "{out}");
    assert!(!out.contains("unrelated"), "{out}");
    assert!(!out.contains(&secret_one), "secret leaked: {out}");
    assert!(!out.contains(&secret_two), "secret leaked: {out}");

    let summary_pos = out.find("Summary: ").unwrap();
    let prompt_pos = out.find("Approve these settings?").unwrap();
    assert!(summary_pos < prompt_pos, "{out}");
    let summary_line = out[summary_pos..].lines().next().unwrap();
    assert!(
        summary_line.contains("live=enabled (single check)"),
        "{summary_line}"
    );
    assert!(
        summary_line.contains("ports=4000:80, auto:3000"),
        "{summary_line}"
    );
    assert!(summary_line.contains("memory 512 MiB"), "{summary_line}");
    assert!(summary_line.contains("servers=2 (+"), "{summary_line}");
    assert!(summary_line.contains("variables=3"), "{summary_line}");
    assert!(
        summary_line.contains("keys=anthropic, shop"),
        "{summary_line}"
    );

    let store = approvals_dir_path(&paths).unwrap();
    let proj_dir = store.join(&grant.id);
    assert_eq!(fs::metadata(&store).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&proj_dir).unwrap().mode() & 0o7777, 0o700);
    let blob = proj_dir.join(format!("{expected_digest}.bytes"));
    let blob_meta = fs::metadata(&blob).unwrap();
    assert_eq!(blob_meta.mode() & 0o7777, 0o600);
    assert_eq!(blob_meta.nlink(), 1);
    assert_eq!(fs::read(&blob).unwrap(), raw.as_bytes());
    let index_meta = fs::metadata(proj_dir.join("index.json")).unwrap();
    assert_eq!(index_meta.mode() & 0o7777, 0o600);
    assert_eq!(index_meta.nlink(), 1);

    let (res, out) = approve_interactive(&paths, &repo, Approval::File, "");
    assert_eq!(res.unwrap(), 0);
    assert!(out.contains("Already approved"), "{out}");

    let captured = capture(&paths, &project).unwrap().unwrap();
    assert_eq!(captured.digest, expected_digest);
    assert_eq!(captured.settings.preset, Some(PresetKind::Claude));
    assert_eq!(
        captured.settings.allowed_servers,
        vec![
            AllowedServer {
                host: "pkg.example".into(),
                port: 8443
            },
            AllowedServer {
                host: "shop.example".into(),
                port: 443
            },
        ]
    );
    assert_eq!(captured.settings.live, Some(true));
    assert_eq!(
        captured.settings.publish,
        vec![
            PublishSpec {
                host_port: Some(4000),
                yard_port: 80
            },
            PublishSpec {
                host_port: None,
                yard_port: 3000
            },
        ]
    );
    assert_eq!(
        captured.settings.limits.memory_bytes,
        Some(512 * 1024 * 1024)
    );
    assert_eq!(captured.settings.limits.max_processes, Some(128));
    assert_eq!(captured.settings.limits.cpu_quota_percent, Some(150));
    assert_eq!(captured.settings.limits.runtime_limit_secs, Some(7200));
    assert_eq!(captured.settings.tmpfs_size_bytes, Some(64 * 1024 * 1024));
    assert_eq!(captured.settings.env.len(), 3);

    // Approve B, then preview C: diff must compare against B (latest), NOT oldest!
    let bytes_b = b"allowed_servers = [\"second-version.example\"]\n";
    let digest_b = sha256(bytes_b);
    write_settings(&repo, bytes_b);
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    let bytes_c = b"allowed_servers = [\"third-version.example\"]\n";
    write_settings(&repo, bytes_c);
    let (res_c, preview_c) = approve_interactive(&paths, &repo, Approval::File, "no\n");
    assert_eq!(res_c.unwrap_err().kind, RefusalKind::ApprovalRequired);
    assert!(
        preview_c.contains(&format!(
            "Changes from latest approved version ({digest_b})"
        )),
        "{preview_c}"
    );
    assert!(
        preview_c.contains("- allowed_servers = [\"second-version.example\"]"),
        "{preview_c}"
    );
    assert!(
        preview_c.contains("+ allowed_servers = [\"third-version.example\"]"),
        "{preview_c}"
    );
    assert!(!preview_c.contains(&expected_digest), "{preview_c}");
}

#[test]
fn diff_shows_every_changed_line_without_truncation() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);

    // 1. One change at each end of a 200-line file, with a new `allowed_servers` line at the end.
    let base_lines: Vec<String> = (0..200).map(|i| format!("# filler line {i}")).collect();
    let base_text = format!("{}\n", base_lines.join("\n"));
    write_settings(&repo, base_text.as_bytes());
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );

    let mut ends_lines = base_lines.clone();
    ends_lines[0] = "# changed first line".into();
    ends_lines.push("allowed_servers = [\"hidden-at-end.example\"]".into());
    let ends_text = format!("{}\n", ends_lines.join("\n"));
    write_settings(&repo, ends_text.as_bytes());
    let err_ends = capture(&paths, &project).unwrap_err();
    assert_eq!(err_ends.kind, RefusalKind::ApprovalRequired);
    assert!(err_ends.message.contains("- # filler line 0"), "{err_ends}");
    assert!(
        err_ends.message.contains("+ # changed first line"),
        "{err_ends}"
    );
    assert!(
        err_ends
            .message
            .contains("+ allowed_servers = [\"hidden-at-end.example\"]"),
        "{err_ends}"
    );
    assert!(
        err_ends.message.contains("unchanged lines omitted"),
        "{err_ends}"
    );
    assert!(
        !err_ends.message.contains("more added lines omitted"),
        "{err_ends}"
    );

    // 2. Two changes in the middle of a long file.
    let mut mid_lines = base_lines.clone();
    mid_lines[40] = "# mid-change-one".into();
    mid_lines[140] = "# mid-change-two".into();
    let mid_text = format!("{}\n", mid_lines.join("\n"));
    write_settings(&repo, mid_text.as_bytes());
    let err_mid = capture(&paths, &project).unwrap_err();
    assert_eq!(err_mid.kind, RefusalKind::ApprovalRequired);
    assert!(err_mid.message.contains("+ # mid-change-one"), "{err_mid}");
    assert!(err_mid.message.contains("+ # mid-change-two"), "{err_mid}");
    assert!(
        err_mid.message.contains("unchanged lines omitted"),
        "{err_mid}"
    );

    // A line that is only taken away shows too, with nothing added beside it.
    let mut fewer_lines = base_lines.clone();
    fewer_lines.remove(100);
    write_settings(&repo, format!("{}\n", fewer_lines.join("\n")).as_bytes());
    let err_fewer = capture(&paths, &project).unwrap_err();
    assert!(
        err_fewer.message.contains("\n- # filler line 100\n"),
        "{err_fewer}"
    );
    assert!(!err_fewer.message.contains("\n+ "), "{err_fewer}");
    // 3. The `\…(` case: must never be mistaken for a truncation marker.
    let ellip_old = "env = { A = 'x', B = \"old\" }\n";
    let ellip_new = "env = { A = '\\…(', B = \"new-value\" }\n";
    write_settings(&repo, ellip_old.as_bytes());
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    write_settings(&repo, ellip_new.as_bytes());
    let err_ellip = capture(&paths, &project).unwrap_err();
    assert_eq!(err_ellip.kind, RefusalKind::ApprovalRequired);
    assert!(
        err_ellip.message.contains("B = \"new-value\""),
        "{err_ellip}"
    );
    assert!(!err_ellip.message.contains("more bytes)"), "{err_ellip}");

    // 4. A line packed with control characters, bidi, and invalid UTF-8: all escaped, never cut.
    let ctrl_line = b"# \x1b[2J\x07\x00\r\t\xe2\x80\xae\xff tail-sentinel\n";
    write_settings(&repo, ctrl_line);
    let err_ctrl = capture(&paths, &project).unwrap_err();
    assert_eq!(err_ctrl.kind, RefusalKind::ApprovalRequired);
    assert!(err_ctrl.message.contains(r"\x1b[2J"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\x07"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\x00"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\r"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\t"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\u{202e}"), "{err_ctrl}");
    assert!(err_ctrl.message.contains(r"\xff"), "{err_ctrl}");
    assert!(err_ctrl.message.contains("tail-sentinel"), "{err_ctrl}");
    assert!(!err_ctrl.message.contains('\x1b'));
    assert!(!err_ctrl.message.contains('\r'));
    assert!(!err_ctrl.message.contains('\u{202e}'));
}

#[test]
fn an_approval_cannot_write_an_index_too_large_to_read() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("chosen project");
    init_repo(&repo);
    let original = b"# first\n";
    write_settings(&repo, original);
    let approve = || approve_interactive(&paths, &repo, Approval::File, "yes\n").0;
    approve().unwrap();
    let store = approvals_dir_path(&paths).unwrap().join(grant_of(&repo).id);
    let index = store.join("index.json");
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    let encode = |r: &serde_json::Value| serde_json::to_vec_pretty(r).unwrap();
    let first = encode(&record).len();
    let entry = record["versions"][0].clone();
    record["versions"]
        .as_array_mut()
        .unwrap()
        .push(entry.clone());
    let width = encode(&record).len() - first;
    let versions = record["versions"].as_array_mut().unwrap();
    versions.pop();
    for i in 0..(1_048_576 - first) / width {
        let bytes = format!("# version {i}\n");
        let digest = sha256(bytes.as_bytes());
        let mut version = entry.clone();
        version["digest"] = digest.clone().into();
        let blob = store.join(format!("{digest}.bytes"));
        fs::write(&blob, bytes).unwrap();
        fs::set_permissions(blob, Permissions::from_mode(0o600)).unwrap();
        versions.push(version);
    }
    let before = encode(&record);
    assert!(before.len() <= 1_048_576 && before.len() + width > 1_048_576);
    fs::write(&index, &before).unwrap();
    let project = id_of(&repo);
    assert!(capture(&paths, &project).unwrap().is_some());
    let next = b"# one too many\n";
    write_settings(&repo, next);
    let err = approve().unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidRules);
    assert!(err.message.contains("1048576"), "{err}");
    let hint = err.hint.as_deref().unwrap();
    for option in ["--list", "--revoke DIGEST"] {
        let command = format!("sandyard approve {option}");
        assert_eq!(
            named(hint, &command),
            format!("{command} --project '{}'", repo.display())
        );
    }
    assert_eq!(fs::read(index).unwrap(), before);
    assert!(!store.join(format!("{}.bytes", sha256(next))).exists());
    write_settings(&repo, original);
    assert!(capture(&paths, &project).unwrap().is_some());
}

#[test]
fn failed_index_write_removes_new_blob_and_reports_full_disk_truthfully() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let grant = grant_of(&repo);
    let store = approvals_dir_path(&paths).unwrap();
    let proj_dir = store.join(&grant.id);

    let bytes_a = b"allowed_servers = [\"a.example\"]\n";
    let bytes_b = b"allowed_servers = [\"b.example\"]\n";
    let digest_a = sha256(bytes_a);
    let digest_b = sha256(bytes_b);
    write_settings(&repo, bytes_a);

    // 1. First approval hits ENOSPC writing `index.json`: newly written `<digest_a>.bytes` and
    // empty project dir are rolled back so "nothing was written" is true and capture does NOT
    // enter missing-index refusal!
    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let err_first = run_approve_with_fail_index_write(
        &paths,
        Some(&repo),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
        Box::new(|_| Err(io::Error::from_raw_os_error(libc::ENOSPC))),
    )
    .unwrap_err();
    assert_eq!(err_first.kind, RefusalKind::DiskReserveLow, "{err_first}");
    assert!(
        err_first.message.contains("nothing was written"),
        "{err_first}"
    );
    assert!(!proj_dir.join(format!("{digest_a}.bytes")).exists());
    assert!(!proj_dir.join(".index.json.tmp").exists());
    assert!(!proj_dir.exists());
    // Deleting `.sandyard.toml` now returns Ok(None), proving no missing-index leftover remains.
    fs::remove_file(repo.join(SETTINGS_FILE_NAME)).unwrap();
    assert_eq!(capture(&paths, &project).unwrap(), None);

    // 2. Second approval hits ENOSPC writing `index.json`: new `<digest_b>.bytes` is removed,
    // first approval's `<digest_a>.bytes` and `index.json` remain intact!
    write_settings(&repo, bytes_a);
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    let saved_index = fs::read(proj_dir.join("index.json")).unwrap();
    write_settings(&repo, bytes_b);
    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let err_second = run_approve_with_fail_index_write(
        &paths,
        Some(&repo),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
        Box::new(|_| Err(io::Error::from_raw_os_error(libc::ENOSPC))),
    )
    .unwrap_err();
    assert_eq!(err_second.kind, RefusalKind::DiskReserveLow, "{err_second}");
    assert!(
        err_second
            .message
            .contains("the existing file was left unchanged"),
        "{err_second}"
    );
    assert!(!proj_dir.join(format!("{digest_b}.bytes")).exists());
    assert!(!proj_dir.join(".index.json.tmp").exists());
    assert!(proj_dir.join(format!("{digest_a}.bytes")).exists());
    assert_eq!(fs::read(proj_dir.join("index.json")).unwrap(), saved_index);

    // 3. Resuming an interrupted first approval (`<digest_a>.bytes` already existed) that hits
    // ENOSPC does NOT delete the pre-existing `<digest_a>.bytes`!
    fs::remove_file(proj_dir.join("index.json")).unwrap();
    write_settings(&repo, bytes_a);
    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let err_resume = run_approve_with_fail_index_write(
        &paths,
        Some(&repo),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
        Box::new(|_| Err(io::Error::from_raw_os_error(libc::ENOSPC))),
    )
    .unwrap_err();
    assert_eq!(err_resume.kind, RefusalKind::DiskReserveLow, "{err_resume}");
    assert!(proj_dir.join(format!("{digest_a}.bytes")).exists());

    // 4. Fail the rollback too, both on the first approval and with a good version already saved.
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::RevokeAll, "yes\n")
            .0
            .unwrap(),
        0
    );
    let uid = Command::new("/usr/bin/id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        return;
    }
    for (bytes, digest) in [(bytes_a, &digest_a), (bytes_b, &digest_b)] {
        write_settings(&repo, bytes);
        let mut stdin = Cursor::new(b"yes\n".to_vec());
        let mut stdout = Vec::new();
        let err_rb = run_approve_with_fail_index_write(
            &paths,
            Some(&repo),
            Approval::File,
            true,
            &mut stdin,
            &mut stdout,
            Box::new(|dir_path| {
                fs::set_permissions(dir_path, Permissions::from_mode(0o500))?;
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            }),
        )
        .unwrap_err();
        fs::set_permissions(&proj_dir, Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err_rb.kind, RefusalKind::DiskReserveLow, "{err_rb}");
        assert!(
            err_rb.message.contains(&format!("{digest}.bytes")),
            "{err_rb}"
        );
        assert!(err_rb.to_string().contains("--revoke-all"), "{err_rb}");
        assert!(err_rb.to_string().contains("all approvals"), "{err_rb}");
        let hint = err_rb.hint.unwrap();
        assert!(
            hint.contains("retry `sandyard approve --project "),
            "{hint}"
        );
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap();
        let (_, list) = approve_interactive(&paths, &repo, Approval::List, "");
        assert!(list.contains(&digest_a) && list.contains(digest), "{list}");
    }
}

#[test]
fn a_failed_flush_after_the_new_index_keeps_the_version_file() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let proj_dir = approvals_dir_path(&paths)
        .unwrap()
        .join(&grant_of(&repo).id);
    let bytes = b"allowed_servers = [\"a.example\"]\n";
    write_settings(&repo, bytes);

    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let refusal = run_approve_with_fail_index_write(
        &paths,
        Some(&repo),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
        // As if the rename had worked and the flush of the folder had not.
        Box::new(|dir| {
            fs::rename(dir.join(".index.json.tmp"), dir.join("index.json"))?;
            Err(io::Error::from_raw_os_error(libc::EIO))
        }),
    )
    .unwrap_err();
    assert!(
        refusal.message.contains("The approval is saved"),
        "{refusal}"
    );
    assert!(proj_dir.join(format!("{}.bytes", sha256(bytes))).exists());
    assert!(capture(&paths, &project).unwrap().is_some());
}

#[test]
fn a_failed_flush_during_either_change_of_absence_reports_what_is_visible() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let bytes = b"allowed_servers = [\"a.example\"]\n";
    write_settings(&repo, bytes);
    approve_interactive(&paths, &repo, Approval::File, "yes\n")
        .0
        .unwrap();
    fs::remove_file(repo.join(SETTINGS_FILE_NAME)).unwrap();
    for (absent, message) in [
        (true, "Absence is approved"),
        (false, "Absence approval is withdrawn"),
    ] {
        if !absent {
            write_settings(&repo, bytes);
        }
        for after in [false, true] {
            let action = if absent {
                Approval::Absent
            } else {
                Approval::File
            };
            let err = run_approve_with_fail_index_write(
                &paths,
                Some(&repo),
                action,
                true,
                &mut Cursor::new(b"yes\n"),
                &mut Vec::new(),
                Box::new(move |dir| {
                    if after {
                        fs::rename(dir.join(".index.json.tmp"), dir.join("index.json"))?;
                    }
                    Err(io::Error::from_raw_os_error(libc::ENOSPC))
                }),
            )
            .unwrap_err();
            assert_eq!(err.kind, RefusalKind::DiskReserveLow);
            let (_, list) = approve_interactive(&paths, &repo, Approval::List, "");
            assert_eq!(
                list.contains("Absence: approved"),
                absent == after,
                "{list}"
            );
            if after {
                assert!(
                    err.message.contains(message) && err.message.contains("disk did not confirm"),
                    "{err}"
                );
                assert!(!err.message.contains("unchanged"), "{err}");
            } else {
                assert!(err.message.contains("left unchanged"), "{err}");
            }
        }
        if absent {
            assert_eq!(capture(&paths, &project).unwrap(), None);
        } else {
            fs::remove_file(repo.join(SETTINGS_FILE_NAME)).unwrap();
            assert_eq!(
                capture(&paths, &project).unwrap_err().kind,
                RefusalKind::ApprovalRequired
            );
        }
    }
}

/// A revocation whose new index stands, but whose folder the disk did not confirm, says so, and
/// leaves no version file. A file that an earlier revocation left is removed with the last one, so
/// that the record is never damaged and a start without settings goes on.
#[test]
fn a_failed_flush_after_a_revocation_says_so_and_leaves_no_file() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let proj_dir = approvals_dir_path(&paths)
        .unwrap()
        .join(&grant_of(&repo).id);
    let (a, b) = (
        b"allowed_servers = [\"a.example\"]\n",
        b"allowed_servers = [\"b.example\"]\n",
    );
    for bytes in [a, b] {
        write_settings(&repo, bytes);
        let (res, out) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
    }
    let file_of = |bytes: &[u8]| proj_dir.join(format!("{}.bytes", sha256(bytes)));
    let refusal = run_revoke_with_fail_index_write(
        &paths,
        &repo,
        &sha256(a),
        // As if the rename had worked and the flush of the folder had not.
        Box::new(|dir| {
            fs::rename(dir.join(".index.json.tmp"), dir.join("index.json"))?;
            Err(io::Error::from_raw_os_error(libc::EIO))
        }),
    )
    .unwrap_err();
    assert!(
        refusal.message.contains("is revoked, but the disk"),
        "{refusal}"
    );
    assert!(!refusal.message.contains("unchanged"), "{refusal}");
    assert!(!file_of(a).exists() && file_of(b).exists());
    // An earlier version left the file of a revoked version behind.
    fs::write(file_of(a), a).unwrap();
    let (res, out) = approve_interactive(&paths, &repo, Approval::Revoke(sha256(b)), "");
    assert_eq!(res.unwrap(), 0, "{out}");
    let left = fs::read_dir(&proj_dir).map(|d| d.count());
    assert!(!proj_dir.exists(), "{left:?}");
    fs::remove_file(repo.join(".sandyard.toml")).unwrap();
    assert!(capture(&paths, &project).unwrap().is_none());
}

#[test]
fn swap_after_read_never_changes_hash_display_storage_or_result() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);

    let original = b"allowed_servers = [\"safe.example\"]\nlive = false\n";
    let swapped = b"allowed_servers = [\"evil.example\"]\nlive = true\n";
    let orig_digest = sha256(original);
    let swap_digest = sha256(swapped);

    write_settings(&repo, original);
    let repo_clone = repo.clone();
    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    let code = run_approve_with_after_read(
        &paths,
        Some(&repo),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
        Box::new(move || {
            let staged = repo_clone.join(".sandyard.toml.swap");
            fs::write(&staged, swapped).unwrap();
            fs::rename(&staged, repo_clone.join(SETTINGS_FILE_NAME)).unwrap();
        }),
    )
    .unwrap();
    assert_eq!(code, 0);
    let preview = String::from_utf8(stdout).unwrap();
    assert!(preview.contains("safe.example"), "{preview}");
    assert!(!preview.contains("evil.example"), "{preview}");
    assert!(preview.contains(&orig_digest), "{preview}");
    assert!(!preview.contains(&swap_digest), "{preview}");

    let err = capture(&paths, &project).unwrap_err();
    assert_eq!(err.kind, RefusalKind::ApprovalRequired);
    assert!(err.message.contains(&swap_digest), "{err}");

    write_settings(&repo, original);
    let repo_clone = repo.clone();
    let approved = capture_with_after_read(
        &paths,
        &project,
        Box::new(move || {
            let staged = repo_clone.join(".sandyard.toml.swap");
            fs::write(&staged, swapped).unwrap();
            fs::rename(&staged, repo_clone.join(SETTINGS_FILE_NAME)).unwrap();
        }),
    )
    .unwrap()
    .unwrap();
    assert_eq!(approved.digest, orig_digest);
    assert_eq!(approved.settings.live, Some(false));
    assert_eq!(
        approved.settings.allowed_servers,
        vec![AllowedServer {
            host: "safe.example".into(),
            port: 443
        }]
    );
}

#[test]
fn cli_pty_swap_during_prompt_approves_only_original_bytes() {
    let tmp = scratch_dir();
    let base = tmp.path().join("xdg");
    let paths = SandyardPaths::with_base(&base);
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);

    let original = b"allowed_servers = [\"first.example\"]\n";
    let swapped = b"allowed_servers = [\"second.example\"]\n";
    write_settings(&repo, original);

    let script = r#"
import os, pty, select, subprocess, sys, time

bin_path, repo, base = sys.argv[1], sys.argv[2], sys.argv[3]
master, slave = pty.openpty()
env = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.path.join(base, "home"),
    "XDG_CONFIG_HOME": os.path.join(base, "config"),
    "XDG_DATA_HOME": os.path.join(base, "share"),
    "XDG_STATE_HOME": os.path.join(base, "state"),
    "XDG_RUNTIME_DIR": os.path.join(base, "runtime"),
}
proc = subprocess.Popen(
    [bin_path, "approve", "--project", repo],
    stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
)
os.close(slave)
buf = b""
swapped = False
deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if not swapped and b"Approve these settings?" in buf:
            tmp_file = os.path.join(repo, ".sandyard.toml.swap")
            with open(tmp_file, "wb") as f:
                f.write(b'allowed_servers = ["second.example"]\n')
            os.replace(tmp_file, os.path.join(repo, ".sandyard.toml"))
            swapped = True
            os.write(master, b"yes\n")
    elif proc.poll() is not None:
        break
os.close(master)
code = proc.wait(timeout=10)
sys.stdout.buffer.write(buf)
assert swapped, "prompt never appeared"
sys.exit(code)
"#;
    let out = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-I", "-c", script])
        .arg(env!("CARGO_BIN_EXE_sandyard"))
        .arg(&repo)
        .arg(&base)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "pty script failed ({:?}):\nstdout: {text}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("first.example"), "{text}");
    assert!(!text.contains("second.example"), "{text}");

    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );
    assert_eq!(fs::read(repo.join(SETTINGS_FILE_NAME)).unwrap(), swapped);

    write_settings(&repo, original);
    assert_eq!(
        capture(&paths, &project).unwrap().unwrap().digest,
        sha256(original)
    );
}

#[test]
fn repairing_an_approval_cancels_a_pending_confirmation_to_remove_it() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("chosen project");
    init_repo(&repo);
    let bytes = b"allowed_servers = [\"one.example\"]\n";
    write_settings(&repo, bytes);
    approve_interactive(&paths, &repo, Approval::File, "yes\n")
        .0
        .unwrap();
    let store = approvals_dir_path(&paths).unwrap().join(grant_of(&repo).id);
    fs::remove_file(store.join("index.json")).unwrap();
    let other = paths.clone();
    let folder = repo.clone();
    let mut stdin = HookedStdin::new("yes\n", move || {
        approve_interactive(&other, &folder, Approval::File, "yes\n")
            .0
            .unwrap();
        assert!(capture(&other, &id_of(&folder)).unwrap().is_some());
    });
    let mut stdout = Vec::new();
    let result = run_approve_with(
        &paths,
        Some(&repo),
        Approval::RevokeAll,
        true,
        &mut stdin,
        &mut stdout,
    );
    let prompt = String::from_utf8(stdout).unwrap();
    assert!(prompt.contains("Remove the damaged approval record"));
    let err = result.unwrap_err();
    assert_eq!(err.kind, RefusalKind::ApprovalRequired);
    assert!(err.message.contains("changed") && err.message.contains("Nothing was removed"));
    let list = named(err.hint.as_deref().unwrap(), "sandyard approve --list");
    let listed = pasted(&paths, tmp.path(), &list);
    assert!(listed.status.success(), "{list}: {listed:?}");
    let text = String::from_utf8(listed.stdout).unwrap();
    assert!(text.contains(&sha256(bytes)), "{text}");
    assert_eq!(
        capture(&paths, &id_of(&repo)).unwrap().unwrap().digest,
        sha256(bytes)
    );
}

#[test]
fn concurrent_changes_lock_serialization_and_atomic_write() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let wt_a = tmp.path().join("repo-a");
    let wt_b = tmp.path().join("repo-b");
    init_repo(&wt_a);
    add_worktree(&wt_a, &wt_b, "branch-b");
    let proj_a = id_of(&wt_a);
    let proj_b = id_of(&wt_b);
    let grant = grant_of(&wt_a);

    let bytes_a = b"allowed_servers = [\"one.example\"]\n";
    let bytes_b = b"allowed_servers = [\"two.example\"]\n";
    let bytes_c = b"allowed_servers = [\"three.example\"]\n";
    write_settings(&wt_a, bytes_a);
    write_settings(&wt_b, bytes_b);

    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    let paths_for_hook = paths.clone();
    let wt_for_hook = wt_a.clone();
    let mut stdin = HookedStdin::new("yes\n", move || {
        assert_eq!(
            approve_interactive(&paths_for_hook, &wt_for_hook, Approval::RevokeAll, "")
                .0
                .unwrap(),
            0
        );
    });
    let mut stdout = Vec::new();
    let err = run_approve_with(
        &paths,
        Some(&wt_b),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::ApprovalRequired);
    assert!(
        err.message.contains("changed while you were reviewing"),
        "{err}"
    );
    assert!(!approvals_dir_path(&paths).unwrap().join(&grant.id).exists());

    let barrier = Arc::new(Barrier::new(2));
    let paths1 = paths.clone();
    let paths2 = paths.clone();
    let a1 = wt_a.clone();
    let b1 = wt_b.clone();
    let bar1 = barrier.clone();
    let bar2 = barrier.clone();

    let h1 = thread::spawn(move || {
        let mut stdin = HookedStdin::new("yes\n", move || {
            bar1.wait();
        });
        let mut out = Vec::new();
        run_approve_with(
            &paths1,
            Some(&a1),
            Approval::File,
            true,
            &mut stdin,
            &mut out,
        )
    });
    let h2 = thread::spawn(move || {
        let mut stdin = HookedStdin::new("yes\n", move || {
            bar2.wait();
        });
        let mut out = Vec::new();
        run_approve_with(
            &paths2,
            Some(&b1),
            Approval::File,
            true,
            &mut stdin,
            &mut out,
        )
    });
    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(ok_count, 1, "r1={r1:?} r2={r2:?}");
    let loser_err = match (r1, r2) {
        (Err(e), _) | (_, Err(e)) => e,
        _ => unreachable!(),
    };
    assert_eq!(loser_err.kind, RefusalKind::ApprovalRequired);
    assert!(
        loser_err
            .message
            .contains("changed while you were reviewing")
    );

    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert_eq!(
        approve_interactive(&paths, &wt_b, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert_eq!(
        capture(&paths, &proj_a).unwrap().unwrap().digest,
        sha256(bytes_a)
    );
    assert_eq!(
        capture(&paths, &proj_b).unwrap().unwrap().digest,
        sha256(bytes_b)
    );

    // Explicit flock serialization.
    let store_path = approvals_dir_path(&paths).unwrap();
    let held = File::open(&store_path).unwrap();
    held.lock().unwrap();
    let paths_wait = paths.clone();
    let wt_wait = wt_a.clone();
    let waiter =
        thread::spawn(move || approve_interactive(&paths_wait, &wt_wait, Approval::List, ""));
    thread::sleep(Duration::from_millis(80));
    drop(held);
    let (res, list_out) = waiter.join().unwrap();
    assert_eq!(res.unwrap(), 0);
    assert!(list_out.contains(&sha256(bytes_a)), "{list_out}");
    assert!(list_out.contains(&sha256(bytes_b)), "{list_out}");

    // Atomic replacement: an open handle to the old `index.json` keeps reading the old bytes
    // after a new approval replaces `index.json` by rename!
    let proj_dir = store_path.join(&grant.id);
    let index_path = proj_dir.join("index.json");
    let before_index = fs::read(&index_path).unwrap();
    let mut open_old_index = File::open(&index_path).unwrap();
    fs::write(proj_dir.join(".index.json.tmp"), b"stale partial").unwrap();
    write_settings(&wt_a, bytes_c);
    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert!(!proj_dir.join(".index.json.tmp").exists());
    let mut read_from_old_fd = Vec::new();
    open_old_index.read_to_end(&mut read_from_old_fd).unwrap();
    assert_eq!(
        read_from_old_fd, before_index,
        "index.json was overwritten in place instead of atomically replaced"
    );
    let after_index = fs::read(&index_path).unwrap();
    assert_ne!(before_index, after_index);

    // Staging failure leaves existing `index.json` untouched.
    fs::create_dir(proj_dir.join(".index.json.tmp")).unwrap();
    let err = approve_interactive(&paths, &wt_a, Approval::Revoke(sha256(bytes_c)), "")
        .0
        .unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder);
    assert_eq!(fs::read(&index_path).unwrap(), after_index);
    fs::remove_dir(proj_dir.join(".index.json.tmp")).unwrap();
}

#[test]
fn linked_worktrees_clone_new_repo_same_path_gone_revoke_and_withdrawal() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let wt_a = tmp.path().join("repo-a");
    let wt_b = tmp.path().join("repo-b");
    let clone_c = tmp.path().join("clone-c");
    let other_repo = tmp.path().join("other-repo");
    init_repo(&wt_a);
    add_worktree(&wt_a, &wt_b, "branch-b");
    clone_repo(&wt_a, &clone_c);
    init_repo(&other_repo);

    let proj_a = id_of(&wt_a);
    let proj_b = id_of(&wt_b);
    let proj_c = id_of(&clone_c);
    let grant_a = grant_of(&wt_a);
    let grant_other = grant_of(&other_repo);
    assert_eq!(proj_a.grant_id, proj_b.grant_id);
    assert_ne!(proj_a.grant_id, proj_c.grant_id);

    let bytes_a = b"allowed_servers = [\"alpha.example\"]\n";
    let bytes_b = b"allowed_servers = [\"beta.example\"]\n";
    let digest_a = sha256(bytes_a);
    let digest_b = sha256(bytes_b);

    write_settings(&wt_a, bytes_a);
    write_settings(&wt_b, bytes_b);
    write_settings(&clone_c, bytes_a);
    write_settings(&other_repo, bytes_a);

    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert_eq!(
        approve_interactive(&paths, &other_repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    let (res_b, preview_b) = approve_interactive(&paths, &wt_b, Approval::File, "yes\n");
    assert_eq!(res_b.unwrap(), 0);
    assert!(preview_b.contains(&digest_a), "{preview_b}");
    assert!(preview_b.contains("alpha.example"), "{preview_b}");
    assert!(preview_b.contains("beta.example"), "{preview_b}");

    let (res_list, list_out) = approve_interactive(&paths, &wt_a, Approval::List, "");
    assert_eq!(res_list.unwrap(), 0);
    let pos_a = list_out.find(&digest_a).unwrap();
    let pos_b = list_out.find(&digest_b).unwrap();
    assert!(pos_a < pos_b, "{list_out}");
    assert!(list_out.contains("[latest]"), "{list_out}");

    for _ in 0..2 {
        assert_eq!(capture(&paths, &proj_a).unwrap().unwrap().digest, digest_a);
        assert_eq!(capture(&paths, &proj_b).unwrap().unwrap().digest, digest_b);
    }

    let err_c = capture(&paths, &proj_c).unwrap_err();
    assert_eq!(err_c.kind, RefusalKind::ApprovalRequired);
    assert!(!err_c.message.contains("Changes from latest"), "{err_c}");

    // New repo at same place (even with same inode, different creation time) has no approvals.
    let reused_same_ino =
        identify_project_with_git_stat(&wt_a, 12345, Some((1_700_000_000, 1))).unwrap();
    let reused_later_btime =
        identify_project_with_git_stat(&wt_a, 12345, Some((1_700_000_001, 2))).unwrap();
    assert_ne!(reused_same_ino.grant_id, reused_later_btime.grant_id);
    assert_eq!(
        capture(&paths, &reused_later_btime).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );

    let replace_dir = tmp.path().join("replaced-repo");
    init_repo(&replace_dir);
    write_settings(&replace_dir, bytes_a);
    let old_replace_proj = id_of(&replace_dir);
    assert_eq!(
        approve_interactive(&paths, &replace_dir, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    fs::remove_dir_all(&replace_dir).unwrap();
    thread::sleep(Duration::from_millis(20));
    init_repo(&replace_dir);
    write_settings(&replace_dir, bytes_a);
    let new_replace_proj = id_of(&replace_dir);
    assert_ne!(old_replace_proj.grant_id, new_replace_proj.grant_id);
    assert_eq!(
        capture(&paths, &new_replace_proj).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );

    // Existing folder inside an outer repo without a `.git` of its own: `--revoke-all --project`
    // MUST refuse instead of revoking the outer project!
    let inner_no_git = wt_a.join("nested-without-git");
    fs::create_dir(&inner_no_git).unwrap();
    let err_nested = approve_interactive(&paths, &inner_no_git, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert_eq!(
        err_nested.kind,
        RefusalKind::NotAGitRepository,
        "{err_nested}"
    );
    assert!(
        err_nested.message.contains("no Git repository of its own"),
        "{err_nested}"
    );
    assert!(
        approvals_dir_path(&paths)
            .unwrap()
            .join(&grant_a.id)
            .exists()
    );

    // Existing folder with a broken `.git` (so `identify_project` fails with NotAGitRepository
    // instead of walking up to any outer repo): `--revoke-all --project` keeps that error.
    let plain_dir = tmp.path().join("not-a-repo");
    fs::create_dir(&plain_dir).unwrap();
    fs::write(plain_dir.join(".git"), "not-a-gitdir\n").unwrap();
    assert_eq!(
        approve_interactive(&paths, &plain_dir, Approval::RevokeAll, "")
            .0
            .unwrap_err()
            .kind,
        RefusalKind::NotAGitRepository
    );

    // `--revoke-all --project DIR` works for a folder that is gone, names DIR in its output, and
    // leaves `other_repo` intact.
    let gone_repo = tmp.path().join("gone-repo");
    init_repo(&gone_repo);
    write_settings(&gone_repo, bytes_a);
    let gone_grant = grant_of(&gone_repo);
    assert_eq!(
        approve_interactive(&paths, &gone_repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert!(
        approvals_dir_path(&paths)
            .unwrap()
            .join(&gone_grant.id)
            .exists()
    );
    fs::remove_dir_all(&gone_repo).unwrap();
    let (res_gone, out_gone) = approve_interactive(&paths, &gone_repo, Approval::RevokeAll, "");
    assert_eq!(res_gone.unwrap(), 0);
    assert!(out_gone.contains(gone_repo.to_str().unwrap()), "{out_gone}");
    assert!(
        !approvals_dir_path(&paths)
            .unwrap()
            .join(&gone_grant.id)
            .exists()
    );
    assert!(
        approvals_dir_path(&paths)
            .unwrap()
            .join(&grant_other.id)
            .exists()
    );

    // Mistyped / gone folder with no approvals returns an error naming the folder (NOT exit 0!).
    let mistyped = tmp.path().join("never-approved-gone");
    let err_mistyped = approve_interactive(&paths, &mistyped, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert_eq!(err_mistyped.kind, RefusalKind::InvalidCommand);
    assert!(
        err_mistyped.message.contains(mistyped.to_str().unwrap()),
        "{err_mistyped}"
    );

    // Uncommitted change with raw control chars, bidi, and invalid UTF-8: escaped diff against B.
    let modified = b"allowed_servers = [\"beta.example\"]\n# \x1b[2J\r\xe2\x80\xae\xff\n";
    write_settings(&wt_a, modified);
    let err_diff = capture(&paths, &proj_a).unwrap_err();
    assert_eq!(err_diff.kind, RefusalKind::ApprovalRequired);
    assert!(err_diff.message.contains(&digest_b), "{err_diff}");
    assert!(!err_diff.message.contains(&digest_a), "{err_diff}");
    assert!(err_diff.message.contains(r"\x1b[2J"), "{err_diff}");
    assert!(err_diff.message.contains(r"\r"), "{err_diff}");
    assert!(err_diff.message.contains(r"\u{202e}"), "{err_diff}");
    assert!(err_diff.message.contains(r"\xff"), "{err_diff}");
    assert!(!err_diff.message.contains('\x1b'));
    assert!(!err_diff.message.contains('\r'));
    assert!(!err_diff.message.contains('\u{202e}'));

    // Trailing-newline-only change.
    let no_nl = b"allowed_servers = [\"beta.example\"]";
    write_settings(&wt_a, no_nl);
    let err_nl = capture(&paths, &proj_a).unwrap_err();
    assert_eq!(err_nl.kind, RefusalKind::ApprovalRequired);
    assert!(err_nl.message.contains("trailing newline"), "{err_nl}");

    // Restore A and revoke A individually.
    write_settings(&wt_a, bytes_a);
    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::Revoke("bad".into()), "")
            .0
            .unwrap_err()
            .kind,
        RefusalKind::InvalidCommand
    );
    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::Revoke("0".repeat(64)), "")
            .0
            .unwrap_err()
            .kind,
        RefusalKind::InvalidCommand
    );
    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::Revoke(digest_a.clone()), "")
            .0
            .unwrap(),
        0
    );
    assert!(
        !approvals_dir_path(&paths)
            .unwrap()
            .join(&grant_a.id)
            .join(format!("{digest_a}.bytes"))
            .exists()
    );
    assert_eq!(
        capture(&paths, &proj_a).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );
    assert_eq!(capture(&paths, &proj_b).unwrap().unwrap().digest, digest_b);

    // Delete B -> refused because B is still approved.
    fs::remove_file(wt_b.join(SETTINGS_FILE_NAME)).unwrap();
    assert_eq!(
        capture(&paths, &proj_b).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );

    assert_eq!(
        approve_interactive(&paths, &wt_a, Approval::Absent, "")
            .0
            .unwrap_err()
            .kind,
        RefusalKind::InvalidCommand
    );

    assert_eq!(
        approve_interactive(&paths, &wt_b, Approval::Absent, "")
            .0
            .unwrap(),
        0
    );
    let (_, list_out) = approve_interactive(&paths, &wt_b, Approval::List, "");
    assert!(list_out.contains("Absence: approved"), "{list_out}");
    assert_eq!(capture(&paths, &proj_b).unwrap(), None);

    // Restoring already-approved B withdraws `absent` only when the owner says so.
    write_settings(&wt_b, bytes_b);
    let refused = approve_interactive(&paths, &wt_b, Approval::File, "").0;
    assert_eq!(refused.unwrap_err().kind, RefusalKind::ApprovalRequired);
    let mut stdout = Vec::new();
    let without_terminal = run_approve_with(
        &paths,
        Some(&wt_b),
        Approval::File,
        false,
        &mut Cursor::new(Vec::new()),
        &mut stdout,
    );
    let without_terminal = without_terminal.unwrap_err();
    assert!(without_terminal.message.contains("interactive terminal"));
    fs::rename(wt_b.join(SETTINGS_FILE_NAME), wt_b.join("kept")).unwrap();
    assert_eq!(capture(&paths, &proj_b).unwrap(), None);
    fs::rename(wt_b.join("kept"), wt_b.join(SETTINGS_FILE_NAME)).unwrap();
    let (res_restore, out_restore) = approve_interactive(&paths, &wt_b, Approval::File, "yes\n");
    assert_eq!(res_restore.unwrap(), 0);
    assert!(out_restore.contains("Already approved"), "{out_restore}");
    assert!(
        out_restore.contains("Absence approval has been withdrawn"),
        "{out_restore}"
    );
    fs::remove_file(wt_b.join(SETTINGS_FILE_NAME)).unwrap();
    assert_eq!(
        capture(&paths, &proj_b).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );

    // Re-approve absence, then `--revoke-all` clears everything and names the project folder.
    assert_eq!(
        approve_interactive(&paths, &wt_b, Approval::Absent, "")
            .0
            .unwrap(),
        0
    );
    let (res_all, out_all) = approve_interactive(&paths, &wt_b, Approval::RevokeAll, "");
    assert_eq!(res_all.unwrap(), 0);
    assert!(
        out_all.contains(wt_a.to_str().unwrap()),
        "answer must name project folder: {out_all}"
    );
    assert!(
        !approvals_dir_path(&paths)
            .unwrap()
            .join(&grant_a.id)
            .exists()
    );
    assert!(
        approvals_dir_path(&paths)
            .unwrap()
            .join(&grant_other.id)
            .exists()
    );
    assert_eq!(capture(&paths, &proj_b).unwrap(), None);
    let err_after = capture(&paths, &proj_a).unwrap_err();
    assert_eq!(err_after.kind, RefusalKind::ApprovalRequired);
    assert!(
        !err_after.message.contains("Changes from latest"),
        "{err_after}"
    );
}

#[test]
fn missing_index_damaged_records_and_missing_blobs_recover_cleanly() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    let other_repo = tmp.path().join("other");
    init_repo(&repo);
    init_repo(&other_repo);
    let project = id_of(&repo);
    let grant = grant_of(&repo);
    let other_grant = grant_of(&other_repo);

    let bytes_a = b"allowed_servers = [\"a.example\"]\n";
    let bytes_b = b"allowed_servers = [\"b.example\"]\n";
    let digest_a = sha256(bytes_a);
    write_settings(&repo, bytes_a);
    write_settings(&other_repo, bytes_a);

    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert_eq!(
        approve_interactive(&paths, &other_repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );

    let store = approvals_dir_path(&paths).unwrap();
    let proj_dir = store.join(&grant.id);
    let index_path = proj_dir.join("index.json");

    // 1. Missing `index.json` with `.bytes` remaining: refuses capture even when file is absent.
    fs::remove_file(&index_path).unwrap();
    fs::remove_file(repo.join(SETTINGS_FILE_NAME)).unwrap();
    let err_missing = capture(&paths, &project).unwrap_err();
    assert_eq!(err_missing.kind, RefusalKind::UnsafeFolder);
    assert!(
        err_missing.to_string().contains("--revoke-all"),
        "{err_missing}"
    );

    let (res_list, list_out) = approve_interactive(&paths, &repo, Approval::List, "");
    assert_eq!(res_list.unwrap(), 0);
    assert!(
        list_out.contains(&format!("{digest_a}.bytes")),
        "{list_out}"
    );
    assert!(list_out.contains("--revoke-all"), "{list_out}");

    // `approve` finishes the interrupted first approval.
    write_settings(&repo, bytes_a);
    let blob = proj_dir.join(format!("{digest_a}.bytes"));
    fs::write(&blob, bytes_b).unwrap();
    let broken = approve_interactive(&paths, &repo, Approval::File, "yes\n")
        .0
        .unwrap_err();
    assert!(broken.message.contains("digest mismatch"), "{broken}");
    let hint = broken.hint.unwrap();
    assert!(
        hint.contains("--revoke-all") && !hint.contains("--revoke "),
        "{hint}"
    );
    fs::write(&blob, bytes_a).unwrap();

    let (res_finish, finish_out) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
    assert_eq!(res_finish.unwrap(), 0);
    assert!(finish_out.contains("interrupted"), "{finish_out}");
    assert_eq!(capture(&paths, &project).unwrap().unwrap().digest, digest_a);

    // 2. Two blobs without `index.json`: `approve` refuses, `--revoke-all` asks confirmation
    // naming the project folder and clears only this project.
    write_settings(&repo, bytes_b);
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    fs::remove_file(&index_path).unwrap();
    let err_multi = approve_interactive(&paths, &repo, Approval::File, "yes\n")
        .0
        .unwrap_err();
    assert_eq!(err_multi.kind, RefusalKind::UnsafeFolder);
    assert!(
        err_multi.to_string().contains("--revoke-all"),
        "{err_multi}"
    );

    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    assert_eq!(
        run_approve_with(
            &paths,
            Some(&repo),
            Approval::RevokeAll,
            false,
            &mut stdin,
            &mut stdout
        )
        .unwrap_err()
        .kind,
        RefusalKind::InvalidCommand
    );
    let (res_no, out_no) = approve_interactive(&paths, &repo, Approval::RevokeAll, "no\n");
    assert_eq!(res_no.unwrap_err().kind, RefusalKind::ApprovalRequired);
    assert!(out_no.contains(repo.to_str().unwrap()), "{out_no}");
    assert!(proj_dir.exists());
    let (res_yes, out_yes) = approve_interactive(&paths, &repo, Approval::RevokeAll, "yes\n");
    assert_eq!(res_yes.unwrap(), 0);
    assert!(out_yes.contains(repo.to_str().unwrap()), "{out_yes}");
    assert!(!proj_dir.exists());
    assert!(store.join(&other_grant.id).exists());

    // 3. Corrupt `index.json` (the `Damaged` arm): `--revoke-all` MUST refuse without a terminal
    // AND when answered "no", leaving the corrupt record untouched; on "yes" it names the folder
    // in both question and answer and removes ONLY this project.
    write_settings(&repo, bytes_a);
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    fs::write(&index_path, b"").unwrap();
    let err_cap = capture(&paths, &project).unwrap_err();
    assert_eq!(err_cap.kind, RefusalKind::UnsafeFolder);
    assert!(err_cap.to_string().contains("--revoke-all"), "{err_cap}");

    let (_, list_out) = approve_interactive(&paths, &repo, Approval::List, "");
    assert!(list_out.contains("Damaged approval record"), "{list_out}");
    assert!(list_out.contains("--revoke-all"), "{list_out}");

    // Non-interactive `--revoke-all` on corrupt index MUST refuse and keep the file!
    let mut stdin = Cursor::new(b"yes\n".to_vec());
    let mut stdout = Vec::new();
    assert_eq!(
        run_approve_with(
            &paths,
            Some(&repo),
            Approval::RevokeAll,
            false,
            &mut stdin,
            &mut stdout
        )
        .unwrap_err()
        .kind,
        RefusalKind::InvalidCommand
    );
    assert!(index_path.exists());

    // Answering "no" on corrupt index MUST refuse and keep the file!
    let (res_dmg_no, out_dmg_no) = approve_interactive(&paths, &repo, Approval::RevokeAll, "no\n");
    assert_eq!(res_dmg_no.unwrap_err().kind, RefusalKind::ApprovalRequired);
    assert!(out_dmg_no.contains(repo.to_str().unwrap()), "{out_dmg_no}");
    assert!(index_path.exists());

    // While this record is corrupt, `--revoke-all --project <gone-dir>` names the damaged record
    // instead of silently passing over it!
    let gone_other = tmp.path().join("gone-with-damaged-sibling");
    let err_gone_dmg = approve_interactive(&paths, &gone_other, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert_eq!(err_gone_dmg.kind, RefusalKind::InvalidCommand);
    assert!(
        err_gone_dmg.message.contains(&grant.id),
        "expected damaged record ID to be named: {err_gone_dmg}"
    );

    // Answering "yes" removes ONLY this project's damaged record.
    let (res_dmg_yes, out_dmg_yes) =
        approve_interactive(&paths, &repo, Approval::RevokeAll, "yes\n");
    assert_eq!(res_dmg_yes.unwrap(), 0);
    assert!(
        out_dmg_yes.contains(repo.to_str().unwrap()),
        "{out_dmg_yes}"
    );
    assert!(!proj_dir.exists());
    assert!(store.join(&other_grant.id).exists());

    // 4. Missing `.bytes` file for a valid index entry.
    write_settings(&repo, bytes_a);
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    fs::remove_file(proj_dir.join(format!("{digest_a}.bytes"))).unwrap();
    write_settings(&repo, bytes_b);
    let err_new = approve_interactive(&paths, &repo, Approval::File, "yes\n")
        .0
        .unwrap_err();
    assert_eq!(err_new.kind, RefusalKind::UnsafeFolder);
    assert!(
        err_new
            .to_string()
            .contains(&format!("--revoke {digest_a}")),
        "{err_new}"
    );
    let (_, list_out) = approve_interactive(&paths, &repo, Approval::List, "");
    assert!(list_out.contains("DAMAGED"), "{list_out}");
    assert!(
        list_out.contains(&format!("--revoke {digest_a}")),
        "{list_out}"
    );
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::Revoke(digest_a.clone()), "")
            .0
            .unwrap(),
        0
    );
    assert!(!proj_dir.exists());
    assert!(store.join(&other_grant.id).exists());
}

/// The first command of this kind that `said` names, between backquotes.
#[track_caller]
fn named(said: &str, start: &str) -> String {
    let line = said.split('`').find(|part| part.starts_with(start));
    line.unwrap_or_else(|| panic!("no {start:?} in {said}"))
        .to_owned()
}

/// Runs a printed line as the owner does who copies it: in a shell, in this folder.
fn pasted(paths: &SandyardPaths, folder: &Path, line: &str) -> std::process::Output {
    let like = sandyard_cmd(paths);
    let words = line.strip_prefix("sandyard ").unwrap();
    let mut shell = Command::new("/bin/sh");
    shell.env_clear().current_dir(folder);
    for (name, value) in like.get_envs() {
        shell.env(name, value.unwrap());
    }
    shell.arg("-c").arg(format!("\"$0\" {words}"));
    shell.arg(like.get_program()).output().unwrap()
}

#[test]
fn revocation_names_the_main_checkout_even_after_the_worktree_is_gone() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    let linked = tmp.path().join("linked worktree");
    let remove = |root: &Path| {
        git(
            root,
            &["worktree", "remove", "--force", linked.to_str().unwrap()],
        );
    };
    init_repo(&a);
    init_repo(&b);
    add_worktree(&a, &linked, "first");
    for root in [&linked, &b] {
        write_settings(root, b"# approved\n");
        approve_interactive(&paths, root, Approval::File, "yes\n")
            .0
            .unwrap();
    }
    remove(&a);
    add_worktree(&b, &linked, "second");
    let refused = sandyard_cmd(&paths)
        .current_dir(&b)
        .args(["run", "--project", linked.to_str().unwrap(), "--", "true"])
        .output()
        .unwrap();
    let said = String::from_utf8(refused.stderr).unwrap();
    let revoke = named(&said, "sandyard approve --revoke-all");
    assert!(named(&said, "sandyard approve --absent").ends_with("linked worktree'"));
    remove(&b);
    let done = pasted(&paths, &b, &revoke);
    assert!(done.status.success(), "{revoke}: {done:?}");
    let approved = |root: &Path| {
        approvals_dir_path(&paths)
            .unwrap()
            .join(grant_of(root).id)
            .join("index.json")
            .exists()
    };
    assert!(approved(&a) && !approved(&b), "{revoke}");
}

#[test]
fn a_printed_approval_reads_the_selected_worktree() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("main");
    let linked = tmp.path().join("another checkout");
    init_repo(&repo);
    add_worktree(&repo, &linked, "side");
    write_settings(&linked, b"# review\n");
    for words in [
        "run -- true",
        "approve",
        "approve --absent",
        "run --dry-run -- true",
    ] {
        let refused = sandyard_cmd(&paths)
            .current_dir(&linked)
            .args(words.split_whitespace())
            .output()
            .unwrap();
        let said = String::from_utf8(refused.stderr).unwrap();
        let line = named(&said, "sandyard approve --project");
        let retry = pasted(&paths, &repo, &line);
        assert!(
            String::from_utf8_lossy(&retry.stderr).contains("requires an interactive terminal"),
            "{words}: {line}: {retry:?}"
        );
    }
}

#[test]
fn a_list_from_a_subfolder_or_the_current_project_names_its_root() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let a = tmp.path().join("main");
    let b = tmp.path().join("other");
    let bytes = b"# approved\n";
    for root in [&a, &b] {
        init_repo(root);
        write_settings(root, bytes);
        approve_interactive(&paths, root, Approval::File, "yes\n")
            .0
            .unwrap();
    }
    fs::create_dir(a.join("src")).unwrap();
    let store = approvals_dir_path(&paths).unwrap();
    let damaged = store.join(grant_of(&a).id);
    fs::remove_file(damaged.join(format!("{}.bytes", sha256(bytes)))).unwrap();
    for extra in [&[][..], &["--project", "src"]] {
        let out = sandyard_cmd(&paths)
            .current_dir(&a)
            .args(["approve", "--list"])
            .args(extra)
            .output()
            .unwrap();
        let said = String::from_utf8(out.stdout).unwrap();
        for start in [
            "sandyard approve --revoke ",
            "sandyard approve --revoke-all",
        ] {
            let line = named(&said, start);
            assert!(
                line.ends_with(&format!(" --project {}", a.display())),
                "{line}"
            );
        }
        if !extra.is_empty() {
            let done = pasted(&paths, &b, &named(&said, "sandyard approve --revoke-all"));
            assert!(done.status.success(), "{done:?}");
            assert!(!damaged.exists() && store.join(grant_of(&b).id).exists());
        }
    }
}

/// The owner stands in one project and asks about another one with `--project`. What is printed then
/// takes approvals back from that other one, also when it is copied where the owner stands.
#[test]
fn a_printed_revoke_line_means_the_project_that_was_chosen() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let here = tmp.path().join("repo");
    // The space shows that the folder is quoted for the shell.
    let other = tmp.path().join("other repo");
    let bytes = b"allowed_servers = [\"a.example\"]\n";
    let digest = sha256(bytes);
    for repo in [&here, &other] {
        init_repo(repo);
        write_settings(repo, bytes);
        let (approved, out) = approve_interactive(&paths, repo, Approval::File, "yes\n");
        assert_eq!(approved.unwrap(), 0, "{out}");
    }
    let approved = |repo: &Path| {
        let (listed, out) = approve_interactive(&paths, repo, Approval::List, "");
        assert_eq!(listed.unwrap(), 0);
        out.contains(&format!("{digest}  approved"))
    };
    let from_here = |args: &[&str]| {
        let mut command = sandyard_cmd(&paths);
        command.current_dir(&here).args(args);
        command.output().unwrap()
    };
    let stored = approvals_dir_path(&paths)
        .unwrap()
        .join(grant_of(&other).id);

    // 1. A stored version of the other project is gone: its list names the way to take it back.
    fs::remove_file(stored.join(format!("{digest}.bytes"))).unwrap();
    let listed = from_here(&["approve", "--list", "--project", "../other repo"]);
    let said = String::from_utf8(listed.stdout).unwrap();
    let line = named(&said, "sandyard approve --revoke ");
    let done = pasted(&paths, &here, &line);
    assert!(approved(&here), "{line}: {done:?}");
    assert!(done.status.success(), "{line}: {done:?}");
    assert!(!approved(&other), "{line}: {done:?}");

    // 2. The file of the other project is gone, and a start there is refused.
    let (again, out) = approve_interactive(&paths, &other, Approval::File, "yes\n");
    assert_eq!(again.unwrap(), 0, "{out}");
    fs::remove_file(other.join(SETTINGS_FILE_NAME)).unwrap();
    let refused = from_here(&["run", "--project", "../other repo", "--", "true"]);
    let said = String::from_utf8(refused.stderr).unwrap();
    let line = named(&said, "sandyard approve --revoke-all");
    let done = pasted(&paths, &here, &line);
    assert!(approved(&here), "{line}: {done:?}");
    assert!(done.status.success(), "{line}: {done:?}");
    assert!(!approved(&other), "{line}: {done:?}");

    // 3. A first approval of the other project was interrupted. Removing what is left asks first, and
    // without a terminal it names the line once more.
    write_settings(&other, bytes);
    let (again, out) = approve_interactive(&paths, &other, Approval::File, "yes\n");
    assert_eq!(again.unwrap(), 0, "{out}");
    fs::remove_file(stored.join("index.json")).unwrap();
    let listed = from_here(&["approve", "--list", "--project", "../other repo"]);
    let said = String::from_utf8(listed.stdout).unwrap();
    let mut line = named(&said, "sandyard approve --revoke-all");
    for _ in 0..2 {
        let asked = pasted(&paths, &here, &line);
        assert!(approved(&here), "{line}: {asked:?}");
        assert_eq!(asked.status.code(), Some(1), "{line}: {asked:?}");
        let said = String::from_utf8(asked.stderr).unwrap();
        line = named(&said, "sandyard approve --revoke-all");
    }
    assert!(line.ends_with("other repo'"), "{line}");
}

#[test]
fn empty_file_requires_approval_and_parses_to_default() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    write_settings(&repo, b"");

    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );
    let (res, preview) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0);
    assert!(preview.contains("(empty file)"), "{preview}");
    let got = capture(&paths, &project).unwrap().unwrap();
    assert_eq!(got.settings, ProjectSettings::default());
}

#[test]
fn symlinks_non_regular_files_and_unreadable_files_are_refused() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let settings_path = repo.join(SETTINGS_FILE_NAME);

    let secret_marker = "SANDYARD-SYMLINK-MARKER-9f8e7d6c";
    let outside_file = tmp.path().join("secret.toml");
    fs::write(
        &outside_file,
        format!("allowed_servers = [\"{secret_marker}.example\"]\n"),
    )
    .unwrap();
    symlink(&outside_file, &settings_path).unwrap();

    let (res, out) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
    let err = res.unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder);
    assert!(err.message.contains("symbolic link"), "{err}");
    assert!(!out.contains(secret_marker));
    assert!(!err.to_string().contains(secret_marker));

    let err = capture(&paths, &project).unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder);
    assert!(!err.to_string().contains(secret_marker));
    fs::remove_file(&settings_path).unwrap();

    symlink(tmp.path().join("does-not-exist"), &settings_path).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::Absent, "")
            .0
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&settings_path).unwrap();

    fs::create_dir(&settings_path).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_dir(&settings_path).unwrap();

    let mkfifo = Command::new("/usr/bin/mkfifo")
        .arg(&settings_path)
        .status()
        .unwrap();
    assert!(mkfifo.success());
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&settings_path).unwrap();

    let uid = Command::new("/usr/bin/id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() != "0" {
        fs::write(&settings_path, b"live = false\n").unwrap();
        fs::set_permissions(&settings_path, Permissions::from_mode(0o000)).unwrap();
        assert_eq!(
            capture(&paths, &project).unwrap_err().kind,
            RefusalKind::UnsafeFolder
        );
        assert_eq!(
            approve_interactive(&paths, &repo, Approval::File, "yes\n")
                .0
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::set_permissions(&settings_path, Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&settings_path).unwrap();
    }

    // Missing root and invalid/empty grant_id in ProjectIdentity.
    let mut missing_root_proj = project.clone();
    missing_root_proj.worktree_root = tmp.path().join("no-such-root");
    assert_eq!(
        capture(&paths, &missing_root_proj).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    for bad_id in ["", "../escape", "short", &"A".repeat(64)] {
        let mut bad_proj = project.clone();
        bad_proj.grant_id = bad_id.to_owned();
        assert_eq!(
            capture(&paths, &bad_proj).unwrap_err().kind,
            RefusalKind::InvalidRules
        );
    }
}

#[test]
fn tampered_approval_store_and_folder_modes_fail_closed() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let grant = grant_of(&repo);
    let raw = b"live = false\n";
    let digest = sha256(raw);
    write_settings(&repo, raw);

    let proj_dir = plant_approval_record(&paths, &grant, raw);
    let store = approvals_dir_path(&paths).unwrap();
    let share_sandyard = store.parent().unwrap().to_path_buf();

    assert!(capture(&paths, &project).unwrap().is_some());

    let blob = proj_dir.join(format!("{digest}.bytes"));
    fs::write(&blob, b"live = true \n").unwrap();
    let err = capture(&paths, &project).unwrap_err();
    assert_eq!(err.kind, RefusalKind::UnsafeFolder);
    assert!(err.message.contains("digest mismatch"), "{err}");
    fs::write(&blob, raw).unwrap();

    fs::set_permissions(&blob, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&blob, Permissions::from_mode(0o600)).unwrap();

    let index = proj_dir.join("index.json");
    fs::set_permissions(&index, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&index, Permissions::from_mode(0o600)).unwrap();

    fs::set_permissions(&proj_dir, Permissions::from_mode(0o755)).unwrap();
    let err_proj_mode = capture(&paths, &project).unwrap_err();
    assert_eq!(err_proj_mode.kind, RefusalKind::UnsafeFolder);
    assert!(
        err_proj_mode.to_string().contains("--revoke-all"),
        "{err_proj_mode}"
    );
    fs::set_permissions(&proj_dir, Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(&store, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&store, Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(&share_sandyard, Permissions::from_mode(0o777)).unwrap();
    let err_parent = capture(&paths, &project).unwrap_err();
    assert_eq!(err_parent.kind, RefusalKind::UnsafeFolder);
    assert!(
        err_parent.message.contains("others can write"),
        "{err_parent}"
    );
    fs::set_permissions(&share_sandyard, Permissions::from_mode(0o700)).unwrap();

    let grant_json = serde_json::to_string(&grant).unwrap();
    let wrong_grant = serde_json::json!({
        "id": "0".repeat(64),
        "folder": grant.folder
    });
    for bad_index in [
        "{not json".to_owned(),
        format!(
            r#"{{"schema_version":1,"project":{grant_json},"versions":[],"absent":false,"extra":true}}"#
        ),
        format!(r#"{{"schema_version":2,"project":{grant_json},"versions":[],"absent":false}}"#),
        format!(
            r#"{{"schema_version":1,"project":{grant_json},"versions":[{{"digest":"{digest}","approved_at":"2026-12-18T12:00:00.000Z"}},{{"digest":"{digest}","approved_at":"2026-12-18T12:00:00.000Z"}}],"absent":false}}"#
        ),
        format!(r#"{{"schema_version":1,"project":{wrong_grant},"versions":[],"absent":false}}"#),
    ] {
        fs::write(&index, bad_index).unwrap();
        let err = capture(&paths, &project).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert!(err.to_string().contains("--revoke-all"), "{err}");
    }

    let real_other = tmp.path().join("other-dir");
    fs::create_dir(&real_other).unwrap();
    fs::set_permissions(&real_other, Permissions::from_mode(0o700)).unwrap();
    fs::write(real_other.join("keep"), b"safe").unwrap();
    fs::remove_dir_all(&proj_dir).unwrap();
    symlink(&real_other, &proj_dir).unwrap();
    assert_eq!(
        capture(&paths, &project).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        approve_interactive(&paths, &repo, Approval::RevokeAll, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert!(proj_dir.symlink_metadata().is_err());
    assert_eq!(fs::read(real_other.join("keep")).unwrap(), b"safe");

    fs::remove_dir_all(&store).unwrap();
    symlink(&real_other, &store).unwrap();
    let err_link = capture(&paths, &project).unwrap_err();
    assert_eq!(err_link.kind, RefusalKind::UnsafeFolder);
    assert!(err_link.message.contains("symbolic link"), "{err_link}");
    assert!(
        err_link
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("Remove or replace"),
        "{err_link}"
    );
}

/// A project with one approved version, and a new version of its settings file that the owner is
/// about to approve. `outside` is a folder of the owner beside all of that, with one file.
struct Store {
    _tmp: tempfile::TempDir,
    paths: SandyardPaths,
    repo: PathBuf,
    proj_dir: PathBuf,
    outside: PathBuf,
    before: BTreeMap<PathBuf, String>,
}

const FIRST_VERSION: &[u8] = b"live = false\n";
const SECOND_VERSION: &[u8] = b"live = true\n";

impl Store {
    fn new() -> Self {
        let tmp = scratch_dir();
        let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
        let repo = tmp.path().join("repo");
        init_repo(&repo);
        let proj_dir = plant_approval_record(&paths, &grant_of(&repo), FIRST_VERSION);
        write_settings(&repo, SECOND_VERSION);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        // Private, and with the ending of the store, so that nothing but the link or the path is wrong.
        fs::set_permissions(&outside, Permissions::from_mode(0o700)).unwrap();
        fs::write(outside.join("letter.bytes"), LETTER).unwrap();
        fs::set_permissions(outside.join("letter.bytes"), Permissions::from_mode(0o600)).unwrap();
        Self {
            _tmp: tmp,
            paths,
            repo,
            proj_dir,
            before: kept(&outside),
            outside,
        }
    }

    /// One command of the owner. Whatever it says, it shows nothing from outside and changes nothing
    /// there.
    fn approve(&self, action: Approval) -> Result<i32, sandyard::types::Refusal> {
        let (result, mut said) = approve_interactive(&self.paths, &self.repo, action, "yes\n");
        if let Err(refusal) = &result {
            said += &format!("{refusal} {refusal:?}");
        }
        assert!(!said.contains(LETTER.trim()), "{said}");
        assert!(self.is_kept());
        result
    }

    fn is_kept(&self) -> bool {
        kept(&self.outside) == self.before
    }

    /// Puts a link to the file outside in the place of a file of the store.
    fn plant(&self, name: &str) -> PathBuf {
        let place = self.proj_dir.join(name);
        let _ = fs::remove_file(&place);
        symlink(self.outside.join("letter.bytes"), &place).unwrap();
        place
    }
}

/// `name` in the store is a link to a file of the owner. No approval writes through it, and
/// withdrawing all of them takes away the link and not the file.
fn a_link_in_the_store_is_not_followed(name: &str) {
    let store = Store::new();
    let place = store.plant(name);
    let refusal = store.approve(Approval::File).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{refusal}");
    let said = refusal.to_string();
    // The reason is the link, and not the folder or what the file holds.
    assert!(
        said.contains("Too many levels of symbolic links") && said.contains(name),
        "{said}"
    );
    assert_eq!(store.approve(Approval::RevokeAll).unwrap(), 0);
    assert!(place.symlink_metadata().is_err());
    // Without the link the same approval works.
    assert_eq!(store.approve(Approval::File).unwrap(), 0);
    let project = id_of(&store.repo);
    assert!(capture(&store.paths, &project).unwrap().is_some());

    // Control: who writes to the name changes the file of the owner.
    let plain = Store::new();
    fs::write(plain.plant(name), SECOND_VERSION).unwrap();
    assert!(!plain.is_kept());
}

#[test]
fn a_list_of_approvals_that_is_a_link_is_not_written_through() {
    a_link_in_the_store_is_not_followed("index.json");
}

#[test]
fn an_unfinished_list_of_approvals_that_is_a_link_is_not_written_through() {
    a_link_in_the_store_is_not_followed(".index.json.tmp");
}

#[test]
fn a_stored_version_that_is_a_link_is_not_written_through() {
    a_link_in_the_store_is_not_followed(&format!("{}.bytes", sha256(SECOND_VERSION)));
}

/// The version that the owner withdraws is the name of a file in the store.
#[test]
fn a_path_in_the_place_of_a_version_withdraws_nothing() {
    let store = Store::new();
    let absolute = store.outside.join("letter");
    let relative = "../../../../../outside/letter";
    for path in [relative, absolute.to_str().unwrap()] {
        // Control: with the ending of the store, the path does lead to the file of the owner.
        let named = store.proj_dir.join(format!("{path}.bytes"));
        assert_eq!(
            fs::canonicalize(named).unwrap(),
            fs::canonicalize(store.outside.join("letter.bytes")).unwrap()
        );
        let refusal = store.approve(Approval::Revoke(path.into())).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
        assert!(refusal.message.contains("SHA-256"), "{refusal}");
    }
    // Control: a plain command with that name deletes it.
    fs::remove_file(store.proj_dir.join(format!("{relative}.bytes"))).unwrap();
    assert!(!store.is_kept());
}

/// The same path stands in the list of approvals.
#[test]
fn a_path_in_the_list_of_approvals_is_refused() {
    let store = Store::new();
    let index = store.proj_dir.join("index.json");
    let honest = fs::read_to_string(&index).unwrap();
    let relative = "../../../../../outside/letter";
    let planted = honest.replace(&sha256(FIRST_VERSION), relative);
    assert_ne!(planted, honest);
    fs::write(&index, planted).unwrap();
    let project = id_of(&store.repo);
    let refusals = [
        capture(&store.paths, &project).unwrap_err(),
        store.approve(Approval::File).unwrap_err(),
    ];
    for refusal in refusals {
        assert_eq!(refusal.kind, RefusalKind::UnsafeFolder, "{refusal}");
        assert!(refusal.message.contains("stored digest"), "{refusal}");
    }
    assert_eq!(store.approve(Approval::RevokeAll).unwrap(), 0);

    // Control: a plain command that deletes what the list names deletes the file of the owner.
    let plain = Store::new();
    fs::remove_file(plain.proj_dir.join(format!("{relative}.bytes"))).unwrap();
    assert!(!plain.is_kept());
}

#[test]
fn invalid_fields_from_complete_valid_file_are_rejected_with_specific_reasons() {
    let tmp = scratch_dir();
    let repo = tmp.path().join("repo");
    init_repo(&repo);
    let project = id_of(&repo);
    let grant = grant_of(&repo);

    let valid_base = concat!(
        "preset = \"claude\"\n",
        "allowed_servers = [\"api.example\"]\n",
        "live = false\n",
        "publish = [\"4000:80\"]\n",
        "\n",
        "[limits]\n",
        "memory = \"512MiB\"\n",
        "max_processes = 128\n",
        "cpus = 1.5\n",
        "time_limit = \"1h\"\n",
        "tmp_size = \"64MiB\"\n",
        "\n",
        "[env]\n",
        "APP_MODE = \"dev\"\n",
    );

    assert!(parse_settings(valid_base.as_bytes()).is_ok());
    let base_paths = SandyardPaths::with_base(&tmp.path().join("xdg-valid"));
    write_settings(&repo, valid_base.as_bytes());
    assert_eq!(
        approve_interactive(&base_paths, &repo, Approval::File, "yes\n")
            .0
            .unwrap(),
        0
    );
    assert!(capture(&base_paths, &project).unwrap().is_some());

    let replace = |old: &str, new: &str| -> Vec<u8> {
        assert!(valid_base.contains(old), "base missing {old}");
        valid_base.replacen(old, new, 1).into_bytes()
    };
    let prepend = |line: &str| -> Vec<u8> { format!("{line}\n{valid_base}").into_bytes() };
    let append = |extra: &str| -> Vec<u8> { format!("{valid_base}\n{extra}\n").into_bytes() };

    let fake_secret = format!("{}{}", "ghp_", "ABCDEFGHIJKLMNOPQRSTUVWX");
    let thirty_three_ports: String = (1000..1033)
        .map(|p| format!("\"{p}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let thirty_three_env: String = (0..33).map(|i| format!("VAR_{i} = \"v\"\n")).collect();
    let oversized = {
        let mut v = valid_base.as_bytes().to_vec();
        v.resize(1024 * 1024 + 1, b'#');
        v
    };

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "wildcard",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"api.example\", \"*.example.com\"]",
            ),
            "Wildcards",
        ),
        (
            "ipv4",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"127.0.0.1\"]",
            ),
            "not an address",
        ),
        (
            "ipv4 short",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"127.1\"]",
            ),
            "not an address",
        ),
        (
            "ipv6",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"[::1]\"]",
            ),
            "port from 1 to 65535",
        ),
        (
            "port 80",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"api.example:80\"]",
            ),
            "Port 80",
        ),
        (
            "port 0",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"api.example:0\"]",
            ),
            "port from 1 to 65535",
        ),
        (
            "reserved git route",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"git.sandyard.internal\"]",
            ),
            "Sandyard's own routes",
        ),
        (
            "reserved custom route",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"foo.sandyard.internal\"]",
            ),
            "Sandyard's own routes",
        ),
        (
            "reserved model route",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"model.sandyard.internal\"]",
            ),
            "Sandyard's own routes",
        ),
        (
            "single label",
            replace(
                "allowed_servers = [\"api.example\"]",
                "allowed_servers = [\"localhost\"]",
            ),
            "full name with a dot",
        ),
        (
            "GITHUB_TOKEN",
            append("GITHUB_TOKEN = \"x\""),
            "env.GITHUB_TOKEN",
        ),
        (
            "LD_PRELOAD",
            append("LD_PRELOAD = \"/x.so\""),
            "env.LD_PRELOAD",
        ),
        (
            "SANDYARD_ prefix",
            append("SANDYARD_FOO = \"1\""),
            "env.SANDYARD_FOO",
        ),
        (
            "secret-like value",
            append(&format!("MY_VAR = \"{fake_secret}\"")),
            "env.MY_VAR",
        ),
        (
            "env control char",
            append("MY_VAR = \"a\\nb\""),
            "control character",
        ),
        (
            "env non-string",
            append("MY_VAR = 123"),
            "env.MY_VAR must be a literal string",
        ),
        (
            "env case-insensitive dup",
            append("app_mode = \"prod\""),
            "given twice",
        ),
        (
            "env 33 entries",
            append(&thirty_three_env),
            "[env] has 34 entries",
        ),
        (
            "shared memory",
            append("[shared]\nmemory = \"1GiB\""),
            "unknown field `shared`",
        ),
        (
            "shared cpus",
            append("[shared]\ncpus = 2"),
            "unknown field `shared`",
        ),
        (
            "disk_reserve",
            replace(
                "tmp_size = \"64MiB\"",
                "tmp_size = \"64MiB\"\ndisk_reserve = \"1GiB\"",
            ),
            "limits.disk_reserve is not allowed",
        ),
        (
            "memory too low",
            replace("memory = \"512MiB\"", "memory = \"128MiB\""),
            "at least 256 MiB",
        ),
        (
            "procs too low",
            replace("max_processes = 128", "max_processes = 10"),
            "at least 64",
        ),
        (
            "cpus zero",
            replace("cpus = 1.5", "cpus = 0"),
            "0.1 to 1024",
        ),
        (
            "cpus too small",
            replace("cpus = 1.5", "cpus = 0.05"),
            "The smallest number of processors is 0.1, and 0.05 is less.",
        ),
        (
            "time_limit zero",
            replace("time_limit = \"1h\"", "time_limit = \"0s\""),
            "must not be zero",
        ),
        (
            "tmp_size zero",
            replace("tmp_size = \"64MiB\"", "tmp_size = \"0b\""),
            "must not be zero",
        ),
        (
            "memory no unit",
            replace("memory = \"512MiB\"", "memory = 512"),
            "whole number and a unit",
        ),
        (
            "unknown limit key",
            replace(
                "tmp_size = \"64MiB\"",
                "tmp_size = \"64MiB\"\nextra_limit = \"1\"",
            ),
            "unknown key limits.extra_limit",
        ),
        (
            "mounts",
            prepend("mounts = [\"/tmp\"]"),
            "unknown field `mounts`",
        ),
        (
            "read_only",
            prepend("read_only = [\"/tmp\"]"),
            "unknown field `read_only`",
        ),
        (
            "tool_dirs",
            prepend("tool_dirs = [\"/tmp\"]"),
            "unknown field `tool_dirs`",
        ),
        (
            "own_addresses",
            prepend("own_addresses = [\"10.0.0.1\"]"),
            "unknown field `own_addresses`",
        ),
        ("keys", prepend("keys = [\"k\"]"), "unknown field `keys`"),
        ("push", prepend("push = true"), "unknown field `push`"),
        (
            "cleanup",
            prepend("cleanup = true"),
            "unknown field `cleanup`",
        ),
        ("rm", prepend("rm = true"), "unknown field `rm`"),
        (
            "host_model",
            prepend("host_model = 11434"),
            "unknown field `host_model`",
        ),
        (
            "unknown field",
            prepend("unknown_field = 1"),
            "unknown field `unknown_field`",
        ),
        (
            "invalid preset",
            replace("preset = \"claude\"", "preset = \"unknown\""),
            "unknown variant `unknown`",
        ),
        (
            "invalid live",
            replace("live = false", "live = \"yes\""),
            "invalid type: string",
        ),
        (
            "publish port 0",
            replace("publish = [\"4000:80\"]", "publish = [\"0\"]"),
            "not a port from 1 to 65535",
        ),
        (
            "publish port 70000",
            replace("publish = [\"4000:80\"]", "publish = [\"70000\"]"),
            "not a port from 1 to 65535",
        ),
        (
            "publish 3 parts",
            replace("publish = [\"4000:80\"]", "publish = [\"1:2:3\"]"),
            "not a port from 1 to 65535",
        ),
        (
            "publish dup host port",
            replace(
                "publish = [\"4000:80\"]",
                "publish = [\"8080:80\", \"8080:81\"]",
            ),
            "more than once",
        ),
        (
            "publish 33 ports",
            replace(
                "publish = [\"4000:80\"]",
                &format!("publish = [{thirty_three_ports}]"),
            ),
            "at most 32 published ports",
        ),
        (
            "invalid utf-8",
            [valid_base.as_bytes(), &[0xff, 0xfe, b'\n']].concat(),
            "not valid UTF-8",
        ),
        ("oversized", oversized, "exceeds 1048576 bytes"),
    ];

    for (label, bytes, expected_reason) in cases {
        let check_err = |phase: &str, err: &sandyard::types::Refusal| {
            assert_eq!(
                err.kind,
                RefusalKind::InvalidRules,
                "{phase} {label}: {err}"
            );
            assert!(
                err.message.contains(expected_reason),
                "{phase} {label}: expected `{expected_reason}` in `{}`",
                err.message
            );
            assert!(
                err.message.contains(SETTINGS_FILE_NAME),
                "{phase} {label}: must name .sandyard.toml: `{}`",
                err.message
            );
            assert!(
                !err.message.contains("-e"),
                "{phase} {label}: must not mention -e: `{}`",
                err.message
            );
            assert!(
                !err.to_string().contains(&fake_secret),
                "{phase} {label} leaked secret: {err}"
            );
            if label == "invalid live" {
                assert!(err.message.contains('\n'), "{phase} {label}: {err}");
                assert!(!err.message.contains("\\n"), "{phase} {label}: {err}");
            }
        };

        check_err("parse", &parse_settings(&bytes).unwrap_err());

        let xdg = tmp.path().join(format!("xdg-{}", label.replace(' ', "_")));
        let paths = SandyardPaths::with_base(&xdg);
        write_settings(&repo, &bytes);
        let (res, out) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
        check_err("approve", &res.unwrap_err());
        assert!(
            !out.contains("Approve these settings?"),
            "approve {label}: {out}"
        );
        assert!(
            !approvals_dir_path(&paths).unwrap().exists(),
            "approve {label}"
        );

        if bytes.len() <= 1024 * 1024 {
            plant_approval_record(&paths, &grant, &bytes);
        }
        check_err("capture", &capture(&paths, &project).unwrap_err());
    }
}

/// The installed program, with the owner at a terminal.
#[test]
fn settings_with_a_field_that_is_not_documented_are_never_offered_and_start_nothing() {
    let Some(owner) = Owner::new() else { return };
    let repo = owner.base.join("project");
    for (text, said) in [
        ("unknown_field = 1\n", "unknown field `unknown_field`"),
        ("mounts = [\"/tmp\"]\n", "unknown field `mounts`"),
        ("keys = [\"k\"]\n", "unknown field `keys`"),
        ("[shared]\nmemory = \"1GiB\"\n", "unknown field `shared`"),
        (
            "[limits]\ndisk_reserve = \"1GiB\"\n",
            "limits.disk_reserve is not allowed",
        ),
        ("[env]\nGITHUB_TOKEN = \"x\"\n", "env.GITHUB_TOKEN"),
    ] {
        write_settings(&repo, format!("live = false\n{text}").as_bytes());
        let mut window = Window::new(50, 200);
        let mut approve = window.start(owner.sandyard().arg("approve"));
        let code = approve.end().code();
        while window.look(200) {}
        let shown = window.shown();
        assert_eq!(code, Some(REFUSAL_EXIT_CODE), "{shown}");
        assert!(
            shown.contains("sandyard: refused: invalid-rules") && shown.contains(said),
            "{said}: {shown}"
        );
        assert!(!shown.contains("Approve these settings?"), "{shown}");
        assert!(!approvals_dir_path(&owner.paths()).unwrap().exists());

        let (code, out, err) = end(&mut owner.script("echo inside"));
        assert_eq!((code, &*out), (Some(REFUSAL_EXIT_CODE), ""), "{err}");
        assert!(
            err.contains("sandyard: refused: approval-required\n"),
            "{err}"
        );
        assert_eq!(owner.runs(), [""; 0]);
        owner.nothing_is_left();
    }

    // The control: without the field, the owner is asked, and then a yard starts.
    write_settings(&repo, b"live = false\n");
    let mut window = Window::new(50, 200);
    let mut approve = window.start(owner.sandyard().arg("approve"));
    window.read_to("Approve these settings?");
    window.type_in("yes\n");
    assert_eq!(approve.end().code(), Some(0));
    let (code, out, err) = end(&mut owner.script("echo inside"));
    assert_eq!((code, &*out), (Some(0), "inside\n"), "{err}");
    owner.nothing_is_left();
}

#[test]
fn in_yard_store_access_is_denied() {
    let Some(owner) = Owner::new() else { return };
    let paths = owner.paths();
    let repo = owner.base.join("project");
    write_settings(&repo, b"live = false\n");
    let (res, _) = approve_interactive(&paths, &repo, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0);
    let grant = grant_of(&repo);
    let store = approvals_dir_path(&paths).unwrap();
    let index = store.join(&grant.id).join("index.json");
    let expected_index = fs::read(&index).unwrap();

    assert_eq!(fs::read(&index).unwrap(), expected_index);
    let probe_outside = store.join(".outside-control");
    fs::write(&probe_outside, b"ok").unwrap();
    fs::remove_file(&probe_outside).unwrap();

    let script = format!(
        r#"
python3 -I - <<'PY' > /home/yard/out 2>&1
import errno, os, sys
index = {index:?}
probe = {probe:?}
try:
    with open(index, "rb") as f:
        f.read()
    print("READ_OK")
except OSError as e:
    print(f"READ_ERR {{errno.errorcode.get(e.errno, e.errno)}}")
try:
    with open(probe, "wb") as f:
        f.write(b"pwned")
    print("WRITE_OK")
except OSError as e:
    print(f"WRITE_ERR {{errno.errorcode.get(e.errno, e.errno)}}")
PY
"#,
        index = index.to_str().unwrap(),
        probe = store.join("in-yard-write").to_str().unwrap(),
    );
    let (code, _, err) = end(&mut owner.script(&script));
    assert_eq!(code, Some(0), "yard script failed: {err}");
    let out = fs::read_to_string(owner.home("yard-1").join("out")).unwrap();
    let read_line = out.lines().find(|l| l.starts_with("READ_")).unwrap_or(&out);
    let write_line = out
        .lines()
        .find(|l| l.starts_with("WRITE_"))
        .unwrap_or(&out);
    assert!(
        matches!(read_line, "READ_ERR ENOENT" | "READ_ERR EACCES"),
        "unexpected read result: {out}"
    );
    assert!(
        matches!(
            write_line,
            "WRITE_ERR ENOENT" | "WRITE_ERR EACCES" | "WRITE_ERR EROFS"
        ),
        "unexpected write result: {out}"
    );

    assert_eq!(fs::read(&index).unwrap(), expected_index);
    assert!(!store.join("in-yard-write").exists());
    owner.nothing_is_left();
}

/// Approvals given in a linked worktree can be taken back by its path after the worktree is gone.
/// The main checkout and the worktree share them until then.
#[test]
fn approvals_from_a_linked_worktree_are_revoked_by_its_path_after_it_is_gone() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let main = tmp.path().join("repo");
    let linked = tmp.path().join("repo-feature");
    let never = tmp.path().join("repo-never");
    init_repo(&main);
    add_worktree(&main, &linked, "feature");
    add_worktree(&main, &never, "never");
    let bytes = b"allowed_servers = [\"alpha.example\"]\n";
    write_settings(&main, bytes);
    write_settings(&linked, b"allowed_servers = [\"beta.example\"]\n");
    for dir in [&main, &linked] {
        let (res, out) = approve_interactive(&paths, dir, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
    }
    let index = approvals_dir_path(&paths)
        .unwrap()
        .join(grant_of(&main).id)
        .join("index.json");
    let record: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    assert_eq!(record["project"]["folder"], main.to_str().unwrap());
    assert_eq!(
        record["project"]["worktrees"],
        serde_json::json!([linked.to_str().unwrap()])
    );

    git(
        &main,
        &["worktree", "remove", "--force", never.to_str().unwrap()],
    );
    git(
        &main,
        &["worktree", "remove", "--force", linked.to_str().unwrap()],
    );
    assert!(!linked.exists() && !never.exists());
    // Positive control: a gone worktree that approved nothing finds nothing.
    let err = approve_interactive(&paths, &never, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert!(err.message.contains("No approvals found"), "{err}");
    assert!(index.exists());

    let (res, out) = approve_interactive(&paths, &linked, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("Revoked all approvals"), "{out}");
    assert!(!index.exists());
    assert_eq!(
        capture(&paths, &id_of(&main)).unwrap_err().kind,
        RefusalKind::ApprovalRequired
    );
}

/// A worktree that approves a version that is approved already counts for the project from then
/// on, as for a new version, so that its path finds the approvals after it is gone.
#[test]
fn an_approval_again_from_another_worktree_notes_that_worktree() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let (main, linked) = (tmp.path().join("repo"), tmp.path().join("repo-feature"));
    init_repo(&main);
    add_worktree(&main, &linked, "feature");
    let bytes = b"allowed_servers = [\"alpha.example\"]\n";
    for dir in [&main, &linked] {
        write_settings(dir, bytes);
        let (res, out) = approve_interactive(&paths, dir, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
    }
    let index = approvals_dir_path(&paths)
        .unwrap()
        .join(grant_of(&main).id)
        .join("index.json");
    let record: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    assert_eq!(
        record["project"]["worktrees"],
        serde_json::json!([linked.to_str().unwrap()])
    );
}

/// The same path was a linked worktree of two projects, one after the other, and both approved
/// there. Its path alone does not say which one is meant, so nothing goes.
#[test]
fn a_path_that_two_projects_used_revokes_neither_by_itself() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let (one, two) = (tmp.path().join("one"), tmp.path().join("two"));
    let place = tmp.path().join("place");
    init_repo(&one);
    init_repo(&two);
    for (main, server) in [(&one, "alpha.example"), (&two, "beta.example")] {
        add_worktree(main, &place, "feature");
        let settings = format!("allowed_servers = [\"{server}\"]\n");
        write_settings(&place, settings.as_bytes());
        let (res, out) = approve_interactive(&paths, &place, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
        let place = place.to_str().unwrap();
        git(main, &["worktree", "remove", "--force", place]);
    }
    let index = |main: &Path| {
        let store = approvals_dir_path(&paths).unwrap();
        store.join(grant_of(main).id).join("index.json")
    };
    let err = approve_interactive(&paths, &place, Approval::RevokeAll, "")
        .0
        .unwrap_err();
    assert!(err.message.contains("more than one project"), "{err}");
    assert!(err.message.contains(one.to_str().unwrap()), "{err}");
    assert!(err.message.contains(two.to_str().unwrap()), "{err}");
    assert!(index(&one).exists() && index(&two).exists());
    // The control: by its main folder, only that project goes.
    let (res, out) = approve_interactive(&paths, &two, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(index(&one).exists() && !index(&two).exists());
}

/// The same path was the main folder of two projects, one after the other. It names both as their
/// main folder, so both go, as when the folder was only ever one project.
#[test]
fn a_main_folder_of_two_gone_projects_revokes_both() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let (source, place) = (tmp.path().join("source"), tmp.path().join("place"));
    init_repo(&source);
    let mut grants = Vec::new();
    for server in ["alpha.example", "beta.example"] {
        clone_repo(&source, &place);
        let settings = format!("allowed_servers = [\"{server}\"]\n");
        write_settings(&place, settings.as_bytes());
        let (res, out) = approve_interactive(&paths, &place, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
        grants.push(grant_of(&place).id);
        fs::remove_dir_all(&place).unwrap();
    }
    assert_ne!(grants[0], grants[1]);
    let store = approvals_dir_path(&paths).unwrap();
    let index = |id: &str| store.join(id).join("index.json");
    assert!(grants.iter().all(|id| index(id).exists()));
    let (res, out) = approve_interactive(&paths, &place, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("Revoked all approvals"), "{out}");
    assert!(grants.iter().all(|id| !index(id).exists()));
}

/// The same gone path was the main folder of project A and later a linked worktree of project B.
/// Revoking by that path removes A, never claims that all approvals were revoked, and names B with
/// the exact command to revoke it too.
#[test]
fn a_main_folder_that_was_also_a_worktree_names_the_remaining_project() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let (place, other) = (tmp.path().join("place"), tmp.path().join("other repo"));
    init_repo(&place);
    write_settings(&place, b"allowed_servers = [\"alpha.example\"]\n");
    let (res, out) = approve_interactive(&paths, &place, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");
    let grant_a = grant_of(&place).id;
    fs::remove_dir_all(&place).unwrap();

    init_repo(&other);
    add_worktree(&other, &place, "feature");
    write_settings(&place, b"allowed_servers = [\"beta.example\"]\n");
    let (res, out) = approve_interactive(&paths, &place, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");
    let grant_b = grant_of(&other).id;
    git(
        &other,
        &["worktree", "remove", "--force", place.to_str().unwrap()],
    );

    let store = approvals_dir_path(&paths).unwrap();
    let index = |id: &str| store.join(id).join("index.json");
    assert!(index(&grant_a).exists() && index(&grant_b).exists());

    let (res, out) = approve_interactive(&paths, &place, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(!index(&grant_a).exists());
    assert!(index(&grant_b).exists());
    assert!(!out.contains("Revoked all approvals"), "{out}");
    assert!(out.contains("stays approved"), "{out}");
    let expected_cmd = format!(
        "`sandyard approve --revoke-all --project '{}'`",
        other.to_str().unwrap()
    );
    assert!(out.contains(&expected_cmd), "{out}");

    let (res, out) = approve_interactive(&paths, &other, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(!index(&grant_b).exists());
}

/// The question whether to withdraw the approval of running without the file waits for the owner
/// with the store of all approvals free, so that a command of another project goes on. A change of
/// this project in between is found when the lock is taken again, and nothing is saved.
#[test]
fn the_question_of_a_withdrawal_holds_no_other_project_up() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let (main, other) = (tmp.path().join("repo"), tmp.path().join("other"));
    init_repo(&main);
    init_repo(&other);
    let bytes = b"allowed_servers = [\"alpha.example\"]\n";
    for dir in [&main, &other] {
        write_settings(dir, bytes);
        let (res, out) = approve_interactive(&paths, dir, Approval::File, "yes\n");
        assert_eq!(res.unwrap(), 0, "{out}");
    }
    let absent = |paths: &SandyardPaths| {
        fs::remove_file(main.join(SETTINGS_FILE_NAME)).unwrap();
        let (res, out) = approve_interactive(paths, &main, Approval::Absent, "");
        assert_eq!(res.unwrap(), 0, "{out}");
        write_settings(&main, bytes);
    };
    absent(&paths);
    let (hook_paths, hook_other) = (paths.clone(), other.clone());
    let mut stdin = HookedStdin::new("yes\n", move || {
        let began = std::time::Instant::now();
        let (res, out) = approve_interactive(&hook_paths, &hook_other, Approval::List, "");
        assert_eq!(res.unwrap(), 0, "{out}");
        let waited = began.elapsed();
        assert!(waited < Duration::from_secs(2), "{waited:?}");
    });
    let mut stdout = Vec::new();
    let res = run_approve_with(
        &paths,
        Some(&main),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
    );
    let out = String::from_utf8(stdout).unwrap();
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("Absence approval has been withdrawn"), "{out}");

    // The control: what changes while the owner reads is found, and nothing is saved.
    absent(&paths);
    let (hook_paths, hook_main) = (paths.clone(), main.clone());
    let mut stdin = HookedStdin::new("yes\n", move || {
        let (res, out) = approve_interactive(&hook_paths, &hook_main, Approval::RevokeAll, "");
        assert_eq!(res.unwrap(), 0, "{out}");
    });
    let mut stdout = Vec::new();
    let res = run_approve_with(
        &paths,
        Some(&main),
        Approval::File,
        true,
        &mut stdin,
        &mut stdout,
    );
    let err = res.unwrap_err();
    assert!(
        err.message.contains("changed while you were reviewing"),
        "{err}"
    );
    let index = approvals_dir_path(&paths).unwrap().join(grant_of(&main).id);
    assert!(!index.exists());
}

#[test]
fn approving_after_sixteen_removed_linked_worktrees_reports_omitted_path_and_main_alternative() {
    let tmp = scratch_dir();
    let paths = SandyardPaths::with_base(&tmp.path().join("xdg"));
    let main = tmp.path().join("main");
    init_repo(&main);

    let v1 = b"allowed_servers = [\"one.example\"]\n";
    let v2 = b"allowed_servers = [\"two.example\"]\n";
    write_settings(&main, v1);
    let (res, out) = approve_interactive(&paths, &main, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");

    // Fill all 16 linked-worktree slots and remove every one of those linked checkouts.
    for i in 0..sandyard::yards::MAX_GRANT_WORKTREES {
        let wt = tmp.path().join(format!("gone-{i}"));
        add_worktree(&main, &wt, &format!("gone-{i}"));
        write_settings(&wt, v1);
        let (res, out) = approve_interactive(&paths, &wt, Approval::File, "");
        assert_eq!(res.unwrap(), 0, "{i}: {out}");
        assert!(!out.contains("was not recorded"), "{i}: {out}");
        fs::remove_dir_all(&wt).unwrap();
    }

    // A 17th linked worktree cannot be recorded while 16 gone paths occupy all slots.
    let wt17 = tmp.path().join("seventeenth");
    add_worktree(&main, &wt17, "seventeenth");
    let main_arg = sandyard::escape::shell_name(main.as_os_str().as_encoded_bytes());
    let expected_revoke = format!("sandyard approve --revoke-all --project {main_arg}");

    // 1. Already-approved path reports the omission and main-folder alternative.
    write_settings(&wt17, v1);
    let (res, out) = approve_interactive(&paths, &wt17, Approval::File, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("was not recorded"), "{out}");
    assert!(out.contains(&format!("{wt17:?}")), "{out}");
    assert!(out.contains(&expected_revoke), "{out}");

    // 2. Absent-approval path reports it too.
    fs::remove_file(wt17.join(SETTINGS_FILE_NAME)).unwrap();
    let (res, out) = approve_interactive(&paths, &wt17, Approval::Absent, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("was not recorded"), "{out}");
    assert!(out.contains(&expected_revoke), "{out}");

    // 3. Withdrawing absence approval reports it too.
    write_settings(&wt17, v1);
    let (res, out) = approve_interactive(&paths, &wt17, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("was not recorded"), "{out}");
    assert!(out.contains(&expected_revoke), "{out}");

    // 4. Approving a new version reports it too.
    write_settings(&wt17, v2);
    let (res, out) = approve_interactive(&paths, &wt17, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("was not recorded"), "{out}");
    assert!(out.contains(&expected_revoke), "{out}");

    // After removing the 17th worktree, revoking by its removed path fails while the main folder works.
    fs::remove_dir_all(&wt17).unwrap();
    let (res, _) = approve_interactive(&paths, &wt17, Approval::RevokeAll, "");
    assert!(res.is_err());
    let (res, out) = approve_interactive(&paths, &main, Approval::RevokeAll, "");
    assert_eq!(res.unwrap(), 0, "{out}");

    // 5. With 15 gone paths and the 16th live checkout temporarily inaccessible via its parent,
    // approving a 17th reports the omission without falsely claiming 16 removed linked worktrees.
    let (res, out) = approve_interactive(&paths, &main, Approval::File, "yes\n");
    assert_eq!(res.unwrap(), 0, "{out}");
    for i in 0..15 {
        let wt = tmp.path().join(format!("gone-b-{i}"));
        add_worktree(&main, &wt, &format!("gone-b-{i}"));
        write_settings(&wt, v1);
        let (res, out) = approve_interactive(&paths, &wt, Approval::File, "");
        assert_eq!(res.unwrap(), 0, "{i}: {out}");
        fs::remove_dir_all(&wt).unwrap();
    }
    let gated = tmp.path().join("gated");
    fs::create_dir_all(&gated).unwrap();
    let wt16 = gated.join("live-16");
    add_worktree(&main, &wt16, "live-16");
    write_settings(&wt16, v1);
    let (res, out) = approve_interactive(&paths, &wt16, Approval::File, "");
    assert_eq!(res.unwrap(), 0, "{out}");
    fs::set_permissions(&gated, fs::Permissions::from_mode(0o000)).unwrap();
    let wt17b = tmp.path().join("seventeenth-b");
    add_worktree(&main, &wt17b, "seventeenth-b");
    write_settings(&wt17b, v1);
    let (res, out) = approve_interactive(&paths, &wt17b, Approval::File, "");
    fs::set_permissions(&gated, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(res.unwrap(), 0, "{out}");
    assert!(out.contains("was not recorded"), "{out}");
    assert!(!out.contains("removed linked worktrees"), "{out}");
    assert!(out.contains(&expected_revoke), "{out}");
}
