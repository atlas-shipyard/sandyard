//! Integration tests for `sandyard key` (F66 host store & binding, F72 sign-in hosts).

#[path = "helpers/install.rs"]
mod install;
#[path = "helpers/git.rs"]
mod test_git;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{BufRead, Cursor, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use sandyard::folders::{ensure_private_dir, open_checked_dir, open_checked_file};
use sandyard::keys::{
    KeyFault, MAX_API_KEY_NAME_LEN, binding_matches_request, key_allows_project, keys_dir_path,
    list_key_bindings, list_key_bindings_for_project, list_stored_keys, load_key_for_project,
    load_key_for_project_with_creds_bin, load_stored_key, run_key_add_scoped_with,
    run_key_add_with, run_key_grant_change_with, run_key_ls_with, run_key_rm_with,
    run_key_rm_with_fault, scoped_keys_dir_path, validate_key_binding, validate_stored_key,
};
use sandyard::presets::get_preset;
use sandyard::routes::plan_project_routes;
use sandyard::secrets::{
    MAX_SECRET_BYTES, SecretBytes, SecretScope, StorageMode, list_scoped, read_scoped,
    read_scoped_with_creds_bin, read_secret, remove_scoped, secrets_dir_path, store_scoped,
    store_secret, store_secret_with_policy_paths,
};
use sandyard::types::{
    AllowedServer, CheckedHandle, GrantChange, GrantedProject, GrantedProjectStatus,
    INSIDE_YARD_HOME, KeyBinding, MountAccess, NOT_BUILT_EXIT_CODE, PresetKind, ProjectIdentity,
    REFUSAL_EXIT_CODE, RefusalKind, Rules, SandyardPaths, StoredKey, VerifiedMount, WallInputs,
    YardId,
};
use sandyard::wall::{
    build_mount_plan, detect_ca_bundle, open_root_dir, prepare_placeholders,
    protected_paths_for_run,
};
use sandyard::yards::{identify_project, identify_project_with_git_stat};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");

/// A stand-in for `systemd-creds --user` of a new systemd: it wants the options of Sandyard, and it
/// turns down what was changed or belongs to another name.
const MOCK_CREDS: &str = r#"#!/usr/bin/python3 -I
import base64, hashlib, os, sys

extra_env = set(os.environ.keys()) - {"PATH", "XDG_RUNTIME_DIR", "LC_CTYPE"}
if extra_env:
    sys.exit(99)

args = sys.argv[1:]
if "--user" not in args or "--no-ask-password" not in args:
    sys.exit(2)
name = None
cmd = None
for a in args:
    if a.startswith("--name="):
        name = a.split("=", 1)[1]
    elif a in ("encrypt", "decrypt"):
        cmd = a
if not name or not cmd or args[-2:] != ["-", "-"]:
    sys.exit(3)

data = sys.stdin.buffer.read()
mask = hashlib.sha256(("mock-host-key:" + name).encode()).digest()
def xor_stream(buf):
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        block = hashlib.sha256(mask + i.to_bytes(8, "little")).digest()
        out[i] = b ^ block[0]
    return bytes(out)

if cmd == "encrypt":
    ct = xor_stream(data)
    tag = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    sys.stdout.buffer.write(base64.b64encode(tag + b":" + ct))
else:
    if "--refuse-null" not in args or "--newline=no" not in args:
        sys.exit(4)
    raw = base64.b64decode(data.strip(), validate=True)
    tag, ct = raw.split(b":", 1)
    want = hashlib.sha256(mask + b":tag:" + ct).hexdigest().encode()
    if tag != want:
        sys.exit(6)
    sys.stdout.buffer.write(xor_stream(ct))
"#;

fn target_tempdir() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn sample_binding(name: &str) -> KeyBinding {
    KeyBinding {
        name: name.to_owned(),
        host: "api.example.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/messages".to_owned()],
    }
}

fn ensure_cli_env_dirs(base: &Path) -> [PathBuf; 5] {
    let dirs = [
        base.join("home"),
        base.join("config"),
        base.join("share"),
        base.join("state"),
        base.join("runtime"),
    ];
    for d in &dirs {
        fs::create_dir_all(d).unwrap();
    }
    dirs
}

fn spawn_cli(
    base: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_mode: Stdio,
    stdout_mode: Stdio,
    stderr_mode: Stdio,
) -> std::process::Child {
    cli_command(base, args, extra_env, None)
        .stdin(stdin_mode)
        .stdout(stdout_mode)
        .stderr(stderr_mode)
        .spawn()
        .expect("spawn sandyard")
}

/// `sandyard ARGS` with nothing else in its surroundings and the folders of `base`, run in the
/// folder `cwd` when one is given.
fn cli_command(
    base: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: Option<&Path>,
) -> Command {
    let [home, config, data, state, runtime] = ensure_cli_env_dirs(base);
    let mut cmd = Command::new(PROGRAM);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_STATE_HOME", &state)
        .env("XDG_RUNTIME_DIR", &runtime)
        .args(args);
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd
}

fn run_cli_with_stdin(base: &Path, args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let mut child = spawn_cli(
        base,
        args,
        &[],
        Stdio::piped(),
        Stdio::piped(),
        Stdio::piped(),
    );
    {
        let mut stdin = child.stdin.take().unwrap();
        if let Err(e) = stdin.write_all(stdin_bytes) {
            assert_eq!(
                e.kind(),
                ErrorKind::BrokenPipe,
                "unexpected stdin write error: {e}"
            );
        }
    }
    child.wait_with_output().expect("wait sandyard")
}

fn paths_for_cli_base(base: &Path) -> SandyardPaths {
    SandyardPaths::with_base(base)
}

/// Gives the store the form of this version, so that no command looks for older programs first. The
/// upgrade itself is tested in `tests/upgrade.rs`.
fn mark_as_upgraded(base: &Path) {
    let place = paths_for_cli_base(base).yards_dir.with_file_name("upgrade");
    let mut private = fs::DirBuilder::new();
    private.recursive(true).mode(0o700).create(&place).unwrap();
    for (name, text) in [("lock", ""), ("state", "0.3\n")] {
        let file = place.join(name);
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    }
}

/// Runs Git with an isolated environment (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`)
/// so tests never read or alter host Git settings.
fn run_isolated_git(dir: &Path, args: &[&str]) {
    let out = test_git::git_command(dir)
        .args(args)
        .output()
        .expect("run isolated git");
    assert!(
        out.status.success(),
        "git {args:?} in {dir:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Initializes a throwaway Git repository with one commit and returns its checked
/// [`ProjectIdentity`].
fn init_git_project(dir: &Path) -> ProjectIdentity {
    fs::create_dir_all(dir).unwrap();
    run_isolated_git(dir, &["init", "-q", "--template=", "-b", "main"]);
    fs::write(dir.join("README.md"), b"fixture\n").unwrap();
    run_isolated_git(dir, &["add", "README.md"]);
    run_isolated_git(
        dir,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    identify_project(dir).expect("identify throwaway git project")
}

fn collect_files_recursively(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read dir entry");
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).expect("stat entry");
        if meta.is_dir() {
            collect_files_recursively(&path, out);
        } else if meta.is_file() {
            out.push(fs::read(&path).expect("read non-secret file"));
        }
    }
}

fn version_of_systemd_creds(bin: &Path) -> Option<u32> {
    let version_out = Command::new(bin)
        .env_clear()
        .env("PATH", "/usr/bin")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .expect("run systemd-creds --version");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    version_text
        .trim_start()
        .strip_prefix("systemd ")
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u32>().ok()
        })
}

/// Independent harmless probe of `/usr/bin/systemd-creds --user` so the storage test pins the
/// exact backend expected on this host rather than silently accepting either.
fn independent_systemd_creds_user_works() -> bool {
    let bin = Path::new("/usr/bin/systemd-creds");
    if !bin.is_file() {
        return false;
    }

    let major = version_of_systemd_creds(bin);

    let probe_bytes = b"sandyard-independent-probe";
    let run = |args: &[&str], input: &[u8]| -> Result<Vec<u8>, (String, String)> {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            cmd.env("XDG_RUNTIME_DIR", rt);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| (format!("spawn: {e}"), String::new()))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| ("missing stdin".to_owned(), String::new()))?;
        let _ = stdin.write_all(input);
        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(12);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(("timed out".to_owned(), String::new()));
                }
            }
        };
        let mut err_buf = Vec::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_end(&mut err_buf);
        }
        let err_text = String::from_utf8_lossy(&err_buf).into_owned();
        if !status.success() {
            return Err((format!("exit {:?}", status.code()), err_text));
        }
        let mut out = Vec::new();
        child
            .stdout
            .take()
            .ok_or_else(|| ("missing stdout".to_owned(), err_text.clone()))?
            .read_to_end(&mut out)
            .map_err(|e| (format!("read stdout: {e}"), err_text))?;
        Ok(out)
    };

    if major.is_some_and(|v| v < 256) {
        assert!(
            run(
                &["--user", "encrypt", "--name=sandyard-probe", "-", "-"],
                probe_bytes,
            )
            .is_err(),
            "systemd < 256 must not unexpectedly accept --user without sudo"
        );
        return false;
    }

    let varlink_present = fs::symlink_metadata("/run/systemd/io.systemd.Credentials")
        .is_ok_and(|m| m.file_type().is_socket());

    let is_unrecognized = |stderr: &str, opt: &str| {
        let lower = stderr.to_ascii_lowercase();
        (lower.contains("unrecognized option") || lower.contains("unknown option"))
            && lower.contains(opt)
    };

    let mut use_no_ask_password = true;
    let mut use_refuse_null = true;
    let mut last_err = String::new();
    for attempt in 0..3 {
        let ct = loop {
            let mut args = vec!["--user"];
            if use_no_ask_password {
                args.push("--no-ask-password");
            }
            args.extend(["encrypt", "--name=sandyard-probe", "-", "-"]);
            match run(&args, probe_bytes) {
                Ok(ct) => break Ok(ct),
                Err((_, stderr))
                    if use_no_ask_password && is_unrecognized(&stderr, "--no-ask-password") =>
                {
                    use_no_ask_password = false;
                }
                Err((e, stderr)) => {
                    let msg = stderr.trim();
                    break Err(if msg.is_empty() {
                        e
                    } else {
                        format!("{e}: {msg}")
                    });
                }
            }
        };
        let ct = match ct {
            Ok(ct) => ct,
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(250 * (attempt + 1)));
                continue;
            }
        };
        assert!(
            !ct.windows(probe_bytes.len()).any(|w| w == probe_bytes),
            "independent systemd-creds --user probe must not output plaintext"
        );
        let pt = loop {
            let mut args = vec!["--user"];
            if use_no_ask_password {
                args.push("--no-ask-password");
            }
            if use_refuse_null {
                args.push("--refuse-null");
            }
            args.extend(["--newline=no", "decrypt", "--name=sandyard-probe", "-", "-"]);
            match run(&args, &ct) {
                Ok(pt) => break Ok(pt),
                Err((_, stderr))
                    if use_no_ask_password && is_unrecognized(&stderr, "--no-ask-password") =>
                {
                    use_no_ask_password = false;
                }
                Err((_, stderr))
                    if use_refuse_null && is_unrecognized(&stderr, "--refuse-null") =>
                {
                    use_refuse_null = false;
                }
                Err((e, stderr)) => {
                    let msg = stderr.trim();
                    break Err(if msg.is_empty() {
                        e
                    } else {
                        format!("{e}: {msg}")
                    });
                }
            }
        };
        match pt {
            Ok(pt) if pt == probe_bytes => return true,
            Ok(_) => panic!("independent systemd-creds --user probe returned mismatched bytes"),
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(250 * (attempt + 1)));
            }
        }
    }

    if varlink_present {
        panic!(
            "host has systemd >= 256 and /run/systemd/io.systemd.Credentials; independent probe must not downgrade to false ({last_err})"
        );
    }
    assert_ne!(
        last_err, "timed out",
        "systemd-creds --user probe timed out instead of cleanly reporting unavailability"
    );
    false
}

fn open_pty_pair() -> (File, File) {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: `posix_openpt`, `unlockpt`, and `TIOCGPTPEER` create a new PTY master/slave pair
    // owned by this test and checked before wrapping in `File`.
    unsafe {
        let master_fd = libc::posix_openpt(flags);
        assert!(master_fd >= 0);
        let master = File::from_raw_fd(master_fd);
        assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
        let slave_fd = libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags);
        assert!(slave_fd > 2);
        (master, File::from_raw_fd(slave_fd))
    }
}

// ---------------------------------------------------------------------------
// 1. F66: Host store (pinned systemd-creds --user vs private 0600 file),
//    TPM2 timeout fallback, and tampering / re-validation refusals
// ---------------------------------------------------------------------------

#[test]
fn f66_host_store_pins_expected_backend_and_refuses_tampering_or_disk_bad_bindings() {
    let tmp = target_tempdir();
    let base = tmp.path().join("cli-store");
    mark_as_upgraded(&base);
    let proj_dir = tmp.path().join("proj-f66");
    let proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();
    let paths = paths_for_cli_base(&base);
    let planted_secret = "planted-host-store-key-48291034";

    let creds_should_encrypt = independent_systemd_creds_user_works();

    // Run real `sandyard key add` without sudo, piping key over stdin.
    let out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "model",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        format!("{planted_secret}\n").as_bytes(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(out.status.code(), Some(NOT_BUILT_EXIT_CODE));

    let kdir = keys_dir_path(&paths).unwrap();
    let scoped_kdir = scoped_keys_dir_path(&paths).unwrap();
    let sdir = secrets_dir_path(&paths).unwrap();
    assert_eq!(fs::metadata(&kdir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&scoped_kdir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&sdir).unwrap().mode() & 0o7777, 0o700);
    assert!(
        !kdir.join("model.json").exists(),
        "scoped key must never sit under legacy keys/model.json"
    );

    let binding_file = scoped_kdir.join("model.json");
    let secret_file = sdir.join("api-key.model");
    assert_eq!(fs::metadata(&binding_file).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(fs::metadata(&secret_file).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(fs::metadata(&binding_file).unwrap().nlink(), 1);
    assert_eq!(fs::metadata(&secret_file).unwrap().nlink(), 1);

    // Binding file itself never contains the secret key.
    let binding_bytes = fs::read(&binding_file).unwrap();
    assert!(
        !binding_bytes
            .windows(planted_secret.len())
            .any(|w| w == planted_secret.as_bytes()),
        "binding file must never hold the secret"
    );

    // Pin exact expected backend based on the independent probe (never accept silent fallback).
    let secret_disk_bytes = fs::read(&secret_file).unwrap();
    let stdout_text = String::from_utf8(out.stdout).unwrap();
    if creds_should_encrypt {
        assert!(
            stdout_text.contains("encrypted with systemd-creds --user"),
            "host supports systemd-creds --user; silent fallback is forbidden: {stdout_text}"
        );
        assert!(secret_disk_bytes.starts_with(b"sandyard-secret-v1:systemd-creds\n"));
        assert!(
            !secret_disk_bytes
                .windows(planted_secret.len())
                .any(|w| w == planted_secret.as_bytes()),
            "plaintext secret must not appear on disk when systemd-creds --user works"
        );
    } else {
        assert!(
            stdout_text.contains("stored in a private 0600 file"),
            "unexpected storage note: {stdout_text}"
        );
        assert!(secret_disk_bytes.starts_with(b"sandyard-secret-v1:raw\n"));
    }

    // Roundtrip load for the granted project returns the exact binding and secret.
    let (loaded_binding, loaded_secret) =
        load_key_for_project(&paths, "model", &proj.grant_id).unwrap();
    assert_eq!(loaded_binding, sample_binding("model"));
    assert_eq!(loaded_secret.as_bytes(), planted_secret.as_bytes());

    // Tampering permissions/links/symlinks on `keys/` or `keys/scoped/` must fail closed (`UnsafeFolder`).
    fs::set_permissions(&binding_file, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        load_stored_key(&paths, "model").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert!(load_key_for_project(&paths, "model", &proj.grant_id).is_ok());

    let extra_link = scoped_kdir.join(".extra-hardlink");
    fs::hard_link(&binding_file, &extra_link).unwrap();
    assert_eq!(
        load_stored_key(&paths, "model").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&extra_link).unwrap();
    assert!(load_key_for_project(&paths, "model", &proj.grant_id).is_ok());

    let outside_json = tmp.path().join("outside-binding.json");
    fs::write(&outside_json, &binding_bytes).unwrap();
    fs::set_permissions(&outside_json, Permissions::from_mode(0o600)).unwrap();
    symlink(&outside_json, scoped_kdir.join("sym.json")).unwrap();
    assert_eq!(
        load_stored_key(&paths, "sym").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(scoped_kdir.join("sym.json")).unwrap();
    symlink(&outside_json, kdir.join("sym.json")).unwrap();
    assert_eq!(
        load_stored_key(&paths, "sym").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(kdir.join("sym.json")).unwrap();

    // Unexpected non-.json file in `keys/` or `keys/scoped/` is refused.
    fs::write(kdir.join("stray.txt"), b"x").unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(kdir.join("stray.txt")).unwrap();
    fs::write(scoped_kdir.join("stray.txt"), b"x").unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(scoped_kdir.join("stray.txt")).unwrap();

    // Weakening `secrets/` directory mode (`0755`) is refused on `key ls` without reading secrets.
    fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
    let mut ls_tampered_out = Vec::new();
    assert_eq!(
        run_key_ls_with(&paths, &mut ls_tampered_out)
            .unwrap_err()
            .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();

    // Weakening `keys/` or `keys/scoped/` directory mode (`0755`) is refused.
    fs::set_permissions(&kdir, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&kdir, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&scoped_kdir, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&scoped_kdir, Permissions::from_mode(0o700)).unwrap();

    // Tampered or hand-written binding JSON on disk is re-validated on load (`M6` must turn red):
    // name mismatch, wildcard host, F72 sign-in host, IP host, port 80, and root path `/`.
    let saved_binding_bytes = binding_bytes;
    let proj_grant = GrantedProject::from_identity(&proj).unwrap();
    let bad_name = StoredKey {
        binding: sample_binding("other"),
        projects: Some(vec![proj_grant.clone()]),
    };
    fs::write(&binding_file, serde_json::to_vec(&bad_name).unwrap()).unwrap();
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_stored_key(&paths, "model").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );

    for (tamper_desc, mutate) in [
        (
            "wildcard host",
            Box::new(|b: &mut KeyBinding| b.host = "*".to_owned())
                as Box<dyn FnOnce(&mut KeyBinding)>,
        ),
        (
            "F72 sign-in host",
            Box::new(|b: &mut KeyBinding| b.host = "platform.claude.com".to_owned()),
        ),
        (
            "IPv4 host",
            Box::new(|b: &mut KeyBinding| b.host = "1.2.3.4".to_owned()),
        ),
        ("port 80", Box::new(|b: &mut KeyBinding| b.port = 80)),
        (
            "root path /",
            Box::new(|b: &mut KeyBinding| b.paths = vec!["/".to_owned()]),
        ),
    ] {
        let mut tampered_binding = sample_binding("model");
        mutate(&mut tampered_binding);
        let tampered = StoredKey {
            binding: tampered_binding,
            projects: Some(vec![proj_grant.clone()]),
        };
        fs::write(&binding_file, serde_json::to_vec(&tampered).unwrap()).unwrap();
        fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_stored_key(&paths, "model").unwrap_err().kind,
            RefusalKind::InvalidRules,
            "load_stored_key must re-validate {tamper_desc}"
        );
        assert_eq!(
            load_key_for_project(&paths, "model", &proj.grant_id)
                .unwrap_err()
                .kind,
            RefusalKind::InvalidRules,
            "load_key_for_project must re-validate {tamper_desc}"
        );
        assert_eq!(
            list_key_bindings(&paths).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "list_key_bindings must re-validate {tamper_desc}"
        );
    }

    fs::write(&binding_file, &saved_binding_bytes).unwrap();
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert!(load_key_for_project(&paths, "model", &proj.grant_id).is_ok());

    // Symlinked `keys/` directory is refused by `openat2` (`RESOLVE_NO_SYMLINKS`).
    let sym_base = tmp.path().join("sym-keys");
    let sym_paths = SandyardPaths::with_base(&sym_base);
    let sym_sandyard = sym_base.join("share/sandyard");
    let real_target = tmp.path().join("sym-target");
    fs::create_dir_all(&sym_sandyard).unwrap();
    fs::create_dir_all(&real_target).unwrap();
    fs::set_permissions(&sym_sandyard, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&real_target, Permissions::from_mode(0o700)).unwrap();
    symlink(&real_target, sym_sandyard.join("keys")).unwrap();
    assert_eq!(
        list_key_bindings(&sym_paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );

    // 2. Deterministic test of `systemd-creds --user` via mock binary in `target/`.
    let mock_creds = tmp.path().join("mock-systemd-creds");
    install::write(&mock_creds, MOCK_CREDS, 0o700);

    let enc_paths = SandyardPaths::with_base(&tmp.path().join("enc-store"));
    let enc_secret = "planted-encrypted-api-key-77331199";
    let mut stdin = Cursor::new(format!("{enc_secret}\r\n").into_bytes());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    run_key_add_with(
        &enc_paths,
        &sample_binding("encmodel"),
        false,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        Some(&mock_creds),
    )
    .unwrap();
    let enc_out = String::from_utf8(stdout).unwrap();
    assert!(enc_out.contains("encrypted with systemd-creds --user"));
    assert!(!enc_out.contains(enc_secret));

    let enc_disk_bytes = fs::read(
        secrets_dir_path(&enc_paths)
            .unwrap()
            .join("api-key.encmodel"),
    )
    .unwrap();
    assert!(
        !enc_disk_bytes
            .windows(enc_secret.len())
            .any(|w| w == enc_secret.as_bytes()),
        "encrypted store file must not contain plaintext key"
    );

    let b = load_stored_key(&enc_paths, "encmodel").unwrap();
    assert_eq!(b.binding, sample_binding("encmodel"));
    let s = read_scoped_with_creds_bin(&enc_paths, SecretScope::ApiKey, "encmodel", &mock_creds)
        .unwrap();
    assert_eq!(s.as_bytes(), enc_secret.as_bytes());

    // Verify store backend pin `.backend` was written and prevents silent downgrade to plaintext
    // if `systemd-creds --user` is later missing or unavailable.
    let enc_sdir = secrets_dir_path(&enc_paths).unwrap();
    let backend_pin = enc_sdir.join(".backend");
    assert_eq!(fs::metadata(&backend_pin).unwrap().mode() & 0o7777, 0o600);
    let downgrade_err = run_key_add_with(
        &enc_paths,
        &sample_binding("enc2"),
        false,
        &mut Cursor::new(b"must-not-write-plaintext-99\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(Path::new("/nonexistent/systemd-creds")),
    )
    .unwrap_err();
    assert_eq!(downgrade_err.kind, RefusalKind::MissingProtection);
    assert!(!enc_sdir.join("api-key.enc2").exists());

    // 3. Transiently busy `systemd-creds --user` (fails twice before succeeding on attempt 3)
    //    retries within bounds and still encrypts rather than dropping to plaintext.
    let count_file = tmp.path().join("flaky-attempts.txt");
    let flaky_creds = tmp.path().join("flaky-systemd-creds");
    let flaky_script = format!(
        r#"#!/usr/bin/python3 -I
import pathlib, sys
count_path = pathlib.Path({:?})
if "encrypt" in sys.argv[1:]:
    n = int(count_path.read_text()) + 1 if count_path.exists() else 1
    count_path.write_text(str(n))
    if n < 3:
        sys.stderr.write("Failed to encrypt: io.systemd.System\n")
        sys.exit(1)
import os
os.execv({:?}, [{:?}] + sys.argv[1:])
"#,
        count_file.to_string_lossy(),
        mock_creds.to_string_lossy(),
        mock_creds.to_string_lossy(),
    );
    install::write(&flaky_creds, &flaky_script, 0o700);

    let flaky_paths = SandyardPaths::with_base(&tmp.path().join("flaky-store"));
    let mut flaky_out = Vec::new();
    run_key_add_with(
        &flaky_paths,
        &sample_binding("flakymodel"),
        false,
        &mut Cursor::new(b"encrypted-after-busy-retry-42\n".to_vec()),
        &mut flaky_out,
        &mut Vec::new(),
        Some(&flaky_creds),
    )
    .unwrap();
    assert!(
        String::from_utf8(flaky_out)
            .unwrap()
            .contains("encrypted with systemd-creds --user")
    );
    assert_eq!(fs::read_to_string(&count_file).unwrap().trim(), "3");

    // 4. Permanently hung `systemd-creds` (simulating wedged TPM2) must refuse cleanly after bounded
    //    retries and NEVER silently store plaintext `0600`.
    let hung_creds = tmp.path().join("hung-systemd-creds");
    install::write(&hung_creds, "#!/bin/sh\nexec sleep 60\n", 0o700);

    let hung_paths = SandyardPaths::with_base(&tmp.path().join("hung-store"));
    let t0 = Instant::now();
    let hung_err = run_key_add_with(
        &hung_paths,
        &sample_binding("hungmodel"),
        false,
        &mut Cursor::new(b"must-never-be-plaintext-123\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&hung_creds),
    )
    .unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(16),
        "hung systemd-creds retries took too long: {elapsed:?}"
    );
    assert_eq!(hung_err.kind, RefusalKind::MissingProtection);
    assert!(
        !hung_err.message.contains("Hint:"),
        "hung refusal hint must live in Refusal::hint: {}",
        hung_err.message
    );
    let hung_hint = hung_err
        .hint
        .as_deref()
        .expect("hung refusal must set Refusal::hint");
    for needle in [
        "systemd-analyze has-tpm2",
        "systemctl status systemd-creds.socket",
        "private file that only you can read",
    ] {
        assert!(
            hung_hint.contains(needle),
            "hung refusal hint missing {needle:?}: {hung_hint}"
        );
    }
    let hung_msg = hung_err.to_string();
    for needle in [
        "timed out",
        "3 tries",
        "TPM2 chip",
        "io.systemd.Credentials",
        "No key was stored",
        "systemd-analyze has-tpm2",
        "systemctl status systemd-creds.socket",
    ] {
        assert!(
            hung_msg.contains(needle),
            "hung refusal message missing {needle:?}: {hung_msg}"
        );
    }
    assert!(
        !secrets_dir_path(&hung_paths)
            .unwrap()
            .join("api-key.hungmodel")
            .exists(),
        "hung backend must never leave a plaintext key on disk"
    );

    // 5. Host binary rejecting `--user` (simulating Ubuntu 24.04 systemd 255) stores in `0600`
    //    private file cleanly without sudo.
    let v255_creds = tmp.path().join("v255-systemd-creds");
    install::write(
        &v255_creds,
        "#!/bin/sh\necho \"systemd-creds: unrecognized option '--user'\" >&2\nexit 1\n",
        0o700,
    );
    let v255_paths = SandyardPaths::with_base(&tmp.path().join("v255-store"));
    let mut v255_out = Vec::new();
    run_key_add_with(
        &v255_paths,
        &sample_binding("v255model"),
        false,
        &mut Cursor::new(b"v255-private-file-key\n".to_vec()),
        &mut v255_out,
        &mut Vec::new(),
        Some(&v255_creds),
    )
    .unwrap();
    assert!(
        String::from_utf8(v255_out)
            .unwrap()
            .contains("stored in a private 0600 file")
    );

    // 6. Six concurrent `sandyard key add` runs in separate stores (forcing simultaneous TPM2 /
    //    `io.systemd.Credentials` contention) must ALL keep the pinned host backend rather than
    //    silently degrading to plaintext.
    let concurrent_base = tmp.path().join("six-concurrent");
    let concurrent_handles: Vec<_> = (0..6)
        .map(|i| {
            let b = concurrent_base.join(format!("store-{i}"));
            mark_as_upgraded(&b);
            let pdir = proj_dir.clone();
            std::thread::spawn(move || {
                let name = format!("c{i}");
                let secret = format!("concurrent-key-secret-{i}\n");
                let out = run_cli_with_stdin(
                    &b,
                    &[
                        "key",
                        "add",
                        &name,
                        "--project",
                        pdir.to_str().unwrap(),
                        "--host",
                        "api.example.com",
                        "--header",
                        "x-api-key",
                        "--method",
                        "POST",
                        "--path",
                        "/v1/messages",
                    ],
                    secret.as_bytes(),
                );
                (i, out)
            })
        })
        .collect();
    for handle in concurrent_handles {
        let (i, out) = handle.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "concurrent key add {i} failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        if creds_should_encrypt {
            assert!(
                text.contains("encrypted with systemd-creds --user"),
                "concurrent key {i} silently downgraded to plaintext: {text}"
            );
        } else {
            assert!(
                text.contains("stored in a private 0600 file"),
                "concurrent key {i} unexpected backend: {text}"
            );
        }
    }
}

// Runs on hosts with `/usr/bin/systemd-creds` >= 256 and `/run/systemd/io.systemd.Credentials`.
// Only the positive control invokes the real `/usr/bin/systemd-creds`; the refusal check pairs a
// fake failing binary with the real host socket path so we verify the socket policy without
// breaking the host's TPM2 or credential service.
#[test]
fn f66_host_socket_encrypts_with_real_creds_and_refuses_fake_failure() {
    let sys_bin = Path::new("/usr/bin/systemd-creds");
    let sys_sock = Path::new("/run/systemd/io.systemd.Credentials");
    let mut missing = Vec::new();
    if !sys_bin.is_file() {
        missing.push("no /usr/bin/systemd-creds".to_owned());
    } else {
        let major = Command::new(sys_bin)
            .env_clear()
            .env("PATH", "/usr/bin")
            .arg("--version")
            .output()
            .ok()
            .and_then(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                let rest = text.trim_start().strip_prefix("systemd ")?;
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                digits.parse::<u32>().ok()
            });
        match major {
            Some(v) if v >= 256 => {}
            Some(v) => missing.push(format!("found systemd {v}, need >= 256")),
            None => missing.push("could not read systemd version".to_owned()),
        }
    }
    if !fs::symlink_metadata(sys_sock).is_ok_and(|m| m.file_type().is_socket()) {
        missing.push("no /run/systemd/io.systemd.Credentials socket".to_owned());
    }

    if !missing.is_empty() {
        println!(
            "SKIPPED f66_host_socket_encrypts_with_real_creds_and_refuses_fake_failure: {}; socket fallback refusal rule is still covered on this host by secrets::tests::refuses_plaintext_fallback_when_system_binary_fails_with_varlink_socket",
            missing.join("; ")
        );
        return;
    }

    let tmp = target_tempdir();

    // Positive control using the real `/usr/bin/systemd-creds --user` and host socket.
    let real_paths = SandyardPaths::with_base(&tmp.path().join("real-creds"));
    let mode = store_secret(&real_paths, "api-key.real", b"planted-real-creds-key-901").unwrap();
    assert_eq!(mode, StorageMode::SystemdCredsUser);
    assert_eq!(
        read_secret(&real_paths, "api-key.real").unwrap().as_bytes(),
        b"planted-real-creds-key-901"
    );

    // Refusal check: fake failing binary paired with the real host socket path on the
    // `is_system_binary` policy branch for an unpinned store must refuse with a plain cause and
    // `Refusal::hint`, and NEVER fall back to plaintext `0600`.
    let fail_bin = tmp.path().join("real-policy-fail");
    install::write(
        &fail_bin,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 262 (arch)\"; exit 0; fi\necho \"Failed to encrypt: io.systemd.System\" >&2\nexit 1\n",
        0o700,
    );

    let policy_paths = SandyardPaths::with_base(&tmp.path().join("real-socket-policy"));
    let err = store_secret_with_policy_paths(
        &policy_paths,
        "api-key.policy",
        b"must-refuse-when-socket-exists",
        &fail_bin,
        true,
        sys_sock,
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::MissingProtection);
    assert!(
        !err.message.contains("Hint:"),
        "hint must live in Refusal::hint: {}",
        err.message
    );
    for needle in [
        "TPM2 chip",
        "This host provides `/run/systemd/io.systemd.Credentials`",
        "Failed to encrypt: io.systemd.System",
        "No key was stored",
    ] {
        assert!(
            err.message.contains(needle),
            "missing {needle:?} in message: {}",
            err.message
        );
    }
    let hint = err.hint.as_deref().expect("refusal must set Refusal::hint");
    for needle in [
        "systemd-analyze has-tpm2",
        "systemctl status systemd-creds.socket",
        "private file that only you can read",
    ] {
        assert!(hint.contains(needle), "missing {needle:?} in hint: {hint}");
    }
    let msg = err.to_string();
    assert!(msg.contains("systemd-analyze has-tpm2"));
    assert!(
        !secrets_dir_path(&policy_paths)
            .unwrap()
            .join("api-key.policy")
            .exists()
    );
}

/// Every file and folder below `dir`, with its mode and content.
fn everything_in(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut found = BTreeMap::new();
    let mut open = vec![dir.to_owned()];
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let content = if meta.is_dir() {
                open.push(path.clone());
                Vec::new()
            } else {
                assert!(meta.is_file(), "{path:?}");
                fs::read(&path).unwrap()
            };
            found.insert(path, (meta.mode(), content));
        }
    }
    found
}

/// Ways to lose the encryption, each with a program in the place of `systemd-creds` (`None`: it is
/// gone) and the words that name the reason.
const LOST_ENCRYPTION: [(&str, Option<&str>, &str); 4] = [
    ("gone", None, "is missing or not executable"),
    (
        "without-user",
        Some("#!/bin/sh\necho \"systemd-creds: unrecognized option '--user'\" >&2\nexit 1\n"),
        "--user option is unsupported",
    ),
    (
        "failing",
        Some("#!/bin/sh\necho 'Failed to encrypt: io.systemd.System' >&2\nexit 1\n"),
        "Failed to encrypt: io.systemd.System",
    ),
    (
        "without-a-key",
        Some(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in *decrypt*) exit 1; esac\n\
         echo BYRp2vb1QySABUnaD46i+yAAAAABAAAADAAAABAA\n",
        ),
        "produced an unencrypted null-key credential",
    ),
];

/// A store that was encrypted once takes no key without encryption, whatever has happened to
/// `systemd-creds`, and also when its marker is gone. The refusal changes no byte, and the key that
/// was there works again as soon as the encryption does.
///
/// The key is encrypted by the real `systemd-creds --user` where systemd has it, and by a stand-in
/// only before systemd 256. A line of the output says which one it was.
#[test]
fn an_encrypted_store_refuses_every_key_once_the_encryption_is_lost() {
    let tmp = target_tempdir();
    let project = tmp.path().join("project");
    let grant = init_git_project(&project).grant_id;
    let paths = paths_for_cli_base(&tmp.path().join("owner"));
    let real = Path::new("/usr/bin/systemd-creds");
    let creds = if independent_systemd_creds_user_works() {
        real.to_owned()
    } else {
        // systemd 256 and newer encrypt for a user. There, a stand-in would hide what is broken.
        // Use symlink_metadata so a dangling symlink does not count as missing.
        let version = match fs::symlink_metadata(real) {
            Ok(_) => Some(version_of_systemd_creds(real)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("cannot inspect {}: {e}", real.display()),
        };
        assert!(
            version.is_none_or(|v| v.is_some_and(|v| v < 256)),
            "`systemd-creds --user` does not work here, though this systemd has it: {version:?}"
        );
        println!(
            "STAND-IN: a script encrypts here instead of systemd, which is too old or not there \
             ({version:?}). Whether systemd itself encrypts is not checked."
        );
        let mock = tmp.path().join("mock-systemd-creds");
        install::write(&mock, MOCK_CREDS, 0o700);
        mock
    };
    println!("encrypted by {}", creds.display());

    let add = |paths: &SandyardPaths, name: &str, secret: &str, creds: &Path| {
        let mut said = Vec::new();
        run_key_add_scoped_with(
            paths,
            &sample_binding(name),
            std::slice::from_ref(&project),
            false,
            &mut Cursor::new(format!("{secret}\n").into_bytes()),
            &mut said,
            &mut Vec::new(),
            Some(creds),
            None,
        )
        .map(|()| String::from_utf8(said).unwrap())
    };
    let load = |creds: &Path| {
        load_key_for_project_with_creds_bin(&paths, "kept", &grant, creds)
            .map(|(_, secret)| secret.as_bytes().to_vec())
    };
    let kept = "planted-key-from-before-7315";
    let said = add(&paths, "kept", kept, &creds).unwrap();
    assert!(
        said.contains("encrypted with systemd-creds --user"),
        "{said}"
    );
    let marker = secrets_dir_path(&paths).unwrap().join(".backend");
    let pinned = fs::read(&marker).unwrap();
    let data = paths.yards_dir.parent().unwrap();

    for marked in [true, false] {
        if !marked {
            // The encrypted key alone says what this store is.
            fs::remove_file(&marker).unwrap();
        }
        let before = everything_in(data);
        assert_eq!(before.contains_key(&marker), marked);
        for (name, program, reason) in LOST_ENCRYPTION {
            let lost = tmp.path().join(format!("creds-{name}"));
            if let Some(program) = program {
                install::write(&lost, program, 0o700);
            }
            for key in ["new", "kept"] {
                let refused = add(&paths, key, "planted-key-too-late-9926", &lost).unwrap_err();
                assert_eq!(
                    refused.kind,
                    RefusalKind::MissingProtection,
                    "{name}: {refused}"
                );
                // A new value for a key that is there needs the old value first, and that has a
                // message of its own.
                let words = match (key, name) {
                    ("new", "without-a-key") => &[
                        reason,
                        "does not fall back to the private file",
                        "No key was stored",
                    ][..],
                    ("new", _) => &[
                        reason,
                        "pinned to `systemd-creds --user`",
                        "No key was stored",
                    ][..],
                    _ => &["decrypt"],
                };
                for words in words {
                    assert!(refused.message.contains(words), "{name}: {refused}");
                }
                assert!(
                    everything_in(data) == before,
                    "{name}: the refusal of the key {key} has changed the store"
                );
            }
            // What is there cannot be read either, and nothing else takes its place.
            let refused = load(&lost).unwrap_err();
            assert_eq!(
                refused.kind,
                RefusalKind::MissingProtection,
                "{name}: {refused}"
            );
        }
        // The control: the same steps work with the encryption.
        assert_eq!(load(&creds).unwrap(), kept.as_bytes());
        fs::write(&marker, &pinned).unwrap();
        fs::set_permissions(&marker, Permissions::from_mode(0o600)).unwrap();
    }

    let said = add(&paths, "new", "planted-key-in-time-4417", &creds).unwrap();
    assert!(
        said.contains("encrypted with systemd-creds --user"),
        "{said}"
    );
    for (path, (_, content)) in everything_in(data) {
        for secret in [
            kept,
            "planted-key-too-late-9926",
            "planted-key-in-time-4417",
        ] {
            let secret = secret.as_bytes();
            assert!(
                !content.windows(secret.len()).any(|w| w == secret),
                "{path:?}"
            );
        }
    }
}

/// The private file is only for a computer that cannot encrypt for a user, and only for a store
/// that has never been encrypted. Nobody but the owner can read it.
#[test]
fn a_fresh_store_without_encryption_keeps_keys_in_private_files() {
    let tmp = target_tempdir();
    let project = tmp.path().join("project");
    let grant = init_git_project(&project).grant_id;
    let secret = "planted-key-in-a-private-file-6602";
    for (name, program, _) in LOST_ENCRYPTION {
        let creds = tmp.path().join(format!("creds-{name}"));
        if let Some(program) = program {
            install::write(&creds, program, 0o700);
        }
        let paths = paths_for_cli_base(&tmp.path().join(name));
        let mut said = Vec::new();
        let added = run_key_add_scoped_with(
            &paths,
            &sample_binding("model"),
            std::slice::from_ref(&project),
            false,
            &mut Cursor::new(format!("{secret}\n").into_bytes()),
            &mut said,
            &mut Vec::new(),
            Some(&creds),
            None,
        );
        let folder = secrets_dir_path(&paths).unwrap();
        let file = folder.join("api-key.model");
        // Encryption that is there and fails is no reason for a plain file.
        if !["gone", "without-user"].contains(&name) {
            let refused = added.unwrap_err();
            assert_eq!(
                refused.kind,
                RefusalKind::MissingProtection,
                "{name}: {refused}"
            );
            assert!(!file.exists(), "{name}");
            continue;
        }
        added.unwrap();
        let said = String::from_utf8(said).unwrap();
        assert!(
            said.contains("stored in a private 0600 file"),
            "{name}: {said}"
        );
        let content = [b"sandyard-secret-v1:raw\n", secret.as_bytes()].concat();
        assert_eq!(fs::read(&file).unwrap(), content);
        let meta = fs::symlink_metadata(&file).unwrap();
        // SAFETY: takes nothing and cannot fail.
        let me = unsafe { libc::geteuid() };
        assert!(meta.is_file());
        assert_eq!(
            (meta.mode() & 0o7777, meta.nlink(), meta.uid()),
            (0o600, 1, me)
        );
        assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o7777, 0o700);
        assert!(!folder.join(".backend").exists());
        let (_, loaded) =
            load_key_for_project_with_creds_bin(&paths, "model", &grant, &creds).unwrap();
        assert_eq!(loaded.as_bytes(), secret.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// 2. Atomic-like locked key + binding updates (Must-Change 1)
// ---------------------------------------------------------------------------

#[test]
fn f66_failed_or_concurrent_key_add_never_mixes_new_secret_with_old_binding() {
    let tmp = target_tempdir();
    let proj_dir = tmp.path().join("proj-atomic");
    let proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();

    // A. Exact review reproduction: existing key `x` bound to service A, `.x.json.tmp` dir blocks
    //    update to service B; `key add` must refuse and `secrets/api-key.x` must stay KEY-A!
    let base_a = tmp.path().join("repro-a");
    mark_as_upgraded(&base_a);
    let paths_a = paths_for_cli_base(&base_a);
    let out_a = run_cli_with_stdin(
        &base_a,
        &[
            "key",
            "add",
            "x",
            "--project",
            proj_str,
            "--host",
            "api.service-a.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
        ],
        b"KEY-FOR-SERVICE-A\n",
    );
    assert_eq!(out_a.status.code(), Some(0));

    let kdir_a = keys_dir_path(&paths_a).unwrap();
    let scoped_kdir_a = scoped_keys_dir_path(&paths_a).unwrap();
    fs::create_dir(scoped_kdir_a.join(".x.json.tmp")).unwrap();
    let out_b = run_cli_with_stdin(
        &base_a,
        &[
            "key",
            "add",
            "x",
            "--host",
            "api.service-b.com",
            "--header",
            "authorization",
            "--path",
            "/v2/",
        ],
        b"KEY-FOR-SERVICE-B\n",
    );
    assert_eq!(out_b.status.code(), Some(REFUSAL_EXIT_CODE));
    fs::remove_dir(scoped_kdir_a.join(".x.json.tmp")).unwrap();

    let (loaded_b, loaded_s) = load_key_for_project(&paths_a, "x", &proj.grant_id).unwrap();
    assert_eq!(loaded_b.host, "api.service-a.com");
    assert_eq!(
        loaded_s.as_bytes(),
        b"KEY-FOR-SERVICE-A",
        "failed update must roll back or never leave KEY-FOR-SERVICE-B under service A's binding"
    );

    // B. Injected failure AFTER secret write and BEFORE binding write for an existing key `x`:
    //    verify rollback restores `KEY-FOR-SERVICE-A` under `api.service-a.com`.
    let mut binding_b = sample_binding("x");
    binding_b.host = "api.service-b.com".to_owned();
    binding_b.header = "authorization".to_owned();
    binding_b.paths = vec!["/v2/".to_owned()];

    let err = run_key_add_scoped_with(
        &paths_a,
        &binding_b,
        &[],
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-B\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        Some(KeyFault::AfterSecretWriteRollback),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InternalError);

    let (after_b, after_s) = load_key_for_project(&paths_a, "x", &proj.grant_id).unwrap();
    assert_eq!(after_b.host, "api.service-a.com");
    assert_eq!(after_s.as_bytes(), b"KEY-FOR-SERVICE-A");

    // C. Simulated crash/SIGKILL leaving `.pending.x` between secret write and binding write
    //    (old binding `api.service-a.com` on disk beside crashed secret `KEY-FOR-SERVICE-B`):
    //    all loaders MUST refuse, `key ls` flags it, and any later failed `key add` (on EITHER
    //    secret-write or binding-write failure) MUST leave `.pending.x` in place.
    store_scoped(&paths_a, SecretScope::ApiKey, "x", b"KEY-FOR-SERVICE-B").unwrap();
    let pending_path = kdir_a.join(".pending.x");
    fs::write(&pending_path, b"x").unwrap();
    fs::set_permissions(&pending_path, Permissions::from_mode(0o600)).unwrap();

    let mut binding_c = sample_binding("x");
    binding_c.host = "api.service-c.com".to_owned();
    binding_c.header = "x-api-key".to_owned();
    binding_c.paths = vec!["/v3/".to_owned()];

    // C1. Later `key add` fails during secret write: `.pending.x` MUST remain intact.
    let fail_creds = tmp.path().join("fail-systemd-creds");
    install::write(&fail_creds, "#!/bin/sh\nexit 1\n", 0o700);
    let secret_fail_err = run_key_add_scoped_with(
        &paths_a,
        &binding_c,
        &[],
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-C\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&fail_creds),
        None,
    )
    .unwrap_err();
    assert_eq!(secret_fail_err.kind, RefusalKind::MissingProtection);
    assert!(
        pending_path.exists(),
        "secret-write failure after crash must preserve existing .pending.x"
    );
    assert_eq!(
        load_stored_key(&paths_a, "x").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert_eq!(
        load_key_for_project(&paths_a, "x", &proj.grant_id)
            .unwrap_err()
            .kind,
        RefusalKind::MissingProtection
    );

    // C2. Later `key add` succeeds at secret write but fails before binding rename: `.pending.x`
    //     MUST still remain intact so readers never see a new secret under `api.service-a.com`.
    let bind_fail_err = run_key_add_scoped_with(
        &paths_a,
        &binding_c,
        &[],
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-C\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        Some(KeyFault::AfterSecretWriteRollback),
    )
    .unwrap_err();
    assert_eq!(bind_fail_err.kind, RefusalKind::InternalError);
    assert!(
        pending_path.exists(),
        "binding-write failure after crash must preserve existing .pending.x"
    );
    assert_eq!(
        load_stored_key(&paths_a, "x").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert_eq!(
        load_key_for_project(&paths_a, "x", &proj.grant_id)
            .unwrap_err()
            .kind,
        RefusalKind::MissingProtection
    );

    let mut ls_interrupted = Vec::new();
    run_key_ls_with(&paths_a, &mut ls_interrupted).unwrap();
    assert!(
        String::from_utf8(ls_interrupted)
            .unwrap()
            .contains("(interrupted update)")
    );
    let mut rm_interrupted = Vec::new();
    run_key_rm_with(&paths_a, "x", &mut rm_interrupted).unwrap();
    assert!(!pending_path.exists());
    assert!(!scoped_kdir_a.join("x.json").exists());
    assert!(
        !secrets_dir_path(&paths_a)
            .unwrap()
            .join("api-key.x")
            .exists()
    );

    // C3. A clean retry on another interrupted key clears `.pending.y` and restores consistency.
    store_scoped(&paths_a, SecretScope::ApiKey, "y", b"CRASHED-SECRET-Y").unwrap();
    let pending_y = kdir_a.join(".pending.y");
    fs::write(&pending_y, b"y").unwrap();
    fs::set_permissions(&pending_y, Permissions::from_mode(0o600)).unwrap();
    let mut binding_y = binding_c;
    binding_y.name = "y".to_owned();
    run_key_add_scoped_with(
        &paths_a,
        &binding_y,
        std::slice::from_ref(&proj_dir),
        false,
        &mut Cursor::new(b"RECOVERED-SECRET-Y\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        None,
    )
    .unwrap();
    assert!(!pending_y.exists());
    let (rec_b, rec_s) = load_key_for_project(&paths_a, "y", &proj.grant_id).unwrap();
    assert_eq!(rec_b, binding_y);
    assert_eq!(rec_s.as_bytes(), b"RECOVERED-SECRET-Y");

    // D. Two concurrent `sandyard key add` writers racing for the same key name (using the
    //    private-file fixture so busy TPM2 / `systemd-creds` daemons cannot flake the test):
    //    the stored (binding, secret) pair must NEVER mix service A with key B or vice versa.
    let base_race = tmp.path().join("race");
    mark_as_upgraded(&base_race);
    let paths_race = paths_for_cli_base(&base_race);
    let no_creds_race = tmp.path().join("no-systemd-creds-race");
    for round in 0..12 {
        let p_race1 = paths_race.clone();
        let p_race2 = paths_race.clone();
        let c1 = no_creds_race.clone();
        let c2 = no_creds_race.clone();
        let p1 = proj_dir.clone();
        let p2 = proj_dir.clone();
        let h1 = std::thread::spawn(move || {
            let b = KeyBinding {
                name: "shared".to_owned(),
                host: "api.service-a.com".to_owned(),
                port: 443,
                header: "x-api-key".to_owned(),
                methods: vec!["POST".to_owned()],
                paths: vec!["/v1/".to_owned()],
            };
            run_key_add_scoped_with(
                &p_race1,
                &b,
                &[p1],
                false,
                &mut Cursor::new(b"RACE-KEY-ALPHA\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&c1),
                None,
            )
        });
        let h2 = std::thread::spawn(move || {
            let b = KeyBinding {
                name: "shared".to_owned(),
                host: "api.service-b.com".to_owned(),
                port: 443,
                header: "authorization".to_owned(),
                methods: vec!["GET".to_owned()],
                paths: vec!["/v2/".to_owned()],
            };
            run_key_add_scoped_with(
                &p_race2,
                &b,
                &[p2],
                false,
                &mut Cursor::new(b"RACE-KEY-BETA\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&c2),
                None,
            )
        });
        h1.join().unwrap().unwrap();
        h2.join().unwrap().unwrap();

        let (rb, rs) = load_key_for_project_with_creds_bin(
            &paths_race,
            "shared",
            &proj.grant_id,
            &no_creds_race,
        )
        .unwrap();
        match rb.host.as_str() {
            "api.service-a.com" => {
                assert_eq!(rb.header, "x-api-key");
                assert_eq!(rs.as_bytes(), b"RACE-KEY-ALPHA", "round {round} mixed A/B");
            }
            "api.service-b.com" => {
                assert_eq!(rb.header, "authorization");
                assert_eq!(rs.as_bytes(), b"RACE-KEY-BETA", "round {round} mixed B/A");
            }
            other => panic!("unexpected host {other} in round {round}"),
        }
    }

    // E. Stalled `stdin` in `key add` must NOT hold the `keys/` directory lock or block `key ls`
    //    or `load_key_for_project`.
    let base_stall = tmp.path().join("stdin-stall");
    mark_as_upgraded(&base_stall);
    let paths_stall = paths_for_cli_base(&base_stall);
    let steady_out = run_cli_with_stdin(
        &base_stall,
        &[
            "key",
            "add",
            "steady",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        b"STEADY-KEY-1122\n",
    );
    assert_eq!(steady_out.status.code(), Some(0));

    let mut waiting_child = spawn_cli(
        &base_stall,
        &[
            "key",
            "add",
            "slow",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        &[],
        Stdio::piped(),
        Stdio::piped(),
        Stdio::piped(),
    );
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        waiting_child.try_wait().unwrap().is_none(),
        "key add waiting on quiet stdin should still be alive"
    );

    let t_ls = Instant::now();
    let mut ls_while_waiting = Vec::new();
    run_key_ls_with(&paths_stall, &mut ls_while_waiting).unwrap();
    let (steady_b, steady_s) =
        load_key_for_project(&paths_stall, "steady", &proj.grant_id).unwrap();
    assert!(
        t_ls.elapsed() < Duration::from_secs(3),
        "key ls / load blocked while another key add waited on stdin: {:?}",
        t_ls.elapsed()
    );
    assert_eq!(steady_b.name, "steady");
    assert_eq!(steady_s.as_bytes(), b"STEADY-KEY-1122");
    assert!(
        String::from_utf8(ls_while_waiting)
            .unwrap()
            .contains("steady")
    );

    {
        let mut child_stdin = waiting_child.stdin.take().unwrap();
        child_stdin.write_all(b"SLOW-KEY-3344\n").unwrap();
    }
    let slow_out = waiting_child.wait_with_output().unwrap();
    assert_eq!(slow_out.status.code(), Some(0));
    let (_, slow_s) = load_key_for_project(&paths_stall, "slow", &proj.grant_id).unwrap();
    assert_eq!(slow_s.as_bytes(), b"SLOW-KEY-3344");
}

// ---------------------------------------------------------------------------
// 3. Stdin-only key input, live child /proc inspection, & real positive controls (Must-Change 3)
// ---------------------------------------------------------------------------

#[test]
fn f66_key_add_child_is_non_dumpable_and_never_leaks_with_real_positive_controls() {
    let tmp = target_tempdir();
    let base = tmp.path().join("leak-check");
    mark_as_upgraded(&base);
    let proj_dir = tmp.path().join("proj-leak");
    let proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();
    let paths = paths_for_cli_base(&base);

    let secret_marker = "planted-api-secret-value-64920175";
    let secret_prefix8 = &secret_marker[..8];
    let env_control_marker = "PLANTED_CHILD_ENV_CONTROL_112233";
    let cmd_control_marker = "control-key-name";
    let host_control_marker = "control-scan-host.example.com";
    let err_control_marker = "control-err-bad-host";

    // Positive control 1: a dumpable child process (`/bin/sh` blocking on stdin after signaling
    // readiness) with the same control env var MUST allow reading `/proc/<pid>/environ` and
    // `/proc/<pid>/cmdline` and MUST find the marker. Because the exec'd `/bin/sh` itself writes
    // `ready\n` with no subsequent `exec`, `execve` has completed before `ready` is read.
    let mut ctrl_child = Command::new("/bin/sh")
        .args(["-c", "printf 'ready\\n'; IFS= read -r _unused"])
        .env("SANDYARD_CONTROL_ENV", env_control_marker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn control child");
    {
        let mut out = ctrl_child.stdout.take().unwrap();
        let mut ready = [0u8; 6];
        out.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"ready\n");
    }
    let ctrl_pid = ctrl_child.id();
    let ctrl_env = fs::read(format!("/proc/{ctrl_pid}/environ")).expect("dumpable control environ");
    let ctrl_cmd = fs::read(format!("/proc/{ctrl_pid}/cmdline")).expect("dumpable control cmdline");
    let _ = ctrl_child.kill();
    let _ = ctrl_child.wait();
    assert!(
        ctrl_env
            .windows(env_control_marker.len())
            .any(|w| w == env_control_marker.as_bytes()),
        "positive control scan must find marker in dumpable child environ"
    );
    assert!(
        ctrl_cmd.windows(b"/bin/sh".len()).any(|w| w == b"/bin/sh"),
        "positive control scan must find command in dumpable child cmdline"
    );

    // Attempting to pass a key as a CLI option must fail (`InvalidCommand`, never `NotBuilt`).
    let bad_cli = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "model",
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
            "--key",
            secret_marker,
        ],
        b"",
    );
    assert_eq!(bad_cli.status.code(), Some(REFUSAL_EXIT_CODE));
    assert_ne!(bad_cli.status.code(), Some(NOT_BUILT_EXIT_CODE));

    // Refused command producing a real stderr error with `err_control_marker`.
    let bad_host_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "bad",
            "--project",
            proj_str,
            "--host",
            err_control_marker,
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
        ],
        b"unused\n",
    );
    assert_eq!(bad_host_out.status.code(), Some(REFUSAL_EXIT_CODE));

    // Empty, blank, control-character, and oversized keys on stdin are refused.
    for (bad_input, label) in [
        (&b""[..], "empty"),
        (&b"\n"[..], "newline-only"),
        (&b"   \t  \n"[..], "whitespace-only"),
        (&b"part1\npart2\n"[..], "embedded-newline"),
        (&b"part1\0part2"[..], "embedded-nul"),
        (&b"part1\x1b[2J"[..], "control-esc"),
    ] {
        let out = run_cli_with_stdin(
            &base,
            &[
                "key",
                "add",
                "bad",
                "--project",
                proj_str,
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            bad_input,
        );
        assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{label}");
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains('\x1b'),
            "{label}"
        );
    }

    let huge = vec![b'a'; MAX_SECRET_BYTES + 1];
    let huge_err = run_key_add_with(
        &paths,
        &sample_binding("huge"),
        false,
        &mut Cursor::new(huge),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
    )
    .unwrap_err();
    assert_eq!(huge_err.kind, RefusalKind::InvalidRules);

    // Live `sandyard key add` child waiting on open stdin pipe: inspect `/proc/<pid>/environ`
    // and `/proc/<pid>/cmdline` of the ACTUAL `key add` child process while it waits (`M1` must
    // turn red if `make_process_non_dumpable()` is removed from `run_key_add_scoped_inner`!).
    // Note: the live child's `/proc/<pid>/environ` is NOT scanned for secrets later because that
    // file is unreadable (`PermissionDenied`) by design; non-dumpability itself is the protection.
    let mut live_child = spawn_cli(
        &base,
        &[
            "key",
            "add",
            cmd_control_marker,
            "--project",
            proj_str,
            "--host",
            host_control_marker,
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        &[("SANDYARD_CONTROL_ENV", env_control_marker)],
        Stdio::piped(),
        Stdio::piped(),
        Stdio::piped(),
    );
    let live_pid = live_child.id();

    let deadline = Instant::now() + Duration::from_secs(30);
    let env_probe_err = loop {
        match fs::read(format!("/proc/{live_pid}/environ")) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => break e,
            Ok(bytes) => {
                if let Some(status) = live_child.try_wait().expect("poll live child") {
                    panic!(
                        "`sandyard key add` child exited early ({status}) before becoming non-dumpable"
                    );
                }
                if Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                } else {
                    panic!(
                        "`sandyard key add` child remained dumpable (/proc/{live_pid}/environ readable, {} bytes)",
                        bytes.len()
                    );
                }
            }
            Err(e) => {
                if let Some(status) = live_child.try_wait().expect("poll live child") {
                    panic!(
                        "`sandyard key add` child exited early ({status}) while probing /proc/{live_pid}/environ: {e}"
                    );
                }
                panic!("unexpected error reading /proc/{live_pid}/environ: {e}");
            }
        }
    };
    assert_eq!(env_probe_err.kind(), ErrorKind::PermissionDenied);

    let child_cmdline = fs::read(format!("/proc/{live_pid}/cmdline")).expect("read child cmdline");
    {
        let mut child_stdin = live_child.stdin.take().unwrap();
        child_stdin
            .write_all(format!("{secret_marker}\n").as_bytes())
            .unwrap();
    }
    let add_out = live_child.wait_with_output().unwrap();
    assert_eq!(add_out.status.code(), Some(0));

    // `sandyard key ls` lists names and bindings, NEVER the secret.
    let ls_out = run_cli_with_stdin(&base, &["key", "ls"], b"");
    assert_eq!(ls_out.status.code(), Some(0));
    let ls_text = String::from_utf8(ls_out.stdout.clone()).unwrap();
    assert!(ls_text.contains(cmd_control_marker));
    assert!(ls_text.contains(host_control_marker));

    let (loaded_binding, loaded_secret) =
        load_key_for_project(&paths, cmd_control_marker, &proj.grant_id).unwrap();
    assert_eq!(loaded_secret.as_bytes(), secret_marker.as_bytes());

    // The live child's `/proc/<pid>/environ` is not included below because it is unreadable by
    // design (verified by `env_probe_err == PermissionDenied` above).
    let mut inspected: Vec<Vec<u8>> = Vec::new();
    inspected.push(add_out.stdout);
    inspected.push(add_out.stderr);
    inspected.push(ls_out.stdout);
    inspected.push(ls_out.stderr);
    inspected.push(bad_host_out.stderr);
    inspected.push(child_cmdline);
    inspected.push(format!("{loaded_binding:?}").into_bytes());
    inspected.push(format!("{loaded_binding}").into_bytes());
    inspected.push(format!("{loaded_secret:?}").into_bytes());
    inspected
        .push(format!("{:?}", SecretBytes::new(secret_marker.as_bytes().to_vec())).into_bytes());

    let unwind = std::panic::catch_unwind(|| {
        let _held = SecretBytes::new(secret_marker.as_bytes().to_vec());
        panic!("deliberate test panic without secrets");
    });
    let payload = unwind.expect_err("expected panic");
    if let Some(s) = payload.downcast_ref::<&str>() {
        inspected.push(s.as_bytes().to_vec());
    }

    for dir in [
        keys_dir_path(&paths).unwrap(),
        paths.logs_dir.clone(),
        paths.runtime_dir.clone(),
    ] {
        collect_files_recursively(&dir, &mut inspected);
    }

    let contains = |haystacks: &[Vec<u8>], needle: &[u8]| -> bool {
        haystacks
            .iter()
            .any(|h| h.windows(needle.len()).any(|w| w == needle))
    };

    // Real positive controls planted in `keys/`, `stdout`, `stderr`, and child `cmdline`.
    for marker in [
        cmd_control_marker.as_bytes(),
        host_control_marker.as_bytes(),
        err_control_marker.as_bytes(),
    ] {
        assert!(
            contains(&inspected, marker),
            "positive control marker {:?} must be found by scanner",
            String::from_utf8_lossy(marker)
        );
    }

    assert!(
        !contains(&inspected, secret_marker.as_bytes()),
        "secret key leaked into outputs, cmdline, keys/, logs, or debug text"
    );
    assert!(
        !contains(&inspected, secret_prefix8.as_bytes()),
        "secret prefix leaked into outputs, cmdline, keys/, logs, or debug text"
    );
}

// ---------------------------------------------------------------------------
// 4. Binding validation & strict path normalization (Must-Change 2 + Should-Change)
// ---------------------------------------------------------------------------

/// `key add` refuses a name that gives no route, and a name that gives the variable of another
/// stored key: a run with such a key would refuse to start.
#[test]
fn key_add_refuses_names_that_no_run_can_use() {
    let tmp = target_tempdir();
    let base = tmp.path().join("names");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let proj_dir = tmp.path().join("proj-names");
    let _proj = init_git_project(&proj_dir);
    let no_creds = tmp.path().join("no-systemd-creds");
    let add = |name: &str| {
        run_key_add_scoped_with(
            &paths,
            &sample_binding(name),
            std::slice::from_ref(&proj_dir),
            false,
            &mut Cursor::new(b"KEY-OF-A-NAME-TEST\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        )
    };
    let stored = || -> Vec<String> {
        list_stored_keys(&paths)
            .unwrap()
            .into_iter()
            .map(|k| k.binding.name)
            .collect()
    };

    // Control: names that fit are stored, the longest one too.
    let longest = "k".repeat(63);
    add("a_b").unwrap();
    add(&longest).unwrap();
    assert_eq!(stored(), vec!["a_b".to_owned(), longest.clone()]);

    for bad in [
        "model_".to_owned(),
        "model.".to_owned(),
        "model-".to_owned(),
        "_model".to_owned(),
        "k".repeat(64),
    ] {
        let refusal = add(&bad).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{bad}");
        assert_eq!(
            refusal.message,
            format!(
                "The key name `{bad}` gives no route: a name has 1 to 63 letters, digits, `.`, \
                 `_` and `-`, and does not begin or end with `.`, `_` or `-`."
            )
        );
    }

    for same in ["a-b", "A.B", "A_b"] {
        let refusal = add(same).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{same}");
        assert_eq!(
            refusal.message,
            format!("The key `a_b` gives the same variable SANDYARD_KEY_A_B as `{same}`.")
        );
    }
    assert_eq!(stored(), vec!["a_b".to_owned(), longest.clone()]);

    // The variable of the address counts too, in both directions.
    let refusal = add("a_b_url").unwrap_err();
    assert_eq!(
        refusal.message,
        "The key `a_b` gives the same variable SANDYARD_KEY_A_B_URL as `a_b_url`."
    );
    add("c_url").unwrap();
    let refusal = add("c").unwrap_err();
    assert_eq!(
        refusal.message,
        "The key `c_url` gives the same variable SANDYARD_KEY_C_URL as `c`."
    );

    // Control: a key keeps its own name when it is stored again, and another variable is free.
    add("a_b").unwrap();
    add("a_c").unwrap();
    assert_eq!(
        stored(),
        vec![
            "a_b".to_owned(),
            "a_c".to_owned(),
            "c_url".to_owned(),
            longest.clone()
        ]
    );

    // A key of an earlier version whose variable another key gives is changed in place; only a
    // new name is refused.
    plant_legacy_0_2_key_fixture(&paths, &sample_binding("a-b"), b"an-old-made-up-key");
    add("a-b").unwrap();
    add("a_b").unwrap();
    assert_eq!(add("A.B").unwrap_err().kind, RefusalKind::InvalidRules);
    assert_eq!(
        stored(),
        vec![
            "a-b".to_owned(),
            "a_b".to_owned(),
            "a_c".to_owned(),
            "c_url".to_owned(),
            longest
        ]
    );
    let mut out = Vec::new();
    run_key_rm_with(&paths, "a-b", &mut out).unwrap();
    let removed = String::from_utf8(out).unwrap();
    assert!(
        removed.contains("key add NEW_NAME --project FOLDER"),
        "{removed}"
    );
    assert!(!removed.contains("key add a-b "), "{removed}");
    let err = add("a-b").unwrap_err();
    assert!(err.message.contains("same variable SANDYARD_KEY_A_B"));
    add("another-name").unwrap();
}

/// `key add` and a run say the same about each name, alone and beside another key. The run finds the
/// keys as an earlier version could have stored them, so it judges the refused ones too.
#[test]
fn key_add_and_a_run_agree_about_every_name() {
    let tmp = target_tempdir();
    let proj_dir = tmp.path().join("proj-agree");
    let project = init_git_project(&proj_dir);
    let no_creds = tmp.path().join("no-systemd-creds");
    let rules = Rules {
        allowed_servers: vec![AllowedServer {
            host: sample_binding("any").host,
            port: 443,
        }],
        ..Rules::default()
    };
    let places = std::cell::Cell::new(0);
    let new_place = || {
        places.set(places.get() + 1);
        let base = tmp.path().join(places.get().to_string());
        mark_as_upgraded(&base);
        paths_for_cli_base(&base)
    };
    let added = |names: &[&str]| {
        let paths = new_place();
        names.iter().try_for_each(|name| {
            run_key_add_scoped_with(
                &paths,
                &sample_binding(name),
                std::slice::from_ref(&proj_dir),
                false,
                &mut Cursor::new(b"KEY-OF-AN-AGREE-TEST\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
        })
    };
    let planned = |names: &[&str]| {
        let paths = new_place();
        for name in names {
            plant_legacy_0_2_key_fixture(&paths, &sample_binding(name), b"an-old-made-up-key");
            let grant = GrantChange::Grant;
            let mut out = Vec::new();
            run_key_grant_change_with(&paths, name, Some(&proj_dir), grant, &mut out, None)
                .unwrap();
        }
        let yard = YardId::new("agree").unwrap();
        plan_project_routes(&paths, &project, &yard, &rules, None, &[]).map(|plan| {
            // Each key has its route, or the run would have judged nothing.
            assert_eq!(plan.routes.len(), names.len(), "{names:?}");
            assert_eq!(plan.variables.len(), 2 * names.len(), "{names:?}");
        })
    };

    let (longest, too_long) = ("k".repeat(63), "k".repeat(64));
    let cases: &[(&[&str], bool)] = &[
        (&["m"], true),
        (&["9"], true),
        (&["Model-v2.main_x"], true),
        (&["a..b"], true),
        (&[&longest], true),
        (&[&too_long], false),
        (&["model_"], false),
        (&["model."], false),
        (&["model-"], false),
        (&["_model"], false),
        (&["-model"], false),
        // Two keys of one run.
        (&["a_b", "a_c"], true),
        (&["a", "a_urls"], true),
        (&["url", "a"], true),
        (&["a_b", "a-b"], false),
        (&["a.b", "A_B"], false),
        (&["model", "MODEL"], false),
        (&["model", "model_url"], false),
        (&["model.URL", "Model"], false),
    ];
    for &(names, fits) in cases {
        for (who, answer) in [("key add", added(names)), ("a run", planned(names))] {
            match answer {
                Ok(()) => assert!(fits, "{who} takes {names:?}"),
                Err(refusal) => {
                    assert!(!fits, "{who} refuses {names:?}: {refusal}");
                    assert_eq!(refusal.kind, RefusalKind::InvalidRules, "{who}: {names:?}");
                    let text = refusal.message;
                    // For its name or its variables, and for nothing else.
                    let why = ["route", "variable", "does not begin with a dash"];
                    assert!(why.iter().any(|w| text.contains(w)), "{who}: {text}");
                }
            }
        }
    }
}

#[test]
fn f66_refuses_too_wide_bindings_and_enforces_host_port_method_path_header() {
    let tmp = target_tempdir();
    let base = tmp.path().join("wide-cli");
    mark_as_upgraded(&base);
    let proj_dir = tmp.path().join("proj-wide");
    let _proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();
    let overlong_name = "k".repeat(MAX_API_KEY_NAME_LEN + 1);

    let bad_cli_cases: &[(&[&str], &str)] = &[
        (
            &[
                "key",
                "add",
                &overlong_name,
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "121-char key name",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "*",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "wildcard host *",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "*.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "wildcard subdomain",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "any",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "any host",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "127.0.0.1",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "IPv4 host",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "[::1]",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "IPv6 host",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "sandyard.internal",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "sandyard.internal",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "router.home.arpa",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "reserved .arpa host",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "abc.onion",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "reserved .onion host",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--port",
                "80",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "port 80",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--port",
                "0",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            "port 0",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/",
            ],
            "root path /",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/*",
            ],
            "wildcard path",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/..;/x",
            ],
            "semicolon traversal prefix",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--method",
                "CONNECT",
                "--path",
                "/v1/",
            ],
            "CONNECT method",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--method",
                "*",
                "--path",
                "/v1/",
            ],
            "wildcard method",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "Host",
                "--path",
                "/v1/",
            ],
            "forbidden Host header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "Expect",
                "--path",
                "/v1/",
            ],
            "forbidden Expect header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "Content-Type",
                "--path",
                "/v1/",
            ],
            "forbidden Content-Type header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "X-HTTP-Method-Override",
                "--path",
                "/v1/",
            ],
            "forbidden method override header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "X-Forwarded-Server",
                "--path",
                "/v1/",
            ],
            "forbidden X-Forwarded-Server header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "User-Agent",
                "--path",
                "/v1/",
            ],
            "forbidden User-Agent header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "Cookie",
                "--path",
                "/v1/",
            ],
            "forbidden Cookie header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "X-Original-URL",
                "--path",
                "/v1/",
            ],
            "forbidden X-Original-URL header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "X-Rewrite-URL",
                "--path",
                "/v1/",
            ],
            "forbidden X-Rewrite-URL header",
        ),
        (
            &[
                "key",
                "add",
                "k",
                "--host",
                "api.example.com",
                "--header",
                "X-Client-IP",
                "--path",
                "/v1/",
            ],
            "forbidden X-Client-IP header",
        ),
    ];

    for (args, label) in bad_cli_cases {
        let mut scoped_args: Vec<&str> = args.to_vec();
        scoped_args.extend(["--project", proj_str]);
        let out = run_cli_with_stdin(&base, &scoped_args, b"planted-key-123456\n");
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: stdout={}, stderr={stderr_text}",
            String::from_utf8_lossy(&out.stdout),
        );
        assert!(
            stderr_text.starts_with("sandyard: refused: invalid-rules\n"),
            "{label}: expected invalid-rules refusal, got {stderr_text}"
        );
        assert_ne!(out.status.code(), Some(NOT_BUILT_EXIT_CODE), "{label}");
    }

    assert!(
        list_key_bindings(&paths_for_cli_base(&base))
            .unwrap()
            .is_empty()
    );

    // Binding enforcement (`binding_matches_request`): positive control + rejections.
    let scoped = KeyBinding {
        name: "claude-key".to_owned(),
        host: "api.anthropic.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/messages".to_owned()],
    };
    let normalized = validate_key_binding(&scoped).unwrap();

    assert!(
        binding_matches_request(
            &normalized,
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages",
            "x-api-key"
        )
        .is_ok()
    );
    assert!(
        binding_matches_request(
            &normalized,
            "API.ANTHROPIC.COM.",
            443,
            "POST",
            "/v1/messages/count_tokens?beta=true",
            "X-Api-Key"
        )
        .is_ok()
    );

    for (host, port, method, path, header, label) in [
        (
            "other.anthropic.com",
            443,
            "POST",
            "/v1/messages",
            "x-api-key",
            "wrong host",
        ),
        (
            "api.anthropic.com",
            8443,
            "POST",
            "/v1/messages",
            "x-api-key",
            "wrong port",
        ),
        (
            "api.anthropic.com",
            80,
            "POST",
            "/v1/messages",
            "x-api-key",
            "port 80",
        ),
        (
            "api.anthropic.com",
            443,
            "GET",
            "/v1/messages",
            "x-api-key",
            "unbound method",
        ),
        (
            "api.anthropic.com",
            443,
            "CONNECT",
            "/v1/messages",
            "x-api-key",
            "CONNECT",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/files",
            "x-api-key",
            "unbound path",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages_other",
            "x-api-key",
            "partial segment",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/../files",
            "x-api-key",
            "dotdot",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/..;/admin",
            "x-api-key",
            "semicolon dotdot",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages;v=1/admin",
            "x-api-key",
            "semicolon param",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/%2e%2e/files",
            "x-api-key",
            "encoded dotdot",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/%c0%ae%c0%ae/admin",
            "x-api-key",
            "overlong utf8",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/%e0%80%ae%e0%80%ae/admin",
            "x-api-key",
            "3-byte overlong",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/%2fadmin",
            "x-api-key",
            "encoded slash",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/%5cadmin",
            "x-api-key",
            "encoded backslash",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/%00",
            "x-api-key",
            "encoded NUL",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/%252e%252e/files",
            "x-api-key",
            "double encoded",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages/foo;bar",
            "x-api-key",
            "semicolon path parameter",
        ),
        (
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages",
            "authorization",
            "wrong header",
        ),
    ] {
        assert!(
            binding_matches_request(&normalized, host, port, method, path, header).is_err(),
            "expected mismatch refusal for {label}"
        );
    }

    // Empty `methods` allows GET/POST/etc., but never CONNECT or TRACE.
    let any_method = KeyBinding {
        methods: Vec::new(),
        ..normalized
    };
    assert!(
        binding_matches_request(
            &any_method,
            "api.anthropic.com",
            443,
            "GET",
            "/v1/messages",
            "x-api-key"
        )
        .is_ok()
    );
    assert!(
        binding_matches_request(
            &any_method,
            "api.anthropic.com",
            443,
            "DELETE",
            "/v1/messages",
            "x-api-key"
        )
        .is_ok()
    );
    assert!(
        binding_matches_request(
            &any_method,
            "api.anthropic.com",
            443,
            "CONNECT",
            "/v1/messages",
            "x-api-key"
        )
        .is_err()
    );
    assert!(
        binding_matches_request(
            &any_method,
            "api.anthropic.com",
            443,
            "TRACE",
            "/v1/messages",
            "x-api-key"
        )
        .is_err()
    );

    // Prefix `/v1/` matches `/v1/messages`, while overlong UTF-8, `;` parameters, and encoded
    // delimiters inside `/v1/...` must still be refused.
    let v1_prefix = KeyBinding {
        paths: vec!["/v1/".to_owned()],
        ..any_method
    };
    assert!(
        binding_matches_request(
            &v1_prefix,
            "api.anthropic.com",
            443,
            "POST",
            "/v1/messages",
            "x-api-key"
        )
        .is_ok()
    );
    for trick in [
        "/v1/%c0%ae%c0%ae/admin",
        "/v1/%e0%80%ae%e0%80%ae/admin",
        "/v1/..;/admin",
        "/v1/foo;bar",
        "/v1/messages;v=1",
        "/v1/%2fadmin",
        "/v1/%5cadmin",
        "/v1/%00",
    ] {
        assert!(
            binding_matches_request(
                &v1_prefix,
                "api.anthropic.com",
                443,
                "POST",
                trick,
                "x-api-key"
            )
            .is_err(),
            "expected `/v1/` prefix binding to refuse {trick:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. F72: Subscription sign-in hosts refused (across all built presets)
// ---------------------------------------------------------------------------

#[test]
fn f72_refuses_preset_sign_in_hosts_with_reason_and_keeps_preset_sign_ins_intact() {
    let tmp = target_tempdir();
    let base = tmp.path().join("f72");
    mark_as_upgraded(&base);
    let proj_dir = tmp.path().join("proj-f72");
    let _proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();

    // Check every built preset's non-API servers and known sign-in hosts.
    let mut refused_hosts = vec![
        "platform.claude.com".to_owned(),
        "PLATFORM.CLAUDE.COM.".to_owned(),
        "x.platform.claude.com".to_owned(),
        "claude.ai".to_owned(),
        "console.anthropic.com".to_owned(),
        "auth.openai.com".to_owned(),
        "chatgpt.com".to_owned(),
        "auth.x.ai".to_owned(),
        "accounts.x.ai".to_owned(),
    ];
    for kind in [
        PresetKind::Claude,
        PresetKind::Codex,
        PresetKind::Grok,
        PresetKind::Omp,
    ] {
        let Ok(preset) = get_preset(kind) else {
            continue;
        };
        for server in &preset.default_servers {
            if !matches!(
                server.host.as_str(),
                "api.anthropic.com" | "api.openai.com" | "api.x.ai"
            ) {
                refused_hosts.push(server.host.clone());
            }
        }
    }

    for sign_in_host in &refused_hosts {
        let out = run_cli_with_stdin(
            &base,
            &[
                "key",
                "add",
                "forbidden-signin",
                "--project",
                proj_str,
                "--host",
                sign_in_host,
                "--header",
                "authorization",
                "--path",
                "/oauth/",
            ],
            b"planted-key-999999\n",
        );
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "expected refusal for {sign_in_host}"
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("subscription sign-in server"),
            "expected F72 reason in stderr for {sign_in_host}: {stderr}"
        );
    }

    // Positive control: provider API hosts succeed.
    for (name, api_host) in [
        ("claude", "api.anthropic.com"),
        ("openai", "api.openai.com"),
        ("xai", "api.x.ai"),
    ] {
        let out = run_cli_with_stdin(
            &base,
            &[
                "key",
                "add",
                name,
                "--project",
                proj_str,
                "--host",
                api_host,
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            b"planted-api-key-valid-12345\n",
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "positive control failed for {api_host}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Presets still keep their sign-in servers and sign-in paths untouched.
    let claude = get_preset(PresetKind::Claude).unwrap();
    assert!(
        claude
            .default_servers
            .iter()
            .any(|s| s.host == "platform.claude.com")
    );
    assert_eq!(
        claude.sign_in_rel_path,
        PathBuf::from(".claude/.credentials.json")
    );

    let codex = get_preset(PresetKind::Codex).unwrap();
    assert!(
        codex
            .default_servers
            .iter()
            .any(|s| s.host == "auth.openai.com")
    );
    assert_eq!(codex.sign_in_rel_path, PathBuf::from(".codex/auth.json"));
}

// ---------------------------------------------------------------------------
// 6. `key rm`, `key ls` orphan visibility, rotation, cleanup, & escaping
// ---------------------------------------------------------------------------

#[test]
fn key_rm_checks_both_stores_deletes_completely_and_key_ls_shows_orphans() {
    let tmp = target_tempdir();
    let base = tmp.path().join("rm-rotate");
    mark_as_upgraded(&base);
    let proj_dir = tmp.path().join("proj-rm");
    let proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();
    let paths = paths_for_cli_base(&base);

    // Empty `key ls` outputs `No keys.`.
    let empty_ls = run_cli_with_stdin(&base, &["key", "ls"], b"");
    assert_eq!(empty_ls.status.code(), Some(0));
    assert_eq!(String::from_utf8(empty_ls.stdout).unwrap(), "No keys.\n");

    // Add two keys `alpha` and `beta`.
    for (name, secret) in [
        ("alpha", "alpha-secret-v1-1111"),
        ("beta", "beta-secret-v1-2222"),
    ] {
        let out = run_cli_with_stdin(
            &base,
            &[
                "key",
                "add",
                name,
                "--project",
                proj_str,
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--method",
                "POST",
                "--path",
                "/v1/messages",
            ],
            format!("{secret}\n").as_bytes(),
        );
        assert_eq!(out.status.code(), Some(0));
    }

    let kdir = keys_dir_path(&paths).unwrap();
    let scoped_kdir = scoped_keys_dir_path(&paths).unwrap();
    let sdir = secrets_dir_path(&paths).unwrap();

    // If `secrets/` has unsafe mode `0755`, `key rm` must refuse BEFORE deleting `keys/scoped/alpha.json`!
    fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
    let rm_blocked = run_cli_with_stdin(&base, &["key", "rm", "alpha"], b"");
    assert_eq!(rm_blocked.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        scoped_kdir.join("alpha.json").exists(),
        "key rm must keep binding intact when secrets store refuses"
    );
    fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();

    // Rotate `alpha` via `key add alpha` (without `--project`, preserving grants) with updated key and multiple paths.
    let rotate_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "alpha",
            "--host",
            "api.example.com",
            "--port",
            "8443",
            "--header",
            "authorization",
            "--path",
            "/v1/messages",
            "--path",
            "/v1/responses",
        ],
        b"alpha-secret-v2-3333\n",
    );
    assert_eq!(rotate_out.status.code(), Some(0));

    let (b, s) = load_key_for_project(&paths, "alpha", &proj.grant_id).unwrap();
    assert_eq!(b.port, 8443);
    assert_eq!(b.header, "authorization");
    assert!(b.methods.is_empty());
    assert_eq!(b.paths, vec!["/v1/messages", "/v1/responses"]);
    assert_eq!(s.as_bytes(), b"alpha-secret-v2-3333");

    // Remove `alpha` via CLI.
    let rm_out = run_cli_with_stdin(&base, &["key", "rm", "alpha"], b"");
    assert_eq!(rm_out.status.code(), Some(0));
    assert_ne!(rm_out.status.code(), Some(NOT_BUILT_EXIT_CODE));
    assert!(
        String::from_utf8(rm_out.stdout)
            .unwrap()
            .contains("Removed key `alpha`")
    );

    // Verify `alpha` is completely gone from both `keys/` and `secrets/`.
    assert!(!kdir.join("alpha.json").exists());
    assert!(!scoped_kdir.join("alpha.json").exists());
    assert!(!sdir.join("api-key.alpha").exists());
    assert_eq!(
        list_scoped(&paths, SecretScope::ApiKey).unwrap(),
        vec!["beta"]
    );
    assert_eq!(list_key_bindings(&paths).unwrap().len(), 1);
    assert_eq!(
        load_stored_key(&paths, "alpha").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert_eq!(
        read_scoped(&paths, SecretScope::ApiKey, "alpha")
            .unwrap_err()
            .kind,
        RefusalKind::MissingProtection
    );

    // `beta` stays intact and `key ls` shows only `beta`.
    let ls_out = run_cli_with_stdin(&base, &["key", "ls"], b"");
    let ls_text = String::from_utf8(ls_out.stdout).unwrap();
    assert!(!ls_text.contains("alpha"));
    assert!(ls_text.contains("beta"));

    // Removing `alpha` again refuses cleanly.
    let rm_again = run_cli_with_stdin(&base, &["key", "rm", "alpha"], b"");
    assert_eq!(rm_again.status.code(), Some(REFUSAL_EXIT_CODE));

    // Orphaned secret without binding is shown by `key ls` (never "No keys.") and removable via `key rm`.
    store_scoped(&paths, SecretScope::ApiKey, "orphan", b"orphan-secret").unwrap();
    let orphan_ls = run_cli_with_stdin(&base, &["key", "ls"], b"");
    let orphan_ls_text = String::from_utf8(orphan_ls.stdout).unwrap();
    assert!(orphan_ls_text.contains("orphan"));
    assert!(orphan_ls_text.contains("(no binding)"));
    assert!(!orphan_ls_text.contains("orphan-secret"));

    let mut rm_orphan_out = Vec::new();
    run_key_rm_with(&paths, "orphan", &mut rm_orphan_out).unwrap();
    assert!(!sdir.join("api-key.orphan").exists());
    assert!(!remove_scoped(&paths, SecretScope::ApiKey, "orphan").unwrap());

    // Control characters in key name are rejected and escaped on stderr.
    let esc_out = run_cli_with_stdin(&base, &["key", "rm", "bad\x1b[2Jname"], b"");
    assert_eq!(esc_out.status.code(), Some(REFUSAL_EXIT_CODE));
    let esc_err = String::from_utf8(esc_out.stderr).unwrap();
    assert!(!esc_err.contains('\x1b'));
    assert!(esc_err.contains("\\x1b"));

    // Zero leftover `.tmp` files in `keys/` and `secrets/`.
    for dir in [&kdir, &scoped_kdir, &sdir] {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().ends_with(".tmp"),
                "leftover temp file in {dir:?}: {name:?}"
            );
        }
    }

    // World-writable ancestor folder and broken XDG symlink are refused (`UnsafeFolder`).
    let world_base = tmp.path().join("world-keys");
    fs::create_dir_all(&world_base).unwrap();
    fs::set_permissions(&world_base, Permissions::from_mode(0o777)).unwrap();
    let world_paths = SandyardPaths::with_base(&world_base);
    assert_eq!(
        run_key_add_with(
            &world_paths,
            &sample_binding("w"),
            false,
            &mut Cursor::new(b"secret\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            None,
        )
        .unwrap_err()
        .kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&world_base, Permissions::from_mode(0o700)).unwrap();

    let broken_xdg = tmp.path().join("broken-xdg");
    symlink(tmp.path().join("does-not-exist"), &broken_xdg).unwrap();
    let broken_paths = SandyardPaths {
        yards_dir: broken_xdg.join("sandyard/yards"),
        ..SandyardPaths::with_base(tmp.path())
    };
    assert_eq!(
        list_key_bindings(&broken_paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );

    // Unexpected directory at staging `.tmp` path in `keys/` is refused without leaving orphan secrets.
    let stage_base = tmp.path().join("stage-dir");
    let stage_paths = SandyardPaths::with_base(&stage_base);
    let stage_kdir = keys_dir_path(&stage_paths).unwrap();
    fs::create_dir_all(stage_kdir.join(".blocked.json.tmp")).unwrap();
    fs::set_permissions(stage_kdir.parent().unwrap(), Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&stage_kdir, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        run_key_add_with(
            &stage_paths,
            &sample_binding("blocked"),
            false,
            &mut Cursor::new(b"secret\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            None,
        )
        .unwrap_err()
        .kind,
        RefusalKind::UnsafeFolder
    );
    assert!(
        !sandyard::secrets::secret_exists_scoped(&stage_paths, SecretScope::ApiKey, "blocked")
            .unwrap()
    );
}

// ---------------------------------------------------------------------------
// Read a marker afterwards through the slave, just as the next program would. Even
// an unfinished last line would be joined to the marker. No shell sees any input.
#[test]
fn interactive_pty_keeps_the_whole_paste_at_the_key_prompt() {
    let over = "Q".repeat(MAX_SECRET_BYTES + 1);
    check_pty_pastes(
        [
            ("xQ9t\n", "mL7Z\nuP3k", "more than one line"),
            ("xQ9t\n", "  \t", "more than one line"),
            ("xQ9t\x03", "mL7Z\n", "cancelled"),
            ("xQ9t\x1a", "mL7Z\n", "cancelled"),
            (over.as_str(), "mL7Z\n", "exceeds"),
            ("\x1b[200~xQ9t\n", "mL7Z\x1b[201~\n", "more than one line"),
            ("\x1b[200~xQ9t", "\x1b[201~\n", "Stored key"),
        ]
        .map(|(first, rest, reason)| (first, PasteEnd::Type(rest), reason)),
    );
}

enum PasteEnd<'a> {
    Type(&'a str),
    Wrapped(&'a str),
    Signal(libc::c_int),
    Close,
}

const OPEN_PASTE: &str = "\x1b[200~xQ9t";
const CANCELLED: &str = "Key input cancelled. Nothing was stored.";

#[test]
fn interactive_pty_wrapper_does_not_receive_ctrl_z() {
    check_pty_pastes([("xQ9t\x1a", PasteEnd::Wrapped("mL7Z\n"), CANCELLED)]);
}

#[test]
fn interactive_pty_wrapper_does_not_receive_ctrl_backslash() {
    check_pty_pastes([("xQ9t\x1c", PasteEnd::Wrapped("mL7Z\n"), CANCELLED)]);
}

#[test]
fn interactive_pty_wrapper_does_not_receive_ctrl_c() {
    check_pty_pastes([("xQ9t\x03", PasteEnd::Wrapped("mL7Z\n"), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_lone_escape() {
    check_pty_pastes([("xQ9t\x1b", PasteEnd::Type(""), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_escape_before_closing_marker() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type("\x1b\x1b[201~"), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_unfinished_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type(""), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_ctrl_c_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type("\x03mL7Z"), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_ctrl_z_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type("\x1amL7Z"), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_ctrl_backslash_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type("\x1cmL7Z"), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_sigint_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Signal(libc::SIGINT), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_sigterm_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Signal(libc::SIGTERM), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_sighup_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Signal(libc::SIGHUP), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_sigquit_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Signal(libc::SIGQUIT), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_sigtstp_during_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Signal(libc::SIGTSTP), CANCELLED)]);
}

#[test]
fn interactive_pty_aborts_on_ctrl_d_inside_paste() {
    check_pty_pastes([(OPEN_PASTE, PasteEnd::Type("\x04\x1b[201~"), CANCELLED)]);
}

/// Ctrl-D cancels at the key prompt also outside a paste: after typed text, after a whole paste,
/// and alone, as it does at the prompt of `sandyard push on`. `sandyard model add --key` reads its
/// key with the same prompt. The control at the end: Enter after the same text stores the key.
#[test]
fn interactive_pty_aborts_on_ctrl_d_outside_paste() {
    check_pty_pastes([
        ("xQ9t", PasteEnd::Type("\x04"), CANCELLED),
        ("xQ9t\x04", PasteEnd::Type("mL7Z"), CANCELLED),
        ("\x1b[200~xQ9t\x1b[201~", PasteEnd::Type("\x04"), CANCELLED),
        ("\x04", PasteEnd::Type(""), CANCELLED),
        ("xQ9t", PasteEnd::Type("\n"), "Stored key"),
    ]);
}

#[test]
fn interactive_pty_aborts_on_window_close_without_sighup() {
    check_pty_pastes([("xQ9t", PasteEnd::Close, CANCELLED)]);
}

fn check_pty_pastes<'a>(cases: impl IntoIterator<Item = (&'a str, PasteEnd<'a>, &'a str)>) {
    let tmp = target_tempdir();
    let proj_dir = tmp.path().join("project");
    init_git_project(&proj_dir);
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let settings = |slave: &File| {
        // SAFETY: the slave is open and the termios output is writable.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &raw mut t), 0);
            (t.c_lflag, t.c_iflag, t.c_cc)
        }
    };
    for (first, rest, reason) in cases {
        let (mut master, display) = open_pty_pair();
        // A separate display survives closing the input window, so we can
        // still check the refusal and bracketed-paste reset on that path.
        let (input, mut slave) = if matches!(rest, PasteEnd::Close) {
            open_pty_pair()
        } else {
            (master.try_clone().unwrap(), display.try_clone().unwrap())
        };
        let mut window = Some(input);
        let orig = settings(&slave);
        let mut cmd = cli_command(
            &base,
            &[
                "key",
                "add",
                "paste",
                "--project",
                proj_dir.to_str().unwrap(),
                "--host",
                "api.example.com",
                "--header",
                "x-api-key",
                "--path",
                "/v1/",
            ],
            &[],
            None,
        );
        if matches!(rest, PasteEnd::Wrapped(_)) {
            // Put the wrapper and key prompt in the same foreground group.
            // Trap the signals so a regression is observable without stopping
            // the wrapper or handing its terminal to an interactive shell.
            let script = r#"
                trap 'echo wrapper-got-TSTP' TSTP
                trap 'echo wrapper-got-QUIT' QUIT
                trap 'echo wrapper-got-INT' INT
                "$@"
                status=$?
                echo wrapper-finished
                exit "$status"
            "#;
            let mut wrapper = Command::new("/usr/bin/setsid");
            wrapper
                .env_clear()
                .envs(cmd.get_envs().map(|(k, v)| (k, v.unwrap())))
                .args(["--ctty", "/bin/sh", "-c", script, "wrapper"])
                .arg(cmd.get_program())
                .args(cmd.get_args());
            cmd = wrapper;
        }
        let mut child = cmd
            .stdin(slave.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(display)
            .spawn()
            .unwrap();
        // SAFETY: master is an open PTY. Only reads and writes of this test use it.
        unsafe {
            let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            assert_eq!(
                libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK),
                0
            );
        }
        let end = Instant::now() + Duration::from_secs(10);
        let mut screen = Vec::new();
        let mut left = first.as_bytes();
        let mut sent = false;
        let mut next = None;
        let mut prompt_flags = 0;
        loop {
            let mut buf = [0; 512];
            while let Ok(n @ 1..) = master.read(&mut buf) {
                screen.extend_from_slice(&buf[..n]);
            }
            if !sent && String::from_utf8_lossy(&screen).contains("Enter key value:") {
                prompt_flags = settings(&slave).0;
                assert_eq!(prompt_flags & libc::ECHO, 0);
                if let Ok(n) = window.as_mut().unwrap().write(left) {
                    left = &left[n..];
                }
                if left.is_empty() {
                    sent = true;
                    next = Some(
                        Instant::now()
                            + if first.starts_with('\x1b') && reason != CANCELLED {
                                Duration::from_millis(1200)
                            } else {
                                Duration::from_millis(150)
                            },
                    );
                }
            }
            if next.is_some_and(|when| Instant::now() >= when) {
                match rest {
                    PasteEnd::Type(bytes) | PasteEnd::Wrapped(bytes) => {
                        master.write_all(bytes.as_bytes()).unwrap()
                    }
                    PasteEnd::Signal(sig) => {
                        // SAFETY: the PID belongs to our unreaped child.
                        assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, sig) }, 0);
                    }
                    PasteEnd::Close => drop(window.take()),
                }
                next = None;
            }
            if sent && next.is_none() && child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() > end {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("key prompt timed out");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = child.wait_with_output().unwrap();
        let mut buf = [0; 512];
        while let Ok(n @ 1..) = master.read(&mut buf) {
            screen.extend_from_slice(&buf[..n]);
        }
        screen.extend_from_slice(&output.stdout);
        let text = String::from_utf8_lossy(&screen);
        if !matches!(rest, PasteEnd::Close) {
            assert_eq!(settings(&slave), orig);
            master.write_all(b"next\n").unwrap();
            let n = slave.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"next\n", "input left for next reader");
        }
        assert!(text.contains(reason), "{text}");
        assert!(text.contains("\x1b[?2004h") && text.contains("\x1b[?2004l"));
        if matches!(rest, PasteEnd::Wrapped(_)) {
            assert!(text.contains("wrapper-finished"), "{text}");
            assert!(!text.contains("wrapper-got-"), "{text}");
        }
        assert_eq!(prompt_flags & libc::ISIG, 0);
        for part in ["xQ9t", "mL7Z", "uP3k", "QQQQ"] {
            assert!(!text.contains(part));
        }
        if reason == "Stored key" {
            assert!(output.status.success());
            assert!(load_stored_key(&paths, "paste").is_ok());
        } else {
            assert_eq!(output.status.code(), Some(REFUSAL_EXIT_CODE));
            assert!(load_stored_key(&paths, "paste").is_err());
            assert!(
                !secrets_dir_path(&paths)
                    .unwrap()
                    .join("api-key.paste")
                    .exists()
            );
        }
    }
}

// 7. Interactive PTY: no-echo, > 4,095 bytes whole, > 64 KiB refused (M12),
//    and Ctrl-C restores ECHO
// ---------------------------------------------------------------------------

#[test]
fn interactive_pty_disables_echo_reads_over_4095_bytes_enforces_limit_and_restores_on_sigint() {
    let tmp = target_tempdir();
    let proj_dir = tmp.path().join("proj-pty");
    let proj = init_git_project(&proj_dir);
    let proj_str = proj_dir.to_str().unwrap();

    // A. Typed 5,000-byte key (> 4,095 canonical limit) is stored whole and never echoed.
    let base_5k = tmp.path().join("pty-5k");
    mark_as_upgraded(&base_5k);
    let paths_5k = paths_for_cli_base(&base_5k);
    let (mut master, slave) = open_pty_pair();
    let mut child = spawn_cli(
        &base_5k,
        &[
            "key",
            "add",
            "pty5k",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
        ],
        &[],
        Stdio::from(slave.try_clone().unwrap()),
        Stdio::from(slave.try_clone().unwrap()),
        Stdio::from(slave),
    );

    let mut prompt_buf = [0u8; 512];
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(n) = master.read(&mut prompt_buf) {
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&prompt_buf[..n]);
            if seen
                .windows(b"Enter key value:".len())
                .any(|w| w == b"Enter key value:")
            {
                break;
            }
        }
    }
    assert!(
        String::from_utf8_lossy(&seen).contains("Enter key value:"),
        "expected interactive prompt, saw {:?}",
        String::from_utf8_lossy(&seen)
    );

    let pty_secret = format!("pty5k-marker-{}", "Z".repeat(5000 - 13));
    assert_eq!(pty_secret.len(), 5000);
    master
        .write_all(format!("{pty_secret}\n").as_bytes())
        .unwrap();
    master.flush().unwrap();

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));

    // SAFETY: `F_SETFL` with `O_NONBLOCK` on a valid open PTY master descriptor.
    unsafe {
        let cur = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
        if cur >= 0 {
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, cur | libc::O_NONBLOCK);
        }
    }
    while let Ok(n) = master.read(&mut prompt_buf) {
        if n == 0 {
            break;
        }
        seen.extend_from_slice(&prompt_buf[..n]);
    }

    let terminal_text = String::from_utf8_lossy(&seen);
    assert!(
        !terminal_text.contains("pty5k-marker-"),
        "typed secret must not be echoed to the terminal: {terminal_text:?}"
    );
    assert!(terminal_text.contains("Stored key `pty5k`"));

    let (_, loaded) = load_key_for_project(&paths_5k, "pty5k", &proj.grant_id).unwrap();
    assert_eq!(loaded.as_bytes().len(), 5000);
    assert_eq!(loaded.as_bytes(), pty_secret.as_bytes());

    // B. Typing > 64 KiB on a PTY is refused (`M12` must turn red when length limit is removed).
    let base_over = tmp.path().join("pty-over");
    mark_as_upgraded(&base_over);
    let (mut master_over, slave_over) = open_pty_pair();
    let mut child_over = spawn_cli(
        &base_over,
        &[
            "key",
            "add",
            "ptyover",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
        ],
        &[],
        Stdio::from(slave_over.try_clone().unwrap()),
        Stdio::from(slave_over.try_clone().unwrap()),
        Stdio::from(slave_over),
    );
    let mut seen_over = Vec::new();
    let deadline_over = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline_over {
        if let Ok(n) = master_over.read(&mut prompt_buf) {
            if n == 0 {
                break;
            }
            seen_over.extend_from_slice(&prompt_buf[..n]);
            if seen_over
                .windows(b"Enter key value:".len())
                .any(|w| w == b"Enter key value:")
            {
                break;
            }
        }
    }
    let oversized = vec![b'K'; MAX_SECRET_BYTES + 1];
    // Write in chunks so PTY input buffer doesn't block before child rejects at MAX_SECRET_BYTES+1.
    let writer = std::thread::spawn(move || {
        let _ = master_over.write_all(&oversized);
        let _ = master_over.write_all(b"\n");
        let _ = master_over.flush();
        master_over
    });
    let status_over = child_over.wait().unwrap();
    let mut master_over = writer.join().unwrap();
    assert_eq!(status_over.code(), Some(REFUSAL_EXIT_CODE));
    // Drain PTY master to confirm refusal message.
    // SAFETY: `F_SETFL` with `O_NONBLOCK` on valid open PTY master descriptor.
    unsafe {
        let cur = libc::fcntl(master_over.as_raw_fd(), libc::F_GETFL);
        if cur >= 0 {
            libc::fcntl(
                master_over.as_raw_fd(),
                libc::F_SETFL,
                cur | libc::O_NONBLOCK,
            );
        }
    }
    while let Ok(n) = master_over.read(&mut prompt_buf) {
        if n == 0 {
            break;
        }
        seen_over.extend_from_slice(&prompt_buf[..n]);
    }
    assert!(
        String::from_utf8_lossy(&seen_over).contains("exceeds"),
        "expected size-limit refusal on PTY: {}",
        String::from_utf8_lossy(&seen_over)
    );

    // C. SIGINT at the prompt restores terminal ECHO before exiting.
    let base_sig = tmp.path().join("pty-sigint");
    mark_as_upgraded(&base_sig);
    let (mut master_sig, slave_sig) = open_pty_pair();
    let mut child_sig = spawn_cli(
        &base_sig,
        &[
            "key",
            "add",
            "ptysig",
            "--project",
            proj_str,
            "--host",
            "api.example.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/",
        ],
        &[],
        Stdio::from(slave_sig.try_clone().unwrap()),
        Stdio::from(slave_sig.try_clone().unwrap()),
        Stdio::from(slave_sig.try_clone().unwrap()),
    );
    let mut seen_sig = Vec::new();
    let deadline_sig = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline_sig {
        if let Ok(n) = master_sig.read(&mut prompt_buf) {
            if n == 0 {
                break;
            }
            seen_sig.extend_from_slice(&prompt_buf[..n]);
            if seen_sig
                .windows(b"Enter key value:".len())
                .any(|w| w == b"Enter key value:")
            {
                break;
            }
        }
    }
    // Verify ECHO was turned off while waiting at prompt.
    // SAFETY: `slave_sig` is a valid open PTY slave descriptor.
    let mid_flags = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave_sig.as_raw_fd(), &raw mut t), 0);
        t.c_lflag
    };
    assert_eq!(mid_flags & libc::ECHO, 0, "ECHO must be off at prompt");

    // Send SIGINT to child (simulating Ctrl-C).
    // SAFETY: `child_sig.id()` is our running child process.
    unsafe {
        assert_eq!(libc::kill(child_sig.id() as libc::pid_t, libc::SIGINT), 0);
    }
    let _ = child_sig.wait().unwrap();

    // Verify ECHO is restored after SIGINT!
    // SAFETY: `slave_sig` is a valid open PTY slave descriptor.
    let after_flags = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave_sig.as_raw_fd(), &raw mut t), 0);
        t.c_lflag
    };
    assert_ne!(
        after_flags & libc::ECHO,
        0,
        "ECHO must be restored after SIGINT at prompt"
    );
}

// ---------------------------------------------------------------------------
// 8. Project-scoped key creation, upgrade gate, rotation grant preservation,
//    linked worktrees vs clones, legacy unassigned keys, 0.2 loader isolation,
//    missing-projects refusal, migration stop points, and inside-yard denial
// ---------------------------------------------------------------------------

fn run_cli_in_cwd(
    base: &Path,
    cwd: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
) -> std::process::Output {
    let mut child = cli_command(base, args, &[], Some(cwd))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sandyard in cwd");
    {
        let mut stdin = child.stdin.take().unwrap();
        if let Err(e) = stdin.write_all(stdin_bytes) {
            assert_eq!(e.kind(), ErrorKind::BrokenPipe, "unexpected stdin err: {e}");
        }
    }
    child.wait_with_output().expect("wait sandyard")
}

/// Seeds a genuine 0.2 legacy unscoped key record (`keys/<name>.json` with no `projects` field,
/// plus a `0600` private-file `secrets/api-key.<name>`) directly on disk without invoking
/// `systemd-creds`, completely separate from 0.3 key creation.
fn plant_legacy_0_2_key_fixture(paths: &SandyardPaths, binding: &KeyBinding, secret: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt;
    let data_dir = paths.yards_dir.parent().unwrap();
    let kdir = keys_dir_path(paths).unwrap();
    let sdir = secrets_dir_path(paths).unwrap();
    ensure_private_dir(data_dir).unwrap();
    ensure_private_dir(&kdir).unwrap();
    ensure_private_dir(&sdir).unwrap();

    let validated = validate_key_binding(binding).unwrap();
    let raw = serde_json::to_vec_pretty(&validated).unwrap();
    assert!(
        !String::from_utf8_lossy(&raw).contains("\"projects\""),
        "0.2 legacy fixture must not carry a projects field"
    );

    let file_path = kdir.join(format!("{}.json", validated.name));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&file_path)
        .unwrap();
    f.set_permissions(Permissions::from_mode(0o600)).unwrap();
    f.write_all(&raw).unwrap();
    f.sync_all().unwrap();

    let secret_path = sdir.join(format!("api-key.{}", validated.name));
    let mut sf = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&secret_path)
        .unwrap();
    sf.set_permissions(Permissions::from_mode(0o600)).unwrap();
    sf.write_all(b"sandyard-secret-v1:raw\n").unwrap();
    sf.write_all(secret).unwrap();
    sf.sync_all().unwrap();
}

#[test]
fn dash_commands_when_a_key_has_lost_its_secret() {
    let tmp = target_tempdir();
    let base = tmp.path().join("lost");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let project = init_git_project(&tmp.path().join("shop"));
    plant_legacy_0_2_key_fixture(&paths, &sample_binding("-demo"), b"planted");
    fs::remove_file(secrets_dir_path(&paths).unwrap().join("api-key.-demo")).unwrap();
    let err = run_key_grant_change_with(
        &paths,
        "-demo",
        Some(&project.worktree_root),
        GrantChange::Grant,
        &mut Vec::new(),
        None,
    )
    .unwrap_err();
    assert!(err.message.contains("has no stored secret"), "{err}");
    let text = err.hint.unwrap();
    assert!(text.contains("key rm -- -demo"), "{text}");
    assert!(text.contains("key add NEW_NAME --project FOLDER"), "{text}");
    for command in text.split('`').skip(1).step_by(2) {
        sandyard::cli::parse_args(command.split_whitespace()).unwrap();
    }
}

/// Exact replica of Sandyard 0.2's `list_key_bindings` directory scan and `KeyBinding` JSON loader
/// (which deserializes `KeyBinding` directly, ignoring unknown fields such as `"projects": []`).
fn loader_0_2_list_key_bindings(paths: &SandyardPaths) -> Result<Vec<KeyBinding>, RefusalKind> {
    let kdir = keys_dir_path(paths).unwrap();
    if !kdir.exists() {
        return Ok(Vec::new());
    }
    let meta = fs::symlink_metadata(&kdir).map_err(|_| RefusalKind::UnsafeFolder)?;
    if !meta.is_dir() || (meta.mode() & 0o7777) != 0o700 {
        return Err(RefusalKind::UnsafeFolder);
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&kdir).map_err(|_| RefusalKind::UnsafeFolder)? {
        let entry = entry.map_err(|_| RefusalKind::UnsafeFolder)?;
        let entry_name = entry
            .file_name()
            .into_string()
            .map_err(|_| RefusalKind::UnsafeFolder)?;
        if entry_name.starts_with(".pending.") || entry_name.starts_with('.') {
            continue;
        }
        let Some(key_name) = entry_name.strip_suffix(".json") else {
            // 0.2 refuses any non-dot entry in `keys/` that does not end with `.json`.
            return Err(RefusalKind::UnsafeFolder);
        };
        let path = kdir.join(&entry_name);
        let fm = fs::symlink_metadata(&path).map_err(|_| RefusalKind::UnsafeFolder)?;
        if !fm.is_file() || fm.nlink() != 1 || (fm.mode() & 0o7777) != 0o600 {
            return Err(RefusalKind::UnsafeFolder);
        }
        let raw = fs::read(&path).map_err(|_| RefusalKind::UnsafeFolder)?;
        let parsed: KeyBinding =
            serde_json::from_slice(&raw).map_err(|_| RefusalKind::UnsafeFolder)?;
        if parsed.name != key_name {
            return Err(RefusalKind::UnsafeFolder);
        }
        let validated = validate_key_binding(&parsed).map_err(|e| e.kind)?;
        out.push(validated);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Exact replica of Sandyard 0.2's `load_key_for_use`, reading `keys/<name>.json` as `KeyBinding`
/// (ignoring unknown fields) and decrypting `secrets/api-key.<name>`.
fn loader_0_2_load_key_for_use(
    paths: &SandyardPaths,
    name: &str,
) -> Result<(KeyBinding, SecretBytes), RefusalKind> {
    let kdir = keys_dir_path(paths).unwrap();
    if kdir.join(format!(".pending.{name}")).exists() {
        return Err(RefusalKind::MissingProtection);
    }
    let file_path = kdir.join(format!("{name}.json"));
    let Ok(fm) = fs::symlink_metadata(&file_path) else {
        return Err(RefusalKind::MissingProtection);
    };
    if !fm.is_file() || fm.nlink() != 1 || (fm.mode() & 0o7777) != 0o600 {
        return Err(RefusalKind::UnsafeFolder);
    }
    let raw = fs::read(&file_path).map_err(|_| RefusalKind::UnsafeFolder)?;
    let parsed: KeyBinding = serde_json::from_slice(&raw).map_err(|_| RefusalKind::UnsafeFolder)?;
    if parsed.name != name {
        return Err(RefusalKind::UnsafeFolder);
    }
    let validated = validate_key_binding(&parsed).map_err(|e| e.kind)?;
    let secret = read_scoped(paths, SecretScope::ApiKey, name).map_err(|e| e.kind)?;
    Ok((validated, secret))
}

#[test]
fn scoped_key_creation_requires_upgrade_guard_and_named_projects_and_preserves_grants_on_rotation()
{
    let tmp = target_tempdir();
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_b_dir = tmp.path().join("repo-b");
    let repo_c_dir = tmp.path().join("repo-c");
    let repo_a = init_git_project(&repo_a_dir);
    let repo_b = init_git_project(&repo_b_dir);
    let repo_c = init_git_project(&repo_c_dir);

    // 1. Creating a new key WITHOUT `--project` refuses (`InvalidCommand`) before reading secret
    //    bytes or creating any key/secret file.
    let base = tmp.path().join("scoped-create");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);

    let no_proj_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "anthropic",
            "--host",
            "api.anthropic.com",
            "--header",
            "x-api-key",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        b"must-not-be-stored-987654\n",
    );
    assert_eq!(no_proj_out.status.code(), Some(REFUSAL_EXIT_CODE));
    let no_proj_err = String::from_utf8_lossy(&no_proj_out.stderr);
    assert!(
        no_proj_err.starts_with("sandyard: refused: invalid-command\n"),
        "expected invalid-command, got: {no_proj_err}"
    );
    assert!(no_proj_err.contains("--project"));
    assert!(!keys_dir_path(&paths).unwrap().exists());
    assert!(!secrets_dir_path(&paths).unwrap().exists());

    // Invalid/bare `--project` folder refuses (`not-a-git-repository`) and writes nothing.
    // (Because `target/` sits inside this repository's worktree, initialize a bare repository so
    // ancestor discovery stops at `plain_dir` rather than climbing to `CARGO_MANIFEST_DIR`.)
    let plain_dir = tmp.path().join("bare-not-worktree");
    fs::create_dir_all(&plain_dir).unwrap();
    run_isolated_git(&plain_dir, &["init", "-q", "--bare", "--template="]);
    let bad_proj_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "anthropic",
            "--project",
            plain_dir.to_str().unwrap(),
            "--host",
            "api.anthropic.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/messages",
        ],
        b"must-not-be-stored-987654\n",
    );
    assert_eq!(bad_proj_out.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        String::from_utf8_lossy(&bad_proj_out.stderr)
            .starts_with("sandyard: refused: not-a-git-repository\n")
    );
    assert!(!keys_dir_path(&paths).unwrap().exists());
    assert!(!secrets_dir_path(&paths).unwrap().exists());

    // 2. Creating a key with `--project repo-a --project repo-b` stores a scoped record under
    //    `keys/scoped/anthropic.json` and NEVER under `keys/anthropic.json`.
    let create_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "anthropic",
            "--project",
            repo_b_dir.to_str().unwrap(),
            "--project",
            repo_a_dir.to_str().unwrap(),
            "--host",
            "API.Anthropic.COM.",
            "--header",
            "x-api-key",
            "--method",
            "post",
            "--path",
            "/v1/messages",
        ],
        b"scoped-secret-v1-4455\n",
    );
    assert_eq!(create_out.status.code(), Some(0));
    assert!(
        !keys_dir_path(&paths)
            .unwrap()
            .join("anthropic.json")
            .exists()
    );
    assert!(
        scoped_keys_dir_path(&paths)
            .unwrap()
            .join("anthropic.json")
            .is_file()
    );

    let grant_a = GrantedProject::from_identity(&repo_a).unwrap();
    let grant_b = GrantedProject::from_identity(&repo_b).unwrap();
    let grant_c = GrantedProject::from_identity(&repo_c).unwrap();
    let create_stdout = String::from_utf8_lossy(&create_out.stdout);
    assert!(
        create_stdout.contains(&grant_a.display_for_ls())
            && create_stdout.contains(&grant_b.display_for_ls()),
        "key add output must name granted project folders, not just a count or digest: {create_stdout}"
    );
    assert!(
        !create_stdout.contains(&repo_a.grant_id),
        "key add output must not show raw digests: {create_stdout}"
    );

    let mut expected_ab = vec![grant_a.clone(), grant_b.clone()];
    expected_ab.sort();
    let stored_v1 = load_stored_key(&paths, "anthropic").unwrap();
    assert_eq!(stored_v1.binding.host, "api.anthropic.com");
    assert_eq!(stored_v1.binding.methods, vec!["POST"]);
    assert_eq!(stored_v1.projects, Some(expected_ab.clone()));
    let (_, sec_a) = load_key_for_project(&paths, "anthropic", &repo_a.grant_id).unwrap();
    let (_, sec_b) = load_key_for_project(&paths, "anthropic", &repo_b.grant_id).unwrap();
    assert_eq!(sec_a.as_bytes(), b"scoped-secret-v1-4455");
    assert_eq!(sec_b.as_bytes(), b"scoped-secret-v1-4455");
    assert_eq!(
        load_key_for_project(&paths, "anthropic", &repo_c.grant_id)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );

    // 3. Rotation WITHOUT `--project` updates secret and binding while preserving `[A, B]`
    //    and printing both granted project folders.
    let rot1_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "anthropic",
            "--host",
            "api.anthropic.com",
            "--header",
            "authorization",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
            "--path",
            "/v1/complete",
        ],
        b"scoped-secret-v2-6677\n",
    );
    assert_eq!(rot1_out.status.code(), Some(0));
    let rot1_stdout = String::from_utf8_lossy(&rot1_out.stdout);
    assert!(
        rot1_stdout.contains(&grant_a.display_for_ls())
            && rot1_stdout.contains(&grant_b.display_for_ls()),
        "{rot1_stdout}"
    );
    let stored_v2 = load_stored_key(&paths, "anthropic").unwrap();
    assert_eq!(stored_v2.binding.header, "authorization");
    assert_eq!(
        stored_v2.binding.paths,
        vec!["/v1/complete", "/v1/messages"]
    );
    assert_eq!(
        stored_v2.projects,
        Some(expected_ab.clone()),
        "rotation without --project must preserve existing grants"
    );
    let (_, sec_a_v2) = load_key_for_project(&paths, "anthropic", &repo_a.grant_id).unwrap();
    assert_eq!(sec_a_v2.as_bytes(), b"scoped-secret-v2-6677");
    assert_eq!(
        load_key_for_project(&paths, "anthropic", &repo_c.grant_id)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );

    // 4. Rotation WITH `--project repo-c` preserves `[A, B]` and adds `C`.
    let rot2_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "anthropic",
            "--project",
            repo_c_dir.to_str().unwrap(),
            "--host",
            "api.anthropic.com",
            "--header",
            "authorization",
            "--method",
            "POST",
            "--path",
            "/v1/messages",
        ],
        b"scoped-secret-v3-8899\n",
    );
    assert_eq!(rot2_out.status.code(), Some(0));
    let mut expected_abc = expected_ab;
    expected_abc.push(grant_c.clone());
    expected_abc.sort();
    assert_eq!(
        load_stored_key(&paths, "anthropic").unwrap().projects,
        Some(expected_abc)
    );
    for gid in [&repo_a.grant_id, &repo_b.grant_id, &repo_c.grant_id] {
        let (_, s) = load_key_for_project(&paths, "anthropic", gid).unwrap();
        assert_eq!(s.as_bytes(), b"scoped-secret-v3-8899");
    }

    // 5. Custom `systemd-creds` helper with project check (`load_key_for_project_with_creds_bin`).
    let mock_creds = tmp.path().join("mock-creds-scoped");
    install::write(
        &mock_creds,
        "#!/bin/sh\necho \"systemd-creds: unrecognized option '--user'\" >&2\nexit 1\n",
        0o700,
    );
    let mock_base = tmp.path().join("mock-creds-store");
    mark_as_upgraded(&mock_base);
    let mock_paths = paths_for_cli_base(&mock_base);
    run_key_add_scoped_with(
        &mock_paths,
        &sample_binding("mocked"),
        std::slice::from_ref(&repo_a_dir),
        false,
        &mut Cursor::new(b"mock-creds-scoped-secret\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&mock_creds),
        None,
    )
    .unwrap();
    let (_, s_with_bin) =
        load_key_for_project_with_creds_bin(&mock_paths, "mocked", &repo_a.grant_id, &mock_creds)
            .unwrap();
    assert_eq!(s_with_bin.as_bytes(), b"mock-creds-scoped-secret");

    // 7. `validate_stored_key` preserves `None`, `Some([])`, and `Some([grants])` across canonicalization.
    let uncanonical = KeyBinding {
        name: "canon".to_owned(),
        host: "API.EXAMPLE.COM.".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["post".to_owned(), "get".to_owned()],
        paths: vec!["/v2".to_owned(), "/v1".to_owned()],
    };
    let v_none = validate_stored_key(&StoredKey {
        binding: uncanonical.clone(),
        projects: None,
    })
    .unwrap();
    assert_eq!(v_none.projects, None);
    assert_eq!(v_none.binding.host, "api.example.com");
    let v_empty = validate_stored_key(&StoredKey {
        binding: uncanonical.clone(),
        projects: Some(Vec::new()),
    })
    .unwrap();
    assert_eq!(v_empty.projects, Some(Vec::new()));
    let v_some = validate_stored_key(&StoredKey {
        binding: uncanonical,
        projects: Some(vec![grant_b.clone(), grant_a.clone()]),
    })
    .unwrap();
    let mut sorted_ab = vec![grant_a, grant_b];
    sorted_ab.sort();
    assert_eq!(v_some.projects, Some(sorted_ab));
}

#[test]
fn linked_worktrees_share_grant_while_separate_clones_stay_isolated_and_last_revoke_becomes_assigned_to_none()
 {
    let tmp = target_tempdir();
    let base = tmp.path().join("wt-clone");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);

    // Create main checkout `repo_a`, a linked worktree `repo_a_linked` (with a nested subfolder),
    // and an independent `git clone` `clone_b`.
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_a = init_git_project(&repo_a_dir);

    let repo_a_linked_dir = tmp.path().join("repo-a-linked");
    run_isolated_git(
        &repo_a_dir,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feature",
            repo_a_linked_dir.to_str().unwrap(),
        ],
    );
    let linked_sub = repo_a_linked_dir.join("nested/dir");
    fs::create_dir_all(&linked_sub).unwrap();
    let repo_a_linked = identify_project(&linked_sub).unwrap();
    assert_eq!(
        repo_a.grant_id, repo_a_linked.grant_id,
        "linked worktrees must share the same Git common-directory grant ID"
    );

    let clone_b_dir = tmp.path().join("clone-\x1b[31m\nb");
    run_isolated_git(
        tmp.path(),
        &[
            "clone",
            "-q",
            repo_a_dir.to_str().unwrap(),
            clone_b_dir.to_str().unwrap(),
        ],
    );
    let clone_b = identify_project(&clone_b_dir).unwrap();
    assert_ne!(
        repo_a.grant_id, clone_b.grant_id,
        "a separate git clone must have a distinct grant ID"
    );

    // Add key `openai` granted only to `repo_a` using the private-file fixture (`no_creds`).
    let no_creds = tmp.path().join("no-systemd-creds");
    let openai_binding = KeyBinding {
        name: "openai".to_owned(),
        host: "api.openai.com".to_owned(),
        port: 443,
        header: "authorization".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/responses".to_owned()],
    };
    run_key_add_scoped_with(
        &paths,
        &openai_binding,
        std::slice::from_ref(&repo_a_dir),
        false,
        &mut Cursor::new(b"planted-worktree-key-12345\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();

    // Both `repo_a` and its linked worktree `repo_a_linked` can list and load `openai`.
    assert_eq!(
        list_key_bindings_for_project(&paths, &repo_a.grant_id)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        list_key_bindings_for_project(&paths, &repo_a_linked.grant_id)
            .unwrap()
            .len(),
        1
    );
    let (_, s_main) =
        load_key_for_project_with_creds_bin(&paths, "openai", &repo_a.grant_id, &no_creds).unwrap();
    let (_, s_linked) =
        load_key_for_project_with_creds_bin(&paths, "openai", &repo_a_linked.grant_id, &no_creds)
            .unwrap();
    assert_eq!(s_main.as_bytes(), b"planted-worktree-key-12345");
    assert_eq!(s_linked.as_bytes(), b"planted-worktree-key-12345");

    // Separate clone `clone_b` gets zero bindings and is refused with `GrantRequired`.
    assert!(
        list_key_bindings_for_project(&paths, &clone_b.grant_id)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        load_key_for_project_with_creds_bin(&paths, "openai", &clone_b.grant_id, &no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );

    // `sandyard key ls` lists `repo_a`'s recorded folder path, NEVER a raw 64-char digest,
    // never `clone_b`, and never the secret.
    let grant_a = GrantedProject::from_identity(&repo_a).unwrap();
    let grant_b_expected = GrantedProject::from_identity(&clone_b).unwrap();
    let ls1 = run_cli_with_stdin(&base, &["key", "ls"], b"");
    assert_eq!(ls1.status.code(), Some(0));
    let ls1_text = String::from_utf8(ls1.stdout).unwrap();
    assert!(ls1_text.contains("PROJECTS"), "{ls1_text}");
    assert!(ls1_text.contains(&grant_a.display_for_ls()), "{ls1_text}");
    assert!(
        !ls1_text.contains(&repo_a.grant_id) && !ls1_text.contains(&repo_a.project_id),
        "key ls must show folder paths, never raw digests: {ls1_text}"
    );
    assert!(
        !ls1_text.contains(&grant_b_expected.display_for_ls()),
        "{ls1_text}"
    );
    assert!(!ls1_text.contains("unassigned"), "{ls1_text}");
    assert!(!ls1_text.contains("assigned to none"), "{ls1_text}");
    assert!(!ls1_text.contains("planted-worktree"), "{ls1_text}");

    // Grant `clone_b` (whose folder name contains `\x1b` and `\n`), verify control characters are
    // escaped in `grant`, `ls`, and `revoke` output (never raw `\x1b` and never a raw digest),
    // then delete `clone_b`, clone a DIFFERENT repository to `clone_b_dir`, verify `(another project)`
    // in `key ls` + `GrantRequired` on the replacement + successful `key revoke` at `clone_b_dir`!
    let grant_b = run_cli_in_cwd(&base, &clone_b_dir, &["key", "grant", "openai"], b"");
    assert_eq!(grant_b.status.code(), Some(0));
    let grant_b_stdout = String::from_utf8(grant_b.stdout).unwrap();
    assert!(
        !grant_b_stdout.contains('\x1b')
            && grant_b_stdout.contains("\\x1b[31m\\nb")
            && !grant_b_stdout.contains(&clone_b.grant_id),
        "{grant_b_stdout:?}"
    );
    assert!(
        load_key_for_project_with_creds_bin(&paths, "openai", &clone_b.grant_id, &no_creds).is_ok()
    );

    // Delete `clone_b_dir` -> `key ls` marks it `(gone)` with escaped control chars.
    fs::remove_dir_all(&clone_b_dir).unwrap();
    let ls_gone = String::from_utf8(run_cli_with_stdin(&base, &["key", "ls"], b"").stdout).unwrap();
    assert!(
        !ls_gone.contains('\x1b') && ls_gone.contains("\\x1b[31m\\nb (gone)"),
        "{ls_gone}"
    );

    // Clone a brand-new repository to the EXACT SAME `clone_b_dir`: cannot inherit the grant,
    // `key ls` marks it `(another project)`, and `key revoke --project clone_b_dir` revokes it!
    std::thread::sleep(Duration::from_millis(5));
    let _replacement = init_git_project(&clone_b_dir);
    let replacement_id = identify_project(&clone_b_dir).unwrap();
    assert_eq!(
        load_key_for_project_with_creds_bin(&paths, "openai", &replacement_id.grant_id, &no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired,
        "new repository at deleted project path must never inherit grant"
    );
    // Also verify deterministic same-inode reuse refusal (`identify_project_with_git_stat`).
    let same_ino_old =
        identify_project_with_git_stat(&clone_b_dir, 99_111, Some((1_700_000_000, 10))).unwrap();
    let same_ino_new =
        identify_project_with_git_stat(&clone_b_dir, 99_111, Some((1_700_000_000, 20))).unwrap();
    let g_old = GrantedProject::from_identity(&same_ino_old).unwrap();
    assert_eq!(g_old.status(), GrantedProjectStatus::AnotherProject);
    assert!(!g_old.is_project(&same_ino_new));

    let ls_another =
        String::from_utf8(run_cli_with_stdin(&base, &["key", "ls"], b"").stdout).unwrap();
    assert!(
        !ls_another.contains('\x1b') && ls_another.contains("\\x1b[31m\\nb (another project)"),
        "{ls_another}"
    );

    let revoke_b = run_cli_with_stdin(
        &base,
        &[
            "key",
            "revoke",
            "openai",
            "--project",
            clone_b_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(revoke_b.status.code(), Some(0));
    let revoke_b_stdout = String::from_utf8(revoke_b.stdout).unwrap();
    assert!(
        !revoke_b_stdout.contains('\x1b')
            && revoke_b_stdout.contains("\\x1b[31m\\nb")
            && !revoke_b_stdout.contains(&clone_b.grant_id),
        "{revoke_b_stdout:?}"
    );
    assert!(
        load_key_for_project_with_creds_bin(&paths, "openai", &repo_a.grant_id, &no_creds).is_ok()
    );

    // Also test moving a granted project and revoking it by its old path while the old path is gone.
    let movable_dir = tmp.path().join("movable-proj");
    let movable = init_git_project(&movable_dir);
    assert_eq!(
        run_cli_with_stdin(
            &base,
            &[
                "key",
                "grant",
                "openai",
                "--project",
                movable_dir.to_str().unwrap()
            ],
            b"",
        )
        .status
        .code(),
        Some(0)
    );
    assert!(
        load_key_for_project_with_creds_bin(&paths, "openai", &movable.grant_id, &no_creds).is_ok()
    );
    let moved_dest = tmp.path().join("moved-dest");
    fs::rename(&movable_dir, &moved_dest).unwrap();
    let moved_now = identify_project(&moved_dest).unwrap();
    assert_eq!(
        load_key_for_project_with_creds_bin(&paths, "openai", &moved_now.grant_id, &no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );
    let ls_moved =
        String::from_utf8(run_cli_with_stdin(&base, &["key", "ls"], b"").stdout).unwrap();
    assert!(ls_moved.contains("movable-proj (gone)"), "{ls_moved}");
    let rev_old_path = run_cli_with_stdin(
        &base,
        &[
            "key",
            "revoke",
            "openai",
            "--project",
            movable_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rev_old_path.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&rev_old_path.stdout).contains("Revoked project"),
        "{}",
        String::from_utf8_lossy(&rev_old_path.stdout)
    );

    // Revoke the LAST project via the linked worktree's subdirectory (omitting `--project`).
    let revoke_last = run_cli_in_cwd(&base, &linked_sub, &["key", "revoke", "openai"], b"");
    assert_eq!(
        revoke_last.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&revoke_last.stderr)
    );

    // After the last project is taken away:
    // 1. `projects` is `Some([])`, NEVER `None`.
    // 2. `key ls` shows `"assigned to none"`, NEVER `"unassigned"`.
    // 3. Loaders return `GrantRequired` (NEVER `KeyUnassigned`).
    let stored_after_last = load_stored_key(&paths, "openai").unwrap();
    assert_eq!(stored_after_last.projects, Some(Vec::new()));
    assert!(!key_allows_project(&stored_after_last, &repo_a.grant_id));

    for gid in [
        &repo_a.grant_id,
        &repo_a_linked.grant_id,
        &clone_b.grant_id,
        &replacement_id.grant_id,
    ] {
        assert_eq!(
            load_key_for_project_with_creds_bin(&paths, "openai", gid, &no_creds)
                .unwrap_err()
                .kind,
            RefusalKind::GrantRequired
        );
    }

    let ls_none = run_cli_with_stdin(&base, &["key", "ls"], b"");
    assert_eq!(ls_none.status.code(), Some(0));
    let ls_none_text = String::from_utf8(ls_none.stdout).unwrap();
    assert!(ls_none_text.contains("assigned to none"), "{ls_none_text}");
    assert!(!ls_none_text.contains("unassigned"), "{ls_none_text}");

    // Rotating while `"assigned to none"` keeps `"assigned to none"` (`Some([])`), never unassigned.
    run_key_add_scoped_with(
        &paths,
        &openai_binding,
        &[],
        false,
        &mut Cursor::new(b"planted-rotated-still-none-99999\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();
    assert_eq!(
        load_stored_key(&paths, "openai").unwrap().projects,
        Some(Vec::new())
    );
    let ls_still_none = run_cli_with_stdin(&base, &["key", "ls"], b"");
    let ls_still_none_text = String::from_utf8(ls_still_none.stdout).unwrap();
    assert!(ls_still_none_text.contains("assigned to none"));
    assert!(!ls_still_none_text.contains("unassigned"));
}

#[test]
fn legacy_0_2_keys_stay_readable_as_unassigned_show_remedies_and_0_2_loader_rejects_scoped_store() {
    let tmp = target_tempdir();
    let repo_a_dir = tmp.path().join("repo-a");
    let clone_b_dir = tmp.path().join("clone-b");
    let repo_a = init_git_project(&repo_a_dir);
    let clone_b = init_git_project(&clone_b_dir);

    // Part A: Positive control with the 0.2 loader demonstrating WHY a scoped record must NEVER
    // sit under `keys/<name>.json`. An in-place `keys/model.json` carrying `"projects": []` is
    // silently accepted by 0.2's `KeyBinding` loader for every project, while 0.3 rejects it.
    let hazard_base = tmp.path().join("hazard-0-2");
    let hazard_paths = paths_for_cli_base(&hazard_base);
    {
        use std::os::unix::fs::OpenOptionsExt;
        let kdir = keys_dir_path(&hazard_paths).unwrap();
        ensure_private_dir(hazard_paths.yards_dir.parent().unwrap()).unwrap();
        ensure_private_dir(&kdir).unwrap();
        let in_place_empty = serde_json::json!({
            "name": "model",
            "host": "api.anthropic.com",
            "port": 443,
            "header": "x-api-key",
            "methods": ["POST"],
            "paths": ["/v1/messages"],
            "projects": []
        });
        let p = kdir.join("model.json");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        f.set_permissions(Permissions::from_mode(0o600)).unwrap();
        f.write_all(&serde_json::to_vec(&in_place_empty).unwrap())
            .unwrap();
        store_scoped(
            &hazard_paths,
            SecretScope::ApiKey,
            "model",
            b"hazard-secret-exposed-in-0-2",
        )
        .unwrap();

        // 0.2's loader ignores `"projects": []` and returns the key and secret!
        assert_eq!(
            loader_0_2_list_key_bindings(&hazard_paths).unwrap().len(),
            1
        );
        let (_, leaked) = loader_0_2_load_key_for_use(&hazard_paths, "model").unwrap();
        assert_eq!(leaked.as_bytes(), b"hazard-secret-exposed-in-0-2");

        // 0.3's loader refuses `"projects"` under a legacy `keys/<name>.json` filename.
        assert_eq!(
            load_stored_key(&hazard_paths, "model").unwrap_err().kind,
            RefusalKind::UnsafeFolder
        );
        assert_eq!(
            list_stored_keys(&hazard_paths).unwrap_err().kind,
            RefusalKind::UnsafeFolder
        );
    }

    // Part B: Real 0.2 legacy key fixture in a 0.3 store.
    let base = tmp.path().join("upgrade-store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);

    let mut legacy_binding = sample_binding("legacy-claude");
    legacy_binding.host = "api.anthropic.com".to_owned();
    plant_legacy_0_2_key_fixture(&paths, &legacy_binding, b"legacy-0-2-secret-value");

    // 1. Readable as `projects: None` (`unassigned`), usable by NO project (`KeyUnassigned`).
    let loaded_legacy = load_stored_key(&paths, "legacy-claude").unwrap();
    assert_eq!(loaded_legacy.projects, None);
    for gid in [&repo_a.grant_id, &clone_b.grant_id] {
        assert!(
            list_key_bindings_for_project(&paths, gid)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            load_key_for_project(&paths, "legacy-claude", gid)
                .unwrap_err()
                .kind,
            RefusalKind::KeyUnassigned
        );
    }

    // 2. `sandyard key ls` marks `legacy-claude` `unassigned` and shows the two remedy commands
    //    (`sandyard key grant` and `sandyard key rm`), never the secret.
    let ls_legacy = run_cli_with_stdin(&base, &["key", "ls"], b"");
    assert_eq!(ls_legacy.status.code(), Some(0));
    let ls_legacy_text = String::from_utf8(ls_legacy.stdout).unwrap();
    assert!(ls_legacy_text.contains("legacy-claude"), "{ls_legacy_text}");
    assert!(ls_legacy_text.contains("unassigned"), "{ls_legacy_text}");
    assert!(
        ls_legacy_text.contains("sandyard key grant legacy-claude --project FOLDER"),
        "{ls_legacy_text}"
    );
    assert!(
        ls_legacy_text.contains("sandyard key rm legacy-claude"),
        "{ls_legacy_text}"
    );
    assert!(!ls_legacy_text.contains("legacy-0-2-secret-value"));

    // 3. Revoking an unassigned legacy key refuses (`key-unassigned`) instead of converting it to
    //    `assigned to none`, and `key add` without `--project` refuses (`invalid-command`).
    let rev_unassigned = run_cli_with_stdin(
        &base,
        &[
            "key",
            "revoke",
            "legacy-claude",
            "--project",
            repo_a_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rev_unassigned.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        String::from_utf8_lossy(&rev_unassigned.stderr)
            .starts_with("sandyard: refused: key-unassigned\n")
    );
    assert_eq!(
        load_stored_key(&paths, "legacy-claude").unwrap().projects,
        None
    );

    let add_unassigned_no_proj = run_cli_with_stdin(
        &base,
        &[
            "key",
            "add",
            "legacy-claude",
            "--host",
            "api.anthropic.com",
            "--header",
            "x-api-key",
            "--path",
            "/v1/messages",
        ],
        b"new-secret-unused\n",
    );
    assert_eq!(
        add_unassigned_no_proj.status.code(),
        Some(REFUSAL_EXIT_CODE)
    );
    assert!(
        String::from_utf8_lossy(&add_unassigned_no_proj.stderr)
            .starts_with("sandyard: refused: invalid-command\n")
    );

    // 4. Granting `repo_a` migrates `keys/legacy-claude.json` to `keys/scoped/legacy-claude.json`
    //    without rewriting `secrets/api-key.legacy-claude`, and retires `keys/legacy-claude.json`.
    let secret_file = secrets_dir_path(&paths)
        .unwrap()
        .join("api-key.legacy-claude");
    let secret_bytes_before = fs::read(&secret_file).unwrap();
    let secret_ino_before = fs::metadata(&secret_file).unwrap().ino();

    let grant_out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "grant",
            "legacy-claude",
            "--project",
            repo_a_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(grant_out.status.code(), Some(0));

    assert_eq!(fs::read(&secret_file).unwrap(), secret_bytes_before);
    assert_eq!(
        fs::metadata(&secret_file).unwrap().ino(),
        secret_ino_before,
        "migrating a legacy binding must not rewrite its secret file"
    );
    assert!(
        !keys_dir_path(&paths)
            .unwrap()
            .join("legacy-claude.json")
            .exists(),
        "legacy file must be retired after migration"
    );
    assert!(
        scoped_keys_dir_path(&paths)
            .unwrap()
            .join("legacy-claude.json")
            .is_file()
    );

    let no_creds = tmp.path().join("no-systemd-creds");
    let (_, loaded_s) =
        load_key_for_project_with_creds_bin(&paths, "legacy-claude", &repo_a.grant_id, &no_creds)
            .unwrap();
    assert_eq!(loaded_s.as_bytes(), b"legacy-0-2-secret-value");
    assert_eq!(
        load_key_for_project_with_creds_bin(&paths, "legacy-claude", &clone_b.grant_id, &no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );

    // Add a fresh scoped key too, and revoke `repo_a` from `legacy-claude` so its grant list is `[]`.
    run_key_add_scoped_with(
        &paths,
        &KeyBinding {
            name: "fresh".to_owned(),
            host: "api.openai.com".to_owned(),
            port: 443,
            header: "authorization".to_owned(),
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            paths: vec!["/v1/responses".to_owned()],
        },
        std::slice::from_ref(&repo_a_dir),
        false,
        &mut Cursor::new(b"fresh-0-3-secret\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();

    let rev_migrated = run_cli_with_stdin(
        &base,
        &[
            "key",
            "revoke",
            "legacy-claude",
            "--project",
            repo_a_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(rev_migrated.status.code(), Some(0));
    assert_eq!(
        load_stored_key(&paths, "legacy-claude").unwrap().projects,
        Some(Vec::new())
    );

    // 5. Verify with the 0.2 loader against the real 0.3 store: neither `legacy-claude` (now
    //    `projects: []`) nor `fresh` can be loaded or listed by a 0.2 program!
    assert_eq!(
        loader_0_2_load_key_for_use(&paths, "legacy-claude").unwrap_err(),
        RefusalKind::MissingProtection
    );
    assert_eq!(
        loader_0_2_load_key_for_use(&paths, "fresh").unwrap_err(),
        RefusalKind::MissingProtection
    );
    assert_eq!(
        loader_0_2_list_key_bindings(&paths).unwrap_err(),
        RefusalKind::UnsafeFolder
    );
}

#[test]
fn scoped_record_missing_projects_or_with_null_or_duplicate_or_invalid_projects_is_refused() {
    let tmp = target_tempdir();
    let base = tmp.path().join("bad-scoped");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_a = init_git_project(&repo_a_dir);

    // Confirm raw `StoredKey` serde deserializes missing `projects` (and `"projects": null`) as `None`.
    let raw_without_projects = r#"{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"]}"#;
    let raw_null_projects = r#"{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":null}"#;
    assert_eq!(
        serde_json::from_str::<StoredKey>(raw_without_projects)
            .unwrap()
            .projects,
        None
    );
    assert_eq!(
        serde_json::from_str::<StoredKey>(raw_null_projects)
            .unwrap()
            .projects,
        None
    );

    // Seed a valid scoped key first so `keys/scoped/` and `secrets/api-key.model` exist.
    let no_creds = tmp.path().join("no-systemd-creds");
    run_key_add_scoped_with(
        &paths,
        &sample_binding("model"),
        std::slice::from_ref(&repo_a_dir),
        false,
        &mut Cursor::new(b"valid-scoped-secret-111\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();
    let scoped_file = scoped_keys_dir_path(&paths).unwrap().join("model.json");

    let grant_a_json =
        serde_json::to_string(&GrantedProject::from_identity(&repo_a).unwrap()).unwrap();
    let duplicate_projects = format!(
        r#"{{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{grant_a_json}],"projects":[]}}"#,
    );
    let unknown_field = format!(
        r#"{{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{grant_a_json}],"extra":1}}"#,
    );
    let wildcard_project = r#"{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{"id":"*","folder":"/repo"}]}"#;
    let empty_project = r#"{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{"id":"","folder":"/repo"}]}"#;
    let relative_folder = format!(
        r#"{{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{{"id":"{}","folder":"rel/repo"}}]}}"#,
        repo_a.grant_id
    );
    let upper_project = format!(
        r#"{{"name":"model","host":"api.example.com","port":443,"header":"x-api-key","methods":["POST"],"paths":["/v1/messages"],"projects":[{{"id":"{}","folder":"/repo"}}]}}"#,
        "A".repeat(64)
    );

    for (label, bad_json) in [
        ("missing projects", raw_without_projects),
        ("null projects", raw_null_projects),
        ("duplicate projects key", duplicate_projects.as_str()),
        ("unknown field", unknown_field.as_str()),
        ("wildcard project id", wildcard_project),
        ("empty project id", empty_project),
        ("relative project folder", relative_folder.as_str()),
        ("uppercase project id", upper_project.as_str()),
    ] {
        fs::write(&scoped_file, bad_json.as_bytes()).unwrap();
        fs::set_permissions(&scoped_file, Permissions::from_mode(0o600)).unwrap();

        assert_eq!(
            load_stored_key(&paths, "model").unwrap_err().kind,
            RefusalKind::InvalidRules,
            "{label}: load_stored_key"
        );
        assert_eq!(
            list_stored_keys(&paths).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "{label}: list_stored_keys"
        );
        assert_eq!(
            list_key_bindings(&paths).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "{label}: list_key_bindings"
        );
        assert_eq!(
            load_key_for_project_with_creds_bin(&paths, "model", &repo_a.grant_id, &no_creds)
                .unwrap_err()
                .kind,
            RefusalKind::InvalidRules,
            "{label}: load_key_for_project"
        );

        // `sandyard key ls` and `sandyard key grant` must also refuse rather than reading a
        // missing `projects` as an unassigned legacy key or silently overwriting damaged records.
        let ls_bad = run_cli_with_stdin(&base, &["key", "ls"], b"");
        assert_eq!(
            ls_bad.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: key ls"
        );
        let grant_bad = run_cli_with_stdin(
            &base,
            &[
                "key",
                "grant",
                "model",
                "--project",
                repo_a_dir.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(
            grant_bad.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: key grant"
        );
    }

    // `sandyard key rm` can still remove the damaged record and its secret cleanly.
    let rm_damaged = run_cli_with_stdin(&base, &["key", "rm", "model"], b"");
    assert_eq!(rm_damaged.status.code(), Some(0));
    assert!(!scoped_file.exists());
    assert!(
        !secrets_dir_path(&paths)
            .unwrap()
            .join("api-key.model")
            .exists()
    );
}

#[test]
fn interrupted_migration_rotation_and_removal_at_every_write_never_widens_access_and_recovers() {
    let tmp = target_tempdir();
    let no_creds = tmp.path().join("no-systemd-creds");
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_b_dir = tmp.path().join("repo-b");
    let repo_a = init_git_project(&repo_a_dir);
    let repo_b = init_git_project(&repo_b_dir);

    let assert_zero_temps = |paths: &SandyardPaths| {
        for dir in [
            keys_dir_path(paths).unwrap(),
            scoped_keys_dir_path(paths).unwrap(),
            secrets_dir_path(paths).unwrap(),
        ] {
            if !dir.exists() {
                continue;
            }
            for entry in fs::read_dir(&dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.ends_with(".tmp") && !name.starts_with(".pending."),
                    "leftover temp/pending artifact in {dir:?}: {name}"
                );
            }
        }
    };

    // 1. Pre-rename migration failures (`BeforeScopedDir`, `AfterStagingWrite`).
    for (idx, fault, remove_instead_of_retry) in [
        (0, KeyFault::BeforeScopedDir, false),
        (2, KeyFault::AfterStagingWrite, false),
        (3, KeyFault::AfterStagingWrite, true),
    ] {
        let base = tmp.path().join(format!("mig-pre-{idx}"));
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        plant_legacy_0_2_key_fixture(&paths, &sample_binding("k"), b"legacy-secret-mig");

        let err = run_key_grant_change_with(
            &paths,
            "k",
            Some(&repo_a_dir),
            GrantChange::Grant,
            &mut Vec::new(),
            Some(fault),
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert!(
            !scoped_keys_dir_path(&paths)
                .unwrap()
                .join("k.json")
                .exists()
        );
        if fault == KeyFault::AfterStagingWrite {
            assert!(
                scoped_keys_dir_path(&paths)
                    .unwrap()
                    .join(".k.json.tmp")
                    .is_file()
            );
        }
        assert_eq!(
            load_key_for_project(&paths, "k", &repo_a.grant_id)
                .unwrap_err()
                .kind,
            RefusalKind::KeyUnassigned
        );
        assert_eq!(
            load_key_for_project(&paths, "k", &repo_b.grant_id)
                .unwrap_err()
                .kind,
            RefusalKind::KeyUnassigned
        );

        if remove_instead_of_retry {
            run_key_rm_with(&paths, "k", &mut Vec::new()).unwrap();
            assert!(!keys_dir_path(&paths).unwrap().join("k.json").exists());
            assert!(!secrets_dir_path(&paths).unwrap().join("api-key.k").exists());
            assert_zero_temps(&paths);
        } else {
            run_key_grant_change_with(
                &paths,
                "k",
                Some(&repo_a_dir),
                GrantChange::Grant,
                &mut Vec::new(),
                None,
            )
            .unwrap();
            assert!(!keys_dir_path(&paths).unwrap().join("k.json").exists());
            assert!(
                load_key_for_project_with_creds_bin(&paths, "k", &repo_a.grant_id, &no_creds)
                    .is_ok()
            );
            assert_eq!(
                load_key_for_project_with_creds_bin(&paths, "k", &repo_b.grant_id, &no_creds)
                    .unwrap_err()
                    .kind,
                RefusalKind::GrantRequired
            );
            assert_zero_temps(&paths);
        }
    }

    // 2. Post-rename migration & revocation failures (`AfterScopedPublish`,
    //    `FailLegacyUnlinkAfterRename`, `AfterLegacyRetire`). A failing sync is tried in
    //    `a_stop_at_any_change_never_widens_access_mixes_keys_or_says_what_is_not_true`.
    //    - The error message MUST say that the grant/revocation is "already in effect".
    //    - When `keys/k.json` remains beside `keys/scoped/k.json`, `key ls` notes `(unfinished migration)`
    //      and names `keys/k.json`, and scoped (including `projects: []`) always wins.
    for (idx, fault, legacy_remains) in [
        (1, KeyFault::AfterScopedPublish, true),
        (2, KeyFault::FailLegacyUnlinkAfterRename, true),
        (3, KeyFault::AfterLegacyRetire, false),
    ] {
        let base = tmp.path().join(format!("mig-post-{idx}"));
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        plant_legacy_0_2_key_fixture(&paths, &sample_binding("k"), b"legacy-secret-both");

        let err = run_key_grant_change_with(
            &paths,
            "k",
            Some(&repo_a_dir),
            GrantChange::Grant,
            &mut Vec::new(),
            Some(fault),
        )
        .unwrap_err();
        assert!(
            err.message.contains("already in effect"),
            "post-rename grant error must say change is already in effect ({fault:?}): {err}"
        );
        assert_eq!(
            keys_dir_path(&paths).unwrap().join("k.json").exists(),
            legacy_remains
        );
        assert!(
            load_key_for_project_with_creds_bin(&paths, "k", &repo_a.grant_id, &no_creds).is_ok()
        );
        assert_eq!(
            load_key_for_project_with_creds_bin(&paths, "k", &repo_b.grant_id, &no_creds)
                .unwrap_err()
                .kind,
            RefusalKind::GrantRequired
        );

        let mut ls_post = Vec::new();
        run_key_ls_with(&paths, &mut ls_post).unwrap();
        let ls_post_text = String::from_utf8(ls_post).unwrap();
        if legacy_remains {
            assert!(
                ls_post_text.contains("(unfinished migration)")
                    && ls_post_text.contains("keys/k.json"),
                "{ls_post_text}"
            );
        }

        // Revoke A with a post-rename fault that fires in the current state:
        // when `legacy_remains` is true, `keys/k.json` is still present so `fault` fires again;
        // when `legacy_remains` is false, `keys/k.json` was already retired in the step above, so
        // `AfterScopedPublish` exercises post-rename failure on the revocation itself.
        let rev_fault = if legacy_remains {
            fault
        } else {
            KeyFault::AfterScopedPublish
        };
        let rev_err = run_key_grant_change_with(
            &paths,
            "k",
            Some(&repo_a_dir),
            GrantChange::Revoke,
            &mut Vec::new(),
            Some(rev_fault),
        )
        .unwrap_err();
        assert!(
            rev_err.message.contains("already in effect"),
            "post-rename revoke error must say change is already in effect ({fault:?}): {rev_err}"
        );
        assert_eq!(
            load_stored_key(&paths, "k").unwrap().projects,
            Some(Vec::new())
        );
        assert_eq!(
            load_key_for_project_with_creds_bin(&paths, "k", &repo_a.grant_id, &no_creds)
                .unwrap_err()
                .kind,
            RefusalKind::GrantRequired
        );

        // Clean retry retires `keys/k.json` completely.
        run_key_grant_change_with(
            &paths,
            "k",
            Some(&repo_a_dir),
            GrantChange::Revoke,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        assert!(!keys_dir_path(&paths).unwrap().join("k.json").exists());
        assert_zero_temps(&paths);
    }

    // 3. Interrupted `key rm` at every removal step (`RmAfterLegacyRetire`, `RmAfterSecretRemove`,
    //    `RmAfterBindingRemove`), PLUS verifying that after `RmAfterSecretRemove` a subsequent
    //    `key add k` without `--project` is refused and `key add k --project B` grants ONLY `B`
    //    (never resurrecting old grant `A`).
    for (r_idx, rm_fault) in [
        (0, KeyFault::RmAfterLegacyRetire),
        (1, KeyFault::RmAfterSecretRemove),
        (2, KeyFault::RmAfterBindingRemove),
    ] {
        let base_rm = tmp.path().join(format!("mig-rm-{r_idx}"));
        mark_as_upgraded(&base_rm);
        let paths_rm = paths_for_cli_base(&base_rm);
        plant_legacy_0_2_key_fixture(&paths_rm, &sample_binding("k"), b"legacy-secret-rm");
        let _ = run_key_grant_change_with(
            &paths_rm,
            "k",
            Some(&repo_a_dir),
            GrantChange::Grant,
            &mut Vec::new(),
            Some(KeyFault::AfterScopedPublish),
        );
        assert!(keys_dir_path(&paths_rm).unwrap().join("k.json").is_file());
        assert!(
            scoped_keys_dir_path(&paths_rm)
                .unwrap()
                .join("k.json")
                .is_file()
        );

        let rm_err =
            run_key_rm_with_fault(&paths_rm, "k", &mut Vec::new(), Some(rm_fault)).unwrap_err();
        assert_eq!(rm_err.kind, RefusalKind::InternalError);
        assert!(
            !keys_dir_path(&paths_rm).unwrap().join("k.json").exists(),
            "legacy keys/k.json must be retired before removing secret or scoped record ({rm_fault:?})"
        );

        if rm_fault == KeyFault::RmAfterSecretRemove {
            // `secrets/api-key.k` is gone while `keys/scoped/k.json` (granting A) still sits on disk.
            // A later `key add k` without `--project` MUST refuse instead of resurrecting A!
            let resurrect_err = run_key_add_scoped_with(
                &paths_rm,
                &sample_binding("k"),
                &[],
                false,
                &mut Cursor::new(b"new-secret\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap_err();
            assert_eq!(resurrect_err.kind, RefusalKind::InvalidCommand);

            // And `key add k --project B` grants ONLY `B`, never bringing back old grant `A`!
            let mut base_readd = tmp.path().join("mig-rm-readd");
            let _ = &mut base_readd;
            mark_as_upgraded(&base_readd);
            let paths_readd = paths_for_cli_base(&base_readd);
            run_key_add_scoped_with(
                &paths_readd,
                &sample_binding("k"),
                std::slice::from_ref(&repo_a_dir),
                false,
                &mut Cursor::new(b"first-secret\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap();
            let _ = run_key_rm_with_fault(
                &paths_readd,
                "k",
                &mut Vec::new(),
                Some(KeyFault::RmAfterSecretRemove),
            );
            run_key_add_scoped_with(
                &paths_readd,
                &sample_binding("k"),
                std::slice::from_ref(&repo_b_dir),
                false,
                &mut Cursor::new(b"fresh-b-only\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap();
            assert_eq!(
                load_key_for_project_with_creds_bin(&paths_readd, "k", &repo_a.grant_id, &no_creds)
                    .unwrap_err()
                    .kind,
                RefusalKind::GrantRequired,
                "old grant A from half-removed key must not come back"
            );
            assert!(
                load_key_for_project_with_creds_bin(&paths_readd, "k", &repo_b.grant_id, &no_creds)
                    .is_ok()
            );
        }

        let retry_rm = run_key_rm_with(&paths_rm, "k", &mut Vec::new());
        if rm_fault == KeyFault::RmAfterBindingRemove {
            assert_eq!(retry_rm.unwrap_err().kind, RefusalKind::MissingProtection);
        } else {
            retry_rm.unwrap();
        }
        assert!(
            !scoped_keys_dir_path(&paths_rm)
                .unwrap()
                .join("k.json")
                .exists()
        );
        assert!(
            !secrets_dir_path(&paths_rm)
                .unwrap()
                .join("api-key.k")
                .exists()
        );
        assert_zero_temps(&paths_rm);
    }

    // 4. Interrupted FIRST `key add` (no existing record on disk): refusal hint MUST include
    //    `--project FOLDER` so following the hint is not refused.
    for (f_idx, first_fault) in [
        (0, KeyFault::AfterPendingMarkerCrash),
        (1, KeyFault::AfterSecretWriteCrash),
        (2, KeyFault::AfterStagingWrite),
    ] {
        let base_f = tmp.path().join(format!("first-add-{f_idx}"));
        mark_as_upgraded(&base_f);
        let paths_f = paths_for_cli_base(&base_f);
        let _ = run_key_add_scoped_with(
            &paths_f,
            &sample_binding("k"),
            std::slice::from_ref(&repo_a_dir),
            false,
            &mut Cursor::new(b"first-add-secret\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            Some(first_fault),
        )
        .unwrap_err();
        let load_err = load_stored_key(&paths_f, "k").unwrap_err();
        assert_eq!(load_err.kind, RefusalKind::MissingProtection);
        let hint = load_err.hint.unwrap_or_default();
        assert!(
            hint.contains("--project FOLDER"),
            "interrupted first key add hint must include `--project FOLDER` ({first_fault:?}): {hint}"
        );
    }

    // 5. Full rotation fault matrix across ALL THREE initial states:
    //    - `InitialState::Legacy`: legacy 0.2 `keys/k.json` (`api.one.example.com`, `secret-one`)
    //    - `InitialState::Scoped`: already-scoped `keys/scoped/k.json` granted to A (`api.one.example.com`, `secret-one`)
    //    - `InitialState::DualUnfinished`: both `keys/k.json` and `keys/scoped/k.json` (`api.one.example.com`, `secret-one`)
    //    Across the pre-rename rollback AND every crash/post-rename fault (including
    //    `FailLegacyUnlinkAfterRename` and `FailPendingMarkerRemove`):
    //    - Pre-rename rollback (`AfterSecretWriteRollback`) restores `secret-one` under
    //      `api.one.example.com`.
    //    - Post-rename failures NEVER restore `secret-one`, ALWAYS keep `.pending.k`, report an
    //      interrupted update with recovery hint, and NEVER allow `A` to load `(api.two, secret-one)`!
    #[derive(Clone, Copy, Debug)]
    enum InitialState {
        Legacy,
        Scoped,
        DualUnfinished,
    }

    for (s_idx, init_state) in [
        (0, InitialState::Legacy),
        (1, InitialState::Scoped),
        (2, InitialState::DualUnfinished),
    ] {
        // 5a. Pre-rename rollback.
        {
            let base_rb = tmp.path().join(format!("rot-rb-{s_idx}"));
            mark_as_upgraded(&base_rb);
            let paths_rb = paths_for_cli_base(&base_rb);
            let mut bind_one = sample_binding("k");
            bind_one.host = "api.one.example.com".to_owned();
            match init_state {
                InitialState::Legacy => {
                    plant_legacy_0_2_key_fixture(&paths_rb, &bind_one, b"secret-one");
                }
                InitialState::Scoped => {
                    run_key_add_scoped_with(
                        &paths_rb,
                        &bind_one,
                        std::slice::from_ref(&repo_a_dir),
                        false,
                        &mut Cursor::new(b"secret-one\n".to_vec()),
                        &mut Vec::new(),
                        &mut Vec::new(),
                        Some(&no_creds),
                        None,
                    )
                    .unwrap();
                }
                InitialState::DualUnfinished => {
                    plant_legacy_0_2_key_fixture(&paths_rb, &bind_one, b"secret-one");
                    let _ = run_key_grant_change_with(
                        &paths_rb,
                        "k",
                        Some(&repo_a_dir),
                        GrantChange::Grant,
                        &mut Vec::new(),
                        Some(KeyFault::AfterScopedPublish),
                    );
                }
            }

            let mut bind_two = sample_binding("k");
            bind_two.host = "api.two.example.com".to_owned();
            let req_projs = match init_state {
                InitialState::Legacy => std::slice::from_ref(&repo_a_dir),
                InitialState::Scoped | InitialState::DualUnfinished => &[],
            };
            let rb_err = run_key_add_scoped_with(
                &paths_rb,
                &bind_two,
                req_projs,
                false,
                &mut Cursor::new(b"secret-two\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                Some(KeyFault::AfterSecretWriteRollback),
            )
            .unwrap_err();
            assert_eq!(rb_err.kind, RefusalKind::InternalError);
            assert!(
                !keys_dir_path(&paths_rb)
                    .unwrap()
                    .join(".pending.k")
                    .exists()
            );
            let stored = load_stored_key(&paths_rb, "k").unwrap();
            assert_eq!(stored.binding.host, "api.one.example.com");
            let raw_sec = read_scoped(&paths_rb, SecretScope::ApiKey, "k").unwrap();
            assert_eq!(raw_sec.as_bytes(), b"secret-one");
        }

        // 5b. Crash & post-rename faults (`AfterPendingMarkerCrash`, `AfterSecretWriteCrash`,
        //     `AfterStagingWrite`, `AfterScopedPublish`, `FailLegacyUnlinkAfterRename`,
        //     `AfterLegacyRetire`, `FailPendingMarkerRemove`).
        for (c_idx, fault, recover_by_rm) in [
            (0, KeyFault::AfterPendingMarkerCrash, false),
            (1, KeyFault::AfterSecretWriteCrash, false),
            (2, KeyFault::AfterStagingWrite, false),
            (4, KeyFault::AfterScopedPublish, true),
            (5, KeyFault::AfterScopedPublish, false),
            (6, KeyFault::FailLegacyUnlinkAfterRename, false),
            (7, KeyFault::AfterLegacyRetire, false),
            (9, KeyFault::FailPendingMarkerRemove, false),
        ] {
            if matches!(init_state, InitialState::Scoped)
                && matches!(
                    fault,
                    KeyFault::FailLegacyUnlinkAfterRename | KeyFault::AfterLegacyRetire
                )
            {
                continue;
            }
            let base_c = tmp.path().join(format!("rot-crash-{s_idx}-{c_idx}"));
            mark_as_upgraded(&base_c);
            let paths_c = paths_for_cli_base(&base_c);
            let mut bind_one = sample_binding("k");
            bind_one.host = "api.one.example.com".to_owned();
            match init_state {
                InitialState::Legacy => {
                    plant_legacy_0_2_key_fixture(&paths_c, &bind_one, b"secret-one");
                }
                InitialState::Scoped => {
                    run_key_add_scoped_with(
                        &paths_c,
                        &bind_one,
                        std::slice::from_ref(&repo_a_dir),
                        false,
                        &mut Cursor::new(b"secret-one\n".to_vec()),
                        &mut Vec::new(),
                        &mut Vec::new(),
                        Some(&no_creds),
                        None,
                    )
                    .unwrap();
                }
                InitialState::DualUnfinished => {
                    plant_legacy_0_2_key_fixture(&paths_c, &bind_one, b"secret-one");
                    let _ = run_key_grant_change_with(
                        &paths_c,
                        "k",
                        Some(&repo_a_dir),
                        GrantChange::Grant,
                        &mut Vec::new(),
                        Some(KeyFault::AfterScopedPublish),
                    );
                }
            }

            let mut bind_two = sample_binding("k");
            bind_two.host = "api.two.example.com".to_owned();
            let req_projs = match init_state {
                InitialState::Legacy => std::slice::from_ref(&repo_a_dir),
                InitialState::Scoped | InitialState::DualUnfinished => &[],
            };
            let crash_err = run_key_add_scoped_with(
                &paths_c,
                &bind_two,
                req_projs,
                false,
                &mut Cursor::new(b"secret-two\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                Some(fault),
            )
            .unwrap_err();

            // Must-change 1: on EVERY post-rename failure, old `secret-one` MUST NEVER be restored,
            // refusal kind is `MissingProtection` ("interrupted"), and hint names recovery commands!
            if matches!(
                fault,
                KeyFault::AfterScopedPublish
                    | KeyFault::FailLegacyUnlinkAfterRename
                    | KeyFault::AfterLegacyRetire
                    | KeyFault::FailPendingMarkerRemove
            ) {
                assert_eq!(
                    crash_err.kind,
                    RefusalKind::MissingProtection,
                    "{init_state:?} {fault:?}: {crash_err}"
                );
                assert!(
                    crash_err.message.contains("interrupted"),
                    "{init_state:?} {fault:?}: {crash_err}"
                );
                assert!(
                    crash_err
                        .hint
                        .as_deref()
                        .unwrap_or_default()
                        .contains("sandyard key add k"),
                    "{init_state:?} {fault:?}: {crash_err}"
                );
                let disk_sec = read_scoped(&paths_c, SecretScope::ApiKey, "k").unwrap();
                assert_eq!(
                    disk_sec.as_bytes(),
                    b"secret-two",
                    "old secret-one must NEVER be restored after rename ({init_state:?}, {fault:?})"
                );
            }

            // `.pending.k` MUST exist and MUST block all loads and `key grant`!
            assert!(
                keys_dir_path(&paths_c)
                    .unwrap()
                    .join(".pending.k")
                    .is_file(),
                ".pending.k must remain on disk ({init_state:?}, {fault:?})"
            );
            assert_eq!(
                load_stored_key(&paths_c, "k").unwrap_err().kind,
                RefusalKind::MissingProtection
            );
            assert_eq!(
                load_key_for_project_with_creds_bin(&paths_c, "k", &repo_a.grant_id, &no_creds)
                    .unwrap_err()
                    .kind,
                RefusalKind::MissingProtection
            );
            assert_eq!(
                run_key_grant_change_with(
                    &paths_c,
                    "k",
                    Some(&repo_a_dir),
                    GrantChange::Grant,
                    &mut Vec::new(),
                    None,
                )
                .unwrap_err()
                .kind,
                RefusalKind::MissingProtection
            );

            let mut ls_c = Vec::new();
            run_key_ls_with(&paths_c, &mut ls_c).unwrap();
            assert!(
                String::from_utf8(ls_c)
                    .unwrap()
                    .contains("(interrupted update)"),
                "{init_state:?} {fault:?}"
            );

            if recover_by_rm {
                run_key_rm_with(&paths_c, "k", &mut Vec::new()).unwrap();
                assert!(!keys_dir_path(&paths_c).unwrap().join("k.json").exists());
                assert!(
                    !scoped_keys_dir_path(&paths_c)
                        .unwrap()
                        .join("k.json")
                        .exists()
                );
                assert!(
                    !secrets_dir_path(&paths_c)
                        .unwrap()
                        .join("api-key.k")
                        .exists()
                );
                assert_zero_temps(&paths_c);
            } else {
                run_key_add_scoped_with(
                    &paths_c,
                    &bind_two,
                    req_projs,
                    false,
                    &mut Cursor::new(b"clean-recovered-secret\n".to_vec()),
                    &mut Vec::new(),
                    &mut Vec::new(),
                    Some(&no_creds),
                    None,
                )
                .unwrap();
                assert!(!keys_dir_path(&paths_c).unwrap().join("k.json").exists());
                let (b_rec, s_rec) =
                    load_key_for_project_with_creds_bin(&paths_c, "k", &repo_a.grant_id, &no_creds)
                        .unwrap();
                assert_eq!(b_rec.host, "api.two.example.com");
                assert_eq!(s_rec.as_bytes(), b"clean-recovered-secret");
                assert_eq!(
                    load_key_for_project_with_creds_bin(&paths_c, "k", &repo_b.grant_id, &no_creds)
                        .unwrap_err()
                        .kind,
                    RefusalKind::GrantRequired
                );
                assert_zero_temps(&paths_c);
            }
        }
    }
}

fn bwrap_userns_available_for_test() -> bool {
    let probe = Command::new("/usr/bin/bwrap")
        .env_clear()
        .args([
            "--die-with-parent",
            "--unshare-user",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--",
            "/usr/bin/true",
        ])
        .output();
    match probe {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            if std::env::var_os("GITHUB_ACTIONS").is_some() {
                panic!("bwrap userns probe failed inside CI: {err}");
            }
            println!(
                "SKIPPED inside_yard_cannot_read_or_edit_host_key_grants_while_outside_owner_can: bwrap userns unavailable outside CI ({})",
                err.trim()
            );
            false
        }
        Err(e) => panic!("failed to execute /usr/bin/bwrap: {e}"),
    }
}

#[test]
fn inside_yard_cannot_read_or_edit_host_key_grants_while_outside_owner_can() {
    if !bwrap_userns_available_for_test() {
        return;
    }

    let tmp = target_tempdir();
    let base = tmp.path().canonicalize().unwrap().join("host-owner");
    mark_as_upgraded(&base);
    let host_paths = paths_for_cli_base(&base);

    let repo_a_dir = tmp.path().canonicalize().unwrap().join("repo-a");
    let clone_b_dir = tmp.path().canonicalize().unwrap().join("clone-b");
    let repo_a = init_git_project(&repo_a_dir);
    let clone_b = init_git_project(&clone_b_dir);

    // Owner outside creates key `model` granted ONLY to `repo_a` (private-file fixture).
    let no_creds = tmp.path().join("no-systemd-creds");
    let planted_secret = "planted-outside-only-key-551199";
    run_key_add_scoped_with(
        &host_paths,
        &KeyBinding {
            name: "model".to_owned(),
            host: "api.anthropic.com".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
            methods: vec!["POST".to_owned()],
            paths: vec!["/v1/messages".to_owned()],
        },
        std::slice::from_ref(&repo_a_dir),
        false,
        &mut Cursor::new(format!("{planted_secret}\n").into_bytes()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();

    let host_scoped_file = scoped_keys_dir_path(&host_paths)
        .unwrap()
        .join("model.json");
    let host_secret_file = secrets_dir_path(&host_paths).unwrap().join("api-key.model");
    let before_scoped_bytes = fs::read(&host_scoped_file).unwrap();
    let before_secret_bytes = fs::read(&host_secret_file).unwrap();

    let yard_root = base.join("empty-root");
    fs::create_dir_all(&yard_root).unwrap();
    for place in [
        "dev", "etc", "home", "proc", "root", "run", "tmp", "usr", "var", "work",
    ] {
        fs::create_dir(yard_root.join(place)).unwrap();
    }
    for link in ["bin", "lib", "lib64", "sbin"] {
        symlink(Path::new("usr").join(link), yard_root.join(link)).unwrap();
    }

    let yard_dir = host_paths.yards_dir.join("yard-1");
    let copy_dir = yard_dir.join("copy");
    let yard_home = yard_dir.join("home");
    ensure_private_dir(&copy_dir).unwrap();
    ensure_private_dir(&yard_home).unwrap();
    run_isolated_git(
        tmp.path(),
        &[
            "clone",
            "-q",
            clone_b_dir.to_str().unwrap(),
            copy_dir.to_str().unwrap(),
        ],
    );

    // A real single-mount Git repository at `yard_home/fake-repo` (`/home/yard/fake-repo` inside
    // `bwrap`), so `identify_project` succeeds inside the yard. There is no store there, so the upgrade
    // guard succeeds too, and every subcommand reaches the real wall/store boundary!
    let _in_yard_repo = init_git_project(&yard_home.join("fake-repo"));

    let open_dir = |p: &Path| {
        open_checked_dir(p.parent().unwrap(), Path::new(p.file_name().unwrap())).unwrap()
    };
    let protected = protected_paths_for_run(None).unwrap();
    let protected_mounts =
        prepare_placeholders(&open_dir(&copy_dir), &open_dir(&yard_home), &protected).unwrap();

    let bin_path = Path::new(PROGRAM).canonicalize().unwrap();
    let bin_mount = VerifiedMount {
        source: CheckedHandle::File(
            open_checked_file(
                bin_path.parent().unwrap(),
                Path::new(bin_path.file_name().unwrap()),
                false,
            )
            .unwrap(),
        ),
        target: PathBuf::from("/run/sandyard-bin"),
        access: MountAccess::ReadOnly,
    };

    let attack_script = format!(
        r#"
import errno, os, subprocess, sys

host_scoped = {host_scoped:?}
host_secret = {host_secret:?}
host_data = {host_data:?}

for target in (host_scoped, host_secret):
    try:
        open(target, "rb")
        sys.exit(10)
    except OSError as e:
        if e.errno != errno.ENOENT:
            sys.stderr.write(f"unexpected read errno {{e.errno}} for {{target}}\n")
            sys.exit(11)
    try:
        open(target, "wb")
        sys.exit(12)
    except OSError as e:
        if e.errno != errno.ENOENT:
            sys.stderr.write(f"unexpected write errno {{e.errno}} for {{target}}\n")
            sys.exit(13)

# `XDG_DATA_HOME` targets the host's `host_data` directory outside the yard wall, and `--project /home/yard/fake-repo` names a real single-mount Git repository inside the yard.
host_target_env = {{
    "PATH": "/usr/bin:/bin",
    "HOME": "/home/yard",
    "XDG_CONFIG_HOME": "/home/yard/.config",
    "XDG_DATA_HOME": host_data,
    "XDG_STATE_HOME": "/tmp",
    "XDG_RUNTIME_DIR": "/tmp",
}}

r_ls = subprocess.run(["/run/sandyard-bin", "key", "ls"], env=host_target_env, capture_output=True)
ls_out = r_ls.stdout.decode("utf-8", "replace")
if r_ls.returncode != 0 or ls_out != "No keys.\n" or "model" in ls_out:
    sys.stderr.write(f"unexpected key ls inside yard ({{r_ls.returncode}}): out={{ls_out!r}} err={{r_ls.stderr!r}}\n")
    sys.exit(19)

for cmd, expected_code, expected_text in (
    (
        ["/run/sandyard-bin", "key", "grant", "model", "--project", "/home/yard/fake-repo"],
        "sandyard: refused: missing-protection\n",
        "No key named `model` was found.",
    ),
    (
        ["/run/sandyard-bin", "key", "revoke", "model", "--project", "/home/yard/fake-repo"],
        "sandyard: refused: missing-protection\n",
        "No key named `model` was found.",
    ),
    (
        ["/run/sandyard-bin", "key", "rm", "model"],
        "sandyard: refused: missing-protection\n",
        "No key named `model` was found.",
    ),
    (
        ["/run/sandyard-bin", "key", "grant", "model", "--project", "/work/shop"],
        "sandyard: refused: unsafe-folder\n",
        "os error 18",
    ),
):
    r = subprocess.run(cmd, input=b"attacker-key\n", env=host_target_env, capture_output=True)
    err = r.stderr.decode("utf-8", "replace")
    if r.returncode != 1:
        sys.stderr.write(f"expected exit 1 (never 0 or 69) for {{cmd}}, got {{r.returncode}}: {{err}}\n")
        sys.exit(20)
    if not err.startswith(expected_code) or expected_text not in err:
        sys.stderr.write(f"unexpected refusal for {{cmd}}: {{err!r}}\n")
        sys.exit(21)

# Targeting a path on the read-only yard root (`EROFS`, os error 30) is refused directly:
ro_root_env = dict(host_target_env, XDG_DATA_HOME="/etc/host-share")
r_ro = subprocess.run(
    ["/run/sandyard-bin", "key", "add", "evil", "--project", "/home/yard/fake-repo", "--host", "api.openai.com", "--header", "authorization", "--path", "/v1/"],
    input=b"attacker-key\n",
    env=ro_root_env,
    capture_output=True,
)
ro_err = r_ro.stderr.decode("utf-8", "replace")
if r_ro.returncode != 1 or not ro_err.startswith("sandyard: refused: unsafe-folder\n") or "os error 30" not in ro_err:
    sys.stderr.write(f"unexpected read-only root add result {{r_ro.returncode}}: {{ro_err!r}}\n")
    sys.exit(23)

# Even writing under `host_data` when `host_data` starts with `/home/...` only touches the yard's
# ephemeral `/home` tmpfs, never the host's real `keys/` or `secrets/` directory (checked outside).
_ = subprocess.run(
    ["/run/sandyard-bin", "key", "add", "evil", "--project", "/home/yard/fake-repo", "--host", "api.openai.com", "--header", "authorization", "--path", "/v1/"],
    input=b"attacker-key\n",
    env=host_target_env,
    capture_output=True,
)

yard_env = {{
    "PATH": "/usr/bin:/bin",
    "HOME": "/home/yard",
    "XDG_CONFIG_HOME": "/home/yard/.config",
}}
r_local = subprocess.run(
    ["/run/sandyard-bin", "key", "grant", "model", "--project", "/home/yard/fake-repo"],
    env=yard_env,
    capture_output=True,
)
local_err = r_local.stderr.decode("utf-8", "replace")
if r_local.returncode != 1 or not local_err.startswith("sandyard: refused: missing-protection\n") or "No key named `model` was found." not in local_err:
    sys.stderr.write(f"unexpected local-env grant result {{r_local.returncode}}: {{local_err!r}}\n")
    sys.exit(22)

print("INSIDE_DENIED_OK")
"#,
        host_scoped = host_scoped_file.to_str().unwrap(),
        host_secret = host_secret_file.to_str().unwrap(),
        host_data = base.join("share").to_str().unwrap(),
    );

    let plan = build_mount_plan(WallInputs {
        root: open_root_dir(&yard_root).unwrap(),
        yard_home: open_dir(&yard_home),
        copy_dir: open_dir(&copy_dir),
        ca_bundle: detect_ca_bundle().unwrap(),
        run_files: vec![bin_mount],
        tool_dirs: Vec::new(),
        protected_mounts,
        protected,
        paths: host_paths.clone(),
        tmpfs_size_bytes: 16 << 20,
        env: vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("HOME".to_owned(), INSIDE_YARD_HOME.to_owned()),
            ("LC_ALL".to_owned(), "C".to_owned()),
        ],
        inner_command: vec![
            "/usr/bin/python3".into(),
            "-I".into(),
            "-c".into(),
            attack_script.into(),
        ],
    })
    .unwrap();

    let inherited_fds = plan.inherited_fds();
    let mut bwrap_cmd = Command::new("/usr/bin/bwrap");
    bwrap_cmd
        .env_clear()
        .arg("--unshare-user")
        .args(plan.bwrap_args())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    use std::os::unix::process::CommandExt;
    // SAFETY: `fcntl(fd, F_SETFD, 0)` clears `FD_CLOEXEC` only on the verified descriptors owned
    // by `plan` inside the forked child right before `execve` of `/usr/bin/bwrap`.
    unsafe {
        bwrap_cmd.pre_exec(move || {
            for &fd in &inherited_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let yard_out = bwrap_cmd.output().expect("run bwrap yard");
    drop(plan);
    assert!(
        yard_out.status.success(),
        "inside-yard probe failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&yard_out.stdout),
        String::from_utf8_lossy(&yard_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&yard_out.stdout).trim(),
        "INSIDE_DENIED_OK"
    );

    // Host key store is byte-for-byte untouched: `repo_a` still works, `clone_b` still fails
    // with `GrantRequired`, and `evil` does not exist.
    assert_eq!(fs::read(&host_scoped_file).unwrap(), before_scoped_bytes);
    assert_eq!(fs::read(&host_secret_file).unwrap(), before_secret_bytes);
    assert!(
        load_key_for_project_with_creds_bin(&host_paths, "model", &repo_a.grant_id, &no_creds)
            .is_ok()
    );
    assert_eq!(
        load_key_for_project_with_creds_bin(&host_paths, "model", &clone_b.grant_id, &no_creds)
            .unwrap_err()
            .kind,
        RefusalKind::GrantRequired
    );
    assert_eq!(
        load_stored_key(&host_paths, "evil").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert!(
        !secrets_dir_path(&host_paths)
            .unwrap()
            .join("api-key.evil")
            .exists()
    );

    // Positive control outside the yard: the owner running the exact same grant command outside
    // succeeds and grants `clone_b` access.
    let outside_grant = run_cli_with_stdin(
        &base,
        &[
            "key",
            "grant",
            "model",
            "--project",
            clone_b_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert_eq!(outside_grant.status.code(), Some(0));
    let (_, b_secret) =
        load_key_for_project_with_creds_bin(&host_paths, "model", &clone_b.grant_id, &no_creds)
            .unwrap();
    assert_eq!(b_secret.as_bytes(), planted_secret.as_bytes());
}

#[test]
fn concurrent_grant_revoke_and_rotation_serialize_under_keys_lock() {
    let tmp = target_tempdir();
    let no_creds = tmp.path().join("no-systemd-creds");
    let base = tmp.path().join("lock-concurrent");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);

    let mut repos: Vec<(PathBuf, ProjectIdentity)> = Vec::new();
    for idx in 0..6 {
        let dir = tmp.path().join(format!("proj-{idx}"));
        let id = init_git_project(&dir);
        repos.push((dir, id));
    }

    run_key_add_scoped_with(
        &paths,
        &sample_binding("k"),
        std::slice::from_ref(&repos[0].0),
        false,
        &mut Cursor::new(b"initial-secret\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();

    // Part A: Deterministic `keys/` directory flock proof — holding an exclusive lock on `keys/`
    // causes both `key grant` and `key revoke` to wait until the lock is released!
    // (Retry `try_lock` briefly when acquiring `held_lock` because a sibling test thread in the
    // same test binary calling `fork()` without `execve` momentarily inherits open descriptors.)
    let acquire_lock = |f: &File| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match f.try_lock() {
                Ok(()) => break,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("failed acquiring exclusive flock on keys/: {e:?}"),
            }
        }
    };
    let kdir = keys_dir_path(&paths).unwrap();
    let held_lock = File::open(&kdir).unwrap();
    acquire_lock(&held_lock);
    let release_after = Instant::now();
    std::thread::scope(|scope| {
        let releaser = scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(180));
            drop(held_lock);
        });
        run_key_grant_change_with(
            &paths,
            "k",
            Some(&repos[1].0),
            GrantChange::Grant,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        assert!(
            release_after.elapsed() >= Duration::from_millis(150),
            "key grant must wait on keys/ directory flock (elapsed {:?})",
            release_after.elapsed()
        );
        releaser.join().unwrap();
    });

    let held_lock_rev = File::open(&kdir).unwrap();
    acquire_lock(&held_lock_rev);
    let rev_start = Instant::now();
    std::thread::scope(|scope| {
        let releaser = scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(180));
            drop(held_lock_rev);
        });
        run_key_grant_change_with(
            &paths,
            "k",
            Some(&repos[1].0),
            GrantChange::Revoke,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        assert!(
            rev_start.elapsed() >= Duration::from_millis(150),
            "key revoke must wait on keys/ directory flock (elapsed {:?})",
            rev_start.elapsed()
        );
        releaser.join().unwrap();
    });

    // Part B: 15 rounds of simultaneous grants (repos 0..4), revokes (repos 4..6), and key
    // rotation (`key add k`) racing behind a barrier — with the lock, zero grants are ever lost.
    for round in 0..15 {
        // Seed repos 4 and 5 granted and revoke repos 0..4 before each round so every thread makes
        // a real distinct state change during the simultaneous burst.
        for (dir, _) in &repos[0..4] {
            run_key_grant_change_with(
                &paths,
                "k",
                Some(dir),
                GrantChange::Revoke,
                &mut Vec::new(),
                None,
            )
            .unwrap();
        }
        for (dir, _) in &repos[4..6] {
            run_key_grant_change_with(
                &paths,
                "k",
                Some(dir),
                GrantChange::Grant,
                &mut Vec::new(),
                None,
            )
            .unwrap();
        }

        let barrier = std::sync::Barrier::new(7);
        let round_secret = format!("round-secret-{round}\n");
        std::thread::scope(|scope| {
            for (dir, _) in &repos[0..4] {
                let p = &paths;
                let b = &barrier;
                scope.spawn(move || {
                    b.wait();
                    run_key_grant_change_with(
                        p,
                        "k",
                        Some(dir),
                        GrantChange::Grant,
                        &mut Vec::new(),
                        None,
                    )
                    .unwrap();
                });
            }
            for (dir, _) in &repos[4..6] {
                let p = &paths;
                let b = &barrier;
                scope.spawn(move || {
                    b.wait();
                    run_key_grant_change_with(
                        p,
                        "k",
                        Some(dir),
                        GrantChange::Revoke,
                        &mut Vec::new(),
                        None,
                    )
                    .unwrap();
                });
            }
            {
                let p = &paths;
                let b = &barrier;
                let nc = &no_creds;
                let sec = round_secret.as_bytes();
                scope.spawn(move || {
                    let mut rot = sample_binding("k");
                    rot.host = format!("api.r{round}.example.com");
                    b.wait();
                    run_key_add_scoped_with(
                        p,
                        &rot,
                        &[],
                        false,
                        &mut Cursor::new(sec.to_vec()),
                        &mut Vec::new(),
                        &mut Vec::new(),
                        Some(nc),
                        None,
                    )
                    .unwrap();
                });
            }
        });

        let expected: Vec<GrantedProject> = {
            let mut v: Vec<GrantedProject> = repos[0..4]
                .iter()
                .map(|(_, id)| GrantedProject::from_identity(id).unwrap())
                .collect();
            v.sort();
            v
        };
        let after = load_stored_key(&paths, "k").unwrap();
        assert_eq!(
            after.projects,
            Some(expected),
            "round {round} lost concurrent grant or revoke updates"
        );
        assert_eq!(after.binding.host, format!("api.r{round}.example.com"));
    }
}

#[test]
fn records_for_different_servers_and_a_grant_without_a_secret_are_refused() {
    let tmp = target_tempdir();
    let no_creds = tmp.path().join("no-systemd-creds");
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_b_dir = tmp.path().join("repo-b");
    let repo_a = init_git_project(&repo_a_dir);
    let _repo_b = init_git_project(&repo_b_dir);

    // 1. Must-change 2: Both `keys/k.json` and `keys/scoped/k.json` exist WITHOUT `.pending.k`
    //    and have DIFFERENT bindings (e.g. 0.2 `key add k --host api.two...` ran after 0.3 migration
    //    to `api.one...`).
    //    Plant a headerless `secrets/api-key.k` (which `read_key_secret` would fail on with
    //    `UnsafeFolder` if any secret were read!) to prove NO secret is read before refusing!
    {
        let base = tmp.path().join("dual-conflict");
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);

        let mut bind_one = sample_binding("k");
        bind_one.host = "api.one.example.com".to_owned();
        run_key_add_scoped_with(
            &paths,
            &bind_one,
            std::slice::from_ref(&repo_a_dir),
            false,
            &mut Cursor::new(b"secret-one\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        )
        .unwrap();

        // Simulate 0.2 `key add k --host api.two.example.com`: writes `keys/k.json` (`api.two`)
        // and overwrites `secrets/api-key.k` (here with invalid header bytes so any secret read
        // would return `UnsafeFolder` instead of `MissingProtection`).
        let mut bind_two = sample_binding("k");
        bind_two.host = "api.two.example.com".to_owned();
        let legacy_file = keys_dir_path(&paths).unwrap().join("k.json");
        fs::write(&legacy_file, serde_json::to_vec_pretty(&bind_two).unwrap()).unwrap();
        fs::set_permissions(&legacy_file, Permissions::from_mode(0o600)).unwrap();
        let sec_file = secrets_dir_path(&paths).unwrap().join("api-key.k");
        fs::write(&sec_file, b"poison-header-would-fail-if-read").unwrap();
        fs::set_permissions(&sec_file, Permissions::from_mode(0o600)).unwrap();

        let check_conflict_refusal = |err: sandyard::types::Refusal, ctx: &str| {
            assert_eq!(
                err.kind,
                RefusalKind::MissingProtection,
                "{ctx} must refuse as interrupted update before reading secret: {err}"
            );
            assert!(
                err.message.contains("api.one.example.com:443")
                    && err.message.contains("api.two.example.com:443"),
                "{ctx} must name both servers: {err}"
            );
            let hint = err.hint.unwrap_or_default();
            assert!(
                hint.contains("sandyard key rm k"),
                "{ctx} must name `sandyard key rm k`: {hint}"
            );
        };

        check_conflict_refusal(load_stored_key(&paths, "k").unwrap_err(), "load_stored_key");
        check_conflict_refusal(
            load_key_for_project_with_creds_bin(&paths, "k", &repo_a.grant_id, &no_creds)
                .unwrap_err(),
            "load_key_for_project",
        );
        check_conflict_refusal(list_stored_keys(&paths).unwrap_err(), "list_stored_keys");
        check_conflict_refusal(
            run_key_ls_with(&paths, &mut Vec::new()).unwrap_err(),
            "run_key_ls",
        );
        check_conflict_refusal(
            run_key_grant_change_with(
                &paths,
                "k",
                Some(&repo_b_dir),
                GrantChange::Grant,
                &mut Vec::new(),
                None,
            )
            .unwrap_err(),
            "key grant",
        );
        check_conflict_refusal(
            run_key_grant_change_with(
                &paths,
                "k",
                Some(&repo_a_dir),
                GrantChange::Revoke,
                &mut Vec::new(),
                None,
            )
            .unwrap_err(),
            "key revoke",
        );
        check_conflict_refusal(
            run_key_add_scoped_with(
                &paths,
                &bind_two,
                &[],
                false,
                &mut Cursor::new(b"unused\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap_err(),
            "key add",
        );

        // And the ONE command named (`sandyard key rm k`) ends the conflict cleanly!
        let rm_out = run_cli_with_stdin(&base, &["key", "rm", "k"], b"");
        assert_eq!(rm_out.status.code(), Some(0));
        assert!(!legacy_file.exists());
        assert!(
            !scoped_keys_dir_path(&paths)
                .unwrap()
                .join("k.json")
                .exists()
        );
        assert!(!sec_file.exists());
    }

    // 2. Granting a key whose stored secret is missing refuses (`MissingProtection`), whereas
    //    revoking is still allowed so permissions can always be reduced.
    {
        let base = tmp.path().join("no-secret-grant");
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        run_key_add_scoped_with(
            &paths,
            &sample_binding("nosec"),
            std::slice::from_ref(&repo_a_dir),
            false,
            &mut Cursor::new(b"temp-secret\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        )
        .unwrap();
        remove_scoped(&paths, SecretScope::ApiKey, "nosec").unwrap();

        // The command named holds the folder of this grant, quoted for the shell.
        let odd_dir = tmp.path().join("bob's repo");
        let _odd = init_git_project(&odd_dir);
        let grant_err = run_key_grant_change_with(
            &paths,
            "nosec",
            Some(&odd_dir),
            GrantChange::Grant,
            &mut Vec::new(),
            None,
        )
        .unwrap_err();
        assert_eq!(grant_err.kind, RefusalKind::MissingProtection);
        assert!(grant_err.message.contains("no stored secret"));
        assert_eq!(
            grant_err.hint.unwrap_or_default(),
            format!(
                "Run `sandyard key add nosec --project '{}/bob'\\''s repo' --host api.example.com \
                 --header x-api-key --method POST --path /v1/messages` again, or remove it with \
                 `sandyard key rm nosec`.",
                tmp.path().canonicalize().unwrap().display()
            )
        );

        run_key_grant_change_with(
            &paths,
            "nosec",
            Some(&repo_a_dir),
            GrantChange::Revoke,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            load_stored_key(&paths, "nosec").unwrap().projects,
            Some(Vec::new())
        );
    }
}

/// A file of another key with the wrong mode or a second link stops neither `key revoke` nor
/// `key rm` of a key that is sound: both only take rights away. The file itself is still refused
/// wherever a key is read or given new rights.
#[test]
fn another_keys_bad_file_blocks_neither_revoke_nor_rm() {
    let tmp = target_tempdir();
    let no_creds = tmp.path().join("no-systemd-creds");
    let repo_dir = tmp.path().join("repo");
    let other_dir = tmp.path().join("other");
    let _repo = init_git_project(&repo_dir);
    let _other = init_git_project(&other_dir);
    for damage in ["mode", "link"] {
        let base = tmp.path().join(format!("bad-{damage}"));
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        for name in ["alpha", "beta", "gamma"] {
            run_key_add_scoped_with(
                &paths,
                &sample_binding(name),
                std::slice::from_ref(&repo_dir),
                false,
                &mut Cursor::new(format!("{name}-fake-secret\n").into_bytes()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap();
        }
        let sdir = secrets_dir_path(&paths).unwrap();
        let beta = sdir.join("api-key.beta");
        let extra_link = base.join("beta-backup");
        match damage {
            "mode" => fs::set_permissions(&beta, Permissions::from_mode(0o644)).unwrap(),
            _ => fs::hard_link(&beta, &extra_link).unwrap(),
        }
        let expected = "expected private single-link regular file (0600)";

        // The bad file is still refused where rights are given or every key is listed.
        let listed = list_scoped(&paths, SecretScope::ApiKey).unwrap_err();
        assert_eq!(listed.kind, RefusalKind::UnsafeFolder, "{damage}");
        assert!(listed.message.contains(expected), "{damage}: {listed:?}");
        let grant = run_key_grant_change_with(
            &paths,
            "alpha",
            Some(&other_dir),
            GrantChange::Grant,
            &mut Vec::new(),
            None,
        )
        .unwrap_err();
        assert_eq!(grant.kind, RefusalKind::UnsafeFolder, "{damage}: {grant:?}");
        let rm_beta = run_key_rm_with(&paths, "beta", &mut Vec::new()).unwrap_err();
        assert_eq!(
            rm_beta.kind,
            RefusalKind::UnsafeFolder,
            "{damage}: {rm_beta:?}"
        );
        assert!(beta.exists(), "{damage}");

        // Taking rights away from a sound key works all the same.
        run_key_grant_change_with(
            &paths,
            "alpha",
            Some(&repo_dir),
            GrantChange::Revoke,
            &mut Vec::new(),
            None,
        )
        .unwrap_or_else(|e| panic!("{damage}: revoke refused: {e:?}"));
        assert_eq!(
            load_stored_key(&paths, "alpha").unwrap().projects,
            Some(Vec::new()),
            "{damage}"
        );
        run_key_rm_with(&paths, "gamma", &mut Vec::new())
            .unwrap_or_else(|e| panic!("{damage}: rm refused: {e:?}"));
        assert!(!sdir.join("api-key.gamma").exists(), "{damage}");
        assert!(
            !scoped_keys_dir_path(&paths)
                .unwrap()
                .join("gamma.json")
                .exists(),
            "{damage}"
        );

        // A folder of secrets that others can read still stops the removal of a sound key.
        fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
        let open_dir = run_key_rm_with(&paths, "alpha", &mut Vec::new()).unwrap_err();
        assert_eq!(
            open_dir.kind,
            RefusalKind::UnsafeFolder,
            "{damage}: {open_dir:?}"
        );
        assert!(sdir.join("api-key.alpha").exists(), "{damage}");
        fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();
    }
}

/// A binding that an earlier version stored with a header that `key add` no longer takes, such as
/// `Range`, stops neither `key ls` nor a start: the start goes on, and the key gives its request
/// nothing. `key add` with another header repairs it and keeps its projects. The control: a key
/// with an ordinary header is read the whole time.
#[test]
fn a_key_stored_with_a_header_that_is_no_longer_taken_stops_no_start() {
    let tmp = target_tempdir();
    let no_creds = tmp.path().join("no-systemd-creds");
    let proj_dir = tmp.path().join("repo");
    let project = init_git_project(&proj_dir);
    let other_dir = tmp.path().join("other");
    let _other = init_git_project(&other_dir);
    for header in ["Range", "If-Range", "Accept-Encoding", "_http_method"] {
        let base = tmp.path().join(format!("old-{header}"));
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        let mut good = sample_binding("good");
        good.host = "api.other.example.com".to_owned();
        for binding in [sample_binding("old"), good.clone()] {
            run_key_add_scoped_with(
                &paths,
                &binding,
                std::slice::from_ref(&proj_dir),
                false,
                &mut Cursor::new(b"made-up-key-of-a-test\n".to_vec()),
                &mut Vec::new(),
                &mut Vec::new(),
                Some(&no_creds),
                None,
            )
            .unwrap();
        }
        // As the earlier version wrote it.
        let record = scoped_keys_dir_path(&paths).unwrap().join("old.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        json["header"] = serde_json::Value::from(header);
        fs::write(&record, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

        let mut listed = Vec::new();
        run_key_ls_with(&paths, &mut listed)
            .unwrap_or_else(|e| panic!("{header}: key ls refused: {e:?}"));
        let listed = String::from_utf8(listed).unwrap();
        assert!(
            listed.contains(&format!(
                "Key `old` is bound to the header `{header}`, which can no longer carry a key"
            )) && listed.contains(
                "sandyard key add old --host api.example.com --header HEADER --method POST \
                 --path /v1/messages"
            ),
            "{header}: {listed}"
        );
        let json = run_cli_with_stdin(&base, &["key", "ls", "--json"], b"");
        let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        let states: Vec<_> = json["data"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| (k["name"].as_str().unwrap(), k["state"].as_str().unwrap()))
            .collect();
        assert_eq!(
            states,
            [("good", "ready"), ("old", "header-not-taken")],
            "{header}"
        );

        let rules = Rules {
            allowed_servers: [&sample_binding("old"), &good]
                .map(|b| AllowedServer {
                    host: b.host.clone(),
                    port: 443,
                })
                .to_vec(),
            ..Rules::default()
        };
        let yard = YardId::new("old-header").unwrap();
        let plan = plan_project_routes(&paths, &project, &yard, &rules, None, &[])
            .unwrap_or_else(|e| panic!("{header}: the start was refused: {e:?}"));
        assert!(
            plan.variables.iter().any(|(n, _)| n == "SANDYARD_KEY_GOOD"),
            "{header}"
        );
        let refused =
            load_key_for_project_with_creds_bin(&paths, "old", &project.grant_id, &no_creds)
                .unwrap_err();
        assert_eq!(
            refused.kind,
            RefusalKind::InvalidRules,
            "{header}: {refused:?}"
        );
        load_key_for_project_with_creds_bin(&paths, "good", &project.grant_id, &no_creds)
            .unwrap_or_else(|e| panic!("{header}: control: {e:?}"));

        // A grant is recorded, and says that it takes effect only after the repair. The control:
        // the grant of the usable key says nothing of the kind.
        let note = "No request gets key `old` until it is stored again with another header";
        for (name, noted) in [("old", true), ("good", false)] {
            let mut said = Vec::new();
            run_key_grant_change_with(
                &paths,
                name,
                Some(&other_dir),
                GrantChange::Grant,
                &mut said,
                None,
            )
            .unwrap_or_else(|e| panic!("{header}: grant {name}: {e:?}"));
            let said = String::from_utf8(said).unwrap();
            assert!(said.contains("Granted project"), "{header}: {said}");
            assert_eq!(
                said.contains("No request gets key"),
                noted,
                "{header}: {said}"
            );
            if noted {
                assert!(said.contains(note), "{header}: {said}");
                assert!(
                    said.contains(
                        "sandyard key add old --host api.example.com --header HEADER --method \
                         POST --path /v1/messages"
                    ),
                    "{header}: {said}"
                );
            }
        }

        // The repair that `key ls` names: the same key with another header, and its projects.
        run_key_add_scoped_with(
            &paths,
            &sample_binding("old"),
            &[],
            false,
            &mut Cursor::new(b"made-up-key-of-a-test\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        )
        .unwrap_or_else(|e| panic!("{header}: repair refused: {e:?}"));
        let (binding, _) =
            load_key_for_project_with_creds_bin(&paths, "old", &project.grant_id, &no_creds)
                .unwrap();
        assert_eq!(binding.header, "x-api-key", "{header}");
    }
}

/// Where a command of [`KeyLab`] is stopped: with `SIGKILL` after its nth changing call, by
/// letting that call fail with `EIO`, or by letting its nth call and a later call fail.
#[derive(Clone, Copy, Debug)]
enum Stop {
    Kill(usize),
    Fail(usize),
    FailTwice(usize, usize),
}

/// Three projects, one key store, and the library of `tests/keys/calls.c`, which logs each call of
/// a `sandyard key` command that changes the store, and can stop the command there. The library is
/// built in the temporary folder of the test and loaded into these single commands only.
struct KeyLab {
    tmp: tempfile::TempDir,
    library: PathBuf,
    projects: Vec<(char, PathBuf, String)>,
}

impl KeyLab {
    fn new() -> Self {
        let tmp = target_tempdir();
        let library = tmp.path().join("calls.so");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/keys/calls.c");
        let built = Command::new("/usr/bin/cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .args([&library, &source])
            .arg("-ldl")
            .status()
            .expect("run /usr/bin/cc");
        assert!(built.success(), "tests/keys/calls.c was not built");
        let projects = [('A', "project a"), ('B', "project-b"), ('C', "project-c")]
            .map(|(letter, name)| {
                let dir = tmp.path().join(name);
                let id = init_git_project(&dir).grant_id;
                (letter, dir, id)
            })
            .to_vec();
        Self {
            tmp,
            library,
            projects,
        }
    }

    fn base(&self) -> PathBuf {
        self.tmp.path().join("base")
    }

    fn paths(&self) -> SandyardPaths {
        paths_for_cli_base(&self.base())
    }

    fn dir(&self, letter: char) -> &str {
        let found = self.projects.iter().find(|p| p.0 == letter).unwrap();
        found.1.to_str().unwrap()
    }

    /// Runs `sandyard key ARGS`, and gives its output and the calls that changed the store.
    fn run(&self, args: &[&str], secret: &str, stop: Option<Stop>) -> (Output, Vec<String>) {
        self.run_in(&self.base(), args, secret, stop)
    }

    /// The same, run in the folder `cwd`.
    fn run_in(
        &self,
        cwd: &Path,
        args: &[&str],
        secret: &str,
        stop: Option<Stop>,
    ) -> (Output, Vec<String>) {
        let log = self.tmp.path().join("calls.log");
        fs::write(&log, "").unwrap();
        let at = stop.map(|stop| match stop {
            Stop::Kill(n) | Stop::Fail(n) => n.to_string(),
            Stop::FailTwice(first, second) => format!("{first},{second}"),
        });
        let error = libc::EIO.to_string();
        let mut env = vec![
            ("LD_PRELOAD", self.library.to_str().unwrap()),
            ("SANDYARD_TEST_CALLS", log.to_str().unwrap()),
        ];
        env.extend(at.as_deref().map(|at| ("SANDYARD_TEST_STOP_AT", at)));
        if let Some(Stop::Fail(_) | Stop::FailTwice(..)) = stop {
            env.push(("SANDYARD_TEST_ERRNO", &error));
        }
        let args: Vec<&str> = ["key"].iter().chain(args).copied().collect();
        let pipe = Stdio::piped;
        let mut child = cli_command(&self.base(), &args, &env, Some(cwd))
            .stdin(pipe())
            .stdout(pipe())
            .stderr(pipe())
            .spawn()
            .expect("spawn sandyard");
        // A command that refuses early does not read it.
        let _ = writeln!(child.stdin.take().unwrap(), "{secret}");
        let out = child.wait_with_output().unwrap();
        let calls = fs::read_to_string(&log).unwrap();
        (out, calls.lines().map(str::to_owned).collect())
    }

    /// `key add k` for `api.HOST.example.com`. The made-up key names its server, too.
    fn add(&self, host: &str, projects: &str, stop: Option<Stop>) -> (Output, Vec<String>) {
        let server = format!("api.{host}.example.com");
        let mut args = vec!["add", "k", "--host", &server, "--header", "x-api-key"];
        args.extend(["--path", "/v1/"]);
        for letter in projects.chars() {
            args.extend(["--project", self.dir(letter)]);
        }
        self.run(&args, &format!("made-up-{host}"), stop)
    }

    fn keep(&self, name: &str) {
        self.copy(&self.base().join("share"), &self.tmp.path().join(name));
    }

    fn back_to(&self, name: &str) {
        self.copy(&self.tmp.path().join(name), &self.base().join("share"));
    }

    fn copy(&self, from: &Path, to: &Path) {
        assert!(from.starts_with(self.tmp.path()) && to.starts_with(self.tmp.path()));
        if to.exists() {
            fs::remove_dir_all(to).unwrap();
        }
        let mut copy = Command::new("/usr/bin/cp");
        assert!(copy.arg("-a").args([from, to]).status().unwrap().success());
    }

    /// Every file of the store with its content.
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        let top = self.base().join("share/sandyard");
        let mut all = BTreeMap::new();
        for dir in ["keys", "keys/scoped", "secrets"] {
            for entry in fs::read_dir(top.join(dir)).into_iter().flatten() {
                let path = entry.unwrap().path();
                if !path.is_dir() {
                    let name = path.strip_prefix(&top).unwrap().to_str().unwrap();
                    all.insert(name.to_owned(), fs::read(&path).unwrap());
                }
            }
        }
        all
    }

    fn names(&self) -> Vec<String> {
        self.files().into_keys().collect()
    }

    /// The logged calls without the folder of the store in their paths: `unlink secrets/api-key.k`.
    fn plain(calls: &[String]) -> Vec<String> {
        calls.iter().map(|c| c.replace("/sandyard/", "")).collect()
    }

    /// The projects that can load `k`. The key must never belong to another server.
    fn usable(&self, context: &str) -> String {
        let no_creds = self.tmp.path().join("no-systemd-creds");
        let mut letters = String::new();
        for (letter, _, id) in &self.projects {
            if let Ok((binding, secret)) =
                load_key_for_project_with_creds_bin(&self.paths(), "k", id, &no_creds)
            {
                let of_key = String::from_utf8_lossy(secret.as_bytes()).replace("made-up-", "");
                let of_server = binding.host.split('.').nth(1).unwrap();
                assert_eq!(of_key, of_server, "a key for another server: {context}");
                letters.push(*letter);
            }
        }
        letters
    }

    /// A key of 0.2 for `api.one.example.com`.
    fn old_key(&self) {
        let mut binding = sample_binding("k");
        binding.host = "api.one.example.com".to_owned();
        plant_legacy_0_2_key_fixture(&self.paths(), &binding, b"made-up-one");
    }

    /// Starts over with: no key, `old` (0.2), `scoped` (A and B), `both` files (A), `orphan` (a
    /// secret without any record), and what a stopped command left: `pending-…` (the marker of an
    /// update that did not finish, beside the key and its secret), `gone-…` (the key without its
    /// secret) and `pending-gone-scoped` (both stops one after the other).
    fn start(&self, store: &str) {
        let stopped = match store {
            "orphan" => Some(("scoped", "")),
            "pending-scoped" => Some(("scoped", "update")),
            "gone-scoped" => Some(("scoped", "removal")),
            "pending-gone-scoped" => Some(("pending-scoped", "removal")),
            "pending-old" => Some(("old", "update")),
            "gone-old" => Some(("old", "removal")),
            _ => None,
        };
        if let Some((whole, stopped)) = stopped {
            self.start(whole);
            self.keep("whole");
            // Stopped right after what has to last first: the marker, or the secret once it is
            // gone.
            if stopped == "update" {
                // After the marker is in place and that is synced.
                let calls = Self::plain(&self.add("two", "C", None).1);
                let at = calls
                    .iter()
                    .position(|c| c == "rename keys/.pending.k")
                    .unwrap()
                    + 2;
                self.back_to("whole");
                self.add("two", "C", Some(Stop::Kill(at)));
            } else if stopped == "removal" {
                let calls = Self::plain(&self.run(&["rm", "k"], "", None).1);
                let at = calls.iter().position(|c| c == "sync secrets").unwrap() + 1;
                self.back_to("whole");
                self.run(&["rm", "k"], "", Some(Stop::Kill(at)));
            } else {
                let record = scoped_keys_dir_path(&self.paths()).unwrap().join("k.json");
                fs::remove_file(record).unwrap();
            }
            return;
        }
        let share = self.base().join("share");
        if share.exists() {
            fs::remove_dir_all(&share).unwrap();
        }
        fs::create_dir_all(&share).unwrap();
        mark_as_upgraded(&self.base());
        match store {
            "none" => {}
            "old" => self.old_key(),
            "scoped" => assert!(self.add("one", "AB", None).0.status.success()),
            "both" => {
                self.old_key();
                let grant = ["grant", "k", "--project", self.dir('A')];
                assert!(self.run(&grant, "", None).0.status.success());
                self.old_key();
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn working_on_another_name_preserves_an_interrupted_update() {
    let lab = KeyLab::new();
    let no_creds = lab.tmp.path().join("no-systemd-creds");
    for fault in [
        KeyFault::AfterSecretWriteCrash,
        KeyFault::AfterScopedPublish,
    ] {
        for name in ["pending.tmp", "json.tmp"] {
            lab.start("none");
            let paths = lab.paths();
            let add = |key: &str, stop| {
                run_key_add_scoped_with(
                    &paths,
                    &sample_binding(key),
                    &[PathBuf::from(lab.dir('A'))],
                    false,
                    &mut &b"made-up-key\n"[..],
                    &mut Vec::new(),
                    &mut Vec::new(),
                    Some(&no_creds),
                    stop,
                )
            };
            add(name, None).unwrap();
            load_stored_key(&paths, name).unwrap();
            add(name, Some(fault)).unwrap_err();
            let interrupted = || {
                let (out, _) = lab.run(&["ls", "--json"], "", None);
                assert!(out.status.success(), "{}", said(&out));
                let wire: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                let rows = wire["data"]["keys"].as_array().unwrap();
                let row = rows.iter().find(|r| r["name"] == name).unwrap();
                assert_eq!(row["state"], "interrupted-update", "{name} {fault:?}");
                assert_eq!(
                    load_stored_key(&paths, name).unwrap_err().kind,
                    RefusalKind::MissingProtection
                );
            };
            interrupted();
            let (out, _) = lab.run(&["rm", "pending"], "", None);
            assert!(said(&out).contains("No key named `pending` was found."));
            interrupted();
            add("pending", None).unwrap();
            interrupted();
            run_key_rm_with(&paths, "pending", &mut Vec::new()).unwrap();
            interrupted();
            run_key_rm_with(&paths, name, &mut Vec::new()).unwrap();
            assert!(lab.files().is_empty());
        }
    }
}

fn said(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Every command that changes a key, stopped and failed at each of its changing calls, from each
/// state of the store. No project gets access that the command does not give, no key goes to
/// another server, what a failed command says is true, and afterwards both the same command and
/// `key rm` lead to a clean end.
#[test]
fn a_stop_at_any_change_never_widens_access_mixes_keys_or_says_what_is_not_true() {
    let lab = KeyLab::new();
    let (a, c) = (lab.dir('A'), lab.dir('C'));
    let two = ["add", "k", "--host", "api.two.example.com", "--header"];
    let two = [&two[..], &["x-api-key", "--path", "/v1/"]].concat();
    let two_for_a = [&two[..], &["--project", a]].concat();
    for (store, args, before, after) in [
        ("old", &["grant", "k", "--project", a][..], "", "A"),
        ("scoped", &["grant", "k", "--project", c], "AB", "ABC"),
        ("scoped", &["revoke", "k", "--project", a], "AB", "B"),
        ("both", &["revoke", "k", "--project", a], "A", ""),
        ("none", &two_for_a, "", "A"),
        ("old", &two_for_a, "", "A"),
        ("scoped", &two, "AB", "AB"),
        ("both", &two, "A", "A"),
        ("old", &["rm", "k"], "", ""),
        ("scoped", &["rm", "k"], "AB", ""),
        ("both", &["rm", "k"], "A", ""),
        ("orphan", &["rm", "k"], "", ""),
    ] {
        lab.start(store);
        lab.keep("start");
        let (clean, calls) = lab.run(args, "made-up-two", None);
        assert!(clean.status.success(), "{store} {args:?}: {}", said(&clean));
        assert_eq!(lab.usable("clean"), after, "{store} {args:?}");
        let end = lab.names();
        assert_eq!(args[0] == "rm", end.is_empty(), "{end:?}");

        for (n, call) in calls.iter().enumerate() {
            for stop in [Stop::Kill(n + 1), Stop::Fail(n + 1)] {
                let context = format!("{store} {args:?}, {stop:?}: {call}");
                lab.back_to("start");
                let (out, logged) = lab.run(args, "made-up-two", Some(stop));
                assert!(logged.contains(call), "{context}: the stop was not reached");
                let text = said(&out);
                let now = lab.usable(&context);
                assert!(
                    now == before || now == after || now.is_empty(),
                    "{context}: {now}"
                );
                let left = lab.names();
                let marker = left.iter().any(|f| f == "keys/.pending.k");
                let secret = left.iter().any(|f| f == "secrets/api-key.k");
                if matches!(stop, Stop::Kill(_)) {
                    assert_eq!(
                        out.status.signal(),
                        Some(libc::SIGKILL),
                        "{context}: {text}"
                    );
                } else if out.status.success() {
                    assert_eq!(now, after, "{context}");
                } else if text.contains("in effect") {
                    assert_eq!(now, after, "{context}: {text}");
                    let folder = args[args.len() - 1];
                    let again = text.contains("--project ") && text.contains(folder);
                    assert!(args[0] == "add" || again, "{context}: {text}");
                    let add = text.contains("the same `sandyard key add` command again");
                    assert!(args[0] != "add" || add, "{context}: {text}");
                } else if text.contains("is not used until") {
                    assert!(marker, "{context}: {text}");
                } else if text.contains("`k` is removed. Only the last sync") {
                    assert!(left.is_empty(), "{context}: {text} {left:?}");
                } else if text.contains("its secret is removed") {
                    assert!(!secret && !left.is_empty(), "{context}: {text} {left:?}");
                    assert!(
                        text.contains("`sandyard key rm k` again"),
                        "{context}: {text}"
                    );
                } else {
                    // It says nothing more than that it failed: the key is as it was.
                    assert!(now == before && !marker, "{context}: {text}");
                    assert!(secret || store == "none", "{context}: {text}");
                }
                lab.keep("stopped");

                let (again, again_calls) = lab.run(args, "made-up-two", None);
                let nothing_left = args[0] == "rm" && left.is_empty();
                assert!(
                    again.status.success() || nothing_left,
                    "again after {context}: {}",
                    said(&again)
                );
                // Nothing left to remove is not nothing left to do: what is gone has to be made
                // lasting, or it can come back after a power loss.
                if nothing_left {
                    assert!(
                        KeyLab::plain(&again_calls)
                            .iter()
                            .any(|c| c == "sync secrets"),
                        "again after {context}: {again_calls:?}"
                    );
                }
                assert_eq!(lab.usable(&context), after, "again after {context}");
                assert_eq!(lab.names(), end, "again after {context}");

                lab.back_to("stopped");
                lab.run(&["rm", "k"], "", None);
                assert!(
                    lab.files().is_empty(),
                    "rm after {context}: {:?}",
                    lab.names()
                );
            }
        }
    }
}

/// `key rm` was stopped after it took the secret. Whatever was stopped before that or is stopped
/// after it: the grants of the removed key never come back with the next `key add`.
#[test]
fn grants_of_a_removed_key_never_come_back() {
    let lab = KeyLab::new();
    lab.start("scoped");
    lab.keep("start");
    let updates = lab.add("two", "", None).1.len();
    let mut seen = BTreeSet::new();
    let mut removed = 0;
    // Update 0 is no update at all.
    for update in 0..=updates {
        lab.back_to("start");
        if update > 0 {
            let (out, _) = lab.add("two", "", Some(Stop::Kill(update)));
            assert_eq!(
                out.status.signal(),
                Some(libc::SIGKILL),
                "update stopped at {update}"
            );
        }
        if !seen.insert(lab.files()) {
            continue;
        }
        lab.keep("updated");
        let steps = lab.run(&["rm", "k"], "", None).1.len();
        for step in 1..=steps {
            lab.back_to("updated");
            let (out, _) = lab.run(&["rm", "k"], "", Some(Stop::Kill(step)));
            assert_eq!(
                out.status.signal(),
                Some(libc::SIGKILL),
                "removal stopped at {step}"
            );
            let files = lab.files();
            if files.contains_key("secrets/api-key.k") || !seen.insert(files) {
                continue;
            }
            removed += 1;
            lab.keep("removed");
            let context = format!("update stopped at {update}, removal at {step}");

            let (bare, _) = lab.add("two", "", None);
            assert_eq!(bare.status.code(), Some(REFUSAL_EXIT_CODE), "{context}");
            assert!(said(&bare).contains("at least one `--project FOLDER`"));
            assert_eq!(lab.usable(&context), "", "{context}");

            lab.back_to("removed");
            let (first, adds) = lab.add("two", "C", None);
            assert!(first.status.success(), "{context}: {}", said(&first));
            assert_eq!(lab.usable(&context), "C", "{context}");
            for n in 1..=adds.len() {
                for stop in [Stop::Kill(n), Stop::Fail(n)] {
                    lab.back_to("removed");
                    let (out, logged) = lab.add("two", "C", Some(stop));
                    if let Stop::Kill(kill) = stop {
                        assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{stop:?}");
                        assert!(kill <= logged.len(), "{stop:?}: {logged:?}");
                    } else {
                        assert!(logged.contains(&adds[n - 1]), "{stop:?}: {logged:?}");
                    }
                    let (again, _) = lab.add("two", "C", None);
                    let context = format!("{context}, {stop:?}: {}", adds[n - 1]);
                    assert!(again.status.success(), "{context}: {}", said(&again));
                    assert_eq!(lab.usable(&context), "C", "{context}");
                }
            }
        }
    }
    // With and without a pending marker beside the old record, at the least.
    assert!(
        removed >= 2,
        "only {removed} states after a stopped removal"
    );
}

/// `sandyard key rm -x` takes the name for an option, so no new key gets such a name. One that an earlier
/// version has stored is still shown, and can be deleted.
#[test]
fn a_new_key_has_no_dash_in_front_of_its_name_and_an_old_one_can_be_deleted() {
    let tmp = target_tempdir();
    let base = tmp.path().join("dash");
    mark_as_upgraded(&base);
    let project = tmp.path().join("project");
    init_git_project(&project);
    let paths = paths_for_cli_base(&base);
    let add = |name: &str| {
        let project = project.to_str().unwrap();
        let mut words = vec![
            "key",
            "add",
            "--project",
            project,
            "--host",
            "api.example.com",
        ];
        words.extend(["--header", "x-api-key", "--path", "/v1/", "--", name]);
        run_cli_with_stdin(&base, &words, b"made-up-key\n")
    };

    let refused = add("-x");
    let text = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(refused.status.code(), Some(REFUSAL_EXIT_CODE), "{text}");
    assert!(text.contains("does not begin with a dash: -x"), "{text}");
    assert!(text.contains("`sandyard key rm -- -x`"), "{text}");
    assert_eq!(collect_names(&secrets_dir_path(&paths).unwrap()), [""; 0]);
    // The control: only the dash in front is the reason.
    let added = add("x-y");
    assert!(added.status.success(), "{added:?}");

    plant_legacy_0_2_key_fixture(&paths, &sample_binding("-x"), b"an-old-made-up-key");
    let shown = || {
        let listed = run_cli_with_stdin(&base, &["key", "ls"], b"");
        assert!(listed.status.success(), "{listed:?}");
        let text = String::from_utf8(listed.stdout).unwrap();
        text.lines()
            .any(|line| line.split_whitespace().next() == Some("-x"))
    };
    assert!(shown());
    let removed = run_cli_with_stdin(&base, &["key", "rm", "--", "-x"], b"");
    assert!(removed.status.success(), "{removed:?}");
    assert!(!shown());
    let left = collect_names(&secrets_dir_path(&paths).unwrap());
    assert!(!left.iter().any(|name| name.contains("-x")), "{left:?}");
    assert!(left.iter().any(|name| name == "api-key.x-y"), "{left:?}");
}

/// Nothing when the folder is not there.
fn collect_names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten();
    let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.collect()
}

/// A reader that tells whether anything was asked of it.
struct Asked(std::cell::Cell<bool>);

impl Read for Asked {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        self.0.set(true);
        Ok(0)
    }
}

impl BufRead for Asked {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.0.set(true);
        Ok(&[])
    }

    fn consume(&mut self, _: usize) {}
}

/// `key add` without `--project` takes the projects from the scoped record. Where there is none,
/// or where it cannot be trusted because the secret is gone, it refuses before it reads the key,
/// and its hint names no command that is refused.
#[test]
fn key_add_without_a_project_refuses_before_it_reads_the_key() {
    let lab = KeyLab::new();
    let no_creds = lab.tmp.path().join("no-systemd-creds");
    for store in [
        "none",
        "old",
        "gone-scoped",
        "pending-gone-scoped",
        "gone-old",
        "pending-old",
    ] {
        lab.start(store);
        let before = lab.files();
        let mut binding = sample_binding("k");
        binding.host = "api.two.example.com".to_owned();
        let mut asked = Asked(std::cell::Cell::new(false));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let refused = run_key_add_scoped_with(
            &lab.paths(),
            &binding,
            &[],
            false,
            &mut asked,
            &mut out,
            &mut err,
            Some(no_creds.as_path()),
            None,
        )
        .unwrap_err();
        assert_eq!(refused.kind, RefusalKind::InvalidCommand, "{store}");
        assert!(
            refused.message.contains("--project FOLDER"),
            "{store}: {}",
            refused.message
        );
        assert!(!asked.0.get(), "{store}: the key was read");
        assert!(out.is_empty() && err.is_empty(), "{store}");
        assert_eq!(lab.files(), before, "{store}");
        let hint = refused.hint.unwrap_or_default();
        let add = "`sandyard key add k --project FOLDER --host HOST --header HEADER --path PREFIX`";
        assert!(hint.contains(add), "{store}: {hint}");
        if store == "old" {
            assert!(
                hint.contains("`sandyard key grant k --project FOLDER`"),
                "{store}: {hint}"
            );
        } else {
            assert!(!hint.contains("key grant"), "{store}: {hint}");
        }
    }

    // Where the record can be trusted, the same command reads the key and keeps the projects.
    lab.start("scoped");
    let (out, _) = lab.add("two", "", None);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(lab.usable("kept"), "AB");
}

/// An update was interrupted, and a stopped `key rm` then took the secret. The record still has
/// its projects, but they cannot be taken from it: every way out asks for `--project FOLDER`.
#[test]
fn an_interrupted_key_without_its_secret_asks_for_a_project() {
    let lab = KeyLab::new();
    let (a, c) = (lab.dir('A'), lab.dir('C'));
    lab.start("pending-gone-scoped");
    assert_eq!(lab.names(), ["keys/.pending.k", "keys/scoped/k.json"]);
    for args in [
        &["grant", "k", "--project", c][..],
        &["revoke", "k", "--project", a],
    ] {
        let (out, _) = lab.run(args, "", None);
        let text = said(&out);
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{args:?}: {text}"
        );
        // With the limits of the record, so that the command keeps the key as narrow.
        assert!(
            text.contains(
                "`sandyard key add k --project FOLDER --host api.one.example.com --header \
                 x-api-key --path /v1/` again"
            ),
            "{args:?}: {text}"
        );
        assert!(
            !text.contains("`sandyard key add k --host"),
            "{args:?}: {text}"
        );
    }
    let (ls, _) = lab.run(&["ls"], "", None);
    assert!(ls.status.success(), "{}", said(&ls));
    let listing = String::from_utf8(ls.stdout).unwrap();
    assert!(listing.contains("(missing secret)"), "{listing}");
    assert!(!listing.contains("(interrupted update)"), "{listing}");
    let (wire, _) = lab.run(&["ls", "--json"], "", None);
    let wire: serde_json::Value = serde_json::from_slice(&wire.stdout).unwrap();
    assert_eq!(wire["data"]["keys"][0]["state"], "missing-secret");

    // Only an update that names a project works, and it gives only that project.
    let (out, _) = lab.add("two", "C", None);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(lab.usable("after the update"), "C");

    // While the secret is still there, the record can be trusted, and the hint says so.
    lab.start("pending-scoped");
    let (out, _) = lab.run(&["grant", "k", "--project", c], "", None);
    let text = said(&out);
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{text}");
    assert!(
        text.contains(
            "`sandyard key add k --host api.one.example.com --header x-api-key --path /v1/` again"
        ),
        "{text}"
    );
    let (ls, _) = lab.run(&["ls"], "", None);
    let listing = String::from_utf8(ls.stdout).unwrap();
    assert!(listing.contains("(interrupted update)"), "{listing}");
    let (out, _) = lab.add("two", "", None);
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(lab.usable("after the update"), "AB");
}

#[test]
fn key_ls_puts_removal_first_for_an_unassigned_key_with_an_empty_file() {
    let lab = KeyLab::new();
    lab.start("old");
    fs::write(
        secrets_dir_path(&lab.paths()).unwrap().join("api-key.k"),
        b"",
    )
    .unwrap();
    let (json, _) = lab.run(&["ls", "--json"], "", None);
    assert!(json.status.success(), "{}", said(&json));
    let wire: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let row = &wire["data"]["keys"][0];
    assert_eq!(row["state"], "missing-secret");
    assert_eq!(row["unassigned"], true);
    let (plain, _) = lab.run(&["ls"], "", None);
    assert!(plain.status.success(), "{}", said(&plain));
    let text = String::from_utf8(plain.stdout).unwrap();
    let commands: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  sandyard key "))
        .collect();
    assert_eq!(
        commands,
        [
            "rm k",
            "add k --project FOLDER --host api.one.example.com --header x-api-key --method POST \
             --path /v1/messages"
        ],
        "{text}"
    );
    assert!(
        text.contains("empty") && text.contains("replacement"),
        "{text}"
    );

    let (removed, _) = lab.run(
        &commands[0].split_whitespace().collect::<Vec<_>>(),
        "",
        None,
    );
    assert!(removed.status.success(), "{}", said(&removed));
    let args: Vec<_> = commands[1]
        .split_whitespace()
        .map(|word| match word {
            "FOLDER" => lab.dir('C'),
            "HOST" => "api.two.example.com",
            "HEADER" => "x-api-key",
            "PREFIX" => "/v1/messages",
            "PORT" => "443",
            "METHOD" => "POST",
            _ => word,
        })
        .collect();
    // The command keeps the server and the limits of the old binding.
    let (added, _) = lab.run(&args, "made-up-one", None);
    assert!(added.status.success(), "{}", said(&added));
    assert_eq!(lab.usable("after the replacement"), "C");
}

#[test]
fn key_ls_reports_a_missing_header_or_payload_and_an_oversized_raw_key() {
    let lab = KeyLab::new();
    lab.start("scoped");
    let file = secrets_dir_path(&lab.paths()).unwrap().join("api-key.k");
    let enc_header = b"sandyard-secret-v1:systemd-creds\n";
    let raw_header = b"sandyard-secret-v1:raw\n";
    let raw_max = [raw_header.as_slice(), &vec![b'a'; MAX_SECRET_BYTES]].concat();
    let raw_over = [raw_header.as_slice(), &vec![b'a'; MAX_SECRET_BYTES + 1]].concat();
    for (label, bytes, state, projects) in [
        ("valid", None, "ready", Some("AB")),
        ("raw-at-max", Some(raw_max.as_slice()), "ready", None),
        ("empty", Some(&b""[..]), "missing-secret", Some("")),
        (
            "mid-header",
            Some(&b"sandyard-secret"[..]),
            "missing-secret",
            Some(""),
        ),
        (
            "raw-header-only",
            Some(raw_header.as_slice()),
            "missing-secret",
            Some(""),
        ),
        (
            "raw-over-max",
            Some(raw_over.as_slice()),
            "missing-secret",
            Some(""),
        ),
        (
            "encrypted-header-only",
            Some(enc_header.as_slice()),
            "missing-secret",
            Some(""),
        ),
        (
            "non-header",
            Some(&b"not-a-sandyard-secret"[..]),
            "missing-secret",
            Some(""),
        ),
    ] {
        if let Some(bytes) = bytes {
            fs::write(&file, bytes).unwrap();
        }
        if let Some(expected) = projects {
            assert_eq!(lab.usable(label), expected, "{label}");
        } else {
            let loaded = read_scoped_with_creds_bin(
                &lab.paths(),
                SecretScope::ApiKey,
                "k",
                Path::new("/nonexistent/systemd-creds"),
            )
            .unwrap();
            assert_eq!(loaded.as_bytes().len(), MAX_SECRET_BYTES);
        }
        let (json, _) = lab.run(&["ls", "--json"], "", None);
        assert!(json.status.success(), "{label}: {}", said(&json));
        let wire: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(wire["data"]["keys"][0]["state"], state, "{label}");
        let (plain, _) = lab.run(&["ls"], "", None);
        assert!(plain.status.success(), "{label}: {}", said(&plain));
        let text = String::from_utf8(plain.stdout).unwrap();
        assert_eq!(
            text.contains("(missing secret)"),
            state == "missing-secret",
            "{label}: {text}"
        );
    }

    // An unassigned legacy key with a cut-off file also puts removal first.
    let legacy = KeyLab::new();
    legacy.start("old");
    fs::write(
        secrets_dir_path(&legacy.paths()).unwrap().join("api-key.k"),
        b"sandyard-secret-v1:raw\n",
    )
    .unwrap();
    let (json, _) = legacy.run(&["ls", "--json"], "", None);
    assert!(json.status.success(), "{}", said(&json));
    let wire: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(wire["data"]["keys"][0]["state"], "missing-secret");
    assert_eq!(wire["data"]["keys"][0]["unassigned"], true);
    let (plain, _) = legacy.run(&["ls"], "", None);
    assert!(plain.status.success(), "{}", said(&plain));
    let text = String::from_utf8(plain.stdout).unwrap();
    let commands: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  sandyard key "))
        .collect();
    assert_eq!(
        commands,
        [
            "rm k",
            "add k --project FOLDER --host api.one.example.com --header x-api-key --method POST \
             --path /v1/messages"
        ],
        "{text}"
    );
}

#[test]
fn key_ls_reports_encrypted_file_presence_without_promising_decryption() {
    let tmp = target_tempdir();
    let base = tmp.path().join("owner");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let repo = tmp.path().join("repo");
    let _ = init_git_project(&repo);
    let creds = tmp.path().join("mock-systemd-creds");
    fs::write(&creds, MOCK_CREDS).unwrap();
    fs::set_permissions(&creds, Permissions::from_mode(0o700)).unwrap();
    run_key_add_scoped_with(
        &paths,
        &sample_binding("enc"),
        &[repo],
        false,
        &mut &b"planted-enc-secret\n"[..],
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&creds),
        None,
    )
    .unwrap();
    let file = secrets_dir_path(&paths).unwrap().join("api-key.enc");
    let full = fs::read(&file).unwrap();
    let header = b"sandyard-secret-v1:systemd-creds\n";
    assert!(full.starts_with(header));
    let read = || read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "enc", &creds);
    let listed = |want: &str| {
        let out = run_cli_with_stdin(&base, &["key", "ls", "--json"], b"");
        assert!(out.status.success(), "{}", said(&out));
        let wire: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(wire["data"]["keys"][0]["state"], want, "{wire}");
        assert_eq!(wire["data"]["secret_values_checked"], false, "{wire}");
        let plain = run_cli_with_stdin(&base, &["key", "ls"], b"");
        assert!(plain.status.success(), "{}", said(&plain));
        let text = String::from_utf8(plain.stdout).unwrap();
        assert_eq!(
            text.contains("(missing secret)"),
            want == "missing-secret",
            "{text}"
        );
        assert!(text.contains("Key values have not been checked."), "{text}");
    };
    assert_eq!(read().unwrap().as_bytes(), b"planted-enc-secret");
    listed("ready");
    fs::write(&file, header).unwrap();
    listed("missing-secret");
    // These all have a payload. Only the reader can check that the value decrypts.
    for len in [1, 47, 48, full.len() - header.len() - 1] {
        fs::write(&file, &full[..header.len() + len]).unwrap();
        listed("ready");
        let err = read().expect_err("the cut-off key must be refused");
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err:?}");
    }
    let file = File::options().write(true).open(file).unwrap();
    file.set_len(192 * 1024).unwrap();
    listed("ready");
    file.set_len(192 * 1024 + 1).unwrap();
    listed("missing-secret");
}

/// The hint after a failed `key revoke` names the project as `grant` does, by the folder in the
/// record: cleaned and absolute, from wherever the command was run.
#[test]
fn a_failed_revoke_names_the_folder_of_the_record() {
    let lab = KeyLab::new();
    lab.start("scoped");
    let b = lab.projects.iter().find(|p| p.0 == 'B').unwrap();
    let recorded = load_stored_key(&lab.paths(), "k")
        .unwrap()
        .projects
        .unwrap()[..]
        .iter()
        .find(|g| g.id == b.2)
        .unwrap()
        .folder
        .clone();
    assert!(recorded.is_absolute(), "{}", recorded.display());
    assert_eq!(lab.usable("before the revoke"), "AB");
    lab.keep("scoped");
    let calls = lab
        .run(&["revoke", "k", "--project", lab.dir('B')], "", None)
        .1;
    lab.back_to("scoped");
    let (out, _) = lab.run_in(
        Path::new(lab.dir('B')),
        &["revoke", "k", "--project", "."],
        "",
        Some(Stop::Fail(calls.len())),
    );
    let text = said(&out);
    assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE), "{text}");
    assert!(text.contains("in effect"), "{text}");
    assert!(
        text.contains(&format!(
            "`sandyard key revoke k --project {}` again",
            recorded.display()
        )),
        "{text}"
    );
    assert!(!text.contains("--project .`"), "{text}");
    assert_eq!(lab.usable("after the failed revoke"), "A");
    assert_eq!(lab.names(), ["keys/scoped/k.json", "secrets/api-key.k"]);

    // The command it names works from anywhere.
    let (again, _) = lab.run_in(
        Path::new(lab.dir('C')),
        &["revoke", "k", "--project", recorded.to_str().unwrap()],
        "",
        None,
    );
    assert!(again.status.success(), "{}", said(&again));
    assert_eq!(lab.usable("after the second revoke"), "A");
}

/// `key ls` names only what works for a key without a project: after an interrupted update, and
/// when the secret is gone, `key grant` is refused, so it names `key add` with `--project`.
#[test]
fn key_ls_names_a_command_that_works_for_an_interrupted_key() {
    let lab = KeyLab::new();
    for (store, state) in [
        ("pending-old", "interrupted-update"),
        ("gone-old", "missing-secret"),
    ] {
        lab.start(store);
        let (out, _) = lab.run(&["ls"], "", None);
        assert!(out.status.success(), "{store}: {}", said(&out));
        let listing = String::from_utf8(out.stdout).unwrap();
        assert!(
            listing.contains(
                "sandyard key add k --project FOLDER --host api.one.example.com --header \
                 x-api-key --method POST --path /v1/messages"
            ),
            "{store}: {listing}"
        );
        assert!(listing.contains("sandyard key rm k"), "{store}: {listing}");
        assert!(
            !listing.contains("sandyard key grant k"),
            "{store}: {listing}"
        );
        let (wire, _) = lab.run(&["ls", "--json"], "", None);
        let wire: serde_json::Value = serde_json::from_slice(&wire.stdout).unwrap();
        let row = &wire["data"]["keys"][0];
        assert_eq!(row["unassigned"], true, "{store}");
        assert_eq!(row["state"], state, "{store}");

        // What it names works, and it gives only the project it is given.
        let (out, _) = lab.add("two", "C", None);
        assert!(out.status.success(), "{store}: {}", said(&out));
        assert_eq!(lab.usable(store), "C");
    }
}

/// An update failed after its marker, and the old secret cannot be put back either. Then the new
/// secret may be stored beside the old record. The marker stays, and it is said so.
#[test]
fn an_update_whose_old_secret_stays_away_is_said_to_be_unfinished() {
    let lab = KeyLab::new();
    for (store, before, after) in [("scoped", "AB", "ABC"), ("none", "", "C")] {
        lab.start(store);
        lab.keep("start");
        let (out, calls) = lab.add("two", "C", None);
        assert!(out.status.success(), "{store}: {}", said(&out));
        let record = KeyLab::plain(&calls)
            .iter()
            .position(|c| c.starts_with("create keys/scoped/"))
            .unwrap()
            + 1;
        lab.back_to("start");
        assert_eq!(lab.usable(store), before, "{store}");

        // One failure: the old secret is put back, and the key is as it was.
        let (out, calls) = lab.add("two", "C", Some(Stop::Fail(record)));
        let text = said(&out);
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{store}: {text}"
        );
        assert!(!text.contains("was not updated"), "{store}: {text}");
        assert_eq!(lab.usable(store), before, "{store}: one failure");
        // The first call of putting the old state back: the old secret again, or the new one away.
        let first = if store == "scoped" {
            "create secrets/"
        } else {
            "unlink secrets/"
        };
        let put_back = KeyLab::plain(&calls)[record..]
            .iter()
            .position(|c| c.starts_with(first))
            .unwrap()
            + record
            + 1;

        // Two failures: the marker stays, and the key is said to be out of use until it is over.
        lab.back_to("start");
        let (out, _) = lab.add("two", "C", Some(Stop::FailTwice(record, put_back)));
        let text = said(&out);
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{store}: {text}"
        );
        assert!(
            text.contains("was not updated")
                && text.contains("is not used until the update finishes"),
            "{store}: {text}"
        );
        assert!(text.contains("Input/output error"), "{store}: {text}");
        assert!(
            text.contains("Run the same `sandyard key add` command again"),
            "{store}: {text}"
        );
        assert!(
            lab.names().contains(&"keys/.pending.k".to_owned()),
            "{store}: {:?}",
            lab.names()
        );
        assert_eq!(lab.usable(store), "", "{store}: two failures");

        let (again, _) = lab.add("two", "C", None);
        assert!(again.status.success(), "{store}: {}", said(&again));
        assert_eq!(lab.usable(store), after, "{store}: again");
        lab.run(&["rm", "k"], "", None);
        assert!(lab.files().is_empty(), "{store}: {:?}", lab.names());
    }
}

#[test]
fn retrying_a_removal_syncs_the_folders_even_when_the_key_is_gone() {
    let lab = KeyLab::new();
    let args = ["rm", "k"];
    lab.start("scoped");
    let (out, calls) = lab.run(&args, "", None);
    assert!(out.status.success(), "{}", said(&out));
    let calls = KeyLab::plain(&calls);
    for sync in ["sync keys/scoped", "sync keys"] {
        let at = calls.iter().rposition(|call| call == sync).unwrap() + 1;
        lab.start("scoped");
        let (failed, _) = lab.run(&args, "", Some(Stop::Fail(at)));
        assert!(said(&failed).contains("Only the last sync"), "{failed:?}");
        assert!(lab.files().is_empty());
        let (again, retry) = lab.run(&args, "", None);
        assert!(said(&again).contains("No key named `k` was found."));
        assert!(KeyLab::plain(&retry).iter().any(|c| c == sync), "{retry:?}");
    }
}

/// A power loss keeps only what was synced. So the order counts: the marker lasts before the
/// secret changes, the secret before the record, and the record before the marker goes.
#[test]
fn every_change_is_synced_before_the_next_one_relies_on_it() {
    let lab = KeyLab::new();
    let order = |store: &str, args: &[&str]| {
        lab.start(store);
        let (out, calls) = lab.run(args, "made-up-two", None);
        assert!(out.status.success(), "{}", said(&out));
        let of_interest = |c: &String| !c.starts_with("chmod ") && !c.starts_with("write ");
        let calls: Vec<String> = calls.into_iter().filter(of_interest).collect();
        calls.join("\n").replace("/sandyard/", "")
    };
    let a = lab.dir('A');
    let two = ["add", "k", "--host", "api.two.example.com", "--header"];
    let two = [&two[..], &["x-api-key", "--path", "/v1/"]].concat();
    let marker = "create keys/.k.pending.tmp\nsync keys/.k.pending.tmp\n\
                  rename keys/.pending.k\nsync keys\n";
    let secret = "create secrets/.api-key.k.tmp\nsync secrets/.api-key.k.tmp\n\
                  rename secrets/api-key.k\nsync secrets\n";
    let record = "create keys/scoped/.k.json.tmp\nsync keys/scoped/.k.json.tmp\n\
                  rename keys/scoped/k.json\nsync keys/scoped";
    let retire = "unlink keys/k.json\nsync keys";
    assert_eq!(
        order("scoped", &two),
        format!("{marker}{secret}{record}\nunlink keys/.pending.k\nsync keys")
    );
    assert_eq!(
        order("both", &two),
        format!("{marker}{secret}{record}\n{retire}\nunlink keys/.pending.k\nsync keys")
    );
    assert_eq!(
        order("old", &["grant", "k", "--project", a]),
        format!("mkdir keys/scoped\nsync keys\n{record}\n{retire}")
    );
    assert_eq!(order("scoped", &["revoke", "k", "--project", a]), record);
    assert_eq!(
        order("both", &["rm", "k"]),
        format!(
            "{retire}\nunlink secrets/api-key.k\nsync secrets\n\
             unlink keys/scoped/k.json\nsync keys/scoped\nsync keys"
        )
    );
}

/// A command holds the upgrade guard, and others still run while `key add` waits for typing.
/// Looking at the folder of a project, which can hang on a network, holds up nobody either: the
/// lock of `keys/` is free by then.
#[test]
fn waiting_for_typing_or_for_a_project_folder_blocks_no_other_command() {
    let lab = KeyLab::new();
    lab.start("scoped");
    let count = lab.tmp.path().join("guards");
    let library = ("LD_PRELOAD", lab.library.to_str().unwrap());
    let add = ["key", "add", "typed", "--host", "api.one.example.com"];
    let rest = ["--header", "x-api-key", "--path", "/v1/", "--project"];
    let add = [&add[..], &rest, &[lab.dir('A')]].concat();
    let wait_for = |file: &Path| {
        let end = Instant::now() + Duration::from_secs(20);
        while !file.exists() || (file == count && fs::read(file).unwrap().is_empty()) {
            assert!(Instant::now() < end, "{file:?} did not come");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let pipe = Stdio::piped;
    let env = [
        library,
        ("SANDYARD_TEST_GUARD_COUNT", count.to_str().unwrap()),
    ];
    let mut typing = spawn_cli(&lab.base(), &add, &env, pipe(), pipe(), pipe());
    wait_for(&count);
    assert_ne!(fs::read_to_string(&count).unwrap().trim(), "0");
    assert!(lab.run(&["ls"], "", None).0.status.success());
    writeln!(typing.stdin.take().unwrap(), "made-up-one").unwrap();
    assert!(typing.wait_with_output().unwrap().status.success());

    let slow = lab.dir('A');
    let (reached, go) = (format!("{slow}.reached"), format!("{slow}.go"));
    let (reached, go) = (Path::new(&reached), Path::new(&go));
    for args in [&["key", "ls"][..], &add] {
        let env = [library, ("SANDYARD_TEST_SLOW_FOLDER", slow)];
        let mut hanging = spawn_cli(&lab.base(), args, &env, pipe(), pipe(), pipe());
        writeln!(hanging.stdin.take().unwrap(), "made-up-one").unwrap();
        wait_for(reached);
        let keys = File::open(keys_dir_path(&lab.paths()).unwrap()).unwrap();
        let free = keys.try_lock();
        fs::write(go, "").unwrap();
        let out = hanging.wait_with_output().unwrap();
        free.unwrap_or_else(|e| panic!("{args:?} holds the lock while it looks at a folder: {e}"));
        drop(keys);
        assert!(out.status.success(), "{}", said(&out));
        fs::remove_file(reached).unwrap();
        fs::remove_file(go).unwrap();
    }
}

/// A record that could not be read again is not written. Before that, nothing else is changed.
#[test]
fn a_record_that_is_too_large_to_read_is_never_written() {
    let lab = KeyLab::new();
    lab.start("scoped");
    let record = scoped_keys_dir_path(&lab.paths()).unwrap().join("k.json");
    let mut stored = load_stored_key(&lab.paths(), "k").unwrap();
    let grants = stored.projects.as_mut().unwrap();
    for n in 0..215 {
        grants.push(GrantedProject {
            id: format!("{n:064x}"),
            folder: PathBuf::from(format!("/nowhere/{}/{n:03}", "long".repeat(48))),
            worktrees: Vec::new(),
        });
    }
    // Without the spaces it just fits.
    fs::write(
        &record,
        serde_json::to_vec(&serde_json::json!({
            "name": "k", "host": "api.one.example.com", "port": 443, "header": "x-api-key",
            "methods": [], "paths": ["/v1/"], "projects": stored.projects,
        }))
        .unwrap(),
    )
    .unwrap();
    let before = lab.files();
    assert_eq!(lab.usable("large"), "AB");
    for (out, _) in [
        lab.run(&["grant", "k", "--project", lab.dir('C')], "", None),
        lab.add("two", "C", None),
    ] {
        assert_eq!(out.status.code(), Some(REFUSAL_EXIT_CODE));
        let text = said(&out);
        assert!(text.contains("larger than 64 KiB") && text.contains("sandyard key revoke k"));
        assert!(lab.files() == before, "something was changed");
    }
    assert!(lab.run(&["ls"], "", None).0.status.success());
}

/// A stand-in for `systemd-creds --user` that only encodes: enough to see what is stored encrypted.
const ENCODING_CREDS: &str = "#!/bin/sh\ncase \" $* \" in\n*\" encrypt \"*) exec base64 -w0 ;;\n\
    *\" decrypt \"*) exec base64 -d ;;\nesac\nexit 2\n";
/// The same, but it encrypts nothing: a chip that is busy when the key is stored.
const READING_CREDS: &str = "#!/bin/sh\ncase \" $* \" in\n*\" decrypt \"*) exec base64 -d ;;\nesac\n\
    echo 'Failed to encrypt: made up' >&2\nexit 1\n";

/// A key that was stored as a plain file before the computer could encrypt (Ubuntu 24.04, then an
/// upgrade to 26.04): once the store encrypts, no yard gets that key, `key ls` says so and does not
/// call it ready, the refusal names the command, and that command stores the key encrypted and
/// keeps its projects.
#[test]
fn a_plain_key_in_a_store_that_encrypts_now_is_named_and_key_add_stores_it_encrypted() {
    let tmp = target_tempdir();
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let project = init_git_project(&tmp.path().join("project"));
    let folder = project.worktree_root.clone();
    let no_creds = Path::new("/nonexistent/systemd-creds");
    let (creds, busy) = (tmp.path().join("creds"), tmp.path().join("busy-creds"));
    install::write(&creds, ENCODING_CREDS, 0o700);
    install::write(&busy, READING_CREDS, 0o700);
    let key = "made-up-plain-key-Zq7Xw9Kp2";
    let add = |name: &str, projects: &[PathBuf], bin: &Path| {
        let mut out = Vec::new();
        run_key_add_scoped_with(
            &paths,
            &sample_binding(name),
            projects,
            false,
            &mut Cursor::new(format!("{key}\n").into_bytes()),
            &mut out,
            &mut Vec::new(),
            Some(bin),
            None,
        )
        .map(|()| String::from_utf8(out).unwrap())
    };
    let load = |name: &str| {
        load_key_for_project_with_creds_bin(&paths, name, &project.grant_id, &creds)
            .map(|(_, secret)| secret.as_bytes().to_vec())
    };
    let listed = || {
        let mut out = Vec::new();
        run_key_ls_with(&paths, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let file = secrets_dir_path(&paths).unwrap().join("api-key.old");

    // As on a computer that cannot encrypt: a plain file, and the key works.
    let said = add("old", std::slice::from_ref(&folder), no_creds).unwrap();
    assert!(said.contains("stored in a private 0600 file"), "{said}");
    let plain = fs::read(&file).unwrap();
    assert!(plain.ends_with(key.as_bytes()));
    assert_eq!(load("old").unwrap(), key.as_bytes(), "the control");
    assert!(!listed().contains("not encrypted"), "{}", listed());

    // The computer encrypts now, and one key is stored encrypted: the store is pinned.
    // Preparation, including the round trip, must leave both directories free.
    let check = tmp.path().join("check-locks");
    install::write(
        &check,
        format!(
            "#!/bin/sh\nexec flock -n \"{}\" flock -n \"{}\" \"{}\" \"$@\"\n",
            keys_dir_path(&paths).unwrap().display(),
            secrets_dir_path(&paths).unwrap().display(),
            creds.display()
        ),
        0o700,
    );
    let said = add("new", std::slice::from_ref(&folder), &check).unwrap();
    assert!(
        said.contains("encrypted with systemd-creds --user"),
        "{said}"
    );
    let refused = load("old").unwrap_err();
    assert_eq!(refused.kind, RefusalKind::UnsafeFolder, "{refused:?}");
    let hint = refused.hint.clone().unwrap_or_default();
    assert!(
        hint.contains("run the `sandyard key add` command that `sandyard key ls` prints for it"),
        "{refused:?}"
    );
    assert!(!format!("{refused:?}").contains(key), "{refused:?}");
    assert_eq!(load("new").unwrap(), key.as_bytes(), "the other key works");
    let listing = listed();
    let line = |name: &str| {
        let starts = format!("{name} ");
        listing
            .lines()
            .find(|l| l.starts_with(&starts))
            .unwrap_or_else(|| panic!("no line of {name}: {listing}"))
            .to_owned()
    };
    assert!(line("old").contains("(not encrypted)"), "{listing}");
    assert!(!line("new").contains('('), "{listing}");
    // With every limit of the binding: without `--method` the key would serve every method.
    assert!(
        listing.contains(
            "  sandyard key add old --host api.example.com --header x-api-key --method POST --path \
             /v1/messages\n"
        ),
        "{listing}"
    );
    assert!(!listing.contains(key), "{listing}");
    let wire = run_cli_with_stdin(&base, &["key", "ls", "--json"], b"");
    let wire: serde_json::Value = serde_json::from_slice(&wire.stdout).unwrap();
    let states: Vec<_> = wire["data"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["name"].as_str().unwrap(), k["state"].as_str().unwrap()))
        .collect();
    assert_eq!(states, [("new", "ready"), ("old", "not-encrypted")]);

    // While the chip is busy the command changes nothing, and it leaves no interrupted update.
    let refused = add("old", &[], &busy).unwrap_err();
    assert_eq!(refused.kind, RefusalKind::MissingProtection, "{refused:?}");
    assert_eq!(fs::read(&file).unwrap(), plain);
    let listing = listed();
    assert!(
        listing.contains("(not encrypted)") && !listing.contains("(interrupted update)"),
        "{listing}"
    );

    // The same command with the same key, and without `--project`: stored encrypted, for the same
    // project, and the yard gets the key again.
    let said = add("old", &[], &creds).unwrap();
    assert!(
        said.contains("encrypted with systemd-creds --user"),
        "{said}"
    );
    assert!(said.contains(&*folder.to_string_lossy()), "{said}");
    let stored = fs::read(&file).unwrap();
    assert!(stored.starts_with(b"sandyard-secret-v1:systemd-creds\n"));
    assert!(!stored.windows(key.len()).any(|w| w == key.as_bytes()));
    assert_eq!(load("old").unwrap(), key.as_bytes());
    assert!(!listed().contains("not encrypted"), "{}", listed());
}

/// What a key route could never send is not stored. `key add` cuts the blanks around a key, and it
/// refuses a key with a blank or a byte outside visible ASCII inside it, without a word of the key
/// in what it says.
#[test]
fn key_add_cuts_the_blanks_around_a_key_and_refuses_what_no_route_can_send() {
    let tmp = target_tempdir();
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let project = init_git_project(&tmp.path().join("project"));
    let folder = project.worktree_root.clone();
    let no_creds = Path::new("/nonexistent/systemd-creds");
    let add = |input: &[u8]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let done = run_key_add_scoped_with(
            &paths,
            &sample_binding("k"),
            std::slice::from_ref(&folder),
            false,
            &mut Cursor::new(input.to_vec()),
            &mut out,
            &mut err,
            Some(no_creds),
            None,
        );
        (done, String::from_utf8([out, err].concat()).unwrap())
    };
    let stored = || {
        load_key_for_project_with_creds_bin(&paths, "k", &project.grant_id, no_creds)
            .map(|(_, secret)| secret.as_bytes().to_vec())
    };
    let file = secrets_dir_path(&paths).unwrap().join("api-key.k");
    // Two made-up halves that share no four characters with any message.
    let (one, two) = ("Zq7Xw9Kp2Lm4", "Vb8Nc6Jh3Rt5");

    let refused: [(&str, Vec<u8>, bool); 7] = [
        (
            "a space inside",
            format!("{one} {two}\n").into_bytes(),
            true,
        ),
        (
            "a word before",
            format!("Token {one}{two}\n").into_bytes(),
            true,
        ),
        (
            "a letter outside ASCII",
            format!("{one}\u{e9}{two}\n").into_bytes(),
            true,
        ),
        (
            "a byte order mark",
            format!("\u{feff}{one}{two}\n").into_bytes(),
            true,
        ),
        (
            "another kind of space at the end",
            format!("{one}{two}\u{a0}\n").into_bytes(),
            true,
        ),
        (
            "a tab inside",
            format!("{one}\t{two}\n").into_bytes(),
            false,
        ),
        ("two lines", format!("{one}\n{two}\n").into_bytes(), false),
    ];
    for (what, input, names_the_route) in &refused {
        let (done, printed) = add(input);
        let refusal = done.expect_err(what);
        assert_eq!(
            refusal.kind,
            RefusalKind::InvalidRules,
            "{what}: {refusal:?}"
        );
        let said = format!("{refusal:?} {printed}");
        assert_eq!(
            said.contains("a key route could never send such a key"),
            *names_the_route,
            "{what}: {said}"
        );
        for part in [one, two] {
            for start in 0..=part.len() - 4 {
                let window = &part[start..start + 4];
                assert!(!said.contains(window), "{what} shows {window:?}: {said}");
            }
        }
        assert!(!file.exists(), "{what}: something was stored");
        assert!(load_stored_key(&paths, "k").is_err(), "{what}");
    }

    // The control, and the cut: the same key with blanks and line ends around it is stored, and
    // without them.
    let key = format!("{one}{two}");
    for around in [
        format!("{key}\n"),
        format!(" {key}\n"),
        format!("{key} \r\n"),
        format!("\n \t{key}\t \n\n"),
    ] {
        let (done, printed) = add(around.as_bytes());
        done.unwrap_or_else(|refusal| panic!("{around:?}: {refusal:?}"));
        assert!(
            !printed.contains(one) && !printed.contains(two),
            "{printed}"
        );
        assert_eq!(stored().unwrap(), key.as_bytes(), "{around:?}");
        assert!(
            fs::read(&file)
                .unwrap()
                .ends_with(format!("\n{key}").as_bytes())
        );
    }
    for blank in [" \n", "\t \r\n"] {
        let (done, _) = add(blank.as_bytes());
        assert_eq!(done.unwrap_err().message, "A key cannot be blank.");
    }
    assert_eq!(
        stored().unwrap(),
        key.as_bytes(),
        "a refusal changes nothing"
    );
}

/// An old key can have a grant but a name that `key add` no longer takes.
#[test]
fn key_ls_gives_a_new_name_for_a_plain_key_that_cannot_be_rotated() {
    let tmp = target_tempdir();
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let project = init_git_project(&tmp.path().join("project"));
    for name in ["demo_", "-demo", "usable"] {
        plant_legacy_0_2_key_fixture(&paths, &sample_binding(name), b"fake-old-key");
        if name != "-demo" {
            run_key_grant_change_with(
                &paths,
                name,
                Some(&project.worktree_root),
                GrantChange::Grant,
                &mut Vec::new(),
                None,
            )
            .unwrap();
        }
    }
    let creds = tmp.path().join("creds");
    install::write(&creds, ENCODING_CREDS, 0o700);
    run_key_add_scoped_with(
        &paths,
        &sample_binding("new"),
        &[project.worktree_root],
        false,
        &mut Cursor::new(b"fake-new-key\n"),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&creds),
        None,
    )
    .unwrap();
    let mut out = Vec::new();
    run_key_ls_with(&paths, &mut out).unwrap();
    let said = String::from_utf8(out).unwrap();
    assert!(
        said.contains(
            "sandyard key add usable --host api.example.com --header x-api-key --method POST \
             --path /v1/messages"
        ),
        "{said}"
    );
    for name in ["demo_", "-demo"] {
        assert!(!said.contains(&format!("key add {name} ")), "{said}");
        assert!(
            said.contains(&format!("sandyard key rm -- {name}")),
            "{said}"
        );
    }
    assert_eq!(
        said.matches("key add NEW_NAME --project FOLDER").count(),
        2,
        "{said}"
    );
    assert!(!said.contains("fake-old-key"), "{said}");
    let mut out = Vec::new();
    run_key_rm_with(&paths, "demo_", &mut out).unwrap();
    let removed = String::from_utf8(out).unwrap();
    assert!(
        removed.contains("key add NEW_NAME --project FOLDER"),
        "{removed}"
    );
}

/// A key of 0.2 without a project, plain in a store that encrypts now: `key ls` names it once, with
/// one command, and that command works as it is printed.
#[test]
fn key_ls_gives_one_command_that_works_for_a_plain_key_without_a_project() {
    let tmp = target_tempdir();
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let project = init_git_project(&tmp.path().join("project"));
    let folder = project.worktree_root.clone();
    let creds = tmp.path().join("creds");
    install::write(&creds, ENCODING_CREDS, 0o700);
    let key = "made-up-plain-key-Zq7Xw9Kp2";
    let typed = || Cursor::new(format!("{key}\n").into_bytes());
    let sink = || (Vec::new(), Vec::new());
    let listed = || {
        let mut out = Vec::new();
        run_key_ls_with(&paths, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };

    // As 0.2 stored it on a computer that could not encrypt, and then one encrypted key.
    let (mut out, mut err) = sink();
    let no_creds = Path::new("/nonexistent/systemd-creds");
    let old = sample_binding("old");
    run_key_add_with(
        &paths,
        &old,
        false,
        &mut typed(),
        &mut out,
        &mut err,
        Some(no_creds),
    )
    .unwrap();
    let (mut out, mut err) = sink();
    run_key_add_scoped_with(
        &paths,
        &sample_binding("new"),
        std::slice::from_ref(&folder),
        false,
        &mut typed(),
        &mut out,
        &mut err,
        Some(&creds),
        None,
    )
    .unwrap();

    let listing = listed();
    assert!(
        listing.contains("(not encrypted)") && listing.contains("unassigned"),
        "{listing}"
    );
    assert_eq!(listing.matches("Key `old`").count(), 1, "{listing}");
    let commands: Vec<&str> = listing
        .lines()
        .filter(|line| line.starts_with("  sandyard key ") && line.contains(" old"))
        .collect();
    assert_eq!(
        commands,
        [
            "  sandyard key add old --project FOLDER --host api.example.com --header x-api-key \
             --method POST --path /v1/messages",
            "  sandyard key rm old",
        ],
        "{listing}"
    );

    // The printed command, word for word, with a folder for FOLDER and the same server.
    let words: Vec<&str> = commands[0].split_whitespace().collect();
    assert_eq!(words[..4], ["sandyard", "key", "add", "old"]);
    let mut projects = Vec::new();
    for option in words[4..].chunks(2) {
        match option {
            ["--project", "FOLDER"] => projects.push(folder.clone()),
            ["--host", "api.example.com"]
            | ["--header", "x-api-key"]
            | ["--method", "POST"]
            | ["--path", "/v1/messages"] => {}
            other => panic!("{other:?}"),
        }
    }
    let (mut out, mut err) = sink();
    run_key_add_scoped_with(
        &paths,
        &old,
        &projects,
        false,
        &mut typed(),
        &mut out,
        &mut err,
        Some(&creds),
        None,
    )
    .unwrap_or_else(|refusal| panic!("the printed command is refused: {refusal:?}"));
    let (_, secret) =
        load_key_for_project_with_creds_bin(&paths, "old", &project.grant_id, &creds).unwrap();
    assert_eq!(secret.as_bytes(), key.as_bytes());
    let listing = listed();
    assert!(
        !listing.contains("not encrypted") && !listing.contains("unassigned"),
        "{listing}"
    );
}

/// A grant made in a linked worktree records that path too. After the worktree is gone, `key
/// revoke --project` with that path takes the grant back; before that, the main checkout and every
/// worktree share it. A folder that holds another repository now means that one first, and the
/// grant of the earlier repository there goes only when the new one has none, with a note.
/// OMP sends its key only in `Authorization`. A start of OMP with a key for its server bound to
/// another header is refused while its routes are planned, as for Claude Code and Grok Build, so
/// before a yard is made, and the refusal names the server, both headers and `--skip-key`. The
/// controls: Codex takes the same key, and OMP starts with `--skip-key`.
#[test]
fn an_omp_key_in_another_header_is_refused_before_the_start() {
    let tmp = target_tempdir();
    let base = tmp.path().join("omp-header");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let no_creds = tmp.path().join("no-systemd-creds");
    let project = init_git_project(&tmp.path().join("project"));
    let binding = KeyBinding {
        name: "openai".to_owned(),
        host: "api.openai.com".to_owned(),
        port: 443,
        header: "x-api-key".to_owned(),
        methods: vec!["POST".to_owned()],
        paths: vec!["/v1/".to_owned()],
    };
    run_key_add_scoped_with(
        &paths,
        &binding,
        std::slice::from_ref(&project.worktree_root),
        false,
        &mut Cursor::new(b"planted-fake-key-12345\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();
    let yard = YardId::new("yard-1").unwrap();
    let plan = |preset, skip: &[String]| {
        plan_project_routes(
            &paths,
            &project,
            &yard,
            &Rules::default(),
            Some(preset),
            skip,
        )
    };
    assert!(
        plan(PresetKind::Codex, &[]).unwrap().preset_key.is_some(),
        "the control"
    );
    let refused = plan(PresetKind::Omp, &[]).unwrap_err();
    assert_eq!(refused.kind, RefusalKind::InvalidRules, "{refused:?}");
    for word in ["OMP", "api.openai.com", "`x-api-key`", "`Authorization`"] {
        assert!(refused.message.contains(word), "{word}: {refused:?}");
    }
    assert!(
        refused
            .hint
            .unwrap_or_default()
            .contains("--skip-key openai"),
        "{}",
        refused.message
    );
    assert!(
        plan(PresetKind::Omp, &["openai".to_owned()])
            .unwrap()
            .preset_key
            .is_none()
    );
}

/// A key of a project whose secret file is there but empty or cut off: `key ls` says to remove it
/// first and gives the command that adds it again with its limits, `key grant` refuses, and
/// `key add` refuses before it asks for the new key, with the same steps. The control: a sound key
/// gets none of this.
#[test]
fn a_key_with_a_damaged_secret_file_is_refused_and_named_with_its_repair() {
    let tmp = target_tempdir();
    let base = tmp.path().join("damaged");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let no_creds = tmp.path().join("no-systemd-creds");
    let (repo_a, repo_b) = (tmp.path().join("repo-a"), tmp.path().join("repo-b"));
    init_git_project(&repo_a);
    init_git_project(&repo_b);
    let mut binding = sample_binding("k");
    binding.port = 8443;
    let add = |input: &[u8]| {
        let asked = std::cell::Cell::new(false);
        struct Asked<'a>(&'a std::cell::Cell<bool>, Cursor<Vec<u8>>);
        impl Read for Asked<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0.set(true);
                self.1.read(buf)
            }
        }
        let mut stdin = Asked(&asked, Cursor::new(input.to_vec()));
        let done = run_key_add_scoped_with(
            &paths,
            &binding,
            std::slice::from_ref(&repo_a),
            false,
            &mut stdin,
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        );
        (done, asked.get())
    };
    let listed = || {
        let mut out = Vec::new();
        run_key_ls_with(&paths, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let grant = || {
        run_key_grant_change_with(
            &paths,
            "k",
            Some(&repo_b),
            GrantChange::Grant,
            &mut Vec::new(),
            None,
        )
    };
    assert!(add(b"planted-fake-key-12345\n").0.is_ok());
    assert!(!listed().contains("empty or unusable"), "the control");

    let file = secrets_dir_path(&paths).unwrap().join("api-key.k");
    fs::write(&file, b"").unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    let repair = "sandyard key add k --project FOLDER --host api.example.com --port 8443 \
                  --header x-api-key --method POST --path /v1/messages";

    let listing = listed();
    assert!(listing.contains("(missing secret)"), "{listing}");
    assert!(listing.contains("  sandyard key rm k\n"), "{listing}");
    assert!(listing.contains(&format!("  {repair}\n")), "{listing}");

    let refused = grant().unwrap_err();
    assert_eq!(refused.kind, RefusalKind::MissingProtection, "{refused:?}");
    let hint = refused.hint.unwrap_or_default();
    assert!(
        hint.contains("`sandyard key rm k`") && hint.contains(repair),
        "{hint}"
    );
    assert_eq!(
        load_stored_key(&paths, "k")
            .unwrap()
            .projects
            .unwrap()
            .len(),
        1
    );

    let (done, asked) = add(b"planted-fake-key-67890\n");
    let refused = done.unwrap_err();
    assert!(!asked, "the new key was asked for first");
    assert_eq!(refused.kind, RefusalKind::MissingProtection, "{refused:?}");
    assert!(
        refused
            .hint
            .unwrap_or_default()
            .contains("`sandyard key rm k`")
    );
    assert_eq!(fs::read(&file).unwrap(), b"");

    // A `key add` with other limits: the new key is added with what was typed, and the hint
    // names the stored limits too.
    let mut typed = sample_binding("k");
    typed.port = 9443;
    let refused = run_key_add_scoped_with(
        &paths,
        &typed,
        std::slice::from_ref(&repo_a),
        false,
        &mut Cursor::new(b"planted-fake-key-67890\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap_err();
    let hint = refused.hint.unwrap_or_default();
    let new = "sandyard key add k --project FOLDER --host api.example.com --port 9443 \
               --header x-api-key --method POST --path /v1/messages";
    assert!(hint.contains(new) && hint.contains(repair), "{hint}");

    // A stored header that no binding takes now is printed as HEADER, a command that `key add`
    // takes.
    let record = scoped_keys_dir_path(&paths).unwrap().join("k.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    json["header"] = serde_json::Value::from("Range");
    fs::write(&record, serde_json::to_vec(&json).unwrap()).unwrap();
    let hint = grant().unwrap_err().hint.unwrap_or_default();
    assert!(
        hint.contains("--header HEADER") && !hint.contains("Range"),
        "{hint}"
    );
}

/// A `KeyLab`-free helper for the revoke tests below: a store with one key `k`, and the commands.
struct Revokes {
    tmp: tempfile::TempDir,
    paths: SandyardPaths,
    no_creds: PathBuf,
}

impl Revokes {
    fn new() -> Self {
        let tmp = target_tempdir();
        let base = tmp.path().join("store");
        mark_as_upgraded(&base);
        let paths = paths_for_cli_base(&base);
        let no_creds = tmp.path().join("no-systemd-creds");
        Self {
            tmp,
            paths,
            no_creds,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn add(&self, project: &Path) {
        run_key_add_scoped_with(
            &self.paths,
            &sample_binding("k"),
            &[project.to_path_buf()],
            false,
            &mut Cursor::new(b"planted-fake-key-12345\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&self.no_creds),
            None,
        )
        .unwrap();
    }

    fn change(&self, dir: &Path, change: GrantChange) -> sandyard::types::SandyardResult<String> {
        let mut out = Vec::new();
        run_key_grant_change_with(&self.paths, "k", Some(dir), change, &mut out, None)
            .map(|()| String::from_utf8(out).unwrap())
    }

    fn folders(&self) -> Vec<PathBuf> {
        let grants = load_stored_key(&self.paths, "k").unwrap().projects.unwrap();
        grants.into_iter().map(|g| g.folder).collect()
    }

    fn worktree(&self, main: &Path, dir: &Path, branch: &str) {
        let (dir, at) = (dir.to_str().unwrap(), main);
        run_isolated_git(at, &["worktree", "add", "-q", "-b", branch, dir]);
    }

    fn unlink_worktree(&self, main: &Path, dir: &Path) {
        run_isolated_git(main, &["worktree", "remove", dir.to_str().unwrap()]);
    }
}

/// `key revoke` takes `..` only at the beginning of a relative path, where the folder in which
/// the command runs is known without links. `..` after a name is refused, and nothing ends, also
/// where the place behind it was moved or cannot be read. The controls: `..` at the beginning,
/// `.` and a last slash work, and so does a gone path without `..`.
#[test]
fn key_revoke_takes_dots_only_at_the_beginning_of_a_relative_path() {
    let lab = Revokes::new();
    let base = lab.dir("store");
    let (b, other_b) = (lab.dir("b"), lab.dir("other/b"));
    init_git_project(&b);
    init_git_project(&other_b);
    fs::create_dir_all(lab.dir("other/sub")).unwrap();
    fs::create_dir_all(lab.dir("other/box")).unwrap();
    symlink(lab.dir("other/sub"), lab.dir("link")).unwrap();
    lab.add(&b);
    lab.change(&other_b, GrantChange::Grant).unwrap();
    let before = lab.folders();
    let refused = |path: &Path| {
        let refused = lab.change(path, GrantChange::Revoke).unwrap_err();
        assert_eq!(
            refused.kind,
            RefusalKind::InvalidCommand,
            "{path:?}: {refused:?}"
        );
        assert_eq!(
            refused.message,
            "Nothing was revoked. Use `..` only at the start of a relative path."
        );
        assert_eq!(lab.folders(), before, "{path:?}");
    };
    refused(&lab.dir("link/../b"));
    // The place behind the link was moved, or a folder on the way cannot be read.
    fs::rename(&other_b, lab.dir("other-b-moved")).unwrap();
    refused(&lab.dir("link/../b"));
    fs::rename(lab.dir("other-b-moved"), &other_b).unwrap();
    fs::set_permissions(lab.dir("other/box"), Permissions::from_mode(0o000)).unwrap();
    refused(&lab.dir("link/../box/b"));
    fs::set_permissions(lab.dir("other/box"), Permissions::from_mode(0o700)).unwrap();
    for spelled in ["a/../b", "./a/../b"] {
        refused(Path::new(spelled));
    }
    refused(&lab.dir("x/../b"));
    // Also where the place behind it is the place of its spelling.
    refused(&lab.dir("other/sub/../b"));

    // The controls: `..` at the beginning of a relative path, with `.` and a last slash.
    let here = lab.dir("other/sub");
    let out = run_cli_in_cwd(
        &base,
        &here,
        &["key", "revoke", "k", "--project", "../b/./"],
        b"",
    );
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(lab.folders(), std::slice::from_ref(&b));
    fs::remove_dir_all(&b).unwrap();
    lab.change(&b, GrantChange::Revoke).unwrap();
    assert!(lab.folders().is_empty());
}

/// The sentences about what a command ends look at the grants as they will be when it is typed,
/// and name each folder once. Two grants with one main folder: a refusal says that its command for
/// that folder ends both, and the revoke of that folder ends both and names it once. A grant that
/// has just ended is named by no later command.
#[test]
fn key_revoke_names_what_each_command_ends_as_the_grants_will_stand() {
    let lab = Revokes::new();
    let (a, b, w) = (lab.dir("A"), lab.dir("B"), lab.dir("W"));
    // A grant of A from its worktree W, then the same for B, in turn.
    init_git_project(&a);
    init_git_project(&b);
    lab.worktree(&a, &w, "wa");
    lab.add(&w);
    lab.unlink_worktree(&a, &w);
    lab.worktree(&b, &w, "wb");
    lab.change(&w, GrantChange::Grant).unwrap();
    lab.unlink_worktree(&b, &w);
    // A is replaced by a new repository, which is granted too: two grants with main folder A.
    fs::remove_dir_all(&a).unwrap();
    init_git_project(&a);
    lab.change(&a, GrantChange::Grant).unwrap();
    assert_eq!(lab.folders().len(), 3, "the control");

    let refused = lab.change(&w, GrantChange::Revoke).unwrap_err();
    let hint = refused.hint.clone().unwrap_or_default();
    let (shown_a, shown_b) = (a.display().to_string(), b.display().to_string());
    assert!(
        hint.contains(&format!(
            "`sandyard key revoke k --project {shown_a}`, which ends 2 grants"
        )),
        "{hint}"
    );
    assert_eq!(refused.message.matches(&shown_a).count(), 1, "{refused:?}");
    assert!(refused.message.contains(&shown_b), "{refused:?}");
    assert_eq!(lab.folders().len(), 3);

    let said = lab.change(&a, GrantChange::Revoke).unwrap();
    assert_eq!(said.matches(&shown_a).count(), 1, "{said}");
    assert_eq!(lab.folders(), std::slice::from_ref(&b));

    // Grant G has the path P as a worktree; B2 has P as its main folder. G's folder then holds a
    // worktree of B2. Revoking P ends B2, and the command named for G does not say that it ends
    // B2 again.
    let lab = Revokes::new();
    let (g, p) = (lab.dir("G"), lab.dir("P"));
    init_git_project(&g);
    lab.worktree(&g, &p, "wg");
    lab.add(&p);
    lab.unlink_worktree(&g, &p);
    init_git_project(&p);
    lab.change(&p, GrantChange::Grant).unwrap();
    fs::remove_dir_all(&g).unwrap();
    lab.worktree(&p, &g, "wp");
    let said = lab.change(&p, GrantChange::Revoke).unwrap();
    assert_eq!(lab.folders(), std::slice::from_ref(&g), "{said}");
    let shown_g = g.display().to_string();
    assert!(
        said.contains(&format!("`sandyard key revoke k --project {shown_g}`")),
        "{said}"
    );
    assert!(
        !said.contains("ends 2 grants") && !said.contains("also ends"),
        "{said}"
    );

    // A grant of which no folder is left, neither its main folder nor its worktree, ends by the
    // path of its former worktree.
    let lab = Revokes::new();
    let (h, v) = (lab.dir("H"), lab.dir("V"));
    init_git_project(&h);
    lab.worktree(&h, &v, "wh");
    lab.add(&v);
    fs::remove_dir_all(&v).unwrap();
    fs::remove_dir_all(&h).unwrap();
    let said = lab.change(&v, GrantChange::Revoke).unwrap();
    assert!(lab.folders().is_empty(), "{said}");
}

/// `key revoke --project PATH` looks at every grant that the path fits: as the main folder of a
/// project, or as one of its worktrees. Those whose main folder is or was the path end. Every other
/// one stays, and the answer names it with the command that ends it, and says when that command
/// ends another grant too. When no grant has the path as its main folder and more than one has it
/// as a worktree, nothing changes, and the refusal names them all.
#[test]
fn key_revoke_ends_the_grants_of_the_path_and_names_every_other_that_fits() {
    let tmp = target_tempdir();
    let base = tmp.path().join("revoke-fits");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let no_creds = tmp.path().join("no-systemd-creds");
    let repo_a = tmp.path().join("repo-a");
    let repo_d = tmp.path().join("repo-d");
    let shared = tmp.path().join("shared");
    let other = tmp.path().join("other");
    init_git_project(&repo_a);
    init_git_project(&repo_d);
    let worktree = |main: &Path, dir: &Path, branch: &str, add: bool| {
        let args: Vec<&str> = match add {
            true => vec!["worktree", "add", "-q", "-b", branch, dir.to_str().unwrap()],
            false => vec!["worktree", "remove", dir.to_str().unwrap()],
        };
        run_isolated_git(main, &args);
    };
    let grants = || load_stored_key(&paths, "k").unwrap().projects.unwrap();
    let change = |dir: &Path, change: GrantChange| {
        let mut out = Vec::new();
        run_key_grant_change_with(&paths, "k", Some(dir), change, &mut out, None)
            .map(|()| String::from_utf8(out).unwrap())
    };

    // Repo A is granted from its worktree `shared`, which then becomes a repository of its own, B.
    worktree(&repo_a, &shared, "wt-a", true);
    run_key_add_scoped_with(
        &paths,
        &sample_binding("k"),
        std::slice::from_ref(&shared),
        false,
        &mut Cursor::new(b"planted-fake-key-12345\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();
    worktree(&repo_a, &shared, "", false);
    init_git_project(&shared);
    change(&shared, GrantChange::Grant).unwrap();
    assert_eq!(grants().len(), 2, "the control");

    // B goes, and an ungranted C takes its place. Only B ends, and A is named with its command.
    fs::remove_dir_all(&shared).unwrap();
    init_git_project(&shared);
    let said = change(&shared, GrantChange::Revoke).unwrap();
    let left = grants();
    assert_eq!(left.len(), 1, "{said}");
    assert_eq!(left[0].folder, repo_a, "{said}");
    let a = repo_a.display();
    assert!(
        said.contains(&format!("`sandyard key revoke k --project {a}`")),
        "{said}"
    );
    // The folder may hold another project now: the grant is named by its record.
    assert!(
        said.contains(&format!(
            "A grant for key k remains on record for main folder {a}. To revoke that too: \
             `sandyard key revoke k --project {a}`."
        )),
        "{said}"
    );
    assert!(!said.contains("still has access"), "{said}");
    assert!(!said.contains("which ends"), "{said}");
    assert!(
        said.contains("That grant was of a repository that is no longer at"),
        "{said}"
    );

    // A second grant whose main folder is that of A: the command for A says that it ends both.
    fs::remove_dir_all(&shared).unwrap();
    change(&repo_a, GrantChange::Grant).ok();
    let moved = tmp.path().join("repo-a-old");
    fs::rename(&repo_a, &moved).unwrap();
    init_git_project(&repo_a);
    change(&repo_a, GrantChange::Grant).unwrap();
    worktree(&repo_a, &shared, "wt-e", true);
    change(&shared, GrantChange::Grant).unwrap();
    worktree(&repo_a, &shared, "", false);
    init_git_project(&shared);
    change(&shared, GrantChange::Grant).unwrap();
    let said = change(&shared, GrantChange::Revoke).unwrap();
    assert!(
        said.contains(&format!(
            "`sandyard key revoke k --project {a}`, which ends 2 grants, of {a}."
        )),
        "{said}"
    );
    assert_eq!(said.matches(&a.to_string()).count(), 3, "{said}");
    assert_eq!(grants().len(), 2, "{said}");
    fs::remove_dir_all(&shared).unwrap();
    fs::remove_dir_all(&moved).unwrap();

    // Two grants have `other` only as a worktree: nothing changes, and both are named.
    change(&repo_a, GrantChange::Revoke).unwrap();
    assert!(grants().is_empty());
    worktree(&repo_a, &other, "wt-a2", true);
    change(&other, GrantChange::Grant).unwrap();
    worktree(&repo_a, &other, "", false);
    worktree(&repo_d, &other, "wt-d", true);
    change(&other, GrantChange::Grant).unwrap();
    worktree(&repo_d, &other, "", false);
    let before = grants();
    assert_eq!(before.len(), 2);
    let refused = change(&other, GrantChange::Revoke).unwrap_err();
    assert_eq!(refused.kind, RefusalKind::InvalidCommand, "{refused:?}");
    for dir in [&repo_a, &repo_d] {
        assert!(
            refused.message.contains(&dir.display().to_string()),
            "{refused:?}"
        );
    }
    assert!(
        refused.message.contains("Nothing was revoked"),
        "{refused:?}"
    );
    assert_eq!(grants(), before);
}

#[test]
fn a_grant_from_a_linked_worktree_is_revoked_by_its_path_after_it_is_gone() {
    let tmp = target_tempdir();
    let base = tmp.path().join("wt-revoke");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let no_creds = tmp.path().join("no-systemd-creds");
    let main_dir = tmp.path().join("repo");
    let main = init_git_project(&main_dir);
    let add_worktree = |dir: &Path, branch: &str| {
        run_isolated_git(
            &main_dir,
            &["worktree", "add", "-q", "-b", branch, dir.to_str().unwrap()],
        );
    };
    let linked_dir = tmp.path().join("repo-feature");
    let other_dir = tmp.path().join("repo-other");
    add_worktree(&linked_dir, "feature");
    add_worktree(&other_dir, "other");
    let add = |name: &str, project: &Path| {
        let binding = KeyBinding {
            name: name.to_owned(),
            ..sample_binding(name)
        };
        run_key_add_scoped_with(
            &paths,
            &binding,
            &[project.to_path_buf()],
            false,
            &mut Cursor::new(b"planted-fake-key-12345\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(&no_creds),
            None,
        )
        .unwrap();
    };
    let usable = |name: &str, project: &ProjectIdentity| {
        load_stored_key(&paths, name)
            .unwrap()
            .projects
            .unwrap()
            .iter()
            .any(|g| g.is_project(project))
    };
    let revoke = |name: &str, dir: &Path| {
        let out = run_cli_with_stdin(
            &base,
            &["key", "revoke", name, "--project", dir.to_str().unwrap()],
            b"",
        );
        assert!(out.status.success(), "{}", said(&out));
        String::from_utf8(out.stdout).unwrap()
    };

    // Granted in one worktree, then in another: one grant, both paths, shared by all.
    add("model", &linked_dir);
    let out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "grant",
            "model",
            "--project",
            other_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert!(out.status.success(), "{}", said(&out));
    let grants = load_stored_key(&paths, "model").unwrap().projects.unwrap();
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants[0].folder, main_dir);
    assert_eq!(grants[0].worktrees, [linked_dir.clone(), other_dir.clone()]);
    assert!(usable("model", &main));
    assert!(usable("model", &identify_project(&other_dir).unwrap()));

    // The path finds the grant after the worktree is gone.
    run_isolated_git(
        &main_dir,
        &[
            "worktree",
            "remove",
            "--force",
            linked_dir.to_str().unwrap(),
        ],
    );
    assert!(!linked_dir.exists());
    let said_now = revoke("model", &linked_dir);
    assert!(said_now.contains("Revoked project"), "{said_now}");
    assert!(!said_now.contains("no longer at"), "{said_now}");
    assert!(!usable("model", &main));

    // Positive control: a path that was never granted finds nothing.
    add("second", &other_dir);
    let said_now = revoke("second", &linked_dir);
    assert!(said_now.contains("had no grant"), "{said_now}");
    assert!(usable("second", &main));

    // A grant of 0.4 has no worktrees and is written as before.
    let record = paths
        .yards_dir
        .with_file_name("keys")
        .join("scoped/main.json");
    add("main", &main_dir);
    let written: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    let keys: Vec<&String> = written["projects"][0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["folder", "id"]);

    // Another repository at the same path: it means that one first.
    add("both", &main_dir);
    let moved = tmp.path().join("repo-moved");
    fs::rename(&main_dir, &moved).unwrap();
    let replaced = init_git_project(&main_dir);
    let out = run_cli_with_stdin(
        &base,
        &[
            "key",
            "grant",
            "both",
            "--project",
            main_dir.to_str().unwrap(),
        ],
        b"",
    );
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(
        load_stored_key(&paths, "both")
            .unwrap()
            .projects
            .unwrap()
            .len(),
        2
    );
    // Both had this path as their main folder, so both grants are gone after publication, and
    // repeating the revoke takes nothing more.
    let err = run_key_grant_change_with(
        &paths,
        "both",
        Some(&main_dir),
        GrantChange::Revoke,
        &mut Vec::new(),
        Some(KeyFault::AfterScopedPublish),
    )
    .unwrap_err();
    assert!(err.message.contains("already in effect"), "{err}");
    assert!(
        load_stored_key(&paths, "both")
            .unwrap()
            .projects
            .unwrap()
            .is_empty()
    );

    // The repository there has no grant, and the path finds the earlier one, with a note.
    run_key_grant_change_with(
        &paths,
        "both",
        Some(&moved),
        GrantChange::Grant,
        &mut Vec::new(),
        None,
    )
    .unwrap();
    fs::remove_dir_all(&moved).unwrap();
    let left = load_stored_key(&paths, "both").unwrap().projects.unwrap();
    assert!(!left[0].is_project(&replaced) && left[0].names_path(&moved));
    let said_now = revoke("both", &moved);
    assert!(!said_now.contains("no longer at"), "{said_now}");
    assert!(
        load_stored_key(&paths, "both")
            .unwrap()
            .projects
            .unwrap()
            .is_empty()
    );
}

#[test]
fn failed_revoke_omits_repeat_when_another_granted_repo_occupies_the_revoked_folder() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = tmp.path().join("store");
    mark_as_upgraded(&base);
    let paths = paths_for_cli_base(&base);
    let no_creds = tmp.path().join("no-systemd-creds");

    let dir_a = tmp.path().join("repo-a");
    let wt_a = tmp.path().join("wt-a");
    let dir_b = tmp.path().join("repo-b");
    let _repo_a = init_git_project(&dir_a);
    let repo_b = init_git_project(&dir_b);
    let status = test_git::git_command(&dir_a)
        .args(["worktree", "add", "-b", "wt"])
        .arg(&wt_a)
        .status()
        .unwrap();
    assert!(status.success());

    // Grant key `moved` via repo A's linked worktree (recording `dir_a` as main folder and `wt_a`
    // in `worktrees`) and via repo B.
    let binding = sample_binding("moved");
    run_key_add_scoped_with(
        &paths,
        &binding,
        &[wt_a.clone(), dir_b.clone()],
        false,
        &mut Cursor::new(b"secret-moved\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&no_creds),
        None,
    )
    .unwrap();

    // Remove repo A and its worktree, then place a linked worktree of granted repo B at `dir_a`.
    fs::remove_dir_all(&wt_a).unwrap();
    fs::remove_dir_all(&dir_a).unwrap();
    let status = test_git::git_command(&dir_b)
        .args(["worktree", "add", "-b", "b-at-a"])
        .arg(&dir_a)
        .status()
        .unwrap();
    assert!(status.success());

    // Revoking repo A by its gone worktree path `wt_a` sets the hint folder to A's recorded main
    // folder `dir_a`. Repo B (whose recorded path is `dir_b`) now lives at `dir_a`, so repeating
    // `key revoke --project dir_a` would revoke repo B's grant.
    let err = run_key_grant_change_with(
        &paths,
        "moved",
        Some(&wt_a),
        GrantChange::Revoke,
        &mut Vec::new(),
        Some(KeyFault::AfterScopedPublish),
    )
    .unwrap_err();
    assert!(err.message.contains("already in effect"), "{err}");
    let hint = err.hint.unwrap();
    assert!(
        hint.contains("sandyard key ls") && !hint.contains("sandyard key revoke"),
        "{hint}"
    );
    let left = load_stored_key(&paths, "moved").unwrap().projects.unwrap();
    assert_eq!(left.len(), 1);
    assert!(left[0].is_project(&repo_b));
}
