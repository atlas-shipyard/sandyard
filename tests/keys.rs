//! Integration tests for `sandyard key` (F66 host store & binding, F72 sign-in hosts).

use std::fs::{self, File, Permissions};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sandyard::keys::{
    MAX_API_KEY_NAME_LEN, binding_matches_request, keys_dir_path, list_key_bindings,
    load_key_binding, load_key_for_use, load_key_for_use_with_creds_bin, run_key_add_with,
    run_key_add_with_after_secret_write, run_key_ls_with, run_key_rm_with, validate_key_binding,
};
use sandyard::presets::get_preset;
use sandyard::secrets::{
    MAX_SECRET_BYTES, SecretBytes, SecretScope, StorageMode, list_scoped, read_scoped, read_secret,
    remove_scoped, secrets_dir_path, store_scoped, store_secret, store_secret_with_policy_paths,
};
use sandyard::types::{
    KeyBinding, NOT_BUILT_EXIT_CODE, PresetKind, REFUSAL_EXIT_CODE, RefusalKind, SandyardPaths,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_sandyard");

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
    let [home, config, data, state, runtime] = ensure_cli_env_dirs(base);
    let mut cmd = Command::new(PROGRAM);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_STATE_HOME", &state)
        .env("XDG_RUNTIME_DIR", &runtime)
        .args(args)
        .stdin(stdin_mode)
        .stdout(stdout_mode)
        .stderr(stderr_mode);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.spawn().expect("spawn sandyard")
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

/// Independent harmless probe of `/usr/bin/systemd-creds --user` so the storage test pins the
/// exact backend expected on this host rather than silently accepting either.
fn independent_systemd_creds_user_works() -> bool {
    let bin = Path::new("/usr/bin/systemd-creds");
    if !bin.is_file() {
        return false;
    }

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
    let major = version_text
        .trim_start()
        .strip_prefix("systemd ")
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u32>().ok()
        });

    let probe_bytes = b"sandyard-independent-probe";
    let run = |args: &[&str], input: &[u8]| -> Result<Vec<u8>, String> {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            cmd.env("XDG_RUNTIME_DIR", rt);
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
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
                    return Err("timed out".to_owned());
                }
            }
        };
        if !status.success() {
            return Err(format!("exit {:?}", status.code()));
        }
        let mut out = Vec::new();
        child
            .stdout
            .take()
            .ok_or("missing stdout")?
            .read_to_end(&mut out)
            .map_err(|e| format!("read stdout: {e}"))?;
        Ok(out)
    };

    if major.is_some_and(|v| v < 256) {
        assert!(
            run(
                &[
                    "--user",
                    "--no-ask-password",
                    "encrypt",
                    "--name=sandyard-probe",
                    "-",
                    "-",
                ],
                probe_bytes,
            )
            .is_err(),
            "systemd < 256 must not unexpectedly accept --user without sudo"
        );
        return false;
    }

    let varlink_present = fs::symlink_metadata("/run/systemd/io.systemd.Credentials")
        .is_ok_and(|m| m.file_type().is_socket());

    let mut last_err = String::new();
    for attempt in 0..3 {
        let ct = match run(
            &[
                "--user",
                "--no-ask-password",
                "encrypt",
                "--name=sandyard-probe",
                "-",
                "-",
            ],
            probe_bytes,
        ) {
            Ok(ct) => ct,
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(250 * (attempt + 1)));
                continue;
            }
        };
        match run(
            &[
                "--user",
                "--no-ask-password",
                "--refuse-null",
                "--newline=no",
                "decrypt",
                "--name=sandyard-probe",
                "-",
                "-",
            ],
            &ct,
        ) {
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
    let sdir = secrets_dir_path(&paths).unwrap();
    assert_eq!(fs::metadata(&kdir).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(&sdir).unwrap().mode() & 0o7777, 0o700);

    let binding_file = kdir.join("model.json");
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

    // Roundtrip load returns the exact binding and secret.
    let (loaded_binding, loaded_secret) = load_key_for_use(&paths, "model").unwrap();
    assert_eq!(loaded_binding, sample_binding("model"));
    assert_eq!(loaded_secret.as_bytes(), planted_secret.as_bytes());

    // Tampering permissions/links/symlinks on `keys/` must fail closed (`UnsafeFolder`).
    fs::set_permissions(&binding_file, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        load_key_binding(&paths, "model").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert!(load_key_binding(&paths, "model").is_ok());

    let extra_link = kdir.join(".extra-hardlink");
    fs::hard_link(&binding_file, &extra_link).unwrap();
    assert_eq!(
        load_key_binding(&paths, "model").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(&extra_link).unwrap();
    assert!(load_key_binding(&paths, "model").is_ok());

    let outside_json = tmp.path().join("outside-binding.json");
    fs::write(&outside_json, &binding_bytes).unwrap();
    fs::set_permissions(&outside_json, Permissions::from_mode(0o600)).unwrap();
    symlink(&outside_json, kdir.join("sym.json")).unwrap();
    assert_eq!(
        load_key_binding(&paths, "sym").unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(kdir.join("sym.json")).unwrap();

    // Unexpected non-.json file in `keys/` is refused.
    fs::write(kdir.join("stray.txt"), b"x").unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::remove_file(kdir.join("stray.txt")).unwrap();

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

    // Weakening `keys/` directory mode (`0755`) is refused.
    fs::set_permissions(&kdir, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        list_key_bindings(&paths).unwrap_err().kind,
        RefusalKind::UnsafeFolder
    );
    fs::set_permissions(&kdir, Permissions::from_mode(0o700)).unwrap();

    // Tampered or hand-written binding JSON on disk is re-validated on load (`M6` must turn red):
    // name mismatch, wildcard host, F72 sign-in host, IP host, port 80, and root path `/`.
    let saved_binding_bytes = binding_bytes;
    let mut bad_name = sample_binding("other");
    bad_name.name = "other".to_owned();
    fs::write(&binding_file, serde_json::to_vec(&bad_name).unwrap()).unwrap();
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_key_binding(&paths, "model").unwrap_err().kind,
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
        let mut tampered = sample_binding("model");
        mutate(&mut tampered);
        fs::write(&binding_file, serde_json::to_vec(&tampered).unwrap()).unwrap();
        fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_key_binding(&paths, "model").unwrap_err().kind,
            RefusalKind::InvalidRules,
            "load_key_binding must re-validate {tamper_desc}"
        );
        assert_eq!(
            load_key_for_use(&paths, "model").unwrap_err().kind,
            RefusalKind::InvalidRules,
            "load_key_for_use must re-validate {tamper_desc}"
        );
        assert_eq!(
            list_key_bindings(&paths).unwrap_err().kind,
            RefusalKind::InvalidRules,
            "list_key_bindings must re-validate {tamper_desc}"
        );
    }

    fs::write(&binding_file, &saved_binding_bytes).unwrap();
    fs::set_permissions(&binding_file, Permissions::from_mode(0o600)).unwrap();
    assert!(load_key_binding(&paths, "model").is_ok());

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
    let mock_script = r#"#!/usr/bin/python3 -I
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
    fs::write(&mock_creds, mock_script).unwrap();
    fs::set_permissions(&mock_creds, Permissions::from_mode(0o700)).unwrap();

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

    let (b, s) = load_key_for_use_with_creds_bin(&enc_paths, "encmodel", &mock_creds).unwrap();
    assert_eq!(b, sample_binding("encmodel"));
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
    fs::write(&flaky_creds, flaky_script).unwrap();
    fs::set_permissions(&flaky_creds, Permissions::from_mode(0o700)).unwrap();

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
    fs::write(&hung_creds, "#!/bin/sh\nexec sleep 60\n").unwrap();
    fs::set_permissions(&hung_creds, Permissions::from_mode(0o700)).unwrap();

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
        elapsed < Duration::from_secs(45),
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
    fs::write(
        &v255_creds,
        "#!/bin/sh\necho \"systemd-creds: unrecognized option '--user'\" >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&v255_creds, Permissions::from_mode(0o700)).unwrap();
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
            std::thread::spawn(move || {
                let name = format!("c{i}");
                let secret = format!("concurrent-key-secret-{i}\n");
                let out = run_cli_with_stdin(
                    &b,
                    &[
                        "key",
                        "add",
                        &name,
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
    fs::write(
        &fail_bin,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 262 (arch)\"; exit 0; fi\necho \"Failed to encrypt: io.systemd.System\" >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fail_bin, Permissions::from_mode(0o700)).unwrap();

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

// ---------------------------------------------------------------------------
// 2. Atomic-like locked key + binding updates (Must-Change 1)
// ---------------------------------------------------------------------------

#[test]
fn f66_failed_or_concurrent_key_add_never_mixes_new_secret_with_old_binding() {
    let tmp = target_tempdir();

    // A. Exact review reproduction: existing key `x` bound to service A, `.x.json.tmp` dir blocks
    //    update to service B; `key add` must refuse and `secrets/api-key.x` must stay KEY-A!
    let base_a = tmp.path().join("repro-a");
    let paths_a = paths_for_cli_base(&base_a);
    let out_a = run_cli_with_stdin(
        &base_a,
        &[
            "key",
            "add",
            "x",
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
    fs::create_dir(kdir_a.join(".x.json.tmp")).unwrap();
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
    fs::remove_dir(kdir_a.join(".x.json.tmp")).unwrap();

    let (loaded_b, loaded_s) = load_key_for_use(&paths_a, "x").unwrap();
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

    let err = run_key_add_with_after_secret_write(
        &paths_a,
        &binding_b,
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-B\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        Box::new(|| {
            Err(std::io::Error::other(
                "simulated ENOSPC before binding rename",
            ))
        }),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InternalError);

    let (after_b, after_s) = load_key_for_use(&paths_a, "x").unwrap();
    assert_eq!(after_b.host, "api.service-a.com");
    assert_eq!(after_s.as_bytes(), b"KEY-FOR-SERVICE-A");

    // C. Simulated crash/SIGKILL leaving `.pending.x` between secret write and binding write
    //    (old binding `api.service-a.com` on disk beside crashed secret `KEY-FOR-SERVICE-B`):
    //    both `load_key_binding` and `load_key_for_use` MUST refuse, `key ls` flags it, and
    //    any later failed `key add` (on EITHER secret-write or binding-write failure) MUST leave
    //    `.pending.x` in place rather than restoring or exposing mismatched key material.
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
    fs::write(&fail_creds, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_creds, Permissions::from_mode(0o700)).unwrap();
    let secret_fail_err = run_key_add_with(
        &paths_a,
        &binding_c,
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-C\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(&fail_creds),
    )
    .unwrap_err();
    assert_eq!(secret_fail_err.kind, RefusalKind::MissingProtection);
    assert!(
        pending_path.exists(),
        "secret-write failure after crash must preserve existing .pending.x"
    );
    assert_eq!(
        load_key_binding(&paths_a, "x").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert_eq!(
        load_key_for_use(&paths_a, "x").unwrap_err().kind,
        RefusalKind::MissingProtection
    );

    // C2. Later `key add` succeeds at secret write but fails before binding rename: `.pending.x`
    //     MUST still remain intact so readers never see a new secret under `api.service-a.com`.
    let bind_fail_err = run_key_add_with_after_secret_write(
        &paths_a,
        &binding_c,
        false,
        &mut Cursor::new(b"KEY-FOR-SERVICE-C\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        Box::new(|| {
            Err(std::io::Error::other(
                "simulated ENOSPC after crash recovery secret write",
            ))
        }),
    )
    .unwrap_err();
    assert_eq!(bind_fail_err.kind, RefusalKind::InternalError);
    assert!(
        pending_path.exists(),
        "binding-write failure after crash must preserve existing .pending.x"
    );
    assert_eq!(
        load_key_binding(&paths_a, "x").unwrap_err().kind,
        RefusalKind::MissingProtection
    );
    assert_eq!(
        load_key_for_use(&paths_a, "x").unwrap_err().kind,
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
    assert!(!kdir_a.join("x.json").exists());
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
    run_key_add_with(
        &paths_a,
        &binding_y,
        false,
        &mut Cursor::new(b"RECOVERED-SECRET-Y\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
    )
    .unwrap();
    assert!(!pending_y.exists());
    let (rec_b, rec_s) = load_key_for_use(&paths_a, "y").unwrap();
    assert_eq!(rec_b, binding_y);
    assert_eq!(rec_s.as_bytes(), b"RECOVERED-SECRET-Y");

    // D. Two concurrent `sandyard key add` processes racing for the same key name:
    //    the stored (binding, secret) pair must NEVER mix service A with key B or vice versa.
    let base_race = tmp.path().join("race");
    let paths_race = paths_for_cli_base(&base_race);
    for round in 0..8 {
        let b1 = base_race.clone();
        let b2 = base_race.clone();
        let h1 = std::thread::spawn(move || {
            run_cli_with_stdin(
                &b1,
                &[
                    "key",
                    "add",
                    "shared",
                    "--host",
                    "api.service-a.com",
                    "--header",
                    "x-api-key",
                    "--method",
                    "POST",
                    "--path",
                    "/v1/",
                ],
                b"RACE-KEY-ALPHA\n",
            )
        });
        let h2 = std::thread::spawn(move || {
            run_cli_with_stdin(
                &b2,
                &[
                    "key",
                    "add",
                    "shared",
                    "--host",
                    "api.service-b.com",
                    "--header",
                    "authorization",
                    "--method",
                    "GET",
                    "--path",
                    "/v2/",
                ],
                b"RACE-KEY-BETA\n",
            )
        });
        let r1 = h1.join().unwrap();
        assert_eq!(
            r1.status.code(),
            Some(0),
            "round {round} h1 failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&r1.stdout),
            String::from_utf8_lossy(&r1.stderr)
        );
        let r2 = h2.join().unwrap();
        assert_eq!(
            r2.status.code(),
            Some(0),
            "round {round} h2 failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&r2.stdout),
            String::from_utf8_lossy(&r2.stderr)
        );

        let (rb, rs) = load_key_for_use(&paths_race, "shared").unwrap();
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
    //    or `load_key_for_use`.
    let base_stall = tmp.path().join("stdin-stall");
    let paths_stall = paths_for_cli_base(&base_stall);
    let steady_out = run_cli_with_stdin(
        &base_stall,
        &[
            "key",
            "add",
            "steady",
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
    let (steady_b, steady_s) = load_key_for_use(&paths_stall, "steady").unwrap();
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
    let (_, slow_s) = load_key_for_use(&paths_stall, "slow").unwrap();
    assert_eq!(slow_s.as_bytes(), b"SLOW-KEY-3344");
}

// ---------------------------------------------------------------------------
// 3. Stdin-only key input, live child /proc inspection, & real positive controls (Must-Change 3)
// ---------------------------------------------------------------------------

#[test]
fn f66_key_add_child_is_non_dumpable_and_never_leaks_with_real_positive_controls() {
    let tmp = target_tempdir();
    let base = tmp.path().join("leak-check");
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
    // turn red if `make_process_non_dumpable()` is removed from `run_key_add_inner`!).
    // Note: the live child's `/proc/<pid>/environ` is NOT scanned for secrets later because that
    // file is unreadable (`PermissionDenied`) by design; non-dumpability itself is the protection.
    let mut live_child = spawn_cli(
        &base,
        &[
            "key",
            "add",
            cmd_control_marker,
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

    let (loaded_binding, loaded_secret) = load_key_for_use(&paths, cmd_control_marker).unwrap();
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

#[test]
fn f66_refuses_too_wide_bindings_and_enforces_host_port_method_path_header() {
    let tmp = target_tempdir();
    let base = tmp.path().join("wide-cli");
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
        let out = run_cli_with_stdin(&base, args, b"planted-key-123456\n");
        assert_eq!(
            out.status.code(),
            Some(REFUSAL_EXIT_CODE),
            "{label}: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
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
    let sdir = secrets_dir_path(&paths).unwrap();

    // If `secrets/` has unsafe mode `0755`, `key rm` must refuse BEFORE deleting `keys/alpha.json`!
    fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
    let rm_blocked = run_cli_with_stdin(&base, &["key", "rm", "alpha"], b"");
    assert_eq!(rm_blocked.status.code(), Some(REFUSAL_EXIT_CODE));
    assert!(
        kdir.join("alpha.json").exists(),
        "key rm must keep binding intact when secrets store refuses"
    );
    fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();

    // Rotate `alpha` via `key add alpha` with updated key and multiple paths.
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

    let (b, s) = load_key_for_use(&paths, "alpha").unwrap();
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
    assert!(!sdir.join("api-key.alpha").exists());
    assert_eq!(
        list_scoped(&paths, SecretScope::ApiKey).unwrap(),
        vec!["beta"]
    );
    assert_eq!(list_key_bindings(&paths).unwrap().len(), 1);
    assert_eq!(
        load_key_binding(&paths, "alpha").unwrap_err().kind,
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
    for dir in [&kdir, &sdir] {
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
// 7. Interactive PTY: no-echo, > 4,095 bytes whole, > 64 KiB refused (M12),
//    and Ctrl-C restores ECHO
// ---------------------------------------------------------------------------

#[test]
fn interactive_pty_disables_echo_reads_over_4095_bytes_enforces_limit_and_restores_on_sigint() {
    let tmp = target_tempdir();

    // A. Typed 5,000-byte key (> 4,095 canonical limit) is stored whole and never echoed.
    let base_5k = tmp.path().join("pty-5k");
    let paths_5k = paths_for_cli_base(&base_5k);
    let (mut master, slave) = open_pty_pair();
    let mut child = spawn_cli(
        &base_5k,
        &[
            "key",
            "add",
            "pty5k",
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

    let (_, loaded) = load_key_for_use(&paths_5k, "pty5k").unwrap();
    assert_eq!(loaded.as_bytes().len(), 5000);
    assert_eq!(loaded.as_bytes(), pty_secret.as_bytes());

    // B. Typing > 64 KiB on a PTY is refused (`M12` must turn red when length limit is removed).
    let base_over = tmp.path().join("pty-over");
    let (mut master_over, slave_over) = open_pty_pair();
    let mut child_over = spawn_cli(
        &base_over,
        &[
            "key",
            "add",
            "ptyover",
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
    let (mut master_sig, slave_sig) = open_pty_pair();
    let mut child_sig = spawn_cli(
        &base_sig,
        &[
            "key",
            "add",
            "ptysig",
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
