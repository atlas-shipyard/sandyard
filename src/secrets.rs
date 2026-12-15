//! The secret store: keys that live outside every yard.
//!
//! Secrets live in `~/.local/share/sandyard/secrets/` (or `$XDG_DATA_HOME/sandyard/secrets/`),
//! never inside any yard's home or project copy. Where `systemd-creds --user` encrypts and
//! decrypts without administrator rights (systemd 256 or newer with a configured host/TPM2
//! credential key), secrets are stored encrypted and bound to their secret name; otherwise they
//! are stored in owner-only `0600` files inside the `0700` `secrets` directory.
//!
//! Every access verifies the ancestor path, pins the `0700` directory with `openat2`
//! (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`), refuses symlinks, hardlinks, non-regular files,
//! wrong owners, and modes other than `0600`, and writes new values atomically via a `0600`
//! staging file, `fsync`, and `rename`. Secret bytes are zeroed on drop and never appear in
//! `Debug` output, error messages, command lines, environment variables, or logs.

use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::folders::{
    anchor, at, child, ensure_private_dir, error, only_ours, owned, pinned, private, refuse,
    trusted,
};
use crate::types::{Refusal, RefusalKind, SandyardPaths, SandyardResult, escape_control_chars};
use crate::yards::{names, optional, regular, wait_lock};

/// Production path to `systemd-creds`. Never resolved through an untrusted `PATH`.
const SYSTEMD_CREDS_BIN: &str = "/usr/bin/systemd-creds";

/// Maximum plaintext secret size accepted by the store (64 KiB).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Maximum on-disk envelope size (Base64 expansion + `systemd-creds` header + store header).
const MAX_ENVELOPE_BYTES: u64 = 192 * 1024;

/// Timeout for `systemd-creds --user` subprocess calls so a wedged varlink socket cannot hang.
const SYSTEMD_CREDS_TIMEOUT: Duration = Duration::from_secs(5);

const HEADER_SYSTEMD_CREDS: &[u8] = b"sandyard-secret-v1:systemd-creds\n";
const HEADER_RAW: &[u8] = b"sandyard-secret-v1:raw\n";
const PROBE_NAME: &str = "sandyard-probe";
const PROBE_BYTES: &[u8] = b"sandyard-creds-probe";

/// How a stored secret was written on host disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMode {
    /// Encrypted via `systemd-creds --user` inside an owner-only `0600` file.
    SystemdCredsUser,
    /// Stored directly inside an owner-only `0600` file because `systemd-creds --user` is
    /// unavailable without administrator rights.
    PrivateFile,
}

/// Distinct namespaces inside `~/.local/share/sandyard/secrets/` so user-chosen key names
/// (`sandyard key add NAME`) can never collide with Sandyard's GitHub App private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretScope {
    /// Private key of the owner's GitHub App (`sandyard push on`).
    GitHubApp,
    /// Service-bound API keys (`sandyard key add`).
    ApiKey,
}

impl SecretScope {
    const fn prefix(self) -> &'static str {
        match self {
            Self::GitHubApp => "github-app.",
            Self::ApiKey => "api-key.",
        }
    }
}

/// In-memory secret buffer that redacts [`fmt::Debug`] and zeroes its memory when dropped.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time length + byte comparison so callers comparing placeholders or secrets
        // do not leak prefix matches through timing.
        if self.0.len() != other.0.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&a, &b) in self.0.iter().zip(&other.0) {
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }
}

impl Eq for SecretBytes {}

#[cfg(test)]
thread_local! {
    static LAST_DROPPED_SNAPSHOT: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zero_slice(&mut self.0);
        #[cfg(test)]
        LAST_DROPPED_SNAPSHOT.with(|slot| {
            if let Some(buf) = slot.borrow_mut().as_mut() {
                buf.clear();
                buf.extend_from_slice(&self.0);
            }
        });
    }
}

fn zero_slice(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Marks the current process non-dumpable (`PR_SET_DUMPABLE = 0`) before holding secret bytes in
/// memory so a crash cannot leave private keys or tokens in a core dump.
pub fn make_process_non_dumpable() -> SandyardResult<()> {
    // SAFETY: `PR_SET_DUMPABLE` takes plain integer arguments and dereferences no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(Refusal::new(
            RefusalKind::InternalError,
            format!("Could not disable core dumps before handling secrets: {err}"),
        ));
    }
    Ok(())
}

/// Validates a secret identifier (single path component, ASCII `[A-Za-z0-9._-]`, not starting
/// with `.`, 1..=128 bytes).
pub fn validate_secret_name(name: &str) -> SandyardResult<()> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The name of a secret has only letters, digits, `.`, `_` and `-`, does not begin \
                 with a dot, and is at most 128 characters: {}",
                escape_control_chars(name, false)
            ),
        ));
    }
    Ok(())
}

fn scoped_name(scope: SecretScope, name: &str) -> SandyardResult<String> {
    validate_secret_name(name)?;
    let full = format!("{}{name}", scope.prefix());
    validate_secret_name(&full)?;
    Ok(full)
}

/// Returns the expected path of the `secrets` directory (`~/.local/share/sandyard/secrets`)
/// derived from [`SandyardPaths`].
pub fn secrets_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    let base = paths
        .yards_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid Sandyard data directory"))?;
    Ok(base.join("secrets"))
}

/// Resolves symlinks only in the XDG prefix above `sandyard/secrets`, verifying that every
/// ancestor from `/` down to that prefix is owned by root or the current user and cannot be
/// written by other users. Below that prefix, symlinks are refused. A broken symlink in the XDG
/// prefix is refused rather than treated as missing.
fn resolved_secrets_dir_path(paths: &SandyardPaths) -> SandyardResult<(PathBuf, bool)> {
    let raw = secrets_dir_path(paths)?;
    let xdg_prefix = raw
        .ancestors()
        .nth(2)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid secrets directory path"))?;
    let mut existing = xdg_prefix;
    while let Err(e) = existing.symlink_metadata() {
        let above = existing.parent().filter(|p| !p.as_os_str().is_empty());
        let above = above.filter(|_| e.kind() == ErrorKind::NotFound);
        existing = above.ok_or_else(|| at(&raw)(error(e)))?;
    }
    let prefix_exists = existing == xdg_prefix;
    let tail = raw.strip_prefix(existing).map_err(refuse)?;
    Ok((
        trusted(existing).map_err(at(&raw))?.join(tail),
        prefix_exists,
    ))
}

/// Creates (if needed) and pins the `0700` `secrets` directory, verifying every ancestor along
/// the path via [`ensure_private_dir`].
fn ensure_secrets_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, File)> {
    let (dir_path, _) = resolved_secrets_dir_path(paths)?;
    let checked = ensure_private_dir(&dir_path)?;
    let fd: File = checked.into_fd().into();
    private(&fd).map_err(at(&dir_path))?;
    Ok((dir_path, fd))
}

/// Opens an existing `secrets` directory without creating anything, verifying `RESOLVE_NO_SYMLINKS`
/// below the XDG prefix, ownership, and exact `0700` permissions.
fn open_existing_secrets_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, Option<File>)> {
    let (dir_path, prefix_exists) = resolved_secrets_dir_path(paths)?;
    if !prefix_exists {
        return Ok((dir_path, None));
    }
    let prefix = dir_path
        .ancestors()
        .nth(2)
        .ok_or_else(|| refuse("invalid secrets directory path"))?;
    let base = anchor(prefix)?;
    let rel = dir_path.strip_prefix(prefix).map_err(refuse)?;
    let mut cur = base;
    let mut cur_path = prefix.to_path_buf();
    for part in rel.components() {
        let name = Path::new(part.as_os_str());
        cur_path.push(name);
        match child(&cur, name) {
            Ok(next) => {
                let m = next.metadata().map_err(error).map_err(at(&cur_path))?;
                owned(&m).map_err(at(&cur_path))?;
                if !m.is_dir() {
                    return Err(at(&cur_path)(refuse("expected directory")));
                }
                if cur_path != dir_path && !only_ours(&m, None) {
                    let mode = m.mode() & 0o7777;
                    return Err(at(&cur_path)(refuse(format!(
                        "others can write to the folder (mode {mode:04o})"
                    ))));
                }
                cur = next;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((dir_path, None)),
            Err(e) => return Err(at(&cur_path)(error(e))),
        }
    }
    private(&cur).map_err(at(&dir_path))?;
    Ok((dir_path, Some(cur)))
}

/// Stores `secret` under `name` inside the secret store, encrypting with `systemd-creds --user`
/// when available without administrator rights and falling back to an owner-only `0600` file.
pub fn store_secret(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
) -> SandyardResult<StorageMode> {
    store_secret_inner(paths, name, secret, Path::new(SYSTEMD_CREDS_BIN), || Ok(()))
}

/// Stores `secret` in `scope` under `name`.
pub fn store_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    secret: &[u8],
) -> SandyardResult<StorageMode> {
    let full = scoped_name(scope, name)?;
    store_secret(paths, &full, secret)
}

/// Reads and decrypts `name` from the secret store.
pub fn read_secret(paths: &SandyardPaths, name: &str) -> SandyardResult<SecretBytes> {
    read_secret_inner(paths, name, Path::new(SYSTEMD_CREDS_BIN))
}

/// Reads and decrypts `name` in `scope` from the secret store.
pub fn read_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<SecretBytes> {
    let full = scoped_name(scope, name)?;
    read_secret(paths, &full)
}

/// Returns whether a valid `0600` secret entry exists for `name` (refusing unsafe folders or
/// unsafe file permissions rather than treating them as missing).
pub fn secret_exists(paths: &SandyardPaths, name: &str) -> SandyardResult<bool> {
    validate_secret_name(name)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(false);
    };
    let file_path = dir_path.join(name);
    let Some(entry) = optional(&dir, name).map_err(at(&file_path))? else {
        return Ok(false);
    };
    regular(&entry).map_err(at(&file_path))?;
    Ok(true)
}

/// Returns whether a valid `0600` secret entry exists for `name` in `scope`.
pub fn secret_exists_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<bool> {
    let full = scoped_name(scope, name)?;
    secret_exists(paths, &full)
}

/// Removes `name` from the secret store. Returns `Ok(true)` if removed and `Ok(false)` if absent.
pub fn remove_secret(paths: &SandyardPaths, name: &str) -> SandyardResult<bool> {
    validate_secret_name(name)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(false);
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_lock(&lock_file, "the folder of secrets")?;

    let file_path = dir_path.join(name);
    let Some(entry) = optional(&dir, name).map_err(at(&file_path))? else {
        return Ok(false);
    };
    let m = entry.metadata().map_err(error).map_err(at(&file_path))?;
    owned(&m).map_err(at(&file_path))?;
    if !m.is_file() {
        return Err(at(&file_path)(refuse("expected regular secret file")));
    }
    fs::remove_file(pinned(&dir).join(name))
        .map_err(error)
        .map_err(at(&file_path))?;
    let _ = lock_file.sync_all();
    Ok(true)
}

/// Removes `name` in `scope` from the secret store.
pub fn remove_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<bool> {
    let full = scoped_name(scope, name)?;
    remove_secret(paths, &full)
}

/// Lists all stored secret names in sorted order without reading their contents. Every entry in
/// the folder is checked for `0600` single-link regular-file ownership.
pub fn list_secrets(paths: &SandyardPaths) -> SandyardResult<Vec<String>> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry_name in names(&dir).map_err(at(&dir_path))? {
        if entry_name.starts_with('.') {
            continue;
        }
        validate_secret_name(&entry_name)?;
        let file_path = dir_path.join(&entry_name);
        let entry = child(&dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        regular(&entry).map_err(at(&file_path))?;
        out.push(entry_name);
    }
    Ok(out)
}

/// Lists secret names belonging to `scope` (with the scope prefix stripped) in sorted order.
pub fn list_scoped(paths: &SandyardPaths, scope: SecretScope) -> SandyardResult<Vec<String>> {
    let prefix = scope.prefix();
    let all = list_secrets(paths)?;
    Ok(all
        .into_iter()
        .filter_map(|entry| entry.strip_prefix(prefix).map(str::to_owned))
        .collect())
}

/// Test-only entry point that uses `creds_bin` for `systemd-creds --user`. Release builds cannot
/// call this and always use `/usr/bin/systemd-creds` via [`store_secret`].
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn store_secret_with_creds_bin(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
) -> SandyardResult<StorageMode> {
    store_secret_inner(paths, name, secret, creds_bin, || Ok(()))
}

/// Test-only entry point that uses `creds_bin` for `systemd-creds --user`. Release builds cannot
/// call this and always use `/usr/bin/systemd-creds` via [`read_secret`].
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn read_secret_with_creds_bin(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    read_secret_inner(paths, name, creds_bin)
}

fn read_secret_inner(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    make_process_non_dumpable()?;
    validate_secret_name(name)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Err(missing_secret_refusal(name));
    };
    let file_path = dir_path.join(name);
    let found = match child(&dir, Path::new(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(missing_secret_refusal(name)),
        Err(e) => return Err(at(&file_path)(error(e))),
    };
    regular(&found).map_err(at(&file_path))?;

    let mut raw = Vec::new();
    let open = File::open(pinned(&found))
        .map_err(error)
        .map_err(at(&file_path))?;
    if let Err(e) = open.take(MAX_ENVELOPE_BYTES + 1).read_to_end(&mut raw) {
        zero_slice(&mut raw);
        return Err(at(&file_path)(error(e)));
    }
    if raw.len() as u64 > MAX_ENVELOPE_BYTES {
        zero_slice(&mut raw);
        return Err(at(&file_path)(refuse("secret file exceeds size limit")));
    }

    let result = if let Some(ciphertext) = raw.strip_prefix(HEADER_SYSTEMD_CREDS) {
        let decrypted = systemd_creds_decrypt(creds_bin, name, ciphertext).map_err(|reason| {
            at(&file_path)(refuse(format!(
                "encrypted secret `{}` could not be decrypted ({reason})",
                escape_control_chars(name, false)
            )))
        })?;
        if decrypted.is_empty() || decrypted.len() > MAX_SECRET_BYTES {
            return Err(at(&file_path)(refuse(
                "decrypted secret has an invalid length",
            )));
        }
        Ok(decrypted)
    } else if let Some(plaintext) = raw.strip_prefix(HEADER_RAW) {
        if plaintext.is_empty() || plaintext.len() > MAX_SECRET_BYTES {
            zero_slice(&mut raw);
            return Err(at(&file_path)(refuse("secret file has an invalid length")));
        }
        Ok(SecretBytes::new(plaintext.to_vec()))
    } else {
        Err(at(&file_path)(refuse(
            "secret file does not have a valid Sandyard secret header",
        )))
    };
    zero_slice(&mut raw);
    result
}

fn missing_secret_refusal(name: &str) -> Refusal {
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "No stored secret named `{}` was found.",
            escape_control_chars(name, false)
        ),
    )
}

fn store_secret_inner(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
    after_half: impl FnOnce() -> io::Result<()>,
) -> SandyardResult<StorageMode> {
    make_process_non_dumpable()?;
    validate_secret_name(name)?;
    if secret.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A secret cannot be empty.",
        ));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Secret exceeds the {MAX_SECRET_BYTES}-byte limit."),
        ));
    }

    let (dir_path, dir) = ensure_secrets_dir(paths)?;
    let (mode, mut envelope) = build_envelope(creds_bin, name, secret)?;
    let write_res = write_atomic(&dir, &dir_path, name, &envelope, after_half);
    zero_slice(&mut envelope);
    write_res?;
    Ok(mode)
}

fn build_envelope(
    creds_bin: &Path,
    name: &str,
    secret: &[u8],
) -> SandyardResult<(StorageMode, Vec<u8>)> {
    if systemd_creds_user_available(creds_bin) {
        let ciphertext = systemd_creds_encrypt(creds_bin, name, secret).map_err(|reason| {
            Refusal::new(
                RefusalKind::InternalError,
                format!(
                    "`systemd-creds --user` passed its probe but failed to encrypt ({reason})."
                ),
            )
        })?;
        // Verify roundtrip decryption before committing so an unreadable blob can never be saved.
        let roundtrip = systemd_creds_decrypt(creds_bin, name, &ciphertext).map_err(|reason| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("`systemd-creds --user` failed roundtrip verification ({reason})."),
            )
        })?;
        if roundtrip.as_bytes() != secret {
            return Err(Refusal::new(
                RefusalKind::InternalError,
                "`systemd-creds --user` roundtrip verification did not return the same bytes.",
            ));
        }
        let mut out = Vec::with_capacity(HEADER_SYSTEMD_CREDS.len() + ciphertext.len());
        out.extend_from_slice(HEADER_SYSTEMD_CREDS);
        out.extend_from_slice(&ciphertext);
        Ok((StorageMode::SystemdCredsUser, out))
    } else {
        let mut out = Vec::with_capacity(HEADER_RAW.len() + secret.len());
        out.extend_from_slice(HEADER_RAW);
        out.extend_from_slice(secret);
        Ok((StorageMode::PrivateFile, out))
    }
}

/// Probes whether `creds_bin --user` can encrypt and decrypt a harmless marker without `sudo` or
/// password prompts. Never passes any real secret.
fn systemd_creds_user_available(creds_bin: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(creds_bin) else {
        return false;
    };
    if !meta.is_file() || (meta.mode() & 0o111 == 0) {
        return false;
    }
    let Ok(encrypted) = systemd_creds_encrypt(creds_bin, PROBE_NAME, PROBE_BYTES) else {
        return false;
    };
    let Ok(decrypted) = systemd_creds_decrypt(creds_bin, PROBE_NAME, &encrypted) else {
        return false;
    };
    decrypted.as_bytes() == PROBE_BYTES
}

fn systemd_creds_encrypt(
    creds_bin: &Path,
    name: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let name_arg = format!("--name={name}");
    let out = run_creds_subprocess(
        creds_bin,
        &[
            "--user",
            "--no-ask-password",
            "encrypt",
            &name_arg,
            "-",
            "-",
        ],
        plaintext,
    )?;
    if out.is_empty() {
        return Err("empty encrypted output".to_owned());
    }
    Ok(out)
}

fn systemd_creds_decrypt(
    creds_bin: &Path,
    name: &str,
    ciphertext: &[u8],
) -> Result<SecretBytes, String> {
    let name_arg = format!("--name={name}");
    let out = run_creds_subprocess(
        creds_bin,
        &[
            "--user",
            "--no-ask-password",
            "--refuse-null",
            "--newline=no",
            "decrypt",
            &name_arg,
            "-",
            "-",
        ],
        ciphertext,
    )?;
    Ok(SecretBytes::new(out))
}

/// Runs `creds_bin` with a cleared environment and pipes `input` over stdin so no secret ever
/// appears in `argv`, environment variables, or temporary files. Never echoes stdout or stderr
/// into returned error strings.
fn run_creds_subprocess(creds_bin: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new(creds_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;

    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;

    // Drain stdout on a helper thread while writing stdin so payloads larger than the OS pipe
    // buffer (64 KiB) can never deadlock.
    let reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stdout.take(MAX_ENVELOPE_BYTES + 1).read_to_end(&mut buf)?;
        Ok(buf)
    });

    let write_res = stdin.write_all(input);
    drop(stdin);

    let deadline = Instant::now() + SYSTEMD_CREDS_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Ok(Ok(mut partial)) = reader.join() {
                    zero_slice(&mut partial);
                }
                return Err("timed out".to_owned());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Ok(Ok(mut partial)) = reader.join() {
                    zero_slice(&mut partial);
                }
                return Err(format!("wait failed: {e}"));
            }
        }
    };

    let mut out = reader
        .join()
        .map_err(|_| "stdout reader panicked".to_owned())?
        .map_err(|e| format!("stdout read failed: {e}"))?;

    if let Err(e) = write_res {
        zero_slice(&mut out);
        return Err(format!("stdin write failed: {e}"));
    }
    if !status.success() {
        zero_slice(&mut out);
        return Err(match status.code() {
            Some(code) => format!("exited with status {code}"),
            None => "terminated by signal".to_owned(),
        });
    }
    if out.len() as u64 > MAX_ENVELOPE_BYTES {
        zero_slice(&mut out);
        return Err("output exceeded size limit".to_owned());
    }
    Ok(out)
}

fn write_atomic(
    dir: &File,
    dir_path: &Path,
    name: &str,
    envelope: &[u8],
    after_half: impl FnOnce() -> io::Result<()>,
) -> SandyardResult<()> {
    private(dir).map_err(at(dir_path))?;
    let lock_file = File::open(pinned(dir))
        .map_err(error)
        .map_err(at(dir_path))?;
    wait_lock(&lock_file, "the folder of secrets")?;

    // If an existing destination entry is present, refuse to overwrite a directory or symlink.
    let file_path = dir_path.join(name);
    if let Some(existing) = optional(dir, name).map_err(at(&file_path))? {
        let m = existing.metadata().map_err(error).map_err(at(&file_path))?;
        owned(&m).map_err(at(&file_path))?;
        if !m.is_file() {
            return Err(at(&file_path)(refuse("destination is not a regular file")));
        }
    }

    let temp_name = format!(".{name}.tmp");
    let temp_check_path = dir_path.join(&temp_name);
    if let Some(stale) = optional(dir, &temp_name).map_err(at(&temp_check_path))? {
        let m = stale
            .metadata()
            .map_err(error)
            .map_err(at(&temp_check_path))?;
        owned(&m).map_err(at(&temp_check_path))?;
        if m.is_dir() {
            return Err(at(&temp_check_path)(refuse(
                "unexpected directory at staging path",
            )));
        }
        fs::remove_file(pinned(dir).join(&temp_name))
            .map_err(error)
            .map_err(at(&temp_check_path))?;
    }

    let temp_pinned = pinned(dir).join(&temp_name);
    let dest_pinned = pinned(dir).join(name);

    let replace = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_pinned)?;
        // Enforce exact 0600 regardless of the caller's umask.
        f.set_permissions(Permissions::from_mode(0o600))?;
        let m = f.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
            return Err(io::Error::other(
                "staging secret file did not acquire private 0600 mode",
            ));
        }
        let (first, second) = envelope.split_at(envelope.len() / 2);
        f.write_all(first)?;
        after_half()?;
        f.write_all(second)?;
        f.sync_all()?;
        fs::rename(&temp_pinned, &dest_pinned)
    };

    if let Err(e) = replace() {
        let _ = fs::remove_file(&temp_pinned);
        return Err(Refusal::new(
            RefusalKind::InternalError,
            format!("{file_path:?} is unchanged: {e}"),
        ));
    }
    let _ = lock_file.sync_all();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn test_paths() -> (tempfile::TempDir, SandyardPaths) {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        (dir, paths)
    }

    #[test]
    fn secret_bytes_debug_is_redacted_and_comparison_works() {
        let marker = b"planted-unit-secret-value-99182";
        let secret = SecretBytes::new(marker.to_vec());
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretBytes([REDACTED])");
        assert!(!dbg.contains("planted-unit-secret"));
        assert_eq!(secret, SecretBytes::new(marker.to_vec()));
        assert_ne!(secret, SecretBytes::new(b"other".to_vec()));
    }

    #[test]
    fn secret_bytes_zeroes_buffer_on_drop() {
        LAST_DROPPED_SNAPSHOT.with(|slot| {
            *slot.borrow_mut() = Some(Vec::new());
        });
        let marker = b"planted-drop-zeroize-canary-4412";
        let len = marker.len();
        let secret = SecretBytes::new(marker.to_vec());
        assert_eq!(secret.as_bytes(), marker);
        drop(secret);

        let snapshot = LAST_DROPPED_SNAPSHOT.with(|slot| slot.borrow_mut().take().unwrap());
        assert_eq!(snapshot.len(), len);
        assert!(
            snapshot.iter().all(|&b| b == 0),
            "SecretBytes buffer must be zeroed before deallocation, got non-zero bytes"
        );
    }

    #[test]
    fn secret_names_reject_traversal_dots_and_control_chars() {
        for good in ["app", "github-app.123", "my_key-1.v2"] {
            validate_secret_name(good).unwrap();
        }
        for bad in [
            "",
            ".hidden",
            ".",
            "..",
            "../escape",
            "a/b",
            "a b",
            "key\nname",
            "key\x1b[2J",
            &"a".repeat(129),
        ] {
            let err = validate_secret_name(bad).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{bad:?}");
            assert!(!err.to_string().contains('\x1b'));
        }
    }

    #[test]
    fn aborted_mid_write_leaves_previous_secret_complete_and_removes_tmp() {
        let (_tmp, paths) = test_paths();
        let nowhere = Path::new("/nonexistent/systemd-creds");
        store_secret_inner(&paths, "token", b"initial-secret-1", nowhere, || Ok(())).unwrap();

        let dir_path = secrets_dir_path(&paths).unwrap();
        let tmp_file = dir_path.join(".token.tmp");
        let err = store_secret_inner(&paths, "token", b"replacement-secret-2", nowhere, || {
            assert!(tmp_file.exists());
            Err(io::Error::other("simulated mid-write failure"))
        })
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert!(!tmp_file.exists());

        let loaded = read_secret_with_creds_bin(&paths, "token", nowhere).unwrap();
        assert_eq!(loaded.as_bytes(), b"initial-secret-1");
    }

    #[test]
    fn refuses_wrong_modes_symlinks_hardlinks_and_untrusted_parents() {
        let (_tmp, paths) = test_paths();
        let nowhere = Path::new("/nonexistent/systemd-creds");

        // Positive control: clean store, read, list, exists, remove.
        let mode = store_secret_with_creds_bin(&paths, "alpha", b"secret-alpha", nowhere).unwrap();
        assert_eq!(mode, StorageMode::PrivateFile);
        let sdir = secrets_dir_path(&paths).unwrap();
        assert_eq!(fs::metadata(&sdir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(
            fs::metadata(sdir.join("alpha")).unwrap().mode() & 0o7777,
            0o600
        );
        assert_eq!(
            read_secret_with_creds_bin(&paths, "alpha", nowhere)
                .unwrap()
                .as_bytes(),
            b"secret-alpha"
        );
        assert_eq!(list_secrets(&paths).unwrap(), vec!["alpha".to_owned()]);

        // Wrong file mode (0644) -> refused.
        fs::set_permissions(sdir.join("alpha"), Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_secret_with_creds_bin(&paths, "alpha", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::set_permissions(sdir.join("alpha"), Permissions::from_mode(0o600)).unwrap();
        assert!(read_secret_with_creds_bin(&paths, "alpha", nowhere).is_ok());

        // Hardlink (nlink == 2) -> refused.
        let hard = sdir.join(".hardlink");
        fs::hard_link(sdir.join("alpha"), &hard).unwrap();
        assert_eq!(
            read_secret_with_creds_bin(&paths, "alpha", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::remove_file(&hard).unwrap();
        assert!(read_secret_with_creds_bin(&paths, "alpha", nowhere).is_ok());

        // Symlinked secret file -> refused.
        let outside = sdir.parent().unwrap().join("outside");
        fs::write(&outside, b"sandyard-secret-v1:raw\noutside").unwrap();
        fs::set_permissions(&outside, Permissions::from_mode(0o600)).unwrap();
        symlink(&outside, sdir.join("linked")).unwrap();
        assert_eq!(
            read_secret_with_creds_bin(&paths, "linked", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::remove_file(sdir.join("linked")).unwrap();

        // Wrong folder mode (0755 on secrets/) -> refused on read, list, and store.
        fs::set_permissions(&sdir, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            read_secret_with_creds_bin(&paths, "alpha", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        assert_eq!(
            list_secrets(&paths).unwrap_err().kind,
            RefusalKind::UnsafeFolder
        );
        assert_eq!(
            store_secret_with_creds_bin(&paths, "beta", b"secret-beta", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::set_permissions(&sdir, Permissions::from_mode(0o700)).unwrap();

        // World-writable `sandyard` parent folder (`0757`) -> refused on both read and store.
        let sandyard_parent = sdir.parent().unwrap();
        fs::set_permissions(sandyard_parent, Permissions::from_mode(0o757)).unwrap();
        assert_eq!(
            read_secret_with_creds_bin(&paths, "alpha", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        assert_eq!(
            store_secret_with_creds_bin(&paths, "beta", b"secret-beta", nowhere)
                .unwrap_err()
                .kind,
            RefusalKind::UnsafeFolder
        );
        fs::set_permissions(sandyard_parent, Permissions::from_mode(0o700)).unwrap();

        assert!(remove_secret(&paths, "alpha").unwrap());
        assert!(!remove_secret(&paths, "alpha").unwrap());
    }
}
