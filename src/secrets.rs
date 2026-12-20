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
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Timeout for each `systemd-creds --user` subprocess attempt (covers queued TPM2 contention).
const SYSTEMD_CREDS_TIMEOUT: Duration = Duration::from_secs(12);

/// Fast timeout for querying `systemd-creds --version` without touching TPM2.
const SYSTEMD_CREDS_VERSION_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum attempts for busy/slow `systemd-creds --user` calls (for example, parallel callers
/// contending on TPM2 or `io.systemd.Credentials`).
const MAX_CREDS_ATTEMPTS: usize = 3;

const SYSTEMD_CREDS_VARLINK_SOCKET: &str = "/run/systemd/io.systemd.Credentials";
const BACKEND_MARKER_FILE: &str = ".backend";
const BACKEND_PIN_SYSTEMD_CREDS_USER: &[u8] = b"systemd-creds-user\n";

const HEADER_SYSTEMD_CREDS: &[u8] = b"sandyard-secret-v1:systemd-creds\n";
const HEADER_RAW: &[u8] = b"sandyard-secret-v1:raw\n";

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

fn secret_len(paths: &SandyardPaths, name: &str) -> SandyardResult<Option<u64>> {
    validate_secret_name(name)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(None);
    };
    let file_path = dir_path.join(name);
    let Some(entry) = optional(&dir, name).map_err(at(&file_path))? else {
        return Ok(None);
    };
    Ok(Some(regular(&entry).map_err(at(&file_path))?.len()))
}

/// Returns whether a valid `0600` secret entry exists for `name` (refusing unsafe folders or
/// unsafe file permissions rather than treating them as missing).
pub fn secret_exists(paths: &SandyardPaths, name: &str) -> SandyardResult<bool> {
    Ok(secret_len(paths, name)?.is_some())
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

/// Returns whether a non-empty, valid `0600` secret entry exists for `name` in `scope`.
pub fn secret_non_empty_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<bool> {
    let full = scoped_name(scope, name)?;
    Ok(secret_len(paths, &full)?.is_some_and(|len| len > 0))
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
    remove_leftover(&dir, &dir_path, &format!(".{name}.tmp"))?;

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

/// Test-only entry point allowing tests to exercise the system-binary / varlink-socket policy
/// branch without modifying host `/usr/bin/systemd-creds` or `/run/systemd/io.systemd.Credentials`.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn store_secret_with_policy_paths(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
    is_system_binary: bool,
    varlink_socket: &Path,
) -> SandyardResult<StorageMode> {
    store_secret_inner_with(
        paths,
        name,
        secret,
        creds_bin,
        is_system_binary,
        varlink_socket,
        || Ok(()),
    )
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

/// Test-only scoped entry point that uses `creds_bin` for `systemd-creds --user`. Release builds
/// cannot call this and always use `/usr/bin/systemd-creds` via [`store_scoped`].
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn store_scoped_with_creds_bin(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
) -> SandyardResult<StorageMode> {
    let full = scoped_name(scope, name)?;
    store_secret_with_creds_bin(paths, &full, secret, creds_bin)
}

/// Test-only scoped entry point that uses `creds_bin` for `systemd-creds --user`. Release builds
/// cannot call this and always use `/usr/bin/systemd-creds` via [`read_scoped`].
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn read_scoped_with_creds_bin(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    let full = scoped_name(scope, name)?;
    read_secret_with_creds_bin(paths, &full, creds_bin)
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
        let decrypted = systemd_creds_decrypt_with_retry(
            creds_bin,
            name,
            ciphertext,
            paths.runtime_dir.parent(),
        )
        .map_err(|err| {
            at(&file_path)(refuse(format!(
                "encrypted secret `{}` could not be decrypted ({})",
                escape_control_chars(name, false),
                err.reason(),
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
    store_secret_inner_with(
        paths,
        name,
        secret,
        creds_bin,
        creds_bin == Path::new(SYSTEMD_CREDS_BIN),
        Path::new(SYSTEMD_CREDS_VARLINK_SOCKET),
        after_half,
    )
}

fn store_secret_inner_with(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
    is_system_binary: bool,
    varlink_socket: &Path,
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
    private(&dir).map_err(at(&dir_path))?;
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_lock(&lock_file, "the folder of secrets")?;

    let store_pinned = check_store_pinned_systemd_creds(&dir, &dir_path)?;
    let (mode, mut envelope) = build_envelope_with(
        creds_bin,
        is_system_binary,
        varlink_socket,
        name,
        secret,
        store_pinned,
    )?;
    let write_res = write_atomic_locked(&dir, &dir_path, name, &envelope, after_half);
    zero_slice(&mut envelope);
    write_res?;
    if mode == StorageMode::SystemdCredsUser && !store_pinned {
        write_atomic_locked(
            &dir,
            &dir_path,
            BACKEND_MARKER_FILE,
            BACKEND_PIN_SYSTEMD_CREDS_USER,
            || Ok(()),
        )?;
    }
    let _ = lock_file.sync_all();
    Ok(mode)
}

fn check_store_pinned_systemd_creds(dir: &File, dir_path: &Path) -> SandyardResult<bool> {
    let marker_path = dir_path.join(BACKEND_MARKER_FILE);
    if let Some(marker) = optional(dir, BACKEND_MARKER_FILE).map_err(at(&marker_path))? {
        regular(&marker).map_err(at(&marker_path))?;
        let mut raw = Vec::new();
        File::open(pinned(&marker))
            .map_err(error)
            .map_err(at(&marker_path))?
            .take(64)
            .read_to_end(&mut raw)
            .map_err(error)
            .map_err(at(&marker_path))?;
        if raw.as_slice() == BACKEND_PIN_SYSTEMD_CREDS_USER {
            return Ok(true);
        }
        return Err(at(&marker_path)(refuse(
            "secret store backend marker is invalid",
        )));
    }

    for entry_name in names(dir).map_err(at(dir_path))? {
        if entry_name.starts_with('.') {
            continue;
        }
        let file_path = dir_path.join(&entry_name);
        let entry = child(dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        regular(&entry).map_err(at(&file_path))?;
        let mut head = Vec::new();
        File::open(pinned(&entry))
            .map_err(error)
            .map_err(at(&file_path))?
            .take(HEADER_SYSTEMD_CREDS.len() as u64)
            .read_to_end(&mut head)
            .map_err(error)
            .map_err(at(&file_path))?;
        if head.as_slice() == HEADER_SYSTEMD_CREDS {
            return Ok(true);
        }
    }

    Ok(false)
}

fn raw_envelope(secret: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_RAW.len() + secret.len());
    out.extend_from_slice(HEADER_RAW);
    out.extend_from_slice(secret);
    out
}

fn systemd_creds_varlink_present(socket_path: &Path) -> bool {
    fs::symlink_metadata(socket_path).is_ok_and(|m| m.file_type().is_socket())
}

fn systemd_creds_major_version(creds_bin: &Path) -> Option<u32> {
    let out = run_creds_subprocess(
        creds_bin,
        &["--version"],
        &[],
        SYSTEMD_CREDS_VERSION_TIMEOUT,
    )
    .ok()?;
    let text = String::from_utf8_lossy(&out);
    let rest = text.trim_start().strip_prefix("systemd ")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u32>().ok()
}

fn creds_refusal(action: &str, detail: &str, store_pinned: bool, varlink_present: bool) -> Refusal {
    let mut hint = "Wait and try again once TPM2 is free, or inspect `systemd-analyze has-tpm2`, `systemctl status systemd-creds.socket`, and `journalctl -u 'systemd-creds@*'`.".to_string();
    if !store_pinned {
        hint.push_str(
            " On a computer without `systemd-creds --user`, Sandyard keeps keys in a private file that only you can read.",
        );
    }
    let context = if store_pinned {
        " This secret store is already pinned to `systemd-creds --user` encryption."
    } else if varlink_present {
        " This host provides `/run/systemd/io.systemd.Credentials` (`systemd-creds --user`)."
    } else {
        ""
    };
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "`systemd-creds --user` could not {action} after {MAX_CREDS_ATTEMPTS} tries ({detail}): the TPM2 chip or the user credential service (`io.systemd.Credentials` socket) may be unavailable or busy.{context} No key was stored, and Sandyard does not fall back to the private file in this case."
        ),
    )
    .with_hint(hint)
}

fn build_envelope_with(
    creds_bin: &Path,
    is_system_binary: bool,
    varlink_socket: &Path,
    name: &str,
    secret: &[u8],
    store_pinned: bool,
) -> SandyardResult<(StorageMode, Vec<u8>)> {
    let executable =
        fs::symlink_metadata(creds_bin).is_ok_and(|m| m.is_file() && (m.mode() & 0o111 != 0));
    if !executable {
        if store_pinned {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "This secret store is pinned to `systemd-creds --user`, but `{}` is missing or not executable. No key was stored, and Sandyard refuses to fall back to an unencrypted file.",
                    creds_bin.display()
                ),
            )
            .with_hint(format!(
                "Restore `{}` or inspect permissions before adding keys to this pinned store.",
                creds_bin.display()
            )));
        }
        return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
    }

    if is_system_binary
        && let Some(major) = systemd_creds_major_version(creds_bin)
        && major < 256
    {
        if store_pinned {
            return Err(Refusal::new(
                RefusalKind::MissingProtection,
                format!(
                    "This secret store is pinned to `systemd-creds --user`, which requires systemd 256 or newer (found systemd {major}). No key was stored, and Sandyard refuses to fall back to an unencrypted file."
                ),
            ));
        }
        return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
    }

    // Never silently fall back to plaintext when the store is already pinned, when a test explicitly
    // provided `creds_bin`, or when `/run/systemd/io.systemd.Credentials` is present on the host.
    let varlink_present = systemd_creds_varlink_present(varlink_socket);
    let require_creds = store_pinned || !is_system_binary || varlink_present;

    let ciphertext = match systemd_creds_encrypt_with_retry(creds_bin, name, secret, require_creds)
    {
        Ok(ct) => ct,
        Err(CredsCallError::UnsupportedUserOption) if !store_pinned => {
            return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
        }
        Err(CredsCallError::Failed(_)) if !require_creds => {
            return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
        }
        Err(err) => {
            return Err(creds_refusal(
                "encrypt the key",
                err.reason(),
                store_pinned,
                varlink_present,
            ));
        }
    };

    // Verify roundtrip decryption before committing so an unreadable blob can never be saved.
    let roundtrip =
        systemd_creds_decrypt_with_retry(creds_bin, name, &ciphertext, None).map_err(|err| {
            creds_refusal(
                "verify roundtrip decryption",
                err.reason(),
                store_pinned,
                varlink_present,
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
}

enum CredsCallError {
    TimedOut,
    UnsupportedUserOption,
    Failed(String),
}

impl CredsCallError {
    fn reason(&self) -> &str {
        match self {
            Self::TimedOut => "timed out",
            Self::UnsupportedUserOption => "--user option is unsupported",
            Self::Failed(msg) => msg.as_str(),
        }
    }
}

fn backoff_for_attempt(attempt: usize) -> Duration {
    let pid_mix = u64::from(std::process::id() % 11);
    let base_ms = match attempt {
        0 => 150,
        1 => 400,
        _ => 750,
    };
    Duration::from_millis(base_ms + pid_mix * 60)
}

fn systemd_creds_encrypt_with_retry(
    creds_bin: &Path,
    name: &str,
    plaintext: &[u8],
    retry_on_failure: bool,
) -> Result<Vec<u8>, CredsCallError> {
    let mut last_err = CredsCallError::Failed("not attempted".to_owned());
    for attempt in 0..MAX_CREDS_ATTEMPTS {
        match systemd_creds_encrypt_with_timeout(creds_bin, name, plaintext, SYSTEMD_CREDS_TIMEOUT)
        {
            Ok(ct) => return Ok(ct),
            Err(CredsCallError::UnsupportedUserOption) => {
                return Err(CredsCallError::UnsupportedUserOption);
            }
            Err(CredsCallError::Failed(msg)) if !retry_on_failure => {
                return Err(CredsCallError::Failed(msg));
            }
            Err(err) => {
                last_err = err;
                if attempt + 1 < MAX_CREDS_ATTEMPTS {
                    thread::sleep(backoff_for_attempt(attempt));
                }
            }
        }
    }
    Err(last_err)
}

fn systemd_creds_decrypt_with_retry(
    creds_bin: &Path,
    name: &str,
    ciphertext: &[u8],
    runtime: Option<&Path>,
) -> Result<SecretBytes, CredsCallError> {
    let mut last_err = CredsCallError::Failed("not attempted".to_owned());
    for attempt in 0..MAX_CREDS_ATTEMPTS {
        match systemd_creds_decrypt_with_timeout(
            creds_bin,
            name,
            ciphertext,
            SYSTEMD_CREDS_TIMEOUT,
            runtime,
        ) {
            Ok(pt) => return Ok(pt),
            Err(CredsCallError::UnsupportedUserOption) => {
                return Err(CredsCallError::UnsupportedUserOption);
            }
            Err(err) => {
                last_err = err;
                if attempt + 1 < MAX_CREDS_ATTEMPTS {
                    thread::sleep(backoff_for_attempt(attempt));
                }
            }
        }
    }
    Err(last_err)
}

fn systemd_creds_encrypt_with_timeout(
    creds_bin: &Path,
    name: &str,
    plaintext: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, CredsCallError> {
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
        timeout,
    )?;
    if out.is_empty() {
        return Err(CredsCallError::Failed("empty encrypted output".to_owned()));
    }
    Ok(out)
}

fn systemd_creds_decrypt_with_timeout(
    creds_bin: &Path,
    name: &str,
    ciphertext: &[u8],
    timeout: Duration,
    runtime: Option<&Path>,
) -> Result<SecretBytes, CredsCallError> {
    let name_arg = format!("--name={name}");
    let out = run_creds_in(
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
        timeout,
        runtime,
    )?;
    Ok(SecretBytes::new(out))
}

struct ZeroVec(Vec<u8>);

impl ZeroVec {
    fn take(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroVec {
    fn drop(&mut self) {
        zero_slice(&mut self.0);
    }
}

fn first_stderr_line(err_head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(err_head);
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let truncated: String = line.chars().take(200).collect();
    Some(escape_control_chars(&truncated, false))
}

/// Runs `creds_bin` with a cleared environment and pipes `input` over stdin so no secret ever
/// appears in `argv`, environment variables, or temporary files. Never echoes stdout into returned
/// error strings, and escapes at most the first stderr diagnostic line when `creds_bin` fails.
fn run_creds_subprocess(
    creds_bin: &Path,
    args: &[&str],
    input: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, CredsCallError> {
    run_creds_in(creds_bin, args, input, timeout, None)
}

fn run_creds_in(
    creds_bin: &Path,
    args: &[&str],
    input: &[u8],
    timeout: Duration,
    runtime: Option<&Path>,
) -> Result<Vec<u8>, CredsCallError> {
    let mut cmd = Command::new(creds_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The isolated rule check has no environment. Only systemd-creds
    // needs the owner's runtime directory, supplied in the start paths.
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .or_else(|| runtime.map(Into::into))
    {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| CredsCallError::Failed(format!("spawn failed: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| CredsCallError::Failed("missing child stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CredsCallError::Failed("missing child stdout".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| CredsCallError::Failed("missing child stderr".to_owned()))?;

    let timed_out = Arc::new(AtomicBool::new(false));
    let timed_out_reader = Arc::clone(&timed_out);

    // Drain stdout on a helper thread while writing stdin so payloads larger than the OS pipe
    // buffer (64 KiB) can never deadlock. `ZeroVec` guarantees partial plaintext bytes are zeroed
    // even if a timeout detaches this thread before it finishes.
    let stdout_reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = ZeroVec(Vec::new());
        stdout
            .take(MAX_ENVELOPE_BYTES + 1)
            .read_to_end(&mut buf.0)?;
        if timed_out_reader.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        Ok(buf.take())
    });
    let stderr_reader = thread::spawn(move || -> Vec<u8> {
        let mut stderr = stderr;
        let mut head = Vec::new();
        let _ = stderr.by_ref().take(512).read_to_end(&mut head);
        let _ = io::copy(&mut stderr, &mut io::sink());
        head
    });

    let write_res = stdin.write_all(input);
    drop(stdin);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                timed_out.store(true, Ordering::Release);
                let _ = child.kill();
                let _ = child.wait();
                // Do not `join` reader threads here: if a child spawned a descendant that kept
                // stdio open, joining would block past the timeout.
                drop(stdout_reader);
                drop(stderr_reader);
                return Err(CredsCallError::TimedOut);
            }
            Err(e) => {
                timed_out.store(true, Ordering::Release);
                let _ = child.kill();
                let _ = child.wait();
                drop(stdout_reader);
                drop(stderr_reader);
                return Err(CredsCallError::Failed(format!("wait failed: {e}")));
            }
        }
    };

    let mut out = stdout_reader
        .join()
        .map_err(|_| CredsCallError::Failed("stdout reader panicked".to_owned()))?
        .map_err(|e| CredsCallError::Failed(format!("stdout read failed: {e}")))?;
    let err_head = stderr_reader.join().unwrap_or_default();

    // Inspect exit status and stderr before `write_res`: when a child fails or rejects `--user`
    // before draining stdin, `stdin.write_all` hits `Broken pipe` and would otherwise mask the
    // real diagnostic or `UnsupportedUserOption`.
    if !status.success() {
        zero_slice(&mut out);
        let err_lower = String::from_utf8_lossy(&err_head).to_ascii_lowercase();
        if (err_lower.contains("unrecognized option") || err_lower.contains("unknown option"))
            && err_lower.contains("--user")
        {
            return Err(CredsCallError::UnsupportedUserOption);
        }
        let status_msg = match status.code() {
            Some(code) => format!("exited with status {code}"),
            None => "terminated by signal".to_owned(),
        };
        return Err(CredsCallError::Failed(match first_stderr_line(&err_head) {
            Some(line) => format!("{status_msg}: {line}"),
            None => status_msg,
        }));
    }
    if let Err(e) = write_res {
        zero_slice(&mut out);
        return Err(CredsCallError::Failed(format!("stdin write failed: {e}")));
    }
    if out.len() as u64 > MAX_ENVELOPE_BYTES {
        zero_slice(&mut out);
        return Err(CredsCallError::Failed(
            "output exceeded size limit".to_owned(),
        ));
    }
    Ok(out)
}

/// Removes what a stopped run left at a staging path. The caller holds the lock of the folder, so
/// nobody is writing there.
pub(crate) fn remove_leftover(dir: &File, dir_path: &Path, temp_name: &str) -> SandyardResult<()> {
    let path = dir_path.join(temp_name);
    let Some(stale) = optional(dir, temp_name).map_err(at(&path))? else {
        return Ok(());
    };
    let m = stale.metadata().map_err(error).map_err(at(&path))?;
    owned(&m).map_err(at(&path))?;
    if m.is_dir() {
        return Err(at(&path)(refuse("unexpected directory at staging path")));
    }
    fs::remove_file(pinned(dir).join(temp_name))
        .map_err(error)
        .map_err(at(&path))
}

fn write_atomic_locked(
    dir: &File,
    dir_path: &Path,
    name: &str,
    envelope: &[u8],
    after_half: impl FnOnce() -> io::Result<()>,
) -> SandyardResult<()> {
    private(dir).map_err(at(dir_path))?;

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
    remove_leftover(dir, dir_path, &temp_name)?;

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

    /// Writes an executable test script in a child process so sibling test threads calling `fork()`
    /// never inherit an open write descriptor to its inode (`ETXTBSY`).
    fn write_test_script(path: &Path, body: &str) {
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "cat > \"$1\" && chmod 0700 \"$1\"",
                "_",
                path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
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
    fn what_a_stopped_write_left_goes_with_the_secret() {
        let (_tmp, paths) = test_paths();
        let nowhere = Path::new("/nonexistent/systemd-creds");
        store_secret_inner(&paths, "token", b"made-up-secret", nowhere, || Ok(())).unwrap();
        let dir_path = secrets_dir_path(&paths).unwrap();
        let (leftover, other) = (dir_path.join(".token.tmp"), dir_path.join(".other.tmp"));
        fs::write(&leftover, "half of a made-up secret").unwrap();
        fs::write(&other, "half of another one").unwrap();

        assert!(remove_secret(&paths, "token").unwrap());
        assert!(!leftover.exists());

        // Also when the secret itself was never stored. Another name keeps its file.
        fs::write(&leftover, "half of a made-up secret").unwrap();
        assert!(!remove_secret(&paths, "token").unwrap());
        assert!(!leftover.exists());
        assert!(other.exists());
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

    #[test]
    fn refuses_plaintext_fallback_when_system_binary_fails_with_varlink_socket() {
        use std::os::unix::net::UnixListener;

        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("io.systemd.Credentials");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let fail_bin = tmp.path().join("system-creds-fail");
        write_test_script(
            &fail_bin,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 262 (arch)\"; exit 0; fi\necho \"Failed to encrypt: io.systemd.System\" >&2\nexit 1\n",
        );

        let err = store_secret_with_policy_paths(
            &paths,
            "api-key.policy",
            b"must-not-fall-back-to-plaintext",
            &fail_bin,
            true,
            &sock_path,
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            !err.message.contains("Hint:"),
            "hint must live in Refusal::hint, not message: {}",
            err.message
        );
        for needle in [
            "3 tries",
            "TPM2 chip",
            "This host provides `/run/systemd/io.systemd.Credentials`",
            "Failed to encrypt: io.systemd.System",
            "No key was stored",
        ] {
            assert!(
                err.message.contains(needle),
                "refusal message missing {needle:?}: {}",
                err.message
            );
        }
        let hint = err.hint.as_deref().expect("refusal must set Refusal::hint");
        for needle in [
            "systemd-analyze has-tpm2",
            "systemctl status systemd-creds.socket",
            "journalctl -u 'systemd-creds@*'",
            "On a computer without `systemd-creds --user`, Sandyard keeps keys in a private file that only you can read.",
        ] {
            assert!(
                hint.contains(needle),
                "refusal hint missing {needle:?}: {hint}"
            );
        }
        let rendered = err.to_string();
        assert!(rendered.contains("systemd-analyze has-tpm2"));
        assert!(
            !secret_exists(&paths, "api-key.policy").unwrap(),
            "failed encryption with socket present must leave zero secrets stored"
        );

        // Positive control: without the varlink socket on an unpinned store, non-timeout failure
        // falls back cleanly to the `0600` private file.
        let missing_sock = tmp.path().join("absent.Credentials");
        let mode = store_secret_with_policy_paths(
            &paths,
            "api-key.nosock",
            b"private-file-ok",
            &fail_bin,
            true,
            &missing_sock,
        )
        .unwrap();
        assert_eq!(mode, StorageMode::PrivateFile);
    }

    #[test]
    fn creds_refusal_reports_only_found_state_and_uses_hint_field() {
        let (tmp, paths) = test_paths();
        let missing_sock = tmp.path().join("absent.Credentials");
        let fail_bin = tmp.path().join("creds-fail");
        write_test_script(&fail_bin, "#!/bin/sh\necho \"busy\" >&2\nexit 1\n");

        // Unpinned store with no varlink socket present: must NOT falsely claim the host provides
        // `/run/systemd/io.systemd.Credentials`, and must put guidance in `Refusal::hint`.
        let err = store_secret_with_policy_paths(
            &paths,
            "api-key.nosock-required",
            b"must-refuse",
            &fail_bin,
            false,
            &missing_sock,
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(
            !err.message.contains("This host provides"),
            "must not claim host provides socket when absent: {}",
            err.message
        );
        assert!(!err.message.contains("Hint:"));
        let hint = err.hint.as_deref().expect("hint must be populated");
        assert!(hint.contains("private file that only you can read"));

        // Pinned store refusal with missing binary also puts guidance in `Refusal::hint`.
        let missing_bin = tmp.path().join("missing-systemd-creds");
        let pinned_missing = build_envelope_with(
            &missing_bin,
            true,
            &missing_sock,
            "api-key.pinned",
            b"secret",
            true,
        )
        .unwrap_err();
        assert_eq!(pinned_missing.kind, RefusalKind::MissingProtection);
        assert!(!pinned_missing.message.contains("Hint:"));
        assert!(
            pinned_missing
                .hint
                .as_deref()
                .is_some_and(|h| h.starts_with("Restore `"))
        );

        // Pinned store failure names pinning rather than host socket presence.
        let pinned_err = creds_refusal("encrypt the key", "timed out", true, false);
        assert!(pinned_err.message.contains("already pinned"));
        assert!(!pinned_err.message.contains("This host provides"));
        assert!(!pinned_err.message.contains("Hint:"));
        assert!(pinned_err.hint.is_some());
        // A pinned store refuses and never uses the private file, so its hint must not offer it.
        assert!(
            !pinned_err
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("private file")),
            "pinned refusal hint must not mention the private file: {:?}",
            pinned_err.hint
        );
    }

    #[test]
    fn uses_private_file_when_system_binary_version_is_below_256() {
        use std::os::unix::net::UnixListener;

        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("io.systemd.Credentials");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        // Exit 1 without mentioning `--user` as unrecognized so only the `< 256` version check
        // selects `PrivateFile` cleanly instead of retrying and refusing.
        let v255_bin = tmp.path().join("system-creds-255");
        write_test_script(
            &v255_bin,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 255 (255.4-1ubuntu8)\"; exit 0; fi\necho \"generic error\" >&2\nexit 1\n",
        );

        let mode = store_secret_with_policy_paths(
            &paths,
            "api-key.u24",
            b"ubuntu-2404-key",
            &v255_bin,
            true,
            &sock_path,
        )
        .unwrap();
        assert_eq!(mode, StorageMode::PrivateFile);
    }

    #[test]
    fn early_child_exit_reports_exit_status_and_stderr_instead_of_broken_pipe() {
        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("io.systemd.Credentials");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        // Payload larger than the 64 KiB Linux pipe buffer guarantees `stdin.write_all` blocks
        // until the child closes stdin on exit and therefore receives `Broken pipe` every time.
        let oversized_for_pipe = vec![b's'; 128 * 1024];

        let fail_bin = tmp.path().join("creds-epipe-fail");
        write_test_script(
            &fail_bin,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 262 (arch)\"; exit 0; fi\necho \"Failed to encrypt: io.systemd.System\" >&2\nexit 1\n",
        );

        match run_creds_subprocess(
            &fail_bin,
            &["encrypt"],
            &oversized_for_pipe,
            SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::Failed(msg)) => assert!(
                msg.contains("exited with status 1: Failed to encrypt: io.systemd.System"),
                "expected exit status and stderr diagnostic instead of Broken pipe, got: {msg}"
            ),
            Err(CredsCallError::UnsupportedUserOption) => {
                panic!("unexpected UnsupportedUserOption")
            }
            Err(CredsCallError::TimedOut) => panic!("unexpected timeout"),
            Ok(_) => panic!("child exited 1 without reading stdin and must fail"),
        }

        let unsupported_bin = tmp.path().join("creds-epipe-unsupported");
        write_test_script(
            &unsupported_bin,
            "#!/bin/sh\necho \"systemd-creds: unrecognized option '--user'\" >&2\nexit 1\n",
        );

        match run_creds_subprocess(
            &unsupported_bin,
            &["--user"],
            &oversized_for_pipe,
            SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::UnsupportedUserOption) => (),
            Err(CredsCallError::Failed(msg)) => {
                panic!("expected UnsupportedUserOption, got Failed({msg:?})")
            }
            Err(CredsCallError::TimedOut) => {
                panic!("expected UnsupportedUserOption, got TimedOut")
            }
            Ok(_) => panic!("child exited 1 without reading stdin and must fail"),
        }

        // With store_pinned=true, an early `--user` failure refuses strictly and never falls back
        // to a plaintext private file.
        let pinned_err = build_envelope_with(
            &unsupported_bin,
            true,
            &sock_path,
            "api-key.pinned-epipe",
            b"must-not-fall-back",
            true,
        )
        .unwrap_err();
        assert_eq!(pinned_err.kind, RefusalKind::MissingProtection);
        assert!(!secret_exists(&paths, "api-key.pinned-epipe").unwrap());

        // When `store_pinned=false`, `build_envelope_with` treats `UnsupportedUserOption` as
        // missing `--user` support and selects `PrivateFile` even if the varlink socket exists.
        let (unpinned_mode, unpinned_envelope) = build_envelope_with(
            &unsupported_bin,
            true,
            &sock_path,
            "api-key.unpinned-epipe",
            b"private-file-fallback",
            false,
        )
        .unwrap();
        assert_eq!(unpinned_mode, StorageMode::PrivateFile);
        assert!(unpinned_envelope.starts_with(HEADER_RAW));

        // Even if a broken helper exits 0 without reading all of stdin, `run_creds_subprocess` must
        // fail closed on the incomplete stdin write.
        let early_zero_bin = tmp.path().join("creds-epipe-zero");
        write_test_script(&early_zero_bin, "#!/bin/sh\nexit 0\n");

        match run_creds_subprocess(
            &early_zero_bin,
            &["encrypt"],
            &oversized_for_pipe,
            SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::Failed(msg)) => assert!(
                msg.contains("stdin write failed"),
                "expected stdin write failure when child exited 0 unread, got: {msg}"
            ),
            Err(CredsCallError::UnsupportedUserOption) => {
                panic!("unexpected UnsupportedUserOption")
            }
            Err(CredsCallError::TimedOut) => panic!("unexpected timeout"),
            Ok(_) => panic!("child exiting 0 without reading stdin must not succeed"),
        }
    }
}
