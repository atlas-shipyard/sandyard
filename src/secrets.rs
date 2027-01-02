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

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::folders::{
    anchor, at, child, ensure_private_dir, error, owned, owned_folder, pinned, private, refuse,
    trusted, trusted_parent,
};
use crate::types::{Refusal, RefusalKind, SandyardPaths, SandyardResult, escape_control_chars};
use crate::yards::{names, optional, regular, wait_lock, wait_shared_lock};

/// Production path to `systemd-creds`. Never resolved through an untrusted `PATH`.
pub(crate) const SYSTEMD_CREDS_BIN: &str = "/usr/bin/systemd-creds";

/// Maximum plaintext secret size accepted by the store (64 KiB).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Maximum on-disk envelope size (Base64 expansion + `systemd-creds` header + store header).
const MAX_ENVELOPE_BYTES: u64 = 192 * 1024;

/// One deadline for reading or preparing a secret, including pipe I/O and retries.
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

/// `CRED_AES256_GCM_BY_NULL` (`058469da-f6f5-4324-8005-49da0f8ea2fb`): systemd's zero-key
/// credential header UUID. Refused on both encrypt and decrypt even on systemd 256-258 where
/// `systemd-creds` does not accept `--refuse-null`.
const SYSTEMD_CRED_NULL_KEY_UUID: [u8; 16] = [
    0x05, 0x84, 0x69, 0xda, 0xf6, 0xf5, 0x43, 0x24, 0x80, 0x05, 0x49, 0xda, 0x0f, 0x8e, 0xa2, 0xfb,
];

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
/// (`sandyard key add`) and model server keys (`sandyard model add`) can never collide with
/// each other or with Sandyard's GitHub App private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretScope {
    /// Private key of the owner's GitHub App (`sandyard push on`).
    GitHubApp,
    /// Service-bound API keys (`sandyard key add`).
    ApiKey,
    /// Optional keys of owner-named model servers (`sandyard model add --key`).
    ModelServer,
}

impl SecretScope {
    const fn prefix(self) -> &'static str {
        match self {
            Self::GitHubApp => "github-app.",
            Self::ApiKey => "api-key.",
            Self::ModelServer => "model-server.",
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
        ct_bytes_eq(&self.0, &other.0)
    }
}

fn ct_bytes_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    // Constant-time length + byte comparison so callers comparing placeholders or secrets do not
    // leak prefix matches through timing.
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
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

/// The same for something that is stored now. A command takes a name with a dash in front for an option.
/// An earlier version took such names, so reading, listing and removing them still works.
pub(crate) fn validate_new_name(name: &str) -> SandyardResult<()> {
    validate_secret_name(name)?;
    if name.starts_with('-') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("The name of a secret or key does not begin with a dash: {name}"),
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

/// Returns the expected path of `<data_dir>/<root>` derived from [`SandyardPaths`].
pub(crate) fn data_subdir_path(paths: &SandyardPaths, root: &str) -> SandyardResult<PathBuf> {
    let base = paths
        .yards_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid Sandyard data directory"))?;
    Ok(base.join(root))
}

/// Returns the expected path of the `secrets` directory (`~/.local/share/sandyard/secrets`)
/// derived from [`SandyardPaths`].
pub fn secrets_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    data_subdir_path(paths, "secrets")
}

pub(crate) fn sync_dir_fd(dir: &File, dir_path: &Path) -> SandyardResult<()> {
    File::open(pinned(dir))
        .and_then(|opened| opened.sync_all())
        .map_err(error)
        .map_err(at(dir_path))
}

/// Resolves symlinks only in the XDG prefix above `sandyard/<root>`, verifying that every ancestor
/// from `/` down to that prefix is owned by root or the current user and not writable by others.
fn resolved_data_dir_path(paths: &SandyardPaths, root: &str) -> SandyardResult<(PathBuf, bool)> {
    let raw = data_subdir_path(paths, root)?;
    let xdg_prefix = raw
        .ancestors()
        .nth(2)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid data directory path"))?;
    let mut existing = xdg_prefix;
    while let Err(e) = existing.symlink_metadata() {
        let above = existing.parent().filter(|p| !p.as_os_str().is_empty());
        let above = above.filter(|_| e.kind() == ErrorKind::NotFound);
        existing = above.ok_or_else(|| at(&raw)(error(e)))?;
    }
    let tail = raw.strip_prefix(existing).map_err(refuse)?;
    Ok((
        trusted(existing).map_err(at(&raw))?.join(tail),
        existing == xdg_prefix,
    ))
}

pub(crate) fn ensure_data_subdir(
    paths: &SandyardPaths,
    root: &str,
    sub: Option<&str>,
) -> SandyardResult<(PathBuf, File)> {
    let root_existed = open_existing_data_subdir(paths, root, None)?.1.is_some();
    let target_existed = sub.map_or(Ok(root_existed), |s| {
        Ok(open_existing_data_subdir(paths, root, Some(s))?.1.is_some())
    })?;
    let (root_path, _) = resolved_data_dir_path(paths, root)?;
    let dir_path = sub.map_or_else(|| root_path.clone(), |s| root_path.join(s));
    let fd: File = ensure_private_dir(&dir_path)?.into_fd().into();
    private(&fd).map_err(at(&dir_path))?;
    if !target_existed && let Some(parent) = dir_path.parent().filter(|p| !p.as_os_str().is_empty())
    {
        sync_dir_fd(&anchor(parent)?, parent)?;
    }
    if sub.is_some()
        && !root_existed
        && let Some(dp) = root_path.parent().filter(|p| !p.as_os_str().is_empty())
    {
        sync_dir_fd(&anchor(dp)?, dp)?;
    }
    Ok((dir_path, fd))
}

pub(crate) fn open_existing_data_subdir(
    paths: &SandyardPaths,
    root: &str,
    sub: Option<&str>,
) -> SandyardResult<(PathBuf, Option<File>)> {
    let (mut dir_path, prefix_exists) = resolved_data_dir_path(paths, root)?;
    let depth = if let Some(s) = sub {
        dir_path.push(s);
        3
    } else {
        2
    };
    if !prefix_exists {
        return Ok((dir_path, None));
    }
    let prefix = dir_path
        .ancestors()
        .nth(depth)
        .ok_or_else(|| refuse("invalid data directory path"))?;
    let mut cur = anchor(prefix)?;
    let mut cur_path = prefix.to_path_buf();
    for part in dir_path.strip_prefix(prefix).map_err(refuse)?.components() {
        let name = Path::new(part.as_os_str());
        cur_path.push(name);
        match child(&cur, name) {
            Ok(next) => {
                let m = next.metadata().map_err(error).map_err(at(&cur_path))?;
                owned_folder(&cur_path, &m).map_err(at(&cur_path))?;
                if !m.is_dir() {
                    return Err(at(&cur_path)(refuse("expected directory")));
                }
                if cur_path != dir_path {
                    trusted_parent(&cur_path, &m, None).map_err(at(&cur_path))?;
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

fn ensure_secrets_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, File)> {
    ensure_data_subdir(paths, "secrets", None)
}

fn open_existing_secrets_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, Option<File>)> {
    open_existing_data_subdir(paths, "secrets", None)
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
    validate_new_name(name)?;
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
    Ok(Some(private_secret_file(&entry, &file_path)?.len()))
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

/// Checks for a private file with a Sandyard header, some data after it and a size the
/// reader accepts. Only the reader can tell whether an encrypted value decrypts.
pub(crate) fn secret_has_envelope_scoped(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<bool> {
    let full = scoped_name(scope, name)?;
    validate_secret_name(&full)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(false);
    };
    let file_path = dir_path.join(&full);
    let Some(entry) = optional(&dir, &full).map_err(at(&file_path))? else {
        return Ok(false);
    };
    let (head, len) = secret_header_and_size(&entry).map_err(at(&file_path))?;
    Ok(head.listing_problem(len).is_none())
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
        // Nothing is taken away, but an unlink of an earlier run whose sync failed is made
        // lasting here.
        lock_file.sync_all().map_err(error).map_err(at(&dir_path))?;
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
    lock_file.sync_all().map_err(error).map_err(at(&dir_path))?;
    Ok(true)
}

/// Removes secret files and `.tmp` leftovers in `scope` matching `matches(unscoped, is_temp)`.
/// Scans unlocked first so callers with nothing to clean never wait on the `secrets/` lock.
pub(crate) fn remove_scoped_matching(
    paths: &SandyardPaths,
    scope: SecretScope,
    mut matches: impl FnMut(&str, bool) -> bool,
) -> SandyardResult<bool> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(false);
    };
    let prefix = scope.prefix();
    let hit = |entry: &str, pred: &mut dyn FnMut(&str, bool) -> bool| -> bool {
        match entry.strip_prefix('.').and_then(|s| s.strip_suffix(".tmp")) {
            Some(rest) => rest.strip_prefix(prefix).is_some_and(|u| pred(u, true)),
            None => entry.strip_prefix(prefix).is_some_and(|u| pred(u, false)),
        }
    };
    if !names(&dir)
        .map_err(at(&dir_path))?
        .iter()
        .any(|e| hit(e, &mut matches))
    {
        return Ok(false);
    }
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_lock(&lock_file, "the folder of secrets")?;
    let mut removed = false;
    for entry_name in names(&dir).map_err(at(&dir_path))? {
        if !hit(&entry_name, &mut matches) {
            continue;
        }
        let file_path = dir_path.join(&entry_name);
        let Some(entry) = optional(&dir, &entry_name).map_err(at(&file_path))? else {
            continue;
        };
        let m = entry.metadata().map_err(error).map_err(at(&file_path))?;
        owned(&m).map_err(at(&file_path))?;
        if !m.is_file() {
            return Err(at(&file_path)(refuse("expected regular secret file")));
        }
        fs::remove_file(pinned(&dir).join(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        removed = true;
    }
    if removed {
        lock_file.sync_all().map_err(error).map_err(at(&dir_path))?;
    }
    Ok(removed)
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
/// the folder is checked for `0600` single-link regular-file ownership under a shared lock on the
/// secrets directory.
pub fn list_secrets(paths: &SandyardPaths) -> SandyardResult<Vec<String>> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(Vec::new());
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_shared_lock(&lock_file, "the folder of secrets")?;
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
        private_secret_file(&entry, &file_path)?;
        out.push(entry_name);
    }
    Ok(out)
}

/// The names in `scope` that are plain files in a store pinned to `systemd-creds --user`, as an
/// upgrade of the system leaves the keys that were stored before it. They are refused when read,
/// until they are stored again. Only the header of each file is read, no byte of a secret.
pub(crate) fn list_scoped_plain_in_pinned_store(
    paths: &SandyardPaths,
    scope: SecretScope,
) -> SandyardResult<Vec<String>> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(Vec::new());
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_shared_lock(&lock_file, "the folder of secrets")?;
    if !check_store_pinned_systemd_creds(&dir, &dir_path)? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry_name in names(&dir).map_err(at(&dir_path))? {
        let Some(name) = entry_name.strip_prefix(scope.prefix()) else {
            continue;
        };
        let file_path = dir_path.join(&entry_name);
        let entry = child(&dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        private_secret_file(&entry, &file_path)?;
        let mut file = File::open(pinned(&entry))
            .map_err(error)
            .map_err(at(&file_path))?;
        let head = secret_file_head(&mut file)
            .map_err(error)
            .map_err(at(&file_path))?;
        if head == SecretFileHead::Plain {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

/// The check of the folder of secrets that every read of a key makes first. Where no key is
/// encrypted yet, it looks at every file there, so that one file of the wrong mode stops all keys.
pub(crate) fn check_store(paths: &SandyardPaths) -> SandyardResult<()> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(());
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_shared_lock(&lock_file, "the folder of secrets")?;
    check_store_pinned_systemd_creds(&dir, &dir_path).map(|_| ())
}

/// Lists secret names belonging to `scope` (with the scope prefix stripped) in sorted order under
/// a shared lock on the secrets directory, ignoring entries from other scopes.
pub fn list_scoped(paths: &SandyardPaths, scope: SecretScope) -> SandyardResult<Vec<String>> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(Vec::new());
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_shared_lock(&lock_file, "the folder of secrets")?;
    let prefix = scope.prefix();
    let mut out = Vec::new();
    for entry_name in names(&dir).map_err(at(&dir_path))? {
        if entry_name.starts_with('.') {
            continue;
        }
        let Some(name) = entry_name.strip_prefix(prefix) else {
            continue;
        };
        validate_secret_name(&entry_name)?;
        let file_path = dir_path.join(&entry_name);
        let entry = child(&dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        private_secret_file(&entry, &file_path)?;
        out.push(name.to_owned());
    }
    Ok(out)
}

/// Snapshot of one scope inside `secrets/`, taken under a shared directory lock.
pub(crate) struct ScopedSecretSnapshot {
    pub ok: Vec<String>,
    pub plain: Vec<String>,
    pub damaged: BTreeMap<String, String>,
}

/// Lists secret names belonging to `scope` under a shared lock on the secrets directory,
/// separating valid `0600` entries from unreadable or wrong-mode entries so one damaged secret
/// does not hide healthy servers in `model ls`. Also returns plain entries when the store is
/// pinned to `systemd-creds --user`.
pub(crate) fn list_scoped_snapshot(
    paths: &SandyardPaths,
    scope: SecretScope,
) -> SandyardResult<ScopedSecretSnapshot> {
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(ScopedSecretSnapshot {
            ok: Vec::new(),
            plain: Vec::new(),
            damaged: BTreeMap::new(),
        });
    };
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_shared_lock(&lock_file, "the folder of secrets")?;
    let pinned_store = check_store_pinned_for_snapshot(&dir);
    let prefix = scope.prefix();
    let mut ok = Vec::new();
    let mut plain = Vec::new();
    let mut damaged = BTreeMap::new();
    for entry_name in names(&dir).map_err(at(&dir_path))? {
        if entry_name.starts_with('.') {
            continue;
        }
        let Some(name) = entry_name.strip_prefix(prefix) else {
            continue;
        };
        if validate_secret_name(&entry_name).is_err() {
            continue;
        }
        let file_path = dir_path.join(&entry_name);
        let entry = match child(&dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))
        {
            Ok(e) => e,
            Err(err) => {
                damaged.insert(name.to_owned(), err.message);
                continue;
            }
        };
        let head = secret_header_and_size(&entry).and_then(|(head, len)| {
            match head.listing_problem(len) {
                Some(reason) => Err(refuse(reason)),
                None => Ok(head),
            }
        });
        match head.map_err(at(&file_path)) {
            Ok(SecretFileHead::Plain) if pinned_store => plain.push(name.to_owned()),
            Ok(_) => {}
            Err(err) => {
                damaged.insert(name.to_owned(), err.message);
                continue;
            }
        }
        ok.push(name.to_owned());
    }
    Ok(ScopedSecretSnapshot { ok, plain, damaged })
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
    validate_new_name(name)?;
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

/// Test-only scoped read with hooks during the unlocked pin check: `after_pin_list` runs after
/// listing `secrets/` and `after_pin_open` runs after opening each entry (before `regular()`),
/// so barrier tests can unlink an unrelated slot before or after it is opened.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn read_scoped_with_pin_hooks(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    creds_bin: &Path,
    after_pin_list: impl FnOnce(),
    after_pin_open: impl FnMut(&str),
) -> SandyardResult<SecretBytes> {
    let full = scoped_name(scope, name)?;
    let captured = capture_secret_entry_with_hooks(paths, &full, after_pin_list, after_pin_open)?
        .ok_or_else(|| missing_secret_refusal(&full))?;
    let (_, decrypted) = captured.decode(creds_bin, false)?;
    Ok(decrypted)
}

/// Reads the secret `name` in `scope` for the command that stores it again: also a plain file in a
/// store pinned to `systemd-creds --user`, which [`read_scoped`] refuses. What is read here is only
/// put back or compared; what a yard uses is read with [`read_scoped`].
pub(crate) fn read_scoped_to_replace(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    let full = scoped_name(scope, name)?;
    let captured =
        capture_secret_entry(paths, &full)?.ok_or_else(|| missing_secret_refusal(&full))?;
    let (_, secret) = captured.decode(creds_bin, true)?;
    Ok(secret)
}

/// Raw on-disk secret envelope captured quickly under a store lock so `systemd-creds` decryption
/// runs outside the lock and the file identity + contents can be re-verified afterward.
pub(crate) struct CapturedSecret {
    full_name: String,
    pub(crate) file_path: PathBuf,
    store_pinned: bool,
    dev: u64,
    ino: u64,
    raw: ZeroVec,
    /// The owner's runtime folder for `systemd-creds`, for a process without an environment.
    runtime: Option<PathBuf>,
}

impl CapturedSecret {
    pub(crate) fn is_unencrypted_in_pinned_store(&self) -> bool {
        self.store_pinned && self.raw.0.starts_with(HEADER_RAW)
    }

    /// Whether the file holds the key without encryption. Nothing is decrypted.
    pub(crate) fn is_unencrypted(&self) -> bool {
        self.raw.0.starts_with(HEADER_RAW)
    }

    /// Whether `other` is this same file with the same bytes, read again: nothing was replaced or
    /// changed in between. Nothing is decrypted.
    pub(crate) fn is_same_file(&self, other: &CapturedSecret) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && self.store_pinned == other.store_pinned
            && ct_bytes_eq(&self.raw.0, &other.raw.0)
    }

    /// Decodes (and decrypts via `creds_bin` when needed) outside any store lock.
    /// When `allow_raw_in_pinned` is `false`, an unencrypted `raw` file inside a store pinned to
    /// `systemd-creds --user` is refused.
    pub(crate) fn decode(
        &self,
        creds_bin: &Path,
        allow_raw_in_pinned: bool,
    ) -> SandyardResult<(StorageMode, SecretBytes)> {
        make_process_non_dumpable()?;
        if let Some(ciphertext) = self.raw.0.strip_prefix(HEADER_SYSTEMD_CREDS) {
            let decrypted = systemd_creds_decrypt_with_retry(
                creds_bin,
                &self.full_name,
                ciphertext,
                self.runtime.as_deref(),
                Instant::now() + SYSTEMD_CREDS_TIMEOUT,
            )
            .map_err(|err| {
                if let CredsCallError::Spawn(reason) = &err {
                    return Refusal::new(
                        RefusalKind::MissingProtection,
                        format!(
                            "Could not start systemd-creds to decrypt {:?} ({reason}).",
                            self.file_path
                        ),
                    )
                    .with_hint("Restore systemd-creds and retry.");
                }
                if matches!(err, CredsCallError::NullKeyRefused) {
                    return at(&self.file_path)(null_key_refusal(CredsStep::Read(
                        escape_control_chars(&self.full_name, false).as_str(),
                    )));
                }
                let varlink_present =
                    systemd_creds_varlink_present(Path::new(SYSTEMD_CREDS_VARLINK_SOCKET));
                at(&self.file_path)(creds_refusal(
                    CredsStep::Read(escape_control_chars(&self.full_name, false).as_str()),
                    err.reason(),
                    self.store_pinned,
                    varlink_present,
                ))
            })?;
            if decrypted.is_empty() || decrypted.len() > MAX_SECRET_BYTES {
                return Err(at(&self.file_path)(refuse(
                    "decrypted secret has an invalid length",
                )));
            }
            Ok((StorageMode::SystemdCredsUser, decrypted))
        } else if let Some(plaintext) = self.raw.0.strip_prefix(HEADER_RAW) {
            if self.store_pinned && !allow_raw_in_pinned {
                let refusal = refuse(
                    "unencrypted secret file found inside a store pinned to `systemd-creds --user`",
                );
                // A key that was stored before this computer could encrypt. The command that
                // stores it again is named; the names of keys have no characters to escape.
                let refusal =
                    if let Some(key) = self.full_name.strip_prefix(SecretScope::ApiKey.prefix()) {
                        let hint = format!(
                            "Store the key encrypted: run the `sandyard key add` command that \
                             `sandyard key ls` prints for it, with the same key or a new one. It \
                             keeps the port, methods and paths of `{key}`."
                        );
                        refusal.with_hint(crate::keys::key_add_hint(key, hint))
                    } else if let Some(rest) = self
                        .full_name
                        .strip_prefix(SecretScope::ModelServer.prefix())
                    {
                        let name = match rest.rsplit_once('.') {
                            Some((prefix, suffix))
                                if suffix.len() == 32
                                    && suffix.bytes().all(|b| {
                                        b.is_ascii_digit() || matches!(b, b'a'..=b'f')
                                    }) =>
                            {
                                prefix
                            }
                            _ => rest,
                        };
                        let hint = format!(
                            "Store the model server key encrypted: run `sandyard model add {name} \
                             --server PROGRAM --address IP:PORT --certificate FILE --model ID \
                             --key` again."
                        );
                        refusal.with_hint(crate::printed::model_add_hint(name, hint))
                    } else {
                        refusal
                    };
                return Err(at(&self.file_path)(refusal));
            }
            if plaintext.is_empty() || plaintext.len() > MAX_SECRET_BYTES {
                return Err(at(&self.file_path)(refuse(
                    "secret file has an invalid length",
                )));
            }
            Ok((
                StorageMode::PrivateFile,
                SecretBytes::new(plaintext.to_vec()),
            ))
        } else {
            Err(at(&self.file_path)(refuse(
                "secret file does not have a valid Sandyard secret header",
            )))
        }
    }
}

pub(crate) fn capture_scoped_secret(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
) -> SandyardResult<Option<CapturedSecret>> {
    let full = scoped_name(scope, name)?;
    capture_secret_entry(paths, &full)
}

fn capture_secret_entry(
    paths: &SandyardPaths,
    name: &str,
) -> SandyardResult<Option<CapturedSecret>> {
    capture_secret_entry_with_hooks(paths, name, || (), |_| ())
}

fn capture_secret_entry_with_hooks(
    paths: &SandyardPaths,
    name: &str,
    after_pin_list: impl FnOnce(),
    after_pin_open: impl FnMut(&str),
) -> SandyardResult<Option<CapturedSecret>> {
    make_process_non_dumpable()?;
    validate_secret_name(name)?;
    let (dir_path, Some(dir)) = open_existing_secrets_dir(paths)? else {
        return Ok(None);
    };
    let store_pinned =
        check_store_pinned_unlocked(&dir, &dir_path, after_pin_list, after_pin_open)?;
    let file_path = dir_path.join(name);
    let found = match child(&dir, Path::new(name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(at(&file_path)(error(e))),
    };
    let meta = private_secret_file(&found, &file_path)?;
    let open = File::open(pinned(&found))
        .map_err(error)
        .map_err(at(&file_path))?;
    let mut raw = read_whole(open, MAX_ENVELOPE_BYTES)
        .map_err(error)
        .map_err(at(&file_path))?;
    if raw.len() as u64 > MAX_ENVELOPE_BYTES {
        zero_slice(&mut raw);
        return Err(at(&file_path)(refuse("secret file exceeds size limit")));
    }
    Ok(Some(CapturedSecret {
        full_name: name.to_owned(),
        file_path,
        store_pinned,
        dev: meta.dev(),
        ino: meta.ino(),
        raw: ZeroVec(raw),
        runtime: paths.runtime_dir.parent().map(Path::to_path_buf),
    }))
}

/// Encrypted (or raw private-file) secret envelope prepared outside store locks so publishing only
/// performs fast local staging, `fsync`, and atomic `rename` under lock.
pub(crate) struct PreparedSecret {
    full_name: String,
    mode: StorageMode,
    envelope: ZeroVec,
}

impl PreparedSecret {
    pub(crate) fn mode(&self) -> StorageMode {
        self.mode
    }
}

pub(crate) fn prepare_scoped_secret(
    paths: &SandyardPaths,
    scope: SecretScope,
    name: &str,
    secret: &[u8],
    creds_bin: &Path,
) -> SandyardResult<PreparedSecret> {
    make_process_non_dumpable()?;
    prepare_secret(
        paths,
        scoped_name(scope, name)?,
        secret,
        creds_bin,
        creds_bin == Path::new(SYSTEMD_CREDS_BIN),
        Path::new(SYSTEMD_CREDS_VARLINK_SOCKET),
    )
}

fn prepare_secret(
    paths: &SandyardPaths,
    full_name: String,
    secret: &[u8],
    creds_bin: &Path,
    is_system_binary: bool,
    varlink_socket: &Path,
) -> SandyardResult<PreparedSecret> {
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
    let store_pinned = match open_existing_secrets_dir(paths)? {
        (dir_path, Some(dir)) => check_store_pinned_unlocked(&dir, &dir_path, || (), |_| ())?,
        (_, None) => false,
    };
    let (mode, envelope) = build_envelope_with(
        creds_bin,
        is_system_binary,
        varlink_socket,
        &full_name,
        secret,
        store_pinned,
    )?;
    Ok(PreparedSecret {
        full_name,
        mode,
        envelope: ZeroVec(envelope),
    })
}

pub(crate) fn commit_prepared_scoped_secret(
    paths: &SandyardPaths,
    prepared: &PreparedSecret,
    replace_existing: bool,
) -> SandyardResult<StorageMode> {
    commit_prepared_secret(paths, prepared, replace_existing, || Ok(()), || Ok(()))
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn commit_prepared_scoped_secret_with_hooks(
    paths: &SandyardPaths,
    prepared: &PreparedSecret,
    replace_existing: bool,
    after_half: impl FnOnce() -> io::Result<()>,
    after_rename: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<StorageMode> {
    commit_prepared_secret(paths, prepared, replace_existing, after_half, after_rename)
}

fn commit_prepared_secret(
    paths: &SandyardPaths,
    prepared: &PreparedSecret,
    replace_existing: bool,
    after_half: impl FnOnce() -> io::Result<()>,
    after_rename: impl FnOnce() -> SandyardResult<()>,
) -> SandyardResult<StorageMode> {
    make_process_non_dumpable()?;
    let (dir_path, dir) = ensure_secrets_dir(paths)?;
    private(&dir).map_err(at(&dir_path))?;
    let lock_file = File::open(pinned(&dir))
        .map_err(error)
        .map_err(at(&dir_path))?;
    wait_lock(&lock_file, "the folder of secrets")?;

    let store_pinned = check_store_pinned_systemd_creds(&dir, &dir_path)?;
    if store_pinned && prepared.mode == StorageMode::PrivateFile {
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            "Refusing to write an unencrypted private secret file into a store pinned to `systemd-creds --user`.",
        ));
    }
    write_atomic_locked(
        &dir,
        &dir_path,
        &prepared.full_name,
        &prepared.envelope.0,
        replace_existing,
        after_half,
    )?;
    let finish = (|| -> SandyardResult<()> {
        after_rename()?;
        if prepared.mode == StorageMode::SystemdCredsUser && !store_pinned {
            write_atomic_locked(
                &dir,
                &dir_path,
                BACKEND_MARKER_FILE,
                BACKEND_PIN_SYSTEMD_CREDS_USER,
                true,
                || Ok(()),
            )?;
        }
        lock_file.sync_all().map_err(error).map_err(at(&dir_path))?;
        Ok(())
    })();
    if let Err(err) = finish {
        // When `replace_existing` is false, `write_atomic_locked` above created this slot itself,
        // so clean it up before returning. When `write_atomic_locked` failed earlier (for example,
        // `AlreadyExists`), this block is never reached and any pre-existing slot is untouched.
        if !replace_existing {
            let _ = fs::remove_file(pinned(&dir).join(&prepared.full_name));
            let _ = lock_file.sync_all();
        }
        return Err(err);
    }
    Ok(prepared.mode)
}

fn read_secret_inner(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<SecretBytes> {
    let captured =
        capture_secret_entry(paths, name)?.ok_or_else(|| missing_secret_refusal(name))?;
    let (_, decrypted) = captured.decode(creds_bin, false)?;
    Ok(decrypted)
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
    validate_new_name(name)?;
    let prepared = prepare_secret(
        paths,
        name.to_owned(),
        secret,
        creds_bin,
        is_system_binary,
        varlink_socket,
    )?;
    commit_prepared_secret(paths, &prepared, true, after_half, || Ok(()))
}

/// Read-only pinning check for listing snapshots: skips unreadable or wrong-mode entries so one
/// damaged file never hides an encrypted entry after it.
fn check_store_pinned_for_snapshot(dir: &File) -> bool {
    let mut buf = Vec::new();
    if let Ok(Some(marker)) = optional(dir, BACKEND_MARKER_FILE)
        && regular(&marker).is_ok()
        && let Ok(file) = File::open(pinned(&marker))
        && file.take(64).read_to_end(&mut buf).is_ok()
        && buf.as_slice() == BACKEND_PIN_SYSTEMD_CREDS_USER
    {
        return true;
    }
    names(dir).is_ok_and(|entries| {
        entries.into_iter().any(|name| {
            !name.starts_with('.')
                && child(dir, Path::new(&name)).is_ok_and(|entry| {
                    regular(&entry).is_ok()
                        && File::open(pinned(&entry)).is_ok_and(|mut f| {
                            matches!(secret_file_head(&mut f), Ok(SecretFileHead::Encrypted))
                        })
                })
        })
    })
}

fn check_store_pinned_unlocked(
    dir: &File,
    dir_path: &Path,
    after_list: impl FnOnce(),
    after_open: impl FnMut(&str),
) -> SandyardResult<bool> {
    match check_store_pinned_inner(dir, dir_path, after_list, after_open) {
        Ok(pinned) => Ok(pinned),
        Err(_) => {
            // Any error during the unlocked scan (for example, an entry unlinked before or after
            // opening, giving ENOENT or link count 0) triggers one authoritative re-check under
            // the shared lock, which still refuses any genuinely bad file, then releases the lock.
            let lock_file = File::open(pinned(dir))
                .map_err(error)
                .map_err(at(dir_path))?;
            wait_shared_lock(&lock_file, "the folder of secrets")?;
            check_store_pinned_systemd_creds(dir, dir_path)
        }
    }
}

fn check_store_pinned_systemd_creds(dir: &File, dir_path: &Path) -> SandyardResult<bool> {
    check_store_pinned_inner(dir, dir_path, || (), |_| ())
}

fn check_store_pinned_inner(
    dir: &File,
    dir_path: &Path,
    after_list: impl FnOnce(),
    mut after_open: impl FnMut(&str),
) -> SandyardResult<bool> {
    let marker_path = dir_path.join(BACKEND_MARKER_FILE);
    if let Some(marker) = optional(dir, BACKEND_MARKER_FILE).map_err(at(&marker_path))? {
        private_secret_file(&marker, &marker_path)?;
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

    let entries = names(dir).map_err(at(dir_path))?;
    after_list();
    for entry_name in entries {
        if entry_name.starts_with('.') {
            continue;
        }
        let file_path = dir_path.join(&entry_name);
        let entry = child(dir, Path::new(&entry_name))
            .map_err(error)
            .map_err(at(&file_path))?;
        after_open(&entry_name);
        private_secret_file(&entry, &file_path)?;
        let mut file = File::open(pinned(&entry))
            .map_err(error)
            .map_err(at(&file_path))?;
        let head = secret_file_head(&mut file)
            .map_err(error)
            .map_err(at(&file_path))?;
        if head == SecretFileHead::Encrypted {
            return Ok(true);
        }
    }

    Ok(false)
}

/// [`regular`] for a file in the folder of secrets. A file of the owner that has another mode or a
/// second link gets a hint that names it and says how to repair it: while the folder has no marker,
/// every read looks at all files, so that one file stops all keys.
fn private_secret_file(entry: &File, path: &Path) -> SandyardResult<std::fs::Metadata> {
    regular(entry).map_err(|e| {
        let found = entry
            .metadata()
            .ok()
            .filter(|m| m.is_file() && owned(m).is_ok());
        let Some(m) = found else {
            return at(path)(e);
        };
        let links = m.nlink();
        let mode = m.mode() & 0o7777;
        let file = crate::escape::shell_name(path.as_os_str().as_bytes());
        // The copy gets the staging name of the store itself: no secret begins with a dot, so it
        // is no other key, and the store removes what a stopped save left there.
        let staging = path.file_name().map(|name| {
            let mut staging = std::ffi::OsString::from(".");
            staging.push(name);
            staging.push(".tmp");
            path.with_file_name(staging)
        });
        let repair = match staging {
            Some(staging) if links != 1 => {
                let copy = crate::escape::shell_name(staging.as_os_str().as_bytes());
                format!(
                    "{path:?} has {links} hard links, for example from a backup program that \
                     links files instead of copying them. Put a copy with one link in its place: \
                     `rm -f {copy} && cp -p {file} {copy} && mv {copy} {file}`. A file {staging:?} \
                     is what a stopped save left, and no key is read from it."
                )
            }
            _ if links != 1 => format!("{path:?} has {links} hard links."),
            _ => {
                format!("{path:?} has mode {mode:04o}. Give it back its mode: `chmod 600 {file}`.")
            }
        };
        e.with_hint(format!(
            "{repair} Each file in this folder must have mode 0600 and one link. Where keys are \
             stored without encryption, one such file stops every key."
        ))
    })
}

/// What the header of a secret file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretFileHead {
    /// Encrypted with `systemd-creds --user`.
    Encrypted,
    /// A plain secret follows.
    Plain,
    /// Neither header.
    Other,
}

/// Both listings use the size of the same private file whose header they read.
fn secret_header_and_size(entry: &File) -> SandyardResult<(SecretFileHead, u64)> {
    let len = regular(entry)?.len();
    let mut file = File::open(pinned(entry)).map_err(error)?;
    Ok((secret_file_head(&mut file).map_err(error)?, len))
}

impl SecretFileHead {
    /// Only for a plain file can a listing apply the limit on the key itself.
    fn listing_problem(self, len: u64) -> Option<&'static str> {
        let missing = "the file is empty, cut off or not a key file of Sandyard";
        let header_len = match self {
            Self::Plain => HEADER_RAW,
            Self::Encrypted => HEADER_SYSTEMD_CREDS,
            Self::Other => return Some(missing),
        }
        .len() as u64;
        if len <= header_len {
            Some(missing)
        } else if len > MAX_ENVELOPE_BYTES
            || (self == Self::Plain && len - header_len > MAX_SECRET_BYTES as u64)
        {
            Some("secret file exceeds size limit")
        } else {
            None
        }
    }
}

/// Reads the header of a secret file, and no byte of a plain secret. The plain header is shorter
/// than the encrypted one, so only its length is read first, and the rest only when what was read
/// is the beginning of the encrypted header. What was read is overwritten: a file without a header
/// may hold anything. The commands that only list keys call this too, and they can be dumped.
fn secret_file_head(file: &mut impl Read) -> io::Result<SecretFileHead> {
    let mut fill = |buffer: &mut [u8]| -> io::Result<usize> {
        let mut done = 0;
        while done < buffer.len() {
            match file.read(&mut buffer[done..]) {
                Ok(0) => break,
                Ok(read) => done += read,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    };
    let mut head = ZeroVec(vec![0u8; HEADER_SYSTEMD_CREDS.len()]);
    let (first, rest) = head.0.split_at_mut(HEADER_RAW.len());
    if fill(first)? < first.len() {
        return Ok(SecretFileHead::Other);
    }
    if first == HEADER_RAW {
        return Ok(SecretFileHead::Plain);
    }
    if first != &HEADER_SYSTEMD_CREDS[..HEADER_RAW.len()] {
        return Ok(SecretFileHead::Other);
    }
    if fill(rest)? == rest.len() && rest == &HEADER_SYSTEMD_CREDS[HEADER_RAW.len()..] {
        return Ok(SecretFileHead::Encrypted);
    }
    Ok(SecretFileHead::Other)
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

fn systemd_creds_major_version(creds_bin: &Path, deadline: Instant) -> Option<u32> {
    let out = run_creds_subprocess(
        creds_bin,
        &["--version"],
        &[],
        deadline.min(Instant::now() + SYSTEMD_CREDS_VERSION_TIMEOUT),
    )
    .ok()?;
    let text = String::from_utf8_lossy(&out);
    let rest = text.trim_start().strip_prefix("systemd ")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u32>().ok()
}

/// What Sandyard asked `systemd-creds --user` to do when it did not work.
#[derive(Clone, Copy)]
enum CredsStep<'a> {
    /// Storing a key: `encrypt the key`, or `verify roundtrip decryption`.
    Store(&'a str),
    /// Reading the stored secret `name`. What `systemd-creds` says is free text that does not tell
    /// a busy chip from a damaged file, so both are named.
    Read(&'a str),
}

fn creds_refusal(
    step: CredsStep<'_>,
    detail: &str,
    store_pinned: bool,
    varlink_present: bool,
) -> Refusal {
    let (subject, action, also, ending): (String, &str, &str, &str) = match step {
        CredsStep::Store(action) => (
            "`systemd-creds --user`".to_string(),
            action,
            "",
            " No key was stored, and Sandyard does not fall back to the private file in this case.",
        ),
        CredsStep::Read(name) => (
            format!("The encrypted secret `{name}`"),
            "be decrypted",
            ", or the stored secret is damaged",
            " No key was read.",
        ),
    };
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
    let attempts = if detail == "timed out" { "up to " } else { "" };
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "{subject} could not {action} after {attempts}{MAX_CREDS_ATTEMPTS} tries ({detail}): the TPM2 chip or the user credential service (`io.systemd.Credentials` socket) may be unavailable or busy{also}.{context}{ending}"
        ),
    )
    .with_hint(hint)
}

fn null_key_refusal(step: CredsStep<'_>) -> Refusal {
    match step {
        CredsStep::Store(action) => Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "`systemd-creds --user` produced an unencrypted null-key credential while trying \
                 to {action}. No key was stored, and Sandyard does not fall back to the private \
                 file in this case."
            ),
        )
        .with_hint(
            "Configure a host or TPM2 credential key for `systemd-creds --user` (for example \
             with `systemd-creds setup`) instead of using the null key.",
        ),
        CredsStep::Read(name) => Refusal::new(
            RefusalKind::MissingProtection,
            format!(
                "The stored secret `{name}` uses systemd's unencrypted null-key credential format \
                 and was refused. No key was read."
            ),
        )
        .with_hint(
            "Remove and re-add this secret once `systemd-creds --user` has a host or TPM2 \
             credential key.",
        ),
    }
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

    let deadline = Instant::now() + SYSTEMD_CREDS_TIMEOUT;
    if is_system_binary
        && let Some(major) = systemd_creds_major_version(creds_bin, deadline)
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

    let encrypted =
        systemd_creds_encrypt_with_retry(creds_bin, name, secret, require_creds, deadline);
    let ciphertext = match encrypted {
        Ok(ct) => ct,
        Err(CredsCallError::UnsupportedUserOption) if !store_pinned => {
            return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
        }
        Err(CredsCallError::Failed(_) | CredsCallError::Spawn(_)) if !require_creds => {
            return Ok((StorageMode::PrivateFile, raw_envelope(secret)));
        }
        Err(CredsCallError::NullKeyRefused) => {
            return Err(null_key_refusal(CredsStep::Store("encrypt the key")));
        }
        Err(err) => {
            return Err(creds_refusal(
                CredsStep::Store("encrypt the key"),
                err.reason(),
                store_pinned,
                varlink_present,
            ));
        }
    };

    // Verify roundtrip decryption before committing so an unreadable blob can never be saved.
    let roundtrip = systemd_creds_decrypt_with_retry(creds_bin, name, &ciphertext, None, deadline)
        .map_err(|err| {
            if matches!(err, CredsCallError::NullKeyRefused) {
                return null_key_refusal(CredsStep::Store("verify roundtrip decryption"));
            }
            creds_refusal(
                CredsStep::Store("verify roundtrip decryption"),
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
    Spawn(String),
    TimedOut,
    UnsupportedUserOption,
    UnsupportedOption(&'static str),
    NullKeyRefused,
    Failed(String),
}

impl CredsCallError {
    fn reason(&self) -> &str {
        match self {
            Self::TimedOut => "timed out",
            Self::UnsupportedUserOption => "--user option is unsupported",
            Self::UnsupportedOption(opt) => opt,
            Self::NullKeyRefused => "refused unencrypted null-key credential",
            Self::Spawn(msg) | Self::Failed(msg) => msg.as_str(),
        }
    }
}

fn decode_base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Returns true if `ciphertext` begins with systemd's `CRED_AES256_GCM_BY_NULL` UUID, either in
/// raw binary form or standard/URL-safe Base64 form (with optional ASCII whitespace).
fn is_systemd_null_key_credential(ciphertext: &[u8]) -> bool {
    if ciphertext.starts_with(&SYSTEMD_CRED_NULL_KEY_UUID) {
        return true;
    }
    // 24 non-whitespace Base64 characters decode to 18 bytes, covering the 16-byte UUID header.
    let mut chars = [0u8; 24];
    let mut count = 0usize;
    for &b in ciphertext {
        if b.is_ascii_whitespace() {
            continue;
        }
        let Some(val) = decode_base64_value(b) else {
            return false;
        };
        chars[count] = val;
        count += 1;
        if count == chars.len() {
            break;
        }
    }
    if count < chars.len() {
        return false;
    }
    let mut decoded = [0u8; 18];
    for i in 0..6 {
        let a = chars[i * 4];
        let b = chars[i * 4 + 1];
        let c = chars[i * 4 + 2];
        let d = chars[i * 4 + 3];
        decoded[i * 3] = (a << 2) | (b >> 4);
        decoded[i * 3 + 1] = (b << 4) | (c >> 2);
        decoded[i * 3 + 2] = (c << 6) | d;
    }
    decoded[..16] == SYSTEMD_CRED_NULL_KEY_UUID
}

fn remaining(deadline: Instant) -> Result<Duration, CredsCallError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(CredsCallError::TimedOut)
    } else {
        Ok(left)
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
    deadline: Instant,
) -> Result<Vec<u8>, CredsCallError> {
    let mut last_err = CredsCallError::Failed("not attempted".to_owned());
    for attempt in 0..MAX_CREDS_ATTEMPTS {
        match systemd_creds_encrypt_with_timeout(creds_bin, name, plaintext, deadline) {
            Ok(ct) => return Ok(ct),
            Err(CredsCallError::UnsupportedUserOption) => {
                return Err(CredsCallError::UnsupportedUserOption);
            }
            Err(CredsCallError::NullKeyRefused) => {
                return Err(CredsCallError::NullKeyRefused);
            }
            Err(err @ (CredsCallError::Failed(_) | CredsCallError::Spawn(_)))
                if !retry_on_failure =>
            {
                return Err(err);
            }
            Err(err) => {
                last_err = err;
                if attempt + 1 < MAX_CREDS_ATTEMPTS {
                    thread::sleep(backoff_for_attempt(attempt).min(remaining(deadline)?));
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
    deadline: Instant,
) -> Result<SecretBytes, CredsCallError> {
    let mut last_err = CredsCallError::Failed("not attempted".to_owned());
    for attempt in 0..MAX_CREDS_ATTEMPTS {
        match systemd_creds_decrypt_with_timeout(creds_bin, name, ciphertext, deadline, runtime) {
            Ok(pt) => return Ok(pt),
            Err(CredsCallError::UnsupportedUserOption) => {
                return Err(CredsCallError::UnsupportedUserOption);
            }
            Err(CredsCallError::NullKeyRefused) => {
                return Err(CredsCallError::NullKeyRefused);
            }
            Err(err) => {
                last_err = err;
                if attempt + 1 < MAX_CREDS_ATTEMPTS {
                    thread::sleep(backoff_for_attempt(attempt).min(remaining(deadline)?));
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
    deadline: Instant,
) -> Result<Vec<u8>, CredsCallError> {
    let name_arg = format!("--name={name}");
    let mut use_no_ask_password = true;
    let out = loop {
        let mut args = vec!["--user"];
        if use_no_ask_password {
            args.push("--no-ask-password");
        }
        args.extend(["encrypt", name_arg.as_str(), "-", "-"]);
        match run_creds_subprocess(creds_bin, &args, plaintext, deadline) {
            Ok(out) => break out,
            Err(CredsCallError::UnsupportedOption("--no-ask-password")) if use_no_ask_password => {
                use_no_ask_password = false;
            }
            Err(err) => return Err(err),
        }
    };
    if out.is_empty() {
        return Err(CredsCallError::Failed("empty encrypted output".to_owned()));
    }
    if is_systemd_null_key_credential(&out) {
        let mut out = out;
        zero_slice(&mut out);
        return Err(CredsCallError::NullKeyRefused);
    }
    Ok(out)
}

fn systemd_creds_decrypt_with_timeout(
    creds_bin: &Path,
    name: &str,
    ciphertext: &[u8],
    deadline: Instant,
    runtime: Option<&Path>,
) -> Result<SecretBytes, CredsCallError> {
    if is_systemd_null_key_credential(ciphertext) {
        return Err(CredsCallError::NullKeyRefused);
    }
    let name_arg = format!("--name={name}");
    let mut use_no_ask_password = true;
    let mut use_refuse_null = true;
    let out = loop {
        let mut args = vec!["--user"];
        if use_no_ask_password {
            args.push("--no-ask-password");
        }
        if use_refuse_null {
            args.push("--refuse-null");
        }
        args.extend(["--newline=no", "decrypt", name_arg.as_str(), "-", "-"]);
        match run_creds_in(creds_bin, &args, ciphertext, deadline, runtime) {
            Ok(out) => break out,
            Err(CredsCallError::UnsupportedOption("--no-ask-password")) if use_no_ask_password => {
                use_no_ask_password = false;
            }
            Err(CredsCallError::UnsupportedOption("--refuse-null")) if use_refuse_null => {
                use_refuse_null = false;
            }
            Err(err) => return Err(err),
        }
    };
    Ok(SecretBytes::new(out))
}

struct ZeroVec(Vec<u8>);

/// Reads at most one byte more than `most`, so that the caller can tell when it is too long. The
/// buffer has its full size from the start: one that grows would leave smaller ones with a part of
/// the secret behind. After an error it is overwritten.
pub(crate) fn read_whole(source: impl Read, most: u64) -> io::Result<Vec<u8>> {
    let mut all = ZeroVec(Vec::with_capacity(most as usize + 1));
    source.take(most + 1).read_to_end(&mut all.0)?;
    Ok(all.take())
}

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
    deadline: Instant,
) -> Result<Vec<u8>, CredsCallError> {
    run_creds_in(creds_bin, args, input, deadline, None)
}

fn run_creds_in(
    creds_bin: &Path,
    args: &[&str],
    input: &[u8],
    deadline: Instant,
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
    // SAFETY: `pre_exec` runs in the child right before `execve` and calls only async-signal-safe
    // `setsid` to detach any controlling terminal (`/dev/tty`), so older `systemd-creds` versions
    // without `--no-ask-password` cannot prompt interactively on a TTY.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    remaining(deadline)?;
    let mut child = cmd
        .spawn()
        .map_err(|e| CredsCallError::Spawn(format!("spawn failed: {e}")))?;

    // Only this end of each pipe is nonblocking. A helper can fill either output before
    // reading its input, or exit while a descendant still has a pipe open.
    let mut input = input;
    let mut write_res = Ok(());
    let mut out = ZeroVec(vec![0; MAX_ENVELOPE_BYTES as usize + 1]);
    let mut used = 0;
    let mut err_head = Vec::new();
    let mut err_buf = [0; 4096];
    let status = (|| {
        use crate::terminal::{wait_in_time, watch};

        let failed = |e: Refusal| CredsCallError::Failed(e.message);
        let later =
            |e: &io::Error| matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock);
        for fd in [
            child.stdin.as_ref().unwrap().as_raw_fd(),
            child.stdout.as_ref().unwrap().as_raw_fd(),
            child.stderr.as_ref().unwrap().as_raw_fd(),
        ] {
            crate::frames::set_nonblocking_fd(fd).map_err(failed)?;
        }
        loop {
            let left = remaining(deadline)?;
            if input.is_empty() || write_res.is_err() {
                child.stdin.take();
            }
            if child.stdin.is_none() && child.stdout.is_none() && child.stderr.is_none() {
                match child.try_wait() {
                    Ok(Some(status)) => return Ok(status),
                    Ok(None) => thread::sleep(left.min(Duration::from_millis(10))),
                    Err(e) => return Err(CredsCallError::Failed(format!("wait failed: {e}"))),
                }
                continue;
            }
            let mut pipes = [
                watch(child.stdin.as_ref(), libc::POLLOUT),
                watch(child.stdout.as_ref(), libc::POLLIN),
                watch(child.stderr.as_ref(), libc::POLLIN),
            ];
            wait_in_time(&mut pipes, left).map_err(failed)?;
            remaining(deadline)?;
            if pipes[0].revents != 0 {
                match child.stdin.as_mut().unwrap().write(input) {
                    Ok(0) => write_res = Err(io::Error::from(ErrorKind::WriteZero)),
                    Ok(n) => input = &input[n..],
                    Err(e) if later(&e) => {}
                    Err(e) => write_res = Err(e),
                }
            }
            // Each pipe has only one reader. Read once per readiness event, including EOF.
            if pipes[1].revents != 0 {
                match child.stdout.as_mut().unwrap().read(&mut out.0[used..]) {
                    Ok(0) => {
                        child.stdout.take();
                    }
                    Ok(n) => {
                        used += n;
                        if used == out.0.len() {
                            child.stdout.take();
                        }
                    }
                    Err(e) if later(&e) => {}
                    Err(e) => {
                        return Err(CredsCallError::Failed(format!("stdout read failed: {e}")));
                    }
                }
            }
            if pipes[2].revents != 0 {
                match child.stderr.as_mut().unwrap().read(&mut err_buf) {
                    Ok(0) => {
                        child.stderr.take();
                    }
                    Ok(n) => err_head.extend_from_slice(&err_buf[..n.min(512 - err_head.len())]),
                    Err(e) if later(&e) => {}
                    Err(e) => {
                        return Err(CredsCallError::Failed(format!("stderr read failed: {e}")));
                    }
                }
            }
        }
    })()
    .inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    out.0.truncate(used);
    let mut out = out.take();

    // A helper can reject an option before reading its input. Report that before Broken pipe.
    if !status.success() {
        zero_slice(&mut out);
        let err_lower = String::from_utf8_lossy(&err_head).to_ascii_lowercase();
        if err_lower.contains("unrecognized option") || err_lower.contains("unknown option") {
            if err_lower.contains("--user") {
                return Err(CredsCallError::UnsupportedUserOption);
            }
            if args.contains(&"--no-ask-password") && err_lower.contains("--no-ask-password") {
                return Err(CredsCallError::UnsupportedOption("--no-ask-password"));
            }
            if args.contains(&"--refuse-null") && err_lower.contains("--refuse-null") {
                return Err(CredsCallError::UnsupportedOption("--refuse-null"));
            }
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

pub(crate) fn write_atomic_locked(
    dir: &File,
    dir_path: &Path,
    name: &str,
    envelope: &[u8],
    allow_replace: bool,
    after_half: impl FnOnce() -> io::Result<()>,
) -> SandyardResult<()> {
    use std::ffi::CString;

    private(dir).map_err(at(dir_path))?;

    // If an existing destination entry is present, refuse to overwrite a directory or symlink, or
    // refuse outright when `allow_replace` is false.
    let file_path = dir_path.join(name);
    if let Some(existing) = optional(dir, name).map_err(at(&file_path))? {
        if !allow_replace {
            return Err(at(&file_path)(refuse(
                "destination secret already exists and will not be overwritten",
            )));
        }
        let m = existing.metadata().map_err(error).map_err(at(&file_path))?;
        owned(&m).map_err(at(&file_path))?;
        if !m.is_file() {
            return Err(at(&file_path)(refuse("destination is not a regular file")));
        }
    }

    let temp_name = format!(".{name}.tmp");
    remove_leftover(dir, dir_path, &temp_name)?;

    let temp_pinned = pinned(dir).join(&temp_name);
    let old_c = CString::new(temp_name.as_str()).map_err(refuse)?;
    let new_c = CString::new(name).map_err(refuse)?;
    let flags = if allow_replace {
        0
    } else {
        libc::RENAME_NOREPLACE
    };

    let publish = || -> io::Result<()> {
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
        let fd = dir.as_raw_fd();
        // SAFETY: `dir` is an open verified directory file descriptor that outlives the call, and
        // `old_c` and `new_c` are valid NUL-terminated single-component filenames with no `/`.
        let rc = unsafe { libc::renameat2(fd, old_c.as_ptr(), fd, new_c.as_ptr(), flags) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };

    if let Err(e) = publish() {
        let _ = fs::remove_file(&temp_pinned);
        if !allow_replace && e.kind() == ErrorKind::AlreadyExists {
            return Err(at(&file_path)(refuse(
                "destination secret already exists and will not be overwritten",
            )));
        }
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

    #[test]
    fn dash_commands_for_a_plain_key_in_a_pinned_store() {
        for name in ["-demo", "demo_", "demo"] {
            let key = CapturedSecret {
                full_name: format!("api-key.{name}"),
                file_path: PathBuf::from("planted"),
                store_pinned: true,
                dev: 0,
                ino: 0,
                raw: ZeroVec([HEADER_RAW, b"planted"].concat()),
                runtime: None,
            };
            let err = key.decode(Path::new("/nonexistent"), false).unwrap_err();
            assert!(err.message.contains("unencrypted secret file"));
            let hint = err.hint.unwrap();
            if name == "demo" {
                assert!(hint.contains("`sandyard key ls` prints for it"), "{hint}");
                assert!(hint.contains("methods and paths of `demo`"), "{hint}");
            } else {
                assert!(!hint.contains(&format!("key add {name} ")), "{hint}");
                assert!(hint.contains("key add NEW_NAME --project FOLDER"), "{hint}");
                if name == "-demo" {
                    crate::printed::check_dash_commands(&hint, 2);
                }
            }
        }
    }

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

    /// Gives its bytes as a file does, and counts how many were taken.
    struct Counted<'a>(&'a [u8], usize);

    impl Read for Counted<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let size = buffer.len().min(self.0.len() - self.1);
            buffer[..size].copy_from_slice(&self.0[self.1..self.1 + size]);
            self.1 += size;
            Ok(size)
        }
    }

    #[test]
    fn the_header_of_a_plain_secret_is_read_without_a_byte_of_the_secret() {
        let read = |bytes: &[u8]| {
            let mut file = Counted(bytes, 0);
            let head = secret_file_head(&mut file).unwrap();
            (head, file.1)
        };
        let plain = raw_envelope(b"made-up-key-0123456789");
        assert_eq!(
            read(&plain),
            (SecretFileHead::Plain, HEADER_RAW.len()),
            "bytes of the plain secret were read"
        );
        // The control: an encrypted file is known by its whole, longer header.
        let encrypted = [HEADER_SYSTEMD_CREDS, b"bWFkZS11cA=="].concat();
        assert_eq!(
            read(&encrypted),
            (SecretFileHead::Encrypted, HEADER_SYSTEMD_CREDS.len())
        );
        for other in [
            &b""[..],
            b"sandyard-secret-v1:raw",
            b"sandyard-secret-v1:systemd-creds",
            b"sandyard-secret-v1:system-creds\nabc",
            b"something else that is long enough for both headers",
        ] {
            let (head, taken) = read(other);
            assert_eq!(head, SecretFileHead::Other, "{other:?}");
            assert!(taken <= HEADER_SYSTEMD_CREDS.len());
        }
        // In a store: a plain file does not pin it, an encrypted one does, as before.
        let (_tmp, paths) = test_paths();
        let none = Path::new("/nonexistent/systemd-creds");
        store_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "plain", b"made-up-key", none)
            .unwrap();
        let (dir_path, dir) = ensure_secrets_dir(&paths).unwrap();
        assert!(!check_store_pinned_systemd_creds(&dir, &dir_path).unwrap());
        assert!(
            list_scoped_plain_in_pinned_store(&paths, SecretScope::ApiKey)
                .unwrap()
                .is_empty()
        );
        let file = dir_path.join("api-key.encrypted");
        fs::write(&file, &encrypted).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_store_pinned_systemd_creds(&dir, &dir_path).unwrap());
        assert_eq!(
            list_scoped_plain_in_pinned_store(&paths, SecretScope::ApiKey).unwrap(),
            ["plain"]
        );
    }

    /// Gives so many bytes in pieces, and notes where the first byte is at each one. In a buffer that
    /// grows, it moves.
    struct Pieces(Vec<usize>, usize, usize);

    impl Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(700).min(self.1);
            buf[..n].fill(b'k');
            if n > 0 {
                self.0.push(buf.as_ptr() as usize - self.2);
            }
            self.1 -= n;
            self.2 += n;
            Ok(n)
        }
    }

    #[test]
    fn a_secret_is_read_into_one_buffer() {
        let mut pieces = Pieces(Vec::new(), 64 * 1024, 0);
        let all = read_whole(&mut pieces, 64 * 1024).unwrap();
        assert_eq!(all, vec![b'k'; 64 * 1024]);
        assert!(pieces.0.len() > 90);
        let first = all.as_ptr() as usize;
        assert!(pieces.0.iter().all(|&place| place == first), "it has moved");
        // The control: in a buffer that grows, it moves.
        let (mut pieces, mut grown) = (Pieces(Vec::new(), 64 * 1024, 0), Vec::new());
        pieces.read_to_end(&mut grown).unwrap();
        assert!(
            pieces
                .0
                .iter()
                .any(|&place| place != grown.as_ptr() as usize)
        );
        // One byte too many shows, and no more is read.
        let mut pieces = Pieces(Vec::new(), 5000, 0);
        assert_eq!(read_whole(&mut pieces, 1000).unwrap().len(), 1001);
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

    /// One that an earlier version has stored can still be read and removed.
    #[test]
    fn a_new_secret_has_no_dash_in_front_of_its_name() {
        let (_tmp, paths) = test_paths();
        let nowhere = Path::new("/nonexistent/systemd-creds");
        let store = |name: &str| {
            let scope = SecretScope::ApiKey;
            store_scoped_with_creds_bin(&paths, scope, name, b"made-up", nowhere)
        };
        store("a-key").unwrap();
        let plain = store_secret_with_creds_bin(&paths, "-key", b"made-up", nowhere);
        for refused in [store("-key"), store("--key"), plain] {
            let refusal = refused.unwrap_err();
            assert_eq!(refusal.kind, RefusalKind::InvalidRules);
            assert!(
                refusal.message.contains("begin with a dash: -"),
                "{refusal}"
            );
        }
        let dir = secrets_dir_path(&paths).unwrap();
        fs::copy(dir.join("api-key.a-key"), dir.join("api-key.-key")).unwrap();
        let there = || secret_exists_scoped(&paths, SecretScope::ApiKey, "-key").unwrap();
        assert!(there());
        remove_scoped(&paths, SecretScope::ApiKey, "-key").unwrap();
        assert!(!there());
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
        let err = read_secret_with_creds_bin(&paths, "alpha", nowhere).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder);
        assert_eq!(
            err.message,
            format!("others can write to the folder {sandyard_parent:?}")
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
    fn a_second_link_or_mode_of_another_secret_is_named_with_its_repair() {
        let (_tmp, paths) = test_paths();
        let nowhere = Path::new("/nonexistent/systemd-creds");
        for name in ["alpha", "beta"] {
            let mode = store_secret_with_creds_bin(&paths, name, b"secret", nowhere).unwrap();
            assert_eq!(mode, StorageMode::PrivateFile);
        }
        let sdir = secrets_dir_path(&paths).unwrap();
        let beta = sdir.join("beta");
        // The control: without a marker, reading one secret looks at all files, and they are fine.
        assert!(!sdir.join(BACKEND_MARKER_FILE).exists());
        assert!(read_secret_with_creds_bin(&paths, "alpha", nowhere).is_ok());

        // A backup program links the other file from a folder beside it.
        let backup = sdir.parent().unwrap().join("backup-of-beta");
        fs::hard_link(&beta, &backup).unwrap();
        let err = read_secret_with_creds_bin(&paths, "alpha", nowhere).unwrap_err();
        assert_eq!(err.kind, RefusalKind::UnsafeFolder, "{err}");
        let hint = err.hint.unwrap_or_default();
        let file = crate::escape::shell_name(beta.as_os_str().as_bytes());
        assert!(
            hint.contains(&format!("{beta:?} has 2 hard links")),
            "{hint}"
        );
        assert!(hint.contains(&format!(" && cp -p {file} ")), "{hint}");
        // The command of the hint repairs it. It touches no other key, also not one with the name of
        // the file beside it, and it replaces what a stopped save left at the staging name.
        let store = |name: &str, value: &[u8]| {
            fs::write(sdir.join(name), value).unwrap();
            fs::set_permissions(sdir.join(name), Permissions::from_mode(0o600)).unwrap();
        };
        store("beta.new", b"sandyard-secret-v1:raw\nanother key");
        store(
            ".beta.tmp",
            b"sandyard-secret-v1:raw\nleft by a stopped save",
        );
        let command = hint.split('`').nth(1).unwrap();
        let ran = Command::new("/bin/sh")
            .args(["-c", command])
            .status()
            .unwrap();
        assert!(ran.success(), "{command}");
        assert!(read_secret_with_creds_bin(&paths, "alpha", nowhere).is_ok());
        assert_eq!(
            read_secret_with_creds_bin(&paths, "beta", nowhere)
                .unwrap()
                .as_bytes(),
            b"secret"
        );
        assert_eq!(
            read_secret_with_creds_bin(&paths, "beta.new", nowhere)
                .unwrap()
                .as_bytes(),
            b"another key"
        );
        assert!(!sdir.join(".beta.tmp").exists());
        assert_eq!(fs::read(&backup).unwrap(), fs::read(&beta).unwrap());

        // Another mode.
        fs::set_permissions(&beta, Permissions::from_mode(0o644)).unwrap();
        let err = read_secret_with_creds_bin(&paths, "alpha", nowhere).unwrap_err();
        let hint = err.hint.unwrap_or_default();
        assert!(hint.contains(&format!("{beta:?} has mode 0644")), "{hint}");
        assert!(hint.contains(&format!("`chmod 600 {file}`")), "{hint}");
        fs::set_permissions(&beta, Permissions::from_mode(0o600)).unwrap();
        assert!(read_secret_with_creds_bin(&paths, "alpha", nowhere).is_ok());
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
        let pinned_err = creds_refusal(
            CredsStep::Store("encrypt the key"),
            "timed out",
            true,
            false,
        );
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
    fn a_stored_secret_that_systemd_creds_cannot_decrypt_is_a_missing_protection() {
        let (tmp, paths) = test_paths();
        // Made-up bytes behind the header of an encrypted secret: the stand-in answers, and
        // nothing is asked of the credential service of this computer.
        let mut on_disk = HEADER_SYSTEMD_CREDS.to_vec();
        on_disk.extend(b"made-up-ciphertext");
        ensure_secrets_dir(&paths).unwrap();
        let damaged = secrets_dir_path(&paths).unwrap().join("api-key.busy");
        fs::write(&damaged, &on_disk).unwrap();
        fs::set_permissions(&damaged, Permissions::from_mode(0o600)).unwrap();

        let busy = tmp.path().join("creds-busy");
        write_test_script(
            &busy,
            "#!/bin/sh\necho \"Failed to decrypt: Device is still busy after 5 attempts\" >&2\nexit 1\n",
        );
        let err =
            read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "busy", &busy).unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
        for needle in [
            "The encrypted secret `api-key.busy` could not be decrypted after 3 tries",
            "Failed to decrypt: Device is still busy after 5 attempts",
            "may be unavailable or busy, or the stored secret is damaged",
            "No key was read.",
        ] {
            assert!(
                err.message.contains(needle),
                "no {needle:?} in: {}",
                err.message
            );
        }
        assert!(
            !err.message.contains("No key was stored"),
            "nothing was stored: {}",
            err.message
        );
        // The store is pinned here, so no private file is offered as a way around it.
        let hint = err.hint.as_deref().expect("refusal must set Refusal::hint");
        assert!(
            hint.contains("Wait and try again once TPM2 is free"),
            "{hint}"
        );
        assert!(!hint.contains("private file"), "{hint}");

        // What the stand-in said of a damaged file is the answer of a file that cannot be
        // decrypted: the same kind, and the words do not call it busy alone.
        let broken = tmp.path().join("creds-broken");
        write_test_script(
            &broken,
            "#!/bin/sh\necho \"Failed to decrypt: io.systemd.System\" >&2\nexit 1\n",
        );
        let err =
            read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "busy", &broken).unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
        assert!(
            err.message.contains("or the stored secret is damaged"),
            "{}",
            err.message
        );

        // Positive control: the same file is read when the stand-in decrypts it.
        let fine = tmp.path().join("creds-fine");
        write_test_script(&fine, "#!/bin/sh\ncat >/dev/null; echo made-up-plaintext\n");
        let read = read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "busy", &fine).unwrap();
        // What the stand-in printed, with its last newline.
        assert_eq!(read.as_bytes(), b"made-up-plaintext\n");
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

    /// More than a pipeful. The alarm bounds the test even if the caller blocks in a write.
    fn check_creds_deadline(mode: &str) {
        let (tmp, _) = test_paths();
        let bin = tmp.path().join("helper");
        write_test_script(
            &bin,
            r#"#!/usr/bin/python3 -I
import os, signal, sys, time
signal.alarm(4)
with open(__file__ + ".pid", "w") as marker:
    marker.write(str(os.getpid()))
if sys.argv[1] == "unread":
    signal.pause()
while data := os.read(0, 4096):
    if sys.argv[1] == "slow":
        time.sleep(0.09)
    os.write(1, data)
if sys.argv[1] == "stuck":
    signal.pause()
"#,
        );
        let input = vec![b'x'; 128 * 1024];
        let run = |mode| {
            run_creds_subprocess(
                &bin,
                &[mode],
                &input,
                Instant::now() + Duration::from_millis(500),
            )
        };
        let control = run("copy").unwrap_or_else(|e| panic!("{}", e.reason()));
        assert_eq!(control, input);
        let marker = bin.with_extension("pid");
        fs::remove_file(&marker).unwrap();
        let start = Instant::now();
        let result = run(mode);
        let elapsed = start.elapsed();
        let pid = fs::read_to_string(marker).unwrap();
        assert!(!Path::new("/proc").join(pid).exists());
        assert!(matches!(result, Err(CredsCallError::TimedOut)), "{mode}");
        assert!(elapsed < Duration::from_millis(1500), "{mode}: {elapsed:?}");
    }

    #[test]
    fn creds_deadline_includes_an_unread_input_pipe() {
        check_creds_deadline("unread");
    }

    #[test]
    fn creds_deadline_includes_a_slow_reader() {
        check_creds_deadline("slow");
    }

    #[test]
    fn creds_deadline_reaps_a_helper_that_never_ends() {
        check_creds_deadline("stuck");
    }

    #[test]
    fn creds_deadline_is_shared_by_option_retries() {
        let (tmp, _) = test_paths();
        let bin = tmp.path().join("helper");
        write_test_script(
            &bin,
            r#"#!/usr/bin/python3 -I
import sys, time
time.sleep(0.35)
if "--no-ask-password" in sys.argv:
    sys.exit("unknown option --no-ask-password")
sys.stdout.buffer.write(sys.stdin.buffer.read())
"#,
        );
        let run = |ms| {
            systemd_creds_encrypt_with_timeout(
                &bin,
                "name",
                b"example",
                Instant::now() + Duration::from_millis(ms),
            )
        };
        assert_eq!(
            run(2500).unwrap_or_else(|e| panic!("{}", e.reason())),
            b"example"
        );
        assert!(matches!(run(550), Err(CredsCallError::TimedOut)));
    }

    #[test]
    fn creds_preparation_leaves_the_store_free_and_rechecks_pinning() {
        let (tmp, paths) = test_paths();
        let (dir, _) = ensure_secrets_dir(&paths).unwrap();
        let bin = tmp.path().join("helper");
        // Stand in for a concurrent writer pinning the store while this helper finds no --user.
        write_test_script(
            &bin,
            &format!(
                r#"#!/bin/sh
exec 3<"{0}"
flock -n 3 || exit 2
umask 077
echo systemd-creds-user >"{0}/.backend"
echo "unknown option --user" >&2
exit 1
"#,
                dir.display()
            ),
        );
        let save = || store_secret_with_creds_bin(&paths, "example", b"made up", &bin);
        let err = save().unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection);
        assert!(err.message.contains("pinned"), "{err}");
        assert!(dir.join(".backend").is_file());
        assert!(!dir.join("example").exists());
        write_test_script(
            &bin,
            &format!("#!/bin/sh\nexec flock -n \"{}\" cat\n", dir.display()),
        );
        assert_eq!(save().unwrap(), StorageMode::SystemdCredsUser);
    }

    #[test]
    fn the_helper_deadline_includes_writing_its_input() {
        let input = vec![b'x'; 128 * 1024];
        let cat = Path::new("/usr/bin/cat");
        let deadline = Instant::now() + Duration::from_secs(3);
        let echoed = run_creds_subprocess(cat, &[], &input, deadline)
            .unwrap_or_else(|e| panic!("{}", e.reason()));
        assert_eq!(echoed.len(), input.len());
        let start = Instant::now();
        let result = run_creds_subprocess(
            Path::new("/usr/bin/sleep"),
            &["0.5"],
            &input,
            Instant::now() + Duration::from_millis(50),
        );
        assert!(matches!(result, Err(CredsCallError::TimedOut)));
        assert!(start.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn early_child_exit_reports_exit_status_and_stderr_instead_of_broken_pipe() {
        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("io.systemd.Credentials");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        // More than a pipeful, so the early exit leaves a write that gets Broken pipe.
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
            Instant::now() + SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::Failed(msg)) => assert!(
                msg.contains("exited with status 1: Failed to encrypt: io.systemd.System"),
                "expected exit status and stderr diagnostic instead of Broken pipe, got: {msg}"
            ),
            Err(CredsCallError::UnsupportedUserOption) => {
                panic!("unexpected UnsupportedUserOption")
            }
            Err(CredsCallError::UnsupportedOption(opt)) => {
                panic!("unexpected UnsupportedOption({opt})")
            }
            Err(CredsCallError::NullKeyRefused) => panic!("unexpected NullKeyRefused"),
            Err(CredsCallError::Spawn(msg)) => panic!("unexpected spawn failure: {msg}"),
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
            Instant::now() + SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::UnsupportedUserOption) => (),
            Err(CredsCallError::UnsupportedOption(opt)) => {
                panic!("expected UnsupportedUserOption, got UnsupportedOption({opt})")
            }
            Err(CredsCallError::NullKeyRefused) => {
                panic!("expected UnsupportedUserOption, got NullKeyRefused")
            }
            Err(CredsCallError::Failed(msg)) => {
                panic!("expected UnsupportedUserOption, got Failed({msg:?})")
            }
            Err(CredsCallError::Spawn(msg)) => panic!("unexpected spawn failure: {msg}"),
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
            Instant::now() + SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::Failed(msg)) => assert!(
                msg.contains("stdin write failed"),
                "expected stdin write failure when child exited 0 unread, got: {msg}"
            ),
            Err(CredsCallError::UnsupportedUserOption) => {
                panic!("unexpected UnsupportedUserOption")
            }
            Err(CredsCallError::UnsupportedOption(opt)) => {
                panic!("unexpected UnsupportedOption({opt})")
            }
            Err(CredsCallError::NullKeyRefused) => panic!("unexpected NullKeyRefused"),
            Err(CredsCallError::Spawn(msg)) => panic!("unexpected spawn failure: {msg}"),
            Err(CredsCallError::TimedOut) => panic!("unexpected timeout"),
            Ok(_) => panic!("child exiting 0 without reading stdin must not succeed"),
        }
    }

    #[test]
    fn systemd_creds_257_without_no_ask_password_or_refuse_null_encrypts_decrypts_and_detaches_tty()
    {
        use std::os::unix::net::UnixListener;

        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("io.systemd.Credentials");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let creds_257 = tmp.path().join("systemd-creds-257");
        write_test_script(
            &creds_257,
            r#"#!/usr/bin/python3 -I
import base64, errno, os, sys

args = sys.argv[1:]
if args == ["--version"]:
    sys.stdout.write("systemd 257 (257.13-1~deb13u1)\n")
    sys.exit(0)
for opt in ("--no-ask-password", "--refuse-null"):
    if opt in args:
        sys.stderr.write(f"systemd-creds: unrecognized option '{opt}'\n")
        sys.exit(1)
if "--user" not in args:
    sys.stderr.write("missing --user\n")
    sys.exit(2)
# Verify setsid() started a new session (works even when the test runner has no controlling
# terminal) and detached any controlling terminal so the process cannot open /dev/tty.
if os.getsid(0) != os.getpid():
    sys.stderr.write(f"setsid() did not create a new session: sid={os.getsid(0)} pid={os.getpid()}\n")
    sys.exit(8)
try:
    fd = os.open("/dev/tty", os.O_RDWR)
    os.close(fd)
    sys.stderr.write("controlling tty unexpectedly present\n")
    sys.exit(9)
except OSError as e:
    if e.errno not in (errno.ENXIO, errno.ENOENT):
        sys.stderr.write(f"unexpected /dev/tty errno: {e.errno}\n")
        sys.exit(10)

data = sys.stdin.buffer.read()
if "encrypt" in args:
    # Simple reversible non-null-key mock ciphertext (host-scoped UUID + inverted bytes).
    header = bytes.fromhex("55b9ed1d38594d43a8319d2ebb332ac6")
    ct = bytes(b ^ 0x5a for b in data)
    sys.stdout.buffer.write(base64.b64encode(header + ct))
elif "decrypt" in args:
    if "--newline=no" not in args:
        sys.stderr.write("missing --newline=no\n")
        sys.exit(3)
    raw = base64.b64decode(data.strip(), validate=True)
    header = bytes.fromhex("55b9ed1d38594d43a8319d2ebb332ac6")
    if not raw.startswith(header):
        sys.stderr.write("bad header\n")
        sys.exit(4)
    sys.stdout.buffer.write(bytes(b ^ 0x5a for b in raw[len(header):]))
else:
    sys.exit(5)
"#,
        );

        let marker = b"planted-debian13-secret-88412";
        let mode = store_secret_with_policy_paths(
            &paths,
            "api-key.deb13",
            marker,
            &creds_257,
            true,
            &sock_path,
        )
        .unwrap();
        assert_eq!(mode, StorageMode::SystemdCredsUser);

        let on_disk = fs::read(secrets_dir_path(&paths).unwrap().join("api-key.deb13")).unwrap();
        assert!(on_disk.starts_with(HEADER_SYSTEMD_CREDS));
        assert!(
            !on_disk.windows(marker.len()).any(|w| w == marker),
            "plaintext secret must not appear on disk"
        );

        let loaded = read_secret_with_creds_bin(&paths, "api-key.deb13", &creds_257).unwrap();
        assert_eq!(loaded.as_bytes(), marker);
    }

    #[test]
    fn systemd_creds_258_keeps_no_ask_password_when_only_refuse_null_is_absent() {
        let (tmp, paths) = test_paths();
        let sock_path = tmp.path().join("absent.Credentials");
        let creds_258 = tmp.path().join("systemd-creds-258");
        write_test_script(
            &creds_258,
            r#"#!/usr/bin/python3 -I
import base64, sys

args = sys.argv[1:]
if "--refuse-null" in args:
    sys.stderr.write("systemd-creds: unrecognized option '--refuse-null'\n")
    sys.exit(1)
if "--user" not in args or "--no-ask-password" not in args:
    sys.stderr.write("missing required --user or --no-ask-password\n")
    sys.exit(2)
data = sys.stdin.buffer.read()
if "encrypt" in args:
    sys.stdout.buffer.write(base64.b64encode(b"MOCK258:" + data))
elif "decrypt" in args:
    raw = base64.b64decode(data.strip(), validate=True)
    assert raw.startswith(b"MOCK258:")
    sys.stdout.buffer.write(raw[len(b"MOCK258:"):])
else:
    sys.exit(3)
"#,
        );

        let mode = store_secret_with_policy_paths(
            &paths,
            "api-key.s258",
            b"secret-258",
            &creds_258,
            false,
            &sock_path,
        )
        .unwrap();
        assert_eq!(mode, StorageMode::SystemdCredsUser);
        let loaded = read_secret_with_creds_bin(&paths, "api-key.s258", &creds_258).unwrap();
        assert_eq!(loaded.as_bytes(), b"secret-258");
    }

    #[test]
    fn refuses_systemd_null_key_credentials_on_encrypt_and_decrypt_without_refuse_null() {
        let (tmp, paths) = test_paths();
        let missing_sock = tmp.path().join("absent.Credentials");

        // Real systemd CRED_AES256_GCM_BY_NULL Base64 prefix and raw binary header.
        let null_b64 = b"BYRp2vb1QySABUnaD46i+yAAAAABAAAADAAAABAA\n";
        assert!(is_systemd_null_key_credential(null_b64));
        assert!(is_systemd_null_key_credential(
            b"\n  BYRp2vb1\nQySABUnaD46i+yAAAAABAAAADAAAABAA"
        ));
        let mut null_raw = SYSTEMD_CRED_NULL_KEY_UUID.to_vec();
        null_raw.extend_from_slice(b"rest-of-payload");
        assert!(is_systemd_null_key_credential(&null_raw));
        // Real CRED_AES256_GCM_BY_HOST_SCOPED Base64 prefix must not trigger the null-key guard.
        assert!(!is_systemd_null_key_credential(
            b"VbntHThZTUOoMZ0uuzMqxikAAAABAAAADAAAABAA"
        ));

        // 1. Encrypt returning a null-key credential must be refused directly by
        //    `systemd_creds_encrypt_with_timeout` (both Base64 and raw binary) and by
        //    `store_secret_with_policy_paths` without ever reaching decrypt or falling back to
        //    PrivateFile, with its own refusal message (no "3 tries" or "Wait and try again").
        let decrypt_sentinel = tmp.path().join("decrypt-invoked");
        let null_enc_bin = tmp.path().join("creds-null-enc");
        write_test_script(
            &null_enc_bin,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"systemd 257\"; exit 0; fi\ncase \"$*\" in *decrypt*) touch '{}' ;; esac\ncat >/dev/null\nprintf 'BYRp2vb1QySABUnaD46i+yAAAAABAAAADAAAABAA\\n'\n",
                decrypt_sentinel.display()
            ),
        );
        match systemd_creds_encrypt_with_timeout(
            &null_enc_bin,
            "api-key.nullenc",
            b"must-not-store-null-key",
            Instant::now() + SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::NullKeyRefused) => (),
            Ok(_) => panic!("systemd_creds_encrypt_with_timeout must refuse Base64 null-key"),
            Err(other) => panic!("expected NullKeyRefused, got {}", other.reason()),
        }

        let null_enc_raw_bin = tmp.path().join("creds-null-enc-raw");
        write_test_script(
            &null_enc_raw_bin,
            "#!/usr/bin/python3 -I\nimport sys\nsys.stdin.buffer.read()\nsys.stdout.buffer.write(bytes.fromhex('058469daf6f54324800549da0f8ea2fb') + b'payload')\n",
        );
        match systemd_creds_encrypt_with_timeout(
            &null_enc_raw_bin,
            "api-key.nullenc-raw",
            b"must-not-store-null-key-raw",
            Instant::now() + SYSTEMD_CREDS_TIMEOUT,
        ) {
            Err(CredsCallError::NullKeyRefused) => (),
            Ok(_) => panic!("systemd_creds_encrypt_with_timeout must refuse raw null-key"),
            Err(other) => panic!("expected NullKeyRefused, got {}", other.reason()),
        }

        let err = store_secret_with_policy_paths(
            &paths,
            "api-key.nullenc",
            b"must-not-store-null-key",
            &null_enc_bin,
            true,
            &missing_sock,
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
        assert!(err.message.contains("null-key"), "{err}");
        assert!(!err.message.contains("3 tries"), "{err}");
        assert!(!err.message.contains("busy"), "{err}");
        let hint = err.hint.as_deref().unwrap_or("");
        assert!(!hint.contains("Wait and try again"), "{hint}");
        assert!(hint.contains("systemd-creds setup"), "{hint}");
        assert!(
            !decrypt_sentinel.exists(),
            "encrypt null-key check must refuse before roundtrip decrypt"
        );
        assert!(!secret_exists(&paths, "api-key.nullenc").unwrap());

        // 2. Decrypting a stored null-key envelope must be refused BEFORE invoking `systemd-creds`,
        //    even if the binary lacks `--refuse-null` and would otherwise output plaintext.
        ensure_secrets_dir(&paths).unwrap();
        let sdir = secrets_dir_path(&paths).unwrap();
        for (name, payload) in [
            ("nullb64", null_b64.as_slice()),
            ("nullraw", null_raw.as_slice()),
        ] {
            let mut env_bytes = HEADER_SYSTEMD_CREDS.to_vec();
            env_bytes.extend_from_slice(payload);
            let path = sdir.join(format!("api-key.{name}"));
            fs::write(&path, &env_bytes).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();

            let sentinel = tmp.path().join(format!("invoked-{name}"));
            let permissive_bin = tmp.path().join(format!("creds-permissive-{name}"));
            write_test_script(
                &permissive_bin,
                &format!(
                    "#!/bin/sh\ntouch '{}'\ncat >/dev/null\necho leaked-null-plaintext\n",
                    sentinel.display()
                ),
            );
            let err =
                read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, name, &permissive_bin)
                    .unwrap_err();
            assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
            assert!(err.message.contains("null-key"), "{err}");
            assert!(!err.message.contains("3 tries"), "{err}");
            assert!(!err.message.contains("busy"), "{err}");
            let hint = err.hint.as_deref().unwrap_or("");
            assert!(!hint.contains("Wait and try again"), "{hint}");
            assert!(
                !sentinel.exists(),
                "null-key credential must be rejected before spawning systemd-creds"
            );
        }
    }

    #[test]
    fn unrecognized_option_fallback_never_drops_required_flags_or_masks_other_errors() {
        let (tmp, paths) = test_paths();
        let missing_sock = tmp.path().join("absent.Credentials");

        // Generic error mentioning `--no-ask-password` without unrecognized/unknown option must
        // never retry without `--no-ask-password`.
        let calls_file = tmp.path().join("generic-calls");
        let generic_bin = tmp.path().join("creds-generic");
        write_test_script(
            &generic_bin,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\necho \"policy failed for --no-ask-password\" >&2\nexit 1\n",
                calls_file.display()
            ),
        );
        let err = store_secret_with_policy_paths(
            &paths,
            "api-key.generic",
            b"secret",
            &generic_bin,
            false,
            &missing_sock,
        )
        .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
        let recorded = fs::read_to_string(&calls_file).unwrap();
        for line in recorded.lines() {
            assert!(
                line.contains("--no-ask-password"),
                "non-option error must never drop --no-ask-password: {recorded}"
            );
        }

        // Unrecognized `--newline=no` must never be dropped.
        ensure_secrets_dir(&paths).unwrap();
        let mut on_disk = HEADER_SYSTEMD_CREDS.to_vec();
        on_disk.extend_from_slice(b"VbntHThZTUOoMZ0uuzMqxikAAAABAAAADAAAABAA");
        let p = secrets_dir_path(&paths).unwrap().join("api-key.newline");
        fs::write(&p, &on_disk).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();

        let bad_newline = tmp.path().join("creds-bad-newline");
        write_test_script(
            &bad_newline,
            "#!/bin/sh\necho \"systemd-creds: unrecognized option '--newline=no'\" >&2\nexit 1\n",
        );
        let err = read_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "newline", &bad_newline)
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::MissingProtection, "{err}");
        assert!(err.message.contains("--newline=no"), "{err}");
    }

    #[test]
    fn no_replace_commit_refusal_never_deletes_preexisting_slot() {
        let (_tmp, paths) = test_paths();
        let no_creds = Path::new("/nonexistent/systemd-creds");
        let first = prepare_scoped_secret(
            &paths,
            SecretScope::ModelServer,
            "srv.0123456789abcdef0123456789abcdef",
            b"original-secret",
            no_creds,
        )
        .unwrap();
        commit_prepared_scoped_secret(&paths, &first, false).unwrap();

        let second = prepare_scoped_secret(
            &paths,
            SecretScope::ModelServer,
            "srv.0123456789abcdef0123456789abcdef",
            b"colliding-secret",
            no_creds,
        )
        .unwrap();
        assert!(commit_prepared_scoped_secret(&paths, &second, false).is_err());
        let kept = read_scoped_with_creds_bin(
            &paths,
            SecretScope::ModelServer,
            "srv.0123456789abcdef0123456789abcdef",
            no_creds,
        )
        .unwrap();
        assert_eq!(kept.as_bytes(), b"original-secret");
    }
}
