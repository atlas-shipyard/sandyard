//! `sandyard key`: service-bound API keys kept outside every yard.
//!
//! Secret key bytes live only in [`crate::secrets`] (`SecretScope::ApiKey`: encrypted via
//! `systemd-creds --user` where available without `sudo`, and otherwise in owner-only `0600`
//! files inside `0700` `secrets/`). Each key's non-secret service binding (`host`, `port`,
//! `header`, `methods`, `paths`) lives beside it in an owner-only `0600` JSON file inside
//! `~/.local/share/sandyard/keys/` (`0700`), verified with `openat2` (`RESOLVE_NO_SYMLINKS |
//! RESOLVE_BENEATH`). Keys are read from standard input, never from command-line arguments, and
//! never appear in environment variables, logs, errors, `Debug` output, or `sandyard key ls`.
//!
//! All additions, updates, removals, listings, and loads hold the `keys/` directory lock across
//! both stores. Updates record a pending marker and roll back the previous secret on failure so a
//! key is never left paired with another key's binding.

use std::cell::UnsafeCell;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, BufRead, ErrorKind, IsTerminal, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::RawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::folders::{
    anchor, at, child, ensure_private_dir, error, only_ours, owned, pinned, private, refuse,
    trusted,
};
use crate::rules::validate_server_target;
use crate::secrets::{
    MAX_SECRET_BYTES, SecretBytes, SecretScope, StorageMode, list_scoped,
    make_process_non_dumpable, read_scoped, remove_leftover, remove_scoped, secret_exists_scoped,
    store_scoped, validate_secret_name,
};
use crate::types::{
    KeyBinding, Refusal, RefusalKind, SandyardPaths, SandyardResult, escape_control_chars,
};
use crate::yards::{names, optional, regular};

#[cfg(any(test, debug_assertions))]
use crate::secrets::{read_scoped_with_creds_bin, store_scoped_with_creds_bin};

/// Maximum API key name length so `"api-key."` + name fits [`validate_secret_name`]'s 128-byte cap.
pub const MAX_API_KEY_NAME_LEN: usize = 120;

const MAX_HEADER_BYTES: usize = 128;
const MAX_PATH_PREFIX_BYTES: usize = 1024;
const MAX_BINDING_FILE_BYTES: u64 = 64 * 1024;
const PENDING_PREFIX: &str = ".pending.";

/// Allowed HTTP methods for key-bound routes. `CONNECT` and `TRACE` are never allowed.
const ALLOWED_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

/// Exact header names that control HTTP framing, routing, proxies, method overrides, or other
/// credentials and therefore cannot be bound as the API key carrier header.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "http2-settings",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "forwarded",
    "via",
    "x-real-ip",
    "user-agent",
    "origin",
    "referer",
    "x-original-url",
    "x-rewrite-url",
    "x-client-ip",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "_method",
];

/// Header name prefixes reserved for HTTP payloads, proxies, or browser metadata.
const FORBIDDEN_HEADER_PREFIXES: &[&str] = &["content-", "x-forwarded-", "proxy-", "sec-"];

/// Reserved local/special-use domain suffixes that cannot be bound as external API key hosts.
const RESERVED_HOST_SUFFIXES: &[&str] = &[
    "sandyard.internal",
    "localhost",
    "local",
    "internal",
    "arpa",
    "onion",
    "alt",
    "invalid",
];

/// Subscription sign-in and account hosts of built-in presets that `sandyard key add` refuses
/// (`F72`), including subdomains.
pub const REFUSED_SIGN_IN_HOSTS: &[(&str, &str)] = &[
    ("platform.claude.com", "Claude Code subscription sign-in"),
    ("claude.ai", "Claude subscription sign-in"),
    ("console.anthropic.com", "Anthropic Console account sign-in"),
    ("auth.openai.com", "Codex subscription sign-in"),
    ("chatgpt.com", "Codex subscription service"),
    ("auth.x.ai", "Grok subscription sign-in"),
    ("accounts.x.ai", "Grok subscription sign-in"),
    ("cli-chat-proxy.grok.com", "Grok subscription service"),
];

/// Stores a key read from standard input, never from an option, bound to `binding`.
pub fn run_key_add(paths: &SandyardPaths, binding: &KeyBinding) -> SandyardResult<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let interactive = io::stdin().is_terminal();
    run_key_add_inner(
        paths,
        binding,
        interactive,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        None,
        None,
    )
}

/// Removes the key of that name and its binding from both the secret store and the binding store.
pub fn run_key_rm(paths: &SandyardPaths, name: &str) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_key_rm_inner(paths, name, &mut stdout)
}

/// Lists the names and bindings of the keys. Never reads or prints a key.
pub fn run_key_ls(paths: &SandyardPaths) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_key_ls_inner(paths, &mut stdout)
}

/// Test-only entry point for `sandyard key add` with injectable I/O streams and `systemd-creds`
/// path. Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_add_with(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
) -> SandyardResult<()> {
    run_key_add_inner(
        paths,
        binding,
        interactive,
        stdin,
        stdout,
        stderr,
        creds_bin,
        None,
    )
}

/// Test-only entry point for `sandyard key add` that injects a failure or hook right after the
/// secret is written and before the binding file is updated. Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_key_add_with_after_secret_write(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    after_secret_write: Box<dyn FnOnce() -> io::Result<()>>,
) -> SandyardResult<()> {
    run_key_add_inner(
        paths,
        binding,
        interactive,
        stdin,
        stdout,
        stderr,
        creds_bin,
        Some(after_secret_write),
    )
}

/// Test-only entry point for `sandyard key rm` with injectable output stream.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_rm_with(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
) -> SandyardResult<()> {
    run_key_rm_inner(paths, name, stdout)
}

/// Test-only entry point for `sandyard key ls` with injectable output stream.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_ls_with(paths: &SandyardPaths, stdout: &mut dyn Write) -> SandyardResult<()> {
    run_key_ls_inner(paths, stdout)
}

/// Returns the expected path of the `keys` binding directory (`~/.local/share/sandyard/keys`).
pub fn keys_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    let base = paths
        .yards_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid Sandyard data directory"))?;
    Ok(base.join("keys"))
}

/// Validates an API key name so both the binding file and `"api-key.<name>"` stay valid.
pub fn validate_key_name(name: &str) -> SandyardResult<()> {
    validate_secret_name(name)?;
    if name.len() > MAX_API_KEY_NAME_LEN {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key name must be at most {MAX_API_KEY_NAME_LEN} characters: {}",
                escape_control_chars(name, false)
            ),
        ));
    }
    Ok(())
}

/// Validates and canonicalizes a [`KeyBinding`], refusing wildcards, IP addresses, plain-HTTP
/// port 80, internal/reserved hosts, subscription sign-in hosts (`F72`), invalid or reserved
/// headers, disallowed HTTP methods, and overly wide or malformed path prefixes.
pub fn validate_key_binding(binding: &KeyBinding) -> SandyardResult<KeyBinding> {
    validate_key_name(&binding.name)?;
    let host = validate_key_host(&binding.host, binding.port)?;
    validate_header_name(&binding.header)?;
    let methods = validate_methods(&binding.methods)?;
    let paths = validate_paths(&binding.paths)?;
    Ok(KeyBinding {
        name: binding.name.clone(),
        host,
        port: binding.port,
        header: binding.header.clone(),
        methods,
        paths,
    })
}

/// Checks whether an outgoing request's `(host, port, method, target, header)` matches `binding`.
/// Normalizes percent-escapes once and refuses any mismatch, overlong/non-ASCII escape, `;`
/// parameter, traversal segment, or disallowed method before any secret is inserted.
pub fn binding_matches_request(
    binding: &KeyBinding,
    host: &str,
    port: u16,
    method: &str,
    request_target: &str,
    header: &str,
) -> SandyardResult<()> {
    let binding = validate_key_binding(binding)?;
    if port == 0 || port == 80 || port != binding.port {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key `{}` is bound to port {}, not port {port}.",
                binding.name, binding.port
            ),
        ));
    }

    let normalized_host = normalize_request_host(host)?;
    if normalized_host != binding.host {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key `{}` is bound to host `{}`, not `{}`.",
                binding.name,
                binding.host,
                escape_control_chars(&normalized_host, false)
            ),
        ));
    }

    if !ALLOWED_METHODS.contains(&method) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "HTTP method `{}` is not allowed for key `{}`.",
                escape_control_chars(method, false),
                binding.name
            ),
        ));
    }
    if !binding.methods.is_empty() && !binding.methods.iter().any(|m| m == method) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key `{}` is not bound for HTTP method `{method}`.",
                binding.name
            ),
        ));
    }

    let path = extract_checked_request_path(request_target)?;
    if !binding
        .paths
        .iter()
        .any(|prefix| path_matches_prefix(&path, prefix))
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key `{}` is not bound for path `{}`.",
                binding.name,
                escape_control_chars(&path, false)
            ),
        ));
    }

    validate_header_name(header)?;
    if !header.eq_ignore_ascii_case(&binding.header) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Key `{}` is bound to header `{}`, not `{}`.",
                binding.name,
                binding.header,
                escape_control_chars(header, false)
            ),
        ));
    }

    Ok(())
}

/// Lists all stored key bindings in sorted order by name without reading any secret bytes.
pub fn list_key_bindings(paths: &SandyardPaths) -> SandyardResult<Vec<KeyBinding>> {
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Ok(Vec::new());
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    list_key_bindings_locked(&dir, &dir_path)
}

fn list_key_bindings_locked(dir: &File, dir_path: &Path) -> SandyardResult<Vec<KeyBinding>> {
    let mut out = Vec::new();
    for entry_name in names(dir).map_err(at(dir_path))? {
        if let Some(pending_name) = entry_name.strip_prefix(PENDING_PREFIX) {
            validate_key_name(pending_name)?;
            continue;
        }
        if entry_name.starts_with('.') {
            continue;
        }
        let Some(key_name) = entry_name.strip_suffix(".json") else {
            return Err(at(&dir_path.join(&entry_name))(refuse(
                "unexpected file in key bindings folder",
            )));
        };
        validate_key_name(key_name)?;
        let binding = read_binding_file(dir, dir_path, &entry_name, key_name)?;
        out.push(binding);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Loads and validates a single stored [`KeyBinding`] by name without reading its secret bytes.
/// Refuses if a pending-update marker exists for `name`.
pub fn load_key_binding(paths: &SandyardPaths, name: &str) -> SandyardResult<KeyBinding> {
    validate_key_name(name)?;
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Err(missing_key_refusal(name));
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    load_key_binding_locked(&dir, &dir_path, name)
}

fn load_key_binding_locked(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<KeyBinding> {
    let pending_name = pending_marker_name(name);
    if optional(dir, &pending_name)
        .map_err(at(&dir_path.join(&pending_name)))?
        .is_some()
    {
        return Err(interrupted_update_refusal(name));
    }
    let file_name = format!("{name}.json");
    let file_path = dir_path.join(&file_name);
    let Some(found) = optional(dir, &file_name).map_err(at(&file_path))? else {
        return Err(missing_key_refusal(name));
    };
    regular(&found).map_err(at(&file_path))?;
    parse_and_validate_binding(&found, &file_path, name)
}

/// Loads both the validated binding and decrypted secret for `name` under the shared `keys/` lock
/// (for route insertion, `F71`). Refuses if an update was interrupted or the stores disagree.
pub fn load_key_for_use(
    paths: &SandyardPaths,
    name: &str,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    load_key_for_use_inner(paths, name, None)
}

/// Test-only helper to load a key and secret using a custom `systemd-creds` binary.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn load_key_for_use_with_creds_bin(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: &Path,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    load_key_for_use_inner(paths, name, Some(creds_bin))
}

fn load_key_for_use_inner(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: Option<&Path>,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    make_process_non_dumpable()?;
    validate_key_name(name)?;
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Err(missing_key_refusal(name));
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    let binding = load_key_binding_locked(&dir, &dir_path, name)?;
    let secret = read_key_secret(paths, name, creds_bin)?;
    Ok((binding, secret))
}

#[allow(clippy::too_many_arguments)]
fn run_key_add_inner(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    after_secret_write: Option<Box<dyn FnOnce() -> io::Result<()>>>,
) -> SandyardResult<()> {
    make_process_non_dumpable()?;
    let normalized = validate_key_binding(binding)?;

    // Read and validate stdin BEFORE acquiring the `keys/` directory lock so a slow pipe or
    // interactive prompt never blocks concurrent `key ls` or route secret loads.
    let secret = read_key_from_stdin(interactive, stdin, stderr)?;

    let (dir_path, dir) = ensure_keys_dir(paths)?;
    let _lock = lock_keys_dir(&dir, &dir_path)?;

    let file_name = format!("{}.json", normalized.name);
    let file_path = dir_path.join(&file_name);
    if let Some(existing) = optional(&dir, &file_name).map_err(at(&file_path))? {
        regular(&existing).map_err(at(&file_path))?;
    }

    let pending_name = pending_marker_name(&normalized.name);
    let pending_path = dir_path.join(&pending_name);
    let had_pending_before = match optional(&dir, &pending_name).map_err(at(&pending_path))? {
        Some(existing_pending) => {
            regular(&existing_pending).map_err(at(&pending_path))?;
            true
        }
        None => false,
    };

    // Verify `secrets/` permissions and check whether an older secret exists. If an earlier crash
    // left `.pending.<name>`, the old secret on disk cannot be trusted to match the binding file,
    // so never roll back to it and never clear the pre-existing `.pending.<name>` on failure.
    let had_secret_before = secret_exists_scoped(paths, SecretScope::ApiKey, &normalized.name)?;
    let previous_secret = if had_secret_before && !had_pending_before {
        Some(read_key_secret(paths, &normalized.name, creds_bin)?)
    } else {
        None
    };

    if !had_pending_before {
        write_pending_marker(&dir, &dir_path, &normalized.name)?;
    }

    let mode = match store_key_secret(paths, &normalized.name, secret.as_bytes(), creds_bin) {
        Ok(mode) => mode,
        Err(err) => {
            // Only remove the pending marker if this run created it; leave any prior crash marker
            // intact so the key stays flagged as an interrupted update.
            if !had_pending_before {
                let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
            }
            return Err(err);
        }
    };
    drop(secret);

    let after_res = match after_secret_write {
        Some(hook) => hook().map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("{file_path:?} is unchanged: {e}"),
            )
        }),
        None => Ok(()),
    };
    let bind_res =
        after_res.and_then(|()| write_binding_atomic(&dir, &dir_path, &file_name, &normalized));

    if let Err(err) = bind_res {
        // Restore the verified pre-update secret (or delete the newly added secret on a fresh add)
        // and only clear the marker this run created if cleanup succeeds. If a prior crash left
        // `.pending.<name>`, leave `.pending.<name>` in place so readers continue refusing.
        if let Some(prev) = previous_secret {
            if store_key_secret(paths, &normalized.name, prev.as_bytes(), creds_bin).is_ok() {
                let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
            }
        } else if !had_secret_before
            && !had_pending_before
            && remove_scoped(paths, SecretScope::ApiKey, &normalized.name).is_ok()
        {
            let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
        }
        return Err(err);
    }

    remove_pending_marker(&dir, &dir_path, &normalized.name)?;
    let _ = _lock.sync_all();

    let storage_note = match mode {
        StorageMode::SystemdCredsUser => "encrypted with systemd-creds --user",
        StorageMode::PrivateFile => "stored in a private 0600 file",
    };
    let _ = writeln!(
        stdout,
        "Stored key `{}` bound to {}:{} ({storage_note}).",
        normalized.name, normalized.host, normalized.port
    );
    Ok(())
}

fn store_key_secret(
    paths: &SandyardPaths,
    name: &str,
    secret: &[u8],
    creds_bin: Option<&Path>,
) -> SandyardResult<StorageMode> {
    #[cfg(any(test, debug_assertions))]
    if let Some(bin) = creds_bin {
        return store_scoped_with_creds_bin(paths, SecretScope::ApiKey, name, secret, bin);
    }
    let _ = creds_bin;
    store_scoped(paths, SecretScope::ApiKey, name, secret)
}

fn read_key_secret(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: Option<&Path>,
) -> SandyardResult<SecretBytes> {
    #[cfg(any(test, debug_assertions))]
    if let Some(bin) = creds_bin {
        return read_scoped_with_creds_bin(paths, SecretScope::ApiKey, name, bin);
    }
    let _ = creds_bin;
    read_scoped(paths, SecretScope::ApiKey, name)
}

fn run_key_rm_inner(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
) -> SandyardResult<()> {
    validate_key_name(name)?;

    let keys_dir = open_existing_keys_dir(paths)?;
    let lock_file = match &keys_dir {
        (dir_path, Some(dir)) => Some((dir_path.clone(), lock_keys_dir(dir, dir_path)?)),
        (_, None) => None,
    };

    // Pre-check BOTH stores before deleting anything so a failure in `secrets/` cannot leave a
    // half-removed key with its binding deleted and its secret still on disk.
    let mut binding_file_name = None;
    let mut has_pending = false;
    if let (dir_path, Some(dir)) = &keys_dir {
        let file_name = format!("{name}.json");
        let file_path = dir_path.join(&file_name);
        if let Some(entry) = optional(dir, &file_name).map_err(at(&file_path))? {
            let m = entry.metadata().map_err(error).map_err(at(&file_path))?;
            owned(&m).map_err(at(&file_path))?;
            if !m.is_file() {
                return Err(at(&file_path)(refuse("expected regular key binding file")));
            }
            binding_file_name = Some(file_name);
        }
        let pending_name = pending_marker_name(name);
        let pending_path = dir_path.join(&pending_name);
        if let Some(entry) = optional(dir, &pending_name).map_err(at(&pending_path))? {
            let m = entry.metadata().map_err(error).map_err(at(&pending_path))?;
            owned(&m).map_err(at(&pending_path))?;
            if !m.is_file() {
                return Err(at(&pending_path)(refuse("expected regular pending marker")));
            }
            has_pending = true;
        }
    }

    // Verify `secrets/` directory metadata and secret entry before deleting anything.
    let _ = list_scoped(paths, SecretScope::ApiKey)?;
    let has_secret = secret_exists_scoped(paths, SecretScope::ApiKey, name)?;

    // The secret goes first, and with it what a stopped `key add` left half written, also when
    // that is all there is.
    remove_scoped(paths, SecretScope::ApiKey, name)?;
    if let (dir_path, Some(dir)) = &keys_dir {
        remove_leftover(dir, dir_path, &format!(".{name}.json.tmp"))?;
        remove_leftover(dir, dir_path, &format!(".{name}.pending.tmp"))?;
    }

    if binding_file_name.is_none() && !has_pending && !has_secret {
        return Err(missing_key_refusal(name));
    }

    if let ((dir_path, Some(dir)), Some(file_name)) = (&keys_dir, binding_file_name) {
        let file_path = dir_path.join(&file_name);
        fs::remove_file(pinned(dir).join(&file_name))
            .map_err(error)
            .map_err(at(&file_path))?;
    }
    if has_pending && let (dir_path, Some(dir)) = &keys_dir {
        remove_pending_marker(dir, dir_path, name)?;
    }
    if let Some((_, lf)) = lock_file {
        let _ = lf.sync_all();
    }

    let _ = writeln!(stdout, "Removed key `{name}`.");
    Ok(())
}

fn run_key_ls_inner(paths: &SandyardPaths, stdout: &mut dyn Write) -> SandyardResult<()> {
    let keys_dir = open_existing_keys_dir(paths)?;
    let _lock = match &keys_dir {
        (dir_path, Some(dir)) => Some(lock_keys_dir(dir, dir_path)?),
        (_, None) => None,
    };

    // Inspect secret names (without reading secret bytes) and key bindings together so `key ls`
    // never reports "No keys." while a secret or interrupted update remains in `secrets/`.
    let secret_names: BTreeSet<String> = list_scoped(paths, SecretScope::ApiKey)?
        .into_iter()
        .collect();
    let bindings = match &keys_dir {
        (dir_path, Some(dir)) => list_key_bindings_locked(dir, dir_path)?,
        (_, None) => Vec::new(),
    };
    let pending_names: BTreeSet<String> = match &keys_dir {
        (dir_path, Some(dir)) => list_pending_names_locked(dir, dir_path)?,
        (_, None) => BTreeSet::new(),
    };

    if bindings.is_empty() && secret_names.is_empty() && pending_names.is_empty() {
        let _ = writeln!(stdout, "No keys.");
        return Ok(());
    }

    let mut rows: Vec<[String; 6]> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for b in &bindings {
        seen_names.insert(b.name.clone());
        let methods = if b.methods.is_empty() {
            "any".to_owned()
        } else {
            b.methods.join(",")
        };
        let host = if pending_names.contains(&b.name) {
            format!("{} (interrupted update)", b.host)
        } else if !secret_names.contains(&b.name) {
            format!("{} (missing secret)", b.host)
        } else {
            b.host.clone()
        };
        rows.push([
            escape_control_chars(&b.name, false),
            escape_control_chars(&host, false),
            b.port.to_string(),
            escape_control_chars(&b.header, false),
            escape_control_chars(&methods, false),
            escape_control_chars(&b.paths.join(","), false),
        ]);
    }

    for name in secret_names.union(&pending_names) {
        if seen_names.contains(name) {
            continue;
        }
        let status = if pending_names.contains(name) {
            "(interrupted update)"
        } else {
            "(no binding)"
        };
        rows.push([
            escape_control_chars(name, false),
            status.to_owned(),
            "-".to_owned(),
            "-".to_owned(),
            "-".to_owned(),
            "-".to_owned(),
        ]);
    }

    rows.sort_by(|a, b| a[0].cmp(&b[0]));

    let headers = ["NAME", "HOST", "PORT", "HEADER", "METHODS", "PATHS"];
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let write_row = |out: &mut dyn Write, cols: &[&str; 6]| {
        let mut line = String::new();
        for (i, col) in cols.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            if i + 1 == cols.len() {
                line.push_str(col);
            } else {
                line.push_str(col);
                for _ in col.len()..widths[i] {
                    line.push(' ');
                }
            }
        }
        let _ = writeln!(out, "{line}");
    };

    write_row(stdout, &headers);
    for row in &rows {
        let cols = [
            row[0].as_str(),
            row[1].as_str(),
            row[2].as_str(),
            row[3].as_str(),
            row[4].as_str(),
            row[5].as_str(),
        ];
        write_row(stdout, &cols);
    }
    Ok(())
}

fn list_pending_names_locked(dir: &File, dir_path: &Path) -> SandyardResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for entry_name in names(dir).map_err(at(dir_path))? {
        if let Some(key_name) = entry_name.strip_prefix(PENDING_PREFIX) {
            validate_key_name(key_name)?;
            out.insert(key_name.to_owned());
        }
    }
    Ok(out)
}

fn missing_key_refusal(name: &str) -> Refusal {
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "No key named `{}` was found.",
            escape_control_chars(name, false)
        ),
    )
}

fn interrupted_update_refusal(name: &str) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "Key `{safe_name}` was interrupted during an update and may not match its binding."
        ),
    )
    .with_hint(format!(
        "Run `sandyard key add {safe_name}` again or remove it with `sandyard key rm {safe_name}`."
    ))
}

fn validate_key_host(raw_host: &str, port: u16) -> SandyardResult<String> {
    if raw_host.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A key must be bound to a host; an empty host is not allowed.",
        ));
    }
    if raw_host.contains(':') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Pass the port with `--port`, not inside `--host`: {}",
                escape_control_chars(raw_host, false)
            ),
        ));
    }
    let server = validate_server_target(&format!("{raw_host}:{port}"))?;
    let host = server.host;
    for suffix in RESERVED_HOST_SUFFIXES {
        if host == *suffix || host.ends_with(&format!(".{suffix}")) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!("Reserved or local host `{host}` cannot be bound as an API key host."),
            ));
        }
    }
    if let Some((sign_in_host, reason)) = REFUSED_SIGN_IN_HOSTS
        .iter()
        .find(|(h, _)| host == *h || host.ends_with(&format!(".{h}")))
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Host `{host}` is a subscription sign-in server ({sign_in_host}: {reason}) and \
                 cannot be bound to an API key."
            ),
        )
        .with_hint(
            "Sign in inside the yard for subscriptions, or bind an API key to the provider's \
             API host instead.",
        ));
    }
    Ok(host)
}

fn normalize_request_host(host: &str) -> SandyardResult<String> {
    if host.is_empty() || host.contains(':') || host.contains('*') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Invalid request host: {}",
                escape_control_chars(host, false)
            ),
        ));
    }
    let server = validate_server_target(&format!("{host}:443"))?;
    Ok(server.host)
}

fn validate_header_name(header: &str) -> SandyardResult<()> {
    if header.is_empty() || header.len() > MAX_HEADER_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Header name must be 1..={MAX_HEADER_BYTES} bytes: `{}`",
                escape_control_chars(header, false)
            ),
        ));
    }
    if header.contains('*') || !header.bytes().all(is_http_tchar) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Header name contains invalid characters or wildcards: `{}`",
                escape_control_chars(header, false)
            ),
        ));
    }
    let lower = header.to_ascii_lowercase();
    if FORBIDDEN_HEADERS.contains(&lower.as_str())
        || FORBIDDEN_HEADER_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Header `{header}` cannot carry a bound API key."),
        ));
    }
    Ok(())
}

const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_methods(methods: &[String]) -> SandyardResult<Vec<String>> {
    let mut out = Vec::with_capacity(methods.len());
    for raw in methods {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "Invalid HTTP method `{}`.",
                    escape_control_chars(raw, false)
                ),
            ));
        }
        let upper = raw.to_ascii_uppercase();
        if !ALLOWED_METHODS.contains(&upper.as_str()) {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!(
                    "HTTP method `{}` is not allowed for a key binding.",
                    escape_control_chars(raw, false)
                ),
            ));
        }
        out.push(upper);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn validate_paths(paths: &[String]) -> SandyardResult<Vec<String>> {
    if paths.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "At least one `--path` prefix is required.",
        ));
    }
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        validate_path_prefix(raw)?;
        out.push(raw.clone());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn validate_path_prefix(prefix: &str) -> SandyardResult<()> {
    if !prefix.starts_with('/') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Path prefix must start with `/`: `{}`",
                escape_control_chars(prefix, false)
            ),
        ));
    }
    if prefix == "/" {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Path prefix `/` is too wide; specify a narrower prefix such as `/v1/`.",
        ));
    }
    if prefix.len() > MAX_PATH_PREFIX_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Path prefix exceeds {MAX_PATH_PREFIX_BYTES} bytes."),
        ));
    }
    if !prefix.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'*' | b'?' | b'#' | b'%' | b'\\' | b';')
    }) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Path prefix contains disallowed characters (wildcards, queries, fragments, \
                 parameters, percent-encoding, spaces, or control bytes): `{}`",
                escape_control_chars(prefix, false)
            ),
        ));
    }
    if has_unsafe_path_segments(prefix) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Path prefix cannot contain empty (`//`) or dot (`.` / `..`) segments: `{}`",
                escape_control_chars(prefix, false)
            ),
        ));
    }
    Ok(())
}

fn has_unsafe_path_segments(path: &str) -> bool {
    let rest = &path[1..];
    // Allow a single trailing slash (such as `/v1/`), which leaves one empty piece at the end.
    let mut segments = rest.split('/');
    while let Some(seg) = segments.next() {
        let base = seg.split(';').next().unwrap_or(seg);
        if seg == "." || seg == ".." || base == "." || base == ".." {
            return true;
        }
        if seg.is_empty() && segments.clone().next().is_some() {
            return true;
        }
    }
    false
}

fn extract_checked_request_path(target: &str) -> SandyardResult<String> {
    if !target.starts_with('/') {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Request target must be an origin-form path starting with `/`: `{}`",
                escape_control_chars(target, false)
            ),
        ));
    }
    if !target
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'#' | b'\\'))
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Request target contains disallowed characters: `{}`",
                escape_control_chars(target, false)
            ),
        ));
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    if path.contains(';') || path.contains('*') || has_unsafe_path_segments(path) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Request path contains disallowed characters or traversal segments: `{}`",
                escape_control_chars(path, false)
            ),
        ));
    }

    let decoded = decode_strict_ascii_path_once(path)?;
    if !decoded
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'#' | b'?' | b'\\' | b';' | b'*'))
        || has_unsafe_path_segments(&decoded)
    {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Decoded request path contains disallowed characters or traversal segments: `{}`",
                escape_control_chars(path, false)
            ),
        ));
    }
    Ok(decoded)
}

fn decode_strict_ascii_path_once(path: &str) -> SandyardResult<String> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let Some(h1) = bytes.get(i + 1).copied() else {
            return Err(ambiguous_path_refusal(path));
        };
        let Some(h2) = bytes.get(i + 2).copied() else {
            return Err(ambiguous_path_refusal(path));
        };
        let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2)) else {
            return Err(ambiguous_path_refusal(path));
        };
        let byte = (d1 << 4) | d2;
        // Refuse NUL, control characters, spaces, DEL, bytes >= 0x80 (overlong UTF-8), and
        // structural/ambiguous delimiters (`%`, `/`, `\`, `;`, `?`, `#`, `*`).
        if !(0x21..=0x7e).contains(&byte)
            || matches!(byte, b'%' | b'/' | b'\\' | b';' | b'?' | b'#' | b'*')
        {
            return Err(ambiguous_path_refusal(path));
        }
        out.push(byte);
        i += 3;
    }
    String::from_utf8(out).map_err(|_| ambiguous_path_refusal(path))
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ambiguous_path_refusal(path: &str) -> Refusal {
    Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "Request path contains disallowed or ambiguous percent-encoding: `{}`",
            escape_control_chars(path, false)
        ),
    )
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

fn read_key_from_stdin(
    interactive: bool,
    stdin: &mut dyn BufRead,
    stderr: &mut dyn Write,
) -> SandyardResult<SecretBytes> {
    let echo_fd = if interactive && io::stdin().is_terminal() {
        Some(libc::STDIN_FILENO)
    } else {
        None
    };
    read_key_from_stdin_on_fd(interactive, echo_fd, stdin, stderr)
}

fn read_key_from_stdin_on_fd(
    interactive: bool,
    echo_fd: Option<RawFd>,
    stdin: &mut dyn BufRead,
    stderr: &mut dyn Write,
) -> SandyardResult<SecretBytes> {
    let mut raw = Vec::new();
    if interactive {
        // When standard input is a terminal, fail closed if terminal echo/canonical mode cannot be
        // disabled, and keep non-canonical mode active so keys longer than 4,095 bytes are read
        // whole rather than silently truncated by the kernel line discipline.
        let echo_guard = match echo_fd {
            Some(fd) => Some(EchoGuard::disable_on_fd(fd)?),
            None => None,
        };
        let non_canonical = echo_guard.is_some();
        let _ = write!(stderr, "Enter key value: ");
        let _ = stderr.flush();
        let res = read_bounded_line(stdin, &mut raw, MAX_SECRET_BYTES, non_canonical);
        drop(echo_guard);
        if non_canonical {
            let _ = writeln!(stderr);
            let _ = stderr.flush();
        }
        if let Err(e) = res {
            zero_bytes(&mut raw);
            return Err(e);
        }
    } else {
        if let Err(e) = stdin
            .take((MAX_SECRET_BYTES + 3) as u64)
            .read_to_end(&mut raw)
        {
            zero_bytes(&mut raw);
            return Err(Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not read key from standard input: {e}"),
            ));
        }
        if raw.len() > MAX_SECRET_BYTES + 2 {
            zero_bytes(&mut raw);
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                format!("Key exceeds the {MAX_SECRET_BYTES}-byte limit."),
            ));
        }
    }

    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        raw.pop();
    }
    if raw.len() > MAX_SECRET_BYTES {
        zero_bytes(&mut raw);
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Key exceeds the {MAX_SECRET_BYTES}-byte limit."),
        ));
    }
    if raw.is_empty() {
        zero_bytes(&mut raw);
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "No key was read from standard input.",
        ));
    }
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        zero_bytes(&mut raw);
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A key cannot be blank.",
        ));
    }
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        zero_bytes(&mut raw);
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A key cannot contain line breaks, NUL bytes, or control characters.",
        ));
    }

    Ok(SecretBytes::new(raw))
}

fn read_bounded_line(
    stdin: &mut dyn BufRead,
    out: &mut Vec<u8>,
    limit: usize,
    non_canonical: bool,
) -> SandyardResult<()> {
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                let ch = byte[0];
                zero_bytes(&mut byte);
                if ch == b'\n' || (non_canonical && matches!(ch, b'\r' | 0x04)) {
                    return Ok(());
                }
                if non_canonical && matches!(ch, 0x7f | 0x08) {
                    if let Some(mut popped) = out.pop() {
                        std::hint::black_box(&mut popped);
                        let _ = popped;
                    }
                    continue;
                }
                if out.len() >= limit {
                    return Err(Refusal::new(
                        RefusalKind::InvalidRules,
                        format!("Key exceeds the {MAX_SECRET_BYTES}-byte limit."),
                    ));
                }
                out.push(ch);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                zero_bytes(&mut byte);
                return Err(Refusal::new(
                    RefusalKind::OutputFailed,
                    format!("Could not read key from standard input: {e}"),
                ));
            }
        }
    }
}

struct SyncTermios(UnsafeCell<MaybeUninit<libc::termios>>);

// SAFETY: Access to the inner `termios` is gated by `ECHO_RESTORE_ACTIVE` (`SeqCst`): written only
// before `ECHO_RESTORE_ACTIVE` transitions from `false` to `true`, and read only by the one path
// (`Drop` or signal handler) whose `swap(false, SeqCst)` returns `true`.
unsafe impl Sync for SyncTermios {}

static ECHO_RESTORE_ACTIVE: AtomicBool = AtomicBool::new(false);
static ECHO_RESTORE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static ECHO_RESTORE_TERMIOS: SyncTermios = SyncTermios(UnsafeCell::new(MaybeUninit::zeroed()));

extern "C" fn restore_echo_on_signal(sig: libc::c_int) {
    if ECHO_RESTORE_ACTIVE.swap(false, Ordering::SeqCst) {
        let fd = ECHO_RESTORE_FD.load(Ordering::SeqCst);
        // SAFETY: `ECHO_RESTORE_TERMIOS` was fully initialized before `ECHO_RESTORE_ACTIVE` became
        // `true`, and `tcsetattr` is async-signal-safe per POSIX.1-2008.
        unsafe {
            let ptr = (*ECHO_RESTORE_TERMIOS.0.get()).as_ptr();
            libc::tcsetattr(fd, libc::TCSANOW, ptr);
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&raw mut dfl.sa_mask);
            libc::sigaction(sig, &raw const dfl, std::ptr::null_mut());
            libc::raise(sig);
        }
    }
}

struct EchoGuard {
    fd: RawFd,
    orig: libc::termios,
    saved_signals: [(libc::c_int, Option<libc::sigaction>); 3],
}

impl EchoGuard {
    fn disable_on_fd(fd: RawFd) -> SandyardResult<Self> {
        // SAFETY: `termios` is a plain-old-data C struct.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `orig` is valid and aligned for `tcgetattr` on `fd`.
        if unsafe { libc::tcgetattr(fd, &raw mut orig) } != 0 {
            let err = io::Error::last_os_error();
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not read terminal settings before hiding key input: {err}"),
            ));
        }

        // Publish `orig` before arming signal handlers or changing terminal settings.
        // SAFETY: `ECHO_RESTORE_ACTIVE` is `false` (no concurrent reader), or a previous guard is
        // not active because `read_key_from_stdin` runs on one foreground terminal at a time.
        unsafe {
            (*ECHO_RESTORE_TERMIOS.0.get()).write(orig);
        }
        ECHO_RESTORE_FD.store(fd, Ordering::SeqCst);
        ECHO_RESTORE_ACTIVE.store(true, Ordering::SeqCst);

        let mut saved_signals = [
            (libc::SIGINT, None),
            (libc::SIGTERM, None),
            (libc::SIGHUP, None),
        ];
        for (sig, prev_slot) in &mut saved_signals {
            // SAFETY: `sigaction` with a valid async-signal-safe handler restores default terminal
            // settings on Ctrl-C/hangup/termination.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = restore_echo_on_signal as *const () as usize;
                libc::sigemptyset(&raw mut sa.sa_mask);
                let mut prev: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(*sig, &raw const sa, &raw mut prev) == 0 {
                    *prev_slot = Some(prev);
                }
            }
        }

        let mut hidden = orig;
        // Disable ECHO so secrets are never shown, and disable ICANON so keys > 4,095 bytes are
        // read whole instead of being silently truncated by the kernel line discipline.
        hidden.c_lflag &= !(libc::ECHO | libc::ICANON);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;

        // SAFETY: `hidden` is a valid `termios` derived from `orig` on `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const hidden) } != 0 {
            let err = io::Error::last_os_error();
            ECHO_RESTORE_ACTIVE.store(false, Ordering::SeqCst);
            restore_signal_handlers(&saved_signals);
            return Err(Refusal::new(
                RefusalKind::InternalError,
                format!("Could not disable terminal echo before reading key: {err}"),
            ));
        }

        Ok(Self {
            fd,
            orig,
            saved_signals,
        })
    }
}

fn restore_signal_handlers(saved: &[(libc::c_int, Option<libc::sigaction>); 3]) {
    for (sig, prev) in saved {
        if let Some(act) = prev {
            // SAFETY: `act` is a valid `sigaction` returned earlier by `sigaction`.
            unsafe {
                libc::sigaction(*sig, act, std::ptr::null_mut());
            }
        }
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if ECHO_RESTORE_ACTIVE.swap(false, Ordering::SeqCst) {
            // SAFETY: `self.orig` was obtained from `tcgetattr` on `self.fd`.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.orig);
            }
        }
        restore_signal_handlers(&self.saved_signals);
    }
}

fn zero_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

// ---------------------------------------------------------------------------
// Hardened Key Binding Store (`~/.local/share/sandyard/keys/`)
// ---------------------------------------------------------------------------

fn pending_marker_name(name: &str) -> String {
    format!("{PENDING_PREFIX}{name}")
}

fn lock_keys_dir(dir: &File, dir_path: &Path) -> SandyardResult<File> {
    private(dir).map_err(at(dir_path))?;
    let lock_file = File::open(pinned(dir))
        .map_err(error)
        .map_err(at(dir_path))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(lock_file),
            Err(TryLockError::Error(e)) => return Err(error(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    "Another command of Sandyard still uses the folder of key bindings.",
                )
                .with_hint("Try again in a moment."));
            }
        }
    }
}

fn write_pending_marker(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<()> {
    let marker = pending_marker_name(name);
    let marker_path = dir_path.join(&marker);
    if let Some(stale) = optional(dir, &marker).map_err(at(&marker_path))? {
        let m = stale.metadata().map_err(error).map_err(at(&marker_path))?;
        owned(&m).map_err(at(&marker_path))?;
        if m.is_dir() {
            return Err(at(&marker_path)(refuse(
                "unexpected directory at pending key marker",
            )));
        }
        fs::remove_file(pinned(dir).join(&marker))
            .map_err(error)
            .map_err(at(&marker_path))?;
    }
    let temp_name = format!(".{name}.pending.tmp");
    remove_leftover(dir, dir_path, &temp_name)?;
    let temp_pinned = pinned(dir).join(&temp_name);
    let dest_pinned = pinned(dir).join(&marker);
    let write_marker = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_pinned)?;
        f.set_permissions(Permissions::from_mode(0o600))?;
        f.write_all(name.as_bytes())?;
        f.sync_all()?;
        fs::rename(&temp_pinned, &dest_pinned)
    };
    if let Err(e) = write_marker() {
        let _ = fs::remove_file(&temp_pinned);
        return Err(Refusal::new(
            RefusalKind::InternalError,
            format!("Could not mark key `{name}` update in progress: {e}"),
        ));
    }
    Ok(())
}

fn remove_pending_marker(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<()> {
    let marker = pending_marker_name(name);
    let marker_path = dir_path.join(&marker);
    let Some(entry) = optional(dir, &marker).map_err(at(&marker_path))? else {
        return Ok(());
    };
    let m = entry.metadata().map_err(error).map_err(at(&marker_path))?;
    owned(&m).map_err(at(&marker_path))?;
    if !m.is_file() {
        return Err(at(&marker_path)(refuse("expected regular pending marker")));
    }
    fs::remove_file(pinned(dir).join(&marker))
        .map_err(error)
        .map_err(at(&marker_path))?;
    Ok(())
}

fn resolved_keys_dir_path(paths: &SandyardPaths) -> SandyardResult<(PathBuf, bool)> {
    let raw = keys_dir_path(paths)?;
    let xdg_prefix = raw
        .ancestors()
        .nth(2)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid key bindings directory path"))?;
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

fn ensure_keys_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, File)> {
    let (dir_path, _) = resolved_keys_dir_path(paths)?;
    let checked = ensure_private_dir(&dir_path)?;
    let fd: File = checked.into_fd().into();
    private(&fd).map_err(at(&dir_path))?;
    Ok((dir_path, fd))
}

fn open_existing_keys_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, Option<File>)> {
    let (dir_path, prefix_exists) = resolved_keys_dir_path(paths)?;
    if !prefix_exists {
        return Ok((dir_path, None));
    }
    let prefix = dir_path
        .ancestors()
        .nth(2)
        .ok_or_else(|| refuse("invalid key bindings directory path"))?;
    let mut cur = anchor(prefix)?;
    let rel = dir_path.strip_prefix(prefix).map_err(refuse)?;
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

fn write_binding_atomic(
    dir: &File,
    dir_path: &Path,
    file_name: &str,
    binding: &KeyBinding,
) -> SandyardResult<()> {
    private(dir).map_err(at(dir_path))?;

    let file_path = dir_path.join(file_name);
    if let Some(existing) = optional(dir, file_name).map_err(at(&file_path))? {
        let m = existing.metadata().map_err(error).map_err(at(&file_path))?;
        owned(&m).map_err(at(&file_path))?;
        if !m.is_file() {
            return Err(at(&file_path)(refuse("destination is not a regular file")));
        }
    }

    let temp_name = format!(".{file_name}.tmp");
    remove_leftover(dir, dir_path, &temp_name)?;

    let bytes = serde_json::to_vec_pretty(binding)
        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
    let temp_pinned = pinned(dir).join(&temp_name);
    let dest_pinned = pinned(dir).join(file_name);

    let replace = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_pinned)?;
        f.set_permissions(Permissions::from_mode(0o600))?;
        let m = f.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
            return Err(io::Error::other(
                "staging key binding file did not acquire private 0600 mode",
            ));
        }
        f.write_all(&bytes)?;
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

fn read_binding_file(
    dir: &File,
    dir_path: &Path,
    file_name: &str,
    expected_name: &str,
) -> SandyardResult<KeyBinding> {
    let file_path = dir_path.join(file_name);
    let entry = child(dir, Path::new(file_name))
        .map_err(error)
        .map_err(at(&file_path))?;
    regular(&entry).map_err(at(&file_path))?;
    parse_and_validate_binding(&entry, &file_path, expected_name)
}

fn parse_and_validate_binding(
    entry: &File,
    file_path: &Path,
    expected_name: &str,
) -> SandyardResult<KeyBinding> {
    let mut raw = Vec::new();
    File::open(pinned(entry))
        .map_err(error)
        .map_err(at(file_path))?
        .take(MAX_BINDING_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(error)
        .map_err(at(file_path))?;
    if raw.len() as u64 > MAX_BINDING_FILE_BYTES {
        return Err(at(file_path)(refuse("key binding file exceeds size limit")));
    }
    let parsed: KeyBinding = serde_json::from_slice(&raw)
        .map_err(refuse)
        .map_err(at(file_path))?;
    if parsed.name != expected_name {
        return Err(at(file_path)(refuse(
            "key binding name does not match its file name",
        )));
    }
    validate_key_binding(&parsed)
}

/// Wrapper formatting key metadata for diagnostics without ever exposing secrets.
impl fmt::Display for KeyBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let methods = if self.methods.is_empty() {
            "any".to_owned()
        } else {
            self.methods.join(",")
        };
        write!(
            f,
            "{} -> {}:{} (header {}, methods {}, paths {})",
            escape_control_chars(&self.name, false),
            escape_control_chars(&self.host, false),
            self.port,
            escape_control_chars(&self.header, false),
            escape_control_chars(&methods, false),
            escape_control_chars(&self.paths.join(","), false)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binding() -> KeyBinding {
        KeyBinding {
            name: "model".to_owned(),
            host: "api.example.com".to_owned(),
            port: 443,
            header: "x-api-key".to_owned(),
            methods: vec!["POST".to_owned()],
            paths: vec!["/v1/messages".to_owned()],
        }
    }

    fn test_paths() -> (tempfile::TempDir, SandyardPaths) {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        let paths = SandyardPaths::with_base(dir.path());
        (dir, paths)
    }

    #[test]
    fn refuses_too_wide_bindings_and_allows_valid_ones() {
        let valid = validate_key_binding(&sample_binding()).unwrap();
        assert_eq!(valid.host, "api.example.com");
        assert_eq!(valid.methods, vec!["POST"]);
        assert_eq!(valid.paths, vec!["/v1/messages"]);

        // Name cap is 120 chars so "api-key." + name stays <= 128 chars.
        let mut max_name = sample_binding();
        max_name.name = "a".repeat(MAX_API_KEY_NAME_LEN);
        assert!(validate_key_binding(&max_name).is_ok());
        max_name.name = "a".repeat(MAX_API_KEY_NAME_LEN + 1);
        assert_eq!(
            validate_key_binding(&max_name).unwrap_err().kind,
            RefusalKind::InvalidRules
        );

        // Host canonicalization (uppercase + trailing dot).
        let mut upper = sample_binding();
        upper.host = "API.Example.COM.".to_owned();
        assert_eq!(
            validate_key_binding(&upper).unwrap().host,
            "api.example.com"
        );

        // Wildcard, any, IP, single-label, internal/reserved, and port 80 hosts are refused.
        for bad_host in [
            "",
            "*",
            "*.example.com",
            "api.*.example.com",
            "any",
            "localhost",
            "api",
            "127.0.0.1",
            "0.0.0.0",
            "[::1]",
            "::1",
            "api.example.com:443",
            "sandyard.internal",
            "model.key.sandyard.internal",
            "api.localhost",
            "service.local",
            "api.internal",
            "router.home.arpa",
            "abc.onion",
            "service.alt",
            "service.invalid",
        ] {
            let mut b = sample_binding();
            b.host = bad_host.to_owned();
            assert_eq!(
                validate_key_binding(&b).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for host {bad_host:?}"
            );
        }

        for bad_port in [0, 80] {
            let mut b = sample_binding();
            b.port = bad_port;
            assert_eq!(
                validate_key_binding(&b).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for port {bad_port}"
            );
        }

        // Too-wide or dangerous paths are refused, including `;` parameter tricks.
        for bad_path in [
            "",
            "/",
            "v1/messages",
            "/*",
            "/v1/*",
            "/..;/x",
            "/v1/messages;foo",
            "/v1/messages?x=1",
            "/v1/messages#frag",
            "/v1/%2e%2e/files",
            "/v1/../files",
            "/v1/./messages",
            "/v1//messages",
            "/v1/messages\\extra",
            "/v1/messages\n",
            "/v1/messages ",
        ] {
            let mut b = sample_binding();
            b.paths = vec![bad_path.to_owned()];
            assert_eq!(
                validate_key_binding(&b).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for path {bad_path:?}"
            );
        }

        // Disallowed methods and headers are refused.
        for bad_method in ["", "*", "ANY", "CONNECT", "TRACE", "GET POST", "POST\n"] {
            let mut b = sample_binding();
            b.methods = vec![bad_method.to_owned()];
            assert_eq!(
                validate_key_binding(&b).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for method {bad_method:?}"
            );
        }
        for bad_header in [
            "",
            "*",
            "Host",
            "Cookie",
            "Expect",
            "HTTP2-Settings",
            "Content-Type",
            "Content-Length",
            "Transfer-Encoding",
            "Proxy-Authorization",
            "Proxy-Custom",
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "X-Forwarded-Server",
            "X-Forwarded-For",
            "X-Real-IP",
            "User-Agent",
            "Sec-Fetch-Site",
            "x-api-key: extra",
            "x-api-key\r\n",
        ] {
            let mut b = sample_binding();
            b.header = bad_header.to_owned();
            assert_eq!(
                validate_key_binding(&b).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for header {bad_header:?}"
            );
        }
    }

    #[test]
    fn refuses_subscription_sign_in_hosts_with_reason() {
        for host in [
            "platform.claude.com",
            "PLATFORM.CLAUDE.COM.",
            "x.platform.claude.com",
            "claude.ai",
            "console.anthropic.com",
            "auth.openai.com",
            "chatgpt.com",
            "auth.x.ai",
            "accounts.x.ai",
        ] {
            let mut b = sample_binding();
            b.host = host.to_owned();
            let err = validate_key_binding(&b).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{host}");
            assert!(
                err.message.contains("subscription sign-in server"),
                "expected clear F72 reason for {host}: {err}"
            );
        }

        // Positive control: actual model API hosts are accepted.
        for api_host in ["api.anthropic.com", "api.openai.com", "api.x.ai"] {
            let mut b = sample_binding();
            b.host = api_host.to_owned();
            assert!(validate_key_binding(&b).is_ok(), "{api_host}");
        }
    }

    #[test]
    fn binding_matching_enforces_host_port_method_path_and_header() {
        let b = sample_binding();
        assert!(
            binding_matches_request(
                &b,
                "API.Example.com",
                443,
                "POST",
                "/v1/messages?beta=1",
                "X-API-Key"
            )
            .is_ok()
        );
        // Single-decoded harmless ASCII segment normalizes and matches.
        assert!(
            binding_matches_request(
                &b,
                "api.example.com",
                443,
                "POST",
                "/%761/messages",
                "x-api-key"
            )
            .is_ok()
        );
        for bad_target in [
            "/v1/files",
            "/v1/messages_other",
            "/v1/messages/../files",
            "/v1/messages/..;/admin",
            "/v1/messages;v=1",
            "/v1/messages/%2e%2e/files",
            "/v1/messages/%c0%ae%c0%ae/admin",
            "/v1/messages/%e0%80%ae%e0%80%ae/admin",
            "/v1/messages/%2fadmin",
            "/v1/messages/%5cadmin",
            "/v1/messages/%00",
            "/v1/messages/%20",
            "/v1/messages/%7f",
        ] {
            assert!(
                binding_matches_request(
                    &b,
                    "api.example.com",
                    443,
                    "POST",
                    bad_target,
                    "x-api-key"
                )
                .is_err(),
                "expected refusal for {bad_target:?}"
            );
        }
        assert!(
            binding_matches_request(
                &b,
                "other.example.com",
                443,
                "POST",
                "/v1/messages",
                "x-api-key"
            )
            .is_err()
        );
        assert!(
            binding_matches_request(
                &b,
                "api.example.com",
                8443,
                "POST",
                "/v1/messages",
                "x-api-key"
            )
            .is_err()
        );
        assert!(
            binding_matches_request(
                &b,
                "api.example.com",
                443,
                "GET",
                "/v1/messages",
                "x-api-key"
            )
            .is_err()
        );
        assert!(
            binding_matches_request(
                &b,
                "api.example.com",
                443,
                "CONNECT",
                "/v1/messages",
                "x-api-key"
            )
            .is_err()
        );
        assert!(
            binding_matches_request(
                &b,
                "api.example.com",
                443,
                "POST",
                "/v1/messages",
                "authorization"
            )
            .is_err()
        );
    }

    #[test]
    fn echo_guard_fails_closed_on_non_tty_fd() {
        let (r, w) = io::pipe().unwrap();
        use std::os::fd::AsRawFd;
        let err = EchoGuard::disable_on_fd(r.as_raw_fd()).err().unwrap();
        assert_eq!(err.kind, RefusalKind::InternalError);

        let mut stderr = Vec::new();
        let mut input = io::Cursor::new(b"should-never-be-read\n".to_vec());
        let call_site_err =
            read_key_from_stdin_on_fd(true, Some(r.as_raw_fd()), &mut input, &mut stderr)
                .unwrap_err();
        assert_eq!(call_site_err.kind, RefusalKind::InternalError);
        assert_eq!(input.position(), 0);
        drop(w);
    }

    #[test]
    fn binding_store_roundtrip_and_ls_rm_work_without_exposing_secrets() {
        let (_tmp, paths) = test_paths();
        let (dir_path, dir) = ensure_keys_dir(&paths).unwrap();
        let binding = validate_key_binding(&sample_binding()).unwrap();
        write_binding_atomic(&dir, &dir_path, "model.json", &binding).unwrap();

        let mut ls_out = Vec::new();
        run_key_ls_with(&paths, &mut ls_out).unwrap();
        let ls_text = String::from_utf8(ls_out).unwrap();
        assert!(ls_text.contains("model"));
        assert!(ls_text.contains("api.example.com"));
        assert!(ls_text.contains("x-api-key"));
        assert!(ls_text.contains("/v1/messages"));

        assert_eq!(load_key_binding(&paths, "model").unwrap(), binding);

        let mut rm_out = Vec::new();
        run_key_rm_with(&paths, "model", &mut rm_out).unwrap();
        assert!(
            String::from_utf8(rm_out)
                .unwrap()
                .contains("Removed key `model`")
        );
        assert!(list_key_bindings(&paths).unwrap().is_empty());
    }

    #[test]
    fn a_stopped_key_add_leaves_nothing_behind() {
        let (_tmp, paths) = test_paths();
        let (dir_path, dir) = ensure_keys_dir(&paths).unwrap();

        // Stopped while the marker was written: the next try is not held up by it.
        let half_marker = dir_path.join(".model.pending.tmp");
        fs::write(&half_marker, "mo").unwrap();
        write_pending_marker(&dir, &dir_path, "model").unwrap();
        assert!(!half_marker.exists());
        assert!(dir_path.join(pending_marker_name("model")).exists());

        // Stopped while the key itself was written: the marker is there, the key is not.
        let nowhere = Path::new("/nonexistent/systemd-creds");
        store_scoped_with_creds_bin(&paths, SecretScope::ApiKey, "other", b"made-up", nowhere)
            .unwrap();
        let secrets = crate::secrets::secrets_dir_path(&paths).unwrap();
        let half_key = secrets.join(".api-key.model.tmp");
        fs::write(&half_key, "half of a made-up key").unwrap();
        run_key_rm_with(&paths, "model", &mut Vec::new()).unwrap();
        assert!(!half_key.exists());
        assert!(!dir_path.join(pending_marker_name("model")).exists());

        // Nothing but the half key: there is no key to remove, and the half goes all the same.
        fs::write(&half_key, "half of a made-up key").unwrap();
        let err = run_key_rm_with(&paths, "model", &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind, missing_key_refusal("model").kind);
        assert!(!half_key.exists());
        assert!(secrets.join("api-key.other").exists());
    }
}
