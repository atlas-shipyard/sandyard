//! `sandyard key`: project-scoped, service-bound API keys kept outside every yard.
//!
//! Secret key bytes live only in [`crate::secrets`] (`SecretScope::ApiKey`: encrypted via
//! `systemd-creds --user` where available without `sudo`, and otherwise in owner-only `0600`
//! files inside `0700` `secrets/`). Scoped key metadata (`host`, `port`, `header`, `methods`,
//! `paths`, and granted `projects`) lives in owner-only `0600` JSON files inside
//! `~/.local/share/sandyard/keys/scoped/` (`0700`), outside legacy `keys/<name>.json` lookup
//! names, verified with `openat2` (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`). Legacy `0.2`
//! `keys/<name>.json` files remain readable as unassigned (`projects: None`, usable by no project)
//! until granted a project (which publishes `keys/scoped/<name>.json` atomically before retiring
//! `keys/<name>.json`) or removed. Keys are read from standard input, never from command-line
//! arguments, and never appear in environment variables, logs, errors, `Debug` output, or
//! `sandyard key ls`.
//!
//! All additions, rotations, grant changes, removals, listings, and loads hold the `keys/`
//! directory lock across both stores. Updates record a pending marker and roll back the previous
//! secret on failure so a key is never left paired with another key's binding.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::escape::shell_name;
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, mkdir, only_ours, owned, pinned, private, refuse,
    trusted,
};
use crate::routes::{KeyNameFault, key_names, key_variables};
use crate::rules::validate_server_target;
use crate::secrets::{
    MAX_SECRET_BYTES, SYSTEMD_CREDS_BIN, SecretBytes, SecretScope, StorageMode, list_scoped,
    list_scoped_plain_in_pinned_store, make_process_non_dumpable, read_scoped,
    read_scoped_to_replace, remove_leftover, remove_scoped, secret_exists_scoped,
    secret_has_envelope_scoped, store_scoped, validate_new_name, validate_secret_name,
};
use crate::types::{
    GrantChange, GrantedProject, KeyBinding, Refusal, RefusalKind, SandyardPaths, SandyardResult,
    StoredKey, escape_control_chars,
};
use crate::yards::{
    identify_project, identify_project_to_use, is_valid_grant_id, names, optional, regular,
};

#[cfg(any(test, debug_assertions))]
use crate::secrets::{read_scoped_with_creds_bin, store_scoped_with_creds_bin};

/// Maximum API key name length so `"api-key."` + name fits [`validate_secret_name`]'s 128-byte cap.
pub const MAX_API_KEY_NAME_LEN: usize = 120;

const MAX_HEADER_BYTES: usize = 128;
const MAX_PATH_PREFIX_BYTES: usize = 1024;
const MAX_BINDING_FILE_BYTES: u64 = 64 * 1024;
const PENDING_PREFIX: &str = ".pending.";
const SCOPED_DIR_NAME: &str = "scoped";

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

/// Stores or rotates a project-scoped key read from standard input, bound to `binding`.
/// Requires at least one `--project` directory when creating a new key or assigning an unassigned
/// legacy key; preserves existing grants on rotation.
pub fn run_key_add_scoped(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    projects: &[PathBuf],
) -> SandyardResult<()> {
    // Not through the buffer of `io::stdin`, which nobody can overwrite.
    let mut stdin = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(error)?;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let interactive = io::stdin().is_terminal();
    run_key_add_scoped_inner(
        paths,
        binding,
        projects,
        interactive,
        &mut stdin,
        &mut stdout,
        &mut stderr,
        None,
        None,
    )
}

/// Grants or revokes access for `project` (defaulting to the current working directory) on stored
/// key `name` under the `keys/` lock. Granting a legacy unassigned key publishes its scoped record
/// before retiring the legacy file without rewriting secret bytes.
pub fn run_key_grant_change(
    paths: &SandyardPaths,
    name: &str,
    project: Option<&Path>,
    change: GrantChange,
) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_key_grant_change_inner(paths, name, project, change, &mut stdout, None)
}

/// Removes the key of that name and its binding from both the secret store and the binding store,
/// finishing any unfinished legacy retirement before removing a scoped record.
pub fn run_key_rm(paths: &SandyardPaths, name: &str) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_key_rm_inner(paths, name, &mut stdout, None)
}

/// Lists the names, bindings, and project assignments of stored keys. Never reads or prints a key.
pub fn run_key_ls(paths: &SandyardPaths) -> SandyardResult<()> {
    let mut stdout = io::stdout().lock();
    run_key_ls_inner(paths, &mut stdout)
}

/// Test-only fault-injection step for key store writes, syncs, migrations, and removals.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFault {
    BeforeScopedDir,
    AfterPendingMarkerCrash,
    AfterSecretWriteRollback,
    AfterSecretWriteCrash,
    AfterStagingWrite,
    AfterScopedPublish,
    FailLegacyUnlinkAfterRename,
    AfterLegacyRetire,
    FailPendingMarkerRemove,
    RmAfterLegacyRetire,
    RmAfterSecretRemove,
    RmAfterBindingRemove,
}

#[cfg(not(any(test, debug_assertions)))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFault {}

/// Test-only scoped `sandyard key add` entry point with injectable streams, `systemd-creds` path,
/// and optional write/sync fault point. Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_key_add_scoped_with(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    projects: &[PathBuf],
    interactive: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    run_key_add_scoped_inner(
        paths,
        binding,
        projects,
        interactive,
        stdin,
        stdout,
        stderr,
        creds_bin,
        fault,
    )
}

/// Test-only entry point for `sandyard key grant` / `sandyard key revoke` with injectable output
/// stream and optional fault point. Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_grant_change_with(
    paths: &SandyardPaths,
    name: &str,
    project: Option<&Path>,
    change: GrantChange,
    stdout: &mut dyn Write,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    run_key_grant_change_inner(paths, name, project, change, stdout, fault)
}

/// Test-only fixture writer creating a legacy 0.2 unscoped `keys/<name>.json` and secret entry.
/// Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_add_with(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    interactive: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
) -> SandyardResult<()> {
    make_process_non_dumpable()?;
    let normalized = validate_key_binding(binding)?;
    let secret = read_key_from_stdin(interactive, stdin, stderr)?;
    let (dir_path, dir) = ensure_keys_dir(paths)?;
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    let file_name = format!("{}.json", normalized.name);
    remove_leftover(&dir, &dir_path, &key_temp_name(&file_name))?;
    let mode = store_key_secret(paths, &normalized.name, secret.as_bytes(), creds_bin)?;
    drop(secret);
    let bytes = serde_json::to_vec_pretty(&normalized)
        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
    match write_json_bytes_atomic(&dir, &dir_path, &file_name, &bytes, None)? {
        PublishStep::Clean => {}
        PublishStep::RenamedSyncFailed(err) => return Err(err),
    }
    let note = match mode {
        StorageMode::SystemdCredsUser => "encrypted with systemd-creds --user",
        StorageMode::PrivateFile => "stored in a private 0600 file",
    };
    let _ = writeln!(
        stdout,
        "Stored key `{}` bound to {}:{} ({note}).",
        normalized.name, normalized.host, normalized.port
    );
    Ok(())
}

/// Test-only entry point for `sandyard key rm` with injectable output stream.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_rm_with(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
) -> SandyardResult<()> {
    run_key_rm_inner(paths, name, stdout, None)
}

/// Test-only entry point for `sandyard key rm` with an optional fault point between removal steps.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_key_rm_with_fault(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    run_key_rm_inner(paths, name, stdout, fault)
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

/// Returns the expected path of the nested scoped key bindings directory
/// (`~/.local/share/sandyard/keys/scoped`).
pub fn scoped_keys_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    Ok(keys_dir_path(paths)?.join(SCOPED_DIR_NAME))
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

/// Before anything is read from standard input. The file of a key can be one of an earlier version.
fn validate_new_key_name(name: &str) -> SandyardResult<()> {
    validate_key_name(name)?;
    validate_new_name(name).map_err(|refusal| {
        refusal.with_hint(format!(
            "Take another name. If `sandyard key ls` shows a key with this one, `sandyard key rm -- {name}` \
             deletes it."
        ))
    })?;
    // A name that gives no route would make every run with its server refuse.
    key_names(name, |_| false).map_err(|_| {
        Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The key name `{}` gives no route: a name has 1 to 63 letters, digits, `.`, `_` \
                 and `-`, and does not begin or end with `.`, `_` or `-`.",
                escape_control_chars(name, false)
            ),
        )
        .with_hint("Take another name.")
    })?;
    Ok(())
}

/// Refuses a new `name` when another stored key gives one of its two variables, `SANDYARD_KEY_X`
/// or `SANDYARD_KEY_X_URL`, so that a run with both refuses to start. A key that is there already
/// is changed in place: such pairs could be stored before, each for its own project. Under the
/// lock of the folder of key bindings.
fn refuse_same_variable(
    paths: &SandyardPaths,
    dir: &File,
    dir_path: &Path,
    name: &str,
) -> SandyardResult<()> {
    let slots = list_key_slots_locked(dir, dir_path)?;
    if slots.contains_key(name) || secret_exists_scoped(paths, SecretScope::ApiKey, name)? {
        return Ok(());
    }
    // The same question as a run asks, for each stored key alone, so that the message can name it.
    let clash = |other: &String| {
        let given = key_variables(other);
        match key_names(name, |variable| given.iter().any(|v| v == variable)) {
            Err(KeyNameFault::Taken(shared)) => Some((other.clone(), shared)),
            _ => None,
        }
    };
    if let Some((other, shared)) = slots.keys().find_map(clash) {
        let other = escape_control_chars(&other, false);
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The key `{other}` gives the same variable {shared} as `{}`.",
                escape_control_chars(name, false)
            ),
        )
        .with_hint(format!(
            "Take another name, or remove the other key with `sandyard key rm -- {other}`."
        )));
    }
    Ok(())
}

/// Validates a 64-character lowercase hexadecimal project grant identifier.
pub fn validate_project_id(grant_id: &str) -> SandyardResult<()> {
    if !is_valid_grant_id(grant_id) {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Invalid project grant identifier: {}",
                escape_control_chars(grant_id, false)
            ),
        ));
    }
    Ok(())
}

fn validate_granted_projects(
    raw_projects: &[GrantedProject],
) -> SandyardResult<Vec<GrantedProject>> {
    let mut by_id: BTreeMap<String, GrantedProject> = BTreeMap::new();
    for g in raw_projects {
        g.validate()?;
        if let Some(prev) = by_id.get(&g.id)
            && prev.folder != g.folder
        {
            return Err(Refusal::new(
                RefusalKind::InvalidRules,
                "Stored key binding contains conflicting folders for the same project grant.",
            ));
        }
        by_id.insert(g.id.clone(), g.clone());
    }
    let mut out: Vec<GrantedProject> = by_id.into_values().collect();
    out.sort();
    Ok(out)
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

/// Validates and canonicalizes a [`StoredKey`], preserving its project scope (`None` for a legacy
/// unassigned record, `Some` with sorted deduplicated [`GrantedProject`] records for a scoped
/// record) across [`validate_key_binding`] reconstruction.
pub fn validate_stored_key(stored: &StoredKey) -> SandyardResult<StoredKey> {
    let binding = validate_key_binding(&stored.binding)?;
    let projects = match &stored.projects {
        None => None,
        Some(raw) => Some(validate_granted_projects(raw)?),
    };
    Ok(StoredKey { binding, projects })
}

/// Returns whether `stored` has an explicit grant for `grant_id`. Legacy unassigned keys
/// (`projects == None`), keys assigned to none (`projects == Some([])`), and empty identifiers
/// always return `false`.
pub fn key_allows_project(stored: &StoredKey, grant_id: &str) -> bool {
    is_valid_grant_id(grant_id)
        && stored
            .projects
            .as_ref()
            .is_some_and(|ps| ps.iter().any(|g| g.matches_grant_id(grant_id)))
}

/// A key stored by an earlier version may have a name that cannot be used to store
/// it again. Removing it also removes its grants and binding.
pub(crate) fn key_add_hint(name: &str, usual: String) -> String {
    if validate_new_key_name(name).is_ok() {
        return usual;
    }
    format!(
        "Choose a new name. Make sure you have the key or a new one before removing it with \
         `{}`. Run `sandyard key add NEW_NAME --project FOLDER --host HOST --header HEADER \
         --path PREFIX` with the projects, port, methods and paths you want.",
        crate::printed::key_rm(name)
    )
}

/// Refusal returned when a legacy key has not yet been assigned to any project.
pub fn unassigned_key_refusal(name: &str) -> Refusal {
    let safe = escape_control_chars(name, false);
    Refusal::new(
        RefusalKind::KeyUnassigned,
        format!("Key `{safe}` is unassigned and cannot be used by any project."),
    )
    .with_hint(format!(
        "Assign a project with `{}`, remove the key with `{}`, or pass `{}` for one run.",
        crate::printed::key_command("grant", name, Some("FOLDER")),
        crate::printed::key_rm(name),
        crate::printed::name_option("--skip-key", name)
    ))
}

/// Refusal returned when a scoped key is not granted to the requesting project.
pub fn missing_grant_refusal(name: &str) -> Refusal {
    let safe = escape_control_chars(name, false);
    Refusal::new(
        RefusalKind::GrantRequired,
        format!("This project has no grant for key `{safe}`."),
    )
    .with_hint(format!(
        "Grant access outside the yard with `{}` if intended.",
        crate::printed::key_command("grant", name, Some("FOLDER"))
    ))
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

/// Lists all stored keys (both scoped and legacy unassigned) in sorted order by name without
/// reading any secret bytes. If an unfinished migration left both a scoped and a legacy binding
/// with matching bindings, the validated scoped record wins; if both exist without a pending
/// marker and their bindings differ, refuses as an interrupted update.
pub fn list_stored_keys(paths: &SandyardPaths) -> SandyardResult<Vec<StoredKey>> {
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Ok(Vec::new());
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    Ok(list_key_slots_locked(&dir, &dir_path)?
        .into_values()
        .filter_map(ParsedKeySlot::into_effective)
        .collect())
}

/// A shared hold on the folder of key bindings, pinned by its handle, for a decision that a
/// `key add`, `key grant` or `key rm` must not overtake: each of them changes the folder only
/// under its exclusive lock.
pub(crate) struct KeysHold {
    dir_path: PathBuf,
    dir: File,
    lock_file: File,
}

impl Drop for KeysHold {
    fn drop(&mut self) {
        // Closing is not enough: a child that was started at this moment still has the open file.
        let _ = self.lock_file.unlock();
    }
}

/// Takes the shared lock of the folder of key bindings within `wait`, and refuses with
/// [`RefusalKind::YardBusy`] when a command of Sandyard holds it longer. On first use it makes
/// the empty folder that is locked, and stores no key in it.
pub(crate) fn hold_key_metadata(paths: &SandyardPaths, wait: Duration) -> SandyardResult<KeysHold> {
    let (dir_path, dir) = ensure_keys_dir(paths)?;
    let lock_file = lock_keys_dir_within(&dir, &dir_path, true, wait)?;
    Ok(KeysHold {
        dir_path,
        dir,
        lock_file,
    })
}

impl KeysHold {
    /// Every stored key as [`list_stored_keys`] reads it, without reading a secret and without
    /// taking the lock again. Refuses when any record cannot be read.
    pub(crate) fn stored_keys(&self) -> SandyardResult<Vec<StoredKey>> {
        Ok(list_key_slots_locked(&self.dir, &self.dir_path)?
            .into_values()
            .filter_map(ParsedKeySlot::into_effective)
            .collect())
    }
}

/// Lists all stored [`KeyBinding`]s explicitly granted to `grant_id` in sorted order by name,
/// without reading any secret bytes. Legacy unassigned keys and keys without `grant_id` in their
/// grant list are excluded.
pub fn list_key_bindings_for_project(
    paths: &SandyardPaths,
    grant_id: &str,
) -> SandyardResult<Vec<KeyBinding>> {
    validate_project_id(grant_id)?;
    let all = list_stored_keys(paths)?;
    Ok(all
        .into_iter()
        .filter(|stored| key_allows_project(stored, grant_id))
        .map(|stored| stored.binding)
        .collect())
}

/// Lists all stored key bindings in sorted order by name without reading any secret bytes.
pub fn list_key_bindings(paths: &SandyardPaths) -> SandyardResult<Vec<KeyBinding>> {
    Ok(list_stored_keys(paths)?
        .into_iter()
        .map(|stored| stored.binding)
        .collect())
}

struct RawKeySlot {
    legacy_file: Option<File>,
    scoped_dir: Option<(PathBuf, File)>,
    scoped_file: Option<File>,
    pending_file: Option<File>,
}

struct ParsedKeySlot {
    legacy: Option<StoredKey>,
    scoped: Option<StoredKey>,
    has_pending: bool,
}

impl ParsedKeySlot {
    /// The record that counts. A scoped one always wins over one of 0.2.
    fn into_effective(self) -> Option<StoredKey> {
        self.scoped.or(self.legacy)
    }
}

fn check_owned_regular_entry(
    dir: &File,
    dir_path: &Path,
    name: &str,
) -> SandyardResult<Option<File>> {
    let path = dir_path.join(name);
    let Some(entry) = optional(dir, name).map_err(at(&path))? else {
        return Ok(None);
    };
    let m = entry.metadata().map_err(error).map_err(at(&path))?;
    owned(&m).map_err(at(&path))?;
    if !m.is_file() {
        return Err(at(&path)(refuse("expected regular key store file")));
    }
    Ok(Some(entry))
}

fn stat_key_slot_locked(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<RawKeySlot> {
    let file_name = format!("{name}.json");
    let pending_name = pending_marker_name(name);

    let legacy_file = check_owned_regular_entry(dir, dir_path, &file_name)?;
    let pending_file = check_owned_regular_entry(dir, dir_path, &pending_name)?;

    let (scoped_path, maybe_scoped_dir) = open_existing_scoped_dir(dir, dir_path)?;
    let (scoped_dir, scoped_file) = match maybe_scoped_dir {
        Some(sdir) => {
            let sf = check_owned_regular_entry(&sdir, &scoped_path, &file_name)?;
            (Some((scoped_path, sdir)), sf)
        }
        None => (None, None),
    };

    Ok(RawKeySlot {
        legacy_file,
        scoped_dir,
        scoped_file,
        pending_file,
    })
}

fn read_key_slot_locked(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<ParsedKeySlot> {
    let raw = stat_key_slot_locked(dir, dir_path, name)?;
    let file_name = format!("{name}.json");
    if let Some(ref pf) = raw.pending_file {
        regular(pf).map_err(at(&dir_path.join(pending_marker_name(name))))?;
    }
    let has_pending = raw.pending_file.is_some();

    let legacy = match raw.legacy_file {
        Some(ref lf) => {
            let lp = dir_path.join(&file_name);
            regular(lf).map_err(at(&lp))?;
            Some(parse_and_validate_legacy_binding(lf, &lp, name)?)
        }
        None => None,
    };

    let scoped = match (&raw.scoped_dir, &raw.scoped_file) {
        (Some((sp, _)), Some(sf)) => {
            let sfp = sp.join(&file_name);
            regular(sf).map_err(at(&sfp))?;
            Some(parse_and_validate_scoped_binding(sf, &sfp, name)?)
        }
        _ => None,
    };

    if !has_pending
        && let (Some(s), Some(l)) = (&scoped, &legacy)
        && s.binding != l.binding
    {
        return Err(conflicting_records_refusal(name, &s.binding, &l.binding));
    }

    Ok(ParsedKeySlot {
        legacy,
        scoped,
        has_pending,
    })
}

/// Reads every key that has a record or a pending marker, by name. Refuses any file that does not
/// belong into the two folders.
fn list_key_slots_locked(
    dir: &File,
    dir_path: &Path,
) -> SandyardResult<BTreeMap<String, ParsedKeySlot>> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    for entry_name in names(dir).map_err(at(dir_path))? {
        if let Some(pending_name) = entry_name.strip_prefix(PENDING_PREFIX) {
            found.insert(pending_name.to_owned());
        } else if !entry_name.starts_with('.') && entry_name != SCOPED_DIR_NAME {
            let Some(key_name) = entry_name.strip_suffix(".json") else {
                return Err(at(&dir_path.join(&entry_name))(refuse(
                    "unexpected file in key bindings folder",
                )));
            };
            found.insert(key_name.to_owned());
        }
    }
    if let (scoped_path, Some(scoped_dir)) = open_existing_scoped_dir(dir, dir_path)? {
        for entry_name in names(&scoped_dir).map_err(at(&scoped_path))? {
            if entry_name.starts_with('.') {
                continue;
            }
            let Some(key_name) = entry_name.strip_suffix(".json") else {
                return Err(at(&scoped_path.join(&entry_name))(refuse(
                    "unexpected file in scoped key bindings folder",
                )));
            };
            found.insert(key_name.to_owned());
        }
    }
    found
        .into_iter()
        .map(|name| {
            validate_key_name(&name)?;
            let slot = read_key_slot_locked(dir, dir_path, &name)?;
            Ok((name, slot))
        })
        .collect()
}

/// Loads and validates a single [`StoredKey`] by name without reading its secret bytes.
/// Refuses if a pending-update marker exists for `name`, or if both scoped and legacy records
/// exist without a pending marker and disagree on their binding.
pub fn load_stored_key(paths: &SandyardPaths, name: &str) -> SandyardResult<StoredKey> {
    validate_key_name(name)?;
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Err(missing_key_refusal(name));
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    load_stored_key_locked(paths, &dir, &dir_path, name)
}

/// Whether `key ls` has a line for `name`, also one without a binding, as an interrupted update or
/// removal leaves it.
pub fn is_key_listed(paths: &SandyardPaths, name: &str) -> SandyardResult<bool> {
    if validate_key_name(name).is_err() {
        return Ok(false);
    }
    if let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? {
        let _lock = lock_keys_dir(&dir, &dir_path)?;
        let slot = read_key_slot_locked(&dir, &dir_path, name)?;
        if slot.has_pending || slot.into_effective().is_some() {
            return Ok(true);
        }
    }
    secret_exists_scoped(paths, SecretScope::ApiKey, name)
}

fn load_stored_key_locked(
    paths: &SandyardPaths,
    dir: &File,
    dir_path: &Path,
    name: &str,
) -> SandyardResult<StoredKey> {
    let slot = read_key_slot_locked(dir, dir_path, name)?;
    if slot.has_pending {
        return Err(interrupted_update_refusal(
            name,
            keeps_its_projects(paths, &slot, name).unwrap_or(false),
        ));
    }
    slot.into_effective()
        .ok_or_else(|| missing_key_refusal(name))
}

/// Whether `key add` without `--project` works again for a key whose update was interrupted. Its
/// scoped record keeps its projects only while its secret is there: a record without one is what
/// a stopped `key rm` left.
fn keeps_its_projects(
    paths: &SandyardPaths,
    slot: &ParsedKeySlot,
    name: &str,
) -> SandyardResult<bool> {
    Ok(slot.scoped.is_some() && secret_exists_scoped(paths, SecretScope::ApiKey, name)?)
}

fn check_key_project_scope(stored: &StoredKey, grant_id: &str) -> SandyardResult<()> {
    validate_project_id(grant_id)?;
    match &stored.projects {
        None => Err(unassigned_key_refusal(&stored.binding.name)),
        Some(projects) if projects.iter().any(|g| g.matches_grant_id(grant_id)) => Ok(()),
        Some(_) => Err(missing_grant_refusal(&stored.binding.name)),
    }
}

/// Loads both the validated binding and decrypted secret for `(name, grant_id)` under the shared
/// `keys/` lock, rechecking that `grant_id` currently holds a grant before decrypting any secret
/// bytes. Refuses unassigned legacy keys (`KeyUnassigned`), ungranted projects (`GrantRequired`),
/// and interrupted or conflicting updates.
pub fn load_key_for_project(
    paths: &SandyardPaths,
    name: &str,
    grant_id: &str,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    load_key_for_project_inner(paths, name, grant_id, None)
}

/// Test-only helper to load a project-scoped key and secret using a custom `systemd-creds` binary.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn load_key_for_project_with_creds_bin(
    paths: &SandyardPaths,
    name: &str,
    grant_id: &str,
    creds_bin: &Path,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    load_key_for_project_inner(paths, name, grant_id, Some(creds_bin))
}

fn load_key_for_project_inner(
    paths: &SandyardPaths,
    name: &str,
    grant_id: &str,
    creds_bin: Option<&Path>,
) -> SandyardResult<(KeyBinding, SecretBytes)> {
    make_process_non_dumpable()?;
    validate_key_name(name)?;
    validate_project_id(grant_id)?;
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Err(missing_key_refusal(name));
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    let stored = load_stored_key_locked(paths, &dir, &dir_path, name)?;
    check_key_project_scope(&stored, grant_id)?;
    let secret = read_key_secret(paths, name, creds_bin)?;
    Ok((stored.binding, secret))
}

fn resolve_command_project_dir(project: Option<&Path>) -> SandyardResult<PathBuf> {
    match project {
        Some(p) if p.as_os_str().is_empty() => Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Project path cannot be empty.",
        )),
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().map_err(|err| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {err}"),
            )
        }),
    }
}

fn resolve_requested_projects(
    paths: &SandyardPaths,
    projects: &[PathBuf],
) -> SandyardResult<Vec<GrantedProject>> {
    let mut map: BTreeMap<String, GrantedProject> = BTreeMap::new();
    for dir in projects {
        let identity = identify_project_to_use(paths, dir)?;
        crate::yards::put_grant(&mut map, GrantedProject::from_identity(&identity)?);
    }
    let mut out: Vec<GrantedProject> = map.into_values().collect();
    out.sort();
    Ok(out)
}

fn missing_project_on_create_refusal(name: &str, has_legacy_unassigned: bool) -> Refusal {
    let safe = escape_control_chars(name, false);
    let (message, hint) = if has_legacy_unassigned {
        // Only a key that still has its secret, and whose update was not interrupted, is
        // unassigned: `key grant` works for it.
        (
            format!(
                "Key `{safe}` is unassigned; pass at least one `--project FOLDER` when updating it."
            ),
            format!(
                "Run `sandyard key add {safe} --project FOLDER --host HOST --header HEADER --path PREFIX`, or assign the existing key with `{}`.",
                crate::printed::key_command("grant", name, Some("FOLDER"))
            ),
        )
    } else {
        (
            format!("Creating key `{safe}` requires at least one `--project FOLDER`."),
            format!(
                "Run `sandyard key add {safe} --project FOLDER --host HOST --header HEADER --path PREFIX` (repeat `--project` for multiple projects)."
            ),
        )
    };
    Refusal::new(RefusalKind::InvalidCommand, message).with_hint(hint)
}

#[allow(clippy::too_many_arguments)]
fn run_key_add_scoped_inner(
    paths: &SandyardPaths,
    binding: &KeyBinding,
    projects: &[PathBuf],
    interactive: bool,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    creds_bin: Option<&Path>,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    // The guard goes first: once the process is not dumpable, an upgrading command cannot see
    // which files it has open and takes it for an older program.
    let _guard = crate::upgrade::require(paths)?;
    make_process_non_dumpable()?;
    validate_new_key_name(&binding.name)?;
    let normalized = validate_key_binding(binding)?;
    let requested_projects = resolve_requested_projects(paths, projects)?;

    // Pre-check existing records before waiting on stdin so conflicting dual records or missing
    // `--project` on a new/unassigned/half-removed key refuse immediately without reading secrets.
    {
        let existing_keys_dir = open_existing_keys_dir(paths)?;
        match existing_keys_dir {
            (dir_path, Some(dir)) => {
                let _pre_lock = lock_keys_dir(&dir, &dir_path)?;
                refuse_same_variable(paths, &dir, &dir_path, &normalized.name)?;
                let slot = read_key_slot_locked(&dir, &dir_path, &normalized.name)?;
                let has_live_scoped = keeps_its_projects(paths, &slot, &normalized.name)?;
                if requested_projects.is_empty() && !has_live_scoped {
                    let secret_is_there =
                        secret_exists_scoped(paths, SecretScope::ApiKey, &normalized.name)?;
                    return Err(missing_project_on_create_refusal(
                        &normalized.name,
                        slot.legacy.is_some() && secret_is_there && !slot.has_pending,
                    ));
                }
            }
            (_, None) if requested_projects.is_empty() => {
                return Err(missing_project_on_create_refusal(&normalized.name, false));
            }
            (_, None) => {}
        }
    }

    // Neither stdin nor preparing the new secret needs the binding lock. Check the slot
    // again under that lock below. The secret store rechecks its pin when committing.
    let secret = read_key_from_stdin(interactive, stdin, stderr)?;
    let bin = Path::new(SYSTEMD_CREDS_BIN);
    #[cfg(any(test, debug_assertions))]
    let bin = creds_bin.unwrap_or(bin);
    let prepared = crate::secrets::prepare_scoped_secret(
        paths,
        SecretScope::ApiKey,
        &normalized.name,
        secret.as_bytes(),
        bin,
    );
    drop(secret);

    let (dir_path, dir) = ensure_keys_dir(paths)?;
    let lock = lock_keys_dir(&dir, &dir_path)?;
    refuse_same_variable(paths, &dir, &dir_path, &normalized.name)?;

    let slot = read_key_slot_locked(&dir, &dir_path, &normalized.name)?;
    let has_legacy = slot.legacy.is_some();
    let had_pending_before = slot.has_pending;
    let had_secret_before = secret_exists_scoped(paths, SecretScope::ApiKey, &normalized.name)?;

    // Only a key that still has its secret keeps its grants. A record without one is what a stopped
    // `key rm` left, also when a pending marker says that an update was interrupted before.
    let has_removed_record = slot.scoped.is_some() && !had_secret_before;
    let inherited_projects = slot
        .scoped
        .filter(|_| had_secret_before)
        .and_then(|s| s.projects);

    let merged_projects: Vec<GrantedProject> = match inherited_projects {
        Some(prev) => {
            let mut by_id: BTreeMap<String, GrantedProject> =
                prev.into_iter().map(|g| (g.id.clone(), g)).collect();
            for req in requested_projects {
                crate::yards::put_grant(&mut by_id, req);
            }
            by_id.into_values().collect()
        }
        None => {
            if requested_projects.is_empty() {
                drop(prepared);
                return Err(missing_project_on_create_refusal(
                    &normalized.name,
                    has_legacy && had_secret_before && !had_pending_before,
                ));
            }
            requested_projects
        }
    };

    let target_stored = validate_stored_key(&StoredKey {
        binding: normalized.clone(),
        projects: Some(merged_projects),
    })?;
    let record = scoped_record_bytes(&target_stored)?;

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::BeforeScopedDir) {
        drop(prepared);
        return Err(injected_stop_refusal(
            "stopped before opening scoped folder",
        ));
    }

    let file_name = format!("{}.json", normalized.name);
    let (scoped_path, scoped_dir) = ensure_scoped_dir(&dir, &dir_path)?;
    remove_leftover(&scoped_dir, &scoped_path, &key_temp_name(&file_name))?;

    let previous_secret = if had_secret_before && !had_pending_before {
        Some(read_replaced_key_secret(
            paths,
            &normalized.name,
            creds_bin,
        )?)
    } else {
        None
    };
    // Report an unreadable old key first, as before. Neither error may change the binding.
    let prepared = prepared?;

    // It goes before the marker is written. Otherwise the next try after a stop would find it
    // beside the new secret, and take its grants for those of a key that is still there.
    if has_removed_record {
        fs::remove_file(pinned(&scoped_dir).join(&file_name))
            .map_err(error)
            .map_err(at(&scoped_path.join(&file_name)))?;
        sync_dir_fd(&scoped_dir, &scoped_path)?;
    }
    if !had_pending_before {
        write_pending_marker(&dir, &dir_path, &normalized.name)?;
        // The marker has to last before the secret changes. If it may not, nothing is changed.
        if let Err(err) = sync_dir_fd(&dir, &dir_path) {
            let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
            return Err(err);
        }
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterPendingMarkerCrash) {
        drop(prepared);
        return Err(injected_stop_refusal("crash after pending marker"));
    }

    let mode = match crate::secrets::commit_prepared_scoped_secret(paths, &prepared, true) {
        Ok(mode) => mode,
        Err(err) => {
            // The new secret can have its place already, when only the sync after it failed. Then the
            // marker stays: without it the old binding would send the new key to the old server.
            let unchanged = match &previous_secret {
                Some(old) => read_replaced_key_secret(paths, &normalized.name, creds_bin)
                    .is_ok_and(|now| now.as_bytes() == old.as_bytes()),
                None => secret_exists_scoped(paths, SecretScope::ApiKey, &normalized.name)
                    .is_ok_and(|there| !there),
            };
            if !unchanged {
                return Err(unconfirmed_secret_refusal(&normalized.name, &err));
            }
            if !had_pending_before {
                let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
                let _ = sync_dir_fd(&dir, &dir_path);
            }
            return Err(err);
        }
    };
    drop(prepared);

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterSecretWriteCrash) {
        return Err(injected_stop_refusal(
            "crash after secret write before scoped binding write",
        ));
    }

    // When the old secret cannot be put back either, the new one may be stored beside the old
    // binding. The marker stays, and it is said as for a secret that was not confirmed.
    let rollback_before_rename = |err: Refusal| -> SandyardResult<()> {
        let put_back = match &previous_secret {
            Some(prev) => {
                store_key_secret(paths, &normalized.name, prev.as_bytes(), creds_bin).map(|_| ())
            }
            None if !had_secret_before && !had_pending_before => {
                remove_scoped(paths, SecretScope::ApiKey, &normalized.name).map(|_| ())
            }
            None => Ok(()),
        };
        match put_back {
            Ok(()) if had_pending_before => {}
            Ok(()) => {
                let _ = remove_pending_marker(&dir, &dir_path, &normalized.name);
                let _ = sync_dir_fd(&dir, &dir_path);
            }
            Err(cause) => return Err(unconfirmed_secret_refusal(&normalized.name, &cause)),
        }
        Err(err)
    };

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterSecretWriteRollback) {
        let scoped_file_path = scoped_path.join(&file_name);
        return rollback_before_rename(Refusal::new(
            RefusalKind::InternalError,
            format!("{scoped_file_path:?} is unchanged: simulated write failure before rename"),
        ));
    }

    // Once `fs::rename` inside `write_json_bytes_atomic` puts the new binding into place, NEVER
    // restore `previous_secret`; keep `.pending.<name>` and report an interrupted update so the new
    // server can never be paired with the old secret.
    match write_json_bytes_atomic(&scoped_dir, &scoped_path, &file_name, &record, fault) {
        Err(pre_rename_err) => {
            #[cfg(any(test, debug_assertions))]
            if fault == Some(KeyFault::AfterStagingWrite) {
                return Err(pre_rename_err);
            }
            return rollback_before_rename(pre_rename_err);
        }
        Ok(PublishStep::RenamedSyncFailed(post_rename_err)) => {
            return Err(post_rename_interrupted_add_refusal(
                &normalized.name,
                &post_rename_err,
            ));
        }
        Ok(PublishStep::Clean) => {}
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterScopedPublish) {
        return Err(post_rename_interrupted_add_refusal(
            &normalized.name,
            &injected_stop_refusal("crash after scoped binding publish before legacy retirement"),
        ));
    }

    if has_legacy && let Err(err) = retire_legacy_binding(&dir, &dir_path, &normalized.name, fault)
    {
        return Err(post_rename_interrupted_add_refusal(&normalized.name, &err));
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterLegacyRetire) {
        return Err(post_rename_interrupted_add_refusal(
            &normalized.name,
            &injected_stop_refusal("crash after legacy retirement before pending marker removal"),
        ));
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::FailPendingMarkerRemove) {
        return Err(post_rename_interrupted_add_refusal(
            &normalized.name,
            &injected_stop_refusal("failed removing pending marker after rename"),
        ));
    }

    if let Err(err) = remove_pending_marker(&dir, &dir_path, &normalized.name) {
        return Err(post_rename_interrupted_add_refusal(&normalized.name, &err));
    }
    if let Err(err) = sync_dir_fd(&dir, &dir_path) {
        return Err(add_in_effect_refusal(&normalized, &err));
    }
    // The folders of the projects are looked at below. One that hangs holds up nobody else.
    drop(lock);

    let storage_note = match mode {
        StorageMode::SystemdCredsUser => "encrypted with systemd-creds --user",
        StorageMode::PrivateFile => "stored in a private 0600 file",
    };
    let grants = target_stored.projects.as_deref().unwrap_or(&[]);
    let grants_desc = if grants.is_empty() {
        "no projects".to_owned()
    } else {
        grants
            .iter()
            .map(GrantedProject::display_for_ls)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(
        stdout,
        "Stored key `{}` bound to {}:{} for {grants_desc} ({storage_note}).",
        escape_control_chars(&normalized.name, false),
        escape_control_chars(&normalized.host, false),
        normalized.port
    );
    Ok(())
}

fn run_key_grant_change_inner(
    paths: &SandyardPaths,
    name: &str,
    project: Option<&Path>,
    change: GrantChange,
    stdout: &mut dyn Write,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    // The guard first, as in `run_key_add_scoped_inner`.
    let _guard = crate::upgrade::require(paths)?;
    make_process_non_dumpable()?;
    validate_key_name(name)?;

    let project_dir = resolve_command_project_dir(project)?;
    let grant_for_add = match change {
        GrantChange::Grant => {
            let identity = identify_project_to_use(paths, &project_dir)?;
            Some(GrantedProject::from_identity(&identity)?)
        }
        GrantChange::Revoke => None,
    };
    // For the hint: without a folder, the same command would mean the project it is run in.
    let mut folder = match &grant_for_add {
        Some(grant) => grant.folder.clone(),
        None => project_dir.clone(),
    };
    let live_for_revoke = match change {
        GrantChange::Revoke => identify_project(&project_dir).ok(),
        GrantChange::Grant => None,
    };

    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Err(missing_key_refusal(name));
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;

    let slot = read_key_slot_locked(&dir, &dir_path, name)?;
    if slot.has_pending {
        return Err(interrupted_update_refusal(
            name,
            keeps_its_projects(paths, &slot, name).unwrap_or(false),
        ));
    }

    // Verify `secrets/` permissions and check secret presence. Granting requires a valid stored
    // secret; revoking is allowed to reduce permissions even if a secret file is missing.
    let _ = list_scoped(paths, SecretScope::ApiKey)?;
    let has_secret = secret_exists_scoped(paths, SecretScope::ApiKey, name)?;
    if change == GrantChange::Grant && !has_secret {
        let safe = escape_control_chars(name, false);
        let hint = format!(
            "Run `sandyard key add {safe} --project {} --host HOST --header HEADER --path PREFIX` again, or remove it with `{}`.",
            shell_name(folder.as_os_str().as_bytes()),
            crate::printed::key_rm(name)
        );
        return Err(Refusal::new(
            RefusalKind::MissingProtection,
            format!("Key `{safe}` has no stored secret."),
        )
        .with_hint(key_add_hint(name, hint)));
    }

    let has_legacy_on_disk = slot.legacy.is_some();
    let Some(current) = slot.into_effective() else {
        return Err(missing_key_refusal(name));
    };

    let mut shown_folder = escape_control_chars(&project_dir.to_string_lossy(), false);
    let mut earlier = false;
    let (updated_projects, changed) = match (&current.projects, change) {
        (None, GrantChange::Grant) => {
            let grant = grant_for_add.expect("resolved above");
            shown_folder = escape_control_chars(&grant.folder.to_string_lossy(), false);
            (vec![grant], true)
        }
        (None, GrantChange::Revoke) => {
            return Err(unassigned_key_refusal(name));
        }
        (Some(existing), GrantChange::Grant) => {
            let grant = grant_for_add.expect("resolved above");
            shown_folder = escape_control_chars(&grant.folder.to_string_lossy(), false);
            let mut by_id: BTreeMap<String, GrantedProject> =
                existing.iter().map(|g| (g.id.clone(), g.clone())).collect();
            let inserted = crate::yards::put_grant(&mut by_id, grant);
            (by_id.into_values().collect(), inserted)
        }
        (Some(existing), GrantChange::Revoke) => {
            let mut next = Vec::with_capacity(existing.len());
            let mut removed_folders = Vec::new();
            // A folder that holds a repository means that one. Only when it has no grant does the
            // path find the grant of an earlier repository there, and the command says so.
            let live = live_for_revoke.as_ref();
            let by_repository = live.is_some_and(|id| existing.iter().any(|g| g.is_project(id)));
            earlier = live.is_some() && !by_repository;
            for g in existing {
                let hit = match live {
                    Some(id) if by_repository => g.is_project(id),
                    _ => g.names_path(&project_dir),
                };
                if hit {
                    // The hint names the folder as `grant` does: cleaned and absolute.
                    folder = g.folder.clone();
                    removed_folders.push(escape_control_chars(&g.folder.to_string_lossy(), false));
                } else {
                    next.push(g.clone());
                }
            }
            if !removed_folders.is_empty() {
                shown_folder = removed_folders.join(", ");
            }
            (next, !removed_folders.is_empty())
        }
    };

    let updated = validate_stored_key(&StoredKey {
        binding: current.binding,
        projects: Some(updated_projects),
    })?;
    let record = scoped_record_bytes(&updated)?;

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::BeforeScopedDir) {
        return Err(injected_stop_refusal(
            "stopped before opening scoped folder",
        ));
    }

    let file_name = format!("{name}.json");
    let (scoped_path, scoped_dir) = ensure_scoped_dir(&dir, &dir_path)?;

    // Publish the validated scoped record by atomic rename BEFORE retiring any legacy file. Once
    // renamed, any post-rename sync or legacy-unlink error explicitly notes that the grant change
    // is already in effect. Drop the store lock before inspecting `folder` for the refusal hint.
    let mut lock = Some(_lock);
    let mut applied = |cause: &Refusal| {
        drop(lock.take());
        grant_change_already_applied_refusal(
            name,
            change,
            &folder,
            updated.projects.as_deref().unwrap_or_default(),
            cause,
        )
    };
    match write_json_bytes_atomic(&scoped_dir, &scoped_path, &file_name, &record, fault)? {
        PublishStep::Clean => {}
        PublishStep::RenamedSyncFailed(err) => {
            return Err(applied(&err));
        }
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterScopedPublish) {
        return Err(applied(&injected_stop_refusal(
            "stopped after scoped publish before legacy retirement",
        )));
    }

    if has_legacy_on_disk && let Err(err) = retire_legacy_binding(&dir, &dir_path, name, fault) {
        return Err(applied(&err));
    }

    let safe_key = escape_control_chars(name, false);
    match (change, changed) {
        (GrantChange::Grant, true) => {
            let _ = writeln!(
                stdout,
                "Granted project `{shown_folder}` access to key `{safe_key}`."
            );
        }
        (GrantChange::Grant, false) => {
            let _ = writeln!(
                stdout,
                "Project `{shown_folder}` already has access to key `{safe_key}`."
            );
        }
        (GrantChange::Revoke, true) => {
            let _ = writeln!(
                stdout,
                "Revoked project `{shown_folder}` access to key `{safe_key}`."
            );
            if earlier {
                let here = escape_control_chars(&project_dir.to_string_lossy(), false);
                let _ = writeln!(
                    stdout,
                    "That grant was of a repository that is no longer at `{here}`. The repository \
                     there now had no grant for key `{safe_key}`."
                );
            }
        }
        (GrantChange::Revoke, false) => {
            let _ = writeln!(
                stdout,
                "Project `{shown_folder}` had no grant for key `{safe_key}` (nothing changed)."
            );
        }
    }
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

#[cfg(test)]
thread_local! {
    static KEY_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read_key_secret(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: Option<&Path>,
) -> SandyardResult<SecretBytes> {
    #[cfg(test)]
    KEY_READS.set(KEY_READS.get() + 1);
    #[cfg(any(test, debug_assertions))]
    if let Some(bin) = creds_bin {
        return read_scoped_with_creds_bin(paths, SecretScope::ApiKey, name, bin);
    }
    let _ = creds_bin;
    read_scoped(paths, SecretScope::ApiKey, name)
}

/// The secret that `key add` is about to replace: it is put back when the update fails, and
/// compared with what is there after a failed write. Unlike [`read_key_secret`] it reads also a
/// plain file in a store that encrypts by now, because this is the command that stores such a key
/// encrypted. What is read here is never given to a route.
fn read_replaced_key_secret(
    paths: &SandyardPaths,
    name: &str,
    creds_bin: Option<&Path>,
) -> SandyardResult<SecretBytes> {
    #[cfg(test)]
    KEY_READS.set(KEY_READS.get() + 1);
    #[cfg(any(test, debug_assertions))]
    if let Some(bin) = creds_bin {
        return read_scoped_to_replace(paths, SecretScope::ApiKey, name, bin);
    }
    let _ = creds_bin;
    read_scoped_to_replace(
        paths,
        SecretScope::ApiKey,
        name,
        Path::new(SYSTEMD_CREDS_BIN),
    )
}

#[cfg(test)]
thread_local! {
    static AFTER_RM_LOOKUP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static AFTER_MISSING_KEYS_DIR: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn run_key_rm_inner(
    paths: &SandyardPaths,
    name: &str,
    stdout: &mut dyn Write,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    validate_key_name(name)?;
    #[cfg(not(any(test, debug_assertions)))]
    let _ = fault;

    // Even the first add must not get between this lookup and removal of the secret.
    let (dir_path, dir) = ensure_keys_dir(paths)?;
    let lock = lock_keys_dir(&dir, &dir_path)?;

    // Look at BOTH stores (including `keys/scoped/`) before taking anything away, so that a folder
    // that is not safe cannot leave half of a key behind.
    let file_name = format!("{name}.json");
    let raw = stat_key_slot_locked(&dir, &dir_path, name)?;
    let mut has_legacy_binding = raw.legacy_file.is_some();
    let has_scoped_binding = raw.scoped_file.is_some();
    let has_pending = raw.pending_file.is_some();
    let scoped_handle = raw.scoped_dir;
    let _ = list_scoped(paths, SecretScope::ApiKey)?;
    let has_secret = secret_exists_scoped(paths, SecretScope::ApiKey, name)?;

    #[cfg(test)]
    if let Some(hook) = AFTER_RM_LOOKUP.with(|hook| hook.borrow_mut().take()) {
        hook();
    }

    // What stopped commands left half written goes first, also when that is all there is.
    remove_leftover(&dir, &dir_path, &key_temp_name(&file_name))?;
    remove_leftover(&dir, &dir_path, &key_temp_name(&format!("{name}.pending")))?;
    if let Some((scoped_path, sdir)) = &scoped_handle {
        remove_leftover(sdir, scoped_path, &key_temp_name(&file_name))?;
    }

    // If an unfinished migration left both a scoped record and a legacy record on disk, finish
    // retiring the legacy record before the secret goes, so an interrupted removal can never
    // resurrect stale legacy metadata.
    if has_scoped_binding && has_legacy_binding {
        retire_legacy_binding(&dir, &dir_path, name, None)?;
        has_legacy_binding = false;

        #[cfg(any(test, debug_assertions))]
        if fault == Some(KeyFault::RmAfterLegacyRetire) {
            return Err(injected_stop_refusal(
                "stopped after retiring legacy file before removal",
            ));
        }
    }

    // Then the secret. This runs without a stored secret too: it takes away a half written one.
    if let Err(cause) = remove_scoped(paths, SecretScope::ApiKey, name) {
        let left = secret_exists_scoped(paths, SecretScope::ApiKey, name);
        let records = has_legacy_binding || has_scoped_binding || has_pending;
        return Err(match left {
            Ok(false) if has_secret && !records => {
                removal_unfinished_refusal(name, RemovalLeft::Secret, &cause)
            }
            Ok(false) if has_secret => {
                removal_unfinished_refusal(name, RemovalLeft::Records, &cause)
            }
            _ => cause,
        });
    }

    if !has_legacy_binding && !has_scoped_binding && !has_pending && !has_secret {
        // A previous removal may have unlinked the last file but failed to sync its folder.
        if let Some((scoped_path, sdir)) = &scoped_handle {
            sync_dir_fd(sdir, scoped_path)?;
        }
        lock.sync_all().map_err(error).map_err(at(&dir_path))?;
        return Err(missing_key_refusal(name));
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::RmAfterSecretRemove) {
        return Err(injected_stop_refusal("stopped after secret removal"));
    }

    let mut gone = false;
    let mut remove_records = || -> SandyardResult<()> {
        if has_legacy_binding {
            fs::remove_file(pinned(&dir).join(&file_name))
                .map_err(error)
                .map_err(at(&dir_path.join(&file_name)))?;
        }
        if has_scoped_binding && let Some((scoped_path, sdir)) = &scoped_handle {
            fs::remove_file(pinned(sdir).join(&file_name))
                .map_err(error)
                .map_err(at(&scoped_path.join(&file_name)))?;
            gone = !has_pending;
            sync_dir_fd(sdir, scoped_path)?;
        }

        #[cfg(any(test, debug_assertions))]
        if fault == Some(KeyFault::RmAfterBindingRemove) {
            return Err(injected_stop_refusal("stopped after binding removal"));
        }

        if has_pending {
            remove_pending_marker(&dir, &dir_path, name)?;
        }
        gone = true;
        lock.sync_all().map_err(error).map_err(at(&dir_path))
    };
    if let Err(cause) = remove_records() {
        let left = match gone {
            true => RemovalLeft::Nothing,
            false => RemovalLeft::Records,
        };
        return Err(removal_unfinished_refusal(name, left, &cause));
    }

    let safe = escape_control_chars(name, false);
    let next = if validate_new_key_name(name).is_ok()
        && refuse_same_variable(paths, &dir, &dir_path, name).is_ok()
    {
        safe.as_str()
    } else {
        "NEW_NAME"
    };
    let _ = writeln!(
        stdout,
        "Removed key `{safe}`. The old choices are gone with the key.\n\
         To add it again, run `sandyard key add {next} --project FOLDER --host HOST --header HEADER --path PREFIX`, \
         adding `--port` and `--method` if needed. Without `--method`, every supported HTTP method is allowed."
    );
    Ok(())
}

pub(crate) struct Listing {
    pub rows: Vec<KeyRow>,
    pub unretired_legacy: Vec<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct KeyRow {
    name: String,
    state: &'static str,
    host: Option<String>,
    port: Option<u16>,
    header: Option<String>,
    methods: Vec<String>,
    paths: Vec<String>,
    projects: Option<Vec<ListedProject>>,
    unassigned: bool,
}

#[derive(serde::Serialize)]
struct ListedProject {
    folder: String,
    state: &'static str,
}

impl KeyRow {
    fn cells(&self) -> [String; 7] {
        let safe = |v: &str| escape_control_chars(v, false);
        let name = safe(&self.name);
        let warning = self.state.replace('-', " ");
        let Some(host) = &self.host else {
            return [&name, &format!("({warning})"), "-", "-", "-", "-", "-"].map(str::to_owned);
        };
        let host = if self.state == "ready" {
            safe(host)
        } else {
            safe(&format!("{host} ({warning})"))
        };
        let methods = if self.methods.is_empty() {
            "any".into()
        } else {
            safe(&self.methods.join(","))
        };
        let projects = match &self.projects {
            None => "unassigned".into(),
            Some(g) if g.is_empty() => "assigned to none".into(),
            Some(g) => g
                .iter()
                .map(|p| {
                    let folder = safe(&p.folder);
                    match p.state {
                        "present" => folder,
                        "gone" => format!("{folder} (gone)"),
                        _ => format!("{folder} (another project)"),
                    }
                })
                .collect::<Vec<_>>()
                .join(", "),
        };
        [
            name,
            host,
            self.port.unwrap_or_default().to_string(),
            safe(self.header.as_deref().unwrap_or_default()),
            methods,
            safe(&self.paths.join(",")),
            projects,
        ]
    }
}

pub(crate) fn listing(paths: &SandyardPaths) -> SandyardResult<Listing> {
    collect_listing(paths, &mut BTreeSet::new())
}

fn collect_listing(
    paths: &SandyardPaths,
    remove_first: &mut BTreeSet<String>,
) -> SandyardResult<Listing> {
    // Inspect secret names (without reading secret bytes) and key records together, so `key ls`
    // never reports "No keys." while a secret or interrupted update remains in `secrets/`.
    let mut keys_dir = open_existing_keys_dir(paths)?;
    #[cfg(test)]
    if keys_dir.1.is_none()
        && let Some(add) = AFTER_MISSING_KEYS_DIR.with(|hook| hook.borrow_mut().take())
    {
        add();
    }
    let (secret_names, plain_names, slots) = loop {
        let _lock = match &keys_dir {
            (dir_path, Some(dir)) => Some(lock_keys_dir(dir, dir_path)?),
            (_, None) => None,
        };
        let mut secret_names: BTreeSet<String> = list_scoped(paths, SecretScope::ApiKey)?
            .into_iter()
            .collect();
        let plain_names: BTreeSet<String> =
            list_scoped_plain_in_pinned_store(paths, SecretScope::ApiKey)?
                .into_iter()
                .collect();
        let slots = match &keys_dir {
            (dir_path, Some(dir)) => list_key_slots_locked(dir, dir_path)?,
            (_, None) => {
                // The first add may have created the folder before we saw its secret.
                // Keep that handle and read both stores again under its lock, at most once.
                keys_dir = open_existing_keys_dir(paths)?;
                if keys_dir.1.is_some() {
                    continue;
                }
                BTreeMap::new()
            }
        };
        // Check the header and size for each binding. Keep orphan files visible even when empty.
        for (name, slot) in &slots {
            if secret_names.contains(name)
                && !secret_has_envelope_scoped(paths, SecretScope::ApiKey, name)?
            {
                secret_names.remove(name);
                // Only an existing file without a pending update would be read by key add
                // for rollback.
                if slot.legacy.is_some() && slot.scoped.is_none() && !slot.has_pending {
                    remove_first.insert(name.clone());
                }
            }
        }
        break (secret_names, plain_names, slots);
    };
    // The lock is let go. The folders of the projects are looked at below, and one that hangs (on a
    // network, for example) must not hold up a running yard that needs its key.

    let mut rows: Vec<KeyRow> = Vec::new();
    let mut unretired_legacy: Vec<String> = Vec::new();

    for name in secret_names
        .iter()
        .filter(|name| !slots.contains_key(*name))
    {
        rows.push(row_without_record(name, "no-binding"));
    }
    for (name, slot) in slots {
        let has_pending = slot.has_pending;
        let unretired = slot.scoped.is_some() && slot.legacy.is_some() && !has_pending;
        if unretired {
            unretired_legacy.push(name.clone());
        }
        let Some(stored) = slot.into_effective() else {
            rows.push(row_without_record(&name, "interrupted-update"));
            continue;
        };
        let b = stored.binding;
        // Without its secret a key is of no use, whatever else is the matter with it.
        let state = if !secret_names.contains(&name) {
            "missing-secret"
        } else if has_pending {
            "interrupted-update"
        } else if plain_names.contains(&name) {
            // Stored before this computer could encrypt keys: no route reads it as it is.
            "not-encrypted"
        } else if unretired {
            "unfinished-migration"
        } else {
            "ready"
        };
        let unassigned = stored.projects.is_none();
        let projects = stored.projects.map(|grants| {
            grants
                .iter()
                .map(|g| {
                    use crate::types::GrantedProjectStatus::*;
                    ListedProject {
                        folder: g.folder.to_string_lossy().into_owned(),
                        state: match g.status() {
                            Present => "present",
                            Gone => "gone",
                            AnotherProject => "another-project",
                        },
                    }
                })
                .collect()
        });
        rows.push(KeyRow {
            name: b.name,
            state,
            host: Some(b.host),
            port: Some(b.port),
            header: Some(b.header),
            methods: b.methods,
            paths: b.paths,
            projects,
            unassigned,
        });
    }
    rows.sort_by_cached_key(|r| escape_control_chars(&r.name, false));

    Ok(Listing {
        rows,
        unretired_legacy,
    })
}

/// A key that no request can use, as far as `key ls` sees it without decrypting.
pub(crate) struct UnusableKey {
    pub name: String,
    pub why: &'static str,
    /// What the owner does about it, as a sentence.
    pub fix: String,
}

/// Those of `names` that no request can use. `project` is the folder that `key add` names where it
/// can no longer keep the key's projects. It asks for no lock that a start does not take already
/// or that `key ls` does not take. A key that cannot be looked at is left out: its route refuses
/// at the request, as before.
pub(crate) fn unusable_keys(
    paths: &SandyardPaths,
    names: &[&str],
    project: &Path,
) -> SandyardResult<Vec<UnusableKey>> {
    let (dir_path, Some(dir)) = open_existing_keys_dir(paths)? else {
        return Ok(Vec::new());
    };
    let _lock = lock_keys_dir(&dir, &dir_path)?;
    let plain = list_scoped_plain_in_pinned_store(paths, SecretScope::ApiKey).unwrap_or_default();
    let mut found = Vec::new();
    for &name in names {
        let (Ok(slot), Ok(readable), Ok(there)) = (
            read_key_slot_locked(&dir, &dir_path, name),
            secret_has_envelope_scoped(paths, SecretScope::ApiKey, name),
            secret_exists_scoped(paths, SecretScope::ApiKey, name),
        ) else {
            continue;
        };
        let pending = slot.has_pending;
        let why = if !readable {
            "its secret is missing"
        } else if pending {
            "its last update was interrupted"
        } else if plain.iter().any(|other| other == name) {
            "it is not encrypted: it was stored before this computer could encrypt keys"
        } else {
            continue;
        };
        let keeps_projects = slot.scoped.is_some() && there;
        let Some(stored) = slot.into_effective() else {
            continue;
        };
        // Before `key add` replaces a secret, it reads the old one, except after an interrupted
        // update. A file that cannot be read has to go first, and its projects with it.
        let remove_first = there && !readable && !pending;
        let folder = (!keeps_projects || remove_first).then_some(project);
        let add = crate::printed::key_add(&stored.binding, folder);
        let usual = if remove_first {
            format!("Run `{}`, then `{add}`", crate::printed::key_rm(name))
        } else {
            format!("Store it again, with the same key or a new one: `{add}`")
        };
        found.push(UnusableKey {
            name: name.to_owned(),
            why,
            fix: key_add_hint(name, usual),
        });
    }
    Ok(found)
}

fn run_key_ls_inner(paths: &SandyardPaths, stdout: &mut dyn Write) -> SandyardResult<()> {
    let mut remove_first = BTreeSet::new();
    let listing = collect_listing(paths, &mut remove_first)?;
    let written = write_listing(listing, &remove_first, stdout).and_then(|()| stdout.flush());
    match written {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| {
            Refusal::new(
                RefusalKind::OutputFailed,
                format!("Could not write the list of keys: {e}."),
            )
        }),
    }
}

fn write_listing(
    listing: Listing,
    remove_first: &BTreeSet<String>,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let Listing {
        rows,
        unretired_legacy,
    } = listing;
    if rows.is_empty() {
        return writeln!(stdout, "No keys.");
    }

    // A key stored by an older version can still be listed and removed even when
    // `key add` can no longer take its name. Give one way forward for such a key.
    let replace: BTreeSet<_> = rows
        .iter()
        .filter(|row| row.host.is_some() && validate_new_key_name(&row.name).is_err())
        .map(|row| row.name.as_str())
        .collect();
    // `key grant` is refused while the update is interrupted and when the secret is gone, and it
    // does not help a key that is not encrypted.
    let unassigned: Vec<(&str, &'static str)> = rows
        .iter()
        .filter(|row| row.unassigned && !replace.contains(row.name.as_str()))
        .map(|row| (row.name.as_str(), row.state))
        .collect();
    // One without a project is named with the keys without a project, with a command for both.
    let not_encrypted: Vec<&str> = rows
        .iter()
        .filter(|row| {
            row.state == "not-encrypted" && !row.unassigned && !replace.contains(row.name.as_str())
        })
        .map(|row| row.name.as_str())
        .collect();
    let rows: Vec<_> = rows.iter().map(KeyRow::cells).collect();
    let headers = [
        "NAME", "HOST", "PORT", "HEADER", "METHODS", "PATHS", "PROJECTS",
    ];
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut write_row = |cols: [&str; 7]| {
        let mut line = String::new();
        for (i, col) in cols.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(col);
            if i + 1 < cols.len() {
                line.push_str(&" ".repeat(widths[i] - col.len()));
            }
        }
        writeln!(stdout, "{line}")
    };

    write_row(headers)?;
    for row in &rows {
        write_row(row.each_ref().map(String::as_str))?;
    }
    writeln!(stdout, "Key values have not been checked.")?;

    for name in &replace {
        let safe = escape_control_chars(name, false);
        writeln!(
            stdout,
            "Key `{safe}` has a name that `sandyard key add` no longer takes. Before removing \
             it, make sure you have the key or a new one. Choose a new name and give all the \
             projects, methods and paths you want again:"
        )?;
        writeln!(stdout, "  sandyard key rm -- {safe}")?;
        writeln!(
            stdout,
            "  sandyard key add NEW_NAME --project FOLDER --host HOST --port PORT --header HEADER \
             --method METHOD --path PREFIX"
        )?;
    }

    for (raw_name, state) in unassigned {
        let safe = escape_control_chars(raw_name, false);
        if remove_first.contains(raw_name) {
            writeln!(
                stdout,
                "Key `{safe}` is unassigned and its secret file is empty or unusable. Have a \
                 replacement key ready and note the settings above. Remove the key first, then add \
                 it again."
            )?;
            writeln!(stdout, "  {}", crate::printed::key_rm(raw_name))?;
            writeln!(
                stdout,
                "  sandyard key add {safe} --project FOLDER --host HOST --header HEADER --path PREFIX --port PORT --method METHOD"
            )?;
            continue;
        }
        let refused = match state {
            "interrupted-update" => Some("its last update was interrupted"),
            "missing-secret" => Some("it has no secret"),
            // `key grant` would leave it as it is: only `key add` stores it encrypted.
            "not-encrypted" => Some("it was stored before this computer could encrypt keys"),
            _ => None,
        };
        if let Some(why) = refused {
            writeln!(
                stdout,
                "Key `{safe}` is unassigned and usable by no project, and {why}. Give it a secret \
                 and a project again, or remove the key:"
            )?;
            writeln!(
                stdout,
                "  sandyard key add {safe} --project FOLDER --host HOST --header HEADER --path PREFIX"
            )?;
        } else {
            writeln!(
                stdout,
                "Key `{safe}` is unassigned and usable by no project. Assign a project or remove the key:"
            )?;
            let grant = crate::printed::key_command("grant", raw_name, Some("FOLDER"));
            writeln!(stdout, "  {grant}")?;
        }
        writeln!(stdout, "  {}", crate::printed::key_rm(raw_name))?;
    }

    for raw_name in not_encrypted {
        let safe = escape_control_chars(raw_name, false);
        writeln!(
            stdout,
            "Key `{safe}` was stored before this computer could encrypt keys, and no yard gets it \
             as it is. Store it encrypted, with the same key or a new one:"
        )?;
        writeln!(
            stdout,
            "  sandyard key add {safe} --host HOST --header HEADER --path PREFIX"
        )?;
    }

    for raw_name in &unretired_legacy {
        if replace.contains(raw_name.as_str()) {
            continue;
        }
        let safe = escape_control_chars(raw_name, false);
        writeln!(
            stdout,
            "Key `{safe}` still has an unretired legacy record `keys/{safe}.json`. Finish retiring it with `{}` or `{}`, or remove the key with `{}`.",
            crate::printed::key_command("grant", raw_name, Some("FOLDER")),
            crate::printed::key_command("revoke", raw_name, Some("FOLDER")),
            crate::printed::key_rm(raw_name)
        )?;
    }

    Ok(())
}

/// A line of `key ls` for a name that has a secret or a pending marker, but no record.
fn row_without_record(name: &str, state: &'static str) -> KeyRow {
    KeyRow {
        name: name.into(),
        state,
        host: None,
        port: None,
        header: None,
        methods: vec![],
        paths: vec![],
        projects: None,
        unassigned: false,
    }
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

/// `keeps_its_projects` says whether `key add` without `--project` works again, see there.
fn interrupted_update_refusal(name: &str, keeps_its_projects: bool) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let remove = crate::printed::key_rm(name);
    let hint = if keeps_its_projects {
        format!(
            "Run `sandyard key add {safe_name} --host HOST --header HEADER --path PREFIX` again \
             (add `--project FOLDER` to grant another project), or remove it with `{remove}`."
        )
    } else {
        format!(
            "Run `sandyard key add {safe_name} --project FOLDER --host HOST --header HEADER --path PREFIX` \
             again, or remove it with `{remove}`."
        )
    };
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "Key `{safe_name}` was interrupted during an update and may not match its binding."
        ),
    )
    .with_hint(key_add_hint(name, hint))
}

fn unconfirmed_secret_refusal(name: &str, cause: &Refusal) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let hint = format!(
        "Run the same `sandyard key add` command again, or remove it with `{}`.",
        crate::printed::key_rm(name)
    );
    Refusal::new(
        cause.kind,
        format!(
            "Key `{safe_name}` was not updated ({}). The new secret may be stored already, so the \
             key is not used until the update finishes.",
            cause.message
        ),
    )
    .with_hint(key_add_hint(name, hint))
}

fn post_rename_interrupted_add_refusal(name: &str, cause: &Refusal) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let hint = format!(
        "Run `sandyard key add {safe_name} --host HOST --header HEADER --path PREFIX` again \
         (add `--project FOLDER` to grant another project), or remove it with `{}`.",
        crate::printed::key_rm(name)
    );
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "Updating key `{safe_name}` was interrupted after writing the new binding ({}). \
             The pending marker was kept so the key is not used until the update finishes.",
            cause.message
        ),
    )
    .with_hint(key_add_hint(name, hint))
}

fn add_in_effect_refusal(binding: &KeyBinding, cause: &Refusal) -> Refusal {
    let safe_name = escape_control_chars(&binding.name, false);
    Refusal::new(
        cause.kind,
        format!(
            "The update of key `{safe_name}` is in effect, bound to {}:{}. Only the last sync of its \
             folder failed: {}",
            escape_control_chars(&binding.host, false),
            binding.port,
            cause.message
        ),
    )
    .with_hint(
        "If the computer loses power now, `sandyard key ls` can show an interrupted update. Then run \
         the same `sandyard key add` command again.",
    )
}

/// What is left after a `key rm` that failed after it took the secret away.
#[derive(Clone, Copy)]
enum RemovalLeft {
    /// A record or the marker.
    Records,
    /// Nothing. What may not last is the removal of a record or of the marker.
    Nothing,
    /// Nothing but the secret was there. Its removal may not last.
    Secret,
}

/// For a `key rm` that failed after the secret was taken away.
fn removal_unfinished_refusal(name: &str, left: RemovalLeft, cause: &Refusal) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let remove = crate::printed::key_rm(name);
    let (state, hint) = match left {
        RemovalLeft::Records => (
            "can no longer be used: its secret is removed. Removing the rest did not finish",
            format!("Run `{remove}` again to finish."),
        ),
        RemovalLeft::Nothing | RemovalLeft::Secret => {
            let again = match left {
                RemovalLeft::Nothing => ", without its secret",
                _ => "",
            };
            (
                "is removed. Only the last sync of its folder failed",
                format!(
                    "Run `{remove}` once more: it makes the removal lasting, and it \
                     answers that no key was found. If the computer loses power before that, \
                     `sandyard key ls` can show `{safe_name}` again{again}."
                ),
            )
        }
    };
    Refusal::new(
        cause.kind,
        format!("Key `{safe_name}` {state}: {}", cause.message),
    )
    .with_hint(hint)
}

fn grant_change_already_applied_refusal(
    name: &str,
    change: GrantChange,
    folder: &Path,
    remaining: &[GrantedProject],
    cause: &Refusal,
) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let (noun, cmd) = match change {
        GrantChange::Grant => ("grant", "grant"),
        GrantChange::Revoke => ("revocation", "revoke"),
    };
    let repeat_hits_other = change == GrantChange::Revoke
        && (remaining.iter().any(|g| g.names_path(folder))
            || (!remaining.is_empty()
                && identify_project(folder)
                    .ok()
                    .is_some_and(|id| remaining.iter().any(|g| g.is_project(&id)))));
    Refusal::new(
        cause.kind,
        format!(
            "The project {noun} on key `{safe_name}` is already in effect, but post-update \
             sync or legacy cleanup did not finish: {}",
            cause.message
        ),
    )
    .with_hint(if repeat_hits_other {
        "Inspect `sandyard key ls`. Repeating the revocation could remove another project's grant for this folder.".to_owned()
    } else {
        format!(
            "Inspect `sandyard key ls` or run `{}` again to finish cleanup.",
            crate::printed::key_command(cmd, name, Some(&shell_name(folder.as_os_str().as_bytes())))
        )
    })
}

fn conflicting_records_refusal(name: &str, scoped: &KeyBinding, legacy: &KeyBinding) -> Refusal {
    let safe_name = escape_control_chars(name, false);
    let scoped_server = format!(
        "{}:{}",
        escape_control_chars(&scoped.host, false),
        scoped.port
    );
    let legacy_server = format!(
        "{}:{}",
        escape_control_chars(&legacy.host, false),
        legacy.port
    );
    Refusal::new(
        RefusalKind::MissingProtection,
        format!(
            "Key `{safe_name}` was interrupted or modified across versions: `keys/scoped/{safe_name}.json` \
             is bound to `{scoped_server}` while `keys/{safe_name}.json` is bound to `{legacy_server}`."
        ),
    )
    .with_hint(format!("Remove it with `{}`.", crate::printed::key_rm(name)))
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
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
) -> SandyardResult<SecretBytes> {
    read_key_from_stdin_with_prompt("Enter key value: ", interactive, stdin, stderr)
}

/// Reads a single-line visible-ASCII secret from `stdin`, hiding terminal echo and handling
/// backspace, Ctrl-D, and signal-safe echo restoration when `interactive` is true on a TTY.
pub(crate) fn read_key_from_stdin_with_prompt(
    prompt: &str,
    interactive: bool,
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
) -> SandyardResult<SecretBytes> {
    let echo_fd = if interactive && io::stdin().is_terminal() {
        Some(libc::STDIN_FILENO)
    } else {
        None
    };
    read_key_from_stdin_on_fd(prompt, interactive, echo_fd, stdin, stderr)
}

fn read_key_from_stdin_on_fd(
    prompt: &str,
    interactive: bool,
    echo_fd: Option<RawFd>,
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
) -> SandyardResult<SecretBytes> {
    let mut raw = Vec::with_capacity(MAX_SECRET_BYTES + 1);
    let res = if interactive {
        // When standard input is a terminal, fail closed if terminal echo/canonical mode cannot be
        // disabled, and keep non-canonical mode active so keys longer than 4,095 bytes are read
        // whole rather than silently truncated by the kernel line discipline.
        let echo_guard = match echo_fd {
            Some(fd) => Some(EchoGuard::disable_on_fd(fd)?),
            None => None,
        };
        let bracketed = echo_guard.is_some() && io::stderr().is_terminal();
        if bracketed {
            let _ = write!(stderr, "\x1b[?2004h");
        }
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
        let res = read_bounded_line(stdin, &mut raw, echo_fd, true);
        if bracketed {
            let _ = write!(stderr, "\x1b[?2004l");
        }
        drop(echo_guard);
        if echo_fd.is_some() {
            let _ = writeln!(stderr);
            let _ = stderr.flush();
        }
        res
    } else {
        read_bounded_line(stdin, &mut raw, None, false)
    };
    if let Err(e) = res {
        zero_bytes(&mut raw);
        return Err(e);
    }

    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "No key was read from standard input.",
        ));
    }
    // Blanks and line ends around a key are no part of it: a space that was copied with it, or the
    // end of the line. They are cut off. The key goes into a buffer of its own, and the one that
    // was read is overwritten.
    let is_blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let first = raw.iter().position(|b| !is_blank(b));
    let last = raw.iter().rposition(|b| !is_blank(b));
    let mut key = match (first, last) {
        (Some(first), Some(last)) => raw[first..=last].to_vec(),
        _ => Vec::new(),
    };
    zero_bytes(&mut raw);
    // No refusal below says anything of the key itself.
    let refusal = if key.is_empty() {
        Refusal::new(RefusalKind::InvalidRules, "A key cannot be blank.")
    } else if key.len() > MAX_SECRET_BYTES {
        Refusal::new(
            RefusalKind::InvalidRules,
            format!("Key exceeds the {MAX_SECRET_BYTES}-byte limit."),
        )
    } else if key.iter().any(|&b| b < 0x20 || b == 0x7f) {
        Refusal::new(
            RefusalKind::InvalidRules,
            "A key cannot contain line breaks, NUL bytes, or control characters.",
        )
    } else if !is_sendable_key(&key) {
        Refusal::new(
            RefusalKind::InvalidRules,
            "A key cannot have a space or a character outside ASCII inside it: a key route could \
             never send such a key. Nothing was stored.",
        )
        .with_hint(
            "Give the key alone, with no word before it and nothing after it. Blanks and line \
             ends around it are cut off.",
        )
    } else {
        return Ok(SecretBytes::new(key));
    };
    zero_bytes(&mut key);
    Err(refusal)
}

/// Whether a key route can send these bytes as the value of a header: visible ASCII, without a
/// blank. `key add` stores no other key, and a route sends no other.
pub(crate) fn is_sendable_key(key: &[u8]) -> bool {
    !key.is_empty() && key.iter().all(|b| (0x21..=0x7e).contains(b))
}

// Enter and a pasted newline can look alike. Drain until a second of quiet
// after an ending or cancellation. Never wait indefinitely for a paste marker.
fn read_bounded_line(
    stdin: &mut dyn Read,
    out: &mut Vec<u8>,
    terminal: Option<RawFd>,
    interactive: bool,
) -> SandyardResult<()> {
    const QUIET: Duration = Duration::from_secs(1);
    const PASTE_IDLE: Duration = Duration::from_secs(3);
    const PROMPT_IDLE: Duration = Duration::from_secs(60);

    let mut only_spaces = false;
    let mut extra_padding = 0usize;
    let mut pasted = false;
    let mut matched = 0;
    let mut ended = false;
    let mut after_cr = false;
    let mut multiline = false;
    let mut overflow = false;
    let mut last_input = Instant::now();
    let mut cancelled_at = None;
    let cancelled = || {
        Refusal::new(
            RefusalKind::InvalidCommand,
            "Key input cancelled. Nothing was stored.",
        )
    };
    let failed = |e| {
        Refusal::new(
            RefusalKind::OutputFailed,
            format!("Could not read key from standard input: {e}"),
        )
    };
    let mut buf = [0u8; 1024];
    loop {
        if let Some(fd) = terminal {
            if cancelled_at.is_none() && CANCEL_KEY.load(Ordering::Relaxed) {
                last_input = Instant::now();
                cancelled_at = Some(last_input);
            }
            // Even a continuous stream of input or signals cannot hold a
            // cancelled reader open. Drop flushes any remaining queued bytes.
            if cancelled_at.is_some_and(|at| at.elapsed() >= PASTE_IDLE) {
                return Err(cancelled());
            }
            let unfinished = pasted || matched != 0;
            let complete = ended && !unfinished && cancelled_at.is_none();
            let idle_limit = if complete || cancelled_at.is_some() {
                QUIET
            } else if unfinished {
                PASTE_IDLE
            } else {
                PROMPT_IDLE
            };
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one writable descriptor record for the duration of poll.
            match unsafe { libc::poll(&raw mut poll, 1, 100) } {
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(failed(e));
                }
                0 if last_input.elapsed() < idle_limit => continue,
                0 if complete => break,
                0 => return Err(cancelled()),
                _ if poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 => return Err(cancelled()),
                _ => (),
            }
        }
        let n = match stdin.read(&mut buf) {
            Ok(0) if terminal.is_some() => return Err(cancelled()),
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(failed(e)),
        };
        last_input = Instant::now();
        for &ch in &buf[..n] {
            if terminal.is_some() {
                if cancelled_at.is_some() {
                    break;
                }
                let delimiter = if pasted { b"\x1b[201~" } else { b"\x1b[200~" };
                if ch == delimiter[matched] {
                    matched += 1;
                    if matched == delimiter.len() {
                        matched = 0;
                        pasted = !pasted;
                    }
                    continue;
                }
                // Ctrl-C cancels. Ctrl-Z and Ctrl-\ invalidate the whole key,
                // just like a broken paste marker or Ctrl-D within a paste.
                if matched != 0 || matches!(ch, 3 | 26 | 28) || (pasted && ch == 4) {
                    // From here on drain bytes without looking for a closer.
                    cancelled_at = Some(last_input);
                    break;
                }
            }
            let padding =
                matches!(ch, b' ' | b'\t') || (!interactive && matches!(ch, b'\n' | b'\r'));
            if ended {
                if !(after_cr && ch == b'\n') {
                    multiline = true;
                }
                after_cr = false;
            } else if interactive && (ch == b'\n' || matches!(ch, b'\r' | 4)) {
                ended = true;
                after_cr = ch == b'\r';
            } else if overflow {
                // Never return at the size limit. The rest may still be in flight.
            } else if terminal.is_some() && !pasted && matches!(ch, 0x7f | 0x08) {
                if extra_padding > 0 {
                    extra_padding -= 1;
                } else if let Some(last) = out.last_mut() {
                    zero_bytes(std::slice::from_mut(last));
                    out.pop();
                }
            } else if out.is_empty() && padding {
                only_spaces |= matches!(ch, b' ' | b'\t');
            } else if out.len() == MAX_SECRET_BYTES && padding {
                // Do not grow the buffer for blanks discarded at the end.
                extra_padding = extra_padding.saturating_add(1);
            } else if out.len() == MAX_SECRET_BYTES {
                overflow = true;
            } else {
                out.push(ch);
            }
        }
        zero_bytes(&mut buf[..n]);
        if terminal.is_none() && (ended || overflow) {
            break;
        }
    }
    if terminal.is_some() && CANCEL_KEY.load(Ordering::Relaxed) {
        return Err(cancelled());
    }
    if overflow {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("Key exceeds the {MAX_SECRET_BYTES}-byte limit."),
        ));
    }
    if out.is_empty() && only_spaces {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "A key cannot be blank.",
        ));
    }
    if multiline {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "The key had more than one line. Nothing was stored.",
        ));
    }
    Ok(())
}

// Let the foreground reader drain input and restore the terminal on cancellation.
// A signal handler must never return control to a shell in the middle of a paste.
static CANCEL_KEY: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel_key(_: libc::c_int) {
    CANCEL_KEY.store(true, Ordering::Relaxed);
}

struct EchoGuard {
    fd: RawFd,
    orig: libc::termios,
    saved_signals: [(libc::c_int, Option<libc::sigaction>); 5],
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

        CANCEL_KEY.store(false, Ordering::Relaxed);
        let mut saved_signals = [
            (libc::SIGINT, None),
            (libc::SIGTERM, None),
            (libc::SIGHUP, None),
            (libc::SIGTSTP, None),
            (libc::SIGQUIT, None),
        ];
        for (sig, prev_slot) in &mut saved_signals {
            // SAFETY: valid actions and mask. The handler only sets an atomic flag.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = cancel_key as *const () as usize;
                libc::sigemptyset(&raw mut sa.sa_mask);
                let mut prev: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(*sig, &raw const sa, &raw mut prev) != 0 {
                    let err = io::Error::last_os_error();
                    restore_signal_handlers(&saved_signals);
                    return Err(error(err));
                }
                *prev_slot = Some(prev);
            }
        }

        let mut hidden = orig;
        // Disable ECHO so secrets are never shown, and disable ICANON so keys > 4,095 bytes are
        // read whole instead of being silently truncated by the kernel line discipline.
        // Read signal keys as bytes. Otherwise the terminal signals the whole
        // foreground group and can stop a wrapper before we drain the paste.
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        hidden.c_iflag &= !(libc::IXON | libc::IGNCR | libc::INLCR | libc::ICRNL);
        // Bound read itself if the input reported by poll disappears.
        hidden.c_cc[libc::VMIN] = 0;
        hidden.c_cc[libc::VTIME] = 1;

        // SAFETY: `hidden` is a valid `termios` derived from `orig` on `fd`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const hidden) } != 0 {
            let err = io::Error::last_os_error();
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

fn restore_signal_handlers(saved: &[(libc::c_int, Option<libc::sigaction>)]) {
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
        // SAFETY: orig came from this still-open terminal. Discard any final queued bytes.
        while unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &raw const self.orig) } != 0 {
            if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                break;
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

/// Older scratch names for e.g. `pending` are indistinguishable from the real markers of
/// `pending.tmp` and `json.tmp`. Never clean those up on behalf of another key. A key name
/// cannot begin with a dot, so a second leading dot keeps the two kinds apart.
fn key_temp_name(file: &str) -> String {
    let mut temp = format!(".{file}.tmp");
    if temp.starts_with(PENDING_PREFIX) {
        temp.insert(0, '.');
    }
    temp
}

fn pending_marker_name(name: &str) -> String {
    format!("{PENDING_PREFIX}{name}")
}

fn lock_keys_dir(dir: &File, dir_path: &Path) -> SandyardResult<File> {
    lock_keys_dir_within(dir, dir_path, false, Duration::from_secs(10))
}

/// Takes the lock of the folder of key bindings, exclusive or shared: it tries at least once,
/// waits for `wait` at most, and then refuses with [`RefusalKind::YardBusy`].
fn lock_keys_dir_within(
    dir: &File,
    dir_path: &Path,
    shared: bool,
    wait: Duration,
) -> SandyardResult<File> {
    private(dir).map_err(at(dir_path))?;
    let lock_file = File::open(pinned(dir))
        .map_err(error)
        .map_err(at(dir_path))?;
    let deadline = Instant::now() + wait;
    loop {
        let tried = if shared {
            lock_file.try_lock_shared()
        } else {
            lock_file.try_lock()
        };
        match tried {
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
        // It stays until the new one takes its place, so that a stop in between leaves one.
    }
    let temp_name = key_temp_name(&format!("{name}.pending"));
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

enum PublishStep {
    Clean,
    RenamedSyncFailed(Refusal),
}

fn sync_dir_fd(dir: &File, dir_path: &Path) -> SandyardResult<()> {
    File::open(pinned(dir))
        .and_then(|opened| opened.sync_all())
        .map_err(error)
        .map_err(at(dir_path))
}

#[cfg(any(test, debug_assertions))]
fn injected_stop_refusal(detail: &str) -> Refusal {
    Refusal::new(
        RefusalKind::InternalError,
        format!("injected stop: {detail}"),
    )
}

fn open_existing_scoped_dir(
    dir: &File,
    dir_path: &Path,
) -> SandyardResult<(PathBuf, Option<File>)> {
    let scoped_path = dir_path.join(SCOPED_DIR_NAME);
    match child(dir, Path::new(SCOPED_DIR_NAME)) {
        Ok(scoped_fd) => {
            let m = scoped_fd
                .metadata()
                .map_err(error)
                .map_err(at(&scoped_path))?;
            owned(&m).map_err(at(&scoped_path))?;
            if !m.is_dir() {
                return Err(at(&scoped_path)(refuse("expected directory")));
            }
            private(&scoped_fd).map_err(at(&scoped_path))?;
            Ok((scoped_path, Some(scoped_fd)))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok((scoped_path, None)),
        Err(e) => Err(at(&scoped_path)(error(e))),
    }
}

fn ensure_scoped_dir(dir: &File, dir_path: &Path) -> SandyardResult<(PathBuf, File)> {
    if let (scoped_path, Some(scoped_fd)) = open_existing_scoped_dir(dir, dir_path)? {
        return Ok((scoped_path, scoped_fd));
    }
    let scoped_path = dir_path.join(SCOPED_DIR_NAME);
    mkdir(dir, Path::new(SCOPED_DIR_NAME))
        .map_err(error)
        .map_err(at(&scoped_path))?;
    sync_dir_fd(dir, dir_path)?;
    let (scoped_path, Some(scoped_fd)) = open_existing_scoped_dir(dir, dir_path)? else {
        return Err(at(&scoped_path)(refuse(
            "scoped key bindings directory was not created",
        )));
    };
    Ok((scoped_path, scoped_fd))
}

fn retire_legacy_binding(
    dir: &File,
    dir_path: &Path,
    name: &str,
    fault: Option<KeyFault>,
) -> SandyardResult<()> {
    #[cfg(not(any(test, debug_assertions)))]
    let _ = fault;

    let file_name = format!("{name}.json");
    let file_path = dir_path.join(&file_name);
    let Some(entry) = optional(dir, &file_name).map_err(at(&file_path))? else {
        return Ok(());
    };
    let m = entry.metadata().map_err(error).map_err(at(&file_path))?;
    owned(&m).map_err(at(&file_path))?;
    if !m.is_file() {
        return Err(at(&file_path)(refuse("expected regular key binding file")));
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::FailLegacyUnlinkAfterRename) {
        return Err(at(&file_path)(error(io::Error::from_raw_os_error(
            libc::EIO,
        ))));
    }

    fs::remove_file(pinned(dir).join(&file_name))
        .map_err(error)
        .map_err(at(&file_path))?;

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterLegacyRetire) {
        return Err(injected_stop_refusal(
            "stopped after unlinking legacy binding before directory sync",
        ));
    }

    sync_dir_fd(dir, dir_path)
}

/// The bytes of a scoped record, checked before anything is written: a record that is too large
/// could be stored, but never read again, and one without `projects` is refused when it is read.
fn scoped_record_bytes(stored: &StoredKey) -> SandyardResult<Vec<u8>> {
    let name = escape_control_chars(&stored.binding.name, false);
    if stored.projects.is_none() {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!("The record of key `{name}` would have no projects. Nothing was changed."),
        ));
    }
    let bytes = serde_json::to_vec_pretty(stored)
        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
    if bytes.len() as u64 > MAX_BINDING_FILE_BYTES {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "The record of key `{name}` would be larger than {} KiB. Nothing was changed.",
                MAX_BINDING_FILE_BYTES / 1024
            ),
        )
        .with_hint(format!(
            "Take a project away first with `{}`. `sandyard key ls` shows them.",
            crate::printed::key_command("revoke", &stored.binding.name, Some("FOLDER"))
        )));
    }
    Ok(bytes)
}

fn write_json_bytes_atomic(
    dir: &File,
    dir_path: &Path,
    file_name: &str,
    bytes: &[u8],
    fault: Option<KeyFault>,
) -> SandyardResult<PublishStep> {
    #[cfg(not(any(test, debug_assertions)))]
    let _ = fault;

    private(dir).map_err(at(dir_path))?;

    let file_path = dir_path.join(file_name);
    if let Some(existing) = optional(dir, file_name).map_err(at(&file_path))? {
        let m = existing.metadata().map_err(error).map_err(at(&file_path))?;
        owned(&m).map_err(at(&file_path))?;
        if !m.is_file() {
            return Err(at(&file_path)(refuse("destination is not a regular file")));
        }
    }

    let temp_name = key_temp_name(file_name);
    remove_leftover(dir, dir_path, &temp_name)?;

    let temp_pinned = pinned(dir).join(&temp_name);
    let dest_pinned = pinned(dir).join(file_name);

    let stage = || -> io::Result<()> {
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
        f.write_all(bytes)?;
        f.sync_all()
    };

    if let Err(e) = stage() {
        let _ = fs::remove_file(&temp_pinned);
        return Err(Refusal::new(
            RefusalKind::InternalError,
            format!("{file_path:?} is unchanged: {e}"),
        ));
    }

    #[cfg(any(test, debug_assertions))]
    if fault == Some(KeyFault::AfterStagingWrite) {
        return Err(injected_stop_refusal(
            "stopped after syncing staging binding before rename",
        ));
    }

    if let Err(e) = fs::rename(&temp_pinned, &dest_pinned) {
        let _ = fs::remove_file(&temp_pinned);
        return Err(Refusal::new(
            RefusalKind::InternalError,
            format!("{file_path:?} is unchanged: {e}"),
        ));
    }

    match sync_dir_fd(dir, dir_path) {
        Ok(()) => Ok(PublishStep::Clean),
        Err(sync_err) => Ok(PublishStep::RenamedSyncFailed(sync_err)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyBindingWire {
    name: String,
    host: String,
    port: u16,
    header: String,
    methods: Vec<String>,
    paths: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedBindingWire {
    name: String,
    host: String,
    port: u16,
    header: String,
    methods: Vec<String>,
    paths: Vec<String>,
    projects: Vec<GrantedProject>,
}

fn read_bounded_binding_bytes(entry: &File, file_path: &Path) -> SandyardResult<Vec<u8>> {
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
    Ok(raw)
}

fn parse_and_validate_legacy_binding(
    entry: &File,
    file_path: &Path,
    expected_name: &str,
) -> SandyardResult<StoredKey> {
    let raw = read_bounded_binding_bytes(entry, file_path)?;
    // Legacy `keys/<name>.json` files must never carry `projects` or unknown fields.
    let wire: LegacyBindingWire = serde_json::from_slice(&raw)
        .map_err(refuse)
        .map_err(at(file_path))?;
    if wire.name != expected_name {
        return Err(at(file_path)(refuse(
            "key binding name does not match its file name",
        )));
    }
    let stored = StoredKey {
        binding: KeyBinding {
            name: wire.name,
            host: wire.host,
            port: wire.port,
            header: wire.header,
            methods: wire.methods,
            paths: wire.paths,
        },
        projects: None,
    };
    validate_stored_key(&stored)
}

fn parse_and_validate_scoped_binding(
    entry: &File,
    file_path: &Path,
    expected_name: &str,
) -> SandyardResult<StoredKey> {
    let raw = read_bounded_binding_bytes(entry, file_path)?;
    // Decode once through a strict non-flattened wire struct (`projects: Vec<GrantedProject>` with
    // `deny_unknown_fields`), refusing missing or `null` `projects`, unknown fields, and duplicate
    // JSON keys with `InvalidRules`.
    let wire: ScopedBindingWire = serde_json::from_slice(&raw)
        .map_err(|e| {
            Refusal::new(
                RefusalKind::InvalidRules,
                format!("Invalid scoped key binding JSON: {e}"),
            )
        })
        .map_err(at(file_path))?;
    if wire.name != expected_name {
        return Err(at(file_path)(refuse(
            "key binding name does not match its file name",
        )));
    }
    validate_stored_key(&StoredKey {
        binding: KeyBinding {
            name: wire.name,
            host: wire.host,
            port: wire.port,
            header: wire.header,
            methods: wire.methods,
            paths: wire.paths,
        },
        projects: Some(wire.projects),
    })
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

    #[test]
    fn dash_commands_in_key_refusals() {
        use crate::printed::check_dash_commands;
        let name = "-demo";
        let folder = Path::new("FOLDER");
        let cause = refuse("planted");
        let binding = KeyBinding {
            name: name.into(),
            host: "api.example".into(),
            port: 443,
            header: "Authorization".into(),
            methods: vec![],
            paths: vec!["/api".into()],
        };
        let check = |refusal: Refusal, n| check_dash_commands(&refusal.hint.unwrap(), n);
        check(validate_new_key_name(name).unwrap_err(), 1);
        check(unassigned_key_refusal(name), 3);
        check(missing_grant_refusal(name), 1);
        for keeps in [true, false] {
            check(interrupted_update_refusal(name, keeps), 2);
        }
        check(unconfirmed_secret_refusal(name, &cause), 2);
        check(post_rename_interrupted_add_refusal(name, &cause), 2);
        for left in [
            RemovalLeft::Secret,
            RemovalLeft::Records,
            RemovalLeft::Nothing,
        ] {
            check(removal_unfinished_refusal(name, left, &cause), 1);
        }
        for change in [GrantChange::Grant, GrantChange::Revoke] {
            check(
                grant_change_already_applied_refusal(name, change, folder, &[], &cause),
                1,
            );
        }
        check(conflicting_records_refusal(name, &binding, &binding), 1);
        let mut stored = StoredKey {
            binding,
            projects: Some(vec![]),
        };
        stored.binding.paths = vec!["a".repeat(MAX_BINDING_FILE_BYTES as usize)];
        check(scoped_record_bytes(&stored).unwrap_err(), 1);
    }

    #[test]
    fn generated_key_names_and_headers_survive_binding_json() {
        use crate::generated::{Inputs, refused};
        use crate::types::RefusalKind::InvalidRules;

        let mut inputs = Inputs::new();
        for _ in 0..256 {
            let n = inputs.number();
            let name = format!("sample{}{}", inputs.pick(&['.', '-', '_']), n);
            let host = format!("api{n}.example.com");
            let header = format!("X-Demo-{n}");
            let path = format!("/v1/items/{n}");
            let raw = KeyBinding {
                name: name.clone(),
                host: format!("{}.", host.to_ascii_uppercase()),
                port: inputs.pick(&[443, 8443, 65535]),
                header: header.clone(),
                methods: vec!["post".into(), "POST".into()],
                paths: vec![path.clone(), path.clone()],
            };
            inputs.case(&raw);
            validate_new_key_name(&name).unwrap();
            let binding = validate_key_binding(&raw).unwrap();
            assert_eq!(binding.name, name);
            assert_eq!(binding.host, host);
            assert_eq!(binding.port, raw.port);
            assert_eq!(binding.header, header);
            assert_eq!(binding.methods, ["POST"]);
            assert_eq!(binding.paths, [path]);
            let wire = serde_json::to_vec(&binding).unwrap();
            let read: KeyBinding = serde_json::from_slice(&wire).unwrap();
            assert_eq!(read, binding);
            assert_eq!(validate_key_binding(&read).unwrap(), binding);

            let wrong = format!("-{name}");
            inputs.case(&wrong);
            validate_key_name(&wrong).unwrap();
            refused(
                validate_new_key_name(&wrong).unwrap_err(),
                InvalidRules,
                "dash",
            );
            let invalid = format!("{header}{}", inputs.pick(&[' ', ':', '*', '\n', '界']));
            inputs.case(&invalid);
            refused(
                validate_header_name(&invalid).unwrap_err(),
                InvalidRules,
                "invalid characters",
            );
            let reserved = format!(
                "{}-{n}",
                inputs.pick(&["PrOxY", "CONTENT", "sec", "X-Forwarded"])
            );
            inputs.case(&reserved);
            refused(
                validate_header_name(&reserved).unwrap_err(),
                InvalidRules,
                "cannot carry",
            );
            let local = format!("api{n}.internal");
            inputs.case(&local);
            refused(
                validate_key_host(&local, 443).unwrap_err(),
                InvalidRules,
                "Reserved or local host",
            );

            let byte = inputs.pick(b"abcDEF012-_~");
            let encoded = format!("/v1/%{byte:02x}{n}");
            inputs.case(&encoded);
            assert_eq!(
                decode_strict_ascii_path_once(&encoded).unwrap(),
                format!("/v1/{}{n}", char::from(byte))
            );
            refused(
                validate_path_prefix(&encoded).unwrap_err(),
                InvalidRules,
                "disallowed characters",
            );
            let broken = format!("/v1/{n}/{}", inputs.pick(&["%", "%0", "%zz"]));
            inputs.case(&broken);
            refused(
                decode_strict_ascii_path_once(&broken).unwrap_err(),
                InvalidRules,
                "ambiguous percent-encoding",
            );
        }
        for len in [1, 120] {
            inputs.case(("name", len));
            validate_key_name(&"k".repeat(len)).unwrap();
        }
        inputs.case(("name", 121));
        refused(
            validate_key_name(&"k".repeat(121)).unwrap_err(),
            InvalidRules,
            "at most 120",
        );
        for len in [0, 1, 128, 129] {
            inputs.case(("header", len));
            let parsed = validate_header_name(&"X".repeat(len));
            match len {
                0 | 129 => refused(parsed.unwrap_err(), InvalidRules, "Header name must be"),
                _ => parsed.unwrap(),
            }
        }
    }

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
    fn a_scoped_record_is_written_only_with_its_projects() {
        let project = GrantedProject {
            id: "0".repeat(64),
            folder: PathBuf::from("/nowhere/project"),
            worktrees: Vec::new(),
        };
        let stored = StoredKey {
            binding: sample_binding(),
            projects: Some(vec![project]),
        };
        let back: StoredKey =
            serde_json::from_slice(&scoped_record_bytes(&stored).unwrap()).unwrap();
        assert_eq!(back.projects, stored.projects);

        let without = StoredKey {
            binding: stored.binding,
            projects: None,
        };
        let refusal = scoped_record_bytes(&without).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidRules);
        assert_eq!(
            refusal.message,
            "The record of key `model` would have no projects. Nothing was changed."
        );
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
    fn key_size_is_measured_after_removing_padding() {
        let expected = vec![b'K'; MAX_SECRET_BYTES];
        for interactive in [false, true] {
            let read = |input: &[u8]| {
                read_key_from_stdin_on_fd(
                    "",
                    interactive,
                    None,
                    &mut io::Cursor::new(input),
                    &mut Vec::new(),
                )
            };
            for padding in [b"  \n".as_slice(), b" \t \r\n"] {
                let input = [expected.as_slice(), padding].concat();
                assert_eq!(read(&input).unwrap().as_bytes(), expected);
            }
            let over = [expected.as_slice(), b"K  \n"].concat();
            let err = read(&over).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules);
            assert!(err.message.contains("exceeds"));
        }
    }

    #[test]
    fn echo_guard_fails_closed_on_non_tty_fd() {
        let (r, w) = io::pipe().unwrap();
        use std::os::fd::AsRawFd;
        let err = EchoGuard::disable_on_fd(r.as_raw_fd()).err().unwrap();
        assert_eq!(err.kind, RefusalKind::InternalError);

        let mut stderr = Vec::new();
        let mut input = io::Cursor::new(b"should-never-be-read\n".to_vec());
        let call_site_err = read_key_from_stdin_on_fd(
            "Enter key value: ",
            true,
            Some(r.as_raw_fd()),
            &mut input,
            &mut stderr,
        )
        .unwrap_err();
        assert_eq!(call_site_err.kind, RefusalKind::InternalError);
        assert_eq!(input.position(), 0);
        drop(w);
    }

    #[test]
    fn listing_during_the_first_add_sees_the_whole_binding() {
        let (tmp, paths) = test_paths();
        let project = crate::handover::fixtures::TrapProject::harmless(tmp.path());
        let list = || crate::json_commands::key_data(&paths).unwrap()["keys"].clone();
        assert_eq!(list(), serde_json::json!([]));
        assert!(!keys_dir_path(&paths).unwrap().exists());

        let other = paths.clone();
        let folder = project.owner.clone();
        AFTER_MISSING_KEYS_DIR.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                run_key_add_scoped_with(
                    &other,
                    &sample_binding(),
                    &[folder],
                    false,
                    &mut &b"fixture-key\n"[..],
                    &mut Vec::new(),
                    &mut Vec::new(),
                    Some(Path::new("/nonexistent/systemd-creds")),
                    None,
                )
                .unwrap();
            }));
        });
        let during = list();
        let after = list();
        assert_eq!(after[0]["state"], "ready");
        assert_eq!(after[0]["host"], "api.example.com");
        assert_eq!(
            after[0]["projects"][0]["folder"],
            project.owner.to_str().unwrap()
        );
        assert_eq!(during, after);
    }

    #[test]
    fn listing_never_reads_the_secret() {
        let (_tmp, paths) = test_paths();
        let bin = Path::new("/nonexistent/systemd-creds");
        let marker = b"fixture-alpha-789-fixture-omega";
        run_key_add_with(
            &paths,
            &sample_binding(),
            false,
            &mut &marker[..],
            &mut Vec::new(),
            &mut Vec::new(),
            Some(bin),
        )
        .unwrap();
        KEY_READS.set(0);
        assert_eq!(
            read_key_secret(&paths, "model", Some(bin))
                .unwrap()
                .as_bytes(),
            marker
        );
        assert_eq!(KEY_READS.get(), 1);
        let data = crate::json_commands::key_data(&paths).unwrap();
        assert_eq!(KEY_READS.get(), 1);
        let line = crate::json::to_line(&serde_json::json!({"data":data,"error":null})).unwrap();
        assert_eq!(line, include_str!("../docs/schema/keys.golden.json"));
        assert!(!line.contains("fixture-alpha") && !line.contains("fixture-omega"));
    }

    #[test]
    fn binding_store_roundtrip_and_ls_rm_work_without_exposing_secrets() {
        let (_tmp, paths) = test_paths();
        let (dir_path, dir) = ensure_keys_dir(&paths).unwrap();
        let binding = validate_key_binding(&sample_binding()).unwrap();
        let bytes = serde_json::to_vec_pretty(&binding).unwrap();
        assert!(matches!(
            write_json_bytes_atomic(&dir, &dir_path, "model.json", &bytes, None).unwrap(),
            PublishStep::Clean
        ));

        let mut ls_out = Vec::new();
        run_key_ls_with(&paths, &mut ls_out).unwrap();
        let ls_text = String::from_utf8(ls_out).unwrap();
        assert!(ls_text.contains("model"));
        assert!(ls_text.contains("api.example.com"));
        assert!(ls_text.contains("x-api-key"));
        assert!(ls_text.contains("/v1/messages"));
        assert!(ls_text.contains("unassigned"));
        // Without a secret `key grant` is refused, so the hint names `key add` with a project.
        assert!(ls_text.contains("sandyard key add model --project FOLDER"));
        assert!(!ls_text.contains("sandyard key grant model"));
        assert!(ls_text.contains("sandyard key rm model"));

        assert_eq!(
            load_stored_key(&paths, "model").unwrap(),
            StoredKey {
                binding: binding.clone(),
                projects: None,
            }
        );

        let mut rm_out = Vec::new();
        run_key_rm_with(&paths, "model", &mut rm_out).unwrap();
        let removed = String::from_utf8(rm_out).unwrap();
        for words in [
            "Removed key `model`",
            "old choices are gone",
            "sandyard key add model",
            "--project",
            "--host",
            "--port",
            "--header",
            "--method",
            "--path",
            "Without `--method`, every supported HTTP method is allowed.",
        ] {
            assert!(removed.contains(words), "missing {words:?} in {removed}");
        }
        assert!(list_key_bindings(&paths).unwrap().is_empty());
    }

    #[test]
    fn validate_stored_key_preserves_scope_across_binding_reconstruction() {
        let mut raw_binding = sample_binding();
        raw_binding.host = "API.Example.COM.".to_owned();
        raw_binding.methods = vec!["post".to_owned(), "GET".to_owned(), "POST".to_owned()];
        raw_binding.paths = vec!["/v1/b".to_owned(), "/v1/a".to_owned(), "/v1/b".to_owned()];

        let legacy = StoredKey {
            binding: raw_binding.clone(),
            projects: None,
        };
        let norm_legacy = validate_stored_key(&legacy).unwrap();
        assert_eq!(norm_legacy.binding.host, "api.example.com");
        assert_eq!(norm_legacy.binding.methods, vec!["GET", "POST"]);
        assert_eq!(norm_legacy.binding.paths, vec!["/v1/a", "/v1/b"]);
        assert_eq!(norm_legacy.projects, None);

        let empty_scoped = StoredKey {
            binding: raw_binding.clone(),
            projects: Some(Vec::new()),
        };
        let norm_empty = validate_stored_key(&empty_scoped).unwrap();
        assert_eq!(norm_empty.projects, Some(Vec::new()));

        let g_b = GrantedProject {
            id: "b".repeat(64),
            folder: PathBuf::from("/work/b"),
            worktrees: Vec::new(),
        };
        let g_a = GrantedProject {
            id: "a".repeat(64),
            folder: PathBuf::from("/work/a"),
            worktrees: Vec::new(),
        };
        let granted = StoredKey {
            binding: raw_binding,
            projects: Some(vec![g_b.clone(), g_a.clone(), g_b.clone()]),
        };
        let norm_granted = validate_stored_key(&granted).unwrap();
        assert_eq!(norm_granted.projects, Some(vec![g_a.clone(), g_b.clone()]));
        assert!(key_allows_project(&norm_granted, &g_a.id));
        assert!(!key_allows_project(&norm_empty, &g_a.id));
        assert!(!key_allows_project(&norm_legacy, &g_a.id));

        for bad_pid in [
            "",
            "*",
            "any",
            "all",
            "short",
            &"A".repeat(64),
            &"g".repeat(64),
        ] {
            let bad = StoredKey {
                binding: sample_binding(),
                projects: Some(vec![GrantedProject {
                    id: bad_pid.to_owned(),
                    folder: PathBuf::from("/work/bad"),
                    worktrees: Vec::new(),
                }]),
            };
            assert_eq!(
                validate_stored_key(&bad).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for invalid project id {bad_pid:?}"
            );
        }

        // Relative or uncleaned folders in stored JSON are refused too.
        for bad_folder in ["rel/path", "/work/a/../b", ""] {
            let bad = StoredKey {
                binding: sample_binding(),
                projects: Some(vec![GrantedProject {
                    id: "c".repeat(64),
                    folder: PathBuf::from(bad_folder),
                    worktrees: Vec::new(),
                }]),
            };
            assert_eq!(
                validate_stored_key(&bad).unwrap_err().kind,
                RefusalKind::InvalidRules,
                "expected refusal for folder {bad_folder:?}"
            );
        }
    }

    #[test]
    fn a_removal_before_the_first_key_holds_the_lock_through_the_lookup() {
        let (_tmp, paths) = test_paths();
        assert!(!keys_dir_path(&paths).unwrap().exists());
        let other = paths.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        AFTER_RM_LOOKUP.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                // The first add opens the folder here, between the lookup and the unlink.
                let (path, dir) = ensure_keys_dir(&other).unwrap();
                let result = lock_keys_dir_within(&dir, &path, false, Duration::ZERO);
                tx.send(result.err().map(|err| err.kind)).unwrap();
            }));
        });
        let err = run_key_rm_with(&paths, "model", &mut Vec::new()).unwrap_err();
        assert_eq!(err.message, missing_key_refusal("model").message);
        assert_eq!(rx.try_recv().unwrap(), Some(RefusalKind::YardBusy));

        // The same writer gets the lock after the removal has returned.
        let (path, dir) = ensure_keys_dir(&paths).unwrap();
        lock_keys_dir(&dir, &path).unwrap();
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

        // A second one that cannot be written leaves the first one in its place.
        fs::create_dir(&half_marker).unwrap();
        write_pending_marker(&dir, &dir_path, "model").unwrap_err();
        assert!(dir_path.join(pending_marker_name("model")).exists());
        fs::remove_dir(&half_marker).unwrap();
        write_pending_marker(&dir, &dir_path, "model").unwrap();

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
