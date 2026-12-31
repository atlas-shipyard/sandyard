//! Owner capture, validation, storage, and approval of `.sandyard.toml` project settings.
//!
//! Each operation opens the selected worktree root once, opens `.sandyard.toml` relative to it
//! without following symbolic links, verifies it is a regular file, and reads its bytes once.
//! All hashing, parsing, validation, display, diffing, storage, and returned settings use only
//! those captured bytes.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, BufRead, ErrorKind, IsTerminal, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toml::Table;

use crate::escape::escape_untrusted;
use crate::folders::{
    anchor, at, child, ensure_private_dir, error, mkdir, only_ours, owned, pinned, private, refuse,
    remove_child, trusted,
};
use crate::keys::list_key_bindings;
use crate::presets;
use crate::printed::in_project;
use crate::publish::MAX_PUBLISHED_LISTENERS;
use crate::rules::{
    GUARANTEE_OPTION_HINT, check_limits, is_guarantee_key, set_limit, unknown_guarantee_field,
    validate_listed_server,
};
use crate::run::check_variables;
use crate::types::{
    AllowedServer, GrantedProject, KeyBinding, PresetKind, ProjectIdentity, ProjectRules,
    ProjectSettings, PublishSpec, Refusal, RefusalKind, Rules, RunOverrides, RunRequest,
    SandyardPaths, SandyardResult, Timestamp,
};
use crate::yards::{
    identify_project, is_valid_grant_id, names, optional, refuse_own_place, regular,
};

/// File name of the optional per-project settings file at a worktree root.
pub const SETTINGS_FILE_NAME: &str = ".sandyard.toml";
/// The refusal of a settings file that is a link. A preview says it too.
pub(crate) const SETTINGS_LINK: &str =
    ".sandyard.toml must be a regular file, not a symbolic link.";

const STORE_SCHEMA_VERSION: u32 = 1;
const STORE_INDEX_FILE: &str = "index.json";
pub(crate) const PROJECT_CPU_MINIMUM: &str =
    "Set limits.cpus to at least 0.1 in .sandyard.toml, then run `sandyard approve`.";
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;
const MAX_INDEX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_MYERS_EDITS: usize = 2_000;
const DIFF_CONTEXT_LINES: usize = 2;
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Requested operation for `sandyard approve`.
pub enum Approval {
    File,
    Absent,
    List,
    Revoke(String),
    RevokeAll,
}

/// Validated project settings captured from a single read of `.sandyard.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedSettings {
    pub digest: String,
    pub settings: ProjectSettings,
}

/// What a start asks for: the command line, and for what it leaves open the approved settings of
/// the project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchInputs {
    pub preset: Option<PresetKind>,
    /// As for `-e`, `NAME=VALUE`: first the project's pairs, then those of the command line.
    pub env: Vec<String>,
    pub live: bool,
    pub publish: Vec<PublishSpec>,
    /// The project's own servers and limits. The limits of the command line are not among them.
    pub rules: ProjectRules,
    /// Which version of the settings was used. `None` without a settings file.
    pub settings_digest: Option<String>,
}

pub fn launch_inputs(request: &RunRequest, approved: Option<&ApprovedSettings>) -> LaunchInputs {
    let (
        settings_preset,
        servers,
        settings_env,
        limits,
        tmpfs_size_bytes,
        settings_live,
        settings_publish,
        settings_digest,
    ) = match approved {
        Some(approved) => {
            let ProjectSettings {
                preset,
                allowed_servers,
                env,
                limits,
                tmpfs_size_bytes,
                live,
                publish,
            } = &approved.settings;
            (
                *preset,
                allowed_servers.clone(),
                env.clone(),
                limits.clone(),
                *tmpfs_size_bytes,
                *live,
                publish.clone(),
                Some(approved.digest.clone()),
            )
        }
        None => (
            None,
            Vec::new(),
            Vec::new(),
            RunOverrides::default(),
            None,
            None,
            Vec::new(),
            None,
        ),
    };

    let preset = if let Some(preset) = request.preset {
        Some(preset)
    } else if !request.command.is_empty() {
        None
    } else {
        settings_preset
    };

    let mut env: Vec<String> = settings_env
        .iter()
        .filter(|(name, _)| {
            !request.env.iter().any(|entry| {
                entry
                    .split_once('=')
                    .map_or(entry.as_str(), |(given_name, _)| given_name)
                    .eq_ignore_ascii_case(name)
            })
        })
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    env.extend(request.env.iter().cloned());

    let live = if request.live {
        true
    } else if request.options.no_live {
        false
    } else {
        settings_live.unwrap_or(false)
    };

    let publish = if request.options.no_publish {
        Vec::new()
    } else if !request.options.publish.is_empty() {
        request.options.publish.clone()
    } else {
        settings_publish
    };

    LaunchInputs {
        preset,
        env,
        live,
        publish,
        rules: ProjectRules {
            servers,
            limits,
            tmpfs_size_bytes,
        },
        settings_digest,
    }
}

/// Returns the expected path of the private approval store directory outside all yards
/// (`~/.local/share/sandyard/approvals`).
pub fn approvals_dir_path(paths: &SandyardPaths) -> SandyardResult<PathBuf> {
    let base = paths
        .yards_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid Sandyard data directory"))?;
    Ok(base.join("approvals"))
}

/// Runs `sandyard approve` for the selected project (or the current working directory).
pub fn run_approve(
    paths: &SandyardPaths,
    project: Option<&Path>,
    action: Approval,
) -> SandyardResult<i32> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let stdin_tty = io::stdin().is_terminal();
    let mut io_ctx = PromptIo {
        interactive: stdin_tty && io::stdout().is_terminal(),
        flush_stdin: stdin_tty,
        stdin: &mut stdin,
        stdout: &mut stdout,
    };
    run_approve_inner(paths, project, action, &mut io_ctx, ApproveHooks::default())
}

/// Test-only entry point for `sandyard approve` with injectable I/O and terminal flag.
/// Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_approve_with(
    paths: &SandyardPaths,
    project: Option<&Path>,
    action: Approval,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
) -> SandyardResult<i32> {
    let mut io_ctx = PromptIo {
        interactive,
        flush_stdin: false,
        stdin,
        stdout,
    };
    run_approve_inner(paths, project, action, &mut io_ctx, ApproveHooks::default())
}

/// Test-only entry point for `sandyard approve` that invokes `after_read` right after
/// `.sandyard.toml` is read and before hashing, parsing, display, or storage.
/// Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn run_approve_with_after_read(
    paths: &SandyardPaths,
    project: Option<&Path>,
    action: Approval,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    after_read: Box<dyn FnOnce()>,
) -> SandyardResult<i32> {
    let mut io_ctx = PromptIo {
        interactive,
        flush_stdin: false,
        stdin,
        stdout,
    };
    run_approve_inner(
        paths,
        project,
        action,
        &mut io_ctx,
        ApproveHooks {
            after_read: Some(after_read),
            fail_index_write: None,
        },
    )
}

/// Test-only entry point for `sandyard approve` that injects an I/O failure during the
/// staging write of `index.json` (after writing the temp file and before renaming it).
/// Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn run_approve_with_fail_index_write(
    paths: &SandyardPaths,
    project: Option<&Path>,
    action: Approval,
    interactive: bool,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
    fail_index_write: Box<dyn FnOnce(&Path) -> io::Result<()>>,
) -> SandyardResult<i32> {
    let mut io_ctx = PromptIo {
        interactive,
        flush_stdin: false,
        stdin,
        stdout,
    };
    run_approve_inner(
        paths,
        project,
        action,
        &mut io_ctx,
        ApproveHooks {
            after_read: None,
            fail_index_write: Some(fail_index_write),
        },
    )
}

/// The same for `sandyard approve --revoke DIGEST`.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn run_revoke_with_fail_index_write(
    paths: &SandyardPaths,
    project: &Path,
    digest: &str,
    fail_index_write: Box<dyn FnOnce(&Path) -> io::Result<()>>,
) -> SandyardResult<i32> {
    let (mut stdin, mut stdout) = (io::empty(), io::sink());
    let mut io_ctx = PromptIo {
        interactive: false,
        flush_stdin: false,
        stdin: &mut io::BufReader::new(&mut stdin),
        stdout: &mut stdout,
    };
    let hooks = ApproveHooks {
        after_read: None,
        fail_index_write: Some(fail_index_write),
    };
    let action = Approval::Revoke(digest.to_owned());
    run_approve_inner(paths, Some(project), action, &mut io_ctx, hooks)
}

/// Captures `.sandyard.toml` from `project.worktree_root` once, verifies it against the project's
/// stored approvals (keyed by `project.grant_id`), validates the captured bytes, and returns the
/// parsed settings if present and approved.
pub fn capture(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
) -> SandyardResult<Option<ApprovedSettings>> {
    capture_inner(paths, project, None)
}

/// Test-only entry point for [`capture`] that invokes `after_read` right after `.sandyard.toml`
/// is read and before hashing, lookup, validation, or returning. Excluded from release builds.
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub fn capture_with_after_read(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    after_read: Box<dyn FnOnce()>,
) -> SandyardResult<Option<ApprovedSettings>> {
    capture_inner(paths, project, Some(after_read))
}

/// Parses and strictly validates raw `.sandyard.toml` bytes using the existing rules,
/// environment-variable, and port-publication parsers.
pub fn parse_settings(bytes: &[u8]) -> SandyardResult<ProjectSettings> {
    if bytes.len() as u64 > MAX_SETTINGS_FILE_BYTES {
        return Err(invalid_rules(format!(
            "{SETTINGS_FILE_NAME} exceeds {MAX_SETTINGS_FILE_BYTES} bytes."
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| invalid_rules(format!("{SETTINGS_FILE_NAME} is not valid UTF-8: {e}")))?;
    let raw: RawProjectSettings = toml::from_str(text).map_err(|e| {
        let raw_err = e.to_string();
        let escaped_lines = raw_err
            .lines()
            .map(|line| escape_for_display(line.as_bytes()))
            .collect::<Vec<_>>()
            .join("\n");
        let err = invalid_rules(format!("Invalid {SETTINGS_FILE_NAME}:\n{escaped_lines}"));
        if unknown_guarantee_field(&raw_err) {
            err.with_hint(GUARANTEE_OPTION_HINT)
        } else {
            err
        }
    })?;

    let mut allowed_servers = Vec::new();
    if let Some(list) = raw.allowed_servers {
        allowed_servers.reserve(list.len());
        for entry in list {
            let server = validate_listed_server(&entry).map_err(|e| {
                invalid_rules(format!(
                    "In {SETTINGS_FILE_NAME}, allowed_servers: {}",
                    e.message
                ))
            })?;
            allowed_servers.push(server);
        }
        allowed_servers.sort();
        allowed_servers.dedup();
    }

    let mut env = Vec::new();
    if let Some(table) = raw.env {
        env.reserve(table.len());
        for (name, value) in table {
            let Some(val) = value.as_str() else {
                let shown = escape_untrusted(name.as_bytes(), 128);
                return Err(invalid_rules(format!(
                    "In {SETTINGS_FILE_NAME}, env.{shown} must be a literal string."
                )));
            };
            env.push((name, val.to_owned()));
        }
        check_variables(&env).map_err(|e| rewrite_env_refusal(e, env.len()))?;
    }

    let mut limits = RunOverrides::default();
    let mut tmpfs_size_bytes = None;
    if let Some(table) = raw.limits {
        let mut rules = Rules::default();
        let limit_err = |key: &str, e: Refusal| {
            let err = invalid_rules(format!(
                "In {SETTINGS_FILE_NAME}, limits.{key}: {}",
                e.message
            ));
            if key == "cpus" && e.hint.as_deref() == Some(crate::cli::CPU_MINIMUM) {
                err.with_hint(PROJECT_CPU_MINIMUM)
            } else {
                err
            }
        };
        for (key, value) in table {
            match key.as_str() {
                "memory" => {
                    set_limit(&mut rules, "limits.memory", &value)
                        .map_err(|e| limit_err("memory", e))?;
                    limits.memory_bytes = Some(rules.limits.memory_bytes);
                }
                "max_processes" => {
                    set_limit(&mut rules, "limits.max_processes", &value)
                        .map_err(|e| limit_err("max_processes", e))?;
                    limits.max_processes = Some(rules.limits.max_processes);
                }
                "cpus" => {
                    set_limit(&mut rules, "limits.cpus", &value)
                        .map_err(|e| limit_err("cpus", e))?;
                    limits.cpu_quota_percent = Some(rules.limits.cpu_quota_percent);
                }
                "time_limit" => {
                    set_limit(&mut rules, "limits.time_limit", &value)
                        .map_err(|e| limit_err("time_limit", e))?;
                    limits.runtime_limit_secs = Some(rules.limits.runtime_limit_secs);
                }
                "tmp_size" => {
                    set_limit(&mut rules, "limits.tmp_size", &value)
                        .map_err(|e| limit_err("tmp_size", e))?;
                    tmpfs_size_bytes = Some(rules.limits.tmpfs_size_bytes);
                }
                "disk_reserve" => {
                    return Err(invalid_rules(format!(
                        "In {SETTINGS_FILE_NAME}, limits.disk_reserve is not allowed."
                    )));
                }
                other => {
                    let shown = escape_untrusted(other.as_bytes(), 128);
                    let err = invalid_rules(format!(
                        "In {SETTINGS_FILE_NAME}, unknown key limits.{shown}."
                    ));
                    return Err(if is_guarantee_key(other) {
                        err.with_hint(GUARANTEE_OPTION_HINT)
                    } else {
                        err
                    });
                }
            }
        }
        check_limits(&rules).map_err(|e| {
            invalid_rules(format!("In {SETTINGS_FILE_NAME}, [limits]: {}", e.message))
        })?;
    }

    let mut publish = Vec::new();
    if let Some(list) = raw.publish {
        if list.len() > MAX_PUBLISHED_LISTENERS {
            return Err(invalid_rules(format!(
                "In {SETTINGS_FILE_NAME}, publish has {} entries; at most \
                 {MAX_PUBLISHED_LISTENERS} published ports are allowed.",
                list.len()
            )));
        }
        let mut seen_host_ports = BTreeSet::new();
        publish.reserve(list.len());
        for entry in list {
            let spec: PublishSpec = entry
                .parse()
                .map_err(|msg| invalid_rules(format!("In {SETTINGS_FILE_NAME}, publish: {msg}")))?;
            if let Some(host_port) = spec.host_port
                && !seen_host_ports.insert(host_port)
            {
                return Err(invalid_rules(format!(
                    "In {SETTINGS_FILE_NAME}, publish lists host port {host_port} more than once."
                )));
            }
            publish.push(spec);
        }
    }

    Ok(ProjectSettings {
        preset: raw.preset,
        allowed_servers,
        env,
        limits,
        tmpfs_size_bytes,
        live: raw.live,
        publish,
    })
}

fn rewrite_env_refusal(err: Refusal, count: usize) -> Refusal {
    let message = if let Some(rest) = err.message.strip_prefix("The variable ")
        && let Some((name, why)) = rest.split_once(" cannot be given with -e: ")
    {
        format!("In {SETTINGS_FILE_NAME}, env.{name} cannot be set: {why}")
    } else if err.message.starts_with("`-e` was given ") {
        let cap = err
            .message
            .split("At most ")
            .nth(1)
            .unwrap_or("32 variables.");
        format!("In {SETTINGS_FILE_NAME}, [env] has {count} entries. At most {cap}")
    } else {
        format!(
            "In {SETTINGS_FILE_NAME}, [env]: {}",
            err.message.replace("with -e", "in .sandyard.toml")
        )
    };
    let mut out = Refusal::new(RefusalKind::InvalidRules, message);
    if let Some(hint) = err.hint {
        out = out.with_hint(hint);
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProjectSettings {
    preset: Option<PresetKind>,
    allowed_servers: Option<Vec<String>>,
    env: Option<Table>,
    limits: Option<Table>,
    live: Option<bool>,
    publish: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalEntry {
    digest: String,
    approved_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRecord {
    schema_version: u32,
    project: GrantedProject,
    versions: Vec<ApprovalEntry>,
    absent: bool,
}

impl ApprovalRecord {
    fn new(project: GrantedProject) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            project,
            versions: Vec::new(),
            absent: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProjectState {
    Empty,
    MissingIndex { blobs: Vec<String> },
    Damaged { reason: String },
    Valid(ApprovalRecord),
}

type IndexWriteHook = Box<dyn FnOnce(&Path) -> io::Result<()>>;

#[derive(Default)]
struct ApproveHooks {
    after_read: Option<Box<dyn FnOnce()>>,
    fail_index_write: Option<IndexWriteHook>,
}

pub(crate) struct PromptIo<'a> {
    pub(crate) interactive: bool,
    pub(crate) flush_stdin: bool,
    pub(crate) stdin: &'a mut dyn BufRead,
    pub(crate) stdout: &'a mut dyn Write,
}

fn invalid_rules(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InvalidRules, message)
}

fn output_failed(err: io::Error) -> Refusal {
    Refusal::new(
        RefusalKind::OutputFailed,
        format!("Could not write approval output: {err}"),
    )
}

fn write_line(out: &mut dyn Write, line: &str) -> SandyardResult<()> {
    writeln!(out, "{line}").map_err(output_failed)
}

fn validate_hex_digest(value: &str, label: &str) -> SandyardResult<()> {
    if !is_valid_grant_id(value) {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            format!(
                "Invalid {label}: expected a 64-character lowercase SHA-256 hex digest, got `{}`.",
                escape_untrusted(value.as_bytes(), 128)
            ),
        ));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn resolve_project_dir(project: Option<&Path>) -> SandyardResult<PathBuf> {
    match project {
        Some(p) => Ok(p.to_path_buf()),
        None => std::env::current_dir().map_err(|err| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not determine current working directory: {err}"),
            )
        }),
    }
}

/// Discards unread bytes already queued on standard input before a confirmation prompt.
fn flush_terminal_input() {
    // SAFETY: fd 0 (`STDIN_FILENO`) is an open terminal descriptor verified by the caller
    // (`io::stdin().is_terminal()`), and `TCIFLUSH` only discards queued unread input bytes.
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
}

/// Asks a question that only a typed `yes` answers.
pub(crate) fn confirm_prompt(
    io_ctx: &mut PromptIo<'_>,
    question: &str,
    non_interactive_msg: &str,
    non_interactive_hint: &str,
    cancelled_msg: &str,
) -> SandyardResult<()> {
    if !io_ctx.interactive {
        return Err(
            Refusal::new(RefusalKind::InvalidCommand, non_interactive_msg)
                .with_hint(non_interactive_hint),
        );
    }
    io_ctx.stdout.flush().map_err(output_failed)?;
    if io_ctx.flush_stdin {
        flush_terminal_input();
    }
    write!(io_ctx.stdout, "{question}").map_err(output_failed)?;
    io_ctx.stdout.flush().map_err(output_failed)?;

    let mut answer = String::new();
    let n = io_ctx.stdin.read_line(&mut answer).map_err(|e| {
        Refusal::new(
            RefusalKind::OutputFailed,
            format!("Could not read confirmation: {e}"),
        )
    })?;
    let trimmed = answer.trim_end_matches(['\r', '\n']);
    if n == 0 || trimmed != "yes" {
        return Err(Refusal::new(RefusalKind::ApprovalRequired, cancelled_msg));
    }
    Ok(())
}

/// Escapes untrusted bytes for human-readable display of TOML text and diffs: keeps ordinary
/// ASCII `"` readable while routing every other character (controls, `\r`, `\t`, bidi/invisible
/// Unicode, backslashes, and invalid UTF-8) through [`escape_untrusted`]. Never truncates.
fn escape_for_display(line: &[u8]) -> String {
    line.split(|&b| b == b'"')
        .map(|part| escape_untrusted(part, usize::MAX))
        .collect::<Vec<_>>()
        .join("\"")
}

/// Opens `root` once, opens `.sandyard.toml` relative to it without following links, verifies it
/// is a regular file, and reads its bytes once (nonblocking, bounded). Returns `Ok(None)` only
/// when `.sandyard.toml` itself does not exist (`ENOENT`).
fn read_settings_once(root: &Path) -> SandyardResult<Option<Vec<u8>>> {
    let root_dir = anchor(root)?;
    let file_path = root.join(SETTINGS_FILE_NAME);
    let entry = match child(&root_dir, Path::new(SETTINGS_FILE_NAME)) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(at(&file_path)(refuse(SETTINGS_LINK)));
        }
        Err(e) => return Err(at(&file_path)(error(e))),
    };
    let meta = entry.metadata().map_err(error).map_err(at(&file_path))?;
    if !meta.is_file() {
        return Err(at(&file_path)(refuse(format!(
            "{SETTINGS_FILE_NAME} must be a regular file."
        ))));
    }
    if meta.len() > MAX_SETTINGS_FILE_BYTES {
        return Err(invalid_rules(format!(
            "{SETTINGS_FILE_NAME} exceeds {MAX_SETTINGS_FILE_BYTES} bytes."
        )));
    }
    let open = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(pinned(&entry))
        .map_err(|e| {
            at(&file_path)(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!("Could not read {SETTINGS_FILE_NAME}: {e}"),
            ))
        })?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    open.take(MAX_SETTINGS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            at(&file_path)(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!("Could not read {SETTINGS_FILE_NAME}: {e}"),
            ))
        })?;
    if bytes.len() as u64 > MAX_SETTINGS_FILE_BYTES {
        return Err(invalid_rules(format!(
            "{SETTINGS_FILE_NAME} exceeds {MAX_SETTINGS_FILE_BYTES} bytes."
        )));
    }
    Ok(Some(bytes))
}

/// Approval reads this worktree's file. Only revocation goes to the main checkout.
fn approve_at(root: &Path, command: &str) -> String {
    let folder = crate::escape::shell_name(root.as_os_str().as_bytes());
    format!("{command} --project {folder}")
}

fn missing_index_refusal(proj_path: &Path, root: &Path) -> Refusal {
    Refusal::new(
        RefusalKind::UnsafeFolder,
        format!(
            "The approval index in {proj_path:?} is missing while stored version files remain."
        ),
    )
    .with_hint(format!(
        "Run `{}` to clear the incomplete record, or `{}` to finish an interrupted first approval.",
        in_project("sandyard approve --revoke-all"),
        approve_at(root, "sandyard approve")
    ))
}

fn damaged_record_refusal(proj_path: &Path, reason: &str) -> Refusal {
    Refusal::new(
        RefusalKind::UnsafeFolder,
        format!("The approval record in {proj_path:?} is damaged: {reason}"),
    )
    .with_hint(format!(
        "Run `{}` to remove this project's damaged record.",
        in_project("sandyard approve --revoke-all")
    ))
}

fn capture_inner(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    after_read: Option<Box<dyn FnOnce()>>,
) -> SandyardResult<Option<ApprovedSettings>> {
    let grant = GrantedProject::from_identity(project)?;
    let _main = crate::printed::for_grant(&grant.folder);
    let grant_id = grant.id.as_str();
    let captured = read_settings_once(&project.worktree_root)?;
    if let Some(hook) = after_read {
        hook();
    }

    let (store_path, maybe_store) = open_existing_store_dir(paths)?;
    let _lock = match &maybe_store {
        Some(dir) => Some(lock_store_dir(dir, &store_path)?),
        None => None,
    };

    let (proj_path, maybe_proj, state) = match &maybe_store {
        Some(store_dir) => load_project_state(store_dir, &store_path, grant_id)?,
        None => (store_path.join(grant_id), None, ProjectState::Empty),
    };

    let record = match state {
        ProjectState::Empty => None,
        ProjectState::Valid(r) => Some(r),
        ProjectState::MissingIndex { .. } => {
            return Err(missing_index_refusal(&proj_path, &project.worktree_root));
        }
        ProjectState::Damaged { reason } => {
            return Err(damaged_record_refusal(&proj_path, &reason));
        }
    };

    let Some(bytes) = captured else {
        let Some(rec) = record else {
            return Ok(None);
        };
        if rec.versions.is_empty() || rec.absent {
            return Ok(None);
        }
        return Err(Refusal::new(
            RefusalKind::ApprovalRequired,
            format!("{SETTINGS_FILE_NAME} is missing, but this project has approved settings."),
        )
        .with_hint(format!(
            "Restore the file, run `{}` to allow running without it, or run `{}`.",
            approve_at(&project.worktree_root, "sandyard approve --absent"),
            in_project("sandyard approve --revoke-all")
        )));
    };

    let digest = sha256_hex(&bytes);
    let is_approved = record
        .as_ref()
        .is_some_and(|r| r.versions.iter().any(|entry| entry.digest == digest));
    if !is_approved {
        let mut message = format!(
            "{SETTINGS_FILE_NAME} (sha256 {digest}) has not been approved for this project."
        );
        if let Some(latest) = record.as_ref().and_then(|r| r.versions.last()) {
            let proj_dir = maybe_proj
                .as_ref()
                .ok_or_else(|| damaged_record_refusal(&proj_path, "missing project folder"))?;
            let latest_bytes = load_verified_blob(proj_dir, &proj_path, &latest.digest)?;
            message.push('\n');
            message.push_str(&format_escaped_diff(
                &latest.digest,
                &latest_bytes,
                &bytes,
                Some(&project.worktree_root),
            ));
        }
        return Err(
            Refusal::new(RefusalKind::ApprovalRequired, message).with_hint(format!(
                "Review and approve it with `{}`.",
                approve_at(&project.worktree_root, "sandyard approve")
            )),
        );
    }

    let proj_dir = maybe_proj
        .as_ref()
        .ok_or_else(|| damaged_record_refusal(&proj_path, "missing project folder"))?;
    let _ = load_verified_blob(proj_dir, &proj_path, &digest)?;

    let settings = parse_settings(&bytes)?;
    Ok(Some(ApprovedSettings { digest, settings }))
}

fn run_approve_inner(
    paths: &SandyardPaths,
    project: Option<&Path>,
    action: Approval,
    io_ctx: &mut PromptIo<'_>,
    hooks: ApproveHooks,
) -> SandyardResult<i32> {
    let dir = resolve_project_dir(project)?;

    if matches!(action, Approval::RevokeAll) {
        return revoke_all_for_path(paths, &dir, project.is_some(), io_ctx);
    }

    let identity = identify_project(&dir)?;
    // What an earlier version approved for a copy can still be listed and taken back.
    if matches!(action, Approval::File | Approval::Absent) {
        refuse_own_place(paths, &identity)?;
    }
    let grant = GrantedProject::from_identity(&identity)?;
    let _main = crate::printed::for_grant(&grant.folder);
    let grant_id = grant.id.as_str();

    match action {
        Approval::List => {
            let (store_path, maybe_store) = open_existing_store_dir(paths)?;
            let _lock = match &maybe_store {
                Some(store_dir) => Some(lock_store_dir(store_dir, &store_path)?),
                None => None,
            };
            let (proj_path, maybe_proj, state) = match &maybe_store {
                Some(store_dir) => load_project_state(store_dir, &store_path, grant_id)?,
                None => (store_path.join(grant_id), None, ProjectState::Empty),
            };
            match state {
                ProjectState::Empty => {
                    write_line(
                        io_ctx.stdout,
                        "No approved project settings for this project.",
                    )?;
                }
                ProjectState::MissingIndex { blobs } => {
                    write_line(
                        io_ctx.stdout,
                        "Damaged approval record: index.json is missing while stored version \
                         file(s) remain:",
                    )?;
                    for blob in &blobs {
                        let shown = escape_untrusted(blob.as_bytes(), 128);
                        write_line(io_ctx.stdout, &format!("  - {shown}"))?;
                    }
                    write_line(
                        io_ctx.stdout,
                        &format!(
                            "Run `{}` to clear it, or `{}` to finish an interrupted first \
                             approval.",
                            in_project("sandyard approve --revoke-all"),
                            approve_at(&identity.worktree_root, "sandyard approve")
                        ),
                    )?;
                }
                ProjectState::Damaged { reason } => {
                    let shown = escape_untrusted(reason.as_bytes(), 512);
                    write_line(io_ctx.stdout, &format!("Damaged approval record: {shown}"))?;
                    write_line(
                        io_ctx.stdout,
                        &format!(
                            "Run `{}` to remove this project's damaged record.",
                            in_project("sandyard approve --revoke-all")
                        ),
                    )?;
                }
                ProjectState::Valid(record) => {
                    if record.versions.is_empty() && !record.absent {
                        write_line(
                            io_ctx.stdout,
                            "No approved project settings for this project.",
                        )?;
                    } else {
                        write_line(
                            io_ctx.stdout,
                            &format!("Project: {}", record.project.display_for_ls()),
                        )?;
                        let mut bad_digests = Vec::new();
                        if !record.versions.is_empty() {
                            write_line(io_ctx.stdout, "Approved versions (oldest first):")?;
                            let last_idx = record.versions.len() - 1;
                            for (idx, entry) in record.versions.iter().enumerate() {
                                let tag = if idx == last_idx { " [latest]" } else { "" };
                                let health = match &maybe_proj {
                                    Some(proj_dir) => {
                                        match load_verified_blob(
                                            proj_dir,
                                            &proj_path,
                                            &entry.digest,
                                        ) {
                                            Ok(_) => String::new(),
                                            Err(e) => {
                                                bad_digests.push(entry.digest.clone());
                                                let why =
                                                    escape_untrusted(e.message.as_bytes(), 256);
                                                format!(" [DAMAGED: {why}]")
                                            }
                                        }
                                    }
                                    None => {
                                        bad_digests.push(entry.digest.clone());
                                        " [DAMAGED: missing project folder]".to_owned()
                                    }
                                };
                                write_line(
                                    io_ctx.stdout,
                                    &format!(
                                        "  {}. {}  approved {}{tag}{health}",
                                        idx + 1,
                                        entry.digest,
                                        entry.approved_at
                                    ),
                                )?;
                            }
                        }
                        if record.absent {
                            write_line(
                                io_ctx.stdout,
                                &format!(
                                    "Absence: approved (may run without {SETTINGS_FILE_NAME})."
                                ),
                            )?;
                        } else {
                            write_line(
                                io_ctx.stdout,
                                &format!(
                                    "Absence: not approved (missing {SETTINGS_FILE_NAME} will be \
                                     refused)."
                                ),
                            )?;
                        }
                        for bad in bad_digests {
                            write_line(
                                io_ctx.stdout,
                                &format!(
                                    "Run `{}` to remove the damaged version, or `{}` to clear \
                                     all approvals.",
                                    in_project(&format!("sandyard approve --revoke {bad}")),
                                    in_project("sandyard approve --revoke-all")
                                ),
                            )?;
                        }
                    }
                }
            }
            io_ctx.stdout.flush().map_err(output_failed)?;
            Ok(0)
        }
        Approval::Absent => {
            if read_settings_once(&identity.worktree_root)?.is_some() {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!("{SETTINGS_FILE_NAME} is present in this worktree."),
                )
                .with_hint(format!(
                    "Remove the file before running `{}`, or run `{}` to approve it.",
                    approve_at(&identity.worktree_root, "sandyard approve --absent"),
                    approve_at(&identity.worktree_root, "sandyard approve")
                )));
            }
            let already_allowed = |out: &mut dyn Write| -> SandyardResult<i32> {
                write_line(
                    out,
                    &format!(
                        "No approvals exist for this project; running without \
                         {SETTINGS_FILE_NAME} is already allowed."
                    ),
                )?;
                out.flush().map_err(output_failed)?;
                Ok(0)
            };
            let (store_path, maybe_store) = open_existing_store_dir(paths)?;
            let Some(store_dir) = maybe_store else {
                return already_allowed(io_ctx.stdout);
            };
            let _lock = lock_store_dir(&store_dir, &store_path)?;
            let (proj_path, maybe_proj, state) =
                load_project_state(&store_dir, &store_path, grant_id)?;
            let mut record = match state {
                ProjectState::Empty => return already_allowed(io_ctx.stdout),
                ProjectState::MissingIndex { .. } => {
                    return Err(missing_index_refusal(&proj_path, &identity.worktree_root));
                }
                ProjectState::Damaged { reason } => {
                    return Err(damaged_record_refusal(&proj_path, &reason));
                }
                ProjectState::Valid(r) if r.versions.is_empty() && !r.absent => {
                    return already_allowed(io_ctx.stdout);
                }
                ProjectState::Valid(r) => r,
            };
            // Approved from another worktree too: that path also finds the approvals from now on.
            let added = record.project.add_worktrees_of(&grant);
            if !record.absent || added {
                record.absent = true;
                let proj_dir = match maybe_proj {
                    Some(d) => d,
                    None => ensure_project_dir(&store_dir, &store_path, grant_id)?.0,
                };
                write_absence_change(
                    &store_dir,
                    &store_path,
                    &proj_dir,
                    &proj_path,
                    &record,
                    hooks.fail_index_write,
                )?;
            }
            write_line(
                io_ctx.stdout,
                &format!("Approved running without {SETTINGS_FILE_NAME} for this project."),
            )?;
            write_omitted_worktree_note(io_ctx.stdout, &record.project, &grant)?;
            io_ctx.stdout.flush().map_err(output_failed)?;
            Ok(0)
        }
        Approval::Revoke(digest) => {
            validate_hex_digest(&digest, "digest")?;
            let (store_path, maybe_store) = open_existing_store_dir(paths)?;
            let Some(store_dir) = maybe_store else {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!("No approval found for digest `{digest}`."),
                ));
            };
            let _lock = lock_store_dir(&store_dir, &store_path)?;
            let (proj_path, maybe_proj, state) =
                load_project_state(&store_dir, &store_path, grant_id)?;
            let mut record = match state {
                ProjectState::Empty => {
                    return Err(Refusal::new(
                        RefusalKind::InvalidCommand,
                        format!("No approval found for digest `{digest}`."),
                    ));
                }
                ProjectState::MissingIndex { .. } => {
                    return Err(missing_index_refusal(&proj_path, &identity.worktree_root));
                }
                ProjectState::Damaged { reason } => {
                    return Err(damaged_record_refusal(&proj_path, &reason));
                }
                ProjectState::Valid(r) => r,
            };
            let Some(pos) = record.versions.iter().position(|e| e.digest == digest) else {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!("No approval found for digest `{digest}`."),
                ));
            };
            let proj_dir = maybe_proj
                .ok_or_else(|| damaged_record_refusal(&proj_path, "missing project folder"))?;
            record.versions.remove(pos);
            // The version files that no version names any more, also of an earlier revocation
            // that ended between its new index and the removal of its file.
            let unnamed = |record: &ApprovalRecord| -> SandyardResult<()> {
                for name in names(&proj_dir).map_err(at(&proj_path))? {
                    let Some(of) = name.strip_suffix(".bytes") else {
                        continue;
                    };
                    if validate_hex_digest(of, "digest").is_ok()
                        && !record.versions.iter().any(|e| e.digest == of)
                    {
                        remove_file_if_present(&proj_dir, &proj_path, &name)?;
                    }
                }
                sync_dir(&proj_dir).map_err(error).map_err(at(&proj_path))
            };
            if record.versions.is_empty() && !record.absent {
                remove_file_if_present(&proj_dir, &proj_path, STORE_INDEX_FILE)?;
                sync_dir(&proj_dir).map_err(error).map_err(at(&proj_path))?;
                unnamed(&record)?;
                cleanup_empty_project_dir(&store_dir, &proj_dir, grant_id);
            } else if let Err(save_err) =
                write_record(&proj_dir, &proj_path, &record, hooks.fail_index_write)
            {
                // Only the last flush may have failed. Then the new index stands already, and
                // the revocation is done but for the disk.
                let saved = load_project_state(&store_dir, &store_path, grant_id);
                if !matches!(saved, Ok((_, _, ProjectState::Valid(saved))) if saved == record) {
                    return Err(save_err);
                }
                unnamed(&record)?;
                return Err(Refusal::new(
                    save_err.kind,
                    format!("Approval {digest} is revoked, but the disk did not confirm it."),
                )
                .with_hint(format!(
                    "Check the disk. `{}` shows what is approved.",
                    approve_at(&identity.worktree_root, "sandyard approve --list")
                )));
            } else {
                unnamed(&record)?;
            }
            write_line(io_ctx.stdout, &format!("Revoked approval {digest}."))?;
            io_ctx.stdout.flush().map_err(output_failed)?;
            Ok(0)
        }
        Approval::File => approve_file(paths, &grant, &identity.worktree_root, io_ctx, hooks),
        Approval::RevokeAll => unreachable!("handled above"),
    }
}

fn revoke_all_for_path(
    paths: &SandyardPaths,
    dir: &Path,
    explicit_project: bool,
    io_ctx: &mut PromptIo<'_>,
) -> SandyardResult<i32> {
    let shown_dir = escape_untrusted(dir.as_os_str().as_bytes(), usize::MAX);
    let identified = identify_project(dir);
    let (store_path, maybe_store) = open_existing_store_dir(paths)?;

    match identified {
        Ok(identity) => {
            // If `--project DIR` was given for an existing folder that has no `.git` of its own
            // and lies inside an outer repository, refuse instead of revoking the outer project.
            if explicit_project && identity.invoked_in_subdir.is_some() {
                let outer =
                    escape_untrusted(identity.worktree_root.as_os_str().as_bytes(), usize::MAX);
                return Err(Refusal::new(
                    RefusalKind::NotAGitRepository,
                    format!(
                        "{shown_dir} has no Git repository of its own (it lies inside {outer}). \
                         Refusing to revoke the outer project's approvals."
                    ),
                )
                .with_hint(
                    "Pass the repository root with `--project` if you meant to revoke the outer \
                     project.",
                ));
            }
            let grant = GrantedProject::from_identity(&identity)?;
            let _main = crate::printed::for_grant(&grant.folder);
            let shown_folder = grant.display_for_ls();
            let Some(store_dir) = maybe_store else {
                return no_approvals_for_revoke(
                    explicit_project,
                    &shown_dir,
                    &shown_folder,
                    io_ctx,
                );
            };
            let state = {
                let _lock = lock_store_dir(&store_dir, &store_path)?;
                load_project_state(&store_dir, &store_path, &grant.id)?.2
            };
            let damage_detail = match &state {
                ProjectState::Empty => {
                    return no_approvals_for_revoke(
                        explicit_project,
                        &shown_dir,
                        &shown_folder,
                        io_ctx,
                    );
                }
                ProjectState::MissingIndex { blobs } => Some(format!(
                    "index.json is missing while {} stored version file(s) remain",
                    blobs.len()
                )),
                ProjectState::Damaged { reason } => Some(escape_untrusted(reason.as_bytes(), 512)),
                ProjectState::Valid(_) => None,
            };
            if let Some(detail) = damage_detail {
                write_line(
                    io_ctx.stdout,
                    &format!("Damaged approval record for {shown_folder}: {detail}"),
                )?;
                confirm_prompt(
                    io_ctx,
                    &format!(
                        "Remove the damaged approval record for {shown_folder}? Type \"yes\" to \
                         confirm: "
                    ),
                    "Removing a damaged approval record requires an interactive terminal.",
                    &format!(
                        "Run `{}` in a terminal to confirm removal.",
                        in_project("sandyard approve --revoke-all")
                    ),
                    "Removal cancelled. Nothing was changed.",
                )?;
            }
            let _lock = lock_store_dir(&store_dir, &store_path)?;
            if load_project_state(&store_dir, &store_path, &grant.id)?.2 != state {
                return Err(Refusal::new(
                    RefusalKind::ApprovalRequired,
                    "Approvals changed while you were reviewing. Nothing was removed.",
                )
                .with_hint(format!(
                    "Check the current approvals with `{}` before trying again.",
                    in_project("sandyard approve --list")
                )));
            }
            remove_project_store(&store_dir, &store_path, &grant.id)?;
            write_line(
                io_ctx.stdout,
                &format!("Revoked all approvals for {shown_folder}."),
            )?;
            io_ctx.stdout.flush().map_err(output_failed)?;
            Ok(0)
        }
        Err(err) if explicit_project => {
            // If `DIR` still exists on disk but is not a Git repository, keep the error.
            if dir.symlink_metadata().is_ok() {
                return Err(err);
            }
            let Some(store_dir) = maybe_store else {
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!("No approvals found for {shown_dir}."),
                ));
            };
            let _lock = lock_store_dir(&store_dir, &store_path)?;
            let mut matched = Vec::new();
            let mut damaged_records = Vec::new();
            for entry_name in names(&store_dir).map_err(at(&store_path))? {
                if !is_valid_grant_id(&entry_name) {
                    continue;
                }
                match load_project_state(&store_dir, &store_path, &entry_name)? {
                    (_, _, ProjectState::Valid(record)) if record.project.names_path(dir) => {
                        let main = record.project.has_main_folder(dir);
                        let shown = record.project.display_for_ls();
                        matched.push((entry_name, main, record.project.folder, shown));
                    }
                    (_, _, ProjectState::MissingIndex { blobs }) => {
                        damaged_records.push(format!(
                            "{entry_name} (missing index.json, {} stored file(s))",
                            blobs.len()
                        ));
                    }
                    (_, _, ProjectState::Damaged { reason }) => {
                        let shown = escape_untrusted(reason.as_bytes(), 256);
                        damaged_records.push(format!("{entry_name} ({shown})"));
                    }
                    _ => {}
                }
            }
            if matched.is_empty() {
                let mut msg = format!("No approvals found for {shown_dir}.");
                if !damaged_records.is_empty() {
                    msg.push_str("\nDamaged record(s) whose folder could not be read: ");
                    msg.push_str(&damaged_records.join("; "));
                }
                return Err(Refusal::new(RefusalKind::InvalidCommand, msg));
            }
            // Every project whose main folder it was goes, as the owner names it so. Only when the
            // path was no more than a worktree of two projects does only the owner know which.
            let mut kept_others = std::collections::BTreeSet::new();
            if matched.iter().any(|(_, main, _, _)| *main) {
                matched.retain(|(_, main, folder, shown)| {
                    if !*main {
                        kept_others.insert((folder.clone(), shown.clone()));
                    }
                    *main
                });
            } else if matched.len() > 1 {
                let folders: Vec<_> = matched.iter().map(|(_, _, _, s)| s.as_str()).collect();
                return Err(Refusal::new(
                    RefusalKind::InvalidCommand,
                    format!(
                        "{shown_dir} was a folder of more than one project: {}. Nothing was \
                         revoked.",
                        folders.join(", ")
                    ),
                )
                .with_hint(
                    "Run `sandyard approve --revoke-all --project FOLDER` with the main folder of \
                     the project that you mean.",
                ));
            }
            for (id, ..) in matched {
                remove_project_store(&store_dir, &store_path, &id)?;
            }
            if kept_others.is_empty() {
                write_line(
                    io_ctx.stdout,
                    &format!("Revoked all approvals for {shown_dir}."),
                )?;
            } else {
                write_line(
                    io_ctx.stdout,
                    &format!("Revoked approvals for {shown_dir} as a main folder."),
                )?;
                for (folder, shown_other) in kept_others {
                    let command = approve_at(&folder, "sandyard approve --revoke-all");
                    write_line(
                        io_ctx.stdout,
                        &format!(
                            "{shown_other} stays approved, because {shown_dir} was only a \
                             worktree of it. To revoke that too: `{command}`."
                        ),
                    )?;
                }
            }
            if !damaged_records.is_empty() {
                write_line(
                    io_ctx.stdout,
                    &format!(
                        "Note: damaged record(s) whose folder could not be read were left \
                         untouched: {}",
                        damaged_records.join("; ")
                    ),
                )?;
            }
            io_ctx.stdout.flush().map_err(output_failed)?;
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

fn no_approvals_for_revoke(
    explicit_project: bool,
    shown_dir: &str,
    shown_folder: &str,
    io_ctx: &mut PromptIo<'_>,
) -> SandyardResult<i32> {
    if explicit_project {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            format!("No approvals found for {shown_dir}."),
        ));
    }
    write_line(
        io_ctx.stdout,
        &format!("No approvals to revoke for {shown_folder}."),
    )?;
    io_ctx.stdout.flush().map_err(output_failed)?;
    Ok(0)
}

fn remove_project_store(store_dir: &File, store_path: &Path, grant_id: &str) -> SandyardResult<()> {
    validate_hex_digest(grant_id, "project grant ID")?;
    let proj_path = store_path.join(grant_id);
    match child(store_dir, Path::new(grant_id)) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            fs::remove_file(pinned(store_dir).join(grant_id))
                .map_err(error)
                .map_err(at(&proj_path))?;
            sync_dir(store_dir).map_err(error).map_err(at(store_path))?;
            return Ok(());
        }
        Err(e) => return Err(at(&proj_path)(error(e))),
        Ok(entry) => {
            let m = entry.metadata().map_err(error).map_err(at(&proj_path))?;
            owned(&m).map_err(at(&proj_path))?;
            if !m.is_dir() {
                fs::remove_file(pinned(store_dir).join(grant_id))
                    .map_err(error)
                    .map_err(at(&proj_path))?;
                sync_dir(store_dir).map_err(error).map_err(at(store_path))?;
                return Ok(());
            }
            if m.mode() & 0o700 == 0o700
                && let Ok(Some(idx)) = optional(&entry, STORE_INDEX_FILE)
                && idx.metadata().is_ok_and(|im| im.is_file())
            {
                let _ = fs::remove_file(pinned(&entry).join(STORE_INDEX_FILE));
                let _ = sync_dir(&entry);
            }
        }
    }
    remove_child(store_dir, Path::new(grant_id)).map_err(at(&proj_path))?;
    sync_dir(store_dir).map_err(error).map_err(at(store_path))?;
    Ok(())
}

fn approve_file(
    paths: &SandyardPaths,
    grant: &GrantedProject,
    root: &Path,
    io_ctx: &mut PromptIo<'_>,
    hooks: ApproveHooks,
) -> SandyardResult<i32> {
    let grant_id = grant.id.as_str();
    let Some(bytes) = read_settings_once(root)? else {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            format!("No {SETTINGS_FILE_NAME} found in this worktree."),
        )
        .with_hint(format!(
            "Create the file first, or run `{}` to allow running without it.",
            approve_at(root, "sandyard approve --absent")
        )));
    };
    if let Some(hook) = hooks.after_read {
        hook();
    }

    let digest = sha256_hex(&bytes);
    let settings = parse_settings(&bytes)?;

    // Snapshot existing state under lock, then release the lock before waiting for terminal input.
    let (snapshot_state, latest_snapshot, finishing_interrupted, withdraw) = {
        let (store_path, maybe_store) = open_existing_store_dir(paths)?;
        let _lock = match &maybe_store {
            Some(store_dir) => Some(lock_store_dir(store_dir, &store_path)?),
            None => None,
        };
        let (proj_path, maybe_proj, state) = match &maybe_store {
            Some(store_dir) => load_project_state(store_dir, &store_path, grant_id)?,
            None => (store_path.join(grant_id), None, ProjectState::Empty),
        };
        match &state {
            ProjectState::Empty => (state, None, false, false),
            ProjectState::Damaged { reason } => {
                return Err(damaged_record_refusal(&proj_path, reason));
            }
            ProjectState::MissingIndex { blobs } => {
                let expected_blob = blob_file_name(&digest);
                if blobs.len() == 1 && blobs[0] == expected_blob {
                    let proj_dir = maybe_proj.as_ref().ok_or_else(|| {
                        damaged_record_refusal(&proj_path, "missing project folder")
                    })?;
                    load_verified_blob(proj_dir, &proj_path, &digest).map_err(unindexed)?;
                    (state, None, true, false)
                } else {
                    return Err(missing_index_refusal(&proj_path, root));
                }
            }
            ProjectState::Valid(record) => {
                if record.versions.iter().any(|e| e.digest == digest) {
                    let proj_dir = maybe_proj.as_ref().ok_or_else(|| {
                        damaged_record_refusal(&proj_path, "missing project folder")
                    })?;
                    let _ = load_verified_blob(proj_dir, &proj_path, &digest)?;
                    // The worktree that asks counts for the project from now on, as for a new
                    // version, so that `--revoke-all` finds it after it is gone.
                    if record.absent {
                        // The question waits for the owner, so it is asked with the lock free.
                        (state, None, false, true)
                    } else {
                        let mut updated = record.clone();
                        updated.project.add_worktrees_of(grant);
                        if updated != *record {
                            write_record(proj_dir, &proj_path, &updated, None)?;
                        }
                        write_line(io_ctx.stdout, &format!("Already approved: {digest}."))?;
                        write_omitted_worktree_note(io_ctx.stdout, &updated.project, grant)?;
                        io_ctx.stdout.flush().map_err(output_failed)?;
                        return Ok(0);
                    }
                } else {
                    let latest = if let Some(last) = record.versions.last() {
                        let proj_dir = maybe_proj.as_ref().ok_or_else(|| {
                            damaged_record_refusal(&proj_path, "missing project folder")
                        })?;
                        let prev_bytes = load_verified_blob(proj_dir, &proj_path, &last.digest)?;
                        Some((last.digest.clone(), prev_bytes))
                    } else {
                        None
                    };
                    (state, latest, false, false)
                }
            }
        }
    };

    let approve = approve_at(root, "sandyard approve");
    let changed = || {
        Refusal::new(
            RefusalKind::ApprovalRequired,
            "Approvals for this project changed while you were reviewing. Nothing was saved.",
        )
        .with_hint(format!(
            "Run `{approve}` again to review against the current approvals."
        ))
    };
    if withdraw {
        // Every other worktree of the project then needs the file.
        confirm_prompt(
            io_ctx,
            &format!(
                "This version is approved already. Approving it again withdraws the approval of \
                 running without {SETTINGS_FILE_NAME} for every worktree of this project. Type \
                 \"yes\" to confirm: "
            ),
            "Withdrawing the approval of running without the settings file requires an \
             interactive terminal.",
            &format!(
                "Run `{approve}` in a terminal to confirm it. Nothing else is needed: this \
                 version is approved."
            ),
            "Cancelled. Nothing was changed.",
        )?;
        let (store_path, store_dir) = ensure_store_dir(paths)?;
        let _lock = lock_store_dir(&store_dir, &store_path)?;
        let (proj_path, maybe_proj, current_state) =
            load_project_state(&store_dir, &store_path, grant_id)?;
        if current_state != snapshot_state {
            return Err(changed());
        }
        let (ProjectState::Valid(record), Some(proj_dir)) = (current_state, maybe_proj) else {
            return Err(changed());
        };
        let mut updated = record;
        updated.project.add_worktrees_of(grant);
        updated.absent = false;
        write_absence_change(
            &store_dir,
            &store_path,
            &proj_dir,
            &proj_path,
            &updated,
            hooks.fail_index_write,
        )?;
        write_line(
            io_ctx.stdout,
            &format!(
                "Already approved: {digest}. Absence approval has been withdrawn because \
                 {SETTINGS_FILE_NAME} is present again."
            ),
        )?;
        write_omitted_worktree_note(io_ctx.stdout, &updated.project, grant)?;
        io_ctx.stdout.flush().map_err(output_failed)?;
        return Ok(0);
    }
    let terminal = format!("Run `{approve}` in a terminal to review and confirm the settings.");
    if !io_ctx.interactive {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "Approving project settings requires an interactive terminal.",
        )
        .with_hint(terminal));
    }

    let preset_servers = preset_default_servers(settings.preset)?;
    let matched_keys = matching_keys(paths, &settings, &preset_servers)?;
    render_preview(
        io_ctx.stdout,
        &digest,
        &bytes,
        &settings,
        &preset_servers,
        &matched_keys,
        latest_snapshot.as_ref(),
        finishing_interrupted,
    )?;

    confirm_prompt(
        io_ctx,
        "Approve these settings? Type \"yes\" to confirm: ",
        "Approving project settings requires an interactive terminal.",
        &terminal,
        "Approval cancelled. Nothing was saved.",
    )?;

    // Re-acquire lock and verify approvals did not change while the owner was reviewing.
    // Never re-read `.sandyard.toml`: store only the already-captured bytes.
    let (store_path, store_dir) = ensure_store_dir(paths)?;
    let _lock = lock_store_dir(&store_dir, &store_path)?;
    let (proj_path, maybe_proj, current_state) =
        load_project_state(&store_dir, &store_path, grant_id)?;
    if current_state != snapshot_state {
        return Err(changed());
    }

    let mut record = match current_state {
        ProjectState::Valid(r) => r,
        ProjectState::Empty | ProjectState::MissingIndex { .. } => {
            ApprovalRecord::new(grant.clone())
        }
        ProjectState::Damaged { reason } => {
            return Err(damaged_record_refusal(&proj_path, &reason));
        }
    };

    let (proj_dir, created_proj_dir) = match maybe_proj {
        Some(d) => (d, false),
        None => ensure_project_dir(&store_dir, &store_path, grant_id)?,
    };

    let blob_name = blob_file_name(&digest);
    let wrote_blob = if optional(&proj_dir, &blob_name)
        .map_err(at(&proj_path.join(&blob_name)))?
        .is_some()
    {
        load_verified_blob(&proj_dir, &proj_path, &digest).map_err(unindexed)?;
        false
    } else {
        write_atomic_locked(&proj_dir, &proj_path, &blob_name, &bytes, None)?;
        true
    };

    if record.project.id == grant.id {
        // Approved from another worktree too: that path also finds the approvals from now on.
        record.project.add_worktrees_of(grant);
    } else {
        record.project = grant.clone();
    }
    if !record.versions.iter().any(|e| e.digest == digest) {
        record.versions.push(ApprovalEntry {
            digest: digest.clone(),
            approved_at: Timestamp::now(),
        });
    }
    record.absent = false;
    if let Err(save_err) = write_record(&proj_dir, &proj_path, &record, hooks.fail_index_write) {
        // Only the last flush may have failed. Then the new index stands already and names this file.
        if let Ok((_, _, ProjectState::Valid(saved))) =
            load_project_state(&store_dir, &store_path, grant_id)
            && saved == record
        {
            return Err(Refusal::new(
                save_err.kind,
                "The approval is saved, but the disk did not confirm it.",
            )
            .with_hint(format!("Check the disk, and then run `{approve}` again.")));
        }
        if wrote_blob {
            let cleanup = remove_file_if_present(&proj_dir, &proj_path, &blob_name)
                .and_then(|()| sync_dir(&proj_dir).map_err(error).map_err(at(&proj_path)));
            match cleanup {
                Ok(()) => {
                    if created_proj_dir {
                        cleanup_empty_project_dir(&store_dir, &proj_dir, grant_id);
                    }
                    return Err(save_err);
                }
                Err(rm_err) => {
                    let blob_path = proj_path.join(&blob_name);
                    return Err(Refusal::new(
                        save_err.kind,
                        format!(
                            "{} Also could not remove newly written version file {blob_path:?}: {}",
                            save_err.message, rm_err.message
                        ),
                    )
                    .with_hint(format!(
                        "Check the disk and retry `{approve}` with the same file. {}",
                        clear_leftover()
                    )));
                }
            }
        }
        return Err(save_err);
    }

    write_line(
        io_ctx.stdout,
        &format!("Approved {SETTINGS_FILE_NAME} ({digest})."),
    )?;
    write_omitted_worktree_note(io_ctx.stdout, &record.project, grant)?;
    io_ctx.stdout.flush().map_err(output_failed)?;
    Ok(0)
}

/// Reports when a linked worktree path could not be stored because all slots are occupied by
/// removed linked worktrees, and names the main-folder `--revoke-all` alternative.
fn write_omitted_worktree_note(
    out: &mut dyn Write,
    stored: &GrantedProject,
    grant: &GrantedProject,
) -> SandyardResult<()> {
    let omitted = grant
        .worktrees
        .iter()
        .find(|path| *path != &stored.folder && !stored.worktrees.contains(path));
    if let Some(path) = omitted {
        let main = crate::escape::shell_name(stored.folder.as_os_str().as_encoded_bytes());
        write_line(
            out,
            &format!(
                "Note: linked worktree {path:?} was not recorded because all {} linked-worktree \
                 slots are already occupied by paths that could not be confirmed to still hold \
                 this repository. If you remove this worktree later, revoke using the main \
                 folder: `sandyard approve --revoke-all --project {main}`.",
                crate::yards::MAX_GRANT_WORKTREES,
            ),
        )?;
    }
    Ok(())
}

fn preset_default_servers(preset: Option<PresetKind>) -> SandyardResult<Vec<AllowedServer>> {
    let Some(kind) = preset else {
        return Ok(Vec::new());
    };
    let spec = presets::get_preset(kind)?;
    let mut servers = spec.default_servers;
    servers.sort();
    servers.dedup();
    Ok(servers)
}

fn matching_keys(
    paths: &SandyardPaths,
    settings: &ProjectSettings,
    preset_servers: &[AllowedServer],
) -> SandyardResult<Vec<(KeyBinding, String)>> {
    let bindings = list_key_bindings(paths)?;
    let preset_key_server = settings.preset.and_then(presets::key_server);
    let mut out = Vec::new();
    for binding in bindings {
        let from_list = settings
            .allowed_servers
            .iter()
            .any(|s| s.host == binding.host && s.port == binding.port);
        let from_preset = preset_key_server
            .as_ref()
            .is_some_and(|s| s.host == binding.host && s.port == binding.port)
            || preset_servers
                .iter()
                .any(|s| s.host == binding.host && s.port == binding.port);
        let reason = match (from_list, from_preset, settings.preset) {
            (true, true, Some(kind)) => format!(
                "listed server {}:{} and default preset {kind}",
                binding.host, binding.port
            ),
            (true, _, _) => format!("listed server {}:{}", binding.host, binding.port),
            (false, true, Some(kind)) => format!("default preset {kind}"),
            _ => continue,
        };
        out.push((binding, reason));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn render_preview(
    out: &mut dyn Write,
    digest: &str,
    bytes: &[u8],
    settings: &ProjectSettings,
    preset_servers: &[AllowedServer],
    matched_keys: &[(KeyBinding, String)],
    latest_snapshot: Option<&(String, Vec<u8>)>,
    finishing_interrupted: bool,
) -> SandyardResult<()> {
    write_line(out, &format!("Project settings file: {SETTINGS_FILE_NAME}"))?;
    write_line(out, &format!("SHA-256: {digest}"))?;
    if finishing_interrupted {
        write_line(
            out,
            "Note: an earlier approval for this version was interrupted before its index was \
             saved; confirming will finish saving it.",
        )?;
    }
    write_line(out, "")?;
    write_line(out, "Contents (control and invisible characters escaped):")?;
    if bytes.is_empty() {
        write_line(out, "  (empty file)")?;
    } else {
        for (idx, line) in split_lines(bytes).into_iter().enumerate() {
            let escaped = escape_for_display(line);
            write_line(out, &format!("  {:>4} | {escaped}", idx + 1))?;
        }
        if !bytes.ends_with(b"\n") {
            write_line(out, "  (no trailing newline)")?;
        }
    }

    if let Some((prev_digest, prev_bytes)) = latest_snapshot {
        write_line(out, "")?;
        let diff = format_escaped_diff(prev_digest, prev_bytes, bytes, None);
        for line in diff.lines() {
            write_line(out, line)?;
        }
    }

    write_line(out, "")?;
    write_line(out, "Effects of approving these settings:")?;

    match settings.preset {
        Some(kind) => {
            write_line(out, &format!("  Default preset: {kind}"))?;
            if preset_servers.is_empty() {
                write_line(out, &format!("  Preset servers ({kind}): none"))?;
            } else {
                let joined = preset_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                write_line(out, &format!("  Preset servers ({kind}): {joined}"))?;
            }
        }
        None => write_line(out, "  Default preset: none (unchanged)")?,
    }

    if settings.allowed_servers.is_empty() {
        write_line(out, "  Servers added: none")?;
    } else {
        let joined = settings
            .allowed_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        write_line(out, &format!("  Servers added: {joined}"))?;
    }

    match settings.live {
        Some(true) => write_line(
            out,
            "  Live mode: enabled (allows opening servers while running; drops the second \
             hostname check in nono, relying on a single hostname check in Sandyard's filter)",
        )?,
        Some(false) => write_line(
            out,
            "  Live mode: disabled (keeps both hostname checks unless overridden at start)",
        )?,
        None => write_line(out, "  Live mode: unchanged")?,
    }

    if settings.publish.is_empty() {
        write_line(out, "  Published ports: none")?;
    } else {
        write_line(
            out,
            "  Published ports (loopback 127.0.0.1 and [::1] only):",
        )?;
        for spec in &settings.publish {
            match spec.host_port {
                Some(host_port) => write_line(
                    out,
                    &format!(
                        "    - host port {host_port} -> yard port {}",
                        spec.yard_port
                    ),
                )?,
                None => write_line(
                    out,
                    &format!("    - automatic host port -> yard port {}", spec.yard_port),
                )?,
            }
        }
    }

    let limit_parts = format_limits(settings);
    if limit_parts.is_empty() {
        write_line(out, "  Limits: none (uses your existing limits)")?;
    } else {
        write_line(out, &format!("  Limits: {}", limit_parts.join(", ")))?;
    }

    if settings.env.is_empty() {
        write_line(out, "  Environment variables: none")?;
    } else {
        write_line(out, "  Environment variables:")?;
        for (name, value) in &settings.env {
            let shown_name = escape_untrusted(name.as_bytes(), usize::MAX);
            let shown_val = escape_untrusted(value.as_bytes(), usize::MAX);
            write_line(out, &format!("    - {shown_name} = \"{shown_val}\""))?;
        }
    }

    if matched_keys.is_empty() {
        write_line(
            out,
            "  Keys switched on: none of your currently stored keys match",
        )?;
    } else {
        write_line(
            out,
            "  Keys that can be switched on (if granted to this project):",
        )?;
        for (binding, reason) in matched_keys {
            let name = escape_untrusted(binding.name.as_bytes(), usize::MAX);
            write_line(
                out,
                &format!(
                    "    - {name} ({}:{}) via {reason}",
                    binding.host, binding.port
                ),
            )?;
        }
    }
    if !settings.allowed_servers.is_empty() {
        write_line(
            out,
            "  Note: a key added or granted later for a listed server can also be switched on at \
             launch.",
        )?;
    }

    // Concise summary directly before the question so key effects stay visible even for large files.
    let live_summary = match settings.live {
        Some(true) => "enabled (single check)",
        Some(false) => "disabled",
        None => "unchanged",
    };
    let ports_summary = if settings.publish.is_empty() {
        "none".to_owned()
    } else {
        settings
            .publish
            .iter()
            .map(|p| match p.host_port {
                Some(h) => format!("{h}:{}", p.yard_port),
                None => format!("auto:{}", p.yard_port),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let limits_summary = if limit_parts.is_empty() {
        "unchanged".to_owned()
    } else {
        limit_parts.join(", ")
    };
    let servers_summary = if preset_servers.is_empty() {
        format!("{}", settings.allowed_servers.len())
    } else {
        format!(
            "{} (+{} from preset)",
            settings.allowed_servers.len(),
            preset_servers.len()
        )
    };
    let keys_summary = if matched_keys.is_empty() {
        "none".to_owned()
    } else {
        matched_keys
            .iter()
            .map(|(b, _)| escape_untrusted(b.name.as_bytes(), usize::MAX))
            .collect::<Vec<_>>()
            .join(", ")
    };
    write_line(out, "")?;
    write_line(
        out,
        &format!(
            "Summary: live={live_summary}; ports={ports_summary}; limits={limits_summary}; \
             servers={servers_summary}; variables={}; keys={keys_summary}",
            settings.env.len()
        ),
    )?;
    Ok(())
}

fn format_limits(settings: &ProjectSettings) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(mem) = settings.limits.memory_bytes {
        parts.push(format!("memory {}", format_bytes(mem)));
    }
    if let Some(procs) = settings.limits.max_processes {
        parts.push(format!("max_processes {procs}"));
    }
    if let Some(cpus) = settings.limits.cpu_quota_percent {
        parts.push(format!("cpus {}", format_cpus(cpus)));
    }
    if let Some(secs) = settings.limits.runtime_limit_secs {
        parts.push(format!("time_limit {}", format_duration(secs)));
    }
    if let Some(tmp) = settings.tmpfs_size_bytes {
        parts.push(format!("tmp_size {}", format_bytes(tmp)));
    }
    parts
}

fn format_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn format_cpus(percent: u32) -> String {
    if percent.is_multiple_of(100) {
        format!("{}", percent / 100)
    } else {
        let s = format!("{:.2}", f64::from(percent) / 100.0);
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

fn format_duration(secs: u64) -> String {
    if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    if bytes.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Same(&'a [u8]),
    Remove(&'a [u8]),
    Add(&'a [u8]),
}

/// Shortest-edit-script line diff (Myers O(ND)). Returns `None` if edit distance exceeds
/// `max_edits` so callers never silently display a truncated partial diff.
fn myers_diff<'a>(a: &[&'a [u8]], b: &[&'a [u8]], max_edits: usize) -> Option<Vec<DiffOp<'a>>> {
    let n = a.len();
    let m = b.len();
    if n == 0 && m == 0 {
        return Some(Vec::new());
    }
    let limit = (n + m).min(max_edits);
    let offset = limit as isize;
    let mut v = vec![0usize; 2 * limit + 1];
    let mut trace: Vec<Vec<usize>> = Vec::new();

    let mut found_d = None;
    'outer: for d in 0..=limit {
        let d_isize = d as isize;
        trace.push(v[(offset - d_isize) as usize..=(offset + d_isize) as usize].to_vec());
        let mut k = -d_isize;
        while k <= d_isize {
            let ki = (k + offset) as usize;
            let mut x = if d == 0 {
                0
            } else if k == -d_isize || (k != d_isize && v[ki - 1] < v[ki + 1]) {
                v[ki + 1]
            } else {
                v[ki - 1] + 1
            };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[ki] = x;
            if x >= n && y >= m {
                found_d = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }

    let found_d = found_d?;
    let mut ops = Vec::with_capacity(n.max(m) + found_d);
    let (mut x, mut y) = (n, m);
    for d in (1..=found_d).rev() {
        let d_isize = d as isize;
        let prev = &trace[d];
        let k = x as isize - y as isize;
        let prev_k = if k == -d_isize
            || (k != d_isize && prev[(k - 1 + d_isize) as usize] < prev[(k + 1 + d_isize) as usize])
        {
            k + 1
        } else {
            k - 1
        };
        let prev_x = prev[(prev_k + d_isize) as usize];
        let prev_y = (prev_x as isize - prev_k) as usize;
        while x > prev_x && y > prev_y {
            ops.push(DiffOp::Same(a[x - 1]));
            x -= 1;
            y -= 1;
        }
        if x == prev_x {
            ops.push(DiffOp::Add(b[y - 1]));
            y -= 1;
        } else {
            ops.push(DiffOp::Remove(a[x - 1]));
            x -= 1;
        }
    }
    while x > 0 && y > 0 {
        ops.push(DiffOp::Same(a[x - 1]));
        x -= 1;
        y -= 1;
    }
    ops.reverse();
    Some(ops)
}

/// Real line diff that trims the common prefix/suffix, runs Myers O(ND) on the middle, and shows
/// every changed line completely without line or changed-line truncation. Only unchanged lines
/// between changes are collapsed with an explicit count. If the edit distance exceeds the search
/// bound, states so plainly instead of showing a partial diff.
fn format_escaped_diff(
    old_digest: &str,
    old_bytes: &[u8],
    new_bytes: &[u8],
    to_review: Option<&Path>,
) -> String {
    format_escaped_diff_with_bound(old_digest, old_bytes, new_bytes, to_review, MAX_MYERS_EDITS)
}

fn format_escaped_diff_with_bound(
    old_digest: &str,
    old_bytes: &[u8],
    new_bytes: &[u8],
    to_review: Option<&Path>,
    max_edits: usize,
) -> String {
    let mut out = format!("Changes from latest approved version ({old_digest}):");
    let old_lines = split_lines(old_bytes);
    let new_lines = split_lines(new_bytes);

    let prefix = old_lines
        .iter()
        .zip(&new_lines)
        .take_while(|(a, b)| a == b)
        .count();
    let old_rem = &old_lines[prefix..];
    let new_rem = &new_lines[prefix..];
    let suffix = old_rem
        .iter()
        .rev()
        .zip(new_rem.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let old_mid = &old_rem[..old_rem.len() - suffix];
    let new_mid = &new_rem[..new_rem.len() - suffix];

    let Some(mid_ops) = myers_diff(old_mid, new_mid, max_edits) else {
        if let Some(root) = to_review {
            let approve = approve_at(root, "sandyard approve");
            out.push_str(&format!(
                "\nThe changes are too many to show here. Run `{approve}` to review the whole file."
            ));
        } else {
            out.push_str("\nThe changes are too many to show here. Read the whole file above.");
        }
        return out;
    };

    let mut ops = Vec::with_capacity(prefix + mid_ops.len() + suffix);
    for line in &old_lines[..prefix] {
        ops.push(DiffOp::Same(line));
    }
    ops.extend(mid_ops);
    for line in &old_lines[old_lines.len() - suffix..] {
        ops.push(DiffOp::Same(line));
    }

    let mut include = vec![false; ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, DiffOp::Same(_)) {
            let start = idx.saturating_sub(DIFF_CONTEXT_LINES);
            let end = (idx + DIFF_CONTEXT_LINES + 1).min(ops.len());
            for slot in &mut include[start..end] {
                *slot = true;
            }
        }
    }

    let mut emitted_any = false;
    let mut skipped_same = 0usize;
    for (idx, op) in ops.iter().enumerate() {
        if !include[idx] {
            if emitted_any {
                skipped_same += 1;
            }
            continue;
        }
        if skipped_same > 0 {
            let noun = if skipped_same == 1 { "line" } else { "lines" };
            out.push_str(&format!("\n... ({skipped_same} unchanged {noun} omitted)"));
            skipped_same = 0;
        }
        emitted_any = true;
        let (sigil, line) = match *op {
            DiffOp::Same(l) => (' ', l),
            DiffOp::Remove(l) => ('-', l),
            DiffOp::Add(l) => ('+', l),
        };
        out.push('\n');
        out.push(sigil);
        out.push(' ');
        out.push_str(&escape_for_display(line));
    }

    let old_nl = old_bytes.ends_with(b"\n");
    let new_nl = new_bytes.ends_with(b"\n");
    if old_nl != new_nl {
        if !old_bytes.is_empty() {
            out.push_str(if old_nl {
                "\n- (trailing newline)"
            } else {
                "\n- (no trailing newline)"
            });
        }
        if !new_bytes.is_empty() {
            out.push_str(if new_nl {
                "\n+ (trailing newline)"
            } else {
                "\n+ (no trailing newline)"
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Hardened approval store (`~/.local/share/sandyard/approvals/`)
// ---------------------------------------------------------------------------

fn blob_file_name(digest: &str) -> String {
    format!("{digest}.bytes")
}

fn symlink_store_refusal(path: &Path) -> Refusal {
    Refusal::new(
        RefusalKind::UnsafeFolder,
        format!(
            "The approval store path {path:?} is a symbolic link, which Sandyard refuses to \
             follow."
        ),
    )
    .with_hint(
        "Remove or replace the symbolic link with a private directory (mode 0700), then repeat \
         the command for this project.",
    )
}

fn resolved_store_dir_path(paths: &SandyardPaths) -> SandyardResult<(PathBuf, bool)> {
    let raw = approvals_dir_path(paths)?;
    let xdg_prefix = raw
        .ancestors()
        .nth(2)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| refuse("invalid approval store directory path"))?;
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

fn ensure_store_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, File)> {
    let (dir_path, _) = resolved_store_dir_path(paths)?;
    if dir_path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(symlink_store_refusal(&dir_path));
    }
    let checked = ensure_private_dir(&dir_path)?;
    let fd: File = checked.into_fd().into();
    private(&fd).map_err(at(&dir_path))?;
    Ok((dir_path, fd))
}

fn open_existing_store_dir(paths: &SandyardPaths) -> SandyardResult<(PathBuf, Option<File>)> {
    let (dir_path, prefix_exists) = resolved_store_dir_path(paths)?;
    if !prefix_exists {
        return Ok((dir_path, None));
    }
    let prefix = dir_path
        .ancestors()
        .nth(2)
        .ok_or_else(|| refuse("invalid approval store directory path"))?;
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
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(symlink_store_refusal(&cur_path));
            }
            Err(e) => return Err(at(&cur_path)(error(e))),
        }
    }
    private(&cur).map_err(at(&dir_path))?;
    Ok((dir_path, Some(cur)))
}

fn lock_store_dir(dir: &File, dir_path: &Path) -> SandyardResult<File> {
    private(dir).map_err(at(dir_path))?;
    let lock_file = File::open(pinned(dir))
        .map_err(error)
        .map_err(at(dir_path))?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(lock_file),
            Err(TryLockError::Error(e)) => return Err(error(e)),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(LOCK_POLL_INTERVAL);
            }
            Err(_) => {
                return Err(Refusal::new(
                    RefusalKind::YardBusy,
                    "Another command of Sandyard still uses the approval store.",
                )
                .with_hint("Try again in a moment."));
            }
        }
    }
}

fn ensure_project_dir(
    store_dir: &File,
    store_path: &Path,
    grant_id: &str,
) -> SandyardResult<(File, bool)> {
    private(store_dir).map_err(at(store_path))?;
    let proj_path = store_path.join(grant_id);
    let created = match mkdir(store_dir, Path::new(grant_id)) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => return Err(at(&proj_path)(error(e))),
    };
    let dir = match child(store_dir, Path::new(grant_id)) {
        Ok(d) => d,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(damaged_record_refusal(
                &proj_path,
                "project approval entry is a symbolic link",
            ));
        }
        Err(e) => return Err(at(&proj_path)(error(e))),
    };
    private(&dir).map_err(|e| damaged_record_refusal(&proj_path, &e.message))?;
    sync_dir(store_dir).map_err(error).map_err(at(store_path))?;
    Ok((dir, created))
}

fn damaged_state(
    proj_path: PathBuf,
    proj_dir: Option<File>,
    reason: impl Into<String>,
) -> SandyardResult<(PathBuf, Option<File>, ProjectState)> {
    Ok((
        proj_path,
        proj_dir,
        ProjectState::Damaged {
            reason: reason.into(),
        },
    ))
}

fn load_project_state(
    store_dir: &File,
    store_path: &Path,
    grant_id: &str,
) -> SandyardResult<(PathBuf, Option<File>, ProjectState)> {
    private(store_dir).map_err(at(store_path))?;
    let proj_path = store_path.join(grant_id);
    let proj_dir = match child(store_dir, Path::new(grant_id)) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok((proj_path, None, ProjectState::Empty));
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return damaged_state(proj_path, None, "project approval entry is a symbolic link");
        }
        Err(e) => return damaged_state(proj_path, None, e.to_string()),
    };
    if let Err(e) = private(&proj_dir) {
        return damaged_state(proj_path, Some(proj_dir), e.message);
    }
    let index_entry = match child(&proj_dir, Path::new(STORE_INDEX_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let entries = match names(&proj_dir) {
                Ok(e) => e,
                Err(err) => return damaged_state(proj_path, Some(proj_dir), err.message),
            };
            let mut blobs: Vec<String> = entries
                .into_iter()
                .filter(|n| n.ends_with(".bytes"))
                .collect();
            blobs.sort();
            let state = if blobs.is_empty() {
                ProjectState::Empty
            } else {
                ProjectState::MissingIndex { blobs }
            };
            return Ok((proj_path, Some(proj_dir), state));
        }
        Err(e) => return damaged_state(proj_path, Some(proj_dir), format!("index.json: {e}")),
    };
    let meta = match regular(&index_entry) {
        Ok(m) => m,
        Err(e) => {
            return damaged_state(
                proj_path,
                Some(proj_dir),
                format!("index.json: {}", e.message),
            );
        }
    };
    if meta.len() > MAX_INDEX_FILE_BYTES {
        return damaged_state(
            proj_path,
            Some(proj_dir),
            "approval index exceeds size limit",
        );
    }
    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let read_res = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(pinned(&index_entry))
        .and_then(|f| f.take(MAX_INDEX_FILE_BYTES + 1).read_to_end(&mut raw));
    if let Err(e) = read_res {
        return damaged_state(
            proj_path,
            Some(proj_dir),
            format!("could not read index.json: {e}"),
        );
    }
    if raw.len() as u64 > MAX_INDEX_FILE_BYTES {
        return damaged_state(
            proj_path,
            Some(proj_dir),
            "approval index exceeds size limit",
        );
    }
    let record: ApprovalRecord = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => {
            return damaged_state(
                proj_path,
                Some(proj_dir),
                format!("corrupt approval index: {e}"),
            );
        }
    };
    if record.schema_version != STORE_SCHEMA_VERSION {
        return damaged_state(
            proj_path,
            Some(proj_dir),
            format!(
                "unsupported approval index version {}",
                record.schema_version
            ),
        );
    }
    if let Err(e) = record.project.validate() {
        return damaged_state(proj_path, Some(proj_dir), e.message);
    }
    if record.project.id != grant_id {
        return damaged_state(
            proj_path,
            Some(proj_dir),
            "stored project grant ID does not match folder name",
        );
    }
    let mut seen = BTreeSet::new();
    for entry in &record.versions {
        if let Err(e) = validate_hex_digest(&entry.digest, "stored digest") {
            return damaged_state(proj_path, Some(proj_dir), e.message);
        }
        if !seen.insert(entry.digest.as_str()) {
            return damaged_state(
                proj_path,
                Some(proj_dir),
                format!("duplicate digest in approval index: {}", entry.digest),
            );
        }
    }
    Ok((proj_path, Some(proj_dir), ProjectState::Valid(record)))
}

fn clear_leftover() -> String {
    format!(
        "`{}` removes the leftover file and revokes all approvals for this project, including \
         permission to run without the settings file.",
        in_project("sandyard approve --revoke-all")
    )
}

/// A single-version revocation needs an index that names that version.
fn unindexed(e: Refusal) -> Refusal {
    e.with_hint(clear_leftover())
}

/// The two ways out for one stored version that cannot be used.
fn one_or_all(digest: &str) -> String {
    format!(
        "Run `{}` or `{}`.",
        in_project(&format!("sandyard approve --revoke {digest}")),
        in_project("sandyard approve --revoke-all")
    )
}

fn load_verified_blob(proj_dir: &File, proj_path: &Path, digest: &str) -> SandyardResult<Vec<u8>> {
    validate_hex_digest(digest, "stored digest")?;
    let name = blob_file_name(digest);
    let blob_path = proj_path.join(&name);
    let entry = match child(proj_dir, Path::new(&name)) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!("Stored bytes for approved version {digest} are missing."),
            )
            .with_hint(format!(
                "Run `{}` to remove the missing version, or `{}` to clear all approvals.",
                in_project(&format!("sandyard approve --revoke {digest}")),
                in_project("sandyard approve --revoke-all")
            )));
        }
        Err(e) => {
            return Err(Refusal::new(
                RefusalKind::UnsafeFolder,
                format!("Could not open stored bytes for {digest} ({blob_path:?}): {e}"),
            )
            .with_hint(one_or_all(digest)));
        }
    };
    let meta = regular(&entry).map_err(|e| {
        Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("Stored bytes for {digest} ({blob_path:?}): {}", e.message),
        )
        .with_hint(one_or_all(digest))
    })?;
    if meta.len() > MAX_SETTINGS_FILE_BYTES {
        return Err(damaged_record_refusal(
            proj_path,
            "stored approval file exceeds size limit",
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(pinned(&entry))
        .map_err(|e| damaged_record_refusal(proj_path, &format!("{name}: {e}")))?
        .take(MAX_SETTINGS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| damaged_record_refusal(proj_path, &format!("{name}: {e}")))?;
    if bytes.len() as u64 > MAX_SETTINGS_FILE_BYTES {
        return Err(damaged_record_refusal(
            proj_path,
            "stored approval file exceeds size limit",
        ));
    }
    let actual = sha256_hex(&bytes);
    if actual != digest {
        return Err(Refusal::new(
            RefusalKind::UnsafeFolder,
            format!("Stored approval digest mismatch for {digest}: got {actual}."),
        )
        .with_hint(one_or_all(digest)));
    }
    Ok(bytes)
}

/// As with a new version or revocation, the new index can already stand after a failed flush.
fn write_absence_change(
    store_dir: &File,
    store_path: &Path,
    proj_dir: &File,
    proj_path: &Path,
    record: &ApprovalRecord,
    after_stage: Option<IndexWriteHook>,
) -> SandyardResult<()> {
    if let Err(err) = write_record(proj_dir, proj_path, record, after_stage) {
        let saved = load_project_state(store_dir, store_path, &record.project.id);
        if !matches!(saved, Ok((_, _, ProjectState::Valid(saved))) if saved == *record) {
            return Err(err);
        }
        let state = if record.absent {
            "Absence is approved"
        } else {
            "Absence approval is withdrawn"
        };
        return Err(Refusal::new(
            err.kind,
            format!("{state}, but the disk did not confirm it."),
        )
        .with_hint(format!(
            "Check the disk. `{}` shows what is approved.",
            in_project("sandyard approve --list")
        )));
    }
    Ok(())
}

fn write_record(
    proj_dir: &File,
    proj_path: &Path,
    record: &ApprovalRecord,
    after_stage: Option<IndexWriteHook>,
) -> SandyardResult<()> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| Refusal::new(RefusalKind::InternalError, e.to_string()))?;
    if bytes.len() as u64 > MAX_INDEX_FILE_BYTES {
        return Err(invalid_rules(format!(
            "The approval index would exceed {MAX_INDEX_FILE_BYTES} bytes. Nothing was saved."
        ))
        .with_hint(format!(
            "List the approvals with `{}`. To remove an unused version, replace DIGEST in \
             `{}` with its digest.",
            in_project("sandyard approve --list"),
            in_project("sandyard approve --revoke DIGEST")
        )));
    }
    write_atomic_locked(proj_dir, proj_path, STORE_INDEX_FILE, &bytes, after_stage)
}

fn write_error_to_refusal(file_path: &Path, existed: bool, err: io::Error) -> Refusal {
    let is_full = err.kind() == ErrorKind::StorageFull || err.raw_os_error() == Some(libc::ENOSPC);
    if is_full {
        let msg = if existed {
            format!(
                "No space left on disk while updating {file_path:?}; the existing file was left \
                 unchanged."
            )
        } else {
            format!("No space left on disk while creating {file_path:?}; nothing was written.")
        };
        return Refusal::new(RefusalKind::DiskReserveLow, msg)
            .with_hint("Free disk space and try again.");
    }
    let msg = if existed {
        format!("Could not update {file_path:?} (the existing file was left unchanged): {err}")
    } else {
        format!("Could not create {file_path:?}: {err}")
    };
    Refusal::new(RefusalKind::InternalError, msg)
}

fn write_atomic_locked(
    dir: &File,
    dir_path: &Path,
    file_name: &str,
    bytes: &[u8],
    after_stage: Option<IndexWriteHook>,
) -> SandyardResult<()> {
    private(dir).map_err(at(dir_path))?;
    let file_path = dir_path.join(file_name);
    let existed = match optional(dir, file_name).map_err(at(&file_path))? {
        Some(existing) => {
            let m = existing.metadata().map_err(error).map_err(at(&file_path))?;
            owned(&m).map_err(at(&file_path))?;
            if !m.is_file() {
                return Err(at(&file_path)(refuse("destination is not a regular file")));
            }
            true
        }
        None => false,
    };

    let temp_name = format!(".{file_name}.tmp");
    let temp_path = dir_path.join(&temp_name);
    if let Some(stale) = optional(dir, &temp_name).map_err(at(&temp_path))? {
        let m = stale.metadata().map_err(error).map_err(at(&temp_path))?;
        owned(&m).map_err(at(&temp_path))?;
        if m.is_dir() {
            return Err(at(&temp_path)(refuse(
                "unexpected directory at staging path",
            )));
        }
        fs::remove_file(pinned(dir).join(&temp_name))
            .map_err(error)
            .map_err(at(&temp_path))?;
    }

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
                "staging file did not acquire private 0600 mode",
            ));
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        if let Some(hook) = after_stage {
            hook(dir_path)?;
        }
        fs::rename(&temp_pinned, &dest_pinned)?;
        sync_dir(dir)
    };
    if let Err(e) = replace() {
        let _ = fs::remove_file(&temp_pinned);
        return Err(write_error_to_refusal(&file_path, existed, e));
    }
    Ok(())
}

fn remove_file_if_present(dir: &File, dir_path: &Path, name: &str) -> SandyardResult<()> {
    let path = dir_path.join(name);
    match child(dir, Path::new(name)) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return fs::remove_file(pinned(dir).join(name))
                .map_err(error)
                .map_err(at(&path));
        }
        Err(e) => return Err(at(&path)(error(e))),
        Ok(entry) => {
            let m = entry.metadata().map_err(error).map_err(at(&path))?;
            owned(&m).map_err(at(&path))?;
            if m.is_dir() {
                return Err(at(&path)(refuse("expected regular file")));
            }
        }
    }
    fs::remove_file(pinned(dir).join(name))
        .map_err(error)
        .map_err(at(&path))
}

fn cleanup_empty_project_dir(store_dir: &File, proj_dir: &File, name: &str) {
    if names(proj_dir).is_ok_and(|entries| entries.is_empty()) {
        let _ = fs::remove_dir(pinned(store_dir).join(name));
        let _ = sync_dir(store_dir);
    }
}

fn sync_dir(dir: &File) -> io::Result<()> {
    File::open(pinned(dir))?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::RunOptions;

    #[test]
    fn write_atomic_reaches_write_cleans_temp_and_reports_full_disk() {
        let tmp = tempfile::tempdir_in("target").unwrap();
        let dir_path = tmp.path().join("proj");
        fs::create_dir(&dir_path).unwrap();
        fs::set_permissions(&dir_path, Permissions::from_mode(0o700)).unwrap();
        let dir = anchor(&dir_path).unwrap();

        // 1. ENOSPC on a brand-new file: temp file is cleaned up, destination is absent, and
        // refusal is `DiskReserveLow` with "nothing was written".
        let err_new = write_atomic_locked(
            &dir,
            &dir_path,
            "index.json",
            b"first",
            Some(Box::new(|_| {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })),
        )
        .unwrap_err();
        assert_eq!(err_new.kind, RefusalKind::DiskReserveLow, "{err_new}");
        assert!(err_new.message.contains("nothing was written"), "{err_new}");
        assert!(!dir_path.join("index.json").exists());
        assert!(!dir_path.join(".index.json.tmp").exists());

        // 2. Non-ENOSPC error on a brand-new file says "Could not create", not "unchanged".
        let err_other = write_atomic_locked(
            &dir,
            &dir_path,
            "index.json",
            b"first",
            Some(Box::new(|_| Err(io::Error::other("disk io error")))),
        )
        .unwrap_err();
        assert_eq!(err_other.kind, RefusalKind::InternalError, "{err_other}");
        assert!(
            err_other.message.contains("Could not create"),
            "{err_other}"
        );
        assert!(!err_other.message.contains("unchanged"), "{err_other}");
        assert!(!dir_path.join(".index.json.tmp").exists());

        // 3. Successful write + ENOSPC on update: temp file is cleaned up, existing file is
        // unchanged, and refusal is `DiskReserveLow` with "existing file was left unchanged".
        write_atomic_locked(&dir, &dir_path, "index.json", b"first", None).unwrap();
        let mut open_old = File::open(dir_path.join("index.json")).unwrap();
        let err_upd = write_atomic_locked(
            &dir,
            &dir_path,
            "index.json",
            b"second",
            Some(Box::new(|_| {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })),
        )
        .unwrap_err();
        assert_eq!(err_upd.kind, RefusalKind::DiskReserveLow, "{err_upd}");
        assert!(
            err_upd
                .message
                .contains("the existing file was left unchanged"),
            "{err_upd}"
        );
        assert_eq!(fs::read(dir_path.join("index.json")).unwrap(), b"first");
        assert!(!dir_path.join(".index.json.tmp").exists());

        // 4. Atomic replacement leaves an already-open descriptor reading the old bytes while
        // the path reads the new bytes.
        write_atomic_locked(&dir, &dir_path, "index.json", b"second", None).unwrap();
        let mut old_bytes = Vec::new();
        open_old.read_to_end(&mut old_bytes).unwrap();
        assert_eq!(old_bytes, b"first");
        assert_eq!(fs::read(dir_path.join("index.json")).unwrap(), b"second");
    }

    #[test]
    fn myers_diff_reconstructs_both_sides_and_respects_edit_bound() {
        let old_text: String = (0..60).map(|i| format!("line-{i}\n")).collect();
        let mut new_lines: Vec<String> = (0..60).map(|i| format!("line-{i}")).collect();
        new_lines[0] = "changed-first".into();
        new_lines[25] = "changed-mid-a".into();
        new_lines[40] = "changed-mid-b".into();
        new_lines[59] = "allowed_servers = [\"last.example\"]".into();
        let new_text = format!("{}\n", new_lines.join("\n"));

        let a = split_lines(old_text.as_bytes());
        let b = split_lines(new_text.as_bytes());
        let ops = myers_diff(&a, &b, MAX_MYERS_EDITS).unwrap();
        let rebuilt_old: Vec<&[u8]> = ops
            .iter()
            .filter_map(|op| match *op {
                DiffOp::Same(l) | DiffOp::Remove(l) => Some(l),
                DiffOp::Add(_) => None,
            })
            .collect();
        let rebuilt_new: Vec<&[u8]> = ops
            .iter()
            .filter_map(|op| match *op {
                DiffOp::Same(l) | DiffOp::Add(l) => Some(l),
                DiffOp::Remove(_) => None,
            })
            .collect();
        assert_eq!(rebuilt_old, a);
        assert_eq!(rebuilt_new, b);

        // When edit distance exceeds the bound, never emit a partial diff.
        let bounded_preview = format_escaped_diff_with_bound(
            "deadbeef",
            old_text.as_bytes(),
            new_text.as_bytes(),
            None,
            2,
        );
        assert!(
            bounded_preview
                .contains("The changes are too many to show here. Read the whole file above."),
            "{bounded_preview}"
        );
        assert!(!bounded_preview.contains("\n- "), "{bounded_preview}");
        let bounded_capture = format_escaped_diff_with_bound(
            "deadbeef",
            old_text.as_bytes(),
            new_text.as_bytes(),
            Some(Path::new("/shop")),
            2,
        );
        assert!(
            bounded_capture
                .contains("Run `sandyard approve --project /shop` to review the whole file."),
            "{bounded_capture}"
        );
        assert!(!bounded_capture.contains("\n+ "), "{bounded_capture}");
    }

    const FULL_SETTINGS: &str = r#"
preset = "claude"
allowed_servers = ["api.example.org:8443", "example.org:443"]
live = true
publish = ["3000", "18080:8080"]

[env]
ALPHA = "from-settings"
ZETA = "also-settings"

[limits]
memory = "512MB"
max_processes = 64
tmp_size = "128MB"
"#;

    fn bare_request() -> RunRequest {
        RunRequest {
            options: RunOptions::default(),
            project_dir: PathBuf::from("/tmp/sandyard-test-project"),
            preset: None,
            command: Vec::new(),
            yard: None,
            unattended_flag: false,
            overrides: RunOverrides::default(),
            resolve: false,
            resolve_command: String::new(),
            live: false,
            read_only: Vec::new(),
            env: Vec::new(),
            detach_keys: None,
        }
    }

    fn approved(text: &str) -> ApprovedSettings {
        ApprovedSettings {
            digest: "test-digest".to_owned(),
            settings: parse_settings(text.as_bytes()).unwrap(),
        }
    }

    fn publish(host_port: Option<u16>, yard_port: u16) -> PublishSpec {
        PublishSpec {
            host_port,
            yard_port,
        }
    }

    #[test]
    fn the_command_line_wins_over_the_settings_and_they_fill_what_it_leaves_open() {
        let settings = approved(FULL_SETTINGS);
        let expected_from_settings = LaunchInputs {
            preset: Some(PresetKind::Claude),
            env: vec![
                "ALPHA=from-settings".to_owned(),
                "ZETA=also-settings".to_owned(),
            ],
            live: true,
            publish: vec![publish(None, 3000), publish(Some(18080), 8080)],
            rules: ProjectRules {
                servers: vec![
                    AllowedServer {
                        host: "api.example.org".to_owned(),
                        port: 8443,
                    },
                    AllowedServer {
                        host: "example.org".to_owned(),
                        port: 443,
                    },
                ],
                limits: RunOverrides {
                    memory_bytes: Some(512 * 1024 * 1024),
                    max_processes: Some(64),
                    ..RunOverrides::default()
                },
                tmpfs_size_bytes: Some(128 * 1024 * 1024),
            },
            settings_digest: Some("test-digest".to_owned()),
        };
        assert_eq!(
            launch_inputs(&bare_request(), Some(&settings)),
            expected_from_settings
        );

        let mut request = bare_request();
        request.preset = Some(PresetKind::Codex);
        request.command = vec!["my-tool".to_owned()];
        request.live = true;
        request.env = vec!["ALPHA=from-command".to_owned(), "CLI_ONLY=yes".to_owned()];
        request.options.publish = vec![publish(None, 9000)];
        // The limit options of the command line stay a layer of their own.
        request.overrides = RunOverrides {
            memory_bytes: Some(99),
            ..RunOverrides::default()
        };
        let mut expected = expected_from_settings;
        expected.preset = Some(PresetKind::Codex);
        expected.env = vec![
            "ZETA=also-settings".to_owned(),
            "ALPHA=from-command".to_owned(),
            "CLI_ONLY=yes".to_owned(),
        ];
        expected.publish = vec![publish(None, 9000)];
        assert_eq!(launch_inputs(&request, Some(&settings)), expected);
    }

    #[test]
    fn a_command_of_the_owner_takes_no_preset_from_the_settings() {
        let settings = approved(FULL_SETTINGS);

        let mut request = bare_request();
        request.command = vec!["my-tool".to_owned()];
        let inputs = launch_inputs(&request, Some(&settings));
        assert_eq!(inputs.preset, None);
        assert_eq!(
            inputs.env,
            vec![
                "ALPHA=from-settings".to_owned(),
                "ZETA=also-settings".to_owned()
            ]
        );
        assert_eq!(
            inputs.publish,
            vec![publish(None, 3000), publish(Some(18080), 8080)]
        );
        assert_eq!(inputs.rules.servers.len(), 2);
        assert!(inputs.live);

        // Control: without a command, the preset of the settings counts.
        let inputs = launch_inputs(&bare_request(), Some(&settings));
        assert_eq!(inputs.preset, Some(PresetKind::Claude));
    }

    #[test]
    fn a_variable_of_the_command_line_replaces_the_one_of_the_settings() {
        let settings = approved(
            r#"
[env]
ALPHA = "settings-alpha"
BETA = "settings-beta"
"#,
        );
        let mut request = bare_request();
        request.env = vec![
            "beta=from-command".to_owned(),
            "NO_EQUALS".to_owned(),
            "PAIR=a=b".to_owned(),
        ];
        let inputs = launch_inputs(&request, Some(&settings));
        assert_eq!(
            inputs.env,
            vec![
                "ALPHA=settings-alpha".to_owned(),
                "beta=from-command".to_owned(),
                "NO_EQUALS".to_owned(),
                "PAIR=a=b".to_owned(),
            ]
        );
    }

    #[test]
    fn live_and_ports_can_be_switched_off_for_one_start() {
        let settings = approved(FULL_SETTINGS);

        let mut request = bare_request();
        request.options.no_live = true;
        assert!(!launch_inputs(&request, Some(&settings)).live);

        let mut request = bare_request();
        request.options.no_publish = true;
        assert_eq!(launch_inputs(&request, Some(&settings)).publish, Vec::new());

        let mut request = bare_request();
        request.options.publish = vec![publish(None, 9000)];
        assert_eq!(
            launch_inputs(&request, Some(&settings)).publish,
            vec![publish(None, 9000)]
        );
    }

    #[test]
    fn without_settings_only_the_command_line_counts() {
        let mut request = bare_request();
        request.preset = Some(PresetKind::Grok);
        request.command = vec!["tool".to_owned()];
        request.live = true;
        request.env = vec!["A=1".to_owned()];
        request.options.publish = vec![publish(None, 1234)];
        // The limit options of the command line are not project limits.
        request.overrides = RunOverrides {
            memory_bytes: Some(42),
            ..RunOverrides::default()
        };
        assert_eq!(
            launch_inputs(&request, None),
            LaunchInputs {
                preset: Some(PresetKind::Grok),
                env: vec!["A=1".to_owned()],
                live: true,
                publish: vec![publish(None, 1234)],
                rules: ProjectRules::default(),
                settings_digest: None,
            }
        );
    }

    #[test]
    fn env_refusals_of_the_settings_do_not_mention_e() {
        let many = (0..33)
            .map(|n| format!("V{n} = \"1\""))
            .collect::<Vec<_>>()
            .join("\n");
        for text in [
            "[env]\n1BAD = \"1\"\n".to_owned(),
            "[env]\nA_VAR = \"1\"\na_var = \"2\"\n".to_owned(),
            format!("[env]\n{many}\n"),
            "[env]\nGITHUB_TOKEN = \"x\"\n".to_owned(),
        ] {
            let err = parse_settings(text.as_bytes()).unwrap_err();
            let hint = err.hint.clone().unwrap_or_default();
            assert!(
                !err.message.contains("-e") && !hint.contains("-e"),
                "{} / {hint}",
                err.message
            );
            assert!(!hint.is_empty(), "{}", err.message);
        }
        let plain = parse_settings(b"[env]\n1BAD = \"1\"\n").unwrap_err();
        assert_eq!(
            plain.hint.as_deref(),
            Some("Use a plain name: up to 128 letters, digits and `_`, not starting with a digit.")
        );
        let twice = parse_settings(b"[env]\nA_VAR = \"1\"\na_var = \"2\"\n").unwrap_err();
        assert_eq!(twice.hint.as_deref(), Some("Give each name once."));
        let too_many = parse_settings(format!("[env]\n{many}\n").as_bytes()).unwrap_err();
        assert_eq!(too_many.hint.as_deref(), Some("Give at most 32 variables."));
    }

    #[test]
    fn no_project_can_ask_for_the_whole_guarantee() {
        // Positive control: a limit that a project may ask for.
        parse_settings(b"[limits]\nmemory = \"1GiB\"\n").unwrap();
        for text in [
            "guarantee_memory = true\n",
            "guarantee-memory = true\n",
            "guaranteed_memory = \"1GiB\"\n",
            "guaranteed-memory = \"1GiB\"\n",
            "[limits]\nguarantee_memory = true\n",
            "[limits]\nguarantee-memory = true\n",
            "[limits]\nguaranteed_memory = \"1GiB\"\n",
            "[limits]\nguaranteed-memory = \"1GiB\"\n",
        ] {
            let err = parse_settings(text.as_bytes()).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
            assert_eq!(
                err.hint.as_deref(),
                Some(GUARANTEE_OPTION_HINT),
                "{text:?}: {}",
                err.message
            );
        }
        // Any other table is also refused.
        for text in [
            "[shared]\nguarantee_memory = true\n",
            "[other]\nguarantee_memory = true\n",
        ] {
            let err = parse_settings(text.as_bytes()).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
        }
        // Unrelated unknown keys do not carry the guarantee-option hint.
        for text in ["extra_top = true\n", "[limits]\nextra_limit = 1\n"] {
            let err = parse_settings(text.as_bytes()).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
            assert_eq!(err.hint, None, "{text:?}");
        }
    }

    #[test]
    fn no_project_can_name_a_model_server() {
        // Positive control: valid project settings parse cleanly.
        parse_settings(b"preset = \"claude\"\n").unwrap();
        for text in [
            "model_server = \"local\"\n",
            "model-server = \"local\"\n",
            "model = \"local\"\n",
            "models = [\"local\"]\n",
            "[model]\naddress = \"127.0.0.1:8443\"\n",
            "[model_server]\nname = \"local\"\n",
            "[model_servers.local]\naddress = \"127.0.0.1:8443\"\n",
        ] {
            let err = parse_settings(text.as_bytes()).unwrap_err();
            assert_eq!(err.kind, RefusalKind::InvalidRules, "{text:?}");
            assert!(
                err.message.contains("unknown field"),
                "{text:?}: {}",
                err.message
            );
        }
    }
}
