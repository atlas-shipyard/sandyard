//! Claude Code agent preset.
//!
//! The values were found with Claude Code 2.1.346 with a real sign-in.
//!
//! Known limits:
//! - The files in `STATE` are never locked. Only the keys in `SWITCHES` are taken out of them
//!   before each start.
//! - `hasClaudeMdExternalIncludesApproved` stays in them. With it, the `CLAUDE.md` of the project
//!   loads files from the home of the yard without a question, and `sandyard diff` does not show
//!   those. The agent could write the same text into `CLAUDE.md` itself.
//! - `.config/anthropic` in the home is not locked either. Claude Code reads profiles there at every
//!   start. While the yard has no sign-in, a profile that an earlier run has left decides where
//!   `claude -p` sends its requests and with which key, among the servers that the yard allows. A
//!   start writes nothing there. But the texts of Claude Code say that `/login` with a Console
//!   account makes such a profile, so a lock could break that sign-in, which nobody has tried yet.
//! - Auto memory stays on, because it belongs to the yard.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use serde::de::IgnoredAny;
use serde_json::{Deserializer, Result};

use super::PresetStartCheck;
use crate::folders::{child, error, owned, pinned, refuse, remove_child};
use crate::types::{
    AllowedServer, CheckedDir, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath,
    ProtectedRoot, Refusal, RefusalKind, SandyardResult, escape_control_chars,
};

pub const CHECKED_VERSION: &str = "2.1.346";

/// The model API server that a Claude Code key route binds to (port 443).
pub const KEY_HOST: &str = "api.anthropic.com";

/// Request timeout (ms) set for Claude Code only when `--model-server` is active: 30 minutes,
/// matching the model route's first-byte wait (`Times::default().first_byte`) so Claude Code does
/// not give up after its 10-minute default while a local server processes a long prompt.
pub const MODEL_API_TIMEOUT_MS: &str = "1800000";

/// Cap on mutable Claude Code state files read outside the yard (matches `wall.rs`).
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// Claude Code records the last 20 characters of an approved `ANTHROPIC_API_KEY`.
const APPROVED_KEY_SUFFIX_LEN: usize = 20;

/// For the message at the start, because the owner never sees the question itself.
pub const ACCEPTED_WARNING: &str = "\
Claude Code runs here without asking you before each step. It normally shows a warning about this \
first, and you must accept the responsibility for what it does. Sandyard accepts this in your \
name. Claude Code can change and delete everything in its yard, also its copy of your project, but \
not your own folder.";

/// The one sentence about the file in which the supervisor lists what it has blocked.
const BLOCKED_HINT: &str = "\
If a download or a connection fails, read /run/sandyard/blocked: it names each blocked server \
and the command with which the owner of this computer can allow it. \
Read /run/sandyard/yard.txt for this yard's current limits and access.";

/// Settings that must hold from the first start on. On the command line they win over the settings
/// files of the home and of the project, and over variables in `.claude.json`. Only the rules
/// of an organization are stronger, and the agent cannot write their stored copy: see `files`.
const SETTINGS: &str = concat!(
    // Accepts the warning above. Claude Code would save the answer in its settings file, which
    // is locked, and so it would ask at every start.
    r#"{"skipDangerousModePermissionPrompt": true, "#,
    // A project can switch on Claude Code's own sandbox. The yard is the wall here.
    r#""sandbox": {"enabled": false}, "#,
    // No updates: the program is read-only in the yard.
    r#""env": {"DISABLE_UPDATES": "1", "#,
    // The place of all settings, so that no other variable can move them around the locks. In the
    // environment of the yard, Claude Code would look for `.claude.json` there too.
    r#""CLAUDE_CONFIG_DIR": "/home/yard/.claude", "#,
    // No statistics and reports of errors. Their servers are blocked anyway, and each attempt
    // would appear in the log and in the hints for the owner.
    r#""CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "#,
    r#""DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1", "#,
    // No connectors and no plugins that come from the account or from the internet.
    r#""ENABLE_CLAUDEAI_MCP_SERVERS": "false", "#,
    r#""CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1"}}"#,
);

/// The files in which Claude Code looks for the account and its ordinary state. They must stay
/// writable, so the wall runs [`without_switches`] on each one that exists, before every start.
pub(super) const STATE: [&str; 3] = [
    ".claude.json",
    // Where this one exists, Claude Code takes it instead of the first.
    ".claude/.config.json",
    // The place for a Claude Code that starts with `CLAUDE_CONFIG_DIR`, like the ones that
    // Claude Code itself starts in a yard.
    ".claude/.claude.json",
];

/// The keys in these files with which an earlier run could decide what the next start does. They
/// were found with Claude Code 2.1.346. Look for new ones in each new version.
const SWITCHES: [&str; 6] = [
    // Variables for Claude Code itself. With `PATH` or `CLAUDE_CODE_SHELL_PREFIX`, programs of an
    // earlier run would start before any question to the model.
    "env",
    // Connects to a browser in spite of `--strict-mcp-config`, and writes files for browsers.
    "claudeInChromeDefaultEnabled",
    // Together they let `defaults import` load a file, also on Linux.
    "appleTerminalSetupInProgress",
    "appleTerminalBackupPath",
    // Opens the session for remote control through the owner's account. The second one is its old
    // name, which Claude Code still translates.
    "remoteControlAtStartup",
    "replBridgeEnabled",
];

/// Returns the Claude Code preset configuration (allowlisted servers, non-interactive flags,
/// protected settings paths, and sign-in location).
pub fn preset() -> SandyardResult<PresetSpec> {
    let server = |host: &str| AllowedServer {
        host: host.to_owned(),
        port: 443,
    };
    let locked = |kind| {
        move |name: &str| ProtectedPath {
            root: ProtectedRoot::YardHome,
            relative_path: [".claude", name].iter().collect(),
            kind,
        }
    };
    // Settings, keys and instructions that Claude Code reads at every start.
    let files = [
        "settings.json",
        "settings.local.json",
        "keybindings.json",
        "CLAUDE.md",
        // Stored copies of the rules of an organization, which are stronger than `SETTINGS`. An
        // agent could write a hook in there, or forbid the mode without questions.
        "remote-settings.json",
        "policy-limits.json",
        // Cached hybrid organization policy read at startup when present.
        "state/hybrid-settings.json",
    ];
    // Folders from which it loads instructions and programs.
    let folders = [
        "agents",
        "commands",
        "skills",
        "rules",
        "output-styles",
        "workflows",
        "plugins",
    ];
    let state = STATE.map(|name| ProtectedPath {
        root: ProtectedRoot::YardHome,
        relative_path: name.into(),
        kind: ProtectedEntryKind::File,
    });
    let files = files.map(locked(ProtectedEntryKind::File));
    let folders = folders.map(locked(ProtectedEntryKind::Directory));
    Ok(PresetSpec {
        kind: PresetKind::Claude,
        display_name: "Claude Code".to_owned(),
        default_servers: vec![
            // For the work.
            server("api.anthropic.com"),
            // For signing in, and later for renewing the sign-in.
            server("platform.claude.com"),
        ],
        command: [
            "claude",
            // No questions. The yard is the only wall.
            "--permission-mode",
            "bypassPermissions",
            // `.claude.json` holds the account and ordinary state beside settings, so it must
            // stay writable. An agent could add an MCP server there, which is a program that
            // starts with the next session. With this option Claude Code ignores all of them.
            "--strict-mcp-config",
            "--settings",
            SETTINGS,
            "--append-system-prompt",
            BLOCKED_HINT,
        ]
        .map(str::to_owned)
        .to_vec(),
        protected_paths: [&files[..], &folders[..], &state[..]].concat(),
        sign_in_rel_path: ".claude/.credentials.json".into(),
        blocked_hint_instruction: BLOCKED_HINT.to_owned(),
        // The variables of `SETTINGS` would lose here against those of a project.
        extra_env: Vec::new(),
    })
}

/// Maps a bound HTTP header name to the Claude Code credential environment variable.
fn key_var_for_header(header: &str) -> SandyardResult<&'static str> {
    if header.eq_ignore_ascii_case("x-api-key") {
        Ok("ANTHROPIC_API_KEY")
    } else if header.eq_ignore_ascii_case("authorization") {
        Ok("ANTHROPIC_AUTH_TOKEN")
    } else {
        Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Claude Code cannot use a key for {KEY_HOST} bound to header `{}`. \
                 Bind the key to `x-api-key` or `Authorization`.",
                escape_control_chars(header, false)
            ),
        ))
    }
}

/// Returns the environment variables that route Claude Code through a key route.
///
/// Claude Code sends `ANTHROPIC_API_KEY` in `x-api-key` and `ANTHROPIC_AUTH_TOKEN` in
/// `Authorization: Bearer`. Setting only `ANTHROPIC_BASE_URL` keeps a stored subscription sign-in
/// active and sends that OAuth token to the route, so the matching credential variable is always
/// set alongside the base URL, and any other bound header is refused.
pub(super) fn key_route_env(
    url: &str,
    header: &str,
    placeholder: &str,
) -> SandyardResult<Vec<(String, String)>> {
    let key_var = key_var_for_header(header)?;
    Ok(vec![
        ("ANTHROPIC_BASE_URL".to_owned(), url.to_owned()),
        (key_var.to_owned(), placeholder.to_owned()),
    ])
}

fn insert_settings_env(command: &mut [String], entries: &[(&str, &str)]) -> SandyardResult<()> {
    let Some(pos) = command.iter().position(|arg| arg == "--settings") else {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Claude Code preset command is missing --settings.",
        ));
    };
    let Some(slot) = command.get_mut(pos + 1) else {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Claude Code preset --settings flag has no value.",
        ));
    };
    let mut settings: serde_json::Value = serde_json::from_str(slot).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Claude Code preset settings JSON is invalid: {e}."),
        )
    })?;
    let env = settings
        .get_mut("env")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| {
            Refusal::new(
                RefusalKind::InternalError,
                "Claude Code preset settings JSON has no env object.",
            )
        })?;
    for &(name, value) in entries {
        env.insert(name.to_owned(), serde_json::Value::String(value.to_owned()));
    }
    *slot = serde_json::to_string(&settings).map_err(|e| {
        Refusal::new(
            RefusalKind::InternalError,
            format!("Claude Code preset settings JSON cannot be written: {e}."),
        )
    })?;
    Ok(())
}

/// Pins `ANTHROPIC_BASE_URL` inside the CLI `--settings` JSON so project settings cannot redirect
/// requests away from the key route. Leaves the command untouched when no key route is active.
pub(super) fn apply_key_route_args(command: &mut [String], url: &str) -> SandyardResult<()> {
    insert_settings_env(command, &[("ANTHROPIC_BASE_URL", url)])
}

/// Alternate provider, gateway, and proxy switches in Claude Code 2.1.346 that a project's
/// `.claude/settings*.json` could set to redirect requests away from `ANTHROPIC_BASE_URL` when a
/// key route is active. (`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` are set dynamically by `nono`
/// at launch with a per-run loopback port and token, so they cannot be pinned ahead of `nono`.)
const KEY_ROUTE_CLEARED_VARS: [&str; 11] = [
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_HTTP_PROXY",
    "CLAUDE_CODE_HTTPS_PROXY",
    "ALL_PROXY",
    "all_proxy",
];

/// Pins `ANTHROPIC_BASE_URL`, the matching credential variable (`ANTHROPIC_API_KEY` or
/// `ANTHROPIC_AUTH_TOKEN`) with this plan's ephemeral placeholder, and empty overrides for
/// alternate provider/gateway/proxy switches in the CLI `--settings` JSON so project
/// `.claude/settings.json` or `.claude/settings.local.json` cannot unset the key variable or
/// redirect Claude Code away from the key route.
pub(super) fn pin_key_in_settings(
    command: &mut [String],
    url: &str,
    header: &str,
    placeholder: &str,
) -> SandyardResult<()> {
    let key_var = key_var_for_header(header)?;
    let mut entries = Vec::with_capacity(2 + KEY_ROUTE_CLEARED_VARS.len());
    entries.push(("ANTHROPIC_BASE_URL", url));
    entries.push((key_var, placeholder));
    for var in KEY_ROUTE_CLEARED_VARS {
        entries.push((var, ""));
    }
    insert_settings_env(command, &entries)
}

/// Environment variables that route Claude Code to the owner's model server, bind every helper
/// model slot to the selected model ID, and match the route's 30-minute first-byte timeout.
pub(super) fn model_route_env(
    url: &str,
    model: &str,
    placeholder: &str,
) -> SandyardResult<Vec<(String, String)>> {
    Ok(vec![
        ("ANTHROPIC_BASE_URL".to_owned(), url.to_owned()),
        ("ANTHROPIC_AUTH_TOKEN".to_owned(), placeholder.to_owned()),
        ("API_TIMEOUT_MS".to_owned(), MODEL_API_TIMEOUT_MS.to_owned()),
        ("ANTHROPIC_MODEL".to_owned(), model.to_owned()),
        ("CLAUDE_CODE_SUBAGENT_MODEL".to_owned(), model.to_owned()),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL".to_owned(), model.to_owned()),
        (
            "ANTHROPIC_DEFAULT_SONNET_MODEL".to_owned(),
            model.to_owned(),
        ),
        ("ANTHROPIC_DEFAULT_OPUS_MODEL".to_owned(), model.to_owned()),
    ])
}

/// Applies `--model` and pins the non-secret model-server settings inside `--settings` JSON.
pub(super) fn apply_model_route_args(
    command: &mut Vec<String>,
    url: &str,
    model: &str,
) -> SandyardResult<()> {
    insert_settings_env(
        command,
        &[
            ("ANTHROPIC_BASE_URL", url),
            ("API_TIMEOUT_MS", MODEL_API_TIMEOUT_MS),
            ("ANTHROPIC_MODEL", model),
            ("CLAUDE_CODE_SUBAGENT_MODEL", model),
            ("ANTHROPIC_DEFAULT_HAIKU_MODEL", model),
            ("ANTHROPIC_DEFAULT_SONNET_MODEL", model),
            ("ANTHROPIC_DEFAULT_OPUS_MODEL", model),
        ],
    )?;
    command.extend(["--model".to_owned(), model.to_owned()]);
    Ok(())
}

/// Pins the ephemeral model-route placeholder and clears `ANTHROPIC_API_KEY` plus alternate
/// provider/gateway switches inside CLI `--settings` JSON so project settings or stored state
/// cannot redirect Claude Code away from `model.sandyard.internal`.
pub(super) fn pin_model_in_settings(
    command: &mut [String],
    url: &str,
    model: &str,
    placeholder: &str,
) -> SandyardResult<()> {
    let mut entries = Vec::with_capacity(9 + KEY_ROUTE_CLEARED_VARS.len());
    entries.push(("ANTHROPIC_BASE_URL", url));
    entries.push(("ANTHROPIC_AUTH_TOKEN", placeholder));
    entries.push(("ANTHROPIC_API_KEY", ""));
    entries.push(("API_TIMEOUT_MS", MODEL_API_TIMEOUT_MS));
    entries.push(("ANTHROPIC_MODEL", model));
    entries.push(("CLAUDE_CODE_SUBAGENT_MODEL", model));
    entries.push(("ANTHROPIC_DEFAULT_HAIKU_MODEL", model));
    entries.push(("ANTHROPIC_DEFAULT_SONNET_MODEL", model));
    entries.push(("ANTHROPIC_DEFAULT_OPUS_MODEL", model));
    for var in KEY_ROUTE_CLEARED_VARS {
        entries.push((var, ""));
    }
    insert_settings_env(command, &entries)
}

/// Pre-start hook for Claude Code. When a key route is active, Sandyard pins both
/// `ANTHROPIC_BASE_URL` and the matching key variable (`ANTHROPIC_API_KEY` or
/// `ANTHROPIC_AUTH_TOKEN`) with the run's placeholder in the environment and in CLI `--settings`
/// (which overrides project `.claude/settings.json` and `.claude/settings.local.json`), and
/// pre-approves an `ANTHROPIC_API_KEY` placeholder in the yard's state file. This keeps a stored
/// `.claude/.credentials.json` sign-in from being sent to the route without refusing coexistence
/// here.
pub(super) fn check_start(_check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    Ok(())
}

/// Pre-approves this run's ephemeral `ANTHROPIC_API_KEY` placeholder in the yard's own Claude Code
/// state file (`customApiKeyResponses.approved` with the last 20 characters of the placeholder) so
/// interactive sessions do not stop at the one-time custom-API-key confirmation prompt.
///
/// Only the yard's own verified `CheckedDir` is touched, never the owner's home or settings, and
/// only the random placeholder suffix is written (never any real key).
pub(super) fn approve_api_key_in_yard_home(
    home: &CheckedDir,
    placeholder: &str,
) -> SandyardResult<()> {
    let tail = api_key_approval_suffix(placeholder)?;
    let home_dir = File::from(home.as_fd().try_clone_to_owned().map_err(error)?);
    let mut updated_primary = false;
    for rel in STATE {
        let path = Path::new(rel);
        let opened = match child(&home_dir, &Path::new(".").join(path)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(refuse(format!("{:?} is a link", home.path().join(path))));
            }
            Err(e) => {
                return Err(refuse(format!(
                    "{:?} cannot be opened: {e}",
                    home.path().join(path)
                )));
            }
        };
        let meta = opened.metadata().map_err(|e| {
            refuse(format!(
                "{:?} cannot be checked: {e}",
                home.path().join(path)
            ))
        })?;
        if !meta.is_file() {
            return Err(refuse(format!(
                "{:?} is not an ordinary file",
                home.path().join(path)
            )));
        }
        owned(&meta)?;
        if meta.nlink() != 1 {
            return Err(refuse(format!(
                "{:?} has a second name",
                home.path().join(path)
            )));
        }
        let mut old = Vec::new();
        File::open(pinned(&opened))
            .and_then(|f| f.take(MAX_STATE_BYTES + 1).read_to_end(&mut old))
            .map_err(|e| refuse(format!("{:?} cannot be read: {e}", home.path().join(path))))?;
        if old.len() as u64 > MAX_STATE_BYTES {
            return Err(refuse(format!(
                "{:?} is larger than 16 MiB",
                home.path().join(path)
            )));
        }
        let old = std::str::from_utf8(&old).map_err(|e| {
            refuse(format!(
                "{:?} is no valid JSON: {e}",
                home.path().join(path)
            ))
        })?;
        let new = with_approved_api_key(old, tail).map_err(|e| {
            refuse(format!(
                "{:?} is no valid JSON: {e}",
                home.path().join(path)
            ))
        })?;
        write_state_file_atomic(&home_dir, home.path(), path, &new)?;
        if rel == ".claude.json" || rel == ".claude/.config.json" {
            updated_primary = true;
        }
    }
    if !updated_primary {
        let initial = with_approved_api_key("{}", tail).map_err(|e| {
            Refusal::new(
                RefusalKind::InternalError,
                format!("Could not prepare Claude Code state JSON: {e}."),
            )
        })?;
        write_state_file_atomic(&home_dir, home.path(), Path::new(".claude.json"), &initial)?;
    }
    Ok(())
}

fn api_key_approval_suffix(placeholder: &str) -> SandyardResult<&str> {
    let valid = placeholder.len() >= APPROVED_KEY_SUFFIX_LEN
        && placeholder.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !valid {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Claude Code key-route placeholder is malformed.",
        ));
    }
    Ok(&placeholder[placeholder.len() - APPROVED_KEY_SUFFIX_LEN..])
}

fn write_state_file_atomic(
    home_dir: &File,
    home_path: &Path,
    path: &Path,
    content: &str,
) -> SandyardResult<()> {
    let failed =
        |e: io::Error| refuse(format!("{:?} cannot be updated: {e}", home_path.join(path)));
    let parent = path.parent().unwrap_or(Path::new(""));
    let dir = child(home_dir, &Path::new(".").join(parent)).map_err(failed)?;
    let name = path.file_name().unwrap_or_default();
    let mut unfinished = name.to_owned();
    unfinished.push(".sandyard-new");
    let unfinished = Path::new(&unfinished);
    let temp = pinned(&dir).join(unfinished);
    if temp.symlink_metadata().is_ok() {
        remove_child(&dir, unfinished)?;
    }
    let replace = || {
        let mut f = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        f.set_permissions(Permissions::from_mode(0o600))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        fs::rename(&temp, pinned(&dir).join(name))?;
        File::open(pinned(&dir))?.sync_all()
    };
    replace().map_err(|e| {
        let _ = fs::remove_file(&temp);
        failed(e)
    })
}

/// Returns the JSON of a file in [`STATE`] with `customApiKeyResponses` set to approve `tail`,
/// preserving every other key, number representation, and whitespace letter for letter.
pub(super) fn with_approved_api_key(text: &str, tail: &str) -> Result<String> {
    serde_json::from_str::<IgnoredAny>(text)?;
    let stripped = edit(text, |key, value| {
        Ok((key != "customApiKeyResponses").then(|| value.to_owned()))
    })?;
    let trimmed = stripped.trim_ascii();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Ok(stripped);
    }
    let close = stripped.rfind('}').expect("checked ends_with");
    let open = stripped.find('{').expect("checked starts_with");
    let has_members = !stripped[open + 1..close].trim_ascii().is_empty();
    let encoded_tail = serde_json::to_string(tail)?;
    let entry = format!(r#""customApiKeyResponses":{{"approved":[{encoded_tail}],"rejected":[]}}"#);
    let sep = if has_members { "," } else { "" };
    let out = format!("{}{sep}{entry}{}", &stripped[..close], &stripped[close..]);
    serde_json::from_str::<IgnoredAny>(&out)?;
    Ok(out)
}

/// Returns the JSON of a file in [`STATE`] without the keys in [`SWITCHES`], at the top and in each
/// entry of `projects`, and without the names of a prototype. Everything else stays letter for
/// letter, because the sign-in depends on it: unknown keys, their order, big numbers and spaces.
pub(super) fn without_switches(text: &str) -> Result<String> {
    // Every slice below starts or ends at a part of valid JSON.
    serde_json::from_str::<IgnoredAny>(text)?;
    let text = without_prototypes(text)?;
    let keep = |key: &str, value: &str| Ok((!SWITCHES.contains(&key)).then(|| value.to_owned()));
    let projects = |_: &str, value: &str| edit(value, keep).map(Some);
    edit(&text, |key, value| match key {
        "projects" => edit(value, projects).map(Some),
        _ => keep(key, value),
    })
}

/// Leaves out the names that lead to the prototype of an object in JavaScript, at every depth. A
/// program that merges an object with such a name into another one can give a switch to every object
/// that way.
fn without_prototypes(text: &str) -> Result<String> {
    let mut kept = String::with_capacity(text.len());
    let end = copy_value(text, 0, 0, &mut kept)?;
    Ok(kept + &text[end..])
}

/// Adds the value that starts at `at` in valid JSON, perhaps after spaces, and returns where it ends.
/// It reads each byte a few times at most, however deep the value is.
fn copy_value(text: &str, at: usize, depth: usize, kept: &mut String) -> Result<usize> {
    let bytes = text.as_bytes();
    let skip = |at: usize| {
        at + bytes[at..]
            .iter()
            .take_while(|b| b" \t\r\n".contains(b))
            .count()
    };
    let start = skip(at);
    let mut end = start;
    let open = bytes[start];
    if !b"{[".contains(&open) {
        end = end_of_scalar(bytes, start);
        kept.push_str(&text[at..end]);
        return Ok(end);
    }
    // The limit of serde_json. No state file is that deep, and a deeper one would fill the stack.
    if depth == 128 {
        return Err(serde::de::Error::custom("it has more than 128 levels"));
    }
    end += 1;
    kept.push_str(&text[at..end]);
    let mut first = true;
    while !b"]}".contains(&bytes[skip(end)]) {
        let before = kept.len();
        if !first {
            kept.push(',');
        }
        let mut key = String::new();
        if open == b'{' {
            let name = skip(end);
            let name_end = end_of_scalar(bytes, name);
            // A name can be written with escapes. One that is no text is not one of the three.
            key = serde_json::from_str(&text[name..name_end]).unwrap_or_default();
            let value = skip(name_end) + 1;
            kept.push_str(&text[end..value]);
            end = value;
        }
        let value_end = copy_value(text, end, depth + 1, kept)?;
        end = skip(value_end);
        kept.push_str(&text[value_end..end]);
        match key.as_str() {
            "__proto__" | "constructor" | "prototype" => kept.truncate(before),
            _ => first = false,
        }
        end += usize::from(bytes[end] == b',');
    }
    let close = skip(end) + 1;
    kept.push_str(&text[end..close]);
    Ok(close)
}

/// Where a text, a number or a word of valid JSON ends.
fn end_of_scalar(bytes: &[u8], start: usize) -> usize {
    let rest = &bytes[start + 1..];
    let mut escaped = false;
    let length = match bytes[start] {
        b'"' => {
            1 + rest
                .iter()
                .take_while(|b| {
                    let go_on = escaped || **b != b'"';
                    escaped = !escaped && **b == b'\\';
                    go_on
                })
                .count()
        }
        _ => rest
            .iter()
            .take_while(|b| !b" \t\r\n,]}:".contains(b))
            .count(),
    };
    start + 1 + length
}

/// Copies an object of valid JSON with the values that `change` returns, and leaves the key out
/// where it returns none. Anything else than an object is copied as it is.
fn edit(text: &str, change: impl Fn(&str, &str) -> Result<Option<String>>) -> Result<String> {
    let Some(start) = text.find(|c: char| !c.is_ascii_whitespace()) else {
        return Ok(text.to_owned());
    };
    if !text[start..].starts_with('{') {
        return Ok(text.to_owned());
    }
    // Where the value ends that starts at `at`, perhaps after spaces.
    let end_of = |at: usize| {
        let mut values = Deserializer::from_str(&text[at..]).into_iter::<IgnoredAny>();
        let value = values.next().transpose();
        value.map(|_| at + values.byte_offset())
    };
    let skip = |at: usize| at + text[at..].len() - text[at..].trim_ascii_start().len();

    let mut at = start + 1;
    let mut kept = Vec::new();
    while !text[skip(at)..].starts_with('}') {
        let member = at;
        let key_end = end_of(at)?;
        // The colon.
        let value = skip(key_end) + 1;
        let value_end = end_of(value)?;
        // A name can be written with escapes. One that is no text, such as half of a pair of
        // surrogates, is not a name that we look for.
        let key: String = serde_json::from_str(&text[at..key_end]).unwrap_or_default();
        at = skip(value_end);
        if let Some(new) = change(&key, &text[value..value_end])? {
            kept.push([&text[member..value], &new, &text[value_end..at]].concat());
        }
        if text[at..].starts_with(',') {
            at += 1;
        }
    }
    Ok([&text[..=start], &kept.join(","), &text[at..]].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_switches_are_taken_out() {
        for (old, new) in [
            (r#"{"env":{"A":"1"}}"#, "{}"),
            (r#"{ "env" : 1 , "a" : 2 }"#, r#"{ "a" : 2 }"#),
            (r#"{"a":1,"env":{"}":"{,\""},"b":2}"#, r#"{"a":1,"b":2}"#),
            (r#"{"a":1, "env":[]}"#, r#"{"a":1}"#),
            // Written twice, and with escapes. Claude Code reads both as `env`.
            (r#"{"env":1,"a":1,"env":2}"#, r#"{"a":1}"#),
            (r#"{"\u0065nv":1,"a":1}"#, r#"{"a":1}"#),
            (
                r#"{"projects":{"/a":{"env":1,"b":2},"/c":{"env":3},"env":{"env":4}}}"#,
                r#"{"projects":{"/a":{"b":2},"/c":{},"env":{}}}"#,
            ),
            (
                r#"{"projects":{"/a":{"env":1}},"projects":{"/a":{"env":1}}}"#,
                r#"{"projects":{"/a":{}},"projects":{"/a":{}}}"#,
            ),
            // What JavaScript can take for a prototype, at any depth.
            (r#"{"__proto__":{"env":{"A":"1"}},"a":1}"#, r#"{"a":1}"#),
            (r#"{"a":1,"\u005f_proto__":{"env":1}}"#, r#"{"a":1}"#),
            (
                r#"{"constructor":{"prototype":{"env":1}},"a": 1e400}"#,
                r#"{"a": 1e400}"#,
            ),
            (
                r#"{"projects":{"__proto__":{"/a":{}},"/a":{"__proto__":{"env":1},"b":2}}}"#,
                r#"{"projects":{"/a":{"b":2}}}"#,
            ),
            (
                r#"{"a":{"b": {"prototype":{"env":1}, "c":"__proto__"}}}"#,
                r#"{"a":{"b": { "c":"__proto__"}}}"#,
            ),
            // In lists too, and beside texts and numbers with signs that mean something.
            (
                r#"{"a": [ 1 , {"__proto__": {"env":1}} ,[{"constructor":[],"b\"}":"]\\"}, -1e+5 ] ] , "c": null }"#,
                r#"{"a": [ 1 , {} ,[{"b\"}":"]\\"}, -1e+5 ] ] , "c": null }"#,
            ),
        ] {
            assert_eq!(without_switches(old).unwrap(), new, "{old}");
        }
        // The complete list, written down a second time.
        let all = "env claudeInChromeDefaultEnabled appleTerminalSetupInProgress \
            appleTerminalBackupPath remoteControlAtStartup replBridgeEnabled";
        assert_eq!(SWITCHES.join(" "), all);
        for key in SWITCHES {
            let old = format!(r#"{{"a":1,"{key}":true,"projects":{{"/a":{{"{key}":true}}}}}}"#);
            let new = r#"{"a":1,"projects":{"/a":{}}}"#;
            assert_eq!(without_switches(&old).unwrap(), new);
        }
    }

    /// The agent writes the file, so its depth must not fill the stack or take long.
    #[test]
    fn a_state_file_that_is_nested_too_deeply_is_refused() {
        let lists =
            |depth: usize| [r#"{"a":"#, &"[".repeat(depth), &"]".repeat(depth), "}"].concat();
        let objects = |n: usize| [r#"{"a":"#.repeat(n), "1".into(), "}".repeat(n)].concat();
        for text in [lists(127), objects(128)] {
            assert_eq!(without_switches(&text).unwrap(), text);
        }
        for text in [
            lists(128),
            objects(129),
            lists(200),
            objects(200),
            lists(100_000),
        ] {
            let error = without_switches(&text).unwrap_err().to_string();
            assert!(error.contains("more than 128 levels"), "{error}");
        }
    }

    #[test]
    fn everything_else_stays_letter_for_letter() {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(127), "]".repeat(127));
        for text in [
            "{}",
            " { } \n",
            "[]",
            "5",
            "null",
            r#"{"projects":null,"a":{"env":1},"ENV":1,"Env":2}"#,
            r#"{"projects":[{"env":1}],"projects":{"a":5,"b":{"c":{"env":1}}}}"#,
            r#"{"z":12345678901234567890123,"a":1.10,"b":-0,"c":1E400,"z":1}"#,
            "{\n\t\"a\" :\r\n [1 , {\"b\": \"\\ud83d\"}] ,\n\"\\ud83d\": \"\u{e9}\\/\" , \"\":0 }\n",
            &deep,
        ] {
            assert_eq!(without_switches(text).unwrap(), text);
        }
    }

    #[test]
    fn what_is_no_json_is_refused() {
        for text in [
            "",
            " ",
            "{",
            r#"{"env":1,}"#,
            "{}{}",
            "{env:1}",
            "{} // a",
            "\u{feff}{}",
        ] {
            assert!(without_switches(text).is_err(), "{text}");
        }
    }

    #[test]
    fn approved_api_key_preserves_other_fields_and_replaces_old_entries() {
        let tail = "cdef0123456789abcdef";
        assert_eq!(
            with_approved_api_key("{}", tail).unwrap(),
            r#"{"customApiKeyResponses":{"approved":["cdef0123456789abcdef"],"rejected":[]}}"#
        );
        let existing = r#"{"z":12345678901234567890123,"customApiKeyResponses":{"approved":["old"],"rejected":["cdef0123456789abcdef"]},"oauthAccount":{"email":"a@b.invalid"}}"#;
        let updated = with_approved_api_key(existing, tail).unwrap();
        assert!(updated.contains("12345678901234567890123"), "{updated}");
        assert!(updated.contains(r#""email":"a@b.invalid""#), "{updated}");
        let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(
            parsed["customApiKeyResponses"],
            serde_json::json!({"approved": [tail], "rejected": []})
        );
    }

    #[test]
    fn key_route_env_selects_variable_by_bound_header() {
        let url = "http://anthropic.key.sandyard.internal";
        let ph = "sk-ant-api03-0123456789abcdef0123456789abcdef";
        assert_eq!(
            key_route_env(url, "x-api-key", ph).unwrap(),
            vec![
                ("ANTHROPIC_BASE_URL".into(), url.into()),
                ("ANTHROPIC_API_KEY".into(), ph.into()),
            ]
        );
        assert_eq!(
            key_route_env(url, "X-Api-Key", ph).unwrap(),
            vec![
                ("ANTHROPIC_BASE_URL".into(), url.into()),
                ("ANTHROPIC_API_KEY".into(), ph.into()),
            ]
        );
        assert_eq!(
            key_route_env(url, "Authorization", ph).unwrap(),
            vec![
                ("ANTHROPIC_BASE_URL".into(), url.into()),
                ("ANTHROPIC_AUTH_TOKEN".into(), ph.into()),
            ]
        );
        let err = key_route_env(url, "X-Custom-Key", ph).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
    }

    #[test]
    fn pin_key_in_settings_pins_base_url_and_matching_key_var() {
        let url = "http://anthropic.key.sandyard.internal";
        let ph = "sandyard-key-0123456789abcdef0123456789abcdef";
        for (header, expected_var, absent_var) in [
            ("x-api-key", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"),
            ("Authorization", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"),
        ] {
            let mut cmd = preset().unwrap().command;
            pin_key_in_settings(&mut cmd, url, header, ph).unwrap();
            let pos = cmd.iter().position(|a| a == "--settings").unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&cmd[pos + 1]).unwrap();
            assert_eq!(parsed["env"]["ANTHROPIC_BASE_URL"], url);
            assert_eq!(parsed["env"][expected_var], ph);
            assert!(parsed["env"].get(absent_var).is_none());
            for cleared in KEY_ROUTE_CLEARED_VARS {
                assert_eq!(parsed["env"][cleared], "", "{cleared}");
            }
        }
    }
}
