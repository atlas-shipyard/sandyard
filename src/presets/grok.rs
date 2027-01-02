//! Grok Build 1.0.112. Only the yard supplies isolation and limits.
//!
//! The places below were checked against the user guide that Grok Build 1.0.112 carries in its
//! program and unpacks into `~/.grok/docs/user-guide` (its configuration reference, the pages on
//! the sandbox, hooks, plugins, MCP servers, sign-in and headless runs), and with the program
//! itself in a yard without a network.
//!
//! Known limits:
//! - Cross-session memory (`~/.grok/memory-v2`) and the sessions stay writable, because they
//!   belong to the yard. Memory is off in 1.0.112 unless a variable, a setting or a remote setting
//!   turns it on; with it on, an earlier run can leave a note there that the next session reads.
//! - In the terminal screen, Grok asks "Do you trust the contents of this directory?" in a project
//!   with its own hooks, MCP servers or agent settings, for example `.grok/hooks/`, a
//!   `.grok/config.toml` with an MCP server, `.mcp.json`, `.cursor/mcp.json` or
//!   `.claude/settings.json`, and the start waits at that question.
//!   The owner's answer `y` lets the project's hooks and MCP servers run in that session. The
//!   locked, empty `trusted_folders.toml` only makes Grok ask again next time. With `-p`, Grok
//!   trusts no folder.
//! - Grok cleans up the folders of its home by itself and follows links there, so the start
//!   refuses a link below `~/.grok` (`check_links`), except the two kinds that Grok makes itself
//!   and that lead no clean-up elsewhere. It looks at no more than `MAX_HOME_ENTRIES` files and
//!   folders, without those inside Grok's worktrees, and refuses a home with more.
//! - `~/.grok/auth.json` stays writable for the sign-in and its renewals. If the agent signs in
//!   during a run that has a key route, the next start refuses (F94).
//! - Some state stays writable, because Grok writes it during a run and it can add nothing to
//!   the next start: the open sessions (`active_sessions.json`), the logs, and the machine's id
//!   (`agent_id`), which only places it in experiments, and those are off. `team_hooks.json`
//!   stays too: team hooks apply only beside a team policy signed by xAI, and the file of that
//!   signature is locked and empty. The list of worktrees (`worktrees.db`) is writable during a
//!   run but emptied before each start, and the clean-up that deletes the folders it names is off.
//! - `~/.claude.json` stays writable, because every yard treats it as the state file of Claude
//!   Code. Grok reads no MCP servers from it, because `CONFIG` turns that off.
//! - Grok reads `AGENTS.md` and `CLAUDE.md` of the project. They are part of the project, and
//!   `sandyard diff` shows each change to them.

use super::PresetStartCheck;
use super::Setting::{self, Locked, ResetOnStart};
use crate::folders::{child, optional_anchor, pinned};
use crate::types::{
    AllowedServer, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath, ProtectedRoot,
    Refusal, RefusalKind, SandyardResult, escape_control_chars,
};
use std::{
    ffi::OsStr,
    fs,
    path::{Component, Path, PathBuf},
};

pub const CHECKED_VERSION: &str = "1.0.112";

/// The model API server that a Grok key route binds to (port 443).
pub const KEY_HOST: &str = "api.x.ai";

/// The one sentence about the file in which the supervisor lists what it has blocked.
const BLOCKED_HINT: &str = "\
If a download or a connection fails, read /run/sandyard/blocked: it names each blocked server \
and the command with which the owner of this computer can allow it. \
Read /run/sandyard/yard.txt for this yard's current limits and access.";

/// `~/.grok/config.toml`, written again before each start and read-only during the run. Only
/// command-line options and variables are stronger, and the yard has none but Sandyard's. Grok
/// writes the last line itself at its first start, so it stands here already.
const CONFIG: &str = r#"# Written by Sandyard before each start. Changes here are lost.
[cli]
# No updates: the program is read-only in the yard.
auto_update = false
# No shared background process. `--no-leader` says the same.
use_leader = false

[session]
# An `.envrc` of the project does not reach the commands of the agent.
load_envrc = false

[features]
# No statistics and no reports. Their servers are blocked anyway, and each attempt would appear in
# the log and in the hints for the owner.
telemetry = false
feedback = false
# No settings and rules of an organization from the internet.
managed_config = false

[telemetry]
trace_upload = false

# Grok also reads the settings, hooks, MCP servers, skills and rules of Claude Code and Cursor.
# Sandyard does not lock those places for Grok, so it reads none of them.
[compat.claude]
skills = false
rules = false
agents = false
mcps = false
hooks = false

[compat.cursor]
skills = false
rules = false
agents = false
mcps = false
hooks = false

[marketplace]
default_skills_installs_purged = true

[experiments]
# No experiments of xAI. An entry can add settings, MCP servers among them, and Grok keeps the
# list in `experiments_remote.json` in the home, where one run could leave it for the next.
enabled = false

[storage]
# No deleting of idle sessions. Off when unset; it stands here so that it stays off.
cleanup_ttl_days = 0

[worktree.auto_gc]
# No clean-up of worktrees at the start or beside the session. Once its server has answered,
# Grok deletes each folder that its list of worktrees names as old, and an earlier run can write
# that list: it could name a clone in the home, with work committed after that run.
enabled = false
"#;

/// The wall writes these files again before each start.
///
/// The locked, empty files would let one run change the next start: the experiments that Grok
/// last fetched can add MCP servers, the hooks it has switched off can switch off a hook that the
/// owner put into the yard, the two trust stores trust plugins and the hooks of projects, the
/// signatures of a team policy put managed settings and team hooks in force, and the channel
/// switch names another build of Grok. Grok reads each of them as empty, and writes none of them
/// in a run of the yard.
///
/// Grok writes the others during a run, so they are only put back to `{}` before each start, and
/// Grok fetches or makes them again: the list of models names the server of the model requests,
/// the remote settings fill every setting that `CONFIG` leaves open, the preferences switch MCP
/// servers on, the managed settings and their refresh carry an organization's settings, and the
/// state of experiments and campaigns, the announcements and the version check can change what
/// Grok shows and uses.
///
/// The list of worktrees of `grok worktree` is emptied before each start, with the side files of
/// its SQLite database, because a record there names a folder that Grok's clean-up deletes (which
/// `CONFIG` turns off as well). SQLite reads an empty file as an empty database, and Grok makes its
/// tables again. Worktrees of an earlier run stay where they are, and Grok no longer lists them.
pub(super) const FILES: [(&str, Setting); 21] = [
    (".grok/config.toml", Locked(CONFIG)),
    (".grok/experiments_remote.json", Locked("")),
    (".grok/disabled-hooks", Locked("")),
    (".grok/trusted-plugins", Locked("")),
    (".grok/trusted-hook-projects", Locked("")),
    (".grok/managed_config.sig.json", Locked("")),
    (".grok/managed_identity.sig.json", Locked("")),
    (".grok/channel-switch.json", Locked("")),
    (".grok/models_cache.json", ResetOnStart("{}")),
    (".grok/settings_cache.json", ResetOnStart("{}")),
    (".grok/mcp_preferences.json", ResetOnStart("{}")),
    (".grok/managed_config_cache.json", ResetOnStart("{}")),
    (
        ".grok/staged/managed_config_refresh.json",
        ResetOnStart("{}"),
    ),
    (".grok/experiments_state.json", ResetOnStart("{}")),
    (".grok/campaigns_state.json", ResetOnStart("{}")),
    (".grok/announcements.json", ResetOnStart("{}")),
    (".grok/version.json", ResetOnStart("{}")),
    (".grok/worktrees.db", ResetOnStart("")),
    (".grok/worktrees.db-wal", ResetOnStart("")),
    (".grok/worktrees.db-shm", ResetOnStart("")),
    (".grok/worktrees.db-journal", ResetOnStart("")),
];

/// Files below `.grok/` in the home of the yard that Grok reads at every start: settings, rules of
/// an organization, profiles of its own sandbox, the folders it trusts, hook and language-server
/// lists, marketplace sources, and its own instructions.
const LOCKED_FILES: [&str; 18] = [
    "requirements.toml",
    "managed_config.toml",
    "sandbox.toml",
    "pager.toml",
    "keybindings.toml",
    "workspaced.toml",
    // An empty list. With `-p`, no folder is trusted, so no hook, plugin, language server,
    // workflow or `.envrc` of the project runs. The terminal screen asks the owner instead, in a
    // project with its own hooks, MCP servers or agent settings; the lock only makes it ask again
    // next time.
    "trusted_folders.toml",
    "hooks-paths",
    "mcp.json",
    "lsp.json",
    "settings.json",
    "settings.local.json",
    // Global instructions, which Grok sends to the model at every start: these six names, in
    // exactly this spelling, and no other name (checked with 1.0.112).
    "AGENTS.md",
    "AGENT.md",
    "Agents.md",
    "CLAUDE.md",
    "Claude.md",
    "CLAUDE.local.md",
];

/// Folders below `.grok/` from which Grok loads hooks, plugins, skills, commands, agents,
/// personas, workflows, rules, roles, its built-in bundles, its guide, and programs: its own
/// program and runtime, and its search tools. `grok plugin install` writes to `installed-plugins`.
/// The last one is the queue of uploads, which Grok empties at each prompt.
const LOCKED_FOLDERS: [&str; 20] = [
    "hooks",
    "plugins",
    "installed-plugins",
    "skills",
    "commands",
    "agents",
    "personas",
    "workflows",
    "rules",
    "roles",
    "bundled",
    "bundles",
    "extensions",
    "docs",
    "bin",
    "runtime",
    "downloads",
    "vendor",
    // Grok opens `~/.grok/.grok/config.toml` at the start.
    ".grok",
    // Grok deletes the files directly in this folder at each prompt of a signed-in session, and
    // it follows a link there. Uploads are off, so Grok writes nothing to it.
    "upload_queue",
];

/// The most files and folders below `~/.grok` that the start looks at for links.
const MAX_HOME_ENTRIES: usize = 200_000;

/// Refuses the start when `~/.grok`, or anything below it, is a link that could lead a clean-up of
/// Grok elsewhere.
///
/// Grok cleans up the folders of its home by itself, and it follows a link there: one run could
/// point a folder at the project, and the next start would delete files of the project. So every
/// link refuses, also in a place that no known clean-up uses, except the two kinds that Grok 1.0.112
/// makes itself:
/// - `debug/latest.txt`, which `--debug` points at the newest log beside it. It passes only while
///   it names an entry of its own folder, so it cannot lead out of `debug`.
/// - Links inside a worktree of `--worktree`, `worktrees/<repository>/<name>`, which are the links
///   of the project. No clean-up starts inside a worktree: Grok removes one only as a whole, and
///   then it deletes the links, not what they name. The worktree itself and the folders above it
///   must be real.
///
/// The home and the copy of the project are separate mounts in the yard, so no file below `~/.grok`
/// can be a second name of a file of the project. The locked folders are left to the wall, which
/// checks what is in them.
fn check_links(yard_home: &Path) -> SandyardResult<()> {
    let top = yard_home.join(".grok");
    let unsafe_place = |path: &Path, reason: &str| {
        let message = format!("{path:?} {reason}");
        Refusal::new(
            RefusalKind::UnsafeFolder,
            escape_control_chars(&message, false),
        )
        .with_hint(
            "Grok cleans up the folders of its home and follows links there, so it could delete \
             files elsewhere. Look at it from outside the yard, then delete it.",
        )
    };
    let unreadable =
        |path: &Path, e: std::io::Error| unsafe_place(path, &format!("cannot be read: {e}"));
    let Some(home) = optional_anchor(yard_home)? else {
        return Ok(());
    };
    let mut seen = 0;
    // Below the home, and each one opened from there without following a link.
    let mut todo = vec![PathBuf::from(".grok")];
    while let Some(folder) = todo.pop() {
        let shown = yard_home.join(&folder);
        let dir = match child(&home, &folder) {
            Err(e) if shown == top && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(unsafe_place(&shown, "is a link"));
            }
            dir => dir.map_err(|e| unreadable(&shown, e))?,
        };
        // The wall refuses anything else in the place of the folder.
        if shown == top && !dir.metadata().is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
        for entry in fs::read_dir(pinned(&dir)).map_err(|e| unreadable(&shown, e))? {
            let entry = entry.map_err(|e| unreadable(&shown, e))?;
            let path = shown.join(entry.file_name());
            seen += 1;
            if seen > MAX_HOME_ENTRIES {
                let reason = format!("holds more than {MAX_HOME_ENTRIES} files and folders");
                return Err(unsafe_place(&top, &reason));
            }
            let kind = entry.file_type().map_err(|e| unreadable(&path, e))?;
            let below: Vec<_> = path.strip_prefix(&top).unwrap_or(&path).iter().collect();
            if kind.is_symlink() {
                let target = fs::read_link(entry.path()).map_err(|e| unreadable(&path, e))?;
                if below == ["debug", "latest.txt"] && names_a_neighbour(&target) {
                    continue;
                }
                return Err(unsafe_place(&path, "is a link"));
            }
            if kind.is_dir() && !is_left_out(&below) {
                todo.push(folder.join(entry.file_name()));
            }
        }
    }
    Ok(())
}

/// Whether a link with this target leads to an entry of its own folder.
fn names_a_neighbour(target: &Path) -> bool {
    let mut parts = target.components();
    matches!(parts.next(), Some(Component::Normal(name)) if name == target.as_os_str())
}

/// Whether the start does not look into this folder below `~/.grok`: a locked one, or a worktree.
fn is_left_out(below: &[&OsStr]) -> bool {
    match below {
        [name] => LOCKED_FOLDERS.iter().any(|locked| name == locked),
        [first, _, _] => *first == "worktrees",
        _ => false,
    }
}

/// The code of the refusal when a yard has both a Grok sign-in and a key for its API.
pub const SIGN_IN_AND_KEY: &str = "sign-in-and-key";

/// Places of Claude Code and Cursor in the home of the yard that Grok would read too. `CONFIG`
/// turns that off; these locks keep them empty all the same. `.claude.json` is not among them:
/// every yard treats it as the state file of Claude Code, which stays writable.
const OTHER_FOLDERS: [&str; 3] = [".claude", ".cursor", ".agents"];

/// Returns the Grok Build preset configuration (allowlisted servers, non-interactive flags,
/// protected settings paths, and sign-in location).
pub fn preset() -> SandyardResult<PresetSpec> {
    let server = |host: &str| AllowedServer {
        host: host.to_owned(),
        port: 443,
    };
    let entry = |kind| {
        move |path: String| ProtectedPath {
            root: ProtectedRoot::YardHome,
            relative_path: path.into(),
            kind,
        }
    };
    let grok = |name: &&str| format!(".grok/{name}");
    let own = |name: &&str| (*name).to_owned();
    let files = FILES.iter().map(|(path, _)| own(path));
    let files = files.chain(LOCKED_FILES.iter().map(grok));
    let folders = LOCKED_FOLDERS.iter().map(grok);
    let folders = folders.chain(OTHER_FOLDERS.iter().map(own));
    let mut protected_paths: Vec<_> = files.map(entry(ProtectedEntryKind::File)).collect();
    protected_paths.extend(folders.map(entry(ProtectedEntryKind::Directory)));
    Ok(PresetSpec {
        kind: PresetKind::Grok,
        display_name: "Grok Build".to_owned(),
        default_servers: vec![
            // For the work with a sign-in: the model, its list of models and Grok's settings.
            server("cli-chat-proxy.grok.com"),
            // For signing in, and later for renewing the sign-in.
            server("auth.x.ai"),
            server("accounts.x.ai"),
        ],
        command: [
            "grok",
            // No questions. The yard is the only wall.
            "--permission-mode",
            "bypassPermissions",
            // No shared background process, also when Grok's own settings from the internet ask
            // for one.
            "--no-leader",
            // Grok's own sandbox is off. The yard is the wall here.
            "--sandbox",
            "off",
            // No updates: the program is read-only in the yard.
            "--no-auto-update",
            "--rules",
            BLOCKED_HINT,
        ]
        .map(str::to_owned)
        .to_vec(),
        protected_paths,
        sign_in_rel_path: ".grok/auth.json".into(),
        blocked_hint_instruction: BLOCKED_HINT.to_owned(),
        extra_env: [
            ("GROK_DISABLE_AUTOUPDATER", "1"),
            // The same as `[experiments] enabled = false`, also if the settings file fails to load.
            ("GROK_DISABLE_EXPERIMENTS", "1"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .to_vec(),
    })
}

/// Returns the environment variables that route Grok through a key route.
///
/// Grok sends `XAI_API_KEY` as `Authorization: Bearer` to `GROK_XAI_API_BASE_URL`, so a key for
/// any other header is refused. A stored sign-in in `~/.grok/auth.json` would win over the key,
/// which [`check_start`] refuses.
pub(super) fn key_route_env(
    url: &str,
    header: &str,
    placeholder: &str,
) -> SandyardResult<Vec<(String, String)>> {
    if !header.eq_ignore_ascii_case("authorization") {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            format!(
                "Grok Build cannot use a key for {KEY_HOST} bound to header `{}`. \
                 Bind the key to `Authorization`.",
                escape_control_chars(header, false)
            ),
        ));
    }
    Ok(vec![
        (
            "GROK_XAI_API_BASE_URL".to_owned(),
            format!("{}/v1", url.trim_end_matches('/')),
        ),
        ("XAI_API_KEY".to_owned(), placeholder.to_owned()),
    ])
}

/// Pre-start hook for Grok Build (F94). Grok takes a stored sign-in in `~/.grok/auth.json` before
/// `XAI_API_KEY`, so with both the key route would silently stay unused. The start refuses and
/// says how to clear one of them.
pub(super) fn check_start(check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    check_links(check.yard_home)?;
    let Some(key) = check.routes.preset_key() else {
        return Ok(());
    };
    if !check.has_sign_in {
        return Ok(());
    }
    let sign_in = check.yard_home.join(&check.preset.sign_in_rel_path);
    let message = format!(
        "The yard {} has a Grok sign-in in {sign_in:?}, and the key `{}` is bound to {KEY_HOST}. \
         Grok would use the sign-in and leave the key unused.",
        check.yard_id, key.key_name
    );
    // `key rm` would take the key from every project.
    let name = &key.key_name;
    let hint = format!(
        "Keep one of them. To use the key, delete {sign_in:?}. To use the sign-in, end the grant \
         of the key for this project with `{} -- {name}`, or start one run without it with `{}`.",
        crate::printed::in_project("sandyard key revoke"),
        crate::printed::name_option("--skip-key", name)
    );
    Err(Refusal::with_code(
        RefusalKind::InvalidRules,
        SIGN_IN_AND_KEY,
        escape_control_chars(&message, false),
    )
    .with_hint(escape_control_chars(&hint, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dash_commands_in_the_grok_sign_in_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let preset = preset().unwrap();
        let paths = crate::types::SandyardPaths::with_base(tmp.path());
        let routes = crate::routes::RoutePlan {
            preset_key: Some(crate::routes::PresetKeyRoute {
                key_name: "-demo".into(),
                route_name: "route".into(),
                url: "https://route".into(),
                env_var: "KEY".into(),
                host: KEY_HOST.into(),
                port: 443,
                header: "Authorization".into(),
            }),
            ..Default::default()
        };
        let err = check_start(&PresetStartCheck {
            paths: &paths,
            preset: &preset,
            yard_id: &crate::types::YardId::new("-demo").unwrap(),
            yard_home: tmp.path(),
            has_sign_in: true,
            routes: &routes,
        })
        .unwrap_err();
        assert_eq!(err.code, SIGN_IN_AND_KEY);
        let hint = err.hint.unwrap();
        // `key rm` would take the key from every project.
        assert!(!hint.contains("key rm"), "{hint}");
        assert!(hint.contains("`sandyard key revoke -- -demo`"), "{hint}");
        assert!(hint.contains("`--skip-key=-demo`"), "{hint}");
        crate::printed::check_dash_commands(&hint, 2);
    }

    #[test]
    fn the_settings_file_is_valid_and_names_each_switch() {
        let config: toml::Table = toml::from_str(CONFIG).unwrap();
        let value = |path: &str| {
            let mut value = &toml::Value::Table(config.clone());
            for part in path.split('.') {
                value = value.get(part).unwrap_or_else(|| panic!("{path}"));
            }
            value.clone()
        };
        for path in [
            "cli.auto_update",
            "cli.use_leader",
            "session.load_envrc",
            "features.telemetry",
            "features.feedback",
            "features.managed_config",
            "telemetry.trace_upload",
            "experiments.enabled",
        ] {
            assert_eq!(value(path), toml::Value::Boolean(false), "{path}");
        }
        for tool in ["claude", "cursor"] {
            for cell in ["skills", "rules", "agents", "mcps", "hooks"] {
                let path = format!("compat.{tool}.{cell}");
                assert_eq!(value(&path), toml::Value::Boolean(false), "{path}");
            }
        }
    }

    #[test]
    fn the_key_goes_in_the_bearer_header_with_the_route_as_base() {
        let url = "http://xai.key.sandyard.internal";
        let ph = "xai-0123456789abcdef0123456789abcdef";
        let expected = vec![
            (
                "GROK_XAI_API_BASE_URL".to_owned(),
                "http://xai.key.sandyard.internal/v1".to_owned(),
            ),
            ("XAI_API_KEY".to_owned(), ph.to_owned()),
        ];
        assert_eq!(key_route_env(url, "Authorization", ph).unwrap(), expected);
        assert_eq!(key_route_env(url, "authorization", ph).unwrap(), expected);
        let err = key_route_env(url, "x-api-key", ph).unwrap_err();
        assert_eq!(err.kind, RefusalKind::InvalidRules);
        assert!(
            err.message.contains("Bind the key to `Authorization`"),
            "{err}"
        );
    }
}
