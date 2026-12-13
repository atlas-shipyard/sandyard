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

use serde::de::IgnoredAny;
use serde_json::{Deserializer, Result};

use crate::types::{
    AllowedServer, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath, ProtectedRoot,
    SandyardResult,
};

/// For the message at the start, because the owner never sees the question itself.
pub const ACCEPTED_WARNING: &str = "\
Claude Code runs here without asking you before each step. It normally shows a warning about this \
first, and you must accept the responsibility for what it does. Sandyard accepts this in your \
name. Claude Code can change and delete everything in its yard, also its copy of your project, but \
not your own folder.";

/// The one sentence about the file in which the supervisor lists what it has blocked.
const BLOCKED_HINT: &str = "\
If a download or a connection fails, read /run/sandyard/blocked: it names each blocked server \
and the command with which the owner of this computer can allow it.";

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

/// Returns the JSON of a file in [`STATE`] without the keys in [`SWITCHES`], at the top and in each
/// entry of `projects`. Everything else stays letter for letter, because the sign-in depends on
/// it: unknown keys, their order, big numbers and spaces.
pub(super) fn without_switches(text: &str) -> Result<String> {
    // Every slice below starts or ends at a part of valid JSON.
    serde_json::from_str::<IgnoredAny>(text)?;
    let keep = |key: &str, value: &str| Ok((!SWITCHES.contains(&key)).then(|| value.to_owned()));
    let projects = |_: &str, value: &str| edit(value, keep).map(Some);
    edit(text, |key, value| match key {
        "projects" => edit(value, projects).map(Some),
        _ => keep(key, value),
    })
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

    #[test]
    fn everything_else_stays_letter_for_letter() {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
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
}
