//! Codex 0.177.3. Only the yard supplies isolation and limits.

use super::Setting;
use super::Setting::{Locked, ResetOnStart};
use crate::types::{
    AllowedServer, INSIDE_COPY_DIR, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath,
    ProtectedRoot, SandyardResult,
};

const HINT: &str = "If a download or a connection fails, read /run/sandyard/blocked. It names \
    each blocked server and the command the owner can use to allow it.";

/// The wall restores these settings before each start. An empty hook file
/// is invalid JSON. The model list must be valid but already expired.
pub(super) const FILES: [(&str, Setting); 8] = [
    (".codex/config.toml", Locked("")),
    (".codex/hooks.json", Locked("{}")),
    (".codex/AGENTS.md", Locked("")),
    (".codex/AGENTS.override.md", Locked("")),
    (".codex/.env", Locked("")),
    (".codex/environments.toml", Locked("")),
    (
        ".codex/models_cache.json",
        // Codex saves the refreshed list and reuses it during this run.
        ResetOnStart(r#"{"fetched_at":"1970-01-01T00:00:00Z","models":[]}"#),
    ),
    (".codex/cloud-config-bundle-cache.json", Locked("")),
];

/// Keep the settings on the command line so the project cannot override them.
/// Codex needs to write databases and unpack skills beside its locked settings.
pub fn preset() -> SandyardResult<PresetSpec> {
    // This global option also works before exec and login in 0.177.3.
    let mut command = vec!["codex".to_owned(), "--no-daemon".to_owned()];
    for setting in [
        // Keep Sandyard's sign-in advice in the terminal scrollback.
        r#"tui.alternate_screen="never""#,
        "check_for_update_on_startup=false",
        r#"cli_auth_credentials_store="file""#,
        r#"approval_policy="never""#,
        r#"sandbox_mode="danger-full-access""#,
        "features.apps=false",
        "features.plugins=false",
        "analytics.enabled=false",
        "feedback.enabled=false",
        r#"otel.exporter="none""#,
        r#"otel.metrics_exporter="none""#,
        // A quoted dotted key would keep the quotes as part of the project name.
        &format!(r#"projects={{"{INSIDE_COPY_DIR}"={{trust_level="untrusted"}}}}"#),
        &format!("developer_instructions={HINT:?}"),
    ] {
        command.extend(["-c".to_owned(), setting.to_owned()]);
    }
    let entry = |kind| {
        move |path: &str| ProtectedPath {
            root: ProtectedRoot::YardHome,
            relative_path: path.into(),
            kind,
        }
    };
    let files = FILES.map(|(path, _)| entry(ProtectedEntryKind::File)(path));
    let directories = [
        ".codex/rules",
        ".codex/prompts",
        ".codex/agents",
        ".codex/plugins",
        ".agents",
    ]
    .map(entry(ProtectedEntryKind::Directory));
    Ok(PresetSpec {
        kind: PresetKind::Codex,
        display_name: "Codex".into(),
        default_servers: ["chatgpt.com", "auth.openai.com"]
            .map(|host| AllowedServer {
                host: host.into(),
                port: 443,
            })
            .to_vec(),
        command,
        protected_paths: [&files[..], &directories[..]].concat(),
        sign_in_rel_path: ".codex/auth.json".into(),
        blocked_hint_instruction: HINT.into(),
        extra_env: Vec::new(),
    })
}

/// npm links bin/codex to a Node launcher. Its own bin directory alone
/// omits package.json and the platform package. Suggest just the native program
/// when the launcher is hidden. Never admit it automatically.
pub(super) fn npm_bin(script: &std::path::Path) -> Option<std::path::PathBuf> {
    if !script.ends_with("@openai/codex/bin/codex.js") {
        return None;
    }
    let package = script.parent()?.parent()?;
    let (platform, target) = match std::env::consts::ARCH {
        "x86_64" => ("codex-linux-x64", "x86_64-unknown-linux-musl"),
        "aarch64" => ("codex-linux-arm64", "aarch64-unknown-linux-musl"),
        _ => return None,
    };
    [
        package.join("node_modules/@openai").join(platform),
        package.parent()?.join(platform),
        package.to_owned(),
    ]
    .into_iter()
    .map(|root| root.join("vendor").join(target).join("bin"))
    .find(|bin| bin.join("codex").is_file())
}

/// The native Codex comes as a folder with `codex-package.json`. Its program in `bin` runs alone
/// too, but then it finds neither its package nor its own `rg`.
pub(super) fn whole_package(dir: std::path::PathBuf) -> std::path::PathBuf {
    match dir.parent() {
        Some(package) if dir.ends_with("bin") && package.join("codex-package.json").is_file() => {
            package.to_owned()
        }
        _ => dir,
    }
}
