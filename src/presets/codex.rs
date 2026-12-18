//! Codex 0.177.3. Only the yard supplies isolation and limits.

use super::PresetStartCheck;
use super::Setting;
use super::Setting::{Locked, ResetOnStart};
use crate::types::{
    AllowedServer, INSIDE_COPY_DIR, PresetKind, PresetSpec, ProtectedEntryKind, ProtectedPath,
    ProtectedRoot, Refusal, RefusalKind, SandyardResult,
};

/// The model API server that a Codex key route binds to (port 443).
pub const KEY_HOST: &str = "api.openai.com";
/// Custom Codex `model_provider` identifier used when a key route is active.
pub const KEY_PROVIDER_ID: &str = "sandyard";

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

/// Appends `-c` provider overrides so Codex routes requests through the active key route and reads
/// the run's placeholder from `env_var` instead of any stored `~/.codex/auth.json` token.
///
/// Setting only `openai_base_url` keeps the built-in `openai` provider (`requires_openai_auth =
/// true`), which sends stored `auth.json` tokens through the route. Using a custom provider with
/// `requires_openai_auth = false` and `env_key` (for `Authorization: Bearer`) or `env_http_headers`
/// (for any other bound header) guarantees Codex sends only the route's placeholder over plain
/// HTTP/1.1 (`supports_websockets = false`).
pub(super) fn apply_key_route_args(
    command: &mut Vec<String>,
    url: &str,
    env_var: &str,
    header: &str,
) -> SandyardResult<()> {
    let valid_var = !env_var.is_empty()
        && env_var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let valid_url = url.starts_with("http://") && !url.contains('\0');
    let valid_header = !header.is_empty()
        && header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !valid_var || !valid_url || !valid_header {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Codex key-route settings contain invalid characters.",
        ));
    }
    let toml_str = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let base_url = format!("{}/v1", url.trim_end_matches('/'));
    let auth_setting = if header.eq_ignore_ascii_case("authorization") {
        format!(
            "model_providers.{KEY_PROVIDER_ID}.env_key={}",
            toml_str(env_var)
        )
    } else {
        format!(
            "model_providers.{KEY_PROVIDER_ID}.env_http_headers={{{}={}}}",
            toml_str(header),
            toml_str(env_var)
        )
    };
    for setting in [
        format!("model_provider={}", toml_str(KEY_PROVIDER_ID)),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.name={}",
            toml_str("Sandyard Key Route")
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.base_url={}",
            toml_str(&base_url)
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.wire_api={}",
            toml_str("responses")
        ),
        format!("model_providers.{KEY_PROVIDER_ID}.requires_openai_auth=false"),
        format!("model_providers.{KEY_PROVIDER_ID}.supports_websockets=false"),
        auth_setting,
    ] {
        command.extend(["-c".to_owned(), setting]);
    }
    Ok(())
}

/// Pre-start hook for Codex. The custom provider sets `requires_openai_auth = false` and reads the
/// placeholder from `env_key` / `env_http_headers`, so a stored `~/.codex/auth.json` never overrides
/// an active key route.
pub(super) fn check_start(_check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_route_args_use_env_key_for_authorization_and_env_headers_otherwise() {
        let mut cmd = preset().unwrap().command;
        apply_key_route_args(
            &mut cmd,
            "http://openai.key.sandyard.internal",
            "SANDYARD_KEY_OPENAI",
            "Authorization",
        )
        .unwrap();
        for expected in [
            r#"model_provider="sandyard""#,
            r#"model_providers.sandyard.name="Sandyard Key Route""#,
            r#"model_providers.sandyard.base_url="http://openai.key.sandyard.internal/v1""#,
            r#"model_providers.sandyard.wire_api="responses""#,
            "model_providers.sandyard.requires_openai_auth=false",
            "model_providers.sandyard.supports_websockets=false",
            r#"model_providers.sandyard.env_key="SANDYARD_KEY_OPENAI""#,
        ] {
            assert!(
                cmd.windows(2).any(|pair| pair == ["-c", expected]),
                "missing {expected} in {cmd:?}"
            );
        }

        let mut custom = preset().unwrap().command;
        apply_key_route_args(
            &mut custom,
            "http://openai.key.sandyard.internal",
            "SANDYARD_KEY_OPENAI",
            "X-API-Key",
        )
        .unwrap();
        assert!(
            custom
                .windows(2)
                .any(|pair| pair == ["-c", r#"model_providers.sandyard.env_http_headers={"X-API-Key"="SANDYARD_KEY_OPENAI"}"#]),
            "{custom:?}"
        );
        assert!(
            !custom.iter().any(|arg| arg.contains(".env_key=")),
            "{custom:?}"
        );
    }
}
