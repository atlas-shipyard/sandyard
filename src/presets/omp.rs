//! Oh My Pi 19.6.1. A yard with OMP has no named sockets on any system, so its worker daemon never
//! starts, see [`super::may_use_own_sockets`].
use super::{
    PresetStartCheck,
    Setting::{self, Locked, ResetOnStart},
};
use crate::{routes::PresetKeyRoute, types::*};
use std::{fs, path::Path};

pub const CHECKED_VERSION: &str = "19.6.1";

const HINT: &str = "If a connection fails, read /run/sandyard/blocked for the blocked server \
    and the command to allow it. \
    Read /run/sandyard/yard.txt for this yard's current limits and access.";
const CONFIG: &str = r#"
bash:
  direnv: "off"
advisor:
  enabled: false
worktree:
  onStart: "off"
  onExit: keep
  cleanSource: false
task:
  isolation:
    enabled: false
gc:
  autoCompress: false
  archive: false
  blobs: false
  wal: false
  stale: false
  strip: false
  compress: false
startup:
  checkUpdate: false
update:
  auto: false
marketplace:
  autoUpdate: "off"
dev:
  autoqa: false
telemetry:
  otlpExportEnabled: false
browser:
  enabled: false
computer:
  enabled: false
disassembler:
  backend: "none"
mcp:
  shared: false
tools:
  approvalMode: yolo
# In 19.6.1 --offline still starts catalog refresh. Disable the providers
# in MODELS_DEV_PROVIDER_DESCRIPTORS and the uncredentialed discovery probes.
# The key route opts OpenAI back in with its own discovery endpoint.
disabledProviders: [
  openai, alibaba-coding-plan, charm-hyper, commandcode, kilo, venice, zenmux,
  ollama, llama.cpp, lm-studio, amazon-bedrock, google-vertex, anthropic,
  google, groq, cerebras, cline-pass, together, coreweave, nvidia, xai,
  deepseek, zai, umans, xiaomi, minimax-code, minimax-code-cn, zhipu-coding-plan,
  azure, cloudflare-ai-gateway, mistral, opencode-zen, opencode-go, github-copilot,
  minimax, minimax-cn, huggingface, moonshot, nanogpt, synthetic, ollama-cloud,
  xiaomi-token-plan-ams, xiaomi-token-plan-cn, xiaomi-token-plan-sgp, qwen-portal, modular
]
"#;

const MODELS: &str = ".omp/agent/models.yml";

/// Relative path in the yard home to the native addon that OMP 19.6.1 loads for `arch`.
pub const fn native_addon_for_arch(arch: &str) -> Option<&'static str> {
    match arch.as_bytes() {
        b"x86_64" => Some(".local/bin/pi_natives.linux-x64.node"),
        b"aarch64" => Some(".local/bin/pi_natives.linux-arm64.node"),
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
pub const NATIVE_ADDON_REL_PATH: &str = ".local/bin/pi_natives.linux-x64.node";
#[cfg(target_arch = "aarch64")]
pub const NATIVE_ADDON_REL_PATH: &str = ".local/bin/pi_natives.linux-arm64.node";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("OMP native addon lock path is defined only for x86_64 and aarch64");

pub(super) const FILES: &[(&str, Setting)] = &[
    (".env", Locked("")),
    (".omp/.env", Locked("")),
    (".omp/agent/.env", Locked("")),
    (NATIVE_ADDON_REL_PATH, Locked("")),
    (".omp/marketplaces.json", Locked("{}")),
    (".omp/plugins/installed_plugins.json", Locked("{}")),
    (".omp/agent/PERSONALITY.md", Locked("")),
    (".omp/agent/ssh.json", Locked("{}")),
    (".omp/agent/secrets.yml", Locked("")),
    (".omp/agent/WATCHDOG.yml", Locked("")),
    (".omp/agent/WATCHDOG.yaml", Locked("")),
    (".omp/agent/WATCHDOG.md", Locked("")),
    (".omp/agent/skills.json", Locked("{}")),
    (".omp/agent/skills.lock.json", Locked("{}")),
    (".omp/agent/APPEND_SYSTEM.md", Locked(HINT)),
    (".omp/agent/cache/task-agents.bin", ResetOnStart("")),
    (MODELS, Locked("{}")),
    (".omp/agent/config.yml", Locked(CONFIG)),
    (".omp/agent/config.yaml", Locked(CONFIG)),
    (".omp/agent/settings.json", Locked("{}")),
    (".omp/agent/models.yaml", Locked("{}")),
    (".omp/agent/mcp.json", Locked(r#"{"mcpServers":{}}"#)),
    (".omp/agent/.mcp.json", Locked(r#"{"mcpServers":{}}"#)),
    (".omp/agent/models.db", ResetOnStart("")),
    (".omp/agent/models.db-wal", ResetOnStart("")),
    (".omp/agent/models.db-shm", ResetOnStart("")),
    (".omp/agent/models.db-journal", ResetOnStart("")),
];

pub fn preset() -> SandyardResult<PresetSpec> {
    use ProtectedEntryKind::{Directory, File};
    use ProtectedRoot::{Copy, YardHome};
    let mut protected_paths = Vec::new();
    let mut add = |root, kind, name: &str| {
        protected_paths.push(ProtectedPath {
            root,
            kind,
            relative_path: name.into(),
        })
    };
    for (path, _) in FILES {
        add(YardHome, File, path);
    }
    for name in [
        "keybindings.json",
        "keybindings.yaml",
        "keybindings.yml",
        "SYSTEM.md",
        "SYSTEM_TEMPLATE.md",
        "TITLE_SYSTEM.md",
        "RULES.md",
        "AGENTS.md",
        "CLAUDE.md",
    ] {
        add(YardHome, File, &format!(".omp/agent/{name}"));
    }
    for name in [
        "hooks",
        "extensions",
        "tools",
        "plugins",
        "skills",
        "managed-skills",
        "agents",
        "commands",
        "prompts",
        "rules",
        "instructions",
    ] {
        add(YardHome, Directory, &format!(".omp/agent/{name}"));
    }
    for path in [
        ".omp/browser-relay",
        ".omp/plugins",
        ".omp/profiles",
        ".omp/skillshare",
        ".agent",
        ".agents",
        ".config/omp",
    ] {
        add(YardHome, Directory, path);
    }
    add(YardHome, File, ".ssh/config");
    for path in [".omp", ".agent"] {
        add(Copy, Directory, path);
    }
    for path in [
        "mcp.json",
        "ssh.json",
        ".ssh.json",
        "opencode.json",
        "opencode.jsonc",
        "AGENTS.md",
        "CLAUDE.md",
    ] {
        add(Copy, File, path);
    }
    Ok(PresetSpec {
        kind: PresetKind::Omp,
        display_name: "OMP".into(),
        protected_paths,
        default_servers: ["auth.openai.com", "chatgpt.com"]
            .map(|host| AllowedServer {
                host: host.into(),
                port: 443,
            })
            .to_vec(),
        command: [
            "omp",
            "--cwd",
            INSIDE_COPY_DIR,
            "--auto-approve",
            "--no-extensions",
            "--no-skills",
            "--no-rules",
            "--no-lsp",
            "--only-mcp",
            "__none__",
            "--offline",
            "--no-judge",
            "--no-title",
            "--no-spotlight",
            "--config",
            "/home/yard/.omp/agent/config.yml",
            // OMP tries a file name before literal text. Without this option it
            // prefers the project's .omp/APPEND_SYSTEM.md to the locked file.
            "--append-system-prompt",
            "/home/yard/.omp/agent/APPEND_SYSTEM.md",
        ]
        .map(str::to_owned)
        .to_vec(),
        sign_in_rel_path: ".omp/agent/agent.db".into(),
        blocked_hint_instruction: HINT.into(),
        extra_env: vec![
            // config-overlays.ts splits on ':' and drops empty entries.
            ("PI_CONFIG_FILES".into(), ":".into()),
            ("PI_CONFIG_DIR".into(), ".omp".into()),
            ("PI_CODING_AGENT_DIR".into(), "/home/yard/.omp/agent".into()),
            // empty_tmp replaces this disk-backed tree before each run. This covers
            // both the size-only embedded addon cache and downloaded grammars.
            ("PI_NATIVES_DIR".into(), "/home/yard/.tmp/natives".into()),
            ("PI_AUTO_QA".into(), "0".into()),
            ("PI_AI_CODEX_CLIENT_VERSION".into(), "0.172.0".into()),
        ],
    })
}

pub(crate) fn select_model(command: &mut Vec<String>, args: &[String]) {
    // OMP 19.6.1 cli/flag-tables.ts and the profile bootstrap. Profile and
    // alias name an installation, not a model. Only mandatory string flags
    // consume a following flag-looking token. --plan is shadowable.
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let flag = word.split('=').next().unwrap_or_default();
        match flag {
            "--" => break,
            "--model" | "--models" | "--provider" | "--preset" => return,
            "--cwd"
            | "--fork"
            | "--smol"
            | "--slow"
            | "--prewalk-into"
            | "--plan-yolo-into"
            | "--api-key"
            | "--system-prompt"
            | "--system-prompt-template"
            | "--append-system-prompt"
            | "--agent-name"
            | "--provider-session-id"
            | "--prompt-cache-key"
            | "--session-dir"
            | "--session-id"
            | "--export"
            | "--output-schema"
            | "--config"
            | "--add-dir"
            | "--hook"
            | "--skill"
            | "--extension"
            | "-e"
            | "--trusted-extension"
            | "--plugin-dir"
            | "--mode"
            | "--goal"
            | "--max-time"
            | "--warn-cost"
            | "--max-cost"
            | "--service-tier"
            | "--spinner-interval"
            | "--max-fps"
            | "--motion"
            | "--prepaint"
            | "--tools"
            | "--thinking"
            | "--skills"
            | "--only-mcp"
            | "--approval-mode"
            | "--output-schema-mode"
            | "--profile"
            | "--alias"
                if !word.contains('=') =>
            {
                words.next();
            }
            _ => {}
        }
    }
    command.extend(["--model".into(), "openai/gpt-5.4".into()]);
}

/// The wall already checked the link count and opened the file. Use the same inode
/// that it will mount read-only. The next start restores the empty provider map.
/// OMP sends its key for the OpenAI API only in `Authorization`, see [`route`]. A start with a key
/// in another header is refused while its routes are planned, as for the other presets.
pub(crate) fn key_route_env(header: &str) -> SandyardResult<()> {
    if header.eq_ignore_ascii_case("authorization") {
        return Ok(());
    }
    Err(Refusal::new(
        RefusalKind::InvalidRules,
        format!(
            "OMP cannot use a key for api.openai.com bound to header `{}`. Bind the key to \
             `Authorization`.",
            crate::types::escape_control_chars(header, false)
        ),
    ))
}

pub(crate) fn route(
    mounts: &[VerifiedMount],
    key: &PresetKeyRoute,
    placeholder: &str,
) -> SandyardResult<()> {
    if !key.header.eq_ignore_ascii_case("authorization") {
        return Err(Refusal::new(
            RefusalKind::InvalidRules,
            "Bind the OMP key to Authorization.",
        ));
    }
    let write = |name: &str, text: &str| {
        let target = Path::new(INSIDE_YARD_HOME).join(name);
        let mount = mounts
            .iter()
            .find(|m| {
                m.target == target
                    && m.access == MountAccess::ReadOnly
                    && matches!(m.source, CheckedHandle::File(_))
            })
            .ok_or_else(|| {
                Refusal::new(
                    RefusalKind::InternalError,
                    format!("Missing locked OMP {name}."),
                )
            })?;
        fs::write(mount.source.fd_path(), text).map_err(crate::folders::error)
    };
    let settings = CONFIG.replace("  openai, ", "  ");
    write(".omp/agent/config.yml", &settings)?;
    write(".omp/agent/config.yaml", &settings)?;
    // The model registry registers a models.yml key before stored OAuth and login keys.
    let url = format!("{}/v1", key.url.trim_end_matches('/'));
    let config = serde_json::json!({
        "providers": {"openai": {
            "baseUrl": url, "apiKey": placeholder,
            "api": "openai-responses", "discovery": {"type": "openai-models-list"}
        }}
    });
    write(MODELS, &config.to_string())
}

/// OMP rotates logs, replaces session artifacts and prunes temporary files. A
/// previous run must not redirect those operations into the copy. Open each
/// directory from the pinned home, including after a concurrent rename.
pub(super) fn check_start(check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    use crate::folders::{anchor, child, error, pinned, refuse};
    let home = anchor(check.yard_home)?;
    let root = Path::new(".omp");
    let mut todo = vec![root.to_owned()];
    let mut count = 0;
    let link = |path: &Path| {
        refuse(format!(
            "{path:?} is a link. Remove it before OMP cleans up its home."
        ))
    };
    while let Some(path) = todo.pop() {
        let dir = match child(&home, &path) {
            Err(e) if path == root && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(link(&path)),
            result => result.map_err(error)?,
        };
        for entry in fs::read_dir(pinned(&dir)).map_err(error)? {
            count += 1;
            if count > 200_000 {
                return Err(refuse("Too many files to check below .omp."));
            }
            let entry = entry.map_err(error)?;
            let kind = entry.file_type().map_err(error)?;
            if kind.is_symlink() {
                return Err(link(&path.join(entry.file_name())));
            }
            if kind.is_dir() {
                todo.push(path.join(entry.file_name()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_supply_a_default_when_no_model_was_selected() {
        for option in [
            "--model",
            "--models",
            "--provider",
            "--preset",
            "--model=other/id",
        ] {
            let mut flags = Vec::new();
            select_model(&mut flags, &[option.to_owned(), "other/id".to_owned()]);
            assert!(flags.is_empty());
        }
        for option in [
            "--profile",
            "--alias",
            "--append-system-prompt",
            "--config",
            "--session-dir",
        ] {
            let mut flags = Vec::new();
            select_model(&mut flags, &[option.into(), "--model".into()]);
            assert_eq!(flags, ["--model", "openai/gpt-5.4"]);
        }
        let mut flags = Vec::new();
        select_model(&mut flags, &["-p".into(), "hello".into()]);
        assert_eq!(flags, ["--model", "openai/gpt-5.4"]);
    }

    #[test]
    fn native_addon_path_comes_from_processor() {
        assert_eq!(
            native_addon_for_arch("x86_64"),
            Some(".local/bin/pi_natives.linux-x64.node")
        );
        assert_eq!(
            native_addon_for_arch("aarch64"),
            Some(".local/bin/pi_natives.linux-arm64.node")
        );
        assert_eq!(native_addon_for_arch("riscv64"), None);
        assert_eq!(
            native_addon_for_arch(std::env::consts::ARCH),
            Some(NATIVE_ADDON_REL_PATH)
        );
        let paths = preset().unwrap().protected_paths;
        assert!(paths.iter().any(|p| {
            p.root == ProtectedRoot::YardHome
                && p.kind == ProtectedEntryKind::File
                && p.relative_path == Path::new(NATIVE_ADDON_REL_PATH)
        }));
    }

    #[test]
    fn the_prompt_option_names_the_locked_hint_file() {
        let p = preset().unwrap();
        let prompts: Vec<_> = p
            .command
            .windows(2)
            .filter(|pair| pair[0] == "--append-system-prompt")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(prompts, ["/home/yard/.omp/agent/APPEND_SYSTEM.md"]);
        assert!(!p.command.iter().any(|arg| arg.contains(HINT)));
        let path = ProtectedPath {
            root: ProtectedRoot::YardHome,
            kind: ProtectedEntryKind::File,
            relative_path: Path::new(".omp/agent/APPEND_SYSTEM.md").to_path_buf(),
        };
        assert!(p.protected_paths.contains(&path));
        match crate::presets::setting(&path) {
            Some(Setting::Locked(text)) => assert_eq!(text, HINT),
            _ => panic!("expected locked APPEND_SYSTEM.md containing HINT"),
        }
    }
}
