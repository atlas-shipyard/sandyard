# What each agent gets

This page says what Sandyard gives to each coding agent in a yard: which servers it may reach, where its sign-in file is, which files and folders it cannot change, and which settings Sandyard sets.

## Claude Code

### Servers

| Server | What it is for |
| --- | --- |
| `api.anthropic.com` | For the work. |
| `platform.claude.com` | For signing in, and later for renewing the sign-in. |

### Sign-in

The sign-in file is `.claude/.credentials.json` in the home of the yard. It stays in the yard, and nothing is taken from your own home.

### Locked

These files, all below `.claude/`, cannot be changed by the agent:

- `.claude/settings.json`
- `.claude/settings.local.json`
- `.claude/keybindings.json`
- `.claude/CLAUDE.md`
- `.claude/remote-settings.json`
- `.claude/policy-limits.json`

These folders, all below `.claude/`, cannot be changed by the agent:

- `.claude/agents`
- `.claude/commands`
- `.claude/skills`
- `.claude/rules`
- `.claude/output-styles`
- `.claude/workflows`
- `.claude/plugins`

### Settings that Sandyard sets

| Setting | What it does |
| --- | --- |
| `"skipDangerousModePermissionPrompt": true` | Accepts Claude Code's warning about working without questions. Sandyard shows you that warning at the start instead. |
| `"sandbox": {"enabled": false}` | A project can switch on Claude Code's own sandbox. The yard is the wall here. |
| `"DISABLE_UPDATES": "1"` | No updates: the program is read-only in the yard. |
| `"CLAUDE_CONFIG_DIR": "/home/yard/.claude"` | The place of all settings, so that no other variable can move them around the locks. In the environment of the yard, Claude Code would look for `.claude.json` there too. |
| `"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"DISABLE_TELEMETRY": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"DISABLE_ERROR_REPORTING": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"ENABLE_CLAUDEAI_MCP_SERVERS": "false"` | No connectors and no plugins that come from the account or from the internet. |
| `"CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1"` | No connectors and no plugins that come from the account or from the internet. |

### Known limits

- The files where Claude Code keeps its account and its ordinary state — `.claude.json`, `.claude/.config.json`, and `.claude/.claude.json` — are never locked. Only certain keys in them are taken out before each start.
- The key `hasClaudeMdExternalIncludesApproved` stays in them. With it, the `CLAUDE.md` of the project loads files from the home of the yard without a question, and `sandyard diff` does not show those. The agent could write the same text into `CLAUDE.md` itself.
- `.config/anthropic` in the home is not locked either. While the yard has no sign-in, a profile that an earlier run has left there decides where `claude -p` sends its requests and with which key, among the servers the yard allows. A lock could break the `/login` sign-in with a Console account that makes such a profile, and nobody has tried that lock yet.
- Auto memory stays on, because it belongs to the yard.

## Codex

### Servers

| Server | What it is for |
| --- | --- |
| `chatgpt.com` | For the work. |
| `auth.openai.com` | For signing in, and later for renewing the sign-in. |

### Sign-in

The sign-in file is `.codex/auth.json` in the home of the yard. It stays in the yard, and nothing is taken from your own home.

### Locked

These files cannot be changed by the agent:

- `.codex/config.toml`
- `.codex/hooks.json`
- `.codex/AGENTS.md`
- `.codex/AGENTS.override.md`
- `.codex/.env`
- `.codex/environments.toml`
- `.codex/cloud-config-bundle-cache.json`

`.codex/models_cache.json` is not locked. The wall restores it before each start to a model list that is valid but already expired, and Codex saves the refreshed list and reuses it during the run.

These folders cannot be changed by the agent:

- `.codex/rules`
- `.codex/prompts`
- `.codex/agents`
- `.codex/plugins`
- `.agents`

### Settings that Sandyard sets

| Setting | What it does |
| --- | --- |
| `tui.alternate_screen="never"` | Keep Sandyard's sign-in advice in the terminal scrollback. |
| `check_for_update_on_startup=false` | No look for updates: the program is read-only in the yard. |
| `cli_auth_credentials_store="file"` | Keeps the sign-in in a file in the yard, because a yard has no keyring. |
| `approval_policy="never"` | No questions before each step. The yard is the only wall. |
| `sandbox_mode="danger-full-access"` | Codex's own sandbox is off. The yard is the wall here. |
| `features.apps=false` | No apps and no plugins that come from the account or from the internet. |
| `features.plugins=false` | No apps and no plugins that come from the account or from the internet. |
| `analytics.enabled=false` | No statistics and reports. |
| `feedback.enabled=false` | No statistics and reports. |
| `otel.exporter="none"` | No statistics and reports. |
| `otel.metrics_exporter="none"` | No statistics and reports. |
| `projects` with `trust_level="untrusted"` for the copy | Codex does not use settings from the project's own `.codex/` folder. |
| `developer_instructions` | Tells Codex where it finds the list of blocked servers. |

### Known limits

- `.codex/models_cache.json` can be changed during a run. Sandyard puts it back before each start.
- `.codex/skills` stays writable so Codex can unpack its skills. An earlier run can leave a skill there for the next start in the same yard.
