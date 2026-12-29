# What each agent gets

This page says what Sandyard gives to each coding agent in a yard: which servers it may reach, where its sign-in file is, which files and folders it cannot change, and which settings Sandyard sets.

## What every yard locks

In every yard, also one of a plain command, these places cannot be changed by the agent, whether your project has them or not:

- In the copy of your project, the files `.git/config`, `.git/config.worktree`, `.git/commondir` and `.mcp.json`, and the folders `.git/hooks`, `.git/info`, `.agents`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.grok`, `.opencode` and `.windsurf`.
- In the home of the yard, the files `.gitconfig`, `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout`, `.inputrc`, `.profile`, `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout`, `.zshenv.zwc`, `.zprofile.zwc`, `.zshrc.zwc`, `.zlogin.zwc` and `.zlogout.zwc`, and the folders `.config/git` and `.config/fish`.

Each agent below has its own locks on top of these.

Whichever agent you start, the yard also locks `.sandyard.toml` in the copy of your project, if the commit of yours that the agent's copy starts from has this file, or if Sandyard cannot check that commit. If the file is missing, Sandyard does not make one. The agent can change a file of this name that only it has made.

## Several yards and their sign-ins

Each yard has a sign-in of its own, which no other yard can read. A yard that you keep stays signed in: stop it, start it again the next day with `--yard NAME`, and the sign-in is still there, until you delete the yard or the maker of the agent ends the sign-in.

With an API key that is stored [outside the yards](keys.md), Claude Code, Codex, Grok Build and OMP need no sign-in. You grant the key to a project once, and it serves every yard of this project.

Each yard needs a sign-in only the first time you use it. On a computer with 16 GB of memory, ten agents should fit if most are waiting or writing. With eight agents waiting, two runs of `vite build` on an ordinary TypeScript project can already take the yards above [90% of their shared limit](settings.md#how-yards-share-the-memory), where Sandyard can end a yard. On a computer with eight processors, even two large Rust builds can do the same. Stagger those builds or run fewer jobs in parallel.

## Claude Code

### Servers

| Server | What it is for |
| --- | --- |
| `api.anthropic.com` | For the work. |
| `platform.claude.com` | For signing in, and later for renewing the sign-in. |

### Sign-in

Start `sandyard run claude` in a terminal. Claude Code prints a sign-in link. Open it in a browser on any computer, then paste the code back into the terminal. The sign-in file is `.claude/.credentials.json` in the home of the yard. It stays in the yard, and nothing is taken from your own home.

If you store an API key bound to `api.anthropic.com` with header `x-api-key` or `Authorization` (see [keys](keys.md)), `sandyard run claude` automatically routes Claude Code through that key route with a per-run placeholder instead of any stored subscription sign-in. Sandyard pins both `ANTHROPIC_BASE_URL` and the matching credential variable (`ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`) in the environment and in `--settings`, closes direct connections to `api.anthropic.com`, keeps `platform.claude.com` on the list, allows non-interactive runs without `.claude/.credentials.json`, and names the active key in the start message.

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
| `--permission-mode bypassPermissions` | No questions. The yard is the only wall. |
| `--strict-mcp-config` | An option of Claude Code: it ignores the MCP servers of the project (`.mcp.json`) and of its settings (`.claude.json`). `.claude.json` must stay writable, so the agent could add a server there, a program that would start with the next session. To give it servers from a file of your own, keep the file in a folder that you show with `--read-only`, because the agent could change one in its copy: `sandyard run --read-only FOLDER claude -- --mcp-config /var/ro/NAME/FILE`, with `/var/ro/NAME` as the start message shows it for `FOLDER`. |
| `"DISABLE_UPDATES": "1"` | No updates: the program is read-only in the yard. |
| `"CLAUDE_CONFIG_DIR": "/home/yard/.claude"` | The place of all settings, so that no other variable can move them around the locks. In the environment of the yard, Claude Code would look for `.claude.json` there too. |
| `"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"DISABLE_TELEMETRY": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"DISABLE_ERROR_REPORTING": "1"` | No statistics and reports of errors. Their servers are blocked anyway, and each attempt would appear in the log and in the hints for the owner. |
| `"ENABLE_CLAUDEAI_MCP_SERVERS": "false"` | No connectors and no plugins that come from the account or from the internet. |
| `"CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1"` | No connectors and no plugins that come from the account or from the internet. |

### Known limits

- The files where Claude Code keeps its account and its ordinary state — `.claude.json`, `.claude/.config.json`, and `.claude/.claude.json` — are never locked. Only certain keys in them are taken out before each start. Members with the names `__proto__`, `constructor` and `prototype` go too, at every depth, so an MCP server with such a name is lost from the copy of the yard. A file with more than 128 levels refuses the start, as one that is no JSON does.
- The key `hasClaudeMdExternalIncludesApproved` stays in them. With it, the `CLAUDE.md` of the project loads files from the home of the yard without a question, and `sandyard diff` does not show those. The agent could write the same text into `CLAUDE.md` itself.
- `.config/anthropic` in the home is not locked either. While the yard has no sign-in, a profile that an earlier run has left there decides where `claude -p` sends its requests and with which key, among the servers the yard allows. A lock could break the `/login` sign-in with a Console account that makes such a profile, and nobody has tried that lock yet.
- Auto memory stays on, because it belongs to the yard.
- The preset was checked with Claude Code 2.1.346. Another version can read settings from other places.

## Codex

### Servers

| Server | What it is for |
| --- | --- |
| `chatgpt.com` | For the work. |
| `auth.openai.com` | For signing in, and later for renewing the sign-in. |

### Sign-in

Enable **Sign in with Device Code** in your ChatGPT security settings, then start `sandyard run codex` in a terminal and choose Device Code on the welcome screen (or run `sandyard run codex -- login --device-auth`). Only Device Code works inside a yard. The sign-in file is `.codex/auth.json` in the home of the yard. It stays in the yard, and nothing is taken from your own home.

If you store an API key bound to `api.openai.com` (see [keys](keys.md)), `sandyard run codex` automatically activates that key route without a separate `sandyard allow api.openai.com`. Sandyard configures a custom `sandyard` model provider pointing at the key route with a per-run placeholder instead of `.codex/auth.json`, keeps direct connections to `api.openai.com` closed even if allowed in rules, keeps `chatgpt.com` and `auth.openai.com` on the list, allows non-interactive runs without `.codex/auth.json`, and names the active key in the start message.

### Codex from its own installer

Codex's own installer puts the program into `~/.codex/packages/standalone/releases/`, below the same folder as your sign-in. `sandyard run codex` starts this Codex without any setting. The yard shows the one release that the installer's link leads to, read-only and at the same path, and nothing else of your `~/.codex`: no sign-in, settings, sessions, skills, plugins or other releases. In the yard, `~/.codex` is a folder of the yard's own.

- `sandyard run --dry-run codex` names the release, and the first line of a start names the program. `sandyard check` looks at this computer and at no agent.
- If you update Codex while a yard runs, the yard keeps the release that it started with. The next start takes the new one.
- Sandyard refuses the start if the link leads to anything but a release there, if others can write to the release, or if a mount lies in it. The message says what to do.
- It also refuses a release with a file in which Codex keeps a sign-in, settings or its state, at any depth: `auth.json`, `.credentials.json`, `.env`, `config.toml`, `environments.toml`, `hooks.json`, `history.jsonl`, and databases (`*.sqlite`, `*.db`). Capital letters and more behind the name, as in `auth.json.bak`, make no difference. The same is true for your sign-in under another name (a hard link). Everything else in the release can be read in the yard, so put nothing of your own there. The installer leaves a complete release as it is, so delete such a file yourself, or delete the folder of the release and then run the installer.
- Only `.codex` in the folder that `HOME` names counts. With another `CODEX_HOME`, a home outside of `/home`, `/root`, `/var` and `/work`, or the home `/home/yard`, install Codex so that `codex` is in `/usr/local/bin`. A folder of `~/.codex` in `tool_dirs` or `--read-only` is still refused.
- A Codex in `/usr/bin` or `/usr/local/bin`, or in a folder of `tool_dirs`, comes first.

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
- The preset was checked with Codex 0.177.3. Another version can read settings from other places.

## Grok Build

### Servers

| Server | What it is for |
| --- | --- |
| `cli-chat-proxy.grok.com` | For the work with a sign-in: the model, the list of models and Grok's own settings. |
| `auth.x.ai` | For signing in, and later for renewing the sign-in. |
| `accounts.x.ai` | For signing in, and later for renewing the sign-in. |

With a key bound to `api.x.ai` (see [keys](keys.md)), Grok works through the key route instead, and `api.x.ai` itself stays closed. Bind the key to the header `Authorization` and the path `/v1`, for the methods `GET` and `POST`: Grok asks `/v1/api-key` and `/v1/models`, and sends its requests to `/v1/responses` and `/v1/chat/completions`. The sign-in servers stay on the list.

### Sign-in

Start `sandyard run grok` in a terminal. When the yard has no sign-in yet and no key route, Sandyard prints that Grok Build shows a sign-in link that you can open on any computer, and that the agent can read the sign-in and the yard keeps it for next time. Grok Build has not been tried with a real account yet (only stand-ins were used). The sign-in file is `.grok/auth.json` in the home of the yard. It stays in the yard, and nothing is taken from your own home.

Grok takes this sign-in before a key. So when a yard has both a sign-in and a key bound to `api.x.ai`, `sandyard run grok` refuses with `sign-in-and-key` before Grok starts, and says how to keep one of them: delete the sign-in file of the yard, or remove the key with `sandyard key rm NAME`.

### Locked

These files cannot be changed by the agent:

- `.grok/config.toml` (Sandyard writes it again before each start, see below)
- `.grok/experiments_remote.json` (empty: the experiments of xAI that Grok last fetched could add settings and MCP servers)
- `.grok/disabled-hooks` (empty: one run cannot switch off a hook for the next)
- `.grok/trusted-plugins` (empty: no plugin is trusted)
- `.grok/trusted-hook-projects` (empty: no project's hooks are trusted)
- `.grok/managed_config.sig.json` (empty: no signed team policy, so no managed settings and no team hooks)
- `.grok/managed_identity.sig.json` (empty, for the same reason)
- `.grok/channel-switch.json` (empty: no other build of Grok)
- `.grok/requirements.toml`
- `.grok/managed_config.toml`
- `.grok/sandbox.toml`
- `.grok/pager.toml`
- `.grok/keybindings.toml`
- `.grok/workspaced.toml`
- `.grok/trusted_folders.toml` (empty, so with `-p` Grok trusts no folder, and runs no hook, plugin, language server, workflow or `.envrc` of the project; for the terminal screen, see the known limits)
- `.grok/hooks-paths`
- `.grok/mcp.json`
- `.grok/lsp.json`
- `.grok/settings.json`
- `.grok/settings.local.json`
- `.grok/AGENTS.md`
- `.grok/AGENT.md`
- `.grok/Agents.md`
- `.grok/CLAUDE.md`
- `.grok/Claude.md`
- `.grok/CLAUDE.local.md`

The six instruction files are the global instructions that Grok sends to the model at every start. Grok Build 1.0.112 reads exactly these names in `.grok`, and no other spelling.

These files stay writable during a run, because Grok writes them. Sandyard puts them back to `{}` before each start, and Grok then fetches or makes them again, so one run cannot leave something in them for the next:

- `.grok/models_cache.json` (the list of models, with the server of the model requests)
- `.grok/settings_cache.json` (Grok's settings from the internet, which fill every setting that Sandyard leaves open)
- `.grok/mcp_preferences.json` (which MCP servers are switched on)
- `.grok/managed_config_cache.json` (the settings of an organization)
- `.grok/staged/managed_config_refresh.json` (the same, while Grok renews them)
- `.grok/experiments_state.json` (the experiments that were left)
- `.grok/campaigns_state.json` (the state of xAI's campaigns)
- `.grok/announcements.json` (xAI's announcements on the terminal screen)
- `.grok/version.json` (the version check)

Sandyard empties these files before each start: the list of worktrees of `grok worktree`, a SQLite database, with its side files. A record in that list names a folder, and Grok's clean-up of old worktrees deletes the folder; one run could name a clone in the home, with work committed after that run. The clean-up is off too (see below). Grok makes the empty list again; worktrees of an earlier run stay where they are, but Grok no longer lists them.

- `.grok/worktrees.db`
- `.grok/worktrees.db-wal`
- `.grok/worktrees.db-shm`
- `.grok/worktrees.db-journal`

These folders cannot be changed by the agent:

- `.grok/hooks`
- `.grok/plugins`
- `.grok/installed-plugins` (where `grok plugin install` puts plugins)
- `.grok/skills`
- `.grok/commands`
- `.grok/agents`
- `.grok/personas`
- `.grok/workflows`
- `.grok/rules`
- `.grok/roles`
- `.grok/bundled`
- `.grok/bundles`
- `.grok/extensions`
- `.grok/docs`
- `.grok/bin`
- `.grok/runtime`
- `.grok/downloads`
- `.grok/vendor`
- `.grok/.grok` (Grok opens `.grok/.grok/config.toml` at the start)
- `.grok/upload_queue` (Grok deletes the files directly in this folder at each prompt of a signed-in session, and follows a link there; uploads are off, so it stays empty)
- `.claude`
- `.cursor`
- `.agents`

Grok also cleans up other folders of its home by itself, and it follows links there: with a link at `.grok/worktree_pool`, for example, it deletes the folders of the linked folder. So before each start, Sandyard looks at everything below `.grok` (but in the locked folders, which it checks anyway) and refuses the start with `unsafe-folder` if `.grok` or anything below it is a link. Two kinds of links pass, because Grok makes them itself in normal use and no clean-up can follow them elsewhere:

- The link to the newest debug log, `.grok/debug/latest.txt`, which `grok --debug` makes, as long as it names a file beside it.
- Links inside a worktree of `grok --worktree` (`.grok/worktrees/<repository>/<name>/`), which are the links of your project. Grok starts no clean-up inside a worktree. It only removes a worktree as a whole, and then it deletes the links and not what they name. The folder of the worktree and the folders above it must not be links.

So Grok's clean-ups stay in its own folders: in the yard, the home and the copy of your project are separate mounts, so no file below `.grok` can be a second name of a file of the project.

In the copy of your project, [every yard locks](#what-every-yard-locks) `.grok`, `.claude`, `.cursor`, `.agents`, `.mcp.json` and more, so the agent cannot change the project's Grok settings, hooks, MCP servers and plugins either.

### Settings that Sandyard sets

| Setting | What it does |
| --- | --- |
| `--permission-mode bypassPermissions` | No questions before each step. The yard is the only wall. |
| `--no-leader` | No shared background process, also when Grok's settings from the internet ask for one. |
| `--sandbox off` | Grok's own sandbox is off. The yard is the wall here. |
| `--no-auto-update` | No updates: the program is read-only in the yard. |
| `GROK_DISABLE_AUTOUPDATER=1` | No updates: the program is read-only in the yard. |
| `GROK_DISABLE_EXPERIMENTS=1` | No experiments of xAI, also if the settings file fails to load. |
| `--rules` | Tells Grok where it finds the list of blocked servers. |
| `[cli] auto_update = false` | No updates: the program is read-only in the yard. |
| `[cli] use_leader = false` | No shared background process. |
| `[session] load_envrc = false` | An `.envrc` of the project does not reach the agent's commands. |
| `[features] telemetry = false` | No statistics and reports. |
| `[features] feedback = false` | No statistics and reports. |
| `[telemetry] trace_upload = false` | No statistics and reports. |
| `[features] managed_config = false` | No settings or rules of an organization from the internet. |
| `[experiments] enabled = false` | No experiments of xAI: an experiment can add settings, MCP servers among them. |
| `[worktree.auto_gc] enabled = false` | No clean-up of worktrees at the start or beside the session, also when Grok's settings from the internet turn it on. It deletes the folders that the list of worktrees names. |
| `[storage] cleanup_ttl_days = 0` | No deleting of idle sessions. It is off when unset; Sandyard sets it so that it stays off. |
| `[compat.claude]` and `[compat.cursor]` all `false` | Grok reads no settings, hooks, MCP servers, skills or rules of Claude Code and Cursor. It still reads `AGENTS.md` and `CLAUDE.md` of the project. |

The `[...]` settings are in `.grok/config.toml`.

### Known limits

- Cross-session memory (`.grok/memory-v2`) and the sessions stay writable, because they belong to the yard. Memory is off in Grok Build 1.0.112 unless a variable, a setting or a remote setting turns it on. With memory on, an earlier run can leave a note there that the next session reads.
- In the terminal screen (`sandyard run grok` without `-p`), Grok asks "Do you trust the contents of this directory?" in a project that has its own hooks, MCP servers or agent settings, for example `.grok/hooks/`, a `.grok/config.toml` with an MCP server, `.mcp.json`, `.cursor/mcp.json` or `.claude/settings.json`, and the start waits at that question. If you answer `y`, the project's hooks and MCP servers run in that session. The locked, empty `.grok/trusted_folders.toml` only makes Grok ask again at the next start. With `-p`, Grok asks nothing and trusts no folder.
- `.claude.json` in the home stays writable, because every yard treats it as the state file of Claude Code. Grok reads no MCP servers from it, because Sandyard turns that off.
- Some state of Grok stays writable, because Grok writes it during a run and it adds nothing to the next start: the open sessions (`.grok/active_sessions.json`), the logs, and the machine's id (`.grok/agent_id`), which only places it in experiments, and those are off. `.grok/team_hooks.json` stays writable too: team hooks apply only beside a team policy signed by xAI, and the file of that signature is locked and empty.
- The start looks at no more than 200,000 files and folders below `.grok` for links, not counting those inside Grok's worktrees. A home with more refuses to start; delete old sessions from outside the yard.
- `.grok/auth.json` stays writable for the sign-in and its renewals. If the agent signs in during a run that has a key route, the next start refuses until you keep one of the two.
- The preset was checked with Grok Build 1.0.112. Another version can read settings from other places.

## OMP

### Servers

| Server | Use |
| --- | --- |
| `auth.openai.com` | Device code and token renewal. |
| `chatgpt.com` | Codex models and responses. |

### Sign-in and keys

Run `sandyard run omp`, type `/login` and choose **ChatGPT Plus/Pro (Codex, headless/device)**. On another device open the displayed address, enter the code and approve the request. OMP stores the result as `openai-codex`. It creates `.omp/agent/agent.db` even without credentials, so Sandyard leaves the sign-in check to OMP. OMP has not been tried with a real account yet (only stand-ins were used).

For an OpenAI key bind `api.openai.com` to `Authorization` for `GET` and `POST` under `/v1`. Sandyard selects `openai/gpt-5.4` and puts the route and its placeholder in the locked `models.yml`, so OpenAI uses the key even with a stored sign-in. Your explicit model choice wins. For example, `sandyard run omp -- --model openai-codex/gpt-5.4` uses the subscription.

For another enabled provider, allow its server, for example `sandyard allow openrouter.ai`, then use `/login` in the yard to supply that provider's credentials and select its model. As with every preset, the agent can read credentials saved in the yard.

### Locked

In the yard home:

- `.env`
- `.omp/.env`
- `.omp/agent/.env`
- `.local/bin/pi_natives.linux-x64.node`
- `.omp/marketplaces.json`
- `.omp/plugins/installed_plugins.json`
- `.omp/agent/PERSONALITY.md`
- `.omp/agent/ssh.json`
- `.omp/agent/secrets.yml`
- `.omp/agent/WATCHDOG.yml`
- `.omp/agent/WATCHDOG.yaml`
- `.omp/agent/WATCHDOG.md`
- `.omp/agent/skills.json`
- `.omp/agent/skills.lock.json`
- `.omp/plugins`
- `.omp/browser-relay`
- `.omp/agent/config.yml`
- `.omp/agent/config.yaml`
- `.omp/agent/settings.json`
- `.omp/agent/models.yml`
- `.omp/agent/models.yaml`
- `.omp/agent/mcp.json`
- `.omp/agent/.mcp.json`
- `.omp/agent/keybindings.json`
- `.omp/agent/keybindings.yml`
- `.omp/agent/keybindings.yaml`
- `.omp/agent/SYSTEM.md`
- `.omp/agent/SYSTEM_TEMPLATE.md`
- `.omp/agent/APPEND_SYSTEM.md`
- `.omp/agent/TITLE_SYSTEM.md`
- `.omp/agent/RULES.md`
- `.omp/agent/AGENTS.md`
- `.omp/agent/CLAUDE.md`
- `.ssh/config`
- `.omp/agent/hooks`
- `.omp/agent/extensions`
- `.omp/agent/tools`
- `.omp/agent/plugins`
- `.omp/agent/skills`
- `.omp/agent/managed-skills`
- `.omp/agent/agents`
- `.omp/agent/commands`
- `.omp/agent/prompts`
- `.omp/agent/rules`
- `.omp/agent/instructions`
- `.omp/profiles`
- `.omp/skillshare`
- `.agent`
- `.agents`
- `.config/omp`

These files stay writable and are emptied before each start:

- `.omp/agent/cache/task-agents.bin`
- `.omp/agent/models.db`
- `.omp/agent/models.db-shm`
- `.omp/agent/models.db-wal`
- `.omp/agent/models.db-journal`

In the project copy, including shared locks:

- `ssh.json`
- `.ssh.json`
- `mcp.json`
- `opencode.json`
- `opencode.jsonc`
- `AGENTS.md`
- `CLAUDE.md`
- `.mcp.json`
- `.omp`
- `.agent`
- `.agents`
- `.claude`
- `.codex`
- `.opencode`

OMP starts at the read-only root and switches to the project with `--cwd`. If you pass `--cwd`, use an absolute path such as `/work/shop/sub` because relative paths start at `/`. The project can still write its dotenv files. Interactive `/restart` runs from the project and can load unset variables from those files, so exit and start a new yard run to avoid them. OMP unpacks native libraries and grammars into the yard’s disk-backed temporary folder, which Sandyard recreates before each start.

### Known limits

The preset targets Oh My Pi 19.6.1. Even in offline mode this version refreshes a shared model catalog. Sandyard disables the providers that trigger that refresh, including Anthropic, Google and xAI, and disables automatic local model discovery. OpenAI is enabled only with a key route and gets its list from that route. The separate Codex subscription provider stays available. The yard blocks the worker daemon's socket. Shared MCP, language servers, browser control and binary analysis are unavailable. Sandyard clears the model cache and its SQLite side files before every start. Sessions, logs and credentials stay writable. Sandyard refuses links under `.omp` and refuses to start with more than 200,000 entries.
