# Service-bound API keys outside every yard

`sandyard key` stores API keys outside every yard and binds each key to one HTTPS service, header, set of HTTP methods, and set of path prefixes.

## Add a key

`sandyard key add` always reads the key value from standard input (never from a command-line option or environment variable).

Interactive prompt (with terminal echo disabled while typing):

```sh
sandyard key add anthropic \
  --host api.anthropic.com \
  --header x-api-key \
  --method POST \
  --path /v1/messages
```

Or read from a file on standard input (without placing the key in your shell environment or command line), then delete the temporary file afterwards:

```sh
sandyard key add anthropic \
  --host api.anthropic.com \
  --header x-api-key \
  --method POST \
  --path /v1/messages < keyfile
```

Running `sandyard key add` again with the same name updates both the secret and its binding under one lock on the bindings folder, using a pending-update marker and rolling back the previous secret if writing the binding fails. If a crash or `SIGKILL` interrupts an update in between, loading that key refuses until you complete a clean `sandyard key add` or `sandyard key rm`; any failed retry leaves the interrupted-update marker in place so no stale or partial key is ever served.

## What a binding restricts

Every key must be bound narrowly:

- **Name:** ASCII letters, digits, `.`, `_`, and `-` (`1..=120` characters, not starting with `.`).
- **Host (`--host`):** an explicit fully-qualified DNS host name. Wildcards (`*`), single-label names, IP addresses, reserved/local domains (`sandyard.internal`, `.localhost`, `.local`, `.internal`, `.arpa`, `.onion`, `.alt`, `.invalid`), and subscription sign-in or account hosts (`platform.claude.com`, `claude.ai`, `console.anthropic.com`, `auth.openai.com`, `chatgpt.com`, `auth.x.ai`, `accounts.x.ai`, `cli-chat-proxy.grok.com`, and their subdomains) are refused.
- **Port (`--port`):** defaults to `443`. Port `0` and plain-HTTP port `80` are refused.
- **Header (`--header`):** a valid HTTP header name (`1..=128` token bytes, no `*`). Framing, hop-by-hop, cookie, proxy, client-identity (`X-Real-IP`, `X-Client-IP`), URL-rewrite (`X-Original-URL`, `X-Rewrite-URL`), and method-override headers (`Host`, `Expect`, `HTTP2-Settings`, `Connection`, `Cookie`, `User-Agent`, `Content-*`, `X-Forwarded-*`, `Proxy-*`, `Sec-*`, `X-HTTP-Method-Override`, and similar) are refused.
- **Methods (`--method`):** optional, repeatable (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`). Prefer passing the narrowest method the API needs (such as `--method POST`); when omitted, any of those seven methods is allowed. `CONNECT`, `TRACE`, and wildcards are always refused.
- **Paths (`--path`):** required, repeatable. Each prefix must start with `/`, name at least one segment (`/` alone is refused as too wide), and contain no wildcards, queries, fragments, `;` parameters, percent-encoding, backslashes, or `.` / `..` segments.

## List keys and bindings

```sh
sandyard key ls
```

`sandyard key ls` displays key names and their bindings (`NAME`, `HOST`, `PORT`, `HEADER`, `METHODS`, `PATHS`), as well as any orphaned secret or interrupted update. It never reads or prints secret values.

## Remove a key

```sh
sandyard key rm anthropic
```

`sandyard key rm` removes both the secret entry and its binding file from disk. Removal only unlinks the files: with the `0600` private file, unlinked plaintext bytes can still remain in free disk blocks (especially on copy-on-write filesystems such as btrfs) or in home snapshots, so you should also revoke or rotate the key at the provider.

## Use with agent presets

When a stored key is bound to an agent preset's model API host (`api.anthropic.com` with header `x-api-key` or `Authorization` for Claude Code, `api.openai.com` for Codex, `api.x.ai` with header `Authorization` for Grok Build, or `api.openai.com` with header `Authorization` for OMP), `sandyard run` automatically routes that preset through the key route without needing a separate `sandyard allow` for that host. Direct connections to the bound host stay closed, the preset's sign-in servers stay on the list, only a per-run placeholder enters the yard so a stored subscription sign-in is not sent through the route, and the start message names the active key and host. Remove the key with `sandyard key rm` to return the preset to its subscription sign-in. See [agents](agents.md).

## Where keys are stored on the host

- **Secrets:** stored under `~/.local/share/sandyard/secrets/` (or `$XDG_DATA_HOME/sandyard/secrets/`, mode `0700`):
  - **Arch / Omarchy (`systemd` 256 or newer with `/run/systemd/io.systemd.Credentials`):** encrypted via `systemd-creds --user` without `sudo`, bound to the scoped secret name, and pinned in the store so it is never silently downgraded to plaintext. If the TPM2 or credential daemon is busy, Sandyard retries within a bounded window and then refuses clearly rather than writing unencrypted bytes.
  - **Ubuntu 24.04 (`systemd` 255) or hosts lacking `systemd-creds --user`:** `systemd-creds --user` requires systemd 256, so Sandyard stores keys in owner-only `0600` private files inside the `0700` `secrets/` directory without `sudo`.
- **Bindings:** stored as owner-only `0600` JSON files under `~/.local/share/sandyard/keys/` (mode `0700`).

Both directories live outside every yard's home and project copy and are never mounted into a yard. A stored key is shared across all projects whose server list includes its host (or whose preset uses that model server), and a request through a key route can carry at most 1 MiB (`key-request`); see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows), [commands](commands.md#sandyard-key) and [refusals](refusals.md).
