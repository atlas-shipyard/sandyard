# Service-bound API keys outside every yard

`sandyard key` stores API keys outside every yard, binds each key to one HTTPS service, header, set of HTTP methods, and set of path prefixes, and scopes each key to the Git projects you explicitly grant.

## Add or rotate a key

`sandyard key add` always reads the key value from standard input (never from a command-line option or environment variable). Creating a new key requires naming at least one project with `--project FOLDER` (repeat `--project` to grant several projects at once):

Interactive prompt (with terminal echo disabled while typing):

```sh
sandyard key add anthropic \
  --project . \
  --host api.anthropic.com \
  --header x-api-key \
  --method POST \
  --path /v1/messages
```

Or read from a file on standard input (without placing the key in your shell environment or command line), then delete the temporary file afterwards:

```sh
sandyard key add anthropic \
  --project ~/work/repo-a \
  --project ~/work/repo-b \
  --host api.anthropic.com \
  --header x-api-key \
  --method POST \
  --path /v1/messages < keyfile
```

Give the key alone, with nothing before or after it. Blanks and line ends around it are cut off, and a key with a space or a non-ASCII character inside it is refused, because a key route sends a key only as visible ASCII.

Running `sandyard key add` again with the name of an existing scoped key rotates its secret and updates its service binding under one lock on the bindings folder while preserving its existing project grants (any `--project` directories passed during rotation are added to the existing grants), and prints every granted project folder. Updates record a pending-update marker and roll back the previous secret only if staging or renaming the new binding fails before the new binding takes effect; if a failure or crash happens after the atomic rename (such as a failed directory sync), Sandyard never restores the old secret, keeps the pending marker in place, and refuses loads and grant changes until you complete a clean `sandyard key add` or `sandyard key rm`. If only the last sync fails, after the marker is gone, Sandyard says that the update is in effect. An update keeps the grants only while the key still has its secret: a removal that was stopped halfway never hands them to the next key of that name.

## Grant and revoke project access

Only the owner outside a yard can grant or revoke project access; attempts from inside a yard fail because the host key store is never mounted inside.

```sh
sandyard key grant anthropic --project ~/work/repo-a
sandyard key revoke anthropic --project ~/work/repo-a
```

When `--project` is omitted, `grant` and `revoke` use the Git project of the current directory. Each grant binds to the repository's Git common directory path, inode number, and creation time (`STATX_BTIME`), and records the project folder path for display and revocation:

- Linked worktrees (`git worktree add`) of the same repository share one grant. A grant given in a linked worktree also records that worktree's path, up to 16 of them, so that `revoke` with that path finds the grant after the worktree is gone. When a path now holds another repository, `revoke` means that repository first. Only if it has no grant does the path take back the grant of the repository that was there before, and the command says so.
- A separate `git clone`, a copied folder, a moved repository, or a new repository later cloned or initialized at the same path does not match an old grant, even if the filesystem reuses the old `.git` inode number.
- A filesystem that records no creation time, such as NFS or an ext4 made with 128-byte inodes, cannot tell a new repository at the same path from the old one when it reuses the old `.git` inode number: the new one then gets the grants and the yards of the old one. ext4 as made today, btrfs and xfs record it. On such a filesystem, revoke the grants and delete the yards of a repository before you put another one at its path.
- `sandyard key revoke NAME --project FOLDER` also works by recorded path after the project folder has been deleted, moved, or replaced by another repository.

After the last project grant is revoked, the key remains scoped with an empty grant list (`assigned to none` in `sandyard key ls`).

## What a binding restricts

Every key must be bound narrowly:

- **Name:** 1 to 63 ASCII letters, digits, `.`, `_` and `-`. It does not begin or end with `.`, `_` or `-`. A run gives each key the variable `SANDYARD_KEY_` and the name in capitals, with `_` for `.` and `-`, so two names must not give the same variable: `model-a`, `model.a` and `MODEL_A` all give `SANDYARD_KEY_MODEL_A`. `sandyard key add` takes more today: up to 120 characters, `.`, `_` or `-` at the end, and `_` or `-` at the beginning. Such a key is stored, but a run that would use it refuses to start (`invalid-rules`), and so does a run that would use two keys with the same variable. To get out, start one run without the key with `--skip-key NAME` of `sandyard run`, or remove it with `sandyard key rm NAME` and [add it again](#remove-a-key) under a name that fits. Before a name that begins with `-`, write `--`, as in `sandyard key rm -- -NAME`, and give it to the option with `=`, as in `--skip-key=-NAME`.
- **Projects (`--project`):** one or more checked Git repositories or linked worktrees, recorded by their creation-time project grant identifier and canonical project folder path.
- **Host (`--host`):** an explicit fully-qualified DNS host name. Wildcards (`*`), single-label names, IP addresses, reserved/local domains (`sandyard.internal`, `.localhost`, `.local`, `.internal`, `.arpa`, `.onion`, `.alt`, `.invalid`), and subscription sign-in or account hosts (`platform.claude.com`, `claude.ai`, `console.anthropic.com`, `auth.openai.com`, `chatgpt.com`, `auth.x.ai`, `accounts.x.ai`, `cli-chat-proxy.grok.com`, and their subdomains) are refused.
- **Port (`--port`):** defaults to `443`. Port `0` and plain-HTTP port `80` are refused.
- **Header (`--header`):** a valid HTTP header name (`1..=128` token bytes, no `*`). Framing, hop-by-hop, cookie, proxy, client-identity (`X-Real-IP`, `X-Client-IP`), URL-rewrite (`X-Original-URL`, `X-Rewrite-URL`), and method-override headers (`Host`, `Expect`, `HTTP2-Settings`, `Connection`, `Cookie`, `User-Agent`, `Content-*`, `X-Forwarded-*`, `Proxy-*`, `Sec-*`, `X-HTTP-Method-Override`, and similar) are refused.
- **Methods (`--method`):** optional, repeatable (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`). Prefer passing the narrowest method the API needs (such as `--method POST`); when omitted, any of those seven methods is allowed. `CONNECT`, `TRACE`, and wildcards are always refused.
- **Paths (`--path`):** required, repeatable. Each prefix must start with `/`, name at least one segment (`/` alone is refused as too wide), and contain no wildcards, queries, fragments, `;` parameters, percent-encoding, backslashes, or `.` / `..` segments.

## List keys and bindings

```sh
sandyard key ls
```

`sandyard key ls` displays key names, service bindings, and granted project folder paths (`NAME`, `HOST`, `PORT`, `HEADER`, `METHODS`, `PATHS`, `PROJECTS`, marking `(gone)` or `(another project)` when a folder no longer holds that repository), and diagnostics for any orphaned secret or interrupted update. It never reads or prints secret values.

## Remove a key

```sh
sandyard key rm anthropic
```

`sandyard key rm` removes the secret entry and scoped binding file from disk. If it fails after the secret is gone, it says whether the key is removed or `sandyard key rm NAME` has to finish the rest. Removal only unlinks the files: with the `0600` private file, unlinked plaintext bytes can still remain in free disk blocks (especially on copy-on-write filesystems such as btrfs) or in home snapshots, so you should also revoke or rotate the key at the provider.

Removal also clears the project grants and the binding. To add the key again with `sandyard key add`, give the projects, host, port, header, methods and paths again. Without `--port`, the port is 443. Without `--method`, every [supported HTTP method](#what-a-binding-restricts) is allowed.

## Use with agent presets

When a stored key granted to the current project is bound to an agent preset's model API host (`api.anthropic.com` with header `x-api-key` or `Authorization` for Claude Code, `api.openai.com` for Codex, `api.x.ai` with header `Authorization` for Grok Build, or `api.openai.com` with header `Authorization` for OMP), `sandyard run` automatically routes that preset through the key route without needing a separate `sandyard allow` for that host. Direct connections to the bound host stay closed, the preset's sign-in servers stay on the list, only a per-run placeholder enters the yard so a stored subscription sign-in is not sent through the route, and the start message names the active key and host. Revoke the project grant with `sandyard key revoke NAME` or remove the key with `sandyard key rm NAME` to return the preset to its subscription sign-in. See [agents](agents.md).

## Use a key from any program

A program that is no agent preset, such as your own script, can use a key too. Put the key's server on the server list of the yard with [`sandyard allow`](commands.md#sandyard-allow), for example `sandyard allow api.anthropic.com`. Give the port too when it is not 443, as in `sandyard allow api.example.com:8443`. From the next start, each run of a granted project gets a route for the key and two variables. For the key `anthropic`:

- `SANDYARD_KEY_ANTHROPIC_URL` is the address of the route, `http://anthropic.key.sandyard.internal`.
- `SANDYARD_KEY_ANTHROPIC` is a placeholder, new for each run. It is not the key.

The program sends its request to the route, with the placeholder in the bound header, alone or after `Bearer `. The route checks the request against the binding, puts the key in the place of the placeholder, and sends the request to the server over HTTPS. For example, inside the yard:

```sh
curl "$SANDYARD_KEY_ANTHROPIC_URL/v1/messages" \
  -H "x-api-key: $SANDYARD_KEY_ANTHROPIC" \
  -H 'anthropic-version: 2023-06-01' \
  -H 'content-type: application/json' \
  -d '{"model": "MODEL", "max_tokens": 64, "messages": [{"role": "user", "content": "Hello"}]}'
```

A request that does not fit the binding is refused with a code such as `key-path` or `key-method`, see [refusals](refusals.md).

## Where keys are stored on the host

- **Secrets:** stored under `~/.local/share/sandyard/secrets/` (or `$XDG_DATA_HOME/sandyard/secrets/`, mode `0700`):
  - **Arch, Omarchy, Debian 13 and Ubuntu 26.04 (`systemd` 256 or newer with `/run/systemd/io.systemd.Credentials`):** encrypted via `systemd-creds --user` without `sudo`, bound to the scoped secret name, and pinned in the store so it is never silently downgraded to plaintext. Encryption with `systemd-creds --user` also works on a Debian 13 machine without a TPM2 chip. Sandyard refuses unencrypted null-key credentials on both write and read (`missing-protection`). It then asks you to set up a host or TPM2 key with `systemd-creds setup`. If the TPM2 or credential daemon is busy, Sandyard retries within a bounded window and then refuses (`missing-protection`) rather than writing unencrypted bytes. A stored secret that is damaged gives the same refusal, because `systemd-creds` does not tell the two apart: try again in a moment, and if it stays, remove the key with `sandyard key rm NAME` and [add it again](#remove-a-key) with its projects, host, port, header, methods and paths. Without `--method`, every supported HTTP method is allowed.
  - **Ubuntu 24.04 (`systemd` 255) or fresh stores on hosts lacking `systemd-creds --user`:** `systemd-creds --user` requires systemd 256 and `/run/systemd/io.systemd.Credentials`, so Sandyard stores keys in owner-only `0600` private files inside the `0700` `secrets/` directory without `sudo`. Once the computer can encrypt (after an upgrade to Ubuntu 26.04, for example) and one key is stored encrypted, a key from such a file is given to no yard any more (`key-missing`) and `sandyard key ls` shows it as `(not encrypted)`, until you run `sandyard key add NAME --host HOST --header HEADER --path PREFIX` for it again with the same key or a new one, which stores it encrypted and keeps its projects.
- **Bindings:** scoped bindings live as owner-only `0600` JSON files under `~/.local/share/sandyard/keys/scoped/` (mode `0700`) inside `~/.local/share/sandyard/keys/` (mode `0700`).

Both directories live outside every yard's home and project copy and are never mounted into a yard. Only projects listed in a key's grants may load that key (within a granted project, any run whose server list or preset matches the bound service can use that key route, capped at 1 MiB per `key-request`); see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows), [commands](commands.md#sandyard-key) and [refusals](refusals.md).
