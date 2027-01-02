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

At the prompt, paste one line. Press Enter only if you did not copy the line ending. Ctrl-C and Ctrl-D cancel the entry and store nothing, also after typed or pasted text; the key prompt of `sandyard model add` with `--key` does the same. If the input contains Ctrl-Z or `Ctrl-\`, Sandyard rejects the whole key and discards the rest of the queued input.

On every terminal, Sandyard keeps echo off and waits for one second of quiet after a complete line or cancellation. If the terminal marks the start and end of a paste, Sandyard waits for the end marker before accepting the line. It cancels without storing anything if the paste stalls for three seconds or the prompt otherwise sits idle for a minute. After cancellation it discards incoming bytes for at most three seconds.

On a slow connection, use a pipe from a trusted key manager. Piped input has no one-second wait.

Give the key alone, with nothing before or after it. Blanks and line ends around it are cut off, and a key with a space or a non-ASCII character inside it is refused, because a key route sends a key only as visible ASCII.

Running `sandyard key add` again with the name of an existing scoped key rotates its secret and updates its service binding under one lock on the bindings folder while preserving its existing project grants (any `--project` directories passed during rotation are added to the existing grants), and prints every granted project folder. Updates record a pending-update marker and roll back the previous secret only if staging or renaming the new binding fails before the new binding takes effect; if a failure or crash happens after the atomic rename (such as a failed directory sync), Sandyard never restores the old secret, keeps the pending marker in place, and refuses loads and grant changes until you complete a clean `sandyard key add` or `sandyard key rm`. If only the last sync fails, after the marker is gone, Sandyard says that the update is in effect. An update keeps the grants only while the key still has its secret: a removal that was stopped halfway never hands them to the next key of that name.

## Grant and revoke project access

Only the owner outside a yard can grant or revoke project access; attempts from inside a yard fail because the host key store is never mounted inside.

```sh
sandyard key grant anthropic --project ~/work/repo-a
sandyard key revoke anthropic --project ~/work/repo-a
```

When `--project` is omitted, `grant` and `revoke` use the Git project of the current directory. Each grant binds to the repository's Git common directory path, inode number, and creation time (`STATX_BTIME`), and records the project folder path for display and revocation:

- Linked worktrees (`git worktree add`) of the same repository share one grant. A grant given in a linked worktree also records that worktree's path, up to 16 of them, so that `revoke` with that path finds the grant after the worktree is gone. When a path now holds another repository, `revoke` ends its grant, and the grants whose main folder the path is or was, as the next point says.
- A separate `git clone`, a copied folder, a moved repository, or a new repository later cloned or initialized at the same path does not match an old grant, even if the filesystem reuses the old `.git` inode number.
- A filesystem that records no creation time, such as NFS or an ext4 made with 128-byte inodes, cannot tell a new repository at the same path from the old one when it reuses the old `.git` inode number: the new one then gets the grants and the yards of the old one. ext4 as made today, btrfs and xfs record it. On such a filesystem, revoke the grants and delete the yards of a repository before you put another one at its path.
- `sandyard key revoke NAME --project FOLDER` also works by recorded path after the project folder has been deleted, moved, or replaced by another repository. It looks at every grant that the path fits, as the main folder of a project or as one of its worktrees. The grant of the repository there now, and every grant whose main folder the path is or was, end, also two of one folder. If no live grant or recorded main folder matches, one matching former worktree grant ends. Several such matches cause a refusal and nothing changes; the refusal names those folders with the commands that end their grants. Only when the path now holds a repository without a grant does the answer say that what ended was of a repository that is no longer there. Every other grant that the path fits stays, and the answer says that a grant remains on record for its main folder, once for each folder, with the command that ends it and how many grants that command ends as the grants stand then. A path with `..` after a name, such as `a/../b`, is refused and ends nothing, because behind a symbolic link it can lead elsewhere than it reads; `..` at the beginning of a relative path, such as `../b`, works. An earlier grant whose folder is gone is found only by its path as it was recorded, which `sandyard key ls` shows, and not by another spelling of it, such as a symbolic link.

After the last project grant is revoked, the key remains scoped with an empty grant list (`assigned to none` in `sandyard key ls`).

## What a binding restricts

Every key must be bound narrowly:

- **Name:** 1 to 63 ASCII letters, digits, `.`, `_` and `-`. It does not begin or end with `.`, `_` or `-`. A run gives each key the variable `SANDYARD_KEY_` and the name in capitals, with `_` for `.` and `-`, so two names must not give the same variable: `model-a`, `model.a` and `MODEL_A` all give `SANDYARD_KEY_MODEL_A`. A run also gives `SANDYARD_KEY_NAME_URL`, so `model` and `model_url` do not go together either. `sandyard key add` refuses another name, and a new name whose variable or `_URL` variable another stored key gives (`invalid-rules`). An existing key with a name that fits can still be changed under its name even if its variable clashes with another. An earlier version stored more: up to 120 characters, `.`, `_` or `-` at the end, and `_` or `-` at the beginning. A run that would use such a key refuses to start (`invalid-rules`), and so does a run that would use two keys with the same variable. To get out, start one run without the key with `--skip-key NAME` of `sandyard run`, or remove it with `sandyard key rm NAME` and [add it again](#remove-a-key) under a name that fits. Before a name that begins with `-`, write `--`, as in `sandyard key rm -- -NAME`, and give it to the option with `=`, as in `--skip-key=-NAME`.
- **Projects (`--project`):** one or more checked Git repositories or linked worktrees, recorded by their creation-time project grant identifier and canonical project folder path.
- **Host (`--host`):** an explicit fully-qualified DNS host name. Wildcards (`*`), single-label names, IP addresses, reserved/local domains (`sandyard.internal`, `.localhost`, `.local`, `.internal`, `.arpa`, `.onion`, `.alt`, `.invalid`), and subscription sign-in or account hosts (`platform.claude.com`, `claude.ai`, `console.anthropic.com`, `auth.openai.com`, `chatgpt.com`, `auth.x.ai`, `accounts.x.ai`, `cli-chat-proxy.grok.com`, and their subdomains) are refused.
- **Port (`--port`):** defaults to `443`. Port `0` and plain-HTTP port `80` are refused.
- **Header (`--header`):** a valid HTTP header name (`1..=128` token bytes, no `*`). Framing, hop-by-hop, cookie, proxy, client-identity (`X-Real-IP`, `X-Client-IP`), URL-rewrite (`X-Original-URL`, `X-Rewrite-URL`), and other headers (`Host`, `Expect`, `HTTP2-Settings`, `Connection`, `Cookie`, `User-Agent`, `Accept-Encoding`, `Range`, `If-Range`, `Content-*`, `X-Forwarded-*`, `Proxy-*`, `Sec-*`, and similar) are refused, and so are the five names that can change the method: `_method`, `_http_method`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. An earlier version of Sandyard took `Accept-Encoding`, `Range`, `If-Range` and `_http_method`. A key stored with one of them stays in `sandyard key ls` with the state `header-not-taken`, and a start goes on without it: its requests are refused (`key-missing`), and the start message names the repair. A start with the Claude Code or Grok Build preset whose model server is bound to such a key is still refused, as for any header that the preset cannot use; leave the key out with `--skip-key NAME` until it is repaired. To repair it, run the `sandyard key add` command that `sandyard key ls` prints for it, with its host, port, methods and paths, and change only `HEADER` to the header that the service expects. Give the same key or a new one. This keeps its projects. Leave out none of its `--method` and `--path` options: without `--method`, every supported method is allowed. `sandyard key grant` records a grant for such a key too, and says that the grant counts only after the repair.
- **Methods (`--method`):** optional, repeatable (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`). Prefer passing the narrowest method the API needs (such as `--method POST`); when omitted, any of those seven methods is allowed. `CONNECT`, `TRACE`, and wildcards are always refused.
- **Paths (`--path`):** required, repeatable. Each prefix must start with `/`, name at least one segment (`/` alone is refused as too wide), and contain no wildcards, queries, fragments, `;` parameters, percent-encoding, backslashes, or `.` / `..` segments.

## List keys and bindings

```sh
sandyard key ls
```

`sandyard key ls` displays key names, service bindings, and granted project folder paths (`NAME`, `HOST`, `PORT`, `HEADER`, `METHODS`, `PATHS`, `PROJECTS`, marking `(gone)` or `(another project)` when a folder no longer holds that repository), and diagnostics for any orphaned secret or interrupted update.

For a binding, `(missing secret)` means the file is absent, lacks a recognized Sandyard header or any data after it, or exceeds the reader's size limit. An encrypted file may be at most 192 KiB including the header. A plain key may be at most 64 KiB excluding the header.

The listing never reads, decrypts or prints key values. Even a file that passes the header and size checks can hold an incomplete key. In JSON, `ready` describes the binding and these file checks. `secret_values_checked` is always `false`.

If the listing says that a key has an empty or unusable secret file, have a replacement ready and note the binding before you [remove the key](#remove-a-key). Then add it again with the command that the listing prints, with `--project` for each project. `sandyard key grant` and `sandyard key add` refuse such a key, before `key add` asks for the new one, and name the same steps. When the file is absent, you can add the key again directly.

## Remove a key

```sh
sandyard key rm anthropic
```

`sandyard key rm` removes the secret entry and scoped binding file from disk. If it fails after the secret is gone, it says whether the key is removed or `sandyard key rm NAME` has to finish the rest. Removal only unlinks the files: with the `0600` private file, unlinked plaintext bytes can still remain in free disk blocks (especially on copy-on-write filesystems such as btrfs) or in home snapshots, so you should also revoke or rotate the key at the provider.

The name of a key does not begin with a dash, because `sandyard key rm` would take it for an option. An earlier version stored such names. `sandyard key rm -- -NAME` deletes that key.

Removal also clears the project grants and the binding. To add the key again with `sandyard key add`, give the projects, host, port, header, methods and paths again. Without `--port`, the port is 443. Without `--method`, every [supported HTTP method](#what-a-binding-restricts) is allowed.

## Use with agent presets

For a cloud run, `sandyard run` uses the one key granted to this project that matches the preset's model API host on port 443 (`api.anthropic.com` with header `x-api-key` or `Authorization` for Claude Code, `api.openai.com` for Codex, `api.x.ai` with header `Authorization` for Grok Build, or `api.openai.com` with header `Authorization` for OMP). You need no separate `sandyard allow` for that host. You can leave a key out of this run with `--skip-key NAME`. [Grok Build](agents.md#grok-build) refuses to start with both a saved sign-in and a key for `api.x.ai` (`sign-in-and-key`). With [a model server of your own](agents.md#model-servers-of-your-own), Claude Code and Codex leave the cloud key unused. When the run uses the key, direct connections to the bound host stay closed, the preset's sign-in servers stay on the list, only a per-run placeholder enters the yard so a stored subscription sign-in is not sent through the route, and the start message names the active key and host. Revoke the project grant with `sandyard key revoke NAME` or remove the key with `sandyard key rm NAME` to return the preset to its subscription sign-in. See [agents](agents.md).

Some stored keys can be used by no request: a key that is not encrypted although the store encrypts by now (see [Where keys are stored](#where-keys-are-stored-on-the-host)), a key whose secret is missing, a key whose update was interrupted, and a key whose secret could not be checked, for example because its file, or where no key is encrypted yet another key's file, has another mode or a second link. `sandyard key ls` gives the repair for a wrong mode or a second link, but not for every other damage in the folder of secrets. `sandyard run` still starts, because your program may not need the key, and direct connections to the key's server stay closed. The start message, and `sandyard run --dry-run`, then do not say that the key serves. They say that requests will fail, and give the `sandyard key add` command and `--skip-key`. Once you store the key again, requests of the running yard with it go through, because the route reads the key for each request. Sandyard does not decrypt a key for this, so a stored key that is damaged shows only at the first request. With `--model-server`, you have chosen the server: a start, and its preview, refuse (`missing-protection`) when the saved key of that server is missing or not encrypted, and give the `sandyard model add` command.

## Use a key from any program

For your own program, use a yard you started with a plain command after `--`. A [yard started with a preset](orca.md#test-the-work-inside-its-yard) starts again only with that agent. If you need a new one, choose a free name with `sandyard ls` and run, for example, `sandyard run --yard client -- /usr/bin/true`. Put the key's server on [that yard's list](commands.md#sandyard-allow) with `sandyard allow --yard client api.anthropic.com`. Include the port when it is not 443, as in `sandyard allow --yard client api.example.com:8443`.

Use the same `--yard client` when starting your program. From the next start, a plain command gets a route if the project has the grant and the server is on that run's list. The key `anthropic` gives the program two variables.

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

If an answer names no length and does not come in chunks, only a clean end of the TLS connection shows that it is whole. Without that, your program sees an answer that broke off (`curl` ends with 18), although it may be whole. The server has received the request, so check whether it was done before you send it again.

A request that does not fit the binding is refused with a code such as `key-path` or `key-method`, see [refusals](refusals.md). Some web frameworks, such as Rails, Laravel and Symfony, take a `POST` with `_method=DELETE` for a `DELETE`. So a query with one of the five names `_method`, `_http_method`, `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`, in small or capital letters, is refused with `key-method`, also for a key without `--method`. Every header with one of the same five names is taken out of the request. A program that sends `PUT`, `PATCH` or `DELETE` as a `POST` with such a query fails here; it has to send the method itself. The body of a request is not read for such a field: see [Limits](limits.md#5-a-key-or-login-can-do-all-that-it-allows).

A key route masks the key in a whole answer, but a part of an answer could begin inside the key and pass unmasked. So it takes `Range` and `If-Range` out of every request, and it refuses an answer `206 Partial Content` with `key-answer`, which a server may still send. A large download through a key route cannot go on from where it broke off. A program that fetches a file in parts gets the whole file for each part, or a refusal from a server that answers with a part anyway. An API that pages its lists with `Range` gets no page of its choice, and one that answers a page with `206` is refused.

## Where keys are stored on the host

- **Secrets:** stored under `~/.local/share/sandyard/secrets/` (or `$XDG_DATA_HOME/sandyard/secrets/`, mode `0700`):
  - **Arch, Omarchy, Debian 13 and Ubuntu 26.04 (`systemd` 256 or newer with `/run/systemd/io.systemd.Credentials`):** encrypted via `systemd-creds --user` without `sudo`, bound to the scoped secret name, and pinned in the store so it is never silently downgraded to plaintext. Encryption with `systemd-creds --user` also works on a Debian 13 machine without a TPM2 chip. Sandyard refuses unencrypted null-key credentials on both write and read (`missing-protection`). It then asks you to set up a host or TPM2 key with `systemd-creds setup`. The helper has 12 seconds to read or prepare one secret, including pipe transfers, retries and the check that the new secret decrypts. If the TPM2 or credential daemon stays busy, Sandyard refuses (`missing-protection`) and writes no unencrypted bytes. A stored secret that is damaged gives the same refusal, because `systemd-creds` does not tell the two apart: try again in a moment, and if it stays, remove the key with `sandyard key rm NAME` and [add it again](#remove-a-key) with its projects, host, port, header, methods and paths. Without `--method`, every supported HTTP method is allowed.
  - **Ubuntu 24.04 (`systemd` 255) or fresh stores on hosts lacking `systemd-creds --user`:** `systemd-creds --user` requires systemd 256 and `/run/systemd/io.systemd.Credentials`, so Sandyard stores keys in owner-only `0600` private files inside the `0700` `secrets/` directory without `sudo`. Once the computer can encrypt (after an upgrade to Ubuntu 26.04, for example) and one key is stored encrypted, a key from such a file is given to no yard any more (`key-missing`) and `sandyard key ls` shows it as `(not encrypted)`, until you store it encrypted. If its name still fits, run the `sandyard key add` command that `sandyard key ls` prints for it, with the same key or a new one. That command has the host, port, header, methods and paths of the key, and it keeps its projects. Leave out none of its `--method` and `--path` options: without `--method`, every supported method is allowed. For an [older name that no longer fits](#what-a-binding-restricts), first make sure you have the key or a replacement. Then [remove it](#remove-a-key) and add it under a new name, giving `--project` for each project and the full binding again.
- **Bindings:** scoped bindings live as owner-only `0600` JSON files under `~/.local/share/sandyard/keys/scoped/` (mode `0700`) inside `~/.local/share/sandyard/keys/` (mode `0700`).

Both directories live outside every yard's home and project copy and are never mounted into a yard. Only projects listed in a key's grants may load that key (within a granted project, any run whose server list or preset matches the bound service can use that key route, capped at 1 MiB per `key-request`); see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows), [commands](commands.md#sandyard-key) and [refusals](refusals.md).
