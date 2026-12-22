# Sandyard design

Status: version 0.2 (not released yet; version 0.1 is not released either), Linux only (Arch, Omarchy, and Ubuntu 24.04 on 64-bit PCs). Unattended use is still being tested.

## 1. Overview

Sandyard is a Rust launcher that runs autonomous coding agents inside closed workspaces called **yards**. It wraps the whole agent harness, its `git` commands, and any local tools or MCP servers it starts. Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and `--` runs any other command-line program.

Sandyard builds on two Linux isolation layers: **bubblewrap** as an outer wall and a pinned, SHA-256-verified **nono** (`0.83.0`) binary as the inner sandbox. It also mounts a pinned, SHA-256-verified **pixi** (`0.87.0`) binary read-only so agents can install command-line tools and libraries into the yard's own home without root. No virtual machine, root daemon, or separate OS account is needed.

## 2. How a yard is built

```text
your terminal (and later `attach`, `exec`, `shell`, `publish`, `allow`, `deny`)
  └─ sandyard (launcher)
       └─ transient systemd user service (memory, CPU, process, and time limits)
            └─ supervisor (RUN.ctl and RUN.sock, owner UID + user namespace checked)
                 ├─ filter ──────────── allowed servers
                 │     ▲  └─ route process (internal-route) ── HTTPS upstream / GitHub
                 │     └──── listens on the yard's doorway
                 └─ private user + network namespace (sandyard-wall)
                      └─ bubblewrap (empty root, private /proc, /dev, /tmp, locked files)
                           └─ nono 0.83.0 (Landlock, seccomp, Unix-socket filter)
                                └─ starter (persistent parent, framed link, checks env & FDs)
                                     └─ agent or command (plus `exec` / `shell` and port dials)
```

| Layer | Version 0.2 on Linux |
| --- | --- |
| Identity | Your own user account, rootless. Your account sits inside the trust boundary; separate OS users for servers are planned later. |
| Files | Bubblewrap starts from an empty read-only root and mounts `/usr`, minimal `/etc`, private `/proc`, `/dev`, `/tmp`, the yard home (`/home/yard`), `pixi` at `/run/pixi/pixi` (read-only), optional `--read-only` folders at `/var/ro/NAME`, and one Git copy (`/work/shop`). Host `$HOME`, `/run`, and `/sys` are hidden. Protected Git, shell, and agent settings are mounted read-only last, with placeholders for missing files. `nono` enforces Landlock on top. |
| Keyrings, mounts, FDs & terminal | `sandyard-wall` installs a seccomp filter blocking kernel keyring calls (`add_key`, `request_key`, `keyctl`) and the calls that open a mount which is not attached yet (`fsopen`, `fspick`, `open_tree`, `open_tree_attr`), for x86-64, x32 and 32-bit numbers; a processor type it does not know gets no call at all. Every program of the yard inherits it, also in namespaces it makes, and a helper that cannot install it refuses the start. Open file descriptors above 2 are closed before bubblewrap and again by the starter inside `nono`. The starter stays alive as a parent over a framed link to serve `exec`, `shell`, published-port dials, and detach/attach (with a 256 KiB replay buffer). Terminal output and replay pass an escape filter that drops clipboard writes, window-title changes, and terminal queries. |
| Network | Private network namespace with loopback only. `sandyard-wall` binds `127.0.0.1:3128` inside that namespace and hands the socket to the host-side filter, which verifies the kernel network namespace cookie (`SO_NETNS_COOKIE`). Every connection goes through `nono`'s local proxy to Sandyard's `CONNECT` filter. |
| Server filter & control | Checks `host:port` against the yard's allowlist before DNS lookup, refuses port 80 and plain HTTP (except internal `sandyard.internal` routes), refuses private, loopback, link-local, Tailscale, cloud-metadata, host, and directly connected addresses, and dials the checked IP once. Requires a TLS `ClientHello` on port 443. Does not decrypt traffic or compare SNI/HTTP `Host`, so shared servers can host other sites. `sandyard deny` updates rules and removes a server (cutting open connections) in every running yard of that project (or of every project with `--global`) over `RUN.ctl`; it does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). `sandyard allow` takes effect at once only in a `--live` yard, where `nono` leaves server-name checks to the filter alone. |
| Routes (`sandyard.internal`) | The filter forwards matching `sandyard.internal:80` connections (plain HTTP on the yard's loopback only) to a per-run `internal-route` process (non-dumpable, running inside the yard's limits without secrets in its arguments or environment). It serves key routes (`NAME.key.sandyard.internal`), `git.sandyard.internal`, and `pulls.sandyard.internal` over verified upstream HTTPS using system CA certificates. |
| Sign-in & keys | Your host home-folder keys and sign-ins stay out of every yard. Subscription sign-ins for Claude Code, Codex, Grok Build, and OMP live inside each yard's home folder, where the agent can read that yard's sign-in. Service-bound API keys (`sandyard key add`) and the GitHub App private key (`sandyard push on`) stay outside every yard in Sandyard's secret store (`systemd-creds --user` where available without `sudo`, otherwise `0600` files in a `0700` folder). A yard gets only a per-run placeholder for a key route (and direct connections to a bound server stay closed). Sandyard refuses to start if a GitHub login is found in usual locations inside the yard. |
| Published ports | `sandyard publish` listens strictly on `127.0.0.1` (and `[::1]` when IPv6 is available) and bridges connections through the supervisor and starter to `127.0.0.1:PORT` inside the yard (at most 32 listeners, 32 connections per listener, 128 total per yard). Published ports close when the run ends or on `sandyard unpublish`. |
| Limits & cleanup | Transient `systemd --user` service under `sandyard.slice`: per-yard defaults of 3 GiB memory (no swap), 256 processes/threads, 150% CPU, 12 hours; shared slice cap of half host memory (up to 12 GiB) and half host CPUs; 128 MiB tmpfs limits; disk-reserve monitor (5 GiB / 4,096 free entries). `KillMode=control-group` and `ExecStopPost` clean up every run. The unit delegates memory with `OOMPolicy=continue`. Only `main` has the group kill, so cleanup runs separately in `.control` and can record a memory death. |
| Ubuntu setup | On Ubuntu 24.04, `sandyard setup` asks once for `sudo` to install `sandyard-wall`, verified `nono`, the empty root folder in `/usr/lib/sandyard`, and a narrow AppArmor policy in `/etc/apparmor.d/sandyard`. Ubuntu's unprivileged user-namespace restriction stays enabled. |

## 3. Copy, review, and landing

The agent never sees your project folder. At startup, Sandyard clones your current branch with `--no-local` and a locked-down Git invocation that disables hooks, filters, monitors, and external protocols. Uncommitted and ignored files stay out unless explicitly copied with `sandyard admit FILE`.

Commits return through an offline yard:

1. `sandyard diff` (or `sandyard diff --json` for versioned machine-readable output) exports new commits from the copy as a bundle inside an offline yard, unpacks them into a separate receiving repository with `git index-pack --strict`, and prints a risk report first (hooks, hook installers, agent settings, editor tasks, build scripts, executables, external symlinks, dependency folders) followed by the patch. All untrusted text is control-code escaped.
2. `sandyard land` verifies that your branch has not moved, nothing is staged, and no uncommitted or ignored file would be overwritten, then fast-forwards your branch with hooks and filters disabled.
3. `sandyard checkpoint` and `sandyard undo` duplicate a stopped yard's copy inside an offline yard (without the yard's home or sign-ins, without following links) and swap the restored copy into place atomically with `renameat2(RENAME_EXCHANGE)`.
4. When pushing is enabled with `sandyard push on`, the yard's `.gitconfig` routes the repository's HTTPS URL to `http://git.sandyard.internal/OWNER/REPO` and exposes `POST http://pulls.sandyard.internal/`. A strict pkt-line parser checks every push command before forwarding any byte to GitHub, allowing only creates and updates on `refs/heads/agent/YARD/...` with short-lived single-repository tokens (`contents: write`, renewed at 50 minutes; the old one is revoked when no request uses it any more). Pull requests mint a short-lived `pull_requests: write` + `contents: read` token and revoke it right after the call.

## 4. Folders and rules

- Global rules: `~/.config/sandyard/config.toml` (`allowed_servers`, `own_addresses`, `tool_dirs`, `[limits]`, `[shared]`).
- Yards (per-yard rules, home, copies, `checkpoints/`): `~/.local/share/sandyard/yards/NAME/`.
- Receiving repositories: `~/.local/share/sandyard/reviews/NAME/`.
- Secrets, key bindings, and push settings (outside every yard): `~/.local/share/sandyard/secrets/`, `~/.local/share/sandyard/keys/`, and `~/.local/share/sandyard/push/`.
- Audit logs (JSONL, one file per run, 16 MiB cap): `~/.local/state/sandyard/logs/`.
- Runtime sockets (`RUN.ctl`, `RUN.sock`): `$XDG_RUNTIME_DIR/sandyard/`.

## 5. Measured overhead

Measured on our computers on 18 December 2026 with a release build. Results on other computers or workloads will differ.

- **Start:** On a desktop computer with Arch, Sandyard adds about 0.25 s to a typical start, and at most 0.27 s in 95 of 100 starts. In a virtual machine with Ubuntu 24.04 the numbers are 0.19 s and 0.20 s (100 starts each, without the first copy of a project).
- **Memory:** an idle yard uses about 42 MiB on both (the Arch desktop and the Ubuntu 24.04 virtual machine), measured as the memory of the yard's control group, of which about 34 MiB is `nono`'s own copy in the yard's `/tmp` (20 runs each, after 30 seconds).

## 6. Planned after version 0.2

- Separate per-yard OS users on Linux servers.
- Optional VM backend for stronger kernel isolation, local sockets, and Docker, if needed.
- Non-GitHub Git hosts, additional agent presets, and more Linux distributions.
- macOS support later, once tested on macOS (without any host Simulator bridge).

See [Threat model](threat-model.md) and [Limits](limits.md) for what a yard does and does not stop.
