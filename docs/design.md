# Sandyard design

Status: version 0.1, Linux only (Arch, Omarchy, and Ubuntu 24.04 on 64-bit PCs), not released yet. Unattended use is being tested.

## 1. Overview

Sandyard is a Rust launcher that runs autonomous coding agents inside closed workspaces called **yards**. It wraps the whole agent harness, its `git` commands, and any local tools or MCP servers it starts. Version 0.1 has built-in presets for Claude Code and Codex and runs any other command-line program with `--`.

Sandyard builds on two Linux isolation layers: **bubblewrap** as an outer wall and a pinned, SHA-256-verified **nono** (`0.83.0`) binary as the inner sandbox. No virtual machine, root daemon, or separate OS account is needed in version 0.1.

## 2. How a yard is built

```text
your terminal
  └─ sandyard (launcher)
       └─ transient systemd user service (memory, CPU, process, and time limits)
            └─ supervisor
                 ├─ filter ──────────── allowed servers
                 │     ▲ listens on the yard's doorway
                 └─ private user + network namespace (sandyard-wall)
                      └─ bubblewrap (empty root, private /proc, /dev, /tmp, locked files)
                           └─ nono 0.83.0 (Landlock, seccomp, Unix-socket filter)
                                └─ starter (checks env & FDs, closes >2)
                                     └─ agent or command
```

| Layer | Version 0.1 on Linux |
| --- | --- |
| Identity | Your own user account, rootless. Your account sits inside the trust boundary; separate OS users for servers are planned later. |
| Files | Bubblewrap starts from an empty read-only root and mounts `/usr`, minimal `/etc`, private `/proc`, `/dev`, `/tmp`, the yard home (`/home/yard`), and one Git copy (`/work/shop`). Host `$HOME`, `/run`, and `/sys` are hidden. Protected Git, shell, and agent settings are mounted read-only last, with placeholders for missing files. `nono` enforces Landlock on top. |
| Keyrings & FDs | `sandyard-wall` installs a seccomp filter blocking kernel keyring calls (`add_key`, `request_key`, `keyctl`). Open file descriptors above 2 are closed before bubblewrap and again by the starter inside `nono`. |
| Network | Private network namespace with loopback only. `sandyard-wall` binds `127.0.0.1:3128` inside that namespace and hands the socket to the host-side filter, which verifies the kernel network namespace cookie (`SO_NETNS_COOKIE`). Every connection goes through `nono`'s local proxy to Sandyard's `CONNECT` filter. |
| Server filter | Checks `host:port` against the yard's allowlist before DNS lookup, refuses port 80 and plain HTTP, refuses private, loopback, link-local, Tailscale, cloud-metadata, host, and directly connected addresses, and dials the checked IP once. Requires a TLS `ClientHello` on port 443. Does not decrypt traffic or compare SNI/HTTP `Host`, so shared servers can host other sites. |
| Sign-in | Host keys stay out of every yard. In version 0.1, you sign in to Claude Code or Codex inside each yard; the agent can read that yard's sign-in. Sandyard refuses to start if a GitHub login is found in usual locations inside the yard. |
| Limits & cleanup | Transient `systemd --user` service under `sandyard.slice`: per-yard defaults of 3 GiB memory (no swap, `OOMPolicy=kill`), 256 processes/threads, 150% CPU, 12 hours; shared slice cap of half host memory (up to 12 GiB) and half host CPUs; 128 MiB tmpfs limits; disk-reserve monitor (5 GiB / 4,096 free entries). `KillMode=control-group` and `ExecStopPost` clean up every run. |
| Ubuntu setup | On Ubuntu 24.04, `sandyard setup` asks once for `sudo` to install `sandyard-wall`, verified `nono`, the empty root folder in `/usr/lib/sandyard`, and a narrow AppArmor policy in `/etc/apparmor.d/sandyard`. Ubuntu's unprivileged user-namespace restriction stays enabled. |

## 3. Copy, review, and landing

The agent never sees your project folder. At startup, Sandyard clones your current branch with `--no-local` and a locked-down Git invocation that disables hooks, filters, monitors, and external protocols. Uncommitted and ignored files stay out unless explicitly copied with `sandyard admit FILE`.

Commits return through an offline yard:

1. `sandyard diff` exports new commits from the copy as a bundle inside an offline yard, unpacks them into a separate receiving repository with `git index-pack --strict`, and prints a risk report first (hooks, hook installers, agent settings, editor tasks, build scripts, executables, external symlinks, dependency folders) followed by the patch. All untrusted text is control-code escaped.
2. `sandyard land` verifies that your branch has not moved, nothing is staged, and no uncommitted or ignored file would be overwritten, then fast-forwards your branch with hooks and filters disabled.

## 4. Folders and rules

- Global rules: `~/.config/sandyard/config.toml` (`allowed_servers`, `own_addresses`, `tool_dirs`, `[limits]`, `[shared]`).
- Yards (per-yard rules, home, copies): `~/.local/share/sandyard/yards/NAME/`.
- Receiving repositories: `~/.local/share/sandyard/reviews/NAME/`.
- Audit logs (JSONL, one file per run, 16 MiB cap): `~/.local/state/sandyard/logs/`.
- Runtime sockets: `$XDG_RUNTIME_DIR/sandyard/`.

## 5. Planned after version 0.1

- Push-restricted Git route and API keys that stay outside the yard.
- Separate per-yard OS users on Linux servers.
- Optional VM backend for stronger kernel isolation.
- macOS support later, once tested on macOS (without any host Simulator bridge).

See [Threat model](threat-model.md) and [Limits](limits.md) for what a yard does and does not stop.
