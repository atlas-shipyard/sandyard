# Changelog

## 0.2.0 (not released)

- Lists yards (`ls`, `ls --json`), streams live logs (`log --follow`, `--json`),
  revokes servers and cuts open connections in running yards (`deny`), allows
  servers live in `--live` yards (`run --live`), and writes JSON diffs (`diff --json`).
- Keeps service-bound API keys outside every yard (`key add|rm|ls`), using
  `systemd-creds --user` where available (otherwise `0600` files), with per-run
  placeholders, response scrubbing, and direct access to bound hosts closed.
- Adds restricted GitHub pushing and pull requests (`push on|off`) via a GitHub App, active
  default-branch ruleset checks, `git.sandyard.internal`, and `pulls.sandyard.internal`;
  `push off` stops the next request and any unfinished push in a running yard. A replaced push
  token is revoked at GitHub, and the log says when GitHub does not revoke one.
- Runs commands or a shell in a running yard (`exec`, `shell`), supports detach and reattach
  (`attach`) with filtered 256 KiB replay, escape filtering, and paste draining on exit or detach.
- Forwards yard loopback ports to host loopback (`publish`, `unpublish`), mounts
  extra folders read-only (`--read-only`), and passes plain variables (`-e`).
- Adds `grok` and `omp` presets and automatic key routes for all four presets.
- Keeps your session and open programs running when a yard runs out of memory.
- Saves and atomically restores a stopped yard's copy offline without its home or sign-ins
  (`checkpoint`, `undo`). `delete` refuses while a yard has checkpoints, unless `--force` is given.
- Refuses the copy of a yard as a project (`run`, `diff`, `land`, `admit`, `push on`). A relative
  `XDG_*` path counts as unset, so yards are looked for in `~/.local/share/sandyard/yards`.
- A slow disk no longer delays the stop of a yard. `attach` ends with 1 if output was cut off.
- Installs Sandyard, pinned `nono` `0.83.0`, and pinned `pixi` `0.87.0` with SHA-256 checks in one
  command (`install.sh`), without Rust. Mounts `pixi` read-only for tools in `/home/yard/env`.

## 0.1.0 (not released)

- Runs coding agents inside an isolated Linux workspace (a yard) with its own
  Git copy of your project, on Arch, Omarchy, and Ubuntu 24.04 (`x86_64`).
- Built-in presets for Claude Code and Codex, plus `--` for other CLI tools.
- Hides your home folder and other projects, locks Git hooks and agent config,
  and keeps uncommitted files out until admitted with `sandyard admit`.
- Allows only listed HTTPS servers (`sandyard allow`), blocks plain HTTP and
  local or private addresses, and logs connection decisions outside the yard.
- Enforces per-yard and shared memory, CPU, process, disk-reserve, and time
  limits, and supports unattended runs (`sandyard run --unattended`, `stop`).
- Lets you review and fast-forward agent commits (`sandyard diff`, `land`)
  with security-sensitive changes listed first, and guards unlanded work on
  `sandyard delete`.
- Shows what a run was allowed to do and what was blocked (`sandyard log`).
- Checks every protection of this computer (`sandyard check`), and on Ubuntu
  installs its small system rule (`sandyard setup`).
- Adds read-only tool folders, and a script that installs, updates, and removes
  Sandyard.
