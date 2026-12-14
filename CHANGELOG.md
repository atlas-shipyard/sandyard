# Changelog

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
