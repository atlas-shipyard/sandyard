# Changelog

## 0.5.0

Sandyard runs Claude Code, Codex, Grok Build, OMP or a command of your choice in a yard.
Each yard gets its own Git copy of your branch, including its history.

- Preview access with `sandyard run --dry-run claude`. Start with `sandyard run claude`,
  review commits with `sandyard diff` and bring them onto your branch with `sandyard land`.
- Git over HTTPS works in a yard, with the servers that you allow.
- The yard hides your home and other projects. You choose which servers, key routes,
  files and tool folders the agent can use. A missing required protection stops the start.
- Yards share a memory limit. Each yard has its own CPU limit. On Linux 6.18 and later,
  yards also share a CPU limit. On older kernels your programs get priority under load.
  On a typical 16 GB computer ten yards can start together. The usual per-yard limit
  is 6 GiB when Linux reports at least 15 GiB, capped by the shared limit. A yard can
  end when memory runs short.
- `sandyard check` checks the protections. `sandyard prove` tries them with local examples.
  `sandyard prove --ten` also runs ten pretend agents together.
- Yards share your kernel and user account. The agent can read its yard's subscription
  sign-in and send data to allowed servers. Landed code runs outside the yard.
  Read [Limits of a yard](docs/limits.md) before trusting a project.
- Supported on x86_64 Linux with `systemd --user` on Arch, Omarchy, Debian 13 desktop
  and server, Ubuntu 24.04 and Ubuntu 26.04. Ubuntu needs `sandyard setup` after
  installation and every update.

## 0.4.0 (source only, never released)

- `run --dry-run`, `prune` and `allow --until-stop`; `delete`, `prune` and the next start keep
  landed work that you took back. Debian 13.

## 0.3.0 (source only, never released)

- Project settings in `.sandyard.toml` after `approve`; keys and GitHub Apps only for the projects
  that you name. `sync`, `run --rm`, `run -p` and a lasting `deny`. Ubuntu 26.04.

## 0.2.0 (source only, never released)

- `ls`, `log --follow`, `deny`, `run --live`, `exec`, `shell`, `attach`, `publish`, `checkpoint`
  and `undo`. API keys outside every yard (`key add`), pushing through a GitHub App (`push on`),
  presets for Grok Build and OMP, and `install.sh` with pinned `nono` and `pixi`.

## 0.1.0 (source only, never released)

- Yards with their own Git copy, presets for Claude Code and Codex, the list of servers, limits,
  `diff`, `land`, `check` and, on Ubuntu, `setup`.
