# Sandyard design

Status: version 0.5.0, Linux only (Arch, Omarchy, Debian 13 desktop and server, Ubuntu 24.04, and Ubuntu 26.04 on 64-bit PCs). Unattended use is still being tested.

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

The sockets of your computer stay out because the mounts of a yard hold none of them, unless a folder that you show it does. For that case the starter puts a list of its own on every program that it starts: none can make a Unix socket that could still be connected to a socket file. `nono`'s Unix-socket filter refuses such a connection too, but a program can race it.

| Layer | Version 0.5 on Linux |
| --- | --- |
| Identity | Your own user account, rootless. Your account sits inside the trust boundary; separate OS users for servers are planned later. |
| Files | Bubblewrap starts from Sandyard's own read-only root folder, which holds only empty places and the links `bin`, `lib`, `lib64` and `sbin` into `/usr`. On it Sandyard mounts a private `/proc` (with `/proc/keys` and `/proc/key-users` covered), a new read-only `/dev` with a size-limited `/dev/shm`, the computer's `/usr` (read-only), and empty size-limited folders for `/etc`, `/home`, `/root`, `/run`, `/tmp`, `/var` and `/work`. `/etc` gets `passwd`, `group`, `nsswitch.conf`, `protocols`, `services`, `ld.so.cache` and `alternatives` from the computer, a `hosts` file that names only `localhost`, and the CA certificates, and is then closed for writing. `/run` gets Sandyard's own files, all read-only: `/run/sandyard` with the starter, the guide for the agent (`yard.txt` and `yard.json`) and the file that tells the agent which servers were blocked, the `nono` profile, `nono` itself where it is not installed in `/usr/lib/sandyard`, and `pixi` at `/run/pixi/pixi`. `/run` also gets two folders in memory that `nono` writes, its home and its record (`/run/nono-home` and `/run/nono-state`); the `nono` profile closes their content to the command. `/run` itself is closed for writing, by the mount and by the `nono` profile. Then come your tool folders (`tool_dirs`, read-only, each under its own path), optional `--read-only` folders at `/var/ro/NAME`, and, both writable, the yard home (`/home/yard`) and one Git copy (`/work/shop`); `/work` itself is closed for writing. Host `$HOME`, `/run`, and `/sys` are hidden. Protected Git, shell, and agent settings are mounted read-only last, with placeholders for missing files. `nono` enforces Landlock on top. |
| Keyrings, mounts, sockets, FDs & terminal | `sandyard-wall` installs a seccomp filter blocking kernel keyring calls (`add_key`, `request_key`, `keyctl`) and the calls that open a mount which is not attached yet (`fsopen`, `fspick`, `open_tree`, `open_tree_attr`), the calls that make a socket which is not a Unix, IPv4 or IPv6 one, and new `io_uring` rings, which can make sockets out of the filter's sight, for x86-64, x32 and 32-bit numbers; a processor type it does not know gets no call at all. A socket of another family is answered with "Address family not supported"; a ring, and `socketcall` of 32-bit programs as a whole, with "Function not implemented" (in an ordinary yard `socketcall` says "Permission denied", from the list of the starter below). The filter does not see a finished socket or ring that another process hands over. `nono` has a list of its own with the same three families, IPv4 and IPv6 only as TCP; where both refuse, a program sees `nono`'s "Operation not permitted". The starter adds a third list before it starts anything: a program of the yard cannot make a Unix socket ("Permission denied"), only pairs that are connected to each other for good (`SOCK_STREAM` and `SOCK_SEQPACKET`). Every program of the yard inherits it, also in namespaces it makes, and a helper or a starter that cannot install its list refuses the start. The helper closes every open file descriptor above 2 for bubblewrap, except those that the plan of mounts names. The starter inside `nono` refuses to start the command when it still finds one that does not belong to the yard, and closes all of them above 2 for the command. The offline runs that move Git data have no starter: there a few words of the shell stand before the command, which `sandyard-wall` demands, close every file above 2 (also `nono`'s own socket), and start nothing when one stays open. Every yard starts in a session of its own without a terminal, so `nono` has nobody to ask for more files. The starter stays alive as a parent over a framed link to serve `exec`, `shell`, published-port dials, and the commits that `sandyard sync` delivers. For detach/attach the supervisor keeps a 256 KiB replay buffer. Terminal output and replay pass an escape filter that drops clipboard writes, window-title changes, and terminal queries. |
| Network | Private network namespace with loopback only. `sandyard-wall` binds `127.0.0.1:3128` inside that namespace and hands the socket to the host-side filter. The filter accepts it only if it is a listening TCP socket on `127.0.0.1` whose port nobody else can share, and if the kernel, asked for the network namespace of the socket (`SIOCGSKNS`), names the namespace of this helper and not the computer's own. Every connection goes through `nono`'s local proxy to Sandyard's `CONNECT` filter. |
| Server filter & control | Checks `host:port` against the yard's allowlist before DNS lookup, refuses port 80 (except internal `sandyard.internal` routes), refuses private, loopback, link-local, Tailscale, cloud-metadata, host, and directly connected addresses, and dials the checked IP once. Port 443 must open with a TLS `ClientHello`, and on other ports the usual plain HTTP requests are refused at the start. Does not decrypt traffic or compare SNI/HTTP `Host`, so shared servers can host other sites. `sandyard deny` updates rules and removes a server (cutting open connections) in every running yard of that project (or of every project with `--global`) over `RUN.ctl`; it does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). `sandyard allow` takes effect at once only in a `--live` yard, where `nono` leaves server-name checks to the filter alone. |
| Routes (`sandyard.internal`) | The filter forwards matching `sandyard.internal:80` connections (plain HTTP on the yard's loopback only) to a per-run `internal-route` process (non-dumpable, running inside the yard's limits without secrets in its arguments or environment). It serves key routes (`NAME.key.sandyard.internal`), `git.sandyard.internal`, and `pulls.sandyard.internal` over verified upstream HTTPS using system CA certificates. |
| Sign-in & keys | Your host home-folder keys and sign-ins stay out of every yard. Subscription sign-ins for Claude Code, Codex, Grok Build, and OMP live inside each yard's home folder, where the agent can read that yard's sign-in. Service-bound API keys (`sandyard key add`) and the GitHub App private key (`sandyard push on`) stay outside every yard in Sandyard's secret store (`systemd-creds --user` where available without `sudo`, otherwise `0600` files in a `0700` folder). A yard gets only a per-run placeholder for a key route (and direct connections to a bound server stay closed). Sandyard refuses to start if a GitHub login is found in usual locations inside the yard. |
| Published ports | `sandyard publish` listens strictly on `127.0.0.1` (and `[::1]` when IPv6 is available) and bridges connections through the supervisor and starter to `127.0.0.1:PORT` inside the yard (at most 32 listeners, 32 connections per listener, 128 total per yard). Published ports close when the run ends or on `sandyard unpublish`. |
| Limits & cleanup | Each yard runs in a transient `systemd --user` service under `sandyard.slice`. The slice defaults to half of host memory (up to 12 GiB) and, from Linux 6.18 on, half of host CPUs. Before 6.18 it gets no CPU limit, because one above the groups of the yards can leave a task that holds the journal of the file system waiting for tens of seconds. Its CPU weight of 20 (your other programs have 100) and the limit of each yard hold on every kernel, and no yard has the `cpu` controller on for groups inside it. One yard defaults to 6 GiB when Linux reports at least 15 GiB in `MemTotal`, otherwise 3 GiB, capped at the shared limit. There is no swap. Admission counts each yard's guaranteed part (a tenth of the shared cap, at most 768 MiB and at most its own limit), kept in `memory.low` and read back from inside. Other defaults are 256 processes/threads, 150% CPU, 12 hours, 128 MiB per tmpfs and a disk reserve of 5 GiB and 4,096 free entries. `KillMode=control-group` and `ExecStopPost` clean up every run. The unit delegates memory with `OOMPolicy=continue`. Only `main` has the group kill, so cleanup runs separately in `.control` and can record a memory death. |
| Ubuntu setup | On both Ubuntu releases, `sandyard setup` asks once for `sudo` to install `sandyard-wall`, verified `nono`, the empty root folder in `/usr/lib/sandyard`, and a narrow AppArmor policy in `/etc/apparmor.d/sandyard`. Ubuntu's unprivileged user-namespace restriction stays enabled. |

## 3. Copy, review, and landing

The agent never sees your project folder. At startup, Sandyard clones your current branch with `--no-local` and a locked-down Git invocation that disables hooks, filters, monitors, and external protocols. Uncommitted and ignored files stay out unless explicitly copied with `sandyard admit FILE`.

Commits return through an offline yard:

1. `sandyard diff` exports new commits from the copy as a bundle inside an offline yard, unpacks them into a separate receiving repository with `git index-pack --strict`, and prints a risk report first (hooks, hook installers, agent settings, editor tasks, build scripts, executables, external symlinks, dependency folders) followed by the patch. All untrusted text is control-code escaped. `sandyard diff --json` gives the report as versioned data, with shortened lists and without the patch.

   Each question to the copy runs in a wall of its own. The report after a run, `diff`, `result`, `delete`, `prune`, `run --rm`, `checkpoint` and `undo` start one offline service for their questions. It computes the checksum of `nono` before its first wall and keeps that file open. Right before each later wall it compares the file at the path with the open one: device, number, size, time of the last write, time of the last change. The wall starts without a new checksum only if all of this holds: the values are the same; the file system is ext2, ext3, ext4, btrfs, xfs, f2fs or tmpfs; neither time is zero, and both were more than 2 seconds before the last checksum; and the clock has not been set back by more than a second since then. Otherwise the checksum is computed again, and a wrong one refuses. When the start of a yard brings new commits into the copy, all walls of that update follow the same rule, with one checksum before the first of them. Two things stay unnoticed: a change between this look and the start of `nono`, as before, and an overwriting by one of the owner's own programs that keeps all these values. Nothing is kept after the service or the update has ended.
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
- The orders of which yard ends when memory runs short (one file of 8 KiB for all yards of a user): `/run/user/UID/sandyard-orders`.
- The two places for the offline commands of all yards of a user (empty files, only their locks count): `/run/user/UID/sandyard-offline-1.lock` and `/run/user/UID/sandyard-offline-2.lock`. The deletion after `run --rm` and the looks of `prune` can take minutes in a big yard, so they only take the second one, and the short report at the end of another run does not wait for them.

`XDG_DATA_HOME`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME` move these folders only with a full path: a relative one counts as not set, and Sandyard looks in the folders above. If yards seem to be missing, set `XDG_DATA_HOME` to the full path that it had when you made them, or unset it if it had none.

Neither your home nor one of these folders may lie where a yard can write. An agent could write your rules or the settings of your Git there, change a log or take the place of a socket. When `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` or `XDG_RUNTIME_DIR` leads into a yard, also over a link or a mount, each command refuses with `unsafe-folder` before it reads or makes anything there. Only `ls`, `log`, `stop`, `delete --force` and `setup --remove` go on, so that you get out. `delete` without `--force` refuses too, because an agent could change what it reads there before it decides whether work is unsaved.

The commands that go on do not read Sandyard's settings, but they believe what they find in the other folders, so repair the variable first when you can:

- With a wrong `XDG_DATA_HOME`, or a wrong `HOME` without it, `ls`, `stop` and `delete --force` read a folder of yards that an agent can have made. They then show, stop or delete the yards in there, and not yours.
- With a wrong `XDG_STATE_HOME`, `log` and `ls` show logs that an agent can have changed. `delete --force` ends the logs of earlier runs there and says which of their yards have stayed, but no log decides what it deletes.
- With a wrong `XDG_RUNTIME_DIR`, `ls` shows ports that an agent can have written, and `stop` does not reach systemd, or reaches what an agent has put in its place. The same holds for the last look of `delete --force`, which only says what goes with the yard.
- With a wrong `HOME` or `XDG_CONFIG_HOME`, your Git obeys settings of an agent when `delete --force` asks it what has landed.

## 5. Measured overhead

Measured on our computers on 18 December 2026 with a release build. Results on other computers or workloads will differ.

- **Start:** On a desktop computer with Arch, Sandyard adds about 0.25 s to a typical start, and at most 0.27 s in 95 of 100 starts. In a virtual machine with Ubuntu 24.04 the numbers are 0.19 s and 0.20 s (100 starts each, without the first copy of a project).
- **Memory:** an idle yard uses about 42 MiB on both (the Arch desktop and the Ubuntu 24.04 virtual machine), measured as the memory of the yard's control group, of which about 34 MiB is `nono`'s own copy in the yard's `/tmp` (20 runs each, after 30 seconds).

## 6. Planned after version 0.5

- Separate per-yard OS users on Linux servers.
- Optional VM backend for stronger kernel isolation, local sockets, and Docker, if needed.
- Non-GitHub Git hosts, additional agent presets, and more Linux distributions.
- macOS support later, once tested on macOS (without any host Simulator bridge).

See [Threat model](threat-model.md) and [Limits](limits.md) for what a yard does and does not stop.
