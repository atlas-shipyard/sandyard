# Changelog

## 0.7.0

For this fast release we ran the complete tests on Ubuntu 24.04 and 26.04. We tried a first installation and run on
both, on Arch and on Debian 13 desktop and server. We did not try Omarchy or run overnight tests. The last release
with the full round of checks was 0.6.0.

- **Test the work before you land it.** `sandyard test -- make test` runs your command on the agent's last
  commit in a closed, throwaway copy, without network. It gets no sign-in or stored key, but it can read one that the
  agent copied into the project. `--from-base` puts your own test files into the copy. `diff`, `land` and `result`
  show how the last test ended. A test that passed is no review.
  [How to use it](docs/commands.md#sandyard-test).
- **More in `result --json`.** `shown_by_diff` says whether `diff` has shown the commits, `on_your_branch` whether
  your branch has them, `last_test` how their test ended, and `last_landing` what the last `land` knew.
- **Orca.** `tools/orca/yard-task` now names a `sandyard test` command for a yard with commits, also an agent's.
- **Repaired.** A key pasted over two lines is refused, and nothing is stored. `key ls` shows a key file without a
  Sandyard header, or with nothing after it, as `missing-secret`. After `undo`, `delete` and `prune` no longer count a
  landed commit that you still have as not landed. For runs that 0.7 logs, `ls --waiting` keeps a worktree's end time
  after runs in another one. `allow` no longer says both that a server stays closed and that this could not be
  confirmed. `prove` says when its folder stays.
- **Before updating.** You keep your yards. For a preset, Sandyard now looks for the agent in each of your `tool_dirs`
  and its `bin` folder before the next one, so another program can start. `sandyard --version` now
  [names the source](docs/install.md#build-the-archive-yourself) and no longer a commit.
- **[Going back to 0.6](docs/install.md#going-back-to-06).** 0.6 does not show tests, and it can lose the record
  of the last landing. Its `prune` keeps a yard that has been tested.

## 0.6.0

A yard gives an agent an isolated Git copy of your branch. Landing brings reviewed commits back to your branch.

- **Model servers of your own.** Use `sandyard model add` and `--model-server` for a local or private `llama-server`
  with Claude Code, Codex or a plain command. All but Codex can use local vLLM. Only [tried combinations](docs/agents.md#model-servers-of-your-own) start.
  In such a run, Claude Code and Codex each lose access to their own cloud and sign-in servers. A plain command keeps its allowed servers.
- **Tasks and waiting work.** `sandyard task` runs one agent or command with a time limit and prints one line of JSON.
  The example script `tools/orca/yard-task` lets [Orca start tasks](docs/orca.md#give-a-yard-a-task-from-orca).
  `sandyard ls --waiting` lists stopped yards with work. `diff` and `land` warn when yards change the same files.
- **Sockets on Arch.** On Arch `x86_64` with a standard kernel 7.1, 7.2 or 7.3, yards can use their own named Unix
  sockets. Host sockets stay closed. OMP yards and other systems [keep the strict filter](docs/limits.md#sockets-on-arch). `sandyard check` says which applies.
- **Also new.** `sandyard deny` closes a server in running yards even during another `allow` or `deny`. After a review with no commits, `land` no longer asks for that review again.
  `sandyard allow` tells you when a yard may be starting. On a system that is not supported, the installer says so and `check` asks for no report. Git over HTTPS now works even if a program clears
  Git's variables. If your branches have lost landed commits, Sandyard warns at startup before deleting the [old copy](docs/going-back.md#old-copies-after-a-change-of-branch). On Debian, install `dbus-user-session` too: some cloud images lack it, no yard starts without it, and `check` and `prove` now [name it](docs/install.md#what-you-need).
- **Before updating.** You keep your yards. `ls` shows `-` for unlanded work from 0.5 until the next `diff`. Remove
  `OP_*` variables even from approved settings. Use at least 0.1 for `cpus`. `sandyard key add` now refuses
  a new name that gives the same variable as another key. A start needs a sixteenth of total RAM available
  (at least 512 MiB, at most 1 GiB), or the [yard's guarantee](docs/settings.md#how-yards-share-the-memory) if higher.
  If piped input breaks, `run` and `exec` usually stop. A `run` that continues says its input was cut off.
  `sandyard run --rm` and `sandyard prune --yes TOKEN` can now remove a clean yard whose only changes came
  from `sandyard sync` if [you still have the commits](docs/commands.md#sandyard-run). The commit that the copy stands on counts even if you reset your branch behind it.
  Checkpoint numbers now span all yards. Use the printed number. JSON has [new schemas](docs/schema).
- **[Going back to 0.5](docs/install.md#going-back-to-05).** Read 0.6 logs with 0.6, and first save lost landed commits with the `git branch` command that Sandyard prints.
  In 0.5 never reuse a deleted yard's name. An old `undo` command could restore a different copy.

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
