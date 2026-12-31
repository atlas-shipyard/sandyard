# Sandyard

Sandyard lets an autonomous coding agent work without asking before every step, inside a closed workspace (**yard**) with its own copy of your project. The agent cannot see the rest of your files, can reach only the servers on a list you control, can use your stored API keys or GitHub pushing only when you switch them on, while the keys themselves stay outside the yard, and runs with no virtual machine and no extra user account.

Sandyard has ready settings for Claude Code, Codex, Grok Build, and OMP, and `--` runs any other command-line program. Under the hood, Sandyard combines `bubblewrap`, a SHA-256-verified `nono` sandbox, a SHA-256-verified `pixi` binary for user-space tools, a per-yard network filter and gateway, and `systemd --user` resource limits. A yard gets your current branch with its whole history. Uncommitted files stay out unless you copy one in with `sandyard admit`, and if a required protection is missing, Sandyard refuses to start.

## Status

**Version 0.7.0.** For this fast release we ran the complete tests on Ubuntu 24.04 and 26.04. We tried a first installation and run on both, on Arch and on Debian 13 desktop and server. We did not try Omarchy or run overnight tests. The last release with the full round of checks was 0.6.0. Versions before 0.5.0 were never released. Linux only: Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04, and Ubuntu 26.04 on a 64-bit PC (`x86_64`). Windows is not supported. Sandyard does not support Linux inside Windows (WSL 2). Unattended use is still being tested. Five things that we wanted to show before version 0.5.0 are not shown, among them a week of real use: [What we wanted to show and did not](docs/limits.md#17-what-we-wanted-to-show-and-did-not) names each one with its numbers. The [release page](https://github.com/atlas-shipyard/sandyard/releases) lists outstanding checks for each release. Before you rely on it to protect secrets or isolate untrusted code, read the [Limits](docs/limits.md).

## Who it is for

Developers on Linux desktops or servers who run coding agents with permission prompts turned off and want walls outside the agent without maintaining custom sandboxes or VMs by hand. Sandyard is open source (Apache-2.0); the agent uses your own subscription or API key.

## What it does not do

- **Not a virtual machine.** Every yard shares your Linux kernel.
- **Same user account.** Other programs you run under your account can reach into a yard, its gateway, its secret store, its sign-ins, and any published loopback port.
- **Subscription sign-ins stay inside the yard.** Subscription sign-ins for Claude Code, Codex, Grok Build, and OMP live inside each yard's home folder, so the agent can read its yard's sign-in. Service-bound API keys (`sandyard key add`) and the GitHub App key (`sandyard push on`) stay outside every yard.
- **No inspection inside allowed servers.** The server list does not mean "only these sites"; some servers host many sites (including `conda.anaconda.org`), and data can leave through any allowed server.
- **A key or login can still be misused.** Any credential or key route given to a yard can do everything its binding or account permits, including deleting remote data.
- **Limited, GitHub-only agent pushing.** With `sandyard push on`, an agent can push (including force-push) only its own `agent/YARD/...` branches and open pull requests; your protected branch stays put only when GitHub's active ruleset restricts updates and the App cannot bypass it. Pushing was tried against the real GitHub with one private test repository; [what was tried, and what was not](docs/limits.md#11-pushing-to-github-and-repository-rules).
- **No Docker or root installs, and local sockets stay blocked on most systems.** Ordinary yards do not run Docker, and `pixi` installs no root or system packages—only tools and libraries from `conda-forge` (and other channels on `conda.anaconda.org` when that host is allowed). Local Unix sockets stay blocked in yards (including for tools installed with `pixi`) except in non-OMP yards on Arch `x86_64` with a tried standard kernel (7.1, 7.2 or 7.3), where programs inside a yard can use sockets of their own while outside sockets stay refused; see [Sockets on Arch](docs/limits.md#sockets-on-arch).

See [Limits](docs/limits.md) for the full list.

## Install

First install `bubblewrap`, `git`, `curl` and `ca-certificates`, on Ubuntu also `apparmor`, on Debian also `dbus-user-session`, with the package manager of your system ([the commands](docs/install.md#what-you-need)). If you just installed `dbus-user-session`, end all your sessions, wait about ten seconds and sign in again, or restart the computer. Then, as your own user, run these commands in an empty folder. The first replaces any `install.sh` there.

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh && sh install.sh
export PATH="$HOME/.local/bin:$PATH"
```

The second line is for this terminal; [After the installation](docs/install.md#after-the-installation) says how new terminals find `sandyard`. [Install, update and remove](docs/install.md) says how to [check the file first](docs/install.md#check-the-file-first) and how to [build it yourself](docs/install.md#build-the-archive-yourself).

On Ubuntu, run `sandyard setup` now, and again after every update. It uses `sudo`, and like the packages it needs administrator rights.

## Your first yard

Run `sandyard check` and follow the advice for any failed check. In a Git repository on a branch with at least one commit, preview the settings without starting a yard. This works even before you install Claude Code, so it does not show whether a yard can start your copy of it.

```sh
sandyard run --dry-run claude
```

To start, install Claude Code on this computer and choose an unused name with `sandyard ls`. This example uses `hello`. If that name is taken, use your chosen name in every `--yard hello` below. Run `sandyard run --yard hello claude`. The [Guide](docs/guide.md) also shows how to try a yard without an agent.

If Sandyard refuses to start and prints a `tool_dirs` line, check the folders first. The agent can read everything in them. Put the line at the top of the settings file named in the message ([normally `~/.config/sandyard/config.toml`](docs/settings.md#your-rules)), replacing any existing `tool_dirs` line. Create the folder and file if necessary, then try again. If you use a version manager, follow the message to find the actual program. For Claude Code's own installer it is this line, with your user name in place of `you`:

```toml
tool_dirs = ["/home/you/.local/bin", "/home/you/.local/share/claude/versions"]
```

Sign in inside the yard if prompted ([Codex needs Device Code](docs/agents.md#sign-in-1)). If the agent needs another server, exit the agent, run `sandyard allow --yard hello registry.npmjs.org` with the server you trust, then repeat `sandyard run --yard hello claude`. Ask it to commit its work and exit. To run your tests on its last commit in a closed copy, without network, use `sandyard test --yard hello -- COMMAND` ([how](docs/commands.md#sandyard-test)). Review `sandyard diff --yard hello` before you decide whether to run `sandyard land --yard hello`. Landing puts those commits on your own branch.

## Working on Sandyard

On a throwaway Ubuntu 24.04 or 26.04 machine, [install the build tools and Rust](docs/install.md#what-you-need), prepare the tools below and run this as an ordinary user to see which tests pass and which are skipped.

```sh
cargo test --all-targets -- --show-output
```

The tests need the pinned nono and pixi in `target/`. With Sandyard installed, copy them with `for name in nono pixi; do install -D -m755 ~/.local/lib/sandyard/current/$name target/$name/$name; done`; without it, fetch them as the two "Download and check" steps for them in [`ci.yml`](.github/workflows/ci.yml) do. A test that needs what your computer does not have prints a line with `SKIPPED` and the reason, and counts as passed. On Ubuntu that is most tests that start a sandbox, so a clean result here says little about the walls. To run the rest, run the steps of `ci.yml` on a throwaway Ubuntu 24.04 or 26.04 machine, such as GitHub's runner. They use `sudo` and change the computer, so never run them on your own.

The order matters in the full workflow. After checking the pinned tools and building the test programs, the first group uses `bash tests/bwrap.sh load target/rule-ci "$dest"` with the absolute path of the checked `nono` in `dest`. The matching `bash tests/bwrap.sh remove target/rule-ci` restores the earlier profiles. The step **Install the helper, nono, the empty root folder and the rule** then prepares `sandyard-wall` and its AppArmor profile for the whole-yard tests. Follow the workflow for each group's environment and cleanup.

## Documentation

- [Guide: one piece of work](docs/guide.md)
- [Install, update and remove](docs/install.md)
- [Commands](docs/commands.md)
- [What each agent gets](docs/agents.md)
- [Settings of a project](docs/settings.md)
- [Service-bound API keys](docs/keys.md)
- [Pushing from a yard](docs/pushing.md)
- [Trying the promises on your computer](docs/prove.md)
- [Looking into a running yard](docs/looking-in.md)
- [Going back: checkpoint and undo](docs/going-back.md)
- [Tools and libraries inside a yard](docs/tools.md)
- [Using Sandyard with Orca](docs/orca.md)
- [Common problems](docs/problems.md)
- [Limits of a yard](docs/limits.md)
- [When Sandyard refuses](docs/refusals.md)
- [Design](docs/design.md) and [Threat model](docs/threat-model.md)
- [Changelog](CHANGELOG.md), [Security](SECURITY.md), and [License](LICENSE) (Apache-2.0)
