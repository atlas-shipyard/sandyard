# Sandyard

Sandyard runs a coding agent in a closed workspace, a **yard**, with its own copy of your project. The agent cannot see the rest of your files. The server list controls direct connections. Key and push routes are separate. Push can publish anything readable before review, including deleted files in branch history. Your stored keys stay outside the yard. There is no virtual machine and no extra user account.

Sandyard has ready settings for Claude Code, Codex, Grok Build, and OMP. Words for the agent itself go after `--`.

## Status

**Version 0.10.0.** For this fast release we ran the complete tests on Ubuntu 24.04 (Linux 7.0) and 26.04, and not on Ubuntu 24.04 with Linux 6.8. We tried a first installation and run on both, on Arch and on Debian 13 desktop and server. We did not try Omarchy or run overnight tests. The last release with the full round of checks was 0.6.0. Versions before 0.5.0 were never released. Linux only: Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04, and Ubuntu 26.04 on a 64-bit PC (`x86_64`). Windows is not supported. Sandyard does not support Linux inside Windows (WSL 2). Unattended use is still being tested. Five things that we wanted to show before version 0.5.0 are unmet or untested, among them a week of real use: [What we wanted to show and did not](docs/limits.md#17-what-we-wanted-to-show-and-did-not) names each one with its numbers. The [release page](https://github.com/atlas-shipyard/sandyard/releases) lists outstanding checks for each release. Before you rely on it to protect secrets or isolate untrusted code, read the [Limits](docs/limits.md).

## Install

Install `bubblewrap`, `git`, `curl` and `ca-certificates`, plus `apparmor` on Ubuntu or `dbus-user-session` on Debian. The [per-system blocks](docs/install.md#install-or-update) have the commands. If you just installed `dbus-user-session`, sign out and in again before the check below. Then, as your own user in an empty folder, download the installer:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh
```

Look at the installer. See [checking the file first](docs/install.md#check-the-file-first).

```sh
sh install.sh
export PATH="$HOME/.local/bin:$PATH"
```

On Ubuntu, run `sandyard setup` now and after every update. It uses `sudo`. See [Install, update and remove](docs/install.md) for [new terminals and fish](docs/install.md#after-the-installation) and [checking the file first](docs/install.md#check-the-file-first).

## Your first change
A yard gets your current branch with its whole history.
Other programs under your account can reach a yard's secret store, sign-ins, gateway and published loopback ports.
An allowed server can host many sites. Docker does not run in a yard. Local sockets stay blocked on most systems.
Use a Git project on a branch with at least one commit. Install Claude Code on this computer. In the project folder, ask whether a new yard can start it:

```sh
sandyard check --agent claude
```

Follow the check's advice. Some home installs need a `tool_dirs` entry instead of `tools add`. If a check fails, run the check again. Only run the example if the check recommends those folders for every yard. After `yes`, every yard can read everything in those folders:

```sh
sandyard tools add -- ~/.local/bin ~/.local/share/claude/versions
```

A throwaway start that does nothing. `--rm` removes the yard only if the final check passes.

```sh
sandyard run --rm -- /usr/bin/true
```

Start the agent:

```sh
sandyard run claude
```

Sign in inside the yard if it asks. Ask the agent to commit its work, then leave the agent. Run your tests on that last commit in a closed copy, with no network. Put your test command after `--`:

```sh
sandyard test -- COMMAND
```

Then review the commits:

```sh
sandyard diff
```

Read the patch first. Run land only if you accept it.

```sh
sandyard land
```

Nothing touches your project folder until you run `sandyard land`. The [Guide](docs/guide.md) walks through the same work with a named yard.

## What it does not do

- **Not a virtual machine.** Every yard shares your Linux kernel.
- **Same user account.** Other programs you run under your account can reach into a yard.
- **Subscription sign-ins stay inside the yard.** The agent can read its yard's sign-in. Stored API keys and the GitHub App key stay outside every yard.
- **No inspection inside allowed servers.** Data can leave through any allowed server.
- **A key or login can still be misused.** A credential given to a yard can do what its account permits.

See [Limits](docs/limits.md) for the full list.

## Working on Sandyard

On a throwaway Ubuntu 24.04 or 26.04 machine, [install the build tools and Rust](docs/install.md#what-you-need), prepare the tools below and run this as an ordinary user to see which tests pass and which are skipped.

```sh
cargo test --all-targets -- --show-output
```

The tests need the pinned nono and pixi in `target/`. With Sandyard installed, copy them with `for name in nono pixi; do install -D -m755 ~/.local/lib/sandyard/current/$name target/$name/$name; done`; without it, fetch them as the two "Download and check" steps for them in [`ci.yml`](.github/workflows/ci.yml) do. A test that needs what your computer does not have prints a line with `SKIPPED` and the reason, and counts as passed. On Ubuntu that is most tests that start a sandbox, so a clean result here says little about the walls. To run the rest, run the steps of `ci.yml` on a throwaway Ubuntu 24.04 or 26.04 machine, such as GitHub's runner. They use `sudo` and change the computer, so never run them on your own.

The order matters in the full workflow. After checking the pinned tools and building the test programs, the first group uses `bash tests/bwrap.sh load target/rule-ci "$dest"` with the absolute path of the checked `nono` in `dest`. The matching `bash tests/bwrap.sh remove target/rule-ci` restores the earlier profiles. The step **Install the helper, nono, the empty root folder and the rule** then prepares `sandyard-wall` and its AppArmor profile for the whole-yard tests. Follow the workflow for each group's environment and cleanup.

## Documentation

- [Guide: one piece of work](docs/guide.md) · [Install, update and remove](docs/install.md) · [Commands](docs/commands.md)
- [What each agent gets](docs/agents.md) · [Settings of a project](docs/settings.md) · [Tools and libraries inside a yard](docs/tools.md)
- [Service-bound API keys](docs/keys.md) · [Pushing from a yard](docs/pushing.md) · [Using Sandyard with Orca](docs/orca.md)
- [Trying the promises on your computer](docs/prove.md) · [Looking into a running yard](docs/looking-in.md) · [Going back: checkpoint and undo](docs/going-back.md)
- [Common problems](docs/problems.md) · [Limits of a yard](docs/limits.md) · [When Sandyard refuses](docs/refusals.md)
- [Design](docs/design.md) · [Threat model](docs/threat-model.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [License](LICENSE) (Apache-2.0)
