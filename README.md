# Sandyard

Sandyard lets an autonomous coding agent work without asking before every step, inside a closed workspace (**yard**) with its own copy of your project. The agent cannot see the rest of your files, can open only the servers on a list you control and the routes that you switch on (keys and pushing), and runs with no virtual machine and no extra user account.

Built-in presets cover Claude Code, Codex, Grok Build, and OMP, and `--` runs any other command-line program. Under the hood, Sandyard combines `bubblewrap`, a SHA-256-verified `nono` sandbox, a SHA-256-verified `pixi` binary for user-space tools, a per-yard network filter and gateway, and `systemd --user` resource limits. Uncommitted files stay out unless you admit them, and if a required protection is missing, Sandyard refuses to start.

## Status

**Version 0.2 — not released yet** (version 0.1 is not released either). Linux only: Arch, Omarchy, and Ubuntu 24.04 on a 64-bit PC (`x86_64`). Unattended use is still being tested. Do not rely on this repository to protect secrets or isolate untrusted code until a version is tested and released.

## Who it is for

Developers on Linux desktops or servers who run coding agents with permission prompts turned off and want walls outside the agent without maintaining custom sandboxes or VMs by hand.

## What it does not do

- **Not a virtual machine.** Every yard shares your Linux kernel.
- **Same user account.** Other programs you run under your account can reach into a yard, its gateway, its secret store, its sign-ins, and any published loopback port.
- **Subscription sign-ins stay inside the yard.** Subscription sign-ins for Claude Code, Codex, Grok Build, and OMP live inside each yard's home folder, so the agent can read its yard's sign-in. Service-bound API keys (`sandyard key add`) and the GitHub App key (`sandyard push on`) stay outside every yard.
- **No inspection inside allowed servers.** The server list does not mean "only these sites"; some servers host many sites (including `conda.anaconda.org`), and data can leave through any allowed server.
- **A key or login can still be misused.** Any credential or key route given to a yard can do everything its binding or account permits, including deleting remote data.
- **Limited, GitHub-only agent pushing.** With `sandyard push on`, an agent can push (including force-push) only its own `agent/YARD/...` branches and open pull requests; your protected branch stays put only when GitHub's active ruleset restricts updates and the App cannot bypass it. Pushing was tried against the real GitHub with one private test repository; [what was tried, and what was not](docs/limits.md#11-pushing-to-github-and-repository-rules).
- **No Docker, local sockets, or root installs.** Ordinary yards block local Unix sockets (including for tools installed with `pixi`), do not run Docker, and `pixi` installs tools and libraries from `conda-forge` only, not root or system packages.

See [Limits](docs/limits.md) for the full list.

## Five commands to begin

After [installing Sandyard, nono, and pixi](docs/install.md) (and running `sandyard setup` on Ubuntu 24.04), run these in a Git repository:

```sh
sandyard check
sandyard run claude
sandyard allow registry.npmjs.org
sandyard diff
sandyard land
```

## Documentation

- [Guide: one piece of work](docs/guide.md)
- [Install, update and remove](docs/install.md)
- [Commands](docs/commands.md)
- [What each agent gets](docs/agents.md)
- [Service-bound API keys](docs/keys.md)
- [Pushing from a yard](docs/pushing.md)
- [Looking into a running yard](docs/looking-in.md)
- [Going back: checkpoint and undo](docs/going-back.md)
- [Tools and libraries inside a yard](docs/tools.md)
- [Using Sandyard with Orca](docs/orca.md)
- [Common problems](docs/problems.md)
- [Limits of a yard](docs/limits.md)
- [When Sandyard refuses](docs/refusals.md)
- [Design](docs/design.md) and [Threat model](docs/threat-model.md)
- [Changelog](CHANGELOG.md), [Security](SECURITY.md), and [License](LICENSE) (Apache-2.0)
