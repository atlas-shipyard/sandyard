# Sandyard

Sandyard lets an autonomous coding agent work without asking before every step, inside a closed workspace (**yard**) with its own copy of your project. The agent cannot see the rest of your files, can open only the servers on a list you control, and runs with no virtual machine and no extra user account.

Built-in presets cover Claude Code and Codex, and `--` runs any other command-line program. Under the hood, Sandyard combines `bubblewrap`, a SHA-256-verified `nono` sandbox, a per-yard network filter, and `systemd --user` resource limits. Uncommitted files stay out unless you admit them, and if a required protection is missing, Sandyard refuses to start.

## Status

**Version 0.1 — not released yet.** Linux only: Arch, Omarchy, and Ubuntu 24.04 on a 64-bit PC (`x86_64`). Unattended use is **being tested**. Do not rely on this repository to protect secrets or isolate untrusted code until a version is tested and released.

## Who it is for

Developers on Linux desktops or servers who run coding agents with permission prompts turned off and want walls outside the agent without maintaining custom sandboxes or VMs by hand.

## What it does not do

- **Not a virtual machine.** Every yard shares your Linux kernel.
- **Same user account.** Other programs you run under your account can reach into a yard and its sign-ins.
- **Sign-in inside the yard.** In version 0.1, you sign in inside each yard, so the agent can read that sign-in.
- **No inspection inside allowed servers.** Sandyard limits which servers a yard can open; some servers host many sites, and data can leave through any allowed server.
- **No guard on granted keys.** Any credential given to an agent can do everything it permits, including deleting remote data.
- **No agent pushes.** The agent commits inside its copy; you review and land commits on your branch, then push yourself.

See [Limits](docs/limits.md) for the full list.

## Five commands to begin

After [installing Sandyard and nono](docs/install.md) (and running `sandyard setup` on Ubuntu 24.04), run these in a Git repository:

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
- [Using Sandyard with Orca](docs/orca.md)
- [What each agent gets](docs/agents.md)
- [Common problems](docs/problems.md)
- [Limits of a yard](docs/limits.md)
- [When Sandyard refuses](docs/refusals.md)
- [Design](docs/design.md) and [Threat model](docs/threat-model.md)
- [Changelog](CHANGELOG.md), [Security](SECURITY.md), and [License](LICENSE) (Apache-2.0)
