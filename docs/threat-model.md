# Threat model

Status: version 0.1, Linux only (Arch, Omarchy, Ubuntu 24.04 on 64-bit PCs), not released yet. The tests in `tests/` make a forbidden attempt inside a yard and, as a control, the same attempt outside it.

## The attacker and what we trust

The attacker is the coding agent and anything it starts inside a yard (including its `git`, scripts, build tools, and local MCP servers), running with permission prompts turned off.

We trust the Linux kernel, your own user account, `systemd`, Git, `bubblewrap`, and the SHA-256-verified `nono` 0.83.0 binary. We trust nothing written inside a yard, including between runs.

## What a yard protects against

- **Host files and other yards:** reading your home folder, keys, browser profiles, kernel keyrings, other projects, or another yard's files and sign-ins.
- **Tampering inside the yard:** changing locked Git hooks/settings, shell startup files, or locked agent settings, or inheriting open host file descriptors and environment variables.
- **Host processes and terminals:** seeing other programs on your computer or reading and typing into your terminals.
- **Unlisted and local network targets:** looking up unlisted names, using port 80 or plain HTTP, or connecting to loopback, private networks, Tailscale (`100.64.0.0/10`), cloud metadata addresses, this computer's own addresses, or directly connected networks.
- **Resource exhaustion and leftovers:** exhausting host memory, CPU, or process limits, or leaving processes running after a yard ends.
- **Host execution on review or landing:** running hooks, filters, or agent code during `sandyard diff` or `sandyard land`.

If any required protection is missing, Sandyard refuses to start.

## What a yard does not protect against

- **Linux kernel or hardware bugs.** All yards share your host kernel; a yard is not a virtual machine.
- **Other programs under your own account.** Yards run under your user account, so your other host programs can reach into yards, their sign-ins, and their logs.
- **The agent reading its yard sign-in.** In version 0.1, Claude Code and Codex sign-ins live inside each yard's home folder.
- **Data leaving through an allowed server.** The server list limits which servers a yard can open; some servers host many sites, and Sandyard does not inspect encrypted traffic inside an allowed connection.
- **Harmful use of granted access.** Any key, token, or sign-in given to a yard can do everything that credential permits, including deleting data on a remote server.
- **Landed code and allowed packages.** Files you land run normally when you build or open the project outside the yard, and allowed package registries can still serve malicious packages.

See [Limits](limits.md) for full details and [Security](../SECURITY.md) for reporting vulnerabilities.
