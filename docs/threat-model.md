# Threat model

Status: version 0.2 (not released yet; version 0.1 is not released either), Linux only (Arch, Omarchy, Ubuntu 24.04 on 64-bit PCs). The tests in `tests/` make a forbidden attempt inside a yard and, as a control, the same attempt outside it.

## The attacker and what we trust

The attacker is the coding agent and anything it starts inside a yard (including its `git`, scripts, build tools, and local MCP servers), running with permission prompts turned off.

We trust the Linux kernel, your own user account, `systemd`, Git, `bubblewrap`, the system CA certificates (for key and GitHub routes), the SHA-256-verified `nono` 0.83.0 binary, and the SHA-256-verified `pixi` 0.87.0 binary. We trust nothing written inside a yard, including between runs.

## What a yard protects against

- **Host files and other yards:** reading your home folder, keys, browser profiles, kernel keyrings, other projects, or another yard's files and sign-ins.
- **Tampering inside the yard:** changing locked Git hooks/settings, shell startup files, or locked agent settings, or inheriting open host file descriptors and environment variables.
- **Host processes and terminals:** seeing other programs on your computer, reading or typing into your terminals, or sending clipboard writes, window-title changes, and terminal queries through terminal output or attach replay.
- **Unlisted and local network targets:** looking up unlisted names, using port 80 or plain HTTP (except internal `sandyard.internal` routes), or connecting to loopback, private networks, Tailscale (`100.64.0.0/10`), cloud metadata addresses, this computer's own addresses, or directly connected networks. `sandyard deny` removes a server from running yards of that project (or of every project with `--global`) and cuts open connections; it does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). The control channel checks the caller's UID and user namespace so nothing inside a yard can change rules, attach, run commands, or publish ports.
- **Keys and GitHub pushing:** keeping service-bound API keys and the GitHub App private key outside every yard. A yard receives only a per-run placeholder for a key route, and direct connections to a bound server stay closed. When pushing is enabled, the Git route permits only creates and updates on `refs/heads/agent/YARD/...` (no deletions, tags, other branches, push certificates, push options, or Git LFS) and the pull-request route opens pull requests only from those branches on the single configured repository.
- **Resource exhaustion and leftovers:** exhausting host memory, CPU, or process limits, or leaving processes running or published ports open after a yard ends.
- **Host execution on review, landing, or checkpoints:** running hooks, filters, or agent code during `sandyard diff`, `sandyard land`, `sandyard checkpoint`, or `sandyard undo`. Checkpoints never include the yard's home folder or sign-ins, and the checkpoint store is never mounted in a yard.

If any required protection is missing, Sandyard refuses to start.

## What a yard does not protect against

- **Linux kernel or hardware bugs.** All yards share your host kernel; a yard is not a virtual machine.
- **Other programs under your own account.** Yards, the gateway route process, and the secret store all run under your user account, so your other host programs can reach into yards, their sign-ins, stored API keys, the GitHub App key, control sockets, and logs.
- **The agent reading its subscription sign-in.** Subscription sign-ins (for Claude Code, Codex, Grok Build, or OMP) still live inside each yard's home folder, so the agent can read its own yard's sign-in. Service-bound API keys and the GitHub App key stay outside every yard.
- **Misuse of granted access and key routes.** A key outside the yard can still be misused: the agent can do everything the route's host, header, method, and path binding allows, including deleting remote data. Key routes mask the raw key and its base64 and base64url forms in responses (and refuse compressed answers), not arbitrary other encodings.
- **Pushing and repository rules.** When pushing is enabled, the agent can force-push its own `agent/YARD/...` branches. Your protected branch stays put only when GitHub's active branch ruleset restricts updates and the App cannot bypass it. Existing workflows that run on `push` or `pull_request` can execute code the agent pushed. `sandyard push off` stops new requests and unfinished pushes on both routes, while a request sent completely before it returned may finish and any cached token is revoked at the next Git request if GitHub answers (see [Pushing from a yard](pushing.md#7-switching-pushing-off-and-on-again)). Pushing against real GitHub has been tested only with a local stand-in so far.
- **Data leaving through an allowed server or enabled route.** The server list does not mean "only these sites"; some servers host many sites (including `conda.anaconda.org`, which holds every channel stored there, not only `conda-forge`). Sandyard does not inspect encrypted traffic inside an allowed connection. With pushing on, data can also leave to that repository without any server on your list (see [Limits](limits.md#4-data-can-leave-through-an-allowed-server)).
- **Single-layer name checking in `--live` yards.** In a yard started with `--live`, `nono`'s server-name list is open so `sandyard allow` can take effect at once; only Sandyard's filter then decides about server names.
- **Local access to published ports.** Ports opened with `sandyard publish` bind to host loopback only, but any program on this computer (including other users' programs on a shared host) can connect to them.
- **Contents of `--read-only` folders and `-e` values.** The agent can read everything inside a `--read-only` folder, including secrets or hard links to other files. Values passed with `-e` appear on `bubblewrap`'s command line, which other programs on this computer can read; never pass secrets with `-e`.
- **Looking in with `exec` and `shell`.** Everything in a yard runs as the same user, so assume the agent can see what you do and tamper with what your commands read or print. Never type a password or key there.
- **Landed code and allowed packages.** Files you land run normally when you build or open the project outside the yard, and allowed package registries (including `conda.anaconda.org` through `pixi`) can still serve malicious packages.

See [Limits](limits.md) for full details and [Security](../SECURITY.md) for reporting vulnerabilities.
