# Sandyard

Run each coding agent in its own yard on your Mac, Linux box or VPS: its own user, its own files, a network allowlist, and keys it never sees.

> **Status: design stage.** There is no code and nothing to install yet. Nothing here has been tested or audited. Don't rely on it to protect anything.
>
> "Sandyard" is a working name and may change.

## Why

Coding agents now run with approvals turned off, and they can do anything their user account can. The sandboxes built into each agent help, but they differ from tool to tool. Some are off by default, and none keeps several agents apart or keeps your logins out of reach. The VM-based tools put the agent in Linux, which is fine for web work but leaves no Xcode and no Simulator.

Sandyard aims at that gap:

- several agents on one machine, including Apple app work with Xcode and the Simulator;
- the same model on a Linux box or VPS.

## What a yard is (planned)

| | macOS | Linux and VPS |
| --- | --- | --- |
| Identity | A separate, non-admin user | A separate user, no sudo |
| Files | Unix permissions plus a Seatbelt profile | Unix permissions plus Landlock |
| Network | Firewall rule by user (to be proven); allowed hosts through a local proxy | Same, with nftables |
| Secrets | Kept outside; the proxy adds them for allowed hosts | Same |
| Limits | Process and file limits only | systemd memory, CPU and process limits |

Every row is a design goal. None of it is built or tested yet.

## Planned

- macOS first, including one Simulator per yard.
- Linux and VPS next.
- Launchers for Grok Build, Claude Code, Codex, Gemini and agy, OpenCode, and Hermes; any other command with `--`.
- One policy file per yard; one small root helper with fixed commands.

## What it will not protect against

- **Kernel bugs.** A yard is not a VM; an optional VM backend comes later.
- **Data sent out through a host you allowed.** A push to an attacker's repo is still a push to github.com.
- **Harmful calls made with a credential you gave the yard.**
- **Files the agent writes that you later run yourself** (build scripts, package scripts, Git hooks, editor tasks). Review what you merge.
- **Malicious packages from registries you allowed.**

More in the [threat model](docs/threat-model.md).

## Known hard parts

- `sandbox-exec` (Seatbelt) is deprecated by Apple, though widely used, and can change.
- Xcode and SwiftPM use Seatbelt themselves, and a sandbox inside a sandbox breaks them.
- macOS won't show GUI apps for a second user, so the Simulator needs a headless or bridged approach.
- Firewall rules by user (pf) still have to be proven on current macOS.

Details in the [design notes](docs/design.md).

## Roadmap

1. Grok Build sandbox profiles that work with Xcode, SwiftPM and the Simulator, plus the first escape tests.
2. v0.1 on macOS: yards, network allowlist, a Simulator per yard, escape tests in CI.
3. v0.2 on Linux and VPS.
4. v0.3: secrets added by the proxy, an audit log, a check for files the host will run.

The implementation language is still open (Go is the current lean; Rust is the alternative).

## Prior art and thanks

SandVault, nono, Anthropic's sandbox-runtime, NVIDIA OpenShell, Docker Sandboxes, and the sandboxes built into Claude Code, Codex, Copilot and Grok Build. We borrow ideas and credit them.

## Contributing and security

Issues and ideas are welcome, especially from people who have fought nested Seatbelt or per-user pf rules. Report security problems privately: see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
