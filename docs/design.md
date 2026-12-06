# Sandyard design notes

Status: design stage, December 2026. "Sandyard" is a working name. Anything marked "to be proven" has not been shown to work.

## 1. In one paragraph

Sandyard runs each coding agent in its own *yard* on your own Mac, Linux box or VPS. A yard has its own user account and its own files, a kernel sandbox profile, a network allowlist, and no access to your keys. Any command-line agent can run in one: Grok Build, Claude Code, Codex, Gemini or agy, OpenCode, Hermes' terminal. It is built first for a case nobody covers well: several agents building Apple apps on one Mac, with Xcode and the Simulator still working. No cloud, no VM required, no account.

## 2. Why

- **Approvals are off.** Agents run with Grok's `--always-approve`, Claude's `--dangerously-skip-permissions` or Codex's full access. A confused or prompt-injected agent can do whatever its user account can.
- **Built-in sandboxes are per tool.** Each has its own rules, and some are off by default. None keeps several agents apart from each other, and none keeps your logins out of reach.
- **The strong local tools are Linux-only inside.** Docker Sandboxes, NVIDIA OpenShell and Microsandbox put the agent in a Linux VM or container. Fine for web work, but no Xcode and no Simulator.
- **The closest tool on a Mac** is SandVault: a separate macOS user plus `sandbox-exec`, with a bridge to the host's Simulator. It runs one session at a time, has no network allowlist, and is macOS only.

## 3. Who it is for

1. A developer running two or more command-line agents on a Mac, especially an iOS or macOS developer.
2. Someone running agents on a Linux box or VPS who wants them kept off the rest of the server.
3. Small teams or solo builders running many agents on one or two machines, sometimes unattended.

Not for: central policy over a company's fleet of laptops, cloud sandbox APIs, Windows.

## 4. Principles

- **The boundary sits outside the agent:** OS users, kernel sandboxes, firewall rules. Never the prompt.
- **OS-native first.** No VM, daemon or account required. VMs come later, as an optional backend.
- **Any command-line agent.** Launchers for the common ones, a plain `-- command` for the rest.
- **The network is denied by default.** Each yard lists the hosts it may reach.
- **Secrets live outside the yard.**
- **Say plainly what it does not protect** (see the [threat model](threat-model.md)).
- **Small:** one binary, one root helper with fixed verbs, one policy file per yard.

## 5. What a yard is

| Layer | macOS | Linux and VPS |
| --- | --- | --- |
| Identity | A user `yard-<name>`: standard, not admin, home mode 700 | A user `yard-<name>`: no sudo, not in the `docker` group |
| Files | Unix permissions plus a Seatbelt profile: writes only to the yard's home, its workspace and temp; credential files denied | Unix permissions plus Landlock (or bubblewrap) |
| Network | A pf rule by user (to be proven): loopback and the proxy only | An nftables `meta skuid` rule: the same |
| Allowed hosts | A local HTTPS proxy with the yard's list | The same proxy |
| Secrets | Kept by the proxy and added to requests for the right host (v0.3) | The same |
| Resources | Process and file limits only (macOS has no per-user memory cap) | A systemd scope: `MemoryMax`, `CPUQuota`, `TasksMax` |
| Simulator or emulator | One Simulator per yard (approach to be proven) | Android emulator, later |
| Workspace | A clone or worktree inside the yard. Your folder is shared read-only or read-write only if you ask | The same |

## 6. How it would work

### 6.1 Commands (sketch, will change)

```
sandyard init                                    # once, as admin: helper, firewall anchor, proxy
sandyard yard add build-1 --profile xcode
sandyard share ~/code/myapp --to build-1 --mode clone   # clone | ro | rw
sandyard net allow build-1 github.com api.x.ai
sandyard run build-1 -- grok -p "..." --always-approve
sandyard run build-1 claude                      # launcher for a known agent
sandyard sim build-1                             # the yard's Simulator
sandyard status
sandyard logs build-1
sandyard stop build-1
sandyard yard rm build-1
```

Each yard has a `yard.toml`: profile, shares, allowed hosts, limits, and secrets by name (never by value).

### 6.2 Parts

1. **The CLI** (`sandyard`), which runs as you.
2. **The root helper**, a small program with fixed verbs: create a user, load the firewall rules, start a run as a yard user. Nothing else runs as root.
3. **The proxy**, a local HTTPS CONNECT proxy with one listener or identity per yard and an allowlist by host. From v0.3 it adds API keys for the hosts that need them.
4. **Profiles**: Seatbelt and Landlock rules per toolchain (`xcode`, `swiftpm`, `node`, `python`, `android-gradle`, `readonly`).
5. **Launchers**: the right flags for Grok Build, Claude Code, Codex, agy, OpenCode and Hermes.

### 6.3 Known hard parts on macOS

- **`sandbox-exec` is deprecated.** Apple deprecated it, though Anthropic, OpenAI, xAI and others still use it, and it can change.
- **Nested Seatbelt.** Xcode and SwiftPM use `sandbox-exec` themselves, and a sandbox inside a sandbox breaks `swift` and `xcodebuild`. Likely, the user boundary carries most of the weight for Xcode runs, with a narrower Seatbelt profile. To be proven.
- **No GUI apps as another user.** macOS ties the WindowServer to the logged-in user. Simulators must run headless inside the yard, or on the host behind a small bridge with a fixed list of `simctl` commands (SandVault's approach). The first milestone decides.
- **pf rules by user** must be proven on macOS 26. Fallbacks: a Network Extension (needs Apple signing) or a per-app firewall.
- **Disk.** Caches under `~/Library` stay per yard, so each yard has its own DerivedData.

### 6.4 Language

Not decided. The lean is **Go**: one static binary for macOS and Linux, a good HTTP proxy in the standard library, quick builds. The alternative is **Rust**: better Landlock and seccomp libraries.

## 7. Roadmap

| Milestone | Content | Done when |
| --- | --- | --- |
| **M0. Set-up** | Public repo with README, these notes, threat model, license, SECURITY.md | Repo public |
| **M1. Proof on the Mac** | A Grok Build sandbox profile that works with `xcodebuild`, SwiftPM and `simctl`; notes on what broke; first escape tests | A real iOS project builds and tests under it; profiles and findings published here |
| **M2. v0.1 macOS** | Yards, `run`, share modes, Seatbelt profiles, pf plus proxy allowlist, a Simulator per yard, `status` and `stop`; escape tests in CI on a macOS runner | Two agents on one Mac, unattended, escape tests green |
| **M3. v0.2 Linux and VPS** | The same CLI on Landlock or bubblewrap, nftables and systemd scopes; tested on Ubuntu and Arch | An agent running in a yard on a VPS |
| **M4. v0.3 Secrets and checks** | The proxy adds API keys; a CA per yard; an audit log; `sandyard diff` flags files the host will run | No API key readable inside a yard |
| **M5. Later** | Optional VM backend (Tart on macOS); a Homebrew tap; fuller docs | — |

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| Apple changes Seatbelt or pf | The user accounts carry the main boundary; a VM backend later |
| A Simulator per yard doesn't work headless | A host bridge with fixed commands |
| A hole hurts users | Escape tests in CI, an honest banner, private disclosure, a small root helper |
| A crowded field | Stay narrow: many agents, the Apple toolchain, egress and secrets, Mac plus VPS |

## 9. Alternatives considered

- **Contribute to SandVault.** The closest fit on macOS (Apache-2.0). It lacks several agents at once, an egress allowlist, secrets handling and Linux. Worth a conversation with its author before writing our own macOS layer.
- **Contribute to nono.** Kernel-level and cross-platform, but not focused on Xcode.
- **Use OpenShell or Docker Sandboxes.** Linux guests, so no Xcode.

The plan: build narrow, reuse ideas, and contribute upstream whatever fits there.
