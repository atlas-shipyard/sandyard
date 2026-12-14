# Limits of a yard

A yard reduces what a coding agent can reach on your computer. It does not stop everything. The most important limits come first.

## 1. A mistake in the Linux kernel

Every yard shares the Linux kernel of your computer. A yard is not a virtual machine. A flaw in the kernel can open a yard and let code inside reach the rest of the computer.

## 2. Other programs of your own account

Every yard runs under your own Linux user account. Other programs that you run outside a yard can enter its namespaces, read its files and sign-in, kill its processes, or edit its logs. Sandyard shields your account from code inside a yard; it does not shield a yard from other programs of your account.

On Ubuntu, `sandyard setup` installs a small AppArmor profile for Sandyard's wall helper. Another program running outside a yard under your account can ask AppArmor to use a named profile, as it already can with Ubuntu's own built-in profiles.

## 3. The agent's sign-in lives inside the yard

In version 0.1, you sign in to Claude Code or Codex inside the yard. The sign-in file stays in that yard's home folder, and the agent can read it. Sandyard never copies your own sign-in from your home folder into a yard, and two yards never share a sign-in.

## 4. Data can leave through an allowed server

Sandyard limits which servers a yard can open. Some of those servers host many sites. Sandyard does not decrypt connections and does not compare the site name inside a connection with the name on the list.

Code in a yard can also send project files or secrets it can read through any server you allow, for example in a prompt, a commit, a package name, or a web request.

## 5. A key or login can do all that it allows

If you give an agent a key, a token, or a signed-in account, the agent can use every right that belongs to it. That includes deleting data or changing things on a remote server. A yard does not limit what an allowed account may do on another server.

## 6. Organization rules for Claude Code still apply

Sandyard passes strict settings to Claude Code on the command line and locks Claude Code's stored policy files in the yard. Policies that come from your organization on Anthropic's servers still apply inside a yard and take precedence over command-line settings.

## 7. Resumed sessions and writable agent folders

A yard keeps its home folder between runs. If you resume an earlier session, stored messages and state from that earlier run can steer the next one.

Some agent folders must stay writable so the agent works. For Codex, `.codex/skills` stays writable, so an earlier run can leave a skill there for the next run in the same yard. For Claude Code, state files such as `.claude.json` stay writable (Sandyard removes known startup switches before each start, and keeps auto memory on). If you no longer trust what a yard has done, delete the yard and start a new one. See [What each agent gets](agents.md) for the exact list of locked and writable paths.

## 8. 32-bit programs and what the network filter checks

- **32-bit programs do not run.** The inner sandbox refuses system calls from 32-bit x86 programs. Sandyard supports 64-bit x86_64 Linux programs only.
- **The network filter checks only the beginning of a connection.** On port 443, it checks that the first bytes form a valid TLS opening handshake (`ClientHello`). On other allowed ports, it blocks the usual plain HTTP requests (such as `GET`, `POST` and `PROPFIND`) at the start. Port 80 is always refused. After the opening bytes pass, the filter passes bytes in both directions without inspecting what travels inside.

## 9. Accounts tried in version 0.1

Version 0.1 was tried with Claude and ChatGPT subscriptions, not with Anthropic Console accounts or API-key sign-ins. For Codex, the preset leaves the API server off the default server list, so an API key does not work without changing the server list.

## 10. Starting Sandyard inside another sandbox

Sandyard must be started from an ordinary terminal on your computer or server. Inside another tool's sandbox or a restricted container, it cannot create user namespaces, run bubblewrap and nono, or manage transient systemd user services, so it refuses to start.

## Other practical limits

- **Landed code runs normally.** `sandyard diff` and `sandyard land` never run code from the agent's commits. Once commits are on your branch and you build, test, or open the project outside the yard, that code runs under your own account like any other code.
- **Disk space reserve is an early stop, not a hard quota.** Temporary folders inside a yard (`/tmp`, `/dev/shm`, `/var`, `/run`, `/home`, `/root`) have a fixed memory-backed size (128 MiB each by default). The project folder on your disk has no hard quota; Sandyard checks free disk space and free file entries four times a second and stops the yard if they drop below the reserve (5 GiB and 4,096 free entries by default). A single huge write between two checks can still fill the disk before the stop takes effect.
- **nono's files in `/tmp`.** nono places a copy of itself (about 36 MB) and a local socket in the yard's `/tmp`; the yard cannot connect to that socket, and about 92 MiB of the default 128 MiB remain free for the agent.
- **Tool folders mounted during a run.** Folders you add in `tool_dirs` are mounted read-only. If you mount another filesystem inside a listed tool folder while a yard is running, that mount can appear inside the yard as well.
- **Local Unix sockets.** Strict socket filtering blocks programs that rely on local Unix sockets to talk to background daemons or worker processes. See [Common problems](problems.md#a-package-that-needs-a-local-socket).
