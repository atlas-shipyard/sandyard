# Limits of a yard

A yard reduces what a coding agent can reach on your computer. It does not stop everything. The most important limits come first.

## 1. A mistake in the Linux kernel

Every yard shares the Linux kernel of your computer. A yard is not a virtual machine. A flaw in the kernel can open a yard and let code inside reach the rest of the computer.

## 2. Other programs of your own account

Every yard runs under your own Linux user account, alongside its gateway route process and secret store. Other programs that you run outside a yard can enter its namespaces, read its files, sign-ins, stored API keys, GitHub App key, control sockets, and logs, connect to its published loopback ports, or kill its processes. Sandyard shields your account from code inside a yard; it does not shield a yard from other programs of your account.

On Ubuntu, `sandyard setup` installs a small AppArmor profile for Sandyard's wall helper. Another program running outside a yard under your account can ask AppArmor to use a named profile, as it already can with Ubuntu's own built-in profiles.

## 3. The agent's sign-in lives inside the yard

Subscription sign-ins for Claude Code, Codex, Grok Build, and OMP live inside each yard's home folder, and the agent can read its own yard's sign-in. Sandyard never copies your own sign-in from your home folder into a yard, and two yards never share a sign-in.

Keys that you store with `sandyard key add`, and the key of your GitHub App, stay outside every yard, in `~/.local/share/sandyard/secrets/`. Where your system can (systemd 256 or newer, as on Arch), they are encrypted. Elsewhere (Ubuntu 24.04) they are plain files that only your account can read. Removing a key deletes its file, but the bytes can stay on the disk, so also revoke the key where you got it.

A stored key is used by every yard of every project whose list has its server, and by every yard of a preset for that model server. Keys are not scoped to a single project.

## 4. Data can leave through an allowed server

Sandyard's server list does not mean "only these sites". Some allowed servers host many sites. For example, allowing `conda.anaconda.org` opens every channel stored there, not only `conda-forge`, because Sandyard checks server names and ports, not URL paths. Sandyard does not decrypt allowed `CONNECT` connections and does not compare the site name inside a connection with the name on the list.

Code in a yard can also send project files or secrets it can read through any server you allow, for example in a prompt, a commit, a package name, or a web request.

With pushing on, the agent can send anything that it can read to that repository, in a commit or a pull request: project files, admitted files, files in `--read-only` folders, its own sign-in. You do not see it first. If the repository is public, everybody can see it at once. This happens even when `github.com` is not on your server list.

## 5. A key or login can do all that it allows

A key stored outside the yard can still be misused. If you give an agent a key route, a token, or a signed-in account, the agent can do everything that binding or credential permits, including deleting data or changing things on a remote server. A key route checks the host, header, method, and path prefix on every request, refuses redirects and compressed answers, and masks the raw key and its base64 and base64url forms in responses; it cannot stop a remote server from echoing a key in another encoding.

A request through a key route can carry at most 1 MiB. A larger one, such as a long conversation with images, is refused (`key-request`).

## 6. Organization rules for Claude Code still apply

Sandyard passes strict settings to Claude Code on the command line and locks Claude Code's stored policy files in the yard. Policies that come from your organization on Anthropic's servers still apply inside a yard and take precedence over command-line settings.

## 7. Resumed sessions and writable agent folders

A yard keeps its home folder between runs. If you resume an earlier session, stored messages and state from that earlier run can steer the next one.

Some agent folders must stay writable so the agent works. For Codex, `.codex/skills` stays writable, so an earlier run can leave a skill there for the next run in the same yard. For Claude Code, state files such as `.claude.json` stay writable (Sandyard removes known startup switches before each start, and keeps auto memory on). Grok Build and OMP also keep specific session, log, and credential files writable (and empty selected caches before each start). If you no longer trust what a yard has done, delete the yard and start a new one. See [What each agent gets](agents.md) for the exact list of locked and writable paths.

## 8. 32-bit programs and what the network filter checks

- **32-bit programs do not run.** The inner sandbox refuses system calls from 32-bit x86 programs. Sandyard supports 64-bit x86_64 Linux programs only.
- **The network filter checks only the beginning of a connection.** On port 443, it checks that the first bytes form a valid TLS opening handshake (`ClientHello`). On other allowed ports, it blocks the usual plain HTTP requests (such as `GET`, `POST` and `PROPFIND`) at the start. Port 80 is always refused, except for internal `sandyard.internal` routes on the yard's loopback. After the opening bytes pass, the filter passes bytes in both directions without inspecting what travels inside.
- **A `--live` yard checks server names once, not twice.** Usually both `nono` and Sandyard's filter check each name. With `--live` only the filter does, so that `sandyard allow` works at once. A mistake in the filter would then let the yard reach servers that are not on your list.

## 9. Accounts and services tested

Version 0.1 was tried with Claude and ChatGPT subscriptions, not with Anthropic Console accounts or API-key sign-ins. Grok Build was tried with a real account in version 0.2: a sign-in with the link in a terminal, one small task (its commit was landed), and a second start without a terminal that needed no new sign-in. Long work and renewal of the sign-in after hours were not tried. OMP has not been tried with a real account: neither a sign-in nor a real model. Only stand-ins were used for OMP. In version 0.2, Claude Code, Codex, Grok Build, and OMP also support service-bound API keys kept outside the yard (see [Service-bound API keys](keys.md) and [What each agent gets](agents.md)); the API-key routes have been tested against local stand-ins rather than live production services. What was tried of GitHub pushing is in [section 11](#11-pushing-to-github-and-repository-rules).

## 10. Starting Sandyard inside another sandbox

Sandyard must be started from an ordinary terminal on your computer or server. Inside another tool's sandbox or a restricted container, it cannot create user namespaces, run bubblewrap and nono, or manage transient systemd user services, so it refuses to start.

## 11. Pushing to GitHub and repository rules

- **What was tried against the real GitHub (December 2026).** One private test repository of an organization, with a repository ruleset that restricts updates and lets only organization admins bypass it: fetching, pushing and force-pushing an own branch from a yard; the refused pushes; a pull request; a push more than an hour after the first; `push off` and `push on`; the rule check with the ruleset missing, disabled, without `Restrict updates` and with the App as bypass actor; and both kinds of token sent straight to GitHub against the protected branch, by Git, REST and GraphQL. **Not tried:** merging an approved pull request, rulesets of an organization, required reviews, a merge queue, a public repository or one on the Free plan, and a fork.
- **Your protected branch stays put only when GitHub's rule is on.** Sandyard checks at `sandyard push on` and at every yard start that an active ruleset restricts updates on the default branch and that the GitHub App cannot bypass it (`current_user_can_bypass: "never"`). If the rule is disabled or the App is added to the bypass list, GitHub's own protection is gone.
- **Force pushes on own branches.** An agent can create, update, and force-push its own `refs/heads/agent/YARD/...` branches. Deletions, tags, other branches, push certificates, push options, and Git LFS are refused.
- **Existing GitHub Actions workflows.** Tokens never carry `Workflows` permission, so an agent cannot edit `.github/workflows/`. However, an existing workflow triggered on `push` or `pull_request` can run code the agent pushed (with access to repository secrets). Restrict workflows on `agent/**` branches.
- **Switching pushing off (`sandyard push off`).** A request that had already been sent completely to GitHub before `sandyard push off` returned may still finish, and a cached push token is revoked only at the yard's next Git request if GitHub answers (otherwise it ends by itself within the hour). The tokens that Sandyard still has when a run ends, also by `sandyard stop` or a crash, are not revoked and stay good at GitHub for up to an hour, outside the yard. A yard can send a whole pack and then more bytes: GitHub may then have everything it needs while Sandyard logs the push as refused. A missing, empty, or unreadable App key file stops a cached token on the next request, whereas a damaged non-empty key file is noticed only when minting a new token or after `sandyard push off`; see [Pushing from a yard](pushing.md#7-switching-pushing-off-and-on-again).
- **GitHub only.** Non-GitHub Git hosts are not supported. Direct Git over SSH (`github.com:22`, `ssh.github.com`) stays closed, though a project whose remote is `git@github.com:OWNER/REPO` or `ssh://git@github.com/OWNER/REPO` works because Sandyard rewrites it to the Git route.

## 12. Published ports on loopback

A port published with `sandyard publish` listens only on `127.0.0.1` (and `[::1]` when IPv6 is on), but any program on this computer—including other users' programs on a shared host—can connect to it. A running yard allows at most 32 published ports, 32 active connections per port, and 128 across all published ports.

When an upload fails, Sandyard tries to forward an early reply such as HTTP 401 or 413 through the published port. The caller can receive only part of the reply or none of it if bytes were already lost, the reply exceeds one window (256 KiB), other connections keep the shared link busy, or the caller reads too slowly. If one end of a connection breaks off (for example a server that closes before it has read the whole upload) and the other end then reads nothing for 2 seconds, that end can see what looks like a clean end with bytes missing. `sandyard unpublish` and the end of the yard can cut a transfer short in the same way. Check the length of what you received.

## 13. Read-only folders and `-e` variables

- **`--read-only` folders.** The agent can read everything inside a folder passed with `--read-only`, including secrets such as `.env` or hard links to other files on your disk. A filesystem mounted inside the folder while the yard runs can appear read-only. A FUSE mount that shows files a second time (such as `bindfs`) is not recognized as the underlying path.
- **`-e` variables.** Values passed with `-e NAME=VALUE` appear on `bubblewrap`'s command line, which other programs on this computer can read; `-e` is never for secrets. The refused-variable list is not exhaustive, so pass only variables whose effect you know.

## 14. Looking in, detaching, and terminal output

- **`exec` and `shell` share the agent's trust level.** Everything inside a yard runs as the same user. Assume the agent can see what you run and tamper with what your commands read or print. Never type a password or key in a `sandyard shell`.
- **Filtered output on pipes and files.** `exec` and `shell` pass output through the terminal escape filter even when redirected to a file or pipe, so do not copy binary files out of a yard with `exec`.
- **Attach replay and paste drain.** `sandyard attach` replays at most 256 KiB of recent output. If you are pasting when a run ends, when you detach, or when another terminal takes over, Sandyard throws the rest of the paste away, so that your shell does not run it. It can miss some: a paste that starts later, arrives in very small pieces, stops for more than a tenth of a second or takes over two seconds can still reach your shell.

## 15. What `pixi` does not solve

Every yard mounts a pinned `pixi` (`0.87.0`) read-only so an agent can install tools and libraries from `conda-forge` into `/home/yard/env` without root. `pixi` does not give root or system packages, and `PATH` puts `/home/yard/env/bin` last so installed tools cannot replace system programs.

Three things do not work with `pixi` in an ordinary yard:

1. **System services and programs that talk over named Unix sockets** (such as a local PostgreSQL server): local sockets stay blocked in ordinary yards, including for tools installed with `pixi`.
2. **Docker**: running Docker or a container daemon inside an ordinary yard is not supported.
3. **Packages that `conda-forge` does not have**: `pixi` installs packages from `conda-forge` (and other channels on `conda.anaconda.org` when that host is allowed), not system packages from `apt` or `pacman`; package names can differ, and other registries (such as PyPI) need their own servers allowed.

See [Tools and libraries inside a yard](tools.md).

## 16. Checkpoints and live server rules

- **Checkpoints cover only the project copy.** `sandyard checkpoint` and `sandyard undo` require a stopped yard and do not save or restore the yard's home folder, sign-ins, or packages installed outside `/work/shop`. `sandyard undo` also removes commits made after the checkpoint, including ones that you have not landed.
- **`sandyard deny` does not close a key route or the push route.** A running yard with a key for that server goes on using the key, and a yard with pushing goes on reaching your repository on GitHub. For a preset's model server, the key route also comes back at the next start because it does not depend on the server list. To end this, run `sandyard stop`. For a key route alone, `sandyard key rm NAME` is enough, and for pushing alone `sandyard push off`: each stops the next request.
- **Preset default servers on `sandyard deny`.** Denying a server that belongs to a preset's built-in default list removes it from the running yard now, but the preset adds it back at its next start.
- **Unresponsive running yards.** `sandyard allow` and `sandyard deny` save the rules on disk first and notify running yards with a 1.5-second wait per yard; if a yard does not answer, they refuse with `yard-not-confirmed`.

## Other practical limits

- **Landed code runs normally.** `sandyard diff` and `sandyard land` never run code from the agent's commits. Once commits are on your branch and you build, test, or open the project outside the yard, that code runs under your own account like any other code.
- **The copy of a yard is no project.** `run`, `diff`, `land`, `admit` and `push on` refuse a project with `unsafe-folder` in Sandyard's own folders, because an agent can change everything in its copy, also its `.git`. Your own Git and other programs do not know this rule, so do not run them in the copy: they obey what the agent has written there. Sandyard does not recognize a copy that you show at another place through an overlay file system. If your own project borrows objects from a copy (`.git/objects/info/alternates`), Git reads them from there, and they are gone when you delete that yard.
- **Disk space reserve is an early stop, not a hard quota.** Temporary folders inside a yard (`/tmp`, `/dev/shm`, `/var`, `/run`, `/home`, `/root`) have a fixed memory-backed size (128 MiB each by default). The project folder on your disk has no hard quota; Sandyard checks free disk space and free file entries four times a second and stops the yard if they drop below the reserve (5 GiB and 4,096 free entries by default). A single huge write between two checks can still fill the disk before the stop takes effect.
- **nono's files in `/tmp`.** nono places a copy of itself (about 36 MB) and a local socket in the yard's `/tmp`; the yard cannot connect to that socket, and about 92 MiB of the default 128 MiB remain free for the agent.
- **Tool folders mounted during a run.** Folders you add in `tool_dirs` are mounted read-only. If you mount another filesystem inside a listed tool folder while a yard is running, that mount can appear inside the yard as well.
- **Local Unix sockets.** Strict socket filtering blocks programs that rely on local Unix sockets to talk to background daemons or worker processes. See [Common problems](problems.md#a-package-that-needs-a-local-socket).
- **No new mounts in a yard.** A program in a yard cannot mount anything, also not in a namespace of its own: `mount` is refused, and the newer calls `fsopen`, `fspick`, `open_tree` and `open_tree_attr` answer "Operation not permitted". Without that refusal, a yard that may make user namespaces (Arch, for example) could open its own control group and mark it so that systemd-oomd ends another of your programs instead of the yard. Tools that build containers by mounting, such as rootless Podman, do not work in a yard. Git, builds, and nested `bwrap` or `unshare` behave as before this refusal.
