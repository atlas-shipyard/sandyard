# Guide: one piece of work in a yard

This guide walks through building and installing Sandyard, checking your machine, running an agent in a yard, reviewing its commits, landing them on your branch, running a second yard, stopping a run, and deleting a yard.

For the full list of commands and options, see [Commands](commands.md). For what Sandyard does not protect against, see [Limits](limits.md).

## 1. Build and install Sandyard and nono

Sandyard runs on Arch, Omarchy, and Ubuntu 24.04 on a 64-bit PC (`x86_64`). Nothing is released yet, so today you build the archive from this repository using Rust `1.100.1` (pinned in `rust-toolchain.toml`) and a C compiler, along with `bubblewrap`, `git`, `python3`, `curl`, `tar`, `gzip`, `sha256sum`, `flock`, and `sync`. After a release is published, you will only need to download `install.sh` from the release page and run `sh install.sh` without building from source.

From a checkout of this repository, build the archive and install Sandyard for your own user:

```sh
sh packaging/archive.sh target/dist
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

If `~/.local/bin` is not already in your `PATH`, add it in this terminal, and write the same line into `~/.bashrc` so that new terminals find `sandyard` too:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

The install script prints the exact version and SHA-256 checksum of `nono` that Sandyard needs. Download `nono-vVERSION-x86_64-unknown-linux-gnu.tar.gz` from `https://github.com/nolabs-ai/nono/releases/tag/vVERSION` (using the version printed by the script), unpack it, check that `sha256sum nono` prints the same checksum, and install it:

```sh
sha256sum nono
install -m755 nono ~/.local/lib/sandyard/current/nono
```

On Ubuntu 24.04, run the one-time setup (and repeat it after every Sandyard update). It asks for your password to install Sandyard's wall helper, `nono`, empty root folder, and narrow AppArmor profile while leaving Ubuntu's user-namespace protection on:

```sh
sandyard setup
```

See [Install, update and remove](install.md) for updating and removing Sandyard.

## 2. Check your machine

Before your first run, verify that every protection works:

```sh
sandyard check
```

Example output on Ubuntu 24.04 (shortened on the last line):

```text
system: passed (ubuntu 24.04 (x86_64))
kernel: passed (Landlock, seccomp, open folders for bubblewrap)
bubblewrap: passed (bubblewrap starts in a private network, and a command in it gets no rights)
nono: passed (nono protected a folder in an offline yard)
limits: passed (Verified user service limits.)
git: passed (git version 2.56.1)
own-addresses: passed (Read 5 addresses. Refused every one that points to this computer.)
shared-limit: passed (Verified memory, swap and CPU limits in the parent of a live yard service.)
disk-reserve: passed (... Verified the low-space refusal.)
```

If any line says `failed`, fix what its hint names and run `sandyard check` again. `sandyard run` runs the same checks and refuses to start if any protection fails.

## 3. Start your first yard

Move into a Git repository on a branch (not a detached `HEAD`) with at least one commit, and run a command or an agent inside a yard. To try a yard without an agent first:

```sh
cd /path/to/your/project
sandyard run -- sh -c 'pwd; git status --short'
```

To run Claude Code or Codex instead (if you do both in one project, it has two yards, and later commands need `--yard NAME`):

```sh
sandyard run claude
```

On the first start, Sandyard clones your current branch into a private copy, prints what stayed outside, lists the allowed servers, limits, and environment variables, and prints the limits of a yard. Yards are named after their preset (`claude-1`, `codex-1`) or `yard-1` when you run a plain command with `--`:

```text
Yard ready: project "shop", no preset, yard yard-1, run 20261213T201221-290-3ecd3e6b.
The agent works in its own copy of "shop", branch "main", commit cb4830a0f8c3.
Not committed, so the agent does not get:
  ignored ".env"
To let one file in when no run uses this yard: sandyard admit FILE
No server is on the list, so the yard reaches none. To add one: sandyard allow NAME
Limits: 3072 MiB of memory, 256 processes, 150% of a processor, 12 h.
Variables inside: PATH, HOME, USER, LOGNAME, SHELL, TERM, LANG, TMPDIR, ...
A yard does not protect you against everything:
- Shared servers. An allowed server can also hold pages and files of other people, and the agent can send data there.
- Harmful use of what you allow. The agent can misuse its sign-in, the allowed servers and its copy of the project.
- Flaws in Linux. The yard is no separate computer, and a flaw in the kernel can open it.
- Other programs that you run can reach into this yard.
```

If your agent binary is installed under your home folder (for example in `~/.local/bin`), Sandyard tells you the exact `tool_dirs = [...]` line to add at the top of `~/.config/sandyard/config.toml` so the yard mounts that folder read-only. If a version manager such as mise starts your agent, Sandyard tells you how to find the folder of the real program, and you add that folder to `tool_dirs` yourself.

## 4. Sign in inside the yard

The first time you run `sandyard run claude` or `sandyard run codex` in a yard, the yard has no sign-in yet. Sandyard never copies your own sign-in from your home folder.

- **Claude Code:** Start `sandyard run claude` in a terminal. Claude Code prints a sign-in link that you open in a browser on any computer and paste the code back. The sign-in is stored in `.claude/.credentials.json` inside the yard's home folder.
- **Codex:** Enable **Sign in with Device Code** in your ChatGPT security settings, then start `sandyard run codex` in a terminal and choose Device Code on the welcome screen (or run `codex login --device-auth`). The sign-in is stored in `.codex/auth.json` inside the yard's home folder.

Later runs in the same yard reuse that sign-in without asking again. The agent inside the yard can read its yard sign-in. See [What each agent gets](agents.md) for each preset's default servers and locked files.

## 5. Watch a run, check logs, and adjust rules

An interactive run connects to your terminal and ends if the terminal closes. To let a run keep going after your terminal or SSH connection closes (unattended use is currently being tested), pass `--unattended`:

```sh
sandyard run --unattended -- sh -c 'sleep 5; echo done'
```

If systemd is set to end your user services when you log out, Sandyard warns before starting and prints the `loginctl enable-linger <uid>` command that changes that setting.

To inspect allowed and blocked connections for the newest run (while it runs or after it ends):

```sh
sandyard log
```

The command above opens no connection, so its log has only a start and an end. When a command tries a server that is not on the list, for example `curl https://registry.npmjs.org`, the log shows it:

```text
2026-12-13T20:12:22.104Z  start  Run 20261213T201222-079-2867729d, yard yard-1, no preset, Sandyard 0.1.0
  servers  none
  limits   3072 MiB of memory, 256 processes, 150% of a processor, 43200 seconds
  rules    7cbb97b8f1c60ce12493cf66431b6a547709937b678a08ea303d34809556c897
2026-12-13T20:12:22.250Z  blocked  registry.npmjs.org, port 443, by nono. Not on the list.
           To allow it from the next start: sandyard allow registry.npmjs.org
2026-12-13T20:12:22.266Z  end    command-exited, exit code 0
  record of nono: intact
```

To allow a server from the next start:

```sh
sandyard allow registry.npmjs.org
```

If your project has an uncommitted or ignored file that the yard needs, copy it into the yard when no run uses it. Put the name of your file in place of `.env`:

```sh
sandyard admit .env
```

Once admitted, the agent can read the file, send it to allowed servers, and commit it even if Git ignores it. If any new commit holds an admitted file (by name unless your branch already has it, or with the same content under any name, even if a later commit removes it), both the short report after a run and `sandyard diff` warn about it at the top, before `Risks`. That is a warning, not a refusal: `sandyard land` still lands those commits if you choose to, so ask the agent to take the file out of its commits before you land if you do not want it in your history.

See [Common problems](problems.md) for hook installers, Git LFS, and other issues.

## 6. Review what the agent committed (`sandyard diff`)

To try `diff` and `land` without an agent, make a commit inside the yard first (if an agent already committed in `claude-1`, pass `--yard claude-1` when the project has more than one yard):

```sh
sandyard run -- sh -c 'printf "world\n" >> app.txt && git add app.txt && git commit -m "Add world"'
```

When a run ends, Sandyard prints a short summary of any new commits. Before anything touches your project folder, run `sandyard diff`:

```sh
sandyard diff
```

Example output:

```text
Risks
  none
Commits (1)
  a8ecb306d943896f9882ad06ef430dd539ff81ed Add world
1 file changed
Left in the yard: 0 uncommitted files

==== The report ends here. Below are the commits up to a8ecb306d943896f9882ad06ef430dd539ff81ed ====
commit a8ecb306d943896f9882ad06ef430dd539ff81ed
Author: Ada <ada@example.com>
Date:   Sun Dec 13 20:12:22 2026 +0000

    Add world

diff --git a/app.txt b/app.txt
index ce01362..94954ab 100644
--- a/app.txt
+++ b/app.txt
@@ -1 +1,2 @@
 hello
+world
==== End of the commits up to a8ecb306d943896f9882ad06ef430dd539ff81ed ====
```

`sandyard diff` runs inside an offline yard and never executes Git hooks, filters, or code from the agent's copy. Any changes that could run on your computer or steer an agent (hooks, hook installers, agent settings, editor tasks, build scripts, executables, external symlinks, dependency folders) are listed under `Risks` first. Never run plain `git` directly in the yard's copy folder; always use `sandyard diff` and `sandyard land`.

## 7. Land the commits on your branch (`sandyard land`)

After reading `sandyard diff`, add those exact commits to your branch:

```sh
sandyard land
```

Example output:

```text
Landed 1 commit on your branch "main".
  before cb4830a0f8c325ed3fb9fac26691d858b6248f7b
  now    a8ecb306d943896f9882ad06ef430dd539ff81ed
Only what `sandyard diff` had shown has landed. If the agent has worked since then, run `sandyard diff` again.
```

`sandyard land` only accepts commits that `sandyard diff` has shown, checks that your branch has not moved, refuses to overwrite your uncommitted or ignored files, and runs no hooks or filters from the commits. Once landed, the files are ordinary project files and run normally when you build or open the project.

If you made new commits on your branch while the yard was stopped, the next start merges them into the yard's copy automatically. If your commits and the agent's work conflict, Sandyard refuses to start and keeps both sides; start with `sandyard run --resolve ...` to give the agent your commits as `yours/BRANCH` so it can merge them.

## 8. Run a second yard

To try two yards at once, start a run in one terminal so `yard-1` stays busy:

```sh
sandyard run --unattended --memory 1G -- sh -c 'sleep 300'
```

While that run is active, start another run in a second terminal in the same project. Sandyard creates a second yard (`yard-2`) with its own home folder, copy, and sign-ins:

```sh
sandyard run --memory 1G -- sh -c 'echo hello from yard 2'
```

Sandyard prints:

```text
yard-1 is in use, so this is a new yard with a home and sign-ins of its own.
```

All yards together share one memory limit (half of your computer's memory, up to 12 GiB by default). Passing `--memory 1G` lets both yards fit even on an 8 GiB machine.

Once a project has more than one yard, name the yard with `--yard NAME` in later commands (`diff`, `land`, `allow`, `admit`, `log`, `stop`, `delete`).

## 9. Stop a running yard

To stop the running yard and every process it started:

```sh
sandyard stop --yard yard-1
```

You can also target a specific run by the run name printed at startup (`sandyard stop --run NAME`). Sandyard prints:

```text
The run has ended.
```

## 10. Remove a yard

To check what would be deleted and whether any unlanded work would stop deletion, run a dry run first:

```sh
sandyard delete --yard yard-1 --dry-run
```

Then delete the yards:

```sh
sandyard delete --yard yard-1
sandyard delete --yard yard-2
```

Example output:

```text
Deleted the yard yard-1, with 1 copy, no sign-in, the rules of the yard and everything else in the agent's home.
The log stays. To see it: sandyard log --yard yard-1
```

`sandyard delete` refuses while a yard is running or while any copy holds commits or uncommitted files that have not been landed. Pass `--force` only when you want to discard that work. Logs in `~/.local/state/sandyard/logs/` are kept after deletion.
