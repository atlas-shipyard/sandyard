# Guide: one piece of work in a yard

This guide walks through installing Sandyard, checking your machine, running an agent in a yard, reviewing its commits, landing them on your branch, running a second yard, stopping a run, and deleting a yard.

A yard is an isolated workspace on this computer. The agent works in its own copy of your project, and your project folder stays untouched until you land the work.

For the full list of commands and options, see [Commands](commands.md). For what Sandyard does not protect against, see [Limits](limits.md).

## 1. Install Sandyard, nono, and pixi

Sandyard runs on Arch, Omarchy, Debian 13 (desktop and server), Ubuntu 24.04, and Ubuntu 26.04 on a 64-bit PC (`x86_64`). `nono` is the sandbox inside each yard that enforces its file and network rules, and `pixi` lets an agent install command-line tools and libraries into a yard without root. First install the [system packages](install.md#what-you-need). In an empty folder, as your own user, run the command below. It downloads `install.sh` into the current folder (replacing any `install.sh` file already there) and installs Sandyard, `nono` `0.83.0`, and `pixi` `0.87.0`:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/atlas-shipyard/sandyard/releases/latest/download/install.sh -o install.sh && sh install.sh
```

The installer checks each of its downloads with SHA-256. To check `install.sh` itself before it runs, see [Check the file first](install.md#check-the-file-first).

Make sure `~/.local/bin` is on your `PATH` (or run `~/.local/bin/sandyard`), and on Ubuntu 24.04 or 26.04 run `sandyard setup` (it needs `sudo`) once and after every update so yards can start; Arch, Omarchy, and Debian 13 do not need it. See [After the installation](install.md#after-the-installation) for the `PATH` commands and setup details, and [Install, update and remove](install.md) for offline installs, updating, and removing Sandyard.

### Build it yourself

To build the archive yourself instead, you need Rust `1.100.1` (pinned in `rust-toolchain.toml`), a C compiler, and `python3`, along with `bubblewrap`, `git`, `curl`, `tar`, `gzip`, `sha256sum`, `flock`, `awk`, and `sync`, and on Ubuntu `apparmor` for `sandyard setup`. From a checkout on Ubuntu 24.04, build the archive:

```sh
sh packaging/archive.sh target/dist
```

On the target computer, install it. If you built the archive elsewhere, copy `packaging/install.sh`, the archive and its `.sha256` file first, keeping the same paths.

```sh
sh packaging/install.sh target/dist/sandyard-x86_64-linux.tar.gz
```

## 2. Check your machine

If your terminal does not find `sandyard`, [add it to your `PATH`](install.md#after-the-installation). On Ubuntu, run `sandyard setup` now. Then verify that every protection works:

```sh
sandyard check
```

Here is an excerpt from `sandyard check` on Ubuntu 24.04. We shortened the last line and left out the `socket-files` lines that follow.

```text
system: passed (ubuntu 24.04 (x86_64))
kernel: passed (Landlock, seccomp and the system calls that Sandyard needs)
bubblewrap: passed (bubblewrap starts in a private network, and a command in it gets no rights)
nono: passed (nono protected a folder in an offline yard)
pixi: passed (pixi 0.87.0 checksum matched)
limits: passed (Verified user service limits.)
git: passed (git version 2.56.1)
own-addresses: passed (Read 5 addresses. Refused every one that points to this computer.)
shared-limit: passed (Verified memory and swap limits and the CPU weight in the parent of a live yard service. On Linux before 6.18 all yards together get no CPU limit.)
disk-reserve: passed (... Verified the low-space refusal.)
```

If any line says `failed`, fix what its hint names and run `sandyard check` again. `sandyard run` runs the same checks and refuses to start if any protection fails.

## 3. Start your first yard

Open a Git project with at least one commit. It needs no remote: `sandyard land` works on this computer and pushes nothing. Your home folder cannot be the project, also when you keep its settings in Git: give the project a folder of its own, and run `git init` there. If `git status` says that `HEAD` is detached, switch to a branch first. For this example pick a project where `hello.txt` does not exist and Git does not ignore it. Stay in the project folder for the commands below.

Run `sandyard ls` and choose an unused yard name. This guide uses `hello`. If that name is taken, replace it in every `--yard hello` below. The name selects the same yard even when the project has several.

### Optional shell trial

To try Sandyard without an agent, run this in a separate, temporary yard. It prints `/work/shop` and the Git status. With `--rm`, a normal exit removes the yard if it has no work to keep.

```sh
sandyard run --rm -- sh -c 'pwd; git status --short'
```

To try the review and the landing without an agent too, make one commit in a yard that stays:

```sh
sandyard run --yard hello -- sh -c 'echo hello > hello.txt && git add hello.txt && git commit -m "Add hello.txt"'
```

Then continue at [step 6](#6-review-what-the-agent-committed-sandyard-diff). If you start an agent in this project afterwards, ask it for a file with another name.

### Start Claude Code

Install Claude Code on this computer first.

```sh
sandyard run --yard hello claude
```

On the first start, Sandyard copies your current branch with its [whole history](limits.md#4-data-can-leave-through-an-allowed-server). [Submodule folders](limits.md#other-practical-limits) are empty. The copy has your Git `user.name` and `user.email`, so the agent commits under your name and can read both. When your Git settings have no name or no address, the copy uses a neutral one in its place. The agent sees the copy at `/work/shop`. Look for `yard hello` in the start message. Here are two lines from a project called `shop` that already has another yard.

```text
Yard ready: project "shop", Claude Code (/usr/local/bin/claude), yard hello, run 20261213T201221-290-3ecd3e6b.
Servers on the list: api.anthropic.com, platform.claude.com. To add one: sandyard allow NAME --yard hello
```

The full start message also prints what stayed outside the copy, the yard's limits, and what a yard does not protect against. The usual limit for one yard is 6 GiB when Linux sees at least 15 GiB of memory and otherwise 3 GiB, always within the [shared limit](settings.md#how-yards-share-the-memory). Run `sandyard run --dry-run -- true` to see both limits and the guaranteed part on your computer. The program `true` does nothing.

If your agent binary is installed under your home folder (for example in `~/.local/bin`), Sandyard tells you the exact `tool_dirs = [...]` line to add at the top of [`~/.config/sandyard/config.toml`](settings.md#your-rules) so the yard mounts that folder read-only. The agent can read every file in it, so check the folders first. Until then `sandyard run --yard hello claude` refuses, so add the line (create the folder and the file if they are not there) and run it again. After Claude Code's own installer the line is `tool_dirs = ["/home/you/.local/bin", "/home/you/.local/share/claude/versions"]`, with your user name in place of `you`. Codex from its own installer needs no such line, see [What each agent gets](agents.md#codex-from-its-own-installer). If a version manager such as mise starts your agent, Sandyard tells you how to find the folder of the real program, and you add that folder to `tool_dirs` yourself.

### Optional tools

A folder in `tool_dirs` has the same full path in the yard, but it is not on the yard's `PATH`. Only the agent's own program is found there by its name. Give every other program its full path, or put its folder on the `PATH` in the command itself, because `-e PATH=...` is refused. For example, to use a Rust toolchain from your home, put its folder into `tool_dirs` at the top of `config.toml`. A file has only one `tool_dirs` line, so if you have one already, for example for Claude Code, add the folder to its list: `tool_dirs = ["/home/you/.local/bin", "/home/you/.local/share/claude/versions", "/home/you/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"]`. Without another one, the line is:

```toml
tool_dirs = ["/home/you/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"]
```

```sh
sandyard run -- sh -c 'export PATH="/home/you/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"; cargo --version'
```

An agent needs the same `export PATH=...` in front of its commands, so write it into your prompt.

For Node, Python, Rust or Go, the yard uses the programs on its `PATH`; see [Tools and libraries inside a yard](tools.md).

## 4. Sign in or keep API keys outside the yard

Sandyard never copies your own sign-ins from your home folder. You have two ways to authenticate:

- **API keys outside every yard:** Store a key with `sandyard key add` (read from standard input, never from a command-line option or environment variable) and bind it to one host, header, method list, and path prefix. The real key stays outside every yard, and the yard receives only a per-run placeholder on a local route. See [Service-bound API keys](keys.md) and [What each agent gets](agents.md).
- **Subscription sign-in inside the yard:** Start Claude Code or Codex once in a terminal and follow its sign-in steps. For Codex, first switch on **Sign in with Device Code** in your ChatGPT security settings, then choose Device Code, because only that works in a yard. The sign-in file stays in that yard's home folder, is reused on later runs, and can be read by the agent inside that yard. Grok Build and OMP have not been tried with a real account yet (see [Limits](limits.md#9-accounts-and-services-tested)). See [What each agent gets](agents.md) for the exact sign-in steps, default servers, and locked files for all four presets.

### Ask Claude for one commit

If prompted, sign in inside `hello`. Give Claude this request:

> Create hello.txt in the project root with one line that says hello. End the line with a newline. Commit only that file with the message “Add hello.txt”. Show me the commit ID.

Wait for the commit, then exit Claude and wait for the run to end. If Claude only saved the file, start `sandyard run --yard hello claude` again and ask it to commit. You can now [review the commit](#6-review-what-the-agent-committed-sandyard-diff). Step 5 is optional.

## 5. Watch a run, check logs, and adjust rules

An interactive run connects to your terminal. Press `Ctrl-\ d` to detach and leave the run going, then come back later with `sandyard attach --yard hello` for the Claude run. To let a run keep going even if your terminal or SSH connection closes (unattended use is still being tested), pass `--unattended`:

```sh
sandyard run --rm --unattended -- sh -c 'sleep 5; echo done'
```

If systemd is set to end your user services when you log out, Sandyard warns and prints the `loginctl enable-linger <uid>` command that changes that setting: before an unattended run starts, and for a detached run when you detach. That is the default on a Debian 13 server and on the other systems, so closing your last SSH connection stops every running yard while keeping its saved work. An unattended run also ends after 12 hours, as every run does, unless you give another time with `--time-limit` or `time_limit` in the [settings](settings.md).

When you come back to several agents, try
[`sandyard ls --waiting`](commands.md#sandyard-ls). Start with the oldest
finished work in each group. Follow the command on its line to review
commits or return to the yard to commit files. Check the shared file
names before choosing which yard to land first. If the list could not
check a yard, it says why and gives a next step.

To inspect all yards on this computer, run `sandyard ls` (or `sandyard ls --json`). To inspect allowed and blocked connections for the last run of the yard (while it runs or after it ends):

```sh
sandyard log --yard hello
```

Add `--follow` (and optionally `--json`) to stream events as they happen until the run ends.

For example, if a command tries to reach a server that is not on the list, you may see a line like this:

```text
2026-12-13T20:12:22.250Z  blocked  registry.npmjs.org, port 443, by nono. Not on the list.
```

In an ordinary yard, both `nono` and Sandyard's filter check server names. The command below allows a server from the next start. In a yard started with `--live`, it takes effect within two seconds, but only Sandyard's filter checks the names. See [Limits](limits.md#16-checkpoints-and-live-server-rules).

```sh
sandyard allow --yard hello registry.npmjs.org
```

To remove a server from the rules and from every running yard of this project right away (with `--global`, of every project), cutting open connections whether or not the yard was started with `--live`:

```sh
sandyard deny registry.npmjs.org
```

`sandyard deny` does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)).

While a yard is running, you can also look inside it (`sandyard exec --yard hello -- ls -l` or `sandyard shell --yard hello`; see [Looking into a running yard](looking-in.md)) or forward a server it runs to your own loopback address (`sandyard publish --yard hello 8080:3000` and `sandyard unpublish --yard hello 3000`; see [Commands](commands.md#sandyard-publish)). `sandyard run --rm -p 8080:3000 -- python3 -m http.server 3000` opens the port before the command starts.

When you commit something that the agent should have while it works, send it with `sandyard sync --yard hello`. It arrives beside the agent's own branch, and the agent decides when to take it in (see [Commands](commands.md#sandyard-sync)).

If you start the yards of a project with the same options again and again, put them into its [`.sandyard.toml`](settings.md) and approve that file once.

To show an extra folder read-only at startup (for example another repository), pass `--read-only FOLDER`. To pass a plain setting variable (never a secret), pass `-e NAME=VALUE`. Every yard also mounts a pinned `pixi` binary so an agent can install command-line tools and libraries into `/home/yard/env` without root once you allow `conda.anaconda.org` (see [Tools and libraries inside a yard](tools.md)).

To copy one extra file into the yard, use `sandyard admit`. **The agent can read the file, send it to allowed servers and commit it even if Git ignores it.** Only admit a file you are happy to share, such as a harmless `sample.txt`. The yard must be stopped and the file must be absent from your last commit (`HEAD`). For edits to a tracked file, commit them first so the next start can bring them into the yard.

```sh
sandyard admit --yard hello sample.txt
```

If any new commit holds an admitted file, both the short report after a run and `sandyard diff` warn about it at the top, before `Risks`. The warning stays even if a later commit removes the file. For files you admitted to this copy, Sandyard checks the name even after edits, unless your branch already has that name. When a branch change starts a fresh copy, Sandyard still checks for the earlier contents under any name. It checks the old name alone only if you admit it again.

Under another name Sandyard finds the file only when Git stored exactly the bytes that you admitted. Converting line endings (`text=auto` in `.gitattributes`, for example), using a filter such as Git LFS or editing the file can prevent a match. `sandyard land` still lands those commits if you choose to, so ask the agent to take the file out of its commits before you land if you do not want it in your history.

See [Common problems](problems.md) for hook installers, Git LFS, and other issues.

## 6. Review what the agent committed (`sandyard diff`)

Before a risky run while the yard is stopped, you can save the project copy with `sandyard checkpoint --yard hello` and bring it back later with `sandyard undo --yard hello` (without touching the yard's home folder or sign-ins; `undo` also takes commits made after the checkpoint out of the copy, including ones that you have not landed, and says how to get them back; see [Going back](going-back.md)).

When a run ends, Sandyard prints a short summary of any new commits. Before anything touches your project folder, run `sandyard diff`:

```sh
sandyard diff --yard hello
```

Example output for the commit above (your commit ID will differ):

```text
Risks
  none
Commits (1)
  a8ecb306d943896f9882ad06ef430dd539ff81ed Add hello.txt
1 file changed
Left in the yard: 0 uncommitted files
No other yard changed these files.

==== The report ends here. Below are the commits up to a8ecb306d943896f9882ad06ef430dd539ff81ed ====
commit a8ecb306d943896f9882ad06ef430dd539ff81ed
Author: Ada <ada@example.com>
Date:   Sun Dec 13 20:12:22 2026 +0000

    Add hello.txt

diff --git a/hello.txt b/hello.txt
new file mode 100644
index 0000000..ce01362
--- /dev/null
+++ b/hello.txt
@@ -0,0 +1 @@
+hello
==== End of the commits up to a8ecb306d943896f9882ad06ef430dd539ff81ed ====
```

`sandyard diff` runs inside an offline yard and never executes Git hooks, filters, or code from the agent's copy. `Risks` comes first. It lists executable files, links that do not clearly end inside the project, and files with names that Sandyard knows from common tools: hooks, hook installers, agent settings, editor tasks, build scripts, Git settings and dependency folders. The list of names is not complete, and ordinary source code can run commands too, so read the whole change before you land it. Never run plain `git` directly in the yard's copy folder; always use `sandyard diff` and `sandyard land`. Pass `--json` for versioned machine-readable output (see [Using Sandyard with Orca](orca.md)).

### Run your tests first

The diff shows what the agent wrote, not whether it works. `sandyard test` runs a command on the agent's last commit in a closed copy, so you need not run the agent's code outside a yard. For the file of this guide:

```sh
sandyard test --yard hello -- cat hello.txt
```

For your own project, put your test command after `--`, such as `make test`. The test has no network. `diff` and `land` then show how it ended. A test that passed is no review. See [`sandyard test`](commands.md#sandyard-test).

## 7. Land the commits on your branch (`sandyard land`)

Check that the commit ID matches and that the patch adds only `hello.txt` with the line `hello`. If you want that change on your branch, run:

```sh
sandyard land --yard hello
```

Here `hello` is the project's only yard. With several yards, the suggestion to run `diff` again includes `--yard hello`.

```text
Landed 1 commit on your branch "main".
  before cb4830a0f8c325ed3fb9fac26691d858b6248f7b
  now    a8ecb306d943896f9882ad06ef430dd539ff81ed
Only what `sandyard diff` had shown has landed. If the agent has worked since then, run `sandyard diff` again.
Before landing, no other yard changed these files.
Last test
  command  cat hello.txt
  end      the command ended with exit code 0
  time     2026-12-13T20:13:05.214Z
  run      20261213T201303-512-3f9a1c2e
  This is no proof that the work is right. The agent wrote this code and can have changed the tests.
```

`sandyard land` only accepts commits that `sandyard diff` has shown (a review with `diff --json` has no patch and can shorten its list, and it still covers every commit, also those that the list leaves out), checks that your branch has not moved and that nothing is staged, refuses to overwrite your uncommitted or ignored files, and runs no hooks or filters from the commits. A `diff` in another worktree of the same yard can replace your review. If that happens, run `sandyard diff --yard hello` here again before landing. Once landed, the files are ordinary project files and run normally when you build or open the project. If you made new commits on your branch (`branch-moved`), start the yard again and exit, then run `sandyard diff` and `sandyard land` again. If you are on another branch, or your branch is gone, follow the message.

If you prefer to have the agent push to its own `agent/YARD/...` branch on GitHub and open a pull request instead of landing locally, switch pushing on with `sandyard push on` using a GitHub App on a repository with an active branch ruleset protecting the default branch. See [Pushing from a yard](pushing.md).

If you made new commits on your branch while the yard was stopped, the next start merges them into the yard's copy automatically. If your commits and the agent's work conflict, Sandyard refuses to start and keeps both sides; start with `sandyard run --resolve ...` to give the agent your commits as `yours/BRANCH` so it can merge them.

If you have changed to another branch or rewritten yours (`git commit --amend`, a rebase), and the agent has no work of its own, the next start makes a new copy. An old copy with ignored files or commits that no branch names is kept, and `sandyard undo` brings it back (see [Going back](going-back.md#old-copies-after-a-change-of-branch)). Files that you had admitted are not in the new copy, so admit them again.

## 8. Run a second yard

For this separate trial, choose two unused names with `sandyard ls`. Here they are `one` and `two`. Start the first in one terminal:

```sh
sandyard run --yard one --unattended --memory 1G -- sh -c 'sleep 300'
```

While it runs, start the second in another terminal in the same project. It has its own home folder, copy and sign-ins.

```sh
sandyard run --yard two --memory 1G -- sh -c 'echo hello from yard 2'
```

All yards together share one memory limit (half of your computer's memory, up to 12 GiB by default). Each yard is guaranteed a tenth of it, up to 768 MiB or its own limit if smaller. Ten such guarantees fit, even when ten builds would need [more memory than the yards share](settings.md#how-yards-share-the-memory). `--memory 1G` keeps these two small.

Once a project has more than one yard, name the yard with `--yard NAME` in later commands that work on one yard (`diff`, `result`, `land`, `allow`, `admit`, `log`, `exec`, `shell`, `attach`, `publish`, `unpublish`, `sync`, `checkpoint`, `undo`, `stop`, `model off`, `delete`). `sandyard deny` without `--yard` is for the whole project, also when it has several yards. `sandyard push on` and `sandyard push off` without `--yard` are for the whole project too.

## 9. Stop a running yard

Before the five minutes are up, stop the first yard and every process it started:

```sh
sandyard stop --yard one
```

You can also target a specific run by the run name printed at startup (`sandyard stop --run NAME`). Sandyard prints:

```text
The run has ended.
```

## 10. Remove a yard

To check what would be deleted and whether any unlanded work would stop deletion, run a dry run first:

```sh
sandyard delete --yard one --dry-run
```

If you want to discard both trial yards, delete them. This keeps the Claude yard `hello`.

```sh
sandyard delete --yard one
sandyard delete --yard two
```

Example output:

```text
Deleted the yard one, with 1 copy, no sign-in, the rules of the yard and everything else in the agent's home.
The log stays. To see it: sandyard log --yard one
```

`sandyard delete` refuses while a yard is running or while any copy holds commits or uncommitted files that have not been landed. It also refuses when commits that landed from the yard are in no branch and no tag of your project any more, for example after `git reset` or `git commit --amend`, or when Sandyard cannot tell. Files that Git ignores, such as a build folder, do not stop it and are deleted too: `sandyard delete --dry-run` says how many there are and which folders have the most. Even with clean copies, it refuses if the yard has checkpoints or Sandyard cannot count them. Pass `--force` only when you want to discard all copies and checkpoints in a stopped yard. A running yard is still refused. Sandyard keeps the logs in `~/.local/state/sandyard/logs/`.

For a short try, `sandyard run --rm` takes a new yard and deletes it at the end, but only when the command ended by itself and left nothing to lose (see [Commands](commands.md#sandyard-run)).
