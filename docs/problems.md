# Common problems

What to do when something fails inside a yard. For refusal codes printed by `sandyard` itself, see [When Sandyard refuses](refusals.md). If Sandyard cannot start your agent, refuses to start it without a sign-in, or refuses to land, look there for `setup-failed`, `sign-in-required`, `branch-moved` and `uncommitted-work`.

## A server is blocked

A yard starts with the servers its preset needs, together with the servers in your rules and in approved project settings, except those you have denied (denying a server that a preset requires refuses the start unless a key route serves it). A plain command with `--` has no preset servers. Every other server is blocked.

**How to find which server was blocked:**

- After an interactive run ends, Sandyard prints each blocked server and the `sandyard allow` command to allow it.
- During an unattended or non-terminal run, Sandyard prints those lines to stderr right away.
- At any time, run `sandyard log` (or `sandyard log --follow` to stream live events, or `sandyard log --run NAME`) from outside the yard.
- Inside the yard, `/run/sandyard/blocked` lists the same blocked servers and commands.

**How to allow it:**

```sh
sandyard allow registry.npmjs.org
```

Add `:PORT` for ports other than 443 (for example `sandyard allow example.com:8443`). Port 80 is always refused, and wildcards, IP addresses, or short names without a dot are refused. Add `--global` to allow the server for all yards that have no list of their own. A yard gets its own list with its first `sandyard allow NAME`; for such a yard, run `sandyard allow --yard YARD NAME`.

In an ordinary yard, the change takes effect at the next start. In a yard started with [`--live`](commands.md#sandyard-run), the server opens right away (within two seconds). To remove a server from every running yard of this project (with `--global`, of every project) and cut open connections at once, run `sandyard deny` with its name, for example `sandyard deny registry.npmjs.org`. It does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). Keep the list short: some servers host many sites, and data can leave through any server you allow (see [Limits](limits.md#4-data-can-leave-through-an-allowed-server)).

## npm install ends with E407

If `npm install` ends with `E407`, the program may be `npm` 9.2 from `apt` on Ubuntu 24.04 or Debian 13. That `npm` does not sign in at the yard's proxy, and no setting repairs it. Outside the yard, once, the owner of the computer runs:

```sh
sudo npm install -g npm@10
```

Then allow `registry.npmjs.org` if it is not on the list, and start again.

## A file is missing in the yard

A yard receives only what is committed on your current branch, with the [whole history](limits.md#4-data-can-leave-through-an-allowed-server) of that branch. Local changes, untracked files and ignored files stay in your project folder.

To copy one extra file into the yard, use `sandyard admit`. **The agent can read the file, send it to allowed servers and commit it even if Git ignores it.** Only admit a file you are happy to share, such as a harmless `sample.txt`. The yard must be stopped and the file must be absent from your last commit (`HEAD`). For edits to a tracked file, commit them first so the next start can bring them into the yard. Replace `hello` with the name from `sandyard ls`.

```sh
sandyard admit --yard hello sample.txt
```

- You admit one ordinary file at a time, up to 16 MiB. Folders, symbolic links, hard links, and files inside submodules or nested Git repositories are refused.
- `sandyard admit` refuses if the agent already created or changed a file with the same name in its copy.

## Sandyard cannot find a yard after you moved the project

If you move or rename a project folder, Sandyard can say `There is no yard for the project`. It identifies the project by its path and its Git folder. The old yard can still hold work you have not landed.

If Sandyard shows an `mv -T` command, move the project folder back to its original path. If something else is there, move that aside first. Then run `sandyard diff` in the restored folder to review the work. When the message names a worktree, the yard has only the copy of that worktree, so run `sandyard diff` there.

If Sandyard says only that the projects share a commit, it cannot tell whether this is the same project. This can happen after a move to another disk. If you recognize the old project, copy the files you need by hand from the yard folder it lists. **Do not run Git in that folder.**

## A build reached the memory limit of its yard

Check `sandyard log --yard NAME` for the limit the run had and why it ended. If the yard reached **its own memory limit**, try fewer build jobs at once, for example `cargo build -j 2`. For a TypeScript project, run the type checker and the build one after the other if the project allows it.

To see how much room there is, add `--dry-run` to your original `sandyard run` command before `--`. If the yard limit was 3 GiB and the shared limit is 7 GiB or more, try the same run with `--memory 6G` instead. The extra memory is available only while other yards leave it free.

If the log says that **all yards together** ran short, stagger the builds. Raising the limit of one yard gives the others no more room. See [How yards share the memory](settings.md#how-yards-share-the-memory).

## The report after `sandyard attach` says "No new commits."

Each worktree of a project has its own copy in the yard, and the report after `sandyard attach`, like `sandyard result`, counts the copy of the worktree in which you type the command, also when the run was started in another one (`result` still names that run), so run `sandyard diff` or `sandyard result` in the folder where the run was started.

## The report says Sandyard could not check other work, and `sandyard diff` refuses

Sandyard keeps a small record of the files that you admitted into a yard. If a record is damaged, the report after a run says `Cannot use the admission record` and gives its path. When the current record is damaged and there are no new commits, the report ends with this message even when the agent has changed nothing.

```text
No new commits. Sandyard could not check what other work remains.
```

Without the record, Sandyard cannot tell whether the agent has changed the files that you admitted. So it counts the yard as one with work, and `sandyard diff` refuses with the same message. Nothing is lost by this, and nothing is deleted: the agent's copy stays as it is, and `sandyard delete` refuses too, unless you give `--force`.

After `sandyard delete --force` has deleted the yard, the message describes what went with it. There is no record or copy there to repair.

If the yard still exists, run `sandyard diff` again. If it still refuses, look at the exact path in the message. A name starting with a dot identifies an earlier record. It keeps warnings about files that have since been replaced.

1. While the yard is stopped, check the admitted files in the copy if it still exists, including files that Git ignores. Save any edits in a private folder of your own outside the yard.
2. Restore the named record from a matching backup if you can. Otherwise move only the damaged record to your private folder and try `sandyard diff` again. Sandyard may no longer warn about admitted contents in commits. Check **every commit** before landing, including files that a later commit removes. Admitting today's file cannot bring back a warning about an earlier version.
3. For a damaged current record, if the copy still exists and Git still leaves a file untracked, ask the agent to move its file aside. Then you can admit your file again with `sandyard admit`. Keep tracked changes under Git.

## A command waits for another offline command

`diff`, `checkpoint`, `undo`, `delete`, `prune`, `result` and the end of a run look into a yard with a small offline yard of their own. Two of these run at the same time for all your yards, so that many commands at once do not fill your computer. The deletion after `sandyard run --rm` and the checks that `prune` makes can take long, so only one of these runs at a time, and one place stays free for the others. A command without a place waits, and says after a second:

```text
Sandyard is waiting for another offline command to finish; Ctrl-C ends this wait.
```

You need to do nothing. One command waits at most two minutes in all, and then goes on beside the others. Ctrl-C ends the command.

## A pipe in the agent's copy

A program that opens a pipe waits until another one opens its other end. Git waits like that too. So before Sandyard asks Git about a copy, it looks for pipes, sockets and devices at the places that Git opens. For every question that is everything in its folder `.git`. Before Git looks at the files of the agent, it is also every `.gitignore`, `.gitattributes`, `.gitmodules` and `.mailmap`, and the folder `.git` of every repository inside the copy. Sandyard then refuses with the path:

```text
In the agent's copy, ".git/packed-refs" is a pipe and no file, and Git could not go on there.
```

No Git makes such an entry, so look at what the agent did there. The message has the command that removes only this entry. `sandyard delete --force` deletes the yard with everything in it.

If Sandyard cannot see everything there, it refuses too: when folders lie more than 256 deep, when a folder can be entered and not listed, or when the `.git` of the copy is a link or a file. The message says what you can do.

Some pipes are not found: one that is made after the look, one behind a link, one in a folder that the file `.git` of another repository in the copy names, and one elsewhere that the settings of the copy name. With those a command waits until its time limit. That is one minute for `delete --force`, two minutes for the look at the end of a run, up to ten minutes for a start, and up to 15 minutes for the others. Ctrl-C ends the wait. A start without a terminal goes on without its command, and `sandyard stop` ends it. Two commands that wait like this take both places for offline commands, so those of your other yards [begin up to two minutes later](#a-command-waits-for-another-offline-command).

## Your branch moved while `sandyard land` ran

Do not move or change your branch while `sandyard land` runs. If you did, read what `land` said. It depends on when the change happened.

- **Before Git began.** For example, you took a commit away with `git reset`, or you made a new commit. `land` refuses with `branch-moved` and says `Nothing was changed in your project.` A commit that you took away stays away. Do what the message says.
- **You went to another branch, or to none, at the same commit.** Git can then put the commits there. `land` says where they are, `and not on your branch`, and gives the two commands that bring them to your branch.
- **While Git was writing files.** If `land` says `Git stopped in the middle.`, your branch is as you left it, but Git has already written or removed some files. Repair what Git reports, and run the `sandyard land` command that the message gives you. It says how to go on.
- **After Git landed the commits.** You may see `Git has landed the commits, and right after that the branch of your project was moved or changed.` If you took the commits away on purpose, stop here. Running `land` again can put them back. Otherwise, return to the branch named in the message and repeat the `sandyard land` command it gives you. If you saw `Landed` instead, the commits reached the branch that the message names. A switch or reset can still happen before you see that message. Check that branch with `git log BRANCH` to see what it has now.

Look at your branch with `git log` before you take anything back. `git log BRANCH` does not switch to that branch, so go to it first with `git switch BRANCH`. Only when it has a commit that you do not want, `git revert COMMIT` takes the changes of that commit out again. The commit itself stays in the history. If later commits changed the same lines, the revert stops with a conflict that you have to solve. If COMMIT is a merge, Git also needs to know which parent stays: `git revert -m 1 COMMIT` keeps the first one, which is the branch that was merged into.

## A tool that installs Git hooks

Hook installers such as `husky`, `pre-commit`, and `lefthook` fail inside a yard.

**Why they fail:** Sandyard mounts `.git/hooks`, `.git/config`, `.git/config.worktree`, `.git/info`, and `.git/commondir` read-only so an agent cannot plant hooks that run later.

- `husky` tries to run `git config core.hooksPath ...` and fails with `error: could not write config file /work/shop/.git/config: Device or resource busy`.
- `pre-commit install` and `lefthook install` try to write files into `.git/hooks/` and fail with `Read-only file system`.

**Ways around it:**

- **husky:** husky's installer skips `git config` when `HUSKY=0` is set:
  ```sh
  HUSKY=0 npm install
  ```
  You can also skip install scripts with `npm install --ignore-scripts`. To run a hook script manually, invoke it directly (for example `sh .husky/pre-commit`).
- **lefthook:** `LEFTHOOK=0` does not stop lefthook's npm postinstall script. The script runs `lefthook install` unless `CI` is set (and `LEFTHOOK` is not), and it ignores any failure so `npm install` still completes. You can ignore the message, or skip the install step with `CI=1 npm install`. To run checks without installing hooks, run `lefthook run pre-commit`.
- **pre-commit:** skip `pre-commit install` inside the yard and run the checks directly instead:
  ```sh
  pre-commit run --all-files
  ```
  `pre-commit run` clones the hook repositories in `.pre-commit-config.yaml` and installs their tool environments into `~/.cache/pre-commit`. Allow the servers your hooks need before starting — typically `github.com` plus the package registries for the hook languages (such as `pypi.org` and `files.pythonhosted.org` for Python hooks, or `registry.npmjs.org` for Node hooks). Remember that allowing `github.com` lets the agent send data there.

Keep the Git files locked; Sandyard does not offer an option to make `.git/hooks` or `.git/config` writable.

## Files with Git filters (Git LFS, git-crypt)

Git filters (`clean`, `smudge`, `process`) run external programs when Git reads or writes files. Because a hostile commit can configure a filter to run arbitrary code on your computer, Sandyard turns off all Git filters whenever it runs Git on your project folder.

- **Inside the yard:** for Git LFS, the copy contains only the text pointers to those files (Sandyard notes this when the yard starts). For `git-crypt`, the copy contains the raw encrypted bytes stored in Git.
- **At the start:** because Sandyard runs no Git LFS, a file with the Git LFS filter can be listed as changed although `git status` lists nothing, for example in a fresh clone. Such a file is marked `(Git LFS)` in the list. The mark says only that the file has the Git LFS filter, and nothing about whether or how it differs from your commit; look at it yourself when you are not sure.
- **When you land:** if the agent changes or deletes a file tracked by a filter, `sandyard land` refuses when the file in your folder is not the same as the raw bytes stored in Git, as with Git LFS and git-crypt, and names the file and filter. If the agent adds a new file that matches a filter, `sandyard land` writes the raw stored bytes and names the file. All other files land normally.

If that happens, ask the agent to commit the file as it was. Then run `sandyard diff` and `sandyard land` again. After that you can make the change here by hand if you want it. If tests need a single unfiltered data file that is not in `HEAD`, you can bring it in with `sandyard admit FILE` (up to 16 MiB).

After an interrupted landing, a tracked filtered file that neither the present commits nor that landing touch does not stop the next landing. If that landing did touch the file, or its commit cannot be read any more, `sandyard land` refuses and names the filter. Look at the file with `git --literal-pathspecs diff -- FILE` and your filter on. In Bash or Zsh, replace `FILE` with the whole name shown by `sandyard land`, including the quotes. Save it in the new folder beside the project that the answer names (`mkdir` stops if something is there by now). Put back the bytes that Git has with the filter switched off for that one command, including `required=false`. Then land. If it held your edit: put the saved file back. If it held what the interrupted landing wrote: remove the file and run `git --literal-pathspecs checkout -- FILE` so your Git writes it again with the filter. A plain `git checkout` after the stored bytes does not run the filter, because Git then thinks the file is unchanged.

## A backup program links the files of keys

A backup program that makes hard links instead of copies gives each file in `~/.local/share/sandyard/secrets/` a second link, and Sandyard then refuses that key with `unsafe-folder`, or every key, model key and App key where keys are stored without encryption, as on Ubuntu 24.04. `sandyard key revoke` and `sandyard key rm` of another key still work, as they take rights away. Leave that folder out of such a backup, and put a copy in the place of each file that the refusal names with the `cp -p` and `mv` command of its hint. A start with `--model-server` whose own server key has a second link refuses with `missing-protection` instead and gives the `sandyard model add` command: where keys are stored without encryption, that command then refuses with the hint.

## A server behind address translation, or with a private address

There are two separate cases:

- **The machine running Sandyard is behind NAT (address translation):** Sandyard inspects your computer's network interfaces so yards cannot connect back to your machine. Some cloud providers route a public IP address to a server via NAT without assigning that IP to the server's network interface. Add that public IP to `own_addresses` in `~/.config/sandyard/config.toml` so yards cannot reach your server through it:
  ```toml
  own_addresses = ["203.0.113.10"]
  ```
  Entries in the global file and a yard's rules file are combined.
- **The server you want the agent to reach has a private or local address:** Sandyard refuses connections to loopback (`127.0.0.0/8`, `::1`), private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local ranges (`169.254.0.0/16`, `fe80::/10`), Tailscale / shared address space (`100.64.0.0/10`), cloud metadata addresses (such as `169.254.169.254` and `fd00:ec2::254`), your computer's own addresses, and every directly connected network on your interfaces. If an allowed server name resolves to any of those addresses, even alongside a public address, the connection is refused (`address-refused`). Sandyard has no setting to allow private or local servers. If a public internet server is refused as part of a directly connected interface network, check the network size of the interface named in the error, then try again.

## Tools that ignore the proxy, and Gradle

A yard has no direct route to the internet. All allowed connections go through the local proxy given in `HTTPS_PROXY` and `HTTP_PROXY`. Most tools (`curl`, Git over HTTPS, `npm`, `cargo`, Python `urllib`/`requests`, Go, Claude Code, Codex) use those variables, and `nono` sets `NODE_USE_ENV_PROXY=1` (which Sandyard passes through) for Node's `fetch` and `https`.

For tools that ignore those variables by default:

- **Python `aiohttp`:** pass `trust_env=True` when creating a `ClientSession`.
- **Hugo:** fetches remote pages only with `HUGO_SECURITY_HTTP_PROXYFROMENVIRONMENT=true`.
- **Git over SSH:** switch the remote URL to HTTPS instead, because Git over SSH ignores `HTTPS_PROXY` and port 22 is closed by default. When pushing is switched on with `sandyard push on`, Sandyard routes the repository's HTTPS URL through `git.sandyard.internal` and keeps `github.com:22` and `ssh.github.com` closed.

A program that starts others without `HTTPS_PROXY` cannot reach any server (`Could not resolve host`).

**Maven needs two settings.** Java does not read `HTTPS_PROXY`, so write the proxy in it, with its user name and password, into the `<proxies>` of a `settings.xml` in the yard, new for each run. And start Maven with `-Dmaven.resolver.transport=wagon`; without it, its downloads end with `failed to respond`.

**Java programs look for the home in `/etc/passwd`.** Start them with `-Duser.home=$HOME`.

**Gradle does not work in a yard.** Even with `GRADLE_USER_HOME=/home/yard/.gradle` (needed because Java reads `user.home` from `/etc/passwd`) and `--no-daemon`, Gradle fails before starting any task (`Could not determine a usable wildcard IP for this machine` / `Operation not permitted` in `NetworkInterface.getNetworkInterfaces()`). Its file-lock communicator opens UDP and netlink sockets that a yard blocks.

## A package that needs a local socket

Except on Arch `x86_64` with a tried standard kernel (7.1, 7.2 or 7.3) — and on an Omarchy whose `/etc/os-release` says `ID=arch` on one of those kernels (Omarchy itself was not tried) — a program in a yard cannot make a local Unix socket, so it does not reach the services of your computer through one, also not when a folder that you show it (`tool_dirs`, `--read-only`) holds their socket. On Arch `x86_64` with those kernels, programs in an ordinary or `--live` yard (but not in one with OMP, which always keeps the strict filter) can use Unix sockets among themselves while still reaching no socket outside, and the yard's agent guide omits the socket workarounds below; see [Sockets on Arch](limits.md#sockets-on-arch). Run `sandyard check` to see whether socket files work in yards on your computer (`sandyard run --dry-run` previews it for an agent or command before a start, and `sandyard prove` tests both an outside socket in a shown folder and a socket inside the yard). Everywhere else, a program that has to make or use a named Unix socket (a socket that is a file on disk) does not work, also when installed with `pixi`, and there is no setting to allow it.

Where the strict socket filter holds, these do **not** work in an ordinary yard:

- the `tsx` command
- `multiprocessing.Pool` and `ProcessPoolExecutor` of Python 3.14, unless the program chooses how to start the workers
- `tmux`
- PostgreSQL (over a local Unix socket)

If a tool uses a socket to start workers or talk to a background process, try running it in a single process. For example, Codex runs with `--no-daemon`.

### Settings for individual tools

**Tried in a yard on Ubuntu 24.04** (kernel `7.0.0-1027-azure`, `x86_64`, Python `3.14.11`, Node `24.24.0`). Every failing case below worked outside the yard and failed inside; every setting listed as working ran in both places. Other Linux releases, older Python versions, and everything labelled **not tried** below were not tried for this table. On Python 3.14, a tool can hit the same error as [a process pool](#process-pools-in-python-314) even when you never start a pool yourself.

| Tool (version tried) | Without the setting in a yard | Setting that worked in a yard | Remaining limits and what was not tried |
| --- | --- | --- | --- |
| Black 26.12.0 (Python 3.14.11; `--diff` also seen with Python 3.13) | `black --check .` on multiple files fails (`PermissionError: [Errno 13] Permission denied`). | `black --workers 1 --check .` (check only), `black --workers 1 .` (formats in place), or `BLACK_NUM_WORKERS=1` (on the command or with `-e BLACK_NUM_WORKERS=1`). | `--diff` on multiple files still fails even with `--workers 1` or `BLACK_NUM_WORKERS=1`, also on Python 3.13 (`Cannot start multiprocessing manager for --diff: [Errno 13] Permission denied`; Black's `TMPDIR` hint does not help). Single-file `black --diff FILE.py` worked. |
| autoflake 2.4.0 (Python 3.14.11) | `--jobs` defaults to `0`, so plain recursive runs (`autoflake --check -r .`), `--jobs 0`, and multi-file runs (`autoflake --check a.py b.py`) fail (`PermissionError: [Errno 13] Permission denied`). | Pass `--jobs 1` for recursive and multi-file runs. | Other Python versions were not tried. |
| isort 9.0.2 (Python 3.14.11) | `--jobs 1`, `--jobs 2`, and bare `--jobs` start a pool and fail (`PermissionError: [Errno 13] Permission denied`). | Omit `--jobs` or pass `--jobs 0`. | Do not pass `--jobs 1`, `--jobs 2`, or bare `--jobs`. |
| Django 6.1.4 (Python 3.14.11) | `manage.py test --parallel` and `--parallel=2` fail (`PermissionError: [Errno 13] Permission denied`) in a suite with two `TestCase` classes (4 tests) that starts a worker pool. | Omit `--parallel`, pass `--parallel=1`, or set `DJANGO_TEST_PROCESSES=1` (on the command or with `-e DJANGO_TEST_PROCESSES=1`) for bare `--parallel`. | `DJANGO_TEST_PROCESSES=1` works only with `--parallel` without a number; `--parallel=2` still fails with `PermissionError`. A smaller suite with one test class need not start a pool. |
| Nx 24.2.1 (Node 24.24.0) | In a plain shell (without agent variables), `nx run` fails on daemon and plugin worker sockets, and `NX_DAEMON=false` alone (inline or `-e NX_DAEMON=false`) still fails because Nx runs built-in plugins in worker processes over Unix sockets. | In a plain shell, `NX_DAEMON=false` together with `NX_ISOLATE_PLUGINS=false` (on the command or with `-e NX_DAEMON=false -e NX_ISOLATE_PLUGINS=false`) worked in a minimal workspace (`nx.json` `{}`, one package with one script). With only `CLAUDECODE=1` or `CODEX_THREAD_ID=t1` set by hand (no real Claude Code or Codex session), Nx caught the refused plugin worker socket, warned `"Running plugins in the main process instead"`, and ran `nx run` by itself without extra settings (both by default and with `NX_DAEMON=false`). | Running plugins in the main Nx process (`NX_ISOLATE_PLUGINS=false` or Nx's own fallback) shares plugin state, memory, and errors with the main process; leave that choice to the project. Real Claude Code or Codex sessions, other agents' variables, third-party Nx plugins, and other Nx commands were **not tried** and can still need sockets. |
| mypy 2.5.0 (Python 3.14.11) | `dmypy run` fails (`Timed out waiting for daemon to start`). | Run plain `mypy`. | — |
| tmux 3.4 | `tmux new-session -d -s s1trial "sleep 5"` with a fresh `TMUX_TMPDIR` (no `-S`), and with `-S` pointing to a socket inside the yard, both fail (`Permission denied`; both created a new session outside). | None. | No known workaround while named Unix sockets are blocked. |
| MariaDB 10.11.14 (`--no-defaults`) | Starting `mariadbd` with a Unix socket path aborts (`Can't start server : UNIX Socket : Permission denied`), even with TCP (`--bind-address=127.0.0.1`) enabled. | Pass `--socket=` (empty string) to skip creating the Unix socket and connect over loopback TCP (`mariadb --no-defaults --protocol=tcp -h 127.0.0.1 -P PORT`). | MariaDB with a project configuration file was **not tried**. MySQL was not tried (this result is for MariaDB alone). |
| Java (`jcmd`, Mockito 4.11.0 and 5) | Nothing can attach to a running Java: `jcmd` does not work (`Unable to open socket file /tmp/.java_pid...`), and Mockito fails (`Could not self-attach to current VM using external process`). | Pass `-javaagent:` from the start with `mockito-core` (Mockito 5) or `byte-buddy-agent` (Mockito 4); with Maven, `-DargLine="-javaagent:FILE"`. | `jcmd` has no workaround while named Unix sockets are blocked. Mockito 4.11.0's own `mockito-core` file is no agent and fails. |

You can set `BLACK_NUM_WORKERS=1`, `DJANGO_TEST_PROCESSES=1`, `NX_DAEMON=false`, `NX_ISOLATE_PLUGINS=false`, or `PGHOST=127.0.0.1` directly on a command inside the yard, or the owner can pass only what is needed at start with [`-e NAME=VALUE`](commands.md#sandyard-run):

```sh
sandyard run -e BLACK_NUM_WORKERS=1 -- black --check .
```

Sandyard sets none of these options by default. Give `-e NAME=VALUE` before `--`. Sandyard refuses `NODE_OPTIONS` and `PYTHONPATH`.

### PostgreSQL without a local socket

Tried in a yard with **PostgreSQL 19.0** on Ubuntu 24.04 (other versions and systems were not tried). Without the setting, `postgres -D FOLDER` fails with `could not create Unix socket for address "...": Permission denied` and `FATAL: could not create any Unix-domain sockets` (outside the yard, the same server answered over a Unix socket in `/tmp` on a free port, including `psql` without `-h`).

Ubuntu's server package keeps `postgres` and `initdb` in a versioned folder. For PostgreSQL 16 on Ubuntu 24.04, run `export PATH="/usr/lib/postgresql/16/bin:$PATH"` inside the yard first. For another version, use its number under `/usr/lib/postgresql/`.

For a disposable cluster with loopback TCP access (for example initialized with `initdb -D FOLDER --auth=trust`, or with matching `host` lines in `pg_hba.conf`), disable the server's Unix socket, listen on the yard's own loopback address, and run the client concurrently in the same yard while the server is running:

```sh
# In the yard: start the server in the background (or another terminal)
postgres -D FOLDER -k '' -h 127.0.0.1 &
# While it is running in the same yard:
psql -h 127.0.0.1 -d postgres
```

Without a host, `psql` looks for a socket file and fails. Setting `PGHOST=127.0.0.1` (on the command or at start with `-e PGHOST=127.0.0.1`) also worked with `psql -d postgres`. This changes the client's default host only; the server still needs `-k '' -h 127.0.0.1`.

### TypeScript without the `tsx` command

Where socket files are blocked, `npx tsx script.ts` stops with an error like this one (the numbers differ):

```
Error: listen EACCES: permission denied /home/yard/.tmp/tsx-1001/23.pipe
```

Load `tsx` from Node instead. The project needs `tsx`. With one file and no `tsconfig.json`, the `tsx` command worked outside the yard and failed inside; loading it from Node worked in both places. On Ubuntu 24.04 with Node `24.24.0` and `tsx 4.23.16`, `node --import tsx` also worked inside a yard for multiple files with `tsconfig.json` `paths` (other systems and Node versions were not tried for multi-file `tsx` in a yard).

```sh
node --import tsx script.ts
```

Compiling a single file with `tsc` or `esbuild` also worked in both places (use a fresh output folder such as `out-tmp` so you do not overwrite existing build output). Node alone can run some files:

```sh
# tsc (needs typescript and @types/node in the project)
npx tsc --types node --outDir out-tmp script.ts && node out-tmp/script.js

# esbuild (comes with tsx; does not check types)
npx esbuild script.ts --outfile=out-tmp/script.mjs && node out-tmp/script.mjs

# Node alone (22.18 or later)
node script.ts
```

**Node alone** ran a single file with removable types in yards on Node 22.23.5, 24.24.0 and 26.15.1. It fails on syntax that it would have to rewrite, such as `enum`, with `ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX`. The tested upstream builds of Node 22 and 24 ran it with `--experimental-transform-types`. Node 26 has no such option. The Node that comes with Ubuntu 24.04 and 26.04 stops on a TypeScript file with a `SyntaxError`, so use one of the other ways there.

We tried projects with several files or a `tsconfig.json` using `tsc` or `esbuild` **only outside a yard** (not tried in a yard). Those commands need some care:

- **A project with a `tsconfig.json`:** run `tsc` without a file name, then start the program from the `outDir` of that file, for example `npx tsc && node dist/main.js` where `rootDir` is `src` and `outDir` is `dist`. With a file name, TypeScript 7.1.2 stops with `TS5112`.
- **Several files with `esbuild`:** add `--bundle --platform=node`, or the program does not find the imported files: `npx esbuild main.ts --bundle --platform=node --outfile=out-tmp/main.cjs && node out-tmp/main.cjs`. Keep the ending `.cjs`: with `.js`, the program failed in a project with `"type": "module"`.
- **Several files with `tsc` and no `tsconfig.json`:** write each import with `.js`, as in `./lib/total.js`. If your imports end in `.ts`, add `--rewriteRelativeImportExtensions`. With imports that have no ending, the program from the `tsc` command above did not find the files.

### Process pools in Python 3.14

Python 3.14 starts the workers of a pool through a helper process that listens on a socket file. Where socket files are blocked, `multiprocessing.Pool` and `concurrent.futures.ProcessPoolExecutor` stop with `PermissionError: [Errno 13] Permission denied`; the traceback passes through `forkserver.py` and ends in `_socket.socket.__init__`. Tell Python to start the workers in another way, once, before the first pool:

```python
import multiprocessing

if __name__ == "__main__":
    multiprocessing.set_start_method("spawn")
    with multiprocessing.Pool() as pool:
        ...
```

Both pools worked with the default settings outside the yard. With `set_start_method("spawn")` both worked inside and outside. Do not commit a yard-only `set_start_method("spawn")` change to the project without telling the owner. We did not try `multiprocessing.get_context("spawn")` in a yard. `"fork"` in place of `"spawn"` also works (Linux used it before Python 3.14), but it is not safe in a program that has threads.

If you do not need worker processes, a plain loop or `concurrent.futures.ThreadPoolExecutor` works too. Threads do not make a calculation in pure Python faster.

Python 3.12, which comes with Ubuntu 24.04, starts workers with `fork`, so its pool works without a change.

### Versions tried with TypeScript and Python

- In yards on Arch, Ubuntu 24.04 and Ubuntu 26.04: one TypeScript file without a `tsconfig.json`, and the Python pools. Node 18.19.1, 22.22.1, 22.23.5, 24.24.0 and 26.15.1, `tsx` 4.23.16, TypeScript 7.1.2, `esbuild` 0.28.2, and Python 3.12.3, 3.14.4, 3.14.10 and 3.14.11.
- In a yard on Ubuntu 24.04 (`7.0.0-1027-azure`): PostgreSQL 19.0, Black 26.12.0, autoflake 2.4.0, isort 9.0.2, Django 6.1.4, Nx 24.2.1, mypy 2.5.0, tmux 3.4, MariaDB 10.11.14 (`--no-defaults`), and multi-file `node --import tsx` (`tsx` 4.23.16, Node 24.24.0, `tsconfig.json` `paths`), with Python 3.14.11 (Black `--diff` also seen with Python 3.13).
- Only outside a yard, on Ubuntu 26.04: `tsc` and `esbuild` with `tsconfig.json` or several files (Node 22.22.1, 22.23.5, 24.24.0 and 26.15.1, with the same `tsx`, TypeScript and `esbuild`).
