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

In an ordinary yard, the change takes effect at the next start. In a yard started with `--live`, the server opens right away (within two seconds). To remove a server from every running yard of this project (with `--global`, of every project) and cut open connections at once, run `sandyard deny` with its name, for example `sandyard deny registry.npmjs.org`. It does not close key routes or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). Keep the list short: some servers host many sites, and data can leave through any server you allow (see [Limits](limits.md#4-data-can-leave-through-an-allowed-server)).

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

If Sandyard shows an `mv -T` command, move the project folder back to its original path. If something else is there, move that aside first. Then run `sandyard diff` in the restored folder to review the work.

If Sandyard says only that the projects share a commit, it cannot tell whether this is the same project. This can happen after a move to another disk. If you recognize the old project, copy the files you need by hand from the yard folder it lists. **Do not run Git in that folder.**

## A build reached the memory limit of its yard

Check `sandyard log --yard NAME` for the limit the run had and why it ended. If the yard reached **its own memory limit**, try fewer build jobs at once, for example `cargo build -j 2`. For a TypeScript project, run the type checker and the build one after the other if the project allows it.

To see how much room there is, add `--dry-run` to your original `sandyard run` command before `--`. If the yard limit was 3 GiB and the shared limit allows 6 GiB, try the same run with `--memory 6G` instead. The extra memory is available only while other yards leave it free.

If the log says that **all yards together** ran short, stagger the builds. Raising the limit of one yard gives the others no more room. See [How yards share the memory](settings.md#how-yards-share-the-memory).

## The report after `sandyard attach` says "No new commits."

Each worktree of a project has its own copy in the yard, and the report after `sandyard attach`, like `sandyard result`, counts the copy of the worktree in which you type the command, also when the run was started in another one (`result` still names that run), so run `sandyard diff` or `sandyard result` in the folder where the run was started.

## The report speaks of other work, but `sandyard diff` refuses

Sandyard keeps a small record of the files that you admitted into a yard. If this record is damaged, the report after a run says `Cannot use the admission record` and gives its path. If there are no new commits, the report then ends like this, even when the agent has changed nothing:

```text
No new commits. Other work stays in the yard, and `sandyard diff` says what it is.
```

Without the record, Sandyard cannot tell whether the agent has changed the files that you admitted. So it counts the yard as one with work, and `sandyard diff` refuses with the same message. Nothing is lost by this, and nothing is deleted: the agent's copy stays as it is, and `sandyard delete` refuses too, unless you give `--force`.

First run `sandyard diff` again. If it still refuses, the message names the record and the agent's copy. Then do this, in this order:

1. Look at the files that you admitted in the agent's copy, also at those that Git ignores. Save what you want to keep in a folder of your own.
2. Delete the record. `sandyard diff` then works again. But until you admit those files again, it no longer warns when commits contain files that you admitted earlier, or copies of them. Such files are often secrets, and what you land stays in your history. So look for them in each commit that `sandyard diff` shows before you run `sandyard land`, also for one that a later commit removes.
3. Ask the agent to rename or delete these files in its copy.
4. Admit your files again with `sandyard admit`.

## A command waits for another offline command

`diff`, `checkpoint`, `undo`, `delete`, `prune`, `result` and the end of a run look into a yard with a small offline yard of their own. Two of these run at the same time for all your yards, so that many commands at once do not fill your computer. The deletion after `sandyard run --rm` and the looks of `prune` can take long, so only one of these runs at a time, and one place stays free for the others. A command without a place waits, and says after a second:

```text
Sandyard is waiting for another offline command to finish; Ctrl-C ends this wait.
```

You need to do nothing. One command waits at most two minutes in all, and then goes on beside the others. Ctrl-C ends the command.

## Your branch moved while `sandyard land` ran

Do not move or change your branch while `sandyard land` runs: a commit that you take away in these moments, for example with `git reset`, can come back with the landing, and `git log` then shows it again below the landed commits. Nothing is lost by this. `git revert COMMIT` takes the changes of that commit out again; the commit itself stays in the history. If later commits changed the same lines, the revert stops with a conflict that you have to solve. If COMMIT is a merge, Git also needs to know which parent stays: `git revert -m 1 COMMIT` keeps the first one, which is the branch that was merged into.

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
- **When you land:** if the agent changes or deletes a file tracked by a filter, `sandyard land` refuses when the file in your folder is not the same as the raw bytes stored in Git, as with Git LFS and git-crypt, and names the file and filter. If the agent adds a new file that matches a filter, `sandyard land` writes the raw stored bytes and names the file. All other files land normally.

If that happens, ask the agent to commit the file as it was. Then run `sandyard diff` and `sandyard land` again. After that you can make the change here by hand if you want it. If tests need a single unfiltered data file that is not in `HEAD`, you can bring it in with `sandyard admit FILE` (up to 16 MiB).

After an interrupted landing, a tracked filtered file that neither the present commits nor that landing touch does not stop the next landing. If that landing did touch the file, or its commit cannot be read any more, `sandyard land` refuses and names the filter. Look at the file with `git diff -- FILE` and your filter on. Save it in the new folder beside the project that the answer names (`mkdir` stops if something is there by now). Put back the bytes that Git has with the filter switched off for that one command, including `required=false`. Then land. If it held your edit: put the saved file back. If it held what the interrupted landing wrote: remove the file and run `git checkout -- FILE` so your Git writes it again with the filter. A plain `git checkout` after the stored bytes does not run the filter, because Git then thinks the file is unchanged.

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
- **Git over SSH:** switch the remote URL to HTTPS instead, because Git over SSH ignores `HTTPS_PROXY` and port 22 is closed by default. When pushing is switched on with `sandyard push on`, Sandyard routes the repository's HTTPS URL through `git.sandyard.internal` and keeps `github.com:22` and `ssh.github.com` closed.

**Maven needs two settings.** Java does not read `HTTPS_PROXY`, so write the proxy in it, with its user name and password, into the `<proxies>` of a `settings.xml` in the yard, new for each run. And start Maven with `-Dmaven.resolver.transport=wagon`; without it, its downloads end with `failed to respond`.

**Gradle does not work in a yard.** Even with `GRADLE_USER_HOME=/home/yard/.gradle` (needed because Java reads `user.home` from `/etc/passwd`) and `--no-daemon`, Gradle fails before starting any task (`Could not determine a usable wildcard IP for this machine` / `Operation not permitted` in `NetworkInterface.getNetworkInterfaces()`). Its file-lock communicator opens UDP and netlink sockets that a yard blocks.

## A package that needs a local socket

A program in a yard cannot make a local Unix socket, so it does not reach the services of your computer through one, also not when a folder that you show it (`tool_dirs`, `--read-only`) holds their socket. A program that has to make or use a named Unix socket (a socket that is a file on disk) does not work, also when installed with `pixi`. There is no setting to allow it.

These do **not** work in an ordinary yard:

- the `tsx` command
- `multiprocessing.Pool` and `ProcessPoolExecutor` of Python 3.14, unless the program chooses how to start the workers
- `tmux`
- PostgreSQL (over a local Unix socket)

For PostgreSQL, `tsx` and Python there are other ways to do the same work, below. For other tools, use a single-process or non-daemon mode where there is one (for example, Codex runs with `--no-daemon`). Otherwise, run them outside the yard.

### PostgreSQL without a local socket

PostgreSQL stops in a yard with `could not create any Unix-domain sockets`. Tell it to make none and to listen on the loopback address, which each yard has for itself:

```sh
postgres -D FOLDER -k '' -h 127.0.0.1
psql -h 127.0.0.1 -d postgres
```

### TypeScript without the `tsx` command

In a yard, `npx tsx script.ts` stops with an error like this one (the numbers differ):

```
Error: listen EACCES: permission denied /home/yard/.tmp/tsx-1001/23.pipe
```

Run `tsx` inside Node instead, without the `tsx` command. This worked in every case that we tried, also with several files that import each other and with a `tsconfig.json`. The project needs `tsx`.

```sh
node --import tsx script.ts
```

Other ways for a single file:

```sh
# tsc (needs typescript and @types/node in the project)
npx tsc --types node --outDir out script.ts && node out/script.js

# esbuild (comes with tsx; does not check types)
npx esbuild script.ts --outfile=out/script.mjs && node out/script.mjs

# Node alone (22.18 or later)
node script.ts
```

- **A project with a `tsconfig.json`:** run `tsc` without a file name, then start the program from the `outDir` of that file, for example `npx tsc && node dist/main.js` where `rootDir` is `src` and `outDir` is `dist`. With a file name, TypeScript 7.1.2 stops with `TS5112`.
- **Several files with `esbuild`:** add `--bundle --platform=node`, or the program does not find the imported files: `npx esbuild main.ts --bundle --platform=node --outfile=out/main.cjs && node out/main.cjs`. Keep the ending `.cjs`: with `.js`, the program failed in a project with `"type": "module"`.
- **Several files with `tsc` and no `tsconfig.json`:** write each import with `.js`, as in `./lib/total.js`. If your imports end in `.ts`, add `--rewriteRelativeImportExtensions`. With imports that have no ending, the program from the `tsc` command above did not find the files.
- **Node alone** only removes the types. It fails on syntax that it would have to rewrite, such as `enum`, with `ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX`. Node 22 and 24 run such a script with `--experimental-transform-types`; Node 26 has no such option. The Node that comes with Ubuntu 24.04 and 26.04 stops on a TypeScript file with a `SyntaxError`, so use one of the other ways there.

### Process pools in Python 3.14

Python 3.14 starts the workers of a pool through a helper process that listens on a socket file. In a yard, `multiprocessing.Pool` and `concurrent.futures.ProcessPoolExecutor` stop with `PermissionError: [Errno 13] Permission denied`, and the traceback ends in `forkserver.py`. Tell Python to start the workers in another way, once, before the first pool:

```python
import multiprocessing

if __name__ == "__main__":
    multiprocessing.set_start_method("spawn")
    with multiprocessing.Pool() as pool:
        ...
```

The same line works for `ProcessPoolExecutor`. `"fork"` in place of `"spawn"` also works (Linux used it before Python 3.14), but it is not safe in a program that has threads.

If you do not need worker processes, a plain loop or `concurrent.futures.ThreadPoolExecutor` works too. Threads do not make a calculation in pure Python faster.

Python 3.12, which comes with Ubuntu 24.04, starts workers with `fork`, so its pool works without a change.

What was tried where:

- In yards on Arch, Ubuntu 24.04 and Ubuntu 26.04: one TypeScript file without a `tsconfig.json`, and the Python pools. Node 18.19.1, 22.22.1, 22.23.5, 24.24.0 and 26.15.1, `tsx` 4.23.16, TypeScript 7.1.2, `esbuild` 0.28.2, and Python 3.12.3, 3.14.4, 3.14.10 and 3.14.11.
- Only outside a yard, on Ubuntu 26.04: the `tsconfig.json` and the several files. Node 22.22.1, 22.23.5, 24.24.0 and 26.15.1, with the same `tsx`, TypeScript and `esbuild`.
