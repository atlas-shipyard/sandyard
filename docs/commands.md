# Commands

This page lists every command of `sandyard` and what each one does.

`sandyard` and all of its commands except `help` take `-h, --help` to print help, and the top level also takes `-V, --version` to print the version.

| Command | What it does |
| --- | --- |
| `run` | Run an agent, or any command, in a yard |
| `check` | Check every protection that a yard needs on this computer |
| `allow` | Let a yard reach one more server, from its next start, or at once in a yard that runs with `--live` |
| `deny` | Take a server away from every running yard of the project, and from its rules |
| `admit` | Let the agent have one file that is not committed |
| `diff` | Show what the agent has committed, with the risks first |
| `land` | Add exactly the commits that `sandyard diff` has shown to your branch |
| `stop` | End a run, with everything that it has started |
| `log` | Show what a run was allowed to do, and what was blocked |
| `ls` | List every yard on this computer, with what it does and what it holds |
| `exec` | Run one command in a running yard, with the same walls and limits as the agent |
| `shell` | Open a shell in a running yard, with the same walls and limits as the agent |
| `attach` | Come back to the terminal of a run that goes on without you |
| `publish` | Open a server of a running yard on this computer's own loopback address |
| `unpublish` | Close a published port again, and cut its open connections |
| `checkpoint` | Save the copy of a stopped yard, so that `sandyard undo` can bring it back |
| `undo` | Bring the newest checkpoint of a stopped yard back, exactly |
| `push` | Let the agent push its own branches to GitHub, or not |
| `key` | Keep keys outside every yard, each bound to one service |
| `delete` | Delete a yard, with its copies and its sign-ins. The logs stay |
| `setup` | Ubuntu only: install the small rule and the helper that build the walls. Asks for your password |
| `help` | Print this message or the help of the given subcommand(s) |

## sandyard run

Run an agent, or any command, in a yard. The agent is `claude`, `codex`, `grok` or `omp`; without an agent, give a command after `--`.

When a run is attached to a terminal, press `Ctrl-\ d` (or the keys given to `--detach-keys`) to leave the terminal while the run goes on; press the first key twice to send it once to the program inside. Come back later with `sandyard attach`. If another terminal takes the session over while `sandyard run` is still open, `sandyard run` tells you and exits with `1` so a waiting script does not treat the takeover as the command finishing with `0`, while the run goes on.

```sh
sandyard run claude
sandyard run -- npm test
```

| Option | What it does |
| --- | --- |
| `AGENT` | The agent. Without it, give a command after `--` (possible values: `claude`, `codex`, `grok`, `omp`) |
| `COMMAND...` | The command to run in the yard, or more words for the agent |
| `--unattended` | Let the run go on when the terminal or the connection closes |
| `--memory <MEMORY>` | The most memory for this run, for example `3G` or `512MiB` |
| `--max-processes <MAX_PROCESSES>` | The most processes and threads for this run |
| `--cpus <CPUS>` | The most processors for this run, for example `1.5` |
| `--time-limit <TIME_LIMIT>` | The run ends after this time, for example `12h`, `30m` or `45s` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--resolve` | Start the agent also when your new commits do not fit its work. It gets them as a branch `yours/BRANCH`, so that you can ask it to merge them |
| `--live` | Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then decides about names |
| `--read-only <FOLDER>` | Show this folder in the yard, and let nothing in it change. Can be given again |
| `-e <NAME=VALUE>` | Give the agent one more variable, with its value written out. Can be given again |
| `--detach-keys <KEYS>` | The keys that leave the terminal of this run and let it go on, instead of `Ctrl-\ d` |

With `--live`, `sandyard allow` can open a new server while this yard runs, within two seconds. Because `nono`'s own server list is fixed at start, `--live` leaves name checking to Sandyard's filter alone; all file, process, socket, and resource walls stay on. `sandyard deny` still removes a server from any running yard, with or without `--live`.

With `--read-only FOLDER`, the yard also shows a folder of yours, for reading only, for example the code of another project. The agent finds it at `/var/ro/NAME`, where `NAME` comes from the last name of the folder, and the start message lists each folder with its place. Nothing in it can be changed from the yard, and a link in it that leads out of it reaches only what the yard can reach anyway. The agent reads everything in the folder, also files with secrets such as a `.env`, so look at what it holds before you give it.

Some folders are refused, under every name, also through a link, `..` or a bind mount: your home, and a folder that holds it; the places in it where keys, sign-ins and settings lie, such as `~/.ssh`, `~/.aws`, `~/.config` or `~/.gnupg`; folders of the system such as `/run`, `/tmp`, `/etc` or `/var`; Sandyard's own folders; and this project with all its worktrees, each folder in them and each folder above them, because files that you have not committed stay out of a yard. A folder is also refused when it is a mount or has one inside, lies behind a link, or when others can write to it or to a folder above it.

Three limits: a second name (a hard link) of a file of yours inside the folder is read like any file there, and a filesystem that you mount inside the folder while the yard runs can appear in the yard, still for reading only. The third is about a FUSE file system that shows files of yours a second time, such as one made with `bindfs`: a folder below it is not recognized as the place behind it, so a folder of keys shown this way can be given to a yard. Such a mount is your own, made outside Sandyard, and its folders and files have a device and numbers of their own, by which Sandyard cannot tell that they are the same ones. A folder that is such a mount itself, or has one inside, is refused as every mount is.

With `-e NAME=VALUE`, the agent gets one more variable, and the start message writes it out with its value in the line `Given with -e:`, right below the line `Variables inside:`, where its name stands with the others. Nothing else changes: the variables that the yard sets itself keep their values, and the variables of your own environment are still not there. So `-e NAME` without a value is refused, also when your environment has `NAME`; give the value, as in `-e RUST_LOG=debug`. Up to 32 variables, each name up to 128 letters, digits and `_`, and each value up to 4096 bytes without a control character. A name that is given twice is refused. The value is part of the command line of Bubblewrap, which other programs of this computer can read, so `-e` is for plain settings and never for a secret.

Some variables are refused, each with a message that names it and says why, and never shows the value. A name is compared without regard to case.

- The ones that change how programs are loaded and started, because they can put code into every program or change name lookup: `LD_*`, `DYLD_*`, `MALLOC_*`, `GLIBC_TUNABLES`, `GCONV_PATH`, `GTK_MODULES`, `GIO_MODULE_DIR`, `QT_PLUGIN_PATH` and the like.
- The ones that change how a shell starts, because they run a command: `BASH_*`, `ENV`, `PROMPT_COMMAND`, `PS0` to `PS4`, `ZDOTDIR` and the like.
- The ones that name or change a program that other programs start: `EDITOR`, `PAGER`, `VIMINIT`, `RSYNC_RSH`, `GH_EDITOR`, and all that begin with `GIT_`, `SSH_`, `GPG_` or `LESS`.
- The ones that change how an interpreter, a runtime or a build tool loads code: `NODE_OPTIONS`, `NODE_COMPILE_CACHE`, `PYTHONPATH`, `PERL*`, `RUBY*`, `LUA_*`, `JAVA_TOOL_OPTIONS`, `DOTNET_STARTUP_HOOKS`, `CORECLR_*`, `ERL_FLAGS`, `R_PROFILE`, `NPM_CONFIG_*`, `CARGO_*`, `RUSTFLAGS`, `PIXI_*`, `CONDA_*`, `CONDARC`, `RATTLER_*`, `ANACONDA_*` and the like. `RUST_LOG`, `NODE_ENV`, `PYTHONUNBUFFERED`, `CC`, `CFLAGS`, `LDFLAGS` and `GOCACHE` pass.
- The ones about the proxy, the certificates and the encryption of the yard, because they change where traffic goes or whom the yard trusts.
- The ones that point a program at a server, a socket or sign-ins that the yard does not give it: `GH_HOST`, `GH_CONFIG_DIR`, `GNUPGHOME`, `NETRC`, `PGPASSFILE`, `GOAUTH`, `KUBECONFIG`, `DOCKER_HOST`, `DOCKER_CONFIG`, `DBUS_*`, `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`.
- The settings of the agents that Sandyard manages, because they set the sign-in, the server, telemetry and updates: `ANTHROPIC*`, `CLAUDE*`, `CODEX*`, `OPENAI*`, `GROK*`, `XAI_*`, `OMP_*`, `PI_*`, `OTEL_*`, provider addresses such as `OLLAMA_HOST` and `LM_STUDIO_BASE_URL`, `AZURE_OPENAI_*`, `GOOGLE_GEMINI_*`, `GOOGLE_GENAI_*`, `XDG_*` and the like.
- The ones that Sandyard or nono set themselves, so that the yard's own values stay: `PATH`, `HOME`, `USER`, `TERM`, `TMPDIR`, `PIXI_HOME`, `PIXI_CACHE_DIR` and the others that `Variables inside` names, and everything that begins with `SANDYARD_` or `NONO_`.
- The ones whose name says that they hold a key, a token or a password (`API_KEY`, `DEPLOY_TOKEN`, `DB_PASSWORD`), and the ones whose value looks like one.

A list like this is never complete, so give only a variable whose effect you know. A name can look like a secret without being one, and then the refusal is a mistake that costs nothing: use a name that does not say it. Keep a real key outside the yard with `sandyard key add`, which hands it only to the one server it is bound to.

## sandyard check

Check every protection that a yard needs on this computer.

```sh
sandyard check
```

This command has no options of its own.

## sandyard allow

Let a yard reach one more server, from its next start. In a running live yard (started with the live option of `sandyard run`), the server opens at once, within two seconds, and stays on the list for later starts. Any other running yard keeps refusing it until it starts again, because nono there checks the list that it read at the start. Allowing `conda.anaconda.org` prints a note that the server holds every channel stored there, not only `conda-forge`, and that the rule cannot tell channels apart (see [Tools](tools.md)).

Refuses port `80`, wildcards, IP addresses, names below `sandyard.internal`, and combining `--global` with `--project` or `--yard` (`invalid-rules`). If the rules are saved on disk but a running live yard does not confirm, it refuses with `yard-not-confirmed`.

```sh
sandyard allow example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443`, and `80` is always refused |
| `--global` | For all yards, and not only for this one |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard deny

Take a server away from the rules and from every running yard of the project, whether or not that yard was started in live mode. Sandyard writes the updated rules file first, then tells every matching running yard in parallel to remove the server from its filter and cut open connections to it (with a 1.5-second wait per yard). With `--global`, Sandyard removes the server from `config.toml`, from every yard's own rules, and from every running yard on this computer. Without `--global`, if the server is still in the global list, Sandyard prints a note that new yards made later will inherit it.

If the server is part of a preset's built-in default list, Sandyard removes it from the running yard now and warns that the preset will add it back at its next start. `sandyard deny` does not close a key route or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). When a stored key is bound to that server, Sandyard prints a note after `Denied:` naming the key and telling you that yards keep reaching it until `sandyard key rm NAME`. When the server is `github.com` or `api.github.com` and pushing is on for the project (or for any project with `--global`), Sandyard prints a note that yards keep pushing until `sandyard push off`.

Refuses port `80`, wildcards, IP addresses, invalid server names, and combining `--global` with `--project` or `--yard` (`invalid-rules`). If the rules are saved on disk but a running yard does not answer or cannot be checked, it refuses with `yard-not-confirmed` and names the yard or run; run `sandyard deny` again or stop the yard with `sandyard stop`.

```sh
sandyard deny example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443`, and `80` is always refused |
| `--global` | For all yards, and not only for this project |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard admit

Let the agent have one file that is not committed. The yard must be stopped. Sandyard copies one regular file up to 16 MiB that is not in your last commit (`HEAD`). Once admitted, the agent can read it, send it to allowed servers, and commit it even if Git ignores it; `sandyard diff` warns at the top if any new commit contains an admitted file.

Refuses folders, symbolic links, hard links, files inside submodules or nested Git repositories, files already in `HEAD`, files the agent already created or changed in its copy, and running yards.

```sh
sandyard admit data/sample.csv
```

| Option | What it does |
| --- | --- |
| `FILE` | The file in your project |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard diff

Show what the agent has committed, with the risks first, and record the reviewed commit for `sandyard land`. In the patch, a backslash is shown twice, and control characters, invisible characters and bytes that are not UTF-8 are shown as escapes such as `\x1b`; tabs and everything else are as they were committed. With `--json`, emit one versioned JSON object on one line built from the same report as plain `sandyard diff`; the JSON shape is given in [docs/schema/diff.json](schema/diff.json), and the Orca worktree flow is described in [Using Sandyard with Orca](orca.md). `sandyard diff --json` counts as the review for `sandyard land` only when it exits with status `0` (because `reviewed: true` is written before the review record is saved to disk), and it omits file contents while capping the commit and risk lists: run plain `sandyard diff` whenever `commits_more` or any `more_*` count is above `0`, or whenever you want to read the full patch before landing.

```sh
sandyard diff
sandyard diff --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the report as data, one JSON object, with the same content |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard land

Add exactly the commits that `sandyard diff` has shown to your branch. The yard must be stopped. Sandyard checks that your branch has not moved, that nothing is staged, and that no uncommitted or ignored file would be overwritten, then fast-forwards your branch with Git hooks and filters disabled.

Refuses with `unreviewed-commit` when `sandyard diff` has not shown the commits, `branch-moved` when your branch changed, `uncommitted-work` when uncommitted or ignored files are in the way, or `yard-busy` when the yard is in use.

```sh
sandyard land
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard stop

End a run, with everything that it has started.

```sh
sandyard stop
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--run <NAME>` | The name of the run, as its first message says it |

## sandyard log

Show what a run was allowed to do, and what was blocked. With `--follow`, new events appear while the run goes on, until it ends. Each connection is shown once, when it is first written to the log, so its byte counts are not final. Plain `sandyard log` shows the final numbers. With `--json` (which requires `--follow`), emit one versioned JSON object per line whose shape (events and `--follow` `notice` records) is given in [docs/schema/log.json](schema/log.json).

```sh
sandyard log
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--run <NAME>` | The name of the run. Without it, the newest run of the yard |
| `--follow` | Go on showing each event of a running yard as it happens, until the run ends |
| `--json` | With `--follow`: one JSON object for each event, on one line |

## sandyard ls

List every yard on this computer, with what it does and what it holds, without starting any yard, taking any lock, or running Git inside a yard's copy.

Unlanded commits are counted in the receiving repository only, so `UNLANDED` (`unlanded_commits` in JSON) shows `-` (`null` in JSON) before the first `sandyard diff` or when that repository cannot be read. A yard whose service is still active without holding the lock shows as `stale`; a yard whose folder or metadata cannot be read safely (or whose leftover `.lock` cannot be checked because user systemd is unreachable) shows as `broken` with a reason, while every other yard is still listed. If the overall listing time limit is reached before every yard has been inspected, the remaining yards show as `unknown` with a short reason. When the disk walk hits its limit or cannot count an entry, it prefixes the size with `>` (`disk_bytes_more: true` in JSON). The JSON shape is given in [docs/schema/ls.json](schema/ls.json).

```sh
sandyard ls --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the list as data, one JSON object |

## sandyard exec

Run one command in a running yard, with the same walls and limits as the agent.

The words start as they are, with no shell in between, and the exit code of the command comes back. A yard that does not run refuses with `yard-stopped`. See [Looking into a running yard](looking-in.md).

```sh
sandyard exec -- ls -l
```

| Option | What it does |
| --- | --- |
| `COMMAND...` | The command to run in the yard |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard shell

Open a shell in a running yard, with the same walls and limits as the agent.

The shell is `/bin/bash` of the yard. A yard that does not run refuses with `yard-stopped`. See [Looking into a running yard](looking-in.md).

```sh
sandyard shell
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard attach

Come back to the terminal of a run that goes on without you.

Attaching replays up to 256 KiB of recent output through the terminal output filter, updates the yard terminal's size to match yours, and returns the command's exit code (with the end report) when the run finishes while you are attached. Press `Ctrl-\ d` (or the keys given to `--detach-keys`) to detach again and leave the run going; press the first key twice to send it once to the program inside. Only one terminal is attached at a time: a second `sandyard attach` takes the session over, tells the first terminal that another terminal took it over, and leaves the displaced terminal with exit code `1` while the run keeps going. Only you, outside every yard, can attach; a yard that does not run refuses with `yard-stopped`.

If another terminal takes over, the first terminal reports how many unread bytes it discarded, if any. Bytes flushed at the two-second limit are not counted.

When the program ends, you detach or another terminal takes over, Sandyard checks for a paste still arriving. It waits up to 100 milliseconds for the next piece if a large piece of input came in the last 300 milliseconds. Typing alone does not start this wait. Sandyard discards queued and incoming input until a pause of 100 milliseconds or a total of two seconds. A paste that starts after the program ends, arrives in very small pieces, pauses longer than 100 milliseconds or continues beyond two seconds can still reach your shell.

```sh
sandyard attach
```

| Option | What it does |
| --- | --- |
| `--detach-keys <KEYS>` | The keys that leave the terminal again, instead of `Ctrl-\ d` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard publish

Open a server of a running yard on this computer's own loopback address.

Listens on `127.0.0.1` (and `[::1]` when IPv6 is on) of this computer only, and forwards each connection to `127.0.0.1:PORT` inside the yard. Other computers on the network cannot reach it, and the yard still cannot reach services on this computer. Without `HOST_PORT:`, Sandyard picks a free port and prints it. Published ports close when the run ends. A running yard holds at most 32 published ports, 32 active connections per port, and 128 active connections across all published ports. A yard that does not run refuses with `yard-stopped`. When an upload fails, Sandyard tries to forward an early reply such as HTTP 401 or 413 through the published port. The caller can receive only part of the reply or none of it if bytes were already lost, the reply exceeds one window (256 KiB), other connections keep the shared link busy, or the caller reads too slowly. Compare the length received with the expected length even if the read ends normally.

```sh
sandyard publish 8080:3000
```

| Option | What it does |
| --- | --- |
| `[HOST_PORT:]PORT` | The port in the yard, or `HOST_PORT:PORT` to choose the port on this computer too |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard unpublish

Close a published port again, and cut its open connections.

Stops listening on this computer at once and ends any open connections through that port. Give the yard's `PORT` alone to close every host port published for it, or `HOST_PORT:PORT` to close one pair. A yard that does not run refuses with `yard-stopped`.

```sh
sandyard unpublish 3000
```

| Option | What it does |
| --- | --- |
| `[HOST_PORT:]PORT` | The port in the yard, or `HOST_PORT:PORT` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard checkpoint

Save the copy of a stopped yard, so that `sandyard undo` can bring it back. Sandyard duplicates the worktree's copy inside an offline yard (with no network and no yard home, without following symbolic links) into `~/.local/share/sandyard/yards/NAME/checkpoints/ID/`. The checkpoint store is never mounted in any running yard, and the yard's home folder and sign-ins are never saved.

Refuses with `yard-busy` while a run is active, `disk-reserve-low` if duplicating would cross the disk reserve, or `unsafe-folder` if the copy is nested deeper than 512 directory levels or contains a file or folder that lost owner read or search permission. Checkpoints are removed when you delete the yard. See [Going back](going-back.md).

```sh
sandyard checkpoint
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard undo

Bring the newest checkpoint of a stopped yard back, exactly. Sandyard duplicates the newest saved checkpoint for the current worktree into a fresh staging folder inside an offline yard, swaps it into place with one atomic rename, deletes the old copy without following symbolic links (so files added after the checkpoint disappear), and marks any earlier `sandyard diff` review out of date. The checkpoint itself stays saved.

Refuses with `yard-busy` while a run is active, `disk-reserve-low` if duplicating would cross the disk reserve, or `unsafe-folder` if the checkpoint is nested deeper than 512 levels or unreadable, or if no checkpoint exists. Only the project copy is restored; the yard's home folder and packages installed outside the copy stay as they are. See [Going back](going-back.md).

```sh
sandyard undo
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard push

Let the agent push its own branches to GitHub, or not. `sandyard push on` and `sandyard push off` are the two forms.

`sandyard push on` reads the repository's GitHub remote, warns if a file in `.github/workflows/` can run on `agent/*` pushes or pull requests, and checks with a short-lived `administration: read` token that every active ruleset restricting updates on the default branch refuses to let the GitHub App bypass it. Only when that check passes does it store the App's private key outside every yard in `~/.local/share/sandyard/secrets/` and turn pushing on for the project (or for one yard with `--yard`). Without `--app-id` or `--key-file`, Sandyard asks for them in your terminal. The branch rule check runs again at every yard start. A running yard started without pushing, or for another repository or App, needs a new start.

When pushing is on, the yard reaches the repository over `http://git.sandyard.internal/OWNER/REPO` (creating or updating, including force-updating, only `refs/heads/agent/YARD/...`; deletions, tags, other branches, push certificates, push options, and Git LFS are refused) and can ask `POST http://pulls.sandyard.internal/` to open a pull request from its own branch. Git over SSH (`github.com:22`, `ssh.github.com`) stays closed.

`sandyard push off` switches pushing off for the project (or for one yard) and keeps the shared GitHub App key in `~/.local/share/sandyard/secrets/`. Running yards (or only the named yard) stop new requests and unfinished pushes; see [Pushing from a yard](pushing.md#7-switching-pushing-off-and-on-again) for the exact rule and token revocation.

Refuses if the project has no GitHub remote, if no active ruleset protects the default branch or the App can bypass it, if the App key file is invalid or larger than 32 KiB, or if GitHub cannot be reached. See [Pushing from a yard](pushing.md), and [Limits](limits.md#11-pushing-to-github-and-repository-rules) for what was tried against the real GitHub.

```sh
sandyard push on --app-id 123456 --key-file app.pem
```

| Option | What it does |
| --- | --- |
| `--app-id <ID>` | With `on`: the ID of your GitHub App. Without it, you are asked |
| `--key-file <FILE>` | With `on`: the file with the private key of the App. Without it, you are asked |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard key

Keep keys outside every yard, each bound to one service. `sandyard key add` stores a key that it reads from standard input (never from a command-line option or environment variable), `sandyard key rm` takes a key and its binding away, and `sandyard key ls` lists names and bindings, never a key value. Running `sandyard key add` with an existing name replaces both the secret and its binding together.

At start, Sandyard gives a yard a route (`NAME.key.sandyard.internal`) and a fresh per-run placeholder (`SANDYARD_KEY_NAME` and `SANDYARD_KEY_NAME_URL`) only for stored keys whose server is on that run's server list, plus the matching key route for a preset's model API host. Direct connections to a bound server stay closed. On every request, the route reads the current key and binding, checks the placeholder and binding, swaps the real key in only for that HTTPS request, refuses redirects and compressed answers, and masks the key (and its base64 and base64url forms) in the response. Removing a key stops the next request in a running yard.

Refuses wildcards, single-label names, IP addresses, port `0` and port `80`, reserved or local domains, subscription sign-in hosts, framing or proxy headers, `CONNECT` and `TRACE`, and path `/` alone (`invalid-rules`). Removing a key unlinks its files; on hosts using `0600` private files rather than `systemd-creds`, unlinked bytes may remain on disk or in snapshots, so also rotate or revoke the key at the provider. Stored keys are shared across all projects, not scoped to one project, and key-route requests are capped at 1 MiB; see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows) and [Service-bound API keys](keys.md).

```sh
sandyard key add model --host api.example.com --header x-api-key --path /v1/
```

| Option | What it does |
| --- | --- |
| `NAME` | The name of the key |
| `--host <HOST>` | With `add`: the server that the key is for |
| `--port <PORT>` | With `add`: the port of that server (default `443`) |
| `--header <HEADER>` | With `add`: the header that carries the key |
| `--method <METHOD>` | With `add`: an HTTP method that the key may be used for. Can be given again. Without it, any |
| `--path <PREFIX>` | With `add`: the beginning of a path that the key may be used for. Can be given again |

## sandyard delete

Delete a yard, with its copies, checkpoints, and sign-ins. The logs stay.

Refuses while a yard is running (`yard-busy`); `--force` does not delete a running yard. Also refuses when a copy holds commits that have not been landed (`unlanded-commits`) or uncommitted files (`uncommitted-work`), unless `--force` is given. `--dry-run` cannot be combined with `--force`.

Ordinary `sandyard delete` and its preview report work in the copies first and mention any checkpoints. Even with clean copies, they refuse if checkpoints exist (`uncommitted-work`) or cannot be counted (`work-unknown`). Save any work you need before running `sandyard undo`. It replaces this worktree’s copy with its newest saved state and keeps the checkpoint. Only `sandyard delete --force --yard NAME` deletes the yard with its checkpoints.

```sh
sandyard delete --dry-run
```

| Option | What it does |
| --- | --- |
| `--force` | Delete it also with work that is nowhere else |
| `--dry-run` | Only say what would go, and whether this would refuse. Changes nothing |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard setup

Ubuntu only: install the small rule and the helper that build the walls. Asks for your password.

```sh
sandyard setup
```

| Option | What it does |
| --- | --- |
| `--remove` | Take the rule and the helper away again |

## sandyard help

Print this message or the help of the given subcommand(s).

```sh
sandyard help run
```

| Option | What it does |
| --- | --- |
| `COMMAND...` | Print help for the subcommand(s) |
