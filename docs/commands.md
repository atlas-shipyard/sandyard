# Commands

This page lists every command of `sandyard` and what each one does.

`sandyard` and all of its commands except `help` take `-h, --help` to print help, and the top level also takes `-V, --version` to print the version.

| Command | What it does |
| --- | --- |
| `run` | Run an agent, or any command, in a yard |
| `check` | Check every protection that a yard needs on this computer |
| `prove` | Try which promises of Sandyard hold on this computer today |
| `approve` | Review and approve the project settings file (`.sandyard.toml`) |
| `sync` | Send your new commits to a running yard |
| `allow` | Let a yard reach one more server, from its next start, or at once in a running live yard. Clears a deny of the same scope. `--until-stop` saves nothing |
| `deny` | Take a server away: from one yard with `--yard`, from the project without it, or from every project with `--global`. The exclusion stays |
| `admit` | Let the agent have one file that is not committed |
| `diff` | Show what the agent has committed, with the risks first |
| `result` | Say in numbers what the last run of a stopped yard has left. This is no review |
| `land` | Add exactly the commits that `sandyard diff` has shown to your branch |
| `stop` | End a run, with everything that it has started |
| `log` | Show what a run was allowed to do, and what was blocked |
| `ls` | List every yard on this computer, with what it does and what it holds |
| `prune` | List the yards that could go, and remove only the ones you choose |
| `exec` | Run one command in a running yard, with the same walls and limits as the agent |
| `shell` | Open a shell in a running yard, with the same walls and limits as the agent |
| `attach` | Come back to the terminal of a run that goes on without you |
| `publish` | Open a server of a running yard on this computer's own loopback address |
| `unpublish` | Close a published port again, and cut its open connections |
| `checkpoint` | Save the copy of a stopped yard, so that `sandyard undo` can bring it back |
| `undo` | Bring the newest checkpoint of a stopped yard back, exactly, or the one that you name. An old copy from a change of branch counts too, while you are on its branch |
| `push` | Let the agent push its own branches to GitHub, or not |
| `key` | Keep keys outside every yard, each bound to one service |
| `delete` | Delete a yard, with its copies, checkpoints and sign-ins. The logs stay |
| `setup` | Ubuntu only: install the small rule and the helper that build the walls. Uses `sudo` and asks for your password. Refused on WSL 2; `--remove` still works there |
| `help` | Print this message or the help of the given subcommand(s) |

## sandyard run

Sandyard does not support Linux inside Windows (WSL 2). `check`, `prove`, `setup`, `run` and `run --dry-run` refuse there at once.

Use `sandyard run --dry-run claude` or `sandyard run --dry-run -- /usr/bin/true` to see what a start would allow. Put `--dry-run` before `--`. Words after `--` go to the command. The preview shows the yard, approved settings checksum, agent, direct servers, exclusions, key routes, push and pull request access, who checks server names, limits, the disk reserve, read-only folders, a [Codex from its own installer](agents.md#codex-from-its-own-installer) and variable names. It leaves out the command arguments and variable values.

A preview refuses a project that is not on a branch, or whose branch has no commit, with the same words as a start. A preview reserves nothing, even with `--rm`. It leaves unfinished work alone. Port numbers you choose still need to be available at start. Sandyard picks automatic host ports only then. The real start reads the settings and permissions again and checks sign-in, the program, protections, capacity and services. The preview writes plain text to standard output and exits with 0 on success. A [refusal](refusals.md) goes to standard error and exits with 1.

A project can have a settings file, `.sandyard.toml`, at the root of a worktree. A start uses it only in the exact version that you have approved with [`sandyard approve`](#sandyard-approve), and refuses to start with any other version (`approval-required`). It can name the agent to start when you name none, servers, variables, limits, ports, and `live`. The start message names the version it used. See [Settings of a project](settings.md).

What you type wins over the settings: an agent or a command takes the place of theirs, `-e` replaces a variable of the same name, and `-p` replaces all their ports. For the limits, the options of the start win over the yard's own rules, then come the project's settings, then your rules for all yards, then the defaults. The servers of the settings are added to your lists, and what you have closed with `sandyard deny` stays closed. Everything else of a start, such as keys, pushing, folders and the limits for all yards together, is yours alone, and a settings file that names it is refused.

`--no-live` starts a yard whose names `nono` checks too, also when the project's settings say `live`. It cannot be used together with `--live`.

`-p [HOST_PORT:]PORT`, or `--publish [HOST_PORT:]PORT`, opens a port of the yard on the loopback address of this computer before the command runs. Without `HOST_PORT:`, Sandyard picks a free port. Give it again for another port, up to 32 ports in all. All the ports open, or none of them does. The start message names each open port on `127.0.0.1`; where this computer has `[::1]`, the same port is open there too. `sandyard ls` and the log show the ports as well. While the yard runs, `sandyard publish` opens another port and `sandyard unpublish` closes one. Words for the agent itself, such as its own `-p`, come after `--`: when a `-p` behind the agent is no port, the refusal says so with `sandyard run claude -- -p ...`.

`--no-publish` opens no ports at the start, also not the ones of the project's settings. It cannot be used together with `-p`.

Run an agent, or any command, in a yard. The agent is `claude`, `codex`, `grok` or `omp`; without an agent, give a command after `--`.

When a run is attached to a terminal, press `Ctrl-\ d` (or the keys given to `--detach-keys`) to leave the terminal while the run goes on; press the first key twice to send it once to the program inside. Come back later with `sandyard attach`. `--detach-keys` takes one to eight keys, separated by commas. For example, `sandyard run --detach-keys ctrl-p,ctrl-q claude` leaves with `Ctrl-P` and then `Ctrl-Q`, and `sandyard attach --detach-keys ctrl-]` leaves with `Ctrl-]` alone. One key alone leaves at once and never reaches the program. If another terminal takes the session over while `sandyard run` is still open, `sandyard run` tells you and exits with `1` so a waiting script does not treat the takeover as the command finishing with `0`, while the run goes on.

```sh
sandyard run claude
sandyard run -- /usr/bin/true
```

With `--rm`, the run always gets a new yard, also when another one is free, so `--yard` and `--resolve` do not go with it. The yard has no sign-in, and its home goes with it. When the command has ended by itself, with any exit code, Sandyard looks into the yard once more and deletes it only if there is nothing to lose. The exit code stays that of the command, and the log stays too. The yard stays in every other case, and Sandyard says why, in the terminal and as the last line of `sandyard log`:

- The run was stopped, ended by a signal, a limit or an error, or its record is not whole.
- The copy has commits that you have not landed, changed, new or ignored files, or anything else that is not as in your commit, or the yard has a checkpoint.
- Something in the yard cannot be read, or another run has used it since.
- You have left the run with `Ctrl-\ d`, another terminal has taken it over, or its launcher was killed. Then nobody is there to ask.
- You have ended that last look with Ctrl-C.

When the reason did not reach you, the next `sandyard run`, `diff`, `land`, `admit`, `delete`, `checkpoint` or `undo` names this yard once.

When you have taken landed commits off your branch, the next start keeps them in the agent's copy where it can, see [When you take a landing back](going-back.md#when-you-take-a-landing-back).

When you have changed to another branch or rewritten your branch since the yard's last start, and the agent has no work of its own, the next start gives the yard a new copy of your project. When the old copy still holds files that Git ignores, empty folders, or commits that no branch names any more, Sandyard keeps it outside of every yard and says so in one sentence. A file that you had admitted does not count: the start names it, and you admit it again. To get it back, go to the branch of the old copy and run `sandyard undo`. What the agent's copy holds by then is kept in the same way. An old copy with commits stays until you bring it back or delete it, and so does one that `sandyard undo` has kept with uncommitted files. The next start says once how much room it takes. Such copies can pile up: when the agent amends or rebases a commit, its old version remains without a branch, and that alone keeps an old copy, also when the new version has landed. Of the old copies with only ignored files or empty folders, a yard keeps at most two for each folder that you work in, and before one goes, Sandyard names it with the command that brings it back. A copy that holds none of these is replaced, and nothing is kept. See [Old copies after a change of branch](going-back.md#old-copies-after-a-change-of-branch). Or start the other branch in another yard, with a new name (for example `sandyard run --yard NAME claude`), and the old yard stays as it is.

| Option | What it does |
| --- | --- |
| `AGENT` | The agent. Without it, give a command after `--` (possible values: `claude`, `codex`, `grok`, `omp`) |
| `COMMAND...` | The command to run in the yard, or more words for the agent |
| `--dry-run` | Show what this run would allow, without starting it or reserving anything |
| `--rm` | Take a new yard, and delete it when the command ends by itself and leaves no work. Not with `--yard` or `--resolve`. Detaching keeps the yard |
| `--unattended` | Let the run go on when the terminal or the connection closes |
| `--memory <MEMORY>` | The most memory for this run, at least 256MiB, for example `6G` or `512MiB`. The [shared limit](settings.md#how-yards-share-the-memory) also applies |
| `--guarantee-memory` | Guarantee this yard all the memory that it may use. Fewer yards fit beside it |
| `--max-processes <MAX_PROCESSES>` | The most processes and threads for this run, at least 64 |
| `--cpus <CPUS>` | The most processors for this run, from 0.01 to 1024, for example `1.5` |
| `--time-limit <TIME_LIMIT>` | The run ends after this time, for example `12h`, `30m` or `45s`. The start of the yard counts too |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Selects that yard, or makes it if it is missing, also when the project has none or one. Not with `--rm` |
| `--resolve` | Start the agent also when your new commits do not fit its work. It gets them as a branch `yours/BRANCH`, so that you can ask it to merge them |
| `--live` | Let `sandyard allow` open a server while this yard runs. Only Sandyard's filter then decides about names |
| `--read-only <FOLDER>` | Show this folder in the yard, and let nothing in it change. Can be given again |
| `-e <NAME=VALUE>` | Give the agent one more variable, with its value written out. Can be given again |
| `--skip-key <NAME>` | Start this one run without the key `NAME`, as if it were not stored. Can be given again |
| `--detach-keys <KEYS>` | The keys that leave the terminal of this run and let it go on, instead of `Ctrl-\ d` |
| `-p [HOST_PORT:]PORT` | Open a port of the yard on this computer's loopback address at the start. Can be given again |
| `--no-live` | Keep nono's own check of every name, also when the project's settings ask for live |
| `--no-publish` | Open no ports at the start |

Without `--time-limit`, a run ends after `time_limit` of the [settings](settings.md), which is 12 hours unless you change it. This holds for every run, also one with `--unattended`. The time of `--time-limit` counts from the moment that the service of the run starts, so the preparation of the yard before the command counts too. When the time is over, Sandyard ends the run and says that the time of the run was over (`time-limit-exceeded` in the log, and the refusal `time-limit` when the command had not started yet). The time goes on while the computer sleeps: a run of one hour is over one hour after its start, also when the computer slept in between, and when it wakes after that, the run ends within a second. systemd also limits the service, 30 seconds later, so that a run whose supervisor hangs still ends. systemd's own clock stands still while the computer sleeps, so this limit comes later by the time of each sleep.

With `--skip-key NAME`, this one run gets no route for the key `NAME`, and its server stays as open as the list of servers says. A warning says what that means: another key serves the same server, or no key does and the agent may use a sign-in that is stored in the yard, or the run would not have used the key anyway. A name that `sandyard key ls` does not list is refused. The next run without the option is as before.

With `--live`, `sandyard allow` can open a new server while this yard runs, within two seconds. Because `nono`'s own server list is fixed at start, `--live` leaves name checking to Sandyard's filter alone; all file, process, socket, and resource walls stay on. `sandyard deny` still removes a server from any running yard, with or without `--live`.

With `--read-only FOLDER`, the yard also shows a folder of yours, for reading only, for example the code of another project. The agent finds it at `/var/ro/NAME`, where `NAME` comes from the last name of the folder, and the start message lists each folder with its place. Nothing in it can be changed from the yard, and a link in it that leads out of it reaches only what the yard can reach anyway. The agent reads everything in the folder, also files with secrets such as a `.env`, so look at what it holds before you give it.

Some folders are refused, under every name, also through a link, `..` or a bind mount: your home, and a folder that holds it; the places in it where keys, sign-ins and settings lie, such as `~/.ssh`, `~/.aws`, `~/.config` or `~/.gnupg`; folders of the system such as `/run`, `/tmp`, `/etc` or `/var`; Sandyard's own folders; and this project with all its worktrees, each folder in them and each folder above them, because files that you have not committed stay out of a yard. A folder is also refused when it is a mount or has one inside, lies behind a link, or when others can write to it or to a folder above it.

Three limits: a second name (a hard link) of a file of yours inside the folder is read like any file there, and a filesystem that you mount inside the folder while the yard runs can appear in the yard, still for reading only. The third is about a FUSE file system that shows files of yours a second time, such as one made with `bindfs`: a folder below it is not recognized as the place behind it, so a folder of keys shown this way can be given to a yard. Such a mount is your own, made outside Sandyard, and its folders and files have a device and numbers of their own, by which Sandyard cannot tell that they are the same ones. A folder that is such a mount itself, or has one inside, is refused as every mount is.

With `-e NAME=VALUE`, the agent gets one more variable, and the start message writes it out with its value in the line `Given with -e:`, right below the line `Variables inside:`, where its name stands with the others. Variables of the project's settings stand in a line of their own, `Given by the project settings:`. Nothing else changes: the variables that the yard sets itself keep their values, and the variables of your own environment are still not there. So `-e NAME` without a value is refused, also when your environment has `NAME`; give the value, as in `-e RUST_LOG=debug`. Up to 32 variables, together with those of the settings, each name up to 128 letters, digits and `_`, and each value up to 4096 bytes without a control character. A name that is given twice is refused. The value is part of the command line of Bubblewrap, which other programs of this computer can read, so `-e` is for plain settings and never for a secret.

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

See the [inspection guide](schema/inspection.md) for the JSON result and refusal fields.

Check every protection that a yard needs on this computer. It also opens the folder of the logs as a run does, and refuses with `unsafe-folder` when no run could use it. When `HOME` or an `XDG_*` variable puts your home or one of [Sandyard's own folders](design.md#4-folders-and-rules) where a yard can write, it refuses at once, before any check. Sandyard does not support Linux inside Windows (WSL 2).

```sh
sandyard check
```

| Option | What it does |
| --- | --- |
| `--json` | Give one [report](schema/check.json) with every check and its advice |

## sandyard prove

Try which promises of Sandyard hold on this computer today. Each attempt has a control, where it must work, and then runs in or on small yards of its own, where it must fail. It touches nothing of yours, and without `--server` no connection leaves this computer. See [Trying the promises on your computer](prove.md).

```sh
sandyard prove
```

| Option | What it does |
| --- | --- |
| `--json` | Give one [report](schema/prove.json) with every promise, its result and the reason |
| `--server <NAME>` | Connect to this one server too, on port 443 and port 80, and try the promises that need one |
| `--ten` | Then try [ten yards at once](prove.md#ten-yards-at-once) too, with pretend agents that hold real memory. It says how much it takes and how long, and asks first |
| `--yes` | With `--ten`, start without the question |

The exit code is 0 only when every attempt held. A promise that this version cannot try says `not tested`, and does not change the exit code.

## sandyard approve

Review and approve the root `.sandyard.toml` file of a project, or manage existing approvals.
Use `--project FOLDER` to select a worktree (or a removed project folder with `--revoke-all`). The default is the current folder.
With no action, `sandyard approve` reads `.sandyard.toml` once, shows the escaped contents, any diff against the latest approval, and its effects in plain words, discards any input typed before the question, and asks you to type `yes` in a terminal. For a version that you have approved already, it says `Already approved` and does not ask.
Choose at most one of `--list` to see approvals, `--revoke DIGEST` to remove one by its SHA-256 digest,
`--revoke-all` to remove every approval (including approval of absence or a damaged record), or `--absent` to approve running without `.sandyard.toml`.

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | Select the project folder. Defaults to the current folder |
| `--list` | List approved versions |
| `--revoke <DIGEST>` | Remove approval for one SHA-256 digest |
| `--revoke-all` | Withdraw all approvals, including approval of absence |
| `--absent` | Approve running without a settings file |

## sandyard sync

Send the commits of your branch to the yard while its agent works. Your branch has to be the one the yard was started on, in the same worktree. Only committed history goes: no uncommitted or untracked file, no hook, no other branch, and the yard never sees your repository. Before it sends them, it names the files that these commits add or change and whose names look like secrets. It does not wait for an answer.

In the agent's copy the commits arrive as `refs/sandyard/yours/BRANCH`. Nothing else changes there: the agent goes on with its own branch, index and files, and it decides when to merge or rebase. `yard.txt` and `yard.json` in `/run/sandyard` tell it about the last delivery. An agent that reads them only at its start needs a word from you.

```sh
sandyard sync
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

If your branch was rewritten or went back since the last delivery, a warning comes first, and then the new history goes. A branch may have up to 256 MiB of packed history.

A delivery has one of three ends:

- **Reported** (exit code `0`). The yard says that the commits have arrived. Nobody outside has checked that, and it does not count as a review. Once the run has ended, `sandyard diff` looks for your commits in the agent's real history.
- **Failed.** Nothing was delivered, and the message has the reason and the next step, for example `sync-busy`, `disk-reserve-low` or `yard-stopped`. The ref in the copy is what it was before.
- **Unknown** (`sync-failed`, and the message says "unknown"). The yard had the go-ahead, and its answer is missing, for example because the run was stopped in that moment. The ref holds either the new commits or the old ones, never half of them. Run `sandyard sync` again: the same commits twice do no harm.

A yard takes one delivery at a time. `sandyard stop` does not wait for one. Ctrl-C cancels a delivery that the yard has not yet been told to publish. `sandyard log` has a line for every delivery that the supervisor took, also when you did not see its end.

## sandyard allow

Let a yard reach one more server, from its next start, and clear a persistent exclusion of the same scope. In a running live yard (started with the live option of `sandyard run`), the server opens at once, within two seconds, and stays on the list for later starts. Any other running yard keeps refusing it until it starts again, because nono there checks the list that it read at the start. `sandyard allow SERVER` without `--yard` or `--global` adds the server for the project's one yard, and clears the exclusions of the project and of that yard. So it needs a yard (start one first, for example with `sandyard run claude`), and with several yards it needs `--yard`. One case needs neither a yard nor `--yard`: when the project has excluded the server, this command takes the exclusion back also before the project has a yard, or when it has several, and then writes the list of no yard. `sandyard allow --yard NAME SERVER` clears only that yard's exclusion and refuses (`invalid-rules`) if a project or `--global` exclusion still stands. `sandyard allow SERVER` without `--global` likewise refuses if a `--global` exclusion stands, while `sandyard allow --global SERVER` clears only the `--global` exclusion and notes in one line if project exclusions remain. `allow` says "Allowed" only for a yard where the server is open from its next start. In each other yard of the project an exclusion of the yard's own still stands, or no list of that yard names the server, so the answer names that yard with the command that opens it there, `sandyard allow --yard NAME SERVER`. When the file of exclusions of a project cannot be read, `sandyard allow --global SERVER` works for the other projects and says in one line which file to move away. Allowing `conda.anaconda.org` prints a note that the server holds every channel stored there, not only `conda-forge`, and that the rule cannot tell channels apart (see [Tools](tools.md)). A server that a key route or pushing serves stays closed for direct connections, and `allow` does not change that.

Refuses port `80`, wildcards, IP addresses, names below `sandyard.internal`, and wider standing exclusions (`invalid-rules`). Combining `--global` with `--project` or `--yard` is `invalid-command`. If the rules are saved on disk but a running live yard does not confirm, it refuses with `yard-not-confirmed`.

```sh
sandyard allow example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443`, and `80` is always refused |
| `--global` | For all yards that have no list of their own. A yard gets one with its first `sandyard allow NAME`. Not with `--project` or `--yard` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--until-stop` | Open the server, with its port written out, only until the run named by `--run` stops. Asks you first |
| `--run <NAME>` | The whole name of the run that `--until-stop` opens the server for |

### Open a server only until a run stops

```sh
sandyard allow --until-stop --run NAME example.com:443
```

`sandyard allow --until-stop --run NAME SERVER` opens one server for one running yard and only until that run stops. Write the port out, also for `443`. The run must have been started with the live option of `sandyard run`, its command must be running, and its filter must have refused exactly this server and port earlier in this run. Sandyard first warns you that everything on that server and port is then open to the yard, every path and also uploads, so anything in the yard can send data there. Only the answer `yes` sends the request. Enter alone, any other answer or no answer at all sends nothing.

Nothing is saved: the rules files stay exactly as they were, and the next start of the yard, also under the same name, has the server closed again. The run's log marks the opening with `until this run stops`, and the agent's guide in `/run/sandyard/yard.json` and `/run/sandyard/yard.txt` names it as closing when the run stops. `sandyard deny` closes it at once, as does stopping the run, and Sandyard closes it itself when it cannot read your exclusions; the log then says `closed`, with the reason `exclusions-unread`, and not `deny`. Every other rule still holds: an exclusion of the yard, the project or every yard, a key route, the push route, a private address and port `80` stay closed, port `443` must open with TLS, and on other ports the usual plain HTTP requests are refused at the start. A run that cannot write the opening to its log or its guide ends at once, and the command refuses with `allow-failed`. When the run does not answer within 1.5 seconds, the command says that the outcome is unknown and is not tried again; look at `sandyard log --run NAME`, or stop that run with `sandyard stop --run NAME`.

## sandyard deny

Persist an exclusion for a server and take it away from the rules and from every matching running yard, whether or not that yard was started in live mode. Without `--yard` or `--global`, Sandyard records a project exclusion in Sandyard's private data folder (even before the project has a yard, and covering yards made later), updates existing yards' rules first, and then tells every running yard of the project in parallel to remove the server from its filter and cut open connections to it (with a 1.5-second wait per yard); if the server remains on the global list for other projects, Sandyard prints a note naming `sandyard deny --global SERVER`. With `--yard`, Sandyard excludes the server for that one yard only. With `--global`, Sandyard records a global exclusion across all projects, removes the server from `config.toml` and from every yard's own rules, and notifies every running yard on this computer. `deny` waits at most ten seconds for another command of Sandyard that uses the exclusions, and then refuses (`yard-busy`) with nothing changed. When the exclusion is stored and the list of a yard could not be changed, the error says both: that the exclusion is stored and holds from the next start, and what failed. When the file of exclusions of one project cannot be read, only that project stops: no yard of it starts, and `allow` and `deny` refuse in that project. Keep that file as the list of what you denied and move it out of its folder, for example to your home folder (under another name in the same folder it stops every project); from then on nothing is denied for that project, so deny each server again before you start a yard. `sandyard deny --global SERVER` and `sandyard allow --global SERVER` still work and say in one note which file it is. A start prints `Excluded by owner denial:` with each listed server that an exclusion took off its list, and the record of the run holds a `deny` line for it.

Every entry in a preset's built-in default list is required when starting with that preset (unless an active key route of that start serves the server). Denying a preset default server removes it from running yards at once and warns that the next start with that preset will refuse (`invalid-rules`) until the matching `sandyard allow` command clears the exclusion, or you start a raw command without the preset. `sandyard deny` does not close a key route or the push route (see [Limits](limits.md#16-checkpoints-and-live-server-rules)). When a stored key is bound to that server, Sandyard prints a note after `Denied:` naming the key and telling you that yards keep reaching it until `sandyard key rm NAME`. When the server is `github.com` or `api.github.com` and pushing is on for the project (or for any project with `--global`), Sandyard prints a note that yards keep pushing until `sandyard push off`.

Refuses port `80`, wildcards, IP addresses, names below `sandyard.internal`, and invalid server names (`invalid-rules`). Combining `--global` with `--project` or `--yard` is `invalid-command`. If the rules are saved on disk but a running yard does not answer or cannot be checked, it refuses with `yard-not-confirmed` and names the yard or run; run `sandyard deny` again or stop the yard with `sandyard stop`.

```sh
sandyard deny example.com
```

| Option | What it does |
| --- | --- |
| `SERVER` | The server as `NAME` or `NAME:PORT`. Without a port it is `443`, and `80` is always refused |
| `--global` | For all yards, and not only for this project. Not with `--yard` or `--project` |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Without it, the denial is for the whole project, also when the project has several yards |

## sandyard admit

Let the agent have one file that is not committed. The yard must be stopped. Sandyard copies one regular file up to 16 MiB that is not in your last commit (`HEAD`). For edits to a tracked file, commit them first so the next start can bring them into the yard. Once admitted, the agent can read it, send it to allowed servers, and commit it even if Git ignores it; `sandyard diff` warns at the top if any new commit contains an admitted file. Under another name it finds the file only when Git stored exactly the bytes that you admitted, so not with converted line endings or through a filter such as Git LFS.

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

Show what the agent has committed, with the risks first, and record the reviewed commit for `sandyard land`. The yard must not be running: while it runs, `diff` refuses with `yard-busy`. Stop it first with `sandyard stop`, or wait until the run has ended. In the patch, a backslash is shown twice, and control characters, invisible characters and bytes that are not UTF-8 are shown as escapes such as `\x1b`; tabs and everything else are as they were committed. With `--json`, emit one versioned JSON object on one line built from the same report as plain `sandyard diff`; the JSON shape is given in [docs/schema/diff.json](schema/diff.json), and the Orca worktree flow is described in [Using Sandyard with Orca](orca.md). `files_changed` is how many paths a landing of the tip would change, from the base to the end. `files_touched` is how many unique paths the commits on the way touched. The second count can be larger, for example when a later commit takes a file back; plain `sandyard diff` then adds `; the commits touched N files`. The lines `Left in the yard` say what is in the agent's copy and in no commit, as `sandyard delete` counts it: also changes that Git was told not to show, repositories that Git does not list, and files that Git ignores, with the folders that hold most of them. In JSON these are the fields with `_in_yard`, `ignored_folders` and, when nobody can tell, the reason in `left_unknown`. `sandyard diff --json` counts as the review for `sandyard land` only when it exits with status `0` (because `reviewed: true` is written before the review record is saved to disk), and it omits file contents while capping the commit and risk lists: run plain `sandyard diff` whenever `commits_more` or any `more_*` count is above `0`, or whenever you want to read the full patch before landing.

```sh
sandyard diff
sandyard diff --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the report as data, one JSON object, with shortened lists and without the patch. It counts as the review too, also for commits that the list leaves out |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard result

Say in numbers what the last run of a stopped yard has left: how many commits and changed files, whether the agent's work has your present commit, what is in its copy and in no commit, and how the run ended, with its exit code and the number of blocked connections. It names no file, branch, message or server, because the yard chooses those. With `--json`, it gives one [result](schema/result.json), including any refusal.

This is no review. `sandyard land` still takes only what `sandyard diff` has shown, and a review that you have made stays as it is.

When the log of the run is not complete, for example because it was full or Sandyard was killed, the blocked connections are "at least" that many (`blocked_connections_more` in JSON). What is not known is `null` in JSON. When a run could not be recorded, for example because the disk was full, `result` says that the last run is not known, and `ls` shows `-` for its blocked connections, until the next run. `not_committed` has the same numbers as the lines `Left in the yard` of `sandyard diff`, without the names of folders. It does not count further worktrees or commits on other branches, which `diff` names. Refuses with `yard-busy` while the yard is in use.

```sh
sandyard result
sandyard result --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the result as data, one JSON object, with the same content |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard land

Add exactly the commits that `sandyard diff` has shown to your branch. The yard must be stopped. Sandyard checks that your branch has not moved, that nothing is staged, and that no uncommitted or ignored file would be overwritten, then fast-forwards your branch with Git hooks and filters disabled. It ends when the commits are on the disk, so you can delete the yard right after it. Beside programs that write a lot, this can take minutes. After a second Sandyard says that it waits. If you end it then, or if the disk reports an error, run `sandyard land` again: until it has finished, nothing from this landing counts as landed, and the yard stays.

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

Without `--follow`, `--json` gives one [run summary](schema/summary.json) with events and byte counts.

Show what a run was allowed to do, and what was blocked. Before starting the command, Sandyard writes an `access` line with the planned live mode, the names of its variables (never a value), its routes and ports, and the approved version of the project's settings. A later check can still refuse the start. In that case the log keeps the `access` line even though the command never ran. With `--follow`, new events appear while the run goes on, until it ends. It stops at the end of the run, so the reason why a throwaway yard stays is only in `sandyard log` without `--follow`. Each connection is shown once, when it is first written to the log, so its byte counts are not final. Equal decisions within one minute share one line of the log, so `--follow` shows such a repeat only once. Plain `sandyard log` shows how many there were, and the final numbers. With `--follow --json`, emit one versioned JSON object per line whose shape (events and `--follow` `notice` records) is given in [docs/schema/log.json](schema/log.json).

Without `--run`, `log` and `log --follow` take the last run of the yard, the one that the record of the yard names, also when the clock of the computer went back between two runs. If the yard has no such record, or a run may be missing in it, they take the run with the latest start time.

At its end, the log says why the run ended, when Sandyard knows it. A stop (`stopped-by-owner` with `--json`) means only that something asked the run to end, and is not always your own `sandyard stop`. For example, another program can ask in the same way, and so does systemd when you log out everywhere and your services do not go on after that, or when the computer shuts down. Sandyard cannot tell these apart.

When a run ends because memory ran out (`memory-limit-exceeded` with `--json`), the end also records `memory_cause` (`for-other-yards`, `for-computer`, `before-memory-guard`, `own-limit`, `shared-limit`, `memory-guard`, `computer`, or `unknown`), and `sandyard run`, `sandyard attach`, `sandyard log` and `sandyard result` say which limit was reached or that it cannot be known.

```sh
sandyard log
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |
| `--run <NAME>` | The name of the run. Without it, the last run of the yard |
| `--follow` | Go on showing each event as it happens, until the run ends |
| `--json` | Give one summary, or one object per event with `--follow` |

## sandyard ls

List every yard on this computer, with what it does and what it holds, without starting any yard, holding up another command, or running Git inside a yard's copy.

Unlanded commits are counted in the receiving repository only, so `UNLANDED` (`unlanded_commits` in JSON) shows `-` (`null` in JSON) before the first `sandyard diff` or when that repository cannot be read. For each running or stale yard, `MEMORY` shows the memory held by the yard without the reclaimable file cache (`memory_bytes` in JSON, the same count the memory watch uses), together with its guaranteed part and limit as `HELD/GUARANTEED/LIMIT` (for example `120.0 MiB/256M/512M`, and `memory_guaranteed_bytes` / `memory_limit_bytes` in JSON). `BLOCKED` (`blocked_connections` in JSON) counts blocked connections from the current run's log (or the last recorded run for a stopped yard), each once, prefixed with `>=` (`blocked_connections_more: true`) when the log is incomplete; the column is hidden only when every listed yard is known to have zero blocked connections from a complete log, and `WORKTREE` is hidden when every yard's worktree matches its project. One line below the table estimates how many more yards with default limits fit right now (`more_yards_fit` in JSON), counting guaranteed parts of living yards and the computer's available memory without waiting for a yard that is just starting. The order of yards is unchanged. A yard whose service is still active without holding the lock shows as `stale`; a yard whose folder or metadata cannot be read safely (or whose leftover `.lock` cannot be checked because user systemd is unreachable) shows as `broken` with a reason, while every other yard is still listed. A yard whose first start was cut off, for example by a crash before its command started, has only a temporary name in Sandyard's folder. `ls` shows it as `interrupted` under the name of the yard, which `sandyard delete` takes for it, and the reason says whether its command may have run. The next `sandyard run` gives such a yard its name when its command may have run, and deletes it otherwise. A first start that is still going on shows as `starting`, and the reason says when it began. If the overall listing time limit is reached before every yard has been inspected, the remaining yards show as `unknown` with a short reason. When the disk walk hits its limit or cannot count an entry, it prefixes the size with `>` (`disk_bytes_more: true` in JSON). The JSON shape is given in [docs/schema/ls.json](schema/ls.json).

A running yard's open published ports show as `HOST_PORT:YARD_PORT` pairs in the `PORTS` column (`ports` in JSON, an array of `host_port` and `yard_port` objects), with `-` (an empty array) when it has none, and `?` (`null`) when the list was not known for that yard. The column is there when a port is open, or when the list of a yard with a run was not known.

```sh
sandyard ls --json
```

| Option | What it does |
| --- | --- |
| `--json` | Give the list as data, one JSON object |

## sandyard prune

`sandyard prune` lists every yard that could go, and every yard that stays with each reason to keep it. `sandyard prune --dry-run` gives the same list. Neither changes anything. With `--json` the list is one [JSON object](schema/prune.json).

A yard with an [old copy](going-back.md#old-copies-after-a-change-of-branch) stays and gets no token. When the copy holds only ignored files and possibly empty folders, the list gives its number, branch, entries, size and the command to delete that copy. A whole ignored folder such as `target/` counts as one entry. The sizes of these copies share a limit of 100,000 entries and three seconds per yard. A partial count says “more than”. An unreadable size is marked unknown.

**An ignored file may be your only copy.** Check what you need before using the command. It permanently deletes the whole old copy. In JSON each such copy has its own `checkpoint` reason in `keep`, with `count` set to 1 and the same text in `detail`.

A yard could go only when it is stopped, its last stop is recorded, no copy holds work that is nowhere else, it has no checkpoint, and no program has one of its files open for writing. Each such yard gets a review token. The token stays the same as long as nothing in the yard, its home or its review storage changes. The last line of the list is the whole command that removes the yards that could go:

```sh
sandyard prune --yes TOKEN...
```

This removes exactly the yards of these tokens, one after the other in the order given. Each yard is checked again under its lock in its own offline service, in the same way as for the list, and once more, with a short look, right before it loses its name. Other yards can start while a large yard is checked. A yard that was replaced, started again, changed, given a new checkpoint, is in use, is still written to, cannot be read or ran out of time stays as it is, and the command says why. A yard that lost its name but could not be deleted completely is reported apart, with what is left and the command that finishes it. The logs of its runs stay, as with `sandyard delete`. The exit code is 0 only when every chosen yard was removed by this command, and 1 otherwise. `--json` gives what became of each yard as one JSON object.

Forcing a removal is refused in every form, and so are `--dry-run` with `--yes`, `--yes` without a token, a token without `--yes`, and an empty, cut, malformed or repeated token. One wrong token refuses the whole command. Such a refusal exits with 2, before any yard is looked at. With `--json` it is also one JSON object on the standard output, whichever part of the command line is wrong.

After Ctrl-C or the end of the command, no further yard is removed, and nothing goes on later: a new command removes only the yards of its own tokens. Ctrl-C while one yard is being checked or removed waits until it is clear what was done, and says so. A yard that was only being looked for at that moment is not checked.

What is not checked: a clean repository says nothing about files of value in the home, such as notes, keys or saved sign-ins, and removing a yard destroys its home. A program that only stands in a folder of the yard, without a file of it open, is not found. The short look reads the 10,000 files and folders nearest to the top of the yard, and as many of its review storage. So in a larger yard, what a program outside Sandyard writes deeper than that in the last moments before the yard goes is not noticed.

| Option | What it does |
| --- | --- |
| `TOKEN...` | The review tokens of the yards to remove, from the last line of the list |
| `--dry-run` | Only list the yards, as without it. Cannot be combined with --yes |
| `--json` | Give the list, or what was removed, as one JSON object |
| `--yes` | Remove the yards of these review tokens from the list, each only if it is unchanged |

## sandyard exec

Run one command in a running yard, with the same walls and limits as the agent.

The words start as they are, with no shell in between, and the exit code of the command comes back. When `sandyard exec` ends first, for example by Ctrl-C or a closed window, the command ends in the yard too, and nothing else does. After the command ends, `exec` keeps sending the rest of its output while you keep reading it; if nothing takes output for ten seconds and nothing waits in a pipe, it closes the pipes without a word. If output still waits in a pipe at that time, it takes up to 1 MiB on each output before closing them, drops any further output if an output has not reached its end (with a word about it on standard error), and returns the exit code once you read on. A yard that does not run refuses with `yard-stopped`, and a project without a yard with `invalid-command`. See [Looking into a running yard](looking-in.md).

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

The shell is `/bin/bash` of the yard. A yard that does not run refuses with `yard-stopped`, and a project without a yard with `invalid-command`. See [Looking into a running yard](looking-in.md).

```sh
sandyard shell
```

| Option | What it does |
| --- | --- |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard attach

Come back to the terminal of a run that goes on without you.

Attaching replays up to 256 KiB of recent output through the terminal output filter, starting at a clean place so a cut terminal string or escape sequence never shows as output (which can make the replay shorter when older output was dropped), updates the yard terminal's size to match yours, and returns the command's exit code (with the end report) when the run finishes while you are attached. Press `Ctrl-\ d` (or the keys given to `--detach-keys`) to detach again and leave the run going; press the first key twice to send it once to the program inside. Only one terminal is attached at a time: a second `sandyard attach` takes the session over, tells the first terminal that another terminal took it over, and leaves the displaced terminal with exit code `1` while the run keeps going. Only you, outside every yard, can attach; a yard that does not run refuses with `yard-stopped`.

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

Bring the newest checkpoint of a stopped yard back, exactly, or the one that you name. An old copy from a change of branch counts too, while you are on its branch. Sandyard duplicates the newest saved checkpoint for the current worktree into a fresh staging folder inside an offline yard, swaps it into place with one atomic rename, and marks any earlier `sandyard diff` review out of date. The checkpoint itself stays saved.

When the copy that was there holds commits, changes or files that you could miss, Sandyard keeps it and prints the command that brings it back, `sandyard undo --checkpoint <ID>`. `sandyard undo` alone never takes that one, so it gives you the same checkpoint again. When the copy holds nothing of that kind, it is deleted without following symbolic links. A copy with commits or other work stays until you bring it back or delete it. Of those with only ignored files or empty folders, a yard keeps at most two for each folder that you work in, together with those from a change of branch, and before one goes, Sandyard names it with its command.

An [old copy that was kept after a change of branch](going-back.md#old-copies-after-a-change-of-branch) counts too, but only while you are on its branch. When a later checkpoint comes first, `sandyard undo` names the command for the old copy. When `sandyard undo` has brought one back, it is no longer kept beside the copy.

Refuses with `yard-busy` while a run is active, `disk-reserve-low` if duplicating would cross the disk reserve, or `unsafe-folder` if the checkpoint is nested deeper than 512 levels or unreadable, if this worktree has no checkpoint that fits your present branch, or if the one that you name does not exist or is an old copy for another branch. Only the project copy is restored; the yard's home folder and packages installed outside the copy stay as they are. See [Going back](going-back.md).

```sh
sandyard undo
```

| Option | What it does |
| --- | --- |
| `--checkpoint <ID>` | The number of the checkpoint or old copy that comes back, for example `000002`. Without it, the newest one |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard push

Let the agent push its own branches to GitHub, or not, and manage which projects may use each stored GitHub App. `sandyard push on`, `sandyard push off`, `sandyard push grant`, and `sandyard push revoke` are the four forms.

`sandyard push on` reads the repository's GitHub remote, warns if a file in `.github/workflows/` can run on `agent/*` pushes or pull requests, and checks with a short-lived `administration: read` token that every active ruleset restricting updates on the default branch refuses to let the GitHub App bypass it. Only when that check passes does it store the App's private key by App ID outside every yard in `~/.local/share/sandyard/secrets/` (refusing to overwrite a different key unless `--replace-key` is given alongside `--app-id` and `--key-file`), grant this project access when `--key-file` was supplied, and turn pushing on for the project (or for one yard with `--yard`). Without `--app-id` or `--key-file`, Sandyard asks for them in your terminal (reusing a stored key only when the project holds a grant for that App). The branch rule check runs again at every yard start for the planned App. A running yard started without pushing, after `push off` or `push revoke` for its App, or for another repository or App, needs a new start.

When pushing is on, the yard reaches the repository over `http://git.sandyard.internal/OWNER/REPO` (creating or updating, including force-updating, only `refs/heads/agent/YARD/...`; deletions, tags, other branches, push certificates, push options, and Git LFS are refused) and can ask `POST http://pulls.sandyard.internal/` to open a pull request from its own branch. Git over SSH (`github.com:22`, `ssh.github.com`) stays closed.

`sandyard push off` switches pushing off for the project (or for one yard) and keeps the GitHub App key in `~/.local/share/sandyard/secrets/`. Running yards (or only the named yard, leaving other yards of the project undisturbed) stop new requests and unfinished pushes and require a new start before pushing again; see [Pushing from a yard](pushing.md#7-switching-pushing-off-and-on-again) for the exact rule and token revocation.

`sandyard push grant --app-id ID [--project FOLDER]` grants a project access to an already-stored GitHub App outside every yard so `sandyard push on` can reuse its key without `--key-file`. `sandyard push revoke --app-id ID [--project FOLDER]` revokes that project's grant and removes its push settings for that App (even when `FOLDER` was moved or deleted, listing the folders that hold a grant when `FOLDER` has none).

Refuses if the project has no GitHub remote, if no active ruleset protects the default branch or the App can bypass it, if the App key file is invalid or larger than 32 KiB, if the project lacks a grant (`grant-required`), or if GitHub cannot be reached. See [Pushing from a yard](pushing.md), and [Limits](limits.md#11-pushing-to-github-and-repository-rules) for what was tried against the real GitHub.

```sh
sandyard push on --app-id 123456 --key-file app.pem
```

| Option | What it does |
| --- | --- |
| `--app-id <ID>` | With `on`, `grant`, or `revoke`: the ID of your GitHub App. With `on`, you are asked when omitted |
| `--key-file <FILE>` | With `on`: the file with the private key of the App. Without it, you are asked |
| `--replace-key` | With `on`, `--app-id`, and `--key-file`: replace the stored private key of this App after checking the new key at GitHub |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | With `on` or `off`: the name of the yard. Without it, pushing is for the whole project |

## sandyard key

`sandyard key ls --json` gives one [list of public bindings and their projects](schema/keys.json).

Keep keys outside every yard, each bound to one service and granted only to the projects you name. `sandyard key add` reads a key from standard input (never from a command-line option or environment variable) and requires at least one `--project FOLDER` when creating a new key. Running `sandyard key add` with the name of an existing scoped key replaces both the secret and its binding while keeping its existing project grants (any `--project` folders given on that call are added). `sandyard key grant` adds a project grant, `sandyard key revoke` removes a project grant (also when the project folder has been moved, deleted, or replaced), `sandyard key rm` removes a key and its binding, and `sandyard key ls` lists names, bindings, and granted project folders (marking `(gone)` or `(another project)` when a folder no longer holds that repository), never a key value.

At start, Sandyard gives a yard a route (`NAME.key.sandyard.internal`) and a fresh per-run placeholder (`SANDYARD_KEY_NAME` and `SANDYARD_KEY_NAME_URL`) only for stored keys granted to that project whose server is on that run's server list, plus the matching key route for a preset's model API host. Linked worktrees share one project grant, whereas separate clones, copies, moved folders, and new repositories created at an old path do not. Revoking a key's last project leaves it `assigned to none` (`grant-required`). Direct connections to a bound server stay closed. On every request, the route reads the current key and binding, checks the placeholder, project grant, and binding, swaps the real key in only for that HTTPS request, refuses redirects and compressed answers, and masks the key (and its base64 and base64url forms) in the header values and the body of the response. Revoking a grant or removing a key stops the next request in a running yard.

Refuses wildcards, single-label names, IP addresses, port `0` and port `80`, reserved or local domains, subscription sign-in hosts, framing or proxy headers, `CONNECT` and `TRACE`, and path `/` alone (`invalid-rules`). Removing a key unlinks its files; on hosts using `0600` private files rather than `systemd-creds`, unlinked bytes may remain on disk or in snapshots, so also rotate or revoke the key at the provider. Key-route requests are capped at 1 MiB; see Limits, [sections 3](limits.md#3-the-agents-sign-in-lives-inside-the-yard) and [5](limits.md#5-a-key-or-login-can-do-all-that-it-allows) and [Service-bound API keys](keys.md).

```sh
sandyard key add model --project . --host api.example.com --header x-api-key --path /v1/
sandyard key grant model --project ~/work/other
sandyard key revoke model --project ~/work/other
sandyard key ls
```

| Option | What it does |
| --- | --- |
| `NAME` | The name of the key |
| `--project <FOLDER>` | With `add` (can be given again): a project that gets access. With `grant` or `revoke`: the project folder (without it, the current folder) |
| `--host <HOST>` | With `add`: the server that the key is for |
| `--port <PORT>` | With `add`: the port of that server (default `443`). Port `0` and port `80` are refused |
| `--header <HEADER>` | With `add`: the header that carries the key. Framing and proxy headers are refused |
| `--method <METHOD>` | With `add`: an HTTP method that the key may be used for. Can be given again. Without it, any |
| `--path <PREFIX>` | With `add`: the beginning of a path that the key may be used for. Can be given again. `/` alone is refused |
| `--json` | With `ls`: give the list as data, one JSON object |

## sandyard delete

`sandyard delete --dry-run --json` gives one [preview](schema/preview.json), including any refusal.

Delete a yard, with its copies, checkpoints, and sign-ins. The logs stay.

Refuses while a yard is running (`yard-busy`); `--force` does not delete a running yard. Also refuses when a copy holds commits that have not been landed (`unlanded-commits`) or uncommitted files (`uncommitted-work`), unless `--force` is given. Commits that landed from the yard keep it too when no branch and no tag of your project has them any more, for example after a reset, an amend, a squash or a rebase. When Sandyard cannot tell, it refuses as well (`work-unknown`). This is only about the yard from which the commits landed: for another yard on the same branch they are commits of yours, and taking them back does not keep that yard. Files that Git ignores do not stop it, and go with the yard. `sandyard prune` is stricter: it also keeps a yard with ignored files. `--dry-run` says how many ignored files there are and which folders have the most, without the file names. It cannot be combined with `--force`. For OMP, both `sandyard delete` and its preview say "maybe a sign-in", because its database is there with and without one.

Without `--force` it also refuses (`unsafe-folder`) when `HOME` or an `XDG_*` variable puts your home or one of Sandyard's folders [where a yard can write](design.md#4-folders-and-rules): an agent could then change what `delete` reads there before it decides. Set the variable that the message names, and try again. `--force` goes on with such a setting, and also deletes work that is nowhere else.

A yard can be the only other place of what has just landed. `sandyard land` waits until the disk of your project has it. After a landing by hand, `delete` waits before anything goes, and beside programs that write a lot this can take minutes. After a second it says so, and Ctrl-C ends it with nothing deleted. If the disk reports an error, nothing is deleted unless `--force` is given. The same holds for `prune`, for a throwaway yard after its run, for `undo`, and for a start that gives the yard a new copy.

When the first run of a throwaway yard ended suddenly, for example because the computer lost its power, the yard may not have its name yet. Then `sandyard delete --yard NAME` gives it its name first, also with `--dry-run`, and treats it as any other yard. In the same way, `delete` first finishes what a command has left that was killed in the middle, for example an old copy that is half deleted. The preview then says so, and that nothing else was changed.

Ordinary `sandyard delete` and its preview report work in the copies first and mention any checkpoints. Even with clean copies, they refuse if you have saved a checkpoint (`uncommitted-work`) or if checkpoints cannot be counted (`work-unknown`). An [old copy that was kept after a change of branch](going-back.md#old-copies-after-a-change-of-branch) stops them only when it has commits that no branch names, or other work that `sandyard undo` has kept. Otherwise the report names what goes with it. `sandyard undo` replaces this worktree’s copy with its newest saved state, and keeps a checkpoint that you have saved and any work that the replaced copy holds. Only `sandyard delete --force --yard NAME` deletes the yard with its checkpoints.

```sh
sandyard delete --dry-run
```

| Option | What it does |
| --- | --- |
| `--force` | Delete it also with work that is nowhere else. A running yard is still refused |
| `--json` | With `--dry-run`, give the preview as one JSON object |
| `--dry-run` | Only say what would go, and whether this would refuse. Deletes nothing |
| `--project <FOLDER>` | The folder of your project. Without it, the current folder |
| `--yard <NAME>` | The name of the yard. Needed when the project has several |

## sandyard setup

Ubuntu only: install the small rule and the helper that build the walls. Uses `sudo` and asks for your password. Refused on WSL 2; `--remove` still works there.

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
